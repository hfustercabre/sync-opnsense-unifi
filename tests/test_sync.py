"""Tests: pure planning logic, plus end-to-end runs against fake OPNsense, UniFi and alert servers.

Run with:  python3 -m unittest discover -v -s tests -p test_sync.py
"""
import ast
import base64
import errno
import gc
import http.client
import io
import json
import os
import re
import shlex
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
import urllib.error
import uuid as uuidlib
import warnings
from contextlib import ExitStack, redirect_stderr, redirect_stdout, suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar
from unittest import mock
from urllib.parse import parse_qs, urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
sys.path.insert(0, SRC)
import unifi_opnsense_sync as s

WAITS = s.BUSY_RETRY, s.SETTLE
s.RELOAD_RETRY = 0.01           # the tests don't wait 10 s before a reload's second try
s.BUSY_RETRY, s.SETTLE = (0, 0), 0      # nor before UniFi is asked again
CUT = [("Content-Length", "99"), ("Connection", "close")]       # headers of an answer that ends too early


class Helpers(unittest.TestCase):
    def test_slug(self):
        self.assertEqual(s.slug_hostname("Chef's Café TV 2"), "chefs-cafe-tv-2")
        self.assertEqual(s.slug_hostname("  Wall / Clock  "), "wall-clock")
        self.assertEqual(s.slug_hostname("✨"), "")

    def test_mac_and_tags(self):
        self.assertEqual(s.norm_mac("AA-BB-CC-dd-ee-ff"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(s.norm_mac("nope"), "")
        self.assertEqual(s.tags_of("shelf 3 #Clock #sensors, #clock"), ["clock", "sensors"])

    def test_nodns_and_require_tag_keep_the_old_rule(self):
        # The old direction's #nodns and require_tag read tags as before: punctuation ends them.
        for note in ("(#nodns)", "#nodns:", "##nodns", "x#nodns!"):
            with self.subTest(note=note):
                self.assertEqual(s.tags_of(note), ["nodns"])
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "name": "Clock", "note": "(#dns)"}]
        leases = [{"hwaddr": "aa:aa:aa:aa:aa:01", "address": "10.0.0.5"}]
        p = s.plan_names_to_opnsense(clients, leases, [], {"require_tag": "#dns"})
        self.assertEqual([a.op for a in p.actions], ["create"])

    def test_tags_run_up_to_whitespace(self):
        self.assertEqual(s.split_tags("#sensors #Sensors-clock, #Clock. #caf\u00e9; #nodns, # x#a#b"),
                         (["clock", "nodns", "sensors"], ["a#b", "caf\u00e9", "sensors-clock"]))
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "note": "#sensors #sensors-clock", "name": "A"},
                   {"mac": "aa:aa:aa:aa:aa:02", "note": "#sensors-tv #nodns.", "name": "B"}]
        # #nodns with punctuation around it is the switch (old direction): no note. #nodns-clock is a tag.
        p = s.plan_aliases(clients + [{"mac": "aa:aa:aa:aa:aa:03", "note": "(#nodns) #nodns: #nodns!"},
                                      {"mac": "aa:aa:aa:aa:aa:04", "note": "#nodns-clock"}], [], {"prefix": "unifi_"})
        self.assertEqual([n for n in p.notes if "nodns" in n],
                         ["#nodns-clock: a tag takes letters, digits and _; skipped"])
        self.assertEqual([(a.payload["name"], a.payload["content"]) for a in p.actions],
                         [("unifi_sensors", "aa:aa:aa:aa:aa:01")])
        for tag in ("sensors-clock", "sensors-tv"):
            self.assertIn(f"#{tag}: a tag takes letters, digits and _; skipped", p.notes)
        # #nodns and require_tag still work with a trailing comma or full stop.
        leases = [{"hwaddr": "aa:aa:aa:aa:aa:01", "address": "10.0.0.1"},
                  {"hwaddr": "aa:aa:aa:aa:aa:02", "address": "10.0.0.2"}]
        p = s.plan_names_to_opnsense(clients, leases, [], {})
        self.assertEqual([a.payload["host"] for a in p.actions], ["a"])
        clients = [dict(clients[0], note="#sensors, #clock"), dict(clients[1], note="#clock")]
        p = s.plan_names_to_opnsense(clients, leases, [], {"require_tag": "#sensors"})
        self.assertEqual([a.payload["host"] for a in p.actions], ["a"])

    def test_split_multi(self):
        self.assertEqual(s.split_multi("a, b\nc"), ["a", "b", "c"])
        self.assertEqual(s.split_multi(["a", " ", "b"]), ["a", "b"])
        self.assertEqual(s.split_multi({"x": {"selected": 1}, "y": {"selected": 0}}), ["x"])

    def test_dhcp_guard_template(self):
        self.assertIsNone(s.dhcp_guard_for("", 80))
        self.assertEqual(s.dhcp_guard_for("172.16.{vlan}.1", 80), ["172.16.80.1"])
        self.assertEqual(s.dhcp_guard_for(["172.16.{vlan}.2", "172.16.{vlan}.1"], 5), ["172.16.5.1", "172.16.5.2"])


def classic(nets):
    return [s.normalize_classic_network(n) for n in nets]


def official(nets):
    return [s.normalize_official_network(n) for n in nets]


class PlanVlans(unittest.TestCase):
    opn: ClassVar[list[dict]] = [
        {"if": "igb1", "tag": "60", "descr": "Sensors"},
        {"if": "igb1", "tag": "70", "descr": "Visitors"},
        {"if": "igb0", "tag": "70", "descr": "Uplink"},                # WAN VLAN, must be ignored
        {"if": "igb1", "tag": "75", "descr": "Displays"},
    ]

    def test_classic_creates_missing_and_renames_and_ignores_wan(self):
        unifi = classic([
            {"_id": "n1", "name": "Default", "purpose": "corporate"},
            {"_id": "n2", "name": "sensors-old", "purpose": "vlan-only", "vlan_enabled": True, "vlan": 60},
            {"_id": "n3", "name": "Stale", "purpose": "vlan-only", "vlan_enabled": True, "vlan": "99"},
        ])
        p = s.plan_vlans(self.opn, unifi, {"parents": ["igb1"]}, supports_guard=False)
        ops = [(a.op, a.payload.get("name"), a.payload.get("vlan")) for a in p.actions]
        self.assertIn(("update", "Sensors", 60), ops)
        self.assertIn(("create", "Visitors", 70), ops)
        self.assertIn(("create", "Displays", 75), ops)
        self.assertEqual(len(ops), 3)
        self.assertTrue(any("Stale" in n for n in p.notes))
        upd = next(a for a in p.actions if a.op == "update")
        self.assertEqual(upd.ref, "n2")

    def test_in_sync_is_noop(self):
        unifi = classic([{"_id": "x", "name": "Sensors", "purpose": "vlan-only", "vlan_enabled": True, "vlan": 60}])
        p = s.plan_vlans([self.opn[0]], unifi, {"parents": ["igb1"]})
        self.assertEqual(p.actions, [])

    def test_official_networks_and_dhcp_guard(self):
        unifi = official([
            {"id": "d", "name": "Default", "management": "GATEWAY", "vlanId": 1, "enabled": True},
            {"id": "a", "name": "Sensors", "management": "UNMANAGED", "vlanId": 60, "enabled": True},
            {"id": "b", "name": "Visitors", "management": "UNMANAGED", "vlanId": 70, "enabled": True,
             "dhcpGuarding": {"trustedDhcpServerIpAddresses": ["172.16.70.1"]}},
        ])
        p = s.plan_vlans(self.opn, unifi, {"parents": ["igb1"], "dhcp_guard": "172.16.{vlan}.1"})
        got = {(a.op, a.payload["vlan"], tuple(a.payload["dhcp_guard"] or ())) for a in p.actions}
        self.assertEqual(got, {("update", 60, ("172.16.60.1",)),      # guard added
                               ("create", 75, ("172.16.75.1",))})     # Visitors already right
        self.assertEqual(p.notes, [])

    def test_guard_needs_official_api(self):
        p = s.plan_vlans([self.opn[0]], [], {"parents": ["igb1"], "dhcp_guard": "172.16.{vlan}.1"},
                         supports_guard=False)
        self.assertIsNone(p.actions[0].payload["dhcp_guard"])
        self.assertTrue(any("official API" in n for n in p.notes))

    def test_guard_that_differs_or_is_not_wanted(self):
        unifi = official([{"id": "a", "name": "Sensors", "management": "UNMANAGED", "vlanId": "60", "enabled": True,
                           "dhcpGuarding": {"trustedDhcpServerIpAddresses": ["10.9.9.9"]}}])    # vlanId as text
        p = s.plan_vlans([self.opn[0]], unifi, {"parents": ["igb1"], "dhcp_guard": "172.16.{vlan}.1"})
        self.assertEqual([(a.op, a.ref, a.payload["dhcp_guard"]) for a in p.actions], [("update", "a", ["172.16.60.1"])])
        p = s.plan_vlans([self.opn[0]], unifi, {"parents": ["igb1"]})             # none wanted: left alone
        self.assertEqual(p.actions, [])

    def test_guard_lists_compare_as_addresses(self):
        # An entry twice, another order, or UniFi's empty places: no update on every run.
        self.assertEqual(s.dhcp_guard_for(["172.16.{vlan}.1", "172.16.{vlan}.1"], 80), ["172.16.80.1"])
        guard = {"trustedDhcpServerIpAddresses": ["192.0.2.1", "", " "]}
        self.assertEqual(s.normalize_official_network({"dhcpGuarding": guard})["dhcp_guard"], ["192.0.2.1"])
        for current, template in ((["172.16.80.1"], ["172.16.{vlan}.1", "172.16.{vlan}.1"]),
                                  (["172.16.80.2", "172.16.80.1"], ["172.16.{vlan}.1", "172.16.{vlan}.2"]),
                                  (["", "172.16.80.1", ""], "172.16.{vlan}.1")):
            with self.subTest(template=template):
                unifi = official([{"id": "a", "name": "Sensors", "management": "UNMANAGED", "vlanId": 80,
                                   "dhcpGuarding": {"trustedDhcpServerIpAddresses": current}}])
                p = s.plan_vlans([{"if": "igb1", "tag": "80", "descr": "Sensors"}], unifi,
                                 {"parents": ["igb1"], "dhcp_guard": template})
                self.assertEqual(p.actions, [])

    def test_exclude_tags(self):
        p = s.plan_vlans(self.opn, [], {"parents": ["igb1"], "exclude_tags": [75]})
        self.assertEqual([(a.op, a.payload["vlan"]) for a in p.actions], [("create", 60), ("create", 70)])
        self.assertFalse(any("75" in n for n in p.notes), p.notes)

    def test_networks_left_out_by_the_config_are_not_called_stale(self):
        opn = [*self.opn, {"if": "igb0", "tag": "80", "descr": "WAN2"}]
        unifi = official([{"id": f"n{t}", "name": n, "management": "UNMANAGED", "vlanId": t, "enabled": True}
                          for t, n in ((75, "displays"), (80, "wan2"), (99, "old"))])
        p = s.plan_vlans(opn, unifi, {"parents": ["igb1"], "exclude_tags": [75]})
        self.assertEqual([n for n in p.notes if "UniFi network" in n], [
            "UniFi network 'displays' (VLAN 75): left out by vlans.exclude_tags",
            "UniFi network 'wan2' (VLAN 80): left out by vlans.parents",
            "UniFi network 'old' (VLAN 99) has no matching OPNsense VLAN. Left as is; delete it in UniFi if it is stale."])

    def test_rename_off_keeps_the_name(self):
        unifi = official([{"id": "a", "name": "sensors-old", "management": "UNMANAGED", "vlanId": 60, "enabled": True}])
        cfg = {"parents": ["igb1"], "rename": False, "dhcp_guard": "172.16.{vlan}.1"}
        p = s.plan_vlans([self.opn[0]], unifi, cfg)
        self.assertEqual([(a.op, a.payload["name"], a.payload["dhcp_guard"]) for a in p.actions],
                         [("update", "sensors-old", ["172.16.60.1"])])               # the guard is still set
        self.assertNotIn("rename", p.actions[0].summary)
        unifi[0]["dhcp_guard"] = ["172.16.60.1"]
        self.assertEqual(s.plan_vlans([self.opn[0]], unifi, cfg).actions, [])

    def test_leaves_non_third_party_network_alone(self):
        unifi = official([{"id": "g", "name": "Depot", "management": "GATEWAY", "vlanId": 60, "enabled": True}])
        p = s.plan_vlans([self.opn[0]], unifi, {"parents": ["igb1"]})
        self.assertEqual(p.actions, [])
        self.assertTrue(any("not a Third-party Gateway" in n for n in p.notes))

    def test_name_collision(self):
        nets = [{"id": "x", "name": "Displays", "management": "GATEWAY", "vlanId": 5, "enabled": True}]
        p = s.plan_vlans([self.opn[3]], official(nets), {"parents": ["igb1"]})
        self.assertEqual(p.actions[0].payload["name"], "Displays (VLAN 75)")
        # Second pass on the state the first one made: no rename onto the GATEWAY network's name.
        for a in p.actions:
            nets.append({"id": "new", "name": a.payload["name"], "management": "UNMANAGED",
                         "vlanId": a.payload["vlan"], "enabled": True})
        p = s.plan_vlans([self.opn[3]], official(nets), {"parents": ["igb1"]})
        self.assertEqual(p.actions, [])
        self.assertEqual(len([n for n in p.notes if "not renaming" in n]), 1, p.notes)

    def test_a_rename_frees_its_old_name(self):
        # The rename goes first, so a create later in the run takes the plain old name.
        unifi = official([{"id": "a", "name": "A", "management": "UNMANAGED", "vlanId": 60, "enabled": True}])
        opn = [{"if": "igb1", "tag": "60", "descr": "B"}, {"if": "igb1", "tag": "70", "descr": "A"}]
        p = s.plan_vlans(opn, unifi, {"parents": ["igb1"]})
        self.assertEqual([(a.op, a.payload["name"]) for a in p.actions], [("update", "B"), ("create", "A")])
        self.assertEqual(p.notes, [])

    def test_fallback_name_taken_is_skipped(self):
        unifi = official([{"id": "a", "name": "Sensors", "management": "GATEWAY", "vlanId": 70, "enabled": True},
                          {"id": "b", "name": "Sensors (VLAN 60)", "management": "GATEWAY", "vlanId": 75,
                           "enabled": True}])
        p = s.plan_vlans([self.opn[0]], unifi, {"parents": ["igb1"]})
        self.assertEqual(p.actions, [])
        self.assertIn("VLAN 60: other UniFi networks have or get the names 'Sensors' and 'Sensors (VLAN 60)'; skipped", p.notes)

    def test_official_api_takes_vlan_2_to_4000(self):
        opn = [{"if": "igb1", "tag": str(t), "descr": f"V{t}"} for t in (1, 2, 4000, 4010)]
        p = s.plan_vlans(opn, [], {"parents": ["igb1"]}, vlan_max=4000)
        self.assertEqual([(a.op, a.payload["vlan"]) for a in p.actions], [("create", 2), ("create", 4000)])
        for tag in (1, 4010):
            self.assertIn(f"VLAN {tag}: UniFi takes VLAN 2-4000; skipped (add it to vlans.exclude_tags)", p.notes)

    def test_guard_that_is_not_an_address_is_left_alone(self):
        opn = [{"if": "igb1", "tag": t, "descr": f"V{t}"} for t in ("300", "310")]
        unifi = official([{"id": "x", "name": "V310", "management": "UNMANAGED", "vlanId": 310, "enabled": True,
                           "dhcpGuarding": {"trustedDhcpServerIpAddresses": ["10.0.0.9"]}}])
        p = s.plan_vlans(opn, unifi, {"parents": ["igb1"], "dhcp_guard": "172.16.{vlan}.1"})
        self.assertEqual([(a.op, a.payload["vlan"], a.payload["dhcp_guard"]) for a in p.actions],
                         [("create", 300, None)])
        for tag in (300, 310):
            self.assertIn(f"VLAN {tag}: 172.16.{tag}.1 is not an address; DHCP Guarding left alone", p.notes)

    def test_a_name_two_networks_have_is_free_once_both_give_it_up(self):
        for first, changes in ("Lager", ["Lager", "Archiv", "Halle"]), ("Halle", ["Archiv", "Halle (VLAN 207)"]):
            opn = [opn_vlan(f"v{tag}", "ix0", tag, name) for tag, name in (("205", first), ("206", "Archiv"), ("207", "Halle"))]
            nets = [{"id": str(tag), "name": "Halle", "management": "UNMANAGED", "vlanId": tag, "enabled": True} for tag in (205, 206)]
            for rows in nets, nets[::-1]:
                with self.subTest(first=first, rows=[n["id"] for n in rows]):
                    p = s.plan_vlans(opn, official(rows), {"parents": ["ix0"]})
                    self.assertEqual([a.payload["name"] for a in p.actions], changes)
        # One that a network gets isn't free either.
        opn = [opn_vlan("a", "ix0", "206", "LAGER"), opn_vlan("b", "ix0", "207", "Lager")]
        for old in "Halle", "lager":                                    # its own in other capitals: neither
            with self.subTest(old=old):
                p = s.plan_vlans(opn, official([dict(nets[1], name=old)]), {"parents": ["ix0"]})
                self.assertEqual([a.payload["name"] for a in p.actions], ["LAGER", "Lager (VLAN 207)"])

    def test_swapped_names_get_one_note(self):
        # Each rename waits for the other network to give up its name: never done, so say so once.
        opn = [{"if": "igb1", "tag": "60", "descr": "B"}, {"if": "igb1", "tag": "70", "descr": "a"}]
        unifi = official([{"id": "x", "name": "A", "management": "UNMANAGED", "vlanId": 60, "enabled": True},
                          {"id": "y", "name": "B", "management": "UNMANAGED", "vlanId": 70, "enabled": True},
                          {"id": "z", "name": "D", "management": "GATEWAY", "vlanId": 80, "enabled": True},
                          {"id": "w", "name": "C", "management": "UNMANAGED", "vlanId": 75, "enabled": True}])
        p = s.plan_vlans(opn, unifi, {"parents": ["igb1"]})
        self.assertEqual(p.actions, [])
        self.assertEqual([n for n in p.notes if "VLAN 60" in n or "VLAN 70" in n],
                         ["VLAN 60 and 70 swap names: rename one in UniFi by hand"])
        # One that gives it up later in this run: the next one takes it.
        p = s.plan_vlans([opn[0], dict(opn[1], descr="E")], unifi, {"parents": ["igb1"]})
        self.assertEqual([a.payload["name"] for a in p.actions], ["E"])
        self.assertIn("VLAN 60: not renaming 'A' to 'B', another UniFi network has or gets that name", p.notes)
        # One that isn't ours to rename swaps with none.
        p = s.plan_vlans([{"if": "igb1", "tag": "75", "descr": "D"}, {"if": "igb1", "tag": "80", "descr": "C"}], unifi, {"parents": ["igb1"]})
        self.assertIn("VLAN 75: not renaming 'C' to 'D', another UniFi network has or gets that name", p.notes)
        # Two have the wanted name: it swaps with the second, whatever UniFi's order.
        its = [{"id": i, "name": name, "management": "UNMANAGED", "vlanId": tag, "enabled": True}
               for i, name, tag in (("p", "Presse", 201), ("l", "Lager", 204), ("m", "Lager", 205))]
        rows = [{"if": "ix1", "tag": tag, "descr": descr} for tag, descr in (("201", "Lager"), ("204", "Lager"), ("205", "Presse"))]
        for nets in its, its[::-1]:
            with self.subTest(nets=nets):
                p = s.plan_vlans(rows, official(nets), {"parents": ["ix1"]})
                self.assertEqual((p.actions, p.notes), ([], ["VLAN 201 and 205 swap names: rename one in UniFi by hand"]))
        # Two that have their one name in other capitals swap nothing.
        its = [{"id": str(tag), "name": name, "management": "UNMANAGED", "vlanId": tag, "enabled": True}
               for tag, name in ((201, "lager"), (204, "Lager"))]
        for nets in its, its[::-1]:
            with self.subTest(nets=nets):
                p = s.plan_vlans(rows[:2], official(nets), {"parents": ["ix1"]})
                self.assertEqual((p.actions, p.notes), (
                    [], ["VLAN 201: not renaming 'lager' to 'Lager', another UniFi network has or gets that name"]))

    def test_the_interface_on_default_card_names_no_vlan(self):
        # It has the default network's name.
        for descr, card, name in ("", "", "Halle"), ("", "vlan0201", "VLAN201"), (None, "vlan0201", "VLAN201"), (" Lager ", "vlan0201", "Lager"):
            with self.subTest(descr=descr, card=card):
                p = s.plan_vlans([opn_vlan("a", "ix1", "201", descr, "Halle")], [], {"parents": ["ix1"], "default_card": card})
                self.assertEqual([a.payload["name"] for a in p.actions], [name])

    def test_tag_on_two_parents_is_skipped(self):
        opn = [{"if": "igb0", "tag": "60", "descr": "ISP"},
               {"if": "igb1", "tag": "60", "descr": "Sensors"},
               {"if": "igb1", "tag": "75", "descr": "Displays"}]
        unifi = official([{"id": "a", "name": "Sensors", "management": "UNMANAGED", "vlanId": 60, "enabled": True}])
        for parents in ([], ["igb0", "igb1"]):
            with self.subTest(parents=parents):
                p = s.plan_vlans(opn, unifi, {"parents": parents})
                self.assertEqual([(a.op, a.payload["vlan"]) for a in p.actions], [("create", 75)])
                self.assertTrue(any("VLAN 60" in n and "igb0" in n and "igb1" in n for n in p.notes), p.notes)
                self.assertFalse(any("no matching" in n for n in p.notes), p.notes)

    def test_vlan_without_description_is_named_vlan_tag(self):
        opn = [{"if": "igb1", "tag": "80", "descr": ""}, {"if": "igb1", "tag": "81"},
               {"if": "igb1", "tag": "82", "descr": "  "}]
        p = s.plan_vlans(opn, [], {"parents": ["igb1"]})
        self.assertEqual([(a.op, a.payload["name"]) for a in p.actions],
                         [("create", "VLAN80"), ("create", "VLAN81"), ("create", "VLAN82")])

    def test_empty_parents_warns(self):
        p = s.plan_vlans(self.opn, [], {})
        self.assertTrue(any("parents is empty" in n for n in p.notes))

    def test_names_unifi_may_refuse_for_their_length(self):
        opn = [{"if": "igb1", "tag": str(t), "descr": d} for t, d in (
            (204, "X"), (205, "x" * 32), (206, "x" * 33), (207, "Geräte im großen Saal"), (208, "Geräte im großen Saal"),
            (209, "Geräte im großen Saale"), (210, "Geräte im großen Saale"), (211, "\U0001f4a1" * 17), (212, "y" * 40))]
        unifi = official([{"id": "a", "name": "y" * 40, "management": "UNMANAGED", "vlanId": 212, "enabled": True}])
        p = s.plan_vlans(opn, unifi, {"parents": ["igb1"], "dhcp_guard": "172.16.{vlan}.1"})
        self.assertEqual(len(p.actions), 9)                                 # each is still tried, whole
        end = "characters; it takes 2 to 32): give the VLAN another description in OPNsense"
        self.assertEqual(s.doubtful_names(p, True), [
            "VLAN 204: UniFi may refuse the name 'X' (1 character; it takes 2 to 32): give the VLAN another description in OPNsense",
            f"VLAN 206: UniFi may refuse the name '{'x' * 33}' (33 {end}",
            f"VLAN 210: UniFi may refuse the name 'Geräte im großen Saale (VLAN 210)' (33 {end}",
            f"VLAN 211: UniFi may refuse the name '{chr(0x1f4a1) * 17}' (34 {end}"])
        self.assertEqual(s.doubtful_names(p, False), [])                    # the classic API: 1 to 128
        p.actions[0].payload["name"] = "x" * 129 + "\ud800"
        self.assertIn("(130 characters; it takes 1 to 128)", s.doubtful_names(p, False)[0])


class PlanNamesToUnifi(unittest.TestCase):
    groups: ClassVar[list[dict]] = [{"_id": "g-other", "name": "Limited"}, {"_id": "g-def", "name": "Default", "attr_hidden_id": "Default"}]

    def test_update_create_skip(self):
        hosts = [
            {"uuid": "1", "host": "clock", "ip": "172.16.70.61", "hwaddr": "AA:AA:AA:AA:AA:01", "descr": ""},
            {"uuid": "2", "host": "office-ap", "ip": "192.168.1.140", "hwaddr": "aa:aa:aa:aa:aa:02", "descr": ""},
            {"uuid": "3", "host": "router", "ip": "192.168.1.1", "hwaddr": "", "descr": "DNS only"},
            {"uuid": "4", "host": "secret", "ip": "172.16.60.9", "hwaddr": "aa:aa:aa:aa:aa:04",
             "descr": "keep out #nounifi"},
            {"uuid": "5", "host": "same", "ip": "172.16.60.5", "hwaddr": "aa:aa:aa:aa:aa:05", "descr": ""},
        ]
        clients = [
            {"_id": "c1", "mac": "aa:aa:aa:aa:aa:01", "name": "Wall Clock"},
            {"_id": "c5", "mac": "aa:aa:aa:aa:aa:05", "name": "same"},
            {"_id": "c9", "mac": "aa:aa:aa:aa:aa:09", "name": "Hand named in UniFi"},   # untouched
        ]
        p = s.plan_names_to_unifi(hosts, clients, self.groups, {})
        got = {(a.op, a.ref, json.dumps(a.payload, sort_keys=True)) for a in p.actions}
        self.assertEqual(got, {
            ("update", "c1", json.dumps({"name": "clock"})),
            ("create", None, json.dumps({"mac": "aa:aa:aa:aa:aa:02", "name": "office-ap",
                                         "usergroup_id": "g-def"}, sort_keys=True)),
        })

    def test_no_create_and_description_names(self):
        hosts = [{"host": "tv", "hwaddr": "aa:aa:aa:aa:aa:01", "descr": "Meeting room TV"},
                 {"host": "scale", "hwaddr": "aa:aa:aa:aa:aa:02", "descr": "Parcel scale"}]
        clients = [{"_id": "c1", "mac": "aa:aa:aa:aa:aa:01", "name": ""},
                   {"_id": "c2", "mac": "aa:aa:aa:aa:aa:02", "name": "x"}]
        p = s.plan_names_to_unifi(hosts, clients, [], {"name_from": "description", "create_missing": False})
        self.assertEqual({(a.ref, a.payload["name"]) for a in p.actions}, {("c1", "Meeting room TV"), ("c2", "Parcel scale")})

    def test_entries_of_the_old_direction_are_skipped(self):
        # Written by names.direction = "unifi_to_opnsense": their host is a slug of the UniFi name.
        macs = ["aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"]
        hosts = [{"host": "chefs-cafe-tv-2", "hwaddr": m, "descr": s.HOST_MARK + m} for m in macs]
        clients = [{"_id": f"c{i}", "mac": m, "name": "Chef's Caf\u00e9 TV 2"} for i, m in enumerate(macs)]
        for name_from in ("host", "description"):
            for n in (1, 2):
                with self.subTest(name_from=name_from, n=n):
                    p = s.plan_names_to_unifi(hosts[:n], clients, self.groups, {"name_from": name_from})
                    self.assertEqual(p.actions, [])
                    entries, them = ("1 Hosts entry", "it") if n == 1 else (f"{n} Hosts entries", "them")
                    note = (f'names: {entries} made by names.direction = "unifi_to_opnsense" skipped '
                            f"(to use {them}, write #name= and the device's name in place of unifi-sync:… in the description, "
                            "and add the MAC address if the entry has none)")
                    self.assertEqual(p.notes, [note])

    def test_multi_mac_and_conflicts(self):
        hosts = [{"host": "phone", "hwaddr": "aa:aa:aa:aa:aa:01,aa:aa:aa:aa:aa:02"},
                 {"host": "phone", "hwaddr": "aa:aa:aa:aa:aa:02"},          # same name twice: fine
                 {"host": "laptop", "hwaddr": "aa:aa:aa:aa:aa:03"},
                 {"host": "laptop-2", "hwaddr": "aa:aa:aa:aa:aa:03"}]       # two names: conflict
        clients = [{"_id": f"c{i}", "mac": f"aa:aa:aa:aa:aa:0{i}"} for i in (1, 2, 3)]
        p = s.plan_names_to_unifi(hosts, clients, [], {})
        self.assertEqual(sorted(a.ref for a in p.actions), ["c1", "c2"])
        self.assertTrue(any("aa:aa:aa:aa:aa:03" in n and "different names" in n for n in p.notes))

    def test_device_reserved_in_two_networks_is_named_where_last_seen(self):
        # One MAC address, two Hosts entries, two names: the entry with the client's last address in UniFi,
        # else the one in the same /24; anything else is skipped with a note.
        mac = "aa:aa:aa:aa:aa:01"
        depot, sensors = opn_host("h1", "tablet", "172.16.60.5", mac), opn_host("h2", "tablet-sensors", "172.16.75.5,fd00::5", mac.upper())
        near = opn_host("h3", "tablet-2", "172.16.75.6", mac)
        note = (f"{mac}: several OPNsense Hosts entries with different names; skipped until UniFi sees it in one "
                "of their networks or only one name is left")
        for hosts, last_ip, name in (
                ([depot, sensors], "172.16.75.5", "tablet-sensors"), ([depot, sensors], "172.16.60.5", "tablet"),     # its own address
                ([depot, sensors], "172.16.75.77", "tablet-sensors"), ([sensors, depot], "172.16.60.200", "tablet"),  # the network
                ([depot, sensors], "172.16.70.5", None), ([depot, sensors], "172.16.76.5", None),                     # in neither
                ([depot, sensors], None, None), ([depot, sensors], "", None), ([depot, sensors], "fd00::5", None), ([depot, sensors], "x", None),
                ([sensors, near], "172.16.75.6", "tablet-2"), ([sensors, near], "172.16.75.7", None),                 # one network
                ([depot, sensors, near], "172.16.60.9", "tablet"), ([depot, sensors, near], "172.16.75.9", None),
                ([depot, opn_host("h4", "tablet-x", "", mac)], "172.16.60.5", "tablet")):                             # no address
            with self.subTest(hosts=[h["host"] for h in hosts], last_ip=last_ip):
                client = unifi_client("c1", mac, **({} if last_ip is None else {"last_ip": last_ip}))
                p = s.plan_names_to_unifi(hosts, [client], self.groups, {})
                self.assertEqual([(a.op, a.ref, a.payload) for a in p.actions],
                                 [("update", uuid_for("c1"), {"name": name})] if name else [])
                self.assertEqual(p.notes, [] if name else [note])
        p = s.plan_names_to_unifi([depot, sensors], [], self.groups, {})     # not seen by UniFi yet: which one?
        self.assertEqual((p.actions, p.notes), ([], [note]))
        # It moves: renamed once, then left alone.
        client = unifi_client("c1", mac, name="tablet", last_ip="172.16.75.5")
        p = s.plan_names_to_unifi([depot, sensors], [client], self.groups, {})
        self.assertEqual([a.summary for a in p.actions], [f"UniFi: name {mac} 'tablet-sensors' (was 'tablet')"])
        p = s.plan_names_to_unifi([depot, sensors], [dict(client, name="tablet-sensors")], self.groups, {})
        self.assertEqual((p.actions, p.notes), ([], []))

    def test_wired_device_in_two_networks_is_named_by_the_leases(self):
        # UniFi without a gateway knows no address of a wired client, only its network. OPNsense's leases tell
        # which entry is in it: by the device's own lease, else by the /24 of the others' there.
        mac, m2, m3 = "02:00:00:00:00:11", "02:00:00:00:00:12", "02:00:00:00:00:13"
        depot, office = opn_host("h1", "printer", "172.16.60.31", mac), opn_host("h2", "printer-office", "172.16.85.21", mac.upper())
        near = opn_host("h3", "printer-2", "172.16.60.99", mac)
        own_depot = opn_lease("172.16.60.31", mac, "*", "vlan060", "Depot")
        own_office = opn_lease("172.16.85.21", mac, "*", "vlan085", "Office")
        own_workshop, own_nowhere = opn_lease("172.16.80.7", mac, "*", "vlan080", "Workshop"), opn_lease("172.16.60.31", mac, "*", "", "")
        own_far = opn_lease("172.16.61.50", mac, "*", "vlan060", "Depot")
        on_depot = opn_lease("172.16.60.12", m2, "desk", "vlan060", "Depot")
        on_office = opn_lease("172.16.85.7", m3, "kiosk", "vlan085", "Office")
        v6, lost = opn_lease("fd00::21", mac, "*", "vlan085", "Office"), opn_lease("172.16.85.8", m3, "old", "", "")
        note = (f"{mac}: several OPNsense Hosts entries with different names; skipped until UniFi sees it in one "
                "of their networks or only one name is left")
        for case, network, leases, name in (
                ("its lease", "Depot", [on_office, on_depot, own_depot], "printer"),
                ("its lease, the other network", "Office", [own_office, on_depot], "printer-office"),
                ("nobody else has one", "Depot", [own_depot], "printer"),
                ("its lease is near no entry, another is", "Depot", [own_far, on_depot], "printer"),
                ("offline: the others' leases", "Depot", [on_office, on_depot], "printer"),
                ("offline, the other network", "Office", [on_office, on_depot], "printer-office"),
                ("letter case and spaces", " depot ", [on_office, on_depot], "printer"),
                ("moved: its old lease is still there", "Depot", [own_office, own_depot], "printer"),
                ("the network has another name in UniFi", "Reception", [own_office, on_depot], "printer-office"),
                ("... and it is offline", "Reception", [on_office, on_depot], None),
                ("UniFi knows no network", None, [own_depot, on_office], "printer"),
                ("... and two leases", None, [own_depot, own_office], None),
                ("... nor OPNsense the interface of another's lease", None, [own_depot, lost], "printer"),
                ("its lease is on no interface OPNsense knows", "Default", [own_nowhere], "printer"),
                ("no leases", "Depot", [], None),
                ("an IPv6 lease tells nothing", "Default", [v6], None),
                ("... nor against its IPv4 one", "Default", [v6, own_depot], "printer"),
                ("they disagree: its lease is elsewhere", "Office", [own_depot, on_office], None),
                ("... in a third network", "Office", [own_workshop, on_office], None),
                ("... with no entry there", "Default", [own_workshop], None)):
            with self.subTest(case=case):
                seen = {} if network is None else {"last_connection_network_name": network}
                client = unifi_client("c1", mac, is_wired=True, **seen)
                p = s.plan_names_to_unifi([depot, office], [client], self.groups, {}, leases=lambda rows=leases: rows)
                self.assertEqual([(a.op, a.ref, a.payload) for a in p.actions],
                                 [("update", uuid_for("c1"), {"name": name})] if name else [])
                self.assertEqual(p.notes, [] if name else [note])
        # Two entries in the network: the others' leases can't tell which, its own can.
        client = unifi_client("c1", mac, is_wired=True, last_connection_network_name="Depot")
        for leases, name in (([on_depot], None), ([on_depot, own_depot], "printer")):
            p = s.plan_names_to_unifi([depot, near, office], [client], self.groups, {}, leases=lambda rows=leases: rows)
            self.assertEqual([a.payload for a in p.actions], [{"name": name}] if name else [])
        # The same in a network wider than a /24, where another device's lease is near the other entry.
        wide = opn_host("h4", "printer-3", "172.16.61.99", mac)
        p = s.plan_names_to_unifi([depot, wide, office], [client], self.groups, {},
                                  leases=lambda: [opn_lease("172.16.61.12", m2, "desk", "vlan060", "Depot"), own_depot])
        self.assertEqual([a.payload for a in p.actions], [{"name": "printer"}])

    def test_leases_are_read_only_for_a_device_without_an_address(self):
        # Once for all such devices; not for one whose address UniFi knows, or that UniFi doesn't know at all.
        macs = [f"02:00:00:00:00:2{i}" for i in range(4)]
        hosts = [opn_host(f"{net}{i}", f"dev{i}-{net}", f"172.16.{net}.{i + 5}", mac)
                 for i, mac in enumerate(macs) for net in (60, 80)] + [opn_host("one", "desk", "172.16.60.90", "02:00:00:00:00:29")]
        wired = {"is_wired": True, "last_connection_network_name": "Depot"}
        known = [unifi_client("a", macs[0], last_ip="172.16.80.5"), unifi_client("b", macs[1], last_ip="172.16.75.5", **wired),
                 unifi_client("c", "02:00:00:00:00:29", **wired)]
        read = mock.Mock(return_value=[opn_lease(f"172.16.60.{i + 5}", mac, "*", "vlan060", "Depot")
                                       for i, mac in enumerate(macs)])
        p = s.plan_names_to_unifi(hosts, known, self.groups, {"create_missing": False}, leases=read)
        self.assertEqual([a.payload["name"] for a in p.actions], ["dev0-80", "desk"])
        self.assertEqual(read.call_count, 0)
        self.assertEqual([n[:17] for n in p.notes], macs[1:])
        p = s.plan_names_to_unifi(hosts, [*known, unifi_client("d", macs[2], **wired)], self.groups, {},
                                  [unifi_connected("e", macs[3], network="Depot", last_ip="")], read)
        self.assertEqual(sorted(a.payload["name"] for a in p.actions), ["desk", "dev0-80", "dev2-60", "dev3-60"])
        self.assertEqual(read.call_count, 1)

    def test_moved_client_whose_new_address_is_not_known_yet_waits_for_it(self):
        # UniFi had an address for it (stored, or in the live list) before it changed network: as on Wi-Fi, the
        # new one comes; until then a lease left in the old network doesn't name it. One without any (wired) moves too.
        mac, note = "02:00:00:00:00:11", "skipped until UniFi sees it"
        hosts = [opn_host("h1", "tablet", "172.16.60.31", mac), opn_host("h2", "tablet-sensors", "172.16.75.32", mac)]
        old = [opn_lease("172.16.60.31", mac, "*", "vlan060", "Depot")]
        for stored, live, name in (({"last_ip": "172.16.60.31"}, {}, None), ({}, {"last_ip": "172.16.60.31"}, None), ({}, {}, "tablet")):
            with self.subTest(stored=stored, live=live):
                known = [unifi_client("c1", mac, name="tablet-sensors", last_connection_network_name="Depot", **stored)]
                read = mock.Mock(return_value=old)
                clients, _ = s.seen_now(known, [unifi_connected("c1", mac, network="Visitors", **live)])
                p = s.plan_names_to_unifi(hosts, clients, self.groups, {}, leases=read)
                self.assertEqual([a.payload for a in p.actions], [{"name": name}] if name else [])
                self.assertEqual((read.call_count, [note in n for n in p.notes]), (1, []) if name else (0, [True]))

    def test_name_tag_in_the_description(self):
        # #name= carries the name up to the next # or the end of the line, with either name_from; without
        # one (or an empty one) name_from decides, as before.
        mac = "aa:aa:aa:aa:aa:01"
        for descr, by_host, by_descr in (
                ("#name=Chef's Caf\u00e9 phone", "Chef's Caf\u00e9 phone", "Chef's Caf\u00e9 phone"),
                ("some words, more words #NAME= Meeting room TV #tag #x", "Meeting room TV", "Meeting room TV"),
                ("(#name=TV 2)#name=TV 3", "TV 2)", "TV 2)"), ("#name=TV\nnotes", "TV", "TV"),
                ("#name=", "tv", "#name="), ("notes #name= #x", "tv", "notes #name= #x"),
                ("#names=x", "tv", "#names=x"), ("name=x", "tv", "name=x"), ("", "tv", "tv"),
                ("#name=TV #nounifi", None, None), (s.HOST_MARK + mac + " #name=TV", None, None)):
            for name_from, want in (("host", by_host), ("description", by_descr)):
                with self.subTest(descr=descr, name_from=name_from):
                    p = s.plan_names_to_unifi([opn_host("h1", "tv", "172.16.60.5", mac, descr)], [unifi_client("c1", mac)],
                                              self.groups, {"name_from": name_from})
                    self.assertEqual([a.payload["name"] for a in p.actions], [want] if want else [])
        # An entry without a host name can be named by its tag; two entries that share one agree.
        p = s.plan_names_to_unifi([opn_host("h1", "", "172.16.60.5", mac, "#name=Tablet"),
                                   opn_host("h2", "tablet-sensors", "172.16.75.5", mac, "old one #name=Tablet")],
                                  [], self.groups, {})
        self.assertEqual(([a.payload["name"] for a in p.actions], p.notes), (["Tablet"], []))

    def test_odd_rows_and_no_default_profile(self):
        # A host without a name or with a bad MAC and a client without a MAC are passed over; a new client
        # gets no other bandwidth profile (its speed limit would count) when none is called Default.
        hosts = [{"host": "", "hwaddr": "aa:aa:aa:aa:aa:01"},
                 {"host": "tv", "hwaddr": "not-a-mac"},
                 {"host": "new", "hwaddr": "aa:aa:aa:aa:aa:03"}]
        clients = [{"_id": "c0", "name": "no MAC"}, {"_id": "c1", "mac": "aa:aa:aa:aa:aa:01", "name": "kept"}]
        groups = [{"_id": "g-limited", "name": "Limited"}, {"_id": "g-visitors", "name": "Visitors"}]
        p = s.plan_names_to_unifi(hosts, clients, groups, {})
        self.assertEqual([(a.op, a.ref, a.payload) for a in p.actions],
                         [("create", None, {"mac": "aa:aa:aa:aa:aa:03", "name": "new", "usergroup_id": None})])
        self.assertEqual(p.notes, [])

    def test_bad_name_from(self):
        with self.assertRaises(s.ConfigError):
            s.plan_names_to_unifi([], [], [], {"name_from": "mac"})

    def test_unreserved_clients_are_listed_by_network_and_address(self):
        # A client counts as reserved when any Hosts entry has its MAC, also one that gives it no name.
        hosts = [opn_host("h1", "tv", "172.16.60.5", "AA:AA:AA:AA:AA:01,aa:aa:aa:aa:aa:02"),
                 opn_host("h2", "secret", "172.16.60.6", "aa:aa:aa:aa:aa:03", "#nounifi"),
                 opn_host("h3", "", "172.16.60.7", "aa:aa:aa:aa:aa:04"), opn_host("h4", "dns-only", "172.16.60.8", "")]
        sensors, workshop = {"last_connection_network_name": "Sensors"}, {"last_connection_network_name": "Workshop"}
        clients = [unifi_client(f"c{i}", f"aa:aa:aa:aa:aa:0{i}", last_ip="172.16.60.5") for i in (1, 2, 3, 4)] + [
            unifi_client("w1", "aa:aa:aa:aa:aa:11", last_ip="172.16.80.5", hostname="printer", **workshop),
            unifi_client("s2", "aa:aa:aa:aa:aa:12", last_ip="172.16.75.10", hostname="plug", name="Lamp", **sensors),
            unifi_client("s1", "aa:aa:aa:aa:aa:13", last_ip="172.16.75.9", **sensors),
            unifi_client("s3", "aa:aa:aa:aa:aa:14", last_ip="fd00::9", hostname="v6", **sensors),
            unifi_client("s4", "aa:aa:aa:aa:aa:15", hostname="new", **sensors),
            unifi_client("x1", "aa:aa:aa:aa:aa:16", last_ip="10.0.0.9", last_seen=1740909600),
            unifi_client("x2", "aa:aa:aa:aa:aa:17"), {"_id": uuid_for("x3"), "hostname": "no MAC"}]
        day, old = (time.strftime("%Y-%m-%d", time.localtime(n)) for n in (1766400000, 1740909600))
        self.assertNotEqual(day, old)
        self.assertEqual(s.unreserved_notes(hosts, clients), [
            f"aa:aa:aa:aa:aa:16: no Hosts entry; last address 10.0.0.9, {old}",
            f"aa:aa:aa:aa:aa:17: no Hosts entry; no address known, {day}",
            f"aa:aa:aa:aa:aa:13: no Hosts entry; last address 172.16.75.9 on Sensors, {day}",
            f"Lamp (aa:aa:aa:aa:aa:12): no Hosts entry; last address 172.16.75.10 on Sensors, {day}",
            f"v6 (aa:aa:aa:aa:aa:14): no Hosts entry; last address fd00::9 on Sensors, {day}",
            f"new (aa:aa:aa:aa:aa:15): no Hosts entry; no address known on Sensors, {day}",
            f"printer (aa:aa:aa:aa:aa:11): no Hosts entry; last address 172.16.80.5 on Workshop, {day}"])
        for odd in (None, 0, -5, True, "1766400000", 10 ** 40, float("nan")):        # no time: no day
            with self.subTest(last_seen=odd):
                self.assertEqual(s.unreserved_notes([], [unifi_client("x", "aa:aa:aa:aa:aa:17", last_seen=odd)]),
                                 ["aa:aa:aa:aa:aa:17: no Hosts entry; no address known"])


    def test_connected_clients_count_as_they_are_now(self):
        # The stored list has a client's address, network and time from when it last left; the live list
        # those of the clients connected now, also of some that were never stored.
        sensors, depot = {"last_connection_network_name": "Sensors"}, {"last_connection_network_name": "Depot"}
        macs = [f"aa:aa:aa:aa:aa:0{i}" for i in range(8)]
        stored = [unifi_client("c0", macs[0], last_ip="172.16.60.5", name="Lamp", **depot),    # has moved
                  unifi_client("c1", macs[1].upper(), last_ip="172.16.75.7", **sensors),        # says no address now
                  unifi_client("c2", macs[2], last_ip="172.16.60.7", hostname="old", **depot),  # nor this one: moved
                  unifi_client("c3", macs[3], last_ip="172.16.75.9", **sensors),                # just connected
                  unifi_client("c4", macs[4], last_ip="172.16.75.4", **sensors), {"_id": "x", "name": "no MAC"},
                  unifi_client("c6", macs[6], last_ip="172.16.60.6", **depot),  # moved, nor does this one's live row
                  unifi_client("c7", macs[7], last_ip="172.16.75.2", **sensors)]
        connected = [unifi_connected("c0", macs[0].upper(), "172.16.75.5", "Sensors", hostname="lamp"),
                     unifi_connected("c1", macs[1], "", "Sensors"), unifi_connected("c2", macs[2], "", "Sensors", hostname="new"),
                     unifi_connected("c3", macs[3], last_ip="172.16.75.8", last_seen=None),
                     unifi_connected("c5", macs[5], "172.16.75.6", "Sensors", hostname="static"), {"ip": "10.0.0.1"},
                     unifi_connected("c6", macs[6], "", "Sensors", last_ip="172.16.60.6"),
                     unifi_connected("c7", macs[7], "", "Sensors", last_ip="172.16.75.3")]
        clients, others = s.seen_now(stored, connected)
        keys = ("_id", "name", "hostname", "last_ip", "last_connection_network_name", "last_seen")
        self.assertEqual([[c.get(k) for k in keys] for c in clients], [
            [uuid_for("c0"), "Lamp", "lamp", "172.16.75.5", "Sensors", 1766700000],
            [uuid_for("c1"), None, None, "172.16.75.7", "Sensors", 1766700000],
            [uuid_for("c2"), None, "old", "", "Sensors", 1766700000],
            [uuid_for("c3"), None, None, "172.16.75.8", "Sensors", 1766400000],
            [uuid_for("c4"), None, None, "172.16.75.4", "Sensors", 1766400000], ["x", "no MAC", None, None, None, None],
            [uuid_for("c6"), None, None, "", "Sensors", 1766700000],
            [uuid_for("c7"), None, None, "172.16.75.3", "Sensors", 1766700000]])
        self.assertEqual([(c["mac"], c["last_ip"]) for c in others], [(macs[5], "172.16.75.6")])
        self.assertEqual(stored[0]["last_ip"], "172.16.60.5")                # the answer itself stays as it was

    def test_an_address_kept_from_before_the_networks_rename(self):
        # The live row has the network's new name and no address yet: the id tells that it hasn't moved.
        mac, net = "aa:aa:aa:aa:aa:01", {"last_connection_network_id": uuid_for("n1")}
        for now_id, ip in ((uuid_for("n1"), "172.16.75.7"), (uuid_for("n2"), "")):
            with self.subTest(ip=ip):
                [client], _ = s.seen_now([unifi_client("c1", mac, last_ip="172.16.75.7", last_connection_network_name="Depot", **net)],
                                         [unifi_connected("c1", mac, network="Workshop", network_id=now_id)])
                self.assertEqual((client["last_ip"], client["last_connection_network_name"]), (ip, "Workshop"))

    def test_a_connected_clients_new_network_known_by_its_id_only(self):
        # The name beside it is still the one it was on before.
        mac, depot = "02:00:00:00:00:12", {"last_connection_network_name": "Depot"}
        known = [unifi_client("c1", mac, last_connection_network_id=uuid_for("depot"), **depot)]
        [client], _ = s.seen_now(known, [unifi_connected("c1", mac, network_id=uuid_for("workshop"), **depot)])
        self.assertEqual((client["last_connection_network_id"], client["last_connection_network_name"]),
                         (uuid_for("workshop"), ""))

    CLEAR: ClassVar[dict] = {"clear_names": True}

    def test_clear_names_marks_the_names_it_gives(self):
        # The code after the client's own note: the name's SHA-256, first 8 digits.
        tablet = "unifi-sync:5bed85bd"
        m = [f"02:00:00:00:00:2{i}" for i in range(8)]
        hosts = [opn_host(f"h{i}", "tablet", f"172.16.60.2{i}", mac) for i, mac in enumerate(m)]
        clients = [unifi_client("c1", m[1], name="old", note="#tablet"),
                   unifi_client("c2", m[2], name="tablet"),
                   unifi_client("c3", m[3], name="tablet", note=f"#tablet {tablet}"),
                   unifi_client("c4", m[4], name="tablet", note=f"#tablet {tablet} more words"),
                   unifi_client("c5", m[5], name="old", note="unifi-sync:00000000 mine"),
                   unifi_client("c6", m[6], name="tablet", note="see unifi-sync:00000000x and unifi-sync:00000000:1"),
                   unifi_client("c7", m[7], note="two\nlines unifi-sync:00000000")]
        p = s.plan_names_to_unifi(hosts, clients, self.groups, self.CLEAR)
        self.assertEqual([(a.op, a.ref, a.payload) for a in p.actions], [
            ("create", None, {"mac": m[0], "name": "tablet", "usergroup_id": "g-def", "note": tablet}),
            ("update", uuid_for("c1"), {"name": "tablet", "note": f"#tablet {tablet}"}),
            ("update", uuid_for("c2"), {"note": tablet}),
            ("update", uuid_for("c5"), {"name": "tablet", "note": f"mine {tablet}"}),
            ("update", uuid_for("c6"), {"note": f"see unifi-sync:00000000x and unifi-sync:00000000:1 {tablet}"}),
            ("update", uuid_for("c7"), {"name": "tablet", "note": f"two\nlines {tablet}"})])
        self.assertEqual([a.summary for a in p.actions[1:3]], [
            f"UniFi: name {m[1]} 'tablet' (was 'old')", f"UniFi: mark the name 'tablet' of {m[2]} as this script's (in its note)"])
        self.assertEqual([a.payload for a in s.plan_names_to_unifi(hosts, clients, self.groups, {}).actions], [
            {"mac": m[0], "name": "tablet", "usergroup_id": "g-def"}] + [{"name": "tablet"}] * 3)       # off: no notes

    def test_taking_the_mark_off_keeps_the_notes_words_apart(self):
        # A tag typed right after the mark: joined to the one before it, both would be lost to the aliases.
        mac, mark = "02:00:00:00:00:25", "unifi-sync:5bed85bd"
        gone = [opn_host("h9", "other", "172.16.60.9", "02:00:00:00:00:99")]
        renamed = [opn_host("h1", "desk", "172.16.60.25", mac)]
        for note, want in ((f"#tablet {mark}#sensors", "#tablet #sensors"), (f"{mark}#sensors", "#sensors"), (f"#tablet {mark}", "#tablet"),
                           (f"#tablet {mark} #sensors", "#tablet #sensors"), (f"a\n{mark}\nb", "a\nb"),
                           (f"{mark} {mark}/x", "/x")):
            client = unifi_client("c1", mac, name="tablet", note=note, last_ip="172.16.60.25")
            with self.subTest(note=note):
                p = s.plan_names_to_unifi(gone, [client], [], self.CLEAR)
                self.assertEqual([a.payload for a in p.actions if a.ref], [{"name": "", "note": want}])
                p = s.plan_names_to_unifi(renamed, [client], [], self.CLEAR)
                self.assertEqual([a.payload["note"] for a in p.actions], [f"{want} unifi-sync:{s.name_code('desk')}"])
                self.assertEqual(s.split_tags(want), s.split_tags(note.replace("#", " #")))

    def test_names_are_cleared_once_their_entry_is_gone(self):
        m = [f"02:00:00:00:00:2{i}" for i in range(9)] + ["02:00:00:00:00:30", "02:00:00:00:00:31"]
        tablet = "unifi-sync:5bed85bd"
        its = {"name": "tablet", "note": f"#tablet {tablet}", "last_ip": "172.16.60.25"}
        clients = [unifi_client("c0", m[0], **its), unifi_client("c1", m[1].upper(), **dict(its, note=tablet)),
                   unifi_client("c2", m[2], **dict(its, name="By hand")), unifi_client("c3", m[3], **dict(its, name="")),
                   unifi_client("c4", m[4], **dict(its, note="#tablet")),             # never marked
                   *(unifi_client(f"c{i}", m[i], **its) for i in range(5, 11))]
        hosts = [opn_host("h5", "tablet", "172.16.60.5", m[5], "#nounifi"),
                 opn_host("h6", "x", "172.16.60.6", m[6], s.HOST_MARK + m[6]),
                 # The old direction's with reserve_ip = false: its MAC address is only in the mark. One whose
                 # MAC address was edited since is another device's.
                 opn_host("h9", "x", "172.16.60.9", "", f"{s.HOST_MARK} {m[9].upper()}"),
                 opn_host("h10", "x", "172.16.60.10", "02:00:00:00:00:98", s.HOST_MARK + m[10]),
                 opn_host("h7", "a", "172.16.75.7", m[7]), opn_host("h7b", "b", "172.16.70.7", m[7]),
                 opn_host("h8", "tablet", "172.16.60.8", f"02:00:00:00:00:99,{m[8].upper()}")]
        p = s.plan_names_to_unifi(hosts, clients, [], dict(self.CLEAR, create_missing=False))
        self.assertEqual([(a.op, a.ref, a.payload, a.summary) for a in p.actions], [
            ("delete", uuid_for("c0"), {"name": "", "note": "#tablet"},
             f"UniFi: clear the name 'tablet' of {m[0]} (its Hosts entry is gone)"),
            ("delete", uuid_for("c1"), {"name": "", "note": ""},
             f"UniFi: clear the name 'tablet' of {m[1]} (its Hosts entry is gone)"),
            ("update", uuid_for("c2"), {"note": "#tablet"},
             f"UniFi: take the mark off the note of {m[2]} (its name was changed since)"),
            ("update", uuid_for("c3"), {"note": "#tablet"},
             f"UniFi: take the mark off the note of {m[3]} (its name was changed since)"),
            ("delete", uuid_for("c10"), {"name": "", "note": "#tablet"},
             f"UniFi: clear the name 'tablet' of {m[10]} (its Hosts entry is gone)")])
        self.assertEqual([m[i] for i in (5, 6, 7, 8, 9) if any(m[i] in n for n in s.unreserved_notes(hosts, clients))], [])
        off = s.plan_names_to_unifi(hosts, clients, [], {"create_missing": False})
        self.assertEqual(off.actions, [])

    def test_added_client_that_never_connected_is_removed_whole(self):
        mac, note = "02:00:00:00:00:25", "unifi-sync:5bed85bd"
        added = {"_id": uuid_for("c1"), "external_id": uuid_for("x"), "mac": mac, "name": "tablet", "note": note,
                 "noted": True, "usergroup_id": "g-def", "site_id": uuid_for("site"), "oui": "Maker", "blocked": False,
                 "is_wired": True, "is_guest": True, "use_fixedip": False, "last_ip": "", "network_members_group_ids": []}
        hosts = [opn_host("h9", "other", "172.16.60.9", "02:00:00:00:00:99")]

        def plan(**more):
            p = s.plan_names_to_unifi(hosts, [{**added, **more}], self.groups, self.CLEAR)
            return [(a.op, a.ref, a.payload, a.summary) for a in p.actions if a.op == "delete"]
        gone = [("delete", None, {"mac": mac},
                 f"UniFi: remove client {mac} 'tablet' (its Hosts entry is gone, it never connected)")]
        self.assertEqual(plan(), gone)
        self.assertEqual(plan(usergroup_id=""), gone)
        unread = s.plan_names_to_unifi(hosts, [dict(added, usergroup_id="")], s.ApiError("no"), self.CLEAR)     # its profile needs no list
        self.assertEqual([(a.op, a.ref, a.payload, a.summary) for a in unread.actions if a.op == "delete"], gone)
        no_default = s.plan_names_to_unifi(hosts, [added], [], self.CLEAR)         # read, and its profile isn't the Default one
        self.assertEqual([a.payload for a in no_default.actions if a.op == "delete"], [{"name": "", "note": ""}])
        first = s.plan_names_to_unifi(hosts, [added], [{"_id": "g-def", "name": "A"}, {"_id": "g", "name": "B"}], self.CLEAR)
        self.assertEqual([a.payload for a in first.actions if a.op == "delete"], [{"mac": mac}])       # none is Default: as 0.4.1 added it
        off = s.plan_names_to_unifi(hosts, [added], self.groups, dict(self.CLEAR, create_missing=False))
        self.assertEqual([(a.op, a.ref, a.payload, a.summary) for a in off.actions], gone)
        # It has connected, or holds something set by hand (or something this script doesn't know): only its name.
        for more in ({"last_seen": 1766400000}, {"first_seen": 1766400000}, {"last_ip": "172.16.60.25"},
                     {"hostname": "tab"}, {"connected_now": True}, {"last_connection_network_name": "Depot"},
                     {"use_fixedip": True}, {"fixed_ip": "172.16.60.25"}, {"blocked": True}, {"usergroup_id": "g-other"},
                     {"local_dns_record": "tab.home.arpa"}, {"network_members_group_ids": ["g"]}, {"anything_new": "x"}):
            with self.subTest(more=more):
                self.assertEqual([(op, payload) for op, _, payload, _ in plan(**more)], [("delete", {"name": "", "note": ""})])
        self.assertEqual([p for _, _, p, _ in plan(note=f"#clock {note}")], [{"name": "", "note": "#clock"}])
        # Added a moment ago and connected since: UniFi's live list alone says so.
        clients, _ = s.seen_now([added], [{"mac": mac}])
        p = s.plan_names_to_unifi(hosts, clients, self.groups, self.CLEAR)
        self.assertEqual([a.payload for a in p.actions if a.op == "delete"], [{"name": "", "note": ""}])

    def test_a_device_without_a_record(self):
        # Never connected, connected without a record, or UniFi's own: true for each.
        host = [{"host": "tor", "hwaddr": "aa:aa:aa:aa:aa:01"}]
        self.assertEqual(s.plan_names_to_unifi(host, [], self.groups, {"create_missing": False}).notes,
                         ["tor (aa:aa:aa:aa:aa:01): UniFi has no record of it; named once it has one"])

    def test_mark_is_no_tag_for_the_aliases(self):
        clients = [unifi_client("c1", "02:00:00:00:00:25", note="#tablet unifi-sync:5bed85bd")]
        p = s.plan_aliases(clients, [], {})
        self.assertEqual(([a.payload["name"] for a in p.actions], p.notes), (["unifi_tablet"], []))


class PlanNamesToOpnsense(unittest.TestCase):
    """The old direction (names.direction = "unifi_to_opnsense")."""
    cfg: ClassVar[dict] = {"domain": "home.arpa", "reserve_ip": True}
    leases: ClassVar[list[dict]] = [{"hwaddr": "AA:AA:AA:AA:AA:01", "address": "198.51.100.50"},
              {"hwaddr": "aa:aa:aa:aa:aa:02", "address": "198.51.100.51"}]

    def test_create_update_delete(self):
        clients = [
            {"mac": "aa:aa:aa:aa:aa:01", "name": "Wall Clock"},
            {"mac": "aa:aa:aa:aa:aa:02", "name": "Scale"},
            {"mac": "aa:aa:aa:aa:aa:03", "name": "No lease yet"},
            {"mac": "aa:aa:aa:aa:aa:04"},                                 # unnamed: ignored
            {"mac": "aa:aa:aa:aa:aa:05", "name": "Private", "note": "#nodns"},
        ]
        hosts = [
            {"uuid": "h2", "host": "scale", "domain": "home.arpa", "ip": "198.51.100.9",
             "hwaddr": "aa:aa:aa:aa:aa:02", "descr": "unifi-sync:aa:aa:aa:aa:aa:02"},
            {"uuid": "h9", "host": "gone", "domain": "home.arpa", "ip": "198.51.100.99",
             "hwaddr": "aa:aa:aa:aa:aa:09", "descr": "unifi-sync:aa:aa:aa:aa:aa:09"},
        ]
        # A lease without an address doesn't count, though this one never ends.
        leases = [*self.leases, {"hwaddr": "aa:aa:aa:aa:aa:02", "address": "", "expire": 0}]
        p = s.plan_names_to_opnsense(clients, leases, hosts, self.cfg)
        by_op = {a.op: a for a in p.actions}
        self.assertEqual(by_op["create"].payload["host"], "wall-clock")
        self.assertEqual(by_op["create"].payload["ip"], "198.51.100.50")
        self.assertEqual(by_op["create"].payload["hwaddr"], "aa:aa:aa:aa:aa:01")
        self.assertEqual(by_op["update"].ref, "h2")
        self.assertEqual(by_op["update"].payload["ip"], "198.51.100.51")
        self.assertEqual(by_op["delete"].ref, "h9")
        self.assertEqual(len(p.actions), 3)
        self.assertTrue(any("No lease yet" in n for n in p.notes))

    def test_a_name_dnsmasq_takes_for_a_setting(self):
        # In dhcp-host=<MAC>,<address>,ignore the last word turns the device away; 45m is a lease time.
        for name, host in (("Ignore", "ignore-aa01"), ("infinite", "infinite-aa01"), ("45m", "45m-aa01"), ("201", "201-aa01"),
                           ("2 W", "2-w"), ("ignored", "ignored"), ("m", "m"), ("4k", "4k"), ("45mm", "45mm")):
            with self.subTest(name):
                clients = [{"mac": "aa:aa:aa:aa:aa:01", "name": name}]
                p = s.plan_names_to_opnsense(clients, self.leases, [], self.cfg)
                self.assertEqual([a.payload["host"] for a in p.actions], [host])
                hosts = [dict(p.actions[0].payload, uuid="h1")]
                self.assertEqual(s.plan_names_to_opnsense(clients, self.leases, hosts, self.cfg).actions, [])
        p = s.plan_names_to_opnsense([{"mac": "aa:aa:aa:aa:aa:01", "name": "201"}], self.leases, [], {"reserve_ip": False})
        self.assertEqual([a.payload["host"] for a in p.actions], ["201"])          # DNS only: no such line

    def test_prune_off_keeps_stale_entries(self):
        hosts = [{"uuid": "h9", "host": "gone", "domain": "home.arpa", "ip": "198.51.100.99",
                  "hwaddr": "aa:aa:aa:aa:aa:09", "descr": "unifi-sync:aa:aa:aa:aa:aa:09"}]
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "name": "Clock"}]
        p = s.plan_names_to_opnsense(clients, self.leases, hosts, dict(self.cfg, prune=False))
        self.assertEqual([a.op for a in p.actions], ["create"])
        p = s.plan_names_to_opnsense(clients, self.leases, hosts, self.cfg)
        self.assertEqual(sorted(a.op for a in p.actions), ["create", "delete"])

    def test_manual_entries_win_and_names_dedupe(self):
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "name": "printer"},
                   {"mac": "aa:aa:aa:aa:aa:02", "name": "Printer"}]
        hosts = [{"uuid": "m1", "host": "printer", "hwaddr": "aa:aa:aa:aa:aa:01", "descr": "my printer"}]
        p = s.plan_names_to_opnsense(clients, self.leases, hosts, self.cfg)
        self.assertEqual(len(p.actions), 1)
        self.assertEqual(p.actions[0].payload["host"], "printer-aa02")
        self.assertTrue(any("already has a Dnsmasq host entry" in n for n in p.notes))

    def test_require_tag_and_dns_only(self):
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "name": "a", "note": "#dns"},
                   {"mac": "aa:aa:aa:aa:aa:02", "name": "b"}]
        p = s.plan_names_to_opnsense(clients, self.leases, [], dict(self.cfg, require_tag="#dns", reserve_ip=False))
        self.assertEqual([a.payload["host"] for a in p.actions], ["a"])
        self.assertEqual(p.actions[0].payload["hwaddr"], "")

    def test_fixed_ip_that_is_not_one_ipv4_address_is_skipped(self):
        mac = "aa:aa:aa:aa:aa:01"
        mine = {"uuid": "u1", "host": "workshop", "domain": "home.arpa", "ip": "10.0.0.8", "hwaddr": mac,
                "descr": s.HOST_MARK + mac}
        for bad, shown in (("10.0.0.5,10.0.0.6", "10.0.0.5,10.0.0.6"), ("fd00::8", "fd00::8"),
                           ("10.0.0.08", "10.0.0.08"), ("\xa010.0.0.8", "\xa010.0.0.8"),
                           ("10.0.0.8\x1b[2J", "10.0.0.8?[2J"), (["10.0.0.8"], "['10.0.0.8']")):
            with self.subTest(bad=bad):
                clients = [{"mac": mac, "name": "Workshop", "use_fixedip": True, "fixed_ip": bad}]
                p = s.plan_names_to_opnsense(clients, self.leases, [mine], self.cfg)
                self.assertEqual(p.actions, [])                         # its entry stays as it is
                self.assertEqual(p.notes, [f"Workshop ({mac}): skipped, fixed IP {shown} is not an IPv4 address"])
        clients = [{"mac": mac, "name": "Workshop", "use_fixedip": True, "fixed_ip": " 10.0.0.8\t"}]
        self.assertEqual(s.plan_names_to_opnsense(clients, [], [mine], self.cfg).actions, [])   # blanks around it

    def test_address_reserved_for_another_device_is_skipped(self):
        # OPNsense refuses a second host with a MAC on one address; one without a MAC may share it.
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "name": "A"},
                   {"mac": "aa:aa:aa:aa:aa:02", "name": "B", "use_fixedip": True, "fixed_ip": "198.51.100.50"},
                   {"mac": "aa:aa:aa:aa:aa:03", "name": "C", "use_fixedip": True, "fixed_ip": "198.51.100.60"}]
        hosts = [{"uuid": "m", "host": "printer", "ip": "198.51.100.60", "hwaddr": "aa:aa:aa:aa:aa:0f", "descr": "x"},
                 {"uuid": "o", "host": "web", "ip": "198.51.100.50", "hwaddr": "", "descr": "override"},
                 {"uuid": "h2", "host": "b", "domain": "home.arpa", "ip": "198.51.100.9",
                  "hwaddr": "aa:aa:aa:aa:aa:02", "descr": "unifi-sync:aa:aa:aa:aa:aa:02"}]
        p = s.plan_names_to_opnsense(clients, self.leases, hosts, self.cfg)
        self.assertEqual([(a.op, a.payload.get("host")) for a in p.actions], [("create", "a")])   # h2 kept
        for ip in ("198.51.100.50", "198.51.100.60"):
            self.assertTrue(any(f"OPNsense already reserves {ip} for another device" in n for n in p.notes), p.notes)
        p = s.plan_names_to_opnsense(clients, self.leases, hosts, dict(self.cfg, reserve_ip=False))
        self.assertEqual(len(p.actions), 3)
        self.assertFalse(any("already reserves" in n for n in p.notes), p.notes)

    def test_own_entry_edited_to_another_mac_is_the_users(self):
        # Its MAC edited by hand: the entry is the user's now, never updated or removed, and its
        # client gets no second entry on that address; the marked device may get a new one.
        a, b = "00:11:22:33:44:01", "00:11:22:33:44:02"
        workshop = {"mac": a, "name": "Workshop", "use_fixedip": True, "fixed_ip": "10.0.0.6"}
        clock = {"mac": b, "name": "Clock", "use_fixedip": True, "fixed_ip": "10.0.0.7"}
        own = {"uuid": "h2", "host": "workshop", "domain": "home.arpa", "ip": "10.0.0.6", "hwaddr": a,
               "descr": s.HOST_MARK + b}
        edited = f"names: Hosts entry workshop holds {a}, not the device in its mark ({b}): left alone; fix the MAC or delete its description"
        for clients in ([workshop], [workshop, clock]):         # the marked device gone, or still named
            with self.subTest(named=len(clients)):
                p = s.plan_names_to_opnsense(clients, [], [own], self.cfg)
                self.assertFalse([x for x in p.actions if x.ref == "h2"], p.actions)
                self.assertEqual([(x.op, x.payload.get("hwaddr")) for x in p.actions],
                                 [("create", b)] * (len(clients) - 1))
                self.assertEqual(p.notes, [edited, f"Workshop ({a}): skipped, it already has a Dnsmasq host entry"])

    def test_entries_that_stay_keep_their_names(self):
        # An own entry left as it is (its device no longer named with prune off, or skipped this run)
        # keeps its name: another device named the same gets the fallback name, not a second entry.
        x, y = "00:11:22:33:44:02", "00:11:22:33:44:01"
        door = {"uuid": "u2", "host": "door", "domain": "home.arpa", "ip": "10.0.0.5", "hwaddr": x,
                "descr": s.HOST_MARK + x}
        hand = {"uuid": "h1", "host": "workshop", "domain": "home.arpa", "ip": "10.0.0.9", "hwaddr": "00:11:22:33:44:99",
                "descr": ""}
        fallback = f"door-{y.replace(':', '')[-4:]}"
        cases = (("not named, prune off", [], dict(self.cfg, prune=False)),
                 ("skipped", [{"mac": x, "name": "Door", "use_fixedip": True, "fixed_ip": "10.0.0.9"}], self.cfg))
        for what, more, cfg in cases:
            with self.subTest(what):
                clients = [{"mac": y, "name": "Door", "use_fixedip": True, "fixed_ip": "10.0.0.7"}] + more
                p = s.plan_names_to_opnsense(clients, [], [door, hand], cfg)
                self.assertEqual([(a.op, a.payload.get("host")) for a in p.actions], [("create", fallback)])

    def test_a_renamed_entrys_name_passes_on_the_next_run(self):
        # A's entry door is renamed gate while B is named Door: B takes door-xxxx, then door.
        a, b = "00:11:22:33:44:01", "00:11:22:33:44:02"
        clients = [{"mac": a, "name": "Gate", "use_fixedip": True, "fixed_ip": "10.0.0.5"},
                   {"mac": b, "name": "Door", "use_fixedip": True, "fixed_ip": "10.0.0.6"}]
        hosts = [{"uuid": "u1", "host": "door", "domain": "home.arpa", "ip": "10.0.0.5", "hwaddr": a,
                  "descr": s.HOST_MARK + a}]
        p = s.plan_names_to_opnsense(clients, [], hosts, self.cfg)
        self.assertEqual([(x.op, x.payload["host"]) for x in p.actions], [("update", "gate"), ("create", "door-4402")])
        hosts = [dict(hosts[0], host="gate"), {"uuid": "u2", "host": "door-4402", "domain": "home.arpa",
                                               "ip": "10.0.0.6", "hwaddr": b, "descr": s.HOST_MARK + b}]
        p = s.plan_names_to_opnsense(clients, [], hosts, self.cfg)
        self.assertEqual([(x.op, x.ref, x.payload["host"]) for x in p.actions], [("update", "u2", "door")])
        p = s.plan_names_to_opnsense(clients, [], [hosts[0], dict(hosts[1], host="door")], self.cfg)
        self.assertEqual(p.actions, [])

    def test_words_after_the_mark_keep_the_entry_the_devices(self):
        a = "00:11:22:33:44:01"
        own = {"uuid": "u1", "host": "clock", "domain": "home.arpa", "ip": "10.0.0.5", "hwaddr": a,
               "descr": f"{s.HOST_MARK}{a} kitchen"}
        clients = [{"mac": a, "name": "Clock"}]
        leases = [{"hwaddr": a, "address": "10.0.0.5", "expire": "0"}]
        for reserve in (True, False):
            with self.subTest(reserve_ip=reserve):
                p = s.plan_names_to_opnsense(clients, leases, [own], dict(self.cfg, reserve_ip=reserve))
                self.assertEqual([x.op for x in p.actions if x.op != "update"], [])     # no create, no remove
                self.assertTrue(all(x.ref == "u1" for x in p.actions), p.actions)

    def test_text_glued_to_the_mac_in_the_mark_keeps_the_entry_the_devices(self):
        a = "00:11:22:33:44:01"
        clients = [{"mac": a, "name": "Kitchen"}]
        leases = [{"hwaddr": a, "address": "10.0.0.5", "expire": "0"}]
        for reserve in (True, False):
            for prune in (True, False):
                own = {"uuid": "u1", "host": "kitchen", "domain": "home.arpa", "ip": "10.0.0.5",
                       "hwaddr": a if reserve else "", "descr": f"{s.HOST_MARK}{a}(fridge)"}
                with self.subTest(reserve_ip=reserve, prune=prune):
                    cfg = dict(self.cfg, reserve_ip=reserve, prune=prune)
                    p = s.plan_names_to_opnsense(clients, leases, [own], cfg)
                    self.assertEqual([(x.op, x.ref) for x in p.actions], [("update", "u1")])
                    self.assertEqual(p.actions[0].payload["descr"], s.HOST_MARK + a)
                    self.assertEqual(p.notes, [])

    def test_a_mark_with_no_mac_is_the_users_entry(self):
        # Nothing readable after the mark: whose it is can't be told, so it is the user's.
        a, b = "00:11:22:33:44:01", "00:11:22:33:44:02"
        clients = [{"mac": a, "name": "Kitchen"}, {"mac": b, "name": "Hall"}]
        leases = [{"hwaddr": a, "address": "10.0.0.5", "expire": "0"},
                  {"hwaddr": b, "address": "10.0.0.6", "expire": "0"}]
        for descr in (s.HOST_MARK, s.HOST_MARK + "fridge", s.HOST_MARK + " (fridge)"):
            for reserve in (True, False):
                hosts = [{"uuid": "u1", "host": "kitchen", "domain": "home.arpa", "ip": "10.0.0.5",
                          "hwaddr": a if reserve else "", "descr": descr},
                         {"uuid": "u2", "host": "hall", "domain": "home.arpa", "ip": "10.0.0.6",
                          "hwaddr": b if reserve else "", "descr": descr}]
                with self.subTest(descr=descr, reserve_ip=reserve):
                    p = s.plan_names_to_opnsense(clients, leases, hosts, dict(self.cfg, reserve_ip=reserve, prune=True))
                    self.assertFalse([x for x in p.actions if x.ref], p.actions)        # not updated, not removed
                    notes = [f"names: Hosts entry {h} has no MAC the sync can read after its mark: left alone; "
                             "fix the mark or delete its description" for h in ("kitchen", "hall")]
                    if reserve:
                        self.assertEqual(p.actions, [])
                        notes += [f"{n} ({m}): skipped, it already has a Dnsmasq host entry"
                                  for n, m in (("Kitchen", a), ("Hall", b))]
                    else:                               # their names stay the user's
                        self.assertEqual([x.payload["host"] for x in p.actions], ["kitchen-4401", "hall-4402"])
                    self.assertEqual(p.notes, notes)

    def test_a_mark_after_blanks_is_read_as_in_the_other_direction(self):
        a = "00:11:22:33:44:01"
        own = {"uuid": "u1", "host": "clock", "domain": "home.arpa", "ip": "10.0.0.5", "hwaddr": a,
               "descr": f" {s.HOST_MARK}{a}"}
        p = s.plan_names_to_opnsense([{"mac": a, "name": "Clock", "use_fixedip": True, "fixed_ip": "10.0.0.5"}],
                                     [], [own], self.cfg)
        self.assertEqual([(x.op, x.ref, x.payload["descr"]) for x in p.actions], [("update", "u1", s.HOST_MARK + a)])
        self.assertEqual(p.notes, [])
        p = s.plan_names_to_unifi([own], [{"_id": "c1", "mac": a, "name": "x"}], [], {})
        self.assertEqual(p.actions, [])                 # made by this direction: skipped

    def test_one_mark_on_several_entries_leaves_them_alone(self):
        a, b, c = "00:11:22:33:44:01", "00:11:22:33:44:02", "00:11:22:33:44:03"
        hosts = [{"uuid": "u1", "host": "clock", "domain": "home.arpa", "ip": "10.0.0.5", "hwaddr": a,
                  "descr": s.HOST_MARK + a},
                 {"uuid": "u2", "host": "door", "domain": "home.arpa", "ip": "10.0.0.6", "hwaddr": a,
                  "descr": s.HOST_MARK + a}]                   # a copy, MAC and mark as they were
        clients = [{"mac": a, "name": "Clock"}, {"mac": b, "name": "Door"},
                   {"mac": c, "name": "Hall", "use_fixedip": True, "fixed_ip": "10.0.0.5"}]
        leases = [{"hwaddr": a, "address": "10.0.0.5"}, {"hwaddr": b, "address": "10.0.0.6"}]
        note = f"names: Hosts entries clock, door both carry the mark for {a}: left alone; delete the copy or its description"
        for named in (clients, clients[1:]):                    # a named, or no longer named (no prune)
            for reserve in (True, False):
                with self.subTest(named=len(named), reserve_ip=reserve):
                    p = s.plan_names_to_opnsense(named, leases, hosts, dict(self.cfg, reserve_ip=reserve))
                    self.assertFalse(any(x.ref in ("u1", "u2") for x in p.actions), p.actions)
                    self.assertFalse(any(x.payload.get("hwaddr") in (a, b) for x in p.actions), p.actions)
                    self.assertEqual(p.notes.count(note), 1, p.notes)
                    if reserve:                                 # they still reserve their addresses
                        self.assertEqual(p.actions, [])
                        self.assertIn(f"Hall ({c}): skipped, OPNsense already reserves 10.0.0.5 for another device",
                                      p.notes)
        # The copies keep their names: another device gets its own (with no reservation to stop it).
        p = s.plan_names_to_opnsense(clients, leases, hosts, dict(self.cfg, reserve_ip=False))
        self.assertEqual([x.payload["host"] for x in p.actions if x.op == "create" and b in x.summary],
                         [f"door-{b.replace(':', '')[-4:]}"])
        # The copy edited to the other device's MAC is the user's entry; the first is the device's again.
        hosts[1]["hwaddr"] = b
        p = s.plan_names_to_opnsense(clients, leases, hosts, self.cfg)
        self.assertNotIn(note, p.notes)
        self.assertIn(f"names: Hosts entry door holds {b}, not the device in its mark ({a}): left alone; "
                      "fix the MAC or delete its description", p.notes)
        self.assertFalse(any(x.ref == "u2" for x in p.actions), p.actions)

    def test_odd_rows(self):
        # A client without a MAC is passed over; a name with nothing a host name can hold, and an
        # IPv6 lease only, are notes.
        clients = [{"name": "No MAC"},
                   {"mac": "aa:aa:aa:aa:aa:01", "name": "\u2728"},
                   {"mac": "aa:aa:aa:aa:aa:03", "name": "Six"}]
        leases = [{"hwaddr": "aa:aa:aa:aa:aa:01", "address": "198.51.100.50"},
                  {"hwaddr": "aa:aa:aa:aa:aa:03", "address": "fd00::3"}]
        p = s.plan_names_to_opnsense(clients, leases, [], self.cfg)
        self.assertEqual(p.actions, [])
        self.assertEqual(p.notes, [
            "\u2728 (aa:aa:aa:aa:aa:01): skipped, name has no usable characters for a hostname",
            "Six (aa:aa:aa:aa:aa:03): no DHCP lease in OPNsense yet, will add it once it has one"])

    def test_keeps_last_ip_when_lease_expired(self):
        clients = [{"mac": "aa:aa:aa:aa:aa:07", "name": "Sleepy"}]
        hosts = [{"uuid": "h7", "host": "sleepy", "domain": "home.arpa", "ip": "198.51.100.7",
                  "hwaddr": "aa:aa:aa:aa:aa:07", "descr": "unifi-sync:aa:aa:aa:aa:aa:07"}]
        p = s.plan_names_to_opnsense(clients, self.leases, hosts, self.cfg)
        self.assertEqual(p.actions, [])

    def test_suffixed_name_in_use_is_skipped(self):
        # Three "TV"s whose MACs end alike: the third's entry keeps tv-1234, so the second waits.
        macs = ["aa:aa:aa:aa:12:34", "bb:bb:bb:bb:12:34", "cc:cc:cc:cc:12:34"]
        clients = [{"mac": m, "name": "TV"} for m in macs]
        leases = [{"hwaddr": m, "address": f"198.51.100.{i}"} for i, m in enumerate(macs, 1)]
        hosts = [{"uuid": "h3", "host": "tv-1234", "domain": "home.arpa", "ip": "198.51.100.3",
                  "hwaddr": macs[2], "descr": f"unifi-sync:{macs[2]}"}]
        p = s.plan_names_to_opnsense(clients, leases, hosts, self.cfg)
        self.assertEqual([(a.op, a.payload.get("host")) for a in p.actions], [("create", "tv")])
        self.assertIn(f"TV ({macs[1]}): skipped, hostname tv-1234 is already used", p.notes)   # h3 kept

    def test_a_long_name_twice(self):
        # Cut, so that the MAC address's end still fits into the 63 characters of a host name.
        macs = ["aa:aa:aa:aa:12:34", "bb:bb:bb:bb:56:78"]
        clients = [{"mac": m, "name": "x" * 70} for m in macs]
        leases = [{"hwaddr": m, "address": f"198.51.100.{i}"} for i, m in enumerate(macs, 1)]
        p = s.plan_names_to_opnsense(clients, leases, [], self.cfg)
        self.assertEqual([a.payload["host"] for a in p.actions], ["x" * 63, "x" * 58 + "-5678"])

    def test_several_leases_for_one_mac(self):
        # The newest lease wins (0: never ends); without lease times, the first address. Row order doesn't matter.
        mac = "aa:aa:aa:aa:aa:01"
        clients = [{"mac": mac, "name": "Clock"}]
        cases = [([("10.0.0.10", 1000), ("172.16.75.10", 2000)], "172.16.75.10", "10.0.0.10"),
                 ([("10.0.0.10", "2000"), ("172.16.75.10", 0)], "172.16.75.10", "10.0.0.10"),
                 ([("10.0.0.10", None), ("10.0.0.9", None)], "10.0.0.9", "10.0.0.10")]
        for rows, ip, other in cases:
            for order in (rows, rows[::-1]):
                with self.subTest(order=order):
                    leases = [{"hwaddr": mac, "address": a, "expire": e} for a, e in order]
                    p = s.plan_names_to_opnsense(clients, leases, [], self.cfg)
                    self.assertEqual([a.payload["ip"] for a in p.actions], [ip])
                    self.assertEqual(p.notes, [f"Clock ({mac}): several DHCP leases; using {ip}, not {other}"])
        leases = [{"hwaddr": mac, "address": "10.0.0.5"}, {"hwaddr": mac.upper(), "address": "10.0.0.5"}]
        self.assertEqual(s.plan_names_to_opnsense(clients, leases, [], self.cfg).notes, [])     # one address

    def test_own_entries_that_swap_addresses_stop_the_run(self):
        # Each waits for the other's address for ever: an error, not a quiet ok every run.
        a, b = "aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"
        hosts = [{"uuid": f"u{i}", "host": n, "domain": "home.arpa", "ip": ip, "hwaddr": m,
                  "descr": s.HOST_MARK + m} for i, (m, n, ip) in enumerate(((a, "a", "10.0.0.1"), (b, "b", "10.0.0.2")))]
        clients = [{"mac": a, "name": "a", "use_fixedip": True, "fixed_ip": "10.0.0.2"},
                   {"mac": b, "name": "b", "use_fixedip": True, "fixed_ip": "10.0.0.1"}]
        with self.assertRaises(s.ApiError) as cm:
            s.plan_names_to_opnsense(clients, [], hosts, self.cfg)
        self.assertEqual(str(cm.exception), f"OPNsense: a ({a}) and b ({b}) want each other's address: delete "
                                            "one of their Dnsmasq host entries by hand; later runs add it back")
        # One that only waits for another's entry (no cycle) still just waits, with its note: b's
        # entry is removed in this run (b is no longer named in UniFi).
        p = s.plan_names_to_opnsense(clients[:1], [], hosts, self.cfg)
        self.assertEqual(p.notes, [f"a ({a}): skipped this run: 10.0.0.2 is still held by b's entry, removed in this run"])

    def test_address_held_by_an_entry_removed_this_run_says_so(self):
        # Deletes go after creates: b waits one run for a's address, and the note says why.
        a, b = "aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"
        mine = {"uuid": "u1", "host": "a", "domain": "home.arpa", "ip": "10.0.0.1", "hwaddr": a,
                "descr": s.HOST_MARK + a}
        clients = [{"mac": b, "name": "b", "use_fixedip": True, "fixed_ip": "10.0.0.1"}]
        p = s.plan_names_to_opnsense(clients, [], [mine], self.cfg)
        self.assertEqual([a.op for a in p.actions], ["delete"])
        self.assertEqual(p.notes, [f"b ({b}): skipped this run: 10.0.0.1 is still held by a's entry, removed in this run"])
        nameless = dict(mine, host="")                                  # a name cleared by hand
        p = s.plan_names_to_opnsense(clients, [], [nameless], self.cfg)
        self.assertEqual(p.notes, [f"b ({b}): skipped this run: 10.0.0.1 is still held by an entry removed in this run"])
        self.assertEqual([x.summary for x in p.actions], [f"OPNsense: remove an entry ({a}), no longer named/tagged in UniFi"])
        # Other holders keep the note: a's entry kept (no prune), a hand-made entry, or both.
        hand = {"uuid": "u2", "host": "h", "ip": "10.0.0.1", "hwaddr": "aa:aa:aa:aa:aa:03", "descr": "by hand"}
        old = f"b ({b}): skipped, OPNsense already reserves 10.0.0.1 for another device"
        for hosts, cfg in (([mine], dict(self.cfg, prune=False)), ([hand], self.cfg), ([mine, hand], self.cfg)):
            with self.subTest(hosts=[h["uuid"] for h in hosts], prune=cfg.get("prune", True)):
                self.assertEqual(s.plan_names_to_opnsense(clients, [], hosts, cfg).notes, [old])

    def test_address_held_by_an_entry_that_moves_this_run_says_so(self):
        # b's entry moves from .6 to .7 in this run: a waits one run for .6, and the note says why.
        a, b = "aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"
        theirs = {"uuid": "u2", "host": "b", "domain": "home.arpa", "ip": "10.0.0.6", "hwaddr": b,
                  "descr": s.HOST_MARK + b}
        clients = [{"mac": a, "name": "a", "use_fixedip": True, "fixed_ip": "10.0.0.6"},
                   {"mac": b, "name": "b", "use_fixedip": True, "fixed_ip": "10.0.0.7"}]
        p = s.plan_names_to_opnsense(clients, [], [theirs], self.cfg)
        self.assertEqual([(x.op, x.payload["ip"]) for x in p.actions], [("update", "10.0.0.7")])
        self.assertEqual(p.notes, [f"a ({a}): skipped this run: 10.0.0.6 is held by b's entry, which moves in this run"])
        p = s.plan_names_to_opnsense(clients, [], [dict(theirs, host="")], self.cfg)
        self.assertEqual(p.notes, [f"a ({a}): skipped this run: 10.0.0.6 is held by an entry that moves in this run"])
        hand = {"uuid": "u3", "host": "h", "ip": "10.0.0.6", "hwaddr": "aa:aa:aa:aa:aa:03", "descr": "by hand"}
        p = s.plan_names_to_opnsense(clients, [], [theirs, hand], self.cfg)      # a hand-made holder stays
        self.assertEqual(p.notes, [f"a ({a}): skipped, OPNsense already reserves 10.0.0.6 for another device"])

    def test_bool_vlan_id_is_no_vlan(self):
        for flag in (True, False):                          # bool is an int: no VLAN, as on the classic API
            self.assertIsNone(s.normalize_official_network({"vlanId": flag})["vlan"])

    def test_huge_digit_runs_are_no_number(self):
        # int() refuses more than 4300 digits from text: read as unknown, not "unexpected ValueError".
        huge = "1" * 5000
        self.assertIsNone(s.normalize_official_network({"vlanId": huge})["vlan"])
        self.assertEqual(s.normalize_official_network({"vlanId": " 60 "})["vlan"], 60)
        self.assertIsNone(s.normalize_official_network({"vlanId": "\x1c60"})["vlan"])   # as OPNsense refuses it
        mac = "aa:aa:aa:aa:aa:01"
        leases = [{"hwaddr": mac, "address": "10.0.0.5", "expire": huge}]
        p = s.plan_names_to_opnsense([{"mac": mac, "name": "Clock"}], leases, [], self.cfg)
        self.assertEqual([x.payload["ip"] for x in p.actions], ["10.0.0.5"])
        for text, want in ((huge, ()), (f"10.{huge}", ()), ("10.1.84-beta", (10, 1, 84))):
            official = s.UniFiOfficial("http://127.0.0.1:9", "key")
            with self.subTest(version=text[:12]), \
                    mock.patch.object(official, "_call", return_value={"applicationVersion": text}):
                self.assertEqual(official.version(), want)

    def test_lease_expiry_with_other_digits_is_no_number(self):
        # "²".isdigit() is True and int() refuses it: read as no end, not a crash.
        mac = "aa:aa:aa:aa:aa:01"
        leases = [{"hwaddr": mac, "address": "10.0.0.5", "expire": "\u00b2"}]
        p = s.plan_names_to_opnsense([{"mac": mac, "name": "Clock"}], leases, [], self.cfg)
        self.assertEqual([x.payload["ip"] for x in p.actions], ["10.0.0.5"])

    def test_several_leases_keep_the_address_in_use(self):
        # Two leases that renew in turn: the entry keeps its address while that lease exists (no
        # rewrite and reload each time the other becomes the newest); the newest once it's gone.
        mac = "aa:aa:aa:aa:aa:01"
        clients = [{"mac": mac, "name": "Clock"}]
        hosts = [{"uuid": "m1", "host": "clock", "domain": "home.arpa", "ip": "10.0.0.10", "hwaddr": mac,
                  "descr": s.HOST_MARK + mac}]
        leases = [{"hwaddr": mac, "address": "10.0.0.10", "expire": 1000},
                  {"hwaddr": mac, "address": "172.16.75.10", "expire": 2000}]
        p = s.plan_names_to_opnsense(clients, leases, hosts, self.cfg)
        self.assertEqual((p.actions, p.notes), ([], []))                # nothing changes: no note either
        moved = [dict(hosts[0], ip="10.0.0.9")]                         # its address no longer leased
        p = s.plan_names_to_opnsense(clients, leases, moved, self.cfg)
        self.assertEqual([a.payload["ip"] for a in p.actions], ["172.16.75.10"])
        self.assertEqual(p.notes, [f"Clock ({mac}): several DHCP leases; using 172.16.75.10, not 10.0.0.10"])


class PlanAliases(unittest.TestCase):
    def test_aliases(self):
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "note": "#clock #sensors"},
                   {"mac": "aa:aa:aa:aa:aa:02", "note": "#clock"},
                   {"mac": "aa:aa:aa:aa:aa:03", "note": "#tools"}]
        aliases = [
            {"uuid": "a1", "name": "unifi_clock", "content": "aa:aa:aa:aa:aa:01", "description": s.ALIAS_MARK},
            {"uuid": "a2", "name": "unifi_old", "content": "aa:aa:aa:aa:aa:09", "description": s.ALIAS_MARK},
            {"uuid": "a3", "name": "unifi_tools", "content": "", "description": "mine"},
            {"uuid": "a4", "name": "ports", "content": "8443", "description": "mine"},
        ]
        p = s.plan_aliases(clients, aliases, {"prefix": "unifi_"})
        got = {(a.op, a.payload["name"], a.payload["content"]) for a in p.actions}
        self.assertEqual(got, {
            ("update", "unifi_clock", "aa:aa:aa:aa:aa:01\naa:aa:aa:aa:aa:02"),
            ("create", "unifi_sensors", "aa:aa:aa:aa:aa:01"),
            ("update", "unifi_old", ""),
        })
        self.assertTrue(any("unifi_tools" in n for n in p.notes))
        # Only a new alias is created enabled; an update keeps the user's choice.
        self.assertEqual({a.payload["name"] for a in p.actions if "enabled" in a.payload}, {"unifi_sensors"})

    def test_nodns_and_ignore_tag_make_no_alias(self):
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "note": "#clock #nodns"},
                   {"mac": "aa:aa:aa:aa:aa:02", "note": "#Private"}]
        p = s.plan_aliases(clients, [], {"prefix": "unifi_", "ignore_tag": "#private"})
        self.assertEqual([a.payload["name"] for a in p.actions], ["unifi_clock"])
        p = s.plan_aliases(clients, [], {"prefix": "unifi_"})
        self.assertEqual(sorted(a.payload["name"] for a in p.actions), ["unifi_clock", "unifi_private"])

    def test_ignore_tag_with_punctuation_gets_no_note(self):
        # A switch, as #nodns: "(#noalias)" makes no alias and no "skipped" note.
        for note in ("#sensors #noalias)", "(#NoAlias)", "#sensors, #noalias."):
            with self.subTest(note=note):
                p = s.plan_aliases([{"mac": "aa:aa:aa:aa:aa:01", "note": note}], [], {"ignore_tag": "#noalias"})
                self.assertEqual(p.notes, [])
        p = s.plan_aliases([{"mac": "aa:aa:aa:aa:aa:01", "note": "#noalias-x"}], [], {"ignore_tag": "noalias"})
        self.assertEqual(p.notes, ["#noalias-x: a tag takes letters, digits and _; skipped"])

    def test_alias_names_opnsense_accepts(self):
        long_a, long_b = "x" * 26 + "_one", "x" * 26 + "_two"    # the same first 31 characters
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "note": f"#{long_a} #{long_b}"}]
        p = s.plan_aliases(clients, [], {"prefix": "unifi_"})
        self.assertEqual([a.payload["name"] for a in p.actions], [("unifi_" + long_a)[:31]])
        self.assertTrue(any(long_b in n for n in p.notes), p.notes)
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "note": "#2g #_ #clock"}]
        p = s.plan_aliases(clients, [], {"prefix": ""})
        self.assertEqual([a.payload["name"] for a in p.actions], ["clock"])
        self.assertTrue(any("'2g'" in n for n in p.notes), p.notes)
        self.assertTrue(any("'_'" in n for n in p.notes), p.notes)

    def test_alias_names_opnsense_reserves(self):
        # AliasNameField also refuses pf keywords and service or protocol names.
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "note": "#any #user #ssh #tcp #clock"}]
        p = s.plan_aliases(clients, [], {"prefix": ""})
        self.assertEqual([a.payload["name"] for a in p.actions], ["clock"])
        for word in ("any", "user", "ssh", "tcp"):
            self.assertTrue(any(f"'{word}'" in n for n in p.notes), (word, p.notes))

    def test_a_reserved_name_that_opnsense_has_stays_filled(self):
        # The list of service names is this machine's: OPNsense took the name, and rules may use it.
        alias = {"uuid": "a1", "name": "ssh", "content": "aa:aa:aa:aa:aa:01", "description": s.ALIAS_MARK}
        clients = [{"mac": f"aa:aa:aa:aa:aa:0{i}", "note": "#ssh"} for i in (1, 2)]
        p = s.plan_aliases(clients[:1], [alias], {"prefix": ""})
        self.assertEqual((p.actions, p.notes), ([], []))
        p = s.plan_aliases(clients, [alias], {"prefix": ""})
        self.assertEqual([(a.ref, a.payload["content"]) for a in p.actions], [("a1", "aa:aa:aa:aa:aa:01\naa:aa:aa:aa:aa:02")])

    def test_why_an_alias_is_emptied_is_true_for_a_renamed_one_too(self):
        alias = {"uuid": "a1", "name": "unifi_presse", "content": "aa:aa:aa:aa:aa:01", "description": s.ALIAS_MARK}
        p = s.plan_aliases([{"mac": "aa:aa:aa:aa:aa:01", "note": "#drucker"}], [alias], {})
        self.assertEqual([a.summary for a in p.actions], [
            "OPNsense: create MAC alias unifi_drucker (1 devices)",
            "OPNsense: empty MAC alias unifi_presse (no tag or group fills it)"])

    def test_crop_is_reserved(self):
        # Reserved on OPNsense 25.7 and 26.1 (AliasNameField.php), not in 26.7's list.
        self.assertTrue(s.alias_name_reserved("crop"))


class ApplyWithoutId(unittest.TestCase):
    def test_update_or_delete_without_id_is_refused(self):
        # A server answer without an id must not become a request to .../None.
        cases = [("aliases", "update", "opnsense_to_unifi"),
                 ("names", "update", "opnsense_to_unifi"),       # UniFi client name
                 ("names", "update", "unifi_to_opnsense"),       # Dnsmasq host
                 ("names", "delete", "unifi_to_opnsense")]
        calls: list = []

        class Recorder:
            def __getattr__(self, name):
                return lambda *args: calls.append((name, *args))

        for job, op, direction in cases:
            with self.subTest(job=job, op=op, direction=direction):
                calls.clear()
                plan = s.Plan([s.Action(job, op, f"{job} {op}", {"name": "x"})])
                with redirect_stdout(io.StringIO()), self.assertRaises(s.ApiError) as ctx:
                    s.apply(plan, Recorder(), Recorder(), None, direction)
                self.assertIn("no id", str(ctx.exception))
                self.assertEqual(calls, [])

    def test_network_update_without_id_is_refused(self):
        # The normalizers give a network the server sent without an id the id "": no PUT to .../networks/.
        calls: list = []

        class Recorder:
            def __getattr__(self, name):
                return lambda *args: calls.append((name, *args))

        net = s.normalize_official_network({"name": "Old", "management": "UNMANAGED", "vlanId": 60})
        plan = s.plan_vlans([{"if": "igb1", "tag": "60", "descr": "New"}], [net], {"parents": ["igb1"]})
        self.assertEqual([a.op for a in plan.actions], ["update"])
        with redirect_stdout(io.StringIO()), self.assertRaises(s.ApiError) as ctx:
            s.apply(plan, Recorder(), Recorder(), Recorder(), "opnsense_to_unifi")
        self.assertIn("the server gave this object no id; not changed", str(ctx.exception))
        self.assertEqual(calls, [])


class ApplyReloads(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, s, "_stop_at", None)

    def opn(self, fail):
        calls: list = []

        class Opn:
            def __getattr__(self, name):
                def call(*args):
                    calls.append(name)
                    if name in fail:
                        raise s.ApiError(fail[name])
                return call
        return Opn(), calls

    def test_write_with_lost_answer_still_reloads(self):
        # OPNsense may have saved it; the next run would see nothing to do and never reload.
        opn, calls = self.opn({"add_alias": "no answer: timed out"})
        plan = s.Plan([s.Action("aliases", "create", "create a", {"name": "a"})])
        with redirect_stdout(io.StringIO()), self.assertRaises(s.ApiError):
            s.apply(plan, opn, None, None, "opnsense_to_unifi")
        self.assertEqual(calls, ["add_alias", "apply_aliases"])

    def test_refused_write_reloads_only_what_was_saved(self):
        # result "failed": nothing saved, so no reload for that job; one after a saved write still reloads.
        calls: list = []

        class Opn:
            def __getattr__(self, name):
                def call(*args):
                    calls.append(name)
                    if name == "set_alias":
                        raise s.Refused("set_item failed: invalid")
                return call
        for actions, want in (([s.Action("aliases", "update", "set a", {"name": "a"}, ref="a1")], ["set_alias"]),
                              ([s.Action("aliases", "create", "create b", {"name": "b"}),
                                s.Action("aliases", "update", "set a", {"name": "a"}, ref="a1")],
                               ["add_alias", "set_alias", "apply_aliases"])):
            with self.subTest(want=want):
                calls.clear()
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), self.assertRaises(s.ApiError) as ctx:
                    s.apply(s.Plan(actions), Opn(), None, None, "opnsense_to_unifi")
                self.assertEqual(str(ctx.exception), "OPNsense refused 1 change: set a: set_item failed: invalid")
                self.assertEqual(calls, want)
        # The other way round: the refused one is no longer the job's only write.
        calls.clear()
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), self.assertRaises(s.ApiError):
            s.apply(s.Plan(actions[::-1]), Opn(), None, None, "opnsense_to_unifi")
        self.assertEqual(calls, ["set_alias", "add_alias", "apply_aliases"])
        # A Hosts entry's refusal ends the run: nothing saved, no restart of Dnsmasq.
        opn = mock.Mock(add_host=mock.Mock(side_effect=s.Refused("add_host failed: invalid")))
        with redirect_stdout(io.StringIO()), self.assertRaises(s.Refused):
            s.apply(s.Plan([s.Action("names", "create", "add host", {"host": "h"})]), opn, None, None, "unifi_to_opnsense")
        self.assertEqual([c[0] for c in opn.method_calls], ["add_host"])

    def test_failed_reload_does_not_hide_the_write_error(self):
        opn, calls = self.opn({"set_alias": "set_item failed: invalid", "apply_dnsmasq": "dnsmasq HTTP 500",
                               "apply_aliases": "alias HTTP 500"})
        plan = s.Plan([s.Action("names", "create", "add host", {"host": "h"}),
                       s.Action("aliases", "update", "set a", {"name": "a"}, ref="a1")])
        with redirect_stdout(io.StringIO()), self.assertRaises(s.ApiError) as ctx:
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
        for text in ("set_item failed", "dnsmasq HTTP 500", "alias HTTP 500"):
            self.assertIn(text, str(ctx.exception))
        self.assertEqual(calls, ["add_host", "set_alias", "apply_dnsmasq", "apply_dnsmasq", "apply_aliases",
                                 "apply_aliases"])                         # each tried twice

    def test_full_disk_at_the_retry_line_still_tries_again(self):
        # The output fails at "trying again": the second try and the next job's reload still run.
        opn, calls = self.opn({})

        def flaky():
            calls.append("apply_dnsmasq")
            if calls.count("apply_dnsmasq") == 1:
                raise s.ApiError("dnsmasq HTTP 500")
        opn.apply_dnsmasq = flaky

        class FullFrom(io.StringIO):
            full = False

            def write(self, text):
                FullFrom.full = FullFrom.full or "reload failed" in text
                if FullFrom.full:
                    raise OSError(errno.ENOSPC, "No space left on device")
                return super().write(text)
        plan = s.Plan([s.Action("names", "create", "add host", {"host": "h"}),
                       s.Action("aliases", "update", "set a", {"name": "a"}, ref="a1")])
        with redirect_stdout(FullFrom()):
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
        self.assertEqual(calls, ["add_host", "set_alias", "apply_dnsmasq", "apply_dnsmasq", "apply_aliases"])

    def test_failed_reload_is_tried_again(self):
        opn, calls = self.opn({})
        tries = []

        def flaky():
            calls.append("apply_aliases")
            tries.append(1)
            if len(tries) == 1:
                raise s.ApiError("alias HTTP 500")
        opn.apply_aliases = flaky
        out = io.StringIO()
        with redirect_stdout(out):
            s.apply(s.Plan([s.Action("aliases", "create", "create a", {"name": "a"})]), opn, None, None,
                    "opnsense_to_unifi")
        self.assertEqual(calls, ["add_alias", "apply_aliases", "apply_aliases"])
        self.assertIn(f"  aliases reload failed (alias HTTP 500); trying again in {s.RELOAD_RETRY} s", out.getvalue())
        self.assertIn("reloaded firewall aliases", out.getvalue())

    def test_reload_failing_twice_says_how_to_apply_it(self):
        opn, _ = self.opn({"apply_dnsmasq": "dnsmasq HTTP 500", "apply_aliases": "alias HTTP 500"})
        plan = s.Plan([s.Action("names", "create", "add host", {"host": "h"}),
                       s.Action("aliases", "update", "set a", {"name": "a"}, ref="a1")])
        with redirect_stdout(io.StringIO()) as out, self.assertRaises(s.ApiError) as ctx:
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
        self.assertIn(f"  dnsmasq reload failed (dnsmasq HTTP 500); trying again in {s.RELOAD_RETRY} s\n", out.getvalue())
        self.assertIn("dnsmasq HTTP 500; apply it in OPNsense: Services > Dnsmasq DNS & DHCP > Apply",
                      str(ctx.exception))
        self.assertIn("alias HTTP 500; apply it in OPNsense: Firewall > Aliases > Apply", str(ctx.exception))

    def test_output_gone_after_a_reload_still_runs_the_next(self):
        # The pipe closed after the writes: the line after the Dnsmasq reload must not skip the aliases'.
        opn, calls = self.opn({})

        class Gone(io.StringIO):
            def write(self, text):
                if "apply_dnsmasq" in calls:
                    raise BrokenPipeError(32, "Broken pipe")
                return super().write(text)
        plan = s.Plan([s.Action("names", "create", "add host", {"host": "h"}),
                       s.Action("aliases", "update", "set a", {"name": "a"}, ref="a1")])
        with redirect_stdout(Gone()):
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
        self.assertEqual(calls, ["add_host", "set_alias", "apply_dnsmasq", "apply_aliases"])

    def test_output_gone_keeps_a_bugs_own_error(self):
        # A bug in a write, a failed reload, then a dead stderr: the bug's error goes on up, not the pipe's.
        opn, calls = self.opn({"apply_dnsmasq": "dnsmasq HTTP 500"})

        class Gone(io.StringIO):
            def write(self, text):
                raise BrokenPipeError(32, "Broken pipe")

        def bug(*a):
            calls.append("set_alias")
            raise TypeError("a bug")
        opn.set_alias = bug
        plan = s.Plan([s.Action("names", "create", "add host", {"host": "h"}),
                       s.Action("aliases", "update", "set a", {"name": "a"}, ref="a1")])
        with mock.patch.object(s, "RELOAD_RETRY", 0), redirect_stdout(io.StringIO()), \
                redirect_stderr(Gone()), self.assertRaises(TypeError):
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
        self.assertEqual(calls, ["add_host", "set_alias", "apply_dnsmasq", "apply_dnsmasq", "apply_aliases"])

    def test_sigterm_ends_the_wait_before_a_second_try(self):
        # Stopped while waiting: no second try, the next reload still runs, the error says how to apply.
        opn, calls = self.opn({"apply_dnsmasq": "dnsmasq HTTP 500"})
        old = signal.signal(signal.SIGTERM, s._on_sigterm)
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        plan = s.Plan([s.Action("names", "create", "add host", {"host": "h"}),
                       s.Action("aliases", "update", "set a", {"name": "a"}, ref="a1")])
        timer = threading.Timer(0.3, os.kill, (os.getpid(), signal.SIGTERM))
        self.addCleanup(timer.cancel)                     # before the handler goes back (cleanups: last first)
        start = time.monotonic()
        with mock.patch.object(s, "RELOAD_RETRY", 10), redirect_stdout(io.StringIO()), \
                self.assertRaises(s.Terminated) as ctx:
            timer.start()
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
        timer.join()
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(calls, ["add_host", "set_alias", "apply_dnsmasq", "apply_aliases"])
        self.assertIn("apply it in OPNsense: Services > Dnsmasq DNS & DHCP > Apply", str(ctx.exception))

    def test_sigterm_during_a_reload_still_runs_the_next(self):
        # The first SIGTERM can come after the writes, while the Dnsmasq reload runs.
        opn, calls = self.opn({})

        def term(*args):
            calls.append("apply_dnsmasq")
            signal.raise_signal(signal.SIGTERM)
        opn.apply_dnsmasq = term
        old = signal.signal(signal.SIGTERM, s._on_sigterm)
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        plan = s.Plan([s.Action("names", "create", "add host", {"host": "h"}),
                       s.Action("aliases", "update", "set a", {"name": "a"}, ref="a1")])
        with redirect_stdout(io.StringIO()), self.assertRaises(s.Terminated):
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
        self.assertEqual(calls, ["add_host", "set_alias", "apply_dnsmasq", "apply_aliases"])
        self.assertIs(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)   # a second one must not drop the text

    def test_sigterm_during_the_writes_skips_the_retry(self):
        # Stopped before the reloads (no hold handler): the reload still runs, once, in the stop's time.
        opn, calls = self.opn({"apply_dnsmasq": "dnsmasq HTTP 500"})

        def term(*args):
            calls.append("add_host")
            signal.raise_signal(signal.SIGTERM)
        opn.add_host = term
        old = signal.signal(signal.SIGTERM, s._on_sigterm)
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        plan = s.Plan([s.Action("names", "create", "add host", {"host": "h"}),
                       s.Action("aliases", "update", "set a", {"name": "a"}, ref="a1")])
        start = time.monotonic()
        with mock.patch.object(s, "RELOAD_RETRY", 10), redirect_stdout(io.StringIO()), \
                self.assertRaises(s.Terminated) as ctx:
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
        self.assertIsInstance(ctx.exception.__context__, s.Terminated)      # nothing else went wrong on the way
        self.assertFalse(plan.actions[0].made)
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(calls, ["add_host", "apply_dnsmasq"])
        self.assertIsNotNone(s._stop_at)

    def test_stop_time_fits_the_grace(self):
        # systemd, timeout -k 90 and compose kill 90 s after the SIGTERM: the requests left, then
        # the alerts, end before. A reload already running when it comes has RELOAD_TIMEOUT.
        self.assertLessEqual(s.OPNsense.RELOAD_TIMEOUT, s.STOP_WORK)
        self.assertLess(s.STOP_WORK + s.STOP_ALERTS, 90)

    def test_sigterm_as_the_reloads_start_still_runs_them(self):
        # The few steps before the hold handler is in place.
        opn, calls = self.opn({})
        old = signal.signal(signal.SIGTERM, s._on_sigterm)
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        real = signal.getsignal

        def term_first(signum):
            signal.raise_signal(signal.SIGTERM)
            return real(signum)
        plan = s.Plan([s.Action("names", "create", "add host", {"host": "h"}),
                       s.Action("aliases", "update", "set a", {"name": "a"}, ref="a1")])
        with redirect_stdout(io.StringIO()), self.assertRaises(s.Terminated), \
                mock.patch.object(s.signal, "getsignal", term_first):
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
        self.assertEqual(calls, ["add_host", "set_alias", "apply_dnsmasq", "apply_aliases"])

    def test_sigterm_after_a_failed_change_names_both(self):
        opn, calls = self.opn({"set_alias": "set_item failed: invalid", "apply_aliases": "alias HTTP 500"})

        def term(*args):
            calls.append("apply_dnsmasq")
            signal.raise_signal(signal.SIGTERM)
        opn.apply_dnsmasq = term
        old = signal.signal(signal.SIGTERM, s._on_sigterm)
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        plan = s.Plan([s.Action("names", "create", "add host", {"host": "h"}),
                       s.Action("aliases", "update", "set a", {"name": "a"}, ref="a1")])
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), \
                self.assertRaises(s.Terminated) as ctx:
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
        self.assertIn("set_item failed: invalid", str(ctx.exception))
        self.assertIn("alias HTTP 500", str(ctx.exception))

    def test_a_refused_change_is_named_whatever_comes_after_it(self):
        old = signal.signal(signal.SIGTERM, s._on_sigterm)
        self.addCleanup(signal.signal, signal.SIGTERM, old)

        def refuse(*args):
            raise s.ApiError("HTTP 400: nein", 400)
        said = "UniFi refused 1 change: name 'a?b': HTTP 400: nein"
        for then, raised, text in ((lambda: signal.raise_signal(signal.SIGTERM), s.Terminated, said),
                                   (mock.Mock(side_effect=KeyboardInterrupt), KeyboardInterrupt, ""),
                                   (lambda: None, s.ApiError, f"{said}; then alias HTTP 500; apply it")):
            with self.subTest(raised), mock.patch.object(s, "_stop_at", None), mock.patch.object(s, "RELOAD_RETRY", 0):
                opn, _ = self.opn({"apply_aliases": "alias HTTP 500"})
                opn.add_alias = lambda payload, then=then: then()
                plan = s.Plan([s.Action("names", "update", "name 'a\x1bb'", {"name": "a\x1bb"}, ref="c1"),
                               s.Action("aliases", "create", "create a", {"name": "a"})])
                err = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(err), self.assertRaises(raised) as ctx:
                    s.apply(plan, opn, mock.Mock(update_client=refuse), None, "opnsense_to_unifi")
                self.assertIn(text, str(ctx.exception))
                self.assertEqual(f"error: {said}\n" in err.getvalue(), raised is KeyboardInterrupt)

    def test_unexpected_write_error_keeps_its_type(self):
        # A bug in a write is not an ApiError: main must still report it as "unexpected KeyError".
        class Opn:
            def add_alias(self, payload):
                raise KeyError("x")

            def apply_dnsmasq(self):
                pass

            def apply_aliases(self):
                raise s.ApiError("alias HTTP 500")
        plan = s.Plan([s.Action("aliases", "create", "create a", {"name": "a"})])
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err), self.assertRaises(KeyError):
            s.apply(plan, Opn(), None, None, "opnsense_to_unifi")
        self.assertIn("alias HTTP 500", err.getvalue())


# ------------------------------------------------------------------ fake servers

def uuid_for(name):
    """The id of a test object: both servers name everything by UUID."""
    return str(uuidlib.uuid5(uuidlib.NAMESPACE_OID, name))


# Rows with every key the servers send.
CARDS = {"igb0": "igb0 (00:11:22:33:44:00) [WAN]", "igb1": "igb1 (00:11:22:33:44:01) [LAN]"}


def opn_vlan(name, card, tag, descr, label="", device=""):
    """A VLAN row; label: the interface it is assigned to, shown after the device ("" = not assigned)."""
    return {"uuid": uuid_for(name), "if": card, "%if": FakeOPNsense.cards.get(card, card), "tag": tag, "pcp": "0",
            "%pcp": "Best Effort (0, default)", "proto": "", "descr": descr,
            "vlanif": (device or f"vlan0{tag}") + (f" [{label}]" if label else "")}


def opn_host(name, host, ip, hwaddr, descr=""):
    """A Dnsmasq Hosts row: all text, empty when not set."""
    return {"uuid": uuid_for(name), "host": host, "domain": "", "local": "0", "ip": ip, "cnames": "", "client_id": "",
            "hwaddr": hwaddr, "lease_time": "", "ignore": "0", "set_tag": "", "descr": descr, "comments": "",
            "aliases": ""}


def opn_lease(ip, mac, hostname, device="vlan075", label="Displays", **more):
    """A lease row; device and label: the interface its address is on ("" = on none OPNsense knows)."""
    on = {"if": device} if device else {}
    return {"expire": 1766400000, "hwaddr": mac, "iaid": "", "address": ip, "hostname": hostname, "client_id": "*",
            **on, "if_descr": label, "if_name": "opt2" if label else "", "mac_info": "", "is_reserved": [],
            "lease_type": "dynamic", "sort_address": "04." + ".".join(n.zfill(3) for n in ip.split(".")),
            "sort_hwaddr": ".".join(f"{int(b, 16):03d}" for b in mac.split(":")), "sort_client_id": "", **more}


def opn_network_alias(interface, label):
    """The alias OPNsense itself keeps for each interface's network."""
    name = f"__{interface}_network"
    return {"uuid": name, "enabled": "1", "name": name, "type": "internal", "description": f"{label} net", "content": ""}


def unifi_client(key, mac, **more):
    """A rest/user row: name, note, hostname and fixed_ip are missing unless set."""
    return {"_id": uuid_for(key), "mac": mac, "blocked": False, "use_fixedip": False, "is_guest": False,
            "is_wired": False, "noted": bool(more.get("note")), "local_dns_record_enabled": False,
            "fixed_ap_enabled": False, "usergroup_id": "", "wlanconf_id": uuid_for("wlan"), "last_seen": 1766400000,
            "first_seen": 1764500000, "virtual_network_override_enabled": False, "site_id": uuid_for("site"), **more}


def unifi_connected(key, mac, ip="", network="", **more):
    """A stat/sta row: a client connected right now. Its address and network are missing until known."""
    row = {**unifi_client(key, mac), "user_id": uuid_for(key), "last_seen": 1766700000, "assoc_time": 1766600000,
           "uptime": 100000, "disconnect_timestamp": 1766300000}
    if ip:
        row.update(ip=ip, last_ip=ip)
    if network:
        row.update(network=network, network_id=uuid_for(network), last_connection_network_name=network,
                   last_connection_network_id=uuid_for(network))
    return {**row, **more}


def unifi_net(name, title, vlan=None, **more):
    """A rest/networkconf row: a Third-party Gateway network, or without a VLAN the default network."""
    net = {"_id": uuid_for(name), "name": title, "enabled": True, "vlan_enabled": vlan is not None,
           "external_id": uuid_for(name + " external"), "dhcpd_dns_enabled": False, "igmp_snooping": False,
           "mdns_enabled": False, "dpi_enabled": False, "site_id": uuid_for("site")}
    net.update({"purpose": "corporate", "legacy_id": uuid_for(name + " legacy")} if vlan is None else
               {"purpose": "vlan-only", "vlan": vlan})
    return {**net, **more}


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, obj, code=200, headers=()):
        body = json.dumps(obj).encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""


class FakeOPNsense(Quiet):
    login = b"k:s"
    state: ClassVar[dict] = {}
    calls: ClassVar[list] = []
    fail_paths: ClassVar[set] = set()          # paths that answer {"result": "failed"}
    deny: ClassVar[set] = set()                # paths the API user lacks the privilege for (403)
    locked: ClassVar[set] = set()              # paths whose save "System: Deny config write" refuses
    reload_answer: ClassVar[dict] = {"status": "ok"}
    reload_code: ClassVar[int] = 200
    dnsmasq_status: ClassVar[dict] = {"status": "running"}     # GET dnsmasq/service/status
    host_fields: ClassVar[tuple] = ("host", "domain", "ip", "hwaddr", "descr", "local")    # get_host's model
    cards: ClassVar[dict] = CARDS              # the VLAN form's cards: device -> its text

    def _host_refused(self, host, uuid=None):
        # The rules of core's Dnsmasq.php for a DHCP entry: one IPv4 address, and in no other such entry.
        def dhcp(h):
            return h.get("hwaddr") or h.get("client_id")
        ips = [ip for ip in host.get("ip", "").split(",") if ip]
        used = {ip for h in self.state["hosts"] if h["uuid"] != uuid and dhcp(h) for ip in h.get("ip", "").split(",")}
        if not dhcp(host):
            return None
        taken = next((ip for ip in ips if ip in used and not ip.startswith("::")), None)
        if taken:
            return {"host.ip": f"'{taken}' is already used in another DHCP host entry."}
        if sum(":" not in ip for ip in ips) > 1:
            return {"host.ip": "For IPv4 dhcp reservations, only a single address is allowed."}
        return None

    def _rows(self, rows, params, **more):
        # As the real searches: page `current` of `rowCount` rows; -1 (the default) means all.
        cur, n = int(params.get("current", 1)), int(params.get("rowCount", -1))
        chunk = rows if n < 0 else rows[(cur - 1) * n:cur * n]
        return self._send({"rows": chunk, "rowCount": len(chunk), "total": len(rows), "current": cur, **more})

    @staticmethod
    def _options(text):
        """A list field's value as "get" shows it: each entry selected, an empty one under an empty key."""
        return {v: {"value": v, "selected": 1} for v in re.split(r"[,\n]", text or "")}

    def _handle(self, method):
        raw = self._body()                      # first: an answer before it can reach the script as a broken pipe
        expected = "Basic " + base64.b64encode(self.login).decode()
        if self.headers.get("Authorization") != expected:
            return self._send({"status": 401}, 401)
        if method == "POST" and not raw:
            return self._send({"status": 400, "message": "Invalid JSON syntax"}, 400)    # as the real one
        body = json.loads(raw) if raw else None
        path, _, query = self.path.partition("?")
        path = path.removeprefix("/api/")
        params = body if isinstance(body, dict) else {k: v[0] for k, v in parse_qs(query).items()}
        FakeOPNsense.calls.append((method, path))
        if path in FakeOPNsense.deny:
            return self._send({"status": 403, "message": "Forbidden"}, 403)
        if path in FakeOPNsense.fail_paths:
            return self._send({"result": "failed", "validations": {"alias.name": "made to fail"}})
        st = self.state
        if path == "interfaces/vlan_settings/search_item":
            return self._rows(st["vlans"], params)
        if path == "dnsmasq/leases/search":
            return self._rows(st["leases"], params, interfaces={"opt2": "Displays"})
        if path == "dnsmasq/settings/get":                             # state["settings"]: other keys; {} = an answer of []
            return self._send({"dnsmasq": {"dhcp": {"domain": "", "%domain": "beispiel.test"}, "hosts": {},
                                           "dhcp_ranges": {uuid_for(f"range{i}"): row for i, row in enumerate(st.get("ranges", []))}
                                           or [], **st.get("settings", {})}} if "settings" not in st or st["settings"] else [])
        if path in FakeOPNsense.locked:                                # "System: Deny config write", at any save
            return self._send({"errorMessage": "User k denied for write access (user-config-readonly set)",
                               "errorTitle": "General access"}, 500)
        if path == "dnsmasq/settings/get_host":
            return self._send({"host": {k: {"": {"value": "", "selected": 1}} if k in ("ip", "hwaddr") else ""
                                        for k in FakeOPNsense.host_fields}})
        if path.startswith("dnsmasq/settings/get_host/"):
            host = next((h for h in st["hosts"] if h["uuid"] == path.rsplit("/", 1)[1]), None)
            return self._send([] if host is None else {"host": {
                k: self._options(v) if k in ("ip", "hwaddr", "aliases", "cnames") else v for k, v in host.items() if k != "uuid"}})
        if path == "dnsmasq/settings/search_host":
            return self._rows(st["hosts"], params)
        if path == "dnsmasq/settings/add_host":
            if refused := self._host_refused(body["host"]):
                return self._send({"result": "failed", "validations": refused})
            st["hosts"].append(dict(body["host"], uuid=str(uuidlib.uuid4())))
            return self._send({"result": "saved"})
        if path.startswith("dnsmasq/settings/set_host/"):
            u = path.rsplit("/", 1)[1]
            have = next((h for h in st["hosts"] if h["uuid"] == u), {})
            if refused := self._host_refused({**have, **body["host"]}, u):
                return self._send({"result": "failed", "validations": refused})
            for h in st["hosts"]:
                if h["uuid"] == u:
                    h.update(body["host"])
                    break
            else:                                                      # as the real one: an unknown uuid is created
                st["hosts"].append(dict(body["host"], uuid=u))
            return self._send({"result": "saved"})
        if path.startswith("dnsmasq/settings/del_host/"):
            u = path.rsplit("/", 1)[1]
            kept = [h for h in st["hosts"] if h["uuid"] != u]
            found, st["hosts"] = len(kept) < len(st["hosts"]), kept
            return self._send({"result": "deleted" if found else "not found"})
        if path == "firewall/alias/search_item":
            # content newline-joined, and OPNsense's own aliases last, as the real one
            return self._rows(st["aliases"] + [opn_network_alias("lan", "LAN"), opn_network_alias("wan", "WAN")], params)
        if path == "interfaces/vlan_settings/get_item":
            # The cards, then every VLAN device (core, Interfaces/FieldTypes/VlanInterfaceField.php).
            options = dict(FakeOPNsense.cards)
            for v in st["vlans"]:
                device, _, label = v["vlanif"].partition(" ")
                options[device] = f"{device} (Tag: {v['tag']}, Parent: {v['if']}) {label}".strip()
            return self._send({"vlan": {"if": {k: {"value": text, "selected": 0} for k, text in options.items()},
                                        "tag": "", "pcp": {}, "proto": {}, "descr": "", "vlanif": ""}})
        if path == "firewall/alias/add_item" and "alias" not in (body or {}):
            return self._send({"result": "failed"})                    # the no-op write probe
        if path == "firewall/alias/add_item":
            st["aliases"].append(dict(body["alias"], uuid=str(uuidlib.uuid4())))
            return self._send({"result": "saved"})
        if path.startswith("firewall/alias/get_item/"):
            # content: also every alias name there is; of an unknown uuid nothing else (26.1.11 and later).
            alias = next((a for a in st["aliases"] if a["uuid"] == path.rsplit("/", 1)[1]), {})
            names = {a["name"]: {"value": a["name"], "selected": 0} for a in st["aliases"]}
            return self._send({"alias": {**{k: v for k, v in alias.items() if k != "uuid"},
                                         "content": {**names, **(self._options(alias.get("content")) if alias else {})}}})
        if path.startswith("firewall/alias/set_item/"):
            u = path.rsplit("/", 1)[1]
            for a in st["aliases"]:
                if a["uuid"] == u:
                    a.update(body["alias"])
                    break
            else:                                                      # as the real one: an unknown uuid is created
                st["aliases"].append(dict(body["alias"], uuid=u))
            return self._send({"result": "saved"})
        if path in ("dnsmasq/service/reconfigure", "firewall/alias/reconfigure"):
            return self._send(FakeOPNsense.reload_answer, FakeOPNsense.reload_code)
        if path == "dnsmasq/service/status":
            return self._send(FakeOPNsense.dnsmasq_status)
        return self._send({"errorMessage": "Endpoint not found"}, 404)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


class FakeUniFi(Quiet):
    """mode 'os': UniFi OS Server (API key on the official API; on the classic API only when
    key_on_classic; local login /api/auth/login with an x-csrf-token header; /proxy/network).
    mode 'legacy': self-hosted Network Application (/api/login, csrf_token cookie, no prefix,
    no official API)."""
    api_key = "key"
    state: ClassVar[dict] = {}
    mode = "os"
    key_on_classic = True
    classic_deny: ClassVar[set] = set()        # classic paths refused even when signed in
    login_status: int | None = None            # e.g. 499: a cloud account with two-step login
    csrf = "tok"                               # UniFi OS rotates it on each signed-in write
    csrf_n = 0
    sites_before: ClassVar[list] = []          # more sites, listed before "default": (short name, name)
    SITE = "11111111-2222-3333-4444-555555555555"
    root_redirect: str | None = None           # UniFi OS: where GET / redirects (newer firmware), if anywhere
    logouts: ClassVar[list] = []               # the sign-outs: (path, session cookie sent)
    logout_status = 200
    version = "10.0.160"                       # the official API's applicationVersion
    roles: ClassVar[dict] = {}                 # of the key's and the login's admin: admin, readonly, super or ""
    key_writes = True                          # False: a read-only key, whatever its admin's role
    who = "login"                              # which of the two signed this request
    official_deny: ClassVar[set] = set()       # the official API's last path parts the key may not read (403)
    put_also: ClassVar[dict] = {}              # what a networkconf PUT changes besides what was sent (None: drops it)
    put_status = 0                             # e.g. 400: refuses a networkconf PUT
    put_part: str | None = None                # what it does with a part of a network: None takes it, "kept" says ok, "refused"
    drop_root = False                          # closes the connection on GET /, as some proxies do
    no_site = (403, "api.err.NoPermission")    # the classic API's answer for a site it doesn't have

    def _classic_authed(self, write):
        self.who = "key"
        if self.mode == "os" and self.key_on_classic and self.headers.get("X-API-KEY") == self.api_key:
            return True
        self.who = "login"
        cookie = self.headers.get("Cookie") or ""
        if "unifises=sess" not in cookie and "TOKEN=sess" not in cookie:
            return False
        return not write or self.headers.get("X-CSRF-Token") == FakeUniFi.csrf

    def _may_write(self, who):
        return self.roles[who] != "readonly" and (who == "login" or self.key_writes)

    def _ok(self, data):
        headers = []
        if self.mode == "os" and self.command != "GET" and "TOKEN=sess" in (self.headers.get("Cookie") or ""):
            FakeUniFi.csrf_n += 1
            FakeUniFi.csrf = f"tok{FakeUniFi.csrf_n}"
            headers.append(("X-Updated-CSRF-Token", FakeUniFi.csrf))
        self._send({"meta": {"rc": "ok"}, "data": data}, headers=headers)

    def _page(self, rows, query):
        q = parse_qs(query)
        off, lim = int(q.get("offset", ["0"])[0]), int(q.get("limit", ["25"])[0])
        chunk = rows[off:off + lim]
        return self._send({"offset": off, "limit": lim, "count": len(chunk), "totalCount": len(rows), "data": chunk})

    # What an official PUT puts back in the classic record, as 11.1.61 does (None: gone).
    RESET: ClassVar[dict] = {"igmp_snooping": False, "dpi_enabled": False, "setting_preference": None, "dhcpd_mac_1": None}

    @staticmethod
    def _refused_name(name, least, most):
        return not isinstance(name, str) or not least <= len(name.encode("utf-16-le")) // 2 <= most

    def _refused_network(self, body):
        """Why the official API of 11.1.61 refuses this network; None: it takes it."""
        fields = {"management", "name", "enabled", "vlanId"}
        if odd := set(body) - fields - {"dhcpGuarding"}:
            return f"Unknown request body property '{min(odd)}'"
        if not fields <= set(body) or body["management"] != "UNMANAGED" or body["name"] in self.state.get("bad_names", ()):
            return "bad body"
        if self._refused_name(body["name"], 2, 32):
            return "name length must be between 2 and 32"
        if "dhcpGuarding" in body:
            ips = body["dhcpGuarding"]["trustedDhcpServerIpAddresses"]
            for i, ip in enumerate(ips or [""]):
                if not re.fullmatch(r"(?:(?:0|[1-9]\d{0,2})(?:\.(?!$)|$)){4}", ip):
                    return f"dhcpGuarding.trustedDhcpServerIpAddresses[{i}] must be valid IPv4 address"
        return None

    def _official(self, method, path, query, body):
        if self.headers.get("X-API-KEY") != self.api_key:
            return self._send({"statusCode": 401, "code": "api.authentication.missing-credentials",
                               "message": "Missing credentials"}, 401)
        st = self.state
        FakeUniFi.official_calls.append((method, path))
        if method != "GET" and not self._may_write("key"):
            # Before it looks at the body: reported for Network 11, assumed for every version.
            return self._send({"statusCode": 403, "statusName": "FORBIDDEN", "code": "api.forbidden",
                               "message": "Forbidden"}, 403)
        if path.rsplit("/", 1)[-1] in self.official_deny:
            return self._send({"statusCode": 403, "code": "api.forbidden", "message": "Forbidden"}, 403)
        if path == "info" and method == "GET":
            return self._send({"applicationVersion": self.version})
        if path == "sites" and method == "GET":
            return self._page([{"id": f"id-{ref}", "internalReference": ref, "name": name}
                               for ref, name in self.sites_before]
                              + [{"id": self.SITE, "internalReference": "default", "name": "Default"}], query)
        if path == f"sites/{self.SITE}/devices" and method == "GET":
            return self._page([{"id": uuid_for(d["mac"]), "macAddress": d["mac"], "name": d["name"]}
                               for d in st.get("devices", [])], query)
        if path == f"sites/{self.SITE}/wifi/broadcasts" and method == "GET":
            # As 11.1.61: only a Wi-Fi's own record tells its further passwords and where they lead.
            return self._page([{**w, "securityConfiguration": {k: v for k, v in w["securityConfiguration"].items()
                                                               if k != "presharedKeys"}} for w in st.get("wifi", [])], query)
        if path.startswith(f"sites/{self.SITE}/wifi/broadcasts/") and method == "GET":
            row = next((w for w in st.get("wifi", []) if w["id"] == path.rsplit("/", 1)[1]), None)
            return self._send(row) if row else self._send({"statusCode": 404, "message": "not found"}, 404)
        base = f"sites/{self.SITE}/networks"
        if path == base and method == "GET":
            return self._page([{k: v for k, v in n.items() if k != "dhcpGuarding"} for n in st["onets"]], query)
        if path == base and method == "POST":
            if why := self._refused_network(body):
                return self._send({"statusCode": 400, "message": why}, 400)
            net = dict(body, id=str(uuidlib.uuid4()), default=False, metadata={"origin": "USER_DEFINED"})
            st["onets"].append(net)
            st["nets"].append(unifi_net(net["id"], net["name"], net["vlanId"], enabled=net["enabled"], external_id=net["id"]))
            return self._send(net, 201)
        if path.startswith(base + "/") and path.endswith("/references") and method == "GET":
            silent = [n["id"] for n in st["onets"] if n.get("default")] + st.get("silent", [])       # as UniFi does
            if path.split("/")[-2] in silent:
                return self._send({"statusCode": 500, "message": "Unexpected error"}, 500)
            return self._send({"referenceResources": st.get("references", {}).get(path.split("/")[-2], [])})
        if path.startswith(base + "/"):
            nid = path.rsplit("/", 1)[1]
            cur = next((n for n in st["onets"] if n["id"] == nid), None)
            if cur is None:
                return self._send({"statusCode": 404, "message": "not found"}, 404)
            if method == "GET":
                return self._send(cur)
            if method == "DELETE":
                if query or st.get("references", {}).get(nid) or st.get("no_delete"):
                    return self._send({"statusCode": 400, "message": "Network is in use"}, 400)
                st["onets"].remove(cur)
                st["nets"] = [n for n in st["nets"] if nid not in (n.get("external_id"), n["_id"])]
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return None
            if method == "PUT":
                if why := self._refused_network(body):
                    return self._send({"statusCode": 400, "message": why}, 400)
                cur.clear()
                cur.update(dict(body, id=nid, default=False, metadata={"origin": "USER_DEFINED"}))
                for n in st["nets"]:                                   # one network, on both APIs
                    if nid in (n.get("external_id"), n["_id"]):
                        n["name"] = cur["name"]
                        n.update({k: v for k, v in self.RESET.items() if v is not None})
                        for k in [k for k, v in self.RESET.items() if v is None]:
                            n.pop(k, None)
                return self._send(cur)
        return self._send({"statusCode": 404, "message": "not found"}, 404)

    def _handle(self, method):
        raw = self._body()
        body = json.loads(raw) if raw else None
        parts = urlsplit(self.path)
        path, query = parts.path, parts.query
        st = self.state
        if path == "/" and self.drop_root:
            self.close_connection = True
            return None
        if self.mode == "os":
            if path == "/" and method == "GET" and self.root_redirect:
                self.send_response(302)
                self.send_header("Location", self.root_redirect)
                self.end_headers()
                return
            if path == "/" and method == "GET":
                return self._send({})
            if path == "/api/auth/login":
                if self.login_status:
                    code = {404: None, 500: None, 429: "AUTHENTICATION_FAILED_LIMIT_REACHED", 499: "MFA_AUTH_REQUIRED"}.get(
                        self.login_status, "AUTHENTICATION_FAILED_INVALID_CREDENTIALS")
                    return self._send({"code": code, "message": "refused"}, self.login_status)
                if (body or {}).get("password") != "p":
                    return self._send({"code": "AUTHENTICATION_FAILED_INVALID_CREDENTIALS", "message": "refused"}, 403)
                FakeUniFi.csrf = "tok"
                return self._send({}, headers=[("Set-Cookie", "TOKEN=sess; Path=/"), ("X-CSRF-Token", "tok")])
            if path == "/api/auth/logout" and method == "POST":
                FakeUniFi.logouts.append((path, "TOKEN=sess" in (self.headers.get("Cookie") or "")))
                return self._send({}, self.logout_status)
            if path.startswith("/proxy/network/integration/v1/"):
                return self._official(method, path.removeprefix("/proxy/network/integration/v1/"), query, body)
            if not path.startswith("/proxy/network/"):
                return self._send({}, 404)
            path = path.removeprefix("/proxy/network")
        else:
            if path == "/" and method == "GET":
                self.send_response(302)
                self.send_header("Location", "/manage")
                self.end_headers()
                return
            if path == "/manage" and method == "GET":
                # The real Network Application serves its sign-in page here, with 200.
                html = b"<html>sign in</html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return
            if path == "/api/login":
                if body == {"username": "u", "password": "p"}:
                    FakeUniFi.csrf = "tok"
                    return self._send({"meta": {"rc": "ok"}, "data": []}, headers=[
                        ("Set-Cookie", "unifises=sess; Path=/"), ("Set-Cookie", "csrf_token=tok; Path=/")])
                return self._send({"meta": {"rc": "error", "msg": "api.err.Invalid"}}, 400)
            if path == "/api/logout" and method == "POST":
                FakeUniFi.logouts.append((path, "unifises=sess" in (self.headers.get("Cookie") or "")))
                return self._send({"meta": {"rc": "ok"}, "data": []}, self.logout_status)
        if not self._classic_authed(method != "GET"):
            return self._send({"meta": {"rc": "error", "msg": "api.err.LoginRequired"}}, 401)
        FakeUniFi.classic_calls.append((method, path))
        if path.startswith("/api/s/") and not path.startswith("/api/s/default/"):       # also for a full admin
            code, msg = self.no_site
            return self._send({"meta": {"rc": "error", "msg": msg}}, code)
        if path in self.classic_deny:
            return self._send({"meta": {"rc": "error", "msg": "api.err.NoPermission"}}, 403)
        if method != "GET" and not self._may_write(self.who):           # before it looks at the id or the body
            return self._send({"meta": {"rc": "error", "msg": "api.err.NoPermission"}}, 403)
        if path == "/v2/api/site/default/network-members-groups" and method == "GET":       # the web page's newer API: no meta
            return self._send(st.get("members_groups", []))
        if path == "/api/s/default/self" and method == "GET":
            role = self.roles[self.who]
            me = {"_id": uuid_for("admin"), "name": "admin", "is_super": role == "super", "site_permissions": [],
                  "site_name": "default", "org_role": "org_site_administrator"}
            return self._ok([{**me, "site_role": "admin" if role == "super" else role} if role else me])
        if path == "/api/self/sites" and method == "GET":
            return self._ok([{"name": ref, "desc": name} for ref, name in self.sites_before]
                            + [{"name": "default", "desc": "Default"}])
        if path == "/api/s/default/rest/networkconf":
            if method == "GET":
                return self._ok(st["nets"])
            net = dict(body, _id=str(uuidlib.uuid4()), external_id=str(uuidlib.uuid4()))
            st["nets"].append(net)
            st["onets"].append({"id": net["external_id"], "name": net["name"], "management": "UNMANAGED", "vlanId": net["vlan"],
                                "enabled": net["enabled"], "default": False, "metadata": {"origin": "USER_DEFINED"}})
            return self._ok([net])
        if path.startswith("/api/s/default/rest/networkconf/") and method == "PUT":
            nid = path.rsplit("/", 1)[1]
            if self.put_status:
                return self._send({"meta": {"rc": "error", "msg": "api.err.InvalidPayload"}}, self.put_status)
            cur = next((x for x in st["nets"] if x["_id"] == nid), None)
            if cur is None:
                return self._send({"meta": {"rc": "error", "msg": "api.err.IdInvalid"}}, 400)
            guard = [{**cur, **body}.get(f"dhcpd_ip_{i}") or "" for i in (1, 2, 3)]
            part = not set(cur) <= set(body)
            if (part and self.put_part == "refused") or body.get("name") in st.get("bad_names", ()) \
                    or self._refused_name(body.get("name", "ok"), 1, 128) or any(":" in ip for ip in guard):
                return self._send({"meta": {"rc": "error", "msg": "api.err.InvalidPayload"}}, 400)
            if part and self.put_part == "kept":
                return self._ok([cur])
            guards = "dhcpguard_enabled" in body
            body = {k: v for k, v in {**cur, **body, **self.put_also}.items() if v is not None}
            st["nets"] = [body if x["_id"] == nid else x for x in st["nets"]]
            for n in st["onets"]:                                      # one network, on both APIs
                if n["id"] in (body.get("external_id"), nid):
                    n["name"] = body["name"]
                    if guards and body["dhcpguard_enabled"]:           # its empty places too, as 11.1.61
                        n["dhcpGuarding"] = {"trustedDhcpServerIpAddresses": guard}
            return self._ok([body])
        if path == "/api/s/default/rest/portconf" and method == "GET":
            return self._ok(st.get("ports", []))
        if path == "/api/s/default/rest/user" and method == "GET":
            return self._ok(st.get("listed", st["users"]))             # "listed": a list that is late, or leaves some out
        if path.startswith("/api/s/default/stat/user/") and method == "GET":
            its = [u for u in st["users"] if s.norm_mac(u["mac"]) == path.rsplit("/", 1)[1]]
            return self._ok(its) if its else self._send({"meta": {"rc": "error", "msg": "api.err.UnknownUser"}, "data": []}, 400)
        if path == "/api/s/default/stat/sta" and method == "GET":
            return self._ok(st.get("connected", []))
        if path == "/api/s/default/stat/device-basic" and method == "GET":
            return self._ok(st.get("devices", []))
        if path == "/api/s/default/list/usergroup" and method == "GET":
            return self._ok(st["groups"])
        if path.startswith("/api/s/default/upd/user/") and method == "POST":
            ref = path.rsplit("/", 1)[1]
            if ref in st.get("locked", ()):                            # Network 10.4.57, for any change
                return self._send({"meta": {"rc": "error", "msg": "api.err.VirtualNetworkOverrideLimitExceeded"}}, 400)
            for u in st["users"]:
                if u["_id"] == ref:
                    u.update(body)
                    return self._ok([])
            return self._send({"meta": {"rc": "error", "msg": "api.err.IdInvalid"}}, 400)
        if path == "/api/s/default/cmd/stamgr" and method == "POST":
            if body.get("cmd") != "forget-sta":
                return self._send({"meta": {"rc": "error", "msg": "api.err.UnknownCommand"}}, 400)
            st["users"] = [u for u in st["users"] if s.norm_mac(u["mac"]) not in body["macs"]]
            return self._ok([])
        if path == "/api/s/default/group/user" and method == "POST":
            data = body["objects"][0]["data"]
            if any(s.norm_mac(u["mac"]) == data["mac"] for u in st["users"]):
                return self._send({"meta": {"rc": "error", "msg": "api.err.Invalid"},
                                   "data": [{"meta": {"rc": "error", "msg": "api.err.MacUsed"}, "data": []}]}, 400)
            user = {**dict.fromkeys(("blocked", "use_fixedip", "is_guest", "local_dns_record_enabled", "fixed_ap_enabled",
                                     "virtual_network_override_enabled"), False), "is_wired": True, "noted": True, "oui": "",
                    "usergroup_id": "", "site_id": uuid_for("site"), **data, "_id": str(uuidlib.uuid4())}
            st["users"].append(user)
            return self._ok([{"meta": {"rc": "ok"}, "data": [user]}])
        return self._send({"meta": {"rc": "error", "msg": "api.err.NotFound"}}, 404)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def do_DELETE(self):
        self._handle("DELETE")


FakeUniFi.official_calls = []
FakeUniFi.classic_calls = []


class FakeAlerts(Quiet):
    got: ClassVar[list] = []
    status = 200
    meanwhile: ClassVar[list | None] = None    # functions run once while a message is taken

    def do_POST(self):
        FakeAlerts.got.append((self.path, dict(self.headers), self._body().decode()))
        while FakeAlerts.meanwhile:
            FakeAlerts.meanwhile.pop()()
        self._send({"ok": True}, self.status)

    def do_GET(self):                    # what a followed POST redirect turns into
        FakeAlerts.got.append((self.path, dict(self.headers), ""))
        self._send({"ok": True})


class FakeOdd(Quiet):
    """Answers every request with the class's status, headers and raw body."""
    code: ClassVar[int] = 200
    reply_headers: ClassVar[list] = []
    raw: ClassVar[bytes] = b""

    def _answer(self):
        self._body()
        self.send_response(self.code)
        for k, v in self.reply_headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(self.raw)))
        self.end_headers()
        self.wfile.write(self.raw)

    do_GET = do_POST = _answer


class FakeHTTPServer(ThreadingHTTPServer):
    daemon_threads = False          # server_close() waits for the handlers: none outlives its test

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):   # the client gave up
            super().handle_error(request, client_address)


def serve(handler, tls=None):
    """Starts handler on a free port; tls = (cert, key) files serves HTTPS."""
    srv = FakeHTTPServer(("127.0.0.1", 0), handler)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    # A short poll: shutdown() waits for it, in every tearDown.
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    return srv, f"{'https' if tls else 'http'}://127.0.0.1:{srv.server_port}"


class FakeServers(unittest.TestCase):
    """Starts fake OPNsense, UniFi and alert servers; self.cfg points at them."""
    tls: tuple[str, str] | None = None         # (cert, key): OPNsense and UniFi over HTTPS

    def setUp(self):
        # Secrets an earlier test sent stay hidden for the rest of the run otherwise.
        s.SENT_SECRETS.clear()
        s.SESSIONS.clear()
        FakeOPNsense.state = {
            "vlans": [opn_vlan("v1", "igb1", "60", "Sensors", "Sensors"),
                      opn_vlan("v2", "igb1", "75", "Displays", "Displays"),
                      opn_vlan("v3", "igb0", "101", "WAN uplink")],
            "leases": [opn_lease("172.16.75.62", "aa:aa:aa:aa:aa:01", "device-1")],
            "hosts": [opn_host("manual", "router", "192.168.1.1", "", "by hand"),
                      opn_host("h1", "clock", "172.16.75.62", "AA:AA:AA:AA:AA:01"),
                      opn_host("h2", "office-ap", "192.168.1.140", "aa:aa:aa:aa:aa:02")],
            "aliases": [],
        }
        FakeOPNsense.calls, FakeOPNsense.fail_paths, FakeOPNsense.deny, FakeOPNsense.locked = [], set(), set(), set()
        FakeOPNsense.reload_answer, FakeOPNsense.reload_code = {"status": "ok"}, 200
        FakeOPNsense.host_fields, FakeOPNsense.cards = ("host", "domain", "ip", "hwaddr", "descr", "local"), CARDS
        FakeUniFi.mode, FakeUniFi.key_on_classic, FakeUniFi.login_status = "os", True, None
        FakeUniFi.csrf, FakeUniFi.csrf_n, FakeUniFi.sites_before = "tok", 0, []
        FakeUniFi.official_calls, FakeUniFi.classic_calls = [], []
        FakeUniFi.classic_deny = set()
        FakeUniFi.logouts, FakeUniFi.logout_status = [], 200
        FakeUniFi.roles, FakeUniFi.key_writes = {"key": "admin", "login": "admin"}, True
        FakeUniFi.official_deny, FakeUniFi.put_also, FakeAlerts.status = set(), {}, 200
        FakeUniFi.put_status, FakeUniFi.drop_root, FakeAlerts.meanwhile = 0, False, None
        FakeUniFi.put_part = None
        FakeUniFi.state = {
            "nets": [unifi_net("lan", "Default"), unifi_net("n60", "sensors", 60)],
            "onets": [{"id": uuid_for("lan"), "name": "Default", "management": "GATEWAY", "vlanId": 1, "enabled": True,
                       "default": True, "metadata": {"origin": "SYSTEM_DEFINED"}},
                      {"id": uuid_for("n60"), "name": "sensors", "management": "UNMANAGED", "vlanId": 60, "enabled": True,
                       "default": False, "metadata": {"origin": "USER_DEFINED"}}],
            "users": [unifi_client("u1", "aa:aa:aa:aa:aa:01", name="Wall Clock", note="#clock"),
                      unifi_client("u9", "aa:aa:aa:aa:aa:09", name="Named by hand"),
                      unifi_client("u8", "aa:aa:aa:aa:aa:08")],
            "groups": [{"_id": uuid_for("g1"), "name": "Default", "attr_hidden_id": "Default",
                        "site_id": uuid_for("site")}],
        }
        FakeAlerts.got = []
        self.o_srv, o_url = serve(FakeOPNsense, self.tls)
        self.u_srv, self.u_url = serve(FakeUniFi, self.tls)
        self.a_srv, self.a_url = serve(FakeAlerts)
        self.cfg = {
            "opnsense": {"url": o_url, "key": "k", "secret": "s"},
            "unifi": {"url": self.u_url, "api_key": "key"},
            "vlans": {"parents": ["igb1"], "dhcp_guard": "172.16.{vlan}.1"},
            "names": {},
        }

    def tearDown(self):
        for srv in (self.o_srv, self.u_srv, self.a_srv):
            srv.shutdown()
            srv.server_close()
        s.SENT_SECRETS.clear()          # the fakes' one-letter secrets would hide words in later tests
        s.SESSIONS.clear()

    def run_main(self, cfg, *args):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.toml")
            with open(path, "w") as f:
                f.write(to_toml(cfg))
            out, err, real = io.StringIO(), io.StringIO(), s.apply
            self.plan = None                                # an earlier run's

            def noted(plan, *rest):
                self.plan = plan
                return real(plan, *rest)
            with redirect_stdout(out), redirect_stderr(err), mock.patch.object(s, "apply", noted):
                rc = s.main(["-c", path, *args])
        return rc, out.getvalue(), err.getvalue()

    def made(self):
        """Of the last run's changes, in their order: which were made."""
        return [a.made for a in self.plan.actions]

    def check(self, *jobs):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = s.check(self.cfg, list(jobs or s.JOBS))
        return rc, out.getvalue()

    def odd_server(self, code, headers=(), raw=b""):
        FakeOdd.code, FakeOdd.reply_headers, FakeOdd.raw = code, list(headers), raw
        srv, url = serve(FakeOdd)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return url

    def with_alerts(self):
        os.environ["TEST_NTFY_URL"] = self.a_url + "/sync-topic"
        self.addCleanup(os.environ.pop, "TEST_NTFY_URL", None)
        return dict(self.cfg, alerts={"ntfy_url": "env:TEST_NTFY_URL", "healthchecks_url": self.a_url + "/hc"})


class EndToEnd(FakeServers):
    def run_sync(self, apply=True, jobs=("vlans", "names", "aliases"), force=False):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = s.run(self.cfg, list(jobs), do_apply=apply, force=force)
        return rc, out.getvalue()

    def onets(self):
        return {n["name"]: n for n in FakeUniFi.state["onets"]}

    def users(self):
        return {s.norm_mac(u["mac"]): u for u in FakeUniFi.state["users"]}

    def test_api_key_apply_then_idempotent(self):
        rc, out = self.run_sync()
        self.assertEqual(rc, 0, out)
        nets = self.onets()
        self.assertEqual(nets["Displays"]["vlanId"], 75)
        self.assertEqual(nets["Displays"]["management"], "UNMANAGED")
        self.assertEqual(nets["Displays"]["dhcpGuarding"], {"trustedDhcpServerIpAddresses": ["172.16.75.1"]})
        self.assertEqual(nets["Sensors"]["id"], uuid_for("n60"))           # renamed from 'sensors'
        self.assertEqual(nets["Sensors"]["dhcpGuarding"], {"trustedDhcpServerIpAddresses": ["172.16.60.1", "", ""]})
        self.assertNotIn("WAN uplink", nets)
        users = self.users()
        self.assertEqual(users["aa:aa:aa:aa:aa:01"]["name"], "clock")
        self.assertEqual(users["aa:aa:aa:aa:aa:02"]["name"], "office-ap")    # created
        self.assertEqual(users["aa:aa:aa:aa:aa:02"]["usergroup_id"], uuid_for("g1"))
        self.assertEqual(users["aa:aa:aa:aa:aa:09"]["name"], "Named by hand")
        self.assertEqual(FakeOPNsense.state["aliases"], [])               # aliases off by default
        self.assertFalse(any(m == "POST" and p != "dnsmasq/settings/search_host"
                             and "search" not in p for m, p in FakeOPNsense.calls), FakeOPNsense.calls)

        rc, out = self.run_sync()
        self.assertEqual(rc, 0, out)
        self.assertIn("Everything is in sync", out)

    def test_without_dhcp_guard(self):
        # The example config's default: a new network gets no guard, an existing one keeps its own.
        del self.cfg["vlans"]["dhcp_guard"]
        FakeUniFi.state["onets"][1]["dhcpGuarding"] = {"trustedDhcpServerIpAddresses": ["10.9.9.9"]}
        rc, out = self.run_sync(jobs=["vlans"])
        self.assertEqual(rc, 0, out)
        nets = self.onets()
        self.assertEqual(nets["Displays"]["vlanId"], 75)
        self.assertNotIn("dhcpGuarding", nets["Displays"])
        self.assertEqual(nets["Sensors"]["id"], uuid_for("n60"))           # renamed from 'sensors'
        self.assertEqual(nets["Sensors"]["dhcpGuarding"], {"trustedDhcpServerIpAddresses": ["10.9.9.9"]})
        rc, out = self.run_sync(jobs=["vlans"])
        self.assertIn("Everything is in sync", out)

    def test_dry_run_changes_nothing(self):
        rc, out = self.run_sync(apply=False)
        self.assertEqual(rc, 0, out)
        self.assertIn("4 change(s)", out)
        self.assertIn("Dry run", out)
        self.assertEqual(len(FakeUniFi.state["onets"]), 2)
        self.assertEqual(self.users()["aa:aa:aa:aa:aa:01"]["name"], "Wall Clock")
        self.assertFalse(any(m in ("POST", "PUT") for m, _ in FakeUniFi.official_calls))
        self.assertFalse(any(m == "POST" for m, _ in FakeUniFi.classic_calls))

    def test_key_refused_on_classic_falls_back_to_login(self):
        FakeUniFi.key_on_classic = False
        self.cfg["unifi"].update(username="u", password="p")
        rc, out = self.run_sync()
        self.assertEqual(rc, 0, out)
        self.assertIn("refused the API key", out)
        self.assertEqual(self.users()["aa:aa:aa:aa:aa:01"]["name"], "clock")
        self.assertIn("Displays", self.onets())                           # official API still used

    def test_key_refused_on_classic_without_password(self):
        FakeUniFi.key_on_classic = False
        with self.assertRaises(s.ApiError) as ctx:
            self.run_sync(apply=False)
        self.assertIn("username/password", str(ctx.exception))

    def test_bad_api_key(self):
        self.cfg["unifi"]["api_key"] = "nope"
        with self.assertRaises(s.ApiError):
            self.run_sync(apply=False, jobs=["vlans"])

    def test_official_api_reads_every_page(self):
        FakeUniFi.state["onets"] += [{"id": f"x{i}", "name": f"extra{i}", "management": "GATEWAY", "vlanId": 100 + i,
                                      "enabled": True, "default": False, "metadata": {"origin": "USER_DEFINED"}}
                                     for i in range(3)]
        with mock.patch.object(s.UniFiOfficial, "PAGE", 2):
            ids = [n["id"] for n in s.UniFiOfficial(self.u_url, "key").networks()]
        self.assertEqual(ids, [uuid_for("lan"), uuid_for("n60"), "x0", "x1", "x2"])

    def test_official_api_asks_for_200_rows_a_page(self):
        # 200 is the most a page holds (the API's limit); its default is 25.
        limits, page = [], FakeUniFi._page

        def spy(handler, rows, query):
            limits.append(parse_qs(query).get("limit"))
            return page(handler, rows, query)
        with mock.patch.object(FakeUniFi, "_page", spy):
            s.UniFiOfficial(self.u_url, "key").networks()
        self.assertEqual(limits, [["200"], ["200"]])         # the sites, then the networks

    def test_no_hosts_entries_is_a_note(self):
        FakeOPNsense.state["hosts"] = []
        rc, out = self.run_sync(apply=False, jobs=["names"])
        self.assertEqual(rc, 0, out)
        self.assertIn("note: OPNsense has no Dnsmasq Hosts entries; no names to copy", out)

    def test_password_only_unifi_os(self):
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}
        rc, out = self.run_sync()
        self.assertEqual(rc, 0, out)
        self.assertIn("needs the official API", out)
        nets = {n["name"]: n for n in FakeUniFi.state["nets"]}
        self.assertEqual(nets["Displays"]["purpose"], "vlan-only")        # classic networks used
        self.assertEqual(nets["Displays"]["vlan"], 75)
        self.assertIn("Sensors", nets)
        self.assertEqual(self.users()["aa:aa:aa:aa:aa:02"]["name"], "office-ap")
        self.assertEqual(FakeUniFi.official_calls, [])
        self.assertGreater(FakeUniFi.csrf_n, 1)                            # each write got a new token

    def test_csrf_token_only_in_the_session_cookie(self):
        # Some UniFi OS builds send no CSRF header: the token is the csrfToken claim of the TOKEN cookie.
        claims = base64.urlsafe_b64encode(json.dumps({"csrfToken": "tok"}).encode()).decode().rstrip("=")
        jwt = f"eyJhbGciOiJIUzI1NiJ9.{claims}.sig"

        for cookie in ("TOKEN", "UOS_TOKEN"):                          # the cookie's name differs by firmware
            with self.subTest(cookie=cookie):
                class JwtUniFi(FakeUniFi):
                    def _handle(self, method, cookie=cookie):
                        if self.path == "/api/auth/login":
                            self._body()
                            return self._send({}, headers=[("Set-Cookie", f"{cookie}={jwt}; Path=/")])
                        return super()._handle(method)

                    def _classic_authed(self, write, cookie=cookie):
                        return f"{cookie}={jwt}" in (self.headers.get("Cookie") or "") and \
                            (not write or self.headers.get("X-CSRF-Token") == "tok")
                srv, url = serve(JwtUniFi)
                self.addCleanup(srv.server_close)
                self.addCleanup(srv.shutdown)
                s.UniFiClassic(url, site="default", api_key=None, username="u", password="p",
                               unifi_os=True).update_client(uuid_for("u1"), {"name": cookie})
                self.assertEqual(self.users()["aa:aa:aa:aa:aa:01"]["name"], cookie)
        for value in ("sess", "a.!!.c", "a.e30.c", "a.bm90IGpzb24.c", f"a.{'W' * 4000}.c"):    # {} and not JSON
            self.assertIsNone(s.jwt_csrf(value), value)

    def test_unifi_devices_are_not_added_as_clients(self):
        # office-ap (aa:..:02) is a reservation UniFi has no client for: an access point here.
        FakeUniFi.state["devices"] = [{"mac": "AA:AA:AA:AA:AA:02", "name": "AP", "type": "uap", "model": "TESTAP1",
                                       "state": 1, "adopted": True}]
        for unifi in ({"url": self.u_url, "api_key": "key"}, {"url": self.u_url, "username": "u", "password": "p"}):
            with self.subTest(unifi=unifi):
                self.cfg["unifi"] = unifi
                FakeUniFi.official_calls, FakeUniFi.classic_calls = [], []
                rc, out = self.run_sync(jobs=["names"])
                self.assertEqual(rc, 0, out)
                self.assertIn("office-ap (aa:aa:aa:aa:aa:02): a UniFi device, not a client; skipped", out)
                self.assertNotIn("aa:aa:aa:aa:aa:02", self.users())
                read = (("GET", f"sites/{FakeUniFi.SITE}/devices") in FakeUniFi.official_calls
                        if "api_key" in unifi else ("GET", "/api/s/default/stat/device-basic") in FakeUniFi.classic_calls)
                self.assertTrue(read)

    def test_failed_device_read_skips_the_creates_only(self):
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}
        FakeUniFi.classic_deny = {"/api/s/default/stat/device-basic"}
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual(rc, 0, out)
        self.assertIn("note: UniFi devices not read, so no clients added: UniFi GET stat/device-basic: HTTP 403", out)
        self.assertNotIn("aa:aa:aa:aa:aa:02", self.users())
        self.assertEqual(self.users()["aa:aa:aa:aa:aa:01"]["name"], "clock")       # the rename went on

    def test_device_reserved_in_two_networks(self):
        FakeOPNsense.state["hosts"].append(opn_host("h3", "clock-workshop", "172.16.80.64", "aa:aa:aa:aa:aa:01"))
        for last_ip, name in (("172.16.75.62", "clock"), ("172.16.80.31", "clock-workshop")):
            FakeUniFi.state["users"][0]["last_ip"] = last_ip
            rc, out = self.run_sync(jobs=["names"])
            self.assertEqual((rc, self.users()["aa:aa:aa:aa:aa:01"]["name"]), (0, name), out)

    def test_connected_device_counts_where_it_is_now(self):
        # Stored: last left the first network, days ago. Connected now: in the second.
        FakeOPNsense.state["hosts"].append(opn_host("h3", "clock-workshop", "172.16.80.64", "aa:aa:aa:aa:aa:01"))
        FakeUniFi.state["users"][0].update(last_ip="172.16.75.62", last_connection_network_name="Displays")
        FakeUniFi.state["connected"] = [unifi_connected("u1", "aa:aa:aa:aa:aa:01", "172.16.80.31", "Workshop"),
                                        unifi_connected("u8", "aa:aa:aa:aa:aa:08", "172.16.75.77", "Displays"),
                                        unifi_connected("u7", "aa:aa:aa:aa:aa:07", "172.16.75.78", "Displays")]
        self.cfg["names"] = {"list_unreserved": True}
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual((rc, self.users()["aa:aa:aa:aa:aa:01"]["name"]), (0, "clock-workshop"), out)
        day = time.strftime("%Y-%m-%d", time.localtime(1766700000))
        for mac, ip in (("aa:aa:aa:aa:aa:08", "172.16.75.77"), ("aa:aa:aa:aa:aa:07", "172.16.75.78")):
            self.assertIn(f"note: {mac}: no Hosts entry; last address {ip} on Displays, {day}\n", out)
        self.assertNotIn("aa:aa:aa:aa:aa:07", self.users())                  # never stored: listed, not changed
        # Reserved in two networks: added with the name of the one it is in.
        FakeOPNsense.state["hosts"] += [opn_host("h4", "plug", "172.16.60.78", "aa:aa:aa:aa:aa:07"),
                                        opn_host("h5", "plug-displays", "172.16.75.70", "aa:aa:aa:aa:aa:07")]
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual((rc, self.users()["aa:aa:aa:aa:aa:07"]["name"]), (0, "plug-displays"), out)

    def test_wired_device_in_two_networks_without_a_unifi_gateway(self):
        # UniFi knows no address of a wired client, stored or connected: only its network. The leases are read
        # once, for this device; the run goes the same way when it is off, and is at rest after.
        mac, leases = "02:00:00:00:00:11", ("GET", "dnsmasq/leases/search")
        FakeOPNsense.state["hosts"] += [opn_host("h3", "printer", "172.16.60.31", mac), opn_host("h4", "printer-office", "172.16.85.21", mac)]
        FakeOPNsense.state["leases"] = [opn_lease("172.16.60.31", mac, "*", "vlan060", "Sensors"),
                                        opn_lease("172.16.85.7", "02:00:00:00:00:13", "kiosk", "vlan085", "Office")]
        wired = {"is_wired": True, "last_connection_network_name": "Sensors"}
        FakeUniFi.state["users"].append(unifi_client("u5", mac, **wired))
        FakeUniFi.state["connected"] = [unifi_connected("u5", mac, network="Sensors", is_wired=True)]
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual((rc, self.users()[mac]["name"]), (0, "printer"), out)
        self.assertEqual(FakeOPNsense.calls.count(leases), 1)
        self.assertNotIn("different names", out)
        # Moved and off: its lease is gone, another device's shows where the network's addresses are.
        FakeUniFi.state["connected"] = []
        self.users()[mac]["last_connection_network_name"] = "Office"
        del FakeOPNsense.state["leases"][0]
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual((rc, self.users()[mac]["name"]), (0, "printer-office"), out)
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual((rc, "Everything is in sync." in out), (0, True), out)
        # The leases can't be read: said once, that device waits, the rest of the run goes on.
        FakeOPNsense.state["hosts"] += [opn_host("h5", "scanner", "172.16.60.14", "02:00:00:00:00:14"),
                                        opn_host("h6", "scanner-office", "172.16.85.14", "02:00:00:00:00:14")]
        FakeUniFi.state["users"].append(unifi_client("u6", "02:00:00:00:00:14", **wired))
        self.users()["aa:aa:aa:aa:aa:01"]["name"] = "changed"
        FakeOPNsense.deny, FakeOPNsense.calls = {"dnsmasq/leases/search"}, []
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual((rc, self.users()["aa:aa:aa:aa:aa:01"]["name"], self.users()[mac]["name"]), (0, "clock", "printer-office"), out)
        self.assertRegex(out, r"note: OPNsense leases not read, so wired devices with several names are skipped: "
                              r"OPNsense GET dnsmasq/leases/search: HTTP 403")
        self.assertEqual((FakeOPNsense.calls.count(leases), out.count("different names")), (1, 2), out)
        # Without such a device no lease is read.
        FakeOPNsense.deny = set()
        del FakeOPNsense.state["hosts"][-3:]
        FakeOPNsense.calls = []
        self.assertEqual(self.run_sync(jobs=["names"])[0], 0)
        self.assertNotIn(leases, FakeOPNsense.calls)

    def test_names_the_sync_gave_go_with_their_entries(self):
        self.cfg["names"] = {"clear_names": True}
        self.assertEqual(self.run_sync(jobs=["names"])[0], 0)
        users = self.users()
        self.assertEqual((users["aa:aa:aa:aa:aa:01"]["name"], users["aa:aa:aa:aa:aa:01"]["note"]),
                         ("clock", "#clock unifi-sync:d8198efa"))
        self.assertEqual((users["aa:aa:aa:aa:aa:02"]["name"], users["aa:aa:aa:aa:aa:02"]["note"]),
                         ("office-ap", "unifi-sync:1775c9b8"))
        rc, out = self.run_sync(jobs=["names"])
        self.assertIn("Everything is in sync", out)
        # Both entries go; a third one stays, or the list would be empty.
        FakeOPNsense.state["hosts"] = [opn_host("h9", "plug", "172.16.60.9", "aa:aa:aa:aa:aa:08")]
        self.cfg["max_deletes"] = 1
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual(rc, 2, out)
        self.assertIn("Plan deletes or empties 2 entries (limit 1)", out)
        del self.cfg["max_deletes"]
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual(rc, 0, out)
        users = self.users()
        self.assertEqual((users["aa:aa:aa:aa:aa:01"]["name"], users["aa:aa:aa:aa:aa:01"]["note"]), ("", "#clock"))
        self.assertNotIn("aa:aa:aa:aa:aa:02", users)                       # added by the sync, never connected
        self.assertEqual(users["aa:aa:aa:aa:aa:09"]["name"], "Named by hand")
        self.assertNotIn("note", users["aa:aa:aa:aa:aa:09"])
        self.assertIn("Everything is in sync", self.run_sync(jobs=["names"])[1])
        # Added while create_missing was on, and gone after it is off; UniFi can take long to remove one.
        FakeOPNsense.state["hosts"].append(opn_host("h2", "office-ap", "192.168.1.140", "aa:aa:aa:aa:aa:02"))
        self.assertEqual(self.run_sync(jobs=["names"])[0], 0)
        self.assertIn("aa:aa:aa:aa:aa:02", self.users())
        FakeOPNsense.state["hosts"].pop()
        self.cfg["names"]["create_missing"] = False
        with mock.patch.object(s.Http, "request", autospec=True, side_effect=s.Http.request) as asked:
            rc, out = self.run_sync(jobs=["names"])
        self.assertEqual((rc, "aa:aa:aa:aa:aa:02" in self.users()), (0, False), out)
        self.assertEqual([c.kwargs for c in asked.call_args_list if c.args[2].endswith("/cmd/stamgr")], [{"timeout": 60}])
        # No entry at all can be a bad answer: nothing is cleared.
        FakeOPNsense.state["hosts"] = []
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual((rc, self.users()["aa:aa:aa:aa:aa:08"]["name"]), (0, "plug"), out)

    def test_unreserved_clients_are_listed_only_when_asked(self):
        FakeUniFi.state["users"][2].update(hostname="plug", last_ip="172.16.75.77", last_connection_network_name="Displays")
        day = time.strftime("%Y-%m-%d", time.localtime(FakeUniFi.state["users"][2]["last_seen"]))
        line = f"note: plug (aa:aa:aa:aa:aa:08): no Hosts entry; last address 172.16.75.77 on Displays, {day}\n"
        before = json.dumps(FakeUniFi.state["users"][1:])
        rc, out = self.run_sync(jobs=["names"], apply=False)
        self.assertEqual((rc, "no Hosts entry" in out), (0, False), out)
        self.cfg["names"] = {"list_unreserved": True}
        for i in (1, 2):                                                 # each run, also one with no change
            rc, out = self.run_sync(jobs=["names"])
            self.assertEqual(rc, 0, out)
            self.assertIn(line, out)
            self.assertIn(f"note: Named by hand (aa:aa:aa:aa:aa:09): no Hosts entry; no address known, {day}\n", out)
            self.assertNotIn("aa:aa:aa:aa:aa:01): no Hosts entry", out)
        self.assertIn("Everything is in sync", out)
        self.assertEqual(json.dumps(FakeUniFi.state["users"][1:3]), before)    # a list, never a change
        FakeOPNsense.state["hosts"] = []                                 # no reservation yet: all of them
        rc, out = self.run_sync(jobs=["names"])
        self.assertIn("OPNsense has no Dnsmasq Hosts entries", out)
        self.assertIn(line, out)

    def test_no_device_read_without_creates(self):
        self.cfg["names"] = {"create_missing": False}
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual(rc, 0, out)
        self.assertNotIn(("GET", f"sites/{FakeUniFi.SITE}/devices"), FakeUniFi.official_calls)

    def test_site_by_name_or_id_on_the_classic_api(self):
        FakeUniFi.sites_before = [("abc123", "Office")]
        for site in ("Default", FakeUniFi.SITE, "default"):
            with self.subTest(site=site):
                FakeUniFi.state["users"][0]["name"] = "Wall Clock"
                self.cfg["unifi"] = {"url": self.u_url, "api_key": "key", "site": site}
                rc, out = self.run_sync(jobs=["names"])
                self.assertEqual(rc, 0, out)
                self.assertEqual(self.users()["aa:aa:aa:aa:aa:01"]["name"], "clock")

    def test_site_with_a_space_is_quoted_on_the_classic_api(self):
        # Without a key, unifi.site goes into the path as typed: UniFi answers, not "cannot connect".
        for site in ("My Site", "caf\u00e9", "a/b"):
            with self.subTest(site=site), self.assertRaises(s.ApiError) as ctx:
                s.UniFiClassic(self.u_url, site=site, username="u", password="p", unifi_os=True).known_clients()
            self.assertIn("HTTP 403", str(ctx.exception))
            self.assertNotIn("API key", str(ctx.exception))                     # there is none
        self.assertEqual([p for _, p in FakeUniFi.classic_calls],
                         ["/api/s/My%20Site/rest/user", "/api/s/caf%C3%A9/rest/user", "/api/s/a%2Fb/rest/user"])
        with self.assertRaises(s.ApiError):
            s.UniFiClassic(self.u_url, site="My Site", username="u", password="p", unifi_os=True).client_groups()
        self.assertEqual(FakeUniFi.classic_calls[-1], ("GET", "/v2/api/site/My%20Site/network-members-groups"))

    def test_vlan_limit_follows_the_network_version(self):
        FakeOPNsense.state["vlans"].append(opn_vlan("v4", "igb1", "4005", "High"))
        for version, created in (("10.1.84", True), ("11.1.61", True), ("10.0.162", False), ("", False)):
            with self.subTest(version=version), mock.patch.object(FakeUniFi, "version", version):
                rc, out = self.run_sync(apply=False, jobs=["vlans"])
                self.assertEqual(rc, 0, out)
                self.assertEqual("network 'High' (VLAN 4005" in out, created, out)
                if not created:
                    self.assertIn("VLAN 4005: UniFi takes VLAN 2-4000; skipped", out)

    def test_legacy_self_hosted(self):
        FakeUniFi.mode = "legacy"
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}
        rc, out = self.run_sync()
        self.assertEqual(rc, 0, out)
        self.assertIn("Displays", {n["name"] for n in FakeUniFi.state["nets"]})
        self.assertEqual(self.users()["aa:aa:aa:aa:aa:01"]["name"], "clock")

    def test_classic_network_create_sends_its_group(self):
        # go-unifi sends networkgroup with a VLAN-only network; a server may need it.
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}        # no key: the classic API
        rc, out = self.run_sync(jobs=["vlans"])
        self.assertEqual(rc, 0, out)
        net = next(n for n in FakeUniFi.state["nets"] if n["name"] == "Displays")
        self.assertEqual(net["networkgroup"], "LAN")

    def test_password_sign_in_is_signed_out(self):
        # A run and --check end the session they signed in with; with an API key there is none.
        for mode, path in (("os", "/api/auth/logout"), ("legacy", "/api/logout")):
            for args in ((), ("--apply",), ("--check",)):
                with self.subTest(mode=mode, args=args):
                    FakeUniFi.mode, FakeUniFi.logouts = mode, []
                    cfg = dict(self.cfg, unifi={"url": self.u_url, "username": "u", "password": "p"})
                    rc, out, err = self.run_main(cfg, *args)
                    self.assertEqual(rc, 0, out + err)
                    self.assertEqual(FakeUniFi.logouts, [(path, True)])
        FakeUniFi.mode, FakeUniFi.logouts = "os", []
        rc, out, err = self.run_main(self.cfg)
        self.assertEqual((rc, FakeUniFi.logouts), (0, []), out + err)

    def test_sign_out_errors_are_ignored(self):
        FakeUniFi.logout_status = 500
        cfg = dict(self.cfg, unifi={"url": self.u_url, "username": "u", "password": "p"})
        rc, out, err = self.run_main(cfg, "--apply")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(FakeUniFi.logouts, [("/api/auth/logout", True)])
        self.assertNotIn("logout", out + err)
        classic = s.UniFiClassic("http://127.0.0.1:9", username="u", password="p", unifi_os=True)
        classic.logged_in = True
        classic.logout()                                    # nothing listens there: no error either

    @staticmethod
    def sessions(*effects):
        """Sign-ins for main to sign out (the last first): each records its logout's timeout, then runs its effect."""
        timeouts: list = []

        class Session:
            def __init__(self, effect):
                self.effect = effect

            def logout(self, timeout=10):
                timeouts.append(timeout)
                if self.effect:
                    self.effect()
        return [Session(e) for e in effects], timeouts

    def test_sigterm_during_the_sign_out_is_reported(self):
        # The sign-out after the run (up to 10 s a read) still has main's handler: a SIGTERM there is
        # reported as one in the run, once, and the other sessions are still signed out.
        guard = self.sigterm_guard()
        for result, want_rc, want in ((0, 0, {"/hc": "ok"}),
                                      (s.ApiError("boom"), 143,
                                       {p: "boom; then stopped by SIGTERM (time limit or stop)"
                                        for p in ("/hc/fail", "/sync-topic")}),
                                      (ValueError("mac\x1b"), 143,
                                       {p: "unexpected ValueError: mac?; then stopped by SIGTERM (time limit or stop)"
                                        for p in ("/hc/fail", "/sync-topic")})):
            with self.subTest(result=result):
                FakeAlerts.got = []
                sessions, timeouts = self.sessions(None, lambda: signal.raise_signal(signal.SIGTERM))

                def run(*a, result=result, sessions=sessions, **k):
                    s.SESSIONS.extend(sessions)
                    if isinstance(result, Exception):
                        raise result
                    return result
                with mock.patch.object(s, "run", run):
                    rc, out, err = self.run_main(self.with_alerts())
                self.assertEqual(rc, want_rc, out + err)
                self.assertEqual(len(timeouts), 2)
                self.assertEqual({p: b for p, _, b in FakeAlerts.got}, want)
                self.assertEqual(len(FakeAlerts.got), len(want))
                self.assertIs(signal.getsignal(signal.SIGTERM), guard)
                if not isinstance(result, s.ApiError):
                    self.assertNotIn("\x1b", err)                       # stderr filtered as elsewhere
        # A SIGTERM before the run's error is even noted (the finally's first step): reported all the
        # same, and the sign-in still signed out.
        FakeAlerts.got = []
        sessions, timeouts = self.sessions(None)

        class Sys:
            first = True

            def __getattr__(self, name):
                return getattr(sys, name)

            def exc_info(self):
                if Sys.first:
                    Sys.first = False
                    raise s.Terminated()
                return sys.exc_info()

        def failing(*a, **k):
            s.SESSIONS.extend(sessions)
            raise s.ApiError("boom")
        with mock.patch.object(s, "run", failing), mock.patch.object(s, "sys", Sys()):
            rc, out, err = self.run_main(self.with_alerts())
        self.assertEqual(rc, 143, out + err)
        self.assertIn("error: boom; then stopped by SIGTERM (time limit or stop)\n", err)   # from its context
        self.assertEqual({p: b for p, _, b in FakeAlerts.got},
                         {p: "boom; then stopped by SIGTERM (time limit or stop)" for p in ("/hc/fail", "/sync-topic")})
        self.assertIs(signal.getsignal(signal.SIGTERM), guard)
        self.assertEqual(timeouts, [10])
        # The same SIGTERM while a Ctrl-C unwinds: the sign-out keeps the short wait of a Ctrl-C.
        Sys.first = True
        sessions, timeouts = self.sessions(None)

        def ctrl_c(*a, **k):
            s.SESSIONS.extend(sessions)
            raise KeyboardInterrupt
        with mock.patch.object(s, "run", ctrl_c), mock.patch.object(s, "sys", Sys()):
            rc, out, err = self.run_main(self.with_alerts())
        self.assertEqual(rc, 143, out + err)
        self.assertEqual(timeouts, [2])
        self.assertIn("error: stopped by SIGTERM (time limit or stop)\n", err)     # a Ctrl-C is no error to say

        # A Ctrl-C in the sign-out after an ok run: the sessions left get a Ctrl-C's short sign-out, and
        # the Ctrl-C ends it: no alert, the handler given back.
        def ctrl_c_in_logout():
            raise KeyboardInterrupt
        FakeAlerts.got = []
        sessions, timeouts = self.sessions(None, ctrl_c_in_logout, None)

        def ok(*a, **k):
            s.SESSIONS.extend(sessions)
            return 0
        with mock.patch.object(s, "run", ok), self.assertRaises(KeyboardInterrupt):
            self.run_main(self.with_alerts())
        self.assertEqual(timeouts, [10, 10, 2])
        self.assertEqual(FakeAlerts.got, [])
        self.assertIs(signal.getsignal(signal.SIGTERM), guard)
        # A SIGTERM while the run itself unwinds a Ctrl-C: the first sign-out is a Ctrl-C's too.
        sessions, timeouts = self.sessions(None)

        def term_on_ctrl_c(*a, **k):
            s.SESSIONS.extend(sessions)
            try:
                raise KeyboardInterrupt
            except KeyboardInterrupt:
                raise s.Terminated()                    # its __context__: the Ctrl-C
        with mock.patch.object(s, "run", term_on_ctrl_c):
            rc, out, err = self.run_main(self.with_alerts())
        self.assertEqual(rc, 143, out + err)
        self.assertEqual(timeouts, [2])

    def test_sign_out_after_ctrl_c_is_short_and_a_second_one_ends_it(self):
        # After Ctrl-C each sign-out waits 2 s a step; a second Ctrl-C there stops signing out without a
        # traceback of its own: --setup still ends with 130, a run and --check with the first Ctrl-C.
        def second_ctrl_c():
            raise KeyboardInterrupt("second")
        for mode in ("setup", "check", "run"):
            with self.subTest(mode=mode):
                sessions, timeouts = self.sessions(None, second_ctrl_c, None)

                def stopped(*a, mode=mode, sessions=sessions, **k):
                    s.SESSIONS.extend(sessions)
                    if mode == "setup":
                        return 130                  # setup caught the Ctrl-C: "Setup stopped; nothing written."
                    raise KeyboardInterrupt("first")
                args = {"setup": ["--setup"], "check": ["--check"], "run": []}[mode]
                with mock.patch.object(s, mode, stopped):
                    if mode == "setup":
                        self.assertEqual(self.run_main(self.cfg, *args)[0], 130)
                    else:
                        with self.assertRaises(KeyboardInterrupt) as ctx:
                            self.run_main(self.cfg, *args)
                        self.assertEqual(str(ctx.exception), "first")
                self.assertEqual(timeouts, [2, 2])
                self.assertEqual(s.SESSIONS, [])

    def test_missing_credentials(self):
        self.cfg["unifi"] = {"url": self.u_url}
        with self.assertRaises(s.ConfigError):
            self.run_sync()

    def test_aliases_when_switched_on(self):
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        rc, out = self.run_sync()
        self.assertEqual(rc, 0, out)
        self.assertEqual(FakeOPNsense.state["aliases"][0]["name"], "unifi_clock")
        self.assertIn(("POST", "firewall/alias/reconfigure"), FakeOPNsense.calls)
        # Then one alias gains a MAC and a stale one is emptied.
        FakeUniFi.state["users"][1]["note"] = "#clock"
        FakeOPNsense.state["aliases"].append({"uuid": "a9", "name": "unifi_old", "type": "mac",
                                              "content": "aa:aa:aa:aa:aa:07", "description": s.ALIAS_MARK})
        FakeOPNsense.calls = []
        rc, out = self.run_sync(jobs=["aliases"])
        self.assertEqual(rc, 0, out)
        aliases = {a["name"]: a for a in FakeOPNsense.state["aliases"]}
        self.assertEqual(sorted(aliases["unifi_clock"]["content"].split("\n")), ["aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:09"])
        self.assertEqual(aliases["unifi_old"]["content"], "")
        self.assertIn(("POST", "firewall/alias/set_item/a9"), FakeOPNsense.calls)
        self.assertIn(("POST", "firewall/alias/reconfigure"), FakeOPNsense.calls)
        rc, out = self.run_sync(jobs=["aliases"])
        self.assertIn("Everything is in sync", out)

    def test_failed_change_still_reloads_what_was_saved(self):
        # The first alias is saved, the second fails: the saved one must still go live,
        # because the next run sees nothing left to do for it.
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        FakeUniFi.state["users"][1]["note"] = "#sensors"
        FakeOPNsense.state["aliases"] = [{"uuid": "a1", "name": "unifi_sensors", "type": "mac", "content": "",
                                          "description": s.ALIAS_MARK}]
        FakeOPNsense.fail_paths = {"firewall/alias/set_item/a1"}
        with self.assertRaises(s.ApiError):
            self.run_sync(jobs=["aliases"])
        self.assertEqual(FakeOPNsense.state["aliases"][1]["name"], "unifi_clock")
        self.assertIn(("POST", "firewall/alias/reconfigure"), FakeOPNsense.calls)

    def test_failed_reload_is_an_error(self):
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        FakeOPNsense.reload_answer = {"status": "failed", "status_msg": 'Service "x" failed to reload.'}
        with self.assertRaises(s.ApiError) as ctx:
            self.run_sync(jobs=["aliases"])
        self.assertIn('Service "x" failed to reload.', str(ctx.exception))

    def test_refused_alias_write_is_not_reloaded(self):
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        FakeOPNsense.fail_paths = {"firewall/alias/add_item"}
        with self.assertRaises(s.ApiError):
            self.run_sync(jobs=["aliases"])
        self.assertIn(("POST", "firewall/alias/add_item"), FakeOPNsense.calls)
        self.assertNotIn(("POST", "firewall/alias/reconfigure"), FakeOPNsense.calls)

    def test_old_direction_dnsmasq_stopped_after_the_reload_is_an_error(self):
        # The reload answers "ok" also when Dnsmasq did not start again.
        for answer, fails in (({"status": "stopped"}, True), ({"status": "disabled"}, False), ({}, False), (["stopped"], False)):
            with self.subTest(answer=answer), mock.patch.object(FakeOPNsense, "dnsmasq_status", answer):
                self.cfg["names"] = {"direction": "unifi_to_opnsense", "domain": "home.arpa"}
                FakeOPNsense.state["hosts"] = [FakeOPNsense.state["hosts"][0]]
                FakeOPNsense.calls = []
                if fails:
                    with self.assertRaises(s.ApiError) as ctx:
                        self.run_sync(jobs=["names"])
                    self.assertIn("Dnsmasq is not running after the reload", str(ctx.exception))
                else:
                    rc, out = self.run_sync(jobs=["names"])
                    self.assertEqual(rc, 0, out)
                    self.assertEqual("Dnsmasq is switched off" in out, answer == {"status": "disabled"}, out)
                self.assertIn(("GET", "dnsmasq/service/status"), FakeOPNsense.calls)

    def test_alias_reload_message_is_a_warning(self):
        # OPNsense reports problems of any alias here, also ones made by hand; the changes are saved.
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        for code in (200, 500):
            with self.subTest(code=code):
                FakeOPNsense.state["aliases"] = []                    # something to create, so a reload
                FakeOPNsense.reload_answer = {"errorMessage": "Alias hand_made: download failed",
                                              "errorTitle": "Alias"}
                FakeOPNsense.reload_code = code
                err = io.StringIO()
                with redirect_stderr(err):
                    rc, out = self.run_sync(jobs=["aliases"])
                self.assertEqual(rc, 0, out + err.getvalue())
                self.assertIn("warning: OPNsense alias reload: Alias hand_made: download failed", err.getvalue())
        # A PHP error or a missing endpoint is no message about an alias: the reload failed (api.php).
        for code, answer in ((500, {"errorMessage": "Unexpected error, check log for details"}),
                             (404, {"errorMessage": "Endpoint not found"})):
            with self.subTest(code=code):
                FakeOPNsense.state["aliases"] = []
                FakeOPNsense.reload_answer, FakeOPNsense.reload_code = answer, code
                with redirect_stderr(io.StringIO()), self.assertRaises(s.ApiError) as ctx:
                    self.run_sync(jobs=["aliases"])
                self.assertIn(answer["errorMessage"], str(ctx.exception))

    def test_alias_reload_warning_with_the_output_gone(self):
        # run.sh's logger gone: the warning must not end the run with a BrokenPipeError.
        class Gone(io.StringIO):
            def write(self, text):
                raise BrokenPipeError(32, "Broken pipe")
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        FakeOPNsense.state["aliases"] = []
        FakeOPNsense.reload_answer = {"errorMessage": "Alias hand_made: download failed", "errorTitle": "Alias"}
        with redirect_stderr(Gone()):
            rc, out = self.run_sync(jobs=["aliases"])
        self.assertEqual(rc, 0, out)

    def test_emptied_alias_counts_as_a_delete(self):
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        self.cfg["max_deletes"] = 0
        FakeOPNsense.state["aliases"] = [{"uuid": "a1", "name": "unifi_old", "type": "mac",
                                          "content": "aa:aa:aa:aa:aa:09", "description": s.ALIAS_MARK}]
        rc, out = self.run_sync(jobs=["aliases"])
        self.assertEqual(rc, 2, out)
        self.assertIn("limit 0", out)
        self.assertEqual(FakeOPNsense.state["aliases"][0]["content"], "aa:aa:aa:aa:aa:09")

    def test_emptying_every_managed_alias_stops(self):
        # Two or more managed aliases with devices, all emptied at once: a bad UniFi answer, not a change.
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        self.cfg["max_deletes"] = 100
        FakeOPNsense.state["aliases"] = [
            {"uuid": f"a{i}", "name": f"unifi_old{i}", "type": "mac", "content": f"aa:aa:aa:aa:aa:0{i}",
             "description": s.ALIAS_MARK} for i in (5, 6)]
        rc, out = self.run_sync(jobs=["aliases"])
        self.assertEqual(rc, 2, out)
        self.assertIn("Plan empties every managed alias (2). Re-run with --force if that is intended.", out)
        self.assertEqual(FakeOPNsense.state["aliases"][0]["content"], "aa:aa:aa:aa:aa:05")
        rc, out = self.run_sync(jobs=["aliases"], force=True)
        self.assertEqual(rc, 0, out)
        self.assertEqual(FakeOPNsense.state["aliases"][0]["content"], "")
        # One managed alias with devices: the delete limit's case, not this one.
        FakeOPNsense.state["aliases"][0]["content"] = "aa:aa:aa:aa:aa:05"
        rc, out = self.run_sync(jobs=["aliases"])
        self.assertEqual(rc, 0, out)

    def test_a_new_alias_is_no_delete(self):
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        self.cfg["max_deletes"] = 0
        rc, out = self.run_sync(jobs=["aliases"], apply=False)
        self.assertEqual(rc, 0, out)
        self.assertIn("create MAC alias unifi_clock", out)

    def test_alias_losing_more_than_half_counts_as_a_delete(self):
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        self.cfg["max_deletes"] = 0
        for content, stops in (("AA:AA:AA:AA:AA:01,aa:aa:aa:aa:aa:07,aa:aa:aa:aa:aa:08", True),   # 2 of 3 gone
                               ("aa:aa:aa:aa:aa:01,aa:aa:aa:aa:aa:07", False)):                   # 1 of 2
            with self.subTest(content=content):
                FakeOPNsense.state["aliases"] = [{"uuid": "a1", "name": "unifi_clock", "type": "mac",
                                                  "content": content, "description": s.ALIAS_MARK}]
                rc, out = self.run_sync(jobs=["aliases"], apply=False)
                self.assertEqual(rc, 2 if stops else 0, out)
                self.assertEqual("Plan deletes or empties 1 entries (limit 0)" in out, stops, out)

    def test_refuses_on_no_unifi_networks(self):
        FakeUniFi.state["onets"] = []
        rc, out = self.run_sync(jobs=["vlans"])
        self.assertEqual(rc, 2, out)
        self.assertIn("no networks", out)
        self.assertEqual(FakeUniFi.state["onets"], [])

    def test_explicitly_requested_but_switched_off_job_is_reported(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = s.run(self.cfg, ["vlans", "aliases"], do_apply=False, force=False, explicit_jobs=True)
        self.assertEqual(rc, 0)                     # aliases alone: no job to run (an error)
        self.assertIn("switched off in the config, skipped: aliases", out.getvalue())

    def test_refuses_on_empty_unifi_when_naming_in_unifi(self):
        # OPNsense -> UniFi: an empty client list must not turn every Hosts entry into a new UniFi client.
        FakeUniFi.state["users"] = []
        with self.assertRaisesRegex(s.ApiError, "^names: UniFi returned no clients at all: not done"):
            self.run_sync(jobs=["names"])
        self.assertEqual(FakeUniFi.state["users"], [])
        self.assertFalse(any(m == "POST" for m, _ in FakeUniFi.classic_calls))

    def test_change_limit(self):
        self.cfg["max_changes"] = 2
        stops = []
        with redirect_stdout(io.StringIO()):
            rc = s.run(self.cfg, ["vlans", "names"], do_apply=True, force=False, stops=stops)
        self.assertEqual(rc, 2)
        self.assertTrue(stops and "limit 2" in stops[0])
        self.assertEqual(len(FakeUniFi.state["onets"]), 2)                # nothing applied
        rc, out = self.run_sync(force=True)
        self.assertEqual(rc, 0, out)

    def test_default_change_limit(self):
        # No max_changes in the config: 50 changes go through, 51 stop.
        before = len(FakeUniFi.state["users"])
        for n, rc_wanted in ((51, 2), (50, 0)):
            with self.subTest(n=n):
                FakeOPNsense.state["hosts"] = [opn_host(f"h{i}", f"dev{i}", f"172.16.7.{i}", f"aa:bb:cc:00:00:{i:02x}")
                                               for i in range(n)]
                rc, out = self.run_sync(jobs=["names"])
                self.assertEqual(rc, rc_wanted, out)
                self.assertEqual("limit 50" in out, rc_wanted == 2, out)
                self.assertEqual(len(FakeUniFi.state["users"]), before + (n if rc_wanted == 0 else 0))

    def test_default_delete_limit(self):
        # No max_deletes in the config: 10 emptied aliases go through, 11 stop. unifi_clock stays
        # filled, so the brake for emptying every managed alias isn't what stops it.
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        for n, rc_wanted in ((11, 2), (10, 0)):
            with self.subTest(n=n):
                clock = {"uuid": "clock", "name": "unifi_clock", "type": "mac", "content": "aa:aa:aa:aa:aa:01",
                         "description": s.ALIAS_MARK}
                FakeOPNsense.state["aliases"] = [clock] + [
                    {"uuid": f"a{i}", "name": f"unifi_old{i}", "type": "mac", "content": "aa:aa:aa:aa:aa:07",
                     "description": s.ALIAS_MARK} for i in range(n)]
                rc, out = self.run_sync(jobs=["aliases"])
                self.assertEqual(rc, rc_wanted, out)
                self.assertEqual("limit 10" in out, rc_wanted == 2, out)
                emptied = [a for a in FakeOPNsense.state["aliases"] if a["name"].startswith("unifi_old")
                           and not a["content"]]
                self.assertEqual(len(emptied), 0 if rc_wanted else n)

    def test_direction_not_read_when_names_is_off(self):
        self.cfg["names"] = {"enabled": False, "direction": "sideways", "name_from": "nick"}
        rc, out = self.run_sync(apply=False)
        self.assertEqual(rc, 0, out)

    def test_old_direction_stops_on_an_empty_host_model(self):
        self.cfg["names"] = {"direction": "unifi_to_opnsense", "domain": "home.arpa"}
        FakeOPNsense.state["hosts"] = [FakeOPNsense.state["hosts"][0]]
        real = s.OPNsense._call

        for answer in ({}, {"host": None}, {"host": ["x"]}, "<html>proxy</html>", [{"host": {}}]):
            with self.subTest(answer=answer):
                FakeOPNsense.calls.clear()

                def no_host(opn, method, path, body=None, answer=answer):
                    return answer if path == "dnsmasq/settings/get_host" else real(opn, method, path, body)
                stops: list = []
                with mock.patch.object(s.OPNsense, "_call", no_host), redirect_stdout(io.StringIO()) as out:
                    rc = s.run(self.cfg, ["names"], do_apply=True, force=False, stops=stops)
                self.assertEqual(rc, 2, out.getvalue())
                self.assertTrue(stops and "lacks fields ['host', 'domain', 'ip', 'hwaddr', 'descr']" in stops[0],
                                stops)
                self.assertNotIn(("POST", "dnsmasq/settings/add_host"), FakeOPNsense.calls)

    def test_old_direction_still_works(self):
        self.cfg["names"] = {"direction": "unifi_to_opnsense", "domain": "home.arpa"}
        FakeOPNsense.state["hosts"] = [FakeOPNsense.state["hosts"][0]]
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual(rc, 0, out)
        hosts = {h["host"]: h for h in FakeOPNsense.state["hosts"]}
        self.assertEqual(hosts["wall-clock"]["ip"], "172.16.75.62")
        self.assertIn("router", hosts)                                     # manual entry untouched
        self.assertIn(("POST", "dnsmasq/service/reconfigure"), FakeOPNsense.calls)

    def old_direction_hosts(self):
        """The hand-made entry, one of ours with an old IP, one of ours for a MAC no client has."""
        self.cfg["names"] = {"direction": "unifi_to_opnsense", "domain": "home.arpa"}
        FakeOPNsense.state["hosts"] = [
            FakeOPNsense.state["hosts"][0],
            {"uuid": "m1", "host": "wall-clock", "domain": "home.arpa", "ip": "172.16.75.99",
             "hwaddr": "aa:aa:aa:aa:aa:01", "descr": s.HOST_MARK + "aa:aa:aa:aa:aa:01"},
            {"uuid": "m7", "host": "gone", "domain": "home.arpa", "ip": "192.168.1.7",
             "hwaddr": "aa:aa:aa:aa:aa:07", "descr": s.HOST_MARK + "aa:aa:aa:aa:aa:07"}]
        FakeOPNsense.state["leases"].insert(0, {"address": "192.168.1.50", "hwaddr": "aa:aa:aa:aa:aa:05",
                                                "hostname": "no-client"})

    def test_old_direction_updates_and_removes_its_hosts(self):
        self.old_direction_hosts()
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual(rc, 0, out)
        hosts = {h["uuid"]: h for h in FakeOPNsense.state["hosts"]}
        self.assertEqual(set(hosts), {"m1", uuid_for("manual")})           # updated in place; the stale one gone
        self.assertEqual(hosts["m1"]["ip"], "172.16.75.62")
        self.assertIn(("POST", "dnsmasq/settings/set_host/m1"), FakeOPNsense.calls)
        self.assertIn(("POST", "dnsmasq/settings/del_host/m7"), FakeOPNsense.calls)
        self.assertIn(("POST", "dnsmasq/service/reconfigure"), FakeOPNsense.calls)
        rc, out = self.run_sync(jobs=["names"])
        self.assertIn("Everything is in sync", out)

    def test_old_direction_delete_limit(self):
        self.old_direction_hosts()
        self.cfg["max_deletes"] = 0
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual(rc, 2, out)
        self.assertIn("limit 0", out)
        self.assertIn("m7", {h["uuid"] for h in FakeOPNsense.state["hosts"]})

    def test_old_direction_host_model_lacks_fields(self):
        self.old_direction_hosts()
        FakeOPNsense.host_fields = ("host", "domain", "ip", "descr")
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual(rc, 2, out)
        self.assertIn("lacks fields ['hwaddr']", out)
        writes = ("dnsmasq/settings/add_host", "dnsmasq/settings/set_host/", "dnsmasq/settings/del_host/")
        self.assertFalse(any(p.startswith(writes) for _, p in FakeOPNsense.calls), FakeOPNsense.calls)

    def test_cannot_connect(self):
        self.cfg["opnsense"]["url"] = "http://127.0.0.1:9"                 # nothing listens there
        with self.assertRaises(s.ApiError) as ctx:
            self.run_sync(apply=False)
        self.assertIn("cannot connect", str(ctx.exception))

    def test_a_server_that_never_answers_times_out(self):
        answer = threading.Event()

        class Slow(Quiet):
            def do_GET(self):
                answer.wait(10)                    # then closes without an answer
        srv, url = serve(Slow)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.addCleanup(answer.set)
        with self.assertRaises(s.ApiError) as ctx:
            s.Http(url, timeout=0.2).request("GET", "/")
        self.assertIn("no answer: timed out", str(ctx.exception))
        http = s.Http(url)                          # nor a connection in time
        with mock.patch.object(http.opener, "open", side_effect=urllib.error.URLError(TimeoutError("timed out"))), \
                self.assertRaisesRegex(s.Unreachable, "cannot connect: <urlopen error timed out>"):
            http.request("GET", "/")

    # ---- main(): config file, exit codes, alerts

    def test_main_success_pings_healthchecks_only(self):
        rc, out, err = self.run_main(self.with_alerts(), "--apply")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual([p for p, _, _ in FakeAlerts.got], ["/hc"])

    def test_main_failure_alerts(self):
        cfg = self.with_alerts()
        cfg["unifi"] = dict(cfg["unifi"], api_key="nope")
        cfg["alerts"]["ntfy_token"] = "env:TEST_NTFY_TOKEN"
        with mock.patch.dict(os.environ, {"TEST_NTFY_TOKEN": "t"}):
            rc, _out, _err = self.run_main(cfg, "--only", "vlans")
        self.assertEqual(rc, 1)
        paths = {p: (h, b) for p, h, b in FakeAlerts.got}
        self.assertIn("/hc/fail", paths)
        self.assertIn("/sync-topic", paths)
        self.assertIn("HTTP 401", paths["/sync-topic"][1])
        self.assertEqual(paths["/sync-topic"][0].get("Title"), "unifi-opnsense-sync failed")
        self.assertEqual(paths["/sync-topic"][0].get("Authorization"), "Bearer t")

    def test_main_failure_ntfy_alert_is_tagged_high_priority(self):
        cfg = self.with_alerts()
        cfg["unifi"] = dict(cfg["unifi"], api_key="nope")
        rc, _out, _err = self.run_main(cfg, "--only", "vlans")
        self.assertEqual(rc, 1)
        headers = {p: h for p, h, _ in FakeAlerts.got}["/sync-topic"]
        self.assertEqual((headers.get("Tags"), headers.get("Priority")), ("warning", "high"))

    def test_main_unknown_job_alerts(self):
        rc, out, err = self.run_main(self.with_alerts(), "--only", "vlans,bogus")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("error: unknown job(s): bogus", err)
        self.assertIn("unknown job(s): bogus", {p: b for p, _, b in FakeAlerts.got}.get("/sync-topic", ""))

    def test_long_alert_text_is_cut(self):
        s.send_alerts(self.with_alerts(), False, "x" * 20000)
        self.assertEqual({p: len(b) for p, _, b in FakeAlerts.got}, {"/hc/fail": 10000, "/sync-topic": 4000})

    def test_ntfy_text_is_cut_by_bytes(self):
        # ntfy's limit is in bytes (4096): a longer text becomes an attachment. No character cut in two.
        s.send_alerts(self.with_alerts(), False, "x" + "\u00e9" * 5000)
        body = {p: b for p, _, b in FakeAlerts.got}["/sync-topic"]
        self.assertEqual(body, "x" + "\u00e9" * 1999)

    def test_main_alert_setting_unset_skips_that_alert_only(self):
        # One unset variable in [alerts] stops its own alert; the other still goes.
        os.environ.pop("SURELY_UNSET_43", None)
        for unset, other, name, sent in (("ntfy_url", "healthchecks_url", "ntfy", "/hc/fail"),
                                         ("healthchecks_url", "ntfy_url", "healthchecks", "/hc")):
            with self.subTest(unset=unset):
                FakeAlerts.got = []
                cfg = dict(self.cfg, alerts={unset: "env:SURELY_UNSET_43", other: self.a_url + "/hc"})
                cfg["unifi"] = dict(cfg["unifi"], api_key="nope")
                rc, out, err = self.run_main(cfg, "--only", "vlans")
                self.assertEqual(rc, 1, out + err)
                self.assertIn(f"warning: {name} alert not sent: config refers to environment variable "
                              "SURELY_UNSET_43", err)
                self.assertEqual([p for p, _, _ in FakeAlerts.got], [sent])

    def test_main_unexpected_error_alerts(self):
        with mock.patch.object(s, "run", side_effect=KeyError("x")):
            rc, out, err = self.run_main(self.with_alerts())
        self.assertEqual(rc, 1, out + err)
        self.assertIn("error: unexpected KeyError", err)
        paths = {p: b for p, _, b in FakeAlerts.got}
        self.assertIn("/hc/fail", paths)
        self.assertIn("unexpected KeyError", paths.get("/sync-topic", ""))

    def test_main_check_unexpected_error_is_one_line_no_alert(self):
        FakeAlerts.got = []
        with mock.patch.object(s, "check", side_effect=KeyError("x")):
            rc, out, err = self.run_main(self.with_alerts(), "--check")
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(err, "error: unexpected KeyError: 'x'\n")
        self.assertEqual(FakeAlerts.got, [])

    def test_main_alert_goes_when_the_output_is_gone(self):
        # run.sh's logger gone: a print to the closed pipe must not stop the alert.
        class Gone(io.StringIO):
            def write(self, text):
                raise BrokenPipeError(32, "Broken pipe")
        alerts = self.with_alerts()
        warned = dict(alerts, alerts={"healthchecks_url": "env:SURELY_UNSET_44", "ntfy_url": self.a_url + "/topic"})
        for cfg, error, sent in ((alerts, s.ApiError("x"), "/hc/fail"), (alerts, KeyError("x"), "/hc/fail"),
                                 (alerts, BrokenPipeError(32, "Broken pipe"), "/hc/fail"),
                                 (warned, s.ApiError("x"), "/topic")):       # after a warning
            with self.subTest(error=error, sent=sent), tempfile.TemporaryDirectory() as d:
                FakeAlerts.got = []
                path = os.path.join(d, "config.toml")
                with open(path, "w") as f:
                    f.write(to_toml(cfg))
                with mock.patch.object(s, "run", side_effect=error), redirect_stdout(Gone()), \
                        redirect_stderr(Gone()):
                    rc = s.main(["-c", path])
                self.assertEqual(rc, 1)
                self.assertIn(sent, [p for p, _, _ in FakeAlerts.got])

    def test_main_safety_stop_alerts_with_reason(self):
        cfg = self.with_alerts()
        cfg["max_changes"] = 1
        rc, _out, _err = self.run_main(cfg)
        self.assertEqual(rc, 2)
        body = {p: b for p, _, b in FakeAlerts.got}["/sync-topic"]
        self.assertIn("limit 1", body)

    def test_main_alert_server_down_does_not_crash(self):
        cfg = dict(self.cfg, alerts={"healthchecks_url": "http://127.0.0.1:9/hc"})
        rc, out, err = self.run_main(cfg)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("alert to 127.0.0.1:9 failed", err)

    def test_main_missing_env_secret(self):
        cfg = dict(self.cfg, opnsense=dict(self.cfg["opnsense"], key="env:SURELY_NOT_SET_42"))
        rc, _out, err = self.run_main(cfg)
        self.assertEqual(rc, 1)
        self.assertIn("SURELY_NOT_SET_42", err)

    def test_main_bad_config_path(self):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as d, redirect_stdout(out), redirect_stderr(err):
            rc = s.main(["-c", d])                          # a folder: not the missing-file text
        self.assertEqual(rc, 1)
        self.assertIn("cannot read config", err.getvalue())

    def test_main_config_not_utf8_is_an_error_not_a_traceback(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.toml")
            with open(path, "wb") as f:
                f.write(to_toml(self.cfg).encode() + b"# caf\xe9\n")
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = s.main(["-c", path])
        self.assertEqual(rc, 1)
        self.assertEqual(err.getvalue(), f"error: cannot read config {path}: not UTF-8\n")

    def test_main_config_tomllib_cannot_read_is_an_error_not_a_traceback(self):
        # Besides TOMLDecodeError, tomllib raises ValueError (int's digit limit) and RecursionError.
        for text, why in (("max_deletes = " + "1" * 4301, "Exceeds the limit"),
                          ("x = " + "[" * 1000 + "]" * 1000, "maximum recursion depth")):
            with self.subTest(why=why), tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "config.toml")
                with open(path, "w") as f:
                    f.write(text + "\n" + to_toml(self.cfg))
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = s.main(["-c", path])
                self.assertEqual(rc, 1)
                self.assertTrue(err.getvalue().startswith(f"error: cannot read config {path}: "), err.getvalue())
                self.assertIn(why, err.getvalue())

    def test_main_output_keeps_its_order_through_a_pipe(self):
        # Under systemd and run.sh stdout is a pipe: the plan lines must not come after the error.
        cfg = dict(self.cfg, unifi=dict(self.cfg["unifi"], url="http://127.0.0.1:9"))
        script = os.path.join(SRC, "unifi_opnsense_sync.py")
        env = {k: v for k, v in os.environ.items() if k != "PYTHONUNBUFFERED"}
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.toml")
            with open(path, "w") as f:
                f.write(to_toml(cfg))
            done = subprocess.run([sys.executable, script, "-c", path, "--only", "names,aliases"], env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60,
                                  check=False)
        lines = done.stdout.splitlines()
        self.assertEqual(done.returncode, 1, done.stdout)
        note = lines.index("note: switched off in the config, skipped: aliases")
        error = next(i for i, x in enumerate(lines) if x.startswith("error: "))
        self.assertLess(note, error, done.stdout)

    def test_exit_status_kept_when_the_output_is_gone(self):
        # run.sh's logger gone: Python's flush at exit must not turn main's status into 120.
        script = SRC
        said = ("import sys; sys.path.insert(0, sys.argv[1]); import unifi_opnsense_sync as s; "
                "sys.stdout.reconfigure(line_buffering=True); s.say('applying: x'); sys.exit(int(sys.argv[2]))")
        cfg = dict(self.cfg, unifi=dict(self.cfg["unifi"], url="http://127.0.0.1:9"))
        env = {k: v for k, v in os.environ.items() if k != "PYTHONUNBUFFERED"}
        main_py = os.path.join(script, "unifi_opnsense_sync.py")
        with tempfile.TemporaryDirectory() as d:
            path, good = os.path.join(d, "config.toml"), os.path.join(d, "good.toml")
            with open(path, "w") as f:
                f.write(to_toml(cfg))
            with open(good, "w") as f:                          # the fake servers: the run itself ends 0
                f.write(to_toml(self.cfg))
            for args, rc in (((sys.executable, "-c", said, script, "0"), 0),
                             ((sys.executable, main_py, "-c", good), 0),            # a dry run goes on
                             ((sys.executable, main_py, "-c", good, "--check"), 0),
                             ((sys.executable, main_py, "--setup", "-c", path, "--env-file", path), 1),
                             ((sys.executable, "-c", said, script, "2"), 2),
                             ((sys.executable, os.path.join(script, "unifi_opnsense_sync.py"), "-c", path,
                               "--only", "names,aliases"), 1),
                             ((sys.executable, os.path.join(script, "unifi_opnsense_sync.py"), "--nope"), 64),
                             ((sys.executable, os.path.join(script, "unifi_opnsense_sync.py"), "-c",
                               os.path.join(d, "missing.toml")), 1)):
                with self.subTest(args=args[2:]):
                    r, w = os.pipe()
                    os.close(r)                                 # the reader is gone before the first line
                    try:
                        done = subprocess.run(args, stdout=w, stderr=w, env=env, timeout=60, check=False)
                    finally:
                        os.close(w)
                    self.assertEqual(done.returncode, rc)
            # Only stdout gone, stderr still read: a plain print's line left in stdout; the run's own
            # error (UniFi unreachable), not the pipe's.
            for args, rc in (((sys.executable, main_py, "--version"), 0),
                             ((sys.executable, main_py, "--help"), 0),
                             ((sys.executable, main_py, "-c", good), 0),
                             ((sys.executable, main_py, "-c", path, "--only", "names,aliases"), 1)):
                with self.subTest(args=args[2:], stderr="read"):
                    r, w = os.pipe()
                    os.close(r)
                    try:
                        done = subprocess.run(args, stdout=w, stderr=subprocess.PIPE, env=env, timeout=60,
                                              check=False)
                    finally:
                        os.close(w)
                    self.assertEqual(done.returncode, rc, done.stderr)
                    self.assertNotIn(b"Exception ignored", done.stderr)
                    self.assertNotIn(b"BrokenPipe", done.stderr)

    def test_full_disk_on_the_output_stops_the_run(self):
        # Not a broken pipe: a run whose lines can't be written stops, and its alert still goes (the
        # error's own line on stderr can't be written either), not an "ok".
        class Full(io.StringIO):
            def write(self, text):
                raise OSError(errno.ENOSPC, "No space left on device")
        cfg = self.with_alerts()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.toml")
            with open(path, "w") as f:
                f.write(to_toml(cfg))
            for err in (io.StringIO(), Full()):
                with self.subTest(stderr=type(err).__name__):
                    FakeAlerts.got = []
                    with redirect_stdout(Full()), redirect_stderr(err):
                        rc = s.main(["-c", path])
                    self.assertEqual(rc, 1)
                    if not isinstance(err, Full):
                        self.assertIn("error: unexpected OSError: [Errno 28] No space left on device", err.getvalue())
                    want = "unexpected OSError: [Errno 28] No space left on device"
                    self.assertEqual({p: b for p, _, b in FakeAlerts.got}, {"/hc/fail": want, "/sync-topic": want})

    def test_full_disk_during_the_reloads_still_runs_both(self):
        # Output failing mid-apply: both reloads still run (saved changes go live), then the run stops.
        class FullFrom(io.StringIO):
            full = False
            def write(self, text):
                FullFrom.full = FullFrom.full or "applied Dnsmasq changes" in text
                if FullFrom.full:
                    raise OSError(errno.ENOSPC, "No space left on device")
                return super().write(text)
        self.cfg["names"] = {"direction": "unifi_to_opnsense", "domain": "home.arpa"}
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        FakeOPNsense.state["hosts"] = [FakeOPNsense.state["hosts"][0]]       # a Dnsmasq entry to add
        with redirect_stdout(FullFrom()), self.assertRaises(OSError):
            s.run(self.cfg, ["names", "aliases"], do_apply=True, force=False)
        paths = [p for _, p in FakeOPNsense.calls]
        self.assertIn("dnsmasq/service/reconfigure", paths)
        self.assertIn("firewall/alias/reconfigure", paths)

    def test_output_that_fails_is_pointed_at_devnull_at_exit(self):
        # A full disk too, not only a reader gone: Python's flush at exit would make the status 120.
        with tempfile.TemporaryFile("w") as f:
            class Failing:
                def flush(self):
                    raise OSError(errno.ENOSPC, "No space left on device")
                def fileno(self):
                    return f.fileno()
            s.to_devnull_if_gone(Failing())
            self.assertEqual(os.fstat(f.fileno()).st_rdev, os.stat(os.devnull).st_rdev)

    def test_main_name_stdout_cannot_encode_is_escaped(self):
        # A Latin-1 locale (Python 3.11): a name it can't show must not fail a run or --check.
        def show(*args, **kwargs):
            print("Caf\u00e9 \U0001f375")
            return 0
        for target, args in (("run", ()), ("check", ("--check",))):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "config.toml")
                with open(path, "w") as f:
                    f.write(to_toml(self.cfg))
                out, err = io.TextIOWrapper(io.BytesIO(), encoding="latin-1"), io.StringIO()
                with mock.patch.object(s, target, show), redirect_stdout(out), redirect_stderr(err):
                    rc = s.main(["-c", path, *args])
                out.flush()
                self.assertEqual(rc, 0, err.getvalue())
                self.assertIn(b"Caf\xe9 \\U0001f375\n", out.buffer.getvalue())

    def test_main_secret_after_env_is_not_shown(self):
        # The secret itself written after "env:": not in the error nor in the alerts.
        cfg = self.with_alerts()
        cfg["opnsense"] = dict(cfg["opnsense"], secret="env:made/up+secret/0123456789")
        for args in ((), ("--check",)):
            with self.subTest(args=args):
                FakeAlerts.got = []
                rc, out, err = self.run_main(cfg, *args)
                self.assertEqual(rc, 1, out + err)
                self.assertIn("error: config: a value starts with env: but no variable name follows", err)
                self.assertNotIn("made/up", out + err + repr(FakeAlerts.got))
                self.assertEqual(bool(FakeAlerts.got), not args)

    def test_main_unset_env_name_shown_only_when_upper_case(self):
        # A token or key of letters and digits after "env:" looks like a name: only OPN_KEY-like ones are shown.
        cfg = self.with_alerts()
        for value, shown in (("tk_abcdefghijklmnopqrstuvwxyz123", False), ("AbCdEfGhIjKlMnOp1234", False),
                             ("OPN_SECRET_UNSET", True)):
            with self.subTest(value=value):
                cfg["opnsense"] = dict(cfg["opnsense"], secret=f"env:{value}")
                FakeAlerts.got = []
                rc, out, err = self.run_main(cfg)
                self.assertEqual(rc, 1, out + err)
                self.assertEqual(value in out + err + repr(FakeAlerts.got), shown, err)
                if not shown:
                    self.assertIn("error: config: a variable after env: is not set "
                                  "(its name isn't shown: it may be the secret)", err)

    def test_main_empty_env_variable_is_named(self):
        # Set but empty (UNIFI_API_KEY= in sync.env): named, not "set api_key" nor the server's HTTP 401.
        # UniFi's only when no sign-in is left: an empty key beside a username + password is no key.
        login = {"username": "u", "password": "p"}
        for section, key, extra in (("opnsense", "key", {}), ("opnsense", "secret", {}), ("unifi", "api_key", {}),
                                    ("unifi", "username", {"api_key": None, "password": "p"}),
                                    ("unifi", "password", {"api_key": None, "username": "u"})):
            for args in ((), ("--check",)):
                with self.subTest(key=f"{section}.{key}", args=args), mock.patch.dict(os.environ, {"T_EMPTY": ""}):
                    sec = {k: v for k, v in dict(self.cfg[section], **extra, **{key: "env:T_EMPTY"}).items()
                           if v is not None}
                    rc, out, err = self.run_main(dict(self.cfg, **{section: sec}), *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn("error: environment variable T_EMPTY is empty", err)
        for key, extra in (("api_key", login), ("username", {}), ("password", {})):
            for args in ((), ("--check",)):
                with self.subTest(key=f"unifi.{key}", other_sign_in=True, args=args), \
                        mock.patch.dict(os.environ, {"T_EMPTY": ""}):
                    unifi = dict(self.cfg["unifi"], **extra, **{key: "env:T_EMPTY"})
                    rc, out, err = self.run_main(dict(self.cfg, unifi=unifi), *args)
                    self.assertNotIn("T_EMPTY", out + err)

    def test_run_refuses_network_below_10_for_vlans(self):
        cfg = self.with_alerts()
        with mock.patch.object(FakeUniFi, "version", "9.5.21"):
            rc, out, err = self.run_main(cfg)
            self.assertEqual(rc, 1, out + err)
            self.assertEqual(err, "error: UniFi Network 9.5.21: the vlans job needs 10.0 or later\n")
            self.assertNotIn(("GET", f"sites/{FakeUniFi.SITE}/networks"), FakeUniFi.official_calls)
            self.assertTrue(FakeAlerts.got)
            rc, out, err = self.run_main(cfg, "--only", "names")
            self.assertEqual(rc, 0, out + err)
        for version in ("10.0.160", "11.1.61", "?"):
            with self.subTest(version=version), mock.patch.object(FakeUniFi, "version", version):
                rc, out, err = self.run_main(self.cfg)
                self.assertEqual(rc, 0, out + err)

    def test_server_text_with_control_characters_shows_question_marks(self):
        # A name from an API must not make fake log lines, or send ESC codes to the terminal.
        FakeOPNsense.state["hosts"][1]["host"] = "clock\nDone.\x1b[2J"
        FakeOPNsense.state["hosts"].append({"uuid": "h3", "host": "new\nDone.\x1b[2J", "ip": "192.168.1.25",
                                            "hwaddr": "aa:aa:aa:aa:aa:03", "descr": ""})
        self.cfg["names"] = {"create_missing": False}             # a note for the one UniFi hasn't seen
        for apply in (False, True):
            with self.subTest(apply=apply):
                rc, out = self.run_sync(apply=apply, jobs=["names"])
                self.assertEqual(rc, 0, out)
                self.assertNotIn("\x1b", out)
                self.assertIn("  - UniFi: name aa:aa:aa:aa:aa:01 'clock?Done.?[2J'", out)
                self.assertIn("note: new?Done.?[2J (aa:aa:aa:aa:aa:03)", out)
                self.assertEqual([x for x in out.splitlines() if x == "Done."], ["Done."] if apply else [])
        self.assertIn("  applying: UniFi: name aa:aa:aa:aa:aa:01 'clock?Done.?[2J'", out)
        self.assertEqual(str(s.ApiError("x\ny\x1b[2J\x9b")), "x?y?[2J?")
        s.send_alerts(self.with_alerts(), False, "error: a\nb\x1b")
        self.assertEqual({b for _, _, b in FakeAlerts.got}, {"error: a?b?"})

    def test_odd_characters_from_a_server_show_as_question_marks(self):
        # A lone surrogate can't be printed (every run would end in UnicodeEncodeError); bidi overrides
        # and line separators change how a line reads. ZWJ (emoji, Indic names) stays.
        name = json.loads('"clock\\ud800"') + "\u202ex\u2066y\u2028z\u2029\u200dok"
        self.assertEqual(s.printable(name), "clock??x?y?z?\u200dok")
        s.printable(name).encode("utf-8")
        FakeOPNsense.state["hosts"][1]["host"] = name
        rc, out = self.run_sync(apply=False, jobs=["names"])
        self.assertEqual(rc, 0, out)
        self.assertIn("'clock??x?y?z?\u200dok'", out)
        out.encode("utf-8")

    def test_secret_with_a_line_break_is_refused_without_showing_it(self):
        # http.client refuses such a header and puts the whole value in its error, then the alert.
        cfg = self.with_alerts()
        cfg["unifi"] = dict(cfg["unifi"], api_key="env:T_UNIFI_KEY")
        with mock.patch.dict(os.environ, {"T_UNIFI_KEY": "SECRETKEY\r"}):
            rc, out, err = self.run_main(cfg, "--only", "vlans")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("environment variable T_UNIFI_KEY holds a line break", err)
        self.assertNotIn("SECRETKEY", out + err + repr(FakeAlerts.got))
        self.assertIn("/sync-topic", {p for p, _, _ in FakeAlerts.got})
        FakeAlerts.got = []
        cfg = dict(self.with_alerts(), unifi=self.cfg["unifi"])
        cfg["alerts"]["ntfy_token"] = "env:T_NTFY_TOKEN"
        cfg["unifi"] = dict(cfg["unifi"], api_key="nope")                  # a failed run: an alert
        with mock.patch.dict(os.environ, {"T_NTFY_TOKEN": "TOKVALUE\n"}):
            rc, out, err = self.run_main(cfg, "--only", "vlans")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("ntfy alert not sent: environment variable T_NTFY_TOKEN holds", err)
        self.assertNotIn("TOKVALUE", out + err + repr(FakeAlerts.got))
        self.assertEqual([p for p, _, _ in FakeAlerts.got], ["/hc/fail"])          # the ping still goes

    def sigterm_guard(self):
        # Without main's own handler, a SIGTERM fails the test instead of killing the test run.
        class Killed(BaseException):
            pass

        def guard(signum, frame):
            raise Killed
        old = signal.signal(signal.SIGTERM, guard)
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        return guard

    def test_check_names_a_requested_job_it_skips(self):
        # As a run does: --check --only aliases, with aliases off, says why there is nothing to check.
        rc, out, _ = self.run_main(self.cfg, "--check", "--only", "aliases")
        self.assertEqual(rc, 1, out)
        self.assertEqual(out, "note  switched off in the config, skipped: aliases\n"
                              "FAIL  no jobs switched on -> switch one on in the config\n")
        rc, out, err = self.run_main(dict(self.cfg, max_deletes=-1), "--check", "--only", "aliases")
        self.assertEqual(rc, 1, out + err)                  # a setting error too: no jobs first, as in run
        self.assertEqual(out, "note  switched off in the config, skipped: aliases\n"
                              "FAIL  no jobs switched on -> switch one on in the config\n")
        self.assertNotIn("max_deletes", err)
        # An --only that names no job: the option is the cause, not the config.
        rc, out, err = self.run_main(self.cfg, "--check", "--only", ",")
        self.assertEqual(rc, 1, out + err)
        self.assertNotIn("switch one on in the config", out)
        self.assertIn("--only names no job", out + err)

    def test_sigterm_during_a_run_alerts_and_exits_143(self):
        guard = self.sigterm_guard()
        self.addCleanup(setattr, s, "_stop_at", None)
        s._stop_at = 0.0                                      # an earlier run's stop, long over
        with mock.patch.object(s, "run", lambda *a, **k: signal.raise_signal(signal.SIGTERM)):
            rc, out, err = self.run_main(self.with_alerts())
        self.assertEqual(rc, 143, out + err)
        self.assertIsNone(s._stop_at)                         # the next run starts with no stop
        self.assertIn("error: stopped by SIGTERM (time limit or stop)", err)
        alerts = {p: b for p, _, b in FakeAlerts.got}
        self.assertEqual(alerts.get("/sync-topic"), "stopped by SIGTERM (time limit or stop)")
        self.assertIn("/hc/fail", alerts)
        self.assertIs(signal.getsignal(signal.SIGTERM), guard)              # put back after the run

    def test_sigterm_during_apply_still_reloads(self):
        # Changes OPNsense has saved go live, also when a second SIGTERM comes during the reload.
        self.sigterm_guard()
        cfg = dict(self.with_alerts(), aliases={"enabled": True, "prefix": "unifi_"})
        reload = s.OPNsense.apply_aliases

        def term_then_reload(opn):
            signal.raise_signal(signal.SIGTERM)
            reload(opn)
        with mock.patch.object(s.OPNsense, "apply_aliases", term_then_reload), \
                mock.patch.object(s.OPNsense, "add_alias", lambda opn, alias: signal.raise_signal(signal.SIGTERM)):
            rc, out, err = self.run_main(cfg, "--only", "aliases", "--apply")
        self.assertEqual(rc, 143, out + err)
        self.assertIn(("POST", "firewall/alias/reconfigure"), FakeOPNsense.calls)
        self.assertIn("reloaded firewall aliases", out)

    def test_second_sigterm_during_the_alert_still_sends_it(self):
        guard = self.sigterm_guard()
        send = s.send_alerts

        def term_then_send(cfg, ok, message):
            signal.raise_signal(signal.SIGTERM)
            send(cfg, ok, message)
        with mock.patch.object(s, "run", lambda *a, **k: signal.raise_signal(signal.SIGTERM)), \
                mock.patch.object(s, "send_alerts", term_then_send):
            rc, out, err = self.run_main(self.with_alerts())
        self.assertEqual(rc, 143, out + err)
        self.assertIn("/sync-topic", {p for p, _, _ in FakeAlerts.got})
        self.assertIs(signal.getsignal(signal.SIGTERM), guard)

    def test_second_sigterm_while_printing_the_stop_still_alerts(self):
        guard = self.sigterm_guard()

        class TermOnWrite(io.StringIO):
            fired = False

            def write(self, text):
                if "stopped by SIGTERM" in text and not TermOnWrite.fired:
                    TermOnWrite.fired = True
                    signal.raise_signal(signal.SIGTERM)
                return super().write(text)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.toml")
            with open(path, "w") as f:
                f.write(to_toml(self.with_alerts()))
            with mock.patch.object(s, "run", lambda *a, **k: signal.raise_signal(signal.SIGTERM)), \
                    redirect_stdout(io.StringIO()), redirect_stderr(TermOnWrite()):
                rc = s.main(["-c", path])
        self.assertEqual(rc, 143)
        self.assertTrue(TermOnWrite.fired)
        self.assertIn("/sync-topic", {p for p, _, _ in FakeAlerts.got})
        self.assertIs(signal.getsignal(signal.SIGTERM), guard)

    def test_sigterm_stays_ignored_until_the_alert_is_sent(self):
        # The old handler (SIG_DFL in a real run) only comes back after the alert: in between, a
        # second SIGTERM would kill the process before it alerts.
        guard = self.sigterm_guard()
        events, real_signal, send = [], signal.signal, s.send_alerts

        def record(signum, handler):
            if signum == signal.SIGTERM:
                events.append(handler)
            return real_signal(signum, handler)

        def mark_send(*a):
            events.append("alert")
            send(*a)
        with mock.patch.object(s, "run", lambda *a, **k: signal.raise_signal(signal.SIGTERM)), \
                mock.patch.object(s, "send_alerts", mark_send), mock.patch.object(s.signal, "signal", record):
            rc, out, err = self.run_main(self.with_alerts())
        self.assertEqual(rc, 143, out + err)
        self.assertEqual(events[events.index("alert"):], ["alert", guard])
        self.assertNotIn(guard, events[:events.index("alert")])

    def test_sigterm_alert_names_a_failed_reload(self):
        self.sigterm_guard()
        cfg = dict(self.with_alerts(), aliases={"enabled": True, "prefix": "unifi_"})
        FakeOPNsense.reload_code = 500
        with mock.patch.object(s.OPNsense, "add_alias", lambda opn, alias: signal.raise_signal(signal.SIGTERM)):
            rc, out, err = self.run_main(cfg, "--only", "aliases", "--apply")
        self.assertEqual(rc, 143, out + err)
        alert = {p: b for p, _, b in FakeAlerts.got}.get("/sync-topic", "")
        self.assertTrue(alert.startswith("stopped by SIGTERM (time limit or stop); "), alert)
        self.assertIn("firewall/alias/reconfigure", alert)

    def test_sigterm_just_after_the_handler_is_set_is_caught(self):
        guard = self.sigterm_guard()
        real_signal = signal.signal

        def fire_after(signum, handler):
            old = real_signal(signum, handler)
            if signum == signal.SIGTERM and handler is s._on_sigterm:
                signal.raise_signal(signal.SIGTERM)
            return old
        with mock.patch.object(s.signal, "signal", fire_after):
            rc, out, err = self.run_main(self.with_alerts())
        self.assertEqual(rc, 143, out + err)
        self.assertIn("/sync-topic", {p for p, _, _ in FakeAlerts.got})
        self.assertIs(signal.getsignal(signal.SIGTERM), guard)

    def test_sigterm_after_the_run_returned_is_not_a_stop(self):
        guard = self.sigterm_guard()
        real_signal, fired = signal.signal, []

        def fire_before_restore(signum, handler):
            if signum == signal.SIGTERM and handler is guard and not fired:
                fired.append(True)
                signal.raise_signal(signal.SIGTERM)             # main's handler still in place
            return real_signal(signum, handler)
        with mock.patch.object(s, "run", lambda *a, **k: 0), \
                mock.patch.object(s.signal, "signal", fire_before_restore):
            rc, out, err = self.run_main(self.with_alerts())
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(fired)
        self.assertNotIn("SIGTERM", out + err)
        self.assertEqual([(p, b) for p, _, b in FakeAlerts.got], [("/hc", "ok")])
        self.assertIs(signal.getsignal(signal.SIGTERM), guard)
        self.assertIsNone(s._stop_at)

    def test_main_dry_run_with_changes_says_so_in_the_ping(self):
        cfg = self.with_alerts()
        rc, out, err = self.run_main(cfg)
        self.assertEqual(rc, 0, out + err)
        n = sum(1 for x in out.splitlines() if x.startswith("  - "))
        self.assertEqual([(p, b) for p, _, b in FakeAlerts.got], [("/hc", f"ok: dry run, {n} change(s) not made")])
        self.run_main(cfg, "--apply")
        FakeAlerts.got = []
        rc, out, err = self.run_main(cfg)
        self.assertIn("Everything is in sync.", out)
        self.assertEqual([(p, b) for p, _, b in FakeAlerts.got], [("/hc", "ok")])

    def test_main_no_job_to_run_is_an_error(self):
        off = dict(self.with_alerts(), vlans={"enabled": False}, names={"enabled": False})
        none = "--only names no job"
        for cfg, args, why in ((off, (), "no jobs switched on"), (self.with_alerts(), ("--only", ""), none),
                               (self.with_alerts(), ("--only", ","), none),
                               (self.with_alerts(), ("--only", "aliases"), "no jobs switched on")):  # aliases: off by default
            with self.subTest(args=args):
                FakeAlerts.got, FakeOPNsense.calls = [], []
                rc, out, err = self.run_main(cfg, *args)
                self.assertEqual(rc, 1, out + err)
                self.assertIn(f"error: {why}\n", err)
                self.assertNotIn("in sync", out)
                alerts = {p: b for p, _, b in FakeAlerts.got}
                self.assertEqual(alerts.get("/sync-topic"), f"error: {why}")
                self.assertIn("/hc/fail", alerts)
                self.assertEqual(FakeOPNsense.calls, [])

    def test_main_force_past_a_limit_warns_and_says_so_in_the_ping(self):
        cfg = dict(self.with_alerts(), max_changes=1)
        for args in ((), ("--apply",)):
            with self.subTest(args=args):
                FakeAlerts.got = []
                rc, out, err = self.run_main(cfg, "--force", *args)
                self.assertEqual(rc, 0, out + err)
                n = sum(1 for x in out.splitlines() if x.startswith("  - "))
                self.assertIn(f"warning: --force: plan makes {n} changes (limit 1)\n", err)
                ping = f"ok: dry run, {n} change(s) not made (forced)" if not args else "ok (forced)"
                self.assertEqual([(p, b) for p, _, b in FakeAlerts.got], [("/hc", ping)])
        FakeAlerts.got = []
        rc, out, err = self.run_main(cfg, "--force")                     # in sync: nothing forced
        self.assertNotIn("--force", err)
        self.assertEqual([(p, b) for p, _, b in FakeAlerts.got], [("/hc", "ok")])

    def test_main_missing_config_names_the_setup(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.toml")
            for args in ((), ("--check",)):
                with self.subTest(args=args):
                    out, err = io.StringIO(), io.StringIO()
                    with redirect_stdout(out), redirect_stderr(err):
                        rc = s.main(["-c", path, *args])
                    self.assertEqual(rc, 1)
                    self.assertEqual(err.getvalue(), f"error: no config file at {path}: run --setup\n")


def to_toml(cfg, prefix=""):
    """Tiny TOML writer for the test configs (strings, numbers, booleans, lists, tables)."""
    def val(v):
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return str(v)
        if isinstance(v, list):
            return "[" + ", ".join(val(x) for x in v) + "]"
        return json.dumps(v)
    lines, tables = [], []
    for k, v in cfg.items():
        (tables if isinstance(v, dict) else lines).append((k, v))
    out = [f"{k if re.fullmatch('[A-Za-z0-9_-]+', k) else json.dumps(k)} = {val(v)}" for k, v in lines]
    for k, v in tables:
        name = f"{prefix}{k}"
        out.append(f"\n[{name}]")
        out.append(to_toml(v, prefix=name + ".").strip())
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ --env-file, --check, --setup

class EnvFile(unittest.TestCase):
    def write(self, text):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path = os.path.join(d.name, "sync.env")
        with open(path, "w") as f:
            f.write(text)
        return path

    def test_parsing(self):
        path = self.write("# comment\n\nSYNC_ARGS=\nOPN_KEY=abc+/=\n  # indented comment\nT_SET=from-file\n")
        with mock.patch.dict(os.environ, {"T_SET": "already"}):
            os.environ.pop("OPN_KEY", None)
            os.environ.pop("SYNC_ARGS", None)
            s.load_env_file(path)
            self.assertEqual(os.environ["SYNC_ARGS"], "")                 # empty value kept
            self.assertEqual(os.environ["OPN_KEY"], "abc+/=")             # '=' inside the value
            self.assertEqual(os.environ["T_SET"], "already")              # set before: wins

    def test_quotes_removed_like_systemd_and_compose(self):
        path = self.write("A=\"x\"\nB='y'\nC=\"open\nD=\"\"\n")
        self.assertEqual(s.read_env_file(path), {"A": "x", "B": "y", "C": "\"open", "D": ""})

    def test_refuses_what_the_runs_would_misread(self):
        # sh fails on a byte-order mark (OPNsense); systemd ignores 'export' lines (LXC).
        # A backslash: systemd reads it as an escape, Compose keeps it.
        for text, msg in (("\ufeffA=1\n", "byte-order mark"), ("A=1\nexport B=2\n", "line 2: no 'export'"),
                          ("A=1\nB=a\\b\n", "line 2: B: no backslashes")):
            with self.subTest(text=text):
                with self.assertRaises(s.ConfigError) as ctx:
                    s.read_env_file(self.write(text))
                self.assertIn(msg, str(ctx.exception))

    def test_lines_and_blanks_as_systemd_reads_them(self):
        # Lines end at \n or \r only, and only ASCII blanks are stripped: the check reads the runs' secret.
        path = self.write("\tA=abc\xa0\r\nB= x \t\rC=　y\n")
        self.assertEqual(s.read_env_file(path), {"A": "abc\xa0", "B": "x", "C": "　y"})
        for text in ("A=abc\x1e\n", "A=abc\x1edef\n", "A=1 B=2\n", "A=\x0b1\n", "A=1\x85\n"):
            with self.subTest(text=text):
                with self.assertRaises(s.ConfigError) as ctx:
                    s.read_env_file(self.write(text))
                self.assertIn("line 1: holds a line break or control character", str(ctx.exception))

    def test_not_utf8_is_an_error_not_a_traceback(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path = os.path.join(d.name, "sync.env")
        with open(path, "wb") as f:
            f.write(b"A=\xe9\n")
        with self.assertRaises(s.ConfigError) as ctx:
            s.read_env_file(path)
        self.assertIn("not UTF-8", str(ctx.exception))

    def test_bad_line(self):
        path = self.write("# ok\nA=1\nno equals sign\n")
        with self.assertRaises(s.ConfigError) as ctx:
            s.read_env_file(path)
        self.assertIn("line 3", str(ctx.exception))

    def test_nul_is_an_error_not_a_traceback(self):
        path = self.write("A=1\nB=x\x00y\n")
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err), mock.patch.dict(os.environ):
            rc = s.main(["--env-file", path, "-c", "/nonexistent/config.toml"])
        self.assertEqual(rc, 1)
        self.assertEqual(err.getvalue(), f"error: {path}, line 2: holds a NUL character\n")

    def test_missing_file_is_an_error(self):
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            rc = s.main(["--env-file", "/nonexistent/sync.env", "-c", "/nonexistent/config.toml"])
        self.assertEqual(rc, 1)
        self.assertIn("cannot read env file", err.getvalue())

    def test_bad_line_through_main(self):
        path = self.write("# ok\nA=1\nno equals sign\n")
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            rc = s.main(["--env-file", path, "-c", "/nonexistent/config.toml"])
        self.assertEqual(rc, 1)
        self.assertTrue(err.getvalue().startswith("error: "), err.getvalue())
        self.assertIn("line 3", err.getvalue())
        self.assertNotIn("cannot read config", err.getvalue())              # stopped at the env file

    def test_sync_args_apply_reads_them_as_the_runs_do(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            for args, applies in (("--apply", True), ("--only vlans  --appl", True), ("--ap", True), ("", False),
                                  ("--aply", False), ("--apply --setup", False), ("--apply --help", False),
                                  ("--only", False)):
                with self.subTest(args=args):
                    self.assertEqual(s.sync_args_apply(args), applies)
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))       # nothing printed

    def test_sync_args_refused_says_why(self):
        # install.sh stops on a value every run would stop at, or that makes them only print or check;
        # no --apply: not refused.
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            for args, why in (("--apply", None), ("", None), ("--only names", None),
                              ("--apply --help", "the runs would only print the help or the version"),
                              ("--version", "the runs would only print the help or the version"),
                              ("--only vlan", "unknown job(s): vlan"),
                              ("--only names,", None),
                              ("--only ,", "--only names no job"), ("--only=", "--only names no job"),
                              ("--check", "--check is not for the scheduled runs"),
                              ("--setup", "--setup is not for the scheduled runs"),
                              ("--aply", "unrecognized arguments: --aply"),
                              ("--apply # note", "unrecognized arguments: # note"),
                              ("--only", "argument --only: expected one argument"),
                              ("--apply --setup", "argument --setup: not allowed with argument --apply")):
                with self.subTest(args=args):
                    self.assertEqual(s.sync_args_refused(args), why)
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))       # nothing printed

    def test_sync_args_split_on_blanks_only_as_sh_does(self):
        # sh (run.sh) splits on space, tab and newline: a no-break space pasted from a web page stays in a word.
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            for args, applies, why in (("--force\u00a0--apply", False, "unrecognized arguments: --force\u00a0--apply"),
                                       ("--apply\x0b--force", False, "unrecognized arguments: --apply\x0b--force"),
                                       ("\t--apply\n --force ", True, None)):
                with self.subTest(args=args):
                    self.assertEqual(s.sync_args_apply(args), applies)
                    self.assertEqual(s.sync_args_refused(args), why)
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))       # nothing printed


class RunAs(FakeServers):
    """--run-as (OPNsense's run.sh): started as root, the run becomes that user once the env file and
    the config are read, before its first request."""

    def run_as(self, *args, euid=0, setuid_error=None):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        env = os.path.join(d.name, "sync.env")
        with open(env, "w") as f:
            f.write("SYNC_ARGS=\n")
        events = []

        def logged(name, real=None, error=None):
            def call(*a, **k):
                events.append(name if real else f"{name} {a[-1]}")
                if error:
                    raise error
                return real(*a, **k) if real else None
            return call
        user = mock.Mock(pw_uid=65534, pw_gid=65533)
        self.addCleanup(setattr, s, "RAN_AS", None)
        with mock.patch.object(s, "load_env_file", logged("env file", s.load_env_file)), \
                mock.patch.object(s, "load_config", logged("config", s.load_config)), \
                mock.patch.object(s.Http, "request", logged("request", s.Http.request)), \
                mock.patch("os.geteuid", return_value=euid), \
                mock.patch("pwd.getpwnam", return_value=user) as getpwnam, \
                mock.patch("os.setgroups", logged("setgroups")), mock.patch("os.setgid", logged("setgid")), \
                mock.patch("os.setuid", logged("setuid", error=setuid_error)):
            rc, out, err = self.run_main(self.with_alerts(), "--env-file", env, *args)
        return rc, out, err, events, getpwnam

    def test_drops_root_after_the_reads_before_the_first_request(self):
        for mode in ([], ["--check"]):
            with self.subTest(mode=mode):
                rc, out, err, events, getpwnam = self.run_as(*mode, "--run-as", "nobody")
                self.assertEqual(rc, 0, out + err)
                self.assertEqual(events[:6], ["env file", "config", "setgroups []", "setgid 65533", "setuid 65534",
                                              "request"])
                getpwnam.assert_called_once_with("nobody")
                self.assertEqual(s.RAN_AS, "nobody")

    @unittest.skipIf(os.geteuid() == 0, "root reads any file")
    def test_ca_file_error_names_the_reader_after_a_drop(self):
        # Root, who runs the installer or the Check line, may read a CA file that nobody can't.
        closed = os.path.join(self.enterContext(tempfile.TemporaryDirectory()), "ca.pem")
        with open(closed, "w") as f:
            f.write("x\n")
        os.chmod(closed, 0)
        for ran_as, end in ((None, "Permission denied"), ("nobody", "Permission denied (read as nobody)")):
            with self.subTest(ran_as=ran_as), mock.patch.object(s, "RAN_AS", ran_as), \
                    self.assertRaises(s.ConfigError) as ctx:
                s.Http("https://127.0.0.1:9", closed)
            self.assertEqual(str(ctx.exception), f"verify_tls: cannot read CA file {closed}: {end}")

    def test_ca_file_missing_or_not_pem_names_no_reader(self):
        # A missing file is missing for root too: no reader named.
        with mock.patch.object(s, "RAN_AS", "nobody"), self.assertRaises(s.ConfigError) as ctx:
            s.Http("https://127.0.0.1:9", "/nonexistent/ca.pem")
        self.assertEqual(str(ctx.exception), "verify_tls: cannot read CA file /nonexistent/ca.pem: No such file or directory")
        # Read, but not a CA file: who read it doesn't matter.
        bad = os.path.join(self.enterContext(tempfile.TemporaryDirectory()), "ca.pem")
        with open(bad, "w") as f:
            f.write("not a certificate\n")
        with mock.patch.object(s, "RAN_AS", "nobody"), self.assertRaises(s.ConfigError) as ctx:
            s.Http("https://127.0.0.1:9", bad)
        self.assertNotIn("read as", str(ctx.exception))

    def test_not_root_has_nothing_to_drop(self):
        rc, out, err, events, getpwnam = self.run_as("--run-as", "nobody", euid=1000)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(events[:3], ["env file", "config", "request"])
        getpwnam.assert_not_called()
        self.assertIsNone(s.RAN_AS)

    def test_no_such_user_or_no_drop_stops_before_any_request(self):
        rc, out, err, events, _ = self.run_as("--run-as", "nobody",
                                              setuid_error=PermissionError(1, "Operation not permitted"))
        self.assertEqual(rc, 1, out)
        self.assertEqual(err, "error: --run-as: cannot become nobody: Operation not permitted\n")
        self.assertNotIn("request", events)
        self.assertEqual(FakeAlerts.got, [])                                 # no alert sent as root
        with mock.patch("os.geteuid", return_value=0), mock.patch("pwd.getpwnam", side_effect=KeyError("nobody")):
            rc, out, err = self.run_main(self.cfg, "--run-as", "nobody")
        self.assertEqual((rc, err), (1, "error: --run-as: no user nobody\n"))


class OpnsenseTrouble(FakeServers):
    """Reloads that fail or take too long, and entries deleted in OPNsense while a run is on."""

    def setUp(self):
        super().setUp()
        self.reloads: list = []                     # asked for, before the answer
        self.slow = 0                               # how many of them take longer than the script waits
        self.over = threading.Event()               # the run is
        handle = FakeOPNsense._handle

        def noted(handler, method):
            path = handler.path.removeprefix("/api/")
            if path.endswith("/reconfigure"):
                self.reloads.append(path)
                if len(self.reloads) <= self.slow:
                    handler.close_connection = True
                    self.over.wait(30)
                    return None
            return handle(handler, method)
        self.enterContext(mock.patch.object(FakeOPNsense, "_handle", noted))

    def test_no_look_at_dnsmasq_while_stopping(self):
        # What is left of the stop's time is for the aliases' reload.
        opn, slow = s.OPNsense("https://192.0.2.1", "k", "s"), s.Unreachable("no answer: timed out")
        slow.__cause__ = TimeoutError("timed out")
        with mock.patch.object(s, "_stop_at", time.monotonic()), mock.patch.object(opn, "_reconfigure", side_effect=slow), \
                mock.patch.object(opn, "dnsmasq_is") as asked, self.assertRaises(s.Unreachable):
            opn.apply_dnsmasq()
        asked.assert_not_called()

    def one_change(self):
        """The config and the lists for a run with one change in OPNsense: a Hosts entry's address, an alias's device."""
        mac = "02:00:5e:00:53:01"
        self.reloads.clear()
        FakeUniFi.state["users"] = [unifi_client("presse", mac, name="Presse", note="#presse")]
        FakeOPNsense.state.update(
            leases=[opn_lease("192.0.2.11", mac, "presse", "vlan0201", "Halle")],
            hosts=[{**opn_host("presse", "presse", "192.0.2.99", mac, s.HOST_MARK + mac), "domain": "home.arpa"}],
            aliases=[{"uuid": uuid_for("a presse"), "enabled": "1", "name": "unifi_presse", "type": "mac",
                      "content": "02:00:5e:00:53:02", "description": s.ALIAS_MARK}])
        return dict(self.cfg, aliases={"enabled": True}, names={"direction": "unifi_to_opnsense", "domain": "home.arpa"})

    def go(self, cfg, job, rc=0):
        self.over.clear()
        with mock.patch.object(s.OPNsense, "RELOAD_TIMEOUT", 0.5 if self.slow else 60):
            code, out, err = self.run_main(cfg, "--only", job, "--apply")
        self.over.set()
        self.assertEqual(code, rc, out + err)
        self.assertNotIn("Traceback", err)
        return out, err

    def test_dnsmasq_switched_off_is_no_failed_reload(self):
        # From 26.7.6 on the reload answers failed then: its stop finds nothing to stop.
        FakeOPNsense.reload_answer = {"status": "failed", "status_msg": 'Service "dnsmasq" failed to stop.'}
        with mock.patch.object(FakeOPNsense, "dnsmasq_status", {"status": "disabled"}):
            out, err = self.go(self.one_change(), "names")
            self.assertIn("\nnote: Dnsmasq is switched off in OPNsense: the Hosts entries are saved\n", out)
            self.assertNotIn("applied Dnsmasq changes", out)
            self.assertEqual((err, len(self.reloads)), ("", 1))
            self.assertEqual(FakeOPNsense.state["hosts"][0]["ip"], "192.0.2.11")
            # The status can't be read: the reload's own error.
            FakeOPNsense.deny = {"dnsmasq/service/status"}
            _, err = self.go(self.one_change(), "names", rc=1)
            self.assertIn('failed to stop.; apply it in OPNsense: Services > Dnsmasq DNS & DHCP > Apply', err)
            # An answer that isn't "failed": that status says nothing about it.
            FakeOPNsense.deny = set()
            for FakeOPNsense.reload_answer in {"message": "nein"}, ["nein"]:
                _, err = self.go(self.one_change(), "names", rc=1)
                self.assertRegex(err, "reconfigure failed: .*nein")
        for status in ({"status": "running"}, {"status": "stopped"}, {"status": "unknown"}, ["disabled"]):
            FakeOPNsense.reload_answer = {"status": "failed", "status_msg": 'Service "dnsmasq" failed to stop.'}
            with self.subTest(status), mock.patch.object(FakeOPNsense, "dnsmasq_status", status):
                out, err = self.go(self.one_change(), "names", rc=1)
                self.assertIn('failed to stop.; apply it in OPNsense: Services > Dnsmasq DNS & DHCP > Apply', err)
                self.assertNotIn("switched off", out + err)
                self.assertEqual(len(self.reloads), 2)
        self.slow = 1                                                           # no answer in time: nothing more to do either
        with mock.patch.object(FakeOPNsense, "dnsmasq_status", {"status": "disabled"}):
            out, _ = self.go(self.one_change(), "names")
        self.assertIn("\nnote: Dnsmasq is switched off in OPNsense: the Hosts entries are saved\n", out)
        self.assertNotIn("applied Dnsmasq changes", out)
        self.assertEqual(len(self.reloads), 1)

    def test_dnsmasq_that_runs_after_a_slow_reload_is_not_reloaded_again(self):
        self.slow = 1
        out, err = self.go(self.one_change(), "names")
        self.assertIn(f"; trying again in {s.RELOAD_RETRY} s unless it runs by then\n  applied Dnsmasq changes\n", out)
        self.assertEqual((err, len(self.reloads)), ("", 1))
        # The aliases have no such status: tried again.
        self.assertIn(f"; trying again in {s.RELOAD_RETRY} s\n", self.go(self.one_change(), "aliases")[0])
        self.assertEqual(len(self.reloads), 2)

    def test_a_reload_opnsense_may_still_be_working_on(self):
        for job, slow, dnsmasq, path, where in (
                ("aliases", 2, "running", "firewall/alias/reconfigure", "Firewall > Aliases"),
                ("names", 1, "stopped", "dnsmasq/service/reconfigure", "Services > Dnsmasq DNS & DHCP")):
            with self.subTest(job=job, slow=slow), mock.patch.object(FakeOPNsense, "dnsmasq_status", {"status": dnsmasq}):
                self.slow = slow
                _, err = self.go(self.one_change(), job, rc=1)
                self.assertRegex(err, ": (no answer: timed out|Dnsmasq is not running after the reload); "
                                 "OPNsense may still be working on it: look at "
                                 + re.escape(where) + " before you apply it again\n")
                self.assertNotIn("apply it in OPNsense", err)
                self.assertEqual(self.reloads, [path] * 2)

    def test_a_slow_reload_before_or_after_a_failed_one(self):
        slow, failed = s.Unreachable("timed out"), s.ApiError("HTTP 500", 500)
        slow.__cause__ = TimeoutError("The read operation timed out")
        no_way = s.Unreachable("no way")                       # never connected: OPNsense works on nothing
        no_way.__cause__ = urllib.error.URLError(TimeoutError("timed out"))
        half = s.ApiError("HTTP 500, then nothing", 500)       # it has answered
        half.__cause__ = TimeoutError("timed out")
        may, no = "OPNsense may still be working on it", "apply it in OPNsense: Firewall > Aliases > Apply"
        plan = s.Plan([s.Action("aliases", "create", "create unifi_presse", {"name": "unifi_presse"})])
        for tries, stopping, said in (((slow, failed), False, may), ((failed, slow), False, may),
                                      ((no_way, no_way), False, no), ((half, half), False, no), ((slow,), True, may), ((failed,), True, no)):
            with self.subTest(tries=tries, stopping=stopping), redirect_stdout(io.StringIO()), \
                    mock.patch.object(s, "_stop_at", time.monotonic() if stopping else None):
                opn = mock.Mock(apply_aliases=mock.Mock(side_effect=tries))
                with self.assertRaises(s.ApiError) as ctx:
                    s.apply(plan, opn, None, None, "opnsense_to_unifi")
                self.assertIn(f"{tries[-1]}; {said}", str(ctx.exception))
                self.assertEqual(opn.apply_aliases.call_count, len(tries))

    def deleted_meanwhile(self, *which):
        """Entries deleted in OPNsense after the run has read its lists."""
        real = s.apply

        def later(*args):
            for name in which:
                for rows in (FakeOPNsense.state["hosts"], FakeOPNsense.state["aliases"]):
                    rows[:] = [r for r in rows if r["uuid"] != uuid_for(name)]
            FakeOPNsense.calls = []
            return real(*args)
        return mock.patch.object(s, "apply", later)

    GONE = "warning: it is gone from OPNsense; left out\n"

    def test_an_entry_deleted_meanwhile_is_not_made_again(self):
        for job, name, rows in (("names", "presse", "hosts"), ("aliases", "a presse", "aliases")):
            with self.subTest(job=job), self.deleted_meanwhile(name):
                out, err = self.go(self.one_change(), job)
                self.assertEqual((err, FakeOPNsense.state[rows], self.reloads), (self.GONE, [], []))
                self.assertEqual(self.made(), [False])
                self.assertNotIn("POST", {method for method, _ in FakeOPNsense.calls})
                self.assertIn("Done.", out)

    def test_an_alias_deleted_before_opnsense_26_1_11(self):
        # Its look then answers HTTP 500, as for any other trouble there: the list tells which.
        handle, path, listed = FakeOPNsense._handle, "firewall/alias/get_item/", "firewall/alias/search_item"

        def answer(handler, method):
            if path in handler.path or (broken and listed in handler.path and path in str(FakeOPNsense.calls)):
                handler._body()
                FakeOPNsense.calls.append((method, urlsplit(handler.path).path.removeprefix("/api/")))
                return handler._send({"errorMessage": "Unexpected error"}, code)
            return handle(handler, method)
        for code, broken, which, gone in ((500, False, ["a presse"], True), (500, False, [], False),
                                          (500, True, ["a presse"], False), (403, False, ["a presse"], False)):
            with self.subTest(code=code, broken=broken, which=which), mock.patch.object(FakeOPNsense, "_handle", answer), \
                    self.deleted_meanwhile(*which):
                FakeOPNsense.calls = []                 # the case before looked too
                out, err = self.go(self.one_change(), "aliases", rc=0 if gone else 1)
                self.assertEqual((err == self.GONE, "Done." in out, self.reloads), (gone, gone, []))
                self.assertEqual(f"HTTP {code}" in err, not gone, err)
                self.assertFalse([p for _, p in FakeOPNsense.calls if "/set_" in p])

    def test_a_stop_while_dnsmasqs_status_is_asked(self):
        # No time for its second reload: the aliases' one goes first.
        slow = s.Unreachable("timed out")
        slow.__cause__ = TimeoutError("The read operation timed out")
        for running in False, True:
            with self.subTest(running=running), mock.patch.object(s, "_stop_at", None), redirect_stdout(io.StringIO()):
                def asked(status, running=running):
                    s._stop_at = time.monotonic()
                    return running
                opn = mock.Mock(apply_dnsmasq=mock.Mock(side_effect=[slow, None]), dnsmasq_is=asked,
                                apply_aliases=mock.Mock(return_value=None))
                plan = s.Plan([s.Action("names", "create", "create presse", {"host": "presse"}),
                               s.Action("aliases", "create", "create unifi_presse", {"name": "unifi_presse"})])
                if running:
                    s.apply(plan, opn, None, None, "unifi_to_opnsense")
                else:
                    self.assertRaisesRegex(s.ApiError, "timed out; OPNsense may still be working on it",
                                           s.apply, plan, opn, None, None, "unifi_to_opnsense")
                self.assertEqual((opn.apply_dnsmasq.call_count, opn.apply_aliases.call_count), (1, 1))

    def test_an_entry_deleted_beside_one_that_is_changed(self):
        # The other one is saved, whichever comes first, so there is something to reload.
        for gone, kept in (("a presse", "a lager"), ("a lager", "a presse")):
            cfg = self.one_change()
            FakeUniFi.state["users"].append(unifi_client("lager", "02:00:5e:00:53:03", note="#lager"))
            FakeOPNsense.state["aliases"].append(
                {"uuid": uuid_for("a lager"), "enabled": "1", "name": "unifi_lager", "type": "mac",
                 "content": "02:00:5e:00:53:04\n02:00:5e:00:53:03", "description": s.ALIAS_MARK})
            with self.subTest(gone=gone), self.deleted_meanwhile(gone):
                out, err = self.go(cfg, "aliases")
                self.assertEqual((err, len(self.reloads)), (self.GONE, 1))
                self.assertEqual([(a["uuid"], a["content"]) for a in FakeOPNsense.state["aliases"]], [
                    (uuid_for(kept), "02:00:5e:00:53:03" if kept == "a lager" else "02:00:5e:00:53:01")])
                self.assertIn("reloaded firewall aliases", out)
        # The same for the Hosts entries.
        plan = s.Plan([s.Action("names", "update", f"update {n}", {"host": n}, ref=n) for n in ("presse", "lager")])
        opn = mock.Mock(set_host=mock.Mock(side_effect=[None, s.Gone("no such entry")]), apply_dnsmasq=mock.Mock(return_value=None))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
        self.assertEqual(opn.apply_dnsmasq.call_count, 1)

    def test_an_entry_that_cant_be_looked_at_stops_the_run(self):
        # Nothing was sent, so there is nothing to reload either.
        for job, path in (("names", f"dnsmasq/settings/get_host/{uuid_for('presse')}"),
                          ("aliases", f"firewall/alias/get_item/{uuid_for('a presse')}")):
            with self.subTest(job=job):
                cfg, FakeOPNsense.deny = self.one_change(), {path}
                _, err = self.go(cfg, job, rc=1)
                self.assertRegex(err, rf"^error: OPNsense GET {path}: HTTP 403: [^;]*$")
                self.assertEqual(self.reloads, [])
                self.assertFalse([p for _, p in FakeOPNsense.calls if "/set_" in p])
        # An entry saved before it is still made live.
        for error in s.NotSent("HTTP 403", 403), s.Refused("invalid"):
            plan = s.Plan([s.Action("names", "update", f"update {n}", {"host": n}, ref=n) for n in ("lager", "presse")])
            opn = mock.Mock(set_host=mock.Mock(side_effect=[None, error]), apply_dnsmasq=mock.Mock(return_value=None))
            with self.subTest(error=error), redirect_stdout(io.StringIO()):
                self.assertRaises(type(error), s.apply, plan, opn, None, None, "unifi_to_opnsense")
                self.assertEqual(opn.apply_dnsmasq.call_count, 1)
        opn = s.OPNsense(self.cfg["opnsense"]["url"], "k", "s")
        for data in ("<html>portal</html>", None, {}, {"alias": "x"}, {"result": "failed"}):
            with self.subTest(data=data), mock.patch.object(s.Http, "request", return_value=(200, {}, data)) as sent:
                with self.assertRaises(s.NotSent) as ctx:
                    opn.set_alias("a/b", {"name": "unifi_presse"})
                self.assertNotIsInstance(ctx.exception, s.Gone)
                self.assertEqual([c.args[:2] for c in sent.call_args_list], [("GET", "/api/firewall/alias/get_item/a%2Fb")])
        answers = [(200, {}, '{"alias": {"name": "unifi_pre'), (200, {}, {"alias": {"name": "unifi_presse"}}), (200, {}, {"result": "saved"})]
        with mock.patch.object(s.Http, "request", side_effect=answers) as sent:                # cut off: asked again
            opn.set_alias("a", {"name": "unifi_presse"})
        self.assertEqual([c.args[0] for c in sent.call_args_list], ["GET", "GET", "POST"])


class CheckMore(FakeServers):
    """--check: whole lists, the VLANs for names, joins and wifi, a busy server; and an http:// address in --setup."""
    WAIT = " -> try again in a few minutes"

    def setUp(self):
        super().setUp()
        self.cfg["aliases"] = {"enabled": True}

    def answering(self, code, path):
        """OPNsense or UniFi answering this path (by how it ends) with code."""
        def patch(fake):
            handle = fake._handle

            def answer(handler, method):
                if handler.path.partition("?")[0].endswith(path):
                    handler._body()
                    return handler._send({"message": "nein"}, code)
                return handle(handler, method)
            return mock.patch.object(fake, "_handle", answer)
        both = ExitStack()
        for fake in (FakeOPNsense, FakeUniFi):
            both.enter_context(patch(fake))
        return both

    def test_lists_are_read_whole(self):
        # Each once, as a run reads them: one OPNsense cuts off, which a run stops at, fails here too.
        self.cfg.update(joins={"enabled": True}, alerts={"ntfy_url": self.a_url + "/t"},
                        aliases={"enabled": True, "groups": ["Smart TVs"]})        # its notes need the aliases too
        hosts, aliases = ("POST", "dnsmasq/settings/search_host"), ("POST", "firewall/alias/search_item")
        for jobs, read in ((s.JOBS, (1, 1)), (["names"], (1, 0)), (["joins"], (1, 0)), (["aliases"], (0, 1)), (["vlans"], (0, 0))):
            with self.subTest(jobs=jobs):
                FakeOPNsense.calls = []
                self.assertEqual(self.check(*jobs)[0], 0)
                self.assertEqual((FakeOPNsense.calls.count(hosts), FakeOPNsense.calls.count(aliases)), read)
        rows = FakeOPNsense._rows

        def cut(handler, found, params, **more):
            if handler.path.endswith(("search_host", "alias/search_item")):          # not the one row asked for first
                handler.wfile.write(b'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{"rows": [{"uuid": "x", "na')
                handler.close_connection = True
                return None
            return rows(handler, found, params, **more)
        with mock.patch.object(FakeOPNsense, "_rows", cut):
            for job, (_, path) in (("names", hosts), ("aliases", aliases)):
                with self.subTest(cut=job):
                    rc, out = self.check(job)
                    self.assertEqual(rc, 1, out)
                    self.assertIn(f"FAIL  OPNsense: OPNsense POST {path}: the answer was cut off, 3 times in a row "
                                  "(README, Requirements) -> see README, Requirements\n", out)
                    self.assertNotIn(f"{s.OPN_WHAT[job]} readable", out)

    def test_the_vlans_for_the_names_joins_and_wifi_jobs(self):
        lacks = 'note  OPNsense: the API user lacks "Interfaces: VLAN": the names, joins and wifi jobs can need it\n'
        vlans = "interfaces/vlan_settings/search_item"
        joins, wifi = {"enabled": True}, {"enabled": True, "networks": {"Lager": "sensors"}}
        self.cfg.update(alerts={"ntfy_url": self.a_url + "/t"}, vlans={"enabled": False}, aliases={"enabled": False})
        for more, asked in (({"wifi": wifi}, 1), ({"joins": joins, "wifi": wifi}, 1),
                            ({"joins": joins}, 1), ({"wifi": {"enabled": True}}, 0),
                            ({"names": {"enabled": True}}, 1), ({"names": {"direction": "unifi_to_opnsense"}}, 0)):
            self.cfg.update(joins={}, wifi={}, names={"enabled": False})
            self.cfg.update(more)
            for deny in (set(), {vlans}):
                with self.subTest(more, deny=deny):
                    FakeOPNsense.calls, FakeOPNsense.deny = [], deny
                    rc, out = self.check()
                    self.assertEqual((rc, out.count(lacks)), (0, asked if deny else 0), out)
                    self.assertEqual(len([p for _, p in FakeOPNsense.calls if p == vlans]), asked)
        with mock.patch.dict(self.cfg, wifi=wifi, unifi={"url": self.u_url, "username": "u", "password": "p"}):
            FakeOPNsense.calls = []                         # without a key a run does no wifi job
            self.assertNotIn("Interfaces: VLAN", self.check()[1])
            self.assertNotIn(vlans, [p for _, p in FakeOPNsense.calls])
        # With the vlans job the missing right is its FAIL, once.
        self.cfg.update(vlans={"parents": ["igb1"]}, joins=joins, wifi=wifi)
        rc, out = self.check()
        self.assertEqual((rc, out.count("Interfaces: VLAN")), (1, 1), out)
        # Only the wifi job: OPNsense wasn't asked before, and it can do without it.
        self.cfg.update(vlans={"enabled": False}, names={"enabled": False}, joins={})
        with self.answering(500, vlans):
            rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, rf"note  OPNsense: VLANs not read \(OPNsense POST {vlans}: HTTP 500: .*\): the names, joins and wifi jobs "
                              "can need them\n")
        # OPNsense refused the key: nothing more is asked of it.
        self.cfg["opnsense"] = dict(self.cfg["opnsense"], secret="falsch")
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertIn("note  OPNsense: wrong key or secret (check OPN_KEY and OPN_SECRET): the wifi job can need the VLANs\n", out)
        self.cfg.update(joins=joins)
        out = self.check()[1]
        self.assertNotIn("Interfaces: VLAN", out)
        self.assertNotIn("VLANs not read", out)

    def test_a_busy_server_is_no_wrong_version(self):
        login = {"url": self.u_url, "username": "u", "password": "p"}
        for unifi, path, said in (
                (None, "vlan_settings/search_item", f"FAIL  OPNsense: {self.cfg['opnsense']['url']} answered HTTP %d"),
                (None, "dnsmasq/settings/search_host", "FAIL  OPNsense: reading Dnsmasq hosts answered HTTP %d"),
                (None, "alias/add_item", "FAIL  OPNsense: alias edit check answered HTTP %d"),
                (None, "integration/v1/info", "FAIL  UniFi: official API answered HTTP %d"),
                (None, "integration/v1/sites", "FAIL  UniFi: UniFi official API GET sites?offset=0&limit=200: HTTP %d: nein"),
                (None, "rest/user", 'FAIL  UniFi: UniFi GET rest/user: HTTP %d: {"message": "nein"}'),
                (login, "api/auth/login", f"FAIL  UniFi: {self.u_url} answered HTTP %d to the sign-in")):
            self.cfg["unifi"] = unifi or {"url": self.u_url, "api_key": "key"}
            for code in (502, 503, 500):
                with self.subTest(path=path, code=code), self.answering(code, path):
                    rc, out = self.check()
                    fails = [line for line in out.splitlines() if line.startswith("FAIL")]
                    self.assertEqual((rc, len(fails)), (1, 1), out)
                    self.assertEqual(fails[0] == said % code + self.WAIT, code != 500, out)
                    if (path, code) == ("rest/user", 500):
                        self.assertEqual(fails[0], said % code + " -> check unifi.url and unifi.site")
        # The whole list, after the one row: as any of a job's reads.
        for err, todo in ((s.ApiError("HTTP 503", 503), self.WAIT), (s.ApiError("HTTP 500", 500), " -> try again")):
            with mock.patch.object(s.OPNsense, "hosts", side_effect=err):
                self.assertIn(f"FAIL  OPNsense: {err}{todo}\n", self.check()[1])

    def test_no_reservations_in_dnsmasq(self):
        note = "note  OPNsense: no Dnsmasq Hosts entry has a MAC address; Kea's and ISC's reservations aren't read\n"
        self.cfg.update(joins={"enabled": True}, alerts={"ntfy_url": self.a_url + "/t"})
        for hosts, said in (([], 1), ([opn_host("archiv", "archiv", "192.0.2.12", "")], 1),
                            ([opn_host("archiv", "archiv", "192.0.2.12", ""), *FakeOPNsense.state["hosts"]], 0)):
            FakeOPNsense.state["hosts"] = hosts
            for jobs, on in ((s.JOBS, 1), (["names"], 1), (["joins"], 1), (["vlans", "aliases"], 0)):
                with self.subTest(hosts=len(hosts), jobs=jobs):
                    rc, out = self.check(*jobs)
                    self.assertEqual((rc, out.count(note)), (0, said * on), out)

    def test_an_http_address_that_leads_to_https(self):
        for url, location, to in (
                ("http://192.0.2.1", "https://192.0.2.1/", "https://192.0.2.1"),
                ("http://192.0.2.1", "https://192.0.2.1:443/ui/", "https://192.0.2.1"),
                ("HTTP://Halle.example:8080", "https://halle.example:8443/manage?x=1", "https://halle.example:8443"),
                ("http://[2001:db8::5]", "https://[2001:DB8::5]:8443/a", "https://[2001:db8::5]:8443"),
                ("http://192.0.2.1", "https://wer@192.0.2.1/", "https://192.0.2.1"),
                ("http://192.0.2.1", "https://192.0.2.9/", None), ("http://192.0.2.1", "http://192.0.2.1/login", None),
                ("http://192.0.2.1", "/login", None), ("http://192.0.2.1", "https://192.0.2.1:99999/", None),
                ("http://192.0.2.1", "https://[2001:db8::5/", None), ("http://192.0.2.1", "", None)):
            with self.subTest(url=url, location=location), redirect_stdout(io.StringIO()) as out, \
                    mock.patch.object(s.Http, "request", side_effect=s.Redirected("HTTP 301", 301, location)):
                self.assertEqual(s.https_address("OPNsense", url), to or url)
                self.assertEqual(out.getvalue(), f"OPNsense: {url} redirects to {to}: going on with that.\n" if to else "")
        for answer in ({"return_value": (200, {}, "")}, {"side_effect": s.Unreachable("no")}, {"side_effect": s.ApiError("x", 500)}):
            with self.subTest(answer), mock.patch.object(s.Http, "request", **answer) as asked:
                self.assertEqual(s.https_address("UniFi", "http://192.0.2.1"), "http://192.0.2.1")
                self.assertEqual(s.https_address("UniFi", "https://192.0.2.1"), "https://192.0.2.1")
                self.assertEqual(asked.call_count, 1)                    # nothing asked of an https address here
        url = self.odd_server(301, [("Location", "https://127.0.0.1:8443/ui/")])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(s.https_address("OPNsense", url), "https://127.0.0.1:8443")

    def test_setup_leaves_http_before_it_asks_for_a_key(self):
        sites = {"totalCount": 1, "data": [{"id": "s1", "internalReference": "default", "name": "Halle"}]}
        answers = {"/api/interfaces/": {"rows": []}, "/proxy/network/integration/v1/info": {"applicationVersion": "11.1.61"},
                   "/proxy/network/integration/v1/sites": sites}
        for redirects in (True, False):
            for server, setup, key, at in (("OPNsense", s.setup_opnsense, "Authorization", 0), ("UniFi", s.setup_unifi, "X-API-KEY", "url")):
                feed, asked = Answers("http://192.0.2.1", "geheim", "geheim2"), []

                def request(http, method, path, *args, feed=feed, asked=asked, redirects=redirects, **kwargs):
                    keys = sorted({"Authorization", "X-API-KEY"} & set(http.headers))
                    asked.append((http.base, path, keys, len(feed.prompts)))
                    if redirects and http.base.startswith("http://"):
                        raise s.Redirected("HTTP 301", 301, http.base.replace("http://", "https://") + "/ui/")
                    return 200, {}, next((data for start, data in answers.items() if path.startswith(start)), "<html>")
                with self.subTest(server, redirects=redirects), redirect_stdout(io.StringIO()) as out, \
                        mock.patch.object(s.Http, "request", request), \
                        mock.patch("builtins.input", feed), mock.patch("getpass.getpass", feed):
                    self.assertEqual(setup()[at], "https://192.0.2.1" if redirects else "http://192.0.2.1")
                    # The first question to http, without a key and before one is asked for.
                    self.assertEqual(asked[0], ("http://192.0.2.1", "/", [], 1))
                    self.assertEqual({base for base, _, keys, _ in asked if keys == [key]},
                                     {"https://192.0.2.1" if redirects else "http://192.0.2.1"})
                    self.assertEqual(f"{server}: http://192.0.2.1 redirects to https://192.0.2.1: going on with that." in out.getvalue(),
                                     redirects)
                    what = "key" if server == "OPNsense" else "key or password"
                    self.assertEqual(f"{server}: no https, so no certificate to check, and the {what} goes unencrypted.\n"
                                     in out.getvalue(), not redirects)
                    self.assertEqual(f"{server}: valid certificate" in out.getvalue(), redirects)


class Check(FakeServers):
    def test_all_ok(self):
        self.cfg["aliases"] = {"enabled": True}
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("FAIL", out)
        for line in ("ok    OPNsense: key accepted", "ok    OPNsense: VLANs readable (2 on igb1)",
                     "ok    OPNsense: Dnsmasq hosts readable", "ok    OPNsense: can edit aliases",
                     "ok    UniFi: API key accepted (Network 10.0.160)", "ok    UniFi: site 'default' found",
                     "signed in with API key", "ok    UniFi: can change networks and client names\n"):
            self.assertIn(line, out)
        self.assertIn(("POST", "firewall/alias/add_item"), FakeOPNsense.calls)
        self.assertEqual(FakeOPNsense.state["aliases"], [])               # the probe saved nothing
        # The one write UniFi is asked for: a network without any field, which it refuses.
        self.assertEqual([c for c in FakeUniFi.official_calls + FakeUniFi.classic_calls if c[0] != "GET"], [self.PROBE])

    PROBE = ("POST", f"sites/{FakeUniFi.SITE}/networks")
    KEY_READ_ONLY = ("FAIL  UniFi: the API key is read-only -> give its admin Site Admin on this site, or make a new one as a "
                     "Super Admin")
    ADMIN_READ_ONLY = "FAIL  UniFi: the local admin is read-only -> give it Site Admin on this site"

    def rights(self, *jobs):
        """--check's exit code, its lines on UniFi's write rights and the writes it asked UniFi for."""
        FakeUniFi.official_calls, FakeUniFi.classic_calls = [], []
        before = json.dumps(FakeUniFi.state)
        rc, out = self.check(*jobs)
        self.assertEqual(json.dumps(FakeUniFi.state), before)
        lines = [x for x in out.splitlines() if "UniFi: can change" in x or "read-only" in x or "write rights" in x]
        return rc, lines, [c for c in FakeUniFi.official_calls + FakeUniFi.classic_calls if c[0] != "GET"]

    def test_key_that_may_not_write_fails_the_check(self):
        # self names the role of the key's admin; the key itself can be read-only too, which only a refused write
        # shows: 403 no right, 400 the fields are missing.
        ok = "ok    UniFi: can change networks and client names"
        unknown = "note  UniFi: write rights not known; they show on the first --apply"
        for role, key_writes, line in (
                ("admin", True, ok), ("super", True, ok), ("readonly", True, self.KEY_READ_ONLY),
                ("admin", False, self.KEY_READ_ONLY), ("", False, self.KEY_READ_ONLY), ("", True, unknown)):
            with self.subTest(role=role, key_writes=key_writes):
                FakeUniFi.roles, FakeUniFi.key_writes = {"key": role, "login": "admin"}, key_writes
                self.assertEqual(self.rights(), (int("FAIL" in line), [line], [self.PROBE]))
        # The two at odds: a read-only role, and a write refused for its fields alone. A run of joins stops there too.
        FakeUniFi.roles, FakeUniFi.key_writes = {"key": "readonly", "login": "admin"}, True
        with mock.patch.object(FakeUniFi, "_may_write", return_value=True):
            self.assertEqual(self.rights(), (1, [self.KEY_READ_ONLY], [self.PROBE]))
        # What the check now says, the first --apply would have shown.
        FakeUniFi.roles = {"key": "readonly", "login": "admin"}
        rc, _, err = self.run_main(self.cfg, "--apply")
        self.assertEqual((rc, "HTTP 403" in err), (1, True), err)

    def test_answers_that_leave_the_write_rights_open(self):
        official = FakeUniFi._official
        for code, answer in ((403, {"message": "blocked by a proxy"}), (403, "Forbidden"), (404, {"code": "api.not-found"}),
                             (500, {}), (200, {}), (302, {})):                    # 302: refused as an answer
            def odd(handler, method, path, query, body, code=code, answer=answer):
                if method == "POST":
                    return handler._send(answer, code)
                return official(handler, method, path, query, body)
            with self.subTest(code=code, answer=answer), mock.patch.object(FakeUniFi, "_official", odd):
                self.assertEqual(self.rights("vlans")[:2], (0, [
                    "note  UniFi: write rights not known; they show on the first --apply"]))
        with mock.patch.object(s.UniFiOfficial, "may_write", return_value=True):
            for data in (["x"], [], "x", [{"site_role": 5}]):
                with self.subTest(data=data), mock.patch.object(s.UniFiClassic, "_call", return_value=data):
                    self.assertEqual(self.rights("vlans")[1],
                                     ["note  UniFi: write rights not known; they show on the first --apply"])

    def test_local_admin_that_may_not_write_fails_the_check(self):
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}
        self.cfg["vlans"]["dhcp_guard"] = ""
        for mode in ("os", "legacy"):
            for role, line in (("admin", "ok    UniFi: can change networks and client names"),
                               ("readonly", self.ADMIN_READ_ONLY),
                               ("", "note  UniFi: write rights not known; they show on the first --apply")):
                with self.subTest(mode=mode, role=role):
                    FakeUniFi.mode, FakeUniFi.roles = mode, {"key": "admin", "login": role}
                    self.assertEqual(self.rights(), (int("FAIL" in line), [line], []))

    def test_names_go_with_the_local_admin_when_the_key_may_not_write(self):
        # As in a run: a write the key may not make is made with the username and password; networks can't be.
        self.cfg["unifi"].update(username="u", password="p")
        names = "ok    UniFi: can change client names (signed in with username/password)"
        FakeUniFi.roles, FakeUniFi.logouts = {"key": "readonly", "login": "admin"}, []
        self.assertEqual(self.run_main(self.cfg, "--check", "--only", "names")[0], 0)
        self.assertEqual(FakeUniFi.logouts, [("/api/auth/logout", True)])        # that sign-in is ended
        self.assertEqual(self.rights(), (1, [self.KEY_READ_ONLY, names], [self.PROBE]))
        self.assertEqual(self.rights("names"), (0, [names], [self.PROBE]))
        self.assertEqual(self.run_main(self.cfg, "--apply", "--only", "names")[0], 0)
        # The local admin's role isn't told: a run goes on with that sign-in, so no word on the key.
        FakeUniFi.roles["login"] = ""
        self.assertEqual(self.rights("names"), (0, [
            "note  UniFi: write rights not known; they show on the first --apply"], [self.PROBE]))
        # Neither may write: both are named, each once.
        FakeUniFi.roles["login"] = "readonly"
        for jobs in (["names"], []):
            self.assertEqual(self.rights(*jobs), (1, [self.KEY_READ_ONLY, self.ADMIN_READ_ONLY], [self.PROBE]))
        self.cfg["unifi"]["password"] = "x"
        refused = "FAIL  UniFi: username or password refused -> check UNIFI_USER and UNIFI_PASS"
        for jobs in (["names"], ["vlans", "names"]):
            rc, out = self.check(*jobs)
            self.assertEqual((rc, [x for x in out.splitlines() if x.startswith("FAIL")]), (1, [self.KEY_READ_ONLY, refused]))
        # A key refused for the client names: they go with the local admin, and the key's role isn't known.
        self.cfg["unifi"]["password"], FakeUniFi.key_on_classic = "p", False
        FakeUniFi.roles = {"key": "admin", "login": "admin"}
        self.assertEqual(self.rights(), (0, [
            "note  UniFi: write rights not known for networks; they show on the first --apply", names], [self.PROBE]))

    def test_no_write_rights_asked_for_jobs_that_only_read_unifi(self):
        self.cfg["aliases"] = {"enabled": True}
        self.cfg["names"] = {"direction": "unifi_to_opnsense"}
        FakeUniFi.roles = {"key": "readonly", "login": "readonly"}
        self.assertEqual(self.rights("names", "aliases"), (0, [], []))
        self.assertNotIn(("GET", "/api/s/default/self"), FakeUniFi.classic_calls)

    def test_key_accepted_only_for_200_and_403(self):
        for code in (404, 500):
            with self.subTest(code=code):
                url = self.odd_server(code)
                self.cfg["opnsense"]["url"] = url
                rc, out = self.check()
                self.assertEqual(rc, 1, out)
                self.assertNotIn("OPNsense: key accepted", out)
                fails = [x for x in out.splitlines() if x.startswith("FAIL  OPNsense")]
                self.assertEqual(fails, [f"FAIL  OPNsense: {url} answered HTTP {code} -> check opnsense.url"])

    def test_unifi_200_that_isnt_unifi_is_a_fail(self):
        # A wrong unifi.url that answers 200 to every path (a web page): not "API key accepted".
        for raw in (b"<html>Welcome</html>", b"{}"):
            with self.subTest(raw=raw):
                url = self.odd_server(200, [("Content-Type", "text/html")], raw)
                self.cfg["unifi"]["url"] = url
                rc, out = self.check()
                self.assertEqual(rc, 1, out)
                self.assertNotIn("API key accepted", out)
                fails = [x for x in out.splitlines() if x.startswith("FAIL  UniFi")]
                info = f"{url}/proxy/network/integration/v1/info"
                self.assertEqual(fails, [f"FAIL  UniFi: GET {info}: not a UniFi answer -> check unifi.url"])

    def test_certificate_not_checked_is_noted(self):
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("certificate", out)
        for section in ("opnsense", "unifi"):
            self.cfg[section]["verify_tls"] = False
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        for name in ("OPNsense", "UniFi"):
            self.assertEqual(out.count(f"note  {name}: certificate not checked (verify_tls = false)\n"), 1, out)

    def test_network_below_10_fails_the_vlans_job(self):
        with mock.patch.object(FakeUniFi, "version", "9.5.21"):
            rc, out = self.check()
            self.assertEqual(rc, 1, out)
            self.assertIn("ok    UniFi: API key accepted (Network 9.5.21)", out)
            self.assertIn("FAIL  UniFi Network 9.5.21: the vlans job needs 10.0 or later ->", out)
            self.assertEqual(out.count("FAIL"), 1, out)
            self.cfg["vlans"]["enabled"] = False
            rc, out = self.check()
            self.assertEqual(rc, 0, out)

    def test_network_version_read_as_runs_read_it(self):
        # --check and the runs agree on odd versions: "9" or 9 is too old, Unicode digits name none.
        for version, old in (("9", True), (9, True), ("٩.1", False)):
            with self.subTest(version=version), mock.patch.object(FakeUniFi, "version", version):
                rc, out = self.check()
                self.assertEqual(rc, 1 if old else 0, out)
                self.assertEqual("the vlans job needs 10.0 or later" in out, old, out)

    def test_check_reads_the_network_version_once(self):
        for version in ("9.5.21", "10.1.84"):
            with self.subTest(version=version), mock.patch.object(FakeUniFi, "version", version):
                FakeUniFi.official_calls = []
                self.check()
                self.assertEqual(FakeUniFi.official_calls.count(("GET", "info")), 1, FakeUniFi.official_calls)

    def test_api_key_needs_no_root_page(self):
        # A key proves UniFi OS: / (which some proxies don't answer) isn't asked.
        with mock.patch.object(FakeUniFi, "drop_root", True):
            rc, out = self.check()
            self.assertEqual(rc, 0, out)
            rc, out, err = self.run_main(self.cfg)
            self.assertEqual(rc, 0, out + err)

    def test_unifi_os_setting_needs_no_root_page(self):
        # unifi_os true or false is taken as the runs take it: / isn't asked.
        request = s.Http.request
        paths: list = []

        def record(http, method, path, *a, **k):
            paths.append(path)
            return request(http, method, path, *a, **k)
        for mode, unifi_os in (("os", True), ("legacy", False)):
            with self.subTest(unifi_os=unifi_os), mock.patch.object(s.Http, "request", record):
                FakeUniFi.mode, paths[:] = mode, []
                self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p", "unifi_os": unifi_os}
                rc, out = self.check()
                self.assertEqual(rc, 0, out)
                self.assertIn("client names readable (signed in with username/password)", out)
                self.assertNotIn("/", paths)

    def test_sign_in_statuses(self):
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}
        refused = "FAIL  UniFi: username or password refused -> check UNIFI_USER and UNIFI_PASS"
        for status, line in ((429, "FAIL  UniFi limits sign-ins -> wait a few minutes, then try again"),
                             (404, f"FAIL  UniFi: {self.u_url} answered HTTP 404 to the sign-in -> check unifi.url"),
                             (500, f"FAIL  UniFi: {self.u_url} answered HTTP 500 to the sign-in -> check unifi.url"),
                             (403, refused), (400, refused)):
            with self.subTest(status=status):
                FakeUniFi.login_status = status
                rc, out = self.check()
                self.assertEqual(rc, 1, out)
                self.assertIn(line + "\n", out)

    def test_wrong_key(self):
        self.cfg["opnsense"]["secret"] = "wrong"
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  OPNsense: wrong key or secret ->", out)
        self.assertNotIn("ok    OPNsense", out)

    def test_a_site_unifi_does_not_have(self):
        # Without a key, UniFi answers as if the admin had no right to it, also a full admin.
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p", "site": "werk"}
        FakeUniFi.sites_before = [("x7k2", "Halle")]
        for answer in ((403, "api.err.NoPermission"), (401, "api.err.NoSiteContext")):
            with self.subTest(answer), mock.patch.object(FakeUniFi, "no_site", answer):
                rc, out = self.check()
                self.assertEqual(rc, 1)
                self.assertIn("FAIL  UniFi: the local admin has no site 'werk' (found: Halle (x7k2), Default (default)) "
                              "-> set unifi.site\n", out)
        self.cfg["unifi"]["site"] = "default"
        for more in (set(), {"/api/self/sites"}):                       # its own site, without the right
            FakeUniFi.classic_deny = {"/api/s/default/rest/user"} | more
            self.assertIn("the local admin can't read client names -> give it Site Admin", self.check()[1])
        # With a key that finds the site, it is the admin who has no right to it.
        FakeUniFi.key_on_classic = False
        self.cfg["unifi"]["api_key"] = "key"
        with mock.patch.object(s.UniFiClassic, "sites", return_value=[{"name": "x7k2", "desc": "Halle"}]):
            rc, out = self.check()
        self.assertIn("ok    UniFi: site 'default' found", out)
        self.assertIn("the local admin can't read client names -> give it Site Admin", out)

    def test_cannot_connect(self):
        self.cfg["opnsense"]["url"] = "http://127.0.0.1:9"
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  OPNsense: GET http://127.0.0.1:9/api/", out)
        self.assertIn("cannot connect: <urlopen error [Errno", out)               # the reason, not only a hint
        self.assertIn("-> check opnsense.url", out)
        self.cfg["opnsense"]["url"] = "http://127.0.0.1:abc"                       # a bad port
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("cannot connect: nonnumeric port: 'abc' -> check opnsense.url", out)
        self.cfg["unifi"]["url"] = "http://127.0.0.1:9"
        rc, out = self.check()
        self.assertIn("FAIL  UniFi: GET http://127.0.0.1:9/proxy/network/integration/v1/info: cannot connect: "
                      "<urlopen error [Errno", out)                                # a key: no root page probed
        self.assertIn("-> check unifi.url", out)
        self.cfg["unifi"] = {"url": "http://127.0.0.1:9", "username": "u", "password": "p"}
        rc, out = self.check()
        self.assertIn("FAIL  UniFi: GET http://127.0.0.1:9/: cannot connect: <urlopen error [Errno", out)

    def test_missing_privilege_per_job(self):
        self.cfg["aliases"] = {"enabled": True}
        for path, privilege in (("interfaces/vlan_settings/search_item", "Interfaces: VLAN"),
                                ("dnsmasq/settings/search_host", "Services: Dnsmasq DNS/DHCP: Settings"),
                                ("firewall/alias/search_item", "Firewall: Alias: Edit"),
                                ("firewall/alias/add_item", "Firewall: Alias: Edit")):
            with self.subTest(path=path):
                FakeOPNsense.deny = {path}
                rc, out = self.check()
                self.assertEqual(rc, 1, out)
                self.assertIn(f'FAIL  OPNsense: the API user lacks "{privilege}" -> add it in System > Access > Users '
                              "(or the Source Networks of its group leave this machine out)\n", out)
                self.assertEqual(out.count("FAIL"), 1, out)

    def test_one_job_error_still_checks_the_others(self):
        self.cfg["aliases"] = {"enabled": True}
        with mock.patch.object(s.OPNsense, "vlans", side_effect=s.ApiError("OPNsense: unexpected answer")):
            rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL  OPNsense: OPNsense: unexpected answer -> try again", out)
        self.assertIn("ok    OPNsense: Dnsmasq hosts readable", out)
        self.assertIn("ok    OPNsense: can edit aliases", out)
        self.assertEqual(out.count("FAIL"), 1, out)

    def test_main_check_refuses_what_a_run_refuses(self):
        for change, text in (({"names": {"direction": "both", "name_from": "nick"}}, "names.name_from must be"),
                             ({"names": {"direction": "sideways"}}, "names.direction must be one of"),
                             ({"names": {"name_from": "nick"}}, "names.name_from must be"),
                             ({"max_changes": "x"}, "config: max_changes must be a whole number, 0 or more"),
                             ({"max_deletes": -1}, "config: max_deletes must be a whole number, 0 or more"),
                             ({"max_deletes": 1.5}, "config: max_deletes must be"),
                             ({"max_changes": True}, "config: max_changes must be")):
            with self.subTest(change=change):
                rc, out, err = self.run_main(dict(self.cfg, **change), "--check")
                self.assertEqual(rc, 1, out + err)
                self.assertIn(f"error: {text}", err)
                self.assertNotIn("ok ", out)                       # refused before any server is asked

    def test_unknown_settings_are_refused(self):
        for change, text in (({"vlans": dict(self.cfg["vlans"], exclude_tag=[99])},
                              "vlans.exclude_tag is not a setting (exclude_tags?)"),
                             ({"names": {"enable": False}}, "names.enable is not a setting (enabled?)"),
                             ({"alias": {"enabled": True}}, "alias is not a setting (aliases?)"),
                             ({"alerts": {"max_deletes": 0}}, "alerts.max_deletes is not a setting"),
                             ({"colour": "red"}, "colour is not a setting")):
            for args in ((), ("--check",)):
                with self.subTest(change=change, args=args):
                    rc, out, err = self.run_main(dict(self.cfg, **change), *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertEqual(err, f"error: config: {text}\n")
        with open(os.path.join(ROOT, "config.example.toml"), "rb") as f:
            example = tomllib.load(f)
        example["unifi"].update(username="u", password="p", unifi_os="auto")
        example["alerts"].update(ntfy_url="https://ntfy.sh/t", ntfy_token="t", healthchecks_url="https://hc/x")
        s.check_config(example)                                     # every key of the example is known

    def test_text_settings_of_another_type_are_refused(self):
        for section, key in (("opnsense", "url"), ("unifi", "url"), ("unifi", "site"), ("aliases", "prefix"),
                             ("aliases", "ignore_tag"), ("names", "domain"), ("names", "require_tag"),
                             ("names", "name_from"), ("names", "direction")):
            with self.subTest(key=key):
                cfg = dict(self.cfg, **{section: dict(self.cfg.get(section, {}), **{key: 5})})
                rc, out, err = self.run_main(cfg, "--check")
                self.assertEqual(rc, 1, out + err)
                self.assertEqual(err, f"error: config: {section}.{key} must be text\n")
        for guard in (True, 5, [1], ["172.16.{vlan}.1", 2]):
            with self.subTest(guard=guard):
                cfg = dict(self.cfg, vlans=dict(self.cfg["vlans"], dhcp_guard=guard))
                rc, out, err = self.run_main(cfg)
                self.assertEqual(rc, 1, out + err)
                self.assertEqual(err, "error: config: vlans.dhcp_guard must be text or a list of text\n")
        cfg = dict(self.cfg, vlans=dict(self.cfg["vlans"], dhcp_guard=["172.16.{vlan}.1", "172.16.{vlan}.2"]))
        rc, out, err = self.run_main(cfg, "--check")
        self.assertEqual(rc, 0, out + err)

    def test_site_by_name_or_id_checks_the_classic_api(self):
        # The runs give the classic API the site's short name; --check must test the same.
        FakeUniFi.sites_before = [("abc123", "Office")]
        for site in ("Default", FakeUniFi.SITE):
            with self.subTest(site=site):
                self.cfg["unifi"]["site"] = site
                rc, out = self.check()
                self.assertEqual(rc, 0, out)
                self.assertIn(f"ok    UniFi: site '{site}' found", out)
                self.assertIn("signed in with API key", out)
                self.assertIn("ok    UniFi: can change networks and client names", out)

    def test_site_short_name_first_then_id_then_name(self):
        # A site displayed "default" must not beat the site whose short name is default.
        sites = [{"id": "i1", "internalReference": "k3j9x", "name": "default"},
                 {"id": "default", "internalReference": "x", "name": "X"},
                 {"id": "i3", "internalReference": "default", "name": "Main"}]
        self.assertEqual(s.find_site(sites, "default")["id"], "i3")
        self.assertEqual(s.find_site(sites[:2], "default")["id"], "default")
        self.assertEqual(s.find_site(sites[:1], "default")["id"], "i1")
        self.assertIsNone(s.find_site(sites, "nope"))

    def test_wrong_site_lists_sites(self):
        self.cfg["unifi"]["site"] = "nope"
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  UniFi: no site 'nope' (found: Default (default)) -> set unifi.site", out)

    def test_sites_without_their_short_names(self):
        # The official API before Network 9.1.119: no value of unifi.site would do.
        real = s.UniFiOfficial._paged
        said = "an API key needs UniFi Network 9.1.119 or later here; before that, use a username and password"
        with mock.patch.object(s.UniFiOfficial, "_paged", lambda self, path, quote=True:
                               [{"id": "x", "name": "Halle"}] if path == "sites" else real(self, path, quote)):
            rc, out, err = self.run_main(self.cfg, "--check")
            self.assertEqual(rc, 1)
            self.assertIn(f"FAIL  UniFi: no site 'default' (found: Halle (None)) -> {said}\n", out)
            rc, out, err = self.run_main(self.cfg)
            self.assertEqual(rc, 1)
            self.assertIn(f"no site 'default'; found: Halle (None): {said}\n", err)

    def test_alert_variable_not_set_fails(self):
        # No alert could go out, and the runs only warn on stderr.
        for key, lead in (("ntfy_url", "ntfy"), ("healthchecks_url", "healthchecks"), ("ntfy_token", "ntfy")):
            with self.subTest(key=key), mock.patch.dict(os.environ):
                os.environ.pop("T_ALERT_UNSET", None)
                self.cfg["alerts"] = {"ntfy_url": self.a_url + "/t", key: "env:T_ALERT_UNSET"}
                rc, out = self.check()
                self.assertEqual(rc, 1, out)
                self.assertEqual([x for x in out.splitlines() if x.startswith("FAIL")],
                                 [(f"FAIL  {lead} alerts can't be sent: config refers to environment variable "
                                   f"T_ALERT_UNSET, which is not set -> set it, or remove alerts.{key}")])
        with mock.patch.dict(os.environ, {"T_ALERT_EMPTY": ""}):
            for alerts in ({"ntfy_token": "env:T_ALERT_UNSET"},            # no ntfy: the token isn't used
                           {"ntfy_url": "env:T_ALERT_EMPTY", "healthchecks_url": False},    # empty: off
                           {"ntfy_url": "env:T_ALERT_EMPTY", "ntfy_token": "env:T_ALERT_UNSET"}):
                with self.subTest(alerts=alerts):
                    self.cfg["alerts"] = alerts
                    rc, out = self.check()
                    self.assertEqual(rc, 0, out)
            # Both unset: one line for ntfy, its token unused without its address.
            self.cfg["alerts"] = {"ntfy_url": "env:T_ALERT_UNSET", "ntfy_token": "env:T_ALERT_UNSET"}
            rc, out = self.check()
            self.assertEqual(len([x for x in out.splitlines() if x.startswith("FAIL")]), 1, out)
        self.assertEqual(FakeAlerts.got, [])

    def test_switched_off_job_not_checked(self):
        self.cfg["vlans"]["enabled"] = False                              # aliases are off by default
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        paths = {p for _, p in {*FakeOPNsense.calls} - {("POST", "interfaces/vlan_settings/search_item")}}      # for the names job
        self.assertFalse(any(p.startswith(("interfaces/", "firewall/")) for p in paths), paths)
        self.assertIn("dnsmasq/settings/search_host", paths)
        self.assertNotIn("VLANs readable", out)

    def test_key_refused_on_classic(self):
        FakeUniFi.key_on_classic = False
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  UniFi: API key refused for client names", out)
        self.cfg["unifi"].update(username="u", password="p")
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertIn("signed in with username/password", out)

    def test_key_refused_on_classic_names_the_fabric(self):
        # A UniFi Fabric member has no local admin sign-in.
        FakeUniFi.key_on_classic = False
        _, out = self.check()
        self.assertIn("FAIL  UniFi: API key refused for client names -> add a local-only admin (UNIFI_USER, "
                      "UNIFI_PASS); a UniFi Fabric member takes API keys only\n", out)
        with self.assertRaises(s.ApiError) as ctx:
            s.UniFiClassic(self.u_url, site="default", api_key="key").known_clients()
        self.assertIn("to the config; a UniFi Fabric member takes API keys only)", str(ctx.exception))

    def test_api_key_refused(self):
        self.cfg["unifi"]["api_key"] = "nope"
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  UniFi: API key refused -> check UNIFI_API_KEY", out)

    def test_no_unifi_credentials(self):
        self.cfg["unifi"] = {"url": self.u_url}
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  UniFi: no api_key and no username/password -> set one in the config", out)

    def test_not_unifi_os(self):
        # An address that answers, but not with the official API.
        odd = self.odd_server(404)
        self.cfg["unifi"]["url"] = odd
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  UniFi: official API answered HTTP 404 -> use UniFi OS (server or console)", out)
        # It answers /info, then something that isn't a site list.
        FakeOdd.code, FakeOdd.raw = 200, b'{"applicationVersion": "10.0.160"}'
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("ok    UniFi: API key accepted (Network 10.0.160)", out)
        self.assertTrue(any(line.startswith("FAIL  UniFi: UniFi official API GET sites") and
                            line.endswith("-> try again") for line in out.splitlines()), out)

    def test_opnsense_answer_other_than_200_or_403(self):
        self.cfg["aliases"] = {"enabled": True}
        handle = FakeOPNsense._handle
        for path, line in (("dnsmasq/settings/search_host",
                            "FAIL  OPNsense: reading Dnsmasq hosts answered HTTP 500 -> needs OPNsense 25.7+"),
                           ("firewall/alias/add_item",
                            "FAIL  OPNsense: alias edit check answered HTTP 500 -> needs OPNsense 25.7+")):
            with self.subTest(path=path):
                def answer_500(handler, method, path=path):
                    if handler.path.removeprefix("/api/").partition("?")[0] == path:
                        handler._body()
                        return handler._send({"errorMessage": "Unexpected error"}, 500)
                    return handle(handler, method)
                with mock.patch.object(FakeOPNsense, "_handle", answer_500):
                    rc, out = self.check()
                self.assertEqual(rc, 1, out)
                self.assertIn(line, out)
                self.assertEqual(out.count("FAIL"), 1, out)

    def test_no_vlans_on_the_parents(self):
        self.cfg["vlans"]["parents"] = ["igb9"]
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertIn("ok    OPNsense: VLANs readable (0 on igb9)", out)
        self.assertIn("note  OPNsense: no VLANs on igb9; check vlans.parents", out)

    def test_no_jobs_switched_on(self):
        self.cfg["vlans"]["enabled"] = False
        self.cfg["names"] = {"enabled": False}                            # aliases are off by default
        rc, out = self.check()
        self.assertEqual(rc, 1, out)                                   # every run would fail: so does the check
        self.assertEqual(out, "FAIL  no jobs switched on -> switch one on in the config\n")
        self.assertEqual(FakeOPNsense.calls, [])

    def test_local_admin_without_rights_on_the_site(self):
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}
        FakeUniFi.mode = "legacy"
        FakeUniFi.classic_deny = {"/api/s/default/rest/user"}
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  UniFi: the local admin can't read client names -> give it Site Admin", out)

    def test_wrong_unifi_password(self):
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "x"}
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  UniFi: username or password refused -> check UNIFI_USER and UNIFI_PASS", out)

    def test_two_step_login(self):
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}
        FakeUniFi.login_status = 499
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  UniFi: this account needs two-step login -> use a local-only admin", out)

    def test_reads_client_names_as_the_run_does(self):
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertIn(("GET", "/api/s/default/rest/user"), FakeUniFi.classic_calls)

    def test_no_clients_fails_as_the_run_does(self):
        FakeUniFi.state["users"] = []
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL  UniFi returned no clients at all -> check unifi.site; a new UniFi has none until a device connects "
                      "(--only vlans works)\n", out)
        self.assertNotIn("client names readable", out)
        # A run still does the vlans job: what that one needs is said too.
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}
        FakeUniFi.roles = {"key": "admin", "login": "readonly"}
        out = self.check()[1]
        self.assertIn("FAIL  UniFi returned no clients at all", out)
        self.assertIn(self.ADMIN_READ_ONLY + "\n", out)
        FakeUniFi.roles = {"key": "admin", "login": "admin"}
        # The vlans job alone reads no clients: the login's own check still passes.
        FakeUniFi.mode = "legacy"
        rc, out = self.check("vlans")
        self.assertEqual(rc, 0, out)
        self.assertIn("ok    UniFi: client names readable (signed in with username/password)", out)

    def test_bad_ca_file_is_an_error_not_a_traceback(self):
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write("not a certificate\n")
        self.addCleanup(os.remove, f.name)
        for ca, text in (("/nonexistent/ca.pem", "verify_tls: cannot read CA file /nonexistent/ca.pem: "),
                         (f.name, f"verify_tls: cannot read CA file {f.name}: ")):
            for args in ((), ("--check",)):
                with self.subTest(ca=ca, args=args):
                    cfg = dict(self.cfg, opnsense=dict(self.cfg["opnsense"], url="https://127.0.0.1:9",
                                                       verify_tls=ca))
                    rc, out, err = self.run_main(cfg, *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn(f"error: {text}", err)

    def test_ca_file_path_with_a_control_character_is_refused(self):
        # TOML's "\u0000": ssl would raise ValueError (embedded null byte).
        for section in ("opnsense", "unifi"):
            for args in ((), ("--check",)):
                with self.subTest(section=section, args=args):
                    cfg = dict(self.cfg, **{section: dict(self.cfg[section], url="https://127.0.0.1:9",
                                                          verify_tls="/etc/ca\0.pem")})
                    rc, out, err = self.run_main(cfg, *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn(f"error: config: {section}.verify_tls holds a line break or control character",
                                  err)

    def test_verify_tls_of_another_type_is_refused(self):
        for section in ("opnsense", "unifi"):
            for args in ((), ("--check",)):
                with self.subTest(section=section, args=args):
                    cfg = dict(self.cfg, **{section: dict(self.cfg[section], verify_tls=1)})
                    rc, out, err = self.run_main(cfg, *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn(f"error: config: {section}.verify_tls must be true, false or a CA file's "
                                  "full path", err)

    def test_relative_ca_path_is_refused(self):
        # Read against the working folder: right by hand in the install folder, wrong in every scheduled run.
        for section in ("opnsense", "unifi"):
            for ca in ("ca.pem", "./ca.pem", "~/ca.pem"):
                for args in ((), ("--check",)):
                    with self.subTest(section=section, ca=ca, args=args):
                        cfg = dict(self.cfg, **{section: dict(self.cfg[section], url="https://127.0.0.1:9",
                                                              verify_tls=ca)})
                        rc, out, err = self.run_main(cfg, *args)
                        self.assertEqual(rc, 1, out + err)
                        self.assertIn(f"error: config: {section}.verify_tls: use a full path", err)

    def test_main_check_sends_no_alerts(self):
        cfg = self.with_alerts()
        cfg["opnsense"] = dict(cfg["opnsense"], key="env:T_OPN_KEY")
        with tempfile.TemporaryDirectory() as d:
            env = os.path.join(d, "sync.env")
            with open(env, "w") as f:
                f.write("T_OPN_KEY=wrong\n")
            with mock.patch.dict(os.environ):
                os.environ.pop("T_OPN_KEY", None)
                rc, out, err = self.run_main(cfg, "--check", "--env-file", env)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("wrong key or secret", out)
        self.assertEqual(FakeAlerts.got, [])


class Robustness(FakeServers):
    def test_error_responses_are_closed(self):
        # Python 3.12+ warns about an unclosed error response; 3.11 closes it silently.
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            status, _, _ = s.Http(self.cfg["opnsense"]["url"]).request("GET", "/api/x")   # no key: 401
            with redirect_stderr(io.StringIO()):
                s._post(self.cfg["opnsense"]["url"] + "/api/x", "t", {})                  # 401 too
            gc.collect()
        self.assertEqual(status, 401)
        self.assertEqual([str(w.message) for w in caught if w.category is ResourceWarning], [])

    def test_redirect_is_not_followed(self):
        url = self.odd_server(307, [("Location", self.a_url + "/api/dnsmasq/settings/add_host")])
        with self.assertRaises(s.ApiError) as ctx:
            s.OPNsense(url, "k", "s").add_host({"host": "x"})
        self.assertIn(f"HTTP 307, redirect to {self.a_url}/api/dnsmasq/settings/add_host not followed",
                      str(ctx.exception))
        self.assertEqual(FakeAlerts.got, [])                       # the key went nowhere else

    def test_3xx_without_an_address_is_an_unexpected_answer(self):
        for code, headers in ((304, ()), (300, ()), (302, ())):
            with self.subTest(code=code):
                url = self.odd_server(code, headers)
                with self.assertRaises(s.ApiError) as ctx:
                    s.Http(url).request("GET", "/x")
                self.assertEqual(str(ctx.exception), f"GET {url}/x: HTTP {code}: unexpected answer")

    def test_answer_not_utf8(self):
        url = self.odd_server(200, [("Content-Type", "text/html")], b"<html>caf\xe9</html>")
        status, _, data = s.Http(url).request("GET", "/")
        self.assertEqual((status, data), (200, "<html>caf\ufffd</html>"))
        with self.assertRaises(s.ApiError):                         # an unexpected answer, as for bad JSON
            s.OPNsense(url, "k", "s").vlans()

    def test_bad_port_classic_login(self):
        # The self-hosted check before a username/password login has its own opener.
        with self.assertRaises(s.ApiError) as ctx:
            s.UniFiClassic("http://127.0.0.1:abc", site="default", api_key=None, username="u", password="p", unifi_os="auto", verify_tls=False).login()
        self.assertIn("cannot connect", str(ctx.exception))

    def test_url_urllib_cannot_use(self):
        for url in ("http://127.0.0.1:abc", "opnsense.home.arpa"):
            with self.subTest(url=url), self.assertRaises(s.ApiError) as ctx:
                s.Http(url).request("GET", "/x")
            self.assertIn("cannot connect", str(ctx.exception))

    def test_unifi_os_probe_goes_through_http(self):
        # One place sets up connections: the probe keeps the stop deadline like every request.
        class Root(Quiet):
            def do_GET(self):
                Root.got += 1
                self._send({})
        Root.got = 0
        srv, url = serve(Root)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.assertTrue(s.UniFiClassic(url, username="u", password="p").unifi_os)
        self.addCleanup(setattr, s, "_stop_at", None)
        s._stop_at = time.monotonic() - s.STOP_WORK - 1
        with self.assertRaises(s.ApiError) as ctx:
            s.UniFiClassic(url, username="u", password="p")
        self.assertIn("no time left after SIGTERM", str(ctx.exception))
        self.assertEqual(Root.got, 1)

    def test_unifi_os_probe_of_a_lone_surrogate_is_no_crash(self):
        # "\ud800" in a JSON string parses, but can't be encoded.
        url = self.odd_server(200, raw=b'"\\ud800"')
        self.assertTrue(s.UniFiClassic(url, username="u", password="p").unifi_os)

    def test_unifi_os_probe_sends_no_accept_and_keeps_no_cookies(self):
        # As 0.1.2 and other clients probe: a JSON Accept could change the answer, the root page's
        # cookies would go with the sign-in.
        class Root(Quiet):
            def do_GET(self):
                Root.accept = self.headers.get("Accept")
                self.send_response(Root.code)
                self.send_header("Location", "/login")              # of the 302: a UniFi OS's too
                self.send_header("Set-Cookie", "TOKEN=root-page; Path=/")
                self.end_headers()
                self.wfile.write(b"<html>UniFi OS</html>")
        srv, url = serve(Root)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        for Root.code in (200, 302):
            with self.subTest(Root.code):
                Root.accept = "unset"
                u = s.UniFiClassic(url, username="u", password="p")
                self.assertTrue(u.unifi_os)
                self.assertIsNone(Root.accept)
                self.assertEqual(list(u.http.cookies), [])
                self.assertEqual(u.http.headers, {"Accept": "application/json"})

    def test_swappable_parameters_are_keyword_only(self):
        for call in (lambda: s.UniFiClassic("http://127.0.0.1:9", "default", "key"),
                     lambda: s.UniFiOfficial("http://127.0.0.1:9", "key", "default"),
                     lambda: s.run({}, [], True, False)):
            with self.assertRaises(TypeError):
                call()

    def test_fake_server_handlers_end_with_their_test(self):
        # A handler still writing after its client gave up printed its traceback into the next
        # test's captured stderr (a flaky failure). server_close waits for it; a lost client is quiet.
        class Late(Quiet):
            def do_GET(self):
                threading.Event().wait(0.3)
                self._send({})
        srv, url = serve(Late)
        with self.assertRaises(s.ApiError):
            s.Http(url, timeout=0.1).request("GET", "/x")
        err = io.StringIO()
        with redirect_stderr(err):
            srv.shutdown()
            srv.server_close()
        self.assertFalse([t for t in threading.enumerate() if "process_request_thread" in t.name])
        self.assertEqual(err.getvalue(), "")

    def test_after_a_stop_requests_get_only_the_time_left(self):
        class Slow(Quiet):
            def do_GET(self):
                Slow.got += 1
                threading.Event().wait(1)
                self._send({})
        Slow.got = 0
        srv, url = serve(Slow)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.addCleanup(setattr, s, "_stop_at", None)
        s._stop_at = time.monotonic() - s.STOP_WORK + 0.3
        start = time.monotonic()
        with self.assertRaises(s.ApiError) as ctx:
            s.Http(url).request("GET", "/x", timeout=20)
        self.assertLess(time.monotonic() - start, 0.9)
        self.assertIn("timed out", str(ctx.exception))
        s._stop_at = time.monotonic() - s.STOP_WORK - 1        # none left: not sent
        with self.assertRaises(s.ApiError) as ctx:
            s.Http(url).request("GET", "/x")
        self.assertIn("no time left after SIGTERM", str(ctx.exception))
        self.assertEqual(Slow.got, 1)

    def test_after_a_stop_alerts_get_their_own_time(self):
        class Slow(Quiet):
            def do_POST(self):
                Slow.got += 1
                self._body()
                threading.Event().wait(1)
                self._send({})
        Slow.got = 0
        srv, url = serve(Slow)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.addCleanup(setattr, s, "_stop_at", None)
        s._stop_at = time.monotonic() - s.STOP_WORK - s.STOP_ALERTS + 0.3
        err = io.StringIO()
        start = time.monotonic()
        with redirect_stderr(err):
            s._post(url + "/topic", "t", {})
        self.assertLess(time.monotonic() - start, 0.9)
        self.assertIn("timed out", err.getvalue())
        s._stop_at -= 1                                         # none left: not sent
        err = io.StringIO()
        with redirect_stderr(err):
            s._post(url + "/topic", "t", {})
        self.assertIn("alert not sent: no time left after SIGTERM", err.getvalue())
        self.assertEqual(Slow.got, 1)

    def test_bad_alert_url_is_a_warning(self):
        # A bad port is refused before sending; a header http.client can't send fails the post.
        for url, headers, start in (("http://127.0.0.1:abc/hc", {}, r"alert not sent: its address isn't valid$"),
                                    (self.a_url + "/topic", {"Authorization": "Bearer \u20ac"},
                                     r"alert to 127\.0\.0\.1:\d+ failed: its address isn't valid$")):
            with self.subTest(url=url):
                FakeAlerts.got = []
                err = io.StringIO()
                with redirect_stderr(err):
                    s._post(url, "t", headers)
                self.assertRegex(err.getvalue(), "^warning: " + start)
                self.assertEqual(FakeAlerts.got, [])

    def test_alert_url_without_a_scheme_is_refused_without_showing_it(self):
        # The topic or ping UUID in the URL is a secret: it must not go to the log.
        err = io.StringIO()
        with redirect_stderr(err):
            s._post("hc-ping.com/SECRET-UUID", "t", {})
        self.assertEqual(err.getvalue(), "warning: alert not sent: its address must start with https:// or http://\n")
        for key in ("healthchecks_url", "ntfy_url"):
            for args in ((), ("--check",)):
                with self.subTest(key=key, args=args):
                    rc, out, err = self.run_main(dict(self.cfg, alerts={key: "ntfy.sh/SECRET-TOPIC"}), *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn(f"error: config: alerts.{key} must start with https:// or http://", err)
                    self.assertNotIn("SECRET", out + err)
        # An env: value that isn't set stays a warning of the run's alerts, not a config error.
        rc, out, err = self.run_main(dict(self.cfg, alerts={"ntfy_url": "env:T_UNSET_NTFY"}), "--only", "vlans")
        self.assertEqual(rc, 0, out + err)
        s.check_config(dict(self.cfg, alerts={"ntfy_url": "HTTPS://ntfy.sh/t", "healthchecks_url": ""}))

    def test_alert_redirect_is_not_followed(self):
        url = self.odd_server(302, [("Location", self.a_url + "/topic")])
        err = io.StringIO()
        with redirect_stderr(err):
            s._post(url + "/topic", "t", {"Authorization": "Bearer tok"})
        self.assertIn("warning: alert to", err.getvalue())
        self.assertEqual(FakeAlerts.got, [])                       # the token went nowhere else

    def test_check_takes_a_redirect_to_manage_elsewhere(self):
        url = self.odd_server(302, [("Location", "https://other.example/manage")])
        self.cfg["unifi"] = {"url": url, "username": "u", "password": "p"}
        self.assertIn(f"FAIL  UniFi: POST {url}/api/login: ", self.check("vlans")[1])

    def test_check_opnsense_judged_by_its_answers(self):
        # A wrong opnsense.url that answers 200 to every path: a web page, or JSON that isn't OPNsense's.
        cfg = dict(self.cfg, vlans={"enabled": False}, aliases={"enabled": True})
        # A first answer that isn't OPNsense's: one FAIL, no "key accepted" line before it.
        for raw, failed in ((b"<html>Welcome</html>", ("GET",)), (b'{"rows": []}', ("POST",))):
            with self.subTest(raw=raw):
                url = self.odd_server(200, [("Content-Type", "text/html")], raw)
                cfg["opnsense"] = dict(self.cfg["opnsense"], url=url)
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = s.check(cfg, list(s.JOBS))
                self.assertEqual(rc, 1, out.getvalue())
                fails = [x for x in out.getvalue().splitlines() if x.startswith("FAIL")]
                paths = {"GET": ["dnsmasq/settings/search_host", "firewall/alias/search_item"],
                         "POST": ["firewall/alias/add_item"]}
                self.assertEqual(fails, [f"FAIL  OPNsense: {m} {url}/api/{paths[m].pop(0)}: not an OPNsense answer "
                                         "-> check opnsense.url" for m in failed], out.getvalue())
                self.assertEqual("OPNsense: key accepted" in out.getvalue(), raw.startswith(b"{"), out.getvalue())

    def test_missing_section_is_a_clear_error(self):
        for args, alerted in (((), True), (("--check",), False)):     # --check never alerts
            with self.subTest(args=args):
                FakeAlerts.got = []
                cfg = {k: v for k, v in self.with_alerts().items() if k != "opnsense"}
                rc, out, err = self.run_main(cfg, *args)
                self.assertEqual(rc, 1, out + err)
                self.assertIn("error: config has no [opnsense] section", err)
                self.assertNotIn("unexpected", err)
                self.assertEqual(bool(FakeAlerts.got), alerted)
        cfg = dict(self.cfg, unifi={"site": "default"})
        rc, _, err = self.run_main(cfg)
        self.assertIn("error: config: [unifi] has no url", err)

    def test_wrong_value_type_is_a_clear_error(self):
        bools = [("vlans", "enabled"), ("names", "enabled"), ("aliases", "enabled"), ("vlans", "rename"),
                 ("names", "create_missing"), ("names", "clear_names"), ("names", "list_unreserved"),
                 ("names", "reserve_ip"), ("names", "prune"), ("vlans", "delete_unused"), ("joins", "enabled"),
                 ("wifi", "enabled")]
        self.assertEqual(set(bools), set(s.keys_of("bool")))
        cases = [("vlans", "parents", "igb1", "config: vlans.parents must be a list"),
                 ("vlans", "parents", ["igb1", 1], "config: vlans.parents must be a list of card names"),
                 ("vlans", "exclude_tags", 99, "config: vlans.exclude_tags must be a list")]
        cases += [(sec, key, "false", f"config: {sec}.{key} must be true or false") for sec, key in bools]
        cases += [("unifi", "unifi_os", v, 'config: unifi.unifi_os must be true, false or "auto"') for v in ("false", 1)]
        for section, key, value, text in cases:
            with self.subTest(key=f"{section}.{key}", value=value):
                cfg = dict(self.with_alerts(), **{section: dict(self.cfg.get(section, {}), **{key: value})})
                FakeAlerts.got = []
                rc, out, err = self.run_main(cfg)
                self.assertEqual(rc, 1, out + err)
                self.assertIn(f"error: {text}", err)
                self.assertTrue(FakeAlerts.got)                       # a run alerts, as for a missing key
                rc, out, err = self.run_main(cfg, "--check")
                self.assertEqual(rc, 1, out + err)
                self.assertIn(f"error: {text}", err)
        for value in (True, False, "auto"):
            s.check_config(dict(self.cfg, unifi=dict(self.cfg["unifi"], unifi_os=value)))
        with open(os.path.join(ROOT, "config.example.toml"), "rb") as f:
            example = tomllib.load(f)
        s.check_config(example)                                    # the documented config passes
        s.check_settings(example, list(s.JOBS))

    def test_section_that_is_not_a_table_is_a_clear_error(self):
        for section in ("vlans", "names", "aliases", "joins", "wifi", "alerts"):
            for args in ((), ("--check",)):
                with self.subTest(section=section, args=args):
                    rc, out, err = self.run_main(dict(self.cfg, **{section: 1}), *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn(f"error: config: {section} must be a table ([{section}])", err)
                    self.assertNotIn("unexpected", err)
                    self.assertNotIn("Traceback", err)

    def test_exclude_tags_must_be_vlan_numbers(self):
        for value in (["guest"], [99, "x"], [1.5], [True], [99.0], [" 99"], ["+99"],
                      ["\u00b2"], ["\u0669\u0669"],     # strict: whole numbers
                      ["1234567890"]):     # int() refuses over 4300 digits: not "unexpected ValueError" later
            for args in ((), ("--check",)):
                with self.subTest(value=value, args=args):
                    cfg = dict(self.cfg, vlans=dict(self.cfg.get("vlans", {}), exclude_tags=value))
                    rc, out, err = self.run_main(cfg, *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn("error: config: vlans.exclude_tags must be a list of VLAN numbers", err)
        s.check_config(dict(self.cfg, vlans={"exclude_tags": [99, "100", "999999999"]}))   # a quoted number still works

    def test_alert_url_with_a_user_part_or_bad_form_is_refused(self):
        cases = [("https://alice:SECRET@ntfy.example/t", "must not hold a user or password (…@)"),
                 ("https://SECRET@ntfy.example/t", "must not hold a user or password (…@)"),
                 ("https://[SECRET/x", "isn't valid")]
        for key in ("healthchecks_url", "ntfy_url"):
            for url, why in cases:
                for args in ((), ("--check",)):
                    with self.subTest(key=key, url=url, args=args):
                        rc, out, err = self.run_main(dict(self.cfg, alerts={key: url}), *args)
                        self.assertEqual(rc, 1, out + err)
                        self.assertIn(f"error: config: alerts.{key} {why}", err)
                        self.assertNotIn("SECRET", out + err)
                        self.assertNotIn("Traceback", err)
                    with self.subTest(key=key, url=url, env=True), mock.patch.dict(os.environ, {"T_BAD_URL": url}):
                        rc, out, err = self.run_main(dict(self.cfg, alerts={key: "env:T_BAD_URL"}), "--check")
                        self.assertEqual(rc, 1, out + err)
                        self.assertIn(f"error: config: alerts.{key} {why}", err)
                        self.assertNotIn("SECRET", out + err)

    def test_server_url_with_a_user_part_is_refused(self):
        # Every "cannot connect" error quotes the URL: the password would reach the log and the alerts.
        for section in ("opnsense", "unifi"):
            for url in ("https://admin:SECRET@127.0.0.1:9", "https://SECRET@127.0.0.1:9/x", "admin:SECRET@127.0.0.1:9",
                        "https://admin:SECRET/x@127.0.0.1:9", "https://admin:SECRET#x@127.0.0.1:9",
                        "https://admin:SECRET?x@127.0.0.1:9"):
                for args in ((), ("--check",)):
                    with self.subTest(section=section, url=url, args=args):
                        FakeAlerts.got = []
                        cfg = self.with_alerts()
                        cfg[section] = dict(cfg[section], url=url)
                        rc, out, err = self.run_main(cfg, *args)
                        self.assertEqual(rc, 1, out + err)
                        self.assertIn(f"error: config: {section}.url must not hold a user or password (…@)", err)
                        self.assertNotIn("SECRET", out + err + repr(FakeAlerts.got))
                        self.assertEqual(bool(FakeAlerts.got), not args)

    def test_refused_alert_address_is_never_quoted(self):
        # _post refuses these with a warning (no exception) and never shows the address or its secret.
        for url, start in (("http://alice:SECRET@127.0.0.1:9/t", "alert not sent: its address must not hold a user"),
                           ("http://SECRET@127.0.0.1:9/t", "alert not sent: its address must not hold a user"),
                           ("http://ho\x1bst:9/x", "alert not sent: its address holds a space or control")):
            with self.subTest(url=url):
                err = io.StringIO()
                with redirect_stderr(err):
                    s._post(url, "t", {})
                self.assertTrue(err.getvalue().startswith(f"warning: {start}"), err.getvalue())
                self.assertNotIn("SECRET", err.getvalue())
                self.assertNotIn("\x1b", err.getvalue())

    def test_ntfy_token_must_be_ascii(self):
        # http.client can't send it, and the error blamed the address.
        for args in ((), ("--check",)):
            with self.subTest(args=args):
                rc, out, err = self.run_main(dict(self.cfg, alerts={"ntfy_url": self.a_url + "/t",
                                                                    "ntfy_token": "tk_abc\u2019"}), *args)
                self.assertEqual(rc, 1, out + err)
                self.assertIn("error: config: alerts.ntfy_token must be plain ASCII", err)
        self.assert_bad_token_skips_ntfy_only("tk_\u2019", "must be plain ASCII")
        with mock.patch.dict(os.environ, {"T_TOKEN": "tk_\u2019"}):                 # as the setup writes it
            rc, out, err = self.run_main(dict(self.cfg, alerts={"ntfy_url": self.a_url + "/t",
                                                                "ntfy_token": "env:T_TOKEN"}), "--check")
            self.assertEqual(rc, 1, out + err)
            self.assertIn("error: config: alerts.ntfy_token must be plain ASCII", err)
            self.assert_bad_token_skips_ntfy_only("env:T_TOKEN", "must be plain ASCII")

    def assert_bad_token_skips_ntfy_only(self, token, why):
        """send_alerts with a bad token: ntfy skipped with a warning, the healthchecks ping still sent."""
        FakeAlerts.got = []
        err = io.StringIO()
        with redirect_stderr(err):
            s.send_alerts({"alerts": {"ntfy_url": self.a_url + "/t", "healthchecks_url": self.a_url + "/hc",
                                      "ntfy_token": token}}, False, "x")
        self.assertEqual(err.getvalue(), f"warning: ntfy alert not sent: alerts.ntfy_token {why}\n")
        self.assertEqual([p for p, _, _ in FakeAlerts.got], ["/hc/fail"])

    def test_bad_env_token_skips_ntfy_only(self):
        # Unset or holding a line break: the healthchecks ping still goes.
        os.environ["TEST_BAD_TOKEN"] = "SECRETVAL\nX"
        self.addCleanup(os.environ.pop, "TEST_BAD_TOKEN", None)
        for var, why in (("TEST_BAD_TOKEN", "holds a line break or control character"),
                         ("TEST_TOKEN_NOT_SET", "is not set")):
            with self.subTest(var=var):
                FakeAlerts.got = []
                err = io.StringIO()
                with redirect_stderr(err):
                    s.send_alerts({"alerts": {"ntfy_url": self.a_url + "/t", "healthchecks_url": self.a_url + "/hc",
                                              "ntfy_token": f"env:{var}"}}, False, "x")
                self.assertTrue(err.getvalue().startswith("warning: ntfy alert not sent: "), err.getvalue())
                self.assertIn(var, err.getvalue())
                self.assertNotIn("SECRETVAL", err.getvalue())
                self.assertEqual([p for p, _, _ in FakeAlerts.got], ["/hc/fail"])
                FakeAlerts.got = []
                err = io.StringIO()
                with redirect_stderr(err):                       # a run that went well: no ntfy, says it can't
                    s.send_alerts({"alerts": {"ntfy_url": self.a_url + "/t", "healthchecks_url": self.a_url + "/hc",
                                              "ntfy_token": f"env:{var}"}}, True, "x")
                self.assertTrue(err.getvalue().startswith("warning: ntfy alerts can't be sent: "), err.getvalue())
                self.assertIn(var, err.getvalue())
                self.assertNotIn("SECRETVAL", err.getvalue())
                self.assertEqual([p for p, _, _ in FakeAlerts.got], ["/hc"])

    def test_ntfy_token_must_be_text(self):
        for token in (123, True, ["tk"]):
            with self.subTest(token=token):
                for args in ((), ("--check",)):
                    rc, out, err = self.run_main(dict(self.cfg, alerts={"ntfy_url": self.a_url + "/t",
                                                                        "ntfy_token": token}), *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn("error: config: alerts.ntfy_token must be text", err)
                self.assert_bad_token_skips_ntfy_only(token, "must be text")

    def test_alert_address_turned_off_with_false_is_quiet(self):
        for value in (False, 0, [], ""):
            with self.subTest(value=value):
                err = io.StringIO()
                with redirect_stderr(err):
                    s.send_alerts({"alerts": {"healthchecks_url": value, "ntfy_url": value}}, False, "x")
                self.assertEqual(err.getvalue(), "")

    def test_ntfy_address_unusable_on_an_ok_run_says_alerts_cant_be_sent(self):
        # ntfy sends only on failure: an ok run warns that a failure couldn't be told.
        for value, why in (("env:TEST_NTFY_NOT_SET", "variable TEST_NTFY_NOT_SET, which is not set"), (5, "alerts.ntfy_url must be text")):
            for ok, lead in ((True, "ntfy alerts can't be sent: "), (False, "ntfy alert not sent: ")):
                with self.subTest(value=value, ok=ok):
                    err = io.StringIO()
                    with redirect_stderr(err):
                        s.send_alerts({"alerts": {"ntfy_url": value, "healthchecks_url": "env:TEST_HC_NOT_SET"}},
                                      ok, "x")
                    lines = err.getvalue().splitlines()
                    self.assertTrue(lines[0].startswith("warning: healthchecks alert not sent: "), lines)
                    self.assertTrue(lines[1].startswith(f"warning: {lead}"), lines)
                    self.assertIn(why, lines[1])

    def test_non_ascii_alert_path_is_refused_by_check_as_by_runs(self):
        # http.client can't send it: --check refuses what a run can't send, with the same reason.
        url = self.a_url + "/caf\u00e9-SECRET"
        for args in ((), ("--check",)):
            with self.subTest(args=args):
                rc, out, err = self.run_main(dict(self.cfg, alerts={"ntfy_url": url}), *args)
                self.assertEqual(rc, 1, out + err)
                self.assertIn("error: config: alerts.ntfy_url must be ASCII (percent-encode it)", err)
                self.assertNotIn("SECRET", out + err)
        err = io.StringIO()
        with redirect_stderr(err):
            s._post(url, "t", {})
        self.assertEqual(err.getvalue(), "warning: alert not sent: its address must be ASCII (percent-encode it)\n")
        self.assertEqual(FakeAlerts.got, [])

    def test_non_ascii_alert_fragment_is_not_sent_so_not_refused(self):
        # urllib drops what follows the last #; what is before it is sent.
        s.check_config(dict(self.cfg, alerts={"ntfy_url": self.a_url + "/t#caf\u00e9"}))
        with redirect_stderr(io.StringIO()):
            s.send_alerts({"alerts": {"ntfy_url": self.a_url + "/t#caf\u00e9"}}, False, "x")
        self.assertEqual([p for p, _, _ in FakeAlerts.got], ["/t"])
        self.assertEqual(s.alert_url_problem(self.a_url + "/t#caf\u00e9#x"), "must be ASCII (percent-encode it)")

    def test_alert_address_that_cant_be_parsed_is_not_sent(self):
        # Python would still look up its host part, a secret, in DNS.
        for url in ("http://alice:SECRET@[::1/x", "http://[SECRET/x"):
            with self.subTest(url=url):
                err = io.StringIO()
                with mock.patch.object(s.socket, "getaddrinfo", side_effect=AssertionError("looked up")) as look, \
                        redirect_stderr(err):
                    s._post(url, "t", {})
                self.assertEqual(err.getvalue(), "warning: alert not sent: its address isn't valid\n")
                look.assert_not_called()

    def test_alert_address_that_isnt_text_is_skipped(self):
        for key in ("healthchecks_url", "ntfy_url"):
            for value in (5, True, ["x"]):
                with self.subTest(key=key, value=value):
                    rc, out, err = self.run_main(dict(self.cfg, alerts={key: value}))
                    self.assertEqual(rc, 1, out + err)
                    self.assertNotIn("Traceback", err)
                    name = key.split("_")[0]
                    self.assertIn(f"warning: {name} alert not sent: alerts.{key} must be text\n", err)
                    self.assertIn(f"error: config: alerts.{key} must be text\n", err)

    def test_alert_url_with_a_space_or_control_character_is_refused_without_showing_it(self):
        # Python's error would quote the URL, and its topic or ping UUID is a secret.
        # Refused addresses are never contacted, not even by the alert about the refusal.
        for key in ("healthchecks_url", "ntfy_url"):
            for url in ("http://127.0.0.1:9/SECRET-ID x", "http://127.0.0.1:9/SECRET-ID\t",
                        "http://127.0.0.1:9/SECRET\u2028", " http://127.0.0.1:9/SECRET"):
                for args in ((), ("--check",)):
                    with self.subTest(key=key, url=url, args=args), \
                            mock.patch.object(s.socket, "getaddrinfo", side_effect=AssertionError("looked up")) as look:
                        rc, out, err = self.run_main(dict(self.cfg, alerts={key: url}), *args)
                        self.assertEqual(rc, 1, out + err)
                        self.assertIn(f"error: config: alerts.{key} holds a space or control character", err)
                        self.assertNotIn("SECRET", out + err)
                        look.assert_not_called()
        err = io.StringIO()
        with redirect_stderr(err):
            s._post("http://127.0.0.1:9/SECRET-ID x/fail", "t", {})
        self.assertEqual(err.getvalue(), "warning: alert not sent: its address holds a space or control character\n")

    def test_alert_address_forms_refused_everywhere(self):
        # One rule for --check, runs and the sender: nothing that hides a user part or puts the path in the host.
        bad = ("https://user:SECRET%40127.0.0.1:1/x", "https://127.0.0.1:1\\SECRET", "https://ntfy.sh%40SECRET.invalid/t",
               "https://host%2FSECRET/x", "https://host:abc/SECRET", "https://host:99999/SECRET", "https:///SECRET",
               "https://ntfy.sh;SECRET/t", "https://ntfy.sh,SECRET/t", "https://ntfy.sh!SECRET/t", "https://[::1;SECRET]/t",
               "https://ntfy..sh/SECRET", "https://" + "a" * 64 + ".example/SECRET",
               # Read as IPv4 by the C library, "010" as octal on Linux: only the plain form is taken.
               "http://192.168.001.010/SECRET", "http://0x0a.0.0.1/SECRET", "http://192.168.1/SECRET",
               "http://3232235786/SECRET", "http://192.0xa8.1.10/SECRET")
        for url in bad:
            for key in ("healthchecks_url", "ntfy_url"):
                for args in ((), ("--check",)):
                    with self.subTest(url=url, key=key, args=args), \
                            mock.patch.object(s.socket, "getaddrinfo", side_effect=AssertionError("looked up")) as look:
                        rc, out, err = self.run_main(dict(self.cfg, alerts={key: url}), *args)
                        self.assertEqual(rc, 1, out + err)
                        self.assertIn(f"error: config: alerts.{key} isn't valid", err)
                        self.assertNotIn("SECRET", out + err)
                        look.assert_not_called()
            with self.subTest(url=url, sender=True):
                err = io.StringIO()
                with mock.patch.object(s.socket, "getaddrinfo", side_effect=AssertionError("looked up")) as look, \
                        redirect_stderr(err):
                    s._post(url, "t", {})
                self.assertEqual(err.getvalue(), "warning: alert not sent: its address isn't valid\n")
                look.assert_not_called()
        for url in ("https://xn--bcher-kva.example/t", "http://my_host:8080/t", "http://[::1]:9/t",
                    "https://HC-ping.com/u-u-i-d", "http://192.168.1.5:80/t", "http://192.168.1.5./t",
                    "https://ntfy.sh./t"):
            with self.subTest(good=url):
                s.check_config(dict(self.cfg, alerts={"ntfy_url": url, "healthchecks_url": url}))

    def test_non_ascii_alert_host_is_refused(self):
        # urllib can't send one (the Host header is Latin-1), and a lookalike slash (\u2215, \u00f7) would put
        # the topic in the host: in the warnings and DNS.
        why = "must have an ASCII host (xn--\u2026 for an international name)"
        for url in ("https://b\u00fccher.example/SECRET", "https://\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444/SECRET",
                    "https://\u0909\u0926\u093e\u0939\u0930\u0923.\u092d\u093e\u0930\u0924/SECRET",
                    "https://ntfy.sh\u2215SECRET", "https://ntfy.sh\u00f7SECRET"):
            for args in ((), ("--check",)):
                with self.subTest(url=url, args=args), \
                        mock.patch.object(s.socket, "getaddrinfo", side_effect=AssertionError("looked up")) as look:
                    rc, out, err = self.run_main(dict(self.cfg, alerts={"ntfy_url": url}), *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn(f"error: config: alerts.ntfy_url {why}", err)
                    self.assertNotIn("SECRET", out + err)
                    look.assert_not_called()
            with self.subTest(url=url, sender=True):
                err = io.StringIO()
                with redirect_stderr(err):
                    s._post(url, "t", {})
                self.assertEqual(err.getvalue(), f"warning: alert not sent: its address {why}\n")

    def test_ntfy_address_loses_a_trailing_slash(self):
        # ntfy has no ".../topic/" route, as healthchecks has none for its slugs.
        FakeAlerts.got = []
        with redirect_stderr(io.StringIO()):
            s.send_alerts({"alerts": {"ntfy_url": self.a_url + "/mytopic/"}}, False, "x")
        self.assertEqual([p for p, _, _ in FakeAlerts.got], ["/mytopic"])

    def test_secrets_a_server_echoes_are_hidden(self):
        # An error quotes the server's answer, which goes to the log and the alerts.
        key, secret, api_key, pw = "OPNKEY-1234", "OPNSECRET-1234", "UNIFIKEY-1234", "PASSWORD-1234"
        token = base64.b64encode(f"{key}:{secret}".encode()).decode()
        echo = f"bad {key} {secret} {token} {api_key} {pw}"
        url = self.odd_server(500, raw=json.dumps({"message": echo}).encode())
        with self.assertRaises(s.ApiError):
            s.UniFiOfficial(url, api_key).version()
        with self.assertRaises(s.LoginError):
            s.UniFiClassic(url, username="admin", password=pw, unifi_os=True).login()
        with self.assertRaises(s.ApiError) as ctx:
            s.OPNsense(url, key, secret).add_host({"host": "x"})
        for text in (str(ctx.exception), str(s.ApiError(echo))):
            with self.subTest(text=text):
                for value in (key, secret, token, api_key, pw):
                    self.assertNotIn(value, text)
                self.assertIn("bad ***", text)

    def test_secret_cut_or_escaped_in_an_echo_is_hidden(self):
        # The answer is cut to 200 characters (a secret across the cut kept its start), and a quoted
        # dict doubles a backslash.
        key, pw = "OPNKEY-CUT-1234", "PASS\\WORD-1234"
        s.sent_secret(pw)
        url = self.odd_server(500, raw=json.dumps({"message": "x" * 180 + key + " " + pw}).encode())
        with self.assertRaises(s.ApiError) as ctx:
            s.OPNsense(url, key, "OPNSECRET-CUT-1234").add_host({"host": "x"})
        self.assertNotIn("OPNKEY", str(ctx.exception))
        text = str(s.ApiError(f"HTTP 401: {({'message': pw})}"))
        self.assertNotIn("WORD-1234", text)
        self.assertNotIn("WORD-1234", str(s.ApiError(json.dumps({"message": pw}))))

    def test_secret_shown_as_repr_or_json_is_hidden(self):
        # Each echo writes the secret its own way: a quoted dict escapes the ', JSON the " and the é.
        pw = "p\u00e9'ss\"w\\rd-1234"
        s.sent_secret(pw)
        for echo in (f"HTTP 401: {({'message': pw})}", json.dumps({"message": pw}),
                     json.dumps({"message": pw}, ensure_ascii=False)):
            with self.subTest(echo=echo):
                self.assertNotIn(pw, echo)    # only an escaped form
                text = str(s.ApiError(echo))
                self.assertNotIn("rd-1234", text)
                self.assertIn("***", text)

    def test_secret_with_an_apostrophe_in_a_quoted_answer_is_hidden(self):
        # str() of a parsed answer wrote the secret's ' as \' when the text also held a ".
        for pw in ("pa'ssword-123", "p\u00e4'ss\"w\u00f6rd-123"):
            with self.subTest(pw=pw):
                url = self.odd_server(400, raw=json.dumps({"msg": f'refused "admin" with {pw}'}).encode())
                with self.assertRaises(s.ApiError) as ctx:
                    s.UniFiClassic(url, site="default", api_key=None, username="admin", password=pw, unifi_os=True).login()
                self.assertNotIn("rd-123", str(ctx.exception))
                self.assertIn("with ***", str(ctx.exception))

    def test_short_secret_is_hidden_where_it_stands_alone(self):
        # Under 8 characters only as a whole token: no letter or digit right before or after.
        s.sent_secret("pw1", "a\\b", "LONGSECRET-1234")
        text = s.server_text('refused pw1 for "pw1", pw1x, xpw1, 1pw1, _pw1_; LONGSECRET-1234x')
        self.assertEqual(text, 'refused *** for "***", pw1x, xpw1, 1pw1, _***_; ***x')
        self.assertEqual(s.server_text({"message": "a\\b"}), '{"message": "***"}')

    def test_short_secret_is_hidden_only_in_the_servers_text(self):
        # A short password that is a common word: our own words and the address keep it, the answer
        # hides it; 8 characters or more are hidden anywhere.
        url = self.odd_server(400, raw=json.dumps({"msg": "login refused"}).encode())
        with self.assertRaises(s.LoginError) as ctx:
            s.UniFiClassic(url, username="admin", password="login", unifi_os=True).login()
        self.assertEqual(str(ctx.exception), 'UniFi login failed: HTTP 400: {"msg": "*** refused"}')
        with self.assertRaises(s.ApiError) as ctx:
            s.UniFiClassic("http://127.0.0.1:9/login", username="admin", password="login", unifi_os=True).login()
        self.assertTrue(str(ctx.exception).startswith("POST http://127.0.0.1:9/login/api/auth/login: cannot connect"),
                        str(ctx.exception))
        s.sent_secret("LONGSECRET-1234")
        self.assertEqual(str(s.ApiError("login LONGSECRET-1234")), "login ***")

    def test_short_secret_in_names_is_hidden_not_in_our_own_words(self):
        # Names the servers sent, quoted outside server_text, are the server's text too; a summary of
        # our own words (with a name in it) is left as it is.
        s.sent_secret("pw1")
        s.sent_secret("and")                    # a short password that is one of our own words
        with self.assertRaises(s.ApiError) as ctx:
            s._ref(s.Action("names", "update", "UniFi: name and x"))
        self.assertEqual(str(ctx.exception), "UniFi: name and x: the server gave this object no id; not changed")
        official = s.UniFiOfficial("http://127.0.0.1:9", "key", site="nope")
        with mock.patch.object(official, "_paged", return_value=[{"id": "1", "name": "pw1", "internalReference": "r"}]), \
                self.assertRaises(s.ApiError) as ctx:
            official.site()
        self.assertEqual(str(ctx.exception), "UniFi official API: no site 'nope'; found: *** (r)")
        a, b = "aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"
        hosts = [{"uuid": f"u{i}", "host": n, "domain": "home.arpa", "ip": ip, "hwaddr": m, "descr": s.HOST_MARK + m}
                 for i, (m, n, ip) in enumerate(((a, "pw1", "10.0.0.1"), (b, "b", "10.0.0.2")))]
        clients = [{"mac": a, "name": "pw1", "use_fixedip": True, "fixed_ip": "10.0.0.2"},
                   {"mac": b, "name": "b", "use_fixedip": True, "fixed_ip": "10.0.0.1"}]
        with self.assertRaises(s.ApiError) as ctx:
            s.plan_names_to_opnsense(clients, [], hosts, {"domain": "home.arpa", "reserve_ip": True})
        self.assertTrue(str(ctx.exception).startswith(f"OPNsense: *** ({a}) and b ({b}) want"), str(ctx.exception))
        # A secret is hidden before the 200-character cut, so no start of it is left.
        s.sent_secret("S" * 20)
        cut = s.site_names([{"name": "x" * 190 + "S" * 20, "internalReference": "r"}])
        self.assertNotIn("SSS", cut)

    def test_secret_is_hidden_once_sent(self):
        # An unused password (here a common word) or key hides nothing; once sent, it is hidden.
        classic = s.UniFiClassic(self.u_url, site="default", api_key="KEY-ACCEPTED-1234", username="u",
                                 password="refused", unifi_os=True)
        opn = s.OPNsense(self.cfg["opnsense"]["url"], "OPNKEY-UNUSED-1234", "OPNSECRET-UNUSED-1234")
        text = "refused KEY-ACCEPTED-1234 OPNKEY-UNUSED-1234 OPNSECRET-UNUSED-1234"
        self.assertEqual(str(s.ApiError(text)), text)
        with mock.patch.object(FakeUniFi, "key_on_classic", False), self.assertRaises(s.LoginError), \
                redirect_stdout(io.StringIO()):
            classic.known_clients()                         # the key, then the password, sent
        with self.assertRaises(s.ApiError):
            opn.leases()                                    # refused: not the fake's k:s
        self.assertEqual(str(s.ApiError(text)), "refused *** *** ***")      # a short one: in our own words, kept
        self.assertEqual(s.server_text(text), "*** *** *** ***")

    def test_cut_answer_is_cannot_connect(self):
        # A proxy or a restarting server drops the connection inside the answer.
        class Cut(Quiet):
            code = 500

            def do_GET(self):
                self.send_response(self.code)
                self.send_header("Content-Length", "500")
                self.end_headers()
                self.wfile.write(b'{"message": "partial')
        srv, url = serve(Cut)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        for code, status in ((500, 500), (200, None)):
            with self.subTest(code=code), mock.patch.object(Cut, "code", code):
                with self.assertRaises(s.ApiError) as ctx:
                    s.Http(url).request("GET", "/x")
                self.assertIn("cannot connect", str(ctx.exception))
                self.assertEqual(ctx.exception.status, status)

    def test_answer_cut_at_a_read_step_is_cannot_connect(self):
        # The step that meets the end gets b"" and closes the answer quietly: the next read() raises nothing.
        class CutAtStep(Quiet):
            code, sent = 200, s.READ_STEP

            def do_GET(self):
                self.send_response(self.code)
                self.send_header("Content-Length", str(3 * s.READ_STEP))
                self.end_headers()
                self.wfile.write(b"x" * self.sent)
        srv, url = serve(CutAtStep)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        for code, status in ((200, None), (500, 500)):
            for sent in (s.READ_STEP, 2 * s.READ_STEP):
                with self.subTest(code=code, sent=sent), mock.patch.multiple(CutAtStep, code=code, sent=sent):
                    with self.assertRaises(s.ApiError) as ctx:
                        s.Http(url).request("GET", "/x")
                    self.assertIn("cannot connect", str(ctx.exception))
                    self.assertEqual(ctx.exception.status, status)

    def test_a_list_opnsense_cuts_off_is_asked_for_again(self):
        # OPNsense 26.7 does it with answers over 64 KiB, now and then or always: a chunk too short, a chunk's
        # length lost, or a clean end in the middle of the JSON.
        head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
        rows = json.dumps({"rows": [opn_host(f"h{n}", f"g{n}", "172.18.5.9", "") for n in range(300)]}).encode()
        size, part = f"{len(rows):x}\r\n".encode(), rows[:65528]
        answers = {"cut": head + b"Transfer-Encoding: chunked\r\n\r\n" + size + part,
                   "no length": head + b"Transfer-Encoding: chunked\r\n\r\nfff8\r\n" + part + rows[65528:],
                   "clean end": head + b"\r\n" + part}
        opn, real, bad = s.OPNsense(self.cfg["opnsense"]["url"], "k", "s"), FakeOPNsense._rows, []

        def answer(handler, *args, **more):
            if not bad:
                return real(handler, *args, **more)
            handler.wfile.write(bad.pop())
            handler.close_connection = True
        with mock.patch.object(FakeOPNsense, "_rows", answer):
            for name, raw in answers.items():
                for read, path in ((opn.hosts, "POST dnsmasq/settings/search_host"), (opn.leases, "GET dnsmasq/leases/search")):
                    with self.subTest(name, path=path):
                        bad[:] = [raw] * 2
                        self.assertEqual(len(read()), 3 if read == opn.hosts else 1)
                        FakeOPNsense.calls, bad[:] = [], [raw] * 9
                        with self.assertRaises(s.Unreachable) as ctx:
                            read()
                        self.assertIn(f"OPNsense {path}: the answer was cut off, 3 times in a row (README", str(ctx.exception))
                        self.assertEqual(len(FakeOPNsense.calls), 3)

    def test_the_settings_cut_off_are_asked_for_again(self):
        cut = s.Unreachable("cannot connect: cut")
        cut.__cause__ = http.client.IncompleteRead(b"")
        opn = s.OPNsense(self.cfg["opnsense"]["url"], "k", "s")
        with mock.patch.object(s.OPNsense, "_call", side_effect=[cut, {"dnsmasq": {"dhcp": {"domain": "x.test"}}}]):
            self.assertEqual(opn.domains(), ("x.test", []))

    def test_a_write_or_another_failed_read_is_not_sent_again(self):
        opn = s.OPNsense(self.cfg["opnsense"]["url"], "k", "s")
        cut = s.Unreachable("cannot connect: cut")
        cut.__cause__ = http.client.IncompleteRead(b"")
        for err, call in ((cut, lambda: opn.add_host({})), (cut, opn.apply_aliases), (s.Unreachable("timed out"), opn.hosts),
                          (s.ApiError("HTTP 500", 500), opn.leases)):
            with self.subTest(err), mock.patch.object(s.Http, "request", side_effect=err) as sent:
                self.assertRaises(s.ApiError, call)
                self.assertEqual(sent.call_count, 1)
        with mock.patch.object(s.Http, "request", return_value=(200, {}, "<html>")) as sent:        # another server
            with self.assertRaises(s.ApiError) as ctx:
                opn.hosts()
            self.assertIn("unexpected answer <html>", str(ctx.exception))
            self.assertEqual(sent.call_count, 1)

    def test_answer_size_is_limited(self):
        with mock.patch.object(s, "MAX_ANSWER", 2**20):
            for code in (200, 500):
                with self.subTest(code=code):
                    url = self.odd_server(code, raw=b"x" * (2**20 + 1))
                    with self.assertRaises(s.ApiError) as ctx:
                        s.Http(url).request("GET", "/x")
                    self.assertIn("answer over 1 MiB", str(ctx.exception))
            url = self.odd_server(200, raw=b"x" * 2**20)
            self.assertEqual(len(s.Http(url).request("GET", "/x")[2]), 2**20)

    def test_answer_ended_by_closing_is_read_in_steps(self):
        # No length, not chunked: read(MAX_ANSWER + 1) would reserve 32 MiB for a 7-byte answer.
        import tracemalloc

        class Closing(Quiet):
            raw = b'{"a": 1}'

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(self.raw)
        srv, url = serve(Closing)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        self.assertEqual(s.Http(url).request("GET", "/x")[2], {"a": 1})
        self.assertLess(tracemalloc.get_traced_memory()[1], 4 * 2**20)
        tracemalloc.stop()
        with mock.patch.object(s, "MAX_ANSWER", 2**20):
            with mock.patch.object(Closing, "raw", b"x" * 2**20):
                self.assertEqual(len(s.Http(url).request("GET", "/x")[2]), 2**20)
            with mock.patch.object(Closing, "raw", b"x" * (2**20 + 1)), self.assertRaises(s.ApiError) as ctx:
                s.Http(url).request("GET", "/x")
            self.assertIn("answer over 1 MiB", str(ctx.exception))

    def test_deeply_nested_answer_is_no_crash(self):
        # Python 3.11's json raises RecursionError, which is no ValueError; later ones parse it.
        url = self.odd_server(200, raw=b"[" * 100000 + b"]" * 100000)
        self.assertEqual(s.Http(url).request("GET", "/x")[0], 200)

    def test_answer_too_deep_to_print_is_an_unexpected_answer(self):
        # 3.14+ parse nesting that json.dumps and str() can't print back: kept as text, refused as odd.
        deep = b'{"a": ' * 80000 + b"1" + b"}" * 80000
        url = self.odd_server(200, raw=b'{"rows": [{"descr": ' + deep + b"}]}")
        self.assertIsInstance(s.Http(url).request("POST", "/x")[2], str)
        with self.assertRaises(s.ApiError) as ctx:
            s.OPNsense(url, "k", "s").vlans()
        self.assertIn("unexpected answer", str(ctx.exception))
        for depth, kind in ((s.MAX_DEPTH, list), (s.MAX_DEPTH + 1, str)):
            url = self.odd_server(200, raw=b"[" * depth + b"]" * depth)
            self.assertIsInstance(s.Http(url).request("GET", "/x")[2], kind)

    def test_depth_check_of_a_long_flat_answer_takes_little_memory(self):
        import tracemalloc
        flat = [0] * 200_000
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        self.assertFalse(s.too_deep({"rows": flat}))
        self.assertLess(tracemalloc.get_traced_memory()[1], 100_000)        # bytes: not one per value

    def test_official_api_paging_stops(self):
        official = s.UniFiOfficial("http://127.0.0.1:9", "key")
        calls = []

        def page(method, path, body=None):
            calls.append(path)
            if len(calls) > 600:
                raise AssertionError("never stops")
            return {"data": [{"id": "x"}], "totalCount": 10**9}
        with mock.patch.object(official, "_call", page), self.assertRaises(s.ApiError) as ctx:
            official._paged("sites")
        self.assertEqual(len(calls), 500)
        self.assertIn("GET sites: over 500 pages", str(ctx.exception))

    def test_official_api_paging_is_bounded_by_rows_and_bytes(self):
        # A server that ignores limit=200: more rows than asked for, or pages that add up past MAX_ANSWER.
        official = s.UniFiOfficial("http://127.0.0.1:9", "key")
        with mock.patch.object(official, "_call", return_value={"data": [{}] * 201, "totalCount": 10**9}), \
                self.assertRaises(s.ApiError) as ctx:
            official._paged("sites")
        self.assertIn("GET sites: 201 rows on a page of 200", str(ctx.exception))
        url = self.odd_server(200, [("Content-Type", "application/json")],
                              json.dumps({"data": [{"id": "x" * 40}] * 200, "totalCount": 10**9}).encode())
        official = s.UniFiOfficial(url, "key")
        with mock.patch.object(s, "MAX_ANSWER", 50_000), self.assertRaises(s.ApiError) as ctx:
            official._paged("sites")
        self.assertRegex(str(ctx.exception), r"GET sites: answers over \d+ MiB in all; stopped")

    def test_official_api_paging_without_total(self):
        # No usable totalCount: page until a page shorter than the limit.
        official = s.UniFiOfficial("http://127.0.0.1:9", "key")
        rows = [{"id": str(i)} for i in range(450)]
        for extra in ({}, {"totalCount": None}, {"totalCount": "450"}, {"totalCount": True}):
            with self.subTest(extra=extra):
                calls: list = []

                def page(method, path, body=None, calls=calls, extra=extra):
                    calls.append(path)
                    off = int(parse_qs(urlsplit(path).query)["offset"][0])
                    return dict(extra, data=rows[off:off + official.PAGE])
                with mock.patch.object(official, "_call", page):
                    self.assertEqual(official._paged("sites"), rows)
                self.assertEqual(len(calls), 3)
        for data in (None, {"id": "x"}, "x"):
            with self.subTest(data=data), mock.patch.object(official, "_call", return_value={"data": data}):
                with self.assertRaises(s.ApiError) as ctx:
                    official._paged("sites")
                self.assertIn("GET sites: unexpected answer", str(ctx.exception))

    def test_classic_list_cut_short(self):
        # meta.count above the rows sent: the server cut the list; missing clients would be "new".
        answer = {"meta": {"rc": "ok", "count": 3}, "data": [{"mac": "aa:aa:aa:aa:aa:01"}]}
        url = self.odd_server(200, raw=json.dumps(answer).encode())
        with self.assertRaises(s.ApiError) as ctx:
            s.UniFiClassic(url, site="default", api_key="key").known_clients()
        self.assertIn("UniFi GET rest/user: answer cut short (1 of 3 rows)", str(ctx.exception))
        answer["meta"]["count"] = 1
        url = self.odd_server(200, raw=json.dumps(answer).encode())
        self.assertEqual(len(s.UniFiClassic(url, site="default", api_key="key").known_clients()), 1)

    def test_wrong_typed_rows_are_unexpected_answers(self):
        # Rows that aren't dicts, or a field the planners read of another type: the answer is named,
        # not "unexpected AttributeError".
        reads = {"rest/user": lambda c: c.known_clients(), "rest/networkconf": lambda c: c.networks(),
                 "stat/sta": lambda c: c.connected_clients(), "rest/portconf": lambda c: c.port_profiles(),
                 "list/usergroup": lambda c: c.usergroups(), "stat/device-basic": lambda c: c.device_macs(),
                 "stat/user": lambda c: c.client_by_mac("02:00:5e:00:53:01")}
        for path, data in (("rest/user", None), ("rest/user", {"a": 1}), ("rest/user", ["x"]),
                           ("rest/user", [{"mac": 123456}]), ("rest/user", [{"name": 5}]),
                           ("rest/user", [{"note": 5}]), ("rest/user", [{"hostname": 5}]),
                           ("rest/user", [{"last_ip": 5}]), ("rest/user", [{"last_connection_network_name": 5}]),
                           ("stat/sta", [{"mac": 5}]), ("stat/sta", [{"ip": 5}]), ("stat/sta", [{"last_ip": 5}]),
                           ("stat/sta", [{"network": 5}]), ("stat/sta", [{"last_connection_network_name": 5}]),
                           ("stat/sta", [{"name": 5}]), ("stat/sta", [{"hostname": 5}]), ("stat/sta", [{"note": 5}]),
                           ("rest/networkconf", [{"name": 5}]), ("rest/portconf", ["x"]), ("rest/portconf", [{"name": 5}]),
                           ("rest/portconf", [{"native_networkconf_id": 5}]), ("rest/portconf", [{"voice_networkconf_id": ["x"]}]),
                           ("list/usergroup", ["x"]), ("stat/device-basic", [{"mac": 5}]),
                           *(("stat/user", [{k: 5}]) for k in ("mac", "note"))):
            with self.subTest(path=path, data=data):
                url = self.odd_server(200, raw=json.dumps({"meta": {"rc": "ok"}, "data": data}).encode())
                with self.assertRaises(s.ApiError) as ctx:
                    reads[path](s.UniFiClassic(url, site="default", api_key="key"))
                self.assertIn(f"UniFi GET {path}: unexpected answer", str(ctx.exception))
        url = self.odd_server(200, raw=json.dumps({"meta": None, "data": []}).encode())
        with self.assertRaises(s.ApiError) as ctx:
            s.UniFiClassic(url, site="default", api_key="key").known_clients()
        self.assertIn("UniFi GET rest/user: unexpected answer", str(ctx.exception))
        nets = [{"name": None, "vlan": "1", "vlan_enabled": False}, {"name": "c", "vlan": " 60 ", "vlan_enabled": True}]
        url = self.odd_server(200, raw=json.dumps({"meta": {"rc": "ok"}, "data": nets}).encode())
        self.assertEqual([(n["name"], n["vlan"]) for n in s.UniFiClassic(url, api_key="key").networks()],
                         [("", None), ("c", 60)])

        opn = s.OPNsense("http://127.0.0.1:9", "k", "s")
        reads_opn = {"vlans": opn.vlans, "hosts": opn.hosts, "leases": opn.leases, "aliases": opn.aliases}
        for read, row in (("vlans", "x"), ("vlans", {"tag": "abc"}), ("vlans", {"tag": "60.5"}), ("vlans", {"tag": " "}),
                          ("vlans", {"tag": ["60"]}), ("vlans", {"tag": "60", "descr": 5}),
                          ("vlans", {"tag": "\x1c60"}), ("vlans", {"tag": "1" * 5000}),     # int() refuses them
                          ("hosts", {"descr": 5}), ("hosts", {"host": 5}), ("leases", {"address": 5}),
                          ("leases", {"hwaddr": 5}), ("leases", {"if": ["x"]}), ("leases", {"if_descr": 5}),
                          ("aliases", {"description": s.ALIAS_MARK, "content": "x"}), ("aliases", {"name": None})):
            with self.subTest(read=read, row=row), mock.patch.object(opn, "_call", return_value={"rows": [row]}):
                with self.assertRaises(s.ApiError) as ctx:
                    reads_opn[read]()
                self.assertIn("unexpected answer", str(ctx.exception))
        with mock.patch.object(opn, "_call", return_value={"rows": [{"tag": " 60 "}, {"tag": 75}, {"tag": ""}]}):
            self.assertEqual(len(opn.vlans()), 3)

        official = s.UniFiOfficial("http://127.0.0.1:9", "key")
        with mock.patch.object(official, "_call", return_value={"data": [{"internalReference": "default"}],
                                                                "totalCount": 1}), \
                self.assertRaises(s.ApiError) as ctx:
            official.site_id()
        self.assertIn("UniFi official API GET sites: unexpected answer", str(ctx.exception))
        official._site = {"id": "S"}
        for net in ("x", {"name": "a"}, {"id": "n", "name": 5}, {"id": "n", "dhcpGuarding": ["x"]},
                    {"id": "n", "dhcpGuarding": {"trustedDhcpServerIpAddresses": "10.0.0.1"}},
                    {"id": "n", "dhcpGuarding": {"trustedDhcpServerIpAddresses": ["10.0.0.1", None]}}):
            with self.subTest(net=net), \
                    mock.patch.object(official, "_call", return_value={"data": [net], "totalCount": 1}), \
                    self.assertRaises(s.ApiError) as ctx:
                official.networks()
            self.assertIn("UniFi official API GET sites/S/networks: unexpected answer", str(ctx.exception))
        with mock.patch.object(official, "_call", return_value={"data": [{"macAddress": 5}], "totalCount": 1}), \
                self.assertRaises(s.ApiError) as ctx:
            official.device_macs()
        self.assertIn("UniFi official API GET sites/S/devices: unexpected answer", str(ctx.exception))

    def test_unreadable_unifi_vlan_is_an_unexpected_answer(self):
        # As OPNsense.vlans: read as "no VLAN", the plan would make a second network for that VLAN.
        # '²', a control character, 5000 digits (int() refuses them), a float, true; a VLAN-only network without one.
        odd = [{"vlan": "\u00b2", "vlan_enabled": True}, {"vlan": " 60\x1c", "vlan_enabled": True},
               {"vlan": "1" * 5000, "vlan_enabled": True}, {"vlan": 80.5, "vlan_enabled": True},
               {"vlan": True, "vlan_enabled": True}, {"purpose": "vlan-only", "vlan": "80"},
               {"purpose": "vlan-only", "vlan_enabled": True}]
        for i, net in enumerate(odd):
            with self.subTest(i=i):
                url = self.odd_server(200, raw=json.dumps({"meta": {"rc": "ok"}, "data": [net]}).encode())
                with self.assertRaises(s.ApiError) as ctx:
                    s.UniFiClassic(url, api_key="key").networks()
                self.assertIn("UniFi GET rest/networkconf: unexpected answer", str(ctx.exception))
        fine = [{"purpose": "corporate"}, {"vlan": "x", "vlan_enabled": False}, {"vlan": "", "vlan_enabled": True},
                {"purpose": "vlan-only", "vlan": 80, "vlan_enabled": True}]
        url = self.odd_server(200, raw=json.dumps({"meta": {"rc": "ok"}, "data": fine}).encode())
        self.assertEqual([n["vlan"] for n in s.UniFiClassic(url, api_key="key").networks()], [None, None, None, 80])
        official = s.UniFiOfficial("http://127.0.0.1:9", "key")
        official._site = {"id": "S"}
        for net in ({"vlanId": 80.0}, {"vlanId": True}, {"vlanId": "abc"}, {"vlanId": "1" * 5000},
                    {"management": "UNMANAGED"}):
            with self.subTest(net=str(net)[:20]), \
                    mock.patch.object(official, "_call", return_value={"data": [dict(net, id="n")], "totalCount": 1}):
                with self.assertRaises(s.ApiError) as ctx:
                    official.networks(guards=False)
                self.assertIn("UniFi official API GET sites/S/networks: unexpected answer", str(ctx.exception))
        fine = [{"id": "d", "management": "GATEWAY"}, {"id": "e", "management": "GATEWAY", "vlanId": 1}]
        with mock.patch.object(official, "_call", return_value={"data": fine, "totalCount": 2}):
            self.assertEqual([n["vlan"] for n in official.networks()], [None, 1])

    def test_fake_opnsense_answers_as_the_real_one(self):
        # As OPNsense's own code answers: alias rows newline-joined, del_host of an unknown uuid "not found",
        # set_* of an unknown uuid creates it, HTTP 400 {"status": 400, "message": …}.
        FakeOPNsense.state["aliases"] = [{"uuid": "a1", "name": "unifi_clock", "type": "mac",
                                          "content": "aa:aa:aa:aa:aa:01\naa:aa:aa:aa:aa:02", "description": s.ALIAS_MARK}]
        o = s.opnsense_client(self.cfg["opnsense"])
        self.assertEqual(o.aliases()[0]["content"], "aa:aa:aa:aa:aa:01\naa:aa:aa:aa:aa:02")
        o.del_host("nope")                                       # "not found" is done too
        self.assertEqual(len(FakeOPNsense.state["hosts"]), 3)
        new_h, new_a = "0b6c9a0e-3f1d-4c2a-9e57-1d2b3c4d5e6f", "7f3e2d1c-0b9a-4876-a543-210fedcba987"
        with mock.patch.object(s.OPNsense, "_look"):              # it would find them gone
            o.set_host(new_h, {"host": "x", "ip": "10.0.0.9"})
            o.set_alias(new_a, {"name": "unifi_x", "content": ""})
        self.assertIn({"uuid": new_h, "host": "x", "ip": "10.0.0.9"}, FakeOPNsense.state["hosts"])
        self.assertIn({"uuid": new_a, "name": "unifi_x", "content": ""}, FakeOPNsense.state["aliases"])
        auth = "Basic " + base64.b64encode(b"k:s").decode()
        conn = http.client.HTTPConnection(urlsplit(self.cfg["opnsense"]["url"]).netloc, timeout=10)
        self.addCleanup(conn.close)
        conn.request("POST", "/api/dnsmasq/settings/add_host", body=b"", headers={"Authorization": auth})
        resp = conn.getresponse()
        self.assertEqual((resp.status, json.loads(resp.read())), (400, {"status": 400, "message": "Invalid JSON syntax"}))

    @mock.patch.object(s.OPNsense, "_look", mock.Mock())          # the look before a set reads the same odd answer
    def test_opnsense_write_needs_a_saved_answer(self):
        # A proxy or portal page with HTTP 200 saved nothing: the write must not count as done.
        writes = [("add_host", lambda o: o.add_host({}), "dnsmasq/settings/add_host"),
                  ("set_host", lambda o: o.set_host("u1", {}), "dnsmasq/settings/set_host/u1"),
                  ("del_host", lambda o: o.del_host("u1"), "dnsmasq/settings/del_host/u1"),
                  ("add_alias", lambda o: o.add_alias({}), "firewall/alias/add_item"),
                  ("set_alias", lambda o: o.set_alias("u1", {}), "firewall/alias/set_item/u1")]
        for raw in (b"", b"<html>portal</html>", b"{}", b'{"result": "ok"}', b"[]", b'{"result": "deleted"}'):
            for name, call, path in writes:
                if raw == b'{"result": "deleted"}' and name == "del_host":
                    continue
                with self.subTest(raw=raw, write=name):
                    url = self.odd_server(200, raw=raw)
                    with self.assertRaises(s.ApiError) as ctx:
                        call(s.OPNsense(url, "k", "s"))
                    self.assertIn(f"OPNsense POST {path}: unexpected answer", str(ctx.exception))
        for raw, name, call, _ in [(b'{"result": "saved", "uuid": "u1"}', *writes[0]),
                                   (b'{"result": "saved"}', *writes[4]),
                                   (b'{"result": "deleted"}', *writes[2]),
                                   (b'{"result": "not found"}', *writes[2])]:     # gone already: the end wanted
            with self.subTest(ok=raw, write=name):
                call(s.OPNsense(self.odd_server(200, raw=raw), "k", "s"))

    def test_uuids_go_into_paths_as_they_are(self):
        # Every id of both servers is a UUID: each write's path holds it unchanged.
        run = EndToEnd.run_sync
        self.assertEqual(run(self)[0], 0)
        self.assertIn(("POST", f"/api/s/default/upd/user/{uuid_for('u1')}"), FakeUniFi.classic_calls)
        self.assertIn(("PUT", f"/api/s/default/rest/networkconf/{uuid_for('n60')}"), FakeUniFi.classic_calls)
        FakeOPNsense.state["vlans"][0]["descr"], FakeUniFi.put_part = "Lager", "refused"            # the official API's turn
        self.assertEqual(run(self)[0], 0)
        self.assertIn(("PUT", f"sites/{FakeUniFi.SITE}/networks/{uuid_for('n60')}"), FakeUniFi.official_calls)

    def test_ids_from_answers_are_quoted_in_paths(self):
        # An id with / ? # or .. must not send the write to another path of the server.
        opn = s.OPNsense(self.cfg["opnsense"]["url"], "k", "s")
        with mock.patch.object(s.OPNsense, "_look"):              # it would find them gone
            opn.set_host("a/b?c", {"host": "x"})
            opn.del_host("../x")
            opn.set_alias("a#b", {"name": "x"})
        self.assertEqual(FakeOPNsense.calls[-3:], [("POST", "dnsmasq/settings/set_host/a%2Fb%3Fc"),
                                                    ("POST", "dnsmasq/settings/del_host/..%2Fx"),
                                                    ("POST", "firewall/alias/set_item/a%23b")])
        classic = s.UniFiClassic(self.u_url, site="default", api_key="key")
        with self.assertRaises(s.ApiError):
            classic.update_client("a/b", {"name": "x"})
        net = s.normalize_classic_network(dict(FakeUniFi.state["nets"][1], _id="a b"))
        with mock.patch.object(classic, "networks", return_value=[net]), self.assertRaises(s.ApiError):
            classic.update_network(net, "x", None)
        self.assertEqual(FakeUniFi.classic_calls[-2:], [("POST", "/api/s/default/upd/user/a%2Fb"),
                                                        ("PUT", "/api/s/default/rest/networkconf/a%20b")])
        FakeUniFi.state["onets"].append({"id": "a b", "name": "x", "management": "UNMANAGED", "vlanId": 80})
        official = s.UniFiOfficial(self.u_url, "key")
        with self.assertRaises(s.ApiError) as ctx:
            official.networks()
        self.assertIn("HTTP 404", str(ctx.exception))                     # not "cannot connect"
        official._site = {"id": "S/1"}
        net = {"id": "n?1", "name": "w", "vlan": 60, "third_party": True, "dhcp_guard": [], "raw": {}}
        with mock.patch.object(official, "_record", return_value=net), self.assertRaises(s.ApiError):
            official.update_network(net, "x", None)
        with self.assertRaises(s.ApiError):
            official.delete_network("n?1")
        self.assertEqual(FakeUniFi.official_calls[-3:], [("GET", f"sites/{FakeUniFi.SITE}/networks/a%20b"),
                                                         ("PUT", "sites/S%2F1/networks/n%3F1"),
                                                         ("DELETE", "sites/S%2F1/networks/n%3F1")])

    def test_leases_answer_is_checked(self):
        for raw in (b"[]", b"portal", b'{"rows": null}', b""):
            with self.subTest(raw=raw):
                with self.assertRaises(s.ApiError) as ctx:
                    s.OPNsense(self.odd_server(200, raw=raw), "k", "s").leases()
                self.assertIn("OPNsense GET dnsmasq/leases/search: unexpected answer", str(ctx.exception))
        # No query string: the real call reads paging from a POST body only (at most 9999 rows).
        opn = s.OPNsense("http://127.0.0.1:9", "k", "s")
        with mock.patch.object(opn.http, "request", return_value=(200, {}, {"rows": []})) as req:
            self.assertEqual(opn.leases(), [])
        self.assertEqual(req.call_args.args[:2], ("GET", "/api/dnsmasq/leases/search"))

    def test_official_api_waits_longer(self):
        # UniFi 11.1.58's notes: official API calls could stall up to 40 s. The other calls keep 20 s.
        waits = []

        def opened(req, timeout):
            waits.append(timeout)
            raise s.urllib.error.URLError("stop")
        for client, want in ((s.UniFiOfficial("http://127.0.0.1:9", "key"), 45),
                             (s.UniFiClassic("http://127.0.0.1:9", site="default", api_key="key"), 20),
                             (s.OPNsense("http://127.0.0.1:9", "k", "s"), 20)):
            with self.subTest(client=type(client).__name__):
                waits.clear()
                with mock.patch.object(client.http.opener, "open", opened), self.assertRaises(s.ApiError):
                    client.http.request("GET", "/x")
                self.assertEqual(waits, [want])
        # A call that started just before a SIGTERM still ends within the stop's STOP_WORK seconds.
        self.assertLess(45, s.STOP_WORK)

    def test_client_refused_inside_an_ok_answer(self):
        inner = {"meta": {"rc": "ok"}, "data": [{"meta": {"rc": "error", "msg": "api.err.MacUsed"}, "data": []}]}
        url = self.odd_server(200, raw=json.dumps(inner).encode())
        with self.assertRaises(s.ApiError) as ctx:
            s.UniFiClassic(url, site="default", api_key="key").create_client({"mac": "aa:aa:aa:aa:aa:01", "name": "x"})
        self.assertIn("UniFi POST group/user failed: api.err.MacUsed", str(ctx.exception))
        self.assertTrue(s.not_taken(ctx.exception))
        self.assertFalse(s.not_taken(s.LoginError("a wrong password", 400)))

    def test_official_api_error_text(self):
        # A refused key may answer {"error": {...}}; an answer without a message is shown, not "None".
        for answer, text in (({"error": {"code": 401, "message": "Unauthorized"}}, "HTTP 401: Unauthorized"),
                             ({"statusCode": 401}, 'HTTP 401: {"statusCode": 401}')):
            with self.subTest(answer=answer):
                url = self.odd_server(401, raw=json.dumps(answer).encode())
                with self.assertRaises(s.ApiError) as ctx:
                    s.UniFiOfficial(url, "key").site_id()
                self.assertIn(text, str(ctx.exception))

    def test_reloads_wait_longer_than_other_calls(self):
        # OPNsense answers a reload when all its steps have run; it gives each 120 s.
        class Slow(Quiet):
            def do_POST(self):
                self._body()
                threading.Event().wait(0.5)
                self._send({"status": "ok"})
        srv, url = serve(Slow)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        opn = s.OPNsense(url, "k", "s")
        opn.http.timeout = 0.2
        opn.apply_aliases()
        with self.assertRaises(s.ApiError) as ctx:
            opn.add_alias({"name": "x"})
        self.assertIn("timed out", str(ctx.exception))

    def test_unifi_api_key_must_be_ascii(self):
        # http.client can't send it, and its error named the key's characters.
        for api_key in ("key\u200b", "env:T_KEY"):
            for args in ((), ("--check",)):
                with self.subTest(api_key=api_key, args=args), mock.patch.dict(os.environ, {"T_KEY": "k\u2019"}):
                    rc, out, err = self.run_main(dict(self.cfg, unifi=dict(self.cfg["unifi"], api_key=api_key)), *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn("error: config: unifi.api_key must be plain ASCII", err)

    def test_secret_that_isnt_text_is_refused(self):
        for section, key in (("opnsense", "key"), ("opnsense", "secret"), ("unifi", "api_key"),
                             ("unifi", "username"), ("unifi", "password")):
            for value in (123, ["x"], 1.5):
                for args in ((), ("--check",)):
                    with self.subTest(key=f"{section}.{key}", value=value, args=args):
                        cfg = dict(self.cfg, **{section: dict(self.cfg[section], **{key: value})})
                        rc, out, err = self.run_main(cfg, *args)
                        self.assertEqual(rc, 1, out + err)
                        self.assertIn(f"error: config: {section}.{key} must be text", err)
                        self.assertNotIn("Traceback", err)

    def test_text_around_an_ipv6_host_is_refused(self):
        # Pythons before 3.11.4 split "SECRET[::1]" without an error (hostname "::1"): the check must
        # not rely on urlsplit refusing it, or the secret goes to DNS and the warning.
        for netloc in ("SECRET[::1]", "[::1]SECRET", "SECRET[::1]:9"):
            with self.subTest(netloc=netloc):
                old = s.urllib.parse.SplitResult("https", netloc, "/t", "", "")
                with mock.patch.object(s.urllib.parse, "urlsplit", return_value=old):
                    self.assertEqual(s.alert_url_problem("https://x/t"), "isn't valid")
        for url in ("http://[::1]:9/t", "http://[::1]/t", "https://[2001:db8::5]:8443/t", "https://[::1]:/t"):
            with self.subTest(good=url):
                self.assertIsNone(s.alert_url_problem(url))

    def test_fail_ping_keeps_the_query(self):
        # healthchecks' "?create=1" addresses: /fail goes on the path, not into the query.
        # A trailing / is dropped for both pings: healthchecks' slug addresses have no ".../slug/" route.
        for given, ok, path in (("/KEY/sync?create=1", False, "/KEY/sync/fail?create=1"),
                                ("/KEY/sync?create=1", True, "/KEY/sync?create=1"),
                                ("/KEY/sync/", True, "/KEY/sync"), ("/KEY/sync/?create=1", True, "/KEY/sync?create=1"),
                                ("/KEY/sync/", False, "/KEY/sync/fail")):
            with self.subTest(given=given, ok=ok):
                FakeAlerts.got = []
                with redirect_stderr(io.StringIO()):
                    s.send_alerts({"alerts": {"healthchecks_url": self.a_url + given}}, ok, "x")
                self.assertEqual([p for p, _, _ in FakeAlerts.got], [path])

    def test_literal_secret_with_a_line_break_is_refused_without_showing_it(self):
        # As env: values are: an api_key or ntfy_token with one would be quoted whole in an error.
        cases = [("opnsense", "key"), ("opnsense", "secret"), ("unifi", "api_key"), ("unifi", "username"),
                 ("unifi", "password"), ("alerts", "ntfy_token")]
        for section, key in cases:
            for args in ((), ("--check",)):
                with self.subTest(key=f"{section}.{key}", args=args):
                    cfg = self.with_alerts()
                    cfg[section] = dict(cfg.get(section, {}), **{key: "SECRET\nVALUE"})
                    FakeAlerts.got = []
                    rc, out, err = self.run_main(cfg, *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn(f"error: config: {section}.{key} holds a line break or control character", err)
                    self.assertNotIn("SECRET", out + err + repr(FakeAlerts.got))
        self.assert_bad_token_skips_ntfy_only("TOK\nEN", "holds a line break or control character")
        with redirect_stderr(io.StringIO()):
            s.send_alerts({"alerts": 1}, False, "x")                          # not a table: no crash

    def test_server_answer_in_an_error_is_cut(self):
        # A proxy page or a long answer must not go whole into the log and the alert.
        long = "x" * 1000 + "MARKER" + "y" * 4000
        cases = [
            (500, long, lambda url: s.OPNsense(url, "k", "s").vlans()),
            (200, json.dumps({"result": "failed", "validations": long}),
             lambda url: s.OPNsense(url, "k", "s").add_alias({})),
            (500, long, lambda url: s.OPNsense(url, "k", "s").apply_dnsmasq()),
            (200, json.dumps({"status": "failed", "status_msg": long}),
             lambda url: s.OPNsense(url, "k", "s").apply_dnsmasq()),
            (500, long, lambda url: s.UniFiClassic(url, site="default", api_key="key").known_clients()),
            (500, long, lambda url: s.UniFiClassic(url, site="default", api_key=None, username="u", password="p", unifi_os=True).login()),
            (500, json.dumps({"message": long}), lambda url: s.UniFiOfficial(url, "key").site_id()),
        ]
        for i, (code, raw, call) in enumerate(cases):
            with self.subTest(case=i):
                url = self.odd_server(code, [], raw.encode())
                with self.assertRaises(s.ApiError) as ctx:
                    call(url)
                self.assertNotIn("MARKER", str(ctx.exception))
                self.assertLess(len(str(ctx.exception)), 400)
        url = self.odd_server(500, [], long.encode())
        rc, out, err = self.run_main(dict(self.with_alerts(), opnsense={"url": url, "key": "k", "secret": "s"}))
        self.assertEqual(rc, 1, out + err)
        self.assertIn("HTTP 500: xxx", err)
        self.assertNotIn("MARKER", err + repr(FakeAlerts.got))

    def test_unifi_version_is_cut_and_cleaned(self):
        official = s.UniFiOfficial("http://127.0.0.1:9", "key")
        answer = (200, {}, {"applicationVersion": "9\x1b" + "x" * 1000 + "MARKER"})
        with mock.patch.object(official.http, "request", return_value=answer):
            status, version = s.unifi_version(official)
        self.assertEqual(status, 200)
        self.assertTrue(version.startswith("9?x"), version[:20])
        self.assertNotIn("MARKER", version)

    def test_other_server_texts_are_cut_and_cleaned(self):
        long = "x" * 1000 + "MARKER" + "y" * 4000
        url = self.odd_server(302, [("Location", "http://other/" + long)])
        with self.assertRaises(s.ApiError) as ctx:
            s.OPNsense(url, "k", "s").vlans()
        self.assertNotIn("MARKER", str(ctx.exception))
        for opener in ("urllib.request.OpenerDirector.open",):
            with mock.patch(opener, side_effect=http.client.BadStatusLine(long)), self.assertRaises(s.ApiError) as ctx:
                s.OPNsense("http://127.0.0.1:9", "k", "s").vlans()
            self.assertNotIn("MARKER", str(ctx.exception))
            with mock.patch(opener, side_effect=http.client.BadStatusLine(long)), self.assertRaises(s.ApiError) as ctx:
                s.UniFiClassic(self.u_url, site="default", api_key=None, username="u", password="p", unifi_os=True).login()
            self.assertNotIn("MARKER", str(ctx.exception))
        self.assertLessEqual(len(s.site_names([{"name": long, "internalReference": "a"}] * 3)), 200)
        out = io.StringIO()
        with redirect_stdout(out):
            rep = s.Report()
            rep.ok("UniFi: API key accepted (Network 9\x1b[2J)")
            rep.fail("UniFi: no site 'x' (found: a\nb)", "set unifi.site")
        self.assertNotIn("\x1b", out.getvalue())
        self.assertIn("(Network 9?[2J)", out.getvalue())
        self.assertIn("(found: a?b)", out.getvalue())

    def test_setup_lists_show_control_characters_as_question_marks(self):
        out = io.StringIO()
        with redirect_stdout(out), mock.patch("builtins.input", return_value="1"):
            s.pick_site([("default", "Depot\x1b[2J")])
            s.pick_site([("a", "One\nTwo"), ("b", "B")])
        self.assertNotIn("\x1b", out.getvalue())
        self.assertIn("UniFi site: Depot?[2J (default).", out.getvalue())
        self.assertIn("  1  One?Two (a)", out.getvalue())


class Tls(FakeServers):
    """OPNsense and UniFi over HTTPS, with a self-signed certificate for 127.0.0.1 made here."""

    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("no openssl command to make a certificate")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cert, key = (os.path.join(cls.tmp.name, n) for n in ("cert.pem", "key.pem"))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "2", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", key, "-out", cert], check=True, capture_output=True, timeout=60)
        cls.tls = (cert, key)

    def run_with(self, verify, unifi):
        self.cfg["opnsense"]["verify_tls"] = verify
        self.cfg["unifi"] = dict(unifi, url=self.u_url, verify_tls=verify)
        out = io.StringIO()
        with redirect_stdout(out):
            rc = s.run(self.cfg, list(s.JOBS), do_apply=False, force=False)
        return rc, out.getvalue()

    def test_https(self):
        self.assertTrue(self.u_url.startswith("https://"))
        # The key on both APIs; a local admin, where the UniFi OS check opens its own connection.
        for unifi in ({"api_key": "key"}, {"username": "u", "password": "p"}):
            for verify in (False, self.tls[0]):              # what the setup writes; a CA file
                with self.subTest(unifi=unifi, verify=verify):
                    rc, out = self.run_with(verify, unifi)
                    self.assertEqual(rc, 0, out)
                    self.assertIn("Dry run", out)
            with self.subTest(unifi=unifi, verify=True), self.assertRaises(s.ApiError) as ctx:
                self.run_with(True, unifi)                   # the system's CAs don't know the certificate
            self.assertIn("cannot connect", str(ctx.exception))
            self.assertIn("CERTIFICATE_VERIFY_FAILED", str(ctx.exception))


class StrictTls(unittest.TestCase):
    """A CA file and a server certificate without an Authority Key Identifier: only the strict check
    (Python 3.13+'s default) refuses it."""

    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("no openssl command to make a certificate")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        d = cls.tmp.name
        with open(os.path.join(d, "ext.cnf"), "w") as f:
            f.write("subjectAltName = IP:127.0.0.1\nauthorityKeyIdentifier = none\nsubjectKeyIdentifier = none\n")
        with open(os.path.join(d, "own.cnf"), "w") as f:
            f.write("subjectAltName = IP:127.0.0.1\nkeyUsage = digitalSignature, keyCertSign\n")
        ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
        for cmd in (["req", "-x509", *ec, "-days", "2", "-subj", "/CN=test-ca", "-keyout", "ca.key", "-out", "ca.pem"],
                    ["req", "-new", *ec, "-subj", "/CN=127.0.0.1", "-keyout", "leaf.key", "-out", "leaf.csr"],
                    ["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "2",
                     "-extfile", "ext.cnf", "-out", "leaf.pem"],
                    # As UniFi's own: self-signed, may sign, no Basic Constraints.
                    ["x509", "-req", "-in", "leaf.csr", "-signkey", "leaf.key", "-days", "2",
                     "-extfile", "own.cnf", "-out", "own.pem"]):
            subprocess.run(["openssl", *cmd], check=True, capture_output=True, timeout=60, cwd=d)

    def test_a_servers_own_certificate_as_ca_file(self):
        d = self.tmp.name
        srv, url = serve(FakeOdd, (os.path.join(d, "own.pem"), os.path.join(d, "leaf.key")))
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        FakeOdd.code, FakeOdd.reply_headers, FakeOdd.raw = 200, [], b"{}"
        http = s.Http(url, os.path.join(d, "own.pem"))
        http.ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        with self.assertRaises(s.ApiError) as ctx:
            http.request("GET", "/")
        self.assertIn("Python 3.13+ checks certificates more strictly", str(ctx.exception))
        self.assertEqual(s.connect_todo(ctx.exception, "unifi"), "replace the certificate (README, TLS)")
        http.ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        self.assertEqual(http.request("GET", "/")[0], 200)

    def test_strict_check_failure_has_a_hint(self):
        d = self.tmp.name
        srv, url = serve(FakeOdd, (os.path.join(d, "leaf.pem"), os.path.join(d, "leaf.key")))
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        FakeOdd.code, FakeOdd.reply_headers, FakeOdd.raw = 200, [], b"{}"
        hint = "Python 3.13+ checks certificates more strictly: make a new certificate, or see the README (TLS)"
        http = s.Http(url, os.path.join(d, "ca.pem"))
        http.ctx.verify_flags |= ssl.VERIFY_X509_STRICT           # as on 3.13+, also on 3.11
        with self.assertRaises(s.ApiError) as ctx:
            http.request("GET", "/")
        self.assertIn("Missing Authority Key Identifier (_ssl.c", str(ctx.exception))
        self.assertTrue(str(ctx.exception).endswith(hint), str(ctx.exception))
        http.ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        self.assertEqual(http.request("GET", "/")[0], 200)
        with self.assertRaises(s.ApiError) as ctx:                  # another certificate error: no hint
            s.Http(url, True).request("GET", "/")
        self.assertNotIn(hint, str(ctx.exception))


class Answers:
    """Feeds scripted answers to input() and getpass(); then end of input (EOFError). enter: the questions
    (by how they start) answered with Enter, without using up an answer."""

    def __init__(self, *answers, enter=()):
        self.answers = list(answers)
        self.prompts = []
        self.enter = enter

    def __call__(self, prompt=""):
        self.prompts.append(prompt)
        if self.enter and prompt.startswith(self.enter):
            return ""
        if not self.answers:
            raise EOFError
        return self.answers.pop(0)


def answered(ask, *answers):
    """What ask, one of the setup's functions, returns and prints when these are typed, all of them."""
    feed, out = Answers(*answers), io.StringIO()
    with mock.patch("builtins.input", feed), mock.patch("getpass.getpass", feed), redirect_stdout(out):
        got = ask()
    if feed.answers:
        raise AssertionError(f"not asked for: {feed.answers}")
    return got, out.getvalue()


# The questions after the alerts' addresses: most tests take their defaults (all off, "warn").
CHECKS_ASKED = ("If the two differ", "Delete the UniFi networks", "Send an ntfy message", "Save these as expected",
                "Card (blank = none)")


class Setup(FakeServers):
    enter: ClassVar[tuple] = CHECKS_ASKED

    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.config = os.path.join(self.dir.name, "config.toml")
        self.env = os.path.join(self.dir.name, "sync.env")
        patcher = mock.patch.dict(os.environ, {"UNIFISYNC_ON_OPNSENSE": "0"})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.clear_env()

    def clear_env(self):
        for name in s.ENV_NAMES:
            os.environ.pop(name, None)

    def setup(self, *answers):
        feed = Answers(*answers, enter=self.enter)
        out = io.StringIO()
        with mock.patch("builtins.input", feed), mock.patch("getpass.getpass", feed), \
                redirect_stdout(out), redirect_stderr(out):
            rc = s.main(["--setup", "-c", self.config, "--env-file", self.env])
        return rc, out.getvalue(), feed

    def happy(self):
        return (self.o_url_answer(), "k", "s",                  # OPNsense address, key, secret
                self.u_url, "key",                              # UniFi address, API key (one site: no question)
                "", "", "y",                                    # vlans, names, aliases
                "",                                             # cards: the one with a lease on a VLAN
                self.a_url + "/topic", "")                      # ntfy, healthchecks

    def o_url_answer(self):
        return self.cfg["opnsense"]["url"]

    def test_output_failing_after_the_last_question_is_one_error_line(self):
        # A full disk (or EIO) on stdout: the setup ends with an error line that says the files are
        # written, and 1, not a traceback; also when it fails in the check after them.
        for line, want in (("Wrote ", "error: [Errno 28] No space left on device; the files are written\n"),
                           ("\nChecking:", "error: [Errno 28] No space left on device; the files are written\n")):
            class FullFrom(io.StringIO):
                def write(self, text, line=line):
                    if text.startswith(line):
                        raise OSError(errno.ENOSPC, "No space left on device")
                    return super().write(text)
            with self.subTest(line=line):
                for path in (self.config, self.env):
                    if os.path.exists(path):
                        os.remove(path)
                feed, err = Answers(*self.happy(), enter=self.enter), io.StringIO()
                with mock.patch("builtins.input", feed), mock.patch("getpass.getpass", feed), \
                        redirect_stdout(FullFrom()), redirect_stderr(err):
                    rc = s.main(["--setup", "-c", self.config, "--env-file", self.env])
                self.assertEqual(rc, 1)
                self.assertEqual(err.getvalue(), want)
                self.assertTrue(os.path.isfile(self.config) and os.path.isfile(self.env))

    def test_happy_path(self):
        rc, out, feed = self.setup(*self.happy())
        self.assertEqual(rc, 0, out)
        self.assertEqual(os.stat(self.config).st_mode & 0o777, 0o644)
        self.assertEqual(os.stat(self.env).st_mode & 0o777, 0o600)
        with open(self.env) as f:
            env = f.read()
        self.assertTrue(env.startswith("SYNC_ARGS=\n"), env)
        self.assertEqual(s.read_env_file(self.env), {"SYNC_ARGS": "", "OPN_KEY": "k", "OPN_SECRET": "s",
                                                      "UNIFI_API_KEY": "key", "NTFY_URL": self.a_url + "/topic"})
        with open(self.config, "rb") as f:
            cfg = tomllib.load(f)
        self.assertEqual(cfg["opnsense"], {"url": self.cfg["opnsense"]["url"], "key": "env:OPN_KEY",
                                           "secret": "env:OPN_SECRET", "verify_tls": False})
        self.assertEqual(cfg["unifi"]["api_key"], "env:UNIFI_API_KEY")
        self.assertEqual(cfg["unifi"]["site"], "default")
        self.assertNotIn("username", cfg["unifi"])
        self.assertEqual(cfg["vlans"]["parents"], ["igb1"])
        self.assertTrue(cfg["aliases"]["enabled"])
        self.assertEqual(cfg["alerts"], {"ntfy_url": "env:NTFY_URL"})
        self.assertIn("Cards carrying the VLANs (e.g. 1,2) [2]: ", feed.prompts)
        self.assertIn("UniFi site: Default (default).", out)
        self.assertIn("ok    OPNsense: can edit aliases", out)
        self.assertIn("Dry run. Re-run with --apply", out)
        self.assertEqual(FakeAlerts.got, [])
        self.assertEqual(len(FakeUniFi.state["onets"]), 2)                 # nothing changed
        # The script then runs with what was written.
        out2, err2 = io.StringIO(), io.StringIO()
        self.clear_env()
        with redirect_stdout(out2), redirect_stderr(err2):
            rc = s.main(["-c", self.config, "--env-file", self.env])
        self.assertEqual(rc, 0, out2.getvalue() + err2.getvalue())

    def test_redirecting_address_says_why(self):
        odd = self.odd_server(302, [("Location", "https://opnsense.home.arpa/")])
        happy = self.happy()
        answers = [odd, "k", "s", self.o_url_answer(), *happy[3:]]   # then the right address; the key is kept
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("redirect to https://opnsense.home.arpa/ not followed", out)

    def test_address_answering_200_but_not_as_the_server_asked_again(self):
        # A wrong address that answers every path with a web page: not "key accepted".
        odd = self.odd_server(200, [("Content-Type", "text/html")], b"<html>hi</html>")
        happy = self.happy()
        for i, (answers, said) in enumerate((([odd, "k", "s", self.o_url_answer(), *happy[3:]], f"{odd}: not an OPNsense answer"),
                              ([*happy[:3], odd, "key", self.u_url, "key", *happy[5:]],
                               f"{odd}: not a UniFi answer; is it UniFi OS?"))):
            with self.subTest(said=said):
                self.config, self.env = (os.path.join(self.dir.name, f"{i}-{n}") for n in ("config.toml", "sync.env"))
                rc, out, _ = self.setup(*answers)
                self.assertEqual(rc, 0, out)
                self.assertIn(said, out)
                self.assertEqual(out.count("OPNsense: key accepted."), 1, out)          # the right address only
                self.assertEqual(out.count("UniFi: API key accepted (Network 10.0.160)."), 1, out)

    def test_unifi_key_with_odd_characters_asked_again(self):
        answers = list(self.happy())
        answers[4:4] = ["key\u2026"]                         # pasted with an ellipsis
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("API key", out)
        self.assertEqual(s.read_env_file(self.env)["UNIFI_API_KEY"], "key")

    def test_answer_sync_env_cannot_hold_asked_again(self):
        answers = list(self.happy())
        answers[2:3] = ["a b", "~x", "s"]                    # the OPNsense secret
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("Not possible in sync.env"), 2, out)
        self.assertEqual(s.read_env_file(self.env)["OPN_SECRET"], "s")

    def test_control_characters_asked_again(self):
        # The runs would refuse them: ESC, NUL, DEL and a C1 character.
        answers = list(self.happy())
        answers[2:3] = ["s\x1bx", "s\x00x", "s\x7fx", "s\x9bx", "s"]    # the OPNsense secret
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("Not possible in sync.env: control characters. Use another.\n"), 4, out)
        self.assertEqual(s.read_env_file(self.env)["OPN_SECRET"], "s")

    def test_server_label_that_is_not_utf8_shows_a_question_mark(self):
        # A UTF-8 terminal refuses a lone surrogate: it is shown as '?', as control characters are.
        call = s.OPNsense._call

        def odd_cards(opn, method, path, body=None):
            if path == "interfaces/vlan_settings/get_item":
                return {"vlan": {"if": {"igb1": {"value": "igb1 [LAN\udcff]", "selected": 0}}}}
            return call(opn, method, path, body)
        out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")          # strict, as a UTF-8 terminal
        feed = Answers(*self.happy(), enter=self.enter)
        with mock.patch.object(s.OPNsense, "_call", odd_cards), mock.patch("builtins.input", feed), \
                mock.patch("getpass.getpass", feed), redirect_stdout(out), redirect_stderr(out):
            s.main(["--setup", "-c", self.config, "--env-file", self.env])
        out.seek(0)
        text = out.read()
        self.assertIn("  1  igb1 [LAN?]\n       VLAN 60 Sensors\n", text)
        self.assertNotIn("not valid text", text)

    def test_name_a_latin1_stdout_cannot_show_is_escaped(self):
        # A Latin-1 locale (Python 3.11): setup goes on and writes its files.
        call = s.OPNsense._call

        def odd_cards(opn, method, path, body=None):
            got = call(opn, method, path, body)
            if path == "interfaces/vlan_settings/get_item":
                got["vlan"]["if"]["igb0"]["value"] = "igb0 [Caf\u00e9 \U0001f375]"
            return got
        out = io.TextIOWrapper(io.BytesIO(), encoding="latin-1")
        feed = Answers(*self.happy(), enter=self.enter)
        with mock.patch.object(s.OPNsense, "_call", odd_cards), mock.patch("builtins.input", feed), \
                mock.patch("getpass.getpass", feed), redirect_stdout(out), redirect_stderr(out):
            rc = s.main(["--setup", "-c", self.config, "--env-file", self.env])
        out.flush()
        text = out.buffer.getvalue()
        self.assertEqual(rc, 0, text)
        self.assertIn(b"  1  igb0 [Caf\xe9 \\U0001f375]\n", text)
        self.assertEqual(s.read_env_file(self.env)["OPN_SECRET"], "s")
        self.assertTrue(os.path.exists(self.config))

    def test_server_text_that_is_not_utf8_writes_nothing(self):
        call = s.OPNsense._call

        def odd_cards(opn, method, path, body=None):     # a lone surrogate, as an escaped "\udcff" decodes
            if path == "interfaces/vlan_settings/get_item":
                return {"vlan": {"if": {"igb\udcff1": {"value": "igb1 [LAN]", "selected": 0}}}}
            return call(opn, method, path, body)
        answers = list(self.happy())
        answers[8] = "1"                                   # no VLAN is on it: not preselected
        with mock.patch.object(s.OPNsense, "_call", odd_cards):
            rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 1, out)
        self.assertIn("Nothing written.", out)
        self.assertFalse(os.path.exists(self.config) or os.path.exists(self.env))

    def test_wrong_key_asked_again(self):
        answers = list(self.happy())
        answers[1:1] = ["bad", "bad"]
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("Key or secret refused; try again.", out)
        self.assertEqual(s.read_env_file(self.env)["OPN_KEY"], "k")

    def test_wrong_key_three_times_writes_nothing(self):
        rc, out, _ = self.setup(self.o_url_answer(), "a", "a", "b", "b", "c", "c")
        self.assertEqual(rc, 1, out)
        self.assertIn("refused 3 times. Nothing written.", out)
        self.assertEqual(os.listdir(self.dir.name), [])

    def test_existing_files_kept_as_bak(self):
        for path in (self.config, self.config + ".bak", self.env):
            with open(path, "w") as f:
                f.write("old " + os.path.basename(path))
        rc, out, _ = self.setup("y", *self.happy())
        self.assertEqual(rc, 0, out)
        with open(self.config + ".bak.1") as f:
            self.assertEqual(f.read(), "old config.toml")
        with open(self.config + ".bak") as f:
            self.assertEqual(f.read(), "old config.toml.bak")
        with open(self.env + ".bak") as f:
            self.assertEqual(f.read(), "old sync.env")
        self.assertIn("SYNC_ARGS", s.read_env_file(self.env))

    def test_written_sync_env_names_its_rules_after_the_run_settings(self):
        # As the example does: the values read_env_file refuses are named in the file itself.
        self.assertIn("# no quotes or backslashes, no spaces around", s.env_text({}))
        lines = s.env_text({"OPN_KEY": "k"}, dict.fromkeys(s.RUN_SETTINGS, "x")).splitlines()
        self.assertEqual(lines[0], "SYNC_ARGS=x")
        self.assertIn("SYNC_ARGS=--apply once", lines[1])
        self.assertEqual(lines[2:6], ["SYNC_INTERVAL=x", "PANEL=x", "PANEL_PORT=x", "PANEL_HTTP=x"])
        self.assertTrue(lines[6].startswith("# Secrets for "), lines[6])
        self.assertEqual([x for x in lines[6:] if x and not x.startswith("#")], ["OPN_KEY=k"])

    def test_unreadable_old_sync_env_says_the_run_settings_are_not_kept(self):
        with open(self.env, "w") as f:
            f.write("SYNC_ARGS=--apply\nUNIFI_PASS=a\\b\n")       # a backslash: refused
        rc, out, _ = self.setup("y", *self.happy())
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"\nCouldn't read the old sync\.env \(.*backslash.*\): SYNC_ARGS and "
                              r"the other run settings not kept\.\n")
        self.assertEqual(s.read_env_file(self.env)["SYNC_ARGS"], "")

    def test_new_sync_env_keeps_the_run_settings(self):
        # The setup asks for none of them: a second --setup keeps how Docker runs and the web page's settings.
        with open(self.env, "w") as f:
            f.write("SYNC_ARGS=--apply --only names\nSYNC_INTERVAL=3600\nOPN_KEY=old\nPANEL=on\nPANEL_PORT=8000\n")
        rc, out, _ = self.setup("y", *self.happy())
        self.assertEqual(rc, 0, out)
        env = s.read_env_file(self.env)
        self.assertEqual((env["SYNC_ARGS"], env["SYNC_INTERVAL"]), ("--apply --only names", "3600"))
        self.assertEqual((env["PANEL"], env["PANEL_PORT"], env.get("PANEL_HTTP")), ("on", "8000", None))
        self.assertNotEqual(env.get("OPN_KEY"), "old")
        # Kept --apply: said, and no advice to set it.
        self.assertIn(f"Wrote {self.env}\nKept SYNC_ARGS=--apply --only names from the old sync.env: "
                      "scheduled runs make changes.\n", out)
        self.assertNotIn("then SYNC_ARGS=--apply", out)
        self.assertIn("  Scheduled:    install.sh (README, Install)\n", out)
        # Said even when the check fails: the runs set up before still make changes.
        with mock.patch.object(s, "check", return_value=1):
            rc, out, _ = self.setup("y", *self.happy())
        self.assertEqual(rc, 1, out)
        self.assertIn("Kept SYNC_ARGS=--apply --only names from the old sync.env", out)

    def test_kept_sync_args_read_as_the_runs_read_them(self):
        # The option parser takes "--appl" for --apply; a value it refuses makes no run apply.
        for args, applies in (("--appl", True), ("--aply", False), ("--apply --check", False)):
            with self.subTest(args=args):
                with open(self.env, "w") as f:
                    f.write(f"SYNC_ARGS={args}\n")
                rc, out, _ = self.setup("y", *self.happy())
                self.assertEqual(rc, 0, out)
                self.assertEqual(f"Kept SYNC_ARGS={args} from the old sync.env: scheduled runs make changes." in out,
                                 applies, out)
                self.assertEqual("then SYNC_ARGS=--apply in sync.env" in out, not applies, out)
                for p in (self.config, self.env):
                    os.remove(p)

    def old_files(self):
        for path in (self.config, self.env):
            with open(path, "w") as f:
                f.write("old " + os.path.basename(path))

    def assert_old_files(self):
        for path in (self.config, self.env):
            with open(path) as f:
                self.assertEqual(f.read(), "old " + os.path.basename(path))
        self.assertEqual(sorted(os.listdir(self.dir.name)), ["config.toml", "sync.env"])

    def test_failed_write_replaces_nothing(self):
        self.old_files()
        fdopen = os.fdopen

        class Full:                                     # the disk fills while config.toml is written
            def __init__(self, f):
                self.f = f

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.f.close()

            def fileno(self):
                return self.f.fileno()

            def write(self, text):
                if "[opnsense]" in text:
                    raise OSError(errno.ENOSPC, "No space left on device")
                return self.f.write(text)
        with mock.patch("os.fdopen", lambda *a, **k: Full(fdopen(*a, **k))):
            rc, out, _ = self.setup("y", *self.happy())
        self.assertEqual(rc, 1, out)
        self.assertIn("error: cannot write: [Errno 28] No space left on device; nothing replaced", out)
        self.assert_old_files()

    def test_failed_swap_replaces_nothing(self):
        self.old_files()
        rename = os.rename

        def refused(src, dst):                          # the last step: the new config.toml into place
            if dst == self.config and src != self.config + ".bak":
                raise OSError(errno.EACCES, "Permission denied")
            return rename(src, dst)
        with mock.patch("os.rename", refused):
            rc, out, _ = self.setup("y", *self.happy())
        self.assertEqual(rc, 1, out)
        self.assertIn("nothing replaced", out)
        self.assert_old_files()

    def test_ctrl_c_mid_swap_replaces_nothing(self):
        # Ctrl-C right after an old file was moved to .bak, before that was noted.
        self.old_files()
        rename = os.rename

        def then_ctrl_c(src, dst):
            rename(src, dst)
            if dst.endswith(".bak"):
                raise KeyboardInterrupt
        with mock.patch("os.rename", then_ctrl_c):
            rc, out, _ = self.setup("y", *self.happy())
        self.assertEqual(rc, 130, out)
        self.assertIn("Setup stopped; nothing written.", out)
        self.assert_old_files()

    def test_ctrl_c_while_narrowing_the_kept_files_replaces_nothing(self):
        # Ctrl-C after the swap, while the .bak files get the new files' mode: the old files go back as they were.
        self.old_files()
        for path in (self.config, self.env):
            os.chmod(path, 0o644)
        chmod = os.chmod

        def then_ctrl_c(path, mode, **kw):
            chmod(path, mode, **kw)
            if str(path).endswith(".bak") and mode != 0o644:
                raise KeyboardInterrupt
        with mock.patch("os.chmod", then_ctrl_c):
            rc, out, _ = self.setup("y", *self.happy())
        self.assertEqual(rc, 130, out)
        self.assertIn("Setup stopped; nothing written.", out)
        self.assert_old_files()
        self.assertEqual([stat.S_IMODE(os.stat(p).st_mode) for p in (self.config, self.env)], [0o644, 0o644])

    def test_kept_old_file_gets_the_new_files_mode(self):
        # An old sync.env that others could read must not stay readable as sync.env.bak.
        path = os.path.join(self.dir.name, "sync.env")
        with open(path, "w") as f:
            f.write("OPN_SECRET=old")
        os.chmod(path, 0o644)
        kept = s.write_files([(path, "OPN_SECRET=new", 0o600)])
        self.assertEqual(kept, [path + ".bak"])
        self.assertEqual(stat.S_IMODE(os.stat(path + ".bak").st_mode), 0o600)
        config = os.path.join(self.dir.name, "config.toml")    # each .bak gets its own file's mode
        for p in (path, config):
            with open(p, "w") as f:
                f.write("old")
            os.chmod(p, 0o644)
        kept = s.write_files([(path, "new", 0o600), (config, "new", 0o644)])
        self.assertEqual([stat.S_IMODE(os.stat(k).st_mode) for k in kept], [0o600, 0o644])
        os.chmod(path, 0o400)                                  # narrowed only, never widened
        kept = s.write_files([(path, "x", 0o644)])
        self.assertEqual(kept, [path + ".bak.2"])
        self.assertEqual(stat.S_IMODE(os.stat(kept[0]).st_mode), 0o400)

    def test_write_files_prints_nothing(self):
        # The "Kept the old one" lines come after the swap, from setup, where a Ctrl-C can't misreport them.
        path = os.path.join(self.dir.name, "f.txt")
        with open(path, "w") as f:
            f.write("old")
        with redirect_stdout(io.StringIO()) as out:
            kept = s.write_files([(path, "new", 0o644)])
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(kept, [path + ".bak"])

    def test_existing_files_not_replaced(self):
        with open(self.config, "w") as f:
            f.write("old")
        rc, out, _ = self.setup("n")
        self.assertEqual(rc, 1)
        self.assertIn("Kept the files as they are. Nothing written.", out)
        self.assertEqual(sorted(os.listdir(self.dir.name)), ["config.toml"])
        with open(self.config) as f:
            self.assertEqual(f.read(), "old")

    def test_end_of_input_writes_nothing(self):
        rc, out, _ = self.setup(self.o_url_answer(), "k", "s", self.u_url)
        self.assertEqual(rc, 130)
        self.assertIn("Setup stopped; nothing written.", out)
        self.assertEqual(os.listdir(self.dir.name), [])

    def test_on_opnsense_default_address(self):
        os.environ["UNIFISYNC_ON_OPNSENSE"] = "1"
        rc, _, feed = self.setup()
        self.assertEqual(rc, 130)
        self.assertEqual(feed.prompts[0], "OPNsense address [https://127.0.0.1]: ")
        os.environ["UNIFISYNC_ON_OPNSENSE"] = "0"
        rc, _, feed = self.setup()
        self.assertEqual(feed.prompts[0], "OPNsense address: ")

    def test_key_refused_for_client_names_asks_local_admin(self):
        FakeUniFi.key_on_classic = False
        answers = list(self.happy())
        answers[8:8] = ["u", "p"]                           # after the jobs: username, password
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("UniFi: the API key can't read client names; a local-only admin is needed "
                      "(a UniFi Fabric member takes API keys only).", out)
        # Each password sign-in (the setup's test, --check's, the dry run's) is signed out.
        self.assertEqual(FakeUniFi.logouts, [("/api/auth/logout", True)] * 3)
        with open(self.config, "rb") as f:
            cfg = tomllib.load(f)
        self.assertEqual((cfg["unifi"]["api_key"], cfg["unifi"]["username"], cfg["unifi"]["password"]),
                         ("env:UNIFI_API_KEY", "env:UNIFI_USER", "env:UNIFI_PASS"))
        self.assertEqual(s.read_env_file(self.env)["UNIFI_USER"], "u")
        self.assertIn("signed in with username/password", out)

    def test_dry_run_safety_stop_fails_the_setup(self):
        with mock.patch.object(s, "run", return_value=2):
            rc, out, _ = self.setup(*self.happy())
        self.assertEqual(rc, 1, out)
        self.assertIn("The dry run stopped (see above); the runs are not started.", out)

    def test_alert_addresses_get_a_scheme(self):
        answers = list(self.happy())
        answers[-2:] = ["ntfy.example/topic", "hc.example/ping/u-u-i-d/"]
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        env = s.read_env_file(self.env)
        self.assertEqual((env["NTFY_URL"], env["HC_URL"]),
                         ("https://ntfy.example/topic", "https://hc.example/ping/u-u-i-d"))

    def test_bad_alert_address_is_asked_again(self):
        # Runs would refuse it: setup must not write it and report success.
        answers = list(self.happy())
        answers[-2:] = ["alice:SECRET@ntfy.example/x", "ntfy.example/topic", "[fd00::5/x", "hc.example/p"]
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("That address must not hold a user or password (…@). Use another.", out)
        self.assertIn("That address isn't valid. Use another.", out)
        env = s.read_env_file(self.env)
        self.assertEqual((env["NTFY_URL"], env["HC_URL"]), ("https://ntfy.example/topic", "https://hc.example/p"))

    def test_alert_address_with_a_wrong_scheme_is_asked_again(self):
        # https:// was added in front of these: the scheme became the host, the real one the path.
        answers = list(self.happy())
        answers[-2:] = ["htps://ntfy.example/x", "https//ntfy.example/x", "https://", "ftp://ntfy.example/x",
                        "https:/ntfy.example/x", "ntfy.example/topic", "hc.example:8080/p"]
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("That address must start with https:// or http://. Use another."), 5, out)
        env = s.read_env_file(self.env)
        self.assertEqual((env["NTFY_URL"], env["HC_URL"]), ("https://ntfy.example/topic", "https://hc.example:8080/p"))
        for wrong in "http//ntfy.example/x", "a b://x", "htps:/ntfy.example/x":
            self.assertEqual(s.alert_answer(wrong)[1], "must start with https:// or http://", wrong)

    def test_not_unifi_os_asks_key_again(self):
        # A self-hosted Network Application has no official API: a blank key must then reach the login.
        answers = list(self.happy())
        answers[4:5] = ["key", self.u_url, "", "u", "p"]
        with mock.patch.object(s, "unifi_version", return_value=(404, "?")):
            rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("answered HTTP 404; is it UniFi OS?", out)
        self.assertEqual(s.read_env_file(self.env)["UNIFI_USER"], "u")

    def test_odd_vlan_form_asks_for_cards(self):
        call = s.OPNsense._call

        def odd_form(opn, method, path, body=None):
            if path == "interfaces/vlan_settings/get_item":
                return {"vlan": ["x"]}
            return call(opn, method, path, body)
        answers = list(self.happy())
        answers[8] = "igb1"                              # typed at the card prompt
        with mock.patch.object(s.OPNsense, "_call", odd_form):
            rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        with open(self.config, "rb") as f:
            self.assertEqual(tomllib.load(f)["vlans"]["parents"], ["igb1"])

    def test_wrong_unifi_key_asked_again(self):
        answers = list(self.happy())
        answers[4:5] = ["nope", "key"]
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("API key refused; try again.", out)
        self.assertEqual(s.read_env_file(self.env)["UNIFI_API_KEY"], "key")

    def test_wrong_unifi_password_asked_again(self):
        answers = list(self.happy())
        answers[4:5] = ["", "u", "x", "", "u", "p"]        # no API key; a wrong password, then the right one
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("Username or password refused; try again.", out)
        self.assertEqual(s.read_env_file(self.env)["UNIFI_PASS"], "p")

    def test_refused_login_then_api_key_writes_no_login(self):
        answers = [self.o_url_answer(), "k", "s",
                   self.u_url, "", "u", "x", "key",            # no API key; a wrong password; then a key
                   "", "n", "n",                               # vlans only
                   "", self.a_url + "/topic", ""]
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("Username or password refused; try again.", out)
        env = s.read_env_file(self.env)
        self.assertEqual(env["UNIFI_API_KEY"], "key")
        self.assertFalse({"UNIFI_USER", "UNIFI_PASS"} & set(env), env)
        with open(self.config, "rb") as f:
            cfg = tomllib.load(f)
        self.assertNotIn("username", cfg["unifi"])

    def test_wrong_unifi_address_for_a_login_asked_again(self):
        odd = self.odd_server(404)
        answers = list(self.happy())
        answers[3:5] = [odd, "", "u", "p", self.u_url, "", "u", "p"]     # an address that isn't UniFi, then UniFi's
        rc, out, feed = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn(f"{odd} answered HTTP 404 to the sign-in; is it UniFi?", out)
        self.assertNotIn("refused", out)
        self.assertEqual(feed.prompts.count("UniFi address: "), 2)

    def test_sign_in_limit_stops_the_setup(self):
        FakeUniFi.login_status = 429
        answers = list(self.happy())
        answers[4:5] = ["", "u", "p", "", "u", "p"]
        rc, out, feed = self.setup(*answers)
        self.assertEqual(rc, 1, out)
        self.assertIn("UniFi limits sign-ins: wait a few minutes, then try again. Nothing written.", out)
        self.assertEqual(feed.prompts.count("UniFi password: "), 1)
        FakeUniFi.key_on_classic = False                     # the same after the key is refused for names
        rc, out, feed = self.setup(*self.happy()[:8], "u", "p", "u", "p")
        self.assertEqual(rc, 1, out)
        self.assertIn("UniFi limits sign-ins: wait a few minutes, then try again. Nothing written.", out)
        self.assertEqual(feed.prompts.count("UniFi password: "), 1)

    def test_address_that_is_not_opnsense_asked_again(self):
        odd = self.odd_server(404)
        happy = self.happy()
        rc, out, feed = self.setup(odd, "k", "s", self.o_url_answer(), *happy[3:])    # the key is kept
        self.assertEqual(rc, 0, out)
        self.assertIn(f"{odd} answered HTTP 404; is it OPNsense?", out)
        self.assertEqual(feed.prompts.count("OPNsense API key: "), 1)
        FakeOdd.code = 503
        self.assertIn(f"{odd} answered HTTP 503; try again in a few minutes\n",
                      answered(s.setup_opnsense, odd, "k", "s", self.o_url_answer())[1])

    def test_unifi_not_reached_asked_again(self):
        srv, gone = serve(FakeOdd)
        srv.shutdown()
        srv.server_close()                                  # nothing listens there now
        for login in (["key"], ["", "u", "p"]):             # API key, local admin: both kept
            with self.subTest(login=login):
                answers = list(self.happy())
                answers[3:5] = [gone, *login, self.u_url]
                replace = ["y"] if os.path.exists(self.config) else []      # the first one's files
                rc, out, feed = self.setup(*replace, *answers)
                self.assertEqual(rc, 0, out)
                self.assertIn(f"Cannot connect to {gone}: ", out)
                self.assertEqual(feed.prompts.count("UniFi address: "), 2)

    def test_https_address_where_nothing_listens_asked_again(self):
        # Before the sign-in: https asks for the certificate first.
        srv, gone = serve(FakeOdd)
        srv.shutdown()
        srv.server_close()
        gone = gone.replace("http://", "https://")
        happy = self.happy()
        rc, out, feed = self.setup(gone, *happy[:3], gone, *happy[3:])
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count(f"Cannot connect to {gone}: "), 2)
        for asked in ("OPNsense address: ", "UniFi address: "):
            self.assertEqual(feed.prompts.count(asked), 2)

    def test_two_step_login_says_use_a_local_admin(self):
        FakeUniFi.login_status = 499
        answers = list(self.happy())
        answers[4:5] = ["", "u", "p", "", "u", "p", "", "u", "p"]
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 1, out)
        self.assertEqual(out.count("This account needs two-step login; use a local-only admin."), 3, out)
        self.assertIn("Username or password refused 3 times. Nothing written.", out)
        FakeUniFi.key_on_classic = False                     # the same when the key can't read names
        rc, out, _ = self.setup(*self.happy()[:8], "u", "p", "u", "p", "u", "p")
        self.assertEqual(rc, 1, out)
        self.assertEqual(out.count("This account needs two-step login; use a local-only admin."), 3, out)
        self.assertIn("Username or password refused 3 times. Nothing written.", out)
        self.assertEqual(os.listdir(self.dir.name), [])

    def test_sites_not_listed_writes_nothing(self):
        FakeUniFi.classic_deny = {"/api/self/sites"}
        answers = list(self.happy())
        answers[4:5] = ["", "u", "p"]
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 1, out)
        self.assertIn("UniFi: cannot list the sites (HTTP 403). Nothing written.", out)
        with mock.patch.object(s.UniFiOfficial, "_paged", return_value=[]):
            rc, out, _ = self.setup(*self.happy())
        self.assertEqual(rc, 1, out)
        self.assertIn("UniFi: no sites found. Nothing written.", out)
        self.assertEqual(os.listdir(self.dir.name), [])

    def test_a_server_that_gives_no_answer_in_time_is_no_failed_connection(self):
        request = s.Http.request
        for path, ask, *answers in (("/search_item", s.setup_opnsense, self.o_url_answer(), "k", "s", self.o_url_answer()),
                                    ("/info", s.setup_unifi, self.u_url, "key", self.u_url)):
            left = iter([True])

            def stall(self, method, asked, *args, path=path, left=left, **kwargs):
                if path in asked and next(left, False):         # as request does
                    raise s.Unreachable(f"{method} {asked}: no answer: timed out") from TimeoutError("timed out")
                return request(self, method, asked, *args, **kwargs)
            with self.subTest(path), mock.patch.object(s.Http, "request", stall):
                out = answered(ask, *answers)[1]
                self.assertIn(": no answer: timed out\n", out)
                self.assertNotIn("Cannot connect to", out)

    def test_a_cut_off_answer_of_a_busy_server_is_no_wrong_address(self):
        request = s.Http.request
        for path, ask, answers, times in (("/search_item", s.setup_opnsense, (self.o_url_answer(), "k", "s", self.o_url_answer()), 1),
                                          ("/info", s.setup_unifi, (self.u_url, "key", self.u_url), 3)):
            left = iter([True] * times)

            def cut(self, method, asked, *args, path=path, left=left, **kwargs):
                if path in asked and next(left, False):         # as request does
                    raise s.ApiError(f"{method} {asked}: cannot connect", 503) from http.client.IncompleteRead(b"busy")
                return request(self, method, asked, *args, **kwargs)
            with self.subTest(path), mock.patch.object(s.Http, "request", cut):
                out = answered(ask, *answers)[1]
                self.assertIn(": cannot connect; try again in a few minutes\n", out)
                self.assertNotIn("Cannot connect to", out)

    def test_a_server_busy_after_the_first_sign_in_ends_the_setup(self):
        request = s.Http.request
        login = (*self.happy()[:4], "", "u", "p", *self.happy()[5:])
        for path, answers, key in (("sites?", self.happy(), True), ("rest/user", self.happy(), True),
                                   ("self/sites", login, True), ("auth/login", (*self.happy()[:8], "u", "p"), False)):
            for status, cut in (503, False), (503, True), (500, False):
                def busy(self, method, asked, *args, path=path, status=status, cut=cut, **kwargs):
                    if path not in asked:
                        return request(self, method, asked, *args, **kwargs)
                    if cut:                                 # as request does
                        raise s.ApiError(f"{method} {asked}: cannot connect", status) from http.client.IncompleteRead(b"busy")
                    return status, {}, "busy"
                with self.subTest(path, status=status, cut=cut), mock.patch.object(s.Http, "request", busy), \
                        mock.patch.object(FakeUniFi, "key_on_classic", key):
                    rc, out, _ = self.setup(*answers)
                    self.assertEqual(rc, 1, out)
                    self.assertIn("cannot connect" if cut and path in ("sites?", "rest/user") else f"HTTP {status}", out)
                    self.assertRegex(out, r"[^.]\. Nothing written\." + r" Try again in a few minutes\." * (status == 503) + r"\n\Z")

    def test_odd_site_lists_write_nothing(self):
        # A site field that isn't text would be written as `site = 5` or invalid TOML.
        for odd in ({"a": 1}, 5, float("nan")):
            for key in ("internalReference", "id", "name"):
                row = {"id": "x", "internalReference": "default", "name": "Default", key: odd}
                with self.subTest(odd=odd, key=key), mock.patch.object(s.UniFiOfficial, "_paged", return_value=[row]):
                    rc, out, _ = self.setup(*self.happy())
                    self.assertEqual(rc, 1, out)
                    self.assertIn("unexpected answer", out)
                    self.assertTrue(out.endswith(" Nothing written.\n"), out)
                    self.assertEqual(os.listdir(self.dir.name), [])
        request = s.Http.request
        answers = list(self.happy())
        answers[4:5] = ["", "u", "p"]                       # local admin: the classic list
        for rows in (["default"], [{"name": "default", "desc": 5}], [{"name": {"a": 1}}]):
            def odd_sites(http, method, path, *args, rows=rows, **kwargs):
                if path.endswith("/api/self/sites"):
                    return 200, {}, {"data": rows}
                return request(http, method, path, *args, **kwargs)
            with self.subTest(rows=rows), mock.patch.object(s.Http, "request", odd_sites):
                rc, out, _ = self.setup(*answers)
                self.assertEqual(rc, 1, out)
                self.assertIn("api/self/sites: unexpected answer", out)
                self.assertTrue(out.endswith(" Nothing written.\n"), out)
                self.assertEqual(os.listdir(self.dir.name), [])

    def test_answer_that_is_not_yes_or_no_asked_again(self):
        answers = list(self.happy())
        answers[5:5] = ["sure"]                             # the vlans question
        rc, out, feed = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertEqual(feed.prompts.count("Sync OPNsense VLANs to UniFi networks? [Y/n]: "), 2)

    def test_no_job_picked_asks_again(self):
        # Three noes would write a config every run and check refuses: asked again first.
        answers = list(self.happy())
        answers[5:] = ["n", "n", "n", "", "", *answers[5:10]]   # no to the three jobs, no alerts; then again
        rc, out, feed = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("Pick at least one job.", out)
        self.assertEqual(feed.prompts.count("Sync OPNsense VLANs to UniFi networks? [Y/n]: "), 2)
        # The new-device messages need the ntfy address: a blank one is asked again, healthchecks's isn't.
        self.assertEqual([sum(p.startswith(q) for p in feed.prompts) for q in ("ntfy topic", "healthchecks.io")], [2, 1])
        self.assertEqual(feed.answers, [])

    def test_error_after_writing(self):
        with mock.patch.object(s, "check", side_effect=s.ApiError("UniFi GET stat/sta: HTTP 502")):
            rc, out, _ = self.setup(*self.happy())
        self.assertEqual(rc, 1, out)
        self.assertIn("error: UniFi GET stat/sta: HTTP 502", out)
        self.assertTrue(os.path.exists(self.config) and os.path.exists(self.env))

    def test_unexpected_error_after_writing_is_no_traceback(self):
        for name, error, line in (
                ("load_config", tomllib.TOMLDecodeError("Invalid value"),
                 f"error: cannot read config {self.config}: Invalid value\n"),
                ("load_config", ValueError("odd"), "error: unexpected ValueError: odd; the files are written\n"),
                ("check", RuntimeError("boom"), "error: unexpected RuntimeError: boom; the files are written\n")):
            with self.subTest(name=name, error=error), mock.patch.object(s, name, side_effect=error):
                replace = ("y",) if os.path.exists(self.config) else ()      # "Replace …?" from the 2nd on
                rc, out, _ = self.setup(*replace, *self.happy())
                self.assertEqual(rc, 1, out)
                self.assertTrue(out.endswith(line), out)
                self.assertTrue(os.path.exists(self.config) and os.path.exists(self.env))

    def test_key_refused_for_names_signs_in_on_unifi_os(self):
        # The key proved UniFi OS: the sign-in doesn't ask / (which some proxies don't answer).
        FakeUniFi.key_on_classic = False
        answers = list(self.happy())
        answers[8:8] = ["u", "p"]                           # after the jobs: username, password
        with mock.patch.object(FakeUniFi, "drop_root", True):
            rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertEqual(s.read_env_file(self.env)["UNIFI_PASS"], "p")

    def test_value_starting_with_a_tilde_says_why(self):
        answers = list(self.happy())
        answers[4:5] = ["", "~admin", "u", "p"]
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("Not possible in sync.env: a value that starts with ~. Use another.\n", out)
        self.assertNotIn("spaces, quotes", out)

    def test_certificate_note_at_the_end(self):
        rc, out, _ = self.setup(*self.happy())
        self.assertEqual(rc, 0, out)
        for name in ("OPNsense", "UniFi"):
            self.assertIn(f"note  {name}: certificate not checked (verify_tls = false)\n", out)

    def test_check_fail_after_writing(self):
        with mock.patch.object(s, "check", return_value=1):
            rc, out, _ = self.setup(*self.happy())
        self.assertEqual(rc, 1, out)
        self.assertIn("Fix the FAIL lines, then run --check again.", out)
        self.assertTrue(os.path.exists(self.config) and os.path.exists(self.env))

    def test_ctrl_c_while_writing_replaces_nothing(self):
        with mock.patch.object(s, "write_files", side_effect=KeyboardInterrupt):
            rc, out, _ = self.setup(*self.happy())
        self.assertEqual(rc, 130, out)
        self.assertIn("Setup stopped; nothing written.", out)

    def test_ctrl_c_after_writing(self):
        with mock.patch.object(s, "run", side_effect=KeyboardInterrupt):
            rc, out, _ = self.setup(*self.happy())
        self.assertEqual(rc, 130, out)
        self.assertIn("Stopped; the files are written.", out)
        self.assertTrue(os.path.exists(self.config) and os.path.exists(self.env))

    def test_ctrl_c_after_writing_with_the_output_failing(self):
        # Its line can't be written (a full disk): still 130 (which main's short sign-out goes by).
        class FullFrom(io.StringIO):
            def write(self, text):
                if "Stopped;" in text:
                    raise OSError(errno.ENOSPC, "No space left on device")
                return super().write(text)
        feed = Answers(*self.happy(), enter=self.enter)
        with mock.patch.object(s, "run", side_effect=KeyboardInterrupt), mock.patch("builtins.input", feed), \
                mock.patch("getpass.getpass", feed), redirect_stdout(FullFrom()), redirect_stderr(io.StringIO()):
            rc = s.main(["--setup", "-c", self.config, "--env-file", self.env])
        self.assertEqual(rc, 130)
        self.assertTrue(os.path.exists(self.config) and os.path.exists(self.env))

    def test_cannot_write_is_an_error(self):
        blocker = os.path.join(self.dir.name, "file")
        with open(blocker, "w") as f:
            f.write("a file, not a folder")
        self.config = os.path.join(blocker, "config.toml")
        rc, out, _ = self.setup(*self.happy())
        self.assertEqual(rc, 1, out)
        self.assertIn("cannot write", out)
        self.assertFalse(os.path.exists(self.env))

    def test_several_sites_picked_by_number(self):
        FakeUniFi.sites_before = [("other", "Other")]
        answers = list(self.happy())
        answers[5:5] = ["2"]                                # after the API key: the second site
        rc, out, feed = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("UniFi sites:", out)
        self.assertIn("Site [1]: ", feed.prompts)
        with open(self.config, "rb") as f:
            self.assertEqual(tomllib.load(f)["unifi"]["site"], "default")

    def test_digit_that_is_not_ascii_asked_again(self):
        FakeUniFi.sites_before = [("other", "Other")]
        answers = list(self.happy())
        answers[5:5] = ["\u00b2", "2"]                     # a superscript two, then the second site
        rc, out, feed = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertEqual(feed.prompts.count("Site [1]: "), 2)
        with open(self.config, "rb") as f:
            self.assertEqual(tomllib.load(f)["unifi"]["site"], "default")

    def test_huge_number_asked_again(self):
        # Over 4300 digits int() refuses: asked again, not a traceback.
        FakeUniFi.sites_before = [("other", "Other")]
        answers = list(self.happy())
        answers[5:5] = ["1" * 5000, "2"]
        rc, out, feed = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertEqual(feed.prompts.count("Site [1]: "), 2)

    def test_cards_typed_when_not_listed(self):
        FakeOPNsense.deny = {"interfaces/vlan_settings/get_item"}
        answers = list(self.happy())
        answers[8] = "igb1"
        rc, out, feed = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("OPNsense card(s) carrying the VLANs, e.g. igb1: ", feed.prompts)
        with open(self.config, "rb") as f:
            self.assertEqual(tomllib.load(f)["vlans"]["parents"], ["igb1"])

    def test_cards_leave_out_vlan_devices(self):
        # The VLAN form lists every VLAN device after the cards; one picked would match no VLAN. The VLAN
        # list shows an assigned one with its interface's name: "vlan01 [Workshop]". (myvlan and mine are made up:
        # OPNsense's own names all look like the first three.)
        for key, tag, device in (("d1", "12", "vlan0.1.2"), ("d2", "5", "vlan01"), ("d3", "31", "igb1_vlan31"),
                                 ("d4", "7", "myvlan"), ("d5", "8", "mine")):
            FakeOPNsense.state["vlans"].append(opn_vlan(key, "igb1", tag, "", "Workshop [2]" if key != "d5" else "", device))
        rc, out, _ = self.setup(*self.happy())
        self.assertEqual(rc, 0, out)
        self.assertEqual(re.findall(r"^  \d  (\S+)", out.partition("UniFi's default")[0], re.MULTILINE), ["igb0", "igb1"])

    def cards_asked(self, cards, vlans, leases, *typed):
        """--setup with these cards, VLANs and leases, Enter at the card question, then typed: the lines shown,
        its default and the parents written."""
        FakeOPNsense.cards, FakeOPNsense.state["vlans"], FakeOPNsense.state["leases"] = cards, vlans, leases
        for path in (self.config, self.env):
            if os.path.exists(path):
                os.remove(path)
        self.clear_env()
        answers = list(self.happy())
        answers[9:9] = typed
        rc, out, feed = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        lines = out.partition("OPNsense cards:\n")[2].partition("Wrote ")[0]
        lines = re.split(r"^(?:UniFi's default network|The card UniFi's|No ntfy|Wi-Fi names)", lines, flags=re.MULTILINE)[0].splitlines()
        prompt, *again = [p for p in feed.prompts if p.startswith("Cards carrying the VLANs")]
        self.assertEqual(again, [prompt] * len(typed))
        with open(self.config, "rb") as f:
            return lines, prompt.partition("(e.g. 1,2)")[2], tomllib.load(f)["vlans"]["parents"]

    def test_card_with_leases_on_its_vlans_is_preselected(self):
        # A lease on one of its VLANs decides, not the card's name: here the [LAN] card has no VLANs, and the
        # first card's have no lease. Each card shows its VLANs.
        cards = {"igb0": "igb0 (00:11:22:33:44:00)", "igb1": "igb1 (00:11:22:33:44:01) [Office]",
                 "igb2": "igb2 (00:11:22:33:44:02) [LAN]"}
        vlans = [opn_vlan("a", "igb1", "76", "Displays", "Displays"), opn_vlan("b", "igb1", "21", "Tools", "Workbench"),
                 opn_vlan("c", "igb0", "301", "Uplink"), opn_vlan("d", "igb0", "302", "")]
        leases = [opn_lease("172.16.21.5", "02:00:00:00:00:21", "gauge", "vlan021", "Workbench")]
        self.assertEqual(self.cards_asked(cards, vlans, leases),
                         (["  1  igb0 (00:11:22:33:44:00)", "       VLAN 301 Uplink", "       VLAN 302",
                           "  2  igb1 (00:11:22:33:44:01) [Office]", "       VLAN 21 Tools", "       VLAN 76 Displays",
                           "  3  igb2 (00:11:22:33:44:02) [LAN]", "       no VLANs"], " [2]: ", ["igb1"]))
        # Two cards with devices on their VLANs: both.
        vlans[3] = opn_vlan("d", "igb2", "80", "Workshop", "Workshop")
        leases.append(opn_lease("172.16.80.5", "02:00:00:00:00:22", "test", "vlan080", "Workshop"))
        lines, default, parents = self.cards_asked(cards, vlans, leases)
        self.assertEqual((lines[-1], default, parents), ("       VLAN 80 Workshop", " [2,3]: ", ["igb1", "igb2"]))

    # Two cards with VLANs, neither called LAN. No device has a lease on the first one's, assigned or not.
    PROVIDER: ClassVar[tuple] = (
        {"igb0": "igb0 (00:11:22:33:44:00) [Outside]", "igb1": "igb1 (00:11:22:33:44:01) [Office]"},
        [opn_vlan("p1", "igb0", "101", "Uplink", "Uplink"), opn_vlan("p2", "igb0", "102", ""),
         opn_vlan("s1", "igb1", "110", "Depot", "Depot"), opn_vlan("s2", "igb1", "120", "Printers", "Printers")])

    def test_a_provider_card_is_not_preselected(self):
        leases = [opn_lease("172.16.5.7", "02:00:00:00:00:13", "kiosk", "igb1", "Office"),
                  opn_lease("172.16.110.12", "02:00:00:00:00:12", "desk", "vlan0110", "Depot")]
        lines, default, parents = self.cards_asked(*self.PROVIDER, leases)
        self.assertEqual((default, parents), (" [2]: ", ["igb1"]))
        self.assertEqual(lines[:3], ["  1  igb0 (00:11:22:33:44:00) [Outside]", "       VLAN 101 Uplink", "       VLAN 102"])

    def test_nothing_is_preselected_when_no_lease_tells(self):
        # Enter asks again. Not the [LAN] card either: its VLANs may be a provider's.
        untagged = opn_lease("172.16.5.7", "02:00:00:00:00:13", "kiosk", "igb1", "Office")
        lost = opn_lease("10.99.0.5", "02:00:00:00:00:14", "old", "", "")
        for leases in ([], [untagged, lost]):
            with self.subTest(leases=len(leases)):
                self.assertEqual(self.cards_asked(*self.PROVIDER, leases, "", "2")[1:], (": ", ["igb1"]))
        lan = [opn_vlan("a", "igb1", "21", "Tools", "Workbench"), opn_vlan("c", "igb0", "301", "Uplink", "Uplink")]
        self.assertEqual(self.cards_asked(CARDS, lan, [], "2")[1:], (": ", ["igb1"]))
        # The API user may not read the leases (a VLANs-only one), or Dnsmasq answers something else.
        told = opn_lease("172.16.21.5", "02:00:00:00:00:21", "gauge", "vlan021", "Workbench")
        self.assertEqual(self.cards_asked(CARDS, lan, [told])[1:], (" [2]: ", ["igb1"]))
        with mock.patch.object(s.OPNsense, "leases", side_effect=s.ApiError("HTTP 403")):
            self.assertEqual(self.cards_asked(CARDS, lan, [told], "2")[1:], (": ", ["igb1"]))

    def test_cards_without_the_vlan_list(self):
        # The list can't be read: no card says "no VLANs", and none is preselected.
        answers = list(self.happy())
        answers[8] = "2"
        with mock.patch.object(s.OPNsense, "vlans", side_effect=s.ApiError("HTTP 500")):
            _, out, feed = self.setup(*answers)
        self.assertIn("Cards carrying the VLANs (e.g. 1,2): ", feed.prompts)
        lines = out.partition("OPNsense cards:\n")[2].splitlines()
        self.assertEqual(lines[:2], [f"  {i}  {text}" for i, text in enumerate(CARDS.values(), 1)], out)
        self.assertNotIn("no VLANs", out)

    def test_same_file_for_config_and_env_is_refused(self):
        for argv in (["-c", self.config, "--env-file", self.config], ["-c", self.env]):
            with self.subTest(argv=argv):
                feed, out, err = Answers(), io.StringIO(), io.StringIO()
                with mock.patch("builtins.input", feed), redirect_stdout(out), redirect_stderr(err):
                    rc = s.main(["--setup", *argv])
                self.assertEqual(rc, 1, out.getvalue())
                self.assertEqual(err.getvalue(), "error: config and env file must differ\n")
                self.assertEqual((out.getvalue(), feed.prompts), ("", []))
                self.assertEqual(os.listdir(self.dir.name), [])

    def test_folder_for_config_or_env_is_refused(self):
        # Replacing it would move the folder to .bak and narrow it to a file's mode.
        folder = os.path.join(self.dir.name, "conf")
        os.mkdir(folder)
        for argv in (["-c", folder, "--env-file", self.env], ["-c", self.config, "--env-file", folder]):
            with self.subTest(argv=argv):
                feed, out, err = Answers("y"), io.StringIO(), io.StringIO()
                with mock.patch("builtins.input", feed), redirect_stdout(out), redirect_stderr(err):
                    rc = s.main(["--setup", *argv])
                self.assertEqual(rc, 1, out.getvalue())
                self.assertEqual(err.getvalue(), f"error: {folder} is a folder: move it away\n")
                self.assertEqual((out.getvalue(), feed.prompts), ("", []))
                self.assertEqual(os.listdir(self.dir.name), ["conf"])

    def test_setup_by_hand_ends_with_next_steps(self):
        rc, out, _ = self.setup(*self.happy())
        self.assertEqual(rc, 0, out)
        script = os.path.abspath(s.__file__)
        self.assertTrue(out.endswith(
            f"\nNext:\n  Dry run:      {shlex.quote(sys.executable)} {script} -c {self.config} --env-file {self.env}\n"
            "  Check:        the same with --check\n  Apply:        the same with --apply\n"
            "  Scheduled:    install.sh (README, Install); then SYNC_ARGS=--apply in sync.env\n"), out)
        # The installer prints its own.
        for p in (self.config, self.env):
            os.remove(p)
        with mock.patch.dict(os.environ, {"UNIFISYNC_INSTALLER": "1"}):
            rc, out, _ = self.setup(*self.happy())
        self.assertEqual(rc, 0, out)
        self.assertNotIn("Next:", out)

    def test_next_lines_name_the_python_that_ran_the_setup(self):
        # "python3" may be older than 3.11 where the setup ran with python3.11.
        with mock.patch.object(sys, "executable", "/opt/py 3/bin/python3.11"):
            rc, out, _ = self.setup(*self.happy())
        self.assertEqual(rc, 0, out)
        self.assertIn(f"\n  Dry run:      '/opt/py 3/bin/python3.11' {os.path.abspath(s.__file__)} -c ", out)

    def test_secrets_hidden_at_a_terminal(self):
        typed = Answers(self.o_url_answer(), self.u_url, "", "", "y", "", self.a_url + "/topic", "", enter=self.enter)
        hidden = Answers("k", "s", "key")
        with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("builtins.input", typed), \
                mock.patch("getpass.getpass", hidden), redirect_stdout(io.StringIO()) as out, \
                redirect_stderr(io.StringIO()):
            rc = s.main(["--setup", "-c", self.config, "--env-file", self.env])
        self.assertEqual(rc, 0, out.getvalue())
        self.assertEqual(hidden.prompts, ["OPNsense API key: ", "OPNsense API secret: ",
                                          "UniFi API key (blank = local admin login): "])
        self.assertFalse(any("key" in p.lower() or "secret" in p.lower() for p in typed.prompts), typed.prompts)

    def test_local_admin_login(self):
        answers = list(self.happy())
        answers[4:5] = ["", "u", "p"]                       # no API key: username, password
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        with open(self.config, "rb") as f:
            cfg = tomllib.load(f)
        self.assertEqual((cfg["unifi"]["api_key"], cfg["unifi"]["username"], cfg["unifi"]["password"]),
                         ("", "env:UNIFI_USER", "env:UNIFI_PASS"))
        self.assertEqual(s.read_env_file(self.env)["UNIFI_PASS"], "p")
        self.assertIn("signed in with username/password", out)


class ConfigText(FakeServers):
    answers: ClassVar[dict] = {"site": "default", "api_key": True, "login": False, "vlans": True, "names": True,
                               "aliases": True, "parents": ["igb1"], "ntfy": False, "hc": True}

    def text(self):
        return s.config_text(dict(self.answers, opn_url=self.cfg["opnsense"]["url"], unifi_url=self.u_url))

    def test_has_every_key_and_value_of_the_example(self):
        with open(os.path.join(ROOT, "config.example.toml"), "rb") as f:
            example = tomllib.load(f)
        text = tomllib.loads(self.text())
        self.assertEqual(example.keys() - text.keys(), set())
        self.assertEqual(*({k: v for k, v in its.items() if not isinstance(v, dict)} for its in (text, example)))
        self.assertEqual({(sec, k) for sec, its in example.items() if isinstance(its, dict) for k in its if text[sec][k] != its[k]},
                         {("opnsense", "url"), ("unifi", "url"), ("aliases", "enabled")})          # what the setup asked

    def test_ask_refuses_text_that_is_not_utf8(self):
        # A C locale hands undecodable bytes over as lone surrogates, which no UTF-8 file can hold.
        with mock.patch("builtins.input", side_effect=["igb\udcff0", "igb0"]), redirect_stdout(io.StringIO()):
            self.assertEqual(s.ask("Card"), "igb0")

    def test_undecodable_input_asked_again(self):
        # Python 3.11 under a UTF-8 locale that isn't C reads stdin strictly: a Latin-1 byte raises.
        bad = UnicodeDecodeError("utf-8", b"caf\xe9", 3, 4, "invalid continuation byte")
        for name, call, typed in (("builtins.input", lambda: s.ask("Card"), "igb0"),
                                  ("builtins.input", lambda: s.ask_yes("Go?", False), True),
                                  ("getpass.getpass", lambda: s.ask_secret("Key"), "k")):
            with self.subTest(name=name, typed=typed), redirect_stdout(io.StringIO()) as out, \
                    mock.patch.object(sys.stdin, "isatty", return_value=True), \
                    mock.patch(name, side_effect=[bad, "y" if typed is True else typed]):
                self.assertEqual(call(), typed)
                self.assertEqual(out.getvalue(), "Not valid text in this terminal. Type it again.\n")

    def test_any_typed_text_reads_back(self):
        typed = "https://h\U0001F600st/\u00e9\x7f\x01\t\\\"x"
        cfg = tomllib.loads(s.config_text(dict(self.answers, opn_url=typed, unifi_url=self.u_url,
                                               parents=["igb\x7f0"])))
        self.assertEqual((cfg["opnsense"]["url"], cfg["vlans"]["parents"]), (typed, ["igb\x7f0"]))

    def test_runs_against_the_fakes(self):
        cfg = tomllib.loads(self.text())
        self.assertEqual(cfg["alerts"], {"healthchecks_url": "env:HC_URL"})
        with mock.patch.dict(os.environ, {"OPN_KEY": "k", "OPN_SECRET": "s", "UNIFI_API_KEY": "key"}), \
                redirect_stdout(io.StringIO()) as out:
            rc = s.run(cfg, list(s.JOBS), do_apply=False, force=False)
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("Dry run", out.getvalue())


class Recorder(dict):
    """A config table that notes each key looked up in it, as (section, key); its sections record too."""
    def __init__(self, data, seen, section=""):
        super().__init__({k: Recorder(v, seen, k) if isinstance(v, dict) and not section else v
                          for k, v in data.items()})
        self.seen, self.section = seen, section

    def __getitem__(self, key):
        self.seen.add((self.section, key))
        return super().__getitem__(key)

    def get(self, key, default=None):
        self.seen.add((self.section, key))
        return super().get(key, default)

    def __contains__(self, key):
        self.seen.add((self.section, key))
        return super().__contains__(key)


class ConfigKeys(FakeServers):
    """CONFIG_KEYS, the table of the config's keys, agrees with the files that write keys and the code."""
    @staticmethod
    def file_keys(text):
        """(section, key) of each key line, commented out or not; a key twice counts twice."""
        keys, section = [], ""
        for line in text.splitlines():
            if m := re.match(r"\[(\w+)\]", line):
                section = m[1]
            elif m := re.match(r"(?:# ?)?(\w+) = ", line):
                keys.append((section, m[1]))
        return sorted(keys)

    def test_example_and_setup_write_exactly_the_table_keys(self):
        with open(os.path.join(ROOT, "config.example.toml")) as f:
            text = f.read()
        self.assertEqual(self.file_keys(text), sorted(s.CONFIG_KEYS))
        self.assertIs(tomllib.loads(text)["names"]["clear_names"], False)
        # --setup writes every key, unifi_os commented out ("auto" settles it).
        for on in (True, False):
            answers = {"opn_url": "https://opn", "unifi_url": "https://unifi", "site": "default", "api_key": on,
                       "login": on, "vlans": on, "names": on, "aliases": on, "parents": ["igb1"], "ntfy": on,
                       "hc": on}
            with self.subTest(on=on):
                text = s.config_text(answers)
                self.assertEqual(self.file_keys(text), sorted(s.CONFIG_KEYS))
                self.assertIn('\n# unifi_os = "auto"', text)
                self.assertEqual(tomllib.loads(text)["unifi"].get("unifi_os"), None)
                self.assertIs(tomllib.loads(text)["names"]["clear_names"], False)

    def test_code_reads_the_table_keys(self):
        # Every setting() call names a key of the table (those with a variable section are run below).
        with open(s.__file__) as f:
            tree = ast.parse(f.read())
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                 and n.func.id == "setting"]
        named = [(n.args[1].value, n.args[2].value) for n in calls
                 if all(isinstance(a, ast.Constant) for a in n.args[1:])]
        self.assertGreater(len(named), 20)
        self.assertEqual([k for k in named if k not in s.CONFIG_KEYS], [])
        # What each direction's run, --check and the alerts read (the config checks walk the table): the
        # table's keys, each read.
        seen = set()
        FakeUniFi.state["users"][-1]["note"] = "#reserve"           # names.new_addresses is read once a device asks
        base = dict(self.with_alerts(), aliases={"enabled": True}, max_deletes=99, max_changes=99,
                    joins={"enabled": True}, wifi={"enabled": True, "networks": {"Office Wi-Fi": "Office"}})
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            for direction in s.DIRECTIONS:
                s.check_config(dict(base, names={"direction": direction}))
                cfg = Recorder(dict(base, names={"direction": direction}), seen)
                s.run(cfg, list(s.JOBS), do_apply=False, force=False)
                s.check(cfg, list(s.JOBS))
                s.send_alerts(cfg, False, "x")
        self.assertEqual(seen - set(s.CONFIG_KEYS), {("", section) for section in s.SECTIONS})
        self.assertEqual(set(s.CONFIG_KEYS) - seen, set())


class Shapes(FakeServers):
    """Networks of other shapes and languages than FakeServers', built up in each test."""

    def setUp(self):
        super().setUp()
        FakeOPNsense.cards = {"ix0": "ix0 (00:11:22:33:55:00) [Halle]", "ix1": "ix1 (00:11:22:33:55:01) [Lager]",
                              "ix2": "ix2 (00:11:22:33:55:02)"}
        FakeOPNsense.state.update(vlans=[], leases=[], hosts=[opn_host("k", "kasse", "172.18.5.9", "02:00:00:00:01:01")])
        FakeUniFi.state.update(nets=[], onets=[], users=[], wifi=[], references={}, devices=[], connected=[], ports=[])
        self.net("d", "Standard")
        self.cfg.update(vlans={"parents": ["ix0"]}, names={"enabled": False})

    def report(self, *args, rc=0, **cfg):
        read, write = os.pipe()
        self.go("--report-fd", str(write), *args, rc=rc, **cfg)
        os.set_blocking(read, False)                # without a report: an error, no wait for one
        with os.fdopen(read, encoding="utf-8") as f:
            return json.load(f)

    def vlan(self, tag, name, card="ix0"):
        FakeOPNsense.state["vlans"].append(opn_vlan(f"o{tag}{card}", card, str(tag), name))

    def net(self, key, title, vlan=None, **more):
        """A network on both APIs."""
        default = vlan is None
        FakeUniFi.state["nets"].append(unifi_net(key, title, vlan, external_id=uuid_for(key + " official"), **(
            {"attr_hidden_id": "LAN", "attr_no_delete": True, "x_secret": "geheim"} if default else {})))
        FakeUniFi.state["onets"].append({
            "id": uuid_for(key + " official"), "name": title, "management": "GATEWAY" if default else "UNMANAGED",
            "vlanId": vlan or 1, "enabled": True, "default": default,
            "metadata": {"origin": "SYSTEM_DEFINED" if default else "USER_DEFINED"}, **more})

    def wifi(self, name, key=None, enabled=True, by_password=(), listed=True):
        """by_password: the networks (keys, None = the default one) that further passwords lead to. listed: the list
        tells them; False: as 11.1.61, neither they nor the Wi-Fi's own network are in it."""
        def ref(key):
            return {"type": "SPECIFIC", "networkId": uuid_for(key + " official")} if key else {"type": "NATIVE"}
        more = {"presharedKeyNetworkIds": [ref(k) for k in by_password]} if by_password and listed else {
            "presharedKeys": [{"network": ref(k), "passphrase": "nicht-zeigen"} for k in by_password]} if by_password else {}
        FakeUniFi.state["wifi"].append({
            "id": uuid_for("ssid" + name + str(key)), "name": name, "enabled": enabled, "type": "STANDARD",
            "metadata": {"origin": "USER_DEFINED"}, **({"network": ref(key)} if listed else {}),
            "securityConfiguration": {"type": "WPA2_PERSONAL", "passphrase": "nicht-zeigen", **more}})

    def port_profile(self, name, native="d", voice=None, **more):
        """A switch port profile; native, voice: networks (keys)."""
        FakeUniFi.state["ports"].append({"_id": uuid_for("port" + name), "name": name, "forward": "customize",
                                         "native_networkconf_id": uuid_for(native),
                                         **({"voice_networkconf_id": uuid_for(voice)} if voice else {}), **more})

    def client(self, key, mac, on=None, **more):
        if on:
            more.update(last_connection_network_id=uuid_for(on), last_connection_network_name="an old name")
        FakeUniFi.state["users"].append(unifi_client(key, mac, **more))

    def connect(self, key, mac, on):
        """The only client connected: with none at all, no network counts as unused."""
        FakeUniFi.state["connected"] = [unifi_connected(key, mac, network_id=uuid_for(on))]

    def go(self, *args, rc=0, **cfg):
        code, out, err = self.run_main(dict(self.cfg, **cfg), *args)
        self.assertEqual(code, rc, out + err)
        self.assertNotIn("error: unexpected ", err)
        self.assertNotIn("nicht-zeigen", out + err)
        self.assertNotIn("geheim", out + err)
        self.assertNotIn("Traceback", err)
        return out + err

    def names(self):
        return [n["name"] for n in FakeUniFi.state["nets"]]

    def left(self):
        return [n["name"] for n in FakeUniFi.state["onets"]]

    def with_password(self):
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}

    def self_hosted(self):
        FakeUniFi.mode = "legacy"
        self.with_password()


class RefusedChanges(Shapes):
    """A network or name UniFi won't take, now or in any run: the rest is made, and the run fails.
    Also what --report-fd and --no-alerts give, of such a run and others."""

    def setUp(self):
        super().setUp()
        self.vlan(205, "Presse")
        self.vlan(206, "Lager")
        self.client("k", "02:00:00:00:01:01", name="Kiste")
        self.cfg["names"] = {}
        self.cfg["alerts"] = {"ntfy_url": self.a_url + "/t"}

    def test_a_network(self):
        FakeUniFi.state["bad_names"] = ["Presse"]
        for args in ((), ("--apply",), ("--apply",)):
            out = self.go(*args, rc=1 if args else 0)
        self.assertRegex(out, r"warning: UniFi didn't take it; left as is: UniFi official API POST sites/\S+/networks: HTTP 400")
        self.assertRegex(out, r"error: UniFi refused 1 change: UniFi: create Third-party Gateway network 'Presse' "
                              r"\(VLAN 205\): UniFi official API POST .*bad body")
        self.assertEqual(self.left(), ["Standard", "Lager"])
        self.assertEqual(FakeUniFi.state["users"][0]["name"], "kasse")
        self.assertEqual(len(FakeAlerts.got), 2)
        self.assertIn("'Presse'", FakeAlerts.got[0][2])

    def test_the_report_tells_what_was_made(self):
        FakeUniFi.state["bad_names"] = ["Presse"]
        for args, applied in ((), None), (("--apply",), True):
            report = self.report(*args, rc=1 if args else 0, wifi={"enabled": True, "networks": {"Haus": "Büro"}})
            self.assertEqual((report["planned"], report.get("applied")), (True, applied))
            self.assertEqual((report["jobs"], report["not_done"], "stop" in report), (["vlans", "names", "wifi"], [], False))
            self.assertEqual({c["job"] for c in report["changes"]}, {"vlans", "names"})
            self.assertEqual({c["text"].partition("'")[2].partition("'")[0]: c["made"] for c in report["changes"]},
                             {"Presse": False, "Lager": bool(args), "kasse": bool(args)})

    def test_the_report_is_out_before_the_alerts(self):
        # A SIGTERM during them ends the run.
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        os.set_blocking(read, False)
        with mock.patch.object(s, "send_alerts", side_effect=lambda *a: got.append(json.loads(os.read(read, 65536)))):
            got = []
            self.go("--report-fd", str(write))
        self.assertEqual([report["planned"] for report in got], [True])

    def test_no_alerts_and_a_report_however_the_run_ends(self):
        def term(*args, report, **kwargs):
            report.update(planned=True, applied=True)
            signal.raise_signal(signal.SIGTERM)

        def broken(*args, report, **kwargs):
            report.update(planned=True)
            raise KeyError("x")
        sent = len(FakeAlerts.got)
        for name, run, rc, cfg, want in (("refused config", s.run, 1, {"nonsense": 1}, {}),
                                         ("SIGTERM", term, 143, {}, {"planned": True, "applied": True}),
                                         ("unexpected", broken, 1, {}, {"planned": True})):
            with self.subTest(name), mock.patch.object(s, "run", run):
                read, write = os.pipe()
                self.addCleanup(os.close, read)
                os.set_blocking(read, False)        # without a report: an error, no wait for one
                code, out, err = self.run_main(dict(self.cfg, **cfg), "--report-fd", str(write), "--no-alerts")
                self.assertEqual(code, rc, out + err)
                self.assertEqual(json.loads(os.read(read, 65536)), want)
        self.assertEqual(len(FakeAlerts.got), sent)

    def test_the_report_names_the_jobs_not_done(self):
        # Also those that don't fail the run: the panel would show them as in sync.
        for given, rc, want in (({"wifi": {"enabled": True}}, 0, ["wifi"]), ({"joins": {"enabled": True}}, 0, []),
                                ({"wifi": {"enabled": True, "networks": {"Haus": "Büro"}}}, 0, []),
                                ({"joins": {"enabled": True, "exclude_networks": ["Halle"]}}, 0, ["joins"]),
                                ({"joins": {"enabled": True}, "alerts": {}}, 0, ["joins"]),
                                ({"joins": {"enabled": True}, "alerts": {"ntfy_url": "env:NTFY_NONE"}}, 0, ["joins"])):
            with self.subTest(given=given):
                self.assertEqual(self.report(rc=rc, **given)["not_done"], want)
        only_joins = {"joins": {"enabled": True}, "vlans": {"enabled": False}, "names": {"enabled": False}}
        with mock.patch.object(s, "reserved_macs", return_value=set()):
            self.assertEqual(self.report(**only_joins)["not_done"], ["joins"])
        FakeUniFi.official_deny = {"devices"}
        self.client("n", "02:00:00:00:01:77", name="Neu", last_seen=1, last_ip="172.18.5.77", last_connection_network_name="Standard")
        self.assertEqual(self.report(**only_joins)["not_done"], ["joins"])
        FakeOPNsense.state["hosts"].append(opn_host("p", "presse", "172.18.5.78", "02:00:00:00:01:78"))
        self.assertEqual(self.report(names={"create_missing": True})["not_done"], ["names"])
        FakeUniFi.official_deny = set()
        self.assertEqual(self.report(names={"create_missing": True})["not_done"], [])
        self.net("alt", "Alt", 299)
        self.connect("z", "02:00:00:00:01:99", "d")
        for cut in s.CLIENTS_CUT, len(FakeUniFi.state["users"]):
            for unused in False, True:                              # a client missing from the list could be on it
                with self.subTest(cut=cut, unused=unused), mock.patch.object(s, "CLIENTS_CUT", cut):
                    got = self.report(vlans={"parents": ["ix0"], "delete_unused": unused}, names={"enabled": False})["not_done"]
                    self.assertEqual(got, ["vlans"] if unused and cut == len(FakeUniFi.state["users"]) else [])
        del FakeUniFi.state["connected"]                            # what uses the network isn't known
        unused = {"vlans": {"parents": ["ix0"], "delete_unused": True}, "names": {"enabled": False}}
        self.assertEqual(self.report(**unused)["not_done"], ["vlans"])
        with mock.patch.dict(unused["vlans"], delete_unused=False):
            self.assertEqual(self.report(**unused)["not_done"], [])
        self.net("halle", "Halle", 318)                            # a second one: the job is named once
        self.assertEqual(self.report(**unused)["not_done"], ["vlans"])
        for net in FakeUniFi.state["onets"][-2:]:                  # never deleted, so nothing is held back
            net["metadata"] = {"origin": "ORCHESTRATED"}
        self.assertEqual(self.report(**unused)["not_done"], [])
        for nets in FakeUniFi.state["nets"], FakeUniFi.state["onets"]:
            nets.pop()
        FakeUniFi.state["onets"][-1]["metadata"] = {"origin": "USER_DEFINED"}
        self.client("c", "02:00:00:00:01:79", "alt")               # in use: it stays, whatever else isn't known
        self.assertEqual(self.report(**unused)["not_done"], [])
        FakeUniFi.state["users"].pop()
        with mock.patch.object(s, "CLIENTS_CUT", len(FakeUniFi.state["users"])):
            self.assertEqual(self.report(aliases={"enabled": True})["not_done"], ["names", "aliases"])
            self.assertEqual(self.report(names={"direction": "unifi_to_opnsense"})["not_done"], ["names"])
            self.assertEqual(self.report(**only_joins)["not_done"], ["joins"])
            self.assertEqual(self.report(**only_joins | {"alerts": {}, "aliases": {"enabled": True}})["not_done"], ["joins", "aliases"])
        FakeOPNsense.state["hosts"] = []
        self.assertEqual(self.report(vlans={"enabled": False}, names={})["not_done"], ["names"])
        FakeUniFi.state["users"] = []
        self.assertEqual(self.report(rc=1, aliases={"enabled": True})["not_done"], ["names", "aliases"])
        self.with_password()
        self.assertEqual(self.report(vlans={"enabled": False}, names={"enabled": False}, wifi={"enabled": True})["not_done"], ["wifi"])
        for given in {"delete_unused": True}, {"dhcp_guard": "172.18.{vlan}.1"}:       # they need an API key
            with self.subTest(given=given):
                self.assertEqual(self.report(vlans={"parents": ["ix0"], **given}, names={"enabled": False})["not_done"], ["vlans"])

    def test_what_the_report_holds(self):
        def report(given):
            read, write = os.pipe()
            s.write_report(write, given)
            with os.fdopen(read) as f:
                return json.load(f)
        self.assertEqual(report({"stop": "x"}), {"stop": "x"})          # no plan was made
        plan = s.Plan()
        plan.notes.append("Büro\x1b")
        plan.actions += [s.Action("joins", "send", "2 devices\x1b", {"lines": ["Kiste\x1b", "Halle"]}), s.Action("names", "update", "x", {})]
        got = report({"plan": plan})
        self.assertEqual([(c["job"], c["text"], c["made"]) for c in got["changes"]],
                         [("joins", s.printable("2 devices\x1b"), False), ("names", "x", False)])
        self.assertEqual((got["notes"], [c["lines"] for c in got["changes"]]),
                         ([s.printable("Büro\x1b")], [[s.printable("Kiste\x1b"), "Halle"], []]))
        read, write = os.pipe()
        os.close(read)
        s.write_report(write, {})                               # nobody reads it any more: no error

    def test_the_report_of_a_stopped_or_failed_run_and_none_unasked(self):
        got = self.report("--apply", rc=2, max_changes=1)
        self.assertIn("limit 1", got["stop"])
        self.assertEqual((got["planned"], "applied" in got, len(got["changes"])), (True, False, 3))
        users, FakeUniFi.state["users"] = FakeUniFi.state["users"], []
        self.assertIn("no clients at all", self.report("--apply", rc=2, max_changes=1)["stop"])
        FakeUniFi.state["users"] = users
        self.assertEqual(self.report(rc=1, unifi=dict(self.cfg["unifi"], api_key="wrong"))["planned"], False)
        with mock.patch.object(s, "write_report") as written:               # not asked for
            self.go()
        self.assertFalse(written.called)
        self.assertNotIn("report-fd", s.arg_parser().format_help())
        self.assertNotIn("no-alerts", s.arg_parser().format_help())

    def test_no_alerts(self):
        sent = len(FakeAlerts.got)
        FakeUniFi.state["bad_names"] = ["Presse"]           # a run that fails, which ntfy is told of
        self.go("--no-alerts", "--apply", rc=1)
        ping = {"alerts": {"healthchecks_url": self.a_url + "/hc"}}
        self.go("--no-alerts", **ping)                      # nor the ping of one that ends well
        self.assertEqual(len(FakeAlerts.got), sent)
        self.go(**ping)
        self.assertEqual(len(FakeAlerts.got), sent + 1)
        self.go("--apply", rc=1)
        self.assertEqual(len(FakeAlerts.got), sent + 2)

    def test_a_networks_new_name(self):
        self.net("p", "Werkstatt", 205)
        FakeUniFi.state["bad_names"] = ["Presse"]
        self.assertIn("error: UniFi refused 1 change: UniFi: network VLAN 205: rename", self.go("--apply", rc=1))
        self.assertEqual(self.left(), ["Standard", "Werkstatt", "Lager"])

    def test_a_name_that_a_refused_rename_was_to_free(self):
        # 204 gives up "Halle" for 205, 205 "Hof" for 208 and 208 "Tor" for the default network: none of them moves.
        FakeOPNsense.cards["ix0"] = "ix0 (00:11:22:33:55:00) [Tor]"
        FakeOPNsense.state["vlans"] = []
        for tag, name, old in ((204, "Presse", "Halle"), (205, "Halle", "Hof"), (208, "Hof", "Tor"), (209, "Lager", None)):
            self.vlan(tag, name)
            if old:
                self.net(old, old, tag)
        cfg = {"vlans": {"parents": ["ix0"], "default_name": "rename"}}
        self.assertEqual(self.go(**cfg).count("rename "), 4)
        FakeUniFi.state["bad_names"] = ["Presse"]
        out = self.go("--apply", rc=1, **cfg)
        self.assertEqual(self.left(), ["Standard", "Halle", "Hof", "Tor", "Lager"])
        self.assertEqual([a.made for a in self.plan.actions if (a.job, a.op) == ("vlans", "update")], [False] * 4)
        for name in ("Halle", "Hof", "Tor"):
            self.assertIn(f"warning: not done: another UniFi network is still called {name}\n", out)
        self.assertIn("error: UniFi refused 1 change: UniFi: network VLAN 204: rename 'Halle' -> 'Presse'", out)
        # A new network that was to get the name.
        FakeOPNsense.state["vlans"][1:] = []
        self.vlan(210, "Halle")
        self.connect("k", "02:00:00:00:01:01", "d")
        out = self.go("--apply", rc=1, vlans={"parents": ["ix0"], "delete_unused": True})
        self.assertEqual({n["vlanId"]: n["name"] for n in FakeUniFi.state["onets"]}, {1: "Standard", 204: "Halle"})
        self.assertEqual(out.count("warning: "), 2)                 # the deletes after it are made
        FakeUniFi.state["bad_names"] = []
        self.go("--apply")
        self.assertEqual({n["vlanId"]: n["name"] for n in FakeUniFi.state["onets"] if n["vlanId"] in (204, 210)},
                         {204: "Presse", 210: "Halle"})

    def test_an_error_after_it_names_both(self):
        FakeUniFi.state["bad_names"] = ["Presse"]
        with mock.patch.object(s.UniFiClassic, "update_client", side_effect=s.ApiError("HTTP 500: kaputt", 500)):
            out = self.go("--apply", rc=1)
        self.assertRegex(out, "error: UniFi refused 1 change: UniFi: create .*'Presse' .*; then HTTP 500: kaputt\n")

    def test_a_client_to_add_or_remove(self):
        self.cfg["vlans"] = {"enabled": False}
        self.cfg["names"] = {"clear_names": True}
        taken, gone, stays = (opn_host(k, k, ip, mac) for k, ip, mac in (
            ("tor", "172.18.5.10", "02:00:00:00:01:02"), ("rampe", "172.18.5.11", "02:00:00:00:01:03"),
            ("waage", "172.18.5.12", "02:00:00:00:01:04")))
        FakeOPNsense.state["hosts"].append(gone)
        self.go("--apply")
        FakeOPNsense.state["hosts"][-1:] = [taken, stays]
        real = s.UniFiClassic.create_client

        def create(classic, body):
            if body["mac"].endswith("02"):
                raise s.ApiError("UniFi POST group/user failed: api.err.MacUsed", 400)
            real(classic, body)
        with mock.patch.object(s.UniFiClassic, "create_client", create), \
                mock.patch.object(s.UniFiClassic, "forget_client", side_effect=s.ApiError("HTTP 400: nein", 400)):
            out = self.go("--apply", rc=1)
        self.assertEqual([u["name"] for u in FakeUniFi.state["users"]], ["kasse", "rampe", "waage"])
        self.assertIn("error: UniFi refused 2 changes, the first: ", out)

    def test_client_names(self):
        FakeOPNsense.state["hosts"] += [opn_host(k, k, ip, mac) for k, ip, mac in (
            ("tor", "172.18.5.10", "02:00:00:00:01:02"), ("waage", "172.18.5.11", "02:00:00:00:01:03"))]
        self.client("t", "02:00:00:00:01:02", name="Tuer")
        self.client("w", "02:00:00:00:01:03", name="Wiege")
        FakeUniFi.state["locked"] = [uuid_for("k"), uuid_for("t")]
        out = self.go("--apply", rc=1)
        self.assertEqual([u["name"] for u in FakeUniFi.state["users"]], ["Kiste", "Tuer", "waage"])
        self.assertEqual(out.count("warning: UniFi didn't take it"), 2)
        self.assertRegex(out, "error: UniFi refused 2 changes, the first: .*VirtualNetworkOverrideLimitExceeded")

    def test_no_right_or_no_answer_still_stops_the_run(self):
        for err in (s.ApiError("HTTP 403", 403), s.ApiError("HTTP 500", 500), s.Unreachable("gone"),
                    s.LoginError("a wrong password", 400)):
            with self.subTest(err), mock.patch.object(s.UniFiOfficial, "create_network", side_effect=err) as asked:
                self.assertIn(f"error: {err}", self.go("--apply", rc=1))
                self.assertEqual(asked.call_count, 1)
        self.assertEqual(FakeUniFi.state["users"][0]["name"], "Kiste")


    def test_an_alias(self):
        # The later aliases and the joins message don't wait for it.
        for i, tag in enumerate(("lager", "presse"), 2):
            self.client(tag, f"02:00:00:00:01:0{i}", name=tag, note=f"#{tag}", last_ip=f"172.18.5.{i}")
        self.cfg.update(vlans={"enabled": False}, aliases={"enabled": True}, joins={"enabled": True})
        real = s.OPNsense.add_alias

        def add(opn, alias):
            if alias["name"] == "unifi_lager":
                raise s.Refused("OPNsense POST firewall/alias/add_item failed: nein")
            real(opn, alias)
        with mock.patch.object(s.OPNsense, "add_alias", add):
            out = self.go("--apply", rc=1)
        self.assertEqual([a["name"] for a in FakeOPNsense.state["aliases"]], ["unifi_presse"])
        self.assertIn(("POST", "firewall/alias/reconfigure"), FakeOPNsense.calls)
        self.assertIn("warning: OPNsense didn't take it; left as is: OPNsense POST", out)
        self.assertIn("error: OPNsense refused 1 change: OPNsense: create MAC alias unifi_lager (1 devices): OPNsense POST", out)
        self.assertEqual(next(h["Title"] for _, h, _ in FakeAlerts.got), "2 devices without a Hosts entry")
        # Any other error still stops the run.
        FakeOPNsense.state["aliases"] = []
        with mock.patch.object(s.OPNsense, "add_alias", side_effect=s.ApiError("HTTP 404: weg", 404)) as asked:
            self.assertIn("error: HTTP 404: weg", self.go("--apply", rc=1))
        self.assertEqual(asked.call_count, 1)


class UniFiTrouble(Shapes):
    """A UniFi that is busy, refuses or gives half an answer, and what is then asked again."""
    NETS = "/api/s/default/rest/networkconf"
    LIST = f"sites/{FakeUniFi.SITE}/networks"

    def setUp(self):
        super().setUp()
        self.sent, self.first = [], []
        real = FakeUniFi._handle

        def handle(handler, method):
            path = re.sub("^/proxy/network(/integration/v1/)?", "", urlsplit(handler.path).path)
            self.sent.append((method, path))
            if self.first and self.when(method, path):
                handler._body()
                if (answer := self.first.pop(0)) is None:
                    handler.close_connection = True
                    return None
                return handler._send(*answer)
            return real(handler, method)
        self.enterContext(mock.patch.object(FakeUniFi, "_handle", handle))

    def before_its_own(self, answers, when=lambda method, path: True):
        """UniFi's first answers to the requests when picks, each (body, status, headers), before its own. None: it closes
        the connection."""
        self.sent[:], self.first[:], self.when = [], answers, when

    def admin(self):
        return s.UniFiClassic(self.u_url, username="u", password="p")

    def test_a_read_from_a_busy_unifi_is_asked_again(self):
        self.assertEqual(WAITS, ((0.5, 1), 1))
        key, official, admin = s.UniFiClassic(self.u_url, api_key="key"), s.UniFiOfficial(self.u_url, "key"), self.admin()
        FakeUniFi.state["members_groups"] = [{"name": "Smart TVs", "members": []}]
        reads = {self.NETS: lambda: key.networks()[0]["name"], "/api/self/sites": lambda: len(admin.sites()),
                 "/v2/api/site/default/network-members-groups": lambda: [g["name"] for g in key.client_groups()],
                 "/": lambda: self.admin().unifi_os, "sites": lambda: len(official._paged("sites")),
                 "info": lambda: s.unifi_version(official)}
        for path, read in reads.items():
            wanted = read()
            for status in (502, 503):
                with self.subTest(path, status=status), mock.patch.object(s, "BUSY_RETRY", (0.5, 1)), \
                        mock.patch.object(s.time, "sleep") as slept:
                    self.before_its_own([("busy", status)] * 2)
                    self.assertEqual(read(), wanted)
                    self.assertEqual(self.sent, [("GET", path)] * 3)
                    self.assertEqual([c.args for c in slept.call_args_list], [(0.5,), (1,)])
                    self.before_its_own([("busy", status)] * 3)          # then as without a second try
                    if path == "info":
                        self.assertEqual(read(), (status, None))
                    else:
                        with self.assertRaises(s.ApiError) as ctx:
                            read()
                        self.assertEqual(ctx.exception.status, status)
                    self.assertEqual(self.sent, [("GET", path)] * 3)
        self.before_its_own([("busy", 502, CUT), ("busy", 503, CUT)])
        self.assertEqual(key.networks()[0]["name"], "Standard")
        self.assertEqual(self.sent, [("GET", self.NETS)] * 3)
        for other in ("kaputt", 500), ("kaputt", 500, CUT):              # another error isn't
            self.before_its_own([other])
            self.assertRaises(s.ApiError, key.networks)
            self.assertEqual(len(self.sent), 1)
        for why, times in (ConnectionResetError("reset"), 3), (TimeoutError("timed out"), 1):       # nor one that stalled
            err = s.ApiError("GET /: cannot connect", 503)
            err.__cause__ = why
            with mock.patch.object(s.Http, "request", side_effect=err) as asked:
                self.assertRaises(s.ApiError, key.networks)
                self.assertEqual(asked.call_count, times)
        # Also right after the sign-in in the refused key's place.
        FakeUniFi.key_on_classic = False
        both = s.UniFiClassic(self.u_url, api_key="key", username="u", password="p")
        busy = iter([False, True])                                       # the key's try, the admin's first
        self.before_its_own([("busy", 503)], lambda method, path: path == self.NETS and next(busy, False))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(both.networks()[0]["name"], "Standard")
        self.assertEqual(self.sent.count(("GET", self.NETS)), 3)

    def test_a_busy_root_page_gets_no_password(self):
        # UniFi OS or the self-hosted app: not known, so nor is the path of the sign-in.
        self.with_password()
        for args, said in ((), "error: UniFi GET /: HTTP 503\n"), (("--check",), "-> try again in a few minutes\n"):
            with self.subTest(args=args):
                self.before_its_own([("busy", 503)] * 9, lambda method, path: path == "/")
                self.assertIn(said, self.go(*args, rc=1))
                self.assertFalse([p for _, p in self.sent if "login" in p])

    def test_a_first_page_cut_off_once_is_asked_again(self):
        self.with_password()
        self.before_its_own([("busy", 503, CUT)], lambda method, path: path == "/")
        self.go("--check")

    def test_a_self_hosted_app_that_is_starting(self):
        # It answers every path with one page.
        page = ('<html><head><base href="/manage/"></head></html>', 200)
        self.self_hosted()
        for args, said in ((), "error: UniFi is still starting\n"), (
                ("--check",), "FAIL  UniFi: UniFi is still starting -> try again in a few minutes\n"):
            with self.subTest(args=args):
                self.before_its_own([page] * 9)
                self.assertIn(said, self.go(*args, rc=1))
                self.assertEqual([p for m, p in self.sent if m == "POST"], ["/api/login"])
        self.before_its_own([page] * 3)
        got, out = answered(s.setup_unifi, self.u_url, "", "u", "p", self.u_url)
        self.assertEqual(got["username"], "u")
        self.assertIn(f"{self.u_url}: UniFi is still starting; try again in a few minutes\n", out)
        self.assertNotIn("is it UniFi?", out)

    def test_a_self_hosted_app_behind_a_proxy_with_its_own_redirect(self):
        self.self_hosted()
        self.vlan(205, "Presse")
        start, session = ("", 302, [("Location", "/start/")]), ("Set-Cookie", "TOKEN=x; Path=/")
        no_path = {"meta": {"rc": "error", "msg": "api.err.NotFound"}, "data": []}, 404        # as some are said to answer
        proxies = {"/": start}

        def when(method, path):
            self.first[:] = [proxies.get(path)] * 2
            return path in proxies
        for sign_in, args, password, rc in [(sign_in, *case) for sign_in in (
                None, no_path, ("<h1>403</h1>", 403), ({"code": 403, "message": "Forbidden"}, 403),
                ({"message": "Bad Request"}, 400, [session]), ({"status": "ok"}, 200, [("Set-Cookie", "lb=1; Path=/")]), ("<h1>200</h1>", 200),
                ("", 503), ("", 302, [("Location", "/start/"), session])) for case in (
                (("--apply",), "p", 0), (("--check",), "p", 0), (("--check",), "falsch", 1))]:
            with self.subTest(sign_in=sign_in, args=args, password=password):
                proxies.update({"/api/auth/login": sign_in} if sign_in else {})
                self.before_its_own([start], when)
                self.cfg["unifi"]["password"] = password
                out = self.go(*args, rc=rc)
                self.assertEqual([p for _, p in self.sent if "login" in p], ["/api/auth/login", "/api/login"])
                self.assertEqual("FAIL  UniFi: username or password refused -> " in out, bool(rc))
                self.assertEqual(FakeUniFi.logouts, [] if rc else [("/api/logout", True)])
                FakeUniFi.logouts.clear()
        self.assertEqual(self.names(), ["Standard", "Presse"])
        # The token a write sends is the app's, not a cookie the proxy set for /api/auth.
        self.vlan(206, "Lager")
        self.cfg["unifi"]["password"] = "p"
        proxies = {"/": start, "/api/auth/login": ("", 403, [("Set-Cookie", "csrf_token=x")])}
        self.before_its_own([start], when)
        self.go("--apply")
        self.assertEqual(self.names(), ["Standard", "Presse", "Lager"])
        # Nor does a proxy that closes the connection there end it, or one whose page has a session and a token of its own.
        for sign_in in None, ("<h1>200</h1>", 200, [session, ("X-CSRF-Token", "x")]):
            with self.subTest(sign_in=sign_in):
                FakeUniFi.state["nets"].pop()
                proxies = {"/": start, "/api/auth/login": sign_in}
                self.before_its_own([start], when)
                self.go("--apply")
                self.assertEqual(self.names(), ["Standard", "Presse", "Lager"])
        # A first page that is an error is the app's too.
        proxies = {"/": ("", 403)}
        self.before_its_own([start], when)
        self.go("--apply")
        self.assertEqual([p for _, p in self.sent if "login" in p], ["/api/login"])
        self.cfg["unifi"]["unifi_os"] = True                                 # as set: not tried otherwise
        self.assertIn("api.err.LoginRequired", self.go(rc=1))
        self.assertIn("FAIL  UniFi: username or password refused -> ", self.go("--check", rc=1))
        self.before_its_own([no_path], lambda method, path: path == "/api/auth/login")
        self.assertIn("UniFi login failed: HTTP 404", self.go(rc=1))
        self.assertNotIn("/api/login", [p for _, p in self.sent])
        # UniFi OS that takes no sign-in yet: its answer to the other path says nothing of the password.
        self.with_password()
        other = {"code": 401, "message": "Unauthorized"}, 401
        for args, answer, said in ((), other, "UniFi login failed: HTTP 404"), (("--check",), other, "answered HTTP 404 to the sign-in -> "), (
                ("--check",), (*other, CUT), "answered HTTP 404 to the sign-in -> "), (
                ("--check",), ("", 302, [("Location", "/login")]), "answered HTTP 404 to the sign-in -> check unifi.url"):
            proxies = {"/": ("", 200), "/api/auth/login": ("", 404), "/api/login": answer}
            with self.subTest(args=args, answer=answer):
                self.before_its_own([start], when)
                self.assertIn(said, self.go(*args, rc=1))
                self.assertIn("/api/login", [p for _, p in self.sent])
        # The proxy closes the connection on the other path: UniFi OS's answer is told, but not a refusal that can be the proxy's.
        for first, said in ((("", 502), "answered HTTP 502 to the sign-in -> try again in a few minutes"), (
                ({}, 200), "UniFi limits sign-ins -> "), (("<h1>403</h1>", 403), "/api/login: cannot connect: "), (
                no_path, "/api/login: cannot connect: ")):              # the app's own answer: it is the app that closed it
            proxies = {"/": ("", 200), "/api/auth/login": first, "/api/login": None}
            with self.subTest(first=first):
                self.before_its_own([start], when)
                self.assertIn(said, self.go("--check", rc=1))
        # The proxy answers the second sign-in with an error or a redirect of its own, or the app is starting: that one is told.
        busy = ("", 502), "answered HTTP 502 to the sign-in -> try again in a few minutes\n"
        page = {"/api/auth/login": ("<h1>403</h1>", 403)}
        for first, second, said in ({}, *busy), ({}, ("", 500), "answered HTTP 500 to the sign-in -> "), (
                {"/api/auth/login": no_path}, *busy), (page, *busy), ({"/api/auth/login": start}, *busy), (
                page, ("", 429), "UniFi limits sign-ins"), (
                page, ('<base href="/manage/">', 200), "UniFi is still starting -> try again in a few minutes\n"), (
                {"/api/auth/login": no_path}, start, "/start/ not followed: use the final address as url"):
            proxies = {"/": start, "/api/login": second, **first}
            with self.subTest(first=first, second=second):
                self.before_its_own([start], when)
                self.assertIn(said, self.go("--check", rc=1))
        # Known by / as the app: no second sign-in.
        proxies = {"/api/login": ({"meta": {"rc": "error", "msg": "api.err.LoginRequired"}, "data": []}, 401)}
        self.before_its_own([start], when)
        self.go(rc=1)
        self.assertEqual([p for _, p in self.sent if "login" in p], ["/api/login"])
        FakeUniFi.mode = "os"                                                # nor once UniFi OS took it
        self.before_its_own([])
        self.go()
        self.assertEqual([p for _, p in self.sent if "login" in p], ["/api/auth/login"])

    def test_a_key_proves_unifi_os(self):
        FakeUniFi.key_on_classic = False
        admin = s.UniFiClassic(self.u_url, api_key="key", username="u", password="p")
        self.before_its_own([("", 404)], lambda method, path: path.endswith("/login"))
        with redirect_stdout(io.StringIO()), self.assertRaises(s.LoginError) as ctx:
            admin.networks()
        self.assertEqual((ctx.exception.status, admin.prefix), (404, "/proxy/network"))
        self.assertEqual([p for _, p in self.sent if p.endswith("/login")], ["/api/auth/login"])

    def test_the_setup_waits_for_a_busy_server(self):
        for status, times, path, answers, said in (
                (503, 3, "info", (self.u_url, "key", self.u_url), " answered HTTP 503; try again in a few minutes\n"),
                (503, 4, "/", (self.u_url, "", "u", "p", self.u_url), ": UniFi GET /: HTTP 503; try again in a few minutes\n"),
                (502, 1, "/api/auth/login", (self.u_url, "", "u", "p", self.u_url),
                 " answered HTTP 502 to the sign-in; try again in a few minutes\n"),
                (404, 1, "/api/auth/login", (self.u_url, "", "u", "p", self.u_url, "", "u", "p"),      # maybe not UniFi: all again
                 " answered HTTP 404 to the sign-in; is it UniFi?\n"),
                (302, 1, "/api/auth/login", (self.u_url, "", "u", "p", self.u_url), "/x not followed: use the final address as url\n")):
            with self.subTest(path, status=status):
                self.before_its_own([("busy", status, [("Location", "/x")] if status == 302 else [])] * times,
                                    lambda method, asked, path=path: asked == path)
                self.assertIn(said if status == 302 else self.u_url + said, answered(s.setup_unifi, *answers)[1])

    def test_a_network_list_the_check_cannot_read_is_said_once(self):
        self.before_its_own([("busy", 503)] * 9, lambda method, path: path == self.LIST)
        out = self.go("--check", rc=1, vlans={"parents": ["ix0"], "delete_unused": True})
        self.assertEqual((out.count("FAIL  UniFi: can't read networks: "), out.count("can't read what uses")), (1, 0))

    def test_a_network_without_its_id(self):
        self.net("p", "Presse", 205)
        del FakeUniFi.state["onets"][1]["id"]
        self.assertIn("unexpected answer", self.go(rc=1, vlans={"parents": ["ix0"], "dhcp_guard": "192.0.2.1"}))

    def test_an_empty_network_record_is_no_guard_that_is_off(self):
        self.vlan(205, "Presse")
        self.net("p", "Presse", 205)
        record = f"{self.LIST}/{FakeUniFi.state['onets'][1]['id']}"
        self.before_its_own([(None, 200)], lambda method, path: path == record)
        out = self.go("--apply", rc=1, vlans={"parents": ["ix0"], "dhcp_guard": "192.0.2.1"})
        self.assertIn(f"error: UniFi official API GET {record}: unexpected answer None", out)
        self.assertEqual({method for method, _ in self.sent}, {"GET"})

    def test_a_write_or_sign_in_is_sent_once_to_a_busy_unifi(self):
        self.net("p", "Presse", 205)
        key, official = s.UniFiClassic(self.u_url, api_key="key"), s.UniFiOfficial(self.u_url, "key")
        net = official.networks()[1]
        for write in (lambda: key.create_network("Lager", 206, None), lambda: key.change_network("x", {"name": "Lager"}),
                      lambda: official.create_network("Lager", 206, None), lambda: official.update_network(net, "Lager", None),
                      lambda: official.delete_network(net["id"]), self.admin().login):
            self.before_its_own([("busy", 503)], lambda method, path: method != "GET")
            self.assertRaises(s.ApiError, write)
            # The self-hosted app's sign-in is another path: a proxy can answer so for the one the app doesn't have.
            self.assertEqual(len([path for method, path in self.sent if method != "GET" and path != "/api/login"]), 1)
            self.assertLessEqual(self.sent.count(("POST", "/api/login")), 1)

    def test_a_sigterm_while_waiting_ends_the_run(self):
        # Nothing is asked a second time.
        self.addCleanup(setattr, s, "_stop_at", None)
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
        key, official = s.UniFiClassic(self.u_url, api_key="key"), s.UniFiOfficial(self.u_url, "key")
        gone = {"statusCode": 422, "message": "Configured network does not exist"}
        for answer, status in ("busy", 503), (gone, 422):
            signal.signal(signal.SIGTERM, s._on_sigterm)
            self.before_its_own([(answer, status)])
            with self.subTest(status), mock.patch.object(
                    s.time, "sleep", side_effect=lambda seconds: signal.raise_signal(signal.SIGTERM)):
                self.assertRaises(s.Terminated, key.networks if status == 503 else official.site)
                self.assertEqual(len(self.sent), 1)

    def test_a_network_just_made_that_unifi_does_not_know_yet(self):
        self.net("p", "Presse", 205)
        gone = {"statusCode": 422, "message": "Configured network does not exist"}, 422
        official = s.UniFiOfficial(self.u_url, "key")
        net = official.networks()[1]
        for call, method, path in ((official.networks, "GET", self.LIST),
                                   (lambda: official.create_network("Lager", 206, None), "POST", self.LIST),
                                   (lambda: official.update_network(net, "Halle", None), "PUT", f"{self.LIST}/{net['id']}"),
                                   (lambda: official.delete_network(net["id"]), "DELETE", f"{self.LIST}/{net['id']}")):
            with self.subTest(method), mock.patch.object(s, "SETTLE", 1), mock.patch.object(s.time, "sleep") as slept:
                self.before_its_own([gone] * 2, lambda m, p, want=(method, path): (m, p) == want)
                with self.assertRaises(s.ApiError) as ctx:
                    call()
                self.assertIn("HTTP 422: Configured network does not exist", str(ctx.exception))
                self.assertEqual([c for c in self.sent if c[0] == method], [(method, path)] * 2)
                self.before_its_own([gone], self.when)
                call()
                self.assertEqual(self.sent.count((method, path)), 2)
                self.assertEqual([c.args for c in slept.call_args_list], [(1,)] * 2)
        self.assertEqual(self.left(), ["Standard", "Lager"])
        for answer in ({"message": "another reason"}, 422), (gone[0], 400):
            self.before_its_own([answer])
            self.assertRaises(s.ApiError, official.networks)
            self.assertEqual(len(self.sent), 1)

    def test_an_admin_refused_a_list_signs_in_once(self):
        FakeUniFi.key_on_classic, FakeUniFi.classic_deny = False, {"/api/s/default/rest/user"}
        classic = s.UniFiClassic(self.u_url, api_key="key", username="u", password="p")
        for _ in range(2):
            with redirect_stdout(io.StringIO()), self.assertRaises(s.ApiError) as ctx:
                classic.known_clients()
            self.assertNotIsInstance(ctx.exception, s.KeyRefused)               # the admin's refusal
        self.assertEqual([p for _, p in self.sent if "login" in p], ["/api/auth/login"])

    def test_how_long_an_answer_is_waited_for(self):
        with mock.patch.object(s.Http, "request", return_value=(200, {}, "")) as asked:
            classic = s.UniFiClassic("https://192.0.2.1", username="u", password="p")
            for method in "GET", "POST":
                classic.http.request_unifi(method, "/x", timeout=60)
        self.assertEqual([c.kwargs["timeout"] for c in asked.call_args_list], [10, 60, 60])
        key = s.UniFiClassic("https://192.0.2.1", api_key="key", username="u", password="p")
        with mock.patch.object(key.http, "request_unifi", return_value=(403, {}, "")) as asked, \
                mock.patch.object(key, "login_for_key"), redirect_stdout(io.StringIO()):
            self.assertRaises(s.ApiError, key.forget_client, "02:00:5e:00:53:01")
        self.assertEqual([c.kwargs["timeout"] for c in asked.call_args_list], [60, 60])           # the admin after the key

    def test_the_note_of_a_client_after_this_runs_write(self):
        admin, rows = self.admin(), [{"_id": "x", "mac": "02:00:5e:00:53:01"}]
        with mock.patch.object(admin, "_call", side_effect=lambda *_: [dict(r) for r in rows]):
            admin.known_clients()
            for note in "#halle", "#lager":
                admin.update_client("x", {"note": note})
            # A read right after can show the one before.
            for had, now in ("", "#lager"), (None, "#lager"), ("#halle", "#lager"), ("#archiv", "#archiv"):
                with self.subTest(had):
                    rows[0]["note"] = had
                    self.assertEqual(admin.known_clients()[0]["note"], now)
            admin.update_client("x", {"note": "#archiv #tor"})                   # #archiv was someone's: from there on
            self.assertEqual(admin.known_clients()[0]["note"], "#archiv #tor")

    def test_a_network_that_does_not_say_whether_it_is_on(self):
        official = s.UniFiOfficial(self.u_url, "key")
        net = {"id": "x", "name": "Presse", "vlan": 205, "third_party": True, "dhcp_guard": [], "raw": {}}
        with mock.patch.object(official, "_record", return_value=net), mock.patch.object(official, "_save") as saved:
            official.update_network(net, "Halle", None)
        self.assertIs(saved.call_args.args[2]["enabled"], True)

    def test_the_record_of_another_client_is_none(self):
        admin = self.admin()
        for row in {"_id": "x", "mac": "02:00:5e:00:53:02"}, {"mac": "02:00:5e:00:53:01"}:
            with self.subTest(row), mock.patch.object(admin, "_call", return_value=[row]):
                self.assertIsNone(admin.client_by_mac("02:00:5e:00:53:01"))

    def test_why_a_sign_in_is_refused(self):
        self.with_password()
        wrong = "FAIL  UniFi: username or password refused -> check UNIFI_USER and UNIFI_PASS\n"
        todo = "check the account in UniFi, or wait a few minutes"
        locked = {"code": "AUTHENTICATION_FAILED_ACCOUNT_LOCKED", "message": "locked"}
        for (body, status), said in (((locked, 403), f"FAIL  UniFi: sign-in refused ({locked['code']}) -> {todo}\n"),
                                     (({"meta": {"rc": "error", "msg": "api.err.Ubic2faTokenRequired"}}, 400),
                                      f"FAIL  UniFi: sign-in refused (api.err.Ubic2faTokenRequired) -> {todo}\n"),
                                     (({"code": "a <b>\n\u00e9-" + "x_9." * 30}, 401),
                                      f"FAIL  UniFi: sign-in refused (ab{('x_9.' * 30)[:58]}) -> {todo}\n"),
                                     (({"code": "AUTHENTICATION_FAILED_INVALID_CREDENTIALS"}, 403), wrong),
                                     (({"meta": {"rc": "error", "msg": "api.err.Invalid"}}, 400), wrong),
                                     (({"code": "", "meta": {"msg": "api.err.Ubic2faTokenRequired"}}, 400),
                                      f"FAIL  UniFi: sign-in refused (api.err.Ubic2faTokenRequired) -> {todo}\n"),
                                     (({"code": 7, "meta": "x"}, 403), wrong), (("nein", 403), wrong), ((["x"], 401), wrong),
                                     (({"code": "BROKEN"}, 500), " answered HTTP 500 to the sign-in -> check unifi.url\n")):
            with self.subTest(body=body):
                self.before_its_own([(body, status)], lambda method, path: path.endswith("/login"))
                self.assertIn(said, self.go("--check", rc=1))
        self.cfg["unifi"] = {"url": self.u_url, "api_key": "key", "username": "u", "password": "Invalid"}
        FakeUniFi.key_on_classic = False                                 # the key refused, then the admin
        self.cfg["names"] = {}
        for code, said in ((locked["code"], f"({locked['code']}) -> {todo}\n"), ("api.err.Invalid", wrong),
                           ("NO_Invalid_HERE", "sign-in refused (NO__HERE) -> ")):               # the password sent isn't shown
            self.before_its_own([({"code": code}, 403)] * 9, lambda method, path: path.endswith("/login"))
            self.assertIn(said, self.go("--check", rc=1))

    def test_the_setup_says_why_a_sign_in_is_refused(self):
        locked = ({"code": "AUTHENTICATION_FAILED_ACCOUNT_LOCKED"}, 403)
        why = ("UniFi: sign-in refused (AUTHENTICATION_FAILED_ACCOUNT_LOCKED): check the account in UniFi, or wait a few "
               "minutes before you type it again.\n")
        by_key = {"url": self.u_url, "site": "default", "api_key": "key", "verify": False, "classic": None}
        FakeUniFi.key_on_classic = False
        wrong = ({"code": "AUTHENTICATION_FAILED_INVALID_CREDENTIALS"}, 401)
        for setup, start, again in ((s.setup_unifi, [self.u_url], ["", "u", "p"]),
                                    (lambda: s.setup_client_names(dict(by_key)), [], ["u", "p"])):
            for refused in [locked], [locked] * 3, [wrong, wrong, locked]:
                feed, out = Answers(*start, *again * 3), io.StringIO()
                self.before_its_own(list(refused), lambda method, path: path.endswith("/login"))
                with self.subTest(again=again, refused=refused), mock.patch("builtins.input", feed), \
                        mock.patch("getpass.getpass", feed), redirect_stdout(out):
                    if len(refused) == 1:
                        setup()
                    else:
                        with self.assertRaises(s.SetupFailed) as ctx:
                            setup()
                        self.assertEqual(str(ctx.exception), "Sign-in (AUTHENTICATION_FAILED_ACCOUNT_LOCKED) refused 3 times.")
                    tried = refused[:2]
                    self.assertEqual(out.getvalue().count(why), tried.count(locked))
                    self.assertEqual(out.getvalue().count("password refused; try again"), tried.count(wrong))

    def test_a_refused_sign_in_cut_off(self):
        self.before_its_own([("busy", 400, CUT)], lambda method, path: path.endswith("/login"))
        with self.assertRaises(s.LoginError) as ctx:
            self.admin().login()
        self.assertEqual((ctx.exception.status, ctx.exception.code), (400, ""))

    def test_a_sign_in_without_a_session(self):
        self.with_password()
        login = {"when": lambda method, path: path.endswith("/login")}
        rc_error = {"meta": {"rc": "error", "msg": "api.err.Ubic2faTokenRequired"}}
        cookie = ("Set-Cookie", "TOKEN=sess; Path=/")
        for answer, status, code, said in (
                (({}, 200), 429, "", "UniFi limits sign-ins -> wait a few minutes, then try again"),
                ((None, 204), 429, "", "UniFi limits sign-ins -> wait a few minutes, then try again"),
                (({}, 200, [("Set-Cookie", "lang=de"), ("Set-Cookie", "TOKEN=; Path=/")]), 429, "", "UniFi limits sign-ins -> "),
                ((rc_error, 200, [cookie]), 400, "api.err.Ubic2faTokenRequired", "refused (api.err.Ubic2faTokenRequired)"),
                (({"meta": {"rc": "error", "msg": "api.err.Invalid"}}, 200), 400, "", "username or password refused -> "),
                (("<html>hallo</html>", 200), 200, "", f"{self.u_url} answered HTTP 200 to the sign-in -> check unifi.url")):
            with self.subTest(answer=answer):
                self.before_its_own([answer], **login)
                admin = self.admin()
                with self.assertRaises(s.LoginError) as ctx:
                    admin.login()
                self.assertEqual((ctx.exception.status, ctx.exception.code), (status, code))
                self.assertEqual((admin.logged_in, s.SESSIONS), (False, []))
                self.before_its_own([answer], **login)
                self.assertIn(said, self.go("--check", rc=1))
        self.before_its_own([({}, 200)], **login)
        self.assertIn("error: UniFi login failed: HTTP 200 without a session: UniFi limits sign-ins; wait a few minutes, then "
                      "try again\n", self.go(rc=1))
        # A cookie called csrf_token alone is no session.
        self.before_its_own([({}, 200, [("Set-Cookie", "csrf_token=x; Path=/")])] * 2, **login)
        self.assertIn("UniFi limits sign-ins -> ", self.go("--check", rc=1))
        # Another server's page, whatever it sets.
        for header in ("Set-Cookie", "csrf_token=x; Path=/"), ("X-CSRF-Token", "x"), cookie:
            with self.subTest(header=header):
                self.before_its_own([("<html>hallo</html>", 200, [header])] * 2, **login)
                self.assertIn(f"{self.u_url} answered HTTP 200 to the sign-in -> check unifi.url", self.go("--check", rc=1))
        for body, headers in (({}, [cookie]), ({}, [("Set-Cookie", "UOS_TOKEN=sess; Path=/")]),
                              ({}, [("Set-Cookie", "unifises=sess; Path=/")]), ({}, [("X-CSRF-Token", "tok")]),
                              ({}, [("X-Updated-CSRF-Token", "tok")]), (None, [cookie])):                    # one of them will do
            with self.subTest(body=body, headers=headers):
                self.before_its_own([(body, 200, headers)], **login)
                self.admin().login()
                self.assertEqual([p for _, p in self.sent], ["/", "/api/auth/login"])
        admin, late = self.admin(), s.Unreachable("no answer: timed out")               # none in time: not sent a second time
        late.__cause__ = TimeoutError()
        with mock.patch.object(admin.http, "request", side_effect=late) as sent, self.assertRaises(s.Unreachable):
            admin.login()
        self.assertEqual(sent.call_count, 1)
        admin = self.admin()                                                            # none to the second: that is told
        with mock.patch.object(admin.http, "request", side_effect=[(502, {}, ""), late]), self.assertRaises(s.Unreachable):
            admin.login()

    def test_which_unifi_a_redirect_of_the_root_page_means(self):
        for location, unifi_os in (("/login", True), ("https://unifi.example/login", True), ("/login?next=/manage", True),
                                   ("/network/manage", True),
                                   ("/manage", False), ("/manage/account/login", False),
                                   ("https://unifi.example:8443/manage", False)):
            with self.subTest(location), mock.patch.object(FakeUniFi, "root_redirect", location):
                self.assertEqual(self.admin().unifi_os, unifi_os)

    def test_a_redirect_to_no_address(self):
        self.with_password()
        bad = ("", 300, [("Location", "http://[x")])                    # urllib reads that of a 301 or 302 itself
        self.before_its_own([bad])
        self.assertTrue(self.admin().unifi_os)
        self.before_its_own([bad])
        self.assertIn("not followed: use the final address as url -> check unifi.url", self.go("--check", rc=1))

    def test_check_takes_a_redirect_on_the_same_address(self):
        self.with_password()
        port = urlsplit(self.u_url).port
        for location, fails in (("/login", False), ("login?x=1", False), (f"HTTP://127.0.0.1:{port}/login", False),
                                (f"https://127.0.0.1:{port}/login", True), (f"http://127.0.0.1:{port + 1}/login", True),
                                ("http://127.0.0.1/login", True), (f"//unifi.example:{port}/", True),
                                ("http://127.0.0.1:x/", True)):
            with self.subTest(location), mock.patch.object(FakeUniFi, "root_redirect", location):
                out = self.go("--check", rc=int(fails))
                self.assertEqual("not followed: use the final address as url -> check unifi.url" in out, fails, out)
        self.assertTrue(s.same_server("https://unifi.example", "https://UniFi.example:443/login"))
        self.assertTrue(s.same_server("http://unifi.example:80", "http://unifi.example/login"))
        self.assertFalse(s.same_server("https://unifi.example", ""))        # a 3xx that names no address

    def test_a_new_csrf_token_in_any_answer_is_taken(self):
        self.client("k", "02:00:5e:00:53:01")
        admin = self.admin()
        admin.login()
        for i, (status, headers) in enumerate(((200, ("X-CSRF-Token",)), (400, ("X-CSRF-Token",)),
                                               (200, ("X-CSRF-Token", "X-Updated-CSRF-Token")))):
            with self.subTest(status=status, headers=headers):
                FakeUniFi.csrf = f"neu{i}"
                tokens = [(name, f"neu{i}" if name == headers[-1] else "alt") for name in headers]
                self.before_its_own([({"meta": {"rc": "ok" if status == 200 else "error"}, "data": []}, status, tokens)])
                with suppress(s.ApiError):
                    admin.usergroups()
                admin.update_client(uuid_for("k"), {"name": f"Kasse {i}"})
                self.assertEqual(FakeUniFi.state["users"][0]["name"], f"Kasse {i}")
        key = s.UniFiClassic(self.u_url, api_key="key")                     # it needs none
        self.before_its_own([({"meta": {"rc": "ok"}, "data": []}, 200, [("X-CSRF-Token", "x")])])
        key.usergroups()
        self.assertNotIn("X-CSRF-Token", key.http.headers)

    def records_read(self):
        return [path for method, path in self.sent if method == "GET" and re.fullmatch(f"{self.LIST}/[^/]+", path)]

    def test_guards_are_read_only_when_compared(self):
        self.vlan(205, "Presse")
        self.net("p", "Presse", 205)
        self.net("l", "Lager", 206)
        guard = {"parents": ["ix0"], "dhcp_guard": "192.0.2.1"}
        ids = [f"{self.LIST}/{n['id']}" for n in FakeUniFi.state["onets"][1:]]
        wifi = {"enabled": True, "networks": {}}
        for args, cfg, read in (((), {}, []), (("--check",), {}, []),
                                ((), {"vlans": guard}, ids), (("--check",), {"vlans": guard}, ids),
                                ((), {"vlans": guard, "wifi": wifi}, ids),
                                (("--only", "wifi"), {"vlans": guard, "wifi": wifi}, []),
                                (("--only", "wifi", "--check"), {"vlans": guard, "wifi": wifi}, [])):
            with self.subTest(args=args, cfg=cfg):
                self.sent.clear()
                self.go(*args, **cfg)
                self.assertEqual(self.records_read(), read)
        FakeUniFi.state["onets"][1]["dhcpGuarding"] = {"trustedDhcpServerIpAddresses": ["192.0.2.1"]}
        official = s.UniFiOfficial(self.u_url, "key")
        self.assertEqual([n["dhcp_guard"] for n in official.networks()], [[], ["192.0.2.1"], []])
        self.assertEqual([n["dhcp_guard"] for n in official.networks(guards=False)], [None] * 3)
        self.sent.clear()
        uni = {"url": self.u_url, "site": "default", "api_key": "key", "verify": False, "classic": None}
        with mock.patch("builtins.input", return_value=""), redirect_stdout(io.StringIO()):
            s.setup_checks(s.OPNsense(self.cfg["opnsense"]["url"], "k", "s"), uni, {"vlans": True, "parents": ["ix0"]}, "")
        self.assertIn(("GET", self.LIST), self.sent)
        self.assertEqual(self.records_read(), [])

    def once_listed(self, net, **changes):
        """A network changed in UniFi after the run has read its list."""
        networks = s.UniFiOfficial.networks

        def read(*args, **kwargs):
            nets = networks(*args, **kwargs)
            net.update(changes)
            return nets
        return mock.patch.object(s.UniFiOfficial, "networks", read)

    def test_a_guard_not_read_is_kept_by_a_whole_network_write(self):
        self.vlan(205, "Presse")
        self.net("p", "Werkstatt", 205, dhcpGuarding={"trustedDhcpServerIpAddresses": ["192.0.2.1", "", ""]})
        net = FakeUniFi.state["onets"][1]
        record, before = f"{self.LIST}/{net['id']}", dict(net)
        FakeUniFi.key_on_classic = False                                    # so the official API replaces it
        for answer, said in (((None, 200), "unexpected answer None"), (({}, 200), "unexpected answer {}"),
                             (("kaputt", 500), "HTTP 500: kaputt")):
            self.before_its_own([answer], lambda method, path: path == record)
            with self.subTest(said):
                self.assertIn(f"error: UniFi official API GET {record}: {said}", self.go("--apply", rc=1))
                self.assertEqual((net, ("PUT", record) in self.sent), (before, False))
        for guard, reads in ("", 1), ("192.0.2.1", 2):                      # with one, the run reads each network's too
            net.update(before)
            self.sent.clear()
            with self.subTest(guard), self.once_listed(net, enabled=False, vlanId=206):         # that answer's, not the list's
                self.go("--apply", vlans={"parents": ["ix0"], "dhcp_guard": guard})
                self.assertEqual((net["name"], net["enabled"], net["vlanId"], net["dhcpGuarding"]),
                                 ("Presse", False, 206, {"trustedDhcpServerIpAddresses": ["192.0.2.1"]}))
                self.assertEqual([c for c in self.sent if c[1] == record], [("GET", record)] * reads + [("PUT", record)])

    def test_a_guard_alone_leaves_a_name_given_meanwhile(self):
        self.vlan(205, "Presse")
        self.net("p", "Werkstatt", 205)
        net = FakeUniFi.state["onets"][1]
        FakeUniFi.key_on_classic = False
        with self.once_listed(net, name="Halle"):
            self.go("--apply", vlans={"parents": ["ix0"], "rename": False, "dhcp_guard": "192.0.2.1"})
        self.assertEqual((net["name"], net["dhcpGuarding"]), ("Halle", {"trustedDhcpServerIpAddresses": ["192.0.2.1"]}))

    def test_a_network_unifi_routes_meanwhile_is_left_alone(self):
        self.vlan(205, "Presse")
        self.vlan(206, "Lager")
        self.net("p", "Werkstatt", 205)
        net = FakeUniFi.state["onets"][1]
        FakeUniFi.key_on_classic = False
        with self.once_listed(net, management="GATEWAY", ipv4Configuration={"hostIpAddress": "192.0.2.1"}):
            out = self.go("--apply", rc=1)
        self.assertIn(": no longer a Third-party Gateway network", out)
        self.assertEqual((net["name"], net["management"], net["ipv4Configuration"]),
                         ("Werkstatt", "GATEWAY", {"hostIpAddress": "192.0.2.1"}))
        self.assertIn("Lager", self.names())                                    # the rest is done

    def test_a_network_made_over_the_classic_api_has_no_guard(self):
        self.self_hosted()
        self.vlan(205, "Presse")
        self.go("--apply")
        self.assertIs(FakeUniFi.state["nets"][1]["dhcpguard_enabled"], False)

    def old_list_after_the_change(self, times):
        old = {"meta": {"rc": "ok"}, "data": [dict(n) for n in FakeUniFi.state["nets"]]}
        self.before_its_own([(old, 200)] * times,
                            lambda method, path: path == self.NETS and any(m == "PUT" for m, _ in self.sent))

    def test_a_change_that_shows_late(self):
        self.vlan(205, "Presse")
        self.net("p", "Werkstatt", 205)
        with mock.patch.object(s, "SETTLE", 1), mock.patch.object(s.time, "sleep") as slept:
            self.old_list_after_the_change(1)
            self.go("--apply")
            self.assertEqual([c.args for c in slept.call_args_list], [(1,)])
        self.assertEqual([c for c in self.sent if c[0] == "PUT"],
                         [("PUT", f"{self.NETS}/{uuid_for('p')}")])            # not the whole network too
        self.assertEqual(self.names(), ["Standard", "Presse"])
        FakeOPNsense.state["vlans"][0]["descr"] = "Lager"
        with mock.patch.object(s.time, "sleep") as waited:                     # it shows at once: no wait
            self.go("--apply")
        self.assertEqual((self.names()[1], waited.call_count), ("Lager", 0))

    def test_the_default_networks_new_name_that_shows_late(self):
        rename = {"vlans": {"parents": ["ix0"], "default_name": "rename"}}
        self.old_list_after_the_change(2)
        self.assertIn("error: UniFi: the network 'Standard' was not renamed to 'Halle', though UniFi said ok",
                      self.go("--apply", rc=1, **rename))
        for rows in (FakeUniFi.state["nets"], FakeUniFi.state["onets"]):
            rows[0]["name"] = "Standard"
        self.old_list_after_the_change(1)
        with mock.patch.object(s, "SETTLE", 1), mock.patch.object(s.time, "sleep") as slept:
            self.go("--apply", **rename)
        self.assertEqual((self.names(), [c.args for c in slept.call_args_list]), (["Halle"], [(1,)]))

    def test_a_second_look_that_fails_sends_the_change_no_second_time(self):
        self.vlan(205, "Presse")
        self.net("p", "Werkstatt", 205)
        for vlans in {"parents": ["ix0"]}, {"parents": ["ix0"], "default_name": "rename"}:       # change_network, rename_network
            with self.subTest(vlans):
                self.old_list_after_the_change(1)
                self.first.append(("kaputt", 500))
                self.assertIn("error: UniFi took a network's change, but it couldn't be checked: UniFi GET rest/networkconf: HTTP 500",
                              self.go("--apply", rc=1, vlans=vlans))
                self.assertEqual([m for m, _ in self.sent].count("PUT"), 1)

    def test_a_network_write_answered_with_something_else(self):
        self.vlan(205, "Presse")
        self.vlan(206, "Lager")
        self.net("l", "Halle", 206)
        FakeUniFi.key_on_classic = False
        for method in ("POST", "PUT"):
            for body in ("<html>portal</html>", None, {}, ["x"], {"id": ""}, {"id": 5}):
                self.before_its_own([(body, 200)], lambda m, path, method=method: m == method and path.startswith(self.LIST))
                with self.subTest(method, body=body):
                    self.assertRegex(self.go("--apply", rc=1), rf"\nerror: UniFi official API {method} \S+: unexpected answer "
                                                               + re.escape(s.server_text(body)))
                    self.assertEqual(self.sent[-1][0], method)                 # the run stopped there
        official = s.UniFiOfficial(self.u_url, "key")
        for body, done in (("<html>portal</html>", False), ({"id": "n"}, True), (None, True), ("\n", True)):
            self.before_its_own([(body, 200)], lambda method, path: method == "DELETE")
            with self.subTest(body=body):
                if done:
                    official.delete_network("n")
                    continue
                with self.assertRaises(s.ApiError) as ctx:
                    official.delete_network("n")
                self.assertEqual((str(ctx.exception), ctx.exception.status),
                                 (f"UniFi official API DELETE {self.LIST}/n: unexpected answer {body}", None))


class NetworkWrites(Shapes):
    """A network's new name and DHCP Guarding, and nothing else of it."""
    CLASSIC = "/api/s/default/rest/networkconf"

    def setUp(self):
        super().setUp()
        self.vlan(205, "Presse")
        self.net("p", "Werkstatt", 205)
        self.classic_row().update(igmp_snooping=True, dpi_enabled=True, setting_preference="manual", dhcpd_mac_1="02:00:5e:00:53:01")
        self.guard = {"vlans": {"parents": ["ix0"], "dhcp_guard": "172.18.{vlan}.1"}}

    def classic_row(self, i=1):
        return FakeUniFi.state["nets"][i]

    def official_puts(self):
        return [path for method, path in FakeUniFi.official_calls if method == "PUT"]

    def test_the_other_settings_stay(self):
        before = dict(self.classic_row(), name="Presse")
        self.go("--apply")
        self.assertEqual(self.classic_row(), before)
        three = ["192.0.2.7", "192.0.2.8", "192.0.2.9"]
        self.go("--apply", vlans={"parents": ["ix0"], "dhcp_guard": three})
        self.assertEqual([self.classic_row().get(f"dhcpd_ip_{i}") for i in (1, 2, 3)], three)
        self.go("--apply", **self.guard)
        self.assertEqual(self.classic_row(), dict(before, dhcpguard_enabled=True, dhcpd_ip_1="172.18.205.1", dhcpd_ip_2="",
                                                  dhcpd_ip_3=""))
        self.assertEqual(self.official_puts(), [])
        self.assertIn("Everything is in sync", self.go("--apply", **self.guard))

    def test_a_place_left_empty_can_be_missing_in_the_answer(self):
        classic = s.UniFiClassic(self.u_url, api_key="key")
        with mock.patch.object(classic, "_call"), \
                mock.patch.object(classic, "networks", return_value=[{"id": "n", "raw": {"dhcpd_ip_1": "192.0.2.1"}}]):
            for ip, done in ("192.0.2.1", True), ("192.0.2.9", False):
                self.assertIs(classic.change_network("n", {"dhcpd_ip_1": ip, "dhcpd_ip_2": ""}), done)

    def test_the_guard_before_and_after_is_said(self):
        for had, said in (["192.0.2.9", "192.0.2.8"], "192.0.2.9, 192.0.2.8"), ([], "off"):
            net = {"id": "p", "name": "Presse", "vlan": 205, "third_party": True, "dhcp_guard": had, "raw": {}}
            p = s.plan_vlans([opn_vlan("p", "ix0", "205", "Presse")], [net], {"dhcp_guard": "192.0.{vlan}.1"})
            with self.subTest(had=had):
                self.assertEqual([a.summary.partition(": ")[2] for a in p.actions],
                                 [f"network VLAN 205: DHCP Guarding {said} -> 192.0.205.1"])

    def test_a_change_made_in_unifi_during_the_run_stays(self):
        real = s.UniFiClassic.change_network

        def change(classic, *args):
            self.classic_row()["enabled"] = False
            return real(classic, *args)
        admin = {"url": self.u_url, "username": "u", "password": "p"}
        for unifi, part in (self.cfg["unifi"], None), (admin, None), (admin, "kept"):         # kept: the whole network then
            self.classic_row().update(name="Werkstatt", enabled=True)
            FakeUniFi.state["onets"][1]["name"] = "Werkstatt"
            with self.subTest(unifi, part=part), mock.patch.object(s.UniFiClassic, "change_network", change), \
                    mock.patch.object(FakeUniFi, "put_part", part):
                self.go("--apply", unifi=unifi)
                self.assertEqual((self.names()[1], self.classic_row()["enabled"]), ("Presse", False))

    def test_a_network_deleted_during_the_run_stops_no_other(self):
        self.vlan(206, "Lager")
        self.net("l", "Halle", 206)
        real = s.UniFiClassic.change_network

        def change(classic, net_id, changes):
            FakeUniFi.state["nets"] = [n for n in FakeUniFi.state["nets"] if n["name"] != "Werkstatt"]
            return real(classic, net_id, changes)
        with mock.patch.object(s.UniFiClassic, "change_network", change):
            out = self.go("--apply", rc=1, unifi={"url": self.u_url, "username": "u", "password": "p"})
        self.assertIn("the network to change is gone", out)
        self.assertEqual(self.names(), ["Standard", "Lager"])

    def test_where_the_classic_api_cant_the_official_one_does(self):
        self.vlan(206, "Lager")
        self.net("l", "Halle", 206)
        four = {"vlans": {"parents": ["ix0"], "dhcp_guard": [f"192.0.2.{i}" for i in (1, 2, 3, 4)]}}
        wrong = {"unifi": {"url": self.u_url, "api_key": "key", "username": "u", "password": "falsch"}}
        rows = [dict(n) for n in FakeUniFi.state["nets"]], [dict(n) for n in FakeUniFi.state["onets"]]
        for why, server, cfg in (("key refused", {"key_on_classic": False}, {}), ("admin refused", {"key_on_classic": False}, wrong),
                                 ("may not read", {"classic_deny": {self.CLASSIC}}, {}), ("part refused", {"put_part": "refused"}, {}),
                                 ("part not kept", {"put_part": "kept"}, {}), ("server error", {"put_status": 500}, {}),
                                 ("change refused to the key and the admin", {"put_status": 403}, wrong),
                                 ("four guards", {"put_part": None}, four), ("not listed", {"put_part": None}, {})):
            FakeUniFi.state.update(nets=[dict(n) for n in rows[0]], onets=[dict(n) for n in rows[1]])
            FakeUniFi.official_calls.clear()
            if why == "not listed":
                del FakeUniFi.state["nets"][1:]
            with self.subTest(why), mock.patch.multiple(FakeUniFi, **server), \
                    mock.patch.object(s.UniFiClassic, "login", autospec=True, side_effect=s.UniFiClassic.login) as login:
                self.go("--apply", **cfg)
                self.assertEqual(self.left(), ["Standard", "Presse", "Lager"])
                self.assertEqual(len(self.official_puts()), 2)
                self.assertEqual(login.call_count, cfg is wrong)            # one failed sign-in, not one per network
                if cfg is four:
                    self.assertIn("Everything is in sync", self.go(**four))

    def test_no_answer_stops_the_run(self):
        with mock.patch.object(s.UniFiClassic, "change_network", side_effect=s.Unreachable("gone")):
            self.assertIn("error: gone", self.go("--apply", rc=1))
        self.assertEqual(self.official_puts(), [])

    def test_a_server_in_trouble_before_the_change_stops_the_run(self):
        # The whole network over the official API would put the other settings back; the next run can do better.
        before = [dict(n) for n in FakeUniFi.state["nets"]]
        for status in (429, 500, 503):
            busy = s.ApiError(f"UniFi GET rest/networkconf: HTTP {status}", status)
            with self.subTest(status), mock.patch.object(s.UniFiClassic, "networks", side_effect=busy):
                self.assertIn(f"error: UniFi GET rest/networkconf: HTTP {status}", self.go("--apply", rc=1))
        admin = {"unifi": {"url": self.u_url, "api_key": "key", "username": "u", "password": "p"}}
        for why, server in (("reading", {"key_on_classic": False}), ("changing", {"put_status": 403})):
            busy = s.LoginError("UniFi login failed: HTTP 429: zu viele", 429)
            with self.subTest(why), mock.patch.multiple(FakeUniFi, **server), \
                    mock.patch.object(s.UniFiClassic, "login", side_effect=busy):
                self.assertIn("error: UniFi login failed: HTTP 429", self.go("--apply", rc=1, **admin))
        request = s.Http.request

        def cut(self, method, path, *args, **kwargs):
            if path == "/api/auth/login":                                       # as request does
                raise s.ApiError(f"{method} {path}: cannot connect", 503) from http.client.IncompleteRead(b"busy")
            return request(self, method, path, *args, **kwargs)
        with self.subTest("cut off"), mock.patch.object(FakeUniFi, "put_status", 403), mock.patch.object(s.Http, "request", cut):
            self.assertIn("error: UniFi login failed: HTTP 503: POST /api/auth/login: cannot connect",
                          self.go("--apply", rc=1, **admin))
        self.assertEqual((self.official_puts(), FakeUniFi.state["nets"]), ([], before))
        self.go("--apply")
        self.assertEqual((self.official_puts(), self.names()[1]), ([], "Presse"))

    def test_a_change_that_cant_be_read_back_is_not_sent_again(self):
        # The whole network over the official API would put the other settings back.
        before = dict(self.classic_row(), name="Presse")
        real = s.UniFiClassic.networks

        def networks(classic):
            if self.classic_row()["name"] == "Presse":                    # saved
                raise s.ApiError("UniFi GET rest/networkconf: HTTP 502", 502)
            return real(classic)
        with mock.patch.object(s.UniFiClassic, "networks", networks):
            out = self.go("--apply", rc=1)
        self.assertIn("error: UniFi took a network's change, but it couldn't be checked: UniFi GET rest/networkconf: HTTP 502", out)
        self.assertEqual(self.made(), [True])
        self.assertEqual((self.official_puts(), self.classic_row()), ([], before))
        self.assertIn("Everything is in sync", self.go("--apply"))

    def test_a_stop_while_it_is_read_back_leaves_it_made(self):
        real = s.UniFiClassic.networks

        def networks(classic):
            if self.classic_row()["name"] == "Presse":                    # saved
                raise s.Terminated
            return real(classic)
        with mock.patch.object(s.UniFiClassic, "networks", networks):
            self.go("--apply", rc=143)
        self.assertEqual(self.made(), [True])

    def test_with_a_password_a_version_that_takes_only_whole_networks(self):
        self.self_hosted()
        before = dict(self.classic_row(), name="Presse")
        for FakeUniFi.put_part in ("refused", "kept"):
            self.classic_row()["name"] = "Werkstatt"
            self.go("--apply")
            self.assertEqual(self.classic_row(), before)
        FakeUniFi.put_part, FakeUniFi.put_status = None, 500
        self.classic_row()["name"] = "Werkstatt"
        FakeUniFi.classic_calls.clear()
        self.go("--apply", rc=1)
        self.assertEqual(sum(method == "PUT" for method, _ in FakeUniFi.classic_calls), 1)

    def test_an_ipv6_guard_is_refused_with_the_config(self):
        for guard in ("fd00:{vlan}::1", ["172.18.{vlan}.1", "::ffff:192.0.2.1"]):
            for args in ((), ("--apply",), ("--check",)):
                with self.subTest(guard=guard, args=args):
                    self.assertIn("error: vlans.dhcp_guard: UniFi takes only IPv4 addresses, not ",
                                  self.go(*args, rc=1, vlans={"parents": ["ix0"], "dhcp_guard": guard}))
        self.assertEqual(self.names(), ["Standard", "Werkstatt"])
        self.client("k", "02:00:00:00:01:01", name="Kiste")
        self.go("--only", "names", names={}, vlans={"dhcp_guard": "fd00:{vlan}::1"})          # that job isn't run

    def test_a_long_name_gets_a_note_and_is_tried(self):
        long = "Kameras und Klingeln in der Halle 3"
        self.vlan(206, long)
        note = f"VLAN 206: UniFi may refuse the name '{long}' (35 characters; it takes 2 to 32): give the VLAN another description in OPNsense"
        self.assertIn(f"note: {note}\n", self.go())
        self.assertIn(f"note  {note}\n", self.go("--check"))
        self.assertIn("name length must be between 2 and 32", self.go("--apply", rc=1))
        self.assertEqual(self.names(), ["Standard", "Presse"])                               # the rest went on
        self.self_hosted()
        self.assertNotIn("may refuse", self.go("--check") + self.go("--apply"))


class DefaultName(Shapes):
    def test_off_reads_and_says_nothing(self):
        out = self.go()
        self.assertNotIn("default network", out)
        self.assertNotIn(("GET", "interfaces/vlan_settings/get_item"), FakeOPNsense.calls)

    def test_warn_notes_both_names_only_when_they_differ(self):
        cfg = {"parents": ["ix0"], "default_name": "warn"}
        self.assertIn("note: UniFi's default network is called 'Standard', OPNsense's interface on ix0 'Halle'",
                      self.go("--apply", vlans=cfg))
        self.assertEqual(self.names(), ["Standard"])
        FakeUniFi.state["onets"][0]["name"] = FakeUniFi.state["nets"][0]["name"] = "Halle"
        self.assertNotIn("default network", self.go(vlans=cfg))

    def test_rename_changes_only_the_name(self):
        before = dict(FakeUniFi.state["nets"][0])
        cfg = {"parents": ["ix0"], "default_name": "rename"}
        self.assertIn("UniFi: rename the default network 'Standard' -> 'Halle'", self.go(vlans=cfg))
        self.assertEqual(FakeUniFi.state["nets"][0], before)                  # a dry run
        with mock.patch.object(s.time, "sleep") as waited:                    # it shows at once: no wait
            self.go("--apply", vlans=cfg)
        self.assertEqual(waited.call_count, 0)
        self.assertEqual(FakeUniFi.state["nets"][0], dict(before, name="Halle"))
        self.assertFalse([c for c in FakeUniFi.official_calls if c[0] != "GET"])
        self.assertIn("Everything is in sync", self.go("--apply", vlans=cfg))

    def test_a_name_unifi_may_refuse_for_its_length(self):
        # Its name goes over the classic API: up to 128, also with a key.
        for size in (33, 129):
            FakeOPNsense.cards["ix0"] = f"ix0 (00:11:22:33:55:00) [{'x' * size}]"
            note = (f"UniFi's default network: UniFi may refuse the name '{'x' * size}' ({size} characters; it takes 1 to 128): "
                    "change the interface's description in OPNsense\n")
            for args in (), ("--check",):
                with self.subTest(size=size, args=args):
                    out = self.go(*args, vlans={"parents": ["ix0"], "default_name": "rename"})
                    self.assertEqual((note in out, "may refuse" in out), (size > 128, size > 128), out)

    def test_a_change_of_letter_case_is_a_rename(self):
        FakeUniFi.state["onets"][0]["name"] = FakeUniFi.state["nets"][0]["name"] = "HALLE"
        self.go("--apply", vlans={"parents": ["ix0"], "default_name": "rename"})
        self.assertEqual(self.names(), ["Halle"])

    def test_a_device_on_it_gets_its_name_in_the_same_run(self):
        # The leases are on OPNsense's interfaces: one has the network's new name, another its old one.
        mac, other = "02:00:5e:00:53:01", "02:00:5e:00:53:02"
        FakeOPNsense.state["hosts"] = [opn_host("a", "saege", "192.0.2.5", mac), opn_host("b", "saege-alt", "198.51.100.5", mac)]
        FakeOPNsense.state["leases"] = [opn_lease("192.0.2.77", other, "", "ix0", "Halle"),
                                        opn_lease("198.51.100.77", other, "", "ix1", "Standard")]
        self.client("k", mac, on="d", is_wired=True)
        self.go("--apply", vlans={"parents": ["ix0"], "default_name": "rename"}, names={})
        self.assertEqual((self.names(), FakeUniFi.state["users"][-1]["name"]), (["Halle"], "saege"))

    def test_rename_with_a_local_admin(self):
        self.self_hosted()
        self.go("--apply", vlans={"parents": ["ix0"], "default_name": "rename"})
        self.assertEqual(self.names(), ["Halle"])

    def test_rename_that_changes_more_is_an_error(self):
        FakeUniFi.put_also = {"x_secret": "geheim2", "igmp_snooping": True}
        out = self.go("--apply", rc=1, vlans={"parents": ["ix0"], "default_name": "rename"})
        self.assertIn("changed more than its name (igmp_snooping, x_secret)", out)
        self.assertEqual(self.made(), [True])
        self.assertNotIn("geheim", out)
        FakeUniFi.put_also = {"name": "Standard"}                              # said ok, did nothing
        FakeUniFi.state["nets"][0].update(name="Standard", x_secret="geheim")
        FakeUniFi.state["onets"][0]["name"] = "Standard"
        self.assertIn("was not renamed", self.go("--apply", rc=1, vlans={"parents": ["ix0"], "default_name": "rename"}))
        self.assertEqual(self.made(), [False])

    def test_a_stop_during_a_rename(self):
        # Before UniFi said ok: not made. While it is read back: made.
        for at, made in (1, False), (2, True):
            looks, real = [], s.UniFiClassic._whole

            def whole(classic, net_id, looks=looks, at=at, real=real):
                looks.append(net_id)
                if len(looks) == at:
                    raise s.Terminated
                return real(classic, net_id)
            with self.subTest(at=at), mock.patch.object(s.UniFiClassic, "_whole", whole):
                self.go("--apply", rc=143, vlans={"parents": ["ix0"], "default_name": "rename"})
                self.assertEqual((self.made(), self.names()), ([made], ["Halle" if made else "Standard"]))

    def test_a_network_not_listed_after_its_rename_is_an_error(self):
        networks = s.UniFiClassic.networks

        def listed(classic):
            return [] if any(method == "PUT" for method, _ in FakeUniFi.classic_calls) else networks(classic)
        with mock.patch.object(s.UniFiClassic, "networks", listed):
            out = self.go("--apply", rc=1, vlans={"parents": ["ix0"], "default_name": "rename"})
        self.assertRegex(out, "error: UniFi took a network's change, but it couldn't be checked: .*the network to change is gone")

    def test_a_network_gone_before_its_rename_is_a_warning(self):
        real = s.UniFiClassic.rename_network

        def rename(classic, *args):
            FakeUniFi.state["nets"].clear()
            real(classic, *args)
        with mock.patch.object(s.UniFiClassic, "rename_network", rename):
            out = self.go("--apply", vlans={"parents": ["ix0"], "default_name": "rename"})
        self.assertIn("warning: UniFi didn't rename it; left as is: UniFi GET rest/networkconf: the network to change is gone", out)

    def test_what_unifi_changes_itself_is_no_other_change(self):
        # As 11.1.61 saves a default network for the first time since its setup.
        self.vlan(205, "Werkstatt")
        self.client("k", "02:00:00:00:01:01", name="Kiste")
        FakeUniFi.state["nets"][0]["dhcpdv6_enabled"] = False
        FakeUniFi.put_also = {"setting_preference": "manual", "dhcpdv6_enabled": None}
        cfg = {"vlans": {"parents": ["ix0"], "default_name": "rename"}, "names": {}}
        self.go("--apply", **cfg)
        self.assertEqual((self.names(), FakeUniFi.state["users"][0]["name"]), (["Halle", "Werkstatt"], "kasse"))
        FakeUniFi.state["nets"][0].update(name="Standard", setting_preference="auto")
        FakeUniFi.state["onets"][0]["name"] = "Standard"
        self.assertIn("changed more than its name (setting_preference)", self.go("--apply", rc=1, **cfg))
        FakeUniFi.state["nets"][0].update(name="Standard", dhcpdv6_enabled=True)
        FakeUniFi.state["onets"][0]["name"] = "Standard"
        self.assertIn("changed more than its name (dhcpdv6_enabled)", self.go("--apply", rc=1, **cfg))

    def test_a_refused_rename_is_a_warning(self):
        FakeUniFi.put_status = 400
        self.vlan(205, "Werkstatt")
        self.client("k", "02:00:00:00:01:01", name="Kiste")
        cfg = {"vlans": {"parents": ["ix0"], "default_name": "rename"}, "names": {}}
        out = self.go("--apply", **cfg)
        self.assertIn("warning: UniFi didn't rename it; left as is: UniFi PUT rest/networkconf", out)
        self.assertEqual([a.made for a in self.plan.actions if a.payload.get("default")], [False])
        self.assertEqual((self.names(), FakeUniFi.state["users"][0]["name"]), (["Standard", "Werkstatt"], "kasse"))
        FakeUniFi.put_status = 500
        self.go("--apply", rc=1, **cfg)

    def test_never_an_empty_name_or_one_that_is_taken(self):
        self.go("--apply", vlans={"parents": ["ix2"], "default_name": "rename"})
        out = self.go(vlans={"parents": ["ix2"], "default_name": "rename"})
        self.assertIn("name not checked: OPNsense has no interface name for ix2\n", out)
        self.net("w", " halle ", 205)
        self.assertIn("not renamed: another UniFi network has or gets that name",
                      self.go("--apply", vlans={"parents": ["ix0"], "default_name": "rename"}))
        # Only the classic API lists the WAN networks.
        del FakeUniFi.state["onets"][1], FakeUniFi.state["nets"][1]
        FakeUniFi.state["nets"].append(unifi_net("wan", "Halle", purpose="wan"))
        self.assertIn("not renamed: another", self.go("--apply", vlans={"parents": ["ix0"], "default_name": "rename"}))
        self.assertEqual(self.names()[0], "Standard")

    def test_a_name_taken_only_on_the_official_list(self):
        self.net("w", "Halle", 205)
        FakeUniFi.state["nets"][1]["name"] = "Lager"
        self.assertIn("not renamed: another UniFi network has or gets that name",
                      self.go("--apply", vlans={"parents": ["ix0"], "default_name": "rename"}))
        self.assertEqual(self.names(), ["Standard", "Lager"])

    def test_a_name_a_network_managed_elsewhere_is_to_get(self):
        self.vlan(204, "Halle")
        self.net("l", "Lager", 204, metadata={"origin": "ORCHESTRATED"})
        out = self.go("--apply", vlans={"parents": ["ix0"], "default_name": "rename"})
        self.assertIn("managed elsewhere (UniFi Fabric): rename it to 'Halle' there\n", out)
        self.assertIn("not renamed: another UniFi network has or gets that name", out)
        self.assertEqual(self.names(), ["Standard", "Lager"])

    def test_not_on_the_classic_list(self):
        self.net("w", "Werkstatt", 205)
        del FakeUniFi.state["nets"][0]
        self.assertIn("not renamed: UniFi's classic API doesn't show it",
                      self.go("--apply", vlans={"parents": ["ix0"], "default_name": "rename"}))
        self.assertEqual(self.names(), ["Werkstatt"])

    def test_two_that_look_like_the_default(self):
        self.net("e", "Lager")
        self.assertIn("UniFi's default network: name not checked: not found in UniFi\n",
                      self.go("--apply", vlans={"parents": ["ix0"], "default_name": "rename"}))
        self.assertEqual(self.names(), ["Standard", "Lager"])

    def test_a_name_this_run_gives_another_network_is_taken(self):
        self.vlan(205, "Halle")
        out = self.go("--apply", vlans={"parents": ["ix0"], "default_name": "rename"})
        self.assertIn("not renamed: another UniFi network has or gets that name", out)
        self.assertEqual((self.names(), self.left()), (["Standard", "Halle"],) * 2)

    def test_a_name_another_network_gives_up_in_this_run(self):
        # Its rename goes first; else the setup's exclude_networks would have the name one run too early.
        self.vlan(205, "Werkstatt")
        self.net("w", "Halle", 205)
        self.client("c", "02:00:00:00:03:03", on="d")
        cfg = {"vlans": {"parents": ["ix0"], "default_name": "rename"}, "alerts": {"ntfy_url": self.a_url + "/t"},
               "joins": {"enabled": True, "exclude_networks": ["Halle"]}}
        out = self.go("--apply", **cfg)
        self.assertNotIn("02:00:00:00:03:03", out)
        self.assertEqual(self.names(), ["Halle", "Werkstatt"])

    def test_a_left_out_name_it_gives_up_keeps_the_network_with_its_number(self):
        self.vlan(205, "Werkstatt")
        self.net("w", "Werkstatt", 205)
        self.net("alt", "Standard (VLAN 318)", 318)
        self.client("c", "02:00:00:00:03:03", on="d")
        self.connect("c", "02:00:00:00:03:03", "d")
        cfg = {"vlans": {"parents": ["ix0"], "default_name": "rename", "delete_unused": True},
               "alerts": {"ntfy_url": self.a_url + "/t"},
               "joins": {"enabled": True, "exclude_networks": ["Standard", "Halle"]}}
        out = self.go("--apply", **cfg)
        self.assertRegex(out, r"'Standard \(VLAN 318\)' .*Not deleted: joins.exclude_networks names it")
        self.assertEqual(self.names(), ["Halle", "Werkstatt", "Standard (VLAN 318)"])
        self.assertNotIn("UniFi has no network", self.go("--apply", **cfg))
        self.assertEqual(self.left(), ["Halle", "Werkstatt", "Standard (VLAN 318)"])

    def test_several_cards_need_default_card(self):
        cfg = {"parents": ["ix0", "ix1"], "default_name": "warn"}
        self.assertIn("name not checked; set vlans.default_card", self.go(vlans=cfg))
        self.assertIn("OPNsense's interface on ix1 'Lager'", self.go(vlans=dict(cfg, default_card="ix1")))

    def test_refusals_are_notes(self):
        self.vlan(205, "Werkstatt")
        cfg = {"parents": ["ix0"], "default_name": "rename"}
        FakeOPNsense.deny = {"interfaces/vlan_settings/get_item"}
        out = self.go("--apply", vlans=cfg)
        self.assertIn("UniFi's default network: name not checked: OPNsense", out)
        self.assertIn("Werkstatt", self.left())          # the rest went on
        FakeOPNsense.deny, FakeUniFi.classic_deny = set(), {"/api/s/default/rest/networkconf"}
        self.assertIn("not renamed: UniFi GET rest/networkconf: HTTP 403", self.go("--apply", vlans=cfg))

    def test_a_sign_in_refused_is_an_error_with_rename(self):
        # The classic API alone renames it; each run would end as if all were well.
        FakeUniFi.key_on_classic = False
        unifi = {"url": self.u_url, "api_key": "key", "username": "u", "password": "wrong"}
        for mode, rc in (("rename", 1), ("warn", 0)):
            with self.subTest(mode):
                out = self.go("--apply", rc=rc, unifi=unifi, vlans={"parents": ["ix0"], "default_name": mode})
                self.assertEqual("error: UniFi login failed" in out, rc == 1)

    def test_no_answer_about_the_cards_is_an_error_with_rename(self):
        with mock.patch.object(s.OPNsense, "vlan_cards", side_effect=s.Unreachable("gone away")):
            self.assertIn("error: gone away", self.go(rc=1, vlans={"parents": ["ix0"], "default_name": "rename"}))
            self.assertIn("name not checked: gone away", self.go(vlans={"parents": ["ix0"], "default_name": "warn"}))

    def test_a_unifi_that_marks_no_network_as_default(self):
        # The official API of 10.0: no "default" in its answers.
        self.vlan(205, "Werkstatt")
        self.net("w", "Werkstatt", 205)
        self.net("h", "Hof", 206, management="GATEWAY")
        self.wifi("Büro")
        for net in FakeUniFi.state["onets"]:
            del net["default"]
        out = self.go(vlans={"parents": ["ix0"], "default_name": "warn"},
                      wifi={"enabled": True, "networks": {"Büro": "Standard"}})
        self.assertIn("UniFi's default network is called 'Standard'", out)
        self.assertNotIn("Wi-Fi", out)

    def test_the_networks_of_the_classic_api_are_never_quoted(self):
        # They hold passwords (go() looks for this one's).
        row = FakeUniFi.state["nets"][0]
        row["name"] = 5
        self.self_hosted()
        self.assertIn("rest/networkconf: unexpected answer (not shown", self.go(rc=1))
        classic = s.UniFiClassic(self.u_url, api_key="key", unifi_os=True)
        for data, said in (({"data": [row]}, "not shown"), ({"meta": {"rc": "error", "msg": "api.err.Odd"}, "data": [row]}, "api.err.Odd"),
                           ({"meta": {"rc": "ok"}, "data": row}, "not shown"), ([row], "not shown"),
                           ({"meta": {"rc": "ok"}, "data": [{**row, "name": "Halle", "vlan_enabled": True, "vlan": "x"}]}, "'Halle'")):
            with self.subTest(said=said), mock.patch.object(s.Http, "request", return_value=(200, {}, data)):
                with self.assertRaises(s.ApiError) as ctx:
                    classic.networks()
                self.assertIn(said, str(ctx.exception))
                self.assertNotIn("geheim", str(ctx.exception))

    def test_card_label(self):
        for card, text, label in (("ix0", "ix0 (00:11:22:33:55:00) [Halle]", "Halle"), ("ix0", "ix0 [Halle [2]]", "Halle [2]"),
                                  ("ix0", "ix0 (00:11:22:33:55:00)", ""), ("ix0", "", ""), ("ix0", "ix01 [Halle]", "")):
            self.assertEqual(s.card_label(card, text), label)

    def test_bad_value(self):
        self.assertIn("vlans.default_name must be one of off, warn, rename", self.go(rc=1, vlans={"default_name": "ask"}))


class ThinLists(Shapes):
    """Lists of clients that are empty, or may be cut: nothing is added, changed or deleted for a client that is missing."""
    CUT = "note: UniFi's client list has exactly {} rows and may be cut: no client added, no alias changed, nothing deleted\n"

    def setUp(self):
        super().setUp()
        self.vlan(205, "Werkstatt")
        self.net("w", "Werkstatt", 205)
        self.net("alt", "Altbau", 318)
        self.client("k", "02:00:5e:00:53:01", on="w", name="Kiste")
        self.connect("k", "02:00:5e:00:53:01", "w")
        FakeOPNsense.state["hosts"] = [opn_host("k", "kasse", "192.0.2.9", "02:00:5e:00:53:01"),
                                       opn_host("w", "waage", "192.0.2.10", "02:00:5e:00:53:02")]
        self.cfg.update(vlans={"parents": ["ix0"], "delete_unused": True}, names={}, aliases={"enabled": True},
                        joins={"enabled": True}, alerts={"ntfy_url": self.a_url + "/t"})

    def users(self):
        return {u["mac"][-2:]: u.get("name") for u in FakeUniFi.state["users"]}

    def cut_at(self, rows):
        self.enterContext(mock.patch.object(s, "CLIENTS_CUT", rows))

    def test_no_connected_client_at_all_is_not_known(self):
        said = "Not known: connected clients (UniFi lists none). Left as is; delete it in UniFi if it is stale."
        for rows in ([], [{"mac": "", "is_wired": True}]):
            with self.subTest(rows=rows):
                FakeUniFi.state["connected"] = rows
                self.assertIn(said, self.go("--apply"))
                self.assertIn("Altbau", self.left())
        FakeUniFi.state["connected"] = [unifi_connected("n", "02:00:5e:00:53:03", network_id=uuid_for("w"))]    # not stored
        self.go("--apply")
        self.assertNotIn("Altbau", self.left())

    def test_a_list_of_3000_clients_may_be_cut(self):
        for i in range(2999):
            self.client(f"n{i}", f"02:00:5e:01:{i // 256:02x}:{i % 256:02x}")
        note, on = self.CUT.format("3,000"), {"joins": {"enabled": False}}
        out = self.go("--apply", **on)
        self.assertEqual(out.count(note), 1)
        users = FakeUniFi.state["users"]
        self.assertEqual((users[0]["name"], len(users), "Altbau" in self.left()), ("kasse", 3000, True))
        self.assertIn(note.replace("note: ", "note  "), self.go("--check", **on))
        del FakeUniFi.state["users"][-1]                                # one less, or one more: all of them
        self.assertNotIn("may be cut", self.go("--check", **on) + self.go("--apply", **on))
        self.assertEqual((len(FakeUniFi.state["users"]), "Altbau" in self.left()), (3000, False))
        self.client("n", "02:00:5e:00:53:44")
        self.assertNotIn("may be cut", self.go(**on))

    def test_what_a_cut_list_leaves_out_and_what_goes_on(self):
        self.vlan(206, "Lager")
        self.vlan(207, "Presse")
        self.net("p", "Halle", 207)
        self.client("t", "02:00:5e:00:53:04", on="w", name="Tor", note="#tor", last_ip="192.0.2.14")
        FakeUniFi.state["connected"].append(unifi_connected("n", "02:00:5e:00:53:05", "192.0.2.15", network_id=uuid_for("w")))
        aliases = [{"uuid": uuid_for("a"), "name": "unifi_tor", "type": "mac", "content": "02:00:5e:00:53:06",
                    "description": s.ALIAS_MARK, "enabled": "1"}]
        FakeOPNsense.state["aliases"] = [dict(a) for a in aliases]
        self.cut_at(2)
        out = self.go("--apply")
        self.assertEqual(out.count(self.CUT.format(2)), 1)
        self.assertEqual(self.users(), {"01": "kasse", "04": "Tor"})                        # renamed, none added
        self.assertEqual(FakeOPNsense.state["aliases"], aliases)
        self.assertEqual(self.left(), ["Standard", "Werkstatt", "Altbau", "Presse", "Lager"])
        self.assertIn("UniFi network 'Altbau' (VLAN 318) has no matching OPNsense VLAN. Not known: clients (UniFi's list may be "
                      "cut). Left as is", out)
        self.assertEqual([h["Title"] for _, h, _ in FakeAlerts.got if "Hosts entry" in h["Title"]], ["New device without a Hosts entry"])
        self.assertNotIn("02:00:5e:00:53:05", out)
        out = self.go("--apply")
        self.assertIn("No changes to make.", out)
        self.assertNotIn("in sync", out)
        s.CLIENTS_CUT = 9
        self.go("--apply")
        self.assertEqual(self.users(), {"01": "kasse", "02": "waage", "04": "Tor", "05": None})
        self.assertEqual(FakeOPNsense.state["aliases"][0]["content"], "02:00:5e:00:53:04")
        self.assertNotIn("Altbau", self.left())

    def test_the_note_when_only_one_job_reads_the_clients(self):
        self.cut_at(1)
        for job in ("vlans", "names", "aliases", "joins"):
            for args in ((), ("--check",)):
                with self.subTest(job=job, args=args):
                    said = self.CUT.format(1) if not args else self.CUT.format(1).replace("note: ", "note  ")
                    self.assertEqual(self.go("--only", job, *args).count(said), 1)

    def test_a_cut_list_clears_a_name_but_removes_no_client(self):
        self.cfg.update(vlans={"enabled": False}, names={"clear_names": True})
        FakeOPNsense.state["hosts"].append(opn_host("t", "tor", "192.0.2.14", "02:00:5e:00:53:04"))
        self.go("--apply")
        FakeOPNsense.state["hosts"][:2] = []
        self.cut_at(3)
        self.go("--apply")
        self.assertEqual(self.users(), {"01": "", "02": "waage", "04": "tor"})
        s.CLIENTS_CUT = 9
        self.go("--apply")
        self.assertEqual(self.users(), {"01": "", "04": "tor"})

    def test_a_cut_list_in_the_old_direction(self):
        # A missing client keeps its entry, and a listed one doesn't take the name that may be the missing one's.
        self.cfg.update(vlans={"enabled": False}, aliases={"enabled": False}, joins={"enabled": False},
                        names={"direction": "unifi_to_opnsense"})
        for i, name in ((1, "kiste"), (2, "waage"), (3, "tor-5303")):
            mac = f"02:00:5e:00:53:0{i}"
            FakeOPNsense.state["leases"].append(opn_lease(f"192.0.2.{i + 8}", mac, "*"))
            FakeOPNsense.state["hosts"][i - 1:] = [opn_host(name, name, f"192.0.2.{i + 8}", mac, s.HOST_MARK + mac)]
        self.client("t", "02:00:5e:00:53:03", on="w", name="Tor")
        FakeUniFi.state["users"][0]["name"] = "Truhe"
        self.cut_at(2)
        self.go("--apply")
        hosts = [h["host"] for h in FakeOPNsense.state["hosts"]]
        self.assertEqual(hosts, ["truhe", "waage", "tor-5303"])
        FakeOPNsense.state["hosts"].pop()                                            # none of its own yet: named as ever
        self.go("--apply")
        self.assertEqual([h["host"] for h in FakeOPNsense.state["hosts"]], ["truhe", "waage", "tor"])
        s.CLIENTS_CUT = 9
        self.go("--apply")
        self.assertEqual([h["host"] for h in FakeOPNsense.state["hosts"]], ["truhe", "tor"])

    def test_without_any_client_the_other_jobs_go_on(self):
        FakeUniFi.state.update(users=[], connected=[])
        FakeOPNsense.state["aliases"] = [{"uuid": uuid_for("a"), "name": "unifi_tor", "type": "mac", "enabled": "1",
                                          "content": "02:00:5e:00:53:04", "description": s.ALIAS_MARK}]
        self.vlan(206, "Lager")
        self.wifi("Tor", "w")
        self.cfg["wifi"] = {"enabled": True, "networks": {"Tor": "Lager"}}
        for direction in "opnsense_to_unifi", "unifi_to_opnsense":
            with self.subTest(direction=direction):
                hosts = [dict(h, descr=s.HOST_MARK + h["hwaddr"] if direction == "unifi_to_opnsense" else "")
                         for h in FakeOPNsense.state["hosts"]]
                FakeOPNsense.state["hosts"] = [dict(h) for h in hosts]
                out = self.go("--apply", rc=1, names={"direction": direction})
                why = ("names and aliases: UniFi returned no clients at all: not done; check unifi.site (a new UniFi has none "
                       "until a device connects)")
                self.assertIn(f"note: {why}\n", out)
                self.assertIn(f"error: {why}; joins: UniFi returned no clients at all: no message\n", out)
                self.assertIn("note: Wi-Fi 'Tor': on 'Werkstatt', expected on 'Lager'\n", out)
                self.assertIn("Not known: clients. Left as is", out)
                self.assertEqual(FakeOPNsense.state["hosts"], hosts)
        self.assertEqual(self.left(), ["Standard", "Werkstatt", "Altbau", "Lager"])
        self.assertEqual((FakeUniFi.state["users"], FakeOPNsense.state["aliases"][0]["content"]), ([], "02:00:5e:00:53:04"))
        self.assertIn("error: aliases: UniFi returned no clients at all: not done; ", self.go("--only", "aliases", rc=1))
        self.assertIn("until a device connects\n", self.go("--check", "--only", "vlans", rc=1))
        self.assertIn("until a device connects\n", self.go("--check", rc=1, vlans={"enabled": False}))
        off = {"enabled": False}                                                # the wifi job reads none
        self.assertIn("until a device connects\n", self.go("--check", rc=1, names=off, aliases=off, joins=off))
        self.assertIn("(--only vlans works)\n", self.go("--check", "--only", "names", rc=1))
        self.go("--apply", "--only", "vlans")
        # An error of the vlans job names them too.
        FakeOPNsense.deny = {"interfaces/vlan_settings/search_item"}
        self.assertRegex(self.go("--apply", rc=1), "error: OPNsense POST interfaces/vlan_settings/search_item: HTTP 403.*; "
                                                   "names and aliases: UniFi returned no clients at all: ")
        self.assertRegex(self.go("--only", "vlans", rc=1), "error: OPNsense POST interfaces/vlan_settings/search_item: HTTP 403[^;]*\n")
        # So does its stop, on the screen too.
        FakeOPNsense.deny = set()
        FakeUniFi.state.update(nets=[], onets=[])
        out = self.go("--apply", rc=2)
        self.assertIn("UniFi returned no networks at all; refusing to continue. Check unifi.site", out)
        self.assertIn("note: names and aliases: UniFi returned no clients at all: not done; ", out)
        self.assertIn("Check unifi.site; names and aliases: UniFi returned no clients at all: ", FakeAlerts.got[-1][2])


class VlanNamesAndLimits(Shapes):
    """A network's name where OPNsense has no description, the network a lease is on, and the networks this script
    leaves as they are."""

    def label(self, tag, label, descr=""):
        """A VLAN assigned to an interface."""
        FakeOPNsense.state["vlans"].append(opn_vlan(f"o{tag}", "ix0", str(tag), descr, label))

    def onet(self, name):
        return next(n for n in FakeUniFi.state["onets"] if n["name"] == name)

    def test_opnsenses_own_name_for_an_interface_is_none(self):
        opn = s.OPNsense(self.cfg["opnsense"]["url"], "k", "s")
        nets = [s.normalize_official_network(n) for n in FakeUniFi.state["onets"]]
        for label in ("OPT3", "opt12"):
            FakeOPNsense.cards["ix0"] = f"ix0 (00:11:22:33:55:00) [{label}]"
            why = (f"UniFi's default network: name not checked: OPNsense's interface on ix0 has only the name {label}: give it a "
                   "description there\n")
            for mode in ("warn", "rename"):
                with self.subTest(label=label, mode=mode):
                    cfg = {"parents": ["ix0"], "default_name": mode}
                    self.assertIn(f"note: {why}", self.go("--apply", vlans=cfg))
                    out = self.go("--check", vlans=cfg)
                    self.assertIn(f"note  {why}", out)
                    self.assertNotIn(f"is '{label}'", out)
            self.assertEqual(self.names(), ["Standard"])
            self.assertEqual(answered(lambda: s.setup_default_name(opn, ["ix0"], nets)), (("off", ""), (         # nor does --setup offer it
                "UniFi's default network: its name is left alone: OPNsense's interface on ix0 has only the name "
                f"{label}: give it a description there, then run --setup again.\n")))
        self.assertEqual(answered(lambda: s.setup_default_name(opn, ["ix2\x1b"], nets)), (
            ("off", ""), "UniFi's default network: its name is left alone: OPNsense has no interface name for ix2?.\n"))
        for label in ("OPT", "OPT3 Halle", "Opto 3", "OPTIK2"):             # names someone gave
            FakeOPNsense.cards["ix0"] = f"ix0 (00:11:22:33:55:00) [{label}]"
            self.assertIn(f"OPNsense's interface on ix0 '{label}'", self.go(vlans={"parents": ["ix0"], "default_name": "warn"}))

    def test_a_vlan_without_a_description_has_its_interfaces_name(self):
        self.label(201, "Lager ")
        self.label(202, "OPT4")
        self.label(203, "")
        self.label(204, "Halle [2]", descr="  ")
        self.label(205, "Presse", descr="Werkstatt")
        self.net("a", "VLAN206", 206)
        self.label(206, "Archiv")
        self.go("--apply")
        self.assertEqual({n["vlanId"]: n["name"] for n in FakeUniFi.state["onets"][1:]},
                         {201: "Lager", 202: "VLAN202", 203: "VLAN203", 204: "Halle [2]", 205: "Werkstatt", 206: "Archiv"})
        self.assertIn("Everything is in sync", self.go("--apply"))
        _, out = answered(lambda: s.setup_parents(s.OPNsense(self.cfg["opnsense"]["url"], "k", "s")), "1")
        for line in ("VLAN 201 Lager", "VLAN 204 Halle [2]", "VLAN 205 Werkstatt"):
            self.assertIn(line, out)
        self.assertNotIn("OPT4", out)

    def test_two_that_swap_names_where_one_is_an_interfaces(self):
        self.label(201, "Lager")
        self.label(202, "Halle", descr="Presse")
        self.net("a", "Presse", 201)
        self.net("b", "Lager", 202)
        out = self.go()
        self.assertIn("note: VLAN 201 and 202 swap names: rename one in UniFi by hand\n", out)
        self.assertNotIn("not renaming", out)
        for managed in ("Presse",), ("Lager",), ("Presse", "Lager"):            # elsewhere: the one, the other, both
            for name in "Presse", "Lager":
                self.onet(name)["metadata"] = {"origin": "ORCHESTRATED" if name in managed else "USER_DEFINED"}
            with self.subTest(managed=managed):
                self.assertIn("note: VLAN 201 and 202 swap names: rename one in UniFi Fabric by hand\n", self.go())

    def test_vlan_of_devices(self):
        rows = [opn_vlan("a", "ix0", "201", "", "Lager"), opn_vlan("b", "ix0", "202", "Halle", device="ix0_vlan202"),
                {"tag": "203"}, {"tag": "", "vlanif": "vlan09"}, {"tag": "204", "vlanif": None}]
        self.assertEqual(s.vlan_of_devices(rows, [], {}), {"vlan0201": 201, "ix0_vlan202": 202})
        # On two cards, and what tells which one is UniFi's network.
        rows.append(opn_vlan("c", "ix1", "201", "Presse", device="vlan0299"))
        its = [{"id": "p", "name": "Presse (VLAN 201)", "vlan": 201, "raw": {}}]
        for parents, nets, left in (([], [], ()), (["ix0", "ix1"], [], ()), (["ix2"], [], ()), (["ix0"], its, ("vlan0299",)),
                                    (["ix1"], [], ("vlan0201",)), ([], its, ("vlan0201",)), (["ix0", "ix1"], its, ("vlan0201",))):
            with self.subTest(parents=parents, nets=nets):
                self.assertEqual(s.vlan_of_devices(rows, nets, {"parents": parents}),
                                 {"vlan0201": 201, "ix0_vlan202": 202, "vlan0299": 201} | dict.fromkeys(left, -1))
        # The network the vlans job made for default_card's VLAN: not called as its interface.
        made = [dict(its[0], name="VLAN201")]
        for card, left in ("vlan0201", {"vlan0299": -1}), ("", {}):
            with self.subTest(card=card):
                self.assertEqual(s.vlan_of_devices(rows, made, {"parents": ["ix0", "ix1"], "default_card": card}),
                                 {"vlan0201": 201, "ix0_vlan202": 202, "vlan0299": 201} | left)
        rows.append(opn_vlan("d", "ix2", "201", "Halle", device="vlan0300"))                # not one of parents
        self.assertEqual(s.vlan_of_devices(rows, [dict(its[0], name="Halle")], {"parents": ["ix0", "ix1"]}),
                         {"vlan0201": 201, "ix0_vlan202": 202, "vlan0299": 201, "vlan0300": -1})

    def two_reservations(self, on="a", **more):
        """A wired device with an entry in two networks, offline: only other devices' leases tell which one it is in."""
        mac = "02:00:5e:00:53:01"
        FakeOPNsense.state["hosts"] = [opn_host("a", "drucker-lager", "192.0.2.5", mac),
                                       opn_host("b", "drucker-halle", "198.51.100.5", mac)]
        FakeOPNsense.state["leases"] = [opn_lease("192.0.2.77", "02:00:5e:00:53:02", "*", "vlan0201", "Regal"),
                                        opn_lease("198.51.100.77", "02:00:5e:00:53:03", "*", "vlan0202", "Lager")]
        self.label(201, "Regal", descr="Lager")
        self.label(202, "Lager", descr="Halle")
        self.net("a", "Lager", 201)
        self.net("b", "Halle", 202)
        FakeUniFi.state["users"] = []
        self.client("d", mac, is_wired=True, last_connection_network_id=uuid_for(on),
                    last_connection_network_name=next(n["name"] for n in FakeUniFi.state["nets"] if n["_id"] == uuid_for(on)))
        FakeUniFi.state["users"][0].update(more)
        self.cfg.update(vlans={"enabled": False}, names={})

    def named(self):
        self.go("--apply")
        return FakeUniFi.state["users"][0].get("name")

    def test_leases_are_on_a_network_by_its_vlan(self):
        # The interface of VLAN 202 is called as the network of VLAN 201.
        self.two_reservations()
        for more in ({"last_connection_network_name": "an old name"},                       # its id tells
                     {"last_connection_network_id": uuid_for("gone")}):                     # its name does
            with self.subTest(more=more):
                FakeUniFi.state["users"][0].update({"last_connection_network_id": uuid_for("a"), "name": "",
                                                    "last_connection_network_name": "Lager", **more})
                self.assertEqual(self.named(), "drucker-lager")

    def test_leases_are_on_a_network_by_its_name_where_no_vlan_tells(self):
        for why, change in (
                ("no right to the VLANs", lambda: FakeOPNsense.deny.add("interfaces/vlan_settings/search_item")),
                ("no right to the networks", lambda: FakeUniFi.classic_deny.add("/api/s/default/rest/networkconf")),
                ("two networks of that name", lambda: (FakeUniFi.state["users"][0].pop("last_connection_network_id"),
                                                       self.net("vpn", "Lager", 203))),
                ("not a VLAN's device", lambda: [r.update({"if": "ix0"}) for r in FakeOPNsense.state["leases"]])):
            with self.subTest(why):
                FakeOPNsense.state["vlans"], FakeUniFi.state["nets"], FakeUniFi.state["onets"] = [], [], []
                self.two_reservations()
                FakeOPNsense.deny, FakeUniFi.classic_deny = set(), set()
                change()
                self.assertEqual("not read, so for wired devices with several names OPNsense's interface names tell the network: "
                                 in self.go(), why.startswith("no right"))
                self.assertEqual(self.named(), "drucker-halle")

    def test_leases_on_a_vlan_that_several_cards_have(self):
        # UniFi's network can only be one of them: the one on parents' card, else of its name, else the interfaces' names tell.
        for parents, called, labels, cards in (([], ("Lager", "Halle"), ("Regal", "Lager"), 3),
                                               (["ix0"], ("Regal", "Lager"), ("Regal", "Lager"), 3),
                                               ([], ("Presse", "Labor"), ("Lager", "Labor"), 2)):
            with self.subTest(parents=parents, called=called, labels=labels):
                FakeOPNsense.state["vlans"], FakeUniFi.state["nets"], FakeUniFi.state["onets"] = [], [], []
                self.two_reservations()
                self.cfg["vlans"]["parents"] = parents
                for row, label, device in zip(FakeOPNsense.state["leases"], labels, ("vlan0201", "vlan0299"), strict=True):
                    row.update({"if": device, "if_descr": label})
                FakeOPNsense.state["vlans"] = [opn_vlan("o1", "ix0", "201", called[0], label=labels[0]),
                                               opn_vlan("o2", "ix1", "201", called[1], label=labels[1], device="vlan0299"),
                                               opn_vlan("o3", "ix2", "201", "Archiv", device="vlan0298")][:cards]
                self.assertEqual(self.named(), "drucker-lager")

    def test_leases_on_a_network_this_run_makes_again(self):
        # Another VLAN's interface is called as it: by that name, the device would get the other entry's.
        self.two_reservations()
        for api in "nets", "onets":
            FakeUniFi.state[api] = [n for n in FakeUniFi.state[api] if n["name"] != "Lager"]
        self.cfg["vlans"] = {"parents": ["ix0"]}
        self.assertEqual(self.named(), "drucker-lager")
        self.assertIn("Everything is in sync", self.go("--apply"))

    def test_a_network_whose_name_goes_to_one_this_run_makes(self):
        self.two_reservations(last_connection_network_id=uuid_for("gone"))
        for v, descr in zip(FakeOPNsense.state["vlans"], ("Werkstatt", "Lager"), strict=True):
            v["descr"] = descr
        for api in "nets", "onets":
            FakeUniFi.state[api] = [n for n in FakeUniFi.state[api] if n["name"] != "Halle"]
        self.cfg["vlans"] = {"parents": ["ix0"]}
        self.assertEqual(self.named(), "drucker-lager")

    def test_leases_on_the_default_network(self):
        # It has no VLAN: the name tells, and OPNsense's VLANs aren't read.
        self.two_reservations("d")
        FakeOPNsense.state["leases"][1].update({"if": "ix1", "if_descr": "Standard"})
        self.assertEqual(self.named(), "drucker-halle")
        self.assertNotIn(("POST", "interfaces/vlan_settings/search_item"), FakeOPNsense.calls)

    def test_the_vlans_are_read_only_where_leases_decide(self):
        self.two_reservations(last_ip="192.0.2.5")
        self.assertEqual(self.named(), "drucker-lager")
        self.assertNotIn(("POST", "interfaces/vlan_settings/search_item"), FakeOPNsense.calls)
        self.assertNotIn(("GET", "/api/s/default/rest/networkconf"), FakeUniFi.classic_calls)
        for i in (4, 5):                                        # the second by the VLANs read for the first
            mac = f"02:00:5e:00:53:0{i}"
            FakeOPNsense.state["hosts"] += [opn_host(f"a{i}", f"kran{i}", f"192.0.2.{i + 10}", mac),
                                            opn_host(f"b{i}", f"kran{i}-halle", f"198.51.100.{i + 10}", mac)]
            self.client(f"k{i}", mac, on="a", is_wired=True)
        self.go("--apply")
        self.assertEqual([u["name"] for u in FakeUniFi.state["users"][1:]], ["kran4", "kran5"])

    def test_a_network_managed_elsewhere_is_left_to_that(self):
        self.vlan(204, "Presse")
        self.vlan(205, "Lager")
        self.net("l", "Lager", 204, metadata={"origin": "ORCHESTRATED"})
        its = "note: VLAN 204: UniFi network 'Lager' is managed elsewhere (UniFi Fabric): "
        guard = {"parents": ["ix0"], "dhcp_guard": "192.0.2.{vlan}"}
        for vlans, said in (({"parents": ["ix0"]}, "rename it to 'Presse' there\n"),
                            (guard, "rename it to 'Presse' and set DHCP Guarding to 192.0.2.204 there\n"),
                            (dict(guard, rename=False), "set DHCP Guarding to 192.0.2.204 there\n")):
            with self.subTest(said=said):
                self.assertIn(its + said, self.go("--apply", vlans=vlans))
        self.assertEqual({n["vlanId"]: n["name"] for n in FakeUniFi.state["onets"]},
                         {1: "Standard", 204: "Lager", 205: "Lager (VLAN 205)"})            # its name stays taken
        self.assertNotIn("dhcpGuarding", self.onet("Lager"))
        self.onet("Lager").update(name="Presse", dhcpGuarding={"trustedDhcpServerIpAddresses": ["192.0.2.204"]})
        self.assertNotIn("managed elsewhere", self.go(vlans=guard))                         # nothing due
        # The name it is to get there goes to no other network.
        self.onet("Presse")["name"] = "Tor"
        self.vlan(206, "Presse")
        out = self.go("--apply")
        self.assertIn(its.replace("Lager", "Tor") + "rename it to 'Presse' there\n", out)
        self.assertIn("create Third-party Gateway network 'Presse (VLAN 206)'", out)
        self.onet("Presse (VLAN 206)")["name"] = "Presse"                                   # now it has it: no advice to take it
        out = self.go()
        self.assertIn("note: VLAN 204: not renaming 'Tor' to 'Presse', another UniFi network has or gets that name\n", out)
        self.assertNotIn("managed elsewhere", out)

    def test_without_an_api_key_vlans_up_to_4009(self):
        for tag in (4001, 4009, 4010):
            self.vlan(tag, f"Halle {tag}")
        self.self_hosted()
        out = self.go("--apply")
        self.assertEqual([n["vlan"] for n in FakeUniFi.state["nets"][1:]], [4001, 4009])
        self.assertIn("note: VLAN 4010: UniFi takes VLAN 2-4009; skipped (add it to vlans.exclude_tags)\n", out)

    def test_a_network_turned_off_stays_off(self):
        # Over the classic API, and where that one can't rename it, over the official one, which gets the whole network.
        self.vlan(204, "Presse")
        self.net("l", "Lager", 204, enabled=False)
        FakeUniFi.state["nets"][1]["enabled"] = False
        for part, puts in ((None, 0), ("refused", 1)):
            with self.subTest(part=part):
                FakeUniFi.put_part, FakeUniFi.official_calls = part, []
                for api in ("nets", "onets"):
                    FakeUniFi.state[api][1]["name"] = "Lager"
                self.go("--apply")
                self.assertEqual([(n["name"], n["enabled"]) for n in (FakeUniFi.state["nets"][1], FakeUniFi.state["onets"][1])],
                                 [("Presse", False)] * 2)
                self.assertEqual(sum(method == "PUT" for method, _ in FakeUniFi.official_calls), puts)

    def test_a_network_whose_use_unifi_cant_tell_is_kept(self):
        self.vlan(205, "Presse")
        for key, name, tag in (("a", "Archiv", 318), ("l", "Lager", 319)):
            self.net(key, name, tag)
        self.client("k", "02:00:5e:00:53:01", on="d")
        self.connect("k", "02:00:5e:00:53:01", "d")
        FakeUniFi.state["silent"] = [uuid_for("a official")]
        out = self.go("--apply", vlans={"parents": ["ix0"], "delete_unused": True})
        self.assertRegex(out, r"UniFi network 'Archiv' \(VLAN 318\) .*Not known: what UniFi says uses it \(.*HTTP 500.*\)\. "
                              "Left as is")
        self.assertEqual(self.left(), ["Standard", "Archiv", "Presse"])

    def test_the_fakes_two_lists_of_networks_follow_each_other(self):
        for unifi in ({"url": self.u_url, "api_key": "key"}, {"url": self.u_url, "username": "u", "password": "p"}):
            with self.subTest(unifi=sorted(unifi)):
                FakeOPNsense.state["vlans"] = []
                self.vlan(204, "Lager")
                self.go("--apply", unifi=unifi)
                [_, its], [_, official] = FakeUniFi.state["nets"], FakeUniFi.state["onets"]
                self.assertEqual((its["name"], its["vlan"], its["purpose"], its["external_id"]),
                                 ("Lager", 204, "vlan-only", official["id"]))
                self.assertEqual((official["name"], official["vlanId"], official["management"]), ("Lager", 204, "UNMANAGED"))
                self.assertEqual((its["enabled"], official["enabled"]), (True, True))
                s.UniFiOfficial(self.u_url, "key").delete_network(official["id"])
                self.assertEqual((self.names(), len(FakeUniFi.state["onets"])), (["Standard"], 1))


class OldNetworks(Shapes):
    def setUp(self):
        super().setUp()
        self.vlan(205, "Werkstatt")
        self.net("w", "Werkstatt", 205)
        self.net("alt", "Altbau", 318)
        self.client("c1", "02:00:00:00:01:01", on="w")
        self.connect("c1", "02:00:00:00:01:01", "w")
        self.on = {"parents": ["ix0"], "delete_unused": True}

    def test_note_says_what_uses_it(self):
        self.wifi("Kantine", "alt")
        self.wifi("Alt", "alt", enabled=False)
        self.wifi("Büro", "w")
        FakeUniFi.state["devices"] = [{"mac": "02:00:00:00:02:01", "name": "Mast"}]
        FakeUniFi.state["references"] = {uuid_for("alt official"): [
            {"resourceType": "WIFI", "referenceCount": 2},
            {"resourceType": "DEVICE", "referenceCount": 1, "references": [{"referenceId": uuid_for("02:00:00:00:02:01")}]},
            {"resourceType": "STATIC_ROUTE", "referenceCount": 2}]}
        self.client("c2", "02:00:00:00:01:02", on="alt", name="Waage")
        FakeUniFi.state["connected"] = [unifi_connected("c3", "02:00:00:00:01:03", network_id=uuid_for("alt"), hostname="tor")]
        out = self.go("--apply", vlans=self.on)
        self.assertIn("UniFi network 'Altbau' (VLAN 318) has no matching OPNsense VLAN. Still used by: "
                      "Wi-Fi Alt (turned off), Kantine; 2 clients last seen on it or set to it (Waage, tor); "
                      "1 UniFi device (Mast); 2 static routes. Left as is.", out)
        self.assertIn("Altbau", self.left())
        self.assertNotIn("safe", out)

    def test_unused_one_is_deleted_only_when_asked(self):
        out = self.go("--apply")
        self.assertIn("UniFi shows no Wi-Fi name, device, client or port profile on it, but a switch port can still carry it. "
                      "Left as is; delete it in UniFi if it is stale.", out)
        self.assertIn("Altbau", self.left())
        self.assertIn("delete network 'Altbau' (VLAN 318)", self.go(vlans=self.on))
        self.assertIn("Altbau", self.left())                                   # a dry run
        self.go("--apply", vlans=self.on)
        self.assertEqual(self.left(), ["Standard", "Werkstatt"])

    def test_references_alone_are_not_enough(self):
        # As a trunk port's VLAN: UniFi says nothing uses it, but a client was last seen there.
        for more in ({"last_connection_network_id": uuid_for("alt")}, {"network_id": uuid_for("alt official")},
                     {"virtual_network_override_enabled": True, "virtual_network_override_id": uuid_for("alt")},
                     {"last_connection_network_name": "altbau"}):
            with self.subTest(more=more):
                FakeUniFi.state["users"] = FakeUniFi.state["users"][:1]
                self.client("c2", "02:00:00:00:01:02", **more)
                self.assertIn("Still used by: 1 client last seen", self.go("--apply", vlans=self.on))
                self.assertIn("Altbau", self.left())

    def test_a_connected_client_counts_where_it_is_now(self):
        # Stored on another network; the live row says only the id, or only the name.
        self.client("c2", "02:00:00:00:01:02", last_connection_network_id=uuid_for("w"),
                    last_connection_network_name="Werkstatt")
        old = {"last_connection_network_id": uuid_for("w"), "last_connection_network_name": "Werkstatt"}
        for more in ({"network_id": uuid_for("alt")}, {"network_id": uuid_for("alt"), **old}, {"network": "Altbau", "network_id": None, **old}):
            with self.subTest(more=more):
                FakeUniFi.state["connected"] = [unifi_connected("c2", "02:00:00:00:01:02", **more)]
                self.assertIn("Still used by: 1 client last seen", self.go("--apply", vlans=self.on))
                self.assertIn("Altbau", self.left())

    def test_an_old_id_with_the_networks_name_counts(self):
        # Deleted and made again in UniFi: the record has the first one's id. Connected (the live row gives only
        # the name) or not.
        self.client("c2", "02:00:00:00:01:02", last_connection_network_id=uuid_for("gone"),
                    last_connection_network_name="Altbau")
        for connected in ([], [unifi_connected("c2", "02:00:00:00:01:02", network="Altbau", network_id=None)]):
            with self.subTest(len(connected)):
                FakeUniFi.state["connected"] = connected
                self.assertIn("Still used by: 1 client last seen", self.go("--apply", vlans=self.on))
                self.assertIn("Altbau", self.left())

    def test_what_one_list_alone_tells_keeps_it(self):
        self.wifi("Hof", "w")
        [hof], alt = FakeUniFi.state["wifi"], uuid_for("alt official")
        for name, more, said in (
                ("not on the classic list", {"nets": FakeUniFi.state["nets"][:2]}, "Not known: clients."),
                ("clients only counted", {"references": {alt: [{"resourceType": "CLIENT", "referenceCount": 3}]}},
                 "Still used by: 3 clients."),
                ("a Wi-Fi name's network not told", {"wifi": [{**hof, "network": {"type": "OTHER"}}]},
                 "Not known: the network of Wi-Fi Hof."),
                ("a Wi-Fi name only counted", {"references": {alt: [{"resourceType": "WIFI", "referenceCount": 1}]}},
                 "Still used by: 1 Wi-Fi name."),
                ("a Wi-Fi name by the reference's id", {"references": {alt: [
                    {"resourceType": "WIFI", "referenceCount": 1, "references": [{"referenceId": hof["id"]}]}]}},
                 "Still used by: Wi-Fi Hof.")):
            with self.subTest(name), mock.patch.dict(FakeUniFi.state, more, onets=list(FakeUniFi.state["onets"])):
                self.assertIn(said, self.go("--apply", vlans=self.on))
                self.assertIn("Altbau", self.left())

    def test_a_network_that_only_a_wifi_password_leads_to(self):
        self.wifi("Kantine", "w", by_password=["w", "alt"])
        out = self.go("--apply", vlans=self.on)
        self.assertIn("Still used by: Wi-Fi Kantine. Left as is", out)
        [kantine] = FakeUniFi.state["wifi"]
        del kantine["network"]                                   # then the passwords' networks are all it tells
        self.assertIn("Still used by: Wi-Fi Kantine. Left as is", self.go("--apply", vlans=self.on))
        self.assertIn("Altbau", self.left())
        keys = kantine["securityConfiguration"]["presharedKeyNetworkIds"]
        keys[1] = {"type": "OTHER"}
        self.assertIn("Not known: the network of Wi-Fi Kantine. Left as is", self.go("--apply", vlans=self.on))
        del keys[1]
        self.assertIn("delete network 'Altbau'", self.go(vlans=self.on))
        kantine.update(network={"type": "NATIVE"}, securityConfiguration={"presharedKeyNetworkIds": "alt"})
        self.assertIn("Not known: the network of Wi-Fi Kantine. Left as is", self.go("--apply", vlans=self.on))
        kantine["securityConfiguration"] = {"presharedKeyNetworkIds": keys}
        kantine["network"] = {"type": "OTHER"}                   # told, but not one this script knows
        self.assertIn("Not known: the network of Wi-Fi Kantine. Left as is", self.go("--apply", vlans=self.on))

    def test_a_network_that_only_a_wifis_own_record_tells(self):
        self.wifi("Kantine", by_password=["w", "alt"], listed=False)
        self.assertIn("Still used by: Wi-Fi Kantine. Left as is", self.go("--apply", vlans=self.on))
        [kantine] = FakeUniFi.state["wifi"]
        keys = kantine["securityConfiguration"]["presharedKeys"]
        for strange in ({"network": {"type": "OTHER"}}, {}, "nicht-zeigen", None):
            with self.subTest(strange=strange):
                keys[1] = strange
                self.assertIn("Not known: the network of Wi-Fi Kantine. Left as is", self.go("--apply", vlans=self.on))
        for strange in ("nicht-zeigen", None):
            with self.subTest(strange=strange):
                kantine["securityConfiguration"]["presharedKeys"] = strange
                self.assertIn("Not known: the network of Wi-Fi Kantine. Left as is", self.go("--apply", vlans=self.on))
        self.assertIn("Altbau", self.left())
        kantine["securityConfiguration"]["presharedKeys"] = keys[:1]                    # none leads there: no use
        self.go("--apply", vlans=self.on)
        self.assertNotIn("Altbau", self.left())

    def test_a_wifis_own_record_that_cannot_be_read_keeps_it(self):
        self.wifi("Kantine", by_password=["w"], listed=False)
        self.wifi("Hof", by_password=["w"], listed=False)
        call = s.UniFiOfficial._call
        for err, said, asked in ((s.ApiError("HTTP 404: weg", 404), r"the network of Wi-Fi Hof, Kantine", 2),
                                 (s.ApiError("HTTP 500: nicht-zeigen", 500), r"Wi-Fi names \(UniFi .*/broadcasts/\S+: HTTP 500\)", 1),
                                 (s.Unreachable("no answer"), r"Wi-Fi names \(no answer\)", 1)):
            records: list[str] = []

            def refuse(api, method, path, body=None, err=err, records=records):
                if "/broadcasts/" in path:
                    records.append(path)
                    raise err
                return call(api, method, path, body)
            with self.subTest(said), mock.patch.object(s.UniFiOfficial, "_call", refuse):
                self.assertRegex(self.go("--apply", vlans=self.on), rf"Not known: {said}\. Left as is")
                self.assertIn("Altbau", self.left())
                self.assertEqual(len(records), asked)

    def test_a_port_profiles_network_is_kept(self):
        # UniFi's references leave it out; deleted, the profile's ports would be on the default network.
        self.port_profile("Tor", "alt")
        self.port_profile("Telefon", voice="alt")
        self.port_profile("Rest", excluded_networkconf_ids=[uuid_for("alt")])           # not a use
        self.assertIn("Still used by: port profile Telefon, Tor. Left as is", self.go("--apply", vlans=self.on))
        self.assertIn("Altbau", self.left())
        FakeUniFi.state["nets"][-1]["legacy_id"] = uuid_for("alt legacy")
        FakeUniFi.state["ports"] = []
        self.port_profile("Tor", "alt legacy")
        self.assertIn("Still used by: port profile Tor. Left as is", self.go("--apply", vlans=self.on))
        self.assertIn("Altbau", self.left())
        FakeUniFi.state["ports"] = []
        self.port_profile("Rest", excluded_networkconf_ids=[uuid_for("alt")])
        FakeUniFi.state["ports"].append({"_id": uuid_for("ohne"), "name": "Ohne", "forward": "disabled"})
        self.go("--apply", vlans=self.on)
        self.assertNotIn("Altbau", self.left())

    def test_no_answer_about_port_profiles_is_an_error_when_it_should_delete(self):
        with mock.patch.object(s.UniFiClassic, "port_profiles", side_effect=s.Unreachable("no answer")):
            self.assertIn("error: no answer", self.go("--apply", rc=1, vlans=self.on))
            self.assertIn("Not known: port profiles (no answer).", self.go("--apply"))
        self.assertIn("Altbau", self.left())

    def test_a_vlan_over_unifis_limit_is_not_deleted(self):
        self.vlan(4050, "Halde")
        self.net("h", "Halde", 4050)
        self.assertIn("VLAN 4050: UniFi takes VLAN 2-", self.go("--apply", vlans=self.on))
        self.assertEqual(self.left(), ["Standard", "Werkstatt", "Halde"])

    def test_a_reference_count_of_none_is_no_use(self):
        FakeUniFi.state["references"] = {uuid_for("alt official"): [{"resourceType": "DEVICE", "referenceCount": 0},
                                                                    {"resourceType": "CLIENT", "referenceCount": 0}]}
        self.assertIn("delete network 'Altbau' (VLAN 318)", self.go(vlans=self.on))

    def test_anything_unreadable_keeps_it(self):
        for deny, classic, said in ((("references",), (), "what UniFi says uses it"), (("broadcasts",), (), "Wi-Fi names"),
                                    ((), ("rest/user",), "clients"), ((), ("stat/sta",), "clients"),
                                    ((), ("rest/networkconf",), "clients"), ((), ("rest/portconf",), "port profiles")):
            with self.subTest(deny=deny or classic):
                FakeUniFi.official_deny = set(deny)
                FakeUniFi.classic_deny = {"/api/s/default/" + p for p in classic}
                out = self.go("--apply", vlans=self.on)
                self.assertRegex(out, rf"Not known: {said}.*HTTP 403")
                self.assertIn("Altbau", self.left())
        FakeUniFi.official_deny, FakeUniFi.classic_deny, FakeUniFi.state["users"] = set(), set(), []
        self.assertIn("Not known: clients.", self.go("--apply", vlans=self.on))         # no client at all
        self.assertIn("Altbau", self.left())

    def test_a_sign_in_refused_is_an_error_when_it_should_delete(self):
        FakeUniFi.key_on_classic = False
        unifi = {"url": self.u_url, "api_key": "key", "username": "u", "password": "wrong"}
        self.assertIn("error: UniFi login failed", self.go("--apply", rc=1, unifi=unifi, vlans=self.on))
        self.assertIn("Not known: clients (UniFi login failed", self.go("--apply", unifi=unifi))
        self.assertIn("Altbau", self.left())
        # A rename needs it too, also in a run without one to make.
        FakeUniFi.state["onets"][0]["name"] = FakeUniFi.state["nets"][0]["name"] = "Halle"
        for mode, rc in (("rename", 1), ("warn", 0)):
            with self.subTest(mode):
                self.go("--apply", rc=rc, unifi=unifi, vlans={"parents": ["ix0"], "default_name": mode})

    def test_a_connected_client_whose_network_is_not_told_keeps_it(self):
        # It has just connected: maybe there. Its last network, stored or in its own row, doesn't tell.
        mac = "02:00:00:00:01:02"
        last = {"last_connection_network_id": uuid_for("w"), "last_connection_network_name": "Werkstatt"}
        FakeUniFi.state["devices"] = [{"mac": "02:00:00:00:02:01", "name": "Mast"}]
        for stored, live in (({}, {}), (last, {}), (last, last), (None, last)):
            with self.subTest(stored=stored, live=live):
                FakeUniFi.state["users"] = FakeUniFi.state["users"][:1]
                if stored is not None:
                    self.client("c2", mac, **stored)
                FakeUniFi.state["connected"] = [unifi_connected("c2", mac, **live)]
                self.assertIn("Not known: the network of 1 connected client. Left as is", self.go("--apply", vlans=self.on))
                self.assertIn("Altbau", self.left())
        FakeUniFi.state["connected"] = [unifi_connected("m", "02:00:00:00:02:01")]            # UniFi's own device
        self.go("--apply", vlans=self.on)
        self.assertNotIn("Altbau", self.left())

    def test_a_connected_client_counts_by_its_vlan(self):
        # UniFi can name another network for hours, or none; the VLAN beside it is right.
        mac = "02:00:00:00:01:02"
        self.client("c2", mac, on="d")
        for vlan, on in ((318, "Standard"), ("318", "Standard"), (318, "")):
            with self.subTest(vlan=vlan, on=on):
                FakeUniFi.state["connected"] = [unifi_connected("c2", mac, network=on, vlan=vlan)]
                self.assertIn("Still used by: 1 client last seen", self.go("--apply", vlans=self.on))
                self.assertIn("Altbau", self.left())
        for vlan in (0, 1, 4095, True, None, "", "x", "\u00b2", [205]):          # untagged, or no VLAN at all
            with self.subTest(vlan=vlan):
                FakeUniFi.state["connected"] = [unifi_connected("c2", mac, vlan=vlan)]
                self.assertIn("Not known: the network of 1 connected client. Left as is", self.go("--apply", vlans=self.on))
        FakeUniFi.state["connected"] = [unifi_connected("c2", mac, vlan=205)]      # on another one, by its VLAN alone
        self.go("--apply", vlans=self.on)
        self.assertNotIn("Altbau", self.left())

    def test_a_client_with_the_networks_id_from_before_a_move_counts(self):
        FakeUniFi.state["nets"][-1]["legacy_id"] = uuid_for("alt legacy")
        self.client("c2", "02:00:00:00:01:02", network_id=uuid_for("alt legacy"))
        self.assertIn("Still used by: 1 client last seen", self.go("--apply", vlans=self.on))
        self.assertIn("Altbau", self.left())

    def test_no_answer_to_what_uses_it_is_not_waited_for_again(self):
        self.net("alt2", "Altbau 2", 319)
        with mock.patch.object(s.UniFiOfficial, "references", side_effect=s.Unreachable("no answer")) as asked:
            out = self.go("--apply", vlans=self.on)
        self.assertEqual((asked.call_count, out.count("what UniFi says uses it (no answer)")), (1, 2))
        self.assertIn("Altbau 2", self.left())

    def test_one_that_joins_leaves_out_stays(self):
        # Without it no message about new devices would be sent any more; also when only the vlans job runs.
        joins = {"enabled": True, "exclude_networks": ["altbau"]}
        for args in ((), ("--only", "vlans")):
            with self.subTest(args):
                self.assertIn("Not deleted: joins.exclude_networks names it.", self.go("--apply", *args, vlans=self.on, joins=joins))
                self.assertIn("Altbau", self.left())
        self.go("--apply", vlans=self.on, joins=dict(joins, enabled=False))
        self.assertNotIn("Altbau", self.left())

    def test_one_that_alone_stands_for_a_left_out_name_stays(self):
        # As plan_vlans calls it while another network has the name.
        for api in ("nets", "onets"):
            FakeUniFi.state[api][2]["name"] = "Altbau (VLAN 318)"
        joins = {"enabled": True, "exclude_networks": ["Altbau"]}
        self.assertIn("Not deleted: joins.exclude_networks names it.", self.go("--apply", vlans=self.on, joins=joins))
        self.assertIn("Altbau (VLAN 318)", self.left())
        # Not beside the network with the name: another OPNsense's (exclude_tags), or one this run makes.
        before = {api: list(FakeUniFi.state[api]) for api in ("nets", "onets")}
        self.net("neu", "Altbau", 319)
        self.assertIn("delete network 'Altbau (VLAN 318)'", self.go(vlans=dict(self.on, exclude_tags=[319]), joins=joins))
        FakeUniFi.state.update(before)
        self.vlan(319, "Altbau")
        self.assertIn("delete network 'Altbau (VLAN 318)'", self.go(vlans=self.on, joins=joins))
        self.net("neu", "Altbau", 319)
        self.go("--apply", vlans=self.on, joins=joins)
        self.assertEqual(self.left(), ["Standard", "Werkstatt", "Altbau"])

    def test_one_whose_origin_unifi_does_not_tell_is_deleted(self):
        before = {api: list(FakeUniFi.state[api]) for api in ("nets", "onets")}
        del before["onets"][2]["metadata"]
        for more in {}, {"metadata": "x"}:
            with self.subTest(more):
                FakeUniFi.state.update(nets=list(before["nets"]), onets=[*before["onets"][:2], before["onets"][2] | more])
                self.go("--apply", vlans=self.on)
                self.assertNotIn("Altbau", self.left())

    def test_ones_never_deleted(self):
        cases = {
            "excluded": (dict(self.on, exclude_tags=[318]), {}, "(VLAN 318): left out by vlans.exclude_tags"),
            "gateway": (self.on, {"management": "GATEWAY"}, "Everything is in sync"),
            "default": (self.on, {"default": True}, "Everything is in sync"),
            "VLAN 1": (self.on, {"vlanId": 1}, "Everything is in sync"),
            "made by UniFi": (self.on, {"metadata": {"origin": "SYSTEM_DEFINED"}}, "Not deleted: UniFi made it itself"),
            "Fabric's": (self.on, {"metadata": {"origin": "ORCHESTRATED"}}, "Not deleted: it is managed elsewhere (UniFi Fabric)"),
        }
        kept = dict(FakeUniFi.state["onets"][2])
        for name, (cfg, more, said) in cases.items():
            with self.subTest(name):
                FakeUniFi.state["onets"][2] = {**kept, **more}
                self.assertIn(said, self.go("--apply", vlans=cfg))
                self.assertIn("Altbau", self.left())
        self.assertIn("Left as is; delete it in UniFi Fabric if it is stale.", self.go())
        FakeUniFi.state["onets"][2] = kept
        self.vlan(318, "Altbau", card="ix1")
        self.assertIn("left out by vlans.parents", self.go("--apply", vlans=self.on))
        self.assertIn("Altbau", self.left())

    def test_nothing_deleted_without_vlans(self):
        for vlans in ([], [opn_vlan("x", "ix1", "44", "Hof")]):           # none at all, or none on the card
            with self.subTest(len(vlans)):
                FakeOPNsense.state["vlans"] = vlans
                self.go("--apply", vlans=self.on)
                self.assertEqual(self.left(), ["Standard", "Werkstatt", "Altbau"])

    def test_with_a_rename_of_the_default_network(self):
        cfg = dict(self.on, default_name="rename")
        self.go("--apply", vlans=cfg)
        self.assertEqual((self.left(), self.names()[0]), (["Halle", "Werkstatt"], "Halle"))

    def test_deletions_count(self):
        self.net("alt2", "Altbau 2", 319)
        self.assertIn("deletes or empties 2 entries (limit 1)", self.go("--apply", rc=2, vlans=self.on, max_deletes=1))
        self.assertIn("Altbau 2", self.left())

    def test_one_unifi_refuses_to_delete_is_a_warning(self):
        FakeUniFi.state["no_delete"] = True
        self.vlan(206, "Presse")
        out = self.go("--apply", vlans=self.on)
        self.assertIn("warning: UniFi didn't delete it; left as is", out)
        self.assertEqual({a.op: a.made for a in self.plan.actions}, {"create": True, "delete": False})
        self.assertIn("Presse", self.left())
        FakeUniFi.state["no_delete"], FakeUniFi.key_writes = False, False
        self.go("--apply", rc=1, vlans=self.on)

    def test_self_hosted_checks_clients_and_deletes_nothing(self):
        self.self_hosted()
        self.client("c2", "02:00:00:00:01:02", on="alt", name="Waage")
        FakeUniFi.state["connected"] = []
        out = self.go("--apply", vlans=self.on)
        self.assertIn("vlans.delete_unused needs the official API", out)
        self.assertIn("Still used by: 1 client last seen on it or set to it (Waage). Not known: Wi-Fi names and devices (they need "
                      "unifi.api_key). Left as is", out)
        self.assertIn("Altbau", self.names())


class WifiCheck(Shapes):
    def setUp(self):
        super().setUp()
        self.vlan(205, "Werkstatt")
        self.net("w", "Werkstatt", 205)
        self.wifi("Büro")
        self.wifi("Maschinen", "w")

    def check_wifi(self, networks, *args, **cfg):
        return self.go(*args, wifi={"enabled": True, "networks": networks}, **cfg)

    def test_as_expected_says_nothing(self):
        out = self.check_wifi({"Büro": "standard", "Maschinen": "Werkstatt"})
        self.assertNotIn("Wi-Fi", out)
        self.assertIn("Everything is in sync", out)

    def test_changes_are_notes_and_nothing_is_sent_or_written(self):
        self.wifi("Aus", "w", enabled=False)
        cfg = {"alerts": {"ntfy_url": self.a_url + "/t"}}
        out = self.check_wifi({"Büro": "Werkstatt", "Weg": "Standard", "Aus": "Werkstatt", "Maschinen": "Werkstatt"},
                              "--apply", **cfg)
        for said in ("Wi-Fi 'Büro': on 'Standard', expected on 'Werkstatt'", "Wi-Fi 'Weg': not in UniFi any more",
                     "Wi-Fi 'Aus': turned off (expected on 'Werkstatt')"):
            self.assertIn(f"note: {said}", out)
        self.assertNotIn("Maschinen", out)
        self.assertEqual(FakeAlerts.got, [])
        self.assertFalse([c for c in FakeUniFi.official_calls if c[0] != "GET"])

    def test_a_network_whose_vlan_got_another_number(self):
        # plan_vlans calls the new one so while the old one, whose VLAN OPNsense no longer has, has the name.
        self.net("n", "Werkstatt (VLAN 207)", 207)
        self.wifi("Lager", "n")
        self.assertIn("Wi-Fi 'Lager': on 'Werkstatt (VLAN 207)', expected on 'Werkstatt'",             # both are there
                      self.check_wifi({"Lager": "Werkstatt"}, vlans={"enabled": False}))
        FakeOPNsense.state["vlans"] = []
        self.vlan(207, "Werkstatt")
        for vlans in ({"enabled": False}, {"parents": ["ix0"]}):
            self.assertNotIn("Wi-Fi 'L", self.check_wifi({"Lager": "Werkstatt"}, vlans=vlans))
        for status, rc in ((403, 0), (404, 1)):                     # a 404 is UniFi's answer only for its own list
            with mock.patch.object(s.OPNsense, "vlans", side_effect=s.ApiError(f"OPNsense: HTTP {status}", status)):
                self.assertIn(f"note: wifi: not checked: OPNsense: HTTP {status}",
                              self.check_wifi({"Lager": "Werkstatt"}, vlans={"enabled": False}, rc=rc))
        both = {"Lager": ["Werkstatt", "Werkstatt (VLAN 207)"]}
        self.assertIn("Wi-Fi 'Lager': not on 'Werkstatt'", self.check_wifi(both, vlans={"enabled": False}))
        FakeUniFi.state["onets"] = [n for n in FakeUniFi.state["onets"] if n["name"] != "Werkstatt"]
        self.assertNotIn("Wi-Fi", self.check_wifi({"Lager": "Werkstatt"}, vlans={"enabled": False}))
        self.assertIn("Wi-Fi 'Lager': not on 'Werkstatt'", self.check_wifi(both, vlans={"enabled": False}))

    def test_a_network_this_run_makes_has_the_name(self):
        # Two OPNsense VLANs with one description, the first one not in UniFi yet.
        self.net("n", "Hofladen (VLAN 207)", 207)
        self.wifi("Lager", "n")
        self.assertNotIn("Wi-Fi", self.check_wifi({"Lager": "Hofladen"}, vlans={"enabled": False}))
        self.vlan(206, "Hofladen")
        self.vlan(207, "Hofladen")
        self.assertIn("Wi-Fi 'Lager': on 'Hofladen (VLAN 207)', expected on 'Hofladen'", self.check_wifi({"Lager": "Hofladen"}))

    def test_one_name_on_two_networks(self):
        self.wifi("Büro", "w")
        both = {"Büro": ["Standard", "Werkstatt"]}
        self.assertNotIn("Wi-Fi", self.check_wifi(both))
        self.assertIn("Wi-Fi 'Büro': on 'Werkstatt', expected on 'Standard'", self.check_wifi({"Büro": "Standard"}))
        FakeUniFi.state["wifi"][2]["enabled"] = False
        self.assertIn("Wi-Fi 'Büro': not on 'Werkstatt' (missing or turned off there)", self.check_wifi(both))

    def test_networks_that_further_passwords_lead_to(self):
        self.net("l", "Lager", 206)
        self.wifi("Hof", "w", by_password=["w", "l", None])
        self.cfg["vlans"] = {"enabled": False}
        for wanted in ("Werkstatt", ["Werkstatt", "Lager"], ["Werkstatt", "Lager", "Standard"]):
            self.assertNotIn("Wi-Fi", self.check_wifi({"Hof": wanted}))
        self.assertIn("Wi-Fi 'Hof': on 'Werkstatt', expected on 'Lager'", self.check_wifi({"Hof": "Lager"}))
        del FakeUniFi.state["wifi"][-1]["network"]
        self.assertNotIn("Wi-Fi", self.check_wifi({"Hof": ["Werkstatt", "Lager", "Standard"]}))
        self.assertIn("Wi-Fi 'Hof': on 'Lager' and 'Standard', expected on 'Werkstatt'", self.check_wifi({"Hof": "Werkstatt"}))

    def test_networks_that_only_the_wifis_own_record_tells(self):
        self.net("l", "Lager", 206)
        self.wifi("Hof", by_password=["w", "l", "l"], listed=False)
        self.cfg["vlans"] = {"enabled": False}
        self.assertNotIn("Wi-Fi", self.check_wifi({"Hof": ["Werkstatt", "Lager"], "Büro": "Standard"}))
        records = [p for _, p in FakeUniFi.official_calls if "/broadcasts/" in p]
        self.assertEqual(len(records), 1)                                 # only of the one the list says nothing of
        self.assertIn("Wi-Fi 'Hof': on 'Lager', expected on 'Werkstatt'", self.check_wifi({"Hof": "Werkstatt"}))
        call = s.UniFiOfficial._call
        for answer, said in ((s.ApiError("HTTP 500: nicht-zeigen", 500), "HTTP 500"),
                             ('{"presharedKeys": [{"passphrase": "nicht-zeigen"', "unexpected answer")):
            def odd(api, method, path, body=None, answer=answer):
                if "/broadcasts/" not in path:
                    return call(api, method, path, body)
                if isinstance(answer, str):
                    return answer
                raise answer
            with self.subTest(said), mock.patch.object(s.UniFiOfficial, "_call", odd):
                self.assertRegex(self.check_wifi({"Hof": "Werkstatt"}, rc=1), rf"error: wifi: not checked: .*/broadcasts/\S+: {said}\n")
                self.assertIn("FAIL  UniFi: can't read Wi-Fi names", self.check_wifi({"Hof": "Werkstatt"}, "--check", rc=1))
        FakeUniFi.state["wifi"][-1]["network"] = {"type": "NATIVE"}                       # the list tells its own again
        self.assertIn("Wi-Fi 'Hof': on 'Standard', expected on 'Werkstatt'", self.check_wifi({"Hof": "Werkstatt"}))

    def test_two_networks_with_the_same_name(self):
        self.net("w2", "Werkstatt", 206)
        FakeUniFi.state["wifi"][1]["network"]["networkId"] = uuid_for("w2 official")
        self.assertNotIn("Wi-Fi 'M", self.check_wifi({"Maschinen": "Werkstatt"}))

    def test_a_name_this_run_gives_the_network(self):
        FakeOPNsense.state["vlans"][0]["descr"] = "Montage"
        for name in ("Werkstatt", "Montage"):
            self.assertNotIn("Wi-Fi", self.check_wifi({"Maschinen": name}))
        self.assertNotIn("Wi-Fi", self.check_wifi({"Büro": "Halle"}, vlans={"parents": ["ix0"], "default_name": "rename"}))

    def test_no_wifi_and_no_list(self):
        FakeUniFi.state["wifi"] = []
        self.assertIn("wifi.networks is empty", self.check_wifi({}))
        self.assertIn("not in UniFi any more", self.check_wifi({"Büro": "Standard"}))

    def test_refused_or_self_hosted_is_one_note(self):
        FakeUniFi.official_deny = {"broadcasts"}
        out = self.check_wifi({"Büro": "Standard"}, "--apply")
        self.assertIn("note: wifi: not checked: UniFi official API GET", out)
        self.self_hosted()
        self.assertIn("note: wifi: the Wi-Fi names check needs the official API", self.check_wifi({"Büro": "Standard"}))

    def test_a_strange_row_is_not_quoted(self):
        FakeUniFi.state["wifi"][0]["name"] = None
        self.assertIn("wifi: not checked", self.check_wifi({"Büro": "Standard"}, rc=1))        # go() looks for the password

    def test_a_failure_is_an_error_after_the_other_jobs(self):
        self.vlan(207, "Presse")
        alerts = {"healthchecks_url": self.a_url + "/hc"}
        for err, args, said in ((s.Unreachable("in trouble"), (), "Dry run."), (s.ApiError("in trouble", 500), (), "Dry run."),
                                (s.Unreachable("in trouble"), ("--apply",), "Changes made."),
                                (s.ApiError("in trouble", 500), ("--apply",), "No changes to make.")):
            with self.subTest(said, err=type(err).__name__), mock.patch.object(s.UniFiOfficial, "broadcasts", side_effect=err):
                FakeAlerts.got = []
                out = self.check_wifi({"Büro": "Standard"}, *args, rc=1, alerts=alerts)
                for text in (said, "note: wifi: not checked: in trouble", "error: wifi: not checked: in trouble"):
                    self.assertIn(text, out)
                self.assertEqual([path for path, _, _ in FakeAlerts.got], ["/hc/fail"])
                self.assertEqual("Presse" in self.left(), bool(args))

    def test_a_unifi_without_the_list_is_a_note(self):
        with mock.patch.object(s.UniFiOfficial, "broadcasts", side_effect=s.ApiError("HTTP 404", 404)):
            self.assertIn("note: wifi: not checked: HTTP 404", self.check_wifi({"Büro": "Standard"}))
            with mock.patch.object(FakeUniFi, "version", "9.5.21"):
                self.assertIn("note: wifi: not checked: UniFi Network 9.5.21: it needs 10.0 or later",
                              self.check_wifi({"Büro": "Standard"}, vlans={"enabled": False}))

    def test_bad_values(self):
        for value in ({"Büro": 5}, {"Büro": []}, {"Büro": [1]}):
            self.assertIn("wifi.networks must be a table of names", self.check_wifi(value, rc=1))


class ClientGroups(Shapes):
    """aliases.groups: UniFi client groups that fill an alias as a #tag does."""
    A, B, C = "02:00:5e:00:53:01", "02:00:5e:00:53:02", "02:00:5e:00:53:03"
    PATH = "/v2/api/site/default/network-members-groups"

    def setUp(self):
        super().setUp()
        self.client("a", self.A, note="#archiv")
        self.client("c", self.C, note="#smart_tvs")
        self.cfg.update(vlans={"enabled": False}, aliases={"enabled": True, "groups": ["Smart TVs"]})
        self.group("Smart TVs", self.A, self.B.upper())

    @staticmethod
    def group(name, *macs, kind="CLIENTS"):
        FakeUniFi.state.setdefault("members_groups", []).append(
            {"id": uuid_for(name + kind), "members": list(macs), "name": name, "type": kind})

    @staticmethod
    def aliases(**content):
        """Sets the script's aliases in OPNsense; without any, returns what each holds."""
        if content:
            FakeOPNsense.state["aliases"] = [{"uuid": uuid_for(name), "name": name, "type": "mac", "enabled": "1",
                                              "content": macs, "description": s.ALIAS_MARK} for name, macs in content.items()]
        return {a["name"]: a["content"].split() for a in FakeOPNsense.state["aliases"] if a["description"] == s.ALIAS_MARK}

    def test_a_groups_members_fill_an_alias_with_the_tag_of_its_name(self):
        self.group(" smart tvs", "02:00:5e:00:53:04")                          # two can share a name
        self.group("Smart TVs", "02:00:5e:00:53:05", kind="USERS")             # people, not devices
        self.group("Lager", "02:00:5e:00:53:06")                               # not in the list
        FakeUniFi.key_on_classic = False                                       # refused at the first call, or none
        for key, note in ("key", "note: UniFi classic API refused the API key (HTTP 401); using the username/password login\n"), (None, ""):
            out = io.StringIO()
            with self.subTest(key=key), redirect_stdout(out):
                classic = s.UniFiClassic(self.u_url, site="default", api_key=key, username="u", password="p")
                self.assertEqual(len(classic.client_groups()), 4)
                self.assertEqual(out.getvalue(), note)
        for sign_in in ("key", "admin, the key refused", "admin", "self-hosted"):
            with self.subTest(sign_in):
                FakeOPNsense.state["aliases"] = []
                FakeUniFi.key_on_classic = sign_in == "key"
                if sign_in.startswith("admin"):
                    self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p",
                                         **({"api_key": "key"} if "key" in sign_in else {})}
                elif sign_in == "self-hosted":
                    self.self_hosted()
                self.go("--apply")
                self.assertEqual(self.aliases(), {"unifi_archiv": [self.A],
                                                  "unifi_smart_tvs": [self.A, self.B, self.C, "02:00:5e:00:53:04"]})
                self.assertIn("Everything is in sync", self.go())

    def test_two_groups_whose_names_give_one_alias(self):
        self.group("Smart-TVs", "02:00:5e:00:53:04")
        aliases = {"enabled": True, "groups": ["Smart TVs ", "Smart-TVs", " smart tvs"]}        # the last is the first again
        its = "client group 'Smart-TVs': alias name unifi_smart_tvs is already used by client group 'Smart TVs '; skipped\n"
        for args, note in ("--check", "note  "), ("--apply", "note: "):
            out = self.go(args, aliases=aliases)
            self.assertIn(note + its, out)
            self.assertEqual(out.count("already used"), 1)
        self.assertEqual(self.aliases()["unifi_smart_tvs"], [self.A, self.B, self.C])
        # The same only once cut to 31 characters: still the setting's order, also when the first is empty.
        names = "Werkstatt und Lager im Arztraum", "Werkstatt und Lager im Archiv"
        for (first, second), has in ((pair, has) for pair in (names, names[::-1]) for has in ([self.A], [])):
            with self.subTest(first=first, has=has):
                FakeOPNsense.state["aliases"], FakeUniFi.state["members_groups"] = [], []
                self.group(first, *has)
                self.group(second, self.B)
                out = self.go("--apply", aliases={"enabled": True, "groups": [first, second]})
                self.assertIn(f"client group '{second}': alias name unifi_werkstatt_und_lager_im_ar is already used by "
                              f"client group '{first}'; skipped\n", out)
                self.assertEqual(self.aliases().get("unifi_werkstatt_und_lager_im_ar", []), has)
        # One of them isn't in UniFi: the alias is still the first's.
        first, second = names
        used = f"client group '{second}': alias name unifi_werkstatt_und_lager_im_ar is already used by client group '{first}'; skipped"
        gone = (f"aliases: UniFi has no client group '{first}' (aliases.groups): alias unifi_werkstatt_und_lager_im_ar is neither made "
                "nor changed")
        for there, content, notes in (first, [self.A], [used]), (second, [], [gone, used]):
            with self.subTest(there=there):
                p = s.plan_aliases([], [], {"groups": [first, second]}, [{"name": there, "members": [self.A]}])
                self.assertEqual(([a.payload["content"] for a in p.actions], p.notes), (content, notes))

    def test_a_group_unifi_does_not_have_leaves_its_alias_as_it_is(self):
        FakeUniFi.state["members_groups"] = []
        self.aliases(unifi_smart_tvs=self.B, unifi_archiv=self.B, unifi_presse=self.B)
        for users in FakeUniFi.state["users"], FakeUniFi.state["users"][:1]:   # with a tag that fills it, and without
            with self.subTest(users=len(users)):
                FakeUniFi.state["users"] = users
                self.assertIn("note: aliases: UniFi has no client group 'Smart TVs' (aliases.groups): "
                              "alias unifi_smart_tvs is neither made nor changed\n", self.go("--apply"))
                self.assertEqual(self.aliases(), {"unifi_smart_tvs": [self.B], "unifi_archiv": [self.A], "unifi_presse": []})
        FakeOPNsense.state["aliases"], FakeUniFi.state["users"] = [], users + [unifi_client("c", self.C, note="#smart_tvs")]
        self.go("--apply")
        self.assertEqual(self.aliases(), {"unifi_archiv": [self.A]})            # nor made, with a tag that fills it

    def test_the_stop_for_tags_that_are_all_gone_beside_a_group(self):
        for groups, group_alias, plan in (([], 1, "every managed alias but those of aliases.groups (2)"),      # stays as it is
                                          ([self.A], 1, "every managed alias but those of aliases.groups (2)"),
                                          (["none"], 1, "every managed alias (3)"), ([self.A], 0, "every managed alias (2)")):
            with self.subTest(groups=groups, group_alias=group_alias):
                FakeUniFi.state["members_groups"] = []
                if groups:
                    self.group("Smart TVs", *(m for m in groups if m != "none"))
                FakeUniFi.state["users"] = [dict(u, note="") for u in FakeUniFi.state["users"]]
                its = {"unifi_smart_tvs": self.B} if group_alias else {}
                self.aliases(unifi_archiv=self.B, unifi_presse=self.B, **its)
                self.assertIn(f"Plan empties {plan}. Re-run with --force if that is intended.\n", self.go("--apply", rc=2))
                self.assertIn(f"warning: --force: plan empties {plan}\n", self.go("--apply", "--force"))
                self.assertEqual([k for k, v in self.aliases().items() if v], [] if groups == ["none"] else ["unifi_smart_tvs"])
        # A group whose name fills no alias takes none out of the count, also not one called as the prefix alone.
        self.aliases(unifi_=self.B, unifi_archiv=self.B, unifi_smart_tvs=self.B)
        self.assertIn("Plan empties every managed alias but those of aliases.groups (2).", self.go(
            "--apply", rc=2, aliases={"enabled": True, "groups": ["Smart TVs", "***"]}))
        self.aliases(unifi_archiv=self.B, unifi_smart_tvs=self.B)                # one alias of tags: as ever
        FakeUniFi.state["members_groups"] = []
        self.go("--apply")
        self.assertEqual(self.aliases(), {"unifi_archiv": [], "unifi_smart_tvs": [self.B]})
        self.cfg["aliases"]["groups"] += ["Presse", "Lager"]                    # groups emptied beside a filled one: no stop
        self.group("Smart TVs", self.B)
        self.group("Presse")
        self.group("Lager")
        for other in "unifi_lager", "unifi_archiv":
            with self.subTest(other=other):
                self.aliases(unifi_smart_tvs=self.B, unifi_presse=self.B, **{other: self.B})
                self.go("--apply")
                self.assertEqual(self.aliases(), {"unifi_smart_tvs": [self.B], "unifi_presse": [], other: []})
        self.aliases(unifi_smart_tvs=self.B, unifi_presse=self.B, unifi_archiv=self.B, unifi_halle=self.B)
        self.assertIn("Plan empties every managed alias but those of aliases.groups (2).", self.go("--apply", rc=2))

    def test_a_unifi_without_client_groups(self):
        with mock.patch.object(s.UniFiClassic, "client_groups", side_effect=s.ApiError(f"UniFi GET {self.PATH[1:]}: HTTP 404", 404)):
            self.assertIn(f"FAIL  UniFi: can't read client groups (aliases.groups): UniFi GET {self.PATH[1:]}: HTTP 404 -> this "
                          "UniFi has no client groups: update UniFi Network, or empty aliases.groups\n", self.go("--check", rc=1))
        FakeUniFi.classic_deny, FakeUniFi.login_status = {self.PATH}, 404       # the key refused, and the 404 is the sign-in's
        self.cfg["unifi"].update(username="u", password="p")
        self.assertRegex(self.go("--check", rc=1), r"can't read client groups \(aliases.groups\): .* -> check unifi.url\n")
        # The lowest status that is an error.
        classic = s.UniFiClassic(self.u_url, api_key="key")
        with mock.patch.object(classic, "_send", return_value=(400, {})), self.assertRaises(s.ApiError) as ctx:
            classic.client_groups()
        self.assertEqual(ctx.exception.status, 400)

    def test_a_group_without_members_empties_its_alias(self):
        FakeUniFi.state["members_groups"] = []
        self.group("Smart TVs")
        FakeUniFi.state["users"].pop()
        self.assertNotIn("smart_tvs", self.go("--apply"))                      # no alias yet: none made
        self.aliases(unifi_smart_tvs=self.B, unifi_archiv=self.A)
        self.assertIn("OPNsense: empty MAC alias unifi_smart_tvs (client group 'Smart TVs' has no members)\n", self.go("--apply"))
        self.assertEqual(self.aliases()["unifi_smart_tvs"], [])
        self.client("c", self.C, note="#smart_tvs")                            # the tag fills it alone
        self.go("--apply")
        self.assertEqual(self.aliases()["unifi_smart_tvs"], [self.C])

    def test_groups_that_cannot_be_read_leave_the_aliases_undone(self):
        self.cfg.update(joins={"enabled": True}, alerts={"ntfy_url": self.a_url + "/t"})
        self.aliases(unifi_smart_tvs=self.B, unifi_archiv=self.B)
        odd = ({"data": []}, ["Smart TVs"], [{"name": "Smart TVs"}], [{"name": "Smart TVs", "members": [1]}], [{"members": []}],
               [{"name": "Smart TVs", "members": [], "type": 5}])
        for answer in (None, *odd):
            with self.subTest(answer=answer):
                FakeUniFi.classic_deny = set() if answer is not None else {self.PATH}
                FakeUniFi.state["members_groups"], FakeAlerts.got = answer, []
                FakeUniFi.state["users"] = [dict(u, note="") for u in FakeUniFi.state["users"]]
                out = self.go("--apply", rc=1)
                self.assertIn("error: aliases: not done: UniFi GET v2/api/site/default/network-members-groups: "
                              + ("unexpected answer" if answer is not None else "HTTP 403"), out)
                self.assertEqual("add a local admin username/password to the config" in out, answer is None)
                self.assertEqual(self.aliases(), {"unifi_smart_tvs": [self.B], "unifi_archiv": [self.B]})
                self.assertIn("2 devices without a Hosts entry", [h["Title"] for _, h, _ in FakeAlerts.got])
        # No sign-in: --check doesn't ask for them.
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "wrong"}
        self.assertIn("username or password refused", self.go("--check", rc=1))
        self.cfg["unifi"] = {"url": self.u_url, "api_key": "key"}
        # No groups in the config, or the job is off: not asked for.
        self.go("--check", aliases={"enabled": False, "groups": ["Smart TVs"]})
        FakeUniFi.classic_calls.clear()
        FakeOPNsense.state["aliases"] = []
        self.go("--apply", aliases={"enabled": True})
        self.assertNotIn(("GET", self.PATH), FakeUniFi.classic_calls)

    def test_a_stopped_run_names_the_job_that_failed_before(self):
        self.cfg.update(joins={"enabled": True}, alerts={"ntfy_url": self.a_url + "/t"})
        FakeUniFi.classic_deny = {self.PATH}
        failed, stopped = "aliases: not done: UniFi GET v2/api/site/default/network-members-groups: ", "stopped by SIGTERM"
        for error, said in ((None, f"error: {stopped} (time limit or stop); {failed}"),
                            (ValueError("mac?"), f"error: unexpected ValueError: mac?; then {stopped} (time limit or stop); {failed}"),
                            (s.ApiError("boom"), f"error: {failed}")):
            def stop(_, error=error):
                if error:
                    self.enterContext(mock.patch.object(s, "sign_out", lambda *_: signal.raise_signal(signal.SIGTERM)))
                    raise error
                signal.raise_signal(signal.SIGTERM)
            with self.subTest(error=error), mock.patch.object(s.UniFiClassic, "connected_clients", stop):
                FakeAlerts.got = []
                code, out, err = self.run_main(self.cfg)
                self.assertEqual(code, 143, out + err)
                self.assertIn(said, err)
                alert, = [text for path, _, text in FakeAlerts.got if path == "/t"]
                self.assertEqual((alert.count(failed), alert.count(stopped)), (1, 1), alert)

    def test_the_names_an_alias_can_have(self):
        for prefix, name, alias, note in (
                ("unifi_", "Müller's  Presse & Co.", "unifi_mullers_presse_co", None),
                ("", "Pass", None, "client group 'Pass': 'pass' is a name OPNsense reserves; skipped"),
                ("", "2 Hallen", None, "client group '2 Hallen': '2_hallen' is not a name OPNsense accepts for an alias; skipped"),
                ("unifi_", "***", None, "client group '***': its name has no usable characters for an alias; skipped")):
            with self.subTest(name):
                p = s.plan_aliases([], [], {"prefix": prefix, "groups": [name]}, [{"name": name, "type": "", "members": [self.A]}])
                self.assertEqual(([a.payload["name"] for a in p.actions], p.notes), ([alias] if alias else [], [note] if note else []))
                p = s.plan_aliases([], [], {"prefix": prefix, "groups": [name]}, [{"name": name, "type": "", "members": []}])
                self.assertEqual((p.actions, p.notes), ([], [note] if note else []))
        # A tag that makes no alias adds no device to its namesake's.
        for ignore, name in ("#dns", "DNS"), ("", "NoDNS"):
            with self.subTest(name):
                p = s.plan_aliases([{"mac": self.B, "note": f"#{name}"}], [], {"ignore_tag": ignore, "groups": [name]},
                                   [{"name": name, "members": [self.A]}])
                self.assertEqual([a.payload["content"] for a in p.actions], [self.A])
        # An alias called as the prefix alone, one the script made under another prefix, isn't theirs.
        old = {"uuid": "x", "name": "unifi_", "type": "mac", "content": self.B, "description": s.ALIAS_MARK}
        p = s.plan_aliases([], [old], {"groups": ["***", "---"]})
        self.assertEqual(p.notes, [f"aliases: UniFi has no client group '{name}' (aliases.groups)" for name in ("***", "---")])
        self.assertEqual([a.payload["content"] for a in p.actions], [""])
        # In the order of their names, tags and groups.
        tagged = [{"mac": self.B, "note": "#tor"}, {"mac": self.C, "note": "#halle"}]
        p = s.plan_aliases(tagged, [], {"groups": ["Presse"]}, [{"name": "Presse", "members": [self.A]}])
        self.assertEqual([a.payload["name"] for a in p.actions], ["unifi_halle", "unifi_presse", "unifi_tor"])
        # An alias of someone else's is left alone, as with a tag.
        other = {"uuid": "x", "name": "unifi_presse", "type": "mac", "content": self.B, "description": "ours"}
        p = s.plan_aliases([], [other], {"groups": ["Presse"]}, [{"name": "Presse", "members": [self.A]}])
        self.assertEqual((p.actions, p.notes), ([], ["Alias unifi_presse exists but was not made by this script; left alone"]))
        # One alias, cut to 31 characters, for a tag and a group: the group's, wherever the tag sorts, also without members
        # or when UniFi doesn't have it. "x" is no MAC address: left out.
        long, alias = "Werkstatt und Lager im Archiv", "unifi_werkstatt_und_lager_im_ar"
        for tag in "#werkstatt_und_lager_im_arbeit", "#werkstatt_und_lager_im_archiv_2", "#werkstatt_und_lager_im_ar":
            for groups, content in ([{"name": long, "members": [self.A, "x"]}], [self.A]), ([{"name": long, "members": []}], []), ([], []):
                with self.subTest(tag, groups=groups):
                    p = s.plan_aliases([{"mac": self.B, "note": tag}], [], {"groups": [long]}, groups)
                    self.assertEqual(([a.payload["content"] for a in p.actions], p.notes[-1]), (
                        content, f"{tag}: alias name {alias} is already used by client group '{long}'; skipped"))

    def test_the_check_reads_them(self):
        self.assertIn("ok    UniFi: client groups (aliases.groups) readable\n", self.go("--check"))
        out = self.go("--check", aliases={"enabled": True, "groups": ["smart tvs ", "Presse", "Presse"]})
        self.assertIn("note  aliases: UniFi has no client group 'Presse' (aliases.groups): alias unifi_presse is neither made nor changed\n", out)
        self.assertEqual(out.count("has no client group"), 1)
        self.assertNotIn("client groups", self.go("--check", aliases={"enabled": True}))
        # What a run says of one that fills no alias; "pass" is one OPNsense has already, #2_hallen a tag too.
        self.client("d", self.B, note="#2_hallen")
        FakeUniFi.state["members_groups"] += [{"name": n, "members": [self.A]} for n in ("***", "Pass", "2 Hallen", "Dorf")]
        FakeOPNsense.state["aliases"] = [{"uuid": uuid_for(n), "name": n, "type": "mac", "enabled": "1", "content": self.A,
                                          "description": d} for n, d in (("pass", s.ALIAS_MARK), ("dorf", "ours"))]
        aliases = {"enabled": True, "prefix": "", "groups": ["***", "Pass", "2 Hallen", "Dorf", "Werkstatt"]}
        checked, ran = ([line.partition(sep)[2] for line in out.splitlines() if line.startswith(sep)] for sep, out in (
            ("note  ", self.go("--check", aliases=aliases)), ("note: ", self.go(aliases=aliases))))
        its = [n for n in ran if "client group" in n or n.startswith("Alias ")]
        self.assertEqual((len(its), [n for n in checked if n in its]), (4, its))
        self.assertNotIn("reserves", "".join(checked))
        for deny, secret in ({"firewall/alias/search_item"}, "s"), (set(), "wrong"):          # OPNsense's list not read
            with self.subTest(secret=secret):
                FakeOPNsense.deny = deny
                self.assertIn("UniFi has no client group 'Presse' (aliases.groups)", self.go(
                    "--check", rc=1, aliases={"enabled": True, "groups": ["Presse"]},
                    opnsense=dict(self.cfg["opnsense"], secret=secret)))
                self.assertNotIn("reserves", self.go("--check", rc=1, aliases=dict(aliases, groups=["Pass"]),     # it may have it
                                                     opnsense=dict(self.cfg["opnsense"], secret=secret)))
        FakeOPNsense.state["aliases"] = []
        self.assertIn("note  client group 'Pass': 'pass' is a name OPNsense reserves; skipped\n",
                      self.go("--check", aliases=dict(aliases, groups=["Pass"])))
        FakeUniFi.classic_deny = {self.PATH}
        self.assertRegex(self.go("--check", rc=1), r"FAIL  UniFi: can't read client groups \(aliases\.groups\): .* -> "
                                                   r"check the rights of the key or admin\n")
        for groups, said in (([1], "aliases.groups must be a list of client group names"), ("Smart TVs", "aliases.groups must be")):
            for args in ((), ("--check",)):
                self.assertIn(said, self.go(*args, rc=1, aliases={"enabled": True, "groups": groups}))


class TwoWayNames(Shapes):
    """names.direction = "both": a device renamed on one side gets that name on the other, and #reserve in a UniFi
    client's note asks for a Hosts entry."""
    A, B, NEW = "02:00:00:00:01:01", "02:00:00:00:01:02", "02:00:00:00:01:09"

    def setUp(self):
        super().setUp()
        self.vlan(205, "Presse")
        self.net("p", "Presse", 205)
        FakeOPNsense.state["hosts"] = [opn_host("a", "kasse", "172.18.5.9", self.A, "am Eingang"),
                                       opn_host("b", "drucker", "172.18.5.10", self.B)]
        self.client("a", self.A, name="kasse")
        self.client("b", self.B, name="drucker")
        self.cfg["names"] = {"direction": "both"}
        self.cfg["vlans"]["enabled"] = False
        self.go("--apply")                              # the first run: each name's code
        self.assertEqual(self.writes(), [])
        FakeOPNsense.calls.clear()

    def entry(self, key="a"):
        return next(h for h in FakeOPNsense.state["hosts"] if h["uuid"] == uuid_for(key))

    def user(self, mac=A):
        return next(u for u in FakeUniFi.state["users"] if u["mac"] == mac)

    def rename(self, name, mac=A):
        self.user(mac)["name"] = name

    def settled(self):
        self.assertIn("Everything is in sync.", self.go("--apply"))

    def writes(self):
        return ["reload" if (op := path.split("/")[2]) == "reconfigure" else op
                for method, path in FakeOPNsense.calls if method == "POST" and re.search("set_host|add_host|del_host|reconf", path)]

    def fields(self, key="a"):
        h = self.entry(key)
        return h["host"], h["aliases"], h["descr"]

    # --- names

    def test_the_first_run_keeps_opnsense_names_and_notes_them(self):
        self.assertEqual(self.user()["note"], s.HOST_MARK + s.name_code("kasse"))
        self.settled()
        self.user().update(name="Theke", note="")       # no code: not known which side changed
        self.assertNotIn("both sides", self.go("--apply"))
        self.assertEqual((self.user()["name"], self.fields()), ("kasse", ("kasse", "", "am Eingang")))

    def test_a_new_name_in_unifi_goes_to_opnsense(self):
        self.rename("theke")
        out = self.go("--apply")
        self.assertIn("OPNsense: name kasse 'theke', as UniFi does (was 'kasse'); DNS name theke, and kasse still works", out)
        self.assertEqual(self.fields(), ("theke", "kasse,kasse.beispiel.test", "am Eingang"))
        self.assertEqual((self.entry()["ip"], self.entry()["hwaddr"]), ("172.18.5.9", self.A))
        self.assertEqual(self.writes(), ["set_host", "reload"])
        self.assertEqual((set(self.plan.actions[0].payload), self.made()), ({"host", "aliases"}, [True, True]))
        self.assertEqual(self.user()["note"], s.HOST_MARK + s.name_code("theke"))
        self.assertNotIn("note:", out)
        self.assertNotIn(("GET", "dnsmasq/leases/search"), FakeOPNsense.calls)
        self.rename(" theke ")
        self.assertNotIn("note:", self.go("--apply"))

    def test_a_name_that_is_no_host_name(self):
        self.rename("Café am Eck")
        self.go("--apply")
        self.assertEqual(self.fields(), ("cafe-am-eck", "kasse,kasse.beispiel.test", "am Eingang #name=Café am Eck"))
        self.assertEqual(self.user()["name"], "Café am Eck")
        self.settled()
        self.rename("kasse")                            # back: its alias goes, the one between stays
        self.assertIn("OPNsense: name cafe-am-eck 'kasse', as UniFi does (was 'Café am Eck')", self.go("--apply"))
        self.assertEqual(self.fields(), ("kasse", "cafe-am-eck,cafe-am-eck.beispiel.test", "am Eingang"))
        self.settled()

    def test_each_old_name_tag_goes(self):
        self.entry()["descr"] = "vorn #name=Alt #name=Älter #tv"
        self.go("--apply")
        self.rename("Neu 1")
        self.go("--apply")
        self.assertEqual(self.fields()[2], "vorn #tv #name=Neu 1")
        self.settled()

    def test_name_from_description(self):
        self.cfg["names"]["name_from"] = "description"
        self.go("--apply")
        self.assertEqual(self.user()["name"], "am Eingang")
        self.rename("Theke 2")
        self.rename("Druck 3", self.B)                  # no description: the host was its name
        self.go("--apply")
        self.assertEqual(self.fields(), ("theke-2", "kasse,kasse.beispiel.test", "Theke 2"))
        self.assertEqual(self.fields("b"), ("druck-3", "drucker,drucker.beispiel.test", "Druck 3"))
        self.settled()
        self.entry()["descr"] = "vorn #name=Theke 2"    # the name in a tag: the text beside it stays
        self.settled()
        self.rename("Theke 4")
        self.go("--apply")
        self.assertEqual(self.fields()[2], "vorn #name=Theke 4")
        self.settled()
        self.rename("Tisch #4", self.B)                 # as the whole description it would read right
        self.assertIn("OPNsense can't have the name UniFi has now", self.go("--apply"))
        self.assertEqual(self.fields("b")[2], "Druck 3")

    def test_a_new_name_in_opnsense_goes_to_unifi(self):
        self.entry()["host"] = "theke"
        self.assertNotIn("both sides", self.go("--apply"))
        self.assertEqual((self.user()["name"], self.writes()), ("theke", []))
        self.assertEqual(self.entry()["aliases"], "")
        self.assertNotIn(("GET", "dnsmasq/settings/get"), FakeOPNsense.calls)
        self.settled()

    def test_both_renamed(self):
        self.entry()["host"] = "theke"
        self.rename("Tresen")
        out = self.go("--apply")
        self.assertIn(f"note: {self.A}: renamed on both sides: OPNsense's 'theke' stays, not UniFi's 'Tresen'", out)
        self.assertEqual((self.user()["name"], self.writes()), ("theke", []))
        self.settled()

    def test_the_same_new_name_on_both(self):
        self.entry()["host"] = "theke"
        self.rename("theke")
        self.assertNotIn("both sides", self.go("--apply"))
        self.assertEqual((self.user()["note"], self.writes()), (s.HOST_MARK + s.name_code("theke"), []))

    def test_a_cleared_name_comes_back(self):
        self.rename("")
        self.assertNotIn("both sides", self.go("--apply"))
        self.assertEqual((self.user()["name"], self.writes()), ("kasse", []))

    def test_a_name_opnsense_cannot_have(self):
        for name in ("Tisch #4", "a\u202eb", "a\ufffe", "\uffffa"):
            self.rename(name)
            for _ in range(2):
                self.assertIn("OPNsense can't have the name UniFi has now", self.go("--apply"))
            self.assertEqual((self.user()["name"], self.fields(), self.writes()), (name, ("kasse", "", "am Eingang"), []))

    def test_the_dns_name_stays(self):
        self.entry("b").update(aliases="medien.beispiel.test,Presse", cnames="web.beispiel.test")
        for name, why in (("Drucker", "'Drucker' is in use"), ("presse", "'presse' is in use"), ("Medien", "'Medien' is in use"),
                          ("web", "'web' is in use"), ("10m", "Dnsmasq takes '10m' for a setting"), ("Ignore", "Dnsmasq takes 'Ignore' for a setting"),
                          ("電視", "the new one has no letters a-z or digits for one")):
            with self.subTest(name=name):
                self.rename(name)
                out = self.go("--apply")
                self.assertIn(f"Hosts entry 'kasse': now '{name}', but its DNS name stays: {why}", out)
                self.assertNotIn("still works", out)
                self.assertNotIn("; DNS name", out)
                self.assertEqual(self.fields(), ("kasse", "", f"am Eingang #name={name}"))
                self.settled()
        self.assertEqual(self.fields("b"), ("drucker", "medien.beispiel.test,Presse", ""))

    def test_the_limits_of_a_host_name(self):
        for name, host in (("_tv", "tv"), ("-pc", "pc"), ("ab-", "ab"), ("my_tv", "my_tv"), ("x" * 64, "x" * 63),
                           ("x_" + "y" * 61, "x_" + "y" * 61)):
            self.rename(name)
            self.go("--apply")
            self.assertEqual((self.entry()["host"], self.entry()["descr"]),
                             (host, "am Eingang" + (f" #name={name}" if name != host else "")))

    def test_its_own_cname_and_names_without_a_mac_are_in_use_too(self):
        self.entry()["cnames"] = "Theke.beispiel.test"
        FakeOPNsense.state["hosts"].append(opn_host("dns", "buero", "172.18.5.77", ""))
        for name in ("theke", "buero"):
            self.rename(name)
            self.assertIn(f"stays: '{name}' is in use", self.go("--apply"))
            self.assertEqual(self.entry()["host"], "kasse")

    def test_a_cname_of_its_other_entry_is_in_use_too(self):
        FakeOPNsense.state["hosts"].append({**opn_host("a2", "kasse-wlan", "172.19.6.9", self.A), "cnames": "Theke.beispiel.test"})
        self.rename("theke")
        self.assertIn("stays: 'theke' is in use", self.go("--apply"))
        self.assertEqual(self.entry()["host"], "kasse")

    def test_a_kept_name_it_has_and_another_device_too(self):
        self.entry("b")["host"] = "wall"
        with mock.patch.object(s, "kept_names", lambda cfg: {"wall.beispiel.test"}):
            self.rename("wall")
            self.assertIn("no device may take 'wall'", self.go("--apply"))
            self.entry().update(aliases="wall.beispiel.test", descr="")
            self.go("--apply")
            self.rename("wall")
            self.assertIn("stays: 'wall' is in use", self.go("--apply"))

    def test_without_an_address_the_dns_name_stays(self):
        for ip in ("", "::9"):
            self.entry()["ip"] = ip
            self.rename("Theke" + ip.strip(":"))
            self.assertIn("without an address in the entry the old one would stop working", self.go("--apply"))
            self.assertEqual(self.fields()[:2], ("kasse", ""))
            self.settled()

    def test_an_entry_without_a_host_name_gets_one_if_free(self):
        self.entry("b")["aliases"] = "lager.beispiel.test"
        for ip in ("172.18.5.9", ""):
            for name, host in (("lager", ""), ("theke", "theke")):
                self.entry().update(host="", aliases="", ip=ip, descr="#name=Alt")
                self.go("--apply")
                self.rename(name)
                out = self.go("--apply")
                self.assertIn(f"OPNsense: name Alt '{name}', as UniFi does (was 'Alt')", out)
                self.assertEqual("Hosts entry 'Alt': now 'lager', but its DNS name stays: 'lager' is in use" in out, not host)
                self.assertEqual((self.fields(), "still works" in out), ((host, "", "" if host else "#name=lager"), False))
                self.settled()

    def test_names_that_no_device_may_take(self):
        self.assertEqual(s.kept_names({"opnsense": {"url": "https://Wall.beispiel.test:8443"}, "unifi": {"url": "https://192.0.2.4"}}),
                         {"localhost", "wpad", "isatap", "unifi", "wall.beispiel.test", "192.0.2.4"})
        self.assertEqual(s.kept_names({"opnsense": {"url": "https://Café.beispiel.test"}, "unifi": {"url": "https://é..test"}}),
                         {"localhost", "wpad", "isatap", "unifi", "café.beispiel.test", "xn--caf-dma.beispiel.test", "é..test"})
        servers = {"opnsense": {"url": "https://wall.beispiel.test./"}, "unifi": {"url": "https://192.0.2.4"}}
        with mock.patch.dict(os.environ, {"KEPT_HC": "http://ping.beispiel.test/x"}):
            for alerts, more in (({"ntfy_url": "http://ntfy.beispiel.test:81/t", "healthchecks_url": "env:KEPT_HC"},
                                  {"ntfy.beispiel.test", "ping.beispiel.test"}),
                                 ({"ntfy_url": "env:KEPT_NONE", "healthchecks_url": "http://[x"}, set()),
                                 ({"ntfy_url": "ntfy/t"}, set()), ({}, set())):
                self.assertEqual(s.kept_names({**servers, "alerts": alerts}),
                                 {"localhost", "wpad", "isatap", "unifi", "wall.beispiel.test", "192.0.2.4"} | more)
        self.rename("WPAD")
        self.assertIn("its DNS name stays: no device may take 'WPAD'", self.go("--apply"))
        self.assertEqual(self.fields(), ("kasse", "", "am Eingang #name=WPAD"))
        with mock.patch.object(s, "kept_names", lambda cfg: {"wall.beispiel.test"}):
            self.rename("wall")
            self.assertIn("no device may take 'wall'", self.go("--apply"))
            self.entry()["aliases"] = "wall.beispiel.test"      # given in OPNsense: it is its own
            self.rename("theke")
            self.go("--apply")
            self.rename("wall")
            self.go("--apply")
        self.assertEqual(self.entry()["host"], "wall")
        self.newcomer(name="wpad")
        self.go("--apply")
        self.assertEqual((self.added()[0]["host"], self.added()[0]["descr"]), ("wpad-0109", "#name=wpad"))

    def test_a_kept_name_in_the_domain_of_its_range(self):
        FakeOPNsense.state["ranges"] = [{"start_addr": "172.18.5.1", "end_addr": "172.18.5.250", "domain": "vlan.test"}]
        self.entry()["domain"] = "eigen.test"
        self.rename("Wall")
        with mock.patch.object(s, "kept_names", lambda cfg: {"wall.vlan.test"}):
            self.assertIn("its DNS name stays: no device may take 'Wall'", self.go("--apply"))
        self.assertEqual(self.entry()["host"], "kasse")

    def test_the_host_for_every_name_stays(self):
        self.entry().update(host="*", descr="#name=Alt")
        self.go("--apply")
        self.rename("theke")
        self.assertIn("its DNS name stays: it stands for every name", self.go("--apply"))
        self.assertEqual(self.fields(), ("*", "", "#name=theke"))

    def test_a_name_two_devices_already_shared(self):
        self.entry("b")["host"] = "KASSE"
        self.go("--apply")
        self.rename("theke")
        self.assertIn("; DNS name theke\n", self.go("--apply"))
        self.assertEqual(self.fields()[:2], ("theke", ""))

    def test_two_devices_swap_names(self):
        self.rename("drucker")
        self.rename("kasse", self.B)
        self.go("--apply")
        self.assertEqual(FakeOPNsense.calls.count(("GET", "dnsmasq/settings/get")), 1)
        self.assertEqual([(self.entry(k)["host"], self.entry(k)["descr"]) for k in "ab"],
                         [("kasse", "am Eingang #name=drucker"), ("drucker", "#name=kasse")])
        self.assertEqual((self.user()["name"], self.user(self.B)["name"]), ("drucker", "kasse"))
        self.settled()

    def test_the_same_new_name_on_two_devices(self):
        self.rename("Lampe")
        self.rename("Lampe", self.B)
        self.go("--apply")
        self.assertEqual([self.entry(k)["host"] for k in "ab"], ["Lampe", "drucker"])
        self.assertEqual((self.user(self.B)["name"], self.entry("b")["descr"]), ("Lampe", "#name=Lampe"))
        self.settled()

    def test_a_new_capital_is_no_new_dns_name(self):
        self.rename("Kasse")
        self.go("--apply")
        self.assertEqual(self.fields(), ("Kasse", "", "am Eingang"))
        self.settled()
        self.rename("kasse")
        self.go("--apply")
        self.assertEqual(self.fields(), ("kasse", "", "am Eingang"))

    def test_the_domain_an_old_name_had(self):
        def range_(start, end, kind, domain):
            return {"start_addr": start, "end_addr": end, "domain": domain, "domain_type": {
                k: {"value": k, "selected": int(k == kind)} for k in ("range", "interface")}}
        for own, ranges, domain in (
                ("", [range_("172.18.5.0", "172.18.5.99", "range", ""), range_("172.18.5.9", "172.18.5.9", "range", "genau.test")],
                 "genau.test"),
                ("eigen.test", [range_("172.18.5.0", "172.18.5.99", "range", "r.test")], "eigen.test"),
                ("", [range_("172.18.5.0", "172.18.5.8", "range", "zu-tief.test")], "beispiel.test"),
                ("", [range_("172.18.5.50", "172.18.5.99", "range", "zu-hoch.test"),
                      range_("172.18.5.0", "172.18.5.20", "range", "r.test")], "r.test"),
                ("", [range_("fd00::1", "fd00::9", "interface", "sechs.test"), range_("172.18.5.50", "172.18.5.99", "interface", "i.test")],
                 "i.test"),
                ("", [range_("172.18.6.0", "172.18.6.99", "interface", "anders.test"), range_("172.18.5.0", "", "range", "offen.test")],
                 "beispiel.test")):
            with self.subTest(domain=domain, ranges=[r["domain"] for r in ranges]):
                FakeOPNsense.state["ranges"] = ranges
                self.entry().update(host="kasse", aliases="", domain=own, descr="")
                self.go("--apply")
                self.rename("theke")
                self.go("--apply")
                self.assertEqual(self.entry()["aliases"], f"kasse,kasse.{domain}")
        FakeOPNsense.state["ranges"] = [range_("172.18.6.100", "172.18.6.199", "interface", "weit.test")]
        for key, networks in ("networks", ["172.18.0.0/16"]), ("new_addresses", {"172.18.0.0/16": "172.18.7.8-172.18.7.9"}):
            with self.subTest(key=key):
                self.entry().update(host="theke", aliases="", descr="")
                self.cfg["names"].update(networks=[], new_addresses={})
                self.cfg["names"][key] = networks
                self.go("--apply")
                self.rename("tresen")
                self.go("--apply")
                self.assertEqual(self.entry()["aliases"], "theke,theke.weit.test")

    def test_the_general_domain_and_bad_answers(self):
        for settings, aliases in (({"dhcp": {"domain": "eigen.test", "%domain": "system.test"}}, "kasse,kasse.eigen.test"),
                                  ({"dhcp": {"domain": "", "%domain": ""}, "dhcp_ranges": {"x": "?"}}, "kasse"), ({"dhcp": {}}, "kasse")):
            FakeOPNsense.state["settings"] = settings
            self.entry().update(host="kasse", aliases="")
            self.go("--apply")
            self.rename("theke")
            self.go("--apply")
            self.assertEqual(self.entry()["aliases"], aliases)
        del FakeOPNsense.state["settings"]
        FakeOPNsense.state["ranges"] = [{"start_addr": "172.18.5.0", "end_addr": "172.18.5.99", "domain": "r.test"}]
        self.entry().update(host="kasse", aliases="", ip="fd00::5")     # no range tells an IPv6 address's
        self.go("--apply")
        self.rename("laden")
        self.go("--apply")
        self.assertEqual(self.entry()["aliases"], "kasse,kasse.beispiel.test")
        self.entry().update(host="kasse", aliases="", ip="fd00::5,172.18.5.9")      # its IPv4 address's does
        self.go("--apply")
        self.rename("pult")
        self.go("--apply")
        self.assertEqual(self.entry()["aliases"], "kasse,kasse.r.test")
        self.entry().update(host="theke", aliases="")
        self.go("--apply")
        self.rename("tresen")
        for settings in ({"dhcp": []}, {"dhcp_ranges": "x"}, {}):
            FakeOPNsense.state["settings"] = settings
            # The answer isn't quoted: it holds all of Dnsmasq's settings.
            self.assertIn("OPNsense GET dnsmasq/settings/get: unexpected answer\n", self.go("--apply", rc=1))
        self.assertEqual(self.entry()["host"], "theke")

    def test_a_typed_alias_stays(self):
        self.entry()["aliases"] = "laden.beispiel.test,Theke"
        self.rename("theke")
        self.go("--apply")
        self.assertEqual(self.entry()["aliases"], "laden.beispiel.test,kasse,kasse.beispiel.test")
        self.entry().update(host="Theke", aliases="THEKE,laden.beispiel.test")
        self.go("--apply")
        self.rename("tresen")
        self.assertIn("and Theke still works", self.go("--apply"))
        self.assertEqual(self.entry()["aliases"], "THEKE,laden.beispiel.test,Theke.beispiel.test")

    def test_skipped_entries(self):
        for descr in ("#NoUniFi", s.HOST_MARK + self.A):
            self.entry()["descr"] = descr
            self.rename("Theke")
            self.go("--apply")
            self.assertEqual((self.user()["name"], self.fields()), ("Theke", ("kasse", "", descr)))

    def test_two_entries_of_one_device(self):
        FakeOPNsense.state["hosts"].append(opn_host("a2", "kasse", "172.19.6.9", self.A))
        self.rename("theke")
        self.go("--apply")
        self.assertEqual([self.entry(k)["host"] for k in ("a", "a2")], ["theke", "theke"])
        self.settled()

    def test_a_device_that_moved_gives_its_name_to_the_entry_it_had(self):
        FakeOPNsense.state["hosts"].append(opn_host("a2", "kasse-wlan", "172.19.6.9", self.A))
        self.user()["last_ip"] = "172.18.5.9"
        self.settled()
        self.user().update(name="theke", last_ip="172.19.6.9")
        self.assertNotIn("both sides", self.go("--apply"))
        self.assertEqual([self.entry(k)["host"] for k in ("a", "a2")], ["theke", "kasse-wlan"])
        self.assertEqual(self.user()["name"], "kasse-wlan")
        self.settled()

    def test_renamed_where_nothing_tells_which_name_is_its(self):
        FakeOPNsense.state["hosts"].append(opn_host("a2", "kasse-wlan", "172.19.6.9", self.A))
        for name in ("theke", "tresen"):
            self.user().update(name=name, last_ip="10.9.9.9")
            self.go("--apply")
            self.assertEqual([self.entry(k)["host"] for k in ("a", "a2")], [name, "kasse-wlan"])
        self.rename(" Laden ")                          # UniFi may keep the spaces
        self.assertIn("and tresen still works", self.go("--apply"))
        self.assertEqual(self.user()["name"], " Laden ")
        self.rename("bar")
        self.assertIn("and Laden still works", self.go("--apply"))
        self.user()["last_ip"] = "172.18.5.9"
        self.settled()

    def test_a_shared_entry_where_nothing_tells_which_name_is_its(self):
        FakeOPNsense.state["hosts"] = [opn_host("a", "kasse", "172.18.5.9", f"{self.A},{self.B}")]
        self.go("--apply")
        FakeOPNsense.state["hosts"].append(opn_host("a2", "kasse-wlan", "172.19.6.9", self.A))
        self.user()["last_ip"] = "10.9.9.9"
        note, before = f"{self.A}: several OPNsense Hosts entries with different names", self.user()["note"]
        self.rename("eins")
        self.rename("zwei", self.B)
        self.assertIn(note, self.go("--apply"))         # two new names: neither is taken
        self.assertEqual(self.user()["note"], before)
        self.rename("kasse")
        self.rename("zwei", self.B)
        self.assertIn(note, self.go("--apply"))         # only the other device was renamed
        self.assertEqual((self.entry()["host"], self.user()["name"], self.user()["note"]), ("zwei", "kasse", before))

    def test_two_records_of_one_device(self):
        self.client("z", self.A, name="alt")
        self.rename("theke")
        self.go("--apply")
        self.assertEqual(self.entry()["host"], "theke")
        self.assertEqual(self.user()["note"], s.HOST_MARK + s.name_code("theke"))
        self.newcomer()
        self.client("y", self.NEW, name="alt", note="#reserve")
        self.go("--apply")
        self.assertEqual(self.added()[0]["host"], "neue-kamera")

    def test_a_note_for_two_entries_once(self):
        FakeOPNsense.state["hosts"].append(opn_host("a2", "kasse", "172.19.6.9", self.A))
        self.rename("10m")
        self.assertEqual(self.go().count("its DNS name stays"), 1)

    def test_an_entry_for_two_devices(self):
        FakeOPNsense.state["hosts"] = [opn_host("a", "kasse", "172.18.5.9", f"{self.A},{self.B}")]
        self.go("--apply")
        self.rename("theke")
        self.assertNotIn("UniFi gets", self.go("--apply"))
        self.assertEqual((self.entry()["host"], self.user(self.B)["name"]), ("theke", "theke"))
        self.settled()
        self.rename("eins")
        self.rename("zwei", self.B)
        out = self.go("--apply")
        self.assertIn("Hosts entry 'theke': its devices have different new names in UniFi (eins, zwei): 'theke' stays", out)
        self.assertNotIn("both sides", out)
        self.assertEqual([self.user(m)["name"] for m in (self.A, self.B)], ["theke", "theke"])

    def test_clear_names(self):
        self.cfg["names"]["clear_names"] = True
        self.rename("theke")
        self.go("--apply")
        FakeOPNsense.state["hosts"].pop(0)
        self.go("--apply")
        self.assertEqual((self.user()["name"], self.user()["note"]), ("", ""))
        FakeOPNsense.state["hosts"].pop(0)
        FakeOPNsense.state["hosts"].append(opn_host("c", "lampe", "172.18.5.11", "02:00:00:00:01:03"))  # an empty Hosts list clears nothing
        self.rename("Neuer", self.B)                    # newer than the one agreed on: it stays
        self.go("--apply")
        self.assertEqual((self.user(self.B)["name"], self.user(self.B)["note"]), ("Neuer", ""))

    def test_the_default_direction_changes_nothing_in_opnsense(self):
        self.cfg["names"] = {}
        self.rename("theke")
        self.assertNotIn("both sides", self.go("--apply"))
        self.assertEqual((self.user()["name"], self.writes()), ("kasse", []))

    # --- what goes wrong between the two servers

    def test_refused_by_opnsense_then_taken(self):
        self.rename("theke")
        self.rename("kopierer", self.B)
        FakeOPNsense.fail_paths = {f"dnsmasq/settings/set_host/{uuid_for('a')}"}
        out = self.go("--apply", rc=1)
        self.assertIn("warning: OPNsense didn't take it", out)
        self.assertIn("not done: OPNsense's part of it wasn't made", out)
        self.assertIn("error: OPNsense refused 1 change: OPNsense: name kasse 'theke'", out)
        self.assertEqual(self.made(), [False, True, False, True])
        self.assertEqual((self.user()["name"], self.user()["note"]), ("theke", s.HOST_MARK + s.name_code("kasse")))
        self.assertEqual((self.entry("b")["host"], self.writes()), ("kopierer", ["set_host", "set_host", "reload"]))
        FakeOPNsense.fail_paths = set()
        self.go("--apply")
        self.assertEqual((self.entry()["host"], self.user()["name"]), ("theke", "theke"))
        self.settled()

    def test_one_of_two_entries_refused(self):
        for refused in ("a", "a2"):
            with self.subTest(refused=refused):
                FakeOPNsense.state["hosts"][:] = [opn_host("a", "kasse", "172.18.5.9", self.A), opn_host("a2", "kasse", "172.19.6.9", self.A)]
                self.user().update(name="theke", note=s.HOST_MARK + s.name_code("kasse"))
                FakeOPNsense.calls.clear()
                FakeOPNsense.fail_paths = {f"dnsmasq/settings/set_host/{uuid_for(refused)}"}
                self.go("--apply", rc=1)
                self.assertEqual(self.writes(), ["set_host", "set_host", "reload"])
                self.assertEqual(self.user()["note"], s.HOST_MARK + s.name_code("kasse"))
                FakeOPNsense.fail_paths = set()
                self.go("--apply")
                self.assertEqual([self.entry(k)["host"] for k in ("a", "a2")], ["theke", "theke"])
                self.settled()

    def test_two_entries_and_a_newer_name_in_unifi(self):
        for by_hand in False, True:                     # the first entry's name: of a run cut short, or given in OPNsense
            with self.subTest(by_hand=by_hand):
                FakeOPNsense.state["hosts"][:] = [opn_host("a", "kasse", "172.18.5.9", self.A), opn_host("a2", "kasse", "172.19.6.9", self.A)]
                self.user().update(name="theke", last_ip="172.18.5.9", note=s.HOST_MARK + s.name_code("kasse"))
                if by_hand:
                    self.entry()["host"] = "theke"
                else:
                    FakeOPNsense.fail_paths = {f"dnsmasq/settings/set_host/{uuid_for('a2')}"}
                    self.go("--apply", rc=1)
                    FakeOPNsense.fail_paths = set()
                self.rename("tresen")
                self.assertIn(f"{self.A}: UniFi gets 'theke', from its Hosts entry for where it is now, not 'tresen'", self.go("--apply"))
                self.assertEqual([self.entry(k)["host"] for k in ("a", "a2")] + [self.user()["name"]], ["theke", "tresen", "theke"])
                self.settled()

    def test_two_new_names_leave_the_other_entry_too(self):
        FakeOPNsense.state["hosts"][:] = [opn_host("a2", "kasse", "172.19.6.9", self.A), opn_host("a", "kasse", "172.18.5.9", f"{self.A},{self.B}")]
        self.go("--apply")
        self.rename("eins")
        self.rename("zwei", self.B)
        out = self.go("--apply")
        self.assertIn("its devices have different new names in UniFi (eins, zwei): 'kasse' stays", out)
        self.assertNotIn("UniFi gets", out)
        self.assertEqual(([self.entry(k)["host"] for k in ("a", "a2")], self.writes()), (["kasse", "kasse"], []))
        self.assertEqual([self.user(m)["name"] for m in (self.A, self.B)], ["kasse", "kasse"])
        self.settled()

    def test_entries_that_share_some_devices(self):
        other = "02:00:00:00:01:07"
        FakeUniFi.state["users"].append({"_id": "u7", "mac": other, "name": "", "note": ""})
        for renamed, hosts in (self.A, ["kasse", "theke"]), (self.B, ["theke", "theke"]):
            with self.subTest(renamed=renamed):
                FakeOPNsense.state["hosts"][:] = [opn_host("a", "kasse", "172.18.5.9", f"{self.A},{self.B}"),
                                                  opn_host("b", "theke" if renamed == self.A else "kasse", "172.18.5.10", f"{self.B},{other}")]
                for mac in self.A, self.B, other:
                    self.user(mac).update(name="kasse", note=s.HOST_MARK + s.name_code("kasse"))
                self.rename("theke", renamed)
                self.assertEqual("its DNS name stays: 'theke' is in use" in self.go("--apply"), renamed == self.A)
                self.assertEqual([self.entry(k)["host"] for k in "ab"], hosts)

    def test_the_old_name_stays_beside_an_entry_of_one_of_the_devices(self):
        FakeOPNsense.state["hosts"][:] = [opn_host("a", "kasse", "172.18.5.9", f"{self.A},{self.B}"), opn_host("b", "kasse", "172.19.6.9", self.B)]
        self.go("--apply")
        self.rename("theke")
        self.go("--apply")
        self.assertEqual([(self.entry(k)["host"], self.entry(k)["aliases"]) for k in "ab"], [("theke", "kasse,kasse.beispiel.test"), ("kasse", "")])

    def test_a_name_stored_twice_in_an_entry(self):
        self.entry()["aliases"] = "a.test,a.test"       # get_host tells it once
        self.rename("theke")
        self.go("--apply")
        self.assertEqual(self.entry()["host"], "theke")

    def test_refused_for_an_entry_with_a_device_unifi_does_not_know(self):
        other = "02:00:00:00:01:07"
        self.entry()["hwaddr"] += "," + other
        self.rename("theke")
        FakeOPNsense.fail_paths = {f"dnsmasq/settings/set_host/{uuid_for('a')}"}
        self.go("--apply", rc=1)
        self.assertNotIn(other, [u["mac"] for u in FakeUniFi.state["users"]])
        FakeOPNsense.fail_paths = set()
        self.go("--apply")
        self.assertEqual((self.user(other)["name"], self.user(other)["note"]), ("theke", s.HOST_MARK + s.name_code("theke")))

    def test_changed_or_gone_since_it_was_read(self):
        real = s.OPNsense.set_host
        for change in ({"aliases": "laden"}, {"descr": "neu"}, {"host": "tresen"}, {"domain": "x.test"}, {"hwaddr": self.B},
                       {"ip": "172.18.5.99"}, {"cnames": "web.test"}, {"client_id": "01:" + self.B}, None):
            with self.subTest(change=change):
                FakeOPNsense.state["hosts"][0] = opn_host("a", "kasse", "172.18.5.9", self.A)
                self.user().update(name="theke", note=s.HOST_MARK + s.name_code("kasse"))

                def meanwhile(opn, *args, change=change):
                    if change is None:
                        FakeOPNsense.state["hosts"].pop(0)
                    else:
                        self.entry().update(change)
                    return real(opn, *args)
                FakeOPNsense.calls.clear()
                with mock.patch.object(s.OPNsense, "set_host", meanwhile):
                    out = self.go("--apply")
                self.assertIn("warning: it was changed in OPNsense meanwhile" if change else "warning: it is gone", out)
                self.assertEqual((self.writes(), self.user()["note"]), ([], s.HOST_MARK + s.name_code("kasse")))
                if change:
                    self.assertEqual(self.entry(), opn_host("a", "kasse", "172.18.5.9", self.A) | change)

    def test_deny_config_write(self):
        self.rename("theke")
        self.entry("b")["host"] = "plotter"
        FakeOPNsense.locked = {f"dnsmasq/settings/set_host/{uuid_for('a')}"}
        out = self.go("--apply", rc=1)
        self.assertIn('the API user has "System: Deny config write", so nothing can be saved: take it off the user or its group', out)
        self.assertEqual((self.writes(), self.user()["note"]), (["set_host"], s.HOST_MARK + s.name_code("kasse")))
        self.assertEqual(self.user(self.B)["name"], "plotter")      # the rest goes on

    def test_unifi_refuses_its_part(self):
        self.rename("theke")
        FakeUniFi.state["locked"] = {uuid_for("a")}
        self.go("--apply", rc=1)
        self.assertEqual((self.entry()["host"], self.user()["note"]), ("theke", s.HOST_MARK + s.name_code("kasse")))
        FakeUniFi.state["locked"] = set()
        self.go("--apply")
        self.assertEqual((self.entry()["aliases"], self.user()["note"]),
                         ("kasse,kasse.beispiel.test", s.HOST_MARK + s.name_code("theke")))
        self.settled()

    def test_the_domain_not_read_changes_nothing(self):
        self.rename("theke")
        FakeOPNsense.deny = {"dnsmasq/settings/get"}
        self.go("--apply", rc=1)
        self.assertEqual((self.fields()[0], self.user()["name"], self.writes()), ("kasse", "theke", []))

    # --- #reserve

    def newcomer(self, note="#reserve", name="Neue Kamera", ip="172.18.5.210", mac=NEW, leased=True, **live):
        self.client("n" + mac, mac, name=name, note=note)
        FakeUniFi.state["connected"].append(unifi_connected("n" + mac, mac, ip, "Presse", **live))
        if leased:
            FakeOPNsense.state["leases"].append(opn_lease(ip or "172.18.5.210", mac, "x", "vlan0205", "Presse", expire=0))
        self.cfg["names"]["new_addresses"] = {"172.18.5.0/24": "172.18.5.8-172.18.5.12"}

    def added(self):
        return [h for h in FakeOPNsense.state["hosts"] if h.get("hwaddr") == self.NEW]

    def waits(self, why):
        out = self.go("--apply")
        self.assertIn(f"#reserve waits: {why}", out)
        self.assertEqual((self.added(), self.writes(), self.user(self.NEW)["note"]), ([], [], "#reserve"))
        return out

    def test_a_tagged_device_gets_an_entry(self):
        self.newcomer(note="#reserve hinten #tv")
        self.cfg["names"]["list_unreserved"] = True
        out = self.go("--apply")
        self.assertNotIn(f"({self.NEW}): no Hosts entry", out)
        self.assertEqual(self.made(), [True, True])
        self.assertIn(f"OPNsense: add a Hosts entry for 'Neue Kamera' ({self.NEW}): 172.18.5.8, DNS name neue-kamera", out)
        self.assertIn(f"UniFi: note the name 'Neue Kamera' of {self.NEW} as the agreed one (a code in its note); take #reserve off its note", out)
        entry, = self.added()
        entry.pop("uuid")
        self.assertEqual(entry, {"host": "neue-kamera", "ip": "172.18.5.8", "hwaddr": self.NEW, "descr": "#name=Neue Kamera"})
        self.assertEqual(self.user(self.NEW)["note"], "hinten #tv " + s.HOST_MARK + s.name_code("Neue Kamera"))
        self.assertEqual(self.writes(), ["add_host", "reload"])
        self.settled()
        FakeOPNsense.state["hosts"].remove(self.added()[0])         # deleted by hand: it stays so
        FakeOPNsense.calls.clear()
        self.go("--apply")
        self.assertEqual((self.added(), self.writes(), self.user(self.NEW)["name"]), ([], [], "Neue Kamera"))

    def test_an_entry_added_by_hand_meanwhile(self):
        real = s.OPNsense.hosts
        for mac, ip, descr in ((self.NEW, "172.18.5.77", ""), ("02:00:00:00:03:01", "172.18.5.8", ""),
                               ("", "172.18.5.77", s.HOST_MARK + self.NEW)):
            with self.subTest(mac=mac, descr=descr):
                self.newcomer()
                FakeOPNsense.calls.clear()

                def hosts(opn, mac=mac, ip=ip, descr=descr):         # right after the run's first look
                    rows = real(opn)
                    if len(FakeOPNsense.state["hosts"]) == 2:
                        FakeOPNsense.state["hosts"].append(opn_host("m", "von-hand", ip, mac, descr))
                    return rows
                with mock.patch.object(s.OPNsense, "hosts", hosts):
                    self.assertIn("warning: the device or its address has a Hosts entry by now; left out, the next run looks again",
                                  self.go("--apply"))
                self.assertEqual((len(FakeOPNsense.state["hosts"]), self.writes(), self.user(self.NEW)["note"]), (3, [], "#reserve"))
                FakeOPNsense.state["hosts"].pop()
                FakeUniFi.state["users"].pop()

    def test_its_dns_name_in_a_range_with_its_own_domain(self):
        FakeOPNsense.state["ranges"] = [{"start_addr": "172.18.5.1", "end_addr": "172.18.5.250", "domain": "vlan.test"}]
        self.entry("b").update(host="", aliases="lampe.vlan.test")
        self.newcomer(name="lampe")
        self.go("--apply")
        self.assertEqual(self.added()[0]["host"], "lampe-0109")

    def test_a_new_entry_with_name_from_description(self):
        self.cfg["names"]["name_from"] = "description"
        self.newcomer()
        self.go("--apply")
        entry, = self.added()
        self.assertEqual((entry["host"], entry["descr"]), ("neue-kamera", "Neue Kamera"))

    def test_the_entries_cannot_be_read_again(self):
        self.newcomer()
        for err in s.ApiError("HTTP 500", 500), s.Unreachable("timed out"):
            with self.subTest(type(err).__name__), mock.patch.object(s.OPNsense, "hosts", side_effect=[FakeOPNsense.state["hosts"], err]):
                self.assertIn(f"error: {err}", self.go("--apply", rc=1))
                self.assertEqual((self.writes(), self.user(self.NEW)["note"]), ([], "#reserve"))    # no reload either

    def test_without_the_tag_a_name_is_a_label(self):
        for note in ("", "#reserved", "x#reserve", "#reserve-me", "x#reserve y"):
            self.newcomer(note=note)
            self.settled()
            FakeUniFi.state["users"].pop()

    def test_the_address(self):
        # .7 to .12: .9 and .10 are Hosts entries'; .12 is only where a device was that isn't there now.
        FakeOPNsense.state["leases"] += [opn_lease("172.18.5.8", "02:00:00:00:02:01", "gast"), opn_lease("?", "02:00:00:00:02:05", "x")]
        FakeUniFi.state["connected"].append(unifi_connected("s", "02:00:00:00:02:02", "172.18.5.11", "Presse"))
        self.client("t", "02:00:00:00:02:03")
        FakeUniFi.state["connected"].append(unifi_connected("t", "02:00:00:00:02:03", "172.18.5.7", "Presse"))
        self.client("v", "02:00:00:00:02:04", last_ip="172.18.5.12")
        self.newcomer(mac="02:00:00:00:01:0a", name="Zweite", ip="172.18.5.211")
        self.newcomer()
        FakeOPNsense.state["hosts"].append(opn_host("y", "irgendwo", "any", ""))
        self.cfg["names"]["new_addresses"] = {"172.18.5.0/24": "172.18.5.7-172.18.5.12"}
        out = self.go("--apply")
        self.assertEqual([h["ip"] for h in self.added()], ["172.18.5.12"])
        self.assertIn("Zweite (02:00:00:00:01:0a): #reserve waits: no address of names.new_addresses is free there", out)

    def test_the_first_entry_of_all(self):
        self.cfg["names"]["clear_names"] = True
        FakeOPNsense.state["hosts"] = []
        self.assertIn("no names to copy", self.go("--apply"))
        self.user()["note"], self.cfg["names"]["direction"] = "#reserve", "opnsense_to_unifi"
        out = self.go("--apply")
        self.assertIn("no names to copy", out)
        self.assertNotIn("#reserve waits", out)
        self.user()["note"], self.cfg["names"]["direction"] = "", "both"
        self.newcomer(leased=False)
        self.assertIn("no names to copy", self.waits("OPNsense has no DHCP lease of 172.18.5.210 for it"))
        self.assertEqual(self.report()["not_done"], ["names"])
        FakeOPNsense.state["leases"].append(opn_lease("172.18.5.210", self.NEW, "x", expire=0))
        self.assertNotIn("no names to copy", self.go("--apply"))
        self.assertEqual((len(self.added()), self.user(self.NEW)["note"]), (1, s.HOST_MARK + s.name_code("Neue Kamera")))
        # B has a code and no entry any more, as all have when OPNsense's answer is wrong: nothing is cleared.
        self.assertEqual((self.user(self.B)["name"], self.user(self.B)["note"]), ("drucker", s.HOST_MARK + s.name_code("drucker")))

    def test_the_lowest_address_of_several_ranges(self):
        for ranges, ip in ((["172.18.5.20-172.18.5.21", "172.18.5.9-172.18.5.10"], "172.18.5.20"),
                           (["172.18.5.20-172.18.5.21", "172.18.5.12-172.18.5.13"], "172.18.5.12")):
            self.newcomer()
            self.cfg["names"]["new_addresses"] = {"172.18.5.0/24": ranges}
            self.go("--apply")
            self.assertEqual(self.added()[0]["ip"], ip)
            FakeOPNsense.state["hosts"].pop()
            FakeUniFi.state["users"].pop()

    def test_its_own_address_if_it_is_free(self):
        self.newcomer(ip="172.18.5.11")
        self.cfg["names"]["new_addresses"] = {"172.18.5.0/24": ["172.18.5.7-172.18.5.8", "172.18.5.11-172.18.5.11"]}
        self.go("--apply")
        self.assertEqual(self.added()[0]["ip"], "172.18.5.11")

    def test_not_its_own_address_if_another_entry_has_it(self):
        self.newcomer(ip="172.18.5.9")                  # the entry's own device hasn't come for it yet
        self.entry("b")["ip"] = "172.18.5.10,172.18.5.8"
        self.go("--apply")
        self.assertEqual(self.added()[0]["ip"], "172.18.5.11")

    def test_never_the_edges_of_a_network(self):
        self.newcomer()
        self.cfg["names"]["new_addresses"] = {"172.18.5.0/24": ["172.18.5.0-172.18.5.1", "172.18.5.254-172.18.5.255"]}
        self.waits("no address of names.new_addresses is free there")

    def test_a_client_without_a_mac_address(self):
        self.client("x", "", name="Ohne", note="#reserve")
        self.assertEqual(self.go("--apply"), "Everything is in sync.\n")

    def test_what_makes_it_wait(self):
        self.newcomer()
        me, live, lease = self.user(self.NEW), FakeUniFi.state["connected"][-1], FakeOPNsense.state["leases"][-1]
        for where, change, why in (
                (me, {"name": ""}, "it has no name in UniFi"), (me, {"name": "a#b"}, "OPNsense can't have a name with a #"),
                (me, {"blocked": True}, "UniFi blocks it"),
                (live, {"ip": "172.18.5.44"}, "OPNsense has no DHCP lease of 172.18.5.44 for it"),
                (lease, {"hwaddr": "02:00:00:00:09:09"}, "OPNsense has no DHCP lease of 172.18.5.210 for it"),
                (lease, {"expire": 1766400000}, "OPNsense has no DHCP lease of 172.18.5.210 for it"),
                (lease, {"expire": ""}, "OPNsense has no DHCP lease of 172.18.5.210 for it"),
                (live, {"mac": "02:00:00:00:09:09"}, "it isn't connected"),
                (FakeUniFi.state, {"devices": [{"mac": self.NEW, "name": "sw"}]}, "it is one of UniFi's own devices"),
                (self.cfg["names"], {"new_addresses": {"172.19.5.0/24": "172.19.5.8-172.19.5.9"}},
                 "names.new_addresses has no addresses for the network of 172.18.5.210"),
                (self.cfg["names"], {"new_addresses": {}}, "names.new_addresses has no addresses for")):
            with self.subTest(why=why):
                before = dict(where)
                where.update(change)
                label = f"{me['name']} ({self.NEW})" if me["name"] else self.NEW
                self.assertIn(f"note: {label}: #reserve waits: {why}", self.waits(why))
                where.clear()
                where.update(before)
        lease["expire"] = 4102444800
        self.go("--apply")
        self.assertEqual(len(self.added()), 1)

    def test_a_wired_device_whose_address_unifi_does_not_know(self):
        self.newcomer(ip="", vlan=205)
        live = FakeUniFi.state["connected"][-1]
        for vlan, device in ((206, "vlan0205"), (None, "vlan0205"), (None, "ix0")):
            live["vlan"], FakeOPNsense.state["leases"][-1]["if"] = vlan, device
            self.waits("UniFi doesn't tell its address")
        live["vlan"], FakeOPNsense.state["leases"][-1]["if"] = 205, "vlan0205"
        FakeOPNsense.deny = {"interfaces/vlan_settings/search_item"}
        self.waits("UniFi doesn't tell its address, and its VLAN can't be checked: OPNsense POST interfaces/vlan_settings/search_item: HTTP 403")
        self.newcomer(mac="02:00:00:00:01:0a", name="Zweite", ip="", vlan=205)      # asked once for both
        FakeOPNsense.calls.clear()
        self.assertEqual(self.go("--apply").count("its VLAN can't be checked"), 2)
        self.assertEqual(FakeOPNsense.calls.count(("POST", "interfaces/vlan_settings/search_item")), 1)
        for rows in (FakeUniFi.state["connected"], FakeUniFi.state["users"], FakeOPNsense.state["leases"]):
            rows.pop()
        FakeOPNsense.deny = set()
        FakeOPNsense.state["leases"].append(opn_lease("172.19.6.4", self.NEW, "x", expire=0))
        self.waits("UniFi doesn't tell its address")    # two leases
        FakeOPNsense.state["leases"].pop()
        FakeOPNsense.state["vlans"][0]["descr"] = "Alt"         # one number on two cards: vlans.parents tells UniFi's
        FakeOPNsense.state["vlans"].append(opn_vlan("fremd", "ix1", "205", "Presse", device="vlan1205"))
        FakeOPNsense.state["leases"][-1]["if"] = "vlan1205"
        self.waits("UniFi doesn't tell its address")
        del self.cfg["vlans"]
        self.go("--apply", "--only", "names")
        self.assertEqual(self.added()[0]["ip"], "172.18.5.8")

    def test_its_dns_name(self):
        long = "x" * 57 + "-" + "y" * 5
        self.entry("b")["host"] = long
        for name, host, descr in (("Kasse", "kasse-0109", "#name=Kasse"), (long, "x" * 57 + "-0109", "#name=" + long), ("10m", "10m-0109", "#name=10m"),
                                  ("Ignore", "ignore-0109", "#name=Ignore"), ("lampe", "lampe", ""),
                                  ("電視", "", "#name=電視")):
            with self.subTest(name=name):
                self.newcomer(name=name)
                self.assertIn(f"172.18.5.8, {'DNS name ' + host if host else 'no DNS name'}\n", self.go("--apply"))
                entry = self.added()[0]
                self.assertEqual((entry["host"], entry["descr"]), (host, descr))
                self.settled()
                FakeOPNsense.state["hosts"].remove(entry)
                FakeUniFi.state["users"].pop()
                FakeUniFi.state["connected"].clear()
                FakeOPNsense.state["leases"].clear()

    def test_a_refused_entry_keeps_the_tag(self):
        self.newcomer()
        for code in "", " " + s.HOST_MARK + s.name_code("Neue Kamera"):         # with it, only the tag is to go
            FakeOPNsense.calls.clear()
            self.user(self.NEW)["note"] = "#reserve" + code
            FakeOPNsense.fail_paths = {"dnsmasq/settings/add_host"}
            self.assertIn("error: OPNsense refused 1 change", self.go("--apply", rc=1))
            self.assertEqual((self.user(self.NEW)["note"], self.writes()), ("#reserve" + code, ["add_host"]))
            FakeOPNsense.fail_paths = set()
            self.go("--apply")
            self.assertEqual((len(self.added()), self.user(self.NEW)["note"]), (1, s.HOST_MARK + s.name_code("Neue Kamera")))
            self.settled()
            FakeOPNsense.state["hosts"].pop()

    def test_its_dns_name_with_a_full_alias_or_the_longer_name_taken(self):
        self.newcomer()
        for name, host, taken in (("lampe", "lampe-0109", {"aliases": "lampe.beispiel.test"}), ("Kasse", "", {"host": "kasse-0109"})):
            with self.subTest(taken=taken):
                self.entry("b").update({"host": "", "aliases": "", **taken})
                self.user(self.NEW).update(name=name, note="#reserve")
                self.go("--apply")
                entry = self.added()[0]
                self.assertEqual((entry["host"], entry["descr"]), (host, "#name=" + name))
                FakeOPNsense.state["hosts"].remove(entry)

    def test_two_new_ones_of_one_name(self):
        self.newcomer(name="lampe")
        self.newcomer(mac="02:00:00:00:01:0a", name="lampe", ip="172.18.5.11")
        self.go("--apply")
        self.assertEqual([h["host"] for h in FakeOPNsense.state["hosts"][-2:]], ["lampe", "lampe-010a"])

    def test_a_self_hosted_unifi(self):
        self.self_hosted()
        self.newcomer()
        FakeUniFi.state["devices"] = [{"mac": self.NEW, "name": "sw", "adopted": False}]
        self.waits("it is one of UniFi's own devices")
        FakeUniFi.state["devices"] = []
        self.go("--apply")
        self.assertEqual(len(self.added()), 1)

    def test_a_read_only_sign_in_makes_no_entry_and_no_rename_in_opnsense(self):
        self.newcomer()
        self.newcomer(mac="02:00:00:00:01:0a", name="Zweite", ip="172.18.5.11")
        FakeUniFi.key_writes = False
        out = self.go("--apply", rc=1)
        self.assertEqual(out.count("warning: names: nothing from UniFi goes to OPNsense: the UniFi sign-in is read-only"), 1)
        self.assertEqual(out.count("  not done: the UniFi sign-in is read-only\n"), 2)
        self.assertEqual((self.added(), self.writes(), self.made()), ([], [], [False] * 4))
        for u in FakeUniFi.state["users"]:
            u["note"] = u["note"].replace("#reserve", "")
        self.rename("theke")                            # its new code can't be written either
        self.assertIn("names: nothing from UniFi goes to OPNsense", self.go("--apply", rc=1))
        self.assertEqual((self.entry()["host"], self.user()["name"], self.writes()), ("kasse", "theke", []))
        FakeUniFi.key_writes = True
        self.go("--apply")
        self.assertEqual(self.entry()["host"], "theke")

    def test_a_read_only_sign_in_still_makes_the_aliases(self):
        self.cfg["aliases"] = {"enabled": True}
        self.user(self.B)["note"] += " #tv"
        self.rename("theke")
        FakeUniFi.key_writes = False
        self.go("--apply", rc=1)
        self.assertEqual((self.entry()["host"], [a["name"] for a in FakeOPNsense.state["aliases"]]), ("kasse", ["unifi_tv"]))

    def test_the_tag_goes_where_there_is_an_entry(self):
        self.user()["note"] += " #Reserve,"
        self.assertNotIn("waits", self.go("--apply"))
        self.assertEqual(self.user()["note"], s.HOST_MARK + s.name_code("kasse"))
        self.entry()["descr"] = "#nounifi"
        self.user()["note"] = "#reserve"
        self.assertIn(f"UniFi: take #reserve off the note of {self.A} (it has a Hosts entry)", self.go("--apply"))
        self.assertEqual((self.user()["note"], self.writes()), ("", []))
        self.entry().update(descr=s.HOST_MARK + self.A, hwaddr="")          # the old direction's, with reserve_ip = false
        self.user()["note"] = "#reserve"
        self.assertNotIn("waits", self.go("--apply"))
        self.assertEqual((self.user()["note"], self.writes()), ("", []))

    def test_taking_the_tag_off_keeps_the_lines(self):
        code = s.HOST_MARK + s.name_code("kasse")
        for note, left in (("Anna\n#reserve Regal", "Anna\nRegal"), ("Anna\r\n#reserve\r\nRegal", "Anna\r\nRegal"),
                           ("Anna #reserve Regal", "Anna Regal"), ("#Reserve; Regal", "Regal"), ("Anna #reserve\nRegal", "Anna\nRegal"),
                           ("Anna\n#reserve \nRegal", "Anna\nRegal"), ("Anna\n#reserve\n\nRegal", "Anna\n\nRegal"),
                           ("Anna\n #reserve\nRegal", "Anna\nRegal"), ("Anna\n\t #reserve \n\nRegal", "Anna\n\nRegal")):
            for before, after in ("", " " + code), (code + "\n", ""):
                with self.subTest(note=note, before=before):
                    self.user()["note"] = before + note + after
                    self.go("--apply")
                    self.assertEqual(self.user()["note"], before + left + after)
        self.user()["note"] = code + "\n#reserve"
        self.go("--apply")
        self.assertEqual(self.user()["note"], code)

    def test_the_code_of_no_name_agrees_with_nothing(self):
        self.entry().update(host="", descr="")
        self.user().update(name="theke", note=s.HOST_MARK + s.name_code(""))
        self.go("--apply")
        self.assertEqual(self.fields(), ("", "", ""))

    def test_unread_lists_make_no_entry(self):
        self.newcomer()
        FakeOPNsense.deny = {"dnsmasq/leases/search"}
        out = self.go("--apply")
        self.assertIn("names: no Hosts entries made for the devices with #reserve: OPNsense GET dnsmasq/leases/search", out)
        self.assertEqual(self.report()["not_done"], ["names"])
        FakeOPNsense.deny, FakeUniFi.official_deny = set(), {"devices"}
        self.assertIn("names: no Hosts entries made for the devices with #reserve:", self.go("--apply"))
        self.assertEqual((self.added(), self.user(self.NEW)["note"]), ([], "#reserve"))

    def test_clear_names_waits_for_the_entry(self):
        self.cfg["names"]["clear_names"] = True
        self.newcomer(note="#reserve " + s.HOST_MARK + s.name_code("Neue Kamera"), leased=False)
        self.go("--apply")
        self.assertEqual((self.user(self.NEW)["name"], self.added()), ("Neue Kamera", []))
        FakeOPNsense.deny = {"dnsmasq/leases/search"}               # not read: it still waits
        self.go("--apply")
        self.assertEqual(self.user(self.NEW)["name"], "Neue Kamera")

    def test_it_fills_no_alias_and_is_still_told_of(self):
        self.newcomer(note="#reserve #tv")
        self.cfg.update(aliases={"enabled": True}, joins={"enabled": True}, alerts={"ntfy_url": self.a_url + "/t"})
        self.go("--apply")
        self.assertEqual([a["name"] for a in FakeOPNsense.state["aliases"]], ["unifi_tv"])
        self.assertEqual(len(FakeAlerts.got), 1)
        self.assertIn(self.NEW, FakeAlerts.got[0][2])
        self.assertEqual(self.user(self.NEW)["note"],
                         f"#tv {s.HOST_MARK}{s.name_code('Neue Kamera')} {s.SEEN_MARK}{s.seen_code(self.NEW)}")
        self.go("--apply")                              # the code of that message goes, as for any device with an entry
        self.assertEqual(len(FakeAlerts.got), 1)
        self.assertEqual(self.user(self.NEW)["note"], "#tv " + s.HOST_MARK + s.name_code("Neue Kamera"))
        self.settled()

    def test_the_tag_is_no_alias_without_the_names_job_either(self):
        self.newcomer(note="#reserve")
        self.cfg["aliases"] = {"enabled": True}
        self.go("--apply", "--only", "aliases")
        self.assertEqual(FakeOPNsense.state["aliases"], [])
        self.cfg["names"] = {}                          # another direction: a tag like any other
        self.go("--apply", "--only", "aliases")
        self.assertEqual([a["name"] for a in FakeOPNsense.state["aliases"]], ["unifi_reserve"])

    def test_new_addresses_checked(self):
        for bad in ({"172.18.5.0": "172.18.5.8-172.18.5.9"}, {"172.18.5.1/24": "172.18.5.8-172.18.5.9"},
                    {"172.18.5.8": "172.18.5.8-172.18.5.8"}, {"172.18.5.0/24": "172.18.5.9-172.18.5.8"}, {"172.18.5.0/24": "172.18.5.8-172.18.6.9"},
                    {"172.18.5.0/24": "172.18.4.9-172.18.5.9"}, {"172.18.5.0/24": 5}, {"172.18.5.0/24": []}, {"fd00::/64": "fd00::1-fd00::2"}, ["x"]):
            with self.subTest(bad=bad), self.assertRaisesRegex(s.ConfigError, "names.new_addresses.*like { .198.51.100.0/24"):
                s.check_config(dict(self.cfg, names={"new_addresses": bad}))
        with self.assertRaisesRegex(s.ConfigError, r"its networks 172\.18\.0\.0/16 and 172\.18\.5\.0/24 overlap$"):
            s.check_config(dict(self.cfg, names={"new_addresses": {
                "172.18.5.0/24": "172.18.5.8-172.18.5.9", "172.19.5.0/24": "172.19.5.8-172.19.5.9", "172.18.0.0/16": "172.18.6.8-172.18.6.9"}}))
        for bad in ("172.18.5.8", "172.18.5.8-172.18.5.9-172.18.5.10", "a-b"):
            with self.assertRaisesRegex(s.ConfigError, rf"\(172\.18\.5\.0/24 = {bad}\)$"):
                s.check_config(dict(self.cfg, names={"new_addresses": {"172.18.5.0/24": bad}}))
        s.check_config(dict(self.cfg, names={"new_addresses": {"172.18.5.0/24": ["172.18.5.8 - 172.18.5.9", "172.18.5.20-172.18.5.20"],
                                                                   "172.19.5.0/24": "172.19.5.8-172.19.5.9"}}))

    def test_check_names_the_right_it_cannot_see(self):
        self.assertIn('the API user must not have "System: Deny config write"', self.check("names")[1])
        self.cfg["joins"] = {"enabled": True}
        self.assertNotIn("Deny config write", self.check("joins")[1])
        self.cfg["names"] = {}
        self.assertNotIn("Deny config write", self.check("names")[1])

    def test_the_old_direction_does_not_read_name_from(self):
        self.cfg["names"] = {"direction": "unifi_to_opnsense", "name_from": "nick"}
        self.go()


class ReservedDevices(Shapes):
    """Names for the devices of the Hosts entries, and the clients added for them."""
    A, B = "02:00:5e:00:53:01", "02:00:5e:00:53:02"

    def setUp(self):
        super().setUp()
        self.client("k", "02:00:00:00:01:01", name="kasse")
        self.cfg.update(vlans={"enabled": False}, names={"enabled": True})

    def host(self, name, mac, **more):
        FakeOPNsense.state["hosts"].append({**opn_host(name, name, "192.0.2.20", mac), **more})

    def user(self, mac):
        return next((u for u in FakeUniFi.state["users"] if s.norm_mac(u["mac"]) == mac), None)

    def test_a_mac_address_without_colons_is_no_reservation(self):
        note = "Hosts entry 'printer': OPNsense makes no reservation of a MAC address without colons: write "
        for hwaddr, client_id, right in (("0200.5e00.5301", "", self.A), ("02-00-5E-00-53-01", "", self.A),
                                         ("0200.5e00.5301,0200.5e00.5302", "", f"{self.A},{self.B}"),
                                         (f"0200.5e00.5302,{self.A}", "", None), (self.A, "", None), ("", "", None),
                                         ("0200.5e00.5301", "*", None)):
            with self.subTest(hwaddr, client_id=client_id):
                p = s.plan_names_to_unifi([{**opn_host("p", "printer", "192.0.2.20", hwaddr), "client_id": client_id}],
                                          [unifi_client("a", self.A)], [], {"create_missing": False})
                self.assertEqual([n for n in p.notes if "colons" in n], [note + right] if right else [])
                self.assertEqual([a.payload for a in p.actions], [{"name": "printer"}] if hwaddr else [])   # named all the same
        nameless = s.plan_names_to_unifi([opn_host("p", "", "192.0.2.20", "0200.5e00.5301", "#nounifi")], [], [], {})
        self.assertIn(note.replace("printer", "-") + self.A, nameless.notes)
        self.host("printer", "0200.5e00.5301")
        self.assertIn(f"note: {note}{self.A}\n", self.go())

    def test_the_mac_address_in_a_client_id_counts(self):
        self.host("printer", "", client_id="01:02:00:5E:00:53:01")
        self.host("tablet", self.B, client_id=f"01:{self.B}")                                     # both: one device
        self.client("a", self.A)
        self.client("b", self.B)
        self.cfg.update(names={"enabled": True, "clear_names": True, "list_unreserved": True}, joins={"enabled": True},
                        alerts={"ntfy_url": self.a_url + "/t"})
        out = self.go("--apply")
        self.assertEqual([self.user(m)["name"] for m in (self.A, self.B)], ["printer", "tablet"])
        self.assertEqual(FakeAlerts.got, [])                                                     # nor told of as new
        self.assertNotIn("no Hosts entry", out)
        self.assertIn("Everything is in sync", self.go("--apply"))                               # its name isn't cleared
        for other in ("*", "ff:02:00:5e:00:53:01", "01:02:00:5e:00:53", "01:02:00:5e:00:53:01:02", "", None):
            with self.subTest(other):
                self.assertEqual(s.reserved_macs([{"client_id": other}]), set())
        self.assertEqual(s.reserved_macs([{"descr": f" {s.HOST_MARK}{self.A}"}, {"descr": "von Hand"}, {}]), {self.A})

    def test_a_client_is_added_without_a_profile_when_the_default_one_is_not_told(self):
        self.assertEqual(s.default_usergroup([{"_id": "g1", "name": "Limited"}, {"_id": "g2", "name": "Default"}]), "g2")
        self.assertEqual(s.default_usergroup([{"_id": "g1", "name": "Default"},
                                              {"_id": "g2", "name": "Standard", "attr_hidden_id": "Default"}]), "g2")
        for groups in [{"_id": "g1", "name": "Limited"}], [{"name": "Default"}], []:
            self.assertIsNone(s.default_usergroup(groups))
        self.host("printer", self.A)
        FakeUniFi.classic_deny = {"/api/s/default/list/usergroup"}
        self.go("--apply")
        self.assertEqual((self.user(self.A)["name"], self.user(self.A)["usergroup_id"]), ("printer", ""))

    def test_a_client_missing_from_the_list_is_named_all_the_same(self):
        FakeUniFi.state["listed"] = list(FakeUniFi.state["users"])
        self.client("a", self.A, name="Drucker", note="#presse unifi-sync:00000000 unifi-seen:11111111")
        self.host("printer", self.A)
        self.host("tablet", self.B)
        self.go("--apply")
        self.assertEqual((self.user(self.A)["name"], self.user(self.A)["note"]),
                         ("printer", "#presse unifi-sync:00000000 unifi-seen:11111111"))
        self.assertEqual(self.user(self.B)["name"], "tablet")
        self.user(self.A)["name"] = "Drucker"
        self.go("--apply", names={"enabled": True, "clear_names": True})
        self.assertEqual((self.user(self.A)["name"], self.user(self.A)["note"]),
                         ("printer", f"#presse unifi-seen:11111111 unifi-sync:{s.name_code('printer')}"))
        # Without a note: the mark alone.
        self.assertEqual(self.user(self.B)["note"], f"unifi-sync:{s.name_code('tablet')}")
        # Not found there either: the refusal is a warning, as any.
        for err in s.ApiError("HTTP 400: api.err.UnknownUser", 400), None:
            with self.subTest(err=err), mock.patch.object(s.UniFiClassic, "client_by_mac", side_effect=err, return_value=None):
                self.assertRegex(self.go("--apply", rc=1), "error: UniFi refused 2 changes, the first: .*api.err.MacUsed")
        with mock.patch.object(s.UniFiClassic, "create_client", side_effect=s.ApiError("HTTP 400: api.err.Invalid", 400)), \
                mock.patch.object(s.UniFiClassic, "client_by_mac") as asked:                   # refused for something else
            self.go("--apply", rc=1)
        self.assertEqual(asked.call_count, 0)

    def test_an_added_client_that_never_connected_is_removed_whole(self):
        # As UniFi stores one it is given by its MAC address alone.
        self.cfg["names"] = {"enabled": True, "clear_names": True}
        self.host("printer", self.A)
        self.go("--apply")
        its = self.user(self.A)
        self.assertEqual([its[k] for k in ("is_wired", "noted", "blocked", "use_fixedip", "oui")], [True, True, False, False, ""])
        FakeOPNsense.state["hosts"].pop()
        self.assertTrue(its["usergroup_id"])
        FakeUniFi.classic_deny = {"/api/s/default/list/usergroup"}               # is that the Default one? A later run tells
        out = self.go("--apply")
        self.assertIn(f"note: {self.A} 'printer': its Hosts entry is gone; not removed, as UniFi's bandwidth profiles can't be read: "
                      "UniFi GET list/usergroup: HTTP 403", out)
        self.assertIn("Everything is in sync", out)
        its["blocked"] = True                                                    # in use: cleared, whatever its profile
        self.assertIn(f"UniFi: clear the name 'printer' of {self.A}", self.go())
        its["blocked"], FakeUniFi.classic_deny = False, set()
        self.assertIn(f"UniFi: remove client {self.A} 'printer' (its Hosts entry is gone, it never connected)", self.go("--apply"))
        self.assertIsNone(self.user(self.A))


class JoinsWired(Shapes):
    """The joins job's lines: a device's maker, and what OPNsense's leases say of one UniFi tells little of."""
    A, B = "00:00:5e:00:53:21", "00:00:5e:00:53:22"

    def setUp(self):
        super().setUp()
        self.net("w", "Werkstatt", 205)
        self.net("p", "Presse", 206)
        self.vlan(205, "Werkstatt")
        FakeOPNsense.state["vlans"].append(opn_vlan("o206", "ix0", "206", "Presse", label="Druckerei"))
        self.client("k", "02:00:00:00:01:01", on="w", name="Kasse")
        self.cfg.update(vlans={"enabled": False}, joins={"enabled": True}, alerts={"ntfy_url": self.a_url + "/t"})

    def told(self, **cfg):
        """The message's lines, and the run's output. Nothing is marked, so each run tells anew."""
        FakeAlerts.got, FakeOPNsense.calls = [], []
        with mock.patch.object(s.UniFiClassic, "update_client"), mock.patch.object(s.UniFiClassic, "create_client"):
            out = self.go("--apply", **cfg)
        return [line for *_, text in FakeAlerts.got for line in text.splitlines()], out

    def lease(self, ip, mac, vlan=205, label="", device=None):
        FakeOPNsense.state["leases"].append(opn_lease(ip, mac, "", device or f"vlan0{vlan}", label))

    def read(self, *paths):
        return [p for p in paths if any(p in str(c) for c in FakeOPNsense.calls)]

    def test_the_maker_or_a_private_address_ends_the_line(self):
        self.client("a", self.A, on="w", last_ip="198.51.100.21")
        a = FakeUniFi.state["users"][-1]
        line = f"{self.A}, 198.51.100.21, Werkstatt"
        for oui, end in (("Lagertechnik GmbH", ", Lagertechnik GmbH"), (" ", ""), ("", ""), (None, ""), (7, ""), (["x"], ""),
                         ("x" * 40, ", " + "x" * 40), ("x" * 41, ", " + "x" * 39 + "…"),
                         ("Archiv\nPresse", ", Archiv?Presse")):                              # one line stays one
            with self.subTest(oui=oui):
                a["oui"] = oui
                lines, out = self.told()
                self.assertEqual(lines, [line + end])
                self.assertIn(f"      {line}{end}\n", out)
        # The connected row's, when the record has none; the record's first.
        for oui, end in (("", ", Hallenbau AG"), (7, ", Hallenbau AG"), ("Lagertechnik GmbH", ", Lagertechnik GmbH")):
            with self.subTest(stored=oui):
                a["oui"] = oui
                FakeUniFi.state["connected"] = [unifi_connected("a", self.A, "198.51.100.21", vlan=205, oui="Hallenbau AG")]
                self.assertEqual(self.told()[0], [line + end])
        # Made up by the device, whatever UniFi says of it.
        FakeUniFi.state.update(connected=[], users=FakeUniFi.state["users"][:1])
        self.client("t", "da:00:5e:00:53:21", on="w", name="Tablet", last_ip="198.51.100.22", oui="Hallenbau AG")
        self.assertEqual(self.told()[0], ["Tablet (da:00:5e:00:53:21), 198.51.100.22, Werkstatt, private address"])
        self.assertEqual(s.maker({"mac": "a2:00:5e:00:53:21"}), ", private address")
        self.assertEqual(s.maker({"mac": "fd:00:5e:00:53:21", "oui": "Hallenbau AG"}), ", Hallenbau AG")    # every bit but that one

    def test_blanks_around_names(self):
        for state in FakeUniFi.state["nets"], FakeUniFi.state["onets"]:
            state[1]["name"] = " Werkstatt "
        self.client("a", self.A, name=" Waage ", last_ip="198.51.100.21", last_connection_network_name=" werkstatt ")
        self.client("b", self.B, hostname=" Tor ", last_connection_network_name=" Archiv ")
        self.assertEqual(self.told()[0], [f"Waage ({self.A}), 198.51.100.21,  Werkstatt ", f"Tor ({self.B}), no address known, Archiv"])
        FakeUniFi.state["users"][-2:] = [unifi_client("a", self.A)]
        self.net("s", " Archiv ", 207)
        self.lease("198.51.100.21", self.A, label=" archiv ", device="ix1")          # another card's interface
        self.assertEqual(self.told()[0], [f"{self.A}, 198.51.100.21,  Archiv "])                    # UniFi's name
        FakeUniFi.state["connected"] = [unifi_connected("a", self.A)]
        lines, out = self.told(joins={"enabled": True, "exclude_networks": ["Archiv"]})
        self.assertEqual(lines, [])
        self.assertNotIn("no message until", out)
        hosts = [("tor", ["198.51.100.5"]), ("waage", ["203.0.113.5"])]
        self.assertEqual(s.name_where_leased(hosts, self.B, "Archiv", FakeOPNsense.state["leases"]), "tor")
        self.assertEqual(s.vlan_device({"vlanif": "vlan0205 [ Archiv ]"}), ("vlan0205", "Archiv"))

    def test_an_address_from_the_only_lease_on_its_network(self):
        self.client("a", self.A, on="w")
        for leases, ip in (([("198.51.100.21", 205)], "198.51.100.21"),
                           ([("198.51.100.21", 205), ("198.51.100.21", 205)], "198.51.100.21"),       # one lease, listed twice
                           ([("198.51.100.21", 205), ("2001:db8::21", 205)], "198.51.100.21"),
                           ([("198.51.100.21", 205), ("198.51.100.22", 205)], "no address known"),
                           ([("198.51.100.21", 205), ("203.0.113.21", 206)], "no address known"),
                           ([("203.0.113.21", 206)], "no address known")):            # from before it moved
            with self.subTest(leases=leases):
                FakeOPNsense.state["leases"] = []
                for address, vlan in leases:
                    self.lease(address, self.A.upper(), vlan)
                self.lease("198.51.100.99", self.B)                                   # another device's
                self.assertEqual(self.told()[0], [f"{self.A}, {ip}, Werkstatt"])
        self.assertEqual(s.only_leases([{"hwaddr": self.A}]), {})                             # one that shows no address
        # The default network: an interface on no VLAN.
        FakeUniFi.state["users"][-1].update(last_connection_network_id=uuid_for("d"))
        for device, ip in (("ix0", "192.0.2.21"), ("vlan0318", "no address known")):
            with self.subTest(device):
                FakeOPNsense.state["leases"] = []
                self.lease("192.0.2.21", self.A, device=device)
                self.assertEqual(self.told()[0], [f"{self.A}, {ip}, Standard"])

    def test_a_network_from_the_leases_interface(self):
        FakeUniFi.state["connected"] = [unifi_connected("a", self.A)]
        for more, line in (({"vlan": 205}, "198.51.100.21, Werkstatt"),                # UniFi's name for its VLAN
                           ({"vlan": 206, "label": "Druckerei"}, "198.51.100.21, Presse"),
                           ({"vlan": 318, "label": "Archiv"}, "198.51.100.21, Archiv"),     # one UniFi doesn't have
                           ({"device": "ix0", "label": "Halle"}, "198.51.100.21, Halle"),
                           ({"device": "ix0"}, "198.51.100.21, Standard"),
                           ({"vlan": 318}, "198.51.100.21, network not known")):
            with self.subTest(more=more):
                FakeOPNsense.state["leases"] = []
                self.lease("198.51.100.21", self.A, **more)
                self.assertEqual(self.told()[0], [f"{self.A}, {line}"])
        # A lease that names no interface: on no network.
        FakeOPNsense.state["leases"] = []
        self.lease("198.51.100.21", self.A)
        del FakeOPNsense.state["leases"][0]["if"]
        self.assertEqual(self.told()[0], [f"{self.A}, 198.51.100.21, network not known"])
        # UniFi's address for it is the lease's; its VLAN or address says otherwise: a lease from before it moved.
        for live, line in (({"ip": "198.51.100.21"}, "198.51.100.21, Werkstatt"),
                           ({"vlan": 318}, "no address known, network not known"),
                           ({"ip": "203.0.113.9"}, "203.0.113.9, network not known")):
            with self.subTest(live=live):
                FakeUniFi.state["connected"] = [unifi_connected("a", self.A, **live)]
                FakeOPNsense.state["leases"] = []
                self.lease("198.51.100.21", self.A)
                self.assertEqual(self.told()[0], [f"{self.A}, {line}"])
        # The VLAN UniFi has it on is the lease's, and UniFi has no network for it.
        self.vlan(318, "Archiv")
        FakeUniFi.state["connected"] = [unifi_connected("a", self.A, vlan=318)]
        FakeOPNsense.state["leases"] = []
        self.lease("198.51.100.21", self.A, vlan=318, label="Archiv")
        self.assertEqual(self.told()[0], [f"{self.A}, 198.51.100.21, Archiv"])
        # UniFi names the lease's network, but has it on another VLAN: a lease from before it moved.
        FakeUniFi.state["connected"] = [unifi_connected("a", self.A, network="Standard", network_id=uuid_for("d"), vlan=207)]
        FakeOPNsense.state["leases"] = []
        self.lease("198.51.100.21", self.A, device="ix0")
        self.assertEqual(self.told()[0], [f"{self.A}, no address known, Standard"])
        # On the lease's own VLAN, default_card's: the lease counts.
        FakeUniFi.state["connected"][0]["vlan"] = 318
        FakeOPNsense.state["leases"][0]["if"] = "vlan0318"
        self.assertEqual(self.told(vlans={"enabled": False, "default_card": "vlan0318"})[0], [f"{self.A}, 198.51.100.21, Standard"])

    def test_the_leases_network_can_be_left_out(self):
        FakeUniFi.state["connected"] = [unifi_connected("a", self.A), unifi_connected("b", self.B)]
        joins = {"enabled": True, "exclude_networks": ["Presse", "Standard"]}
        lines, out = self.told(joins=joins)
        self.assertEqual(lines, [])
        self.assertIn("note: joins: 2 new devices whose network neither UniFi nor a single OPNsense lease tells: no message "
                      "until one does (joins.exclude_networks)\n", out)
        self.lease("198.51.100.21", self.A)
        for more in {"vlan": 206, "label": "Druckerei"}, {"device": "ix0", "label": "Halle"}:       # Halle is UniFi's Standard
            with self.subTest(more=more):
                del FakeOPNsense.state["leases"][1:]
                self.lease("203.0.113.22", self.B, **more)
                lines, out = self.told(joins=joins)
                self.assertEqual(lines, [f"{self.A}, 198.51.100.21, Werkstatt"])
                self.assertNotIn("whose network neither", out)
        # An interface OPNsense doesn't name either: it waits.
        del FakeOPNsense.state["leases"][1:]
        self.lease("203.0.113.22", self.B, vlan=318)
        self.assertIn("joins: 1 new device whose network neither", self.told(joins=joins)[1])
        # A VLAN OPNsense has and UniFi doesn't: by its interface's name.
        self.vlan(318, "Archiv")
        FakeOPNsense.state["leases"][1]["if_descr"] = "Archiv"
        self.assertEqual(self.told(joins=joins)[0], [f"{self.B}, 203.0.113.22, Archiv", f"{self.A}, 198.51.100.21, Werkstatt"])
        # Or its description, when the interface has only OPNsense's own name.
        for label, descr, said in ("OPT4", "Archiv", "Archiv"), ("OPT4", "", "OPT4"), ("Keller", "Archiv", "Keller"):
            with self.subTest(label=label, descr=descr):
                FakeOPNsense.state["leases"][1]["if_descr"], FakeOPNsense.state["vlans"][-1]["descr"] = label, descr
                self.assertIn(f"{self.B}, 203.0.113.22, {said}", self.told(joins=joins)[0])

    def test_a_lease_on_a_card_that_is_not_the_default_networks(self):
        # Without a VLAN in OPNsense; UniFi can have it as one, tagged by a switch.
        FakeUniFi.state["connected"] = [unifi_connected("a", self.A)]
        line, waits = f"{self.A}, 198.51.100.21, ", "joins: 1 new device whose network neither"
        ix0 = {"enabled": False, "parents": ["ix0"], "default_card": "ix0"}
        tagged = dict(ix0, default_card="vlan0319")                             # its card can be a VLAN in OPNsense, ...
        makes = dict(tagged, enabled=True)                                      # ... which the vlans job makes in UniFi
        twice = dict(ix0, default_card="vlan0299")                              # its number is UniFi's on another card
        FakeOPNsense.state["vlans"] += [opn_vlan("o319", "ix0", "319", "Keller"),
                                        opn_vlan("o299", "ix1", "205", "Labor", label="Labor", device="vlan0299")]
        for vlans, device, label, left_out, said in (
                (ix0, "ix2", "Halle", [], "Halle"), (ix0, "ix0", "Halle", [], "Standard"),
                (tagged, "vlan0319", "Keller", [], "Standard"), (tagged, "vlan0319", "Keller", ["Standard"], None),
                (tagged, "vlan0319", "Presse", ["Presse"], None),
                (ix0, "ix2", "Presse", ["Presse"], None), (ix0, "ix2", "Presse", ["Standard"], "Presse"),
                (ix0, "ix2", "Halle", ["Standard"], waits),                    # UniFi has no network of that name
                (ix0, "ix0", "Presse", ["Presse"], None), (ix0, "ix0", "Presse", ["Standard"], None),
                ({"enabled": False}, "ix2", "Presse", ["Presse"], None), ({"enabled": False}, "ix2", "Presse", ["Standard"], "Presse"),
                (twice, "vlan0299", "Labor", [], "Standard"), (twice, "vlan0299", "Labor", ["Standard"], None),
                # The first makes it, the second finds it there.
                (makes, "vlan0319", "Keller", ["Standard"], None), (makes, "vlan0319", "Keller", [], "Standard")):
            with self.subTest(vlans=vlans, device=device, label=label, left_out=left_out):
                FakeOPNsense.state["leases"] = []
                self.lease("198.51.100.21", self.A, device=device, label=label)
                lines, out = self.told(vlans=vlans, joins={"enabled": True, "exclude_networks": left_out})
                self.assertEqual(lines, [line + said] if said and said != waits else [])
                self.assertEqual(waits in out, said == waits, out)
        # UniFi names the default network, the lease is on another card: from another network.
        FakeUniFi.state["connected"] = []
        self.client("a", self.A, on="d")
        FakeOPNsense.state["leases"][0].update({"if": "ix2", "if_descr": "Halle"})      # no network of that name in UniFi
        self.assertEqual(self.told(vlans=ix0)[0], [f"{self.A}, no address known, Standard"])
        FakeOPNsense.state["leases"][0]["if"] = "vlan0319"
        self.assertEqual(self.told(vlans=tagged)[0], [f"{line}Standard"])
        FakeUniFi.state["users"][-1].update(last_connection_network_id=None, last_connection_network_name="Keller")
        self.assertEqual(self.told(vlans=tagged)[0], [f"{line}Keller"])         # UniFi has it on the job's
        for api in "nets", "onets":                                             # also when this run makes that one again
            FakeUniFi.state[api] = [n for n in FakeUniFi.state[api] if n["name"] != "Keller"]
        self.assertEqual(self.told(vlans=makes)[0], [f"{line}Keller"])
        FakeUniFi.state["users"].pop()
        FakeUniFi.state["connected"] = [unifi_connected("a", self.A, vlan=319)]
        self.assertEqual(self.told(vlans=tagged)[0], [f"{line}Keller"])
        FakeUniFi.state["connected"] = [unifi_connected("a", self.A, vlan=206)]         # a switch tags the other card
        FakeOPNsense.state["leases"][0].update({"if": "ix2", "if_descr": "Presse"})
        self.assertEqual(self.told(vlans=ix0)[0], [f"{line}Presse"])

    def test_a_lease_on_the_name_the_default_network_gives_up(self):
        # In the run that renames it: another card's interface has its old name.
        self.client("a", self.A, on="d")
        self.lease("198.51.100.21", self.A, device="ix1", label="Standard")
        self.assertEqual(self.told(vlans={"parents": ["ix0"], "default_name": "rename"})[0],
                         [f"{self.A}, no address known, Halle"])

    def test_the_message_has_the_names_this_run_gives(self):
        # The old one is another network's by then. The second device's network: from its lease.
        FakeOPNsense.state["vlans"][0]["descr"] = "Lager"
        self.vlan(207, "Werkstatt")
        self.client("a", self.A, last_ip="198.51.100.21", last_connection_network_name="Werkstatt")
        FakeUniFi.state["connected"] = [unifi_connected("b", self.B)]
        self.lease("198.51.100.22", self.B)
        for on, left_out, lines in ((on, *case) for on in ("w", "gone") for case in (           # "gone": its name tells
                ([], [f"{self.A}, 198.51.100.21, Lager", f"{self.B}, 198.51.100.22, Lager"]), (["Werkstatt"], []), (["Lager"], []))):
            with self.subTest(on=on, left_out=left_out):
                FakeUniFi.state["users"][-1]["last_connection_network_id"] = uuid_for(on)
                for api in "nets", "onets":
                    del FakeUniFi.state[api][3:]
                    FakeUniFi.state[api][1]["name"] = "Werkstatt"
                told, out = self.told(vlans={"parents": ["ix0"]}, joins={"enabled": True, "exclude_networks": left_out})
                self.assertEqual(told, lines)
                self.assertNotIn("no message until", out)
                self.assertEqual(self.names(), ["Standard", "Lager", "Presse", "Werkstatt"])

    def test_a_lease_on_a_network_this_run_makes(self):
        FakeOPNsense.state["vlans"].append(opn_vlan("o207", "ix0", "207", "Hofladen", label="Druck"))
        self.lease("198.51.100.21", self.A, vlan=207, label="Druck")
        vlans = {"parents": ["ix0"]}
        for live in {}, {"vlan": 207}:
            for left_out, lines in ([], [f"{self.A}, 198.51.100.21, Hofladen"]), (["Hofladen"], []):
                with self.subTest(live=live, left_out=left_out):
                    for api in "nets", "onets":
                        FakeUniFi.state[api] = [n for n in FakeUniFi.state[api] if n["name"] != "Hofladen"]
                    FakeUniFi.state["connected"] = [unifi_connected("a", self.A, **live)]
                    told, out = self.told(vlans=vlans, joins={"enabled": True, "exclude_networks": left_out})
                    self.assertIn("create Third-party Gateway network 'Hofladen'", out)
                    self.assertEqual(told, lines)
                    self.assertNotIn("no message until", out)
        # A network made again: only its name is left in the record.
        self.client("b", self.B, last_connection_network_id=uuid_for("gone"), last_connection_network_name="Hofladen")
        FakeOPNsense.state["leases"], FakeUniFi.state["connected"] = [], []
        self.lease("198.51.100.22", self.B, vlan=207)
        for api in "nets", "onets":
            FakeUniFi.state[api] = [n for n in FakeUniFi.state[api] if n["name"] != "Hofladen"]
        self.assertEqual(self.told(vlans=vlans)[0], [f"{self.B}, 198.51.100.22, Hofladen"])
        FakeUniFi.state["users"].pop()
        # UniFi's record names another network: its VLAN decides.
        self.client("a", self.A, on="w", last_ip="203.0.113.7")
        FakeUniFi.state["connected"] = [unifi_connected("a", self.A, "198.51.100.21", vlan=207)]
        for left_out, lines in ([], [f"{self.A}, 198.51.100.21, Hofladen"]), (["Hofladen"], []):
            with self.subTest("record", left_out=left_out):
                for api in "nets", "onets":
                    FakeUniFi.state[api] = [n for n in FakeUniFi.state[api] if n["name"] != "Hofladen"]
                told, out = self.told(vlans=vlans, joins={"enabled": True, "exclude_networks": left_out})
                self.assertEqual(told, lines)
                self.assertNotIn("no message until", out)

    def test_a_lease_on_a_vlan_that_two_cards_have(self):
        # UniFi's network is the one of its name, else it can be either's.
        def on_two(ours, other):
            FakeOPNsense.state["vlans"] = [opn_vlan("o205", "ix0", "205", ours),
                                           opn_vlan("o299", "ix1", "205", other, label="Labor", device="vlan0299")]
        his, line = f"{self.A}, 198.51.100.21, Werkstatt", f"{self.A}, 198.51.100.21, Labor"
        for unifis, ours, other, device, label, left_out, said in (
                ("Werkstatt", "Werkstatt", "", "vlan0299", "Labor", ["Werkstatt"], line),
                ("VLAN205", "", "Labor", "vlan0299", "Labor", ["VLAN205"], line),
                ("Werkstatt (VLAN 205)", "Werkstatt", "Labor", "vlan0299", "Labor", ["Werkstatt (VLAN 205)"], line),
                ("Werkstatt", "Werkstatt", "Labor", "vlan0205", "Halle", [], his),
                ("Werkstatt", "Werkstatt", "Labor", "vlan0205", "Halle", ["Werkstatt"], None),
                ("Werkstatt", "Halle", "Labor", "vlan0205", "Halle", ["Werkstatt"], None),       # called otherwise in UniFi
                ("Werkstatt", "Werkstatt", "Labor", "vlan0205", "Presse", ["Presse"], his),
                ("Werkstatt", "Werkstatt", "Werkstatt", "vlan0299", "Labor", [], his)):
            with self.subTest(unifis=unifis, ours=ours, other=other, device=device, left_out=left_out):
                on_two(ours, other)
                for net in FakeUniFi.state["nets"]:
                    if net.get("vlan") == 205:
                        net["name"] = unifis
                FakeUniFi.state["connected"] = [unifi_connected("a", self.A)]
                FakeOPNsense.state["leases"] = []
                self.lease("198.51.100.21", self.A, device=device, label=label)
                lines, out = self.told(joins={"enabled": True, "exclude_networks": left_out})
                self.assertEqual(lines, [said] if said else [])
                self.assertNotIn("no message until", out)
        # vlans.parents tells first: the card UniFi's networks go with, whatever they are called.
        on_two("Werkstatt", "Montage")
        for parents, said in (["ix1"], []), (["ix0"], [line]), (["ix0", "ix1"], [line]):
            with self.subTest(parents=parents):
                self.assertEqual(self.told(vlans={"enabled": False, "parents": parents},
                                           joins={"enabled": True, "exclude_networks": ["Werkstatt"]})[0], said)
        for net in FakeUniFi.state["nets"] + FakeUniFi.state["onets"]:
            if 205 in (net.get("vlan"), net.get("vlanId")):
                net["name"] = "Altbau"
        self.assertEqual(self.told(vlans={"parents": ["ix0"]})[0], [line])
        # UniFi names its network (Werkstatt again, since that run): the address counts only on that one's card.
        FakeUniFi.state["connected"] = []
        self.client("a", self.A, on="w")
        for device, ip in ("vlan0205", "198.51.100.21"), ("vlan0299", "no address known"):
            with self.subTest(device=device):
                FakeOPNsense.state["leases"] = []
                self.lease("198.51.100.21", self.A, device=device, label="Halle")
                self.assertEqual(self.told()[0], [f"{self.A}, {ip}, Werkstatt"])

    def test_a_lease_beside_an_old_address_in_the_record(self):
        self.client("a", self.A, last_ip="192.0.2.77")                          # it names no network, as many do
        self.lease("198.51.100.21", self.A)
        FakeUniFi.state["connected"] = [unifi_connected("a", self.A)]
        for left_out in [], ["Presse"]:
            with self.subTest(left_out=left_out):
                self.assertEqual(self.told(joins={"enabled": True, "exclude_networks": left_out})[0],
                                 [f"{self.A}, 198.51.100.21, Werkstatt"])
        FakeUniFi.state["connected"] = []                                       # not there now: where it was last
        self.assertEqual(self.told()[0], [f"{self.A}, 192.0.2.77, network not known"])
        FakeUniFi.state["users"].pop()                                          # there, and UniFi keeps no record of it
        FakeUniFi.state["connected"] = [unifi_connected("a", self.A, last_ip="192.0.2.77")]
        self.assertEqual(self.told()[0], [f"{self.A}, 198.51.100.21, Werkstatt"])

    def test_a_lease_that_says_little(self):
        self.client("a", self.A)
        self.lease("198.51.100.21", self.A, label=None)
        self.lease("", self.A)
        self.assertEqual(self.told()[0], [f"{self.A}, 198.51.100.21, Werkstatt"])
        # A network UniFi hasn't any more, and an interface that is on none of its networks.
        FakeOPNsense.state["leases"] = []
        self.lease("198.51.100.21", self.A, device="vlan0299")
        FakeUniFi.state["users"][-1]["last_connection_network_name"] = "Lager"
        self.assertEqual(self.told()[0], [f"{self.A}, no address known, Lager"])

    def test_an_interface_without_a_name(self):
        self.net("x", "", 208)                                                  # not a match for it
        self.client("a", self.A)
        self.lease("198.51.100.21", self.A, device="ix0")
        self.assertEqual(self.told()[0], [f"{self.A}, 198.51.100.21, Standard"])

    def test_a_network_whose_own_name_ends_in_another_vlan(self):
        self.net("h", "Hofladen", 207)
        self.net("h5", "Hofladen (VLAN 5)", 208)
        self.vlan(208, "Hofladen (VLAN 5)")
        FakeUniFi.state["connected"] = [unifi_connected("a", self.A)]
        for on in {"vlan": 208}, {"device": "ix2", "label": "hofladen (vlan 5)"}, {"device": "ix2", "label": "Hofladen (VLAN 5)"}:
            FakeOPNsense.state["leases"] = []
            self.lease("198.51.100.21", self.A, **on)
            with self.subTest(on=on):
                self.assertEqual(self.told(joins={"enabled": True, "exclude_networks": ["Hofladen"]})[0],
                                 [f"{self.A}, 198.51.100.21, Hofladen (VLAN 5)"])
        # The name this run gives it.
        FakeOPNsense.cards = dict(FakeOPNsense.cards, ix0="ix0 (00:11:22:33:55:00) [Hofladen (VLAN 5)]")
        for api in "nets", "onets":
            FakeUniFi.state[api] = [n for n in FakeUniFi.state[api] if n["name"] != "Hofladen (VLAN 5)"]
        del FakeOPNsense.state["vlans"][-1]
        FakeOPNsense.state["leases"] = []
        self.lease("198.51.100.21", self.A, device="ix0", label="Hofladen (VLAN 5)")
        self.assertEqual(self.told(vlans={"parents": ["ix0"], "default_name": "rename"},
                                   joins={"enabled": True, "exclude_networks": ["Hofladen"]})[0],
                         [f"{self.A}, 198.51.100.21, Hofladen (VLAN 5)"])

    def test_two_networks_of_one_name(self):
        self.net("p2", "Presse", 207)
        self.vlan(207, "Presse")
        self.client("b", self.B, on="p2")
        for gone, vlan, ip in ((False, 207, "203.0.113.22"), (False, 206, "no address known"),      # an old lease
                               (True, 207, "203.0.113.22"), (True, 206, "203.0.113.22"), (True, 205, "no address known")):
            with self.subTest(gone=gone, vlan=vlan):
                if gone:                                                        # only the name is left
                    FakeUniFi.state["users"][-1].update(last_connection_network_id=uuid_for("gone"),
                                                        last_connection_network_name="Presse")
                FakeOPNsense.state["leases"] = []
                self.lease("203.0.113.22", self.B, vlan=vlan)
                self.assertEqual(self.told()[0], [f"{self.B}, {ip}, Presse"])
        # Without a VLAN in OPNsense, on another card: the one UniFi says it is on.
        self.net("h1", "Archiv", 208)
        self.net("h2", "Archiv", 209)
        self.lease("198.51.100.21", self.A, device="ix2", label="Archiv")
        for on in "h1", "h2":
            with self.subTest(on=on):
                FakeUniFi.state["users"].pop()
                self.client("a", self.A, on=on)
                self.assertEqual(self.told(vlans={"enabled": False, "parents": ["ix0"]})[0], [f"{self.A}, 198.51.100.21, Archiv"])

    def test_a_lease_tells_which_of_two_networks_of_a_name(self):
        # Its id is gone, two networks have its name, and this run renames the lease's.
        self.net("q", "Presse", 207)
        self.vlan(207, "Presse")
        FakeOPNsense.state["vlans"][1]["descr"] = "Lager"
        self.client("a", self.A, last_connection_network_id=uuid_for("gone"), last_connection_network_name="Presse")
        self.lease("198.51.100.21", self.A, vlan=206)
        for left_out, lines in ([], [f"{self.A}, 198.51.100.21, Lager"]), (["Lager"], []):
            with self.subTest(left_out=left_out):
                for api in "nets", "onets":
                    FakeUniFi.state[api][2]["name"] = "Presse"
                told, out = self.told(vlans={"parents": ["ix0"]}, joins={"enabled": True, "exclude_networks": left_out})
                self.assertEqual(told, lines)
                self.assertNotIn("no message until", out)

    def test_one_of_unifis_own_devices_alone(self):
        self.client("b", self.B, on="p")                                        # no address known
        FakeUniFi.state["devices"] = [{"mac": self.B, "name": "Antenne"}]
        self.assertEqual(self.told()[0], [])

    def test_leases_and_vlans_are_read_only_when_needed(self):
        leases, vlans = "dnsmasq/leases/search", "vlan_settings/search_item"
        self.client("a", self.A, on="w", last_ip="198.51.100.21")
        self.told()
        self.assertEqual(self.read(leases, vlans), [])
        self.assertNotIn(("GET", "/api/s/default/list/usergroup"), FakeUniFi.classic_calls)     # it has a record
        # One of UniFi's own devices, one in an excluded network and a stored one that is gone need none either.
        self.client("b", self.B, on="p")
        FakeUniFi.state["devices"] = [{"mac": "00:00:5e:00:53:23", "name": "Antenne"}]
        FakeUniFi.state["connected"] = [unifi_connected("u", "00:00:5e:00:53:23")]
        FakeUniFi.state["users"].append(unifi_client("g", "00:00:5e:00:53:24", last_ip="203.0.113.24"))
        self.go("--apply", joins={"enabled": True, "exclude_networks": ["Presse"]})
        self.assertEqual(self.read(leases, vlans), [])
        FakeUniFi.state.update(users=[u for u in FakeUniFi.state["users"] if u["mac"] != self.A], connected=[])
        self.lease("198.51.100.99", "00:00:5e:00:53:99")                        # another device's
        lines, _ = self.told()                                                  # no lease of its own: no VLANs
        self.assertIn(f"{self.B}, no address known, Presse", lines)
        self.assertEqual(self.read(leases, vlans), [leases])
        self.lease("203.0.113.22", self.B, vlan=206)
        self.assertIn(f"{self.B}, 203.0.113.22, Presse", self.told()[0])
        self.assertEqual(self.read(leases, vlans), [leases, vlans])
        self.client("a", self.A, on="d")                                        # without the VLANs no lease counts
        self.lease("192.0.2.21", self.A, device="ix0")
        for path, how in [(path, how) for path in ("dnsmasq/leases/search", "interfaces/vlan_settings/search_item")
                          for how in ("deny", "fail_paths")]:                    # no right, or another failure: only a note
            with self.subTest(path, how=how), mock.patch.object(FakeOPNsense, how, {path}):
                lines, out = self.told()
                self.assertEqual(lines[-2:], [f"{self.B}, no address known, Presse", f"{self.A}, no address known, Standard"])
                self.assertEqual(out.count("note: joins: OPNsense's leases or VLANs not read, so an address or network "
                                           "UniFi doesn't tell stays unknown: OPNsense "), 1)

    def test_the_code_goes_on_the_note_this_run_wrote(self):
        # UniFi's list can be a moment late: a mark just taken off must not come back with the joins code.
        self.cfg["names"] = {"enabled": True, "clear_names": True}
        FakeOPNsense.state["hosts"].append(opn_host("t", "tor", "198.51.100.21", self.A))
        self.client("a", self.A, on="w", last_ip="198.51.100.21", note="#archiv")
        self.go("--apply")
        a = FakeUniFi.state["users"][-1]
        self.assertEqual(a["note"], f"#archiv unifi-sync:{s.name_code('tor')}")
        FakeOPNsense.state["hosts"].pop()
        FakeUniFi.state["listed"] = [dict(u) for u in FakeUniFi.state["users"]]
        self.go("--apply")
        self.assertEqual(a["note"], f"#archiv unifi-seen:{s.seen_code(self.A)}")

    def test_the_bandwidth_profiles_are_read_once(self):
        FakeUniFi.state["connected"] = [unifi_connected("a", self.A, "198.51.100.21", vlan=205)]
        FakeOPNsense.state["hosts"].append(opn_host("neu", "neu", "192.0.2.30", "02:00:5e:00:53:09"))
        out = self.go("--apply", names={"enabled": True})
        self.assertIn("add client 02:00:5e:00:53:09 named 'neu'", out)
        self.assertEqual(FakeUniFi.classic_calls.count(("GET", "/api/s/default/list/usergroup")), 1)
        self.assertEqual([u["usergroup_id"] for u in FakeUniFi.state["users"][1:]], [uuid_for("g1")] * 2)

    def test_a_connected_client_missing_from_the_list_gets_the_code(self):
        self.client("a", self.A, name="Tor", note="#archiv unifi-sync:00000000")
        FakeUniFi.state.update(listed=FakeUniFi.state["users"][:1],
                               connected=[unifi_connected("a", self.A, "198.51.100.21", vlan=205)])
        self.go("--apply")
        a = FakeUniFi.state["users"][-1]
        self.assertEqual((a["name"], a["note"]), ("Tor", f"#archiv unifi-sync:00000000 unifi-seen:{s.seen_code(self.A)}"))
        FakeUniFi.state["connected"][0]["note"] = a["note"]                      # its row there has the record's fields
        FakeAlerts.got = []
        self.go("--apply")
        self.assertEqual(FakeAlerts.got, [])                                    # told of once
        FakeOPNsense.state["hosts"].append(opn_host("tor", "tor", "198.51.100.21", self.A))
        self.assertIn("Everything is in sync", self.go())                       # not in the list: its code can't go yet


class Joins(Shapes):
    A, B, C = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03"

    def setUp(self):
        super().setUp()
        self.net("w", "Werkstatt", 205)
        self.net("g", "Hofladen", 206)
        self.client("a", self.A, on="w", name="Waage", last_ip="172.18.5.20", note="#x #nodns")
        self.client("b", self.B, on="g", hostname="tablet", last_ip="172.18.6.7")
        self.client("k", "02:00:00:00:01:01", on="w", name="Kasse")
        self.cfg.update(vlans={"enabled": False}, joins={"enabled": True}, alerts={"ntfy_url": self.a_url + "/t"})

    def sent(self):
        got, FakeAlerts.got = FakeAlerts.got, []
        return [(h["Title"], text) for _, h, text in got]

    def note(self, mac):
        return next((u.get("note") for u in FakeUniFi.state["users"] if u["mac"] == mac), None)

    def test_first_run_lists_all_then_each_new_one_once(self):
        out = self.go("--apply")
        text = f"tablet ({self.B}), 172.18.6.7, Hofladen\nWaage ({self.A}), 172.18.5.20, Werkstatt"
        self.assertEqual(self.sent(), [("2 devices without a Hosts entry", text)])
        self.assertIn(f"      Waage ({self.A}), 172.18.5.20, Werkstatt", out)
        self.assertEqual(self.note(self.A), f"#x #nodns unifi-seen:{s.seen_code(self.A)}")
        self.go("--apply")
        self.assertEqual(self.sent(), [])
        self.client("c", self.C, on="w")
        self.go("--apply")
        self.assertEqual(self.sent(), [("New device without a Hosts entry", f"{self.C}, no address known, Werkstatt")])

    def test_no_message_when_unifi_refuses_a_network(self):
        # "Hofladen" was to be the new VLAN's: until it is, the name also leaves out "Hofladen (VLAN 206)".
        for nets in FakeUniFi.state["nets"], FakeUniFi.state["onets"]:
            nets[-1]["name"] = "Hofladen (VLAN 206)"
        self.vlan(205, "Werkstatt")
        self.vlan(206, "Hofladen (VLAN 206)")
        self.vlan(208, "Hofladen")
        cfg = {"vlans": {"parents": ["ix0"]}, "joins": {"enabled": True, "exclude_networks": ["Hofladen"]}}
        FakeUniFi.state["bad_names"] = ["Hofladen"]
        out = self.go("--apply", rc=1, **cfg)
        self.assertIn("warning: joins: no message, as UniFi refused a network or its name; the next run tries again\n", out)
        self.assertRegex(out, "error: UniFi refused 1 change: .*; then joins: no message, as ")
        self.assertEqual([a.made for a in self.plan.actions if a.op == "send"], [False])
        self.assertEqual([title for title, _ in self.sent() if "without a Hosts entry" in title], [])
        self.assertEqual((self.note(self.A), self.note(self.B)), ("#x #nodns", None))
        FakeUniFi.state["bad_names"] = []
        self.go("--apply", **cfg)
        self.assertEqual([title for title, _ in self.sent()], ["2 devices without a Hosts entry"])

    def test_a_message_waits_for_a_networks_name_not_for_its_dhcp_guarding(self):
        self.vlan(205, "Werkstatt")
        self.vlan(206, "Presse")
        for guard, name, sent in ("", "Hofladen", 0), ("172.18.{vlan}.1", "Presse", 1):
            FakeUniFi.state["onets"][-1]["name"] = name
            cfg = {"vlans": {"parents": ["ix0"], "dhcp_guard": guard}}
            with self.subTest(guard), mock.patch.object(s.NetworkUpdates, "update",
                                                        side_effect=s.ApiError("HTTP 400: nein", 400)):
                self.assertIn("error: UniFi refused ", self.go("--apply", rc=1, **cfg))
                self.assertEqual(sum("Hosts entry" in title for title, _ in self.sent()), sent)
                self.assertEqual(self.note(self.B) is not None, bool(sent))

    def test_no_message_when_the_default_network_keeps_its_name(self):
        FakeUniFi.put_status = 400
        cfg = {"vlans": {"parents": ["ix0"], "default_name": "rename"}}
        self.vlan(205, "Werkstatt")
        self.vlan(206, "Hofladen")
        self.assertIn("error: joins: no message, as UniFi refused a network or its name", self.go("--apply", rc=1, **cfg))
        self.assertNotIn("Hosts entry", str(self.sent()))
        FakeUniFi.put_status = 0
        self.go("--apply", **cfg)
        self.assertEqual(len(self.sent()), 1)

    def test_dry_run_prints_and_does_nothing(self):
        self.assertIn(f"      tablet ({self.B}), 172.18.6.7, Hofladen", self.go())
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.note(self.A), "#x #nodns")

    def test_off_by_default(self):
        self.assertNotIn("joins", self.go("--apply", vlans={"parents": ["ix0"]}, joins={}))
        self.assertEqual(self.sent(), [])

    def test_ntfy_failing_writes_no_code(self):
        FakeAlerts.status = 500
        self.assertIn("no code written, the next run tries again", self.go("--apply"))
        self.assertEqual(self.made(), [False])
        self.assertEqual((self.note(self.A), self.note(self.B)), ("#x #nodns", None))
        FakeAlerts.status, FakeAlerts.got = 200, []
        self.go("--apply")
        self.assertEqual((len(self.sent()), self.made()), (1, [True]))

    def test_ntfy_refusing_is_an_error(self):
        # As the next message would be: a wrong token or address. A server in trouble or a limit passes.
        for status, rc in ((401, 1), (403, 1), (404, 1), (301, 1), (408, 0), (429, 0), (503, 0)):
            with self.subTest(status=status):
                FakeAlerts.status = status
                out = self.go("--apply", rc=rc)
                self.assertEqual("error: joins: ntfy refused the message" in out, rc == 1)
                self.assertEqual((self.note(self.A), self.note(self.B)), ("#x #nodns", None))

    def test_an_answer_of_ntfy_cut_short_is_taken(self):
        def cut(handler):
            FakeAlerts.got.append((handler.path, dict(handler.headers), handler._body().decode()))
            handler.send_response(200)
            handler.send_header("Content-Length", "50")
            handler.end_headers()
            handler.wfile.write(b"{}")
            handler.close_connection = True
        with mock.patch.object(FakeAlerts, "do_POST", cut):
            for _ in range(2):
                self.assertNotIn("warning", self.go("--apply"))
        self.assertEqual(len(self.sent()), 1)

    def test_an_answer_of_ntfy_that_does_not_end_is_not_waited_for(self):
        written = []

        def endless(handler):
            FakeAlerts.got.append((handler.path, dict(handler.headers), handler._body().decode()))
            handler.send_response(200)
            handler.end_headers()
            with suppress(OSError):                         # the other side has gone
                for _ in range(40):
                    handler.wfile.write(b"." * 1000)
                    written.append(1)
                    time.sleep(0.05)
            handler.close_connection = True
        with mock.patch.object(FakeAlerts, "do_POST", endless):
            self.go("--apply")
            self.assertLess(len(written), 40)
            self.assertIn("Everything is in sync", self.go("--apply"))
        self.assertEqual(len(self.sent()), 1)

    def test_long_names_are_cut_in_the_message_only(self):
        # A device picks its own host name: long ones would leave no room for the others.
        for i in range(14):
            self.client(f"l{i}", f"00:00:5e:00:54:{i:02x}", on="w", hostname=f"{i:02d}" + "x" * 253, last_ip=f"172.18.5.{i + 30}")
        self.client("z", self.C, on="w", hostname="y" * 60, last_ip="172.18.5.99")
        self.client("y", "00:00:5e:00:53:04", on="w", hostname="z" * 61, last_ip="172.18.5.98")
        out = self.go("--apply")
        [(title, text)] = self.sent()
        self.assertEqual((title[:2], len(text.splitlines())), ("18", 18))
        self.assertIn("z" * 59 + "… (00:00:5e:00:53:04)", text)
        self.assertIn("00" + "x" * 57 + "… (00:00:5e:00:54:00), 172.18.5.30, Werkstatt", text)
        self.assertIn("y" * 60 + f" ({self.C})", text)
        self.assertIn("13" + "x" * 253 + " (00:00:5e:00:54:0d)", out)

    def test_the_networks_order_and_odd_rows(self):
        for state in FakeUniFi.state["nets"], FakeUniFi.state["onets"]:
            state[2]["name"] = "archiv"
        FakeUniFi.state["users"] += [{"_id": uuid_for("m"), "mac": "", "name": "Ohne MAC", "last_ip": "172.18.5.8"},
                                     {"mac": "00:00:5e:00:53:05", "name": "Ohne ID", "last_ip": "172.18.5.9"}]
        connected = unifi_connected("c", self.C, "172.18.5.7", network_id=uuid_for("w"), network="Werkstatt")
        del connected["_id"]                                                                # one UniFi has no record of
        FakeUniFi.state["connected"] = [connected]
        self.go("--apply")
        self.assertEqual(self.sent(), [("3 devices without a Hosts entry",
                                        "\n".join([f"tablet ({self.B}), 172.18.6.7, archiv", f"{self.C}, 172.18.5.7, Werkstatt",
                                                   f"Waage ({self.A}), 172.18.5.20, Werkstatt"]))])

    def test_a_unifi_device_not_adopted_yet_is_told_of(self):
        # As with an API key: the official list has adopted ones only.
        self.self_hosted()
        FakeUniFi.state["devices"] = [{"mac": self.A, "name": "switch", "adopted": True}, {"mac": self.B, "name": "ap"},
                                      {"mac": self.C, "name": "new ap", "adopted": False}]
        self.client("c", self.C, on="w", last_ip="172.18.5.7")
        self.go("--apply")
        self.assertEqual(self.sent(), [("New device without a Hosts entry", f"{self.C}, 172.18.5.7, Werkstatt")])

    def test_only_one_of_two_networks_with_one_name_is_left_out(self):
        # Two OPNsense VLANs with one description: plan_vlans calls the second one so.
        self.net("n", "Hofladen (VLAN 207)", 207)
        self.client("c", self.C, on="n", last_ip="172.18.7.7")
        for tag, name in ((205, "Werkstatt"), (206, "Hofladen"), (207, "Hofladen")):
            self.vlan(tag, name)
        for name, there, other in (("Hofladen", "tablet", self.C), ("hofladen (vlan 207)", self.C, "tablet")):
            with self.subTest(name):
                out = self.go(joins={"enabled": True, "exclude_networks": [name]})
                self.assertNotIn(f"      {there}", out)
                self.assertIn(f"      {other}", out)
        # Also when only this run makes the one with the name.
        for api in ("nets", "onets"):
            FakeUniFi.state[api] = [n for n in FakeUniFi.state[api] if n["name"] != "Hofladen"]
        joins = {"enabled": True, "exclude_networks": ["Hofladen"]}
        self.assertNotIn(f"      {self.C}", self.go(joins=joins))
        self.assertIn(f"      {self.C}", self.go(vlans={"parents": ["ix0"]}, joins=joins))

    def test_a_left_out_network_whose_vlan_got_another_number(self):
        # plan_vlans calls the new one so while the old one, whose VLAN OPNsense no longer has, has the name.
        self.net("n", "Hofladen (VLAN 207)", 207)
        self.net("o", "Hofladen (VLAN 5)", 208)                                  # a name of its own
        self.client("c", self.C, on="n", last_ip="172.18.7.7")
        self.client("e", "00:00:5e:00:53:05", on="o", last_ip="172.18.8.7")
        self.vlan(205, "Werkstatt")
        self.vlan(207, "Hofladen")
        joins = {"enabled": True, "exclude_networks": ["Hofladen"]}
        for vlans in ({"enabled": False}, {"parents": ["ix0"]}, {"parents": ["ix0"], "delete_unused": True}):
            with self.subTest(vlans):
                out = self.go(joins=joins, vlans=vlans)
                self.assertNotIn(f"      {self.C}", out)
                self.assertNotIn("      tablet", out)
                self.assertNotIn("delete network 'Hofladen", out)
        reads = [c for c in FakeOPNsense.calls if "vlan_settings/search_item" in str(c)]
        self.assertEqual(len(reads), 3)                                          # once a run, whatever jobs need it
        # Not gone: on another card, or another OPNsense's (exclude_tags); nor one that is no VLAN of OPNsense's.
        self.assertIn(f"      {self.C}", self.go(joins=joins, vlans={"enabled": False, "exclude_tags": [206]}))
        self.vlan(206, "Hofladen", card="ix1")
        self.assertIn(f"      {self.C}", self.go(joins=joins))
        del FakeOPNsense.state["vlans"][-1]
        with mock.patch.dict(FakeUniFi.state, nets=[{**n, "purpose": "corporate"} if n["name"] == "Hofladen" else n
                                                    for n in FakeUniFi.state["nets"]]):
            self.assertIn(f"      {self.C}", self.go(joins=joins))
        # OPNsense's list is read only for this, and without it a message could tell of a left-out device.
        FakeOPNsense.deny = {"interfaces/vlan_settings/search_item"}
        self.assertIn("note: joins: not checked: OPNsense POST interfaces/vlan_settings/search_item: HTTP 403",
                      self.go("--apply", joins=joins))
        self.assertEqual(self.sent(), [])
        self.assertIn(f"      {self.C}", self.go(joins=dict(joins, exclude_networks=["Werkstatt"])))
        FakeOPNsense.deny = set()
        self.go("--apply", joins=joins)
        self.assertEqual(self.sent()[0][1], f"00:00:5e:00:53:05, 172.18.8.7, Hofladen (VLAN 5)\n"
                                            f"Waage ({self.A}), 172.18.5.20, Werkstatt")
        # The old one gone, and the new one not renamed (rename = false, or no vlans job): that network.
        FakeUniFi.state["nets"] = [n for n in FakeUniFi.state["nets"] if n["name"] != "Hofladen"]
        FakeUniFi.state["users"] = [dict(u, note="") for u in FakeUniFi.state["users"] if u["_id"] != uuid_for("b")]
        self.assertNotIn("has no network", self.go("--apply", joins={"enabled": True, "exclude_networks": ["Hofladen"]}))
        self.assertNotIn(self.C, self.sent()[0][1])

    def test_an_alert_names_the_failed_check_too(self):
        # The run ends early for another reason: a refused change, a safety stop.
        wifi = {"wifi": {"enabled": True, "networks": {"Büro": "Standard"}}}
        failed = mock.patch.object(s.UniFiOfficial, "broadcasts", side_effect=s.ApiError("gone away", 500))
        with failed, mock.patch.object(s, "apply", side_effect=s.ApiError("alias refused", 400)):
            self.assertIn("error: alias refused; wifi: not checked: gone away", self.go("--apply", rc=1, **wifi))
        self.assertIn("alias refused; wifi: not checked: gone away", self.sent()[0][1])
        with failed:
            self.go("--apply", rc=2, max_changes=0, **wifi)
        self.assertRegex(self.sent()[0][1], r"^stopped: Plan makes 1 changes .*[a-z]; wifi: not checked: gone away$")

    def test_no_message_while_unifi_does_not_answer(self):
        # Gone since the plan was made: no code could be written, and the next run would tell of them again.
        read, calls = s.UniFiClassic.known_clients, []

        def then_gone(classic):
            calls.append(1)
            if len(calls) > 1:
                raise s.Unreachable("gone away")
            return read(classic)
        with mock.patch.object(s.UniFiClassic, "known_clients", then_gone):
            self.assertIn("error: gone away", self.go("--apply", rc=1))
        self.assertEqual([title for title, _ in self.sent() if "Hosts entry" in title], [])

    def test_two_records_of_one_device(self):
        self.client("a2", self.A, on="w", name="Waage 2")
        self.go("--apply")
        self.go("--apply")
        self.assertEqual([title for title, _ in self.sent()], ["2 devices without a Hosts entry"])

    def test_a_failure_is_an_error_after_the_other_jobs(self):
        for tag, name, err in ((207, "Presse", s.ApiError("in trouble", 500)), (208, "Kantine", s.Unreachable("in trouble"))):
            with self.subTest(type(err).__name__):
                self.vlan(tag, name)
                with mock.patch.object(s.UniFiClassic, "connected_clients", side_effect=err):
                    self.assertIn("error: joins: not checked: in trouble", self.go("--apply", rc=1, vlans={"parents": ["ix0"]}))
                self.assertIn(name, self.left())
        # The key is refused on the classic API, and the local admin too.
        FakeUniFi.key_on_classic = False
        unifi = {"url": self.u_url, "api_key": "key", "username": "u", "password": "wrong"}
        for tag, name, status in ((209, "Archiv", None), (210, "Labor", 403)):              # 403: no missing right here
            with self.subTest(status=status):
                FakeUniFi.login_status = status
                self.vlan(tag, name)
                self.assertIn("error: joins: not checked: UniFi login failed",
                              self.go("--apply", rc=1, vlans={"parents": ["ix0"]}, unifi=unifi))
                self.assertIn(name, self.left())
        self.assertEqual([title for title, _ in self.sent() if "Hosts entry" in title], [])

    def test_no_ntfy_address(self):
        for alerts, said in (({}, "alerts.ntfy_url is not set"), ({"ntfy_url": "env:NOT_SET_HERE"}, ".*NOT_SET_HERE")):
            self.assertRegex(self.go("--apply", alerts=alerts), f"note: joins: no messages: {said}")
            self.assertEqual(self.note(self.A), "#x #nodns")

    def test_networks_left_out(self):
        self.client("c", self.C)                                       # no network yet
        FakeUniFi.state["connected"] = [unifi_connected("c", self.C)]
        # Gone for long, or UniFi's own: not waiting.
        self.client("o", "00:00:5e:00:53:04")
        self.client("p", "00:00:5e:00:53:05")
        FakeUniFi.state["connected"].append(unifi_connected("p", "00:00:5e:00:53:05"))
        FakeUniFi.state["devices"] = [{"mac": "00:00:5e:00:53:05", "name": "Antenne"}]
        out = self.go("--apply", joins={"enabled": True, "exclude_networks": ["hofladen"]})
        self.assertIn("joins: 1 new device whose network neither UniFi nor a single OPNsense lease tells", out)
        self.assertEqual(self.sent(), [("New device without a Hosts entry", f"Waage ({self.A}), 172.18.5.20, Werkstatt")])
        self.assertEqual((self.note(self.B), self.note(self.C)), (None, None))
        self.go("--apply")                                                         # none left out: no waiting
        self.assertIn(f"{self.C}, no address known, network not known", self.sent()[0][1])

    def test_a_connected_devices_network_goes_by_its_vlan(self):
        # UniFi can name another network for hours, in its record too.
        self.client("c", self.C, on="d")
        static, new = "00:00:5e:00:53:04", "00:00:5e:00:53:05"                    # UniFi keeps no record of these
        FakeUniFi.state["connected"] = [
            unifi_connected("a", self.A, "172.18.6.20", "Werkstatt", vlan=206),
            unifi_connected("c", self.C, "172.18.5.30", "Standard", vlan=205, network_id=uuid_for("d")),
            unifi_connected("s", static, "172.18.5.31", "Standard", vlan=205), unifi_connected("n", new, vlan=206)]
        out = self.go("--apply", joins={"enabled": True, "exclude_networks": ["Werkstatt"]})
        text = (f"tablet ({self.B}), 172.18.6.7, Hofladen\nWaage ({self.A}), 172.18.6.20, Hofladen\n"
                f"{new}, no address known, Hofladen")
        self.assertEqual(self.sent(), [("3 devices without a Hosts entry", text)])
        self.assertNotIn("whose network neither", out)
        self.assertIsNone(self.note(self.C))
        FakeUniFi.state["connected"][1]["vlan"] = 207                             # no UniFi network has it
        self.go("--apply")
        self.assertIn(f"{self.C}, 172.18.5.30, Standard", self.sent()[0][1])

    def test_an_address_from_before_the_vlan_is_not_told(self):
        # The VLAN says it is on another network than the last address UniFi has for it.
        self.client("c", self.C, last_ip="172.18.0.5", last_connection_network_id=uuid_for("d"),
                    last_connection_network_name="Standard")
        for live, line in ((unifi_connected("c", self.C, vlan=205), "no address known, Werkstatt"),
                           (unifi_connected("c", self.C, network="Standard", vlan=205, network_id=uuid_for("d")),
                            "no address known, Werkstatt"),
                           (unifi_connected("c", self.C, "172.18.5.6", "Standard", vlan=205), "172.18.5.6, Werkstatt"),
                           (unifi_connected("c", self.C, network="Standard"), "172.18.0.5, Standard")):
            with self.subTest(line=line):
                FakeUniFi.state["connected"] = [live]
                self.assertIn(f"{self.C}, {line}", self.go())
        # A network made again: the old id, but the same name.
        FakeUniFi.state["users"][-1].update(last_connection_network_id=uuid_for("gone"), last_connection_network_name="Werkstatt",
                                            last_ip="172.18.5.7")
        FakeUniFi.state["connected"] = [unifi_connected("c", self.C, vlan=205)]
        self.assertIn(f"{self.C}, 172.18.5.7, Werkstatt", self.go())
        # Its last network was called so before, and is another one by its id.
        its = FakeUniFi.state["users"][-1]
        its.update(last_connection_network_id=uuid_for("g"), last_ip="172.18.6.7")
        self.assertIn(f"{self.C}, no address known, Werkstatt", self.go())
        # A deleted one of another name; then of the name of one this run makes again.
        its.update(last_connection_network_id=uuid_for("gone"), last_connection_network_name="Archiv", last_ip="172.18.5.7")
        self.assertIn(f"{self.C}, no address known, Werkstatt", self.go())
        its["last_connection_network_name"] = "Werkstatt"
        for api in "nets", "onets":
            FakeUniFi.state[api] = [n for n in FakeUniFi.state[api] if n["name"] != "Werkstatt"]
        self.vlan(205, "Werkstatt")
        self.assertIn(f"{self.C}, 172.18.5.7, Werkstatt", self.go(vlans={"parents": ["ix0"]}))

    def test_a_left_out_network_made_again(self):
        # The record has the first one's id: only the name it carries tells.
        self.client("c", self.C, last_connection_network_id=uuid_for("gone"), last_connection_network_name="Werkstatt")
        self.go("--apply", joins={"enabled": True, "exclude_networks": ["Werkstatt"]})
        self.assertEqual(self.sent(), [("New device without a Hosts entry", f"tablet ({self.B}), 172.18.6.7, Hofladen")])
        self.assertIsNone(self.note(self.C))

    def test_a_left_out_network_with_its_number_is_gone(self):
        # As above, for the name plan_vlans gives while another network has it. No VLAN tells whose number it is.
        for key, mac, name in (("c", self.C, "Hofladen (VLAN 207)"), ("e", "00:00:5e:00:53:05", "Hofladen 2 (VLAN 207)"),
                               ("f", "00:00:5e:00:53:06", "Hofladen (VLAN 206)")):
            self.client(key, mac, last_ip="172.18.7.7", last_connection_network_id=uuid_for("gone"),
                        last_connection_network_name=name)
        joins = {"enabled": True, "exclude_networks": ["Hofladen"]}
        self.vlan(206, "Hofladen")
        out = self.go(joins=joins)
        self.assertIn(f"      {self.C}, 172.18.7.7, Hofladen (VLAN 207)", out)                       # another has the name
        self.assertNotIn("00:00:5e:00:53:06", out)                                                   # its own VLAN has it
        FakeOPNsense.state["vlans"] = []                                                             # a VLAN of before
        self.go("--apply", joins=joins)
        self.assertEqual(self.sent()[0][1], "00:00:5e:00:53:05, 172.18.7.7, Hofladen 2 (VLAN 207)\n"
                                            f"Waage ({self.A}), 172.18.5.20, Werkstatt")

    def test_a_left_out_network_that_is_gone_holds_the_message(self):
        self.go("--apply")
        FakeAlerts.got = []
        self.client("c", self.C, on="g")
        FakeOPNsense.state["hosts"].append(opn_host("a", "waage", "172.18.5.20", self.A))
        out = self.go("--apply", joins={"enabled": True, "exclude_networks": ["Keller"]})
        self.assertIn("note: joins: UniFi has no network 'Keller' (joins.exclude_networks): no message until that name is "
                      "changed", out)
        self.assertEqual((self.sent(), self.note(self.C)), ([], None))
        self.assertEqual(self.note(self.A), "#x #nodns")                           # codes still go
        self.go("--apply", joins={"enabled": True, "exclude_networks": ["Hofladen"]})
        self.assertEqual((self.sent(), self.note(self.C)), ([], None))

    def test_a_left_out_network_this_run_makes(self):
        self.vlan(207, "Presse")
        self.go("--apply", vlans={"parents": ["ix0"]}, joins={"enabled": True, "exclude_networks": ["presse"]})
        self.assertEqual([h for h, _ in self.sent()], ["2 devices without a Hosts entry"])

    def test_codes_not_taken_off_are_an_error(self):
        self.go("--apply")
        FakeOPNsense.state["hosts"].append(opn_host("a", "waage", "172.18.5.20", self.A))
        read, calls = s.UniFiClassic.known_clients, []

        def second_fails(classic):
            calls.append(1)
            if len(calls) == 2:
                raise s.ApiError("no list")
            return read(classic)
        with mock.patch.object(s.UniFiClassic, "known_clients", second_fails):
            self.assertIn("error: no list", self.go("--apply", rc=1))
        self.assertIn(s.SEEN_MARK, self.note(self.A))

    def test_a_client_that_never_connected_waits(self):
        FakeUniFi.state["users"].append({"_id": uuid_for("c"), "mac": self.C, "name": "Drucker", "usergroup_id": ""})
        self.go("--apply")
        self.assertNotIn(self.C, self.sent()[0][1])
        self.assertIsNone(self.note(self.C))
        FakeUniFi.state["connected"] = [unifi_connected("c", self.C, "172.18.5.30")]
        self.go("--apply")
        self.assertEqual(self.sent(), [("New device without a Hosts entry",
                                        f"Drucker ({self.C}), 172.18.5.30, network not known")])

    def test_what_changed_in_unifi_meanwhile(self):
        # While ntfy takes the message: a note is edited, a client is forgotten, a connected one gets its record.
        self.client("d", "00:00:5e:00:53:04", on="w")
        FakeUniFi.state["connected"] = [unifi_connected("c", self.C, "172.18.5.30")]

        def edit():
            FakeUniFi.state["users"][0]["note"] = "#x #drucker"
            FakeUniFi.state["users"] = [u for u in FakeUniFi.state["users"] if u["mac"] != "00:00:5e:00:53:04"]
            self.client("c", self.C, note="neu")
        FakeAlerts.meanwhile = [edit]
        self.go("--apply")
        self.assertEqual(self.note(self.A), f"#x #drucker unifi-seen:{s.seen_code(self.A)}")
        self.assertEqual(self.note(self.C), f"neu unifi-seen:{s.seen_code(self.C)}")
        self.assertIsNone(self.note("00:00:5e:00:53:04"))
        self.assertEqual(len(self.sent()), 1)
        self.assertIn("Everything is in sync", self.go("--apply"))

    def test_clients_unreadable_after_the_message(self):
        def empty():
            FakeUniFi.state["users"] = []
        FakeAlerts.meanwhile = [empty]
        self.assertIn("2 devices told of but not marked in UniFi", self.go("--apply", rc=1))

    def test_no_message_without_write_rights(self):
        login = {"url": self.u_url, "username": "u", "password": "p"}
        for unifi, roles, key_writes in ((self.cfg["unifi"], {"key": "admin", "login": "admin"}, False),
                                         (self.cfg["unifi"], {"key": "readonly", "login": "admin"}, True),
                                         (login, {"key": "admin", "login": "readonly"}, True),
                                         ({**login, "api_key": "key"}, {"key": "admin", "login": "readonly"}, False)):
            with self.subTest(roles=roles, unifi=sorted(unifi)):
                FakeUniFi.roles, FakeUniFi.key_writes = roles, key_writes
                self.assertIn("joins: no message sent: the UniFi sign-in is read-only",
                              self.go("--apply", rc=1, unifi=unifi).split("error: ")[1])
                self.assertEqual([h["Title"] for _, h, _ in FakeAlerts.got if "Hosts entry" in h["Title"]], [])
                FakeAlerts.got = []
        FakeUniFi.login_status = 403                        # the local admin's sign-in refused
        self.assertIn("UniFi login failed: HTTP 403", self.go("--apply", rc=1, unifi={**login, "api_key": "key"}))
        self.assertEqual([h["Title"] for _, h, _ in FakeAlerts.got if "Hosts entry" in h["Title"]], [])
        FakeUniFi.login_status, FakeAlerts.got = None, []
        # The local admin writes where the key can't, as in every job.
        FakeUniFi.roles, FakeUniFi.key_writes = {"key": "admin", "login": "admin"}, False
        self.go("--apply", unifi={**login, "api_key": "key"})
        self.assertEqual(len(self.sent()), 1)
        self.assertIn(s.SEEN_MARK, self.note(self.B))

    def test_an_entry_this_run_makes(self):
        FakeUniFi.state["users"][1]["name"] = "tablet"
        FakeOPNsense.state["leases"] = [opn_lease("172.18.6.7", self.B, "tablet")]
        out = self.go("--apply", names={"direction": "unifi_to_opnsense"})
        self.assertIn("OPNsense: add DHCP reservation + DNS tablet", out)
        self.assertEqual(self.sent(), [("New device without a Hosts entry", f"Waage ({self.A}), 172.18.5.20, Werkstatt")])
        self.assertIsNone(self.note(self.B))

    def test_codes_taken_off_are_one_change(self):
        self.go("--apply")
        FakeOPNsense.state["hosts"] += [opn_host("a", "waage", "172.18.5.20", self.A),
                                        opn_host("b", "tablet", "172.18.6.7", self.B)]
        out = self.go("--apply", max_changes=1)
        self.assertIn("UniFi: take the joins code off the notes of 2 devices (they have Hosts entries now)", out)
        self.assertIn(f"      Waage ({self.A})", out)
        self.assertEqual((self.note(self.A), self.note(self.B)), ("#x #nodns", ""))
        self.assertIn("Everything is in sync", self.go("--apply"))

    def test_key_refused_on_the_classic_api(self):
        # As a 403: the official API takes the key, so the other jobs go on.
        FakeUniFi.key_on_classic = False
        self.vlan(207, "Presse")
        out = self.go("--apply", vlans={"parents": ["ix0"]})
        self.assertIn("note: joins: not checked: UniFi GET rest/user: HTTP 401", out)
        self.assertIn("Presse", self.left())

    def test_bandwidth_profiles_unreadable(self):
        FakeUniFi.state["connected"] = [unifi_connected("c", self.C, "172.18.5.30")]
        FakeUniFi.classic_deny = {"/api/s/default/list/usergroup"}
        self.go("--apply")
        self.assertEqual(self.sent()[0][0], "3 devices without a Hosts entry")
        made = FakeUniFi.state["users"].pop()
        self.assertEqual((made["mac"], made["usergroup_id"]), (self.C, ""))                 # its Default profile
        for cls, name, err, rc in ((s.UniFiClassic, "usergroups", s.ApiError("gone away", 500), 0),
                                   (s.UniFiClassic, "usergroups", s.LoginError("gone away", 401), 0),
                                   (s.UniFiClassic, "usergroups", s.Unreachable("gone away"), 1),
                                   (s.UniFiOfficial, "device_macs", s.ApiError("gone away", 500), 1),
                                   (s.UniFiOfficial, "device_macs", s.Unreachable("gone away"), 1)):
            with self.subTest(name, err=err), mock.patch.object(cls, name, side_effect=err):
                FakeUniFi.state["users"] = [u for u in FakeUniFi.state["users"] if u["mac"] != self.C]
                self.assertEqual("error: joins: not checked: gone away" in self.go("--apply", rc=rc), rc == 1)

    def test_networks_unreadable(self):
        FakeUniFi.classic_deny = {"/api/s/default/rest/networkconf"}
        out = self.go("--apply", joins={"enabled": True, "exclude_networks": ["Hofladen"]})
        self.assertIn("joins: not checked: UniFi GET rest/networkconf: HTTP 403", out)
        self.assertEqual(self.sent(), [])
        self.assertIn("the names its clients carry are used", self.go("--apply"))
        self.assertEqual(len(self.sent()), 1)

    def test_a_network_this_run_renames(self):
        self.vlan(206, "Laden")
        self.go(vlans={"parents": ["ix0"]}, joins={"enabled": True, "exclude_networks": ["Laden"]})
        out = self.go("--apply", vlans={"parents": ["ix0"]}, joins={"enabled": True, "exclude_networks": ["Laden"]})
        self.assertNotIn("has no network", out)
        self.assertNotIn("tablet", self.sent()[0][1])

    def test_a_left_out_network_this_run_renames_is_said(self):
        self.vlan(206, "Laden")
        for excluded, new, cfg in (("hofladen", "Laden", {}), ("Standard", "Halle", {"default_name": "rename"})):
            joins, vlans = {"enabled": True, "exclude_networks": [excluded]}, {"parents": ["ix0"], **cfg}
            said = f"note: joins.exclude_networks: '{excluded}' becomes '{new}': write the new name there instead"
            for args in ((), ("--only", "vlans"), ("--apply",)):
                with self.subTest(excluded, args=args):
                    self.assertIn(said, self.go(*args, vlans=vlans, joins=joins))
        self.assertNotIn("becomes", self.go(vlans={"parents": ["ix0"]}, joins={"enabled": True, "exclude_networks": ["Laden"]}))

    def test_the_old_name_beside_the_new_one_is_said(self):
        # It would stop all messages once no network has it.
        self.vlan(206, "Laden")
        cfg = {"vlans": {"parents": ["ix0"]}, "joins": {"enabled": True, "exclude_networks": ["Hofladen", "Laden"]}}
        for args in ((), ("--apply",)):
            self.assertIn("'Hofladen' becomes 'Laden'", self.go(*args, **cfg))
        self.assertIn("UniFi has no network 'Hofladen'", self.go("--apply", **cfg))

    def test_left_out_networks_that_swap_their_names(self):
        self.vlan(205, "Hofladen")
        self.vlan(206, "Werkstatt")
        nets = [s.normalize_classic_network(n) for n in FakeUniFi.state["nets"]]
        plan = s.Plan(actions=[s.Action("vlans", "update", "", {"name": new, "ids": [uuid_for(key)]}, ref=uuid_for(key))
                               for key, new in (("w", "Hofladen"), ("g", "Werkstatt"))])
        for left_out, notes in ((["Werkstatt", "Hofladen"], 0), (["Werkstatt"], 1)):
            exclude = s.excluded_names({"exclude_networks": left_out})
            self.assertEqual(len(s.excluded_changed(exclude, nets, plan, lambda: {205, 206})), notes)

    def test_a_new_network_takes_a_left_out_ones_name(self):
        # The setting fits afterwards: both names are there.
        self.vlan(206, "Laden")
        self.vlan(207, "Hofladen")
        cfg = {"vlans": {"parents": ["ix0"]}, "joins": {"enabled": True, "exclude_networks": ["Hofladen", "Laden"]}}
        out = self.go("--apply", **cfg)
        self.assertIn("create Third-party Gateway network 'Hofladen' (VLAN 207)", out)
        self.assertNotIn("becomes", out)

    def test_a_new_network_takes_a_left_out_ones_name_with_its_number(self):
        # A lower number is planned first, while the old one still has the name.
        self.vlan(201, "Hofladen")
        self.vlan(206, "Laden")
        cfg = {"vlans": {"parents": ["ix0"]}, "joins": {"enabled": True, "exclude_networks": ["Hofladen", "Laden"]}}
        out = self.go("--apply", **cfg)
        self.assertIn("create Third-party Gateway network 'Hofladen (VLAN 201)'", out)
        self.assertNotIn("becomes", out)
        self.assertNotIn("becomes", self.go("--apply", **cfg))

    def test_a_left_out_name_another_network_takes_is_said(self):
        for api in ("nets", "onets"):
            FakeUniFi.state[api] = [n for n in FakeUniFi.state[api] if n["name"] != "Hofladen"]
        self.net("n", "Hofladen (VLAN 207)", 207)
        self.client("c", self.C, on="n", last_ip="172.18.7.7")
        for tag, name in ((205, "Werkstatt"), (207, "Hofladen")):
            self.vlan(tag, name)
        cfg = {"vlans": {"parents": ["ix0"], "rename": False, "delete_unused": True},
               "joins": {"enabled": True, "exclude_networks": ["hofladen"]}}
        out = self.go(**cfg)
        self.assertNotIn("no longer means", out)
        self.assertNotIn(f"      {self.C}", out)
        self.vlan(208, "Hofladen")
        note = ("note: joins.exclude_networks: 'hofladen' no longer means 'Hofladen (VLAN 207)', another network gets that name: "
                "add 'Hofladen (VLAN 207)' to leave it out too")
        both = {"joins": {"enabled": True, "exclude_networks": ["Hofladen", "Hofladen (VLAN 207)"]}}
        self.assertNotIn("no longer means", self.go(**{**cfg, **both}))
        guarded = self.go(**{**cfg, "vlans": dict(cfg["vlans"], dhcp_guard=["172.18.{vlan}.1"])})
        self.assertIn("UniFi: network VLAN 207: DHCP Guarding", guarded)                   # changed, but not renamed
        self.assertIn(note, guarded)
        out = self.go("--apply", **cfg)
        self.assertIn(note, out)
        self.assertIn(f"      {self.C}", out)
        self.assertNotIn("no longer means", self.go("--apply", **cfg))                     # once
        # Nor of a network this run deletes.
        FakeOPNsense.state["vlans"] = [v for v in FakeOPNsense.state["vlans"] if str(v["tag"]) != "207"]
        FakeUniFi.state["users"] = []
        self.client("a", self.A, on="w")
        self.connect("a", self.A, "w")
        for api in ("nets", "onets"):
            FakeUniFi.state[api] = [n for n in FakeUniFi.state[api] if n["name"] != "Hofladen"]
        out = self.go(**cfg)
        self.assertIn("delete network 'Hofladen (VLAN 207)'", out)
        self.assertNotIn("no longer means", out)

    def test_a_left_out_name_whose_network_gets_another_is_said(self):
        # 206 got the number 207, and OPNsense then calls 207 something else.
        self.net("n", "Hofladen (VLAN 207)", 207)
        self.vlan(205, "Werkstatt")
        self.vlan(207, "Laden")
        cfg = {"vlans": {"parents": ["ix0"]}, "joins": {"enabled": True, "exclude_networks": ["Hofladen"]}}
        note = "note: joins.exclude_networks: 'Hofladen' no longer means 'Hofladen (VLAN 207)', which becomes 'Laden': "
        self.assertIn(note + "add 'Laden' to leave it out too", self.go(**cfg))
        for api in ("nets", "onets"):
            FakeUniFi.state[api] = [n for n in FakeUniFi.state[api] if n["name"] != "Hofladen"]
        self.assertIn(note + "write 'Laden' there instead", self.go(**cfg))
        cfg["joins"]["exclude_networks"].append("Hofladen (VLAN 207)")
        out = self.go(**cfg)
        self.assertIn("'Hofladen (VLAN 207)' becomes 'Laden': write the new name there instead", out)
        self.assertNotIn("no longer means", out)                                           # one note is enough
        self.vlan(208, "Hofladen")
        cfg["joins"]["exclude_networks"] = ["Hofladen", "Laden"]
        self.assertNotIn("joins.exclude_networks", self.go(**cfg))

    def test_a_network_that_gives_up_its_name_in_this_run(self):
        # 206 got the number 204, and OPNsense gives 206 to another: 204's rename waits for the next run.
        self.net("n", "Hofladen (VLAN 204)", 204)
        self.client("c", self.C, on="n", last_ip="172.18.4.7")
        self.wifi("Lager", "n")
        for tag, name in ((204, "Hofladen"), (205, "Werkstatt"), (206, "Laden")):
            self.vlan(tag, name)
        out = self.go(joins={"enabled": True, "exclude_networks": ["Hofladen"]}, vlans={"parents": ["ix0"]},
                      wifi={"enabled": True, "networks": {"Lager": "Hofladen"}})
        self.assertIn("rename 'Hofladen' -> 'Laden'", out)
        self.assertNotIn(f"      {self.C}", out)
        self.assertNotIn("Wi-Fi 'Lager'", out)

    def test_the_old_name_left_only_on_a_network_with_its_number(self):
        self.net("n", "Hofladen (VLAN 207)", 207)
        self.vlan(206, "Laden")
        self.connect("k", "02:00:00:00:01:01", "w")
        cfg = {"vlans": {"parents": ["ix0"], "delete_unused": True},
               "joins": {"enabled": True, "exclude_networks": ["Hofladen", "Laden"]}}
        for args in ((), ("--apply",)):
            out = self.go(*args, **cfg)
            self.assertRegex(out, r"'Hofladen \(VLAN 207\)' .*Not deleted: joins.exclude_networks names it")
            self.assertNotIn("'Hofladen' becomes", out)
        self.assertNotIn("UniFi has no network", self.go("--apply", **cfg))
        self.assertIn("Hofladen (VLAN 207)", self.left())

    def test_a_left_out_network_gets_another_ones_name_with_its_number(self):
        nets = [s.normalize_classic_network(n) for n in FakeUniFi.state["nets"]]
        plan = s.Plan(actions=[s.Action("vlans", "create", "", {"name": "Hofladen", "vlan": 207}),
                               s.Action("vlans", "update", "", {"name": "Werkstatt (VLAN 206)", "ids": [uuid_for("g")]},
                                        ref=uuid_for("g"))])
        both = s.excluded_names({"exclude_networks": ["Werkstatt", "Hofladen"]})
        self.assertEqual(len(s.excluded_changed(both, nets, plan, lambda: {205, 206, 207})), 1)     # 'Werkstatt' is another
        self.assertEqual(s.excluded_changed(both, nets, plan, lambda: {206, 207}), [])              # OPNsense's is gone
        del plan.actions[0]                                         # now none has the old name afterwards
        self.assertEqual(len(s.excluded_changed(both, nets, plan, lambda: {206, 207})), 1)

    def test_code_goes_with_a_hosts_entry(self):
        self.go("--apply")
        FakeOPNsense.state["hosts"].append(opn_host("a", "waage", "172.18.5.20", self.A.upper()))
        self.assertIn("take the joins code off the note", self.go("--apply"))
        self.assertEqual(self.note(self.A), "#x #nodns")
        self.assertIn("Everything is in sync", self.go("--apply"))

    def test_code_goes_in_the_names_jobs_write(self):
        self.go("--apply")
        FakeOPNsense.state["hosts"].append(opn_host("a", "waage", "172.18.5.20", self.A))
        self.go("--apply", names={"clear_names": True})
        users = {u["mac"]: u for u in FakeUniFi.state["users"]}
        self.assertEqual(users[self.A]["name"], "waage")
        self.assertNotIn(s.SEEN_MARK, users[self.A]["note"])
        self.assertIn(s.HOST_MARK, users[self.A]["note"])                         # the other job's code stays
        self.assertIn("#x #nodns", users[self.A]["note"])
        self.assertIn("Everything is in sync", self.go("--apply", names={"clear_names": True}))

    def test_a_note_edited_while_the_names_job_writes(self):
        # Its write has no note, so the code comes off the note as it is by then.
        self.go("--apply")
        FakeOPNsense.state["hosts"].append(opn_host("a", "waage", "172.18.5.20", self.A))
        write = s.UniFiClassic.update_client

        def edited_first(classic, ref, fields):
            if "name" in fields:
                user = next(u for u in FakeUniFi.state["users"] if u["_id"] == ref)
                user["note"] = f"#neu unifi-seen:{s.seen_code(self.A)}"
            return write(classic, ref, fields)
        with mock.patch.object(s.UniFiClassic, "update_client", edited_first):
            self.go("--apply", names={})
        self.assertEqual(self.note(self.A), "#neu")

    def test_a_code_unifi_does_not_take_off_stops_nothing(self):
        self.go("--apply")
        FakeOPNsense.state["hosts"] += [opn_host("a", "waage", "172.18.5.20", self.A),
                                        opn_host("b", "tablet", "172.18.6.7", self.B)]
        write = s.UniFiClassic.update_client
        for status, rc in ((400, 0), (500, 1)):
            def refused(classic, ref, fields, status=status):
                if ref == uuid_for("a"):
                    raise s.ApiError("no such client", status)
                return write(classic, ref, fields)
            with self.subTest(status=status), mock.patch.object(s.UniFiClassic, "update_client", refused):
                out = self.go("--apply", rc=rc)
                self.assertEqual(f"warning: UniFi didn't change the note of {self.A}; left as is" in out, rc == 0)
                self.assertNotIn(s.SEEN_MARK, self.note(self.B))

    def test_what_counts_as_made_of_the_codes_taken_off(self):
        # As planned but gone meanwhile: done. One taken off, then an error: made, though the run fails.
        # made: a.made as drop_codes leaves it; apply then takes what it returns.
        macs = [self.A, self.B]
        for notes, errors, want, made in ((("", ""), (), True, False), (("CODE", ""), (400,), False, False),
                                          (("CODE", "CODE"), (400, None), True, True), (("CODE", "CODE"), (None, 500), None, True)):
            with self.subTest(notes=notes, errors=errors):
                a = s.Action("joins", "note", "x", {"macs": macs})
                clients = {mac: {"_id": mac, "mac": mac, "note": note} for mac, note in zip(macs, notes, strict=True)}
                classic = mock.Mock()
                classic.update_client.side_effect = [status and s.ApiError("no", status) for status in errors]
                with mock.patch.object(s, "clients_by_mac", return_value=clients), mock.patch.object(s, "say"), \
                        mock.patch.object(s, "SEEN_MARK_RE", re.compile("CODE")):
                    if want is None:
                        self.assertRaises(s.ApiError, s.drop_codes, a, classic)
                    else:
                        self.assertIs(s.drop_codes(a, classic), want)
                self.assertIs(a.made, made)

    def test_what_counts_as_made(self):
        def made(rc=0):
            self.go("--apply", rc=rc)
            return [(a.op, a.made) for a in self.plan.actions]
        def refused(classic, ref, fields):
            raise s.ApiError("no such client", 400)
        with mock.patch.object(s.UniFiClassic, "update_client", refused):
            self.assertEqual(made(rc=1), [("send", True)])                        # the message is out, the code isn't written
        self.go("--apply")
        FakeOPNsense.state["hosts"].append(opn_host("a", "waage", "172.18.5.20", self.A))
        with mock.patch.object(s.UniFiClassic, "update_client", refused):
            self.assertEqual(made(), [("update", False)])
        self.assertEqual(made(), [("update", True)])

    def test_a_copied_code_does_not_count(self):
        FakeUniFi.state["users"][1]["note"] = f"tisch unifi-seen:{s.seen_code(self.A)}"
        self.go("--apply")
        self.assertIn("tablet", self.sent()[0][1])
        self.assertEqual(self.note(self.B), f"tisch unifi-seen:{s.seen_code(self.B)}")

    def test_aliases_job_reads_no_tag_in_the_code(self):
        self.go("--apply", aliases={"enabled": True})
        before = [dict(a) for a in FakeOPNsense.state["aliases"]]
        self.go("--apply", aliases={"enabled": True})
        self.assertEqual(FakeOPNsense.state["aliases"], before)
        self.assertEqual(s.tags_of(f"a {s.SEEN_MARK}{s.seen_code(self.A)}"), [])

    def test_unifi_devices_are_not_told_of(self):
        FakeUniFi.state["devices"] = [{"mac": self.B, "name": "Antenne"}]
        self.go("--apply")
        self.assertEqual(self.sent()[0][0], "New device without a Hosts entry")
        FakeUniFi.official_deny = {"devices"}
        self.client("c", self.C)
        self.assertIn("own devices not read, so no message", self.go("--apply"))
        self.assertEqual(self.sent(), [])
        FakeUniFi.state["users"] = [u for u in FakeUniFi.state["users"] if u["mac"] == self.A]     # told of: nothing new
        self.assertNotIn("own devices", self.go("--apply"))

    def test_one_note_refused_the_others_are_marked(self):
        self.client("c", self.C, on="w")
        write = s.UniFiClassic.update_client

        def refuse_the_first(classic, client_id, fields):
            if client_id == uuid_for("b"):
                raise s.ApiError("not this one", 400)
            write(classic, client_id, fields)
        with mock.patch.object(s.UniFiClassic, "update_client", refuse_the_first):
            self.assertIn("1 device told of but not marked in UniFi", self.go("--apply", rc=1))
        self.assertTrue(self.sent()[0][1].startswith("tablet"))
        self.assertEqual([s.SEEN_MARK in (self.note(mac) or "") for mac in (self.A, self.B, self.C)], [True, False, True])
        self.go("--apply")
        self.assertEqual(self.sent(), [("New device without a Hosts entry", f"tablet ({self.B}), 172.18.6.7, Hofladen")])

    def test_a_connected_device_without_a_record_gets_one(self):
        FakeUniFi.state["users"] = FakeUniFi.state["users"][2:]
        FakeUniFi.state["connected"] = [unifi_connected("c", self.C, "172.18.5.30", network="Werkstatt",
                                                        network_id=uuid_for("w"))]
        self.go("--apply")
        self.assertEqual(self.sent(), [("New device without a Hosts entry", f"{self.C}, 172.18.5.30, Werkstatt")])
        new = FakeUniFi.state["users"][-1]
        self.assertEqual((new["mac"], new["note"], new.get("name")), (self.C, f"unifi-seen:{s.seen_code(self.C)}", None))
        self.assertEqual(new["usergroup_id"], uuid_for("g1"))
        self.go("--apply")
        self.assertEqual(self.sent(), [])

    def test_the_message_as_ntfy_gets_it(self):
        self.client("c", self.C, on="w", hostname="ph\x1bone\n2")
        self.go("--apply")
        [(_, headers, text)] = FakeAlerts.got
        self.assertIn(f"ph?one?2 ({self.C}), no address known, Werkstatt", text)
        self.assertEqual(text.count("\n"), 2)
        self.assertEqual(headers["Tags"], "new")

    def test_the_cut_counts_bytes(self):
        text = s.message_text(["é" * 90] * 40)
        self.assertLess(len(text.encode()), 4096)
        kept = text.count("\n")
        self.assertIn(f"... and {40 - kept} more", text)

    def test_long_list_is_cut(self):
        for i in range(120):
            self.client(f"n{i}", f"02:00:00:01:00:{i:02x}", on="w", name=f"Gerät {i}", last_ip=f"172.18.7.{i}")
        out = self.go("--apply", max_changes=5)                      # one message is one change
        [(title, text)] = self.sent()
        self.assertEqual(title, "122 devices without a Hosts entry")
        self.assertLess(len(text.encode()), 4096)
        kept = text.count("\n")
        self.assertIn(f"... and {122 - kept} more", text)
        self.assertIn("Gerät 119", out)
        self.assertEqual(sum(s.SEEN_MARK in (u.get("note") or "") for u in FakeUniFi.state["users"]), 122)

    def test_empty_hosts_or_clients_send_nothing(self):
        FakeOPNsense.state["hosts"] = []
        self.assertIn("every device would be new: no message", self.go("--apply"))
        # A name alone, where another DHCP server gives the addresses: no device is told apart by it.
        FakeOPNsense.state["hosts"] = [opn_host("t", "tor", "172.18.5.30", "")]
        self.assertIn("joins: no Dnsmasq Hosts entry has a MAC address, so every device would be new: no message", self.go("--apply"))
        self.assertEqual((self.note(self.A), self.note(self.B)), ("#x #nodns", None))
        FakeOPNsense.state["hosts"] = [opn_host("k", "kasse", "172.18.5.9", "02:00:00:00:01:01")]
        FakeUniFi.state["users"] = []
        self.assertIn("UniFi returned no clients at all", self.go("--apply", rc=1))
        self.assertEqual([title for title, _ in self.sent() if "Hosts entry" in title], [])

    def test_refusals(self):
        FakeOPNsense.deny = {"dnsmasq/settings/search_host"}
        self.assertIn("note: joins: not checked: OPNsense", self.go("--apply"))
        FakeOPNsense.deny, FakeUniFi.roles = set(), {"key": "", "login": ""}         # its rights aren't told
        FakeUniFi.classic_deny = {f"/api/s/default/upd/user/{uuid_for(k)}" for k in "ab"}
        out = self.go("--apply", rc=1)
        self.assertIn("2 devices told of but not marked in UniFi", out)
        # Refused once, the next would be too: one try (an admin's failed sign-ins can lock it out).
        self.assertEqual(len([c for c in FakeUniFi.classic_calls if "/upd/user/" in c[1]]), 1)

    def test_self_hosted(self):
        self.self_hosted()
        self.go("--apply")
        self.assertEqual(len(self.sent()), 1)
        self.assertIn(s.SEEN_MARK, self.note(self.B))


class NamesNetworks(unittest.TestCase):
    def test_a_lease_where_the_network_goes_by_its_name(self):
        # vlan_on is read for a device whose VLAN is known; the next one's may not be.
        entries = [("saege", ["172.22.1.5"]), ("saege-alt", ["172.23.1.5"])]
        leases = [opn_lease("172.22.1.9", "02:00:00:00:04:02", "", "vlan0205", "Werkstatt"),
                  opn_lease("172.23.1.9", "02:00:00:00:04:03", "", "vlan0206", None)]
        self.assertEqual(s.name_where_leased(entries, "02:00:00:00:04:01", "Werkstatt", leases, vlan_on={"vlan0205": 205}), "saege")
        # A client without a network: not the one without a name.
        self.assertIsNone(s.network_seen({}, [{"id": "x", "name": "", "vlan": 205, "raw": {}}]))

    def test_a_network_renamed_since_the_device_was_seen(self):
        mac, other = "02:00:00:00:04:01", "02:00:00:00:04:02"
        hosts = [opn_host("h1", "saege", "172.22.1.5", mac), opn_host("h2", "saege-alt", "172.23.1.5", mac)]
        nets = [{"id": "d", "name": "Halle", "vlan": None, "raw": {}}, {"id": "w", "name": "Werkstatt", "vlan": 205, "raw": {}}]
        leases = [opn_lease("172.22.1.9", other, "", "ix0", "Halle"), opn_lease("172.23.1.9", other, "", "vlan0205", "Werkstatt")]
        for old in "Standard", "Werkstatt":
            with self.subTest(old):
                p = s.plan_names_to_unifi(hosts, [unifi_client("c1", mac, last_connection_network_id="d",
                                                               last_connection_network_name=old)], [], {},
                                          leases=lambda: leases, nets=lambda: nets)
                self.assertEqual([a.payload["name"] for a in p.actions], ["saege"])

    def test_networks_and_vlans_are_read_once_and_only_for_leases(self):
        macs = "02:00:00:00:04:01", "02:00:00:00:04:02"
        hosts = [opn_host(name + mac[-1], name, ip, mac) for mac in macs
                 for name, ip in (("saege", "172.22.1.5"), ("saege-alt", "172.23.1.5"))]
        clients = [unifi_client(mac, mac, last_connection_network_id="w") for mac in macs]
        for leases, reads in ([], 0), ([opn_lease("172.22.1.9", "02:00:00:00:04:03", "", "vlan0205")], 1):
            nets = mock.Mock(return_value=[{"id": "w", "name": "Werkstatt", "vlan": 205, "raw": {}}])
            opn_vlans, its = mock.Mock(return_value=[]), mock.Mock(return_value=leases)
            with self.subTest(reads=reads):
                s.plan_names_to_unifi(hosts, clients, [], {}, leases=its, nets=nets, opn_vlans=opn_vlans)
                self.assertEqual((its.call_count, nets.call_count, opn_vlans.call_count), (1, reads, reads))

    def test_a_failed_read_names_no_device(self):
        # By the interface's name it would get the other one, for good. A right it lacks is no failed read.
        mac, other = "02:00:00:00:04:01", "02:00:00:00:04:02"
        hosts = [opn_host("h1", "saege", "172.22.1.5", mac), opn_host("h2", "saege-alt", "172.23.1.5", mac)]
        clients = [unifi_client("c1", mac, name="saege", last_connection_network_id="w", last_connection_network_name="Werkstatt")]
        leases = [opn_lease("172.23.1.7", mac, "", "vlan0206", "Lager"), opn_lease("172.22.1.9", other, "", "vlan0205", "Halle")]
        nets = [{"id": "w", "name": "Werkstatt", "vlan": 205, "raw": {}}]
        vlans = [opn_vlan("o205", "ix0", "205", ""), opn_vlan("o206", "ix0", "206", "")]
        skipped = f"{mac}: several OPNsense Hosts entries with different names; skipped"
        for error, renamed in ((None, False), (s.ApiError("HTTP 500", 500), False), (s.Unreachable("no answer"), False),
                               (s.LoginError("refused", 403), False), (s.ApiError("HTTP 403", 403), True),
                               (s.KeyRefused("refused", 401), True)):
            for what in ("UniFi networks", "OPNsense VLANs") if error else ("UniFi networks",):
                with self.subTest(what, error=error):
                    fails = {"nets" if what == "UniFi networks" else "opn_vlans": mock.Mock(side_effect=error)} if error else {}
                    p = s.plan_names_to_unifi(hosts, clients, [], {}, leases=lambda: leases,
                                              **{"nets": lambda: nets, "opn_vlans": lambda: vlans, **fails})
                    self.assertEqual([a.payload["name"] for a in p.actions], ["saege-alt"] if renamed else [])
                    self.assertEqual(any(n.startswith(skipped) for n in p.notes), not renamed)
                    self.assertEqual(any(n.startswith(f"{what} not read, so wired devices with several names")
                                         and n.endswith(f" are skipped: {error}") for n in p.notes), bool(error) and not renamed)
                    self.assertEqual(f"{what} not read, so for wired devices with several names OPNsense's interface names tell the "
                                     f"network: {error}" in p.notes, renamed)

    def test_unread_vlans_skip_only_the_devices_on_one(self):
        macs = "02:00:00:00:04:01", "02:00:00:00:04:02", "02:00:00:00:04:03"
        hosts = [opn_host(name + mac[-1], name + mac[-1], ip, mac) for mac in macs
                 for name, ip in (("saege", "172.22.1.5"), ("fraese", "172.23.1.5"))]
        clients = [unifi_client(mac, mac, last_connection_network_id=net) for mac, net in zip(macs, "dwd", strict=True)]
        nets = [{"id": "d", "name": "Standard", "vlan": None, "raw": {}}, {"id": "w", "name": "Werkstatt", "vlan": 205, "raw": {}}]
        p = s.plan_names_to_unifi(hosts, clients, [], {}, leases=lambda: [opn_lease("172.22.1.7", mac, "", "ix0", "LAN") for mac in macs],
                                  nets=lambda: nets, opn_vlans=mock.Mock(side_effect=s.ApiError("HTTP 500", 500)))
        self.assertEqual([a.payload["name"] for a in p.actions], ["saege1", "saege3"])
        self.assertIn("OPNsense VLANs not read, so wired devices with several names on a VLAN are skipped: HTTP 500", p.notes)

    def test_a_lease_in_a_network_that_is_not_a_24(self):
        mac = "02:00:00:00:04:01"
        entries, leases = [("saege", ["172.22.1.5"]), ("saege-alt", ["172.23.1.5"])], [
            opn_lease("172.22.200.9", mac, "", "vlan0205", "Werkstatt")]
        self.assertIsNone(s.name_where_leased(entries, mac, "Werkstatt", leases))
        hosts = [opn_host(name, name, ips[0], mac) for name, ips in entries]
        for seen in {"last_connection_network_name": "Werkstatt"}, {"last_ip": "172.22.200.9"}:    # by its lease, its address
            with self.subTest(seen=seen):
                p = s.plan_names_to_unifi(hosts, [unifi_client("c1", mac, **seen)], [], {"networks": ["172.22.0.0/16"]},
                                          leases=lambda: leases)
                self.assertEqual([a.payload["name"] for a in p.actions], ["saege"])

    def test_a_network_that_is_not_a_24(self):
        entries = [("saege", ["172.22.1.5"]), ("saege-alt", ["172.23.1.5"])]
        self.assertIsNone(s.name_where_seen(entries, "172.22.200.9"))
        self.assertEqual(s.name_where_seen(entries, "172.22.200.9", ["172.22.0.0/16"]), "saege")
        # The smallest listed one that holds the address; two halves of a /24.
        halves = [("a", ["172.24.3.5"]), ("b", ["172.24.3.200"])]
        self.assertIsNone(s.name_where_seen(halves, "172.24.3.9"))
        self.assertEqual(s.name_where_seen(halves, "172.24.3.9", ["172.24.0.0/16", "172.24.3.0/25", "172.24.3.128/25"]), "a")

    def test_bad_values(self):
        for value in ("172.22.0.0/33", "Halle", "172.22.1.5/16", 5, "172.22.1.5", "2001:db8:5::/48"):
            with self.assertRaises(s.ConfigError) as ctx:
                s.check_config({"names": {"networks": [value]}, "opnsense": {"url": "https://a", "key": "k", "secret": "s"},
                                "unifi": {"url": "https://b", "api_key": "k"}})
            self.assertIn("is not an IPv4 network", str(ctx.exception))


class KeyRefusedForOneList(Shapes):
    """An API key UniFi refuses for its classic list of networks only, beside an old admin password."""

    def setUp(self):
        super().setUp()
        self.vlan(206, "Hofladen")
        self.net("g", "Hofladen", 206)
        self.net("w", "Werkstatt", 205)                     # one OPNsense doesn't have: what uses it is read
        self.client("k", "02:00:00:00:01:01", on="w", last_ip="172.18.5.9")
        self.client("c", "02:00:00:00:03:03", on="g", last_ip="172.18.6.8")
        FakeUniFi.classic_deny = {"/api/s/default/rest/networkconf"}
        self.cfg.update(names={}, unifi={"url": self.u_url, "api_key": "key", "username": "u", "password": "old"})

    def test_the_run_goes_on_with_the_key(self):
        out = self.go("--apply")
        self.assertIn("UniFi login failed", out)
        self.assertEqual(FakeUniFi.state["users"][0]["name"], "kasse")
        self.assertIn("Everything is in sync", self.go("--apply"))

    def test_joins_fails_once_the_other_changes_are_made(self):
        cfg = {"joins": {"enabled": True}, "alerts": {"ntfy_url": self.a_url + "/t"}}
        self.assertIn("error: joins: not checked: UniFi login failed", self.go("--apply", rc=1, **cfg))
        self.assertEqual(FakeUniFi.state["users"][0]["name"], "kasse")
        # --check says it before; where the run only notes it, so does --check.
        out = self.go("--check", rc=1, **cfg)
        self.assertRegex(out, r"FAIL  UniFi: can't read networks \(classic API\): UniFi login failed.* -> check UNIFI_USER and UNIFI_PASS")
        self.assertNotIn("refused the API key (HTTP", out)
        self.cfg["unifi"] = {"url": self.u_url, "api_key": "key"}
        self.assertIn("note  joins: UniFi's networks not read, so the names its clients carry are used", self.go("--check", **cfg))
        self.assertIn("so the names its clients carry are used", self.go("--apply", **cfg))


class CheckNew(Shapes):
    def setUp(self):
        super().setUp()
        self.vlan(205, "Werkstatt")
        self.net("w", "Werkstatt", 205)
        self.client("k", "02:00:00:00:01:01", on="w")
        self.cfg.update(vlans={"parents": ["ix0"], "default_name": "rename", "delete_unused": True},
                        joins={"enabled": True, "exclude_networks": ["Werkstatt"]}, alerts={"ntfy_url": self.a_url + "/t"},
                        wifi={"enabled": True, "networks": {"Büro": "Standard"}})

    def test_all_readable(self):
        out = self.go("--check")
        for said in ("the interface on ix0 is 'Halle'", "Wi-Fi names readable", "what uses a network readable",
                     "networks (classic API) readable", "port profiles readable", "connected clients readable",
                     "UniFi's own devices readable", "networks readable", "client notes"):
            self.assertIn(said, out)
        self.assertEqual(FakeAlerts.got, [])

    def test_default_card_without_a_lease(self):
        # joins goes by it, also with default_name off.
        FakeOPNsense.state["leases"] = [opn_lease("192.0.2.21", "02:00:00:00:01:01", "", device, "") for device in ("ix0", "vlan0205")]
        note = "note  vlans.default_card: no IPv4 lease in OPNsense is on {}; check it: joins goes by that card\n"
        for card, enabled, joins, said in (("ix9", False, True, True), ("ix9", True, True, True), ("ix0", False, True, False),
                                           ("", False, True, False), ("ix9", True, False, False)):
            with self.subTest(card=card, enabled=enabled, joins=joins):
                vlans = {"parents": ["ix0"], "enabled": enabled, "default_card": card}
                self.assertEqual(note.format(card) in self.go("--check", vlans=vlans, joins={"enabled": joins}, names={}), said)
        # The only one in parents, without the setting: not when it can carry just VLANs.
        both = FakeOPNsense.state["leases"]
        for card, leases, said in ("", both, True), ("", both[1:], False), ("ix9", both[1:], True):
            FakeOPNsense.state["leases"] = leases
            with self.subTest(card=card, leases=len(leases), said=said):
                vlans = {"parents": ["ix9"], "enabled": False, "default_card": card}
                self.assertEqual(note.format("ix9") in self.go("--check", vlans=vlans), said)
        for leases in [], [{}]:                                                    # no lease tells nothing
            FakeOPNsense.state["leases"] = leases
            self.assertNotIn("default_card", self.go("--check", vlans={"parents": ["ix0"], "default_card": "ix9"}))

    def test_leases_that_cannot_be_read(self):
        lost, cut = "leases not read (HTTP 500)", "leases not read (cut off (README, Requirements))"
        note = f"note  OPNsense: {lost}: the names and joins jobs can need them\n"
        old, off = {"direction": "unifi_to_opnsense"}, {"enabled": False}
        for names, joins, error, said in (
                ({}, False, None, note), (off, True, None, note), (off, False, None, ""), (old, False, None, f"FAIL  OPNsense: {lost} -> try again\n"),
                (old, True, s.ApiError("cut off (README, Requirements)"), f"FAIL  OPNsense: {cut} -> see README, Requirements\n"),
                (old, False, s.ApiError("HTTP 404", 404), "FAIL  OPNsense: leases not read (HTTP 404) -> needs OPNsense 25.7+\n")):
            with self.subTest(names=names, joins=joins, error=error), \
                    mock.patch.object(s.OPNsense, "leases", side_effect=error or s.ApiError("HTTP 500", 500)):
                out = self.go("--check", rc=int(said.startswith("FAIL")), names=names, joins={"enabled": joins})
                self.assertEqual("".join(line for line in out.splitlines(True) if "leases" in line), said)
        # One right covers the Hosts entries and the leases: one FAIL.
        FakeOPNsense.deny = {"dnsmasq/settings/search_host", "dnsmasq/leases/search"}
        for names in {}, old:
            with self.subTest(names=names, refused=True):
                out = self.go("--check", rc=1, names=names)
                self.assertEqual([line for line in out.splitlines() if "Dnsmasq" in line or "leases" in line],
                                 [f'FAIL  OPNsense: the API user lacks "{s.OPN_PROBES["names"][1]}" -> {s.OPN_RIGHT_TODO}'])

    def test_no_card_known_for_the_leases(self):
        for devices, parents, card, said in (
                (("ix0", "ix3"), ["ix0", "ix1"], "", True), (("ix0", "ix3"), [], "", True),
                (("ix0", "vlan0205"), ["ix0", "ix1"], "", False),                  # only one that is no VLAN's
                (("ix0", "ix3"), ["ix0", "ix1"], "ix0", False), (("ix0", "ix3"), ["ix0"], "", False)):
            FakeOPNsense.state["leases"] = [opn_lease("192.0.2.21", "02:00:00:00:01:01", "", device, "") for device in devices]
            FakeOPNsense.state["leases"].append(opn_lease("2001:db8::21", "02:00:00:00:01:01", "", "ix5", ""))      # joins uses none
            with self.subTest(devices=devices, parents=parents, card=card):
                out = self.go("--check", vlans={"parents": parents, "default_card": card})
                self.assertEqual([line for line in out.splitlines() if "default_card" in line], [f"note  {s.NO_CARD}"] * said)
        self.assertNotIn("default_card", self.go("--check", vlans={"parents": []}, joins={"enabled": False}))

    def test_what_uses_a_network_is_asked_of_one_that_can_be_deleted(self):
        # UniFi can't say it of its default network, and no run asks.
        asked = lambda: [p for _, p in FakeUniFi.official_calls if p.endswith("/references")]
        self.go("--check")
        self.assertEqual(len(asked()), 1)
        self.assertIn(uuid_for("w official"), asked()[0])
        FakeUniFi.official_calls.clear()
        FakeUniFi.state["onets"][1]["management"] = "GATEWAY"                     # none that can be deleted
        self.assertNotIn("what uses a network", self.go("--check"))
        self.assertEqual(asked(), [])

    def test_a_network_unifi_says_nothing_of_is_no_fail(self):
        # Network 11.1.56 and 11.1.58 answer 500 for some networks, always the same ones: a run keeps those.
        self.net("l", "Lager", 206)
        FakeUniFi.state["silent"] = [uuid_for("w official")]
        self.assertIn("ok    UniFi: what uses a network readable", self.go("--check"))
        FakeUniFi.state["silent"].append(uuid_for("l official"))
        out = self.go("--check")
        self.assertIn("note  UniFi: can't tell what uses its networks, so vlans.delete_unused deletes none: UniFi official API", out)
        self.assertNotIn("what uses a network readable", out)

    def test_each_refusal_fails(self):
        for opn, off, classic, said in ((("interfaces/vlan_settings/get_item",), (), (), "FAIL  OPNsense"),
                                        ((), ("broadcasts",), (), "can't read Wi-Fi names"),
                                        ((), ("references",), (), "can't read what uses a network"),
                                        ((), ("devices",), (), "can't read UniFi's own devices"),
                                        ((), (), ("stat/sta",), "can't read connected clients"),
                                        ((), (), ("rest/networkconf",), "can't read networks (classic API)")):
            with self.subTest(said):
                FakeOPNsense.deny, FakeUniFi.official_deny = set(opn), set(off)
                FakeUniFi.classic_deny = {"/api/s/default/" + p for p in classic}
                self.assertIn(said, self.go("--check", rc=1))

    def test_no_classic_networks_at_all(self):
        # A bad answer: what the runs say of it is said here too.
        cfg = {"vlans": {"enabled": False}, "wifi": {"enabled": False}}
        with mock.patch.object(s.UniFiClassic, "networks", return_value=[]):
            for args in ((), ("--check",)):
                self.assertIn("UniFi has no network 'Werkstatt'", self.go(*args, **cfg))

    def test_what_to_do_about_each_unread_list(self):
        for err, todo in ((s.Unreachable("timed out"), "try again"), (s.ApiError("HTTP 500", 500), "try again"),
                          (s.ApiError("HTTP 502", 502), "try again in a few minutes"),
                          (s.KeyRefused("refused", 401), "check the rights of the key or admin"),
                          (s.ApiError("HTTP 403", 403), "check the rights of the key or admin"),
                          (s.ApiError("HTTP 401", 401), "check the rights of the key or admin"),
                          (s.ApiError("HTTP 404", 404), "try again"),
                          (s.LoginError("no", 429), "wait a few minutes, then try again")):
            with self.subTest(err), mock.patch.object(s.UniFiClassic, "connected_clients", side_effect=err):
                self.assertIn(f"FAIL  UniFi: can't read connected clients: {err} -> {todo}\n", self.go("--check", rc=1))

    def test_a_job_switched_off_is_said_when_it_was_asked_for(self):
        off = {"vlans": {"enabled": False}}
        self.assertNotIn("switched off in the config", self.go(**off))
        self.assertIn("note: switched off in the config, skipped: vlans\n", self.go("--only", "vlans,joins", **off))

    def test_a_config_of_the_two_servers_alone(self):
        for args in (), ("--apply",), ("--check",):
            with self.subTest(args):
                code, out, err = self.run_main({k: self.cfg[k] for k in ("opnsense", "unifi")}, *args)
                self.assertEqual((code, err), (0, ""), out)

    def test_a_config_without_vlans(self):
        cfg = {k: v for k, v in self.cfg.items() if k != "vlans"}
        cfg["joins"] = {"enabled": True}                                        # nothing left out: it needs the leases too
        self.client("neu", "02:00:5e:00:53:09", last_ip="192.0.2.9")
        FakeOPNsense.state["hosts"].append(opn_host("a", "kasse-alt", "172.18.6.9", "02:00:00:00:01:01"))   # two names: by its network
        FakeOPNsense.state["leases"] = [opn_lease("172.18.6.8", "02:00:5e:00:53:08", "", "vlan0205", "Werkstatt")]
        for direction in "opnsense_to_unifi", "unifi_to_opnsense":
            with self.subTest(direction):
                FakeOPNsense.calls = []
                names = {"enabled": True, "direction": direction}
                code, out, err = self.run_main(dict(cfg, names=names), "--only", "names,joins")
                self.assertEqual((code, err), (0, ""), out)
                self.assertEqual("name 02:00:00:00:01:01 'kasse-alt'" in out, direction == "opnsense_to_unifi", out)
                for path in "dnsmasq/settings/search_host", "dnsmasq/leases/search":         # each list once, whatever reads it
                    self.assertEqual(len([c for c in FakeOPNsense.calls if path in c[1]]), 1, path)

    def test_a_job_that_is_off_needs_no_vlans(self):
        off = {"enabled": False}
        FakeOPNsense.deny = {"interfaces/vlan_settings/search_item"}
        self.assertNotIn("joins and wifi jobs", self.go(
            "--check", vlans=off, joins=off, wifi=dict(off, networks={"Büro": "Standard"}), aliases={"enabled": True}))

    def test_wifi_alone(self):
        off = {"enabled": False}
        cfg = {"vlans": off, "joins": off}
        self.assertIn("UniFi: networks readable", self.go("--check", **cfg))
        FakeUniFi.official_deny = {"networks"}
        self.assertIn("can't read networks", self.go("--check", rc=1, **cfg))
        FakeUniFi.official_deny = set()
        opn = dict(self.cfg["opnsense"], key="env:NOT_SET_HERE")                    # each run reads it too
        self.assertIn("NOT_SET_HERE, which is not set", self.go("--check", rc=1, **cfg, opnsense=opn))

    def test_one_option_alone(self):
        # With several on, the reads of one hide what another lacks.
        off = {"enabled": False}
        rename, delete = ({"vlans": {"parents": ["ix0"], **more}} for more in ({"default_name": "rename"}, {"delete_unused": True}))
        joins, left_out = ({"vlans": off, "joins": {"enabled": True, **more}} for more in ({}, {"exclude_networks": ["Werkstatt"]}))
        for on, official, classic, what in ((rename, "", "rest/networkconf", "networks (classic API)"),
                                            (delete, "", "rest/networkconf", "networks (classic API)"),
                                            (delete, "", "rest/portconf", "port profiles"),
                                            (delete, "", "stat/sta", "connected clients"),
                                            (delete, "broadcasts", "", "Wi-Fi names"),
                                            (delete, "references", "", "what uses a network"),
                                            (joins, "", "stat/sta", "connected clients"),
                                            (joins, "devices", "", "UniFi's own devices"),
                                            (left_out, "", "rest/networkconf", "networks (classic API)")):
            with self.subTest(on=on, what=what):
                FakeUniFi.official_deny, FakeUniFi.classic_deny = {official}, {"/api/s/default/" + classic}
                self.assertIn(f"FAIL  UniFi: can't read {what}", self.go("--check", rc=1, **{"joins": off, "wifi": off, **on}))

    def test_names_alone_read_the_connected_clients(self):
        # As their runs do; the old direction and the aliases job don't.
        FakeUniFi.classic_deny = {"/api/s/default/stat/sta"}
        off = {"enabled": False}
        for names, aliases, rc in (({}, off, 1), ({"direction": "unifi_to_opnsense"}, off, 0), (off, {"enabled": True}, 0)):
            with self.subTest(names=names):
                cfg = {"vlans": off, "joins": off, "wifi": off, "names": names, "aliases": aliases}
                out = self.go("--check", rc=rc, **cfg)
                self.assertEqual("FAIL  UniFi: can't read connected clients" in out, rc == 1)
                self.go(rc=rc, **cfg)

    def test_no_job_needs_the_bandwidth_profiles(self):
        # A client is added without one just as well.
        FakeUniFi.classic_deny = {"/api/s/default/list/usergroup"}
        off = {"enabled": False}
        self.go("--check")                                                      # joins with the others
        for names in ({}, {"create_missing": False, "clear_names": True}, {"create_missing": False}):
            with self.subTest(names=names):
                cfg = {"vlans": off, "joins": off, "wifi": off, "names": names}
                self.go("--check", **cfg)
                FakeUniFi.classic_calls.clear()
                self.go(**cfg)
                self.assertEqual(("GET", "/api/s/default/list/usergroup") in FakeUniFi.classic_calls,
                                 names != {"create_missing": False})                           # no use for them: not read

    def test_the_local_admins_right_to_rename(self):
        # The key is refused on the classic API, which alone can rename the default network.
        FakeUniFi.key_on_classic, FakeUniFi.roles = False, {"key": "admin", "login": "readonly"}
        cfg = {"unifi": {"url": self.u_url, "api_key": "key", "username": "u", "password": "p"}, "joins": {}}
        self.assertIn("the local admin is read-only", self.go("--check", rc=1, **cfg))
        FakeUniFi.roles = {"key": "admin", "login": "admin"}
        self.assertIn("can change the default network's name (signed in with username/password)", self.go("--check", **cfg))

    def test_a_left_out_network_unifi_does_not_have(self):
        self.vlan(207, "Presse")
        FakeOPNsense.state["vlans"][0]["descr"] = "Montage"
        said = "note  joins: UniFi has no network 'Werkstadt' (joins.exclude_networks)"
        # The names it has and those the vlans job will give: a rename, a new network, the default network's.
        for name in ("Werkstadt", "werkstatt", "Montage", "Presse", "Halle"):
            with self.subTest(name):
                out = self.go("--check", joins={"enabled": True, "exclude_networks": [name]})
                self.assertEqual((said in out, "has no network" in out), (name == "Werkstadt",) * 2)
        off = {"vlans": {"enabled": False}, "joins": {"enabled": True, "exclude_networks": ["Presse"]}}
        self.assertIn("UniFi has no network 'Presse'", self.go("--check", **off))
        self.self_hosted()
        self.assertIn("UniFi has no network 'Presse'", self.go("--check", **off))
        self.assertNotIn("has no network", self.go("--check", joins=off["joins"]))
        # A list that can't be read has a FAIL line: what it would hold isn't known.
        FakeOPNsense.deny = {"interfaces/vlan_settings/search_item"}
        self.assertNotIn("has no network", self.go("--check", rc=1, joins=off["joins"]))

    def test_the_vlans_job_reads_the_networks(self):
        off = {"enabled": False}
        cfg = {"vlans": {"parents": ["ix0"]}, "joins": off, "wifi": off}
        for sign_in in ({"api_key": "key"}, {"username": "u", "password": "p"}):
            with self.subTest(sorted(sign_in)):
                unifi = {"url": self.u_url, **sign_in}
                self.assertEqual(self.go("--check", **cfg, unifi=unifi).count("UniFi: networks"), 1)
                with mock.patch.dict(FakeUniFi.state, nets=[], onets=[]):
                    self.assertIn("FAIL  UniFi: no networks at all", self.go("--check", rc=1, **cfg, unifi=unifi))
                    self.go(rc=2, **cfg, unifi=unifi)
        FakeUniFi.classic_deny = {"/api/s/default/rest/networkconf"}
        self.assertIn("FAIL  UniFi: can't read networks", self.go("--check", rc=1, **cfg, unifi=unifi))

    def test_a_unifi_too_old_for_the_wifi_job(self):
        off = {"enabled": False}
        with mock.patch.object(FakeUniFi, "version", "9.5.21"):
            FakeUniFi.official_deny = {"networks", "broadcasts"}
            out = self.go("--check", rc=1, vlans=off, joins=off)
        self.assertIn("FAIL  UniFi Network 9.5.21: the wifi job needs 10.0 or later -> update UniFi Network", out)
        self.assertNotIn("can't read", out)

    def test_an_ntfy_address_without_a_topic(self):
        for url in (self.a_url, self.a_url + "/", self.a_url + "/?x=1"):
            with self.subTest(url):
                self.assertIn("FAIL  ntfy alerts can't be sent: the address has no topic",
                              self.go("--check", rc=1, alerts={"ntfy_url": url}))
        self.go("--check", joins={}, alerts={"healthchecks_url": self.a_url})                 # ntfy's rule only

    def test_only_a_rename_needs_the_local_admins_right(self):
        FakeUniFi.key_on_classic, FakeUniFi.roles = False, {"key": "admin", "login": "readonly"}
        out = self.go("--check", unifi={"url": self.u_url, "api_key": "key", "username": "u", "password": "p"}, joins={},
                      vlans={"parents": ["ix0"], "default_name": "warn", "delete_unused": True})
        self.assertIn("signed in with username/password", out)                     # deleting reads the clients
        self.assertNotIn("read-only", out)

    def test_own_devices_are_read_as_the_runs_do(self):
        # With a key by the official API only: when that fails, the classic one isn't asked instead.
        FakeUniFi.official_deny = {"sites"}
        self.assertIn("connected clients readable", self.go("--check", rc=1))
        self.assertNotIn(("GET", "/api/s/default/stat/device-basic"), FakeUniFi.classic_calls)

    def test_no_card_or_no_name_to_compare_with(self):
        for parents, said in ((["ix0", "ix1"], "set vlans.default_card"), (["ix2"], "name not checked: OPNsense has no interface name for ix2\n")):   # as a run
            with self.subTest(parents):
                self.assertRegex(self.go("--check", vlans={"parents": parents, "default_name": "warn"}), f"note  .*{said}")

    def test_joins_without_ntfy(self):
        self.assertIn("the joins job has no ntfy address to send to", self.go("--check", rc=1, alerts={}))

    def test_self_hosted(self):
        self.self_hosted()
        said = "vlans.dhcp_guard needs the official API"
        self.assertNotIn(said, self.go("--check"))
        self.assertNotIn(said, self.go("--check", vlans={"enabled": False, "dhcp_guard": "192.0.2.1"}))
        self.cfg["vlans"]["dhcp_guard"] = "192.0.2.1"
        out = self.go("--check")
        self.assertIn(said, out)
        self.assertIn("the wifi job needs the official API", out)
        self.assertIn("vlans.delete_unused needs the official API", out)
        out = self.go("--check", joins={}, wifi={})                 # nothing is deleted: what only that needs isn't read
        for what in "connected clients", "port profiles":
            self.assertNotIn(what, out)


class SetupNew(Setup):
    """Only the questions about networks and Wi-Fi names; the rest of the setup is Setup's."""
    enter = ()

    net, wifi, client, vlan = Shapes.net, Shapes.wifi, Shapes.client, Shapes.vlan

    def first(self, login=False, alerts=True, cards="1"):
        return (self.o_url_answer(), "k", "s", self.u_url, *(["", "u", "p"] if login else ["key"]), "", "n", "n", cards,
                self.a_url + "/topic" if alerts else "", "")

    NO_CARD = ("New-device messages may take a lease for the wrong network's: set vlans.default_card, the OPNsense card of UniFi's "
               "default network.\n")

    def config_after(self, *answers, **how):
        rc, out, feed = self.setup(*self.first(**how), *answers)
        self.assertEqual(rc, 0, out)
        self.assertEqual(feed.answers, [], out)
        with open(self.config, "rb") as f:
            return tomllib.load(f), out, feed

    def setUp(self):
        super().setUp()
        FakeOPNsense.cards = {"ix0": "ix0 (00:11:22:33:55:00) [Halle]", "ix1": "ix1 (00:11:22:33:55:01) [Lager]"}
        FakeOPNsense.state.update(vlans=[], leases=[])
        FakeUniFi.state.update(nets=[], onets=[], wifi=[])
        self.vlan(205, "Montage")
        self.net("d", "Standard")
        self.net("w", "Werkstatt", 205)
        self.net("g", "Hofladen", 206)
        self.wifi("Büro")
        self.wifi("Maschinen", "w")
        self.wifi("Aus", "g", enabled=False)

    def test_every_question(self):
        cfg, out, _ = self.config_after("3", "y", "y", "2,3", "y")
        self.assertEqual((cfg["vlans"]["default_name"], cfg["vlans"]["default_card"], cfg["vlans"]["delete_unused"]),
                         ("rename", "", True))
        # Saved as they are called once the renames are made: 205's too.
        self.assertEqual(cfg["joins"], {"enabled": True, "exclude_networks": ["Montage", "Hofladen"]})
        self.assertEqual(cfg["wifi"], {"enabled": True, "networks": {"Büro": "Halle", "Maschinen": "Montage"}})
        self.assertIn("UniFi's default network is called 'Standard', OPNsense's interface on ix0 'Halle'.", out)
        self.assertIn("Aus: Hofladen, turned off (not saved)", out)
        self.assertNotIn("nicht-zeigen", out)
        self.assertNotIn("default_card", out)                                       # the only one of parents

    def test_a_key_refused_for_what_the_answers_need(self):
        FakeUniFi.key_on_classic = False
        for answers in (("3", "", "u", "p", "", ""), ("", "y", "u", "p", "", "")):       # a rename; deleting
            with self.subTest(answers):
                for path in (self.config, self.env):
                    if os.path.exists(path):
                        os.remove(path)
                self.clear_env()
                cfg, out, _ = self.config_after(*answers)
                self.assertIn("a local-only admin is needed", out)
                self.assertEqual(cfg["unifi"]["username"], "env:UNIFI_USER")

    def test_no_local_admin_for_the_new_device_messages(self):
        FakeUniFi.key_on_classic = False
        cfg, out, feed = self.config_after("", "", "y", "", "")
        self.assertIn("UniFi local admin username (blank = go on without): ", feed.prompts)
        self.assertIn("No local admin: no messages about new devices.", out)
        self.assertNotIn("Networks to leave out", " ".join(feed.prompts))
        self.assertFalse(cfg["joins"]["enabled"])

    def test_no_local_admin_for_a_refused_key(self):
        # A UniFi Fabric member has no local admin: the setup goes on without what needs one.
        FakeUniFi.key_on_classic = False
        note = 'a note when the names differ ("warn"), and '
        # At once, without a check of the name, and after a refused sign-in.
        for answers, mode, said in ((("3", "y", "", "", ""), "warn", note), (("1", "y", "", "", ""), "off", ""),
                                    (("3", "y", "u", "wrong", "", "", ""), "warn", note)):
            with self.subTest(answers):
                for path in (self.config, self.env):
                    if os.path.exists(path):
                        os.remove(path)
                self.clear_env()
                cfg, out, feed = self.config_after(*answers)
                self.assertIn("UniFi local admin username (blank = go on without): ", feed.prompts)
                self.assertIn(f"No local admin: {said}no networks deleted.", out)
                self.assertEqual((cfg["vlans"]["default_name"], cfg["vlans"]["delete_unused"]), (mode, False))
                self.assertNotIn("username", cfg["unifi"])
        # The names job can't do without: no blank there.
        with self.assertRaises(EOFError), mock.patch("builtins.input", Answers("")), redirect_stdout(io.StringIO()):
            s.setup_client_names({"url": self.u_url, "site": "default", "api_key": "key", "verify": False, "classic": None})

    def test_an_option_that_fails_does_not_end_the_setup(self):
        # Client names can't be read: a server in trouble, an admin without the right, sign-ins refused or limited.
        def limited(classic):
            raise s.LoginError("UniFi login failed: HTTP 429", 429)
        why = "UniFi GET rest/user: HTTP 500"
        in_trouble = mock.patch.object(s.UniFiClassic, "known_clients", side_effect=s.ApiError(why, 500))
        no_right = mock.patch.object(FakeUniFi, "classic_deny", {"/api/s/default/rest/user"})
        no_key = mock.patch.object(FakeUniFi, "key_on_classic", False)
        for broken, login, said in (
                ([in_trouble], (), f"UniFi: {why}"), ([no_right], ("u", "p"), "UniFi: UniFi GET rest/user: HTTP 403"),
                ([no_key], ("u", "x", "u", "x", "u", "x"), "Username or password refused 3 times"),
                ([no_key, mock.patch.object(s.UniFiClassic, "login", limited)], ("u", "p"), "UniFi limits sign-ins: ")):
            for answers, off in ((("", "", "y", *login, "y"), "no messages about new devices."),
                                 (("3", "y", *login, "", "y"), 'a note when the names differ ("warn"), and no networks deleted.')):
                with self.subTest(said, off=off), ExitStack() as stack:
                    for patch in broken:
                        stack.enter_context(patch)
                    for path in (self.config, self.env):
                        if os.path.exists(path):
                            os.remove(path)
                    self.clear_env()
                    _, out, feed = self.setup(*self.first(), *answers)
                    self.assertEqual(feed.answers, [], out)
                    self.assertRegex(out, rf"(?m)^{re.escape(said)}.*{re.escape(off)}$")
                    self.assertNotIn("then try again", out)
                    self.assertNotIn("Nothing written", out)
                    with open(self.config, "rb") as f:
                        cfg = tomllib.load(f)
                    self.assertEqual((cfg["vlans"]["default_name"], cfg["vlans"]["delete_unused"], cfg["joins"]["enabled"]),
                                     ("warn", False, False))
                    self.assertTrue(cfg["wifi"]["enabled"])                     # the questions after it were asked
        # A job needs them: as before.
        with in_trouble:
            rc, out, _ = self.setup(self.o_url_answer(), "k", "s", self.u_url, "key", "", "y", "n")
        self.assertEqual((rc, "Nothing written" in out), (1, True))

    def test_what_is_skipped_is_said(self):
        FakeUniFi.state["wifi"] = []
        self.assertIn("UniFi has no Wi-Fi names to check.", self.config_after("", "", "")[1])
        os.remove(self.config)
        os.remove(self.env)
        self.clear_env()
        self.net("e", "Lager")                                                   # two that look like the default one
        cfg, out, _ = self.config_after("", "")
        self.assertIn("UniFi's default network: can't tell which one it is: its name is left alone.", out)
        self.assertEqual(cfg["vlans"]["default_name"], "off")

    def test_enter_everywhere_warns_only(self):
        cfg, _, feed = self.config_after("", "", "", "")
        self.assertEqual(cfg["vlans"]["default_name"], "warn")
        self.assertEqual((cfg["vlans"]["delete_unused"], cfg["joins"]["enabled"], cfg["wifi"]["enabled"]), (False,) * 3)
        self.assertTrue(any("also deletes an unused one made by hand" in p for p in feed.prompts))

    def test_several_cards(self):
        self.vlan(44, "Hof", card="ix1")
        for picked, mode in ("", "warn"), ("1", "off"):                              # joins needs the card with "off" too
            cfg, out, _ = self.config_after("2", picked, "", "y", "", "", cards="1,2")
            self.assertEqual((cfg["vlans"]["default_name"], cfg["vlans"]["default_card"]), (mode, "ix1"))
            self.assertNotIn(self.NO_CARD, out)
            os.remove(self.config)
            os.remove(self.env)
        for messages in ("y", ""), ("",):                                            # no card picked: skipped
            cfg, out, _ = self.config_after("", "", *messages, "", cards="1,2")
            self.assertEqual((cfg["vlans"]["default_name"], cfg["vlans"]["default_card"]), ("off", ""))
            self.assertIn("UniFi's default network: its name is left alone.\n", out)
            self.assertEqual(self.NO_CARD in out, "y" in messages)
            os.remove(self.config)
            os.remove(self.env)
        FakeOPNsense.cards["ix1"] = "ix1 (00:11:22:33:55:01) [OPT3]"                 # joins needs the card, not its name
        cfg, _, _ = self.config_after("2", "", "", "", cards="1,2")
        self.assertEqual((cfg["vlans"]["default_name"], cfg["vlans"]["default_card"]), ("off", "ix1"))

    def test_the_names_a_run_will_give(self):
        # As the runs plan: VLANs over 4000 on a UniFi that takes them, and names only the classic API lists.
        self.vlan(4005, "Labor")
        self.net("l", "Alt", 4005)
        FakeUniFi.state["nets"].append(unifi_net("vpn", "Halle", purpose="remote-user-vpn"))
        with mock.patch.object(FakeUniFi, "version", "10.1.84"):
            cfg, _, _ = self.config_after("3", "n", "y", "1,4", "y")
        self.assertEqual(cfg["joins"]["exclude_networks"], ["Standard", "Labor"])
        self.assertEqual(cfg["wifi"]["networks"]["Büro"], "Standard")

    def test_a_name_that_only_a_later_run_can_give(self):
        # 206 has the name 205 gets, and 205 the default network's: these two are renamed one run after 206.
        self.vlan(206, "Laden")
        for api in ("nets", "onets"):
            for net, name in zip(FakeUniFi.state[api], ("Standard", "Halle", "Montage"), strict=True):
                net["name"] = name
        cfg, out, _ = self.config_after("3", "", "y", "1,2,3", "y")
        self.assertIn("Standard (will be Halle)", out)
        self.assertEqual(cfg["joins"]["exclude_networks"], ["Halle", "Montage", "Laden"])
        self.assertEqual(cfg["wifi"]["networks"], {"Büro": "Halle", "Maschinen": "Montage"})
        # The first run renames 206 alone: 'Montage' is the setup's name for 205, not an old one.
        self.assertRegex(self.run_main(cfg, "--apply")[1], r"'Montage' becomes 'Laden': write the new name there instead, .*"
                         r"\(unless you mean a network that gets the old one\)")
        self.run_main(cfg, "--apply")
        self.assertEqual([n["name"] for n in FakeUniFi.state["nets"]], ["Halle", "Montage", "Laden"])
        out = "".join(self.run_main(cfg, "--apply")[1:])
        self.assertNotRegex(out, "has no network|Wi-Fi '")

    def test_a_name_a_new_network_takes_first(self):
        # 206 gives up 'Halle', and the first run makes 207 with it: 205 never gets it.
        FakeOPNsense.state["vlans"] = []
        for tag, name in ((205, "Halle"), (206, "Montage"), (207, "Halle")):
            self.vlan(tag, name)
        for api in ("nets", "onets"):
            FakeUniFi.state[api][2]["name"] = "Halle"
        cfg, out, _ = self.config_after("1", "", "y", "2,3", "y")
        self.assertNotIn("Werkstatt (will be", out)
        self.assertEqual(cfg["joins"]["exclude_networks"], ["Werkstatt", "Montage"])
        for _ in range(3):
            self.run_main(cfg, "--apply")
        self.assertEqual({n["vlanId"]: n["name"] for n in FakeUniFi.state["onets"]},
                         {1: "Standard", 205: "Werkstatt", 206: "Montage", 207: "Halle"})

    def test_what_a_message_holds_is_said(self):
        _, _, feed = self.config_after("", "", "", "")
        self.assertTrue(any(p.startswith("Send an ntfy message") and "name, MAC address, address, network and maker" in p for p in feed.prompts))

    def test_an_ntfy_address_without_a_topic_is_asked_again(self):
        feed, out = Answers("ntfy.example", "https://ntfy.example/", "ntfy.example/topic"), io.StringIO()
        with mock.patch("builtins.input", feed), redirect_stdout(out):
            self.assertEqual(s.ask_alert_url("ntfy topic address", topic=True), "https://ntfy.example/topic")
        self.assertEqual(out.getvalue().count("That address has no topic"), 2)
        first = [self.o_url_answer(), "k", "s", self.u_url, "key", "", "n", "n", "1", self.a_url]
        _, out, _ = self.setup(*first)
        self.assertIn("That address has no topic", out)
        with mock.patch("builtins.input", Answers("hc.example")), redirect_stdout(io.StringIO()):
            self.assertEqual(s.ask_alert_url("healthchecks.io ping address"), "https://hc.example")
        # A blank before the scheme is no wrong scheme.
        self.assertEqual(s.alert_answer(" http://ntfy.example"), ("http://ntfy.example", None))

    def test_no_card_typed_is_asked_again(self):
        FakeOPNsense.deny = {"interfaces/vlan_settings/get_item"}
        with mock.patch("builtins.input", Answers(",", ", ,", "ix0, ix1, ix0")), redirect_stdout(io.StringIO()):
            self.assertEqual(s.setup_parents(s.OPNsense(self.o_url_answer(), "k", "s", False)), ["ix0", "ix1"])

    def test_wan_and_vpn_networks_are_not_offered(self):
        # A local admin's list has them.
        FakeUniFi.state["nets"][:0] = [unifi_net("wan", "Internet", purpose="wan"),
                                       unifi_net("vpn", "Fernzugriff", purpose="remote-user-vpn")]
        cfg, out, _ = self.config_after("1", "y", "1,2", login=True)
        self.assertEqual(cfg["joins"]["exclude_networks"], ["Standard", "Montage"])
        self.assertNotRegex(out, r"\d  (Internet|Fernzugriff)")

    def test_a_wifi_name_on_two_networks(self):
        self.wifi("Büro", "w")
        cfg, _, _ = self.config_after("1", "", "", "y")
        self.assertEqual(cfg["wifi"]["networks"], {"Büro": ["Standard", "Montage"], "Maschinen": "Montage"})

    def test_a_wifi_name_whose_networks_only_its_passwords_tell(self):
        self.wifi("Hof", by_password=[None, "w", "w"], listed=False)
        FakeUniFi.state["wifi"][-1]["securityConfiguration"]["presharedKeys"].append({"network": {"type": "OTHER"}})
        cfg, out, _ = self.config_after("", "", "", "y")
        self.assertEqual(cfg["wifi"]["networks"]["Hof"], ["Standard", "Montage"])
        self.assertIn("  Hof: network not known (not saved)\n", out)
        self.assertEqual(out.count("  Hof: "), 3)                               # each network once

    def test_messages_alone_need_a_local_admin_for_a_refused_key(self):
        FakeUniFi.key_on_classic = False
        cfg, out, _ = self.config_after("1", "", "y", "u", "p", "", "")
        self.assertIn("a local-only admin is needed", out)
        self.assertEqual((cfg["unifi"]["username"], cfg["joins"]["enabled"]), ("env:UNIFI_USER", True))

    def test_without_the_vlans_job_no_question_about_its_options(self):
        rc, out, feed = self.setup(self.o_url_answer(), "k", "s", self.u_url, "key", "n", "", "n", self.a_url + "/topic", "",
                                   "y", "", "")
        self.assertEqual((rc, feed.answers), (0, []), out)
        self.assertFalse([p for p in feed.prompts if p.startswith(("If the two differ", "Delete the UniFi networks"))])
        self.assertTrue(any("ntfy message" in p for p in feed.prompts))
        self.assertIn(self.NO_CARD, out)

    def test_networks_unreadable(self):
        FakeUniFi.official_deny = {"networks"}
        rc, out, feed = self.setup(self.o_url_answer(), "k", "s", self.u_url, "key", "", "n", "n", "1",
                                   self.a_url + "/topic", "", "")
        self.assertEqual((rc, feed.answers), (1, []), out)                         # the check after it fails
        self.assertIn("UniFi's networks can't be read", out)
        self.assertIn("Büro: network not known (not saved)", out)
        self.assertIn("ntfy message", feed.prompts[-1])                            # the only one left
        self.assertTrue(os.path.isfile(self.config))

    def test_no_ntfy_no_wifi(self):
        FakeUniFi.state["wifi"] = []
        cfg, out, _ = self.config_after("", "", alerts=False)
        self.assertIn("No ntfy address: no messages about new devices.", out)
        self.assertFalse(cfg["joins"]["enabled"] or cfg["wifi"]["enabled"])

    def test_refusals_skip_the_question(self):
        FakeOPNsense.deny, FakeUniFi.official_deny = {"interfaces/vlan_settings/get_item"}, {"broadcasts"}
        cfg, out, _ = self.config_after("", "", cards="ix0")
        self.assertIn("OPNsense's cards can't be read", out)
        self.assertIn("UniFi's Wi-Fi names can't be read, so they are not checked", out)
        self.assertEqual(cfg["vlans"]["default_name"], "off")

    def test_the_card_is_asked_when_the_cards_cannot_be_read(self):
        FakeOPNsense.deny = {"interfaces/vlan_settings/get_item"}
        cfg, out, _ = self.config_after("2", "", "", "", cards="ix0, ix1")
        self.assertEqual((cfg["vlans"]["default_name"], cfg["vlans"]["default_card"]), ("off", "ix1"))
        self.assertIn("UniFi's default network: its name is left alone: OPNsense's cards can't be read (", out)

    def test_self_hosted(self):
        FakeUniFi.mode = "legacy"
        cfg, out, _ = self.config_after("", "y", "", login=True)
        self.assertIn("No UniFi API key: networks OPNsense no longer has are not deleted.", out)
        self.assertIn("No UniFi API key: no check of the Wi-Fi names' networks.", out)
        self.assertTrue(cfg["joins"]["enabled"])
        self.assertFalse(cfg["vlans"]["delete_unused"])


# Setup's own tests run once, in Setup.
for _name in [n for n in vars(Setup) if n.startswith("test_")]:
    if _name not in vars(SetupNew):
        setattr(SetupNew, _name, None)


class SetupCertificates(FakeServers):
    """The setup's certificate check: a certificate for the name localhost from a CA made here, trusted through
    SSL_CERT_FILE, and the same one asked for by IP address."""

    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("no openssl command to make a certificate")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        d = cls.tmp.name
        with open(os.path.join(d, "ext.cnf"), "w") as f:
            f.write("subjectAltName = DNS:localhost\nauthorityKeyIdentifier = keyid\nbasicConstraints = CA:FALSE\n")
        ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
        for cmd in (["req", "-x509", *ec, "-days", "2", "-subj", "/CN=test-ca", "-addext", "keyUsage=critical,keyCertSign",
                     "-keyout", "ca.key", "-out", "ca.pem"],
                    ["req", "-new", *ec, "-subj", "/CN=localhost", "-keyout", "leaf.key", "-out", "leaf.csr"],
                    ["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "2",
                     "-extfile", "ext.cnf", "-out", "leaf.pem"]):
            subprocess.run(["openssl", *cmd], check=True, capture_output=True, timeout=60, cwd=d)
        cls.tls = (os.path.join(d, "leaf.pem"), os.path.join(d, "leaf.key"))

    def setup_with(self, opn_url, uni_url, trusted=True):
        """The setup's config, output and the requests in order: (address, certificate checked, headers)."""
        asked = []
        real = s.Http.request

        def request(http, method, path, *args, **kwargs):
            headers = kwargs.get("headers") or next((a for a in args if isinstance(a, dict)), {})
            asked.append((http.base, http.ctx.verify_mode == ssl.CERT_REQUIRED, method, path, dict(headers)))
            return real(http, method, path, *args, **kwargs)
        feed = Answers(opn_url, "k", "s", uni_url, "key", "", "n", "n", "2", "", "", enter=CHECKS_ASKED)
        env = {"SSL_CERT_FILE": os.path.join(self.tmp.name, "ca.pem")} if trusted else {}
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, env), \
                mock.patch.object(s.Http, "request", request), mock.patch("builtins.input", feed), \
                mock.patch("getpass.getpass", feed), redirect_stdout(io.StringIO()) as out, redirect_stderr(out):
            before = set(os.environ)
            rc = s.main(["--setup", "-c", os.path.join(d, "config.toml"), "--env-file", os.path.join(d, "sync.env")])
            for name in set(os.environ) - before:
                del os.environ[name]
            self.assertEqual(rc, 0, out.getvalue())
            with open(os.path.join(d, "config.toml"), "rb") as f:
                return tomllib.load(f), out.getvalue(), asked

    def test_valid_on_a_name_and_not_on_an_address(self):
        opn, uni = self.cfg["opnsense"]["url"].replace("127.0.0.1", "localhost"), self.u_url
        cfg, out, asked = self.setup_with(opn, uni)
        self.assertEqual((cfg["opnsense"]["verify_tls"], cfg["unifi"]["verify_tls"]), (True, False))
        self.assertIn("OPNsense: valid certificate: checked from now on (verify_tls = true).", out)
        self.assertRegex(out, r"UniFi: certificate not valid \(.+\): not checked \(verify_tls = false\)\.")
        for url, checked in ((opn, True), (uni, False)):
            mine = [a for a in asked if a[0] == url]
            self.assertEqual(mine[0], (url, True, "GET", "/", {}))             # the first: no key in it
            self.assertEqual({a[1] for a in mine[1:]}, {checked})

    def test_a_server_that_answers_only_its_api(self):
        FakeUniFi.drop_root = True
        cfg, out, _ = self.setup_with(self.cfg["opnsense"]["url"], self.u_url.replace("127.0.0.1", "localhost"))
        self.assertTrue(cfg["unifi"]["verify_tls"])
        self.assertIn("UniFi: valid certificate", out)

    def test_what_says_the_certificate_passed(self):
        for cause, passed in ((TimeoutError("read"), True), (ConnectionResetError("read"), True),
                              (http.client.IncompleteRead(b""), True), (urllib.error.URLError(TimeoutError("connect")), False),
                              (http.client.InvalidURL("bad port"), False), (None, False)):
            with self.subTest(cause):
                err = s.Unreachable("no answer")
                err.__cause__ = cause
                with mock.patch.object(s.Http, "request", side_effect=err), redirect_stdout(io.StringIO()):
                    if passed:
                        self.assertTrue(s.certificate_ok("UniFi", "https://unifi.example"))
                        self.assertTrue(s.certificate_ok("UniFi", "HTTPS://unifi.example"))
                    else:
                        self.assertRaises(s.Unreachable, s.certificate_ok, "UniFi", "https://unifi.example")

    def test_check_names_the_setting_for_a_refused_certificate(self):
        on = {"opnsense": dict(self.cfg["opnsense"], verify_tls=True), "unifi": dict(self.cfg["unifi"], verify_tls=True)}
        _, out, _ = self.run_main(dict(self.cfg, **on), "--check")
        for name, section in (("OPNsense", "opnsense"), ("UniFi", "unifi")):
            self.assertRegex(out, rf"FAIL  {name}: .*certificate verify failed.* -> set {section}\.verify_tls to its CA file, "
                                  r"or false \(README, TLS\)")
        admin = {"url": self.cfg["unifi"]["url"], "username": "u", "password": "p", "verify_tls": True, "unifi_os": True}
        _, out, _ = self.run_main(dict(self.cfg, unifi=admin), "--check")
        self.assertRegex(out, r"FAIL  UniFi: .* or false \(README, TLS\)\n")

    def test_check_names_the_address_for_a_certificate_of_another_name(self):
        ca = os.path.join(self.tmp.name, "ca.pem")
        on = {"opnsense": dict(self.cfg["opnsense"], verify_tls=ca), "unifi": dict(self.cfg["unifi"], verify_tls=ca)}
        _, out, _ = self.run_main(dict(self.cfg, **on), "--check")
        for name, section in (("OPNsense", "opnsense"), ("UniFi", "unifi")):
            self.assertRegex(out, rf"FAIL  {name}: .* -> write {section}\.url with a name the certificate holds \(README, TLS\)")
        self.assertNotIn("or false", out)
        for code, by_url in ((62, True), (64, True), (10, False), (18, False), (20, False)):
            with self.subTest(code):
                err, why = s.Unreachable("no"), ssl.SSLCertVerificationError("no")
                why.verify_code = code
                err.__cause__ = urllib.error.URLError(why)
                self.assertEqual("unifi.url" in s.connect_todo(err, "unifi"), by_url)
                self.assertEqual("renew the certificate; if unifi.verify_tls is a file, save the new one there"
                                 in s.connect_todo(err, "unifi"), code == 10)         # it has expired

    def test_self_signed_on_an_address(self):
        cfg, out, _ = self.setup_with(self.cfg["opnsense"]["url"], self.u_url, trusted=False)
        self.assertEqual((cfg["opnsense"]["verify_tls"], cfg["unifi"]["verify_tls"]), (False, False))
        self.assertEqual(out.count("certificate not valid"), 2)


class Version(unittest.TestCase):
    def test_version_option_prints_the_version(self):
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as stop:
            s.main(["--version"])
        self.assertEqual(stop.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), f"unifi-opnsense-sync {s.__version__}")
        self.assertRegex(s.__version__, r"^\d+\.\d+\.\d+(-(rc|beta)\.\d+)?$")

    def test_version_without_docstrings(self):
        # python -OO (PYTHONOPTIMIZE=2 in sync.env reaches the runs) drops __doc__.
        script = os.path.join(SRC, "unifi_opnsense_sync.py")
        r = subprocess.run([sys.executable, "-B", "-OO", script, "--version"], capture_output=True, text=True,
                           timeout=60, check=False)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, f"unifi-opnsense-sync {s.__version__}"), r.stderr)

    def test_usage_error_exits_64_not_2(self):
        # 2 is "stopped by a safety check"; a mistyped option is EX_USAGE.
        for argv in (["--aply"], ["--apply", "--check"], ["--only"]):
            with self.subTest(argv=argv):
                err = io.StringIO()
                with redirect_stderr(err), self.assertRaises(SystemExit) as stop:
                    s.main(argv)
                self.assertEqual(stop.exception.code, 64)
                self.assertIn("usage:", err.getvalue())
                self.assertIn("error:", err.getvalue())

    def test_help_names_the_config_default(self):
        out = io.StringIO()
        with redirect_stdout(out), mock.patch.dict(os.environ, {"COLUMNS": "200", "PYTHON_COLORS": "0"}), \
                self.assertRaises(SystemExit):
            s.main(["--help"])
        self.assertIn("--config CONFIG config file (default: $UNIFI_OPN_SYNC_CONFIG, else ./config.toml)",
                      " ".join(out.getvalue().split()))

    def test_help_names_the_jobs(self):
        out = io.StringIO()
        with redirect_stdout(out), mock.patch.dict(os.environ, {"COLUMNS": "200", "PYTHON_COLORS": "0"}), \
                self.assertRaises(SystemExit):
            s.main(["--help"])
        self.assertIn("--only JOBS comma-separated jobs", " ".join(out.getvalue().split()))

    def test_help_says_force_passes_every_safety_stop(self):
        out = io.StringIO()
        with redirect_stdout(out), mock.patch.dict(os.environ, {"COLUMNS": "200", "PYTHON_COLORS": "0"}), \
                self.assertRaises(SystemExit):
            s.main(["--help"])
        self.assertIn("--force go past the safety stops (many deletes or changes, every alias emptied)",
                      " ".join(out.getvalue().split()))


if __name__ == "__main__":
    unittest.main()
