"""Tests: pure planning logic, plus end-to-end runs against fake OPNsense, UniFi and alert servers.

Run with:  python3 -m unittest -v test_sync.py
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
import uuid as uuidlib
import warnings
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import unifi_opnsense_sync as s

s.RELOAD_RETRY = 0.01           # the tests don't wait 10 s before a reload's second try


class Helpers(unittest.TestCase):
    def test_slug(self):
        self.assertEqual(s.slug_hostname("Zoë's iPhone 15"), "zoes-iphone-15")
        self.assertEqual(s.slug_hostname("  Cam / Entrada  "), "cam-entrada")
        self.assertEqual(s.slug_hostname("✨"), "")

    def test_mac_and_tags(self):
        self.assertEqual(s.norm_mac("AA-BB-CC-dd-ee-ff"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(s.norm_mac("nope"), "")
        self.assertEqual(s.tags_of("front door #Cam #iot, #cam"), ["cam", "iot"])

    def test_nodns_and_require_tag_keep_the_old_rule(self):
        # The old direction's #nodns and require_tag read tags as before: punctuation ends them.
        for note in ("(#nodns)", "#nodns:", "##nodns", "x#nodns!"):
            with self.subTest(note=note):
                self.assertEqual(s.tags_of(note), ["nodns"])
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "name": "Cam", "note": "(#dns)"}]
        leases = [{"hwaddr": "aa:aa:aa:aa:aa:01", "address": "10.0.0.5"}]
        p = s.plan_names_to_opnsense(clients, leases, [], {"require_tag": "#dns"})
        self.assertEqual([a.op for a in p.actions], ["create"])

    def test_tags_run_up_to_whitespace(self):
        self.assertEqual(s.split_tags("#iot #IoT-cam, #Cam. #m\u00fasica; #nodns, # x#a#b"),
                         (["cam", "iot", "nodns"], ["a#b", "iot-cam", "m\u00fasica"]))
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "note": "#iot #iot-cam", "name": "A"},
                   {"mac": "aa:aa:aa:aa:aa:02", "note": "#iot-tv #nodns.", "name": "B"}]
        # #nodns with punctuation around it is the switch (old direction): no note. #nodns-cam is a tag.
        p = s.plan_aliases(clients + [{"mac": "aa:aa:aa:aa:aa:03", "note": "(#nodns) #nodns: #nodns!"},
                                      {"mac": "aa:aa:aa:aa:aa:04", "note": "#nodns-cam"}], [], {"prefix": "unifi_"})
        self.assertEqual([n for n in p.notes if "nodns" in n],
                         ["#nodns-cam: a tag takes letters, digits and _; skipped"])
        self.assertEqual([(a.payload["name"], a.payload["content"]) for a in p.actions],
                         [("unifi_iot", "aa:aa:aa:aa:aa:01")])
        for tag in ("iot-cam", "iot-tv"):
            self.assertIn(f"#{tag}: a tag takes letters, digits and _; skipped", p.notes)
        # #nodns and require_tag still work with a trailing comma or full stop.
        leases = [{"hwaddr": "aa:aa:aa:aa:aa:01", "address": "10.0.0.1"},
                  {"hwaddr": "aa:aa:aa:aa:aa:02", "address": "10.0.0.2"}]
        p = s.plan_names_to_opnsense(clients, leases, [], {})
        self.assertEqual([a.payload["host"] for a in p.actions], ["a"])
        clients = [dict(clients[0], note="#iot, #cam"), dict(clients[1], note="#cam")]
        p = s.plan_names_to_opnsense(clients, leases, [], {"require_tag": "#iot"})
        self.assertEqual([a.payload["host"] for a in p.actions], ["a"])

    def test_split_multi(self):
        self.assertEqual(s.split_multi("a, b\nc"), ["a", "b", "c"])
        self.assertEqual(s.split_multi(["a", " ", "b"]), ["a", "b"])
        self.assertEqual(s.split_multi({"x": {"selected": 1}, "y": {"selected": 0}}), ["x"])

    def test_dhcp_guard_template(self):
        self.assertIsNone(s.dhcp_guard_for("", 40))
        self.assertEqual(s.dhcp_guard_for("10.20.{vlan}.1", 40), ["10.20.40.1"])
        self.assertEqual(s.dhcp_guard_for(["10.20.{vlan}.2", "10.20.{vlan}.1"], 5), ["10.20.5.1", "10.20.5.2"])


def classic(nets):
    return [s.normalize_classic_network(n) for n in nets]


def official(nets):
    return [s.normalize_official_network(n) for n in nets]


class PlanVlans(unittest.TestCase):
    opn: ClassVar[list[dict]] = [
        {"if": "vtnet1", "tag": "10", "descr": "IoT"},
        {"if": "vtnet1", "tag": "20", "descr": "Guests"},
        {"if": "vtnet0", "tag": "20", "descr": "ISP Internet"},        # WAN VLAN, must be ignored
        {"if": "vtnet1", "tag": "30", "descr": "Cameras"},
    ]

    def test_classic_creates_missing_and_renames_and_ignores_wan(self):
        unifi = classic([
            {"_id": "n1", "name": "Default", "purpose": "corporate"},
            {"_id": "n2", "name": "iot-old", "purpose": "vlan-only", "vlan_enabled": True, "vlan": 10},
            {"_id": "n3", "name": "Stale", "purpose": "vlan-only", "vlan_enabled": True, "vlan": "99"},
        ])
        p = s.plan_vlans(self.opn, unifi, {"parents": ["vtnet1"]}, supports_guard=False)
        ops = [(a.op, a.payload.get("name"), a.payload.get("vlan")) for a in p.actions]
        self.assertIn(("update", "IoT", 10), ops)
        self.assertIn(("create", "Guests", 20), ops)
        self.assertIn(("create", "Cameras", 30), ops)
        self.assertEqual(len(ops), 3)
        self.assertTrue(any("Stale" in n for n in p.notes))
        upd = next(a for a in p.actions if a.op == "update")
        self.assertEqual(upd.ref, "n2")
        self.assertEqual(upd.payload["net"]["raw"]["_id"], "n2")      # full object kept for the PUT

    def test_in_sync_is_noop(self):
        unifi = classic([{"_id": "x", "name": "IoT", "purpose": "vlan-only", "vlan_enabled": True, "vlan": 10}])
        p = s.plan_vlans([self.opn[0]], unifi, {"parents": ["vtnet1"]})
        self.assertEqual(p.actions, [])

    def test_official_networks_and_dhcp_guard(self):
        unifi = official([
            {"id": "d", "name": "Default", "management": "GATEWAY", "vlanId": 1, "enabled": True},
            {"id": "a", "name": "IoT", "management": "UNMANAGED", "vlanId": 10, "enabled": True},
            {"id": "b", "name": "Guests", "management": "UNMANAGED", "vlanId": 20, "enabled": True,
             "dhcpGuarding": {"trustedDhcpServerIpAddresses": ["10.20.20.1"]}},
        ])
        p = s.plan_vlans(self.opn, unifi, {"parents": ["vtnet1"], "dhcp_guard": "10.20.{vlan}.1"})
        got = {(a.op, a.payload["vlan"], tuple(a.payload["dhcp_guard"] or ())) for a in p.actions}
        self.assertEqual(got, {("update", 10, ("10.20.10.1",)),       # guard added
                               ("create", 30, ("10.20.30.1",))})      # Guests already right
        self.assertEqual(p.notes, [])

    def test_guard_needs_official_api(self):
        p = s.plan_vlans([self.opn[0]], [], {"parents": ["vtnet1"], "dhcp_guard": "10.20.{vlan}.1"},
                         supports_guard=False)
        self.assertIsNone(p.actions[0].payload["dhcp_guard"])
        self.assertTrue(any("official API" in n for n in p.notes))

    def test_guard_that_differs_or_is_not_wanted(self):
        unifi = official([{"id": "a", "name": "IoT", "management": "UNMANAGED", "vlanId": "10", "enabled": True,
                           "dhcpGuarding": {"trustedDhcpServerIpAddresses": ["10.9.9.9"]}}])    # vlanId as text
        p = s.plan_vlans([self.opn[0]], unifi, {"parents": ["vtnet1"], "dhcp_guard": "10.20.{vlan}.1"})
        self.assertEqual([(a.op, a.ref, a.payload["dhcp_guard"]) for a in p.actions], [("update", "a", ["10.20.10.1"])])
        p = s.plan_vlans([self.opn[0]], unifi, {"parents": ["vtnet1"]})           # none wanted: left alone
        self.assertEqual(p.actions, [])

    def test_guard_lists_compare_as_addresses(self):
        # An entry twice, or another way of writing an address: no update on every run.
        self.assertEqual(s.dhcp_guard_for(["10.20.{vlan}.1", "10.20.{vlan}.1"], 40), ["10.20.40.1"])
        self.assertEqual(s.dhcp_guard_for(["fd00:{vlan}:0::1", "x{vlan}"], 40), ["fd00:40::1", "x40"])
        guard = {"trustedDhcpServerIpAddresses": ["fd00:40:0::1", "fd00:40::1"]}
        self.assertEqual(s.normalize_official_network({"dhcpGuarding": guard})["dhcp_guard"], ["fd00:40::1"])
        for current, template in ((["10.20.40.1"], ["10.20.{vlan}.1", "10.20.{vlan}.1"]),
                                  (["fd00:40::1"], "fd00:{vlan}:0::1")):
            with self.subTest(template=template):
                unifi = official([{"id": "a", "name": "IoT", "management": "UNMANAGED", "vlanId": 40,
                                   "dhcpGuarding": {"trustedDhcpServerIpAddresses": current}}])
                p = s.plan_vlans([{"if": "vtnet1", "tag": "40", "descr": "IoT"}], unifi,
                                 {"parents": ["vtnet1"], "dhcp_guard": template})
                self.assertEqual(p.actions, [])

    def test_exclude_tags(self):
        p = s.plan_vlans(self.opn, [], {"parents": ["vtnet1"], "exclude_tags": [30]})
        self.assertEqual([(a.op, a.payload["vlan"]) for a in p.actions], [("create", 10), ("create", 20)])
        self.assertFalse(any("30" in n for n in p.notes), p.notes)

    def test_networks_left_out_by_the_config_are_not_called_stale(self):
        opn = [*self.opn, {"if": "vtnet0", "tag": "40", "descr": "WAN2"}]
        unifi = official([{"id": f"n{t}", "name": n, "management": "UNMANAGED", "vlanId": t, "enabled": True}
                          for t, n in ((30, "mgmt"), (40, "wan2"), (99, "old"))])
        p = s.plan_vlans(opn, unifi, {"parents": ["vtnet1"], "exclude_tags": [30]})
        self.assertEqual([n for n in p.notes if "UniFi network" in n], [
            "UniFi network 'mgmt' (VLAN 30): left out by vlans.exclude_tags",
            "UniFi network 'wan2' (VLAN 40): left out by vlans.parents",
            "UniFi network 'old' (VLAN 99) has no matching OPNsense VLAN. Left as is; delete it in UniFi if it is stale."])

    def test_rename_off_keeps_the_name(self):
        unifi = official([{"id": "a", "name": "iot-old", "management": "UNMANAGED", "vlanId": 10, "enabled": True}])
        cfg = {"parents": ["vtnet1"], "rename": False, "dhcp_guard": "10.20.{vlan}.1"}
        p = s.plan_vlans([self.opn[0]], unifi, cfg)
        self.assertEqual([(a.op, a.payload["name"], a.payload["dhcp_guard"]) for a in p.actions],
                         [("update", "iot-old", ["10.20.10.1"])])                    # the guard is still set
        self.assertNotIn("rename", p.actions[0].summary)
        unifi[0]["dhcp_guard"] = ["10.20.10.1"]
        self.assertEqual(s.plan_vlans([self.opn[0]], unifi, cfg).actions, [])

    def test_leaves_non_third_party_network_alone(self):
        unifi = official([{"id": "g", "name": "Home", "management": "GATEWAY", "vlanId": 10, "enabled": True}])
        p = s.plan_vlans([self.opn[0]], unifi, {"parents": ["vtnet1"]})
        self.assertEqual(p.actions, [])
        self.assertTrue(any("not a Third-party Gateway" in n for n in p.notes))

    def test_name_collision(self):
        nets = [{"id": "x", "name": "Cameras", "management": "GATEWAY", "vlanId": 5, "enabled": True}]
        p = s.plan_vlans([self.opn[3]], official(nets), {"parents": ["vtnet1"]})
        self.assertEqual(p.actions[0].payload["name"], "Cameras (VLAN 30)")
        # Second pass on the state the first one made: no rename onto the GATEWAY network's name.
        for a in p.actions:
            nets.append({"id": "new", "name": a.payload["name"], "management": "UNMANAGED",
                         "vlanId": a.payload["vlan"], "enabled": True})
        p = s.plan_vlans([self.opn[3]], official(nets), {"parents": ["vtnet1"]})
        self.assertEqual(p.actions, [])
        self.assertEqual(len([n for n in p.notes if "not renaming" in n]), 1, p.notes)

    def test_a_rename_frees_its_old_name(self):
        # The rename goes first, so a create later in the run takes the plain old name.
        unifi = official([{"id": "a", "name": "A", "management": "UNMANAGED", "vlanId": 10, "enabled": True}])
        opn = [{"if": "vtnet1", "tag": "10", "descr": "B"}, {"if": "vtnet1", "tag": "20", "descr": "A"}]
        p = s.plan_vlans(opn, unifi, {"parents": ["vtnet1"]})
        self.assertEqual([(a.op, a.payload["name"]) for a in p.actions], [("update", "B"), ("create", "A")])
        self.assertEqual(p.notes, [])

    def test_fallback_name_taken_is_skipped(self):
        unifi = official([{"id": "a", "name": "IoT", "management": "GATEWAY", "vlanId": 20, "enabled": True},
                          {"id": "b", "name": "IoT (VLAN 10)", "management": "GATEWAY", "vlanId": 30,
                           "enabled": True}])
        p = s.plan_vlans([self.opn[0]], unifi, {"parents": ["vtnet1"]})
        self.assertEqual(p.actions, [])
        self.assertTrue(any("VLAN 10" in n and "skipped" in n for n in p.notes), p.notes)

    def test_official_api_takes_vlan_2_to_4000(self):
        opn = [{"if": "vtnet1", "tag": str(t), "descr": f"V{t}"} for t in (1, 4000, 4010)]
        p = s.plan_vlans(opn, [], {"parents": ["vtnet1"]}, supports_guard=True)
        self.assertEqual([(a.op, a.payload["vlan"]) for a in p.actions], [("create", 4000)])
        for tag in (1, 4010):
            self.assertIn(f"VLAN {tag}: UniFi takes VLAN 2-4000; skipped (add it to vlans.exclude_tags)", p.notes)
        p = s.plan_vlans(opn, [], {"parents": ["vtnet1"]}, supports_guard=False)    # the classic API: the same
        self.assertEqual([(a.op, a.payload["vlan"]) for a in p.actions], [("create", 4000)])
        for tag in (1, 4010):
            self.assertIn(f"VLAN {tag}: UniFi takes VLAN 2-4000; skipped (add it to vlans.exclude_tags)", p.notes)

    def test_guard_that_is_not_an_address_is_left_alone(self):
        opn = [{"if": "vtnet1", "tag": t, "descr": f"V{t}"} for t in ("300", "310")]
        unifi = official([{"id": "x", "name": "V310", "management": "UNMANAGED", "vlanId": 310, "enabled": True,
                           "dhcpGuarding": {"trustedDhcpServerIpAddresses": ["10.0.0.9"]}}])
        p = s.plan_vlans(opn, unifi, {"parents": ["vtnet1"], "dhcp_guard": "10.20.{vlan}.1"})
        self.assertEqual([(a.op, a.payload["vlan"], a.payload["dhcp_guard"]) for a in p.actions],
                         [("create", 300, None)])
        for tag in (300, 310):
            self.assertIn(f"VLAN {tag}: 10.20.{tag}.1 is not an address; DHCP Guarding left alone", p.notes)

    def test_official_api_vlan_limit_given(self):
        opn = [{"if": "vtnet1", "tag": str(t), "descr": f"V{t}"} for t in (4009, 4010)]
        p = s.plan_vlans(opn, [], {"parents": ["vtnet1"]}, vlan_max=4009)
        self.assertEqual([a.payload["vlan"] for a in p.actions], [4009])
        self.assertIn("VLAN 4010: UniFi takes VLAN 2-4009; skipped (add it to vlans.exclude_tags)", p.notes)

    def test_swapped_names_get_one_note(self):
        # Each rename waits for the other network to give up its name: never done, so say so once.
        opn = [{"if": "vtnet1", "tag": "10", "descr": "B"}, {"if": "vtnet1", "tag": "20", "descr": "a"}]
        unifi = official([{"id": "x", "name": "A", "management": "UNMANAGED", "vlanId": 10, "enabled": True},
                          {"id": "y", "name": "B", "management": "UNMANAGED", "vlanId": 20, "enabled": True},
                          {"id": "z", "name": "D", "management": "GATEWAY", "vlanId": 40, "enabled": True},
                          {"id": "w", "name": "C", "management": "UNMANAGED", "vlanId": 30, "enabled": True}])
        p = s.plan_vlans(opn, unifi, {"parents": ["vtnet1"]})
        self.assertEqual(p.actions, [])
        self.assertEqual([n for n in p.notes if "VLAN 10" in n or "VLAN 20" in n],
                         ["VLAN 10 and 20 swap names: rename one in UniFi by hand"])
        # A name held by a network that keeps it: the usual note.
        p = s.plan_vlans([{"if": "vtnet1", "tag": "30", "descr": "D"}], unifi, {"parents": ["vtnet1"]})
        self.assertEqual(p.actions, [])
        self.assertIn("VLAN 30: not renaming 'C' to 'D', that name is already used by another UniFi network", p.notes)

    def test_tag_on_two_parents_is_skipped(self):
        opn = [{"if": "igb0", "tag": "10", "descr": "ISP"},
               {"if": "vtnet1", "tag": "10", "descr": "IoT"},
               {"if": "vtnet1", "tag": "30", "descr": "Cameras"}]
        unifi = official([{"id": "a", "name": "IoT", "management": "UNMANAGED", "vlanId": 10, "enabled": True}])
        for parents in ([], ["igb0", "vtnet1"]):
            with self.subTest(parents=parents):
                p = s.plan_vlans(opn, unifi, {"parents": parents})
                self.assertEqual([(a.op, a.payload["vlan"]) for a in p.actions], [("create", 30)])
                self.assertTrue(any("VLAN 10" in n and "igb0" in n and "vtnet1" in n for n in p.notes), p.notes)
                self.assertFalse(any("no matching" in n for n in p.notes), p.notes)

    def test_vlan_without_description_is_named_vlan_tag(self):
        opn = [{"if": "vtnet1", "tag": "40", "descr": ""}, {"if": "vtnet1", "tag": "41"},
               {"if": "vtnet1", "tag": "42", "descr": "  "}]
        p = s.plan_vlans(opn, [], {"parents": ["vtnet1"]})
        self.assertEqual([(a.op, a.payload["name"]) for a in p.actions],
                         [("create", "VLAN40"), ("create", "VLAN41"), ("create", "VLAN42")])

    def test_empty_parents_warns(self):
        p = s.plan_vlans(self.opn, [], {})
        self.assertTrue(any("parents is empty" in n for n in p.notes))


class PlanNamesToUnifi(unittest.TestCase):
    groups: ClassVar[list[dict]] = [{"_id": "g-other", "name": "Kids"}, {"_id": "g-def", "name": "Default", "attr_hidden_id": "Default"}]

    def test_update_create_skip(self):
        hosts = [
            {"uuid": "1", "host": "hacab", "ip": "10.20.20.10", "hwaddr": "AA:AA:AA:AA:AA:01", "descr": ""},
            {"uuid": "2", "host": "office-ap", "ip": "10.20.1.24", "hwaddr": "aa:aa:aa:aa:aa:02", "descr": ""},
            {"uuid": "3", "host": "router", "ip": "10.20.1.1", "hwaddr": "", "descr": "DNS only"},
            {"uuid": "4", "host": "secret", "ip": "10.20.10.9", "hwaddr": "aa:aa:aa:aa:aa:04",
             "descr": "keep out #nounifi"},
            {"uuid": "5", "host": "same", "ip": "10.20.10.5", "hwaddr": "aa:aa:aa:aa:aa:05", "descr": ""},
        ]
        clients = [
            {"_id": "c1", "mac": "aa:aa:aa:aa:aa:01", "name": "Cam Entrada"},
            {"_id": "c5", "mac": "aa:aa:aa:aa:aa:05", "name": "same"},
            {"_id": "c9", "mac": "aa:aa:aa:aa:aa:09", "name": "Hand named in UniFi"},   # untouched
        ]
        p = s.plan_names_to_unifi(hosts, clients, self.groups, {})
        got = {(a.op, a.ref, json.dumps(a.payload, sort_keys=True)) for a in p.actions}
        self.assertEqual(got, {
            ("update", "c1", json.dumps({"name": "hacab"})),
            ("create", None, json.dumps({"mac": "aa:aa:aa:aa:aa:02", "name": "office-ap",
                                         "usergroup_id": "g-def"}, sort_keys=True)),
        })

    def test_no_create_and_description_names(self):
        hosts = [{"host": "tv", "hwaddr": "aa:aa:aa:aa:aa:01", "descr": "Living room TV"},
                 {"host": "nas", "hwaddr": "aa:aa:aa:aa:aa:02", "descr": "NAS"}]
        clients = [{"_id": "c1", "mac": "aa:aa:aa:aa:aa:01", "name": ""},
                   {"_id": "c2", "mac": "aa:aa:aa:aa:aa:02", "name": "x"}]
        p = s.plan_names_to_unifi(hosts, clients, [], {"name_from": "description", "create_missing": False})
        self.assertEqual({(a.ref, a.payload["name"]) for a in p.actions}, {("c1", "Living room TV"), ("c2", "NAS")})

    def test_entries_of_the_old_direction_are_skipped(self):
        # Written by names.direction = "unifi_to_opnsense": their host is a slug of the UniFi name.
        macs = ["aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"]
        hosts = [{"host": "zoes-iphone-15", "hwaddr": m, "descr": s.HOST_MARK + m} for m in macs]
        clients = [{"_id": f"c{i}", "mac": m, "name": "Zo\u00eb's iPhone 15"} for i, m in enumerate(macs)]
        for name_from in ("host", "description"):
            for n in (1, 2):
                with self.subTest(name_from=name_from, n=n):
                    p = s.plan_names_to_unifi(hosts[:n], clients, self.groups, {"name_from": name_from})
                    self.assertEqual(p.actions, [])
                    entries, them = ("1 Hosts entry", "it") if n == 1 else (f"{n} Hosts entries", "them")
                    note = (f'names: {entries} made by names.direction = "unifi_to_opnsense" skipped '
                            f"(delete {them} if that direction is no longer used)")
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

    def test_missing_client_without_group_is_a_note(self):
        p = s.plan_names_to_unifi([{"host": "new", "hwaddr": "aa:aa:aa:aa:aa:07"}], [], [], {})
        self.assertEqual(p.actions, [])
        self.assertTrue(any("no client group" in n for n in p.notes))

    def test_odd_rows_and_the_first_group(self):
        # A host without a name or with a bad MAC and a client without a MAC are passed over; a new client
        # goes to the first group when none is called Default.
        hosts = [{"host": "", "hwaddr": "aa:aa:aa:aa:aa:01"},
                 {"host": "tv", "hwaddr": "not-a-mac"},
                 {"host": "new", "hwaddr": "aa:aa:aa:aa:aa:03"}]
        clients = [{"_id": "c0", "name": "no MAC"}, {"_id": "c1", "mac": "aa:aa:aa:aa:aa:01", "name": "kept"}]
        groups = [{"_id": "g-kids", "name": "Kids"}, {"_id": "g-guests", "name": "Guests"}]
        p = s.plan_names_to_unifi(hosts, clients, groups, {})
        self.assertEqual([(a.op, a.ref, a.payload) for a in p.actions],
                         [("create", None, {"mac": "aa:aa:aa:aa:aa:03", "name": "new", "usergroup_id": "g-kids"})])
        self.assertEqual(p.notes, [])

    def test_bad_name_from(self):
        with self.assertRaises(s.ConfigError):
            s.plan_names_to_unifi([], [], [], {"name_from": "mac"})


class PlanNamesToOpnsense(unittest.TestCase):
    """The old direction, kept for a future two-way mode."""
    cfg: ClassVar[dict] = {"domain": "home.arpa", "reserve_ip": True}
    leases: ClassVar[list[dict]] = [{"hwaddr": "AA:AA:AA:AA:AA:01", "address": "192.168.10.50"},
              {"hwaddr": "aa:aa:aa:aa:aa:02", "address": "192.168.10.51"}]

    def test_create_update_delete(self):
        clients = [
            {"mac": "aa:aa:aa:aa:aa:01", "name": "Cam Entrada"},
            {"mac": "aa:aa:aa:aa:aa:02", "name": "Nas"},
            {"mac": "aa:aa:aa:aa:aa:03", "name": "No lease yet"},
            {"mac": "aa:aa:aa:aa:aa:04"},                                 # unnamed: ignored
            {"mac": "aa:aa:aa:aa:aa:05", "name": "Private", "note": "#nodns"},
        ]
        hosts = [
            {"uuid": "h2", "host": "nas", "domain": "home.arpa", "ip": "192.168.10.9",
             "hwaddr": "aa:aa:aa:aa:aa:02", "descr": "unifi-sync:aa:aa:aa:aa:aa:02"},
            {"uuid": "h9", "host": "gone", "domain": "home.arpa", "ip": "192.168.10.99",
             "hwaddr": "aa:aa:aa:aa:aa:09", "descr": "unifi-sync:aa:aa:aa:aa:aa:09"},
        ]
        p = s.plan_names_to_opnsense(clients, self.leases, hosts, self.cfg)
        by_op = {a.op: a for a in p.actions}
        self.assertEqual(by_op["create"].payload["host"], "cam-entrada")
        self.assertEqual(by_op["create"].payload["ip"], "192.168.10.50")
        self.assertEqual(by_op["create"].payload["hwaddr"], "aa:aa:aa:aa:aa:01")
        self.assertEqual(by_op["update"].ref, "h2")
        self.assertEqual(by_op["update"].payload["ip"], "192.168.10.51")
        self.assertEqual(by_op["delete"].ref, "h9")
        self.assertEqual(len(p.actions), 3)
        self.assertTrue(any("No lease yet" in n for n in p.notes))

    def test_prune_off_keeps_stale_entries(self):
        hosts = [{"uuid": "h9", "host": "gone", "domain": "home.arpa", "ip": "192.168.10.99",
                  "hwaddr": "aa:aa:aa:aa:aa:09", "descr": "unifi-sync:aa:aa:aa:aa:aa:09"}]
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "name": "Cam"}]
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
        self.assertTrue(any("hand-made" in n for n in p.notes))

    def test_require_tag_and_dns_only(self):
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "name": "a", "note": "#dns"},
                   {"mac": "aa:aa:aa:aa:aa:02", "name": "b"}]
        p = s.plan_names_to_opnsense(clients, self.leases, [], dict(self.cfg, require_tag="#dns", reserve_ip=False))
        self.assertEqual([a.payload["host"] for a in p.actions], ["a"])
        self.assertEqual(p.actions[0].payload["hwaddr"], "")

    def test_fixed_ip_that_is_not_one_ipv4_address_is_skipped(self):
        mac = "aa:aa:aa:aa:aa:01"
        mine = {"uuid": "u1", "host": "lab", "domain": "home.arpa", "ip": "10.0.0.8", "hwaddr": mac,
                "descr": s.HOST_MARK + mac}
        for bad, shown in (("10.0.0.5,10.0.0.6", "10.0.0.5,10.0.0.6"), ("fd00::8", "fd00::8"),
                           ("10.0.0.08", "10.0.0.08"), ("\xa010.0.0.8", "\xa010.0.0.8"),
                           ("10.0.0.8\x1b[2J", "10.0.0.8?[2J"), (["10.0.0.8"], "['10.0.0.8']")):
            with self.subTest(bad=bad):
                clients = [{"mac": mac, "name": "Lab", "use_fixedip": True, "fixed_ip": bad}]
                p = s.plan_names_to_opnsense(clients, self.leases, [mine], self.cfg)
                self.assertEqual(p.actions, [])                         # its entry stays as it is
                self.assertEqual(p.notes, [f"Lab ({mac}): skipped, fixed IP {shown} is not an IPv4 address"])
        clients = [{"mac": mac, "name": "Lab", "use_fixedip": True, "fixed_ip": " 10.0.0.8\t"}]
        self.assertEqual(s.plan_names_to_opnsense(clients, [], [mine], self.cfg).actions, [])   # blanks around it

    def test_address_reserved_for_another_device_is_skipped(self):
        # OPNsense refuses a second host with a MAC on one address; one without a MAC may share it.
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "name": "A"},
                   {"mac": "aa:aa:aa:aa:aa:02", "name": "B", "use_fixedip": True, "fixed_ip": "192.168.10.50"},
                   {"mac": "aa:aa:aa:aa:aa:03", "name": "C", "use_fixedip": True, "fixed_ip": "192.168.10.60"}]
        hosts = [{"uuid": "m", "host": "printer", "ip": "192.168.10.60", "hwaddr": "aa:aa:aa:aa:aa:0f", "descr": "x"},
                 {"uuid": "o", "host": "web", "ip": "192.168.10.50", "hwaddr": "", "descr": "override"},
                 {"uuid": "h2", "host": "b", "domain": "home.arpa", "ip": "192.168.10.9",
                  "hwaddr": "aa:aa:aa:aa:aa:02", "descr": "unifi-sync:aa:aa:aa:aa:aa:02"}]
        p = s.plan_names_to_opnsense(clients, self.leases, hosts, self.cfg)
        self.assertEqual([(a.op, a.payload.get("host")) for a in p.actions], [("create", "a")])   # h2 kept
        for ip in ("192.168.10.50", "192.168.10.60"):
            self.assertTrue(any(f"OPNsense already reserves {ip} for another device" in n for n in p.notes), p.notes)
        p = s.plan_names_to_opnsense(clients, self.leases, hosts, dict(self.cfg, reserve_ip=False))
        self.assertEqual(len(p.actions), 3)
        self.assertFalse(any("already reserves" in n for n in p.notes), p.notes)

    def test_own_entry_edited_to_another_mac_is_the_users(self):
        # Its MAC edited by hand: the entry is the user's now, never updated or removed, and its
        # client gets no second entry on that address; the marked device may get a new one.
        a, b = "00:11:22:33:44:01", "00:11:22:33:44:02"
        lab = {"mac": a, "name": "Lab", "use_fixedip": True, "fixed_ip": "10.0.0.6"}
        cam = {"mac": b, "name": "Cam", "use_fixedip": True, "fixed_ip": "10.0.0.7"}
        own = {"uuid": "h2", "host": "lab", "domain": "home.arpa", "ip": "10.0.0.6", "hwaddr": a,
               "descr": s.HOST_MARK + b}
        edited = f"names: Hosts entry lab holds {a}, not the device in its mark ({b}): left alone; fix the MAC or delete its description"
        for clients in ([lab], [lab, cam]):                     # the marked device gone, or still named
            with self.subTest(named=len(clients)):
                p = s.plan_names_to_opnsense(clients, [], [own], self.cfg)
                self.assertFalse([x for x in p.actions if x.ref == "h2"], p.actions)
                self.assertEqual([(x.op, x.payload.get("hwaddr")) for x in p.actions],
                                 [("create", b)] * (len(clients) - 1))
                self.assertEqual(p.notes, [edited, f"Lab ({a}): skipped, it already has a hand-made Dnsmasq host entry"])

    def test_entries_that_stay_keep_their_names(self):
        # An own entry left as it is (its device no longer named with prune off, or skipped this run)
        # keeps its name: another device named the same gets the fallback name, not a second entry.
        x, y = "00:11:22:33:44:02", "00:11:22:33:44:01"
        door = {"uuid": "u2", "host": "door", "domain": "home.arpa", "ip": "10.0.0.5", "hwaddr": x,
                "descr": s.HOST_MARK + x}
        hand = {"uuid": "h1", "host": "lab", "domain": "home.arpa", "ip": "10.0.0.9", "hwaddr": "00:11:22:33:44:99",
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
        own = {"uuid": "u1", "host": "cam", "domain": "home.arpa", "ip": "10.0.0.5", "hwaddr": a,
               "descr": f"{s.HOST_MARK}{a} kitchen"}
        clients = [{"mac": a, "name": "Cam"}]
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
                        notes += [f"{n} ({m}): skipped, it already has a hand-made Dnsmasq host entry"
                                  for n, m in (("Kitchen", a), ("Hall", b))]
                    else:                               # their names stay the user's
                        self.assertEqual([x.payload["host"] for x in p.actions], ["kitchen-4401", "hall-4402"])
                    self.assertEqual(p.notes, notes)

    def test_a_mark_after_blanks_is_read_as_in_the_other_direction(self):
        a = "00:11:22:33:44:01"
        own = {"uuid": "u1", "host": "cam", "domain": "home.arpa", "ip": "10.0.0.5", "hwaddr": a,
               "descr": f" {s.HOST_MARK}{a}"}
        p = s.plan_names_to_opnsense([{"mac": a, "name": "Cam", "use_fixedip": True, "fixed_ip": "10.0.0.5"}],
                                     [], [own], self.cfg)
        self.assertEqual([(x.op, x.ref, x.payload["descr"]) for x in p.actions], [("update", "u1", s.HOST_MARK + a)])
        self.assertEqual(p.notes, [])
        p = s.plan_names_to_unifi([own], [{"_id": "c1", "mac": a, "name": "x"}], [], {})
        self.assertEqual(p.actions, [])                 # made by this direction: skipped

    def test_one_mark_on_several_entries_leaves_them_alone(self):
        a, b, c = "00:11:22:33:44:01", "00:11:22:33:44:02", "00:11:22:33:44:03"
        hosts = [{"uuid": "u1", "host": "cam", "domain": "home.arpa", "ip": "10.0.0.5", "hwaddr": a,
                  "descr": s.HOST_MARK + a},
                 {"uuid": "u2", "host": "door", "domain": "home.arpa", "ip": "10.0.0.6", "hwaddr": a,
                  "descr": s.HOST_MARK + a}]                   # a copy, MAC and mark as they were
        clients = [{"mac": a, "name": "Cam"}, {"mac": b, "name": "Door"},
                   {"mac": c, "name": "Hall", "use_fixedip": True, "fixed_ip": "10.0.0.5"}]
        leases = [{"hwaddr": a, "address": "10.0.0.5"}, {"hwaddr": b, "address": "10.0.0.6"}]
        note = f"names: Hosts entries cam, door both carry the mark for {a}: left alone; delete the copy or its description"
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
        leases = [{"hwaddr": "aa:aa:aa:aa:aa:01", "address": "192.168.10.50"},
                  {"hwaddr": "aa:aa:aa:aa:aa:03", "address": "fd00::3"}]
        p = s.plan_names_to_opnsense(clients, leases, [], self.cfg)
        self.assertEqual(p.actions, [])
        self.assertEqual(p.notes, [
            "\u2728 (aa:aa:aa:aa:aa:01): skipped, name has no usable characters for a hostname",
            "Six (aa:aa:aa:aa:aa:03): no DHCP lease in OPNsense yet, will add it once it has one"])

    def test_keeps_last_ip_when_lease_expired(self):
        clients = [{"mac": "aa:aa:aa:aa:aa:07", "name": "Sleepy"}]
        hosts = [{"uuid": "h7", "host": "sleepy", "domain": "home.arpa", "ip": "192.168.10.7",
                  "hwaddr": "aa:aa:aa:aa:aa:07", "descr": "unifi-sync:aa:aa:aa:aa:aa:07"}]
        p = s.plan_names_to_opnsense(clients, self.leases, hosts, self.cfg)
        self.assertEqual(p.actions, [])

    def test_suffixed_name_in_use_is_skipped(self):
        # Three "TV"s whose MACs end alike: the third's entry keeps tv-1234, so the second waits.
        macs = ["aa:aa:aa:aa:12:34", "bb:bb:bb:bb:12:34", "cc:cc:cc:cc:12:34"]
        clients = [{"mac": m, "name": "TV"} for m in macs]
        leases = [{"hwaddr": m, "address": f"192.168.10.{i}"} for i, m in enumerate(macs, 1)]
        hosts = [{"uuid": "h3", "host": "tv-1234", "domain": "home.arpa", "ip": "192.168.10.3",
                  "hwaddr": macs[2], "descr": f"unifi-sync:{macs[2]}"}]
        p = s.plan_names_to_opnsense(clients, leases, hosts, self.cfg)
        self.assertEqual([(a.op, a.payload.get("host")) for a in p.actions], [("create", "tv")])
        self.assertIn(f"TV ({macs[1]}): skipped, hostname tv-1234 is already used", p.notes)   # h3 kept

    def test_several_leases_for_one_mac(self):
        # The newest lease wins (0: never ends); without lease times, the first address. Row order doesn't matter.
        mac = "aa:aa:aa:aa:aa:01"
        clients = [{"mac": mac, "name": "Cam"}]
        cases = [([("10.0.0.10", 1000), ("10.0.30.10", 2000)], "10.0.30.10", "10.0.0.10"),
                 ([("10.0.0.10", "2000"), ("10.0.30.10", 0)], "10.0.30.10", "10.0.0.10"),
                 ([("10.0.0.10", None), ("10.0.0.9", None)], "10.0.0.9", "10.0.0.10")]
        for rows, ip, other in cases:
            for order in (rows, rows[::-1]):
                with self.subTest(order=order):
                    leases = [{"hwaddr": mac, "address": a, "expire": e} for a, e in order]
                    p = s.plan_names_to_opnsense(clients, leases, [], self.cfg)
                    self.assertEqual([a.payload["ip"] for a in p.actions], [ip])
                    self.assertEqual(p.notes, [f"Cam ({mac}): several DHCP leases; using {ip}, not {other}"])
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
        self.assertEqual(s.normalize_official_network({"vlanId": " 10 "})["vlan"], 10)
        self.assertIsNone(s.normalize_official_network({"vlanId": "\x1c10"})["vlan"])   # as OPNsense refuses it
        mac = "aa:aa:aa:aa:aa:01"
        leases = [{"hwaddr": mac, "address": "10.0.0.5", "expire": huge}]
        p = s.plan_names_to_opnsense([{"mac": mac, "name": "Cam"}], leases, [], self.cfg)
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
        p = s.plan_names_to_opnsense([{"mac": mac, "name": "Cam"}], leases, [], self.cfg)
        self.assertEqual([x.payload["ip"] for x in p.actions], ["10.0.0.5"])

    def test_several_leases_keep_the_address_in_use(self):
        # Two leases that renew in turn: the entry keeps its address while that lease exists (no
        # rewrite and reload each time the other becomes the newest); the newest once it's gone.
        mac = "aa:aa:aa:aa:aa:01"
        clients = [{"mac": mac, "name": "Cam"}]
        hosts = [{"uuid": "m1", "host": "cam", "domain": "home.arpa", "ip": "10.0.0.10", "hwaddr": mac,
                  "descr": s.HOST_MARK + mac}]
        leases = [{"hwaddr": mac, "address": "10.0.0.10", "expire": 1000},
                  {"hwaddr": mac, "address": "10.0.30.10", "expire": 2000}]
        p = s.plan_names_to_opnsense(clients, leases, hosts, self.cfg)
        self.assertEqual((p.actions, p.notes), ([], []))                # nothing changes: no note either
        moved = [dict(hosts[0], ip="10.0.0.9")]                         # its address no longer leased
        p = s.plan_names_to_opnsense(clients, leases, moved, self.cfg)
        self.assertEqual([a.payload["ip"] for a in p.actions], ["10.0.30.10"])
        self.assertEqual(p.notes, [f"Cam ({mac}): several DHCP leases; using 10.0.30.10, not 10.0.0.10"])


class PlanAliases(unittest.TestCase):
    def test_aliases(self):
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "note": "#cam #iot"},
                   {"mac": "aa:aa:aa:aa:aa:02", "note": "#cam"},
                   {"mac": "aa:aa:aa:aa:aa:03", "note": "#kids"}]
        aliases = [
            {"uuid": "a1", "name": "unifi_cam", "content": "aa:aa:aa:aa:aa:01", "description": s.ALIAS_MARK},
            {"uuid": "a2", "name": "unifi_old", "content": "aa:aa:aa:aa:aa:09", "description": s.ALIAS_MARK},
            {"uuid": "a3", "name": "unifi_kids", "content": "", "description": "mine"},
        ]
        p = s.plan_aliases(clients, aliases, {"prefix": "unifi_"})
        got = {(a.op, a.payload["name"], a.payload["content"]) for a in p.actions}
        self.assertEqual(got, {
            ("update", "unifi_cam", "aa:aa:aa:aa:aa:01\naa:aa:aa:aa:aa:02"),
            ("create", "unifi_iot", "aa:aa:aa:aa:aa:01"),
            ("update", "unifi_old", ""),
        })
        self.assertTrue(any("unifi_kids" in n for n in p.notes))
        # Only a new alias is created enabled; an update keeps the user's choice.
        self.assertEqual({a.payload["name"] for a in p.actions if "enabled" in a.payload}, {"unifi_iot"})

    def test_nodns_and_ignore_tag_make_no_alias(self):
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "note": "#cam #nodns"},
                   {"mac": "aa:aa:aa:aa:aa:02", "note": "#Private"}]
        p = s.plan_aliases(clients, [], {"prefix": "unifi_", "ignore_tag": "#private"})
        self.assertEqual([a.payload["name"] for a in p.actions], ["unifi_cam"])
        p = s.plan_aliases(clients, [], {"prefix": "unifi_"})
        self.assertEqual(sorted(a.payload["name"] for a in p.actions), ["unifi_cam", "unifi_private"])

    def test_ignore_tag_with_punctuation_gets_no_note(self):
        # A switch, as #nodns: "(#noalias)" makes no alias and no "skipped" note.
        for note in ("#iot #noalias)", "(#NoAlias)", "#iot, #noalias."):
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
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "note": "#2g #_ #cam"}]
        p = s.plan_aliases(clients, [], {"prefix": ""})
        self.assertEqual([a.payload["name"] for a in p.actions], ["cam"])
        self.assertTrue(any("'2g'" in n for n in p.notes), p.notes)
        self.assertTrue(any("'_'" in n for n in p.notes), p.notes)

    def test_alias_names_opnsense_reserves(self):
        # AliasNameField also refuses pf keywords and service or protocol names.
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "note": "#any #user #ssh #tcp #cam"}]
        p = s.plan_aliases(clients, [], {"prefix": ""})
        self.assertEqual([a.payload["name"] for a in p.actions], ["cam"])
        for word in ("any", "user", "ssh", "tcp"):
            self.assertTrue(any(f"'{word}'" in n for n in p.notes), (word, p.notes))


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

        net = s.normalize_official_network({"name": "Old", "management": "UNMANAGED", "vlanId": 10})
        plan = s.plan_vlans([{"if": "vtnet1", "tag": "10", "descr": "New"}], [net], {"parents": ["vtnet1"]})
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
        opn, calls = self.opn({"add_alias": "cannot connect: timed out"})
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
                with redirect_stdout(io.StringIO()), self.assertRaises(s.Refused):
                    s.apply(s.Plan(actions), Opn(), None, None, "opnsense_to_unifi")
                self.assertEqual(calls, want)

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
        with redirect_stdout(io.StringIO()), self.assertRaises(s.ApiError) as ctx:
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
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
                self.assertRaises(s.Terminated):
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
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
    state: ClassVar[dict] = {}
    calls: ClassVar[list] = []
    fail_paths: ClassVar[set] = set()          # paths that answer {"result": "failed"}
    deny: ClassVar[set] = set()                # paths the API user lacks the privilege for (403)
    reload_answer: ClassVar[dict] = {"status": "ok"}
    reload_code: ClassVar[int] = 200
    dnsmasq_status: ClassVar[dict] = {"status": "running"}     # GET dnsmasq/service/status
    host_fields: ClassVar[tuple] = ("host", "domain", "ip", "hwaddr", "descr", "local")    # get_host's model

    def _rows(self, rows, params):
        # As the real searches: page `current` of `rowCount` rows; -1 (the default) means all.
        cur, n = int(params.get("current", 1)), int(params.get("rowCount", -1))
        chunk = rows if n < 0 else rows[(cur - 1) * n:cur * n]
        return self._send({"rows": chunk, "rowCount": len(chunk), "total": len(rows), "current": cur})

    def _handle(self, method):
        expected = "Basic " + base64.b64encode(b"k:s").decode()
        if self.headers.get("Authorization") != expected:
            return self._send({"status": 401}, 401)
        raw = self._body()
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
            return self._rows(st["leases"], params)
        if path == "dnsmasq/settings/get_host":
            return self._send({"host": {k: "" for k in FakeOPNsense.host_fields}})
        if path == "dnsmasq/settings/search_host":
            return self._rows(st["hosts"], params)
        if path == "dnsmasq/settings/add_host":
            st["hosts"].append(dict(body["host"], uuid=str(uuidlib.uuid4())))
            return self._send({"result": "saved"})
        if path.startswith("dnsmasq/settings/set_host/"):
            u = path.rsplit("/", 1)[1]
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
            return self._rows(st["aliases"], params)                 # content newline-joined, as the real one
        if path == "interfaces/vlan_settings/get_item":
            return self._send({"vlan": {"if": {
                "": {"value": "none", "selected": 1},
                "vtnet0": {"value": "vtnet0 (00:11:22:33:44:00) [WAN]", "selected": 0},
                "vtnet1": {"value": "vtnet1 (00:11:22:33:44:01) [LAN]", "selected": 0}}, "tag": ""}})
        if path == "firewall/alias/add_item" and "alias" not in (body or {}):
            return self._send({"result": "failed"})                    # the no-op write probe
        if path == "firewall/alias/add_item":
            st["aliases"].append(dict(body["alias"], uuid=str(uuidlib.uuid4())))
            return self._send({"result": "saved"})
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
    state: ClassVar[dict] = {}
    mode = "os"
    key_on_classic = True
    classic_deny: ClassVar[set] = set()        # classic paths refused even when signed in
    starting = False                           # legacy app still starting: 200 on every path
    login_status: int | None = None            # e.g. 499: a cloud account with two-step login
    csrf = "tok"                               # UniFi OS rotates it on each signed-in write
    csrf_n = 0
    sites_before: ClassVar[list] = []          # more sites, listed before "default": (short name, name)
    SITE = "11111111-2222-3333-4444-555555555555"
    root_redirect: str | None = None           # UniFi OS: where GET / redirects (newer firmware), if anywhere
    logouts: ClassVar[list] = []               # the sign-outs: (path, session cookie sent)
    logout_status = 200
    version = "10.0.160"                       # the official API's applicationVersion

    def _classic_authed(self, write):
        if self.mode == "os" and self.key_on_classic and self.headers.get("X-API-KEY") == "key":
            return True
        cookie = self.headers.get("Cookie") or ""
        if "unifises=sess" not in cookie and "TOKEN=sess" not in cookie:
            return False
        return not write or self.headers.get("X-CSRF-Token") == FakeUniFi.csrf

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

    def _official(self, method, path, query, body):
        if self.headers.get("X-API-KEY") != "key":
            return self._send({"statusCode": 401, "code": "api.authentication.missing-credentials",
                               "message": "Missing credentials"}, 401)
        st = self.state
        FakeUniFi.official_calls.append((method, path))
        if path == "info" and method == "GET":
            return self._send({"applicationVersion": self.version})
        if path == "sites" and method == "GET":
            return self._page([{"id": f"id-{ref}", "internalReference": ref, "name": name}
                               for ref, name in self.sites_before]
                              + [{"id": self.SITE, "internalReference": "default", "name": "Default"}], query)
        if path == f"sites/{self.SITE}/devices" and method == "GET":
            return self._page([{"id": d["_id"], "macAddress": d["mac"], "name": d["name"]}
                               for d in st.get("devices", [])], query)
        base = f"sites/{self.SITE}/networks"
        if path == base and method == "GET":
            return self._page([{k: v for k, v in n.items() if k != "dhcpGuarding"} for n in st["onets"]], query)
        if path == base and method == "POST":
            if body.get("management") != "UNMANAGED" or not body.get("name") or not body.get("vlanId") \
                    or "enabled" not in body:
                return self._send({"statusCode": 400, "message": "bad body"}, 400)
            net = dict(body, id=str(uuidlib.uuid4()), default=False, metadata={"origin": "USER_DEFINED"})
            st["onets"].append(net)
            return self._send(net, 201)
        if path.startswith(base + "/"):
            nid = path.rsplit("/", 1)[1]
            cur = next((n for n in st["onets"] if n["id"] == nid), None)
            if cur is None:
                return self._send({"statusCode": 404, "message": "not found"}, 404)
            if method == "GET":
                return self._send(cur)
            if method == "PUT":
                if not {"management", "name", "enabled", "vlanId"} <= set(body):
                    return self._send({"statusCode": 400, "message": "bad body"}, 400)
                cur.clear()
                cur.update(dict(body, id=nid, default=False, metadata={"origin": "USER_DEFINED"}))
                return self._send(cur)
        return self._send({"statusCode": 404, "message": "not found"}, 404)

    def _handle(self, method):
        raw = self._body()
        body = json.loads(raw) if raw else None
        parts = urlsplit(self.path)
        path, query = parts.path, parts.query
        st = self.state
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
                    return self._send({"error": "MFA required"}, self.login_status)
                if (body or {}).get("password") != "p":
                    return self._send({"error": "bad"}, 401)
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
            if path == "/" and method == "GET" and self.starting:
                # While it starts, the app answers every path with a status page (200).
                html = b'<html><head><base href="/manage/"></head>starting</html>'
                self.send_response(200)
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return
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
        if path in self.classic_deny:
            return self._send({"meta": {"rc": "error", "msg": "api.err.NoPermission"}}, 403)
        if path == "/api/s/default/self" and method == "GET":
            return self._ok([{"name": "admin"}])
        if path == "/api/self/sites" and method == "GET":
            return self._ok([{"name": ref, "desc": name} for ref, name in self.sites_before]
                            + [{"name": "default", "desc": "Default"}])
        if path == "/api/s/default/rest/networkconf":
            if method == "GET":
                return self._ok(st["nets"])
            net = dict(body, _id=str(uuidlib.uuid4()))
            st["nets"].append(net)
            return self._ok([net])
        if path.startswith("/api/s/default/rest/networkconf/") and method == "PUT":
            nid = path.rsplit("/", 1)[1]
            if not {"_id", "name", "purpose", "vlan", "vlan_enabled"} <= set(body):     # the whole object
                return self._send({"meta": {"rc": "error", "msg": "api.err.InvalidPayload"}}, 400)
            st["nets"] = [body if x["_id"] == nid else x for x in st["nets"]]
            return self._ok([body])
        if path == "/api/s/default/rest/user" and method == "GET":
            return self._ok(st["users"])
        if path == "/api/s/default/stat/device-basic" and method == "GET":
            return self._ok(st.get("devices", []))
        if path == "/api/s/default/list/usergroup" and method == "GET":
            return self._ok(st["groups"])
        if path.startswith("/api/s/default/upd/user/") and method == "POST":
            uid = path.rsplit("/", 1)[1]
            for u in st["users"]:
                if u["_id"] == uid:
                    u.update(body)
                    return self._ok([])
            return self._send({"meta": {"rc": "error", "msg": "api.err.UnknownUser"}}, 400)
        if path == "/api/s/default/group/user" and method == "POST":
            data = body["objects"][0]["data"]
            if any(s.norm_mac(u["mac"]) == data["mac"] for u in st["users"]):
                return self._send({"meta": {"rc": "error", "msg": "api.err.MacUsed"}}, 400)
            user = dict(data, _id=str(uuidlib.uuid4()))
            st["users"].append(user)
            return self._ok([{"meta": {"rc": "ok"}, "data": [user]}])
        return self._send({"meta": {"rc": "error", "msg": "api.err.NotFound"}}, 404)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")


FakeUniFi.official_calls = []
FakeUniFi.classic_calls = []


class FakeAlerts(Quiet):
    got: ClassVar[list] = []

    def do_POST(self):
        FakeAlerts.got.append((self.path, dict(self.headers), self._body().decode()))
        self._send({"ok": True})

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
            "vlans": [{"uuid": "v1", "if": "vtnet1", "tag": "10", "descr": "IoT", "vlanif": "vlan0.10"},
                      {"uuid": "v2", "if": "vtnet1", "tag": "30", "descr": "Cameras", "vlanif": "vlan0.30"},
                      {"uuid": "v3", "if": "vtnet0", "tag": "6", "descr": "WAN internet", "vlanif": "vlan0.6"}],
            "leases": [{"address": "192.168.30.20", "hwaddr": "aa:aa:aa:aa:aa:01", "hostname": "IPC"}],
            "hosts": [{"uuid": "manual", "host": "router", "ip": "10.20.1.1", "hwaddr": "", "descr": "by hand"},
                      {"uuid": "h1", "host": "camcab", "ip": "10.20.30.20", "hwaddr": "aa:aa:aa:aa:aa:01",
                       "descr": ""},
                      {"uuid": "h2", "host": "office-ap", "ip": "10.20.1.24", "hwaddr": "aa:aa:aa:aa:aa:02",
                       "descr": ""}],
            "aliases": [],
        }
        FakeOPNsense.calls, FakeOPNsense.fail_paths, FakeOPNsense.deny = [], set(), set()
        FakeOPNsense.reload_answer, FakeOPNsense.reload_code = {"status": "ok"}, 200
        FakeOPNsense.host_fields = ("host", "domain", "ip", "hwaddr", "descr", "local")
        FakeUniFi.mode, FakeUniFi.key_on_classic, FakeUniFi.login_status = "os", True, None
        FakeUniFi.csrf, FakeUniFi.csrf_n, FakeUniFi.sites_before = "tok", 0, []
        FakeUniFi.official_calls, FakeUniFi.classic_calls = [], []
        FakeUniFi.classic_deny, FakeUniFi.starting = set(), False
        FakeUniFi.logouts, FakeUniFi.logout_status = [], 200
        FakeUniFi.state = {
            "nets": [{"_id": "lan", "name": "Default", "purpose": "corporate"},
                     {"_id": "n10", "name": "iot", "purpose": "vlan-only", "vlan_enabled": True, "vlan": "10",
                      "enabled": True, "site_id": "s"}],
            "onets": [{"id": "def", "name": "Default", "management": "GATEWAY", "vlanId": 1, "enabled": True,
                       "default": True, "metadata": {"origin": "SYSTEM_DEFINED"}},
                      {"id": "n10", "name": "iot", "management": "UNMANAGED", "vlanId": 10, "enabled": True,
                       "default": False, "metadata": {"origin": "USER_DEFINED"}}],
            "users": [{"_id": "u1", "mac": "AA:AA:AA:AA:AA:01", "name": "Cam Entrada", "note": "#cam"},
                      {"_id": "u9", "mac": "aa:aa:aa:aa:aa:09", "name": "Named by hand"}],
            "groups": [{"_id": "g1", "name": "Default", "attr_hidden_id": "Default"}],
        }
        FakeAlerts.got = []
        self.o_srv, o_url = serve(FakeOPNsense, self.tls)
        self.u_srv, self.u_url = serve(FakeUniFi, self.tls)
        self.a_srv, self.a_url = serve(FakeAlerts)
        self.cfg = {
            "opnsense": {"url": o_url, "key": "k", "secret": "s"},
            "unifi": {"url": self.u_url, "api_key": "key"},
            "vlans": {"parents": ["vtnet1"], "dhcp_guard": "10.20.{vlan}.1"},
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
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = s.main(["-c", path, *args])
        return rc, out.getvalue(), err.getvalue()

    def with_alerts(self):
        os.environ["TEST_NTFY_URL"] = self.a_url + "/homelab-topic"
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
        self.assertEqual(nets["Cameras"]["vlanId"], 30)
        self.assertEqual(nets["Cameras"]["management"], "UNMANAGED")
        self.assertEqual(nets["Cameras"]["dhcpGuarding"], {"trustedDhcpServerIpAddresses": ["10.20.30.1"]})
        self.assertEqual(nets["IoT"]["id"], "n10")                         # renamed from 'iot'
        self.assertEqual(nets["IoT"]["dhcpGuarding"], {"trustedDhcpServerIpAddresses": ["10.20.10.1"]})
        self.assertNotIn("WAN internet", nets)
        self.assertEqual(len(FakeUniFi.state["nets"]), 2)                  # classic networks untouched
        users = self.users()
        self.assertEqual(users["aa:aa:aa:aa:aa:01"]["name"], "camcab")
        self.assertEqual(users["aa:aa:aa:aa:aa:02"]["name"], "office-ap")    # created
        self.assertEqual(users["aa:aa:aa:aa:aa:02"]["usergroup_id"], "g1")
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
        self.assertEqual(nets["Cameras"]["vlanId"], 30)
        self.assertNotIn("dhcpGuarding", nets["Cameras"])
        self.assertEqual(nets["IoT"]["id"], "n10")                         # renamed from 'iot'
        self.assertEqual(nets["IoT"]["dhcpGuarding"], {"trustedDhcpServerIpAddresses": ["10.9.9.9"]})
        rc, out = self.run_sync(jobs=["vlans"])
        self.assertIn("Everything is in sync", out)

    def test_dry_run_changes_nothing(self):
        rc, out = self.run_sync(apply=False)
        self.assertEqual(rc, 0, out)
        self.assertIn("4 change(s)", out)
        self.assertIn("Dry run", out)
        self.assertEqual(len(FakeUniFi.state["onets"]), 2)
        self.assertEqual(self.users()["aa:aa:aa:aa:aa:01"]["name"], "Cam Entrada")
        self.assertFalse(any(m in ("POST", "PUT") for m, _ in FakeUniFi.official_calls))
        self.assertFalse(any(m == "POST" for m, _ in FakeUniFi.classic_calls))

    def test_key_refused_on_classic_falls_back_to_login(self):
        FakeUniFi.key_on_classic = False
        self.cfg["unifi"].update(username="u", password="p")
        rc, out = self.run_sync()
        self.assertEqual(rc, 0, out)
        self.assertIn("refused the API key", out)
        self.assertEqual(self.users()["aa:aa:aa:aa:aa:01"]["name"], "camcab")
        self.assertIn("Cameras", self.onets())                            # official API still used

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
        self.assertEqual(ids, ["def", "n10", "x0", "x1", "x2"])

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
        self.assertEqual(nets["Cameras"]["purpose"], "vlan-only")         # classic networks used
        self.assertEqual(nets["Cameras"]["vlan"], 30)
        self.assertIn("IoT", nets)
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
                               unifi_os=True).set_client_name("u1", cookie)
                self.assertEqual(self.users()["aa:aa:aa:aa:aa:01"]["name"], cookie)
        for value in ("sess", "a.!!.c", "a.e30.c", "a.bm90IGpzb24.c", f"a.{'W' * 4000}.c"):    # {} and not JSON
            self.assertIsNone(s.jwt_csrf(value), value)

    def test_unifi_devices_are_not_added_as_clients(self):
        # office-ap (aa:..:02) is a reservation UniFi has no client for: an access point here.
        FakeUniFi.state["devices"] = [{"_id": "d2", "mac": "AA:AA:AA:AA:AA:02", "name": "AP"}]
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
        self.assertEqual(self.users()["aa:aa:aa:aa:aa:01"]["name"], "camcab")      # the rename went on

    def test_no_device_read_without_creates(self):
        self.cfg["names"] = {"create_missing": False}
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual(rc, 0, out)
        self.assertNotIn(("GET", f"sites/{FakeUniFi.SITE}/devices"), FakeUniFi.official_calls)

    def test_site_by_name_or_id_on_the_classic_api(self):
        FakeUniFi.sites_before = [("abc123", "Office")]
        for site in ("Default", FakeUniFi.SITE, "default"):
            with self.subTest(site=site):
                FakeUniFi.state["users"][0]["name"] = "Cam Entrada"
                self.cfg["unifi"] = {"url": self.u_url, "api_key": "key", "site": site}
                rc, out = self.run_sync(jobs=["names"])
                self.assertEqual(rc, 0, out)
                self.assertEqual(self.users()["aa:aa:aa:aa:aa:01"]["name"], "camcab")

    def test_site_with_a_space_is_quoted_on_the_classic_api(self):
        # Without a key, unifi.site goes into the path as typed: UniFi answers, not "cannot connect".
        for site in ("My Site", "caf\u00e9", "a/b"):
            with self.subTest(site=site), self.assertRaises(s.ApiError) as ctx:
                s.UniFiClassic(self.u_url, site=site, username="u", password="p", unifi_os=True).known_clients()
            self.assertIn("HTTP 404", str(ctx.exception))
        self.assertEqual([p for _, p in FakeUniFi.classic_calls],
                         ["/api/s/My%20Site/rest/user", "/api/s/caf%C3%A9/rest/user", "/api/s/a%2Fb/rest/user"])

    def test_vlan_limit_follows_the_network_version(self):
        FakeOPNsense.state["vlans"].append({"uuid": "v4", "if": "vtnet1", "tag": "4005", "descr": "High",
                                            "vlanif": "vlan0.4005"})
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
        self.assertIn("Cameras", {n["name"] for n in FakeUniFi.state["nets"]})
        self.assertEqual(self.users()["aa:aa:aa:aa:aa:01"]["name"], "camcab")

    def test_classic_network_create_sends_its_group(self):
        # go-unifi sends networkgroup with a VLAN-only network; a server may need it.
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}        # no key: the classic API
        rc, out = self.run_sync(jobs=["vlans"])
        self.assertEqual(rc, 0, out)
        net = next(n for n in FakeUniFi.state["nets"] if n["name"] == "Cameras")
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
                                        for p in ("/hc/fail", "/homelab-topic")}),
                                      (ValueError("mac\x1b"), 143,
                                       {p: "unexpected ValueError: mac?; then stopped by SIGTERM (time limit or stop)"
                                        for p in ("/hc/fail", "/homelab-topic")})):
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
                         {p: "boom; then stopped by SIGTERM (time limit or stop)" for p in ("/hc/fail", "/homelab-topic")})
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
        self.assertEqual(FakeOPNsense.state["aliases"][0]["name"], "unifi_cam")
        self.assertIn(("POST", "firewall/alias/reconfigure"), FakeOPNsense.calls)
        # Then one alias gains a MAC and a stale one is emptied.
        FakeUniFi.state["users"][1]["note"] = "#cam"
        FakeOPNsense.state["aliases"].append({"uuid": "a9", "name": "unifi_old", "type": "mac",
                                              "content": "aa:aa:aa:aa:aa:07", "description": s.ALIAS_MARK})
        FakeOPNsense.calls = []
        rc, out = self.run_sync(jobs=["aliases"])
        self.assertEqual(rc, 0, out)
        aliases = {a["name"]: a for a in FakeOPNsense.state["aliases"]}
        self.assertEqual(sorted(aliases["unifi_cam"]["content"].split("\n")), ["aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:09"])
        self.assertEqual(aliases["unifi_old"]["content"], "")
        self.assertIn(("POST", "firewall/alias/set_item/a9"), FakeOPNsense.calls)
        self.assertIn(("POST", "firewall/alias/reconfigure"), FakeOPNsense.calls)
        rc, out = self.run_sync(jobs=["aliases"])
        self.assertIn("Everything is in sync", out)

    def test_failed_change_still_reloads_what_was_saved(self):
        # The first alias is saved, the second fails: the saved one must still go live,
        # because the next run sees nothing left to do for it.
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        FakeUniFi.state["users"][1]["note"] = "#iot"
        FakeOPNsense.state["aliases"] = [{"uuid": "a1", "name": "unifi_iot", "type": "mac", "content": "",
                                          "description": s.ALIAS_MARK}]
        FakeOPNsense.fail_paths = {"firewall/alias/set_item/a1"}
        with self.assertRaises(s.ApiError):
            self.run_sync(jobs=["aliases"])
        self.assertEqual(FakeOPNsense.state["aliases"][1]["name"], "unifi_cam")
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
        # 25.7 and 26.1 answer the reload "ok" also when Dnsmasq did not start again.
        for answer, fails in (({"status": "stopped"}, True), ({"status": "disabled"}, False), ({}, False)):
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

    def test_emptied_alias_without_uuid_counts_once(self):
        # Its ref is None, as every create's: the creates must not count as deletes.
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        self.cfg["max_deletes"] = 1
        FakeOPNsense.state["aliases"] = [{"name": "unifi_old", "type": "mac", "content": "aa:aa:aa:aa:aa:09",
                                          "description": s.ALIAS_MARK}]
        rc, out = self.run_sync(jobs=["aliases"], apply=False)
        self.assertEqual(rc, 0, out)
        self.assertIn("create MAC alias unifi_cam", out)
        self.cfg["max_deletes"] = 0
        rc, out = self.run_sync(jobs=["aliases"], apply=False)
        self.assertIn("Plan deletes or empties 1 entries (limit 0)", out)

    def test_alias_losing_more_than_half_counts_as_a_delete(self):
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        self.cfg["max_deletes"] = 0
        for content, stops in (("AA:AA:AA:AA:AA:01,aa:aa:aa:aa:aa:07,aa:aa:aa:aa:aa:08", True),   # 2 of 3 gone
                               ("aa:aa:aa:aa:aa:01,aa:aa:aa:aa:aa:07", False)):                   # 1 of 2
            with self.subTest(content=content):
                FakeOPNsense.state["aliases"] = [{"uuid": "a1", "name": "unifi_cam", "type": "mac",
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

    def test_refuses_on_empty_unifi_with_aliases(self):
        self.cfg["aliases"] = {"enabled": True}
        FakeUniFi.state["users"] = []
        rc, out = self.run_sync()
        self.assertEqual(rc, 2)
        self.assertIn("refusing", out)

    def test_refuses_on_empty_unifi_when_naming_in_unifi(self):
        # OPNsense -> UniFi: an empty client list must not turn every Hosts entry into a new UniFi client.
        FakeUniFi.state["users"] = []
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual(rc, 2)
        self.assertIn("refusing", out)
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
        for n, rc_wanted in ((51, 2), (50, 0)):
            with self.subTest(n=n):
                FakeOPNsense.state["hosts"] = [{"uuid": f"h{i}", "host": f"dev{i}", "ip": f"10.20.2.{i}",
                                                "hwaddr": f"aa:bb:cc:00:00:{i:02x}", "descr": ""} for i in range(n)]
                rc, out = self.run_sync(jobs=["names"])
                self.assertEqual(rc, rc_wanted, out)
                self.assertEqual("limit 50" in out, rc_wanted == 2, out)
                self.assertEqual(len(FakeUniFi.state["users"]), 2 + (n if rc_wanted == 0 else 0))

    def test_default_delete_limit(self):
        # No max_deletes in the config: 10 emptied aliases go through, 11 stop. unifi_cam stays
        # filled, so the brake for emptying every managed alias isn't what stops it.
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        for n, rc_wanted in ((11, 2), (10, 0)):
            with self.subTest(n=n):
                cam = {"uuid": "cam", "name": "unifi_cam", "type": "mac", "content": "aa:aa:aa:aa:aa:01",
                       "description": s.ALIAS_MARK}
                FakeOPNsense.state["aliases"] = [cam] + [
                    {"uuid": f"a{i}", "name": f"unifi_old{i}", "type": "mac", "content": "aa:aa:aa:aa:aa:07",
                     "description": s.ALIAS_MARK} for i in range(n)]
                rc, out = self.run_sync(jobs=["aliases"])
                self.assertEqual(rc, rc_wanted, out)
                self.assertEqual("limit 10" in out, rc_wanted == 2, out)
                emptied = [a for a in FakeOPNsense.state["aliases"] if a["name"].startswith("unifi_old")
                           and not a["content"]]
                self.assertEqual(len(emptied), 0 if rc_wanted else n)

    def test_direction_both_not_built(self):
        self.cfg["names"] = {"direction": "both"}
        with self.assertRaises(s.ConfigError):
            self.run_sync()

    def test_direction_not_read_when_names_is_off(self):
        self.cfg["names"] = {"enabled": False, "direction": "both", "name_from": "nick"}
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
        self.assertEqual(hosts["cam-entrada"]["ip"], "192.168.30.20")
        self.assertIn("router", hosts)                                     # manual entry untouched
        self.assertIn(("POST", "dnsmasq/service/reconfigure"), FakeOPNsense.calls)

    def old_direction_hosts(self):
        """The hand-made entry, one of ours with an old IP, one of ours for a MAC no client has."""
        self.cfg["names"] = {"direction": "unifi_to_opnsense", "domain": "home.arpa"}
        FakeOPNsense.state["hosts"] = [
            FakeOPNsense.state["hosts"][0],
            {"uuid": "m1", "host": "cam-entrada", "domain": "home.arpa", "ip": "10.20.30.99",
             "hwaddr": "aa:aa:aa:aa:aa:01", "descr": s.HOST_MARK + "aa:aa:aa:aa:aa:01"},
            {"uuid": "m7", "host": "gone", "domain": "home.arpa", "ip": "10.20.1.7",
             "hwaddr": "aa:aa:aa:aa:aa:07", "descr": s.HOST_MARK + "aa:aa:aa:aa:aa:07"}]
        FakeOPNsense.state["leases"].insert(0, {"address": "192.168.1.50", "hwaddr": "aa:aa:aa:aa:aa:05",
                                                "hostname": "no-client"})

    def test_old_direction_updates_and_removes_its_hosts(self):
        self.old_direction_hosts()
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual(rc, 0, out)
        hosts = {h["uuid"]: h for h in FakeOPNsense.state["hosts"]}
        self.assertEqual(sorted(hosts), ["m1", "manual"])                  # updated in place; the stale one gone
        self.assertEqual(hosts["m1"]["ip"], "192.168.30.20")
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
        self.assertIn("cannot connect: timed out", str(ctx.exception))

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
        self.assertIn("/homelab-topic", paths)
        self.assertIn("HTTP 401", paths["/homelab-topic"][1])
        self.assertEqual(paths["/homelab-topic"][0].get("Title"), "unifi-opnsense-sync failed")
        self.assertEqual(paths["/homelab-topic"][0].get("Authorization"), "Bearer t")

    def test_main_failure_ntfy_alert_is_tagged_high_priority(self):
        cfg = self.with_alerts()
        cfg["unifi"] = dict(cfg["unifi"], api_key="nope")
        rc, _out, _err = self.run_main(cfg, "--only", "vlans")
        self.assertEqual(rc, 1)
        headers = {p: h for p, h, _ in FakeAlerts.got}["/homelab-topic"]
        self.assertEqual((headers.get("Tags"), headers.get("Priority")), ("warning", "high"))

    def test_main_unknown_job_alerts(self):
        rc, out, err = self.run_main(self.with_alerts(), "--only", "vlans,bogus")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("error: unknown job(s): bogus", err)
        self.assertIn("unknown job(s): bogus", {p: b for p, _, b in FakeAlerts.got}.get("/homelab-topic", ""))

    def test_long_alert_text_is_cut(self):
        s.send_alerts(self.with_alerts(), False, "x" * 20000)
        self.assertEqual({p: len(b) for p, _, b in FakeAlerts.got}, {"/hc/fail": 10000, "/homelab-topic": 4000})

    def test_ntfy_text_is_cut_by_bytes(self):
        # ntfy's limit is in bytes (4096): a longer text becomes an attachment. No character cut in two.
        s.send_alerts(self.with_alerts(), False, "x" + "\u00e9" * 5000)
        body = {p: b for p, _, b in FakeAlerts.got}["/homelab-topic"]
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
        self.assertIn("unexpected KeyError", paths.get("/homelab-topic", ""))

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
        body = {p: b for p, _, b in FakeAlerts.got}["/homelab-topic"]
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
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "unifi_opnsense_sync.py")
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
        script = os.path.dirname(os.path.abspath(__file__))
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
                    self.assertEqual({p: b for p, _, b in FakeAlerts.got}, {"/hc/fail": want, "/homelab-topic": want})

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
            print("C\u00e1mara \U0001f4f7")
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
                self.assertIn(b"C\xe1mara \\U0001f4f7\n", out.buffer.getvalue())

    def test_main_secret_after_env_is_not_shown(self):
        # The secret itself written after "env:": not in the error nor in the alerts.
        cfg = self.with_alerts()
        cfg["opnsense"] = dict(cfg["opnsense"], secret="env:w86XNZob/8Oq8aC5hxh2he+vLN9Jr")
        for args in ((), ("--check",)):
            with self.subTest(args=args):
                FakeAlerts.got = []
                rc, out, err = self.run_main(cfg, *args)
                self.assertEqual(rc, 1, out + err)
                self.assertIn("error: config: a value starts with env: but no variable name follows", err)
                self.assertNotIn("w86XNZob", out + err + repr(FakeAlerts.got))
                self.assertEqual(bool(FakeAlerts.got), not args)

    def test_main_unset_env_name_shown_only_when_upper_case(self):
        # A token or key of letters and digits after "env:" looks like a name: only OPN_KEY-like ones are shown.
        cfg = self.with_alerts()
        for value, shown in (("tk_abcdefghijklmnopqrstuvwxyz123", False), ("Xk3pQ9rT7vLm2NbH8cWd", False),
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
        FakeOPNsense.state["hosts"][1]["host"] = "cam\nDone.\x1b[2J"
        FakeOPNsense.state["hosts"].append({"uuid": "h3", "host": "new\nDone.\x1b[2J", "ip": "10.20.1.25",
                                            "hwaddr": "aa:aa:aa:aa:aa:03", "descr": ""})
        self.cfg["names"] = {"create_missing": False}             # a note for the one UniFi hasn't seen
        for apply in (False, True):
            with self.subTest(apply=apply):
                rc, out = self.run_sync(apply=apply, jobs=["names"])
                self.assertEqual(rc, 0, out)
                self.assertNotIn("\x1b", out)
                self.assertIn("  - UniFi: name aa:aa:aa:aa:aa:01 'cam?Done.?[2J'", out)
                self.assertIn("note: new?Done.?[2J (aa:aa:aa:aa:aa:03)", out)
                self.assertEqual([x for x in out.splitlines() if x == "Done."], ["Done."] if apply else [])
        self.assertIn("  applying: UniFi: name aa:aa:aa:aa:aa:01 'cam?Done.?[2J'", out)
        self.assertEqual(str(s.ApiError("x\ny\x1b[2J\x9b")), "x?y?[2J?")
        s.send_alerts(self.with_alerts(), False, "error: a\nb\x1b")
        self.assertEqual({b for _, _, b in FakeAlerts.got}, {"error: a?b?"})

    def test_odd_characters_from_a_server_show_as_question_marks(self):
        # A lone surrogate can't be printed (every run would end in UnicodeEncodeError); bidi overrides
        # and line separators change how a line reads. ZWJ (emoji, Indic names) stays.
        name = json.loads('"cam\\ud800"') + "\u202ex\u2066y\u2028z\u2029\u200dok"
        self.assertEqual(s.printable(name), "cam??x?y?z?\u200dok")
        s.printable(name).encode("utf-8")
        FakeOPNsense.state["hosts"][1]["host"] = name
        rc, out = self.run_sync(apply=False, jobs=["names"])
        self.assertEqual(rc, 0, out)
        self.assertIn("'cam??x?y?z?\u200dok'", out)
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
        self.assertIn("/homelab-topic", {p for p, _, _ in FakeAlerts.got})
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
        self.assertEqual(alerts.get("/homelab-topic"), "stopped by SIGTERM (time limit or stop)")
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
        self.assertIn("/homelab-topic", {p for p, _, _ in FakeAlerts.got})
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
        self.assertIn("/homelab-topic", {p for p, _, _ in FakeAlerts.got})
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
        alert = {p: b for p, _, b in FakeAlerts.got}.get("/homelab-topic", "")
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
        self.assertIn("/homelab-topic", {p for p, _, _ in FakeAlerts.got})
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
                self.assertEqual(alerts.get("/homelab-topic"), f"error: {why}")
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
    out = [f"{k} = {val(v)}" for k, v in lines]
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
                              ("--apply # since May", "unrecognized arguments: # since May"),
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


class Check(FakeServers):
    def check(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = s.check(self.cfg, list(s.JOBS))
        return rc, out.getvalue()

    def test_all_ok(self):
        self.cfg["aliases"] = {"enabled": True}
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("FAIL", out)
        for line in ("ok    OPNsense: key accepted", "ok    OPNsense: VLANs readable (2 on vtnet1)",
                     "ok    OPNsense: Dnsmasq hosts readable", "ok    OPNsense: can edit aliases",
                     "ok    UniFi: API key accepted (Network 10.0.160)", "ok    UniFi: site 'default' found",
                     "signed in with API key", "note  UniFi: write rights are not checked"):
            self.assertIn(line, out)
        self.assertIn(("POST", "firewall/alias/add_item"), FakeOPNsense.calls)
        self.assertEqual(FakeOPNsense.state["aliases"], [])               # the probe saved nothing
        self.assertFalse(any(m in ("POST", "PUT") for m, _ in FakeUniFi.official_calls + FakeUniFi.classic_calls))

    def odd(self, code, headers=(), raw=b""):
        FakeOdd.code, FakeOdd.reply_headers, FakeOdd.raw = code, list(headers), raw
        srv, url = serve(FakeOdd)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return url

    def test_key_accepted_only_for_200_and_403(self):
        for code in (404, 500):
            with self.subTest(code=code):
                url = self.odd(code)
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
                url = self.odd(200, [("Content-Type", "text/html")], raw)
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
        # Newer UniFi OS firmware redirects / (not to /manage): a key proves UniFi OS anyway.
        with mock.patch.object(FakeUniFi, "root_redirect", "/login"):
            rc, out = self.check()
            self.assertEqual(rc, 0, out)
            rc, out, err = self.run_main(self.cfg)
            self.assertEqual(rc, 0, out + err)
            self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}     # no key: probed
            rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn("redirect to /login not followed", out)

    def test_unifi_os_setting_needs_no_root_page(self):
        # unifi_os true or false is taken as the runs take it: / (which may redirect) isn't asked.
        request = s.Http.request
        paths: list = []

        def record(http, method, path, *a, **k):
            paths.append(path)
            return request(http, method, path, *a, **k)
        for mode, unifi_os in (("os", True), ("legacy", False)):
            with self.subTest(unifi_os=unifi_os), mock.patch.object(FakeUniFi, "root_redirect", "/login"), \
                    mock.patch.object(s.Http, "request", record):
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
                self.assertIn(f'FAIL  OPNsense: the API user lacks "{privilege}" ->', out)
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
        for change, text in (({"names": {"direction": "both"}}, "names.direction = 'both' is not built yet"),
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
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.example.toml"), "rb") as f:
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
        for guard in (True, 5, [1], ["10.20.{vlan}.1", 2]):
            with self.subTest(guard=guard):
                cfg = dict(self.cfg, vlans=dict(self.cfg["vlans"], dhcp_guard=guard))
                rc, out, err = self.run_main(cfg)
                self.assertEqual(rc, 1, out + err)
                self.assertEqual(err, "error: config: vlans.dhcp_guard must be text or a list of text\n")
        cfg = dict(self.cfg, vlans=dict(self.cfg["vlans"], dhcp_guard=["10.20.{vlan}.1", "10.20.{vlan}.2"]))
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
        paths = {p for _, p in FakeOPNsense.calls}
        self.assertFalse(any(p.startswith(("interfaces/", "firewall/")) for p in paths), paths)
        self.assertIn("dnsmasq/settings/search_host", paths)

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
        FakeOdd.code, FakeOdd.reply_headers, FakeOdd.raw = 404, [], b""
        srv, odd = serve(FakeOdd)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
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
        self.assertIn("FAIL  UniFi returned no clients at all -> check unifi.site", out)
        self.assertNotIn("client names readable", out)
        # The vlans job alone reads no clients: the login's own check still passes.
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}
        FakeUniFi.mode = "legacy"
        out = io.StringIO()
        with redirect_stdout(out):
            rc = s.check(self.cfg, ["vlans"])
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("ok    UniFi: client names readable (signed in with username/password)", out.getvalue())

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

    def odd_server(self, code, headers=(), raw=b""):
        FakeOdd.code, FakeOdd.reply_headers, FakeOdd.raw = code, list(headers), raw
        srv, url = serve(FakeOdd)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return url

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
        for url in ("http://127.0.0.1:abc", "opnsense.lan"):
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
                self.send_response(200)
                self.send_header("Set-Cookie", "TOKEN=root-page; Path=/")
                self.end_headers()
                self.wfile.write(b"<html>UniFi OS</html>")
        Root.accept = "unset"
        srv, url = serve(Root)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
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

    def test_check_unifi_redirect_elsewhere_is_a_fail(self):
        for location, failed in (("/manage", False), ("/manage/", False), ("https://other.example/", True)):
            with self.subTest(location=location):
                url = self.odd_server(302, [("Location", location)])
                rep, out = s.Report(), io.StringIO()
                with redirect_stdout(out):
                    s.check_unifi({"unifi": {"url": url, "username": "u", "password": "p"}}, ["vlans"], rep)
                self.assertEqual("FAIL  UniFi: GET" in out.getvalue(), failed, out.getvalue())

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
                 ("names", "create_missing"), ("names", "reserve_ip"), ("names", "prune")]
        self.assertEqual(set(bools), set(s.keys_of("bool")))
        cases = [("vlans", "parents", "vtnet1", "config: vlans.parents must be a list"),
                 ("vlans", "parents", ["vtnet1", 1], "config: vlans.parents must be a list of card names"),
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
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.example.toml"), "rb") as f:
            example = tomllib.load(f)
        s.check_config(example)                                    # the documented config passes
        s.check_settings(example, list(s.JOBS))

    def test_section_that_is_not_a_table_is_a_clear_error(self):
        for section in ("vlans", "names", "aliases", "alerts"):
            for args in ((), ("--check",)):
                with self.subTest(section=section, args=args):
                    rc, out, err = self.run_main(dict(self.cfg, **{section: 1}), *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn(f"error: config: {section} must be a table ([{section}])", err)
                    self.assertNotIn("unexpected", err)
                    self.assertNotIn("Traceback", err)

    def test_exclude_tags_must_be_vlan_numbers(self):
        for value in (["guest"], [10, "x"], [1.5], [True], [99.0], [" 99"], ["+99"],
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
               "http://3232235786/SECRET", "http://192.0x0a.1.1/SECRET")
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
        # meta.count above the rows sent: the list was cut (seen on stat/event); missing clients would be "new".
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
                 "list/usergroup": lambda c: c.usergroups(), "stat/device-basic": lambda c: c.device_macs()}
        for path, data in (("rest/user", None), ("rest/user", {"a": 1}), ("rest/user", ["x"]),
                           ("rest/user", [{"mac": 123456}]), ("rest/user", [{"name": 5}]),
                           ("rest/user", [{"note": 5}]), ("rest/networkconf", [{"name": 5}]),
                           ("list/usergroup", ["x"]), ("stat/device-basic", [{"mac": 5}])):
            with self.subTest(path=path, data=data):
                url = self.odd_server(200, raw=json.dumps({"meta": {"rc": "ok"}, "data": data}).encode())
                with self.assertRaises(s.ApiError) as ctx:
                    reads[path](s.UniFiClassic(url, site="default", api_key="key"))
                self.assertIn(f"UniFi GET {path}: unexpected answer", str(ctx.exception))
        url = self.odd_server(200, raw=json.dumps({"meta": None, "data": []}).encode())
        with self.assertRaises(s.ApiError) as ctx:
            s.UniFiClassic(url, site="default", api_key="key").known_clients()
        self.assertIn("UniFi GET rest/user: unexpected answer", str(ctx.exception))
        nets = [{"name": None, "vlan": "1", "vlan_enabled": False}, {"name": "c", "vlan": " 10 ", "vlan_enabled": True}]
        url = self.odd_server(200, raw=json.dumps({"meta": {"rc": "ok"}, "data": nets}).encode())
        self.assertEqual([(n["name"], n["vlan"]) for n in s.UniFiClassic(url, api_key="key").networks()],
                         [("", None), ("c", 10)])

        opn = s.OPNsense("http://127.0.0.1:9", "k", "s")
        reads_opn = {"vlans": opn.vlans, "hosts": opn.hosts, "leases": opn.leases, "aliases": opn.aliases}
        for read, row in (("vlans", "x"), ("vlans", {"tag": "abc"}), ("vlans", {"tag": "10.5"}), ("vlans", {"tag": " "}),
                          ("vlans", {"tag": ["10"]}), ("vlans", {"tag": "10", "descr": 5}),
                          ("vlans", {"tag": "\x1c10"}), ("vlans", {"tag": "1" * 5000}),     # int() refuses them
                          ("hosts", {"descr": 5}), ("hosts", {"host": 5}), ("leases", {"address": 5}),
                          ("aliases", {"description": s.ALIAS_MARK, "content": "x"}), ("aliases", {"name": None})):
            with self.subTest(read=read, row=row), mock.patch.object(opn, "_call", return_value={"rows": [row]}):
                with self.assertRaises(s.ApiError) as ctx:
                    reads_opn[read]()
                self.assertIn("unexpected answer", str(ctx.exception))
        with mock.patch.object(opn, "_call", return_value={"rows": [{"tag": " 10 "}, {"tag": 30}, {"tag": ""}]}):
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
                    {"id": "n", "dhcpGuarding": {"trustedDhcpServerIpAddresses": [None]}}):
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
        odd = [{"vlan": "\u00b2", "vlan_enabled": True}, {"vlan": " 10\x1c", "vlan_enabled": True},
               {"vlan": "1" * 5000, "vlan_enabled": True}, {"vlan": 40.5, "vlan_enabled": True},
               {"vlan": True, "vlan_enabled": True}, {"purpose": "vlan-only", "vlan": "40"},
               {"purpose": "vlan-only", "vlan_enabled": True}]
        for i, net in enumerate(odd):
            with self.subTest(i=i):
                url = self.odd_server(200, raw=json.dumps({"meta": {"rc": "ok"}, "data": [net]}).encode())
                with self.assertRaises(s.ApiError) as ctx:
                    s.UniFiClassic(url, api_key="key").networks()
                self.assertIn("UniFi GET rest/networkconf: unexpected answer", str(ctx.exception))
        fine = [{"purpose": "corporate"}, {"vlan": "x", "vlan_enabled": False}, {"vlan": "", "vlan_enabled": True},
                {"purpose": "vlan-only", "vlan": 40, "vlan_enabled": True}]
        url = self.odd_server(200, raw=json.dumps({"meta": {"rc": "ok"}, "data": fine}).encode())
        self.assertEqual([n["vlan"] for n in s.UniFiClassic(url, api_key="key").networks()], [None, None, None, 40])
        official = s.UniFiOfficial("http://127.0.0.1:9", "key")
        official._site = {"id": "S"}
        for net in ({"vlanId": 40.0}, {"vlanId": True}, {"vlanId": "abc"}, {"vlanId": "1" * 5000},
                    {"management": "UNMANAGED"}):
            with self.subTest(net=str(net)[:20]), \
                    mock.patch.object(official, "_call", return_value={"data": [dict(net, id="n")], "totalCount": 1}):
                with self.assertRaises(s.ApiError) as ctx:
                    official.networks()
                self.assertIn("UniFi official API GET sites/S/networks: unexpected answer", str(ctx.exception))
        fine = [{"id": "d", "management": "GATEWAY"}, {"id": "e", "management": "GATEWAY", "vlanId": 1}]
        with mock.patch.object(official, "_call", return_value={"data": fine, "totalCount": 2}):
            self.assertEqual([n["vlan"] for n in official.networks()], [None, 1])

    def test_fake_opnsense_answers_as_the_real_one(self):
        # api-opnsense.md finding 8: alias rows newline-joined, del_host of an unknown uuid "not found",
        # set_* of an unknown uuid creates it, HTTP 400 {"status": 400, "message": …}.
        FakeOPNsense.state["aliases"] = [{"uuid": "a1", "name": "unifi_cam", "type": "mac",
                                          "content": "aa:aa:aa:aa:aa:01\naa:aa:aa:aa:aa:02", "description": s.ALIAS_MARK}]
        o = s.opnsense_client(self.cfg["opnsense"])
        self.assertEqual(o.aliases()[0]["content"], "aa:aa:aa:aa:aa:01\naa:aa:aa:aa:aa:02")
        o.del_host("nope")                                       # "not found" is done too
        self.assertEqual(len(FakeOPNsense.state["hosts"]), 3)
        new_h, new_a = "0b6c9a0e-3f1d-4c2a-9e57-1d2b3c4d5e6f", "7f3e2d1c-0b9a-4876-a543-210fedcba987"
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

    def test_ids_from_answers_are_quoted_in_paths(self):
        # An id with / ? # or .. must not send the write to another path of the server.
        opn = s.OPNsense(self.cfg["opnsense"]["url"], "k", "s")
        opn.set_host("a/b?c", {"host": "x"})
        opn.del_host("../x")
        opn.set_alias("a#b", {"name": "x"})
        self.assertEqual(FakeOPNsense.calls[-3:], [("POST", "dnsmasq/settings/set_host/a%2Fb%3Fc"),
                                                    ("POST", "dnsmasq/settings/del_host/..%2Fx"),
                                                    ("POST", "firewall/alias/set_item/a%23b")])
        classic = s.UniFiClassic(self.u_url, site="default", api_key="key")
        with self.assertRaises(s.ApiError):
            classic.set_client_name("a/b", "x")
        net = s.normalize_classic_network(dict(FakeUniFi.state["nets"][1], _id="a b"))
        classic.update_network(net, "x", None)
        self.assertEqual(FakeUniFi.classic_calls[-2:], [("POST", "/api/s/default/upd/user/a%2Fb"),
                                                        ("PUT", "/api/s/default/rest/networkconf/a%20b")])
        FakeUniFi.state["onets"].append({"id": "a b", "name": "x", "management": "UNMANAGED", "vlanId": 40})
        official = s.UniFiOfficial(self.u_url, "key")
        with self.assertRaises(s.ApiError) as ctx:
            official.networks()
        self.assertIn("HTTP 404", str(ctx.exception))                     # not "cannot connect"
        official._site = {"id": "S/1"}
        with self.assertRaises(s.ApiError):
            official.update_network({"id": "n?1", "vlan": 10, "raw": {}}, "x", None)
        self.assertEqual(FakeUniFi.official_calls[-2:], [("GET", f"sites/{FakeUniFi.SITE}/networks/a%20b"),
                                                         ("PUT", "sites/S%2F1/networks/n%3F1")])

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
            s.UniFiClassic(url, site="default", api_key="key").create_client("aa:aa:aa:aa:aa:01", "g1", "x")
        self.assertIn("UniFi POST group/user failed: api.err.MacUsed", str(ctx.exception))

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

    def test_self_hosted_app_starting_is_not_unifi_os(self):
        FakeUniFi.mode, FakeUniFi.starting = "legacy", True
        classic = s.UniFiClassic(self.u_url, site="default", api_key=None, username="u", password="p")
        self.assertFalse(classic.unifi_os)
        self.assertEqual(classic.prefix, "")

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
            s.pick_site([("default", "Home\x1b[2J")])
            s.pick_site([("a", "One\nTwo"), ("b", "B")])
        self.assertNotIn("\x1b", out.getvalue())
        self.assertIn("UniFi site: Home?[2J (default).", out.getvalue())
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
        ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
        for cmd in (["req", "-x509", *ec, "-days", "2", "-subj", "/CN=test-ca", "-keyout", "ca.key", "-out", "ca.pem"],
                    ["req", "-new", *ec, "-subj", "/CN=127.0.0.1", "-keyout", "leaf.key", "-out", "leaf.csr"],
                    ["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "2",
                     "-extfile", "ext.cnf", "-out", "leaf.pem"]):
            subprocess.run(["openssl", *cmd], check=True, capture_output=True, timeout=60, cwd=d)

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
    """Feeds scripted answers to input() and getpass(); then end of input (EOFError)."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.prompts = []

    def __call__(self, prompt=""):
        self.prompts.append(prompt)
        if not self.answers:
            raise EOFError
        return self.answers.pop(0)


class Setup(FakeServers):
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
        feed = Answers(*answers)
        out = io.StringIO()
        with mock.patch("builtins.input", feed), mock.patch("getpass.getpass", feed), \
                redirect_stdout(out), redirect_stderr(out):
            rc = s.main(["--setup", "-c", self.config, "--env-file", self.env])
        return rc, out.getvalue(), feed

    def happy(self):
        return (self.o_url_answer(), "k", "s",                  # OPNsense address, key, secret
                self.u_url, "key",                              # UniFi address, API key (one site: no question)
                "", "", "y",                                    # vlans, names, aliases
                "",                                             # cards: the [LAN] one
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
                feed, err = Answers(*self.happy()), io.StringIO()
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
        self.assertEqual(cfg["vlans"]["parents"], ["vtnet1"])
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
        FakeOdd.code, FakeOdd.reply_headers, FakeOdd.raw = 302, [("Location", "https://opnsense.home.arpa/")], b""
        srv, odd = serve(FakeOdd)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        happy = self.happy()
        answers = [odd, "k", "s", self.o_url_answer(), *happy[3:]]   # then the right address; the key is kept
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("redirect to https://opnsense.home.arpa/ not followed", out)

    def test_address_answering_200_but_not_as_the_server_asked_again(self):
        # A wrong address that answers every path with a web page: not "key accepted".
        FakeOdd.code, FakeOdd.reply_headers, FakeOdd.raw = 200, [("Content-Type", "text/html")], b"<html>hi</html>"
        srv, odd = serve(FakeOdd)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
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
                return {"vlan": {"if": {"vtnet1": {"value": "vtnet1 [LAN\udcff]", "selected": 0}}}}
            return call(opn, method, path, body)
        out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")          # strict, as a UTF-8 terminal
        feed = Answers(*self.happy())
        with mock.patch.object(s.OPNsense, "_call", odd_cards), mock.patch("builtins.input", feed), \
                mock.patch("getpass.getpass", feed), redirect_stdout(out), redirect_stderr(out):
            s.main(["--setup", "-c", self.config, "--env-file", self.env])
        out.seek(0)
        text = out.read()
        self.assertIn("  1  vtnet1 [LAN?]\n", text)
        self.assertNotIn("not valid text", text)

    def test_name_a_latin1_stdout_cannot_show_is_escaped(self):
        # A Latin-1 locale (Python 3.11): setup goes on and writes its files.
        call = s.OPNsense._call

        def odd_cards(opn, method, path, body=None):
            got = call(opn, method, path, body)
            if path == "interfaces/vlan_settings/get_item":
                got["vlan"]["if"]["vtnet0"]["value"] = "vtnet0 [C\u00e1mara \U0001f4f7]"
            return got
        out = io.TextIOWrapper(io.BytesIO(), encoding="latin-1")
        feed = Answers(*self.happy())
        with mock.patch.object(s.OPNsense, "_call", odd_cards), mock.patch("builtins.input", feed), \
                mock.patch("getpass.getpass", feed), redirect_stdout(out), redirect_stderr(out):
            rc = s.main(["--setup", "-c", self.config, "--env-file", self.env])
        out.flush()
        text = out.buffer.getvalue()
        self.assertEqual(rc, 0, text)
        self.assertIn(b"  1  vtnet0 [C\xe1mara \\U0001f4f7]\n", text)
        self.assertEqual(s.read_env_file(self.env)["OPN_SECRET"], "s")
        self.assertTrue(os.path.exists(self.config))

    def test_server_text_that_is_not_utf8_writes_nothing(self):
        call = s.OPNsense._call

        def odd_cards(opn, method, path, body=None):     # a lone surrogate, as an escaped "\udcff" decodes
            if path == "interfaces/vlan_settings/get_item":
                return {"vlan": {"if": {"vtnet\udcff1": {"value": "vtnet1 [LAN]", "selected": 0}}}}
            return call(opn, method, path, body)
        with mock.patch.object(s.OPNsense, "_call", odd_cards):
            rc, out, _ = self.setup(*self.happy())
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

    def test_written_sync_env_names_its_rules(self):
        # As the example does: the values read_env_file refuses are named in the file itself.
        self.assertIn("# no quotes or backslashes, no spaces around", s.env_text({}))

    def test_unreadable_old_sync_env_says_the_run_settings_are_not_kept(self):
        with open(self.env, "w") as f:
            f.write("SYNC_ARGS=--apply\nUNIFI_PASS=a\\b\n")       # a backslash: refused
        rc, out, _ = self.setup("y", *self.happy())
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"\nCouldn't read the old sync\.env \(.*backslash.*\): SYNC_ARGS and "
                              r"SYNC_INTERVAL not kept\.\n")
        self.assertEqual(s.read_env_file(self.env)["SYNC_ARGS"], "")

    def test_new_sync_env_keeps_the_run_settings(self):
        # The setup asks for neither: a second --setup keeps how and how often Docker runs.
        with open(self.env, "w") as f:
            f.write("SYNC_ARGS=--apply --only names\nSYNC_INTERVAL=3600\nOPN_KEY=old\n")
        rc, out, _ = self.setup("y", *self.happy())
        self.assertEqual(rc, 0, out)
        env = s.read_env_file(self.env)
        self.assertEqual((env["SYNC_ARGS"], env["SYNC_INTERVAL"]), ("--apply --only names", "3600"))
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
        answers[8] = "vtnet1"                              # typed at the card prompt
        with mock.patch.object(s.OPNsense, "_call", odd_form):
            rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        with open(self.config, "rb") as f:
            self.assertEqual(tomllib.load(f)["vlans"]["parents"], ["vtnet1"])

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
        FakeOdd.code, FakeOdd.reply_headers, FakeOdd.raw = 404, [], b""
        srv, odd = serve(FakeOdd)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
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
        FakeOdd.code, FakeOdd.reply_headers, FakeOdd.raw = 404, [], b""
        srv, odd = serve(FakeOdd)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        happy = self.happy()
        rc, out, feed = self.setup(odd, "k", "s", self.o_url_answer(), *happy[3:])    # the key is kept
        self.assertEqual(rc, 0, out)
        self.assertIn(f"{odd} answered HTTP 404; is it OPNsense?", out)
        self.assertEqual(feed.prompts.count("OPNsense API key: "), 1)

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
        answers[5:5] = ["n", "n", "n"]                      # the three job questions, all no
        rc, out, feed = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("Pick at least one job.", out)
        self.assertEqual(feed.prompts.count("Sync OPNsense VLANs to UniFi networks? [Y/n]: "), 2)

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
        # The key proved UniFi OS: no root-page probe, which newer firmware redirects.
        FakeUniFi.key_on_classic = False
        answers = list(self.happy())
        answers[8:8] = ["u", "p"]                           # after the jobs: username, password
        with mock.patch.object(FakeUniFi, "root_redirect", "/login"):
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
        feed = Answers(*self.happy())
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
        answers[8] = "vtnet1"
        rc, out, feed = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("OPNsense card(s) carrying the VLANs, e.g. vtnet1: ", feed.prompts)
        with open(self.config, "rb") as f:
            self.assertEqual(tomllib.load(f)["vlans"]["parents"], ["vtnet1"])

    def test_cards_leave_out_vlan_devices(self):
        # The VLAN form lists every VLAN device after the cards; one picked would match no VLAN.
        call = s.OPNsense._call
        devices = {"vlan0.10": "vlan0.10 (Tag: 10, Parent: vtnet1) [IoT]", "vlan01": "vlan01 (Tag: 5) [X]",
                   "igb1_vlan30": "igb1_vlan30 (Tag: 30, Parent: igb1)", "myvlan": "myvlan (Tag: 7)"}
        FakeOPNsense.state["vlans"].append({"uuid": "v4", "if": "vtnet1", "tag": "7", "descr": "", "vlanif": "myvlan"})

        def with_vlan_devices(opn, method, path, body=None):
            data = call(opn, method, path, body)
            if path == "interfaces/vlan_settings/get_item":
                data["vlan"]["if"].update({k: {"value": v, "selected": 0} for k, v in devices.items()})
            return data
        with mock.patch.object(s.OPNsense, "_call", with_vlan_devices):
            rc, out, feed = self.setup(*self.happy())
        self.assertEqual(rc, 0, out)
        self.assertIn("OPNsense cards:\n  1  vtnet0 (00:11:22:33:44:00) [WAN]\n  2  vtnet1 (00:11:22:33:44:01) [LAN]\n"
                      "Wrote ", out)
        self.assertIn("Cards carrying the VLANs (e.g. 1,2) [2]: ", feed.prompts)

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
        typed = Answers(self.o_url_answer(), self.u_url, "", "", "y", "", self.a_url + "/topic", "")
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
                               "aliases": True, "parents": ["vtnet1"], "ntfy": False, "hc": True}

    def text(self):
        return s.config_text(dict(self.answers, opn_url=self.cfg["opnsense"]["url"], unifi_url=self.u_url))

    def test_has_every_key_of_the_example(self):
        def keys(d, prefix=""):
            out = set()
            for k, v in d.items():
                out.add(prefix + k)
                if isinstance(v, dict):
                    out |= keys(v, prefix + k + ".")
            return out
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.example.toml"), "rb") as f:
            example = tomllib.load(f)
        self.assertEqual(keys(example) - keys(tomllib.loads(self.text())), set())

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
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.example.toml")) as f:
            self.assertEqual(self.file_keys(f.read()), sorted(s.CONFIG_KEYS))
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
        # What both directions' runs, --check and the alerts read (the config checks walk the table): the
        # table's keys, each read.
        seen = set()
        base = dict(self.with_alerts(), aliases={"enabled": True}, max_deletes=99, max_changes=99)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            for direction in s.DIRECTIONS:
                s.check_config(dict(base, names={"direction": direction}))
                cfg = Recorder(dict(base, names={"direction": direction}), seen)
                s.run(cfg, list(s.JOBS), do_apply=False, force=False)
                s.check(cfg, list(s.JOBS))
                s.send_alerts(cfg, False, "x")
        self.assertEqual(seen - set(s.CONFIG_KEYS), {("", section) for section in s.SECTIONS})
        self.assertEqual(set(s.CONFIG_KEYS) - seen, set())


class Version(unittest.TestCase):
    def test_version_option_prints_the_version(self):
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as stop:
            s.main(["--version"])
        self.assertEqual(stop.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), f"unifi-opnsense-sync {s.__version__}")
        self.assertRegex(s.__version__, r"^\d+\.\d+\.\d+(-rc\.\d+)?$")

    def test_version_without_docstrings(self):
        # python -OO (PYTHONOPTIMIZE=2 in sync.env reaches the runs) drops __doc__.
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "unifi_opnsense_sync.py")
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
