"""Tests: pure planning logic, plus end-to-end runs against fake OPNsense, UniFi and alert servers.

Run with:  python3 -m unittest -v test_sync.py
"""
import base64
import errno
import gc
import http.client
import io
import json
import os
import shutil
import signal
import ssl
import stat
import subprocess
import tempfile
import threading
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


class Helpers(unittest.TestCase):
    def test_slug(self):
        self.assertEqual(s.slug_hostname("Héctor's iPhone 15"), "hectors-iphone-15")
        self.assertEqual(s.slug_hostname("  Cam / Entrada  "), "cam-entrada")
        self.assertEqual(s.slug_hostname("✨"), "")

    def test_mac_and_tags(self):
        self.assertEqual(s.norm_mac("AA-BB-CC-dd-ee-ff"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(s.norm_mac("nope"), "")
        self.assertEqual(s.tags_of("front door #Cam #iot, #cam"), ["cam", "iot"])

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
        p = s.plan_vlans(opn, [], {"parents": ["vtnet1"]}, supports_guard=False)    # the classic API: as before
        self.assertEqual(len(p.actions), 3)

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

    def test_empty_parents_warns(self):
        p = s.plan_vlans(self.opn, [], {})
        self.assertTrue(any("parents is empty" in n for n in p.notes))


class PlanNamesToUnifi(unittest.TestCase):
    groups: ClassVar[list[dict]] = [{"_id": "g-other", "name": "Kids"}, {"_id": "g-def", "name": "Default", "attr_hidden_id": "Default"}]

    def test_update_create_skip(self):
        hosts = [
            {"uuid": "1", "host": "hacab", "ip": "10.20.20.10", "hwaddr": "AA:AA:AA:AA:AA:01", "descr": ""},
            {"uuid": "2", "host": "kvmcab", "ip": "10.20.1.24", "hwaddr": "aa:aa:aa:aa:aa:02", "descr": ""},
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
            ("create", None, json.dumps({"mac": "aa:aa:aa:aa:aa:02", "name": "kvmcab",
                                         "usergroup_id": "g-def"}, sort_keys=True)),
        })

    def test_no_create_and_description_names(self):
        hosts = [{"host": "tv", "hwaddr": "aa:aa:aa:aa:aa:01", "descr": "Living room TV"},
                 {"host": "nas", "hwaddr": "aa:aa:aa:aa:aa:02", "descr": "unifi-sync:aa:aa:aa:aa:aa:02"}]
        clients = [{"_id": "c1", "mac": "aa:aa:aa:aa:aa:01", "name": ""},
                   {"_id": "c2", "mac": "aa:aa:aa:aa:aa:02", "name": "x"}]
        p = s.plan_names_to_unifi(hosts, clients, [], {"name_from": "description", "create_missing": False})
        self.assertEqual({(a.ref, a.payload["name"]) for a in p.actions}, {("c1", "Living room TV"), ("c2", "nas")})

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

    def test_keeps_last_ip_when_lease_expired(self):
        clients = [{"mac": "aa:aa:aa:aa:aa:07", "name": "Sleepy"}]
        hosts = [{"uuid": "h7", "host": "sleepy", "domain": "home.arpa", "ip": "192.168.10.7",
                  "hwaddr": "aa:aa:aa:aa:aa:07", "descr": "unifi-sync:aa:aa:aa:aa:aa:07"}]
        p = s.plan_names_to_opnsense(clients, self.leases, hosts, self.cfg)
        self.assertEqual(p.actions, [])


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


class ApplyReloads(unittest.TestCase):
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

    def test_failed_reload_does_not_hide_the_write_error(self):
        opn, calls = self.opn({"set_alias": "set_item failed: invalid", "apply_dnsmasq": "dnsmasq HTTP 500",
                               "apply_aliases": "alias HTTP 500"})
        plan = s.Plan([s.Action("names", "create", "add host", {"host": "h"}),
                       s.Action("aliases", "update", "set a", {"name": "a"}, ref="a1")])
        with redirect_stdout(io.StringIO()), self.assertRaises(s.ApiError) as ctx:
            s.apply(plan, opn, None, None, "unifi_to_opnsense")
        for text in ("set_item failed", "dnsmasq HTTP 500", "alias HTTP 500"):
            self.assertIn(text, str(ctx.exception))
        self.assertEqual(calls, ["add_host", "set_alias", "apply_dnsmasq", "apply_aliases"])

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
            return self._send({"errorMessage": "Invalid JSON syntax"}, 400)    # as the real one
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
            return self._send({"result": "saved"})
        if path.startswith("dnsmasq/settings/del_host/"):
            u = path.rsplit("/", 1)[1]
            st["hosts"] = [h for h in st["hosts"] if h["uuid"] != u]
            return self._send({"result": "deleted"})
        if path == "firewall/alias/search_item":
            return self._rows([dict(a, content=a["content"].replace("\n", ",")) for a in st["aliases"]], params)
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
            return self._send({"result": "saved"})
        if path in ("dnsmasq/service/reconfigure", "firewall/alias/reconfigure"):
            return self._send(FakeOPNsense.reload_answer, FakeOPNsense.reload_code)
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
            return self._send({"applicationVersion": "10.0.160"})
        if path == "sites" and method == "GET":
            return self._page([{"id": f"id-{ref}", "internalReference": ref, "name": name}
                               for ref, name in self.sites_before]
                              + [{"id": self.SITE, "internalReference": "default", "name": "Default"}], query)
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
            if path == "/" and method == "GET":
                return self._send({})
            if path == "/api/auth/login":
                if self.login_status:
                    return self._send({"error": "MFA required"}, self.login_status)
                if (body or {}).get("password") != "p":
                    return self._send({"error": "bad"}, 401)
                FakeUniFi.csrf = "tok"
                return self._send({}, headers=[("Set-Cookie", "TOKEN=sess; Path=/"), ("X-CSRF-Token", "tok")])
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
                if body == {"username": "u", "password": "p", "remember": True}:
                    FakeUniFi.csrf = "tok"
                    return self._send({"meta": {"rc": "ok"}, "data": []}, headers=[
                        ("Set-Cookie", "unifises=sess; Path=/"), ("Set-Cookie", "csrf_token=tok; Path=/")])
                return self._send({"meta": {"rc": "error", "msg": "api.err.Invalid"}}, 400)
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


def serve(handler, tls=None):
    """Starts handler on a free port; tls = (cert, key) files serves HTTPS."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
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
        FakeOPNsense.state = {
            "vlans": [{"uuid": "v1", "if": "vtnet1", "tag": "10", "descr": "IoT", "vlanif": "vlan0.10"},
                      {"uuid": "v2", "if": "vtnet1", "tag": "30", "descr": "Cameras", "vlanif": "vlan0.30"},
                      {"uuid": "v3", "if": "vtnet0", "tag": "6", "descr": "WAN internet", "vlanif": "vlan0.6"}],
            "leases": [{"address": "192.168.30.20", "hwaddr": "aa:aa:aa:aa:aa:01", "hostname": "IPC"}],
            "hosts": [{"uuid": "manual", "host": "router", "ip": "10.20.1.1", "hwaddr": "", "descr": "by hand"},
                      {"uuid": "h1", "host": "camcab", "ip": "10.20.30.20", "hwaddr": "aa:aa:aa:aa:aa:01",
                       "descr": ""},
                      {"uuid": "h2", "host": "kvmcab", "ip": "10.20.1.24", "hwaddr": "aa:aa:aa:aa:aa:02",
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
            rc = s.run(self.cfg, list(jobs), apply, force)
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
        self.assertEqual(users["aa:aa:aa:aa:aa:02"]["name"], "kvmcab")    # created
        self.assertEqual(users["aa:aa:aa:aa:aa:02"]["usergroup_id"], "g1")
        self.assertEqual(users["aa:aa:aa:aa:aa:09"]["name"], "Named by hand")
        self.assertEqual(FakeOPNsense.state["aliases"], [])               # aliases off by default
        self.assertFalse(any(m == "POST" and p != "dnsmasq/settings/search_host"
                             and "search" not in p for m, p in FakeOPNsense.calls), FakeOPNsense.calls)

        rc, out = self.run_sync()
        self.assertEqual(rc, 0, out)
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

    def test_password_only_unifi_os(self):
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}
        rc, out = self.run_sync()
        self.assertEqual(rc, 0, out)
        self.assertIn("needs the official API", out)
        nets = {n["name"]: n for n in FakeUniFi.state["nets"]}
        self.assertEqual(nets["Cameras"]["purpose"], "vlan-only")         # classic networks used
        self.assertEqual(nets["Cameras"]["vlan"], 30)
        self.assertIn("IoT", nets)
        self.assertEqual(self.users()["aa:aa:aa:aa:aa:02"]["name"], "kvmcab")
        self.assertEqual(FakeUniFi.official_calls, [])
        self.assertGreater(FakeUniFi.csrf_n, 1)                            # each write got a new token

    def test_legacy_self_hosted(self):
        FakeUniFi.mode = "legacy"
        self.cfg["unifi"] = {"url": self.u_url, "username": "u", "password": "p"}
        rc, out = self.run_sync()
        self.assertEqual(rc, 0, out)
        self.assertIn("Cameras", {n["name"] for n in FakeUniFi.state["nets"]})
        self.assertEqual(self.users()["aa:aa:aa:aa:aa:01"]["name"], "camcab")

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

    def test_emptied_alias_counts_as_a_delete(self):
        self.cfg["aliases"] = {"enabled": True, "prefix": "unifi_"}
        self.cfg["max_deletes"] = 0
        FakeOPNsense.state["aliases"] = [{"uuid": "a1", "name": "unifi_old", "type": "mac",
                                          "content": "aa:aa:aa:aa:aa:09", "description": s.ALIAS_MARK}]
        rc, out = self.run_sync(jobs=["aliases"])
        self.assertEqual(rc, 2, out)
        self.assertIn("limit 0", out)
        self.assertEqual(FakeOPNsense.state["aliases"][0]["content"], "aa:aa:aa:aa:aa:09")

    def test_refuses_on_no_unifi_networks(self):
        FakeUniFi.state["onets"] = []
        rc, out = self.run_sync(jobs=["vlans"])
        self.assertEqual(rc, 2, out)
        self.assertIn("no networks", out)
        self.assertEqual(FakeUniFi.state["onets"], [])

    def test_explicitly_requested_but_switched_off_job_is_reported(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = s.run(self.cfg, ["aliases"], False, False, explicit_jobs=True)
        self.assertEqual(rc, 0)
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
            rc = s.run(self.cfg, ["vlans", "names"], True, False, stops)
        self.assertEqual(rc, 2)
        self.assertTrue(stops and "limit 2" in stops[0])
        self.assertEqual(len(FakeUniFi.state["onets"]), 2)                # nothing applied
        rc, out = self.run_sync(force=True)
        self.assertEqual(rc, 0, out)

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
                    rc = s.run(self.cfg, ["names"], True, False, stops)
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
        with redirect_stdout(out), redirect_stderr(err):
            rc = s.main(["-c", "/nonexistent/config.toml"])
        self.assertEqual(rc, 1)
        self.assertIn("cannot read config", err.getvalue())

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

    def test_sigterm_during_a_run_alerts_and_exits_143(self):
        guard = self.sigterm_guard()
        with mock.patch.object(s, "run", lambda *a, **k: signal.raise_signal(signal.SIGTERM)):
            rc, out, err = self.run_main(self.with_alerts())
        self.assertEqual(rc, 143, out + err)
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
        for text, msg in (("\ufeffA=1\n", "byte-order mark"), ("A=1\nexport B=2\n", "line 2: no 'export'")):
            with self.subTest(text=text):
                with self.assertRaises(s.ConfigError) as ctx:
                    s.read_env_file(self.write(text))
                self.assertIn(msg, str(ctx.exception))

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

    def test_missing_file_is_an_error(self):
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            rc = s.main(["--env-file", "/nonexistent/sync.env", "-c", "/nonexistent/config.toml"])
        self.assertEqual(rc, 1)
        self.assertIn("cannot read env file", err.getvalue())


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
        self.assertIn("FAIL  UniFi: GET http://127.0.0.1:9/: cannot connect: <urlopen error [Errno", out)

    def test_missing_privilege_per_job(self):
        self.cfg["aliases"] = {"enabled": True}
        for path, privilege in (("interfaces/vlan_settings/search_item", "Interfaces: VLAN"),
                                ("dnsmasq/settings/search_host", "Services: Dnsmasq DNS/DHCP: Settings"),
                                ("firewall/alias/search_item", "Firewall: Aliases"),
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

    def test_wrong_site_lists_sites(self):
        self.cfg["unifi"]["site"] = "nope"
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  UniFi: no site 'nope' (found: Default (default)) -> set unifi.site", out)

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

    def test_verify_tls_of_another_type_is_refused(self):
        for section in ("opnsense", "unifi"):
            for args in ((), ("--check",)):
                with self.subTest(section=section, args=args):
                    cfg = dict(self.cfg, **{section: dict(self.cfg[section], verify_tls=1)})
                    rc, out, err = self.run_main(cfg, *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn(f"error: config: {section}.verify_tls must be true, false or a CA file's "
                                  "full path", err)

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

    def test_answer_not_utf8(self):
        url = self.odd_server(200, [("Content-Type", "text/html")], b"<html>caf\xe9</html>")
        status, _, data = s.Http(url).request("GET", "/")
        self.assertEqual((status, data), (200, "<html>caf\ufffd</html>"))
        with self.assertRaises(s.ApiError):                         # an unexpected answer, as for bad JSON
            s.OPNsense(url, "k", "s").vlans()

    def test_bad_port_classic_login(self):
        # The self-hosted check before a username/password login has its own opener.
        with self.assertRaises(s.ApiError) as ctx:
            s.UniFiClassic("http://127.0.0.1:abc", "default", None, "u", "p", "auto", False).login()
        self.assertIn("cannot connect", str(ctx.exception))

    def test_url_urllib_cannot_use(self):
        for url in ("http://127.0.0.1:abc", "opnsense.lan"):
            with self.subTest(url=url), self.assertRaises(s.ApiError) as ctx:
                s.Http(url).request("GET", "/x")
            self.assertIn("cannot connect", str(ctx.exception))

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
        self.assertEqual(set(bools), {(sec, key) for sec, key, kind in s.TYPED_KEYS if kind is bool})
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
                      ["\u00b2"], ["\u0669\u0669"]):     # strict: whole numbers
            for args in ((), ("--check",)):
                with self.subTest(value=value, args=args):
                    cfg = dict(self.cfg, vlans=dict(self.cfg.get("vlans", {}), exclude_tags=value))
                    rc, out, err = self.run_main(cfg, *args)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn("error: config: vlans.exclude_tags must be a list of VLAN numbers", err)
        s.check_config(dict(self.cfg, vlans={"exclude_tags": [99, "100"]}))     # a quoted number still works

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
                with redirect_stderr(err):                       # a run that went well: no ntfy, nothing to say
                    s.send_alerts({"alerts": {"ntfy_url": self.a_url + "/t", "healthchecks_url": self.a_url + "/hc",
                                              "ntfy_token": f"env:{var}"}}, True, "x")
                self.assertEqual(err.getvalue(), "")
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
        s.UniFiOfficial(url, api_key)
        s.UniFiClassic(url, username="admin", password=pw, unifi_os=True)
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
        s.UniFiClassic(self.a_url, username="admin", password=pw, unifi_os=True)
        url = self.odd_server(500, raw=json.dumps({"message": "x" * 180 + key + " " + pw}).encode())
        with self.assertRaises(s.ApiError) as ctx:
            s.OPNsense(url, key, "OPNSECRET-CUT-1234").add_host({"host": "x"})
        self.assertNotIn("OPNKEY", str(ctx.exception))
        text = str(s.ApiError(f"HTTP 401: {({'message': pw})}"))
        self.assertNotIn("WORD-1234", text)
        self.assertNotIn("WORD-1234", str(s.ApiError(json.dumps({"message": pw}))))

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
        classic = s.UniFiClassic(self.u_url, "default", None, "u", "p")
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
            (500, long, lambda url: s.UniFiClassic(url, "default", "key").known_clients()),
            (500, long, lambda url: s.UniFiClassic(url, "default", None, "u", "p", True).login()),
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
                s.UniFiClassic(self.u_url, "default", None, "u", "p", True).login()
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
            rc = s.run(self.cfg, list(s.JOBS), False, False)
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

    def test_unifi_key_with_odd_characters_asked_again(self):
        answers = list(self.happy())
        answers[4:4] = ["key\u2026"]                         # pasted with an ellipsis
        rc, out, _ = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("API key", out)
        self.assertEqual(s.read_env_file(self.env)["UNIFI_API_KEY"], "key")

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
        self.assertIn("UniFi: the API key can't read client names; a local-only admin is needed.", out)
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

    def test_cards_typed_when_not_listed(self):
        FakeOPNsense.deny = {"interfaces/vlan_settings/get_item"}
        answers = list(self.happy())
        answers[8] = "vtnet1"
        rc, out, feed = self.setup(*answers)
        self.assertEqual(rc, 0, out)
        self.assertIn("OPNsense card(s) carrying the VLANs, e.g. vtnet1: ", feed.prompts)
        with open(self.config, "rb") as f:
            self.assertEqual(tomllib.load(f)["vlans"]["parents"], ["vtnet1"])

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
            rc = s.run(cfg, list(s.JOBS), False, False)
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("Dry run", out.getvalue())


class Version(unittest.TestCase):
    def test_version_option_prints_the_version(self):
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as stop:
            s.main(["--version"])
        self.assertEqual(stop.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), f"unifi-opnsense-sync {s.__version__}")
        self.assertRegex(s.__version__, r"^\d+\.\d+\.\d+(-rc\.\d+)?$")

    def test_help_names_the_config_default(self):
        out = io.StringIO()
        with redirect_stdout(out), mock.patch.dict(os.environ, {"COLUMNS": "200", "PYTHON_COLORS": "0"}), \
                self.assertRaises(SystemExit):
            s.main(["--help"])
        self.assertIn("--config CONFIG config file (default: $UNIFI_OPN_SYNC_CONFIG, else ./config.toml)",
                      " ".join(out.getvalue().split()))


if __name__ == "__main__":
    unittest.main()
