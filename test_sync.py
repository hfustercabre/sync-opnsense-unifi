"""Tests: pure planning logic, plus end-to-end runs against fake OPNsense, UniFi and alert servers.

Run with:  python3 -m unittest -v test_sync.py
"""
import base64
import gc
import io
import json
import os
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

    def _handle(self, method):
        expected = "Basic " + base64.b64encode(b"k:s").decode()
        if self.headers.get("Authorization") != expected:
            return self._send({"status": 401}, 401)
        raw = self._body()
        if method == "POST" and not raw:
            return self._send({"errorMessage": "Invalid JSON syntax"}, 400)    # as the real one
        body = json.loads(raw) if raw else None
        path = self.path.split("?")[0].removeprefix("/api/")
        FakeOPNsense.calls.append((method, path))
        if path in FakeOPNsense.deny:
            return self._send({"status": 403, "message": "Forbidden"}, 403)
        if path in FakeOPNsense.fail_paths:
            return self._send({"result": "failed", "validations": {"alias.name": "made to fail"}})
        st = self.state
        if path == "interfaces/vlan_settings/search_item":
            return self._send({"rows": st["vlans"]})
        if path == "dnsmasq/leases/search":
            return self._send({"rows": st["leases"]})
        if path == "dnsmasq/settings/get_host":
            return self._send({"host": {k: "" for k in ("host", "domain", "ip", "hwaddr", "descr", "local")}})
        if path == "dnsmasq/settings/search_host":
            return self._send({"rows": st["hosts"]})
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
            return self._send({"rows": [dict(a, content=a["content"].replace("\n", ",")) for a in st["aliases"]]})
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
    SITE = "11111111-2222-3333-4444-555555555555"

    def _classic_authed(self, write):
        if self.mode == "os" and self.key_on_classic and self.headers.get("X-API-KEY") == "key":
            return True
        cookie = self.headers.get("Cookie") or ""
        if "unifises=sess" not in cookie and "TOKEN=sess" not in cookie:
            return False
        return not write or self.headers.get("X-CSRF-Token") == "tok"

    def _ok(self, data):
        self._send({"meta": {"rc": "ok"}, "data": data})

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
            return self._page([{"id": self.SITE, "internalReference": "default", "name": "Default"}], query)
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
            return self._ok([{"name": "default", "desc": "Default"}])
        if path == "/api/s/default/rest/networkconf":
            if method == "GET":
                return self._ok(st["nets"])
            net = dict(body, _id=str(uuidlib.uuid4()))
            st["nets"].append(net)
            return self._ok([net])
        if path.startswith("/api/s/default/rest/networkconf/") and method == "PUT":
            nid = path.rsplit("/", 1)[1]
            if set(body) < {"_id", "name", "purpose", "vlan", "vlan_enabled"}:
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


def serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


class FakeServers(unittest.TestCase):
    """Starts fake OPNsense, UniFi and alert servers; self.cfg points at them."""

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
        FakeUniFi.mode, FakeUniFi.key_on_classic, FakeUniFi.login_status = "os", True, None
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
        self.o_srv, o_url = serve(FakeOPNsense)
        self.u_srv, self.u_url = serve(FakeUniFi)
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

    def test_old_direction_still_works(self):
        self.cfg["names"] = {"direction": "unifi_to_opnsense", "domain": "home.arpa"}
        FakeOPNsense.state["hosts"] = [FakeOPNsense.state["hosts"][0]]
        rc, out = self.run_sync(jobs=["names"])
        self.assertEqual(rc, 0, out)
        hosts = {h["host"]: h for h in FakeOPNsense.state["hosts"]}
        self.assertEqual(hosts["cam-entrada"]["ip"], "192.168.30.20")
        self.assertIn("router", hosts)                                     # manual entry untouched
        self.assertIn(("POST", "dnsmasq/service/reconfigure"), FakeOPNsense.calls)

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
        rc, _out, _err = self.run_main(cfg, "--only", "vlans")
        self.assertEqual(rc, 1)
        paths = {p: (h, b) for p, h, b in FakeAlerts.got}
        self.assertIn("/hc/fail", paths)
        self.assertIn("/homelab-topic", paths)
        self.assertIn("HTTP 401", paths["/homelab-topic"][1])
        self.assertEqual(paths["/homelab-topic"][0].get("Title"), "unifi-opnsense-sync failed")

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
        cfg = dict(self.cfg, opnsense=dict(self.cfg["opnsense"], url="https://127.0.0.1:9",
                                           verify_tls="/nonexistent/ca.pem"))
        rc, out, err = self.run_main(cfg, "--check")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("error:", err)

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
        for url, headers in (("hc-ping.com/uuid", {}), ("http://127.0.0.1:abc/hc", {}),
                             (self.a_url + "/topic", {"Authorization": "Bearer \u20ac"})):
            with self.subTest(url=url):
                err = io.StringIO()
                with redirect_stderr(err):
                    s._post(url, "t", headers)
                self.assertIn("warning: alert to", err.getvalue())
        rc, out, err = self.run_main(dict(self.cfg, alerts={"healthchecks_url": "hc-ping.com/uuid"}))
        self.assertEqual(rc, 0, out + err)
        self.assertIn("unknown url type", err)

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

    def test_self_hosted_app_starting_is_not_unifi_os(self):
        FakeUniFi.mode, FakeUniFi.starting = "legacy", True
        classic = s.UniFiClassic(self.u_url, "default", None, "u", "p")
        self.assertFalse(classic.unifi_os)
        self.assertEqual(classic.prefix, "")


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

    def test_server_label_that_is_not_utf8_is_a_clear_error(self):
        # Printed before the guard: a UTF-8 terminal refuses a lone surrogate.
        call = s.OPNsense._call

        def odd_cards(opn, method, path, body=None):
            if path == "interfaces/vlan_settings/get_item":
                return {"vlan": {"if": {"vtnet1": {"value": "vtnet1 [LAN\udcff]", "selected": 0}}}}
            return call(opn, method, path, body)
        out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")          # strict, as a UTF-8 terminal
        feed = Answers(*self.happy())
        with mock.patch.object(s.OPNsense, "_call", odd_cards), mock.patch("builtins.input", feed), \
                mock.patch("getpass.getpass", feed), redirect_stdout(out), redirect_stderr(out):
            rc = s.main(["--setup", "-c", self.config, "--env-file", self.env])
        out.seek(0)
        self.assertEqual(rc, 1, out.read())
        self.assertFalse(os.path.exists(self.config) or os.path.exists(self.env))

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


if __name__ == "__main__":
    unittest.main()
