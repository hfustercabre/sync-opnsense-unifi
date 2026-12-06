"""Tests: pure planning logic, plus an end-to-end run against fake OPNsense and UniFi servers.

Run with:  python3 -m unittest -v test_sync.py
"""
import base64
import io
import json
import threading
import unittest
import uuid as uuidlib
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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


class PlanVlans(unittest.TestCase):
    opn = [
        {"if": "vtnet1", "tag": "10", "descr": "IoT"},
        {"if": "vtnet1", "tag": "20", "descr": "Guests"},
        {"if": "vtnet0", "tag": "20", "descr": "Mobistar Internet"},   # WAN VLAN, must be ignored
        {"if": "vtnet1", "tag": "30", "descr": "Cameras"},
    ]

    def test_creates_missing_and_renames_and_ignores_wan(self):
        unifi = [
            {"_id": "n1", "name": "Default", "purpose": "corporate"},
            {"_id": "n2", "name": "iot-old", "purpose": "vlan-only", "vlan_enabled": True, "vlan": 10},
            {"_id": "n3", "name": "Stale", "purpose": "vlan-only", "vlan_enabled": True, "vlan": "99"},
        ]
        p = s.plan_vlans(self.opn, unifi, {"parents": ["vtnet1"]})
        ops = [(a.op, a.payload.get("name"), a.payload.get("vlan")) for a in p.actions]
        self.assertIn(("update", "IoT", 10), ops)
        self.assertIn(("create", "Guests", 20), ops)
        self.assertIn(("create", "Cameras", 30), ops)
        self.assertEqual(len(ops), 3)
        self.assertTrue(any("Stale" in n for n in p.notes))
        upd = next(a for a in p.actions if a.op == "update")
        self.assertEqual(upd.ref, "n2")
        self.assertEqual(upd.payload["_id"], "n2")      # full object sent back

    def test_in_sync_is_noop(self):
        unifi = [{"_id": "x", "name": "IoT", "purpose": "vlan-only", "vlan_enabled": True, "vlan": 10}]
        p = s.plan_vlans([self.opn[0]], unifi, {"parents": ["vtnet1"]})
        self.assertEqual(p.actions, [])


class PlanNames(unittest.TestCase):
    cfg = {"domain": "home.arpa", "reserve_ip": True}
    leases = [{"hwaddr": "AA:AA:AA:AA:AA:01", "address": "192.168.10.50"},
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
        p = s.plan_names(clients, self.leases, hosts, self.cfg)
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
        p = s.plan_names(clients, self.leases, hosts, self.cfg)
        self.assertEqual(len(p.actions), 1)
        self.assertEqual(p.actions[0].payload["host"], "printer-aa02")
        self.assertTrue(any("hand-made" in n for n in p.notes))

    def test_require_tag_and_dns_only(self):
        clients = [{"mac": "aa:aa:aa:aa:aa:01", "name": "a", "note": "#dns"},
                   {"mac": "aa:aa:aa:aa:aa:02", "name": "b"}]
        p = s.plan_names(clients, self.leases, [], dict(self.cfg, require_tag="#dns", reserve_ip=False))
        self.assertEqual([a.payload["host"] for a in p.actions], ["a"])
        self.assertEqual(p.actions[0].payload["hwaddr"], "")

    def test_keeps_last_ip_when_lease_expired(self):
        clients = [{"mac": "aa:aa:aa:aa:aa:07", "name": "Sleepy"}]
        hosts = [{"uuid": "h7", "host": "sleepy", "domain": "home.arpa", "ip": "192.168.10.7",
                  "hwaddr": "aa:aa:aa:aa:aa:07", "descr": "unifi-sync:aa:aa:aa:aa:aa:07"}]
        p = s.plan_names(clients, self.leases, hosts, self.cfg)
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


# ------------------------------------------------------------------ fake servers

class FakeOPNsense(BaseHTTPRequestHandler):
    state: dict = {}
    calls: list = []

    def log_message(self, *a):
        pass

    def _send(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, method):
        expected = "Basic " + base64.b64encode(b"k:s").decode()
        if self.headers.get("Authorization") != expected:
            return self._send({"status": 401}, 401)
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n)) if n else None
        path = self.path.split("?")[0].removeprefix("/api/")
        FakeOPNsense.calls.append((method, path))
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
            return self._send({"status": "ok"})
        return self._send({"errorMessage": "Endpoint not found"}, 404)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


class FakeUniFi(BaseHTTPRequestHandler):
    """Self-hosted Network Application (/api/login, cookie + csrf_token cookie), or with
    os_mode=True a UniFi OS console (/api/auth/login, x-csrf-token header, /proxy/network)."""
    state: dict = {}
    os_mode = False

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

    def _ok(self, data):
        self._send({"meta": {"rc": "ok"}, "data": data})

    def _authed(self, write):
        cookie = self.headers.get("Cookie") or ""
        if "unifises=sess" not in cookie and "TOKEN=sess" not in cookie:
            return False
        return not write or self.headers.get("X-CSRF-Token") == "tok"

    def _handle(self, method):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n)) if n else None
        st = self.state
        if self.path == "/" and method == "GET" and self.os_mode:
            return self._send({})
        if self.os_mode:
            if self.path == "/api/auth/login":
                if body.get("password") != "p":
                    return self._send({"error": "bad"}, 401)
                return self._send({}, headers=[("Set-Cookie", "TOKEN=sess; Path=/"), ("X-CSRF-Token", "tok")])
            if not self.path.startswith("/proxy/network/"):
                return self._send({}, 404)
            self.path = self.path.removeprefix("/proxy/network")
        if self.path == "/" and method == "GET":
            self.send_response(302)
            self.send_header("Location", "/manage")
            self.end_headers()
            return
        if self.path == "/api/login":
            if body == {"username": "u", "password": "p", "remember": True}:
                return self._send({"meta": {"rc": "ok"}, "data": []}, headers=[
                    ("Set-Cookie", "unifises=sess; Path=/"), ("Set-Cookie", "csrf_token=tok; Path=/")])
            return self._send({"meta": {"rc": "error", "msg": "api.err.Invalid"}}, 400)
        if not self._authed(method != "GET"):
            return self._send({"meta": {"rc": "error", "msg": "api.err.LoginRequired"}}, 401)
        if self.path == "/api/s/default/rest/networkconf":
            if method == "GET":
                return self._ok(st["nets"])
            net = dict(body, _id=str(uuidlib.uuid4()))
            st["nets"].append(net)
            return self._ok([net])
        if self.path.startswith("/api/s/default/rest/networkconf/") and method == "PUT":
            nid = self.path.rsplit("/", 1)[1]
            if set(body) < {"_id", "name", "purpose", "vlan", "vlan_enabled"}:
                return self._send({"meta": {"rc": "error", "msg": "api.err.InvalidPayload"}}, 400)
            st["nets"] = [body if x["_id"] == nid else x for x in st["nets"]]
            return self._ok([body])
        if self.path == "/api/s/default/rest/user":
            return self._ok(st["users"])
        return self._send({"meta": {"rc": "error", "msg": "api.err.NotFound"}}, 404)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")


def serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


class EndToEnd(unittest.TestCase):
    def setUp(self):
        FakeOPNsense.state = {
            "vlans": [{"uuid": "v1", "if": "vtnet1", "tag": "10", "descr": "IoT", "vlanif": "vlan0.10"},
                      {"uuid": "v2", "if": "vtnet1", "tag": "30", "descr": "Cameras", "vlanif": "vlan0.30"},
                      {"uuid": "v3", "if": "vtnet0", "tag": "20", "descr": "WAN internet", "vlanif": "vlan0.20"}],
            "leases": [{"address": "192.168.30.20", "hwaddr": "aa:aa:aa:aa:aa:01", "hostname": "IPC"}],
            "hosts": [{"uuid": "manual", "host": "router", "ip": "192.168.1.1", "hwaddr": "", "descr": "by hand"}],
            "aliases": [],
        }
        FakeOPNsense.calls = []
        FakeUniFi.state = {
            "nets": [{"_id": "lan", "name": "Default", "purpose": "corporate"},
                     {"_id": "n10", "name": "iot", "purpose": "vlan-only", "vlan_enabled": True, "vlan": "10",
                      "enabled": True, "site_id": "s"}],
            "users": [{"_id": "u1", "mac": "AA:AA:AA:AA:AA:01", "name": "Cam Entrada", "note": "#cam"}],
        }
        self.o_srv, o_url = serve(FakeOPNsense)
        self.u_srv, u_url = serve(FakeUniFi)
        self.cfg = {
            "opnsense": {"url": o_url, "key": "k", "secret": "s"},
            "unifi": {"url": u_url, "username": "u", "password": "p"},
            "vlans": {"parents": ["vtnet1"]},
            "names": {"domain": "home.arpa"},
            "aliases": {"prefix": "unifi_"},
        }

    def tearDown(self):
        FakeUniFi.os_mode = False
        self.o_srv.shutdown()
        self.u_srv.shutdown()
        self.o_srv.server_close()
        self.u_srv.server_close()

    def test_unifi_os_console(self):
        FakeUniFi.os_mode = True
        rc, out = self.run_sync(apply=True)
        self.assertEqual(rc, 0, out)
        self.assertIn("Cameras", {n["name"] for n in FakeUniFi.state["nets"]})

    def run_sync(self, apply):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = s.run(self.cfg, ["vlans", "names", "aliases"], apply, False)
        return rc, out.getvalue()

    def test_dry_run_changes_nothing(self):
        rc, out = self.run_sync(apply=False)
        self.assertEqual(rc, 0, out)
        self.assertIn("4 change(s)", out)
        self.assertIn("Dry run", out)
        self.assertEqual(len(FakeUniFi.state["nets"]), 2)
        self.assertFalse(any(m == "POST" and "add" in p for m, p in FakeOPNsense.calls))

    def test_apply_then_idempotent(self):
        rc, out = self.run_sync(apply=True)
        self.assertEqual(rc, 0, out)
        nets = {n["name"]: n for n in FakeUniFi.state["nets"]}
        self.assertEqual(nets["Cameras"]["vlan"], 30)
        self.assertEqual(nets["Cameras"]["purpose"], "vlan-only")
        self.assertIn("IoT", nets)                     # renamed from 'iot'
        self.assertNotIn("WAN internet", nets)
        hosts = {h["host"]: h for h in FakeOPNsense.state["hosts"]}
        self.assertEqual(hosts["cam-entrada"]["ip"], "192.168.30.20")
        self.assertEqual(hosts["cam-entrada"]["hwaddr"], "aa:aa:aa:aa:aa:01")
        self.assertIn("router", hosts)                 # manual entry untouched
        self.assertEqual(FakeOPNsense.state["aliases"][0]["name"], "unifi_cam")
        self.assertIn(("POST", "dnsmasq/service/reconfigure"), FakeOPNsense.calls)
        self.assertIn(("POST", "firewall/alias/reconfigure"), FakeOPNsense.calls)

        rc, out = self.run_sync(apply=True)
        self.assertEqual(rc, 0, out)
        self.assertIn("Everything is in sync", out)

    def test_refuses_on_empty_unifi(self):
        FakeUniFi.state["users"] = []
        rc, out = self.run_sync(apply=True)
        self.assertEqual(rc, 2)
        self.assertIn("refusing", out)

    def test_bad_credentials(self):
        self.cfg["unifi"]["password"] = "wrong"
        with self.assertRaises(s.ApiError):
            self.run_sync(apply=False)


if __name__ == "__main__":
    unittest.main()
