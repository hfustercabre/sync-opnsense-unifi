"""Tests for the container image's web page: deploy/oci/panel.py and panel.html.

PanelTest starts the panel as entrypoint.sh does, in a temp folder (UNIFISYNC_ROOT), against test_sync.py's fake
servers, and talks to it as the page would. The page itself is read as text here, not run.
"""

import http.client
import http.cookies
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from pathlib import Path
from unittest import mock

import test_sync
import unifi_opnsense_sync as s

HERE = Path(__file__).resolve().parent
PANEL = HERE / "deploy" / "oci" / "panel.py"
sys.path.insert(0, str(PANEL.parent))
import panel

PASSWORD = "a long test password"
SECRETS = "key-for-the-test", "secret-for-the-test"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Keys(unittest.TestCase):
    """The settings' table and what a value goes through on its way to config.toml."""

    def test_every_setting_is_on_the_page(self):
        keys = {panel.split_key(k) for k in panel.FIELDS if not k.startswith("run.")}
        self.assertEqual(keys, set(s.CONFIG_KEYS))
        self.assertEqual({k for k, f in panel.FIELDS.items() if f[3] == "secret"}, set(panel.VARIABLES))
        kinds = {"secret": "secret", "bool": "bool", "count": "number", "tls": "tls", "map": "map"}
        for key, field in panel.FIELDS.items():
            if not key.startswith("run."):
                self.assertEqual(field[3], kinds.get(s.CONFIG_KEYS[panel.split_key(key)].kind, field[3]), key)

    def test_defaults_come_back_the_same(self):
        for key, field in panel.FIELDS.items():
            if key.startswith("run.") or field[3] == "secret":
                continue
            default = s.CONFIG_KEYS[panel.split_key(key)].default
            back = panel.from_text(key, panel.as_text(field[3], default))
            self.assertEqual(back or None, (list(default) if isinstance(default, tuple) else default) or None, key)

    def test_values(self):
        for key, given, want in (
                (".max_changes", " 7 ", 7), ("vlans.exclude_tags", "205, 299", [205, 299]), ("vlans.exclude_tags", "", []),
                ("vlans.dhcp_guard", "172.16.{vlan}.1", "172.16.{vlan}.1"), ("vlans.dhcp_guard", "172.16.1.1,172.16.1.2",
                                                                            ["172.16.1.1", "172.16.1.2"]),
                ("aliases.groups", "One\n\n Two, three \n", ["One", "Two, three"]), ("unifi.unifi_os", "true", True),
                ("unifi.unifi_os", "auto", "auto"), ("opnsense.verify_tls", "false", False),
                ("opnsense.verify_tls", "/config/ca.pem", "/config/ca.pem"),
                ("wifi.networks", "Haus = Büro\nHaus = Gäste\nA = B = C", {"Haus": ["Büro", "Gäste"], "A = B": "C"})):
            with self.subTest(key=key, given=given):
                self.assertEqual(panel.from_text(key, given), want)
                self.assertEqual(tomllib.loads(f"x = {panel.toml_value(want)}"), {"x": want})
        for key, given in ((".max_changes", "-1"), (".max_changes", "many"), ("vlans.exclude_tags", "a"), ("vlans.rename", "yes"),
                           ("vlans.default_name", "maybe"), ("wifi.networks", "Haus"), ("unifi.site", "a\nb"),
                           ("unifi.site", 5), ("aliases.groups", "a\x07")):
            with self.subTest(key=key, given=given), self.assertRaises(panel.Bad) as bad:
                panel.from_text(key, given)
            self.assertEqual(bad.exception.field, key)

    def test_config_keeps_its_comments(self):
        text = (HERE / "config.example.toml").read_text()
        changes = {("vlans", "parents"): ["igb7"], ("", "max_changes"): 7, ("names", "domain"): 'a"b\\c', ("aliases", "enabled"): True}
        edited = panel.edit_toml(text, changes)
        want = tomllib.loads(text)
        for (section, key), value in changes.items():
            (want.setdefault(section, {}) if section else want)[key] = value
        self.assertEqual(tomllib.loads(edited), want)
        self.assertEqual(len(edited.splitlines()), len(text.splitlines()))
        self.assertEqual(edited.count("#"), text.count("#") - sum(  # only a line that was commented out loses its first one
            bool(re.search(rf"(?m)^# ?{k} =", text)) for _, k in changes))
        # Nothing it can edit in place: written anew, the same settings.
        for odd in 'names = { domain = "x" }\n', '[names]\nnetworks = [\n  "172.16.0.0/16",\n]\n', '["names"]\nprune = true\n':
            with self.subTest(odd=odd):
                new = panel.edit_toml(odd, {("names", "networks"): ["172.17.0.0/16"]})
                self.assertEqual(tomllib.loads(new)["names"]["networks"], ["172.17.0.0/16"])
                self.assertEqual(tomllib.loads(new)["names"].keys(), {*tomllib.loads(odd)["names"], "networks"})

    def test_sync_env_edits(self):
        self.assertEqual(panel.edit_env("# mine\nSYNC_ARGS=\nA=1\nA=2\n#HC_URL=\n", {"A": "3", "HC_URL": "x", "NEW": "y"}),
                         "# mine\nSYNC_ARGS=\nA=3\nA=3\nHC_URL=x\nNEW=y\n")
        self.assertEqual(panel.edit_env("", {"A": "1"}), "A=1\n")


    def test_a_setting_of_the_wrong_kind_is_still_shown(self):
        self.assertEqual([panel.as_text(kind, 5) for kind in ("commas", "lines", "map", "text")], ["5"] * 4)
        self.assertEqual(panel.as_text("map", {"Haus": 5}), "Haus = 5")

    def test_a_shorter_interval_counts_from_now(self):
        with mock.patch.multiple(panel, STORE=Path("/nonexistent/a"), HISTORY=Path("/nonexistent/b")):
            runner = panel.Runner()
        runner.next = time.time() + 7200
        with mock.patch.object(panel, "wanted", side_effect=[True, False]), mock.patch.object(runner, "problem", return_value=""), \
                mock.patch.object(runner, "minutes", return_value=5), mock.patch.object(runner.wake, "wait"):
            runner.loop()
        self.assertAlmostEqual(runner.next, time.time() + 300, delta=5)


class History(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        patch = mock.patch.object(panel, "HISTORY", self.tmp / "history.json")
        patch.start()
        self.addCleanup(patch.stop)

    @staticmethod
    def result(t, kind="quiet", **more):
        return {"t": t, "took": 1.0, "kind": kind, "why": "", "changes": [], "log": "text", **more}

    def test_runs_that_ended_the_same_are_one_entry(self):
        now, history = int(time.time()), panel.History()
        made = {"kind": "changed", "changes": [{"job": "names", "op": "update", "text": "x"}]}
        for i, more in enumerate(({}, {}, {"kind": "failed", "why": "down"}, {"kind": "failed", "why": "down"},
                                  {"kind": "failed", "why": "other"}, made, made, {})):
            history.add(self.result(now + i, **more))
        self.assertEqual([(e["kind"], e.get("n", 1)) for e in history.entries],
                         [("quiet", 1), ("changed", 1), ("changed", 1), ("failed", 1), ("failed", 2), ("quiet", 2)])
        self.assertEqual((history.entries[-1]["t"], history.entries[-1]["to"]), (now, now + 1))
        again = panel.History()                     # after a restart
        self.assertEqual((again.entries, again.last, again.recent), (history.entries, history.last, history.recent))
        self.assertEqual(len(again.recent), 8)

    def test_old_and_broken(self):
        now, history = int(time.time()), panel.History()
        history.add(self.result(now - 91 * 86400, "failed", why="old"))
        history.add(self.result(now))
        self.assertEqual([e["kind"] for e in history.entries], ["quiet"])
        with mock.patch.object(panel, "KEEP_BYTES", 3000):
            for i in range(30):
                history.add(self.result(now + i, "failed", why=f"reason {i}", log="x" * 300))
        self.assertLess((self.tmp / "history.json").stat().st_size, 3000)
        self.assertEqual(history.entries[0]["why"], "reason 29")
        for text in "{", "[]", '{"entries": [1, {}], "recent": 5, "last": 3}':
            (self.tmp / "history.json").write_text(text)
            with mock.patch.object(panel, "log"):
                self.assertEqual(panel.History().entries, [])


class Page(unittest.TestCase):
    """panel.html, read as text."""
    text = (PANEL.with_name("panel.html")).read_text()

    def test_nothing_from_elsewhere(self):
        self.assertEqual(self.text.count("<script"), 1)         # the policy's hash is of this one
        self.assertNotRegex(self.text, r"<(link|script|img|iframe)[^>]*(src|href)=\"(?!data:)")
        self.assertNotRegex(self.text, r"\son\w+=\"")            # the policy would refuse it
        with mock.patch.object(panel, "HERE", PANEL.parent):
            page, policy = panel.html_page()
        self.assertEqual(page, self.text.encode())
        self.assertIn("default-src 'none'; script-src 'sha256-", policy)
        self.assertIn("frame-ancestors 'none'", policy)

    def test_it_asks_for_what_there_is(self):
        with mock.patch.multiple(panel, STORE=Path("/nonexistent/a"), HISTORY=Path("/nonexistent/b")):
            actions = {*panel.Panel().actions, "state", "code", "password", "signin", "signout"}
        self.assertEqual(set(re.findall(r'api\("([\w/]+)"', self.text)), actions)


class PanelTest(test_sync.FakeServers):
    def setUp(self):
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.config = self.tmp / "config"
        self.config.mkdir()
        self.port, self.cookie, self.proc = free_port(), "", None
        self.tls_context = None
        self.addCleanup(self.stop)

    # --- the panel

    def start(self, wait=True, **env):
        self.log = open(self.tmp / "log", "a+")      # noqa: SIM115 - closed by stop
        starts = self.logged().count("Panel: http")
        self.proc = subprocess.Popen(
            [sys.executable, "-B", str(PANEL)], stdout=self.log, stderr=self.log, start_new_session=True,
            env={"PATH": os.environ["PATH"], "UNIFISYNC_ROOT": str(self.tmp), "PANEL_PORT": str(self.port), "PANEL": "on",
                 "PANEL_HTTP": "on", **env})
        if wait:
            self.until(lambda: self.logged().count("Panel: http") > starts or self.proc.poll() is not None)
            self.assertIsNone(self.proc.poll(), self.logged())
            time.sleep(0.1)

    def stop(self, sig=signal.SIGTERM):
        if self.proc:
            self.proc.send_signal(sig)
            rc = self.proc.wait(timeout=20)
            self.log.close()
            self.proc = None
            return rc
        return None

    def logged(self):
        return (self.tmp / "log").read_text()

    def until(self, true, seconds=20):
        end = time.monotonic() + seconds
        while not (got := true()):
            self.assertLess(time.monotonic(), end, self.logged())
            time.sleep(0.05)
        return got

    def ask(self, path, body=None, method=None, **headers):
        """(status, JSON) of one request, with the cookie it has."""
        conn = (http.client.HTTPSConnection("127.0.0.1", self.port, timeout=60, context=self.tls_context) if self.tls_context
                else http.client.HTTPConnection("127.0.0.1", self.port, timeout=60))
        try:
            headers = {k.replace("_", "-"): v for k, v in headers.items() if v is not None}
            if self.cookie:
                headers.setdefault("Cookie", self.cookie)
            if body is not None:
                headers.setdefault("Content-Type", "application/json")
            conn.request(method or ("GET" if body is None else "POST"), path,
                         json.dumps(body) if isinstance(body, dict) else body, headers)
            answer = conn.getresponse()
            self.headers = answer.headers
            raw = answer.read().decode()
        finally:
            conn.close()
        for value in self.headers.get_all("Set-Cookie") or []:
            morsel = next(iter(http.cookies.SimpleCookie(value).values()))
            self.set_cookie, self.cookie = value, f"{morsel.key}={morsel.value}" if morsel.value else ""
        self.answers = getattr(self, "answers", "") + raw
        return answer.status, json.loads(raw) if "json" in self.headers["Content-Type"] else raw

    def do(self, what, /, **body):
        status, data = self.ask("/api/" + what, body)
        self.assertEqual(status, 200, (what, data, self.logged()))
        return data

    def refused(self, what, field, text, status=400, /, **body):
        got = self.ask("/api/" + what, body)
        self.assertEqual((got[0], got[1]["field"]), (status, field), got)
        self.assertIn(text, got[1]["error"])

    def code(self):
        return re.findall(r"panel's password: ([A-Z0-9]{4}-[A-Z0-9]{4}) \(", self.logged())[-1]

    def state(self):
        return self.ask("/api/state")[1]

    def write(self, env="", **changes):
        """An installed config.toml and sync.env, as --setup writes them; vlans alone, a dry run each 10 minutes."""
        cfg = {name: dict(its) for name, its in self.cfg.items()} | {"names": {"enabled": False}}
        cfg["opnsense"] |= {"key": "env:OPN_KEY", "secret": "env:OPN_SECRET"}
        cfg["unifi"]["api_key"] = "env:UNIFI_API_KEY"
        for section, its in changes.items():
            cfg[section] = cfg.get(section, {}) | its
        (self.config / "config.toml").write_text("# by hand\n" + test_sync.to_toml(cfg))
        (self.config / "sync.env").write_text(f"OPN_KEY=k\nOPN_SECRET=s\nUNIFI_API_KEY=key\n{env}")

    def signed_in(self, **env):
        self.start(**env)
        self.do("password", code=self.code(), password=PASSWORD)

    def last(self, after=0, **want):
        """The state once a run that began after `after` runs is over."""
        def over():
            state = self.state()
            return state if state["rev"] > after and not state["running"] else None
        return self.until(over, 60)

    # --- who may use it

    def test_nothing_without_a_password(self):
        self.write()
        self.start()
        self.assertEqual(self.state(), {"screen": "password", "new": False})
        for path in panel.Panel.__init__.__code__.co_consts:
            if isinstance(path, str) and re.fullmatch(r"[a-z/]+", path):
                self.assertEqual(self.ask("/api/" + path, {})[0], 401, path)
        self.refused("password", "password", "At least 12", code=self.code(), password="short")
        code = self.code()
        for left in "4 tries", "3 tries", "2 tries", "1 try", "no tries":
            self.refused("password", "code", left, code="AAAA-AAAA", password=PASSWORD)
        self.refused("password", "code", "no longer valid", code=code, password=PASSWORD)       # the right one too
        self.refused("code", "code", "last minute", 429)
        self.assertEqual(self.logged().count("panel's password:"), 1)

    def test_password_and_sessions(self):
        self.write()
        self.start()
        self.do("password", code=self.code().lower().replace("-", " "), password=PASSWORD)
        self.assertRegex(self.set_cookie, r"^panel=[\w-]{43}; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800$")
        self.assertEqual(self.state()["screen"], "panel")
        store = self.config / "panel.json"
        self.assertEqual(stat.S_IMODE(store.stat().st_mode), 0o600)
        self.assertNotIn(PASSWORD, store.read_text())
        self.assertNotIn(self.cookie.partition("=")[2], store.read_text())
        first, self.cookie = self.cookie, ""
        self.assertEqual(self.state()["screen"], "signin")
        self.refused("password", "code", "no longer valid", code=self.code(), password=PASSWORD)      # used once
        for _ in range(panel.SLOW_AFTER):
            self.refused("signin", "password", "Wrong password", 403, password="wrong")
        self.refused("signin", "password", "Too many", 429, password=PASSWORD)
        self.stop()
        self.start()
        self.assertNotIn("panel's password:", self.logged().rpartition("Panel: http")[2])
        self.do("signin", password=PASSWORD)
        second = self.cookie
        self.do("signout")
        for cookie, screen in (second, "signin"), (first, "panel"), ("panel=x", "signin"), ("panel", "signin"):
            self.cookie = cookie
            self.assertEqual(self.state()["screen"], screen)
        # Forgotten: a new code, a new password; the old sessions end.
        self.cookie = ""
        self.do("code")
        self.do("password", code=self.code(), password=PASSWORD + "2")
        self.cookie = first
        self.assertEqual(self.state()["screen"], "signin")
        self.refused("signin", "password", "Wrong password", 403, password=PASSWORD)

    def test_requests_from_elsewhere(self):
        self.write()
        self.signed_in()
        host = f"127.0.0.1:{self.port}"
        ok = {"Origin": f"http://{host}", "Sec_Fetch_Site": "same-origin"}
        for headers, status in ((ok, 200), ({}, 200), ({**ok, "Origin": "https://127.0.0.1"}, 200),
                                ({"Origin": "https://sync.example.com", "X_Forwarded_Host": "sync.example.com"}, 200),
                                ({**ok, "Origin": "http://evil.example"}, 403), ({"Origin": "null"}, 403),
                                ({"Sec_Fetch_Site": "cross-site"}, 403), ({"Sec_Fetch_Site": "same-site"}, 403),
                                ({**ok, "Content_Type": "text/plain"}, 403),
                                ({**ok, "Content_Type": "application/x-www-form-urlencoded"}, 403)):
            with self.subTest(headers=headers):
                self.assertEqual(self.ask("/api/pause", {"on": True}, **headers)[0], status)
        for body, status in (("[]", 400), ("{", 400), ("[" * 100000, 400), ("x" * (panel.MAX_BODY + 1), 413)):
            self.assertEqual(self.ask("/api/pause", body)[0], status)
        self.assertEqual(self.ask("/api/nothing", {})[0], 404)
        self.assertEqual(self.ask("/config/sync.env")[0], 404)
        self.assertEqual(self.ask("/api/pause")[0], 404)         # never by GET
        status, page = self.ask("/")
        self.assertEqual((status, page), (200, Page.text))
        self.assertEqual((self.headers["X-Frame-Options"], self.headers["Cache-Control"]), ("DENY", "no-store"))
        self.assertIn("script-src 'sha256-", self.headers["Content-Security-Policy"])

    def test_its_own_certificate(self):
        self.start(PANEL_HTTP="")
        cert, key = self.config / "panel.crt", self.config / "panel.key"
        self.assertEqual([stat.S_IMODE(p.stat().st_mode) for p in (cert, key)], [0o600, 0o600])
        self.tls_context = ssl.create_default_context(cafile=str(cert))
        self.tls_context.check_hostname = False
        with socket.create_connection(("127.0.0.1", self.port)):       # one that says nothing holds nobody up
            self.do("password", code=self.code(), password=PASSWORD)
        self.assertRegex(self.set_cookie, r"^__Host-panel=.*; Secure$")
        self.assertEqual(self.state()["screen"], "setup")
        made = cert.read_text()
        self.stop()
        self.start(PANEL_HTTP="")
        self.assertEqual(cert.read_text(), made)
        self.stop()
        # Someone's own stays, also one that ends soon; half of one is refused.
        args = ["-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=own"]
        subprocess.run(["openssl", "req", *args, "-keyout", key, "-out", cert], check=True, capture_output=True)
        own = cert.read_text()
        self.start(PANEL_HTTP="")
        self.assertEqual(cert.read_text(), own)
        self.stop()
        key.unlink()
        self.start(wait=False, PANEL_HTTP="")
        self.assertEqual(self.proc.wait(timeout=20), 1)
        self.assertIn("one is missing", self.logged())

    # --- the setup

    def connect(self):
        self.do("setup/opnsense", url=self.cfg["opnsense"]["url"], key="k", secret="s")
        self.do("setup/unifi", url=self.u_url, key="key")

    def test_the_whole_setup(self):
        self.signed_in()
        self.assertEqual(self.state(), {"screen": "setup", "version": s.__version__, "setup": {}})
        self.connect()
        setup = self.state()["setup"]
        self.assertEqual([(c["id"], c["on"]) for c in setup["opnsense"]["cards"]], [("igb0", False), ("igb1", True)])
        self.assertEqual((setup["unifi"]["site"], setup["unifi"]["reads_names"], setup["unifi"]["key"]), ("default", True, True))
        self.do("setup/jobs", vlans=True, names=True, aliases=False, parents=["igb1"])
        self.do("setup/alerts", ntfy=self.a_url + "/some-topic", token="tk_test", hc="", joins=True)
        self.assertEqual(self.state()["setup"]["alerts"], {"ntfy": True, "token": True, "joins": True, "hc": False})
        self.do("setup/alerts", joins=True)                      # Back and on: what was typed stays
        result = self.do("setup/dry")
        self.assertEqual(result["kind"], "waiting", result)
        self.assertIn("Displays", " ".join(c["text"] for c in result["changes"]))
        self.assertEqual(FakeAlerts.got, [])
        self.assertEqual(sorted(p.name for p in self.config.iterdir()), ["panel.json"])         # nothing before the end
        self.do("setup/finish", apply=True)
        state = self.last()
        self.assertEqual((state["screen"], state["apply"], state["last"]["kind"]), ("panel", True, "changed"), state)
        self.assertIn("Displays", [n["name"] for n in test_sync.FakeUniFi.state["onets"]])
        self.assertEqual(stat.S_IMODE((self.config / "sync.env").stat().st_mode), 0o600)
        env = s.read_env_file(str(self.config / "sync.env"))
        self.assertEqual({k: env[k] for k in ("OPN_KEY", "OPN_SECRET", "UNIFI_API_KEY", "NTFY_TOKEN", "SYNC_ARGS")},
                         {"OPN_KEY": "k", "OPN_SECRET": "s", "UNIFI_API_KEY": "key", "NTFY_TOKEN": "tk_test", "SYNC_ARGS": "--apply"})
        cfg = tomllib.loads((self.config / "config.toml").read_text())
        self.assertEqual((cfg["vlans"]["parents"], cfg["joins"]["enabled"], cfg["alerts"]["ntfy_token"]),
                         (["igb1"], True, "env:NTFY_TOKEN"))
        self.assertEqual(self.ask("/api/setup/finish", {"apply": True})[0], 400)

    def test_what_the_setup_refuses(self):
        self.signed_in()
        opn, uni = self.cfg["opnsense"]["url"], self.u_url
        dead = f"http://127.0.0.1:{free_port()}"
        for what, field, text, body in (
                ("opnsense", "opnsense.url", "Fill this in", {"url": ""}),
                ("opnsense", "opnsense.url", "", {"url": dead, "key": "k", "secret": "s"}),
                ("opnsense", "opnsense.key", "Fill this in", {"url": opn, "secret": "s"}),
                ("opnsense", "opnsense.secret", "can't hold", {"url": opn, "key": "k", "secret": "a b"}),
                ("opnsense", "opnsense.secret", "refused this key", {"url": opn, "key": "k", "secret": "wrong"}),
                ("unifi", "unifi.api_key", "Fill this in", {"url": uni}),
                ("unifi", "unifi.api_key", "refused this key", {"url": uni, "key": "wrong"}),
                ("unifi", "unifi.url", "", {"url": dead, "key": "key"}),
                ("unifi", "unifi.password", "Fill this in", {"url": uni, "user": "a"}),
                ("jobs", "", "Connect", {"vlans": True}), ("finish", "", "isn't complete", {}), ("dry", "", "isn't complete", {})):
            with self.subTest(what=what, body=body):
                self.refused("setup/" + what, field, text, **body)
        self.connect()
        self.refused("setup/jobs", "parents", "Pick the card", vlans=True, parents=[])
        self.refused("setup/jobs", "", "at least one", parents=[])
        self.do("setup/jobs", vlans=True, parents=["igb1"])
        self.refused("setup/alerts", "alerts.ntfy_url", "no topic", ntfy="https://ntfy.example")
        self.assertEqual(sorted(p.name for p in self.config.iterdir()), ["panel.json"])

    def test_a_key_that_cannot_read_names(self):
        test_sync.FakeUniFi.key_on_classic = False
        self.signed_in()
        self.connect()
        self.assertFalse(self.state()["setup"]["unifi"]["reads_names"])
        self.refused("setup/jobs", "admin", "local admin", vlans=True, names=True, parents=["igb1"])
        self.refused("setup/unifi", "unifi.password", "", keep=True, user="u", password="wrong")
        self.do("setup/unifi", keep=True, user="u", password="p")           # the key is still known after that
        unifi = self.state()["setup"]["unifi"]
        self.assertEqual((unifi["reads_names"], unifi["key"], unifi["admin"]), (True, True, True))
        self.do("setup/jobs", vlans=False, names=True, parents=[])
        self.do("setup/alerts")
        self.assertEqual(self.do("setup/dry")["kind"], "waiting")
        self.do("setup/finish", apply=False)
        state = self.last()
        self.assertEqual((state["apply"], state["last"]["kind"], state["last"]["applied"]), (False, "waiting", False))
        self.assertTrue(test_sync.FakeUniFi.logouts)

    def test_a_first_run_above_the_limit(self):
        test_sync.FakeOPNsense.state["vlans"] = [test_sync.opn_vlan(f"v{i}", "igb1", str(200 + i), f"Netz {i}") for i in range(60)]
        self.signed_in()
        self.connect()
        self.do("setup/jobs", vlans=True, parents=["igb1"])
        self.do("setup/alerts")
        result = self.do("setup/dry")
        self.assertEqual((result["kind"], result["limit"], len(result["changes"])), ("failed", True, 60))
        self.assertNotIn("--force", result["why"])
        self.do("setup/finish", apply=True, force=True)
        self.assertEqual(self.last()["last"]["kind"], "changed")
        self.assertNotIn("--force", (self.config / "sync.env").read_text())

    # --- the runs

    def test_runs_and_history(self):
        self.write()
        self.signed_in()
        state = self.last()                                      # one at the start, as without the panel
        self.assertEqual((state["last"]["kind"], len(state["last"]["changes"]), state["apply"]), ("waiting", 2, False))
        self.assertGreater(state["next"], time.time() + 500)
        self.do("run", what="apply")
        state = self.last(state["rev"])
        self.assertEqual((state["last"]["kind"], state["last"]["applied"], state["last"]["jobs"]), ("changed", True, ["vlans"]))
        self.do("run", what="dry")
        state = self.last(state["rev"])
        self.assertEqual((state["last"]["kind"], state["last"]["planned"]), ("quiet", True))
        self.o_srv.shutdown()
        self.o_srv.server_close()
        self.do("run", what="run")
        state = self.last(state["rev"])
        self.assertEqual(state["last"]["kind"], "failed")
        self.assertIn("cannot connect", state["last"]["why"])
        entries = self.do("history")["entries"]
        self.assertEqual([e["kind"] for e in entries], ["failed", "quiet", "changed", "waiting"])
        self.assertIn("Done.", entries[2]["log"])
        self.assertEqual([k for _, k in state["recent"]], ["waiting", "changed", "quiet", "failed"])
        self.assertIn("Everything is in sync", self.logged())    # the container's log has the runs, as before
        self.refused("run", "", "No such run", what="--force")

    def test_what_was_not_made_is_not_told_as_made(self):
        test_sync.FakeUniFi.official_deny = set()
        self.write()
        with mock.patch.object(test_sync.FakeUniFi, "_refused_name", staticmethod(lambda *a: True)):
            self.signed_in()
            self.do("run", what="apply")
            state = self.last(1)
        self.assertEqual(state["last"]["kind"], "failed", state)
        self.assertTrue([c for c in state["last"]["changes"] if c.get("left")], state)

    def test_pause_survives_a_restart(self):
        self.write()
        self.signed_in()
        rev = self.last()["rev"]
        self.do("pause", on=True)
        self.stop()
        calls = len(test_sync.FakeOPNsense.calls)
        self.start()
        time.sleep(1.5)
        state = self.state()
        self.assertEqual((state["paused"], state["rev"], len(test_sync.FakeOPNsense.calls)), (True, 0, calls))
        self.do("run", what="run")                               # asked for: also while paused
        self.assertEqual(self.last()["rev"], rev)
        self.do("pause", on=False)
        self.assertFalse(self.last(1)["paused"])

    def test_one_run_at_a_time_and_a_stop_lets_it_finish(self):
        self.write("SYNC_ARGS=--apply\n")
        slow = test_sync.FakeUniFi._ok
        seen = []

        def wait(handler, data):
            seen.append(time.monotonic())
            time.sleep(0.4)
            slow(handler, data)
        with mock.patch.object(test_sync.FakeUniFi, "_ok", wait):
            self.signed_in()
            self.until(lambda: seen)
            self.assertEqual(self.state()["running"], "run")
            self.do("run", what="run")                           # waits its turn
            self.last(1)
            self.assertEqual(self.logged().count("Everything is in sync") + self.logged().count("Done."), 2)
            self.do("run", what="run")
            self.until(lambda: self.state()["running"])
            self.assertEqual(self.stop(), 143)
        self.assertEqual(list(self.config.glob(".*")), [])

    def test_it_leaves_when_not_wanted(self):
        def wanted(**env):
            return subprocess.run([sys.executable, "-B", str(PANEL), "--wanted"], check=False,
                                  env={"UNIFISYNC_ROOT": str(self.tmp), **env}).returncode == 0
        self.assertTrue(wanted())                                # nothing there: the setup
        self.assertFalse(wanted(PANEL="off"))
        self.write()
        self.assertFalse(wanted())                               # an install from before the panel: no page
        self.assertTrue(wanted(PANEL="on"))
        self.write("PANEL=on\n")
        self.assertTrue(wanted())
        self.write()
        (self.config / "config.toml").unlink()
        self.start(PANEL="")
        self.write()                                             # --setup in the container, no password: the loop goes on alone
        self.assertEqual(self.proc.wait(timeout=20), 0)
        self.log.close()
        self.proc = None
        self.start()
        self.do("password", code=self.code(), password=PASSWORD)
        self.assertTrue(wanted())
        self.stop()
        self.start(wait=False, PANEL_PORT="x")
        self.assertEqual(self.proc.wait(timeout=20), 1)

    # --- the settings

    def test_every_setting_saved_and_read_back(self):
        self.write("SYNC_ARGS=--only vlans\n")
        self.signed_in()
        self.last()
        values = {"run.apply": True, "run.minutes": "7", ".max_changes": "33", ".max_deletes": "4", "opnsense.verify_tls": "false",
                  "unifi.site": "default", "unifi.verify_tls": "false", "unifi.unifi_os": "true",
                  "vlans.enabled": True, "vlans.parents": "igb1, igb0", "vlans.exclude_tags": "299", "vlans.rename": False,
                  "vlans.dhcp_guard": "172.16.{vlan}.2", "vlans.default_name": "warn", "vlans.default_card": "igb1",
                  "vlans.delete_unused": True, "names.enabled": True, "names.direction": "unifi_to_opnsense",
                  "names.name_from": "description", "names.create_missing": False, "names.clear_names": True,
                  "names.list_unreserved": True, "names.networks": "172.16.0.0/16", "names.domain": "example.com",
                  "names.reserve_ip": False, "names.require_tag": "#x", "names.prune": True, "aliases.enabled": True,
                  "aliases.prefix": "uni_", "aliases.ignore_tag": "#no", "aliases.groups": "Büro\nWerkstatt, oben",
                  "joins.enabled": True, "joins.exclude_networks": "Gäste", "wifi.enabled": True,
                  "wifi.networks": "Haus = Büro\nHaus = Gäste", "alerts.ntfy_url": self.a_url + "/topic",
                  "alerts.ntfy_token": "tk_abc", "alerts.healthchecks_url": self.a_url + "/hc", "unifi.username": "admin",
                  "unifi.password": "pw", "unifi.api_key": "key", "opnsense.key": "k", "opnsense.secret": "s",
                  "opnsense.url": self.cfg["opnsense"]["url"].replace("127.0.0.1", "localhost"),
                  "unifi.url": self.u_url.replace("127.0.0.1", "localhost")}
        self.assertEqual(values.keys(), panel.FIELDS.keys())
        self.do("save", values=values)
        shown = {f["key"]: f for g in self.do("settings")["groups"] for f in g["fields"]}
        for key, value in values.items():
            self.assertEqual(shown[key].get("value", shown[key].get("set")), True if panel.FIELDS[key][3] == "secret" else value, key)
        s.check_config(tomllib.loads((self.config / "config.toml").read_text()))
        self.assertTrue((self.config / "config.toml").read_text().startswith("# by hand\n"))
        env = s.read_env_file(str(self.config / "sync.env"))
        self.assertEqual((env["SYNC_ARGS"], env["SYNC_INTERVAL"], env["UNIFI_PASS"]), ("--apply --only vlans", "420", "pw"))
        self.assertIn("# by hand", (self.config / "config.toml.panel.bak").read_text())
        for name in "sync.env", "sync.env.panel.bak":
            self.assertEqual(stat.S_IMODE((self.config / name).stat().st_mode), 0o600)
        self.do("save", values={"run.apply": False, "unifi.username": "", "unifi.password": ""})
        self.assertEqual(s.read_env_file(str(self.config / "sync.env"))["SYNC_ARGS"], "--only vlans")

    def test_saving_keeps_who_may_read_the_config(self):
        self.write()                                # one with the keys in it, say
        (self.config / "config.toml").chmod(0o600)
        (self.config / ".config.toml.swp").touch()              # an editor's: not the panel's to clean up
        (self.config / (panel.UNDONE + "x")).mkdir()
        self.signed_in()
        self.do("save", values={".max_changes": "33"})
        for name in "config.toml", "config.toml.panel.bak":
            self.assertEqual(stat.S_IMODE((self.config / name).stat().st_mode), 0o600)
        self.assertEqual([p.name for p in self.config.glob(".*")], [".config.toml.swp"])

    def test_a_key_or_address_taken_out(self):
        self.write("HC_URL=https://hc.example/x\nUNIFI_USER=admin\nUNIFI_PASS=pw\n", alerts={"healthchecks_url": "env:HC_URL"},
                   unifi={"username": "env:UNIFI_USER", "password": "env:UNIFI_PASS"})
        self.signed_in()
        self.last()
        out = {"alerts.healthchecks_url": "", "unifi.username": "", "unifi.password": ""}
        self.assertEqual(self.do("check", values=out)["kind"], "waiting")
        self.do("save", values=out)
        shown = {f["key"]: f for g in self.do("settings")["groups"] for f in g["fields"]}
        self.assertEqual([shown[k]["set"] for k in out], [False] * 3)

    def test_check_changes_nothing(self):
        self.write()
        self.signed_in()
        rev = self.last()["rev"]
        before = {p.name: p.read_text() for p in self.config.iterdir()}
        result = self.do("check", values={"vlans.exclude_tags": "75, 60"})
        self.assertEqual((result["kind"], result["changes"]), ("quiet", []), result)
        self.assertEqual({p.name: p.read_text() for p in self.config.iterdir()}, before)
        self.assertEqual(self.state()["rev"], rev)
        for values in {"unifi.api_key": "wrong"}, {"unifi.api_key": ""}:
            result = self.do("check", values=values)
            self.assertEqual(result["kind"], "failed", values)
            self.assertTrue(result["why"], values)

    def test_settings_it_refuses(self):
        self.write("NTFY_TOKEN=tk\nNTFY_URL=https://ntfy.example/t\n", alerts={"ntfy_url": "env:NTFY_URL", "ntfy_token": "env:NTFY_TOKEN"})
        self.signed_in(OPN_KEY="k")
        self.last()
        before = (self.config / "config.toml").read_text(), (self.config / "sync.env").read_text()
        for values, field, text in (
                ({}, "", "Nothing"), ({"names.nothing": "x"}, "", "Nothing"), ({"run.minutes": "0"}, "run.minutes", "1 or more"),
                ({"opnsense.key": "x"}, "opnsense.key", "OPN_KEY is set on the container"),
                ({"unifi.url": "https://unifi.example"}, "unifi.api_key", "again"),
                ({"opnsense.url": "https://opnsense.example", "opnsense.secret": "s"}, "opnsense.url", "OPN_KEY is set"),
                ({"alerts.ntfy_url": "https://other.example/t"}, "alerts.ntfy_token", "again"),
                ({"unifi.url": "ftp://unifi.example"}, "unifi.url", ""), ({"alerts.ntfy_url": "https://x.example"}, "alerts.ntfy_url", "topic"),
                ({"unifi.api_key": "a b"}, "unifi.api_key", "spaces"), ({"unifi.api_key": "a\nOPN_KEY=x"}, "unifi.api_key", ""),
                ({"vlans.dhcp_guard": "fd00::{vlan}"}, "", "only IPv4"),
                ({"names.networks": "x"}, "", "not an IPv4 network")):
            with self.subTest(values=values):
                self.refused("save", field, text, values=values)
                self.assertEqual(((self.config / "config.toml").read_text(), (self.config / "sync.env").read_text()), before)
        locked = [f["key"] for g in self.do("settings")["groups"] for f in g["fields"] if f.get("locked")]
        self.assertEqual(locked, ["opnsense.key"])

    # --- what must not get out

    def test_no_secret_in_an_answer_or_the_log(self):
        key, secret = SECRETS
        topic = self.a_url + "/hidden-topic"
        self.signed_in()
        with mock.patch.object(test_sync.FakeOPNsense, "_handle", lambda h, m: h._body() and None or h._send({"key": key, "s": secret}, 500)):
            self.refused("setup/opnsense", "opnsense.url", "500", url=self.cfg["opnsense"]["url"], key=key, secret=secret)
        self.connect()
        self.do("setup/jobs", vlans=True, parents=["igb1"])
        self.do("setup/alerts", ntfy=topic, token="tk_hidden", hc=self.a_url + "/hidden-ping")
        self.do("setup/dry")
        self.do("setup/finish", apply=True)
        self.last()
        self.do("save", values={"unifi.username": "admin-hidden", "unifi.password": "hidden-pass"})
        self.do("check", values={"opnsense.key": key, "opnsense.secret": secret})
        self.do("settings")
        self.do("history")
        for text in self.answers, self.logged(), (self.config / "history.json").read_text():
            for hidden in key, secret, "hidden", PASSWORD:
                self.assertNotIn(hidden, text)

    def test_a_hostile_name_is_only_text(self):
        name = '<img src=x onerror=alert(1)>'
        test_sync.FakeOPNsense.state["vlans"][1]["descr"] = name
        self.write()
        self.signed_in()
        state = self.last()
        self.assertIn(name, json.dumps(state))                   # as JSON, which the page escapes:
        self.assertEqual(self.headers["Content-Type"], "application/json")
        self.assertEqual(self.headers["X-Content-Type-Options"], "nosniff")


FakeAlerts = test_sync.FakeAlerts

if __name__ == "__main__":
    unittest.main()
