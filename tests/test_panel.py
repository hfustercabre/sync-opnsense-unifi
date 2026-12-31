"""Tests for the container image's web page: src/panel/.

Most classes run its code in this process, in a temp folder. PanelTest starts the panel as entrypoint.sh does, in a
temp folder (UNIFISYNC_ROOT), against test_sync.py's fake servers, and talks to it as the page would. The page's own
script is run by test_panel.js, in node.
"""

import base64
import contextlib
import hashlib
import http.client
import io
import ipaddress
import json
import os
import random
import re
import shutil
import signal
import socket
import socketserver
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import types
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import ClassVar
from unittest import mock

import test_sync

import unifi_opnsense_sync as s

ROOT = Path(__file__).resolve().parent.parent
PANEL = ROOT / "src" / "panel" / "panel.py"
sys.path.insert(0, str(PANEL.parent))
import panel

PASSWORD = "a long test password"
SECRETS = "key-for-the-test", "secret-for-the-test"


def free_port():
    """Below those the system hands out: another test's server could take one of them before the panel does."""
    while True:
        port = random.randrange(20000, 32000)
        with socket.socket() as sock, contextlib.suppress(OSError):
            sock.bind(("127.0.0.1", port))
            return port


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
                if allowed := s.CONFIG_KEYS[panel.split_key(key)].allowed:
                    self.assertEqual((field[3], {panel.from_text(key, choice) for choice, _ in field[4]}), ("pick", set(allowed)), key)

    def test_defaults_come_back_the_same(self):
        for key, field in panel.FIELDS.items():
            if key.startswith("run.") or field[3] == "secret":
                continue
            default = s.CONFIG_KEYS[panel.split_key(key)].default
            back = panel.from_text(key, panel.as_text(field[3], default))
            self.assertEqual(back, "" if default is None else list(default) if isinstance(default, tuple) else default, key)

    def test_values(self):
        for key, given, want in (
                (".max_changes", " 7 ", 7), ("vlans.exclude_tags", "205, 299", [205, 299]), ("vlans.exclude_tags", "", []),
                (".max_changes", "999999", 999999), ("vlans.exclude_tags", "4009", [4009]), ("vlans.exclude_tags", "205, 0205", [205]),
                ("names.networks", "172.16.0.0/16, 172.17.0.0/16", ["172.16.0.0/16", "172.17.0.0/16"]),
                ("vlans.dhcp_guard", "172.16.{vlan}.1", "172.16.{vlan}.1"), ("vlans.dhcp_guard", "172.16.1.1,172.16.1.2",
                                                                            ["172.16.1.1", "172.16.1.2"]),
                ("aliases.groups", "One\n\n Two, three \n", ["One", "Two, three"]), ("unifi.unifi_os", "true", True),
                ("aliases.groups", "One\t\nTwo", ["One", "Two"]), ("joins.exclude_networks", "A, B\nC", ["A, B", "C"]),
                ("vlans.parents", "igb1, igb1", ["igb1"]),          # a card twice is one: it is the default network's
                ("unifi.unifi_os", "auto", "auto"), ("opnsense.verify_tls", "false", False),
                ("opnsense.verify_tls", "/config/ca.pem", "/config/ca.pem"),
                ("wifi.networks", "Haus = Büro\nHaus = Gäste\nA = B = C", {"Haus": ["Büro", "Gäste"], "A = B": "C"}),
                ("wifi.networks", "Haus = a=b", {"Haus": "a=b"}),
                ("names.new_addresses", "198.51.100.0/24=198.51.100.20-198.51.100.29", {"198.51.100.0/24": "198.51.100.20-198.51.100.29"}),
                ("names.new_addresses", "198.51.100.0/24 = 198.51.100.20-198.51.100.29\n198.51.100.0/24 = 198.51.100.40-198.51.100.49",
                 {"198.51.100.0/24": ["198.51.100.20-198.51.100.29", "198.51.100.40-198.51.100.49"]})):
            with self.subTest(key=key, given=given):
                self.assertEqual(panel.from_text(key, given), want)
                self.assertEqual(tomllib.loads(f"x = {panel.toml_value(want)}"), {"x": want})
        for key, given in ((".max_changes", "-1"), (".max_changes", "many"), ("vlans.exclude_tags", "a"), ("vlans.rename", "yes"),
                           ("vlans.default_name", "maybe"), ("wifi.networks", "Haus"), ("unifi.site", "a\nb"),
                           ("unifi.site", 5), ("unifi.site", " "), ("aliases.groups", "a\x07"), ("aliases.groups", "a\tb"), (".max_changes", "1000000"),
                           ("vlans.exclude_tags", "10000")):
            with self.subTest(key=key, given=given), self.assertRaises(panel.Bad) as bad:
                panel.from_text(key, given)
            self.assertEqual(bad.exception.field, key)

    @mock.patch.object(panel, "log", lambda text: None)
    def test_config_keeps_its_comments(self):
        text = (ROOT / "config.example.toml").read_text()
        changes = {("vlans", "parents"): ["igb7"], ("", "max_changes"): 7, ("names", "domain"): 'a"b\\c', ("aliases", "enabled"): True,
                   ("unifi", "unifi_os"): True}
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
        self.assertEqual(panel.edit_env("  A=1\n", {"A": "2"}), "A=2\n")
        self.assertEqual(panel.edit_env("#A=old\nA=1\n", {"A": "2"}), "#A=old\nA=2\n")
        self.assertEqual(panel.edit_env("# A=1  old\n# A=\n", {"A": "2"}), "A=2\n# A=\n")

    def test_a_setting_of_the_wrong_kind_is_still_shown(self):
        self.assertEqual([panel.as_text(kind, 5) for kind in ("commas", "lines", "map", "text")], ["5"] * 4)
        self.assertEqual(panel.as_text("map", {"Haus": 5}), "Haus = 5")


class Page(unittest.TestCase):
    """panel.html, read as text."""
    text = (PANEL.with_name("panel.html")).read_text()

    def test_nothing_from_elsewhere(self):
        self.assertEqual(self.text.count("<script"), 1)         # the policy's hash is of this one
        self.assertNotRegex(self.text, r"<(link|script|img|iframe)[^>]*(src|href)=(?!\"/icon\.svg\")")
        self.assertNotRegex(self.text, r"\son\w+=")              # the policy would refuse it
        page, policy = panel.html_page()
        self.assertEqual(page, self.text.encode())
        self.assertEqual(re.sub(r"'sha256-[^']+'", "'sha256'", policy),
                         "default-src 'none'; script-src 'sha256'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self'; "
                         "form-action 'none'; base-uri 'none'; frame-ancestors 'none'")

    def test_the_policy_lets_the_pages_own_script_run(self):
        script = self.text.partition("<script>")[2].partition("</script>")[0].encode()
        self.assertTrue(script)
        self.assertIn(f"script-src 'sha256-{base64.b64encode(hashlib.sha256(script).digest()).decode()}';", panel.html_page()[1])

    def test_its_name(self):
        self.assertIn("<title>Sync OPNsense &amp; UniFi</title>", self.text)
        self.assertIn('<span class="name">Sync OPNsense &amp; UniFi<small>', self.text)
        self.assertNotIn("unifi-opnsense-sync", self.text)

    def test_its_icon(self):
        self.assertIn('<link rel="icon" type="image/svg+xml" href="/icon.svg">', self.text)
        icon = ET.fromstring(PANEL.with_name("panel.svg").read_bytes())
        shapes = [node for node in icon.iter() if node.tag.rpartition("}")[2] in ("path", "rect")]
        self.assertEqual({node.tag.rpartition("}")[2] for node in icon.iter()}, {"svg", "g", "path", "rect"})
        # What fetches it for a list of links can leave the style out: each shape has its colours without it too.
        for shape in shapes:
            self.assertRegex(shape.get("stroke", ""), r"^#[0-9a-f]{6}$")
            self.assertRegex(shape.get("fill", ""), r"^(none|#[0-9a-f]{6})$")

    @unittest.skipUnless(shutil.which("node"), "needs node")
    def test_what_its_script_does(self):
        ran = subprocess.run(["node", ROOT / "tests" / "test_panel.js", PANEL.with_name("panel.html")], check=False, timeout=60,
                             capture_output=True, text=True)
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertRegex(ran.stdout, r"\d+ cases, 0 failed")

    def test_it_asks_for_what_there_is(self):
        with mock.patch.multiple(panel, STORE=Path("/nonexistent/a"), HISTORY=Path("/nonexistent/b")):
            actions = {*panel.Panel().actions, "state", "code", "password", "signin", "signout"}
        self.assertEqual(set(re.findall(r'api\("([\w/]+)"', self.text)), actions)


THEN, NOW = 1_000_000.0, 2_000_000_000.0
ADDRESS = "172.16.204.5"
ADMIN = {"user": "u", "password": "p"}
PATHS = {"DIR": "", "CONFIG": "config.toml", "ENV_FILE": "sync.env", "PAUSED": "paused", "STORE": "panel.json",
         "HISTORY": "history.json", "CERT": "panel.crt", "KEY": "panel.key"}


class Folder(unittest.TestCase):
    """The panel's code in this process: /config in a temp folder, no variables on the "container"; self.said: the log."""

    def setUp(self):
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.said = []
        self.enterContext(mock.patch.multiple(panel, log=self.said.append, own_address=mock.Mock(return_value=ADDRESS),
                                       **{name: self.tmp / file for name, file in PATHS.items()}))
        self.enterContext(mock.patch.dict(os.environ, {"PATH": os.environ["PATH"]}, clear=True))


class Log(unittest.TestCase):
    def test_a_line_goes_out_also_while_the_scripts_functions_hold_stdout(self):
        real, held = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "__stdout__", real), contextlib.redirect_stdout(held):
            panel.log("x")
        self.assertEqual((real.getvalue(), held.getvalue()), ("x\n", ""))

    def test_a_line_and_its_end_go_out_together(self):
        with mock.patch.object(sys, "__stdout__", mock.Mock()) as out:      # else another thread's comes between them
            panel.log("x")
        self.assertEqual(out.write.call_args_list[0], mock.call("x\n"))

    def test_a_log_nobody_reads_any_more_stops_nothing(self):
        with mock.patch.object(sys, "__stdout__", mock.Mock(write=mock.Mock(side_effect=BrokenPipeError))):
            panel.log("x")


class Values(unittest.TestCase):
    def test_a_refusal_says_why_and_quotes_only_the_start_of_a_long_row(self):
        cut = "\u201c" + "x" * 60 + "\u201d isn't \u201cWi-Fi name = network\u201d."
        for key, given, want in (("vlans.rename", "yes", "On or off."), ("wifi.networks", "x" * 200, cut),
                                 ("names.new_addresses", "x", "\u201cx\u201d isn't \u201cnetwork = first-last address\u201d.")):
            with self.assertRaises(panel.Bad) as bad:
                panel.from_text(key, given)
            self.assertEqual(str(bad.exception), want)

    def test_blanks_around_a_wifi_name_and_network_are_dropped(self):
        self.assertEqual(panel.from_text("wifi.networks", "Halle   =   Presse"), {"Halle": "Presse"})

    def test_a_setting_that_is_not_there_is_an_empty_field(self):
        for kind in ("text", "number", "pick", "tls", "commas", "lines", "map"):
            for value in (None, ""):
                with self.subTest(kind=kind, value=value):
                    self.assertEqual(panel.as_text(kind, value), "")

    def test_what_is_written_reads_back_the_same(self):
        for value in ({}, "a\x7fb", "B\u00fcro \U0001f3ed"):
            with self.subTest(value=value):
                self.assertEqual(tomllib.loads(f"x = {panel.toml_value(value)}"), {"x": value})

    def test_where_an_edit_lands_and_its_comment_stays_in_its_column(self):
        def noted(line):
            return line.ljust(36) + " # mine"       # as --setup lays config.toml out
        for text, key, value, want in (
                # a "#" inside a value is no comment
                ("[aliases]\n" + noted('prefix = "a#b"') + "\n", ("aliases", "prefix"), "c",
                 "[aliases]\n" + noted('prefix = "c"') + "\n"),
                (noted("max_changes = 5") + "\n", ("", "max_changes"), 7, noted("max_changes = 7") + "\n"),
                ("[names]\n" + noted('# domain = "o"') + "\nprune = true\n", ("names", "domain"), "x",
                 "[names]\n" + noted('domain = "x"') + "\nprune = true\n"),
                ('[names]\ndomain = "o"\n', ("names", "domain"), "x", '[names]\ndomain = "x"\n'),
                ('[names]\n# domain = "a"\ndomain = "o"\n', ("names", "domain"), "x", '[names]\n# domain = "a"\ndomain = "x"\n'),
                ('[ names ]\nprune = true\n', ("names", "domain"), "x", '[ names ]\nprune = true\ndomain = "x"\n'),
                # neither a sentence nor a line of a commented-out section is the one it looks for
                ("[names]\n# domain = what follows the host's name\n", ("names", "domain"), "x",
                 "[names]\n# domain = what follows the host's name\ndomain = \"x\"\n"),
                ('[names]\nprune = true\n# [alerts]\n# domain = "o"\n', ("names", "domain"), "x",
                 '[names]\nprune = true\ndomain = "x"\n# [alerts]\n# domain = "o"\n'),
                # a new key follows its section's last line, a new section the file's
                ("[names]\nprune = true\n   \n[aliases]\n", ("names", "domain"), "x",
                 '[names]\nprune = true\ndomain = "x"\n   \n[aliases]\n'),
                # but not a comment right over the next one, which is that one's
                ("[names]\nprune = true\n\n# the aliases\n# are here\n[aliases]\n", ("names", "domain"), "x",
                 '[names]\nprune = true\ndomain = "x"\n\n# the aliases\n# are here\n[aliases]\n'),
                ("[names]\n\n  # the aliases\n[aliases]\n", ("names", "domain"), "x", '[names]\ndomain = "x"\n\n  # the aliases\n[aliases]\n'),
                ("[names]\nprune = true\n  \n# the aliases\n[aliases]\n", ("names", "domain"), "x",
                 '[names]\nprune = true\ndomain = "x"\n  \n# the aliases\n[aliases]\n'),
                ("[names]\n\nprune = true\n[aliases]\n", ("names", "domain"), "x", '[names]\n\nprune = true\ndomain = "x"\n[aliases]\n'),
                ("# mine\n[names]\n", ("", "max_changes"), 7, "# mine\nmax_changes = 7\n[names]\n"),
                ("[names]\nprune = true\n# its last line\n[aliases]\n", ("names", "domain"), "x",
                 '[names]\nprune = true\n# its last line\ndomain = "x"\n[aliases]\n'),
                ('[names]\n# [alerts]\ndomain = "o"\n', ("names", "domain"), "x", '[names]\n# [alerts]\ndomain = "x"\n'),
                ("\n[names]  # mine\n", ("", "max_changes"), 7, "max_changes = 7\n\n[names]  # mine\n"),
                ("[names]\nprune = true\n \n \n[aliases]\n", ("names", "domain"), "x", '[names]\nprune = true\ndomain = "x"\n \n \n[aliases]\n'),
                ("[vlans]\nrename = true\n", ("names", "domain"), "x", '[vlans]\nrename = true\n\n[names]\ndomain = "x"\n')):
            with self.subTest(text=text):
                self.assertEqual(panel.edit_toml(text, {key: value}), want)

    @mock.patch.object(panel, "log", lambda text: None)
    def test_a_file_written_anew_keeps_the_settings_outside_tables(self):
        new = panel.edit_toml("max_changes = 5\nnames = { prune = true }\n", {("names", "domain"): "x"})
        self.assertEqual(new, 'max_changes = 5\n\n[names]\nprune = true\ndomain = "x"\n')
        odd = '"a b" = 1\nnames = { "c d" = 2 }\n["e f"]\n'            # names it doesn't know: the check says so, not a TOML error
        self.assertEqual(tomllib.loads(panel.edit_toml(odd, {("names", "domain"): "x"})),
                         {"a b": 1, "names": {"c d": 2, "domain": "x"}, "e f": {}})

    def test_a_section_that_is_no_table_is_said(self):
        with self.assertRaisesRegex(panel.Bad, r"names must be a table \(\[names\]\)"):
            panel.edit_toml('names = "x"\n', {("names", "domain"): "x"})

    def test_a_new_variable_follows_the_last_line_with_text(self):
        self.assertEqual(panel.edit_env("A=1\n   \n", {"B": "2"}), "A=1\nB=2\n")

    def test_secrets_go_to_the_variables_setup_uses(self):
        on = dict.fromkeys(("api_key", "login", "vlans", "names", "aliases", "ntfy", "hc"), True)
        text = panel.sync.config_text({"opn_url": "u", "unifi_url": "u", "site": "s", "parents": [], **on})
        self.assertEqual(dict(re.findall(r'(?m)^(?:# )?(\w+) = "env:(\w+)"', text)),
                         {panel.split_key(key)[1]: name for key, name in panel.VARIABLES.items()})

    def test_a_run_gets_as_long_as_the_containers_loop_gives_it(self):
        loop = (ROOT / "deploy" / "oci" / "entrypoint.sh").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"timeout -k (\d+) (\d+) ", loop), [(str(panel.STOP_TIME), str(panel.RUN_TIME))])


class Files(Folder):
    def test_a_file_is_on_disk_beside_the_old_one_before_it_takes_its_place(self):
        path, seen, fsync, replace = self.tmp / "sync.env", [], os.fsync, os.replace

        def synced(fd):
            seen.append(("synced", os.fstat(fd).st_size))
            fsync(fd)

        def swapped(new, old):
            seen.append(("swapped", Path(new).parent, Path(new).name.startswith(panel.UNDONE), old))
            replace(new, old)
        path.write_text("old")
        with mock.patch.object(panel.os, "fsync", synced), mock.patch.object(panel.os, "replace", swapped):
            panel.write_file(path, "newer")
        self.assertEqual(seen, [("synced", 5), ("swapped", self.tmp, True, path)])
        self.assertEqual(([p.name for p in self.tmp.iterdir()], path.read_text()), (["sync.env"], "newer"))

    def test_who_may_read_it_and_the_copy_of_the_old_one(self):
        path = self.tmp / "config.toml"
        for mode in (0o600, 0o644):
            panel.write_file(path, f"old {mode}", mode)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
        panel.write_file(path, "new", 0o644, keep=True)
        bak = self.tmp / "config.toml.panel.bak"
        self.assertEqual((path.read_text(), bak.read_text(), stat.S_IMODE(bak.stat().st_mode)), ("new", f"old {0o644}", 0o644))

    def test_a_write_that_fails_is_told_and_leaves_the_old_file_alone(self):
        path = self.tmp / "sync.env"
        path.write_text("old")
        with mock.patch.object(panel.os, "replace", side_effect=OSError("full")), self.assertRaisesRegex(OSError, "full"):
            panel.write_file(path, "new")
        self.assertEqual(([p.name for p in self.tmp.iterdir()], path.read_text()), (["sync.env"], "old"))

    def test_a_broken_file_of_ours_counts_as_empty_and_is_said(self):
        path = self.tmp / "panel.json"
        self.assertEqual(panel.read_json(path), {})
        self.assertFalse(self.said)
        path.write_text("{")
        self.assertEqual(panel.read_json(path), {})
        self.assertIn("panel: panel.json can't be read", self.said[-1])
        path.write_text("[]")
        self.assertEqual(panel.read_json(path), {})

    def test_panels_own_variables_count_also_in_a_sync_env_the_runs_refuse(self):
        for text, want in (("PANEL=off\nexport A=1\n", {"PANEL": "off"}), ("export A=1\n PANEL_HTTP = 'on'\nPANEL_PORT=\"9443\"\n",
                                                                            {"PANEL_HTTP": "on", "PANEL_PORT": "9443"}),
                           ("export PANEL=off\n", {"PANEL": "off"})):
            panel.ENV_FILE.write_text(text)
            self.assertEqual(panel.env_file(), want)
        with mock.patch.object(s, "read_env_file", side_effect=PermissionError):
            self.assertEqual(panel.env_file(), {})
        panel.ENV_FILE.write_bytes(b"\xef\xbb\xbfPANEL=off\nexport A=\xff\n")
        self.assertFalse(panel.wanted())

    def test_on_and_off_in_any_spelling(self):
        for value, want in ((" On ", True), ("1", True), ("true", True), ("YES", True), ("off", False), ("0", False),
                            ("False", False), ("no", False), ("", None), ("maybe", None)):
            with self.subTest(value=value), mock.patch.dict(os.environ, {"PANEL": value}):
                self.assertIs(panel.switched("PANEL"), want)


class Door(Folder):
    def setUp(self):
        super().setUp()
        self.now = NOW
        clock = types.SimpleNamespace(time=lambda: self.now, monotonic=lambda: self.now - NOW + 5)      # not to be mixed up
        self.enterContext(mock.patch.multiple(panel, time=clock, password_hash=lambda password, salt: hashlib.sha256(
            salt + password.encode()).hexdigest()))
        self.door = panel.Door()

    def code(self):
        self.assertTrue(self.door.new_code())
        return re.fullmatch(r"Code to set the panel's password: (\w{4}-\w{4}-\w{4}) \(for 30 minutes\)", self.said[-1])[1]

    def refused(self, text, what, *args, status=400):
        with self.assertRaises(panel.Bad) as bad:
            what(*args)
        self.assertEqual((str(bad.exception), bad.exception.status), (text, status))

    def wrong(self, times=1, address="172.16.0.1"):
        for _ in range(times):
            self.refused("Wrong password.", self.door.sign_in, "no", address, status=403)

    def test_while_a_new_password_is_hashed_its_code_is_used_and_one_printed_ends_too(self):
        code, hashed = self.code(), panel.password_hash
        self.now += 60

        def meanwhile(password, salt):
            with mock.patch.object(panel, "password_hash", hashed), mock.patch.object(self.door, "hashing", threading.Lock()):
                self.refused("This code is no longer valid. Print a new one.", self.door.set_password, code, "s" * 12, "172.16.0.1")
            self.assertTrue(self.door.new_code())
            return hashed(password, salt)
        with mock.patch.object(panel, "password_hash", meanwhile):
            self.door.set_password(code, "k" * 12, "172.16.0.9")
        self.assertEqual(self.door.codes, {})

    def test_a_new_code_once_a_minute_each_good_once_for_30_minutes(self):
        over = "This code is no longer valid. Print a new one."
        self.code()
        self.now += 59
        self.assertFalse(self.door.new_code())
        self.now += 1
        code = self.code()
        self.now += 30 * 60
        self.door.set_password(code, "k" * 12, "172.16.0.9")
        self.refused(over, self.door.set_password, code, "k" * 12, "172.16.0.9")
        code = self.code()
        self.now += 30 * 60 + 0.5
        self.refused(over, self.door.set_password, code, "k" * 12, "172.16.0.9")

    def test_nobody_can_use_up_or_replace_the_code_in_the_log(self):
        code = self.code()
        with self.assertRaisesRegex(panel.Bad, "Fill this in.") as bad:
            self.door.set_password(" - ", "k" * 12, "172.16.0.9")
        self.assertEqual(bad.exception.field, "code")
        for _ in range(29):                         # someone else, for as long as it is good
            for wrong in "x", code[:-1], code + "A", "A" * 12:
                self.refused("Wrong code. Use the newest one in the log.", self.door.set_password, wrong, "k" * 12, "172.16.0.9")
            self.now += 60
            self.assertNotEqual(self.code(), code)
        self.assertTrue(self.door.set_password(code, "k" * 12, "172.16.0.9"))
        self.refused("This code is no longer valid. Print a new one.", self.door.set_password, code, "k" * 12, "172.16.0.9")
        # Nor is any of the others left: else it would say "Wrong code".

    def test_an_older_code_ends_after_its_own_30_minutes(self):
        older = self.code()
        self.now += 60
        self.code()
        self.now += 29 * 60 + 0.5
        self.refused("Wrong code. Use the newest one in the log.", self.door.set_password, older, "k" * 12, "172.16.0.9")

    def test_the_codes_kept_are_bounded(self):
        for _ in range(100):
            self.now += 60
            self.code()
        self.assertEqual(len(self.door.codes), 31)

    def test_a_sign_out_that_cannot_be_saved_still_ends_here(self):
        token = self.door.set_password(self.code(), "k" * 12, "172.16.0.9")
        with mock.patch.object(panel, "write_file", side_effect=OSError("full")):
            self.door.sign_out(token)               # no error
        self.assertFalse(self.door.knows(token))
        self.assertEqual(self.said[-1], "panel: panel.json can't be written: full")

    def test_a_password_has_12_to_1000_characters(self):
        code = self.code()
        self.refused("At least 12 characters.", self.door.set_password, code, "k" * 11, "172.16.0.9")
        self.refused("At most 1,000 characters.", self.door.set_password, code, "k" * 1001, "172.16.0.9")
        self.door.set_password(code, "k" * 12, "172.16.0.9")
        self.assertEqual(self.said[-1], "panel: password set")
        self.now += 60
        self.door.set_password(self.code(), "k" * 1000, "172.16.0.9")

    def test_a_password_that_cannot_be_saved_is_not_set(self):
        token = self.door.set_password(self.code(), "k" * 12, "172.16.0.9")
        self.now += 60
        code = self.code()
        self.wrong()
        slowed = self.door.wrong_all, dict(self.door.wrong)
        with mock.patch.object(panel, "write_file", side_effect=OSError("full")), self.assertRaisesRegex(OSError, "full"):
            self.door.set_password(code, "s" * 12, "172.16.0.9")
        self.assertEqual((self.door.known, (self.door.wrong_all, self.door.wrong)), ({"172.16.0.9"}, slowed))
        self.assertEqual((slowed[0][0], list(slowed[1])), (1, ["172.16.0.1"]))
        self.assertNotIn("panel: password set", self.said[-1:])
        self.assertTrue(self.door.knows(token))
        self.assertTrue(self.door.sign_in("k" * 12, "172.16.0.1"))

    def test_a_sign_in_that_cannot_be_saved_takes_no_place(self):
        # 50 of them would sign out who is signed in.
        token = self.door.set_password(self.code(), "k" * 12, "172.16.0.9")
        with mock.patch.object(panel, "write_file", side_effect=OSError("full")), self.assertRaisesRegex(OSError, "full"):
            self.door.sign_in("k" * 12, "172.16.0.1")
        self.assertEqual((len(self.door.store["signed_in"]), self.door.knows(token)), (1, True))

    def test_an_old_password_checked_while_a_new_one_is_set_lets_nobody_in(self):
        self.door.set_password(self.code(), "k" * 12, "172.16.0.9")
        self.now += 60
        code, hashed = self.code(), panel.password_hash

        def meanwhile(password, salt):
            with mock.patch.multiple(panel, password_hash=hashed), mock.patch.object(self.door, "hashing", mock.MagicMock()):
                self.door.set_password(code, "s" * 12, "172.16.0.9")
            return hashed(password, salt)
        with mock.patch.object(panel, "password_hash", meanwhile), self.assertRaisesRegex(panel.Bad, "Wrong password.") as bad:
            self.door.sign_in("k" * 12, "172.16.0.1")
        self.assertEqual((bad.exception.field, bad.exception.status), ("password", 403))
        self.assertEqual(len(self.door.store["signed_in"]), 1)      # who set the new one
        self.assertEqual(self.door.known, {"172.16.0.9"})
        self.assertEqual(self.door.wrong_all[0], 0)                 # not below none: the new one had begun it anew

    def test_a_try_counts_before_its_hash_and_one_hash_runs_at_a_time(self):
        self.door.set_password(self.code(), "k" * 12, "172.16.0.9")
        hashed, seen = panel.password_hash, []

        def watched(password, salt):
            seen.append((self.door.wrong.get("172.16.0.1", (0, 0))[0], self.door.wrong_all[0], self.door.hashing.locked()))
            return hashed(password, salt)
        with mock.patch.object(panel, "password_hash", watched):
            self.wrong()
            self.now += 60
            self.door.set_password(self.code(), "s" * 12, "172.16.0.9")
        self.assertEqual(seen, [(1, 1, True), (1, 1, True)])

    def test_wrong_passwords_slow_that_address_down(self):
        self.door.set_password(self.code(), "k" * 12, "172.16.0.9")
        self.wrong(5)
        self.now += 0.5
        slow = "Too many wrong passwords. Try again in 30 seconds."
        self.refused(slow, self.door.sign_in, "k" * 12, "172.16.0.1", status=429)
        self.wrong(address="172.16.0.2")
        self.refused(slow, self.door.sign_in, "k" * 12, "172.16.0.1", status=429)
        self.now += 29
        self.refused("Too many wrong passwords. Try again in 1 second.", self.door.sign_in, "k" * 12, "172.16.0.1", status=429)
        self.now += 0.5
        self.wrong()                                # one try, then the wait again
        self.now += 0.5
        self.refused(slow, self.door.sign_in, "k" * 12, "172.16.0.1", status=429)
        self.now += 29.5
        self.assertTrue(self.door.sign_in("k" * 12, "172.16.0.1"))

    def test_one_device_with_many_addresses_is_one(self):
        self.door.set_password(self.code(), "k" * 12, "172.16.0.9")
        for its, other in (([f"2001:db8:5:1:{i}000::1" for i in range(1, 7)], "2001:db8:5::1"),
                           (["fe80::1:1%eth0", "fe80::2", "fe80::2%eth1", "fe80:1::1", "fe80:2::1", "febf::1"], "fd00:5::1"),
                           (["::ffff:172.16.0.7", "172.16.0.7"] * 3, "::ffff:172.16.0.8")):
            with self.subTest(its=its):
                for address in its[:5]:
                    self.wrong(address=address)
                self.now += 0.5
                self.refused("Too many wrong passwords. Try again in 30 seconds.", self.door.sign_in, "k" * 12, its[5], status=429)
                self.wrong(address=other)

    def test_wrong_passwords_of_all_addresses_together_slow_new_ones_down(self):
        self.door.set_password(self.code(), "k" * 12, "::ffff:172.16.0.9")
        self.door.sign_in("k" * 12, "172.16.0.1")
        for i in range(50):                         # the 50th is still one of those let through
            self.wrong(address=f"172.16.1.{i}")
        self.now += 0.5
        slow = "Too many wrong passwords. Try again in 30 seconds."
        self.refused(slow, self.door.sign_in, "k" * 12, "198.51.100.1", status=429)
        self.wrong()                                # who signed in before isn't held up: its own count alone
        self.assertTrue(self.door.sign_in("k" * 12, "172.16.0.1"))
        self.assertTrue(self.door.sign_in("k" * 12, "172.16.0.9"))      # setting the password was a sign-in too
        self.wrong(5)
        self.now += 0.5
        self.refused(slow, self.door.sign_in, "k" * 12, "172.16.0.1", status=429)
        self.now += 30
        self.wrong(address="198.51.100.2")            # one for them all
        self.now += 0.5
        self.refused(slow, self.door.sign_in, "k" * 12, "198.51.100.1", status=429)
        self.now += 60
        code = self.code()
        self.wrong(address="198.51.100.3")
        self.door.set_password(code, "s" * 12, "172.16.0.9")      # the way in for the owner meanwhile; it starts anew
        for i in range(50):
            self.wrong(address=f"203.0.113.{i}")
        self.now += 0.5
        self.refused(slow, self.door.sign_in, "s" * 12, "172.16.0.1", status=429)       # signed in with the old one

    def test_a_right_password_starts_or_ends_no_wait_for_the_others(self):
        self.door.set_password(self.code(), "k" * 12, "172.16.0.9")
        for i in range(50):
            self.wrong(address=f"172.16.1.{i}")
        self.now += 1
        self.door.sign_in("k" * 12, "172.16.0.9")
        self.refused("Too many wrong passwords. Try again in 30 seconds.", self.door.sign_in, "k" * 12, "198.51.100.1", status=429)
        self.now += 29
        self.door.sign_in("k" * 12, "172.16.0.9")
        self.now += 0.5
        self.assertTrue(self.door.sign_in("k" * 12, "198.51.100.1"))
        # A wrong one sent while the right one was hashed keeps its time.
        hashed = panel.password_hash

        def meanwhile(password, salt):
            self.now += 1
            with mock.patch.multiple(panel, password_hash=hashed), mock.patch.object(self.door, "hashing", mock.MagicMock()):
                self.wrong(address="198.51.100.1")
            return hashed(password, salt)
        with mock.patch.object(panel, "password_hash", meanwhile):
            self.door.sign_in("k" * 12, "172.16.0.9")
        self.now += 5.5
        self.refused("Too many wrong passwords. Try again in 25 seconds.", self.door.sign_in, "k" * 12, "198.51.100.4", status=429)

    def test_right_passwords_do_not_count_as_wrong(self):
        self.door.set_password(self.code(), "k" * 12, "172.16.0.9")
        self.door = panel.Door()                    # started again: from none
        for i in range(60):
            self.door.sign_in("k" * 12, f"172.16.1.{i}")
        self.wrong(address="198.51.100.1")
        self.assertEqual(self.door.wrong_all[0], 1)

    def test_a_right_password_or_a_new_one_forgets_the_wrong_ones(self):
        self.door.set_password(self.code(), "k" * 12, "172.16.0.9")
        self.wrong(4)
        self.door.sign_in("k" * 12, "172.16.0.1")
        self.wrong()
        self.now += 60
        code = self.code()
        self.wrong(4)
        self.door.set_password(code, "s" * 12, "172.16.0.9")
        self.wrong()

    def test_the_addresses_remembered_are_bounded(self):
        self.door.wrong = {str(i): (1, 0.0) for i in range(1001)}
        self.wrong()
        self.assertEqual(len(self.door.wrong), 1)
        self.door.wrong = {str(i): (1, 0.0) for i in range(900)}
        self.wrong()
        self.assertEqual(len(self.door.wrong), 901)

    def test_a_sign_in_lasts_7_days_and_is_then_dropped(self):
        token = self.door.set_password(self.code(), "k" * 12, "172.16.0.9")
        self.now += 7 * 86400 - 1
        self.assertTrue(self.door.knows(token))
        self.now += 1
        self.assertFalse(self.door.knows(token))
        self.door.sign_in("k" * 12, "172.16.0.1")
        self.assertEqual(len(json.loads(panel.STORE.read_text())["signed_in"]), 1)

    def test_the_50_newest_sign_ins_are_kept(self):
        tokens = [self.door.set_password(self.code(), "k" * 12, "172.16.0.9")]
        for _ in range(59):
            self.now += 1
            tokens.append(self.door.sign_in("k" * 12, "172.16.0.1"))
        self.assertEqual([self.door.knows(token) for token in tokens], [False] * 10 + [True] * 50)

    def test_a_sign_out_holds_after_a_restart(self):
        gone = self.door.set_password(self.code(), "k" * 12, "172.16.0.9")
        kept = self.door.sign_in("k" * 12, "172.16.0.1")
        self.door.sign_out(gone)
        again = panel.Door()
        self.assertEqual((again.knows(gone), again.knows(kept)), (False, True))

    def test_without_a_password_no_sign_in_on_file_counts(self):
        panel.STORE.write_text(json.dumps({"signed_in": {hashlib.sha256(b"k").hexdigest(): NOW + 60}}))
        self.assertFalse(panel.Door().knows("k"))


class Hash(Folder):
    def test_a_stored_password_still_works_after_an_update(self):
        stored = "288b0446a54edcd64adcb3f18a545e128a17716c05f5b9ad61ad2a4a0be5a57c"
        self.assertEqual(panel.password_hash("k" * 12, b"s" * 16), stored)
        panel.STORE.write_text(json.dumps({"salt": "73" * 16, "hash": stored}))
        self.assertTrue(panel.Door().sign_in("k" * 12, ADDRESS))

    def test_half_a_letter_is_only_another_password(self):
        self.assertNotEqual(panel.password_hash("\ud800" * 12, b"x"), panel.password_hash("?" * 12, b"x"))
        self.assertNotEqual(panel.password_hash("\ud800" * 12, b"x"), panel.password_hash("", b"x"))


class Kept(Folder):
    @staticmethod
    def result(t, kind="failed", why="", **more):
        return {"t": t, "took": 1.0, "kind": kind, "why": why, "changes": [], "more": 0, "made": 0, "log": "x" * 300, **more}

    def test_runs_that_ended_the_same_are_one_entry(self):
        now, history = int(time.time()), panel.History()
        made = {"kind": "changed", "made": 1, "changes": [{"job": "names", "op": "update", "text": "x"}]}
        for i, more in enumerate(({}, {}, {"kind": "failed", "why": "down"}, {"kind": "failed", "why": "down", "log": "later"},
                                  {"kind": "failed", "why": "other"}, made, made, {})):
            history.add(self.result(now + i, **{"kind": "quiet", **more}))
        self.assertEqual([(e["kind"], e.get("n", 1)) for e in history.entries],
                         [("quiet", 1), ("changed", 1), ("changed", 1), ("failed", 1), ("failed", 2), ("quiet", 2)])
        self.assertEqual((history.entries[-1]["t"], history.entries[-1]["to"]), (now, now + 1))
        self.assertEqual(history.entries[4]["log"], "later")         # the last one's
        again = panel.History()                     # after a restart
        self.assertEqual((again.entries, again.last, again.recent), (history.entries, history.last, history.recent))
        self.assertEqual(len(again.recent), 8)
        again.add(self.result(now + 9))
        self.assertEqual(panel.History().entries, again.entries)

    def test_a_merged_entry_counts_each_run_and_is_kept_by_its_last(self):
        history, t = panel.History(), int(NOW)
        for later in (0, 1, 91 * 86400):
            history.add(self.result(t + later, "quiet"))
        self.assertEqual([(e["t"], e["n"]) for e in history.entries], [(t, 3)])

    def test_a_history_it_may_not_read_is_not_written_over(self):
        panel.HISTORY.write_text("{}")
        with mock.patch.object(Path, "read_text", side_effect=OSError("I/O error")):
            history = panel.History()
        history.add(self.result(int(NOW)))
        self.assertEqual((panel.HISTORY.read_text(), len(history.entries)), ("{}", 1))
        self.assertIn("it couldn't be read at the start", self.said[-1])
        panel.HISTORY.write_text("{")               # one that is only broken makes way
        history = panel.History()
        history.add(self.result(int(NOW)))
        self.assertEqual(panel.History().entries, history.entries)

    def test_a_failed_run_keeps_its_log_a_quiet_one_only_its_time(self):
        history, failed = panel.History(), self.result(int(NOW), why="down", changes=[{"text": "Halle"}], more=100, notes=["n"])
        history.add(failed)
        self.assertEqual({k: history.entries[0].get(k) for k in failed if k != "notes"},
                         {k: v for k, v in failed.items() if k != "notes"})
        self.assertEqual(history.last, {k: v for k, v in failed.items() if k != "log"})
        history.add(self.result(int(NOW) + 1, "quiet"))
        self.assertEqual(history.entries[0], {"t": int(NOW) + 1, "kind": "quiet"})

    def test_other_changes_are_another_entry(self):
        history = panel.History()
        for i, (name, more) in enumerate((("Halle", 0), ("Presse", 0), ("Presse", 1), ("Presse", 1))):
            history.add(self.result(int(NOW) + i, "waiting", changes=[{"text": name}], more=more))
        self.assertEqual([e.get("n", 1) for e in history.entries], [2, 1, 1])

    def test_the_bar_has_the_last_day_and_the_list_90_days(self):
        history, t = panel.History(), int(NOW)
        history.add(self.result(t, why="a"))
        history.add(self.result(t + 1, why="b"))
        history.add(self.result(t + 86400, why="c"))
        self.assertEqual([r[0] for r in history.recent], [t + 1, t + 86400])
        history.add(self.result(t + 90 * 86400, why="d"))
        self.assertEqual([e["why"] for e in history.entries], ["d", "c", "b"])

    def test_over_its_size_the_oldest_go_and_the_newest_stays(self):
        history = panel.History()
        with mock.patch.object(panel, "KEEP_BYTES", 1800):
            for i in range(5):
                history.add(self.result(int(NOW) + i, why=str(i)))
        whys = [e["why"] for e in history.entries]
        self.assertTrue(2 <= len(whys) < 5, whys)
        self.assertEqual(whys, ["4", "3", "2", "1"][:len(whys)])
        with mock.patch.object(panel, "KEEP_BYTES", 3000):          # bytes, not letters
            for i in range(5, 15):
                history.add(self.result(int(NOW) + i, why=str(i), log="\u00fc" * 300))
        self.assertLessEqual(panel.HISTORY.stat().st_size, 3000)
        with mock.patch.object(panel, "KEEP_BYTES", 10):
            history.add(self.result(int(NOW) + 20, why="20"))
        self.assertEqual([e["why"] for e in history.entries], ["20"])

    def test_a_failed_run_that_changed_something_is_an_entry_of_its_own(self):
        history = panel.History()
        for i in range(2):
            history.add(self.result(int(NOW) + i, why="down", made=1))
        self.assertEqual([e["made"] for e in history.entries], [1, 1])

    def test_only_the_same_kind_of_end_is_counted_in_one(self):
        history = panel.History()
        for i, kind in enumerate(("waiting", "failed", "failed")):
            history.add(self.result(int(NOW) + i, kind))
        self.assertEqual([(e["kind"], e.get("n", 1)) for e in history.entries], [("failed", 2), ("waiting", 1)])

    def test_a_history_that_cannot_be_written_is_said_and_kept_in_memory(self):
        with mock.patch.object(panel, "HISTORY", self.tmp / "gone" / "history.json"):
            history = panel.History()
            history.add(self.result(int(NOW)))
        self.assertEqual((len(history.entries), history.rev), (1, 1))
        self.assertIn("panel: history.json can't be written", self.said[-1])

    def test_of_a_broken_history_only_what_fits_is_used(self):
        t = int(NOW)
        for last in ({"kind": "quiet"}, 3):
            panel.HISTORY.write_text(json.dumps({"recent": [5, [1], "ab", {"a": 1, "b": 2}, ["x", "quiet"], [t, "quiet"]], "last": last}))
            history = panel.History()
            self.assertEqual((history.recent, history.last), ([[t, "quiet"]], None))
        good = {"t": 1, "kind": "quiet"}
        odd = [1, {}, {"t": 1}, good | {"t": "x"}, good | {"to": "x"}, good]
        for text, kept in ("[]", []), (json.dumps({"entries": odd, "recent": 5}), [good]):
            panel.HISTORY.write_text(text)
            history = panel.History()
            self.assertEqual((history.entries, history.recent, history.last), (kept, [], None))


class Clock:
    """The time module as the panel uses it, standing still."""
    strftime = staticmethod(time.strftime)

    def time(self):
        return THEN


class Runs(Folder):
    """When runs start, and what is kept of them."""

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(panel, "time", Clock()))
        panel.CONFIG.write_text("")
        self.runner = panel.Runner()
        self.run = self.enterContext(mock.patch.object(self.runner, "_run", side_effect=self.result))
        self.extra = {}

    def result(self, options, *args, **kwargs):
        return {"t": int(THEN), "took": 1.0, "kind": "quiet", "why": "", "changes": [], "log": "text", "rc": 0, "killed": False,
                "made": 0, "applied": False, "more": 0, "lines": ["text"]} | self.extra

    def loop(self, rounds=1, between=None):
        """The waits of so many rounds of the loop."""
        self.runner.wake = mock.Mock()
        self.runner.wake.wait.side_effect = between
        with mock.patch.object(panel, "wanted", side_effect=[True] * rounds + [False]):
            self.runner.loop()
        return [c.args[0] for c in self.runner.wake.wait.call_args_list]

    def test_the_interval_is_whole_seconds_over_0(self):
        for value, want in ((None, 10), ("", 10), ("600", 10), ("90", 1.5), ("0", None), ("1.5", None), ("x", None), ("-5", None),
                            ("0" * 12, None), ("1234567890", 1e9 / 60), ("9" * 400, 1e9 / 60)):
            with self.subTest(value=value), mock.patch.dict(os.environ, {} if value is None else {"SYNC_INTERVAL": value}):
                self.assertEqual(self.runner.minutes(), want)
                self.assertEqual(self.runner.problem(),
                                 "" if want else "SYNC_INTERVAL must be a number of seconds over 0: no runs until it is")
        panel.CONFIG.unlink()
        self.assertEqual(self.runner.problem(), "No config.toml in /config yet.")

    def test_asking_for_a_run_wakes_the_loop_unless_none_can_be_done(self):
        os.environ["SYNC_INTERVAL"] = "0"
        with self.assertRaisesRegex(panel.Bad, "SYNC_INTERVAL must be"):
            self.runner.ask("run")
        self.assertEqual((self.runner.asked, self.runner.wake.is_set()), ("", False))
        del os.environ["SYNC_INTERVAL"]
        self.runner.ask("dry")
        self.assertEqual((self.runner.asked, self.runner.wake.is_set()), ("dry", True))

    def test_pause_and_go_on(self):
        self.runner.next = THEN + 500
        self.runner.pause(True)
        self.assertIn("Delete this file", panel.PAUSED.read_text())
        self.assertEqual((self.runner.next, self.runner.wake.is_set()), (THEN + 500, False))
        self.runner.pause(False)
        self.assertEqual((panel.PAUSED.exists(), self.runner.next, self.runner.wake.is_set()), (False, THEN, True))
        self.runner.pause(False)                    # not paused: nothing to complain about

    def test_a_pause_is_said_once(self):
        self.runner.next = THEN + 100
        self.runner.pause(True)
        self.loop(3)
        self.assertEqual(self.said, ["Runs are paused: delete /config/paused to go on"])

    def test_how_long_the_loop_waits(self):
        for paused, interval, due, want in ((False, "600", 3, 3), (False, "600", 100, 5), (False, "600", 0.05, 0.2),
                                            (True, "600", -1, 5), (False, "x", -1, 5)):
            with self.subTest(paused=paused, interval=interval, due=due):
                os.environ["SYNC_INTERVAL"] = interval
                self.runner.pause(paused)
                self.runner.next = THEN + due
                self.assertAlmostEqual(self.loop()[0], want)
        self.run.assert_not_called()

    def test_a_wake_is_used_up(self):
        self.runner.next = THEN + 100
        self.runner.wake.set()
        with mock.patch.object(panel, "wanted", side_effect=[True, False]):
            self.runner.loop()
        self.assertFalse(self.runner.wake.is_set())

    def test_a_far_next_run_comes_to_one_interval_from_now(self):
        for interval, want in (("120", 120), ("x", 600)):
            os.environ["SYNC_INTERVAL"] = interval
            self.runner.next = THEN + 7200
            self.loop()
            self.assertEqual(self.runner.next, THEN + want, interval)

    def test_a_problem_is_logged_once_each_time_it_comes(self):
        wrong = "SYNC_INTERVAL must be a number of seconds over 0: no runs until it is"
        self.runner.next = THEN + 100
        later, counts = iter(["x", "600", "x", "x"]), []

        def between(_):
            counts.append(len(self.said))
            os.environ["SYNC_INTERVAL"] = next(later, "x")
        os.environ["SYNC_INTERVAL"] = "x"
        self.loop(5, between)                       # wrong, wrong, fine, wrong, wrong
        self.assertEqual((counts, self.said), ([1, 1, 1, 2, 2], [wrong, wrong]))
        self.said.clear()
        panel.CONFIG.unlink()                       # before the setup: nothing to report
        self.loop(3)
        self.assertEqual(self.said, [])

    def test_a_run_that_cannot_start_is_tried_again_in_a_minute(self):
        self.run.side_effect = OSError("Cannot allocate memory")
        self.runner.next = THEN
        self.loop(2)
        self.assertEqual((self.run.call_count, self.runner.next, self.runner.running), (1, THEN + 60, ""))
        self.assertIn("panel: the run didn't start: Cannot allocate memory", self.said)
        self.assertEqual([(e["kind"], e["why"], e["changes"], e["took"]) for e in self.runner.history.entries],
                         [("failed", "The run didn't start: Cannot allocate memory", [], 0)])
        self.assertFalse({"rc", "killed", "lines"} & self.runner.history.last.keys())
        for err in OSError("full"), RuntimeError("can't start new thread"):
            self.run.side_effect = err
            self.runner.next, self.runner.asked = THEN + 300, "dry"         # isn't made into a run by the clock
            self.loop(2)
            self.assertEqual(self.runner.next, THEN + 300)
            self.assertIn(f"panel: the run didn't start: {err}", self.said)

    def test_resume_during_a_dry_run_starts_a_run_at_once(self):
        self.runner.pause(True)
        self.runner.next = THEN - 5

        def resumed(*args, **kwargs):
            self.runner.pause(False)
            panel.time.time = lambda: THEN + 30     # the dry run goes on a while
            return self.result(*args, **kwargs)
        self.run.side_effect = resumed
        self.runner._scheduled("dry")
        self.assertEqual(self.runner.next, THEN)

    def test_a_run_is_dated_in_the_log_and_kept_without_its_raw_output(self):
        self.runner._scheduled("run")
        self.assertRegex(self.said[0], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ")
        self.assertEqual(set(self.runner.history.last), {"t", "took", "kind", "why", "changes", "made", "applied", "more"})

    def test_a_run_cut_short_by_the_stop_is_not_kept(self):
        self.extra = {"killed": True}
        self.runner._scheduled("run")
        self.assertEqual((self.runner.history.entries, self.runner.history.last, self.runner.running), ([], None, ""))

    def test_a_run_the_stop_ended_after_it_changed_something_is_kept(self):
        self.extra = {"killed": True, "kind": "failed", "made": 1}
        self.runner._scheduled("run")
        self.assertEqual([e["made"] for e in self.runner.history.entries], [1])

    def test_what_a_failed_run_only_planned_is_not_told_as_made(self):
        for rc, applied, left in ((1, False, True), (1, True, False), (0, False, False)):
            with self.subTest(rc=rc, applied=applied):
                self.extra = {"kind": "failed", "rc": rc, "applied": applied, "changes": [{"text": "Halle"}]}
                self.runner._scheduled("run")
                self.assertEqual(self.runner.history.entries[0]["changes"], [{"text": "Halle", "left": 1} if left else {"text": "Halle"}])

    def test_what_a_check_among_the_runs_found_is_its_reason(self):
        self.extra = {"kind": "failed", "rc": 1, "lines": ["ok    one", "FAIL  two -> do", "FAIL  three"]}     # --check in SYNC_ARGS
        self.runner._scheduled("run")
        self.assertEqual(self.runner.history.entries[0]["why"], "two -> do; three")
        self.extra["lines"] = ["FAIL  " + "x" * 3000]
        self.runner._scheduled("run")
        self.assertEqual(len(self.runner.history.last["why"]), 2000)
        self.extra |= {"why": "no", "lines": ["FAIL  two"]}         # its own reason comes first
        self.runner._scheduled("run")
        self.assertEqual(self.runner.history.last["why"], "no")

    def test_a_run_asked_for_while_the_loop_looks_for_a_problem_is_done(self):
        # The setup's end: config.toml comes, then the ask, while the loop still has "No config.toml".
        def problem():
            if not asked:
                asked.append(True)
                self.runner.asked = "force"
                return "No config.toml in /config yet."
            return ""
        asked, self.runner.next = [], THEN + 60
        with mock.patch.object(self.runner, "problem", problem), mock.patch.object(self.runner, "_scheduled") as scheduled:
            self.loop(2)
        self.assertEqual([c.args for c in scheduled.call_args_list], [("force", False)])

    def test_the_containers_sync_args_win_in_the_scheduled_runs(self):
        panel.ENV_FILE.write_text("SYNC_ARGS=--apply\n")
        for args, want in (("--only vlans", ["--only", "vlans"]), ("", [])):
            with mock.patch.dict(os.environ, {"SYNC_ARGS": args}):
                self.assertEqual(panel.Runner._options("run"), want)

    def test_a_run_that_waits_for_a_check_is_shown_and_not_begun_once_paused(self):
        for due, runs in ((True, 0), (False, 1)):               # one asked for runs also while paused
            with self.subTest(due=due):
                self.run.reset_mock()
                self.runner.pause(False)
                with self.runner.one:
                    waiting = threading.Thread(target=self.runner._scheduled, args=("run", True) if due else ("run",), daemon=True)
                    waiting.start()
                    end = time.monotonic() + 5
                    while not self.runner.running and time.monotonic() < end:
                        time.sleep(0.01)
                    self.assertEqual(self.runner.running, "run")
                    self.runner.pause(True)
                waiting.join(5)
                self.assertEqual((self.run.call_count, self.runner.running), (runs, ""))

    def test_the_loop_tells_a_due_run_from_one_asked_for(self):
        for asked, want in (("", ("run", True)), ("dry", ("dry", False)), ("run", ("run", False))):
            self.runner.next, self.runner.asked = THEN - 1, asked
            with mock.patch.object(self.runner, "_scheduled") as scheduled:
                self.loop(2)
            self.assertEqual([c.args for c in scheduled.call_args_list], [want, ("run", True)])     # asked for once

    def test_no_run_starts_once_the_panel_stops(self):
        self.runner.stopping.set()
        self.runner._scheduled("run")
        self.run.assert_not_called()

    def test_every_run_but_a_dry_one_puts_the_next_one_off(self):
        for what, interval, before, after in (("run", "600", 123, 600), ("apply", "600", 123, 600), ("dry", "600", 123, 123),
                                              ("dry", "600", -5, 600),      # it was due: not one right after
                                              ("run", "90", 123, 90), ("run", "x", 123, 600)):   # spoiled during the run
            with self.subTest(what=what, interval=interval, before=before):
                os.environ["SYNC_INTERVAL"] = interval
                self.runner.next = THEN + before
                self.runner._scheduled(what)
                self.assertEqual(self.runner.next, THEN + after)


class Checks(Folder):
    """The page's check: with settings that aren't saved."""

    def setUp(self):
        super().setUp()
        self.runner = panel.Runner()
        self.ran, self.rcs = [], []
        self.enterContext(mock.patch.object(self.runner, "_run", side_effect=self.fake))

    def fake(self, options, config, env):
        path = Path(config)
        self.ran.append((options[-1], path.parent, path.name.startswith(panel.UNDONE), path.read_text(),
                         stat.S_IMODE(path.stat().st_mode)))
        return {"rc": self.rcs.pop(0) if self.rcs else 0}

    def test_the_config_is_tried_from_a_private_file_that_goes_again(self):
        self.assertEqual(len(self.runner.check("x = 1\n", {}, "--check", "")), 2)
        self.assertEqual(self.ran, [(mode, self.tmp, True, "x = 1\n", 0o600) for mode in ("--check", "--no-alerts")])
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_a_variable_on_the_container_wins_over_sync_envs(self):
        with mock.patch.dict(os.environ, {"OPN_KEY": "new"}):
            self.runner.check("", {"OPN_KEY": "old"}, "")
        self.assertEqual(self.runner._run.call_args[0][2]["OPN_KEY"], "new")

    def test_a_check_that_cannot_run_leaves_nothing_behind(self):
        self.runner._run.side_effect = OSError("no memory")
        with self.assertRaises(OSError):
            self.runner.check("", {}, "")
        self.assertEqual((list(self.tmp.iterdir()), self.runner.one.locked()), ([], False))

    def test_sync_args_the_script_refuses_go_to_it_as_they_are(self):
        # It says why. Left out, their "--only" would be too, and every job done.
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"SYNC_ARGS": "--only vlans --nonsense"}), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out):
            self.assertEqual(self.runner._options("apply"), ["--only", "vlans", "--nonsense", "--apply"])
            self.runner.check("", {}, "")
        self.assertEqual((self.runner._run.call_args[0][0], out.getvalue()), (["--only", "vlans", "--nonsense", "--no-alerts"], ""))

    def test_sync_args_apply_does_not_reach_a_dry_run_or_a_check(self):
        panel.ENV_FILE.write_text("SYNC_ARGS=--only vlans --apply\n")
        self.assertEqual(self.runner._options("dry"), ["--only", "vlans", "--no-alerts"])
        for args, others in (("--apply", ["--only", ",".join(s.JOBS)]), ("--only vlans --apply", ["--only", "vlans"]),
                             ("--app --force", ["--only", ",".join(s.JOBS), "--force"])):
            with self.subTest(args=args), mock.patch.dict(os.environ, {"SYNC_ARGS": args}):
                self.assertEqual(self.runner._options("dry"), [*others, "--no-alerts"])
                self.runner.check("", {}, "--check", "")
                self.assertEqual([c[0][0] for c in self.runner._run.call_args_list[-2:]], [[*others, "--check"], [*others, "--no-alerts"]])

    def test_two_that_read_sync_args_at_once_leave_the_output_alone(self):
        real, out, inside = s.arg_parser, sys.stdout, threading.Event()
        self.addCleanup(setattr, sys, "stdout", out)

        def slow():
            inside.set()
            time.sleep(0.05)
            return real()
        with mock.patch.object(s, "arg_parser", slow):
            threads = [threading.Thread(target=read, args=("--apply",), daemon=True) for read in (panel.applies, panel.sync_args)]
            for thread in threads:
                thread.start()
                time.sleep(0.02)
            for thread in threads:
                thread.join(5)
        self.assertTrue(inside.is_set())
        self.assertIs(sys.stdout, out)

    def test_the_first_that_fails_is_the_last(self):
        self.rcs = [1]
        self.assertEqual(self.runner.check("", {}, "--check", ""), [{"rc": 1}])
        self.assertEqual(len(self.ran), 1)

    def test_a_check_during_a_long_run_is_turned_away(self):
        got = []

        def ask():
            try:
                got.append(self.runner.check("", {}, ""))
            except panel.Bad as err:
                got.append((str(err), err.status))
        with mock.patch.object(panel, "CHECK_WAIT", 0.01), self.runner.one:
            thread = threading.Thread(target=ask, daemon=True)
            thread.start()
            thread.join(2)
            self.assertEqual(got, [("A run is going on. Try again when it is done.", 409)])
        self.assertEqual(self.ran, [])


class Child(Folder):
    """One run of the script, here a stand-in for it."""

    def setUp(self):
        super().setUp()
        self.script = self.tmp / "fake.py"
        self.enterContext(mock.patch.object(panel, "SCRIPT", self.script))
        self.runner = panel.Runner()

    def fake(self, body):
        self.script.write_text("import json, os, signal, subprocess, sys, time\n"
                               "REPORT = int(sys.argv[sys.argv.index('--report-fd') + 1])\n"
                               f"def ready(): open({str(self.tmp / 'ready')!r}, 'w').close()\n" + body)

    def wait_until_ready(self):
        end = time.monotonic() + 10
        while not (self.tmp / "ready").exists():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.01)

    def late(self, body, **more):
        """A run whose time is up as soon as it is ready."""
        test = self

        class Popen(subprocess.Popen):
            def wait(self, timeout=None):
                if timeout is not None:
                    test.wait_until_ready()
                return super().wait(timeout)
        self.fake(body)
        (self.tmp / "ready").unlink(missing_ok=True)
        with mock.patch.object(panel.subprocess, "Popen", Popen), mock.patch.multiple(panel, **{"RUN_TIME": 0.05} | more):
            return self.runner._run([], echo=self.echo)

    def test_what_it_is_started_with(self):
        self.fake("print(json.dumps([sys.argv[1:], os.fstat(0).st_rdev == os.stat(os.devnull).st_rdev]))")

        def started(*args, **kwargs):
            argv, no_input = json.loads(self.runner._run(*args, **kwargs)["lines"][0])
            self.assertTrue(no_input)
            at = argv.index("--report-fd")
            del argv[at:at + 2]                     # the number of its pipe
            return argv
        own = os.dup(0)                             # an input of our own, which the run must not get
        read, write = os.pipe()
        os.dup2(read, 0)
        try:
            common = ["-c", str(panel.CONFIG), "--run-as", "nobody"]
            self.assertEqual(started(["--apply"]), [*common, "--apply"])
            panel.ENV_FILE.write_text("A=1\n")
            self.assertEqual(started([]), [*common, "--env-file", str(panel.ENV_FILE)])
            # A check brings its own settings and variables.
            self.assertEqual(started([], "other.toml", dict(os.environ)), ["-c", "other.toml", "--run-as", "nobody"])
        finally:
            os.dup2(own, 0)
            for fd in own, read, write:
                os.close(fd)

    def test_a_terminals_ctrl_c_does_not_reach_a_run(self):
        self.fake("print(os.getpgrp() == os.getpid())")             # it gets the panel's TERM, and finishes its reloads
        self.assertEqual(self.runner._run([])["lines"], ["True"])

    def test_its_output_goes_to_the_log_only_when_asked(self):
        self.fake("sys.stdout.buffer.write(b'a\\xffb\\nsecond\\n')")
        result = self.runner._run([])
        self.assertEqual((result["lines"], self.said), (["a\ufffdb", "second"], []))
        self.assertTrue(0 <= result["took"] < 30, result["took"])
        self.runner._run([], echo=True)
        self.assertEqual(self.said, ["a\ufffdb", "second"])

    def test_output_that_comes_after_its_end_counts(self):
        later = ("import os, time; time.sleep(0.4); print('after', flush=True); os.close(1); os.close(2); time.sleep(0.4); "
                 "os.write(%d, b'{\"jobs\": [\"names\"]}')")
        self.fake(f"subprocess.Popen([sys.executable, '-c', {later!r} % REPORT], pass_fds=(REPORT,))")
        result = self.runner._run([])
        self.assertEqual((result["lines"], result["jobs"]), (["after"], ["names"]))

    def test_a_report_cut_short_counts_as_none(self):
        self.fake("os.write(REPORT, b'{\"changes\": ['); print('error: no'); sys.exit(1)")
        result = self.runner._run([])
        self.assertEqual((result["kind"], result["why"], result["changes"]), ("failed", "no", []))

    def test_a_run_that_cannot_start_leaves_nothing_open(self):
        fds, pipe = [], os.pipe

        def seen():
            fds.extend(got := pipe())
            return got
        with mock.patch.object(panel.os, "pipe", seen), \
                mock.patch.object(panel.subprocess, "Popen", side_effect=OSError("no memory")), \
                self.assertRaisesRegex(OSError, "no memory"):
            self.runner._run([])
        self.assertEqual(len(fds), 2)
        for fd in fds:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_a_run_that_takes_too_long_is_stopped(self):
        hangs = "signal.signal(signal.SIGTERM, signal.SIG_IGN); ready(); time.sleep(3)"
        for self.echo, logged in ((True, ["stopped: the run took over 5 minutes"]), (False, [])):
            self.said.clear()
            result = self.late(hangs, STOP_TIME=0.05)
            self.assertEqual((result["rc"], result["why"]), (-signal.SIGKILL, "The run took over 5 minutes and was stopped."))
            self.assertEqual(self.said, logged)
        self.said.clear()
        self.fake("pass")
        self.runner._run([], echo=True)
        self.assertEqual(self.said, [])           # one in time says nothing of the sort

    def test_a_late_run_gets_time_to_finish(self):
        self.echo = False
        result = self.late("def end(*_):\n time.sleep(0.3); print('reloaded'); sys.exit(0)\n"
                           "signal.signal(signal.SIGTERM, end); ready(); time.sleep(3)", STOP_TIME=10)
        self.assertEqual((result["rc"], result["lines"]), (0, ["reloaded"]))

    def test_a_stop_ends_the_run_that_is_going(self):
        self.fake("ready(); time.sleep(3)")
        got = []
        # From a thread that would keep the process alive, as the loop's is.
        thread = threading.Thread(target=lambda: got.append(self.runner._run([])), daemon=False)
        thread.start()
        self.wait_until_ready()
        # Whatever still holds the run's output open can't keep the panel from ending.
        readers = [t for t in threading.enumerate() if t.name.endswith(("(listen)", "(collect)"))]
        self.assertEqual([t.daemon for t in readers], [True, True])
        self.runner.stop()
        thread.join(10)
        self.assertEqual((got[0]["rc"], got[0]["killed"], self.runner.wake.is_set()), (-signal.SIGTERM, True, True))

    def test_a_run_that_ignores_the_stop_is_ended(self):
        self.fake("signal.signal(signal.SIGTERM, signal.SIG_IGN); ready(); time.sleep(5)")
        got = []
        thread = threading.Thread(target=lambda: got.append(self.runner._run([])), daemon=True)
        thread.start()
        self.wait_until_ready()
        with mock.patch.object(panel, "STOP_TIME", 0.05):
            self.runner.stop()
            thread.join(4)
        self.assertEqual([result["rc"] for result in got], [-signal.SIGKILL])

    def test_a_run_whose_output_nobody_can_read_is_not_left_behind(self):
        self.fake("time.sleep(5)")
        made, real, pipes, pipe = [], subprocess.Popen, [], os.pipe
        self.enterContext(mock.patch.object(panel.os, "pipe", lambda: pipes.append(pipe()) or pipes[-1]))
        with mock.patch.object(panel.subprocess, "Popen", side_effect=lambda *a, **kw: made.append(real(*a, **kw)) or made[0]), \
                mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")), \
                self.assertRaises(RuntimeError):
            self.runner._run([])
        self.assertEqual(made[0].returncode, -signal.SIGKILL)
        made[0].stdout.close()
        for end in pipes[0]:
            self.assertRaises(OSError, os.fstat, end)

    def test_a_run_the_stop_ends_is_not_called_late(self):
        self.echo = True
        with mock.patch.object(self.runner.stopping, "is_set", side_effect=[False, True, True]):
            self.late("signal.signal(signal.SIGTERM, signal.SIG_IGN); ready(); time.sleep(3)", STOP_TIME=0.05)
        self.assertEqual(self.said, [])

    def test_a_run_that_starts_during_the_stop_ends_at_once(self):
        self.fake("time.sleep(3)")
        self.runner.stop()                          # nothing is going: nothing to end
        self.assertEqual(self.runner._run([])["rc"], -signal.SIGTERM)

    def test_what_a_run_did(self):
        def result(rc=0, lines=(), late=False, stopping=False, planned=True, **data):
            data["planned"] = planned
            self.runner.stopping.is_set = lambda: stopping
            return self.runner._result(1000.5, 2.04, rc, list(lines), data, late)
        change = {"job": "names", "text": "x", "lines": []}
        done, left = change | {"made": True}, change | {"made": False}
        shown = {"job": "names", "text": "x"}
        for want, got in (
                (("quiet", [], ""), result(changes=[])), (("waiting", [shown], ""), result(changes=[left])),
                (("changed", [shown], ""), result(changes=[done], applied=True)),
                (("waiting", [shown | {"left": 1}], ""), result(changes=[left], applied=True)),
                (("failed", [shown, shown | {"left": 1}], "UniFi: no"),
                 result(1, ["x", "error: first", "error: UniFi: no", "y"], changes=[done, left], applied=True)),
                (("failed", [], "Traceback"), result(1, ["a", "Traceback", " "])), (("failed", [], "It ended with 9."), result(9)),
                (("failed", [], "The run took over 5 minutes and was stopped."), result(143, ["error: stopped"], late=True)),
                (("failed", [], "The run took over 5 minutes and was stopped."), result(143, ["FAIL  two"], late=True)),
                (("failed", [], "3 changes (limit 2)."), result(2, stop="3 changes (limit 2). Re-run with --force if that is intended.")),
                (("failed", [], "9 deletions."), result(2, stop="9 deletions. Check the list, then re-run with --force if that is intended.")),
                (("failed", [], ""), result(1, ["ok    one", "FAIL  two -> do", "1 problem"])),         # each FAIL is shown
                (("failed", [], "no"), result(1, ["FAIL  two -> do", "error: no"])),
                # stopped while it sent its alerts, the report was out: as if it had ended by itself
                (("changed", [shown], ""), result(-15, ["Done."], stopping=True, changes=[done], applied=True)),
                (("failed", [], "It ended with -15."), result(-15, ["x"], stopping=True, planned=False)),
                (("failed", [], "It ended with -9."), result(-9, ["  applying: x"], planned=False)),        # its last line isn't why
                (("failed", [], "no"), result(-15, ["error: no"], stopping=True)),
                (("failed", [], "9 deletions."), result(-15, ["x"], stopping=True, stop="9 deletions.")),
                (("failed", [], "The run took over 5 minutes and was stopped."), result(-15, ["Done."], late=True)),
                (("failed", [], "The run compared nothing: look at SYNC_ARGS."), result(planned=False))):       # --version, say
            self.assertEqual((got["kind"], got["changes"], got["why"]), want)
        self.assertEqual([result(2, stop=why)["limit"] for why in ("3 changes. Re-run with --force", "UniFi has no clients")], [True, False])
        self.assertEqual([result(changes=[done, left, done], applied=on)["made"] for on in (True, False)], [2, 0])
        many = result(changes=[left] * 503, notes=["n"] * 201, not_done=["names", "wifi"], jobs=["names"])
        self.assertEqual([len(result(notes=["n"] * n)["notes"]) for n in (199, 200, 201, 300)], [199, 200, 201, 201])
        self.assertEqual((len(many["changes"]), many["more"], many["notes"][-2:], many["not_done"], many["jobs"], many["planned"]),
                         (500, 3, ["n", "and 1 more"], ["names", "wifi"], ["names"], True))
        # The page counts the Wi-Fi job's notes, and names the jobs whose changes are all past the last one it gets.
        self.assertEqual(result(notes=["B", "A"] * 125 + ["Wi-Fi 'Haus': x"])["notes"][:3], ["Wi-Fi 'Haus': x", "B", "A"])
        self.assertEqual(result(notes=["n", "Wi-Fi 'Haus': x"])["notes"], ["n", "Wi-Fi 'Haus': x"])
        past = [done] * 500 + [left | {"job": "aliases"}, done | {"job": "vlans"}]
        self.assertEqual([sorted(result(changes=past, applied=on)["beyond"]) for on in (True, False)], [["aliases"], ["aliases", "vlans"]])
        self.assertFalse(result(2, ["error: unrecognized arguments"], planned=False)["limit"])     # no report at all
        self.assertEqual((many["t"], many["took"], result()["more"], result(planned=False)["planned"], result()["applied"], result()["not_done"]),
                         (1000, 2.0, 0, False, False, []))
        self.assertEqual([result(rc, stopping=True)["killed"] for rc in (0, 143)] + [result(143)["killed"]], [False, True, False])

    def test_what_a_result_leaves_out(self):
        def result(rc=0, lines=(), **data):
            return self.runner._result(THEN, 1.0, rc, list(lines), data, False)
        change = {"job": "names", "text": "x", "lines": ["a"]}
        self.assertEqual(result(changes=[change | {"made": True, "other": 1}])["changes"],
                         [{"job": "names", "text": "x", "lines": ["a"]}])
        long = result(1, ["y" * 9000 + "end"])
        self.assertTrue(long["log"].endswith("end"))
        self.assertEqual((len(long["why"]), len(long["log"]), long["jobs"]), (2000, 8000, []))
        self.assertFalse(result(1, stop="Too many. Re-run with --force if that is intended")["limit"])


CONFIG = """# by hand
[opnsense]
url = "https://opnsense.example.com"
key = "env:OPN_KEY"
secret = "env:OPN_SECRET"

[unifi]
url = "https://unifi.example.com"
api_key = "env:UNIFI_API_KEY"

[vlans]
parents = ["igb1"]

[names]
enabled = false
direction = "sideways"       # no such one, but the job is off
"""
ENV = "OPN_KEY=k\nOPN_SECRET=s\nUNIFI_API_KEY=key\n"


NEW_KEYS = {"opnsense.url": {"opnsense.key": "new", "opnsense.secret": "new"}, "unifi.url": {"unifi.api_key": "new"}}


QUIET = {"kind": "quiet", "why": "", "changes": [], "more": 0, "limit": False, "notes": [], "not_done": [], "lines": [], "jobs": []}


class SettingsPage(Folder):
    """The settings page."""

    def setUp(self):
        super().setUp()
        panel.CONFIG.write_text(CONFIG)
        panel.ENV_FILE.write_text(ENV)
        self.runner = panel.Runner()
        self.settings = panel.Settings(self.runner)

    def shown(self):
        return {f["key"]: f for g in self.settings.show()["groups"] for f in g["fields"]}

    def refused(self, given, field, text):
        with self.assertRaises(panel.Bad) as bad:
            self.settings.changed(given)
        self.assertEqual(bad.exception.field, field, given)
        self.assertIn(text, str(bad.exception))

    def test_what_the_page_gets(self):
        groups = self.settings.show()["groups"]
        self.assertEqual([g["name"] for g in groups], [name for name, _ in panel.GROUPS])
        _, label, help_, kind, choices = panel.FIELDS["unifi.unifi_os"]
        fields = self.shown()
        self.assertEqual(fields["unifi.unifi_os"], {"key": "unifi.unifi_os", "label": label, "help": help_, "kind": kind,
                                                    "choices": choices, "value": "auto"})
        # Defaults, also of a section that isn't there.
        self.assertEqual([fields[k]["value"] for k in ("run.minutes", "vlans.rename", "aliases.prefix")], ["10", True, "unifi_"])
        for seconds, minutes in (("x", ""), ("100", "1.667"), ("6000000", "100000")):
            os.environ["SYNC_INTERVAL"] = seconds
            self.assertEqual(self.shown()["run.minutes"]["value"], minutes)
        self.assertIs(fields["run.apply"]["value"], False)
        panel.ENV_FILE.write_text(ENV + "SYNC_ARGS=--apply\n")
        self.assertIs(self.shown()["run.apply"]["value"], True)

    def test_an_address_with_a_password_in_it_is_not_sent(self):
        panel.CONFIG.write_text(CONFIG.replace("https://opnsense", "https://admin:abcdefgh@opnsense"))
        self.assertEqual(self.shown()["opnsense.url"]["value"], "")
        self.assertNotIn("abcdefgh", json.dumps(self.settings.show()))
        self.assertEqual(self.shown()["unifi.url"]["value"], "https://unifi.example.com")
        panel.CONFIG.write_text(CONFIG.replace("https://unifi", "https://admin:abcdefgh@unifi") + 'require_tag = "@sync"\n')
        self.assertEqual([self.shown()[k]["value"] for k in ("unifi.url", "names.require_tag")], ["", "@sync"])

    def test_an_empty_verify_tls_is_the_usual_check(self):
        panel.CONFIG.write_text(CONFIG.replace("[unifi]", '[unifi]\nverify_tls = ""'))
        self.assertEqual(self.shown()["unifi.verify_tls"]["value"], "true")

    def test_a_token_needs_an_ntfy_address(self):
        self.refused({"alerts.ntfy_token": "tk"}, "alerts.ntfy_token", "needs the ntfy address")
        self.assertEqual(self.settings.changed({"alerts.ntfy_token": "  "})[1]["NTFY_TOKEN"], "")
        self.refused({"alerts.ntfy_token": "tk", "alerts.ntfy_url": "  "}, "alerts.ntfy_token", "needs the ntfy address")
        both = {"alerts.ntfy_token": "tk", "alerts.ntfy_url": "ntfy.example.com/a"}
        self.assertEqual(self.settings.changed(both)[1]["NTFY_TOKEN"], "tk")
        panel.CONFIG.write_text(CONFIG + '[alerts]\nntfy_url = "https://ntfy.example.com/a"\n')
        self.assertEqual(self.settings.changed({"alerts.ntfy_token": "tk"})[1]["NTFY_TOKEN"], "tk")
        self.refused({"alerts.ntfy_token": "tk", "alerts.ntfy_url": ""}, "alerts.ntfy_token", "needs the ntfy address")
        self.assertEqual(self.settings.changed({"alerts.ntfy_token": ""})[1]["NTFY_TOKEN"], "")
        panel.CONFIG.write_text(CONFIG + "[alerts]\nntfy_url = 5\n")
        self.refused({"alerts.ntfy_token": "tk"}, "", "alerts.ntfy_url must be")

    def test_a_secret_is_set_or_not_wherever_it_is_written(self):
        for written, env, want in (('"env:OPN_KEY"', {}, True), ('"env:OTHER"', {}, False), ('"env:OTHER"', {"OTHER": "k"}, True),
                                   ('"abcdefgh"', {}, True), ('""', {}, False)):
            with self.subTest(written=written, env=env), mock.patch.dict(os.environ, env):
                panel.CONFIG.write_text(CONFIG.replace('"env:OPN_KEY"', written))
                self.assertEqual(self.shown()["opnsense.key"]["set"], want)
        # One written into config.toml goes to the usual variable when it is typed anew.
        panel.CONFIG.write_text(CONFIG.replace('"env:OPN_KEY"', '"abcdefgh"'))
        text, values, _ = self.settings.changed({"opnsense.key": "new"})
        self.assertEqual((tomllib.loads(text)["opnsense"]["key"], values["OPN_KEY"]), ("env:OPN_KEY", "new"))

    def test_a_new_key_leaves_config_toml_as_it_is(self):
        text = CONFIG.replace('key = "env:OPN_KEY"', 'key="env:OPN_KEY"')
        panel.CONFIG.write_text(text)
        self.assertEqual(self.settings.changed({"opnsense.key": "new"})[0], text)

    def test_a_section_that_is_no_table_shows_as_nothing(self):
        panel.CONFIG.write_text("vlans = 5\n")
        self.assertEqual((self.shown()["vlans.parents"]["value"], self.shown()["vlans.rename"]["value"]), ("", False))

    def test_the_containers_variables_lock_their_fields(self):
        for name, key, value in (("SYNC_ARGS", "run.apply", ""), ("SYNC_INTERVAL", "run.minutes", "600")):
            with mock.patch.dict(os.environ, {name: value}):                # set but empty wins too
                self.assertEqual({k: f["locked"] for k, f in self.shown().items() if "locked" in f},
                                 {key: f"{name} is set on the container: change it there."})
                self.refused({key: True}, key, f"{name} is set on the container")

    def test_a_variable_on_the_container_that_config_toml_does_not_use(self):
        with mock.patch.dict(os.environ, {"OPN_KEY": "k"}):
            self.assertEqual(self.shown()["opnsense.key"]["locked"], "OPN_KEY is set on the container: change it there.")
        panel.CONFIG.write_text(CONFIG.replace('"env:OPN_KEY"', '"abcdefgh"'))
        with mock.patch.dict(os.environ, {"OPN_KEY": "k"}):
            text = "OPN_KEY is set on the container, but config.toml doesn't use it: take it out there first."
            self.assertEqual(self.shown()["opnsense.key"]["locked"], text)
            self.refused({"opnsense.key": "new"}, "opnsense.key", text)
            self.refused({"opnsense.url": "other.example.com"}, "opnsense.url", text)

    def test_a_variable_sync_env_cannot_hold_gives_way_to_the_usual_one(self):
        panel.CONFIG.write_text(CONFIG.replace("env:OPN_KEY", "env:MY-KEY"))
        self.assertFalse(self.shown()["opnsense.key"]["set"])
        text, values, _ = self.settings.changed({"opnsense.key": "new"})
        self.assertEqual((tomllib.loads(text)["opnsense"]["key"], values["OPN_KEY"]), ("env:OPN_KEY", "new"))

    def test_what_cannot_be_left_empty(self):
        for key, text in (("opnsense.key", "Fill this in"), ("opnsense.secret", "Fill this in"), ("opnsense.verify_tls", "CA file"),
                          ("unifi.verify_tls", "CA file")):
            self.refused({key: " "}, key, text)
        self.assertEqual(self.settings.changed({"unifi.api_key": ""})[1]["UNIFI_API_KEY"], "")

    def test_an_http_address_that_redirects_becomes_the_https_one(self):
        with mock.patch.object(s, "https_address", side_effect=lambda server, url: f"https://{server.lower()}.example.com") as asked:
            for key, server in (("opnsense.url", "OPNsense"), ("unifi.url", "UniFi")):
                text = self.settings.changed({key: "http://a.example.com"} | NEW_KEYS[key])[0]
                self.assertEqual(asked.call_args.args, (server, "http://a.example.com"))
                self.assertEqual(tomllib.loads(text)[key.partition(".")[0]]["url"], f"https://{server.lower()}.example.com")

    def test_an_ntfy_address_that_cannot_change_says_where_it_is(self):
        for url, where in (('"env:NTFY_URL"', "sync.env"), ('"https://ntfy.example.com/a"', "config.toml")):
            with self.subTest(where=where), mock.patch.dict(os.environ, {"NTFY_TOKEN": "tk"}):
                panel.CONFIG.write_text(CONFIG + f'[alerts]\nntfy_url = {url}\nntfy_token = "env:NTFY_TOKEN"\n')
                panel.ENV_FILE.write_text(ENV + "NTFY_URL=https://ntfy.example.com/a\n")
                self.refused({"alerts.ntfy_url": "https://ntfy.example.com/b"}, "alerts.ntfy_url", f"change the address by hand in {where}.")

    def test_a_config_written_anew_says_that_its_comments_go(self):
        panel.CONFIG.write_text(CONFIG.replace('parents = ["igb1"]', 'parents = [\n  "igb1",   # the only one\n]'))
        text = self.settings.changed({"vlans.parents": "igb1, igb0"})[0]
        self.assertEqual((tomllib.loads(text)["vlans"]["parents"], "#" in text), (["igb1", "igb0"], False))
        self.assertEqual(self.said, ["panel: config.toml can't be changed line by line: saving writes it anew, without its comments"])
        self.said.clear()
        self.assertIn("# by hand", self.settings.changed({".max_changes": "5"})[0])
        self.assertEqual(self.said, [])

    def test_a_config_that_is_missing_or_broken(self):
        panel.CONFIG.unlink()
        self.assertEqual(self.settings.config(), {})
        for broken in b"[vlans\n", b"a = '\xff'\n":
            panel.CONFIG.write_bytes(broken)
            with self.assertRaisesRegex(panel.Bad, "config.toml can't be read"):
                self.settings.config()
        panel.CONFIG.unlink()
        panel.CONFIG.mkdir()                                # the system can't read it
        with self.assertRaisesRegex(panel.Bad, "config.toml can't be read"):
            self.settings.config()
        panel.CONFIG.rmdir()                                # taken away while Advanced is open
        with self.assertRaisesRegex(panel.Bad, "There is no config.toml now") as bad:
            self.settings.save({".max_changes": "5"})
        self.assertEqual(bad.exception.status, 409)

    def test_only_known_settings_are_changed(self):
        for given in {}, ["run.apply"], "run.apply", {"run.apply": True, "nothing": 1}:
            self.refused(given, "", "Nothing to change.")

    def test_a_sync_env_the_runs_refuse_is_not_edited(self):
        for broken in b"export A=1\n", b"A=\xff\n":
            panel.ENV_FILE.write_bytes(broken)
            self.refused({"run.minutes": "5"}, "", "sync.env can't be read")
        self.refused({"run.minutes": "5"}, "", "is not UTF-8")       # as the runs say it

    def test_minutes_between_runs(self):
        for given, want in (("1", "60"), (" 5 ", "300"), ("1.5", "90")):
            self.assertEqual(self.settings.changed({"run.minutes": given})[1]["SYNC_INTERVAL"], want)
        for given in 5, None, "0.99", "x", "1e3", "100000", "-5", "1.2345":
            self.refused({"run.minutes": given}, "run.minutes", "1 or more")

    def test_make_changes_keeps_the_other_words(self):
        for args, on, want in (("--only vlans", True, "--apply --only vlans"), ("--apply --only vlans", True,
                               "--apply --only vlans"), ("--only vlans --apply", False, "--only vlans")):
            panel.ENV_FILE.write_text(ENV + f"SYNC_ARGS={args}\n")
            self.assertEqual(self.settings.changed({"run.apply": on})[1]["SYNC_ARGS"], want)
        panel.ENV_FILE.write_text(ENV + "SYNC_ARGS=--appl\n")     # "off" couldn't take it out
        self.refused({"run.apply": False}, "run.apply", "write it out")
        panel.ENV_FILE.write_text(ENV + "SYNC_ARGS=--check\n")    # refused beside --apply: no run would work
        self.refused({"run.apply": True}, "run.apply", "doesn't go with --apply")
        self.assertEqual(self.settings.changed({"run.apply": False})[1]["SYNC_ARGS"], "--check")

    def test_a_new_address_needs_everything_that_is_sent_there(self):
        signin = 'api_key = "env:UNIFI_API_KEY"\nusername = "env:UNIFI_USER"\npassword = "env:UNIFI_PASS"'
        panel.CONFIG.write_text(CONFIG.replace('api_key = "env:UNIFI_API_KEY"', signin))
        panel.ENV_FILE.write_text(ENV + "UNIFI_USER=admin\nUNIFI_PASS=pw\n")
        uni, key = {"unifi.url": "other.example.com"}, {"unifi.api_key": "new"}
        self.refused(uni | key, "unifi.username", "A new address needs")
        self.refused(uni | key | {"unifi.username": "admin"}, "unifi.password", "again")
        self.refused({"opnsense.url": "other.example.com", "opnsense.key": "new"}, "opnsense.secret", "again")
        # A changed certificate check: only here is each secret asked for (the next test: the first).
        tls = {"unifi.verify_tls": "false"} | key
        self.refused(tls, "unifi.username", "Changing the certificate check needs")
        self.refused(tls | {"unifi.username": "admin"}, "unifi.password", "again")
        self.refused({"opnsense.verify_tls": "false", "opnsense.key": "new"}, "opnsense.secret", "again")

    def test_a_certificate_check_changed_to_anything_but_yes_needs_the_keys_again(self):
        for server, first, its in (("opnsense", "opnsense.key", {"opnsense.key": "k", "opnsense.secret": "s"}),
                                   ("unifi", "unifi.api_key", {"unifi.api_key": "k"})):
            key = server + ".verify_tls"
            for now in "", "verify_tls = true\n", 'verify_tls = "/config/ca.pem"\n':
                panel.CONFIG.write_text(CONFIG.replace(f"[{server}]\n", f"[{server}]\n{now}"))
                for given in "false", "/config/other.pem":
                    with self.subTest(now=now, given=given):
                        self.refused({key: given}, first, "Changing the certificate check needs")
                        text = self.settings.changed({key: given} | its)[0]
                        self.assertEqual(tomllib.loads(text)[server]["verify_tls"], panel.from_text(key, given))
                self.settings.changed({key: "true"})
            self.settings.changed({key: "/config/ca.pem"})          # as it is
            panel.CONFIG.write_text(CONFIG.replace(f"[{server}]\n", f"[{server}]\nverify_tls = false\n"))
            self.settings.changed({key: "false"})
            self.settings.changed({key: "true"})                    # back on
            self.refused({key: "/config/ca.pem"}, first, "Changing the certificate check needs")
            panel.CONFIG.write_text(CONFIG.replace(f"[{server}]\n", f"[{server}]\nverify_tls = 0\n"))      # by hand: not off
            self.refused({key: "false"}, first, "Changing the certificate check needs")
        with mock.patch.dict(os.environ, {"UNIFI_API_KEY": "k"}):
            panel.CONFIG.write_text(CONFIG)
            self.refused({"unifi.verify_tls": "false"}, "unifi.verify_tls", "UNIFI_API_KEY is set on the container: change the certificate check by hand in config.toml.")

    def test_the_files_are_read_and_judged_under_the_lock(self):
        read, config, held = panel.env_checked, panel.Settings.read, []

        def seen():
            held.append(self.settings.lock.locked())
            return read()

        def looked():
            held.append(self.settings.lock.locked())
            return config()
        with mock.patch.object(panel, "env_checked", seen), mock.patch.object(panel.Settings, "read", staticmethod(looked)), \
                mock.patch.object(self.settings.runner, "check", return_value=[QUIET]):
            self.settings.check({".max_changes": "33"})
            self.settings.save({".max_changes": "33"})
        self.assertEqual(held, [True] * 4)          # config.toml and sync.env, for each

    def test_a_save_while_a_new_address_is_tried_frees_no_key(self):
        # The new server decides how long that takes: with the key taken out meanwhile, the old one must not go there.
        for do in self.settings.check, self.settings.save:
            panel.CONFIG.write_text(CONFIG)
            panel.ENV_FILE.write_text(ENV)
            ran = []

            def slow(server, url):
                self.assertFalse(self.settings.lock.locked())
                self.settings.save({"unifi.api_key": ""})
                return url
            with self.subTest(do=do.__name__), mock.patch.object(panel.sync, "https_address", slow), \
                    mock.patch.object(self.settings.runner, "check", lambda config, values, *args: ran.append((config, values)) or [  # noqa: B023
                        QUIET]):
                do({"unifi.url": "http://other.example.com"})
                self.assertIn("UNIFI_API_KEY=\n", panel.ENV_FILE.read_text())
                sent = [values["UNIFI_API_KEY"] for config, values in ran if "other.example.com" in config]
                saved = "other.example.com" in panel.CONFIG.read_text()
                self.assertEqual((sent, saved), ([""], False) if do == self.settings.check else ([], True))

    def test_what_is_decided_on_is_what_is_sent(self):
        # Both files changed by hand between two looks at them: config.toml is read once, and so are sync.env's values.
        reads = []
        real = Path.read_text

        def read(path, *args, **kw):
            reads.append(path.name)
            return real(path, *args, **kw)
        with mock.patch.object(Path, "read_text", read), mock.patch.object(panel, "env_file", side_effect=AssertionError("again")):
            self.refused({"unifi.url": "other.example.com"}, "unifi.api_key", "again")
            self.assertEqual(reads.count("config.toml"), 1)
            with mock.patch.object(panel.sync, "read_env_file", wraps=panel.sync.read_env_file) as values, \
                    mock.patch.object(self.settings.runner, "check", return_value=[QUIET]) as check:
                self.settings.check({"unifi.url": "other.example.com", "unifi.api_key": "new", "run.apply": True})
            self.assertEqual(reads.count("config.toml"), 2)         # one for each call
        self.assertEqual((values.call_count, check.call_args[0][1]["UNIFI_API_KEY"]), (1, "new"))

    def test_the_same_ntfy_address_or_none_needs_no_token(self):
        panel.CONFIG.write_text(CONFIG + '[alerts]\nntfy_url = "env:NTFY_URL"\nntfy_token = "env:NTFY_TOKEN"\n')
        panel.ENV_FILE.write_text(ENV + "NTFY_URL=https://ntfy.example.com/a\nNTFY_TOKEN=tk\n")
        for given in "ntfy.example.com/a", "":
            self.assertEqual(self.settings.changed({"alerts.ntfy_url": given})[1]["NTFY_URL"], given and f"https://{given}")
        self.refused({"alerts.ntfy_url": "ntfy.example.com/b"}, "alerts.ntfy_token", "again")

    def test_settings_of_jobs_the_runs_leave_out_stop_no_save(self):
        panel.CONFIG.write_text(CONFIG.replace("enabled = false", "enabled = true"))
        self.refused({".max_changes": "5"}, "", "direction")
        panel.ENV_FILE.write_text(ENV + "SYNC_ARGS=--nonsense\n")
        self.refused({".max_changes": "5"}, "", "direction")
        panel.ENV_FILE.write_text(ENV + "SYNC_ARGS=--only vlans\n")
        self.settings.changed({".max_changes": "5"})
        panel.ENV_FILE.write_text(ENV)
        with mock.patch.dict(os.environ, {"SYNC_ARGS": "--only vlans"}):
            self.settings.changed({".max_changes": "5"})

    def test_a_sync_env_the_runs_refuse_is_said_not_shown_as_unset(self):
        panel.ENV_FILE.write_text("export A=1\n")
        with self.assertRaisesRegex(panel.Bad, "sync.env can't be read"):
            self.settings.show()

    def test_a_config_that_cannot_be_written_leaves_sync_env_as_it_was(self):
        # Else the new key would go to the old address.
        replace = os.replace

        def busy(new, old):
            if old == panel.CONFIG:
                raise OSError("busy")
            replace(new, old)
        with mock.patch.object(panel.os, "replace", busy), self.assertRaisesRegex(OSError, "busy"):
            self.settings.save({"unifi.url": "other.example.com", "unifi.api_key": "new"})
        self.assertEqual((panel.ENV_FILE.read_text(), panel.CONFIG.read_text()), (ENV, CONFIG))
        panel.ENV_FILE.unlink()
        with mock.patch.object(panel.os, "replace", busy), self.assertRaisesRegex(OSError, "busy"):
            self.settings.save({"run.minutes": "5", ".max_changes": "33"})
        self.assertFalse(panel.ENV_FILE.exists())
        with mock.patch.object(panel.os, "replace", busy), self.assertRaisesRegex(OSError, "busy"):
            self.settings.save({".max_changes": "33"})      # it had nothing for sync.env
        self.assertFalse(panel.ENV_FILE.exists())
        panel.ENV_FILE.write_text(ENV)
        panel.ENV_FILE.chmod(0o640)
        with mock.patch.object(panel.os, "replace", busy), self.assertRaisesRegex(OSError, "busy"):
            self.settings.save({".max_changes": "33"})
        self.assertEqual(stat.S_IMODE(panel.ENV_FILE.stat().st_mode), 0o640)        # nor written again

    def test_two_saves_are_one_after_the_other(self):
        with self.settings.lock:
            thread = threading.Thread(target=self.settings.save, args=({".max_changes": "33"},), daemon=True)
            thread.start()
            thread.join(0.1)
            self.assertTrue(thread.is_alive())
            panel.CONFIG.write_text("max_deletes = 4\n" + CONFIG)        # the first one's: the second reads it after that
        thread.join(5)
        self.assertFalse(thread.is_alive())
        saved = tomllib.loads(panel.CONFIG.read_text())
        self.assertEqual((saved["max_deletes"], saved["max_changes"]), (4, 33))

    def test_a_secret_goes_to_the_variable_config_toml_names(self):
        text = CONFIG.replace('"env:OPN_KEY"', '"env:MY_KEY"')
        self.assertNotEqual(text, CONFIG)
        panel.CONFIG.write_text(text)
        new, values, env = self.settings.changed({"opnsense.key": "new"})
        self.assertEqual((new, values["MY_KEY"], "OPN_KEY=new" in env, "MY_KEY=new" in env), (text, "new", False, True))
        with mock.patch.dict(os.environ, {"MY_KEY": "k"}):
            self.assertEqual(self.shown()["opnsense.key"]["locked"], "MY_KEY is set on the container: change it there.")
            self.refused({"opnsense.key": "new"}, "opnsense.key", "MY_KEY is set")

    def test_an_address_gets_its_scheme(self):
        for key in "opnsense.url", "unifi.url":
            text = self.settings.changed({key: "other.example.com"} | NEW_KEYS[key])[0]
            self.assertEqual(tomllib.loads(text)[key.partition(".")[0]]["url"], "https://other.example.com")

    def test_the_same_address_again_needs_no_key(self):
        for url in "opnsense.example.com", "https://opnsense.example.com":
            self.settings.changed({"opnsense.url": url})
        panel.CONFIG.write_text(CONFIG.replace("opnsense.example.com", "opnsense.example.com/") + '[alerts]\nntfy_url = "env:NTFY_URL"\n'
                                'ntfy_token = "env:NTFY_TOKEN"\n')
        panel.ENV_FILE.write_text(ENV + "NTFY_URL=https://ntfy.example.com/aX/\nNTFY_TOKEN=tk\n")
        for slash in "", "/":                               # written by hand with one at its end
            self.settings.changed({"opnsense.url": "https://opnsense.example.com" + slash})
            self.settings.changed({"alerts.ntfy_url": "https://ntfy.example.com/aX" + slash})
        self.refused({"opnsense.url": "other.example.com"}, "opnsense.key", "again")

    def test_a_first_save_without_a_sync_env(self):
        panel.ENV_FILE.unlink()
        self.settings.save({"run.minutes": "5"})
        self.assertEqual(panel.ENV_FILE.read_text(), "SYNC_INTERVAL=300\n")
        self.assertEqual(panel.CONFIG.read_text(), CONFIG)
        panel.ENV_FILE.unlink()
        self.settings.save({".max_changes": "33"})
        self.assertEqual(tomllib.loads(panel.CONFIG.read_text())["max_changes"], 33)
        self.assertFalse(panel.ENV_FILE.exists())           # nothing for it: not made

    def test_only_a_file_that_changes_is_written(self):
        backups = panel.ENV_FILE.with_name("sync.env.panel.bak"), panel.CONFIG.with_name("config.toml.panel.bak")
        self.settings.save({"run.minutes": "5", ".max_changes": "33"})
        config = panel.CONFIG.read_text()
        self.assertEqual([p.read_text() for p in backups], [ENV, CONFIG])
        panel.CONFIG.chmod(0o644)
        self.settings.save({".max_changes": "34"})          # sync.env stays, and what was kept of it
        self.assertEqual([p.read_text() for p in backups], [ENV, config])
        self.assertEqual([stat.S_IMODE(p.stat().st_mode) for p in (panel.CONFIG, backups[1])], [0o644, 0o644])
        env, config = panel.ENV_FILE.read_text(), panel.CONFIG.read_text()
        kept = backups[1].read_text()
        self.settings.save({"run.minutes": "6"})            # config.toml stays
        self.assertEqual([p.read_text() for p in backups], [env, kept])
        self.assertEqual(panel.CONFIG.read_text(), config)

    def test_a_save_is_logged_by_name_and_wakes_the_runs(self):
        self.settings.save({".max_changes": "33", "opnsense.key": "hidden", "run.minutes": "5", "run.apply": True})
        self.assertEqual(self.said, ["panel: settings changed: SYNC_ARGS, SYNC_INTERVAL, max_changes, opnsense.key"])
        self.assertTrue(self.runner.wake.is_set())

    def test_a_checks_result_for_the_page(self):
        result = {"kind": "failed", "why": "w", "changes": [], "more": 0, "limit": False, "notes": [], "not_done": []}
        self.assertEqual(panel.shown(result | {"lines": ["ok    one", "FAIL  two -> do", "not FAIL"], "rc": 1, "log": "x"}),
                         result | {"fails": ["two -> do"]})


class Typed(unittest.TestCase):
    """What is typed for a secret or an address."""

    def refused(self, text, call, *args, **kwargs):
        with self.assertRaisesRegex(panel.Bad, text):
            call(*args, **kwargs)

    def test_secrets(self):
        for value in "", "  ", 5, None:
            self.refused("Fill this in", panel.secret, "opnsense.key", value, empty_ok=False)
        self.assertEqual(panel.secret("opnsense.key", "  "), "")
        self.refused("Fill this in", panel.secret, "unifi.password", 5)
        for key in "unifi.api_key", "alerts.ntfy_token":
            self.refused("plain letters", panel.secret, key, "schl\u00fcssel")
        self.assertEqual(panel.secret("unifi.password", " schl\u00fcssel "), "schl\u00fcssel")
        self.assertEqual(panel.secret("alerts.healthchecks_url", "hc.example.com"), "https://hc.example.com")
        self.refused("no topic", panel.secret, "alerts.ntfy_url", "ntfy.example.com")

    def test_addresses(self):
        for value in "", "  ", 5, None:
            self.refused("Fill this in", panel.address, value, "unifi.url")
        self.refused("This address", panel.address, "ftp://unifi.example.com", "unifi.url")
        self.assertEqual(panel.address(" unifi.example.com ", "unifi.url"), "https://unifi.example.com")


class Loopback(socket.socket):
    """A server's socket: bound to 127.0.0.1 whatever it asks for. An IPv6 one starts IPv6-only, as on some hosts."""
    asked: ClassVar[list] = []

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        if self.family == socket.AF_INET6 and "fileno" not in kw:
            self.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)

    def bind(self, address):
        self.asked.append(address[0])
        super().bind(("::ffff:127.0.0.1" if self.family == socket.AF_INET6 else "127.0.0.1", address[1]))


@contextlib.contextmanager
def loopback(dualstack=True):
    Loopback.asked.clear()
    with mock.patch.object(socket, "socket", Loopback), mock.patch.object(socket, "has_dualstack_ipv6", lambda: dualstack):
        yield


class Steps(Folder, test_sync.FakeServers):
    """The setup against the fake servers."""

    def setUp(self):
        super().setUp()
        test_sync.FakeOPNsense.state["vlans"] = [test_sync.opn_vlan("a", "igb1", "204", "Halle"),
                                                 test_sync.opn_vlan("b", "igb1", "205", "Presse")]
        test_sync.FakeOPNsense.state["leases"] = [test_sync.opn_lease("172.16.204.9", "aa:aa:aa:aa:aa:01", "x", "vlan0204")]
        self.o_url = self.cfg["opnsense"]["url"]
        self.runner = mock.Mock()
        self.runner.problem.return_value = ""
        self.setup = panel.Setup(self.runner)

    def opn(self, **given):
        self.setup.opnsense({"url": self.o_url, "key": "k", "secret": "s"} | given)

    def uni(self, **given):
        self.setup.unifi_({"url": self.u_url, "key": "key"} | given)

    def answered(self, **alerts):
        self.opn()
        self.uni()
        self.setup.what({"vlans": True, "parents": ["igb1"]})
        self.setup.tell(alerts)

    def refused(self, call, given, field, text, status=400):
        with self.assertRaises(panel.Bad) as bad:
            call(given)
        self.assertEqual((bad.exception.field, bad.exception.status), (field, status), str(bad.exception))
        self.assertIn(text, str(bad.exception))


class Connections(Steps):
    def test_the_page_gets_no_key_and_no_password(self):
        self.answered()
        self.setup.unifi_({"keep": True, **ADMIN})
        got = self.setup.show()
        self.assertEqual(set(got), {"opnsense", "unifi", "jobs", "alerts"})
        self.assertEqual((set(got["opnsense"]), set(got["unifi"])),
                         ({"url", "certificate", "cards"}, {"url", "certificate", "site", "sites", "reads_names", "key", "admin"}))
        self.assertEqual({k for card in got["opnsense"]["cards"] for k in card}, {"id", "text", "on", "vlans"})
        self.assertEqual((got["unifi"]["key"], got["unifi"]["admin"]), (True, True))

    def test_an_https_address_is_checked_however_it_is_typed(self):
        with mock.patch.object(s, "https_address", lambda server, url: url), \
                mock.patch.object(s, "certificate_problem", return_value="self-signed") as problem:
            for typed, want in (("HTTPS://opn.example.com", ("HTTPS://opn.example.com", "self-signed")),
                                ("opn.example.com", ("https://opn.example.com", "self-signed")),
                                ("http://opn.example.com", ("http://opn.example.com", "no https"))):
                with self.subTest(typed=typed):
                    self.assertEqual(self.setup._reach("OPNsense", {"url": typed}, "opnsense.url"), want)
            problem.side_effect = s.Unreachable("no route")
            self.refused(lambda _: self.opn(url="opn.example.com"), None, "opnsense.url",
                         "Cannot connect to https://opn.example.com: no route")

    def test_no_key_goes_to_an_http_address_that_redirects_to_https(self):
        url = self.odd_server(301, [("Location", "https://127.0.0.1:1/")])
        for server, call, field in (("OPNsense", self.opn, "opnsense.url"), ("UniFi", self.uni, "unifi.url")):
            out = io.StringIO()
            with self.subTest(server=server), contextlib.redirect_stdout(out), \
                    mock.patch.object(s, "certificate_problem", return_value=""):
                self.refused(lambda _, call=call: call(url=url), None, field, "Cannot connect to https://127.0.0.1:1")
                self.assertIn(f"{server}: {url} redirects to https://127.0.0.1:1", out.getvalue())

    def test_certificates_that_passed_are_checked_from_then_on(self):
        seen, real = [], s.Http.__init__

        def noted(http, base, verify_tls=True, *more):
            seen.append(verify_tls)
            real(http, base, verify_tls, *more)
        for problem, checked in (("", True), ("self-signed certificate", False)):
            with self.subTest(problem=problem), mock.patch.object(s.Http, "__init__", noted), \
                    mock.patch.object(panel.Setup, "_reach", side_effect=lambda server, given, key, why=problem: (given["url"], why)):
                for connect in (self.opn, self.uni, lambda: self.uni(key="", **ADMIN)):
                    seen.clear()
                    connect()
                    self.assertEqual(set(seen), {checked})
                self.answered()
                self.setup.finish({})
                cfg = tomllib.loads(panel.CONFIG.read_text())
                self.assertEqual((cfg["opnsense"]["verify_tls"], cfg["unifi"]["verify_tls"]), (checked, checked))
                panel.CONFIG.unlink()

    def test_a_variable_on_the_container_wins_unless_it_says_the_same(self):
        os.environ["OPN_KEY"] = "k"
        self.opn()
        os.environ.update(OPN_KEY="other", UNIFI_API_KEY="other")
        for call, field in ((self.opn, "opnsense.key"), (self.uni, "unifi.api_key")):
            self.refused(lambda _, call=call: call(), None, field, "is set on the container and wins")
        self.uni(key="", **ADMIN)                           # no key typed: the container's stays
        os.environ["UNIFI_API_KEY"] = "key/"                # only an address is the same with a "/" at its end
        self.refused(lambda _: self.uni(), None, "unifi.api_key", "is set on the container and wins")
        os.environ.update(OPN_KEY="k", OPN_SECRET="other")
        self.refused(lambda _: self.opn(), None, "opnsense.secret", "is set on the container and wins")
        for name, field in (("UNIFI_USER", "unifi.username"), ("UNIFI_PASS", "unifi.password")):
            with self.subTest(name=name), mock.patch.dict(os.environ, {name: "other"}):
                self.refused(lambda _: self.uni(key="", **ADMIN), None, field, "is set on the container and wins")
        del os.environ["OPN_SECRET"]
        self.opn()
        for name, key, field in (("NTFY_URL", "ntfy", "alerts.ntfy_url"), ("HC_URL", "hc", "alerts.healthchecks_url")):
            with self.subTest(name=name), mock.patch.dict(os.environ, {name: "https://alerts.example.com/theirs"}):
                self.refused(self.setup.tell, {key: "https://alerts.example.com/mine"}, field, "is set on the container and wins")


class OpnsenseStep(Steps):
    def test_an_empty_key_or_secret_is_not_tried(self):
        for name, field in (("key", "opnsense.key"), ("secret", "opnsense.secret")):
            with self.subTest(name=name):
                self.refused(lambda given: self.opn(**given), {name: ""}, field, "Fill this in")

    def test_only_opnsense_s_answer_is_taken(self):
        for status, data in ((200, []), (200, "<html>"), (200, {}), (200, {"rows": 3})):
            with self.subTest(data=data), mock.patch.object(s, "opn_answer", return_value=(status, data)):
                self.refused(lambda _: self.opn(), None, "opnsense.url", "not an OPNsense answer")
        for status, data in ((200, {"rows": []}), (403, {"message": "Forbidden"})):     # a key without that right
            with self.subTest(status=status), mock.patch.object(s, "opn_answer", return_value=(status, data)):
                self.setup.opn = {}
                self.opn()
                self.assertEqual(self.setup.show()["opnsense"]["url"], self.o_url)
        with mock.patch.object(s, "opn_answer", return_value=(404, {})):
            self.refused(lambda _: self.opn(), None, "opnsense.url", "answered HTTP 404")

    def test_each_card_shows_its_vlans_where_they_can_be_read(self):
        for deny, want in ((set(), [("igb0", False, ["no VLANs"]), ("igb1", True, ["VLAN 204 Halle", "VLAN 205 Presse"])]),
                           ({"interfaces/vlan_settings/search_item"}, [("igb0", False, []), ("igb1", False, [])])):
            with self.subTest(deny=deny):
                test_sync.FakeOPNsense.deny = deny
                self.opn()
                cards = self.setup.show()["opnsense"]["cards"]
                self.assertEqual([(c["id"], c["on"], c["vlans"]) for c in cards], want)
                self.assertEqual([c["text"] for c in cards], list(test_sync.CARDS.values()))

    def test_a_name_that_would_turn_the_line_around_is_cleaned(self):
        test_sync.FakeOPNsense.state["vlans"][0]["descr"] = "Hal\u202ele"
        self.opn()
        self.assertEqual(self.setup.show()["opnsense"]["cards"][1]["vlans"][0], "VLAN 204 Hal?le")
        test_sync.FakeUniFi.sites_before = [("halle", "Hal\u202ele")]
        with mock.patch.object(test_sync.FakeOPNsense, "cards", {**test_sync.CARDS, "igb1": "L\u202eAN"}):
            self.opn()
        self.uni()
        got = self.setup.show()
        self.assertEqual((got["opnsense"]["cards"][1]["text"], got["unifi"]["sites"][0][1]), ("L?AN", "Hal?le"))

    def test_a_new_opnsense_asks_what_to_sync_again(self):
        self.answered()
        self.assertEqual(self.setup.show()["jobs"], {"vlans": True, "names": False, "aliases": False, "parents": ["igb1"]})
        self.opn()
        self.assertNotIn("jobs", self.setup.show())
        self.refused(lambda _: self.setup.dry(), None, "", "isn't complete")


class UnifiStep(Steps):
    def test_what_is_refused_and_where(self):
        for given, field, text in (
                ({"url": ""}, "unifi.url", "Fill this in"), ({"key": "schlüssel"}, "unifi.api_key", "Only plain letters"),
                ({"key": "", "user": "", "password": "p"}, "unifi.username", "Fill this in"),
                ({"key": "", "user": "u", "password": ""}, "unifi.password", "Fill this in"),
                ({"key": "", "user": "a b", "password": "p"}, "unifi.username", "can't hold"),
                ({"key": "", "user": "u", "password": "wrong"}, "unifi.password", "password refused")):
            with self.subTest(given=given):
                self.refused(lambda given: self.uni(**given), given, field, text)
        for answer, field, text in (((403, None), "unifi.api_key", "refused this key"),
                                    ((200, None), "unifi.url", "not a UniFi OS answer"),
                                    ((500, "10.0.160"), "unifi.url", "answered HTTP 500; is it UniFi OS?"),
                                    ((503, None), "unifi.url", "try again in a few minutes")):
            with self.subTest(answer=answer), mock.patch.object(s, "unifi_version", return_value=answer):
                self.refused(lambda _: self.uni(), None, field, text)
        for err, text in ((s.ApiError("no", 404), "its sites can't be listed (HTTP 404)."), (s.Unreachable("no"), "Cannot connect to"),
                          (s.ApiError("no", 503), "try again in a few minutes"), (s.ApiError("not JSON"), "not JSON"),
                          (s.Redirected("it moved", 302, "https://other.example.com"), "it moved")):
            with self.subTest(err=repr(err)), mock.patch.object(panel.Setup, "_sites", side_effect=err):
                self.refused(lambda _: self.uni(), None, "unifi.url", text)
                if text == "not JSON":                      # it did answer
                    self.assertRaisesRegex(panel.Bad, f"^{re.escape(self.u_url)}: not JSON$", self.uni)
        with mock.patch.object(panel.Setup, "_sites", return_value=[]):
            self.refused(lambda _: self.uni(), None, "unifi.url", "no sites found")
        self.refused(self.setup.unifi_, {"keep": True, **ADMIN}, "", "Connect OPNsense and UniFi first")     # after a restart
        self.refused(self.setup.unifi_, {"key": "k"}, "unifi.url", "Fill this in")
        self.assertEqual(self.setup.show(), {})

    def test_a_sign_in_that_fails_is_shown_at_what_is_wrong(self):
        for status, field in ((400, "unifi.password"), (401, "unifi.password"), (403, "unifi.password"), (429, "unifi.password"), (499, "unifi.password"),
                              (404, "unifi.url"), (500, "unifi.url"), (None, "unifi.url")):
            self.assertEqual(panel.login_field(s.LoginError("no", status)), field, status)

    def test_an_address_that_is_no_unifi_is_not_the_passwords_fault(self):
        url = self.odd_server(404, [])
        self.refused(lambda _: self.uni(url=url, key="", **ADMIN), None, "unifi.url", "check the address")
        with mock.patch.object(s, "UniFiClassic", side_effect=s.Unreachable("no route")):
            self.refused(lambda _: self.uni(), None, "unifi.url", "Cannot connect to")

    def test_a_local_admin_alone_connects_and_is_signed_out(self):
        for mode in ("os", "legacy"):
            with self.subTest(mode=mode):
                test_sync.FakeUniFi.mode, test_sync.FakeUniFi.logouts = mode, []
                self.uni(key="", **ADMIN)
                got = self.setup.show()["unifi"]
                self.assertEqual((got["key"], got["admin"], got["reads_names"]), (False, True, True))
                self.assertTrue(test_sync.FakeUniFi.logouts)
                self.assertEqual(s.SESSIONS, [])

    def test_an_admin_s_sites_are_listed_by_their_long_name_where_there_is_one(self):
        test_sync.FakeUniFi.sites_before = [("halle", "Halle Nord"), ("lager", ""), ("", "Presse")]
        self.uni(key="", **ADMIN)
        self.assertEqual(self.setup.show()["unifi"]["site"], "default")     # the first whose names this admin may read
        self.assertEqual(self.setup.show()["unifi"]["sites"],
                         [("halle", "Halle Nord"), ("lager", "lager"), ("default", "Default")])
        with mock.patch.object(s.UniFiClassic, "sites", return_value=[{"name": "default"}]):
            self.uni(key="", **ADMIN)
        self.assertEqual(self.setup.show()["unifi"]["sites"], [("default", "default")])

    def test_a_key_s_sites_go_by_their_short_name_or_id(self):
        rows = [{"internalReference": "halle", "name": "Halle"}, {"id": "abc", "name": "Lager"}, {"name": "Presse"}]
        with mock.patch.object(s.UniFiOfficial, "_paged", return_value=rows):
            self.uni()
        self.assertEqual(self.setup.show()["unifi"]["sites"], [("halle", "Halle"), ("abc", "Lager")])
        with mock.patch.object(s.UniFiOfficial, "_paged", return_value=[{"internalReference": 5, "name": "x"}]):
            self.refused(lambda _: self.uni(), None, "unifi.url", "unexpected answer")
        rows = [{"internalReference": ref, "name": name} for ref, name in (("a", "Halle"), ("b", "Halle"), ("c", ""))]
        with mock.patch.object(s.UniFiOfficial, "_paged", return_value=rows):       # to tell them apart
            self.uni()
        self.assertEqual(self.setup.show()["unifi"]["sites"], [("a", "Halle (a)"), ("b", "Halle (b)"), ("c", "c")])

    def test_a_kept_key_that_is_now_refused_says_where_to_paste_another(self):
        self.uni()
        with mock.patch.object(s, "unifi_version", return_value=(401, None)):
            self.refused(self.setup.unifi_, {"keep": True, **ADMIN}, "unifi.api_key", "Choose Back, then Change")
            self.refused(lambda _: self.uni(), None, "unifi.api_key", "UniFi refused this key. Paste it again.")
        with mock.patch.object(s, "unifi_version", return_value=(200, None)):       # another trouble keeps its words
            self.refused(self.setup.unifi_, {"keep": True, **ADMIN}, "unifi.url", "not a UniFi OS answer")

    def test_the_key_is_kept_only_when_asked_and_only_if_there_is_one(self):
        self.uni(keep=True)                                 # nothing to keep yet: an ordinary connect
        other = self.u_url.replace("127.0.0.1", "localhost")
        self.uni(url=other)
        self.assertEqual(self.setup.show()["unifi"]["url"], other)
        self.uni(key="", **ADMIN)                           # a local admin alone: no key to keep
        self.uni(url=other, keep=True, key="", **ADMIN)
        self.assertEqual(self.setup.show()["unifi"]["url"], other)

    def test_a_typed_admin_is_tried_itself_also_beside_a_key_that_would_do(self):
        self.uni()
        self.refused(self.setup.unifi_, {"keep": True, "user": "u", "password": "wrong"}, "unifi.password", "password refused")

    def test_an_admin_beside_a_key_needs_no_look_at_the_front_page(self):
        test_sync.FakeUniFi.drop_root = True                # some proxies close on /: a key already says UniFi OS
        self.uni(**ADMIN)
        self.assertTrue(self.setup.show()["unifi"]["reads_names"])

    def test_an_admin_added_later_keeps_the_site_picked(self):
        test_sync.FakeUniFi.sites_before = [("adler", "Adler"), ("halle", "Halle")]
        with mock.patch.object(s.UniFiClassic, "known_clients"):    # every site's names can be read
            self.uni()
            self.assertEqual(self.setup.show()["unifi"]["site"], "adler")
            self.setup.site({"site": "halle"})
            self.setup.unifi_({"keep": True, **ADMIN})
        self.assertEqual(self.setup.show()["unifi"]["site"], "halle")

    def test_no_other_site_takes_the_picked_ones_place(self):
        test_sync.FakeUniFi.sites_before = [("halle", "Halle")]         # the fake's admin may read only "default"
        self.uni()
        self.setup.site({"site": "halle"})
        self.refused(self.setup.unifi_, {"keep": True, **ADMIN}, "unifi.password", "Site Admin on the site \u201cHalle\u201d")
        self.assertEqual(self.setup.show()["unifi"]["site"], "halle")
        with mock.patch.object(s.UniFiClassic, "known_clients"):
            self.setup.unifi_({"keep": True, **ADMIN})
        self.refused(self.setup.unifi_, {"keep": True, **ADMIN}, "unifi.password", "Halle")         # still the picked one
        self.uni(url=self.u_url.replace("127.0.0.1", "localhost"), key="", **ADMIN)                 # another UniFi: not picked there
        self.assertEqual(self.setup.show()["unifi"]["site"], "default")

    def test_a_site_not_picked_or_gone_gives_way(self):
        test_sync.FakeUniFi.sites_before = [("halle", "Halle")]
        with mock.patch.object(s.UniFiClassic, "known_clients"):
            self.uni()
        self.assertEqual(self.setup.show()["unifi"]["site"], "halle")
        self.setup.unifi_({"keep": True, **ADMIN})
        self.assertEqual(self.setup.show()["unifi"]["site"], "default")
        self.uni()
        self.setup.site({"site": "halle"})
        test_sync.FakeUniFi.sites_before = [("lager", "Lager")]
        self.setup.unifi_({"keep": True, **ADMIN})
        self.assertEqual(self.setup.show()["unifi"]["site"], "default")
        test_sync.FakeUniFi.classic_deny = {"/api/s/default/rest/user"}
        self.refused(lambda _: self.uni(key="", **ADMIN), None, "unifi.password", "Site Admin on a site.")

    def test_an_admin_without_a_name_is_not_taken_for_none(self):
        self.uni()
        self.refused(self.setup.unifi_, {"keep": True, "user": "", "password": "p"}, "unifi.username", "Fill this in")

    def test_a_refused_sign_in_names_no_variables(self):
        with self.assertRaises(panel.Bad) as bad:
            self.uni(key="", user="u", password="wrong")
        self.assertNotIn("UNIFI_", str(bad.exception))
        self.assertRegex(str(bad.exception), r"[^.]\.$")

    def test_who_cannot_read_names(self):
        test_sync.FakeUniFi.classic_deny = {"/api/s/default/rest/user"}
        self.uni()                                          # a key: said, and the setup goes on
        got = self.setup.show()["unifi"]
        self.assertEqual((got["reads_names"], got["site"]), (False, "default"))
        self.refused(self.setup.unifi_, {"keep": True, **ADMIN}, "unifi.password", "give it Site Admin")
        self.assertEqual(s.SESSIONS, [])
        self.assertTrue(test_sync.FakeUniFi.logouts)
        with mock.patch.object(s.UniFiClassic, "known_clients", side_effect=s.ApiError("boom", 500)):
            self.refused(lambda _: self.uni(), None, "unifi.url", "UniFi: boom")
        said = "UniFi GET rest/user: HTTP 500"              # the script's own words: UniFi isn't named twice
        with mock.patch.object(s.UniFiClassic, "known_clients", side_effect=s.ApiError(said, 500)), \
                self.assertRaisesRegex(panel.Bad, f"^{said}$"):
            self.uni()
        with mock.patch.object(s.UniFiClassic, "known_clients", side_effect=s.ApiError("busy", 503)):
            self.refused(lambda _: self.uni(), None, "unifi.url", "try again in a few minutes")

    def test_another_site_is_looked_at_before_it_is_taken(self):
        self.refused(self.setup.site, {"site": "default"}, "", "Connect OPNsense and UniFi first")
        test_sync.FakeUniFi.sites_before = [("halle", "Halle")]         # the fake's key and admin may read only "default"
        self.uni()
        self.refused(self.setup.site, {"site": "lager"}, "", "No such site")
        for site, reads in (("halle", False), ("default", True)):
            self.setup.site({"site": site})
            got = self.setup.show()["unifi"]
            self.assertEqual((got["site"], got["reads_names"]), (site, reads))
        self.uni(key="", **ADMIN)
        self.assertEqual(self.setup.show()["unifi"]["site"], "default")
        before = len(test_sync.FakeUniFi.logouts)
        self.refused(self.setup.site, {"site": "halle"}, "unifi.password", "Site Admin")
        self.assertEqual((self.setup.show()["unifi"]["site"], len(test_sync.FakeUniFi.logouts), s.SESSIONS),
                         ("default", before + 1, []))


class Choices(Steps):
    def test_jobs_need_both_connections(self):
        for connect in (self.opn, self.uni):
            with self.subTest(only=connect.__name__):
                self.setup.opn, self.setup.unifi = {}, {}
                connect()
                self.refused(self.setup.what, {"vlans": True, "parents": ["igb1"]}, "", "Connect OPNsense and UniFi first")

    def test_the_cards_are_names_and_count_only_for_networks(self):
        self.opn()
        self.uni()
        for parents in (None, "igb1", [204], [""], ["  "], ["igb1\x07"]):
            with self.subTest(parents=parents):
                self.refused(self.setup.what, {"vlans": True, "parents": parents}, "", "Pick the cards")
        self.refused(self.setup.what, {"vlans": "false", "parents": []}, "", "Pick at least one")
        for jobs, cards in (({"vlans": True}, ["igb1"]), ({"names": True}, [])):
            self.setup.what(jobs | {"parents": [" igb1 ", "igb1"]})
            self.assertEqual(self.setup.show()["jobs"]["parents"], cards)

    def test_what_reads_names_needs_a_sign_in_that_can(self):
        test_sync.FakeUniFi.key_on_classic = False
        self.opn()
        self.uni()
        for job in ("names", "aliases"):
            with self.subTest(job=job):
                self.refused(self.setup.what, {job: True, "parents": []}, "admin", "local admin")
        self.setup.what({"vlans": True, "parents": ["igb1"]})
        ntfy = "https://ntfy.example.com/topic"
        self.refused(self.setup.tell, {"ntfy": ntfy, "joins": True}, "admin", "new devices need a local admin")
        for given in ({"ntfy": ntfy}, {"joins": True}):             # not asked for, or no address to tell it to: off
            self.setup.alerts = None
            self.setup.tell(given)
            self.assertFalse(self.setup.show()["alerts"]["joins"])

    def test_a_sign_in_that_cannot_read_names_takes_those_answers_along(self):
        test_sync.FakeUniFi.sites_before = [("halle", "Halle")]         # its names can't be read, those of "default" can
        for jobs, left in (({"names": True, "parents": []}, False), ({"aliases": True, "parents": []}, False),
                           ({"vlans": True, "parents": ["igb1"]}, True)):
            with self.subTest(jobs=jobs):
                self.opn()
                self.uni()
                self.setup.site({"site": "default"})
                self.setup.what(jobs)
                self.setup.tell({"ntfy": "https://ntfy.example.com/topic", "joins": True})
                kept = self.setup.show()
                self.setup.site({"site": "default"})
                self.assertEqual(self.setup.show(), kept)
                self.setup.site({"site": "halle"})
                got = self.setup.show()
                self.assertEqual(("jobs" in got, got["alerts"]["joins"], got["alerts"]["ntfy"]), (left, False, True))

    def test_alerts_need_both_connections(self):
        for opn, uni in ((False, False), (True, False), (False, True)):         # as after a restart of the panel
            with self.subTest(opn=opn, uni=uni):
                self.setup.opn, self.setup.unifi = {}, {}
                if opn:
                    self.opn()
                if uni:
                    self.uni()
                self.refused(self.setup.tell, {"ntfy": "https://ntfy.example.com/t", "joins": True}, "", "Connect OPNsense and UniFi first")
                self.assertIsNone(self.setup.alerts)

    def test_a_token_typed_with_a_new_address_is_taken(self):
        self.opn()
        self.uni()
        for topic in ("one", "two"):
            self.setup.tell({"ntfy": f"https://ntfy.example.com/{topic}", "token": f"tk_{topic}"})
            self.assertEqual(self.setup.alerts["token"], f"tk_{topic}")
        os.environ["NTFY_URL"] = "https://ntfy.example.com/threeX/"         # the same but for its end
        self.setup.tell({"ntfy": "https://ntfy.example.com/threeX", "token": "tk"})

    def test_a_token_alone_has_nowhere_to_go(self):
        self.opn()
        self.uni()
        self.refused(self.setup.tell, {"token": "tk_x"}, "alerts.ntfy_token", "needs the ntfy address")
        self.assertIsNone(self.setup.alerts)
        self.setup.tell({"ntfy": "https://ntfy.example.com/one"})
        self.assertEqual(self.setup.show()["alerts"], {"ntfy": True, "token": False, "joins": False, "hc": False})

    def test_the_same_address_typed_again_keeps_its_token(self):
        self.opn()
        self.uni()
        self.setup.tell({"ntfy": "https://ntfy.example.com/one", "token": "tk_x"})
        self.setup.tell({"ntfy": "https://ntfy.example.com/one", "token": ""})      # the page opens both
        self.assertEqual(self.setup.alerts["token"], "tk_x")
        self.setup.tell({"ntfy": "https://ntfy.example.com/one", "token": "tk_y"})
        self.assertEqual(self.setup.alerts["token"], "tk_y")
        self.setup.tell({"token": ""})                              # opened on its own: taken out
        self.assertEqual((self.setup.alerts["ntfy"], self.setup.alerts["token"]), ("https://ntfy.example.com/one", ""))
        self.setup.tell({"token": "tk_x"})
        self.setup.tell({"ntfy": "https://ntfy.example.com/two", "token": ""})      # another one: seen to be empty
        self.assertEqual(self.setup.alerts["token"], "")

    def test_answers_wait_for_one_that_is_being_taken(self):
        self.answered()
        for call, given in ((self.setup.what, {"names": True, "parents": []}), (self.setup.tell, {}), (self.setup.site, {"site": "default"}),
                            (self.setup.unifi_, {"url": self.u_url, "key": "key"}), (self.setup.finish, {}),
                            (self.setup.opnsense, {"url": self.o_url, "key": "k", "secret": "s"})):
            with self.setup.lock:
                thread = threading.Thread(target=call, args=(given,), daemon=True)
                thread.start()
                thread.join(0.1)
                self.assertTrue(thread.is_alive())
            thread.join(5)
            self.assertFalse(thread.is_alive())

    def test_a_token_does_not_go_to_a_new_address(self):
        self.opn()
        self.uni()
        self.setup.tell({"ntfy": "https://ntfy.example.com/one", "token": "tk_x"})
        self.refused(self.setup.tell, {"ntfy": "https://ntfy.example.com/two"}, "alerts.ntfy_token", "again")
        self.assertEqual(self.setup.alerts["ntfy"], "https://ntfy.example.com/one")
        self.setup.tell({"ntfy": ""})                               # none to go to
        self.assertEqual((self.setup.alerts["ntfy"], self.setup.alerts["token"]), ("", ""))
        self.setup.tell({"ntfy": "https://ntfy.example.com/two"})   # nor any to type again
        self.assertEqual(self.setup.alerts["ntfy"], "https://ntfy.example.com/two")


class Finish(Steps):
    def test_nothing_is_written_before_every_step_is_answered(self):
        self.answered()
        for part, empty in (("opn", {}), ("unifi", {}), ("jobs", {}), ("alerts", None)):
            with self.subTest(missing=part), mock.patch.object(self.setup, part, empty):
                self.refused(self.setup.finish, {}, "", "isn't complete")
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_nothing_is_kept_once_the_sign_in_is_over(self):
        # A server took its time to answer, or another step did, and the password was changed meanwhile.
        self.answered()
        self.setup.opn["cards"] = []                # what this step would keep is another
        its = [dict(self.setup.opn), dict(self.setup.unifi), dict(self.setup.jobs), dict(self.setup.alerts)]

        answered = []                               # the sign-in ends while the server is asked

        def over():
            if answered:
                raise panel.Bad("Sign in first.", status=401)

        def then(ask):
            def asked(*args):
                result = ask(*args)
                answered.append(True)
                return result
            return asked
        self.runner.check.side_effect = then(lambda *_: [{"lines": []}])
        kept = panel.STILL_IN.set(over)
        self.addCleanup(panel.STILL_IN.reset, kept)
        for name, step in (("opnsense", self.opn), ("unifi", lambda: self.uni(key="", **ADMIN)),
                           ("site", lambda: self.setup.site({"site": self.setup.unifi["site"]})),
                           ("jobs", lambda: self.setup.what({"names": True, "parents": []})),
                           ("alerts", lambda: self.setup.tell({"hc": "https://hc.example.com/x"})), ("dry", self.setup.dry),
                           ("finish", lambda: self.setup.finish({}))):
            with self.subTest(step=name), mock.patch.object(panel.sync, "parent_choices", then(panel.sync.parent_choices)), \
                    mock.patch.object(panel.Setup, "_reads_names", staticmethod(then(panel.Setup._reads_names))):
                answered[:] = [True] if name in ("jobs", "alerts", "finish") else []       # these ask no server
                self.refused(lambda _, step=step: step(), None, "", "Sign in first.", 401)
                self.assertEqual([self.setup.opn, self.setup.unifi, self.setup.jobs, self.setup.alerts], its)
        self.assertEqual(list(self.tmp.iterdir()), [])
        self.runner.ask.assert_not_called()

    def test_what_is_written(self):
        old = "# mine, für später\nPANEL_PORT=9443\n"
        panel.ENV_FILE.write_text(old, encoding="utf-8")
        panel.PAUSED.write_text("")
        self.answered()
        self.setup.finish({"apply": True})
        text = panel.ENV_FILE.read_text(encoding="utf-8")
        self.assertTrue(text.startswith(old), text)
        self.assertEqual(s.read_env_file(str(panel.ENV_FILE)), {
            "PANEL_PORT": "9443", "OPN_KEY": "k", "OPN_SECRET": "s", "UNIFI_API_KEY": "key", "SYNC_ARGS": "--apply"})
        self.assertEqual(panel.ENV_FILE.with_name("sync.env.panel.bak").read_text(encoding="utf-8"), old)
        self.assertEqual(stat.S_IMODE(panel.CONFIG.stat().st_mode), 0o644)
        self.assertNotIn("ntfy_token", tomllib.loads(panel.CONFIG.read_text()).get("alerts", {}))
        self.assertEqual((panel.PAUSED.exists(), self.setup.show()), (False, {}))

    def test_a_local_admin_alone_is_written_without_a_key(self):
        self.opn()
        self.uni(key="", **ADMIN)
        self.setup.what({"vlans": True, "parents": ["igb1"]})
        self.setup.tell({})
        self.setup.finish({})
        uni = tomllib.loads(panel.CONFIG.read_text())["unifi"]
        self.assertEqual((uni.get("api_key", ""), uni["username"], uni["password"]), ("", "env:UNIFI_USER", "env:UNIFI_PASS"))
        self.assertNotIn("UNIFI_API_KEY", s.read_env_file(str(panel.ENV_FILE)))

    def test_a_sync_env_that_cannot_be_written_leaves_no_config(self):
        self.answered()
        real = panel.write_file

        def write(path, *args, **kwargs):
            if path == panel.ENV_FILE:
                raise OSError("no space")
            real(path, *args, **kwargs)
        with mock.patch.object(panel, "write_file", write), self.assertRaises(OSError):
            self.setup.finish({})
        self.assertFalse(panel.CONFIG.exists())

    def test_a_config_that_cannot_be_written_leaves_sync_env_as_it_was(self):
        real = panel.write_file

        def write(path, *args, **kwargs):
            if path == panel.CONFIG:
                raise OSError("no space")
            real(path, *args, **kwargs)
        self.answered()
        for old in None, "OPN_KEY=mine\n":
            if old:
                panel.ENV_FILE.write_text(old)
            for _ in range(2):                              # tried again: the copy is still of the first one
                with mock.patch.object(panel, "write_file", write), self.assertRaises(OSError):
                    self.setup.finish({"apply": True})
            self.assertEqual(panel.ENV_FILE.read_text() if panel.ENV_FILE.exists() else None, old)
        self.assertEqual(panel.ENV_FILE.with_name("sync.env.panel.bak").read_text(), old)

    def test_the_site_picked_is_written(self):
        test_sync.FakeUniFi.sites_before = [("halle", "Halle")]
        self.opn()
        self.uni()
        self.setup.site({"site": "halle"})
        self.setup.what({"vlans": True, "parents": ["igb1"]})
        self.setup.tell({})
        self.setup.finish({})
        self.assertEqual(tomllib.loads(panel.CONFIG.read_text())["unifi"]["site"], "halle")

    def test_its_end_while_the_page_asks_for_the_answers(self):
        class Ends(dict):
            def __len__(its):                               # looked at: finish() empties the answers now
                self.setup.unifi, self.setup.alerts = {}, None
                return super().__len__()
        self.answered()
        want = self.setup.show()
        self.setup.unifi = Ends(self.setup.unifi)
        self.assertEqual(self.setup.show(), want)
        self.assertEqual(self.setup.show().keys() & {"unifi", "alerts"}, set())

    def test_the_clock_starts_no_run_before_the_one_asked_for(self):
        self.answered()
        self.runner.next, seen = 0, []
        real = panel.write_file
        with mock.patch.object(panel, "write_file", side_effect=lambda *a, **kw: seen.append(self.runner.next) or real(*a, **kw)):
            self.setup.finish({})
        self.assertGreater(seen[-1], time.time() + 30)      # config.toml is the last one written

    def test_the_alert_addresses_go_to_sync_env(self):
        urls = {"ntfy": "https://ntfy.example.com/topic", "hc": "https://hc.example.com/ping"}
        self.answered(token="tk_x", **urls)
        self.setup.finish({})
        self.assertIn("\n# Secrets for ", panel.ENV_FILE.read_text())        # a new file says what it is
        env = s.read_env_file(str(panel.ENV_FILE))
        self.assertEqual((env["NTFY_URL"], env["NTFY_TOKEN"], env["HC_URL"]), (urls["ntfy"], "tk_x", urls["hc"]))
        self.assertEqual(tomllib.loads(panel.CONFIG.read_text())["alerts"],
                         {"ntfy_url": "env:NTFY_URL", "ntfy_token": "env:NTFY_TOKEN", "healthchecks_url": "env:HC_URL"})

    def test_the_first_run_is_forced_only_with_changes_on(self):
        for given, asked, changes in (({"apply": True, "force": True}, "force", "on"), ({"apply": True}, "run", "on"),
                                      ({"force": True}, "run", "off")):
            with self.subTest(given=given):
                panel.CONFIG.unlink(missing_ok=True)
                self.answered()
                self.runner.ask.reset_mock()
                self.setup.finish(given)
                self.runner.ask.assert_called_with(asked)
                self.assertEqual(self.said[-1], f"panel: setup done, changes {changes}")

    def test_it_is_done_also_when_no_run_can_start(self):
        self.answered()
        self.runner.problem.return_value = "SYNC_INTERVAL must be a number"
        self.setup.finish({})
        self.assertTrue(panel.CONFIG.exists())
        self.assertFalse(self.runner.ask.called)

    def test_the_container_s_sync_args_decide(self):
        self.answered()
        for args, apply, stays in (("--apply", False, "on"), ("--only vlans", True, "off")):
            with self.subTest(args=args):
                os.environ["SYNC_ARGS"] = args
                self.refused(self.setup.finish, {"apply": apply}, "", f"changes stay {stays}. ")
        self.assertEqual(list(self.tmp.iterdir()), [])
        os.environ["SYNC_ARGS"] = "--apply"
        self.setup.finish({"apply": True})
        self.assertTrue(panel.CONFIG.exists())

    def test_a_sync_env_the_runs_refuse_ends_nothing(self):
        self.answered()
        panel.ENV_FILE.write_text("export A=1\n")
        self.refused(self.setup.finish, {}, "", "sync.env can't be read")
        self.assertEqual((panel.CONFIG.exists(), panel.ENV_FILE.read_text()), (False, "export A=1\n"))
        self.assertIn("opnsense", self.setup.show())                # to try again once it is right

    def test_the_dry_runs_notes_and_other_words_of_sync_args(self):
        self.answered()
        panel.ENV_FILE.write_text("SYNC_ARGS=--only vlans\n")
        result = {k: [] for k in ("kind", "why", "changes", "more", "limit", "lines", "not_done")} | {"notes": ["b"], "jobs": ["vlans"]}
        self.runner.check.return_value = [result | {"lines": ["ok    x", "note  a"]}, result | {"not_done": ["joins"]}]
        got = self.setup.dry()
        self.assertEqual((got["notes"], got["not_done"]), (["a", "b"], ["joins"]))  # --check's own notes too
        self.setup.what({"vlans": True, "names": True, "aliases": True, "parents": ["igb1"]})
        for only in "vlans", "names", "aliases":                            # --only leaves the others out: not compared
            self.runner.check.return_value = [result, result | {"jobs": [only]}]
            self.assertEqual(self.setup.dry()["not_done"], [job for job in ("vlans", "names", "aliases") if job != only])
        self.runner.check.return_value = [result | {"lines": ["note  a"], "notes": [], "jobs": []}]
        self.assertEqual(self.setup.dry()["notes"], ["a"])                  # it failed: the only one
        self.assertEqual(self.runner.check.call_args[0][2:], ("--check", ""))
        self.assertEqual(self.runner.check.call_args[0][1]["SYNC_ARGS"], "--only vlans")
        self.setup.finish({"apply": True})
        self.assertEqual(s.read_env_file(str(panel.ENV_FILE))["SYNC_ARGS"], "--apply --only vlans")

    def test_with_sync_args_on_the_container_sync_env_gets_the_answer(self):
        # Its own other words stay, the container's don't come in: so it still holds once the container's is gone.
        for args, apply, old, want in (("--app", True, "", "--apply"), ("--apply --only names", True, "--only vlans", "--apply --only vlans"),
                                       ("", False, "--apply --only vlans", "--only vlans"), ("--only names", False, "", "")):
            with self.subTest(args=args, old=old), mock.patch.dict(os.environ, {"SYNC_ARGS": args}):
                panel.ENV_FILE.write_text(f"SYNC_ARGS={old}\n")
                self.answered()
                self.setup.finish({"apply": apply})
                self.assertEqual(s.read_env_file(str(panel.ENV_FILE)).get("SYNC_ARGS", ""), want)
                panel.CONFIG.unlink()

    def test_a_config_made_meanwhile_is_left_alone(self):
        self.answered()
        panel.CONFIG.write_text("# mine\n")
        self.refused(self.setup.finish, {}, "", "change it in Advanced", 409)
        self.assertEqual((panel.CONFIG.read_text(), panel.ENV_FILE.exists()), ("# mine\n", False))


class State(Folder):
    def setUp(self):
        super().setUp()
        self.panel = panel.Panel()
        panel.CONFIG.write_text("[names]\nenabled = false\n")

    def test_each_kind_of_run_can_be_asked_for(self):
        for what in ("run", "dry", "apply", "force"):
            self.panel.run({"what": what})
            self.assertEqual(self.panel.runner.asked, what)
            self.panel.run({"what": what})              # again: the same one
            with self.assertRaisesRegex(panel.Bad, "A run is already waiting.") as bad:         # another isn't put in its place
                self.panel.run({"what": "dry" if what != "dry" else "run"})
            self.assertEqual((bad.exception.status, self.panel.runner.asked), (409, what))
            self.panel.runner.asked = ""
        with self.assertRaisesRegex(panel.Bad, "No such run"):
            self.panel.run({"what": "--force"})

    def test_the_state_tells_the_jobs_the_time_and_a_run_that_waits(self):
        state = self.panel.state(True)
        self.assertEqual((state["jobs"], state["problem"]),
                         ({job: s.job_enabled({"names": {"enabled": False}}, job) for job in s.JOBS}, ""))
        self.assertAlmostEqual(state["now"], time.time(), delta=5)
        self.assertFalse(state["running"])
        self.panel.run({"what": "dry"})
        self.assertEqual(self.panel.state(True)["running"], "dry")

    def test_a_config_that_cannot_be_read_is_told_on_the_page(self):
        for text in ("not toml [", "vlans = 5\n", "x = " + "[" * 5000 + "]" * 5000 + "\n"):
            with self.subTest(text=text):
                panel.CONFIG.write_text(text)
                state = self.panel.state(True)
                self.assertEqual((state["screen"], state["jobs"]), ("panel", {}))
                self.assertRegex(state["problem"], "can't be read" if "vlans" not in text else r"vlans must be a table \(\[vlans\]\)")

    def test_whether_the_runs_make_changes(self):
        for args, want in (("--apply", True), ("--only vlans", False), ("--apply --check", None), ("--aply", None)):
            with self.subTest(args=args), mock.patch.dict(os.environ, {"SYNC_ARGS": args}):
                self.assertIs(self.panel.state(True)["apply"], want)
        for more, want in ("", True), ("export A=1\n", None):               # the runs refuse this sync.env
            panel.ENV_FILE.write_text("SYNC_ARGS=--apply\n" + more)
            self.assertIs(self.panel.state(True)["apply"], want)

    def test_the_jobs_the_runs_are_kept_to(self):
        for args, want in (("", list(s.JOBS)), ("--only names,vlans --apply", ["vlans", "names"]), ("--nonsense", list(s.JOBS))):
            with self.subTest(args=args), mock.patch.dict(os.environ, {"SYNC_ARGS": args}):
                self.assertEqual([job for job in s.JOBS if job in self.panel.state(True)["only"]], want)

    def test_nobody_signed_in_gets_only_the_screen(self):
        panel.CONFIG.unlink()
        self.assertEqual(self.panel.state(False), {"screen": "password", "new": True})


class Web(Folder):
    def setUp(self):
        super().setUp()
        self.panel = panel.Panel()
        self.enterContext(mock.patch.multiple(panel.Handler, create=True, panel=self.panel, page=b"<p>page</p>", icon=b"<svg/>",
                                       policy="default-src 'none'"))

    def serve(self, dualstack=True):
        with loopback(dualstack):
            server = panel.Server(0, None)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.shutdown)
        self.server = server
        return server

    def connect(self):
        sock = socket.create_connection(("127.0.0.1", self.server.socket.getsockname()[1]), timeout=3)
        self.addCleanup(sock.close)
        return sock

    def send(self, request):
        """All it answers until it closes; b"": closed without a word."""
        sock, got = self.connect(), b""
        try:
            sock.sendall(request)
            while chunk := sock.recv(65536):
                got += chunk
        except ConnectionError:
            pass
        sock.close()
        return got

    def ask(self, method, path, body=b"", **headers):
        """(status, headers, body). A header given as None is left out."""
        if method == "POST":
            headers = {"Content_Type": "application/json", "Content_Length": str(len(body)), **headers}
        lines = [f"{method} {path} HTTP/1.0"] + [f"{k.replace('_', '-')}: {v}" for k, v in headers.items() if v is not None]
        head, _, answer = self.send("\r\n".join([*lines, "", ""]).encode() + body).partition(b"\r\n\r\n")
        rows = head.decode().split("\r\n")
        self.assertTrue(rows[0], f"no answer to {method} {path} {headers}")
        return int(rows[0].split()[1]), dict(row.split(": ", 1) for row in rows[1:]), answer

    def signed_in(self):
        self.enterContext(mock.patch.object(self.panel.door, "knows", return_value=True))

    def test_every_answer_carries_the_browsers_rules_and_names_no_software(self):
        self.serve()
        for method, path, status in (("GET", "/", 200), ("GET", "/?from=a", 200), ("GET", "/api/state?t=1", 200),
                                     ("GET", "/icon.svg", 200), ("GET", "/nothing", 404), ("POST", "/api/nothing", 401), ("PUT", "/", 501)):
            with self.subTest(path=path):
                got, headers, body = self.ask(method, path)
                self.assertEqual(got, status)
                self.assertEqual(headers["Server"].strip(), "panel")
                self.assertEqual({k: headers[k] for k in ("Cache-Control", "Content-Security-Policy", "X-Content-Type-Options",
                                                          "X-Frame-Options", "Referrer-Policy", "Content-Length")},
                                 {"Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'",
                                  "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                                  "Referrer-Policy": "no-referrer", "Content-Length": str(len(body))})
        self.assertEqual(json.loads(self.ask("GET", "/nothing")[2]), {"error": "Not here."})
        self.assertEqual(json.loads(self.ask("PUT", "/")[2]), {"error": "Not a request for this page."})

    def test_head_gets_the_headers_without_the_body(self):
        self.serve()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):               # nor is a request a line in the log
            status, headers, body = self.ask("HEAD", "/")
        self.assertEqual(err.getvalue(), "")
        self.assertEqual((status, headers["Content-Length"], body), (200, str(len(panel.Handler.page)), b""))
        self.assertEqual(headers["Content-Type"], "text/html; charset=utf-8")

    def test_a_post_is_known_by_its_kind_however_it_is_written(self):
        self.serve()
        for kind, status in (("application/json", 401), ("Application/JSON", 401), ("application/json ; charset=utf-8", 401),
                             ("application/json;charset=UTF-8", 401), ("text/plain", 403), (None, 403),
                             ("text/plain; x=application/json", 403)):
            with self.subTest(kind=kind):
                self.assertEqual(self.ask("POST", "/api/nothing", Content_Type=kind)[0], status)

    def test_a_sign_in_is_counted_by_the_connections_address(self):
        self.serve()
        for what, does in ("signin", "sign_in"), ("password", "set_password"):
            with self.subTest(what=what), mock.patch.object(self.panel.door, does, return_value="t") as done:
                self.ask("POST", "/api/" + what, b'{"password": "p"}', X_Forwarded_For="172.16.9.9")      # anyone can say that
                self.assertIn(done.call_args[0][-1], ("127.0.0.1", "::ffff:127.0.0.1"))

    def test_a_body_needs_a_length_that_is_not_too_long(self):
        self.serve()
        self.enterContext(mock.patch.object(panel, "MAX_BODY", 16))
        for length, body, status in (("x", b"", 413), ("-1", b"{}", 413), (None, b"", 413), ("1" * 5000, b"", 413),
                                     ("17", b"{" + b" " * 15 + b"}", 413), ("16", b"{" * 16, 401),
                                     ("0", b"", 401)):
            with self.subTest(length=length):
                self.assertEqual(self.ask("POST", "/api/nothing", body, Content_Length=length)[0], status)

    def test_a_connection_that_says_nothing_is_given_up(self):
        limits, handle = [], panel.Handler.handle

        def seen(handler):
            limits.append(handler.connection.gettimeout())
            handle(handler)
        self.serve()
        with mock.patch.object(panel.Handler, "handle", seen):
            self.ask("GET", "/")
        self.assertTrue(limits[0] and 0 < limits[0] <= 60, limits)
        with mock.patch.object(panel.Handler, "timeout", 0.1):      # half a request: closed without an answer
            half = b"POST /api/code HTTP/1.0\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n"
            self.assertEqual(self.send(half), b"")

    def test_what_goes_wrong_is_told_unless_the_connection_is_what_failed(self):
        self.serve()
        self.signed_in()
        long = "boom" + "x" * 100

        def fail(given):
            raise error
        self.panel.actions["boom"] = self.panel.actions[long] = fail
        for error, told in ((OSError(28, "No space left on device"), "No space left on device"),
                            (panel.sync.ApiError("OPNsense: no"), "OPNsense: no"),
                            (panel.sync.ConfigError("vlans: no"), "vlans: no")):
            with self.subTest(error=error):
                status, _, body = self.ask("POST", "/api/boom")
                self.assertEqual(status, 500)
                self.assertIn(told, json.loads(body)["error"])
        for error in ConnectionResetError(), TimeoutError(), ssl.SSLError("bad record"):
            with self.subTest(error=error):
                self.assertEqual(self.send(b"POST /api/boom HTTP/1.0\r\nContent-Type: application/json\r\n"
                                           b"Content-Length: 0\r\n\r\n"), b"")
        self.assertEqual(self.said, [])
        error = KeyError("typed-by-someone")                        # its text can hold what was typed: left out of both
        status, _, body = self.ask("POST", "/api/" + long)
        self.assertEqual((status, json.loads(body)), (500, {"error": "Unexpected error (KeyError)."}))
        self.assertEqual(self.said, [f"panel: unexpected KeyError in {('/api/' + long)[:60]!r}"])

    def test_an_error_outside_an_answer_is_logged_unless_the_connection_failed(self):
        server = self.serve()
        for error, said in ((ConnectionResetError(), []), (ssl.SSLError("bad"), []), (KeyError("typed"), ["panel: unexpected KeyError"])):
            with self.subTest(error=error):
                try:
                    raise error
                except (OSError, KeyError):
                    server.handle_error(None, None)
                self.assertEqual(self.said, said)

    def test_an_action_with_nothing_to_say_answers_an_object(self):
        self.serve()
        self.signed_in()
        status, _, body = self.ask("POST", "/api/pause", b'{"on": false}')
        self.assertEqual((status, body), (200, b"{}"))

    def test_a_refused_request_is_answered_only_once_its_body_is_in(self):
        # Else closing can reset the connection, and the answer is lost.
        self.serve()
        for origin, status in ("", b" 401 "), ("Origin: http://other.example.com\r\n", b" 403 "):
            with self.subTest(status=status):
                sock = self.connect()
                sock.sendall(f"POST /api/save HTTP/1.0\r\nContent-Type: application/json\r\n{origin}Content-Length: 2\r\n\r\n".encode())
                sock.settimeout(0.2)
                with self.assertRaises(TimeoutError):
                    sock.recv(65536)
                sock.sendall(b"{}")
                sock.settimeout(3)
                self.assertIn(status, sock.recv(65536))

    def test_a_check_whose_sign_in_ends_while_it_is_made_tells_nothing(self):
        self.serve()
        panel.CONFIG.write_text(CONFIG)
        panel.ENV_FILE.write_text(ENV)
        store = self.panel.door.store
        for ends in False, True:
            store.update(hash="h", signed_in={hashlib.sha256(b"t").hexdigest(): time.time() + 60})

            def check(*_, ends=ends):
                if ends:
                    store["signed_in"] = {}
                return [QUIET]
            with self.subTest(ends=ends), mock.patch.object(self.panel.runner, "check", check):
                status, _, body = self.ask("POST", "/api/check", b'{"values": {".max_changes": "5"}}', X_Panel_Session="t")
                self.assertEqual((status, "changes" in json.loads(body)), (401, False) if ends else (200, True))

    def test_before_a_sign_in_little_is_looked_into(self):
        self.serve()
        fits = b'{"password": "' + b"p" * (16 * 1024 - 16) + b'"}'
        self.assertEqual(len(fits), 16 * 1024)
        for what in "signin", "password", "code":
            self.assertIn(self.ask("POST", "/api/" + what, fits)[0], (200, 400, 403))
        with mock.patch.object(panel.json, "loads", side_effect=AssertionError("looked into")):
            for what in "signin", "password", "code":
                self.assertEqual(self.ask("POST", "/api/" + what, fits + b" ")[0], 413)
            self.assertEqual(self.ask("POST", "/api/save", b"[" * 200_000)[0], 401)
        self.signed_in()
        self.assertEqual(self.ask("POST", "/api/pause", b'{"on": false}' + b" " * 200_000)[0], 200)

    def test_a_sign_in_that_ends_while_the_body_is_on_its_way_is_over(self):
        # A new password ends them all: also what someone with an old one has begun to send.
        self.serve()
        read = panel.Handler._body

        def ends(handler, most):
            given = read(handler, most)
            self.panel.door.store["signed_in"] = {}
            return given
        for what in "pause", "signout", "nothing":
            with self.subTest(what=what), mock.patch.object(panel.Handler, "_body", ends):
                self.panel.door.store.update(hash="h", signed_in={hashlib.sha256(b"t").hexdigest(): time.time() + 60})
                self.assertTrue(self.panel.door.knows("t"))
                self.assertEqual(self.ask("POST", "/api/" + what, b'{"on": true}', X_Panel_Session="t")[0], 401)
        self.assertFalse(panel.PAUSED.exists())

    def test_a_save_whose_sign_in_ends_while_a_server_answers_is_not_kept(self):
        self.serve()
        panel.CONFIG.write_text(CONFIG)
        panel.ENV_FILE.write_text(ENV)
        self.panel.door.store.update(hash="h", signed_in={hashlib.sha256(b"t").hexdigest(): time.time() + 60})
        body = json.dumps({"values": {"unifi.url": "http://other.example.com", "unifi.api_key": "new"}}).encode()
        self.assertTrue(self.panel.door.knows("t"))

        def slow(server, url):
            self.panel.door.store["signed_in"] = {}
            return url
        with mock.patch.object(panel.sync, "https_address", slow):
            self.assertEqual(self.ask("POST", "/api/save", body, X_Panel_Session="t")[0], 401)
        self.assertEqual((panel.CONFIG.read_text(), panel.ENV_FILE.read_text()), (CONFIG, ENV))

    def test_the_headers_are_bounded_together(self):
        self.serve()
        start, line, end = b"GET / HTTP/1.0\r\n", b"X: " + b"a" * 1019 + b"\r\n", b"\r\n"
        self.assertEqual(len(line), 1024)
        last = b"X: " + b"a" * (1024 - 3 - 2 - len(end)) + b"\r\n"         # the first line isn't counted among them
        self.assertIn(b" 200 ", self.send(start + line * 63 + last + end))
        self.assertIn(b" 431 ", self.send(start + line * 64 + end))
        self.assertIn(b" 431 ", self.send(start + b"X: " + b"a" * 65000 + b"\r\n" + line + end))

    def test_plain_http_under_a_name_a_website_could_have(self):
        for origin, public in (("http://sync.example.com:8443", True), ("http://sync.example.com.", True), ("http://a.lan.example", True),
                               ("https://sync.example.com", False), ("http://172.16.0.1:8443", False), ("http://[2001:db8::1]:8443", False),
                               ("http://nas:8443", False), ("http://NAS.local", False), ("http://nas.home.arpa.", False),
                               *((f"http://nas.{end}", False) for end in ("lan", "home", "internal", "localdomain", "localhost")),
                               ("http://localhost", False), ("", False), ("http://[", True)):
            with self.subTest(origin=origin):
                self.assertEqual(panel.public_name(origin), public)
        self.serve()
        with mock.patch.object(panel.Handler, "_body", autospec=True, side_effect=panel.Handler._body) as read:
            for host, text in (("sync.example.com", "Open this page by its IP address or a name like nas or nas.local, or through an HTTPS proxy."),
                               ("nas.local", "Not from this page.")):
                status, _, body = self.ask("POST", "/api/signin", b"{}", Origin="http://sync.example.com", Host=host)
                self.assertEqual((status, json.loads(body)["error"]), (403, text))
        self.assertEqual(read.call_count, 2)        # each body, or the answer can get lost

    def test_the_setup_is_over_once_there_is_a_config(self):
        self.serve()
        self.signed_in()
        steps = [what for what in self.panel.actions if what.startswith("setup/")]
        self.assertEqual(len(steps), 7)
        panel.CONFIG.write_text(CONFIG)
        for what in steps:
            status, _, body = self.ask("POST", "/api/" + what, b'{"url": "https://u.example.com", "user": "a", "password": "b"}')
            self.assertEqual((what, status, json.loads(body)["error"]), (what, 409, "There is a config.toml now: change it in Advanced."))

    def test_it_listens_on_every_address_of_the_kinds_the_host_has(self):
        for dualstack, family, asked in ((True, socket.AF_INET6, "::"), (False, socket.AF_INET, "0.0.0.0")):
            with self.subTest(dualstack=dualstack):
                with mock.patch.object(socket, "getfqdn", side_effect=AssertionError("looked up")):        # it can take long
                    server = self.serve(dualstack)
                self.assertEqual((server.socket.family, Loopback.asked), (family, [asked]))
                self.assertEqual(self.ask("GET", "/")[0], 200)     # over IPv4, also where IPv6 sockets start IPv6-only

    def test_more_than_allowed_are_closed_at_once_and_a_place_comes_free_again(self):
        with mock.patch.object(panel, "MAX_AT_ONCE", 1):
            self.serve()
        silent = self.connect()
        for turned_away in range(2):
            self.assertEqual(self.send(b"GET / HTTP/1.0\r\n\r\n"), b"", turned_away)
        silent.close()
        for again in range(3):
            end = time.monotonic() + 2
            while not self.send(b"GET / HTTP/1.0\r\n\r\n"):
                self.assertLess(time.monotonic(), end, f"no place free, request {again}")
                time.sleep(0.01)

    def test_a_thread_that_cannot_start_takes_no_place(self):
        with mock.patch.object(panel, "MAX_AT_ONCE", 1):
            self.serve()
        with mock.patch.object(socketserver.ThreadingMixIn, "process_request", side_effect=RuntimeError("no thread")):
            self.assertEqual(self.send(b"GET / HTTP/1.0\r\n\r\n"), b"")
        self.assertEqual(self.ask("GET", "/")[0], 200)

    def test_leaving_does_not_wait_for_an_open_connection(self):
        self.enterContext(mock.patch.object(panel.Handler, "timeout", 3))
        server = self.serve()
        self.connect()
        self.ask("GET", "/")                                        # so the silent one before it is being served
        server.shutdown()
        closing = threading.Thread(target=server.server_close, daemon=True)
        closing.start()
        closing.join(1)
        self.assertFalse(closing.is_alive())


class Address(unittest.TestCase):
    def test_the_address_towards_others_is_found_without_sending_anything(self):
        both = {socket.AF_INET: ADDRESS, socket.AF_INET6: "2001:db8::5%eth0"}
        for up, want in ((both, ADDRESS), ({socket.AF_INET6: both[socket.AF_INET6]}, "2001:db8::5"), ({}, "127.0.0.1")):
            class Way:
                to = None

                def __init__(way, family, kind):
                    self.assertEqual(kind, socket.SOCK_DGRAM)       # UDP: connecting sends nothing
                    way.family = family

                def __enter__(way):
                    return way

                def __exit__(way, *exc):
                    return None

                def connect(way, address, up=up):
                    self.assertEqual(ipaddress.ip_address(address[0]).version, 4 if way.family == socket.AF_INET else 6)    # no name
                    if way.family not in up:
                        raise OSError("no route")
                    way.to = address

                def getsockname(way, up=up):
                    return (up[way.family] if way.to else "0.0.0.0", 40000)
            with self.subTest(want=want), mock.patch.object(socket, "socket", Way):
                self.assertEqual(panel.own_address(), want)


def fake_openssl(code=0):
    """Writes what it is asked to as any program does (the umask alone decides who reads it), then ends with code."""
    def run(cmd, **kw):
        for option in "-keyout", "-out":
            if option in cmd:
                Path(cmd[cmd.index(option) + 1]).write_text(option)
        return subprocess.CompletedProcess(cmd, code)
    return run


def hung_openssl(cmd, **kw):
    if not kw.get("timeout"):
        raise AssertionError("an openssl that never ends would hold the panel for good")
    raise subprocess.TimeoutExpired(cmd, kw["timeout"])


class Certificate(Folder):
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(socket, "gethostname", return_value="halle"))

    def test_it_names_the_product_the_host_and_its_address(self):
        for host, name in (("halle_1.example.com,x", "halle1.example.comx"), ("___", "localhost"), ("h" * 70, "h" * 63)):
            with self.subTest(host=host), mock.patch.object(socket, "gethostname", return_value=host):
                panel.CERT.unlink(missing_ok=True)
                panel.KEY.unlink(missing_ok=True)
                panel.certificate(panel.Door())
                made = ssl._ssl._test_decode_cert(str(panel.CERT))
                self.assertEqual(made["subject"], ((("commonName", "unifi-opnsense-sync"),),))
                self.assertEqual(made["subjectAltName"], (("DNS", name), ("IP Address", ADDRESS)))

    def test_openssl_says_nothing_in_the_log(self):
        door = panel.Door()
        with tempfile.TemporaryFile() as out:
            sys.stdout.flush()
            sys.stderr.flush()
            kept = os.dup(1), os.dup(2)
            try:
                os.dup2(out.fileno(), 1)
                os.dup2(out.fileno(), 2)
                panel.certificate(door)                             # makes one
                panel.certificate(door)                             # asks whether it ends soon
            finally:
                for fd, old in enumerate(kept, 1):
                    os.dup2(old, fd)
                    os.close(old)
            out.seek(0)
            self.assertEqual(out.read(), b"")

    def test_it_is_made_in_config_and_the_key_is_for_its_owner_alone(self):
        self.addCleanup(os.umask, os.umask(0o022))
        moved, replace = [], os.replace

        def move(source, target):
            moved.append((Path(source).parent, Path(target)))
            replace(source, target)
        with mock.patch.object(subprocess, "run", fake_openssl()), mock.patch.object(os, "replace", move):
            panel.certificate(panel.Door())
        self.assertEqual(stat.S_IMODE(panel.KEY.stat().st_mode), 0o600)
        for folder, target in moved:                                # one cut short there: the next start clears it
            if target in (panel.CERT, panel.KEY):
                self.assertEqual((folder.parent, folder.name.startswith(panel.UNDONE)), (self.tmp, True))
        self.assertLessEqual({panel.CERT, panel.KEY}, {target for _, target in moved})

    def test_someones_own_is_left_and_half_of_it_is_refused(self):
        door = panel.Door()
        for there in (panel.CERT,), (panel.KEY,), (panel.CERT, panel.KEY):
            with self.subTest(there=[p.name for p in there]):
                for path in panel.CERT, panel.KEY:
                    path.unlink(missing_ok=True)
                for path in there:
                    path.write_text("own")
                if len(there) == 2:
                    panel.certificate(door)
                else:
                    with self.assertRaisesRegex(OSError, "panel.crt and panel.key go together"):
                        panel.certificate(door)
                self.assertEqual([p.read_text() for p in there], ["own"] * len(there))
                self.assertEqual({p for p in self.tmp.iterdir()}, set(there))
        for path in panel.CERT, panel.KEY:                  # links to a place that isn't there now
            path.unlink()
            path.symlink_to(self.tmp / "gone" / path.name)
        with self.assertRaisesRegex(OSError, "panel.crt and panel.key go together"):
            panel.certificate(door)
        self.assertEqual([p.is_symlink() for p in (panel.CERT, panel.KEY)], [True, True])

    def test_when_openssl_fails_nothing_is_put_in_place(self):
        door = panel.Door()
        with mock.patch.object(subprocess, "run", fake_openssl(1)), self.assertRaisesRegex(OSError, "made no certificate"):
            panel.certificate(door)
        self.assertEqual(list(self.tmp.iterdir()), [])
        failed = subprocess.CompletedProcess([], 1, b"", b"first\nno room \xff left\n")
        with mock.patch.object(subprocess, "run", return_value=failed), self.assertRaises(OSError):
            panel.certificate(door)
        self.assertEqual(self.said, ["panel: openssl: no room \ufffd left"])
        self.said.clear()
        real = subprocess.run
        with mock.patch.object(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a, real(*a, **kw).returncode, b"", b"...")):
            panel.certificate(door)
        self.assertEqual(self.said, [])                     # what it says when all is well isn't
        made = panel.CERT.read_bytes(), panel.KEY.read_bytes()

        def no_new(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 1, b"", b"") if cmd[1] == "req" else real(cmd, **kw)
        with mock.patch.object(panel, "CERT_RENEW", panel.CERT_DAYS + 1), mock.patch.object(subprocess, "run", no_new), \
                self.assertRaisesRegex(OSError, "made no certificate"):
            panel.certificate(door)                         # a renewal that fails leaves the pair in use
        self.assertEqual((panel.CERT.read_bytes(), panel.KEY.read_bytes()), made)

    def test_it_is_on_disk_before_it_counts(self):
        synced, moved, fsync, replace = set(), [], os.fsync, os.replace

        def move(source, target):
            if target in (panel.CERT, panel.KEY):
                self.assertIn(os.stat(source).st_ino, synced)
                moved.append(target)
            replace(source, target)
        with mock.patch.object(panel.os, "fsync", lambda fd: synced.add(os.fstat(fd).st_ino) or fsync(fd)), \
                mock.patch.object(panel.os, "replace", move):
            panel.certificate(panel.Door())
        self.assertEqual(moved, [panel.CERT, panel.KEY])

    def test_a_key_put_beside_its_own_certificate_is_left(self):
        door = panel.Door()
        panel.certificate(door)
        made = panel.CERT.read_bytes()
        panel.KEY.write_text("own")
        with mock.patch.object(panel, "CERT_RENEW", panel.CERT_DAYS + 1):
            panel.certificate(door)
        self.assertEqual((panel.CERT.read_bytes(), panel.KEY.read_text()), (made, "own"))
        with self.assertRaisesRegex(OSError, "panel.crt and panel.key can't be used"):
            panel.load_pair()

    def test_its_own_is_still_known_after_a_restart(self):
        panel.certificate(panel.Door())
        made = panel.CERT.read_bytes()
        with mock.patch.object(panel, "CERT_RENEW", panel.CERT_DAYS + 1):   # it ends soon
            panel.certificate(panel.Door())
        self.assertNotEqual(panel.CERT.read_bytes(), made)

    def test_its_own_certificate_is_not_longer_than_browsers_take(self):
        panel.certificate(panel.Door())
        cert = ssl._ssl._test_decode_cert(str(panel.CERT))
        lasts = ssl.cert_time_to_seconds(cert["notAfter"]) - ssl.cert_time_to_seconds(cert["notBefore"])
        self.assertLessEqual(lasts, 825 * 86400)

    def test_one_cut_short_anywhere_is_made_again_by_the_next_start(self):
        replace, unlink = os.replace, Path.unlink
        for renewed in False, True:
            for at in range(1, 7):
                steps = []

                def step(real, *args, steps=steps, at=at, **kw):
                    steps.append(real)
                    if len(steps) >= at:
                        raise KeyboardInterrupt
                    return real(*args, **kw)
                with self.subTest(renewed=renewed, at=at):
                    for path in panel.CERT, panel.KEY, panel.STORE:
                        path.unlink(missing_ok=True)
                    if renewed:
                        panel.certificate(panel.Door())
                    with mock.patch.object(panel, "CERT_RENEW", panel.CERT_DAYS + 1), \
                            mock.patch.object(os, "replace", lambda *a, step=step: step(replace, *a)), \
                            mock.patch.object(Path, "unlink", lambda *a, step=step, **kw: step(unlink, *a, **kw)), \
                            contextlib.suppress(KeyboardInterrupt):
                        panel.certificate(panel.Door())
                    door = panel.Door()
                    panel.certificate(door)
                    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(panel.CERT, panel.KEY)     # a pair
                    self.assertEqual(door.store["certificate"], panel.fingerprint(panel.CERT))          # known as ours
            self.assertEqual(len(steps), 5)                         # the last one wasn't cut

    def test_a_running_panel_takes_a_changed_one_and_outlives_one_it_cannot(self):
        panel.CERT.write_text("first")
        server, holder, used, new = mock.Mock(context="own"), mock.Mock(), [], [mock.Mock(), mock.Mock()]
        hours = iter([None, "second", None, OSError("disk full"), subprocess.TimeoutExpired("openssl", 60), "third"])
        now = [None]

        def wait(seconds):
            self.assertEqual(seconds, 3600)
            used.append(server.context)
            now[0] = next(hours, "stop")
            return now[0] == "stop"

        def certificate(door):
            if isinstance(now[0], Exception):
                raise now[0]
            if now[0]:
                panel.CERT.write_text(now[0])
        holder.runner.stopping.wait = wait
        with mock.patch.object(panel, "certificate", certificate), mock.patch.object(ssl, "SSLContext", side_effect=new):
            panel.keep_certificate(holder, server)
        self.assertEqual(used, ["own"] * 2 + new[:1] * 4 + new[1:])         # an unchanged one isn't read again
        for context in new:
            self.assertEqual(context.load_cert_chain.call_args_list, [mock.call(panel.CERT, panel.KEY, password="")])
        self.assertEqual([line.partition(": ")[2].partition(":")[0] for line in self.said], ["certificate not changed"] * 2)

    def test_a_pair_that_does_not_fit_leaves_the_one_in_use_and_is_tried_again(self):
        panel.certificate(panel.Door())
        first, server, holder, used = (panel.CERT.read_text(), panel.KEY.read_text()), mock.Mock(context="own"), mock.Mock(), []
        panel.CERT.unlink()
        panel.KEY.unlink()
        panel.certificate(panel.Door())
        put = iter(zip((panel.CERT, panel.KEY), first))             # the certificate an hour before its key
        holder.runner.stopping.wait = lambda seconds: used.append(server.context) or len(used) > 2
        with mock.patch.object(panel, "certificate", lambda door: Path.write_text(*next(put))):
            panel.keep_certificate(holder, server)
        self.assertEqual(used[:2], ["own"] * 2)
        self.assertIsInstance(used[2], ssl.SSLContext)
        self.assertEqual([line.partition(": ")[2].partition(":")[0] for line in self.said], ["certificate not changed"])

    def test_a_running_panel_serves_a_new_one_whatever_its_key_is(self):
        panel.certificate(panel.Door())                             # its own: an ECDSA one
        context = panel.load_pair()
        with loopback():
            server = panel.Server(0, context)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.shutdown)
        holder, hours = mock.Mock(), iter([False, True])
        holder.runner.stopping.wait = lambda seconds: next(hours)

        def served():
            got = ssl.get_server_certificate(("127.0.0.1", server.socket.getsockname()[1]), timeout=5)
            return ssl.PEM_cert_to_DER_cert(got) == ssl.PEM_cert_to_DER_cert(panel.CERT.read_text())
        self.assertTrue(served())

        def rsa(door):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=halle", "-keyout", panel.KEY,
                            "-out", panel.CERT], check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
        with mock.patch.object(panel, "certificate", rsa):
            panel.keep_certificate(holder, server)
        self.assertTrue(served())


class Start(Folder):
    """main(), with the runs' loop replaced."""

    def setUp(self):
        super().setUp()
        for sig in signal.SIGTERM, signal.SIGINT:
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))
        mask = os.umask(0o022)
        self.addCleanup(os.umask, mask)
        self.ran, self.kept = [], []
        self.enterContext(mock.patch.object(socket, "gethostname", return_value="halle"))
        self.enterContext(mock.patch.object(panel.Runner, "loop", lambda runner: self.loop()))
        self.enterContext(mock.patch.object(panel, "keep_certificate",
                                     lambda its, server: self.kept.append((its, server.context, threading.current_thread().daemon))))

    def loop(self):
        for thread in set(threading.enumerate()) - self.before:     # what main started has had its turn
            thread.join(1)
        self.ran.append(True)

    def main(self, *argv, **env):
        os.environ.update(env)
        self.before = set(threading.enumerate())
        return panel.main(list(argv))

    def fake_server(self):
        made, test = [], self

        class Fake:
            def __init__(fake, port, context):
                made.append((port, context))
                fake.context = context

            def serve_forever(fake):
                test.serving = threading.current_thread().daemon

            def shutdown(fake):
                pass
            server_close = shutdown
        self.enterContext(mock.patch.object(panel, "Server", Fake))
        return made

    def test_asked_whether_it_is_wanted(self):
        self.assertEqual((self.main("--wanted"), self.main("--wanted", PANEL="off"), self.ran), (0, 1, []))
        panel.CONFIG.write_text("")
        self.assertEqual((self.main("--wanted", PANEL="enabled"), self.said), (1, []))
        self.assertEqual((self.main("--wanted", "--say", PANEL="enabled"), self.said), (1, ["panel: PANEL must be on or off: ignored"]))
        self.said.clear()
        self.assertEqual((self.main("--wanted", "--say", PANEL="off"), self.main("--wanted", "--say", PANEL=" "), self.said), (1, 1, []))
        panel.CONFIG.unlink()
        self.assertEqual((self.main("--wanted", "--say", PANEL="enabled"), self.said), (0, []))     # the panel itself says it

    def test_the_port(self):
        made = self.fake_server()
        for port in "x", "-1", "0", "65536":
            with self.subTest(port=port):
                self.said.clear()
                self.assertEqual(self.main(PANEL_HTTP="on", PANEL_PORT=port), 1)
                self.assertEqual((self.said, made), (["panel: PANEL_PORT must be a port number"], []))
        for port, want in (("1", 1), ("65535", 65535), ("", 8443), (" 9443 ", 9443)):
            with self.subTest(port=port):
                self.assertEqual(self.main(PANEL_HTTP="on", PANEL_PORT=port), 0)
                self.assertEqual(made.pop()[0], want)

    def test_it_says_where_it_is_and_keeps_its_certificate_only_with_one(self):
        made = self.fake_server()
        for plain, config, scheme in (("on", False, "http"), ("", True, "https")):
            with self.subTest(plain=plain):
                self.said.clear()
                self.kept.clear()
                self.serving = None
                if config:
                    panel.CONFIG.write_text("")
                self.assertEqual(self.main(PANEL_HTTP=plain), 0)
                context = made.pop()[1]
                told = f"Panel: {scheme}://{ADDRESS}:8443 (or this host's address, where the container's port is published)"
                self.assertIn(told, self.said)
                self.assertEqual([line for line in self.said if line.startswith("No config.toml")], [] if config else [
                    "No config.toml in /config yet. Set it up in the panel, or with: /app/entrypoint.sh --setup"])
                # Both threads end with the process: left alone they would hold it, and the runs with it.
                self.assertTrue(self.serving)
                self.assertEqual([(got, daemon) for _, got, daemon in self.kept], [(context, True)] if context else [])
                self.assertEqual(context is None, scheme == "http")

    def test_an_ipv6_address_is_written_as_browsers_take_it(self):
        self.fake_server()
        with mock.patch.object(panel, "own_address", return_value="2001:db8::5"):
            self.main(PANEL_HTTP="on")
        self.assertIn("Panel: http://[2001:db8::5]:8443 (or", " ".join(self.said))

    def test_a_renewal_that_fails_does_not_stop_the_start(self):
        panel.certificate(panel.Door())
        made, real = self.fake_server(), subprocess.run

        def no_new(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 1, b"", b"") if cmd[1] == "req" else real(cmd, **kw)
        for run, words in (no_new, "openssl made no certificate"), (hung_openssl, "timed out"):
            with self.subTest(words=words), mock.patch.object(panel, "CERT_RENEW", panel.CERT_DAYS + 1), \
                    mock.patch.object(subprocess, "run", run):
                self.said.clear()
                made.clear()
                self.assertEqual(self.main(), 0)
                self.assertRegex(" ".join(self.said), f"panel: certificate not changed: .*{words}")
                self.assertEqual(len(made), 1)

    def test_what_a_request_is_at_when_it_leaves_is_waited_for(self):
        # Its thread would end with the process: a check's copy of config.toml stays, or one of a save's two files is the old one.
        self.fake_server()
        for case, stopped, waits in (("check", True, True), ("save", True, True), ("save", False, True), ("check", False, False)):
            done = []

            def loop(runner, case=case, stopped=stopped, done=done):
                lock = runner.one if case == "check" else panel.WRITING

                def request():
                    with lock:
                        held.set()
                        time.sleep(0.3)
                        done.append(True)
                held = threading.Event()
                self.request = threading.Thread(target=request, daemon=True)
                self.request.start()
                held.wait(5)
                if stopped:
                    signal.raise_signal(signal.SIGTERM)
            with self.subTest(case=case, stopped=stopped), mock.patch.object(panel.Runner, "loop", loop):
                self.assertEqual((self.main(PANEL_HTTP="on"), bool(done)), (143 if stopped else 0, waits))
            self.request.join(5)

    def test_both_files_are_written_under_that_lock(self):
        locked = []
        with mock.patch.object(panel, "write_file", lambda *args, **kwargs: locked.append(panel.WRITING.locked())):
            panel.write_both("A=1\n", "", 0o644)
        self.assertEqual((locked, panel.WRITING.locked()), ([True, True], False))

    def test_settings_it_cannot_use_are_said(self):
        self.fake_server()
        panel.ENV_FILE.write_text("export A=1\n")
        for name, other in (("PANEL", "PANEL_HTTP"), ("PANEL_HTTP", "PANEL")):
            with self.subTest(name=name):
                self.said.clear()
                self.assertEqual(self.main(**{name: "maybe", other: " "}), 0)
                self.assertEqual([line for line in self.said if "ignored" in line], [f"panel: {name} must be on or off: ignored"])
                self.assertEqual(len([line for line in self.said if "sync.env can't be read" in line]), 1)

    def test_a_key_with_a_passphrase_is_refused_not_asked_for(self):
        self.fake_server()
        with mock.patch.object(panel, "certificate"), mock.patch.object(ssl, "SSLContext") as context:
            context.return_value.load_cert_chain.side_effect = ssl.SSLError("bad decrypt")
            self.assertEqual(self.main(), 1)
        self.assertIn("without a passphrase", self.said[-1])
        self.assertEqual(context().load_cert_chain.call_args, mock.call(panel.CERT, panel.KEY, password=""))

    def test_it_says_when_it_goes_off(self):
        self.fake_server()
        self.main(PANEL_HTTP="on")
        self.assertTrue(self.said[-1].startswith("The panel is off: "), self.said)
        self.said.clear()
        self.loop = lambda: (signal.raise_signal(signal.SIGTERM), time.sleep(0.05))
        self.assertEqual(self.main(PANEL_HTTP="on"), 143)
        self.assertFalse(self.said[-1].startswith("The panel is off"), self.said)

    def test_what_keeps_it_from_starting_is_said(self):
        for case, patcher, words in (
                ("half a pair", None, "panel.crt and panel.key go together"),
                ("the other half", None, "panel.crt and panel.key go together"),
                ("openssl hangs", mock.patch.object(subprocess, "run", hung_openssl), "timed out"),
                ("port taken", mock.patch.object(panel, "Server", side_effect=OSError("Address already in use")),
                 "port 8443 (PANEL_PORT): Address already in use")):
            with self.subTest(case=case), patcher or contextlib.nullcontext():
                for path in panel.CERT, panel.KEY:
                    path.unlink(missing_ok=True)
                if not patcher:
                    (panel.CERT if case == "half a pair" else panel.KEY).write_text("own")
                self.said.clear()
                self.assertEqual(self.main(PANEL_HTTP="on" if case == "port taken" else ""), 1)
                self.assertTrue(self.said[0].startswith("panel: it can't start: "), self.said)
                self.assertIn(words, self.said[0])
                self.assertEqual(self.ran, [])

    def test_what_a_cut_short_one_left_is_cleared_and_never_stops_the_start(self):
        half, folder, stuck = (self.tmp / (panel.UNDONE + name) for name in ("file", "folder", "stuck"))
        half.write_text("x")
        for path in folder, stuck:
            path.mkdir()
            (path / "key").write_text("x")
        stuck.chmod(0o500)                                          # what is in it can't be removed
        self.addCleanup(stuck.chmod, 0o700)
        kept, unlink = self.tmp / (panel.UNDONE + "kept"), Path.unlink
        kept.write_text("x")

        def refuse(path, *args, **kwargs):
            if path == kept:
                raise PermissionError(path)
            unlink(path, *args, **kwargs)
        with mock.patch.object(Path, "unlink", refuse):
            self.assertEqual(self.main(PANEL_PORT="x"), 1)
        self.assertEqual(self.said, ["panel: PANEL_PORT must be a port number"])        # got as far as that
        self.assertEqual((half.exists(), folder.exists()), (False, False))

    def test_when_it_leaves_it_leaves_nothing_listening(self):
        port, answers, started = free_port(), [], []

        def loop():
            started.extend(set(threading.enumerate()) - self.before)
            with socket.create_connection(("127.0.0.1", port), timeout=3) as conn:
                conn.sendall(b"GET /api/state HTTP/1.0\r\n\r\n")
                answers.append(conn.recv(64))
        self.loop = loop
        real, servers = panel.Server, []

        def kept(*args):
            servers.append(real(*args))
            return servers[-1]
        with loopback(), mock.patch.object(panel, "Server", kept):
            self.assertEqual(self.main(PANEL_HTTP="on", PANEL_PORT=str(port)), 0)
        self.assertEqual(servers[0].socket.fileno(), -1)
        self.assertTrue(answers[0].startswith(b"HTTP/1.0 200"), answers)
        for thread in started:
            thread.join(2)
            self.assertFalse(thread.is_alive(), thread.name)
        with self.assertRaises(ConnectionError):
            socket.create_connection(("127.0.0.1", port), timeout=1).close()


class PanelTest(test_sync.FakeServers):
    def setUp(self):
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.config = self.tmp / "config"
        self.config.mkdir()
        self.port, self.session, self.proc = free_port(), "", None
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
            # An answer: the code is printed and the signals are taken (both come before the server's thread).
            conn = (http.client.HTTPSConnection("127.0.0.1", self.port, timeout=20, context=ssl._create_unverified_context())
                    if env.get("PANEL_HTTP") == "" else http.client.HTTPConnection("127.0.0.1", self.port, timeout=20))
            conn.request("GET", "/")
            conn.getresponse().read()
            conn.close()

    def stop(self, sig=signal.SIGTERM):
        if self.proc:
            self.proc.send_signal(sig)
            try:
                rc = self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                raise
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
        """(status, JSON) of one request, with the sign-in it has."""
        conn = (http.client.HTTPSConnection("127.0.0.1", self.port, timeout=60, context=self.tls_context) if self.tls_context
                else http.client.HTTPConnection("127.0.0.1", self.port, timeout=60))
        try:
            headers = {k.replace("_", "-"): v for k, v in headers.items() if v is not None}
            if self.session:
                headers.setdefault("X-Panel-Session", self.session)
            if body is not None:
                headers.setdefault("Content-Type", "application/json")
            conn.request(method or ("GET" if body is None else "POST"), path,
                         json.dumps(body) if isinstance(body, dict) else body, headers)
            answer = conn.getresponse()
            self.headers = answer.headers
            raw = answer.read().decode()
        finally:
            conn.close()
        self.assertNotIn("Set-Cookie", self.headers)         # every app on this host would get it
        self.answers = getattr(self, "answers", "") + raw
        data = json.loads(raw) if "json" in self.headers["Content-Type"] else raw
        if answer.status == 200 and path in ("/api/signin", "/api/password"):
            self.session = data["session"]
        elif answer.status == 200 and path == "/api/signout":
            self.session = ""
        return answer.status, data

    def do(self, what, /, **body):
        status, data = self.ask("/api/" + what, body)
        self.assertEqual(status, 200, (what, data, self.logged()))
        return data

    def refused(self, what, field, text, status=400, /, **body):
        got = self.ask("/api/" + what, body)
        self.assertEqual((got[0], got[1]["field"]), (status, field), got)
        self.assertIn(text, got[1]["error"])

    def code(self):
        return re.findall(r"panel's password: ([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}) \(", self.logged())[-1]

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

    def last(self, after=0):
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
        with mock.patch.multiple(panel, STORE=self.tmp / "a", HISTORY=self.tmp / "b"):
            actions = panel.Panel().actions
        self.assertGreater(len(actions), 10)
        for path in actions:
            self.assertEqual(self.ask("/api/" + path, {})[0], 401, path)
        self.refused("code", "code", "Use that one", 429)
        self.refused("password", "password", "At least 12", code=self.code(), password="short")
        for _ in range(20):
            self.refused("password", "code", "Wrong code", code="AAAA-AAAA-AAAA", password=PASSWORD)
        self.assertEqual(self.logged().count("panel's password:"), 1)
        self.do("password", code=self.code(), password=PASSWORD)
        self.refused("code", "code", "Wait a minute", 429)

    def test_password_and_sessions(self):
        self.write()
        self.start()
        self.do("password", code=self.code().lower().replace("-", " "), password=PASSWORD)
        self.assertRegex(self.session, r"^[\w-]{43}$")
        self.assertEqual(self.state()["screen"], "panel")
        store = self.config / "panel.json"
        self.assertEqual(stat.S_IMODE(store.stat().st_mode), 0o600)
        self.assertNotIn(PASSWORD, store.read_text())
        self.assertNotIn(self.session, store.read_text())
        first, self.session = self.session, ""
        self.assertEqual(self.state()["screen"], "signin")
        self.refused("password", "code", "no longer valid", code=self.code(), password=PASSWORD)      # used once
        for _ in range(panel.SLOW_AFTER):
            self.refused("signin", "password", "Wrong password", 403, password="wrong")
        self.refused("signin", "password", "Too many", 429, password=PASSWORD)
        self.assertEqual(self.stop(signal.SIGINT), 143)
        self.start()
        self.assertNotIn("panel's password:", self.logged().rpartition("Panel: http")[2])
        self.refused("signin", "password", "Wrong password", 403, password=5)
        self.do("signin", password=PASSWORD)
        second = self.session
        self.do("signout")
        for session, screen in ((second, "signin"), (first, "panel"), ("x", "signin"), ("x" + first, "signin"), (first + "x", "signin")):
            self.session = session
            self.assertEqual(self.state()["screen"], screen)
        self.session = ""
        for name in "panel", "__Host-panel":        # a cookie, which other apps on this host would get too, is no sign-in
            self.assertEqual(self.ask("/api/state", Cookie=f"{name}={first}")[1]["screen"], "signin")
            self.assertEqual(self.ask("/api/pause", {"on": True}, Cookie=f"{name}={first}")[0], 401)
        # Forgotten: a new code, a new password; the old sessions end.
        self.do("code")
        self.do("password", code=self.code(), password=PASSWORD + "2")
        self.session = first
        self.assertEqual(self.state()["screen"], "signin")
        self.refused("signin", "password", "Wrong password", 403, password=PASSWORD)

    def test_requests_from_elsewhere(self):
        self.write()
        self.signed_in()
        host = f"127.0.0.1:{self.port}"
        ok = {"Origin": f"http://{host}", "Sec_Fetch_Site": "same-origin"}
        for headers, status in ((ok, 200), ({}, 200), ({**ok, "Origin": "https://127.0.0.1"}, 200),
                                ({"Origin": "https://sync.example.com", "X_Forwarded_Host": "sync.example.com"}, 200),
                                ({"Origin": f"http://localhost:{self.port}", "Host": f"localhost:{self.port}"}, 200),
                                # A website whose name now points here:
                                ({"Origin": f"http://evil.example:{self.port}", "Host": f"evil.example:{self.port}"}, 403),
                                # One that can't be read:
                                ({"Origin": "http://[", "Host": "["}, 403),
                                ({**ok, "Origin": "https://evil.example"}, 403), ({"Origin": "null"}, 403),
                                ({"Origin": "null", "X_Forwarded_Host": "null"}, 403),
                                ({"Sec_Fetch_Site": "cross-site"}, 403), ({"Sec_Fetch_Site": "same-site"}, 403),
                                ({**ok, "Content_Type": "text/plain"}, 403),
                                ({**ok, "Content_Type": "application/x-www-form-urlencoded"}, 403)):
            with self.subTest(headers=headers):
                self.assertEqual(self.ask("/api/pause", {"on": True}, **headers)[0], status)
        for body, status in (("[]", 400), ("{", 400), ("[" * 100000, 400)):
            self.assertEqual(self.ask("/api/pause", body)[0], status)
        self.assertEqual(self.ask("/api/nothing", {})[0], 404)
        self.assertEqual(self.ask("/config/sync.env")[0], 404)
        self.assertEqual(self.ask("/api/pause")[0], 404)         # never by GET
        self.assertEqual(self.ask("/icon.svg"), (200, PANEL.with_name("panel.svg").read_text()))
        self.assertEqual(self.headers["Content-Type"], "image/svg+xml")     # nosniff: under another name it isn't drawn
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
        self.assertEqual(self.state(), {"screen": "setup", "version": s.__version__, "setup": {}, "minutes": 10})
        self.connect()
        setup = self.state()["setup"]
        self.assertEqual([(c["id"], c["on"]) for c in setup["opnsense"]["cards"]], [("igb0", False), ("igb1", True)])
        self.assertEqual((setup["unifi"]["site"], setup["unifi"]["reads_names"], setup["unifi"]["key"]), ("default", True, True))
        self.do("setup/site", site="default")
        self.do("setup/jobs", vlans=True, names=True, aliases=False, parents=["igb1"])
        self.do("setup/alerts", ntfy=self.a_url + "/some-topic", token="tk_test", hc=self.a_url + "/ping", joins=True)
        self.assertEqual(self.state()["setup"]["alerts"], {"ntfy": True, "token": True, "joins": True, "hc": True})
        self.refused("setup/alerts", "alerts.ntfy_token", "again", ntfy=self.a_url + "/other-topic")    # not sent to another address
        self.do("setup/alerts", joins=True)                      # Back and on: what was typed stays
        self.assertEqual(self.state()["setup"]["alerts"], {"ntfy": True, "token": True, "joins": True, "hc": True})
        result = self.do("setup/dry")
        self.assertEqual(result["kind"], "waiting", result)
        self.assertIn("Displays", " ".join(c["text"] for c in result["changes"]))
        self.assertEqual(test_sync.FakeAlerts.got, [])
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
        self.assertEqual(self.ask("/api/setup/finish", {"apply": True})[0], 409)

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
        self.assertTrue(test_sync.FakeUniFi.logouts)
        unifi = self.state()["setup"]["unifi"]
        self.assertEqual((unifi["reads_names"], unifi["key"], unifi["admin"]), (True, True, True))
        self.do("setup/jobs", vlans=False, names=True, parents=[])
        self.do("setup/alerts")
        self.assertEqual(self.do("setup/dry")["kind"], "waiting")
        self.do("setup/finish", apply=False)
        state = self.last()
        self.assertEqual((state["apply"], state["last"]["kind"], state["last"]["applied"]), (False, "waiting", False))

    def test_variables_on_the_container_that_win(self):
        self.signed_in(SYNC_ARGS="--only vlans", UNIFI_USER="someone")
        self.connect()                              # with a key: that admin isn't used
        self.do("setup/jobs", vlans=True, names=True, parents=["igb1"])
        self.do("setup/alerts")
        self.assertEqual({c["job"] for c in self.do("setup/dry")["changes"]}, {"vlans"})        # as the runs will
        self.refused("setup/finish", "", "changes stay off", apply=True)
        self.assertFalse((self.config / "config.toml").exists())
        self.do("setup/finish", apply=False)
        self.assertEqual(self.last()["last"]["kind"], "waiting")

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
        self.assertEqual(state["jobs"], {job: job == "vlans" for job in s.JOBS})
        self.assertEqual((state["minutes"], state["problem"], state["paused"], state["version"]), (10, "", False, s.__version__))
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
        self.write()
        with mock.patch.object(test_sync.FakeUniFi, "_refused_name", staticmethod(lambda *a: True)):
            self.signed_in()
            self.do("run", what="apply")
            state = self.last(1)
        self.assertEqual(state["last"]["kind"], "failed", state)
        self.assertEqual(([c.get("left") for c in state["last"]["changes"]], state["last"]["made"]), ([1, 1], 0), state)

    def test_pause_survives_a_restart(self):
        self.write()
        self.signed_in()
        self.last()
        self.do("pause", on=True)
        self.stop()
        calls = len(test_sync.FakeOPNsense.calls)
        self.start()
        time.sleep(1.5)
        state = self.state()
        self.assertEqual((state["paused"], state["rev"], len(test_sync.FakeOPNsense.calls)), (True, 0, calls))
        self.do("run", what="run")                               # asked for: also while paused
        self.assertEqual(self.last()["rev"], 1)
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
            # The second one found the first one's changes made.
            self.assertEqual((self.logged().count("Done."), self.logged().count("Everything is in sync")), (1, 1))
        self.write("SYNC_ARGS=--apply\n", aliases={"enabled": True})
        real, reached = test_sync.FakeOPNsense._handle, []

        def held(handler, method):
            if handler.path.endswith("firewall/alias/reconfigure"):
                reached.append(method)
                time.sleep(1)
            real(handler, method)
        with mock.patch.object(test_sync.FakeOPNsense, "_handle", held):
            self.do("run", what="run")
            self.until(lambda: reached)
            self.assertEqual(self.stop(), 143)
        self.assertIn("reloaded firewall aliases", self.logged())
        self.assertEqual(list(self.config.glob(".*")), [])

    def test_it_leaves_when_not_wanted(self):
        def wanted(**env):
            return subprocess.run([sys.executable, "-B", str(PANEL), "--wanted"], check=False, timeout=20,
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
                  "unifi.site": "lager", "unifi.verify_tls": "false", "unifi.unifi_os": "true",
                  "vlans.enabled": False, "vlans.parents": "igb1, igb0", "vlans.exclude_tags": "299", "vlans.rename": False,
                  "vlans.dhcp_guard": "172.16.{vlan}.2", "vlans.default_name": "warn", "vlans.default_card": "igb1",
                  "vlans.delete_unused": True, "names.enabled": True, "names.direction": "unifi_to_opnsense",
                  "names.name_from": "description", "names.create_missing": False, "names.clear_names": True,
                  "names.list_unreserved": True, "names.networks": "172.16.0.0/16",
                  "names.new_addresses": "198.51.100.0/24 = 198.51.100.20-198.51.100.29", "names.domain": "example.com",
                  "names.reserve_ip": False, "names.require_tag": "#x", "names.prune": False, "aliases.enabled": True,
                  "aliases.prefix": "uni_", "aliases.ignore_tag": "#no", "aliases.groups": "Büro\nWerkstatt, oben",
                  "joins.enabled": True, "joins.exclude_networks": "Gäste", "wifi.enabled": True,
                  "wifi.networks": "Haus = Büro\nHaus = Gäste", "alerts.ntfy_url": self.a_url + "/topic",
                  "alerts.ntfy_token": "tk_abc", "alerts.healthchecks_url": self.a_url + "/hc", "unifi.username": "admin",
                  "unifi.password": "pw", "unifi.api_key": "key2", "opnsense.key": "k2", "opnsense.secret": "s2",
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
        self.assertEqual({key: env[name] for key, name in panel.VARIABLES.items()}, {key: values[key] for key in panel.VARIABLES})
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
        for minutes in "0", "0.5", "x", "123456", "":
            self.refused("check", "run.minutes", "1 or more", values={"run.minutes": minutes})
        # The jobs SYNC_ARGS keeps the runs to: no others in the check either.
        env = self.config / "sync.env"
        env.write_text(env.read_text() + "SYNC_ARGS=--only vlans --apply\n")
        result = self.do("check", values={"names.enabled": True})
        self.assertEqual({c["job"] for c in result["changes"]}, {"vlans"})
        self.assertIn("names", result["not_done"])              # nor said to have nothing to change
        self.assertNotIn("Displays", [n["name"] for n in test_sync.FakeUniFi.state["onets"]])
        for values in {"unifi.api_key": "wrong"}, {"unifi.api_key": ""}:
            result = self.do("check", values=values)
            self.assertEqual(result["kind"], "failed", values)
            self.assertTrue(result["why"], values)

    def test_settings_it_refuses(self):
        self.write("NTFY_TOKEN=tk\nNTFY_URL=https://ntfy.example/t\n", alerts={"ntfy_url": "env:NTFY_URL", "ntfy_token": "env:NTFY_TOKEN"})
        self.signed_in(OPN_KEY="k", SYNC_INTERVAL="900")
        self.last()
        before = (self.config / "config.toml").read_text(), (self.config / "sync.env").read_text()
        for values, field, text in (
                ({}, "", "Nothing"), ({"names.nothing": "x"}, "", "Nothing"),
                ({"opnsense.key": "x"}, "opnsense.key", "OPN_KEY is set on the container"),
                ({"unifi.url": "https://unifi.example"}, "unifi.api_key", "again"),
                ({"opnsense.url": "https://opnsense.example", "opnsense.secret": "s"}, "opnsense.url", "OPN_KEY is set"),
                ({"alerts.ntfy_url": "https://other.example/t"}, "alerts.ntfy_token", "again"),
                ({"unifi.url": "ftp://unifi.example"}, "unifi.url", ""), ({"alerts.ntfy_url": "https://x.example"}, "alerts.ntfy_url", "topic"),
                ({"unifi.api_key": "a b"}, "unifi.api_key", "spaces"),
                ({"unifi.api_key": "schl\u00fcssel"}, "unifi.api_key", "plain letters"), ({"run.minutes": "5"}, "run.minutes", "SYNC_INTERVAL is set"), ({"unifi.api_key": "a\nOPN_KEY=x"}, "unifi.api_key", ""),
                ({"vlans.dhcp_guard": "fd00::{vlan}"}, "", "only IPv4"),
                ({"names.networks": "x"}, "", "not an IPv4 network")):
            with self.subTest(values=values):
                self.refused("save", field, text, values=values)
                self.assertEqual(((self.config / "config.toml").read_text(), (self.config / "sync.env").read_text()), before)
        locked = [f["key"] for g in self.do("settings")["groups"] for f in g["fields"] if f.get("locked")]
        self.assertEqual(locked, ["run.minutes", "opnsense.key"])

    # --- what must not get out

    def test_no_secret_in_an_answer_or_the_log(self):
        key, secret = SECRETS
        topic = self.a_url + "/hidden-topic"
        self.signed_in()
        with mock.patch.object(test_sync.FakeOPNsense, "_handle", lambda h, m: h._body() and None or h._send({"key": key, "s": secret}, 500)):
            self.refused("setup/opnsense", "opnsense.url", "500", url=self.cfg["opnsense"]["url"], key=key, secret=secret)
        kept = "opn-key-kept", "opn-secret-kept", "unifi-key-kept"      # those it takes, and uses
        self.enterContext(mock.patch.object(test_sync.FakeOPNsense, "login", ":".join(kept[:2]).encode()))
        self.enterContext(mock.patch.object(test_sync.FakeUniFi, "api_key", kept[2]))
        self.do("setup/opnsense", url=self.cfg["opnsense"]["url"], key=kept[0], secret=kept[1])
        self.do("setup/unifi", url=self.u_url, key=kept[2])
        self.do("setup/jobs", vlans=True, parents=["igb1"])
        self.do("setup/alerts", ntfy=topic, token="tk_hidden", hc=self.a_url + "/hidden-ping")
        setup = self.state()["setup"]
        self.assertEqual((set(setup["opnsense"]), set(setup["unifi"])),
                         ({"url", "certificate", "cards"}, {"url", "certificate", "site", "sites", "reads_names", "key", "admin"}))
        self.do("setup/dry")
        self.do("setup/finish", apply=True)
        self.last()
        self.do("save", values={"unifi.username": "admin-hidden", "unifi.password": "hidden-pass"})
        self.do("check", values={"opnsense.key": key, "opnsense.secret": secret})
        self.do("settings")
        self.do("history")
        for text in self.answers, self.logged(), (self.config / "history.json").read_text():
            for hidden in key, secret, "hidden", PASSWORD, *kept:
                self.assertNotIn(hidden, text)

    def test_a_hostile_name_is_only_text(self):
        name = '<img src=x onerror=alert(1)>'
        test_sync.FakeOPNsense.state["vlans"][1]["descr"] = name
        self.write()
        self.signed_in()
        state = self.last()
        self.assertIn(name, json.dumps(state))                   # as JSON, which the page escapes (test_panel.js):
        self.assertEqual(self.headers["Content-Type"], "application/json")
        self.assertEqual(self.headers["X-Content-Type-Options"], "nosniff")


if __name__ == "__main__":
    unittest.main()
