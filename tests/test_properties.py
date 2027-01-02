"""Property tests: the name and MAC address helpers hold their rules for any input, and the two-way names for random edits
on a made-up network.

They need Hypothesis, which uv fetches for the run, at the version CI pins:

    uv run --no-project --with "$(grep -o '^hypothesis==[0-9.]*' tests/requirements-ci.txt)" \
        python3 -m unittest discover -v -s tests -p test_properties.py
"""
import os
import re
import string
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from hypothesis import given, settings
    from hypothesis import strategies as st
    from hypothesis.configuration import set_hypothesis_home_dir
except ModuleNotFoundError:
    if os.environ.get("CI") == "true":
        raise
    raise unittest.SkipTest("needs Hypothesis") from None

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import unifi_opnsense_sync as s

# Hypothesis keeps its files in a temporary folder, not in a .hypothesis
# folder in the project; no example database; no time limit per example (CI
# runners vary).
_HOME = tempfile.TemporaryDirectory(prefix="hypothesis-")
set_hypothesis_home_dir(_HOME.name)
settings.register_profile("project", database=None, deadline=None)
settings.load_profile("project")


def setUpModule():
    unittest.addModuleCleanup(_HOME.cleanup)


# Any text, lone surrogates included: names come from a server.
ANY_TEXT = st.text(alphabet=st.characters())
LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
# Long names, with characters NFKD makes longer (ﬃ) or drops (ß): slugs that reach the cut.
LONG_NAME = st.text(alphabet=string.ascii_letters + string.digits + " -'éßﬃ", min_size=50, max_size=120)
HEX = "0123456789abcdefABCDEF"


@st.composite
def mac_like(draw):
    """12 hex digits with anything but hex digits before, between and after them."""
    digits = draw(st.lists(st.sampled_from(HEX), min_size=12, max_size=12))
    gaps = draw(st.lists(st.text(alphabet=st.characters(exclude_characters=HEX), max_size=3),
                         min_size=13, max_size=13))
    return "".join(gap + digit for gap, digit in zip(gaps, digits)) + gaps[12]


class SlugHostname(unittest.TestCase):
    @given(st.one_of(ANY_TEXT, LONG_NAME))
    def test_empty_or_a_dns_label(self, name):
        slug = s.slug_hostname(name)
        if slug:
            self.assertIsNotNone(LABEL.fullmatch(slug), slug)
            self.assertNotIn("--", slug)

    @given(st.one_of(ANY_TEXT, LONG_NAME))
    def test_a_slug_is_its_own_slug(self, name):
        slug = s.slug_hostname(name)
        self.assertEqual(s.slug_hostname(slug), slug)

    @given(st.text(alphabet="ab1", min_size=58, max_size=66), st.text(alphabet=" -", min_size=1, max_size=3),
           st.text(alphabet="ab1", min_size=1, max_size=5))
    def test_a_long_name_is_cut_to_a_label(self, head, gap, tail):
        slug = s.slug_hostname(head + gap + tail)
        self.assertIsNotNone(LABEL.fullmatch(slug), slug)
        self.assertTrue(slug.startswith(head[:63]), slug)

    @given(st.from_regex(LABEL, fullmatch=True).filter(lambda label: "--" not in label), st.integers(0, 63))
    def test_a_clean_label_is_kept(self, label, at):
        self.assertEqual(s.slug_hostname(label), label)
        self.assertEqual(s.slug_hostname(label.upper()), label)
        self.assertEqual(s.slug_hostname(label[:at] + "'" + label[at:]), label)


class NormMac(unittest.TestCase):
    @given(st.one_of(st.none(), ANY_TEXT, mac_like()))
    def test_empty_or_a_colon_separated_mac(self, text):
        mac = s.norm_mac(text)
        if mac:
            self.assertIsNotNone(MAC.fullmatch(mac), mac)
        self.assertEqual(s.norm_mac(mac), mac)

    @given(st.binary(min_size=6, max_size=6), st.sampled_from(["", ":", "-", "."]), st.booleans())
    def test_the_separator_and_case_do_not_matter(self, octets, separator, upper):
        pairs = [f"{octet:02x}" for octet in octets]
        written = separator.join(pairs)
        self.assertEqual(s.norm_mac(written.upper() if upper else written), ":".join(pairs))

    @given(st.text(alphabet="0123456789abcdefABCDEF", max_size=20).filter(lambda digits: len(digits) != 12))
    def test_the_wrong_number_of_digits_is_no_mac(self, digits):
        self.assertEqual(s.norm_mac(digits), "")


class TwoWay(unittest.TestCase):
    """Renames with names.direction = "both" on a made-up network (no #reserve): names from a short list, edits on both
    sides, refused writes."""
    NAMES = ("tv", "TV", "Kitchen TV", "kitchen-tv", "Printer 2", "printer-2", "Büro", "電視", "10m", "a#b", "lamp", "nas_1", "tv.lan.test", "wpad")

    def start(self, r):
        self.cfg = {"direction": "both", "name_from": r.choice(["host", "description"])}
        self.hosts, self.clients = [], []
        for i, name in enumerate(r.sample(["tv", "lamp", "nas_1", "dev0", "dev1", "dev2"], r.randint(2, 4))):
            mac = f"02:00:00:00:00:0{i}"
            self.clients.append({"_id": f"c{i}", "mac": mac, "name": "", "note": "", "last_ip": f"192.0.2.{i + 1}"})
            self.host(name, f"192.0.2.{i + 1}", mac, r.choice(["", "text", "#name=My Dev", f"x #name=Dev {i}", f"Desk {i}"]))
            if r.random() < .2:
                self.host(r.choice([name, f"{name}b"]), f"198.51.100.{i + 1}", mac, "")
        if r.random() < .2:
            if r.random() < .5:                         # the second device has the shared entry only
                self.hosts = [h for h in self.hosts if h["hwaddr"] != self.clients[1]["mac"]]
            self.hosts[0]["hwaddr"] += "," + self.clients[1]["mac"]

    def host(self, host, ip, mac, descr):
        self.hosts.append({"uuid": f"h{len(self.hosts)}", "host": host, "domain": "", "ip": ip, "hwaddr": mac, "client_id": "",
                           "descr": descr, "aliases": "", "cnames": ""})

    @staticmethod
    def domain(_h):
        return "lan.test"

    def sync(self, refuses=lambda: False):
        """One run with --apply; returns its changes."""
        plan = s.Plan()
        two = s.plan_renames(plan, self.hosts, {c["mac"]: c for c in self.clients}, self.cfg, self.domain, {"wpad"})
        plan.add(s.plan_names_to_unifi(two.hosts, self.clients, [], self.cfg, earlier=plan, two=two))
        rows = {row.get("uuid") or row["_id"]: row for row in [*self.hosts, *self.clients]}
        for a in plan.actions:
            self.assertEqual(a.op, "update")
            if a.opn:
                self.assertEqual(a.was, s.host_state(rows[a.ref]))
                self.assertLessEqual(set(a.payload), {"host", "aliases", "descr"})
            a.made = all(n.made for n in a.needs) and not refuses()
            if a.made:
                rows[a.ref].update(a.payload)
        self.assertNotIn("wpad", self.dns())
        for h in self.hosts:
            self.assertNotEqual(h["host"].lower(), "10m", h)       # written out: the planner uses s.dnsmasq_setting
        return plan.actions

    def settle(self):
        for _ in range(3):
            if not self.sync():
                return
        self.fail(f"never settles: {self.hosts} {self.clients}")

    def dns(self):
        """Each DNS name and the devices it leads to."""
        names = {}
        for h in self.hosts:
            # Written out, not s.dns_names: the planner uses that.
            for name in filter(None, f"{h['host']},{h['host']}.lan.test,{h['aliases']}".lower().split(",")):
                names.setdefault(name, set()).add(h["hwaddr"])
        return names

    def assert_kept(self, before):
        """Every name in before still exists, and one of a single device still leads to it."""
        now = self.dns()
        for name, devices in before.items():
            self.assertIn(name, now, f"{name} stopped working")
            if len(devices) == 1:
                self.assertLessEqual(devices, now[name], f"{name} moved")

    @given(st.randoms(use_true_random=False))
    def test_a_rename_in_unifi(self, r):
        """A rename in UniFi, a second one, then one in OPNsense, with or without one in UniFi too: OPNsense's wins."""
        self.start(r)
        self.settle()
        before, c = self.dns(), r.choice(self.clients)
        old, c["name"] = c["name"], r.choice(self.NAMES)
        new = c["name"]
        if r.random() < .5:
            r.choice([o for o in self.clients if o is not c])["name"] = new     # a second one, the same name
        for _ in range(2):
            self.sync(lambda: r.random() < .4)
        self.settle()
        now = self.dns()
        for name, devices in before.items():
            self.assertLessEqual(devices, now.get(name, set()), f"{name} stopped working")
        for name, devices in now.items():
            # On several entries only when they are of one device.
            its = [set(macs.split(",")) for macs in devices]
            self.assertTrue(devices <= before.get(name, set()) or all(a & b for a in its for b in its), f"{name} leads to {devices}")
        if "#" in new:                                  # OPNsense can't have it: left, not renamed back
            self.assertEqual(c["name"], new)
            return
        if new != old:
            self.assertEqual(c["name"], new)
            if new in ("Kitchen TV", "Printer 2"):      # no other entry has their host name at the start
                self.assertIn(s.slug_hostname(new), now)
            self.assertIn(new, [s.entry_name(h, self.cfg["name_from"]) for h in self.hosts if c["mac"] in h["hwaddr"]])
        before = self.dns()
        c["name"] = "Third"                             # a second rename in UniFi is taken too
        self.settle()
        self.assertEqual(c["name"], "Third")
        self.assertIn("third", self.dns())
        for name in before:
            self.assertIn(name, self.dns(), f"{name} stopped working")
        for h in self.hosts:
            if c["mac"] in h["hwaddr"]:
                h["descr"] = "#name=From OPN"
        if r.random() < .5:
            c["name"] = "Fourth"                        # both sides: OPNsense's wins
            if r.random() < .5:
                c["note"] = ""                          # a code deleted by hand: it still does
        self.settle()
        self.assertEqual(c["name"], "From OPN")

    @given(st.randoms(use_true_random=False))
    def test_any_edits_settle(self, r):
        self.start(r)
        self.settle()
        for _ in range(r.randint(1, 5)):
            r.choice(self.clients)["name"] = r.choice([*self.NAMES, ""])
            if r.random() < .5:
                r.choice(self.hosts).update(host=r.choice(["tv", "lamp", "nas_1", "new"]), descr=r.choice(["", "#name=New one"]))
            if r.random() < .2:
                r.choice(self.clients)["note"] = ""
            if r.random() < .6:
                before = self.dns()
                self.sync(lambda: r.random() < .4)
                self.assert_kept(before)
        before = self.dns()
        self.settle()
        self.assert_kept(before)
        for c in self.clients:
            if "#" not in c["name"]:
                self.assertIn(c["name"], [s.entry_name(h, self.cfg["name_from"]) for h in self.hosts if c["mac"] in h["hwaddr"]])


if __name__ == "__main__":
    unittest.main()
