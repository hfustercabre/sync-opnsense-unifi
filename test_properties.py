"""Property tests: the name and MAC address helpers hold their rules for any input.

They need Hypothesis, which uv fetches for the run, at the version CI pins:

    uv run --no-project --with "$(grep -o '^hypothesis==[0-9.]*' requirements-ci.txt)" \
        python3 -m unittest -v test_properties.py
"""
import re
import tempfile
import unittest

from hypothesis import given, settings
from hypothesis import strategies as st
from hypothesis.configuration import set_hypothesis_home_dir

import unifi_opnsense_sync as s

# Hypothesis keeps its files in a temporary folder, not in a .hypothesis
# folder in the project; no example database; no time limit per example (CI
# runners vary).
_HOME = tempfile.TemporaryDirectory(prefix="hypothesis-")
set_hypothesis_home_dir(_HOME.name)
settings.register_profile("project", database=None, deadline=None)
settings.load_profile("project")

# Any text, lone surrogates included: names come from a server.
ANY_TEXT = st.text(alphabet=st.characters())
LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


class SlugHostname(unittest.TestCase):
    @given(ANY_TEXT)
    def test_empty_or_a_dns_label(self, name):
        slug = s.slug_hostname(name)
        if slug:
            self.assertIsNotNone(LABEL.fullmatch(slug), slug)
            self.assertNotIn("--", slug)

    @given(ANY_TEXT)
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
    @given(st.one_of(st.none(), ANY_TEXT))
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


if __name__ == "__main__":
    unittest.main()
