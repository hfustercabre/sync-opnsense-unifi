#!/usr/bin/env python3
"""unifi-opnsense-sync: keeps OPNsense and a UniFi Network server in step.

Independent jobs, each can be switched off in the config:

  vlans    OPNsense -> UniFi     Every VLAN on the OPNsense card(s) you name gets a
                                 matching "Third-party Gateway" network in UniFi
                                 (same VLAN number and name), so Wi-Fi names and
                                 switch ports can be put on it. Optional DHCP
                                 Guarding: only OPNsense may hand out addresses on
                                 it. Optional too: the name of UniFi's default
                                 network, and deleting the unused networks
                                 OPNsense no longer has.
  names    OPNsense -> UniFi     (default, names.direction = "opnsense_to_unifi")
                                 Every Dnsmasq Hosts entry (reservation) in
                                 OPNsense gives its name to that device (by MAC
                                 address) in UniFi's client list. OPNsense owns
                                 the names. Optional: clear a name it gave once
                                 its entry is gone (names.clear_names).
           UniFi -> OPNsense     (names.direction = "unifi_to_opnsense", the old
                                 direction, kept for a future two-way mode)
  aliases  UniFi -> OPNsense     #tags in a UniFi client's note (e.g. "#tv #printer")
                                 become OPNsense firewall aliases of type MAC.
                                 Off unless switched on.
  joins    a message             An ntfy message when UniFi sees a device that has
                                 no Hosts entry. Off unless switched on.
  wifi     a check               A note when a Wi-Fi name is on another UniFi
                                 network than you expect. Off unless switched on.

UniFi has two APIs and the script uses both:
  official  /proxy/network/integration/v1 (documented, API key): networks,
            Wi-Fi names.
  classic   /proxy/network/api/s/<site>  (what the web page uses): client names,
            notes, a network's new name or DHCP Guarding. Signs in with the same API key, or with a
            local admin username + password when no key is set (or the key is refused).

Safe by default: without --apply it only prints what it would change. It only
edits objects it created or that it is told to own, deletes no UniFi network
unless vlans.delete_unused is on, and stops when a source returns nothing.
Optional alerts: an ntfy message when a run fails (and the joins job's), a
healthchecks.io ping after every run.

Setting up: --setup asks for the addresses and keys, tests each sign-in, and
writes config.toml and sync.env (the secrets); --check tests the sign-ins,
privileges and alert variables at any time; --env-file reads sync.env
(KEY=value lines).

Standard library only (Python 3.11+), so it runs anywhere.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import difflib
import getpass
import hashlib
import http.client
import http.cookiejar
import io
import ipaddress
import json
import os
import re
import shlex
import signal
import socket
import ssl
import stat
import sys
import time
import tomllib
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from typing import Any, NoReturn

__version__ = "0.4.0"                 # set by each release commit

HOST_MARK = "unifi-sync:"          # dnsmasq host descr = "unifi-sync:<mac>": written by unifi_to_opnsense;
                                   # the default direction skips those entries
MARK_MAC_RE = re.compile(r"\s*([0-9a-fA-F]{2}(?:[:-]?[0-9a-fA-F]{2}){5})(?![0-9a-fA-F])")   # after HOST_MARK
NOTE_MARK_RE = re.compile(rf"(?:^|\s){HOST_MARK}([0-9a-f]{{8}})(?![\w:])")    # name_code in a UniFi client's note
SEEN_MARK = "unifi-seen:"          # in a UniFi client's note, with seen_code: the joins job told of it
SEEN_MARK_RE = re.compile(rf"(?:^|\s){SEEN_MARK}([0-9a-f]{{8}})(?![\w:])")
ALIAS_MARK = "managed by unifi-sync"
SKIP_TAG = "#nounifi"              # in an OPNsense Hosts description: don't copy this name to UniFi
NAME_TAG_RE = re.compile(r"#name=([^#\r\n]*)", re.IGNORECASE)     # there too: the name for UniFi, up to the next #
GIVEN_VLAN_RE = re.compile(r" \(vlan ([0-9]{1,4})\)$")   # what plan_vlans adds to a name another network has, as compared
TAG_RE = re.compile(r"#(\S+)")                 # a tag runs up to whitespace; a trailing , ; . is no part
WORD_TAG_RE = re.compile(r"#([A-Za-z0-9_]+)")   # #nodns and require_tag: punctuation ends a tag (as before)
NODNS_PUNCT_RE = re.compile(r"\W*nodns\W*", re.IGNORECASE)   # (#nodns), #nodns: the switch, no bad tag
TAG_OK = re.compile(r"[A-Za-z0-9_]+")
# OPNsense's alias names (core, Firewall/FieldTypes/AliasNameField.php): a letter or one
# underscore first, then letters, digits and underscores, at most 31 characters.
ALIAS_NAME_RE = re.compile(r"[a-zA-Z]|([_a-zA-Z][a-zA-Z0-9]|[a-zA-Z][_a-zA-Z0-9])[_a-zA-Z0-9]{0,29}")
# pf keywords OPNsense reserves (AliasNameField.php $reservedWords, those an alias name can
# match; 26.7's list and "crop" from 25.7 and 26.1); it also refuses service and protocol names
# (getservbyname, getprotobyname).
PF_RESERVED = frozenset({
    "all", "altq", "anchor", "antispoof", "any", "bandwidth", "binat", "bitmask", "block", "buckets", "cbq",
    "code", "crop", "codelq", "debug", "dnpipe", "dnqueue", "drop", "ether", "fairq", "fastroute", "file",
    "fingerprints", "flags", "floating", "flush", "for", "fragment", "from", "global", "group", "hfsc",
    "hogs", "hostid", "in", "include", "inet", "inet6", "interval", "keep", "keepcounters", "l3", "label",
    "limit", "linkshare", "load", "log", "loginterface", "match", "matches", "max", "modulate", "nat", "no",
    "on", "optimization", "os", "out", "overload", "pass", "pflow", "port", "prio", "priority", "priq",
    "probability", "proto", "qlimit", "queue", "quick", "random", "rdr", "realtime", "reassemble", "return",
    "ridentifier", "route", "rtable", "rule", "scrub", "set", "skip", "sloppy", "state", "syncookies",
    "synproxy", "table", "tag", "tagged", "target", "tbrsize", "timeout", "to", "tos", "ttl", "upperlimit",
    "user",
})
DIRECTIONS = ("opnsense_to_unifi", "unifi_to_opnsense")
JOBS = ("vlans", "names", "aliases", "joins", "wifi")
DEFAULT_JOBS = ",".join(JOBS)


@dataclass(frozen=True)
class Setting:
    """One config key. kind, what check_config takes: text; secret (text; control characters refused, as
    in env: values); bool; list; count (a whole number, 0 or more); tls (true, false or a CA file's
    full path); guard (text or a list of text); url (an alert address); choice (one of allowed); map (names
    to a name or a list of names).
    default: what a run takes when the key is missing; required: every run needs it."""
    kind: str
    default: Any = None
    required: bool = False
    allowed: tuple[Any, ...] = ()


# Every config key, by (section, key); "" = the top level. Others are refused (check_config).
# config.example.toml and config_text write them all (test_sync's ConfigKeys checks).
CONFIG_KEYS: dict[tuple[str, str], Setting] = {
    ("", "max_deletes"): Setting("count", 10),
    ("", "max_changes"): Setting("count", 50),
    ("opnsense", "url"): Setting("text", required=True),
    ("opnsense", "key"): Setting("secret", required=True),
    ("opnsense", "secret"): Setting("secret", required=True),
    ("opnsense", "verify_tls"): Setting("tls", True),
    ("unifi", "url"): Setting("text", required=True),
    ("unifi", "site"): Setting("text", "default"),
    ("unifi", "api_key"): Setting("secret"),
    ("unifi", "username"): Setting("secret"),
    ("unifi", "password"): Setting("secret"),
    ("unifi", "verify_tls"): Setting("tls", True),
    ("unifi", "unifi_os"): Setting("choice", "auto", allowed=(True, False, "auto")),
    ("vlans", "enabled"): Setting("bool", True),
    ("vlans", "parents"): Setting("list", ()),
    ("vlans", "exclude_tags"): Setting("list", ()),
    ("vlans", "rename"): Setting("bool", True),
    ("vlans", "dhcp_guard"): Setting("guard", ""),
    ("vlans", "default_name"): Setting("text", "off", allowed=("off", "warn", "rename")),
    ("vlans", "default_card"): Setting("text", ""),
    ("vlans", "delete_unused"): Setting("bool", False),
    ("names", "enabled"): Setting("bool", True),
    ("names", "direction"): Setting("text", "opnsense_to_unifi", allowed=DIRECTIONS),
    ("names", "name_from"): Setting("text", "host", allowed=("host", "description")),
    ("names", "create_missing"): Setting("bool", True),
    ("names", "clear_names"): Setting("bool", False),
    ("names", "list_unreserved"): Setting("bool", False),
    ("names", "networks"): Setting("list", ()),
    ("names", "domain"): Setting("text", ""),
    ("names", "reserve_ip"): Setting("bool", True),
    ("names", "require_tag"): Setting("text", ""),
    ("names", "prune"): Setting("bool", True),
    ("aliases", "enabled"): Setting("bool", False),
    ("aliases", "prefix"): Setting("text", "unifi_"),
    ("aliases", "ignore_tag"): Setting("text", ""),
    ("joins", "enabled"): Setting("bool", False),
    ("joins", "exclude_networks"): Setting("list", ()),
    ("wifi", "enabled"): Setting("bool", False),
    ("wifi", "networks"): Setting("map", {}),
    ("alerts", "healthchecks_url"): Setting("url"),
    ("alerts", "ntfy_url"): Setting("url"),
    ("alerts", "ntfy_token"): Setting("secret"),
}
# The config's sections, in the table's order: each a table when present (check_config).
SECTIONS = tuple(dict.fromkeys(section for section, _ in CONFIG_KEYS if section))


def setting(sec: dict, section: str, key: str) -> Any:
    """sec's (the [section] table's) value of key, or the table's default."""
    return sec.get(key, CONFIG_KEYS[section, key].default)


# --------------------------------------------------------------------------- utils

def norm_mac(mac: str | None) -> str:
    """Return a lowercase colon-separated MAC, or '' if it does not look like one."""
    if not mac:
        return ""
    hexdigits = re.sub(r"[^0-9a-fA-F]", "", mac).lower()
    if len(hexdigits) != 12:
        return ""
    return ":".join(hexdigits[i:i + 2] for i in range(0, 12, 2))


def slug_hostname(name: str) -> str:
    """'Chef's Café TV 2' -> 'chefs-cafe-tv-2' (RFC 1123 label, max 63 chars)."""
    ascii_name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    ascii_name = ascii_name.lower().replace("'", "")
    label = re.sub(r"[^a-z0-9]+", "-", ascii_name).strip("-")
    return label[:63].rstrip("-")


def dnsmasq_setting(host: str) -> bool:
    """A word that Dnsmasq takes for a setting in a dhcp-host line, not for the host's name (its option.c): one that
    turns the device away, or a lease time."""
    return host in ("ignore", "infinite") or bool(re.fullmatch(r"[0-9]+[smhdw]?", host))


def tags_of(note: str | None) -> list[str]:
    """The tags #nodns and names.require_tag are looked for in (the old direction), lowercase."""
    return sorted({t.lower() for t in WORD_TAG_RE.findall(note or "")})


def split_tags(note: str | None) -> tuple[list[str], list[str]]:
    """The #tags of a note, lowercase: those of letters, digits and _, and those with other characters."""
    tags = {t.rstrip(",;.").lower() for t in TAG_RE.findall(note or "")} - {""}
    return sorted(t for t in tags if TAG_OK.fullmatch(t)), sorted(t for t in tags if not TAG_OK.fullmatch(t))


def split_multi(value: Any) -> list[str]:
    """OPNsense returns multi-value fields as 'a,b' or 'a\\nb' strings (or lists)."""
    if not value:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if isinstance(value, dict):
        # OPNsense "get" style option lists: {"key": {"value": ..., "selected": 1}}
        return [k for k, v in value.items() if isinstance(v, dict) and v.get("selected")]
    return [v.strip() for v in re.split(r"[,\n]", str(value)) if v.strip()]


# Control characters, line and paragraph separators, bidi overrides and isolates, lone surrogates.
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff]")


def printable(text: Any) -> str:
    """Text from a server for the terminal, the log or an alert: control characters (line breaks, ESC),
    bidi overrides and characters that can't be printed (lone surrogates) as '?'."""
    return CONTROL_RE.sub("?", str(text))


def say(text: str, file: Any = None) -> None:
    """print; output whose reader is gone (a broken pipe) must not stop what follows: a reload, an alert.
    Another write error (a full disk) stops a run, --check or --setup at its next line on stdout (not
    apply's reloads); stderr's lines (errors, warnings) go on, so the alert after them still goes."""
    try:
        print(text, file=file)
    except BrokenPipeError:
        for stream in (file or sys.stdout, sys.stdout):
            to_devnull_if_gone(stream)
    except OSError:
        if file is not sys.stderr:
            raise


def to_devnull_if_gone(stream: Any) -> None:
    """Points a stream whose writes fail (its reader gone, a full disk) at /dev/null: Python's flush at
    exit would fail on the line left in it and make the exit status 120 (as Python's docs advise for
    SIGPIPE)."""
    try:
        stream.flush()
    except OSError:
        try:
            null = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(null, stream.fileno())
            finally:
                os.close(null)
        except (OSError, ValueError):               # no file descriptor (a test's StringIO)
            pass
    except (ValueError, AttributeError):            # closed, or none (sys.stdout None)
        pass


def resolve_secret(value: Any, empty_ok: bool = True) -> Any:
    """Config values of the form 'env:NAME' are read from the environment. empty_ok False: a sign-in's
    secret, which an empty variable (KEY= in sync.env) can't be."""
    if isinstance(value, str) and value.startswith("env:"):
        name = value[4:]
        if not ENV_KEY_RE.fullmatch(name):          # maybe the secret itself: not in the error, nor the alerts
            raise ConfigError("config: a value starts with env: but no variable name follows")
        if name not in os.environ or not (empty_ok or os.environ[name]):
            what = "is not set" if name not in os.environ else "is empty"
            if not ENV_NAME_SHOWN_RE.fullmatch(name):   # a token or key of letters and digits looks like a name
                raise ConfigError(f"config: a variable after env: {what} (its name isn't shown: it may be the secret)")
            if what == "is empty":
                raise ConfigError(f"environment variable {name} is empty")
            raise ConfigError(f"config refers to environment variable {name}, which is not set")
        if CONTROL_RE.search(os.environ[name]):
            # http.client would refuse it and put the whole value in the error text and the alert.
            raise ConfigError(f"environment variable {name} holds a line break or control character")
        return os.environ[name]
    return value


def opnsense_client(o: dict) -> OPNsense:
    """The OPNsense client of the [opnsense] section (the runs and --check)."""
    return OPNsense(o["url"], resolve_secret(o["key"], empty_ok=False), resolve_secret(o["secret"], empty_ok=False),
                    setting(o, "opnsense", "verify_tls"))


def unifi_sign_in(u: dict) -> tuple[str | None, str | None, str | None]:
    """The [unifi] section's api_key, username and password, resolved; None when unset or empty. An
    empty env: variable is an error only when no sign-in is left (UNIFI_API_KEY= beside a login is no key)."""
    keys = ("api_key", "username", "password")
    api_key, username, password = (resolve_secret(u.get(k)) or None for k in keys)
    if not api_key and not (username and password):
        for k in keys:
            resolve_secret(u.get(k), empty_ok=False)        # names an empty variable
    return api_key, username, password


@dataclass
class Action:
    job: str            # vlans | names | aliases | joins
    op: str             # create | update | delete | send (joins: the ntfy message)
    summary: str
    payload: dict[str, Any] = field(default_factory=dict)
    ref: str | None = None   # uuid / _id / id of the object being changed


@dataclass
class Plan:
    actions: list[Action] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, other: Plan) -> None:
        self.actions += other.actions
        self.notes += other.notes


# The keys and passwords sent to OPNsense and UniFi (once sent): an error that quotes their answer
# hides them. One under SHORT_SECRET characters only in the answer (server_text), where it stands alone:
# not inside a word, and not in our own words ("UniFi login failed" for the password "login").
SENT_SECRETS: set[str] = set()
SHORT_SECRET = 8


def sent_secret(*values: Any) -> None:
    SENT_SECRETS.update(v for v in values if isinstance(v, str) and v)


def hide_sent(text: str, short: bool = True) -> str:
    """TEXT with the sent secrets as ***, also as a quoted dict or JSON shows them (a \\ doubled);
    short: also those under SHORT_SECRET characters (a server's text)."""
    for secret in sorted(SENT_SECRETS, key=len, reverse=True):
        for form in (secret, repr(secret)[1:-1], json.dumps(secret)[1:-1],
                     json.dumps(secret, ensure_ascii=False)[1:-1]):
            if len(secret) >= SHORT_SECRET:
                text = text.replace(form, "***")
            elif short:                                 # no letter or digit right before or after
                text = re.sub(rf"(?<![^\W_]){re.escape(form)}(?![^\W_])", "***", text)
    return text


def server_text(value: Any) -> str:
    """A server's answer for a message: secrets hidden first, then cut (a cut one would keep its start).
    A parsed answer as JSON: str() would escape a secret's ' in a way hide_sent can't know."""
    text = json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)
    return hide_sent(text)[:200]


class ApiError(RuntimeError):
    def __init__(self, msg: str, status: int | None = None):
        # It goes to the log and the alerts; the server's text in it is server_text (short secrets hidden).
        super().__init__(printable(hide_sent(str(msg), short=False)))
        self.status = status      # HTTP status of the answer; None = no answer


class Unreachable(ApiError):
    """No answer at all: a wrong address, a refused connection or certificate, a timeout."""


class LoginError(ApiError):
    """The UniFi username/password sign-in was refused."""


class KeyRefused(ApiError):
    """UniFi's classic API refused the API key; the official one can still take it."""


def no_sign_in(err: ApiError) -> bool:
    """A server that doesn't answer or takes no sign-in: an error in every job, not a list one job may not read."""
    return isinstance(err, (Unreachable, LoginError)) or (err.status == 401 and not isinstance(err, KeyRefused))


def may_not_read(err: ApiError) -> bool:
    """A list the sign-in has no right to."""
    return isinstance(err, KeyRefused) or err.status == 403


# The statuses of a change UniFi refuses for what it is (a use it knows, a name taken, a thing gone), as each
# run's would be: a warning, and the rest goes on. Others (no right, a server in trouble) stop the run.
NOT_TAKEN = (400, 404, 409, 422)


def not_taken(err: ApiError) -> bool:
    """UniFi refused the change itself (NOT_TAKEN), not the sign-in it was sent with."""
    return err.status in NOT_TAKEN and not isinstance(err, LoginError)


class NotReadBack(ApiError):
    """UniFi said ok to a change, and the look at the result failed."""


class Refused(ApiError):
    """OPNsense answered a write with result "failed": nothing was saved."""


class ConfigError(RuntimeError):
    pass


class Redirected(ApiError):
    """The server answered a redirect, which Http does not follow."""

    def __init__(self, msg: str, status: int, location: str):
        super().__init__(msg, status)
        self.location = location


NOT_SHOWN = "(not shown: it can hold passwords)"


def checked_rows(rows: Any, where: str, text: tuple[str, ...] = (), need: tuple[str, ...] = (),
                 quote: bool = True) -> list[dict[str, Any]]:
    """An answer's rows as the planners read them: dicts, the fields in text text or null or missing,
    those in need text. Anything else: the "unexpected answer" ApiError (where: e.g. "UniFi GET rest/user"),
    which quotes the row unless quote is False."""
    if not isinstance(rows, list):
        raise ApiError(f"{where}: unexpected answer {server_text(rows) if quote else NOT_SHOWN}")
    for row in rows:
        if (not isinstance(row, dict) or any(not isinstance(row.get(k), str) for k in need)
                or any(not isinstance(row.get(k), (str, type(None))) for k in text)):
            raise ApiError(f"{where}: unexpected answer {server_text(row) if quote else NOT_SHOWN}")
    return rows


def path_part(ref: Any) -> str:
    """An id or name from an answer or the config, as one part of a request path."""
    return urllib.parse.quote(str(ref), safe="")


# --------------------------------------------------------------------------- HTTP

MAX_ANSWER = 32 * 1024 * 1024        # bytes; answers are a few MB at most
MAX_DEPTH = 64                       # answers nest a few levels; 3.14+ parse depths str() can't print
READ_STEP = 64 * 1024                # bytes read at a time


def too_deep(value: Any) -> bool:
    """Lists and dicts nested more than MAX_DEPTH deep (walked without recursion)."""
    if not isinstance(value, (dict, list)):
        return False
    stack = [(value, 1)]                    # lists and dicts only: a long flat answer adds nothing
    while stack:
        value, depth = stack.pop()
        if depth > MAX_DEPTH:
            return True
        stack.extend((v, depth + 1) for v in (value.values() if isinstance(value, dict) else value)
                     if isinstance(v, (dict, list)))
    return False


def _read_capped(resp: Any) -> bytes:
    """The body, at most MAX_ANSWER + 1 bytes. read(n) returns a cut-off body as it is; the read()
    after it raises IncompleteRead then, as a plain read() does; a cut at a step's start (read(n) gets
    nothing and closes the answer quietly) shows in the length still owed. In steps: for an answer ended
    by closing the connection, read(n) reserves n bytes at once."""
    parts: list[bytes] = []
    size = 0
    while size <= MAX_ANSWER:
        step = min(READ_STEP, MAX_ANSWER + 1 - size)
        parts.append(resp.read(step))
        size += len(parts[-1])
        if len(parts[-1]) < step:          # the end, or a cut-off body (another read() would close it quietly)
            break
    raw = b"".join(parts)
    if size <= MAX_ANSWER:
        raw += resp.read()
        owed = getattr(resp, "length", None)        # Content-Length's bytes not yet read; HTTPError passes it on
        if isinstance(owed, int) and owed > 0:
            raise http.client.IncompleteRead(raw, owed)
    return raw


# What VERIFY_X509_STRICT (on by default from Python 3.13) adds to the check, as OpenSSL words it.
STRICT_TLS_RE = re.compile(r"Key Identifier|Basic Constraints|key usage|Subject Alt|name empty|explicit ECC|"
                           r"X509v3|Path length|invalid CA certificate", re.IGNORECASE)


def tls_hint(ctx: ssl.SSLContext | None, err: BaseException) -> str:
    """A hint for a certificate that only the strict check refuses."""
    reason = getattr(err, "reason", err)
    if (ctx is not None and ctx.verify_flags & ssl.VERIFY_X509_STRICT
            and isinstance(reason, ssl.SSLCertVerificationError) and STRICT_TLS_RE.search(str(reason))):
        return "; Python 3.13+ checks certificates more strictly: make a new certificate, or see the README (TLS)"
    return ""


def ca_file(url: str, verify_tls: object) -> str | None:
    """The CA file Http reads for url and verify_tls, if any (install.sh's read check asks too)."""
    if url.startswith("http://") or not isinstance(verify_tls, str) or not verify_tls:
        return None
    return verify_tls


class Http:
    def __init__(self, base_url: str, verify_tls: bool | str = True, timeout: int = 20):
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        if base_url.startswith("http://"):
            ctx = None
        elif verify_tls is False:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        elif cafile := ca_file(base_url, verify_tls):
            try:
                ctx = ssl.create_default_context(cafile=cafile)
            except OSError as err:                  # ssl.SSLError too: not a PEM file
                # Root may read what RAN_AS can't: say who couldn't (only for "Permission denied").
                reader = f" (read as {RAN_AS})" if RAN_AS and isinstance(err, PermissionError) else ""
                raise ConfigError(f"verify_tls: cannot read CA file {verify_tls}: {err.strerror or err}{reader}") from err
        else:
            ctx = ssl.create_default_context()
        self.ctx = ctx
        self.cookies = http.cookiejar.CookieJar()
        handlers: list[Any] = [urllib.request.HTTPCookieProcessor(self.cookies)]
        if ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        # A redirect is not followed: urllib would send the key headers to wherever it points.
        self.opener = urllib.request.build_opener(_NoRedirect(), *handlers)
        self.headers: dict[str, str] = {"Accept": "application/json"}
        self.secrets: tuple[str, ...] = ()          # what the key headers hold: hidden once sent (sent_secret)
        self.last_size = 0                          # bytes of the last answer: paging counts them

    def request(self, method: str, path: str, body: Any = None,
                timeout: float | None = None) -> tuple[int, dict[str, str], Any]:
        data = None
        hdrs = dict(self.headers)
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        timeout = time_left(timeout or self.timeout)
        if timeout <= 0:
            raise Unreachable(f"{method} {self.base}{path}: no time left after SIGTERM")
        sent_secret(*self.secrets)
        try:
            req = urllib.request.Request(self.base + path, data=data, method=method, headers=hdrs)
            with self.opener.open(req, timeout=timeout) as resp:
                raw = _read_capped(resp)
                status, resp_headers = resp.status, {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as err:
            with err:                                   # an error is a response: read, then close
                status, resp_headers = err.code, {k.lower(): v for k, v in err.headers.items()}
                try:
                    raw = _read_capped(err)
                except (OSError, http.client.HTTPException) as read_err:      # e.g. a cut-off answer
                    raise ApiError(f"{method} {self.base}{path}: cannot connect: {server_text(read_err)}",
                                   status) from read_err
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as err:
            # ValueError: a URL urllib can't use; HTTPException: a bad port, a cut-off answer.
            raise Unreachable(f"{method} {self.base}{path}: cannot connect: {server_text(err)}"
                              f"{tls_hint(self.ctx, err)}") from err
        self.last_size = len(raw)
        if len(raw) > MAX_ANSWER:
            raise ApiError(f"{method} {self.base}{path}: answer over {MAX_ANSWER // 2**20} MiB", status)
        if 300 <= status < 400:
            location = resp_headers.get("location") or ""
            raise Redirected(f"{method} {self.base}{path}: HTTP {status}, redirect to {server_text(location)} "
                             "not followed: use the final address as url" if location else
                             f"{method} {self.base}{path}: HTTP {status}: unexpected answer", status, location)
        try:
            parsed = json.loads(raw) if raw else None
            if too_deep(parsed):                        # text, as 3.11's parse gives: every caller refuses it
                raise RecursionError
        except (ValueError, RecursionError):            # not JSON, not UTF-8, or nested too deep
            parsed = raw.decode(errors="replace")
        return status, resp_headers, parsed


# --------------------------------------------------------------------------- OPNsense

# What http.client raises for a body that ends too early, or whose chunks don't fit.
CUT_OFF = (http.client.IncompleteRead, http.client.LineTooLong)
READ_TRIES = 3


def cut_json(text: str) -> bool:
    """An answer Http.request gave back as text, because it is JSON that ends too early (or is garbled)."""
    if not text.lstrip().startswith(("{", "[")):        # a web page, say
        return False
    try:
        json.loads(text)
    except RecursionError:
        return False
    except ValueError:
        return True
    return False                                        # nested too deep


class OPNsense:
    """Thin client for the OPNsense REST API (System > Access > Users > API keys)."""

    def __init__(self, url: str, key: str, secret: str, verify_tls: bool | str = True):
        self.http = Http(url, verify_tls)
        token = base64.b64encode(f"{key}:{secret}".encode()).decode()
        self.http.headers["Authorization"] = f"Basic {token}"
        self.http.secrets = (key, secret, token)

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        status, _, data = self.http.request(method, "/api/" + path.lstrip("/"), body)
        if status >= 400:
            raise ApiError(f"OPNsense {method} {path}: HTTP {status}: {server_text(data)}", status)
        if isinstance(data, dict) and data.get("result") == "failed":
            raise Refused(f"OPNsense {method} {path} failed: {server_text(data.get('validations') or data)}")
        return data

    def _read(self, method: str, path: str, body: Any = None) -> Any:
        """_call for a read, never a write: asked again when the answer comes cut off, as OPNsense 26.7 can do
        with one over 64 KiB (core issue 11312)."""
        cut: ApiError | None = None
        for _ in range(READ_TRIES):
            try:
                data = self._call(method, path, body)
            except Unreachable as err:
                if not isinstance(err.__cause__, CUT_OFF):
                    raise
                cut = err
            else:
                if not (isinstance(data, str) and cut_json(data)):
                    return data
        raise Unreachable(f"OPNsense {method} {path}: the answer was cut off, {READ_TRIES} times in a row "
                          "(README, Requirements)") from cut

    def _search(self, path: str, text: tuple[str, ...] = (), need: tuple[str, ...] = ()) -> list[dict[str, Any]]:
        data = self._read("POST", path, {"current": 1, "rowCount": -1, "searchPhrase": ""})
        if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
            raise ApiError(f"OPNsense POST {path}: unexpected answer {server_text(data)}")
        return checked_rows(data["rows"], f"OPNsense POST {path}", text, need)

    # VLANs (Interfaces > Devices > VLAN)
    def vlans(self) -> list[dict[str, Any]]:
        path = "interfaces/vlan_settings/search_item"
        rows = self._search(path, text=("descr", "if"))
        for v in rows:
            # The planner reads it with int(): ASCII spaces only (not \x1c-\x1f), not over int()'s digit limit.
            if not re.fullmatch(r"(\s*[0-9]{1,9}\s*)?", str(v.get("tag") or ""), re.ASCII):
                raise ApiError(f"OPNsense POST {path}: unexpected answer {server_text(v)}")
        return rows

    def vlan_cards(self) -> dict[str, str]:
        """The VLAN form's cards (and VLAN devices), each with its text: "igb1 (<mac>) [LAN]", the
        interface's name in brackets when the card is assigned to one (card_label)."""
        path = "interfaces/vlan_settings/get_item"
        data = self._read("GET", path)
        vlan = data.get("vlan") if isinstance(data, dict) else None
        options = vlan.get("if") if isinstance(vlan, dict) else None
        if not isinstance(options, dict):
            raise ApiError(f"OPNsense GET {path}: unexpected answer {server_text(data)}")
        return {k: str((v.get("value") if isinstance(v, dict) else None) or k) for k, v in options.items() if k}

    def _write(self, path: str, body: dict[str, Any], done: tuple[str, ...] = ("saved",)) -> None:
        # add and set answer {"result": "saved"}, del "deleted" or "not found" (Base/ApiMutableModelControllerBase.php);
        # any other 200 (a proxy or portal page) saved nothing.
        data = self._call("POST", path, body)
        if not isinstance(data, dict) or data.get("result") not in done:
            raise ApiError(f"OPNsense POST {path}: unexpected answer {server_text(data)}")

    # Dnsmasq DHCP leases and hosts (Services > Dnsmasq DNS & DHCP)
    def leases(self) -> list[dict[str, Any]]:
        # Paging only from a POST body (at most 9999 rows), so the GET sends none.
        data = self._read("GET", "dnsmasq/leases/search")
        if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
            raise ApiError(f"OPNsense GET dnsmasq/leases/search: unexpected answer {server_text(data)}")
        return checked_rows(data["rows"], "OPNsense GET dnsmasq/leases/search",
                            ("address", "ip", "hwaddr", "mac", "if", "if_descr"))

    def hosts(self) -> list[dict[str, Any]]:
        return self._search("dnsmasq/settings/search_host", text=("host", "descr"))

    def host_template(self) -> dict[str, Any]:
        data = self._read("GET", "dnsmasq/settings/get_host")
        host = data.get("host") if isinstance(data, dict) else None
        return host if isinstance(host, dict) else {}

    def add_host(self, host: dict[str, Any]) -> None:
        self._write("dnsmasq/settings/add_host", {"host": host})

    def set_host(self, uuid: str, host: dict[str, Any]) -> None:
        self._write(f"dnsmasq/settings/set_host/{path_part(uuid)}", {"host": host})

    def del_host(self, uuid: str) -> None:
        self._write(f"dnsmasq/settings/del_host/{path_part(uuid)}", {}, ("deleted", "not found"))

    # Seconds for a reload: OPNsense allows each backend step 120 (Core/Backend.php), but one running
    # when a SIGTERM comes must end within STOP_WORK, before the stop's 90 s grace runs out.
    RELOAD_TIMEOUT = 60

    def _reconfigure(self, path: str, messages_warn: bool = False) -> None:
        # Both answer {"status": "ok"}. Dnsmasq's, on 26.7 and later, for a service that fails to start
        # or reload: HTTP 200 {"status": "failed", "status_msg": ...} (core, Base/ApiMutableServiceControllerBase.php
        # reconfigureAction; 25.7 and 26.1 answer "ok": apply_dnsmasq asks). The aliases' throws a
        # UserException, {"errorMessage": ...}, when "filter refresh_aliases" reports messages
        # (Firewall/Api/AliasController.php reconfigureAction).
        status, _, data = self.http.request("POST", "/api/" + path, {}, timeout=self.RELOAD_TIMEOUT)
        if messages_warn and isinstance(data, dict) and data.get("errorMessage") and data.get("errorTitle"):
            # A UserException (only it has a title, api.php error_output): messages about any alias,
            # also ones made by hand; the changes are already saved. A PHP error is a failed reload.
            say(f"warning: OPNsense alias reload: {printable(server_text(data['errorMessage']))}", file=sys.stderr)
            return
        if status >= 400:
            raise ApiError(f"OPNsense POST {path}: HTTP {status}: {server_text(data)}", status)
        if not isinstance(data, dict) or str(data.get("status", "")).lower() != "ok":
            msg = data.get("status_msg") if isinstance(data, dict) else None
            raise ApiError(f"OPNsense POST {path} failed: {server_text(msg or data)}")

    def apply_dnsmasq(self) -> None:
        self._reconfigure("dnsmasq/service/reconfigure")
        # The reload is a stop and a start; 25.7 and 26.1 answer "ok" also when the start failed.
        data = self._call("GET", "dnsmasq/service/status")
        if isinstance(data, dict) and data.get("status") == "stopped":
            raise ApiError("OPNsense: Dnsmasq is not running after the reload")

    # Firewall aliases (Firewall > Aliases)
    def aliases(self) -> list[dict[str, Any]]:
        return self._search("firewall/alias/search_item", need=("name",))

    def add_alias(self, alias: dict[str, Any]) -> None:
        self._write("firewall/alias/add_item", {"alias": alias})

    def set_alias(self, uuid: str, alias: dict[str, Any]) -> None:
        self._write(f"firewall/alias/set_item/{path_part(uuid)}", {"alias": alias})

    def apply_aliases(self) -> None:
        self._reconfigure("firewall/alias/reconfigure", messages_warn=True)


# --------------------------------------------------------------------------- UniFi

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Turns every redirect into an HTTPError instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


SELF_HOSTED_MARK = re.compile(r"<base\s+href=[\"']/manage/[\"']", re.IGNORECASE)


def jwt_csrf(value: str) -> str | None:
    """The csrfToken claim of a UniFi OS session cookie, a JWT (its signature is not checked)."""
    try:
        part = value.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError, RecursionError):      # binascii.Error is a ValueError
        return None
    token = claims.get("csrfToken") if isinstance(claims, dict) else None
    if isinstance(token, str) and token and token.isascii() and not CONTROL_RE.search(token):
        return token
    return None


class UniFiClassic:
    """The UniFi Network 'classic' API (the one the web page uses; undocumented).

    With an API key (UniFi OS Server or console): header X-API-KEY, paths
    /proxy/network/api/s/<site>/... . Without a key: a local admin login, on
    UniFi OS (/api/auth/login) or a legacy self-hosted Network Application
    (https://host:8443, /api/login, no /proxy/network prefix).
    """

    def __init__(self, url: str, *, site: str = "default", api_key: str | None = None,
                 username: str | None = None, password: str | None = None,
                 unifi_os: bool | str = "auto", verify_tls: bool | str = True):
        self.http = Http(url, verify_tls)
        self.site = site
        self.api_key = api_key or None
        self.username, self.password = username, password
        self.logged_in = False
        if self.api_key:
            self.unifi_os = True          # API keys only exist on UniFi OS
            self.http.headers["X-API-KEY"] = self.api_key
            self.http.secrets = (self.api_key,)
        else:
            self.unifi_os = self._detect_unifi_os() if unifi_os == "auto" else bool(unifi_os)
        self.prefix = "/proxy/network" if self.unifi_os else ""

    def _detect_unifi_os(self) -> bool:
        # UniFi OS answers its root with 200; the self-hosted app redirects to /manage. Asked as a
        # browser would (no JSON Accept); the root page's cookies don't go with the sign-in.
        accept = self.http.headers.pop("Accept", None)
        try:
            status, _, page = self.http.request("GET", "/", timeout=10)
        except Redirected:
            return False
        finally:
            if accept is not None:
                self.http.headers["Accept"] = accept
            self.http.cookies.clear()
        # While it starts, the self-hosted app answers every path with a status page (200)
        # under /manage/; UniFi OS's page has no such marker (as aiounifi checks).
        return status == 200 and not (isinstance(page, str) and SELF_HOSTED_MARK.search(page))

    def can_login(self) -> bool:
        return bool(self.username and self.password)

    def login(self) -> None:
        if not self.can_login():
            raise ConfigError("UniFi: no api_key and no username/password in the config")
        self.http.headers.pop("X-API-KEY", None)
        path = "/api/auth/login" if self.unifi_os else "/api/login"
        sent_secret(self.password)
        status, headers, data = self.http.request("POST", path, {"username": self.username, "password": self.password})
        if status >= 400:
            raise LoginError(f"UniFi login failed: HTTP {status}: {server_text(data)}", status)
        token = headers.get("x-csrf-token") or headers.get("x-updated-csrf-token")
        if not token:
            token = next((c.value for c in self.http.cookies if c.name == "csrf_token"), None)
        if not token:                    # some UniFi OS builds send it only inside the session cookie
            token = next((t for c in self.http.cookies
                          if c.name in ("TOKEN", "UOS_TOKEN") and c.value and (t := jwt_csrf(c.value))), None)
        if token:
            self.http.headers["X-CSRF-Token"] = token
        self.logged_in = True
        SESSIONS.append(self)

    def login_for_key(self) -> None:
        """Signs in with the local admin in the key's place; refused: the key stays, for what it may do."""
        key, self.api_key = self.api_key, None
        try:
            self.login()
        except ApiError:
            self.api_key = key
            if key:
                self.http.headers["X-API-KEY"] = key
            raise

    def logout(self, timeout: float = 10) -> None:
        """Ends the sign-in's session: POST /api/auth/logout on UniFi OS (Art-of-WiFi Client.php),
        /api/logout self-hosted (the UniFi wiki's API list). Errors are ignored."""
        if not self.logged_in:
            return
        self.logged_in = False
        try:
            self.http.request("POST", "/api/auth/logout" if self.unifi_os else "/api/logout", timeout=timeout)
        except ApiError:
            pass

    @staticmethod
    def _quoted(path: str, status: int, data: Any) -> str:
        """An answer as an error quotes it. The networks' rows hold WAN and VPN passwords: of their answers
        only what says why (meta, error) or an error's text."""
        if path.startswith("rest/networkconf"):
            if isinstance(data, dict):
                data = {k: data[k] for k in ("meta", "error", "code", "message") if k in data} or NOT_SHOWN
            elif status < 400 or not isinstance(data, str):
                data = NOT_SHOWN
        return server_text(data)

    def _call(self, method: str, path: str, body: Any = None, timeout: float | None = None) -> list[dict[str, Any]]:
        if not self.api_key and not self.logged_in:
            self.login()
        full = f"{self.prefix}/api/s/{path_part(self.site)}/{path.lstrip('/')}"
        status, headers, data = self.http.request(method, full, body, timeout=timeout)
        if status in (401, 403) and self.api_key and not self.logged_in and self.can_login():
            # The API key was refused on the classic API: fall back to the local admin login.
            say(f"note: UniFi classic API refused the API key (HTTP {status}); using the username/password login")
            self.login_for_key()
            status, headers, data = self.http.request(method, full, body, timeout=timeout)
        new_token = headers.get("x-updated-csrf-token")
        if new_token:
            self.http.headers["X-CSRF-Token"] = new_token
        meta = data.get("meta") if isinstance(data, dict) else None
        if status < 400 and isinstance(data, dict) and not isinstance(meta, dict):
            raise ApiError(f"UniFi {method} {path}: unexpected answer {self._quoted(path, status, data)}")
        if status >= 400 or not isinstance(meta, dict) or meta.get("rc") != "ok":
            said = f"UniFi {method} {path}: HTTP {status}: {self._quoted(path, status, data)}"
            if status in (401, 403) and self.api_key:
                raise KeyRefused(f"{said} (the API key was refused here; "
                                 "add a local admin username/password to the config; a UniFi Fabric member takes API keys "
                                 "only)", status)
            raise ApiError(said, status)
        rows, count = data.get("data", []), meta.get("count")
        # meta.count above the rows sent: the server cut the list.
        if isinstance(rows, list) and isinstance(count, int) and not isinstance(count, bool) and len(rows) < count:
            raise ApiError(f"UniFi {method} {path}: answer cut short ({len(rows)} of {count} rows)")
        return rows

    def may_write(self) -> bool | None:
        """Whether the signed-in admin may change this site, by its role there; None: not told. A key shows
        its admin's role, and can still be read-only itself (UniFiOfficial.may_write)."""
        try:
            rows = self._call("GET", "self")
        except LoginError:
            raise
        except ApiError:
            return None
        me = rows[0] if isinstance(rows, list) and rows and isinstance(rows[0], dict) else {}
        if me.get("is_super") is True or me.get("site_role") == "admin":
            return True
        return False if me.get("site_role") == "readonly" else None

    def sites(self) -> list[dict[str, Any]]:
        """The sites the signed-in admin has: name (the short one, as in the paths) and desc."""
        status, _, data = self.http.request("GET", f"{self.prefix}/api/self/sites")
        rows = data.get("data") if isinstance(data, dict) else None
        if status != 200 or not isinstance(rows, list):
            raise ApiError(f"UniFi GET api/self/sites: HTTP {status}: {server_text(data)}", status)
        return checked_rows(rows, "UniFi GET api/self/sites", ("name", "desc"))

    # Networks (Settings > Networks)
    def networks(self) -> list[dict[str, Any]]:
        nets = [normalize_classic_network(n)
                for n in checked_rows(self._call("GET", "rest/networkconf"), "UniFi GET rest/networkconf", ("name",),
                                      quote=False)]
        for net in nets:
            # As OPNsense.vlans: a VLAN read as none would have the plan make a second network for it.
            n = net["raw"]
            if net["vlan"] is None and (net["third_party"] or n.get("vlan_enabled") and n.get("vlan") not in (None, "")):
                raise ApiError(f"UniFi GET rest/networkconf: unexpected answer: network '{net['name']}' with VLAN "
                               f"{server_text(n.get('vlan'))}")
        return nets

    def create_network(self, name: str, vlan: int, dhcp_guard: list[str] | None) -> None:
        # networkgroup as go-unifi (ubiquiti-community) sends it with a VLAN-only network.
        self._call("POST", "rest/networkconf", {"name": name, "purpose": "vlan-only", "vlan_enabled": True,
                                                "vlan": vlan, "enabled": True, "networkgroup": "LAN"})

    def update_network(self, net: dict[str, Any], name: str, dhcp_guard: list[str] | None) -> None:
        # The whole object, for a version that doesn't take a part of it (change_network).
        self._call("PUT", f"rest/networkconf/{path_part(net['id'])}", dict(net["raw"], name=name))

    def change_network(self, net_id: str, changes: dict[str, Any]) -> bool:
        """Sends only these fields of a network: the others stay as they are. False: read again, it doesn't have
        them (some versions are said to answer ok to a part of an object and keep the old values)."""
        self._call("PUT", f"rest/networkconf/{path_part(net_id)}", changes)
        try:
            rows = self.networks()
        except ApiError as err:
            raise NotReadBack(f"UniFi took a network's change, but it couldn't be checked: {err}") from err
        now: dict[str, Any] = next((n["raw"] for n in rows if n["id"] == net_id), {})
        return all((now.get(k) or "") == (v or "") for k, v in changes.items())

    def rename_network(self, net_id: str, name: str) -> None:
        """Changes only a network's name: its object read now, sent back whole with the new name, then
        read again. Any other difference is an error, with the fields' names (their values can be secrets), but for
        what UniFi does itself when it saves the default network the first time (seen on 11.1.61): it adds
        setting_preference, and leaves out dhcpdv6_enabled when that is off."""
        def read() -> dict[str, Any]:
            found = next((n["raw"] for n in self.networks() if n["id"] == net_id), None)
            if found is None:
                raise ApiError("UniFi GET rest/networkconf: the network to rename is gone")
            return found
        before = read()
        self._call("PUT", f"rest/networkconf/{path_part(net_id)}", dict(before, name=name))
        after = read()
        if after.get("name") != name:
            raise ApiError(f"UniFi: the network '{before.get('name')}' was not renamed to '{name}', though UniFi said ok")
        may_differ = {"name"} | ({"setting_preference"} - before.keys())
        if before.get("dhcpdv6_enabled") is False:
            may_differ |= {"dhcpdv6_enabled"} - after.keys()
        odd = sorted(k for k in (before.keys() | after.keys()) - may_differ if before.get(k) != after.get(k))
        if odd:
            raise ApiError(f"UniFi: renaming the network to '{name}' changed more than its name ({', '.join(odd)}): "
                           "check it in UniFi")

    def port_profiles(self) -> list[dict[str, Any]]:
        # Settings > Profiles > Ethernet Ports; the networks are named by the classic API's ids.
        return checked_rows(self._call("GET", "rest/portconf"), "UniFi GET rest/portconf",
                            ("name", "native_networkconf_id", "voice_networkconf_id"))

    # Clients (Client Devices)
    def known_clients(self) -> list[dict[str, Any]]:
        # Every client the server has ever seen, with the name/note you set.
        return checked_rows(self._call("GET", "rest/user"), "UniFi GET rest/user",
                            ("mac", "name", "note", "fixed_ip", "hostname", "last_ip", "last_connection_network_name",
                             "last_connection_network_id"))

    def connected_clients(self) -> list[dict[str, Any]]:
        # The clients connected right now, with their live address, network and time (seen_now).
        return checked_rows(self._call("GET", "stat/sta"), "UniFi GET stat/sta",
                            ("mac", "ip", "last_ip", "network", "last_connection_network_name", "name", "hostname",
                             "network_id", "last_connection_network_id"))

    def usergroups(self) -> list[dict[str, Any]]:
        return checked_rows(self._call("GET", "list/usergroup"), "UniFi GET list/usergroup")

    def device_macs(self, waiting: bool = True) -> set[str]:
        # UniFi's own devices (Art-of-WiFi UniFi-API-client, list_devices_basic: stat/device-basic, "mac", "adopted").
        # waiting: also those that wait to be adopted, which the official API's list doesn't have.
        rows = checked_rows(self._call("GET", "stat/device-basic"), "UniFi GET stat/device-basic", ("mac",))
        return {norm_mac(d.get("mac")) for d in rows if waiting or d.get("adopted") is not False} - {""}

    def update_client(self, client_id: str, fields: dict[str, str]) -> None:
        # name, note or both; the other fields stay. An empty text clears one (null doesn't).
        self._call("POST", f"upd/user/{path_part(client_id)}", fields)

    def forget_client(self, mac: str) -> None:
        # Slow on a large server (Art-of-WiFi UniFi-API-client, forget_sta): as long as OPNsense's reloads.
        self._call("POST", "cmd/stamgr", {"cmd": "forget-sta", "macs": [mac]}, timeout=60)

    def create_client(self, client: dict[str, str]) -> None:
        data = self._call("POST", "group/user", {"objects": [{"data": client}]})
        # The answer holds one result per object; a refused one can come inside an "ok" answer.
        inner = data[0] if isinstance(data, list) and data and isinstance(data[0], dict) else {}
        meta = inner.get("meta")
        if isinstance(meta, dict) and meta.get("rc") == "error":
            raise ApiError(f"UniFi POST group/user failed: {server_text(meta.get('msg') or meta)}", 400)    # as if on its own


# The password sign-ins of this process: main signs them out at the end (runs, --check, --setup).
SESSIONS: list[UniFiClassic] = []


def sign_out(ctrl_c: bool = False) -> None:
    """After a Ctrl-C (ctrl_c): 2 s a step (connect, each read), and another Ctrl-C stops signing out."""
    try:
        while SESSIONS:
            SESSIONS.pop().logout(2 if ctrl_c else 10)
    except KeyboardInterrupt:
        if not ctrl_c:
            raise
        SESSIONS.clear()


def ctrl_c_unwinding() -> bool:
    """In a finally: whether a Ctrl-C is leaving it, or a SIGTERM that came on top of one."""
    err = sys.exc_info()[1]
    return isinstance(err, KeyboardInterrupt) or (isinstance(err, Terminated)
                                                  and isinstance(err.__context__, KeyboardInterrupt))


class UniFiOfficial:
    """The official UniFi Network API (Integrations > API key; before Network 11 in Settings > Control Plane).

    Documented by Ubiquiti; base path /proxy/network/integration/v1. Used here for
    networks and Wi-Fi names: it can't name clients or change switch ports.
    """

    PAGE = 200
    MAX_PAGES = 500           # 100,000 rows: more is a server that never ends the list
    TIMEOUT = 45              # seconds; Network before 11.1.58 could stall these calls up to 40 s

    def __init__(self, url: str, api_key: str, *, site: str = "default", verify_tls: bool | str = True):
        self.http = Http(url, verify_tls, self.TIMEOUT)
        self.http.headers["X-API-KEY"] = api_key
        self.http.secrets = (api_key,)
        self.base = "/proxy/network/integration/v1"
        self.site_ref = site
        self._site: dict[str, Any] | None = None
        self._version: tuple[int, ...] | None = None

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        status, _, data = self.http.request(method, f"{self.base}/{path.lstrip('/')}", body)
        if status >= 400:
            msg = data
            if isinstance(data, dict):        # a refused key may answer {"error": {"message": ...}}
                inner = data.get("error")
                msg = data.get("message") or (inner.get("message") if isinstance(inner, dict) else None) or data
            raise ApiError(f"UniFi official API {method} {path}: HTTP {status}: {server_text(msg)}", status)
        return data

    def _paged(self, path: str, quote: bool = True) -> list[dict[str, Any]]:
        """Every page's rows; quote False: an error never quotes the answer (it can hold a password)."""
        def shown(value: Any) -> str:
            return f" {server_text(value)}" if quote else ""
        rows: list[dict[str, Any]] = []
        offset = size = 0
        for _ in range(self.MAX_PAGES):
            sep = "&" if "?" in path else "?"
            self.http.last_size = 0
            page = self._call("GET", f"{path}{sep}offset={offset}&limit={self.PAGE}")
            if not isinstance(page, dict) or not isinstance(page.get("data"), list):
                raise ApiError(f"UniFi official API GET {path}: unexpected answer{shown(page)}")
            # A server that ignores the limit could fill memory one 32 MiB page at a time.
            if len(page["data"]) > self.PAGE:
                raise ApiError(f"UniFi official API GET {path}: {len(page['data'])} rows on a page of {self.PAGE}")
            size += self.http.last_size
            if size > MAX_ANSWER:
                raise ApiError(f"UniFi official API GET {path}: answers over {MAX_ANSWER // 2**20} MiB in all; stopped")
            if not quote and not all(isinstance(row, dict) for row in page["data"]):
                raise ApiError(f"UniFi official API GET {path}: unexpected answer")
            rows += checked_rows(page["data"], f"UniFi official API GET {path}")
            offset += len(page["data"])
            total = page.get("totalCount")
            if not isinstance(total, (int, float)) or isinstance(total, bool):
                total = None                  # none or not a number: the last page is a short one
            if not page["data"] or (offset >= total if total is not None else len(page["data"]) < self.PAGE):
                return rows
        raise ApiError(f"UniFi official API GET {path}: over {self.MAX_PAGES} pages; stopped")

    def site(self) -> dict[str, Any]:
        if self._site is None:
            sites = checked_rows(self._paged("sites"), "UniFi official API GET sites", need=("id",))
            match = find_site(sites, self.site_ref)
            if match is None:
                raise ApiError(f"UniFi official API: no site '{self.site_ref}'; found: {site_names(sites)}"
                               + (f": {old}" if (old := no_short_names(sites)) else ""))
            self._site = match
        return self._site

    def site_id(self) -> str:
        """The site's id, as a path part."""
        return path_part(self.site()["id"])

    def short_name(self) -> str:
        """The site's short name (internalReference), which the classic API's paths take."""
        ref = self.site().get("internalReference")
        return ref if isinstance(ref, str) and ref else self.site_ref

    def may_write(self) -> bool | None:
        """Whether the key may change settings: asks for a network without any field, which UniFi refuses for
        the missing right (403) or the missing fields (400), so nothing is made. None: another answer."""
        try:
            status, _, data = self.http.request("POST", f"{self.base}/sites/{self.site_id()}/networks", {})
        except ApiError:
            return None
        if status == 403 and isinstance(data, dict) and data.get("code") == "api.forbidden":
            return False
        return True if status == 400 else None

    def version(self) -> tuple[int, ...]:
        """The Network application's version from /info, e.g. (10, 1, 84); () when it names none."""
        if self._version is None:
            self.note_version(self._call("GET", "info"))
        return self._version or ()

    def note_version(self, info: Any) -> None:
        """Keeps the version a /info answer names (--check has read it already)."""
        # Up to 9 digits a part (int() refuses over 4300): a longer number names no version.
        found = (re.match(r"[0-9]{1,9}(\.[0-9]{1,9})*(?!\.?[0-9])", str(info.get("applicationVersion", "")))
                 if isinstance(info, dict) else None)
        self._version = tuple(int(n) for n in found.group().split(".")) if found else ()

    def below_10(self) -> str:
        """The version when it has no networks or Wi-Fi names to read (before 10.0), else ""."""
        return ".".join(map(str, self.version())) if () < self.version() < (10,) else ""

    def vlan_max(self) -> int:
        # vlanId: 2-4000 in the OpenAPI files of 10.0.x, up to 4009 from 10.1.84 (1 is the default network's).
        return 4009 if self.version() >= (10, 1, 84) else 4000

    def devices(self) -> list[dict[str, Any]]:
        path = f"sites/{self.site_id()}/devices"
        return checked_rows(self._paged(path), f"UniFi official API GET {path}", ("macAddress", "name"))

    def device_macs(self) -> set[str]:
        # Adopted device overview: macAddress is required (OpenAPI v11.1.61).
        return {norm_mac(d.get("macAddress")) for d in self.devices()} - {""}

    def broadcasts(self) -> list[dict[str, Any]]:
        """The Wi-Fi names: id, name, enabled, networks and by_password, the networks its further passwords lead to.
        A network is its id, "" = the default one, None = not told. networks: the Wi-Fi's own; when UniFi doesn't
        tell that, by_password's. Nothing else of a row or record is kept or quoted: they hold passwords."""
        def ref(net: Any) -> str | None:
            kind, its_id = (net.get("type"), net.get("networkId")) if isinstance(net, dict) else (None, None)
            return "" if kind == "NATIVE" else its_id if kind == "SPECIFIC" and isinstance(its_id, str) else None

        def told(b: dict[str, Any]) -> tuple[Any, Any]:
            """Its own network and its passwords' ones, as the list or its record has them; None: nothing there."""
            security = b.get("securityConfiguration")
            if not isinstance(security, dict):
                return b.get("network"), None
            keys = security.get("presharedKeyNetworkIds")
            if keys is None and isinstance(keys := security.get("presharedKeys"), list):
                keys = [k.get("network") if isinstance(k, dict) else None for k in keys]
            return b.get("network"), keys

        def record(b: dict[str, Any]) -> dict[str, Any]:
            """The Wi-Fi's own record; {}: gone since the list was read. Its errors quote nothing."""
            where = f"{path}/{path_part(b.get('id'))}"
            try:
                full = self._call("GET", where)
            except Unreachable:
                raise
            except ApiError as err:
                if err.status == 404:
                    return {}
                raise ApiError(f"UniFi official API GET {where}: HTTP {err.status}", err.status) from None
            if not isinstance(full, dict):
                raise ApiError(f"UniFi official API GET {where}: unexpected answer")
            return full
        path = f"sites/{self.site_id()}/wifi/broadcasts"
        rows = []
        for b in self._paged(path, quote=False):
            if not isinstance(b.get("name"), str):
                raise ApiError(f"UniFi official API GET {path}: unexpected answer")
            own, keys = told(b)
            if own is None and keys is None:        # with further passwords, 11.1.61's list tells neither
                own, keys = told(record(b))
            by_password = (list(dict.fromkeys(ref(k) for k in keys)) if isinstance(keys, list)
                           else [] if keys is None else [None])
            rows.append({"id": b.get("id"), "name": b["name"], "enabled": b.get("enabled") is not False,
                         "networks": by_password if own is None and by_password else [ref(own)], "by_password": by_password})
        return rows

    def references(self, net_id: str) -> list[tuple[str, int, list[str]]]:
        """What UniFi says uses a network: (WIFI, DEVICE, CLIENT ..., how many, their ids where it gives them).
        Not all of it: a VLAN that only a trunk port carries shows none."""
        path = f"sites/{self.site_id()}/networks/{path_part(net_id)}/references"
        data = self._call("GET", path)
        rows = data.get("referenceResources") if isinstance(data, dict) else None
        found = []
        for row in checked_rows(rows, f"UniFi official API GET {path}", need=("resourceType",)):
            refs = row.get("references") or []
            ids = [r["referenceId"] for r in refs if isinstance(r, dict) and isinstance(r.get("referenceId"), str)] \
                if isinstance(refs, list) else []
            count = row.get("referenceCount")
            if isinstance(count, bool) or not isinstance(count, int):
                raise ApiError(f"UniFi official API GET {path}: unexpected answer {server_text(row)}")
            if count or ids:
                found.append((row["resourceType"], max(count, len(ids)), ids))
        return found

    def delete_network(self, net_id: str) -> None:
        # Without "force": UniFi refuses one it knows a use of.
        self._call("DELETE", f"sites/{self.site_id()}/networks/{path_part(net_id)}")

    def networks(self) -> list[dict[str, Any]]:
        path = f"sites/{self.site_id()}/networks"
        where = f"UniFi official API GET {path}"
        nets = []
        for n in checked_rows(self._paged(path), where, need=("id",)):
            if n.get("management") == "UNMANAGED":
                # The list leaves out DHCP Guarding; read the details of the networks we may manage.
                n = self._call("GET", f"{path}/{path_part(n['id'])}") or n
            nets.append(n)
        for n in checked_rows(nets, where, ("name",), ("id",)):
            guard = n.get("dhcpGuarding") or {}
            ips = guard.get("trustedDhcpServerIpAddresses") if isinstance(guard, dict) else None
            if not isinstance(guard, dict) or not (ips is None or isinstance(ips, list)
                                                   and all(isinstance(a, str) for a in ips)):
                raise ApiError(f"{where}: unexpected answer {server_text(n)}")
        normalized = [normalize_official_network(n) for n in nets]
        for net in normalized:
            # As OPNsense.vlans: a VLAN read as none would have the plan make a second network for it.
            if net["vlan"] is None and (net["third_party"] or net["raw"].get("vlanId") is not None):
                raise ApiError(f"{where}: unexpected answer {server_text(net['raw'])}")
        return normalized

    @staticmethod
    def _body(name: str, vlan: int, enabled: bool, dhcp_guard: list[str] | None) -> dict[str, Any]:
        body: dict[str, Any] = {"management": "UNMANAGED", "name": name, "enabled": enabled, "vlanId": vlan}
        if dhcp_guard:
            body["dhcpGuarding"] = {"trustedDhcpServerIpAddresses": dhcp_guard}
        return body

    def create_network(self, name: str, vlan: int, dhcp_guard: list[str] | None) -> None:
        self._call("POST", f"sites/{self.site_id()}/networks", self._body(name, vlan, True, dhcp_guard))

    def update_network(self, net: dict[str, Any], name: str, dhcp_guard: list[str] | None) -> None:
        guard = dhcp_guard if dhcp_guard is not None else net.get("dhcp_guard")
        self._call("PUT", f"sites/{self.site_id()}/networks/{path_part(net['id'])}",
                   self._body(name, net["vlan"], bool(net["raw"].get("enabled", True)), guard))


def find_site(sites: list[dict[str, Any]], ref: str) -> dict[str, Any] | None:
    """The site whose short name (internalReference), else id, else name is ref: a site named
    "default" doesn't beat the one whose short name is default."""
    return next((s for key in ("internalReference", "id", "name") for s in sites if s.get(key) == ref), None)


def no_short_names(sites: list[dict[str, Any]]) -> str:
    """What to do about a list without the sites' short names, which the classic API's paths need; "" = it has them."""
    return "" if any(s.get("internalReference") for s in sites) or not sites else (
        "an API key needs UniFi Network 9.1.119 or later here; before that, use a username and password")


def site_names(sites: list[dict[str, Any]]) -> str:
    return hide_sent(", ".join(f"{s.get('name')} ({s.get('internalReference')})" for s in sites) or "none")[:200]


# str.strip() alone also takes \x1c-\x1f and Unicode spaces: a VLAN with them is none (OPNsense refuses it).
ASCII_SPACE = " \t\n\r\f\v"


def normalize_classic_network(n: dict[str, Any]) -> dict[str, Any]:
    text = str(n.get("vlan", "")).strip(ASCII_SPACE)
    vlan = int(text) if n.get("vlan_enabled") and re.fullmatch(r"[0-9]{1,9}", text) else None   # int() refuses '²'
    return {"id": n.get("_id", ""), "name": n.get("name") or "", "vlan": vlan,
            "third_party": n.get("purpose") == "vlan-only", "dhcp_guard": None, "raw": n}


def normalize_official_network(n: dict[str, Any]) -> dict[str, Any]:
    raw_vlan = n.get("vlanId")
    vlan: int | None = None
    text = str(raw_vlan if raw_vlan is not None else "").strip(ASCII_SPACE)
    if isinstance(raw_vlan, int) and not isinstance(raw_vlan, bool):   # true: no VLAN, as on the classic API
        vlan = int(raw_vlan)
    elif re.fullmatch(r"[0-9]{1,9}", text):            # int() refuses '²' and over 4300 digits
        vlan = int(text)
    guard = (n.get("dhcpGuarding") or {}).get("trustedDhcpServerIpAddresses")
    return {"id": n.get("id", ""), "name": n.get("name") or "",
            "vlan": vlan,
            "third_party": n.get("management") == "UNMANAGED",
            # A guard saved over the classic API can have its unused places as "", which the official one refuses back.
            "dhcp_guard": guard_list(a for a in guard or [] if a.strip()), "raw": n}


# --------------------------------------------------------------------------- planning (pure)

def dhcp_guard_for(template: str | list | None, tag: int) -> list[str] | None:
    """'192.168.{vlan}.1' -> ['192.168.101.1'] for VLAN 101. None = leave DHCP Guarding alone."""
    if not template:
        return None
    templates = template if isinstance(template, list) else [template]
    return guard_list(t.replace("{vlan}", str(tag)) for t in templates)


def guard_list(addresses: Any) -> list[str]:
    """DHCP Guarding addresses as compared: each once, in one order."""
    return sorted(set(addresses))


def is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def address_key(text: str) -> tuple:
    """Sorts addresses by number (10.0.0.9 before 10.0.0.10), IPv4 first, anything else after them."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return (1, 0, text)
    return (0, address.version, int(address))


def net_ids(net: dict[str, Any]) -> set[str]:
    """A normalized network's ids: the classic API gives its own, the official API's (external_id) and, once a
    server has moved to new ids, the old one (legacy_id), which a client's record can still hold."""
    return {str(i) for i in (net.get("id"), net["raw"].get("external_id"), net["raw"].get("legacy_id")) if i}


def can_be_unused(net: dict[str, Any]) -> bool:
    """A Third-party Gateway network that isn't the default one (VLAN 1), which is one too on a UniFi without a
    gateway: the others are never called stale, and UniFi can't say what uses its default network (HTTP 500)."""
    return bool(net.get("third_party")) and not net["raw"].get("default") and net["vlan"] != 1


def default_network(nets: list[dict]) -> dict | None:
    """UniFi's default network, the one without a VLAN: marked so by the official API and by the classic one
    (whatever its name), else the only one with vlanId 1 (the official API of 10.0 marks none), else the only
    routed network without a VLAN. None: not one."""
    for its in (lambda n: n.get("default") is True, lambda n: n.get("attr_hidden_id") == "LAN",
                lambda n: n.get("vlanId") == 1,
                lambda n: n.get("purpose") == "corporate" and not n.get("vlan_enabled")):
        found = [n for n in nets if its(n["raw"])]
        if len(found) == 1:
            return found[0]
    return None


def card_label(card: str, text: str) -> str:
    """The interface a card is assigned to, from its text in OPNsense's VLAN form: "igb1 (<mac>) [LAN]" -> LAN."""
    found = re.fullmatch(rf"{re.escape(card)}(?: \([^()]*\))? \[(.+)\]", text.strip())
    return found[1].strip() if found else ""


def default_card(cfg: dict) -> str:
    """The card UniFi's default network goes with: vlans.default_card, else the only parent; "" = not known."""
    parents = setting(cfg, "vlans", "parents")
    return setting(cfg, "vlans", "default_card") or (parents[0] if len(parents) == 1 else "")


def plan_default_name(plan: Plan, cfg: dict, nets: list[dict], cards: Callable[[], dict[str, str]],
                      classic_nets: Callable[[], list[dict]]) -> None:
    """vlans.default_name: the default network called as OPNsense's interface on its card. Only the classic
    API can change the name alone (the official one wants the network's whole gateway configuration)."""
    mode, card = setting(cfg, "vlans", "default_name"), default_card(cfg)
    if mode == "off":
        return
    what = "UniFi's default network"
    if not card:
        plan.notes.append(f"{what}: name not checked; set vlans.default_card, the OPNsense card it goes with")
        return
    try:
        name = card_label(card, cards().get(card, ""))
    except ApiError as err:
        if mode == "rename" and no_sign_in(err):
            raise
        plan.notes.append(f"{what}: name not checked: {err}")
        return
    net = default_network(nets)
    if not name or net is None:
        plan.notes.append(f"{what}: name not checked: " + ("not found in UniFi" if name else
                                                            f"OPNsense has no interface name for {card}"))
        return
    if net["name"] == name:
        return
    differs = f"{what} is called '{net['name']}', OPNsense's interface on {card} '{name}'"
    if mode == "warn":
        plan.notes.append(differs)
        return
    try:
        rows = classic_nets()
    except ApiError as err:
        if no_sign_in(err):                 # each run would leave the name as it is and end as if all were well
            raise
        plan.notes.append(f"{differs}; not renamed: {err}")
        return
    own = next((n for n in rows if net_ids(n) & net_ids(net)), None)
    if own is None:
        plan.notes.append(f"{differs}; not renamed: UniFi's classic API doesn't show it")
        return
    new_names = renamed(plan)               # these go first: a name one of them gives up is free
    if name.casefold() in {name_to_be(n, new_names).strip().casefold() for n in rows + nets + created(plan)
                           if not net_ids(n) & net_ids(own)}:
        plan.notes.append(f"{differs}; not renamed: another UniFi network has that name")
        return
    plan.actions.append(Action("vlans", "update", f"UniFi: rename the default network '{net['name']}' -> '{name}'",
                               {"name": name, "default": True, "ids": net_ids(own)}, ref=own["id"]))


def renamed(plan: Plan) -> dict[str, str]:
    """The networks this plan renames: each id -> the new name. Settings may already use it (--setup writes it)."""
    names = {}
    for a in plan.actions:
        if a.job == "vlans" and a.op == "update" and a.ref:
            names.update(dict.fromkeys(a.payload.get("ids") or net_ids(a.payload["net"]), a.payload["name"]))
    return names


def name_to_be(net: dict, new_names: dict[str, str]) -> str:
    """A network's name once the plan's renames (renamed) are made."""
    return next((new_names[i] for i in net_ids(net) if i in new_names), net["name"])


def names_of(net: dict, new_names: dict[str, str]) -> set[str]:
    """The names a setting may call a network by: its own and the one this plan gives it, compared loosely."""
    return {n.strip().casefold() for n in (net["name"], *(new_names[i] for i in net_ids(net) if i in new_names))}


def plain_names(net: dict, new_names: dict[str, str]) -> set[str]:
    """names_of, also without the " (VLAN n)" plan_vlans adds while another has the name."""
    return {n for name in names_of(net, new_names) for n in (name, name.removesuffix(f" (vlan {net['vlan']})"))}


def meant(wanted: Collection[str], net: dict, new_names: dict[str, str], after: list[dict],
          opn_tags: Callable[[], set[int]]) -> set[str]:
    """The names of wanted (a setting's) that mean this network. "Name (VLAN n)" goes by "Name" too, unless another
    VLAN's network has it in after (nets_after's): not one whose VLAN OPNsense no longer has, as when a VLAN gets
    another number. opn_tags: OPNsense's VLANs, read only when a name needs them."""
    its = names_of(net, new_names)

    def has_it(other: dict, name: str) -> bool:
        return (other["name"].strip().casefold() == name and other["vlan"] != net["vlan"]
                and (not can_be_unused(other) or other["vlan"] in opn_tags()))
    return {w for w in plain_names(net, new_names) if w in wanted and (w in its or not any(has_it(n, w) for n in after))}


def some(names: list[str], most: int = 5) -> str:
    """'a, b, c' or 'a, b, c, d, e and 7 more'."""
    more = len(names) - most
    return ", ".join(names[:most]) + (f" and {more} more" if more > 0 else "")


def count_of(n: int, what: str) -> str:
    return f"{n} {what}{'' if n == 1 else 's'}"


def client_label(c: dict) -> str:
    return (c.get("name") or c.get("hostname") or "").strip() or norm_mac(c.get("mac")) or "?"


class NetworkUse:
    """What still uses a UniFi network that OPNsense has no VLAN for. No one list tells it all: UniFi's
    references leave out port profiles and a VLAN that only a trunk port carries, so the profiles and the clients
    are asked too. Each list is read once, when first needed; one that can't be read makes that part "not known".
    needed: an option that can't work without the classic API is on (vlans.delete_unused, a rename); its sign-in
    refused is then an error."""

    def __init__(self, official: UniFiOfficial | None, classic_nets: Callable[[], list[dict]],
                 clients: Callable[[], tuple[list[dict], list[dict]]], ports: Callable[[], list[dict]],
                 needed: bool = False):
        self.official, self.classic_nets, self.clients = official, classic_nets, clients
        self.ports, self.needed = ports, needed
        self.kept: dict[str, Any] = {}

    def _once(self, key: str, read: Callable[[], Any]) -> Any:
        if key not in self.kept:
            try:
                self.kept[key] = read()
            except ApiError as err:
                self.kept[key] = err
        if isinstance(self.kept[key], ApiError):
            raise self.kept[key]
        return self.kept[key]

    def of(self, net: dict) -> tuple[list[str], list[str]]:
        """(what uses it, what can't be told), in words."""
        uses: list[str] = []
        unknown: list[str] = []
        refs: list[tuple[str, int, list[str]]] = []
        if self.official is None:
            unknown.append("Wi-Fi names and devices (they need unifi.api_key)")
        else:
            try:
                if silent := self.kept.get("references"):       # no answer for an earlier network: 45 s each
                    raise silent
                refs = self.official.references(net["id"])
            except ApiError as err:
                if isinstance(err, Unreachable):
                    self.kept["references"] = err
                unknown.append(f"what UniFi says uses it ({err})")
            self._wifi(net, refs, uses, unknown)
        listed = self._clients(net, uses, unknown)
        self._ports(net, uses, unknown)
        for kind, count, ids in refs:
            if kind == "DEVICE":
                names: dict[Any, str] = {}
                with contextlib.suppress(ApiError):             # without the names, the count is said
                    names = {d.get("id"): d.get("name") or "" for d in self._once("devices", self.official.devices)}  # type: ignore[union-attr]
                known = sorted(names[i] for i in ids if names.get(i))
                uses.append(count_of(count, "UniFi device") + (f" ({some(known)})" if known else ""))
            elif kind != "WIFI" and not (kind == "CLIENT" and listed):
                uses.append(count_of(count, kind.lower().replace("_", " ")))
        return uses, unknown

    def _wifi(self, net: dict, refs: list[tuple[str, int, list[str]]], uses: list[str], unknown: list[str]) -> None:
        count, ids = next(((n, i) for kind, n, i in refs if kind == "WIFI"), (0, []))
        names: list[str] = []
        try:
            rows = self._once("wifi", self.official.broadcasts)  # type: ignore[union-attr]
        except ApiError as err:
            unknown.append(f"Wi-Fi names ({err})")
        else:
            names = sorted(b["name"] + ("" if b["enabled"] else " (turned off)") for b in rows
                           if net["id"] in b["networks"] + b["by_password"] or b["id"] in ids)
            if odd := sorted(b["name"] for b in rows if None in b["networks"] + b["by_password"] and b["id"] not in ids):
                unknown.append(f"the network of Wi-Fi {some(odd)}")
        if names:
            uses.append(f"Wi-Fi {some(names)}")
        elif count:
            uses.append(count_of(count, "Wi-Fi name"))

    def _own(self, net: dict) -> dict | None:
        """The network on the classic API, whose ids that API's lists hold."""
        return next((n for n in self._once("nets", self.classic_nets) if net_ids(n) & net_ids(net)), None)

    def _ports(self, net: dict, uses: list[str], unknown: list[str]) -> None:
        """The port profiles that have it as their native or voice network. UniFi deletes it all the same, and
        puts the ports of such a profile on the default network, with every VLAN allowed (11.1.61)."""
        try:
            ids = net_ids(self._own(net) or net)
        except ApiError:
            return                                  # said with the clients, which need that list too
        try:
            rows = self._once("ports", self.ports)
        except ApiError as err:
            if self.needed and no_sign_in(err):
                raise
            unknown.append(f"port profiles ({err})")
            return
        if names := sorted(p.get("name") or "?" for p in rows
                           if {p.get("native_networkconf_id"), p.get("voice_networkconf_id")} & ids):
            uses.append(f"port profile {some(names)}")

    def _clients(self, net: dict, uses: list[str], unknown: list[str]) -> bool:
        """The clients last seen on it, or set to it (a fixed address there, a network of their own)."""
        try:
            own = self._own(net)
            stored, others = self._once("clients", self.clients)
        except ApiError as err:
            if self.needed and no_sign_in(err):
                raise
            unknown.append(f"clients ({err})")
            return False
        if own is None or not stored:           # a UniFi in use knows some: else a wrong site or a bad answer
            unknown.append("clients")
        ids = net_ids(own or net)

        def on(c: dict) -> bool:
            its = [c.get("last_connection_network_id"), c.get("network_id")]
            if c.get("virtual_network_override_enabled"):
                its.append(c.get("virtual_network_override_id"))
            # The name counts whatever the id: a network deleted and made again leaves the first one's in the record.
            return any(isinstance(i, str) and i in ids for i in its) or names_of(net, {}) == {
                (c.get("last_connection_network_name") or "").strip().casefold()} or (
                c.get("vlan_now") is not None and c["vlan_now"] == net["vlan"])
        if self.official:                       # else nothing is deleted, and more isn't known
            unplaced = {norm_mac(c.get("mac")) for c in stored + others if c.get("network_told") is False}
            if unplaced:
                with contextlib.suppress(ApiError):             # not read: they count
                    unplaced -= {norm_mac(d.get("macAddress")) for d in self._once("devices", self.official.devices)}
            if unplaced:
                unknown.append(f"the network of {count_of(len(unplaced), 'connected client')}")
        there = sorted(client_label(c) for c in stored + others if on(c))
        if there:
            uses.append(f"{count_of(len(there), 'client')} last seen on it or set to it ({some(there)})")
        return bool(there)


def plan_vlans(opn_vlans: list[dict], unifi_nets: list[dict], cfg: dict,
               supports_guard: bool = True, vlan_max: int = 4000,
               use: Callable[[dict], tuple[list[str], list[str]]] | None = None) -> Plan:
    """unifi_nets are normalized networks (normalize_*_network); vlan_max: the official API's
    highest VLAN (UniFiOfficial.vlan_max), 4000 for the classic API (its own limit is not known).
    use: NetworkUse.of, for the networks OPNsense no longer has."""
    plan = Plan()
    parents = set(setting(cfg, "vlans", "parents"))
    exclude = {int(t) for t in setting(cfg, "vlans", "exclude_tags")}
    rename = setting(cfg, "vlans", "rename")
    guard_tmpl = setting(cfg, "vlans", "dhcp_guard") or None
    if guard_tmpl and not supports_guard:
        plan.notes.append("vlans.dhcp_guard is set but DHCP Guarding needs the official API "
                          "(unifi.api_key); left alone")
        guard_tmpl = None
    if not parents:
        plan.notes.append("vlans.parents is empty: syncing VLANs on every parent, including WAN "
                          "VLANs. Set it to your LAN trunk interface(s).")

    by_tag: dict[int, dict] = {}
    for net in unifi_nets:
        # Prefer the Third-party Gateway network when two share a VLAN number.
        if net.get("vlan") and (net["vlan"] not in by_tag or net.get("third_party")):
            by_tag[net["vlan"]] = net
    taken: dict[str, str] = {n.get("name", "").lower(): n.get("id", "") for n in unifi_nets}

    cards: dict[int, set[str]] = {}
    left_out: dict[int, str] = {}        # tag -> the setting that keeps it out of UniFi
    for v in opn_vlans:
        tag = int(v.get("tag") or 0)
        if tag in exclude:
            left_out[tag] = "vlans.exclude_tags"
        elif parents and v.get("if") not in parents:
            left_out.setdefault(tag, "vlans.parents")
        elif tag:
            cards.setdefault(tag, set()).add(str(v.get("if") or ""))
    # One tag on two cards would be two UniFi networks with one VLAN number: neither is synced.
    shared = {t for t, c in cards.items() if len(c) > 1}
    for tag in sorted(shared):
        plan.notes.append(f"VLAN {tag} is on two cards ({', '.join(sorted(cards[tag]))}); skipped")
    wanted_tags = set(shared)        # no "no matching OPNsense VLAN" note for them
    rows = [v for v in sorted(opn_vlans, key=lambda r: int(r.get("tag") or 0))
            if (tag := int(v.get("tag") or 0)) and tag not in exclude and (not parents or v.get("if") in parents)
            and tag not in shared]
    # The name each VLAN wants: two networks that swap names wait for each other for ever.
    wanted_name = {tag: (v.get("descr") or "").strip() or f"VLAN{tag}" for v in rows
                   if 2 <= (tag := int(v.get("tag") or 0)) <= vlan_max}
    swaps: set[tuple[int, int]] = set()
    for v in rows:
        tag = int(v.get("tag") or 0)
        wanted_tags.add(tag)
        if not 2 <= tag <= vlan_max:                         # the official API's vlanId range, on both APIs
            plan.notes.append(f"VLAN {tag}: UniFi takes VLAN 2-{vlan_max}; skipped (add it to vlans.exclude_tags)")
            continue
        name = (v.get("descr") or "").strip() or f"VLAN{tag}"
        guard = dhcp_guard_for(guard_tmpl, tag)
        bad = [g for g in guard or [] if not is_address(g)]
        if bad:
            plan.notes.append(f"VLAN {tag}: {', '.join(bad)} is not an address; DHCP Guarding left alone")
            guard = None
        existing = by_tag.get(tag)
        if existing is None:
            if name.lower() in taken:
                if f"{name} (VLAN {tag})".lower() in taken:
                    plan.notes.append(f"VLAN {tag}: UniFi already has networks named '{name}' and "
                                      f"'{name} (VLAN {tag})'; skipped")
                    continue
                name = f"{name} (VLAN {tag})"
            taken[name.lower()] = "new"
            extra = f", DHCP Guarding {', '.join(guard)}" if guard else ""
            plan.actions.append(Action("vlans", "create",
                                       f"UniFi: create Third-party Gateway network '{name}' (VLAN {tag}{extra})",
                                       {"name": name, "vlan": tag, "dhcp_guard": guard}))
            continue
        if not existing.get("third_party"):
            plan.notes.append(f"VLAN {tag}: UniFi network '{existing.get('name')}' uses this VLAN but is not a "
                              "Third-party Gateway network; left alone")
            continue
        new_name = existing.get("name", "")
        changes = []
        if rename and existing.get("name") != name:
            holder = taken.get(name.lower(), existing.get("id"))
            other = next((t for t, n in by_tag.items() if n.get("id") == holder and n.get("third_party")), 0)
            if (holder != existing.get("id") and other in wanted_name
                    and wanted_name[other].lower() == existing.get("name", "").lower()):
                pair = (min(tag, other), max(tag, other))
                if pair not in swaps:
                    swaps.add(pair)
                    plan.notes.append(f"VLAN {pair[0]} and {pair[1]} swap names: rename one in UniFi by hand")
            elif holder != existing.get("id"):
                plan.notes.append(f"VLAN {tag}: not renaming '{existing.get('name')}' to '{name}', "
                                  "that name is already used by another UniFi network")
            else:
                old = existing.get("name", "").lower()
                if taken.get(old) == existing.get("id"):        # the rename goes first: a later create may take it
                    del taken[old]
                taken[name.lower()] = existing.get("id", "")
                new_name = name
                changes.append(f"rename '{existing.get('name')}' -> '{name}'")
        if guard is not None and existing.get("dhcp_guard") != guard:
            changes.append(f"DHCP Guarding {', '.join(existing.get('dhcp_guard') or []) or 'off'} -> {', '.join(guard)}")
        if changes:
            plan.actions.append(Action("vlans", "update", f"UniFi: network VLAN {tag}: {'; '.join(changes)}",
                                       {"name": new_name, "vlan": tag, "dhcp_guard": guard, "net": existing},
                                       ref=existing.get("id")))

    delete = setting(cfg, "vlans", "delete_unused")
    if delete and not supports_guard:
        plan.notes.append("vlans.delete_unused needs the official API (unifi.api_key); nothing deleted")
        delete = False
    for tag, net in sorted(by_tag.items()):
        if tag in wanted_tags or not can_be_unused(net):
            continue
        its = f"UniFi network '{net.get('name')}' (VLAN {tag})"
        if tag in left_out or tag in exclude:           # excluded, and OPNsense may not have it at all
            plan.notes.append(f"{its}: left out by {left_out.get(tag, 'vlans.exclude_tags')}")
            continue
        uses, unknown = use(net) if use else ([], [])
        said = f"{its} has no matching OPNsense VLAN."
        if uses:
            said += f" Still used by: {'; '.join(uses)}."
        elif use and not unknown:
            said += " UniFi shows no Wi-Fi name, device, client or port profile on it, but a switch port can still carry it."
        if unknown:
            said += f" Not known: {'; '.join(unknown)}."
        stays = "Left as is" if uses else "Left as is; delete it in UniFi if it is stale"
        if delete and use and not uses and not unknown:
            if not rows:                                 # a wrong card or a bad answer would look the same
                stays = "Not deleted: OPNsense shows no VLAN to sync at all"
            elif isinstance(made := net["raw"].get("metadata"), dict) and made.get("origin") not in (None, "USER_DEFINED"):
                stays = "Not deleted: UniFi made it itself"
            else:
                plan.actions.append(Action("vlans", "delete", f"UniFi: delete network '{net.get('name')}' (VLAN {tag}): "
                                           "OPNsense has no such VLAN and UniFi shows no use of it",
                                           {"net": net, "said": said}, ref=net.get("id")))
                continue
        plan.notes.append(f"{said} {stays}.")
    return plan


def keep_left_out(plan: Plan, nets: list[dict], left_out_names: Collection[str], opn_tags: set[int]) -> None:
    """Takes back the deletions of networks that left_out_names (joins.exclude_networks) means, all renames made:
    with one of those deleted, no message would be sent any more."""
    after = nets_after(nets, plan)
    for a in [a for a in plan.actions if a.op == "delete"]:
        if meant(left_out_names, a.payload["net"], {}, after, lambda: opn_tags):
            plan.actions.remove(a)
            plan.notes.append(f"{a.payload['said']} Not deleted: joins.exclude_networks names it.")


def plan_networks(opn: OPNsense, official: UniFiOfficial | None, nets: list[dict], cfg: dict,
                  classic_nets: Callable[[], list[dict]],
                  use: Callable[[dict], tuple[list[str], list[str]]] | None = None,
                  left_out_names: Collection[str] = (), opn_vlans: list[dict] | None = None) -> Plan:
    """The vlans job's plan. --check and --setup make it too, for the names the networks will have.
    left_out_names: joins.exclude_networks as compared: networks delete_unused keeps. opn_vlans: OPNsense's VLANs,
    when they are read already."""
    vlans = opn.vlans() if opn_vlans is None else opn_vlans
    plan = plan_vlans(vlans, nets, cfg, supports_guard=official is not None,
                      vlan_max=official.vlan_max() if official else 4000, use=use)
    plan_default_name(plan, cfg, nets, opn.vlan_cards, classic_nets)
    plan.notes += doubtful_names(plan, official is not None)
    keep_left_out(plan, nets, left_out_names,
                  {int(v.get("tag") or 0) for v in vlans} | {int(t) for t in setting(cfg, "vlans", "exclude_tags")})
    return plan


def lasting_names(opn: OPNsense, official: UniFiOfficial | None, nets: list[dict], cfg: dict,
                  classic_nets: Callable[[], list[dict]]) -> dict[str, str]:
    """As renamed, once the runs have made every rename: one to a name another network still has waits for the
    run after that one's own."""
    names: dict[str, str] = {}
    made: list[dict] = []                               # the networks they create: these take names too

    def as_called(rows: list[dict]) -> list[dict]:
        return [{**n, "name": name_to_be(n, names)} for n in rows]
    with contextlib.suppress(ApiError):                 # not planned: the names stay
        for _ in nets:                                  # each run gives at least one its last name
            plan = plan_networks(opn, official, as_called(nets + made), cfg, lambda: as_called(classic_nets()))
            if not (new := renamed(plan)):
                break
            names.update(new)
            made += created(plan)
    return names


def excluded_names(joins_cfg: dict) -> dict[str, str]:
    """joins.exclude_networks: each name as compared -> as written."""
    return {n.strip().casefold(): n for n in setting(joins_cfg, "joins", "exclude_networks")}


def doubtful_names(plan: Plan, official: bool) -> list[str]:
    """A note for each network name of the plan that UniFi may refuse for its length. Still tried: the limits are
    those of Network 11.1.61 (official: of the official API, else of the classic one), which counts as UTF-16 does."""
    notes = []
    for a in plan.actions:
        name = a.payload.get("name", "")
        if a.job != "vlans" or a.op == "delete" or name == a.payload.get("net", {}).get("name"):
            continue
        default = a.payload.get("default")              # its name goes over the classic API
        least, most = (2, 32) if official and not default else (1, 128)
        size = len(name.encode("utf-16-le", "surrogatepass")) // 2
        if not least <= size <= most:
            which = "UniFi's default network" if default else f"VLAN {a.payload['vlan']}"
            notes.append(f"{which}: UniFi may refuse the name '{name}' ({count_of(size, 'character')}; it takes {least} to "
                         f"{most}): change the description in OPNsense")
    return notes


def created(plan: Plan) -> list[dict]:
    """The networks this plan creates, as far as names go."""
    return [{"id": f"new {a.payload['vlan']}", "name": a.payload["name"], "vlan": a.payload["vlan"], "third_party": True,
             "raw": {}} for a in plan.actions if a.job == "vlans" and a.op == "create"]


def nets_after(nets: list[dict], plan: Plan) -> list[dict]:
    """The networks with the names this plan leaves them, and those it creates."""
    new_names = renamed(plan)
    return [{**n, "name": name_to_be(n, new_names)} for n in nets] + created(plan)


def excluded_gone(exclude: dict[str, str], nets: list[dict], plan: Plan) -> str:
    """The note for names in joins.exclude_networks that no UniFi network has, nor gets from the plan; "" = none.
    Such a network was renamed or deleted: its devices can't be told from the others."""
    new_names = renamed(plan)
    known = {name for n in nets + created(plan) for name in plain_names(n, new_names)}
    gone = [f"'{n}'" for key, n in exclude.items() if key not in known]
    return gone and (f"joins: UniFi has no network {' or '.join(gone)} (joins.exclude_networks): no message until "
                     f"{'that name is' if len(gone) == 1 else 'those names are'} changed") or ""


def excluded_changed(exclude: dict[str, str], nets: list[dict], plan: Plan, opn_tags: Callable[[], set[int]]) -> list[str]:
    """A note for each network that joins.exclude_networks means and no longer does after the plan: it gets another
    name, or was meant as "Name (VLAN n)" and another network gets "Name". None for a rename the setting still fits
    after: it has the new name, and the old one is another network's. opn_tags: as meant has it."""
    after, notes = nets_after(nets, plan), []
    known = {name for n in after for name in plain_names(n, {})}
    deleted = {a.ref for a in plan.actions if a.job == "vlans" and a.op == "delete"}
    for n, then in zip(nets, after, strict=False):          # after has the created ones too, last
        if n["id"] in deleted:
            continue
        name, new = n["name"], then["name"]
        was, now = meant(exclude, n, {}, nets, opn_tags), meant(exclude, then, {}, after, opn_tags)
        for old in was & names_of(n, {}) or was:
            if old in now or (now and old in known):
                continue
            if old in names_of(n, {}):
                notes.append(f"'{exclude[old]}' becomes '{new}': write the new name there instead, or messages stop or tell "
                             "of its devices (unless you mean a network that gets the old one)")
            else:
                why = f"which becomes '{new}'" if new != name else "another network gets that name"
                notes.append(f"'{exclude[old]}' no longer means '{name}', {why}: "
                             + (f"add '{new}' to leave it out too" if old in known else f"write '{new}' there instead"))
    return [f"joins.exclude_networks: {note}" for note in notes]


def plan_wifi(broadcasts: list[dict], nets: list[dict], cfg: dict, earlier: Plan, opn_tags: Callable[[], set[int]]) -> Plan:
    """The wifi job: a note for each Wi-Fi name of wifi.networks that is missing, turned off or on another
    network. One name can be several Wi-Fi networks (other access points, another band): its setting then lists
    their networks. earlier: the plan so far, for the names it gives; opn_tags: as meant has it."""
    plan, new_names = Plan(), renamed(earlier)
    expected = setting(cfg, "wifi", "networks")
    if not expected:
        plan.notes.append("wifi.networks is empty: no Wi-Fi name to check")
    by_id = {n["id"]: n for n in nets}
    default, after = default_network(nets), nets_after(nets, earlier)
    for ssid, want in expected.items():
        wants = {w.strip().casefold(): w for w in ([want] if isinstance(want, str) else want)}
        rows = [b for b in broadcasts if b["name"] == ssid]
        its, on = f"Wi-Fi '{ssid}'", " and ".join(f"'{w}'" for w in wants.values())
        if not rows:
            plan.notes.append(f"{its}: not in UniFi any more (expected on {on})")
            continue
        if not any(b["enabled"] for b in rows):
            plan.notes.append(f"{its}: turned off (expected on {on})")
            continue
        found: set[str] = set()                     # the wanted networks it is on
        wrong: list[str] = []
        for b in (b for b in rows if b["enabled"]):
            for ref in dict.fromkeys(b["networks"] + b["by_password"]):
                net = default if ref == "" else by_id.get(ref)
                match = (names_of(net, new_names) & set(wants) or meant(wants, net, new_names, after, opn_tags)) if net else set()
                found |= match
                if not match and ref in b["networks"]:      # one that only a password leads to needn't be in the setting
                    wrong.append(f"'{net['name']}'" if net else "a network UniFi doesn't name")
        if wrong:
            plan.notes.append(f"{its}: on {' and '.join(sorted(set(wrong)))}, expected on {on}")
        elif missing := [w for key, w in wants.items() if key not in found]:
            plan.notes.append(f"{its}: not on {' and '.join(repr(w) for w in missing)} (missing or turned off there)")
    return plan


def default_usergroup(groups: list[dict]) -> str | None:
    for g in groups:
        if g.get("attr_hidden_id") == "Default" or g.get("name") == "Default":
            return g.get("_id")
    return groups[0].get("_id") if groups else None


def live_vlan(c: dict) -> int | None:
    """The VLAN a stat/sta row has its client on. UniFi's network beside it can be missing, or another one, for
    hours. None: untagged, or not told (wired clients)."""
    text = str(c.get("vlan"))
    return int(text) if re.fullmatch(r"[0-9]{1,4}", text) and 2 <= int(text) <= 4094 else None


def seen_now(clients: list[dict], connected: list[dict]) -> tuple[list[dict], list[dict]]:
    """The stored clients, those connected right now with the live list's address, network and time: UniFi
    stores a client's when it leaves, so they can be old. Second, the connected ones it hasn't stored
    (a static address, never asked DHCP); their ids name no stored client."""
    live = {}
    for c in connected:
        mac = norm_mac(c.get("mac"))
        if mac:
            # Its network's id and name go together: one alone isn't completed with an older other one.
            now_on = ("network_id", "network") if c.get("network_id") or c.get("network") else (
                "last_connection_network_id", "last_connection_network_name")
            live[mac] = {**c, "last_ip": c.get("ip") or c.get("last_ip") or "",
                         "ip_now": c.get("ip") or "", "vlan_now": (vlan := live_vlan(c)),
                         "network_told": vlan is not None or now_on[0] == "network_id",     # else maybe just connected
                         "last_connection_network_id": c.get(now_on[0]), "last_connection_network_name": c.get(now_on[1]) or ""}
    rows = []
    for c in clients:
        now = live.get(norm_mac(c.get("mac")))
        if now:
            ip, network, net_id = now.get("ip") or "", c.get("last_connection_network_name"), c.get("last_connection_network_id")
            now_id, now_name = now["last_connection_network_id"], now["last_connection_network_name"]
            if not now_name and now_id in (None, "", net_id):           # not told, or the same one
                now_id, now_name = net_id, network
            elif not now_id and now_name == network:
                now_id = net_id
            old_ip = now["last_ip"] or c.get("last_ip")
            # Not known now, and it hasn't moved (by the id too: the network can have been renamed).
            if not ip and ((now_name or "") == (network or "") or (now_id and now_id == net_id)):
                ip = old_ip
            # old_ip: only when it has moved and its new address isn't known yet.
            c = {**c, "last_ip": ip, "old_ip": "" if ip else old_ip,
                 "last_connection_network_name": now_name, "last_connection_network_id": now_id,
                 "last_seen": now.get("last_seen") or c.get("last_seen"),
                 "hostname": c.get("hostname") or now.get("hostname"), "connected_now": True,
                 "ip_now": now["ip_now"], "vlan_now": now["vlan_now"], "network_told": now["network_told"]}
        rows.append(c)
    stored = {norm_mac(c.get("mac")) for c in clients}
    return rows, [c for mac, c in live.items() if mac not in stored]


def network_of(ip: str, networks: tuple[str, ...] | list[str] = ()) -> Any:
    """The network an IPv4 address is in: the smallest of names.networks that holds it, else its /24 (neither
    a Hosts entry nor UniFi says a network's size)."""
    holding = [n for n in map(ipaddress.ip_network, networks) if ipaddress.ip_address(ip) in n]
    return max(holding, key=lambda n: n.prefixlen, default=None) or ipaddress.ip_network(f"{ip}/24", strict=False)


def name_where_seen(entries: list[tuple[str, list[str]]], last_ip: str | None,
                    networks: tuple[str, ...] | list[str] = ()) -> str | None:
    """The one name of a device's Hosts entries (each a name and its addresses). Different names (a device
    reserved in two networks): that of the entry with last_ip, the address UniFi last saw the device at,
    else of those in its network (network_of). None: that doesn't leave one name."""
    names = {name for name, _ in entries}
    if len(names) > 1 and last_ip and is_address(last_ip) and ":" not in last_ip:
        for same in (lambda ip: ipaddress.ip_address(ip) == ipaddress.ip_address(last_ip),
                     lambda ip: network_of(ip, networks) == network_of(last_ip, networks)):
            there = {name for name, ips in entries if any(is_address(ip) and ":" not in ip and same(ip) for ip in ips)}
            if there:
                names = there
                break
    return names.pop() if len(names) == 1 else None


def name_where_leased(entries: list[tuple[str, list[str]]], mac: str, network: str, leases: list[dict],
                      networks: tuple[str, ...] | list[str] = ()) -> str | None:
    """name_where_seen for a device UniFi knows no address of (a wired one, when UniFi isn't the router).
    OPNsense's leases show the addresses of the network UniFi saw it in (the interface of that name): the
    device's own lease there, else other devices'. No lease on such an interface (UniFi calls the network
    something else): its own lease alone. None too when its only lease is elsewhere and says otherwise."""
    label = network.strip().casefold()
    own: set[str | None] = set()                # the names its leases on that interface give, ...
    others: set[str | None] = set()             # ... the other devices' there, ...
    elsewhere: set[str | None] = set()          # ... and its own on other interfaces
    for row in leases:
        ip = row.get("address") or row.get("ip")
        there = bool(label) and (row.get("if_descr") or "").strip().casefold() == label
        its = norm_mac(row.get("hwaddr") or row.get("mac")) == mac
        if ip and ":" not in ip and (there or its):         # IPv4 only
            (elsewhere if not there else own if its else others).add(name_where_seen(entries, ip, networks))
    names = elsewhere
    if own or others:
        names = (own - {None}) or (others - {None})
        if not own and not elsewhere <= names:
            return None
    return names.pop() if len(names) == 1 else None


def name_code(name: str) -> str:
    """names.clear_names: what a client's note carries after a name this script gave; it fits no other name."""
    return hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest()[:8]


def without_mark(note: str | None, mark: re.Pattern[str] = NOTE_MARK_RE) -> str:
    # The space before the mark goes with it, unless text follows right after: "#tv <mark>#printer" is two tags.
    return mark.sub(lambda m: " " if m.string[m.end():m.end() + 1].strip() else "", note or "").strip()


# One of these is set in the record of a client that has ever connected (seen_now's too).
SEEN_FIELDS = ("connected_now", "last_seen", "last_ip", "last_connection_network_id", "last_connection_network_name")

# The fields of a client this script added that has never connected; a value in any other one means it
# has, or was set up by hand (a fixed address, a block, ...).
ADDED_FIELDS = {"_id", "external_id", "site_id", "mac", "oui", "name", "note", "noted", "usergroup_id",
                "is_wired", "is_guest"}


def mark_mac(descr: str) -> str | None:
    """The MAC address after HOST_MARK in a Hosts entry's description; None: no mark, or none to read."""
    found = MARK_MAC_RE.match(descr, len(HOST_MARK)) if descr.startswith(HOST_MARK) else None
    return norm_mac(found[1]) if found else None


def reserved_macs(hosts: list[dict]) -> set[str]:
    """The MAC addresses with a Hosts entry; one unifi_to_opnsense wrote without reserve_ip has it in its mark only."""
    return {norm_mac(m) for h in hosts
            for m in split_multi(h.get("hwaddr")) or [mark_mac((h.get("descr") or "").strip()) or ""]} - {""}


def plan_name_clears(plan: Plan, hosts: list[dict], by_mac: dict[str, dict], group_id: str | None) -> None:
    """names.clear_names: the names this script gave (name_code) to devices that are in no Hosts entry any
    more. A client it added that never connected goes whole; a name changed since stays, without the mark."""
    reserved = reserved_macs(hosts)
    for mac, c in sorted(by_mac.items()):
        codes = NOTE_MARK_RE.findall(c.get("note") or "")
        if mac in reserved or not codes:
            continue
        name, note = (c.get("name") or "").strip(), without_mark(c.get("note"))
        if name_code(name) not in codes:
            plan.actions.append(Action("names", "update", f"UniFi: take the mark off the note of {mac} (its name was "
                                       "changed since)", {"note": note}, ref=c.get("_id")))
        elif (note or c.get("usergroup_id") not in (None, "", group_id)
              or any(value for key, value in c.items() if key not in ADDED_FIELDS)):
            plan.actions.append(Action("names", "delete", f"UniFi: clear the name '{name}' of {mac} (its Hosts entry is "
                                       "gone)", {"name": "", "note": note}, ref=c.get("_id")))
        else:
            plan.actions.append(Action("names", "delete", f"UniFi: remove client {mac} '{name}' (its Hosts entry is "
                                       "gone, it never connected)", {"mac": mac}))


def plan_names_to_unifi(hosts: list[dict], clients: list[dict], groups: list[dict], cfg: dict,
                        not_stored: list[dict] | None = None, leases: Callable[[], list[dict]] = list) -> Plan:
    """OPNsense owns the names: each Dnsmasq Hosts entry names its device(s) in UniFi. not_stored: the
    connected clients UniFi has no record of (seen_now); only their address and network are used. leases
    reads OPNsense's: called once, for the devices with several names and no address, old or new, in UniFi."""
    plan = Plan()
    name_from = setting(cfg, "names", "name_from")
    if name_from not in CONFIG_KEYS["names", "name_from"].allowed:
        raise ConfigError("names.name_from must be 'host' or 'description'")
    create_missing = setting(cfg, "names", "create_missing")
    clear_names = setting(cfg, "names", "clear_names")
    networks = setting(cfg, "names", "networks")

    # 1. What OPNsense says each MAC address should be called: each entry's name and addresses.
    named: dict[str, list[tuple[str, list[str]]]] = {}
    old = 0                              # entries the old direction wrote: their host is a slug of the UniFi name
    for h in hosts:
        descr = (h.get("descr") or "").strip()
        if descr.startswith(HOST_MARK):
            old += 1
            continue
        if SKIP_TAG in descr.lower():
            continue
        tag = NAME_TAG_RE.search(descr)
        name = tag[1].strip() if tag else ""
        if not name:
            name = (name_from == "description" and descr) or (h.get("host") or "").strip()
        if not name:
            continue
        for mac in (norm_mac(m) for m in split_multi(h.get("hwaddr"))):
            if mac:
                named.setdefault(mac, []).append((name, split_multi(h.get("ip"))))
    if old:
        entries, them = ("1 Hosts entry", "it") if old == 1 else (f"{old} Hosts entries", "them")
        plan.notes.append(f'names: {entries} made by names.direction = "unifi_to_opnsense" skipped '
                          f"(delete {them} if that direction is no longer used)")

    # 2. Compare with UniFi's client list.
    by_mac: dict[str, dict] = {}
    for client in clients:
        mac = norm_mac(client.get("mac"))
        if mac:
            by_mac.setdefault(mac, client)
    seen = {norm_mac(c.get("mac")): c for c in not_stored or []} | by_mac
    leased: list[dict] | None = None
    wanted: dict[str, str] = {}
    for mac, its_entries in sorted(named.items()):
        its = seen.get(mac, {})
        choice = name_where_seen(its_entries, its.get("last_ip"), networks)
        if choice is None and its and not (its.get("last_ip") or its.get("old_ip")):
            if leased is None:
                try:
                    leased = leases()
                except ApiError as err:
                    leased = []
                    plan.notes.append("OPNsense leases not read, so wired devices with several names are skipped: "
                                      f"{err}")
            choice = name_where_leased(its_entries, mac, its.get("last_connection_network_name") or "", leased, networks)
        if choice is None:
            plan.notes.append(f"{mac}: several OPNsense Hosts entries with different names; skipped until UniFi sees "
                              "it in one of their networks or only one name is left")
        else:
            wanted[mac] = choice
    group_id = default_usergroup(groups)

    for mac, name in sorted(wanted.items()):
        c, code = by_mac.get(mac), name_code(name)
        if c is None:
            if not create_missing:
                plan.notes.append(f"{name} ({mac}): UniFi has no record of it; named once it has one")
            elif not group_id:
                plan.notes.append(f"{name} ({mac}): UniFi has no record of it, and there is no client group to add it to")
            else:
                client = {"mac": mac, "name": name, "usergroup_id": group_id}
                if clear_names:
                    client["note"] = HOST_MARK + code
                plan.actions.append(Action("names", "create",
                                           f"UniFi: add client {mac} named '{name}' (UniFi has no record of it)", client))
            continue
        current = (c.get("name") or "").strip()
        fields = {}
        summary = f"UniFi: mark the name '{name}' of {mac} as this script's (in its note)"
        if current != name:
            fields["name"] = name
            was = f"'{current}'" if current else "no name"
            summary = f"UniFi: name {mac} '{name}' (was {was})"
        if clear_names and NOTE_MARK_RE.findall(c.get("note") or "") != [code]:
            fields["note"] = f"{without_mark(c.get('note'))} {HOST_MARK}{code}".strip()
        if fields:
            plan.actions.append(Action("names", "update", summary, fields, ref=c.get("_id")))
    if clear_names:
        plan_name_clears(plan, hosts, by_mac, group_id)
    return plan


def day_of(stamp: Any) -> str:
    """A server's time (seconds since 1970) as a date here; '' when it is none."""
    if isinstance(stamp, bool) or not isinstance(stamp, (int, float)) or not stamp > 0:
        return ""
    try:
        return time.strftime("%Y-%m-%d", time.localtime(stamp))
    except (OverflowError, OSError, ValueError):
        return ""


def unreserved_notes(hosts: list[dict], clients: list[dict]) -> list[str]:
    """names.list_unreserved: a note for each UniFi client whose MAC address is in no Hosts entry, with
    its last address and network and the day it was last seen; sorted by network, then address."""
    reserved = reserved_macs(hosts)
    rows = {}
    for c in clients:
        mac = norm_mac(c.get("mac"))
        if not mac or mac in reserved:
            continue
        name = (c.get("name") or c.get("hostname") or "").strip()
        ip, network = c.get("last_ip") or "", c.get("last_connection_network_name") or ""
        day = day_of(c.get("last_seen"))
        rows[(network.lower(), address_key(ip), mac)] = (
            f"{f'{name} ({mac})' if name else mac}: no Hosts entry; "
            f"{f'last address {ip}' if ip else 'no address known'}{f' on {network}' if network else ''}"
            f"{f', {day}' if day else ''}")
    return [note for _, note in sorted(rows.items())]


def seen_code(mac: str) -> str:
    """What the joins job puts in a client's note once its message is sent; it fits no other device (a copied note)."""
    return hashlib.sha256(f"seen {mac}".encode()).hexdigest()[:8]


def with_seen_code(note: str | None, mac: str) -> str:
    return f"{without_mark(note, SEEN_MARK_RE)} {SEEN_MARK}{seen_code(mac)}".strip()


def plan_joins(hosts: list[dict], clients: list[dict], not_stored: list[dict], nets: list[dict], cfg: dict,
               earlier: Plan, own_devices: Callable[[], set[str]], groups: Callable[[], list[dict]],
               opn_tags: Callable[[], set[int]]) -> Plan:
    """The joins job: one message about the UniFi clients that are in no Hosts entry and that it hasn't told of
    (seen_code in their note). clients, not_stored: seen_now's; one UniFi keeps no record of gets one, for the
    code. nets: the classic API's networks. earlier: the plan so far: a client's note it writes is built on, and
    a Hosts entry it makes counts.
    own_devices: UniFi's own devices; groups: its client groups; opn_tags: as meant has it."""
    plan = Plan()
    if not reserved_macs(hosts):
        plan.notes.append("joins: no Dnsmasq Hosts entry has a MAC address, so every device would be new: no message")
        return plan
    reserved = reserved_macs([*hosts, *(a.payload for a in earlier.actions if a.job == "names" and a.op != "delete")])
    new_names = renamed(earlier)
    exclude = excluded_names(cfg)
    by_id = {i: n for n in nets for i in net_ids(n)}
    by_vlan = {n["vlan"]: n for n in nets if n["vlan"]}
    after = nets_after(nets, earlier)
    gone = excluded_gone(exclude, nets, earlier)
    if gone:
        plan.notes.append(gone)
    forgotten = {a.payload["mac"] for a in earlier.actions if a.op == "delete" and "mac" in a.payload}
    writes = {a.ref: a for a in earlier.actions if a.job == "names" and a.ref}
    # (sort key, MAC, its line and the message's, how its code is kept)
    fresh: list[tuple[tuple, str, tuple[str, str], dict]] = []
    uncoded: list[tuple[str, str]] = []                 # (MAC, its line): those whose code goes
    waiting, done = set(), set()
    for c, stored in [(c, True) for c in clients] + [(c, False) for c in not_stored]:
        mac = norm_mac(c.get("mac"))
        if not mac or mac in done or mac in forgotten or (stored and not c.get("_id")):
            continue
        done.add(mac)
        write = writes.get(c["_id"]) if stored else None
        note = write.payload["note"] if write and "note" in write.payload else c.get("note") or ""
        codes = SEEN_MARK_RE.findall(note)
        if mac in reserved:
            if codes and stored:
                if write and "note" in write.payload:       # one write of the note, with the names job's
                    write.payload["note"] = without_mark(note, SEEN_MARK_RE)
                else:
                    uncoded.append((mac, f"{label} ({mac})" if (label := client_label(c)) != mac else mac))
            continue
        # A record that never connected (added ahead, by hand or by the names job) is told of when it does.
        if gone or seen_code(mac) in codes or (stored and not any(c.get(k) for k in SEEN_FIELDS)):
            continue
        net, vlan = by_id.get(c.get("last_connection_network_id") or ""), c.get("vlan_now")
        ip = c.get("last_ip") or ""
        if vlan in by_vlan and (net is None or net["vlan"] != vlan):
            there = by_vlan[vlan]
            if net or (c.get("last_connection_network_name") or "").strip().casefold() not in names_of(there, {}):
                ip = c["ip_now"]                        # the last one can be from the network UniFi names
            net = there
        network = net["name"] if net else (c.get("last_connection_network_name") or "").strip()
        if exclude:
            if not network:
                if c.get("connected_now") or not stored:
                    waiting.add(mac)
                continue
            given = GIVEN_VLAN_RE.search(network.casefold())            # only a name left of its network: its number
            if meant(exclude, net or {"name": network, "vlan": int(given[1]) if given else None, "raw": {}},
                     new_names, after, opn_tags):
                continue
        name = (c.get("name") or c.get("hostname") or "").strip()
        # Cut in the message: a device picks its own host name, and must leave room for the others.
        short = name if len(name) <= 60 else name[:59] + "…"
        line, said = (f"{f'{n} ({mac})' if n else mac}, {ip or 'no address known'}, {network or 'network not known'}"
                      for n in (name, short))
        fresh.append(((network.casefold(), address_key(ip), mac), mac, (line, said),
                      {"mac": mac, "stored": stored}))
    if uncoded:
        off = "UniFi: take the joins code off the note"
        plan.actions.append(Action("joins", "update", f"{off} of {uncoded[0][1]} (it has a Hosts entry now)"
                                   if len(uncoded) == 1 else
                                   f"{off}s of {len(uncoded)} devices (they have Hosts entries now)",
                                   {"macs": [mac for mac, _ in uncoded],
                                    **({"lines": [line for _, line in uncoded]} if len(uncoded) > 1 else {})}))
    if fresh or waiting:
        try:
            own = own_devices()
        except ApiError as err:
            if no_sign_in(err) or not may_not_read(err):
                raise
            plan.notes.append(f"joins: UniFi's own devices not read, so no message: {err}")
            return plan
        fresh, waiting = [f for f in fresh if f[1] not in own], waiting - own
    if waiting:
        plan.notes.append(f"joins: {count_of(len(waiting), 'new device')} on a network UniFi doesn't tell yet: no message "
                          "until it does (joins.exclude_networks)")
    if not all(f[3]["stored"] for f in fresh):
        why = "there is no client group to add it to"
        try:
            group_id = default_usergroup(groups())
        except ApiError as err:
            if no_sign_in(err) or not may_not_read(err):
                raise
            group_id, why = None, f"its client groups can't be read ({err})"
        for f in [f for f in fresh if not f[3]["stored"]]:
            f[3]["usergroup_id"] = group_id
            if not group_id:
                plan.notes.append(f"joins: {f[1]}: UniFi keeps no record of it, and {why}: no message")
                fresh.remove(f)
    if fresh:
        both = [lines for _, _, lines, _ in sorted(fresh, key=lambda f: f[0])]
        title = "New device without a Hosts entry" if len(both) == 1 else f"{len(both)} devices without a Hosts entry"
        plan.actions.append(Action("joins", "send", f"ntfy: {title}", {
            "title": title, "lines": [line for line, _ in both], "message": [said for _, said in both],
            "marks": [f[3] for f in fresh]}))
    return plan


def plan_names_to_opnsense(clients: list[dict], leases: list[dict], hosts: list[dict], cfg: dict) -> Plan:
    """The old direction: UniFi names -> OPNsense Dnsmasq Hosts entries on the device's current lease.

    Kept for a future two-way mode. A device gets an entry only once it has a lease or a
    fixed address, so on its own this direction can't add new ones.
    """
    plan = Plan()
    domain = setting(cfg, "names", "domain")
    reserve = setting(cfg, "names", "reserve_ip")
    require_tag = (setting(cfg, "names", "require_tag") or "").lstrip("#").lower()
    prune = setting(cfg, "names", "prune")

    # Several leases for one MAC (two VLANs, an old and a new one): the entry's address while its
    # lease exists (two leases renewing in turn would rewrite it each time), else the newest, else
    # the first address, so each run picks the same one.
    ends: dict[str, dict[str, float]] = {}
    for row in leases:
        mac = norm_mac(row.get("hwaddr") or row.get("mac"))
        ip = row.get("address") or row.get("ip")
        if mac and ip and ":" not in ip:       # IPv4 only
            expire = str(row.get("expire"))
            end = (int(expire) or float("inf")) if re.fullmatch(r"[0-9]{1,18}", expire) else -1.0   # 0 = never
            ends.setdefault(mac, {})[ip] = max(end, ends.get(mac, {}).get(ip, -1.0))
    lease_ip: dict[str, str] = {}
    for mac, by_ip in ends.items():
        lease_ip[mac] = min(by_ip, key=lambda a: (-by_ip[a], address_key(a)))

    own: dict[str, list[dict]] = {}                 # MAC in the mark -> the entries that carry it
    manual_macs: set[str] = set()
    used_names: set[str] = set()
    # OPNsense takes an address once among hosts with a MAC or client id: address -> their MACs.
    reserved: dict[str, set[str]] = {}
    holders: dict[str, list[dict]] = {}             # address -> the entries that reserve it
    for h in hosts:
        descr = (h.get("descr") or "").strip()     # as plan_names_to_unifi reads it
        macs = {norm_mac(m) for m in split_multi(h.get("hwaddr"))} - {""}
        reserves = bool(macs or h.get("client_id"))
        mark: str | None = None
        if descr.startswith(HOST_MARK):
            # The MAC right after the mark: text typed after it doesn't change whose it is (an update
            # writes the bare mark back).
            mark = mark_mac(descr)
            if mark is None:                        # whose it is can't be told: the user's entry
                plan.notes.append(f"names: Hosts entry {h.get('host') or '-'} has no MAC the sync can read after its mark: "
                                  "left alone; fix the mark or delete its description")
            elif macs and macs != {mark}:           # its MAC edited by hand: the user's entry now
                plan.notes.append(f"names: Hosts entry {h.get('host') or '-'} holds {', '.join(sorted(macs))}, "
                                  f"not the device in its mark ({mark}): left alone; "
                                  "fix the MAC or delete its description")
                mark = None
        if mark is not None:
            own.setdefault(mark, []).append(h)
            macs = {mark}                           # the address is held for the marked device
        else:
            manual_macs.update(macs)
            if h.get("host"):
                used_names.add(h["host"].lower())
        if reserves:
            for ip in split_multi(h.get("ip")):
                reserved.setdefault(ip, set()).update(macs)
                holders.setdefault(ip, []).append(h)
    # One mark on several entries (a copy): none of them is updated or removed; they still reserve.
    copies = {mac for mac, entries in own.items() if len(entries) > 1}
    for mac in sorted(copies):
        used_names.update(h["host"].lower() for h in own[mac] if h.get("host"))     # they stay: so do their names
        names = ", ".join(h.get("host") or "-" for h in own[mac])
        if len(own[mac]) == 2:
            plan.notes.append(f"names: Hosts entries {names} both carry the mark for {mac}: left alone; "
                              "delete the copy or its description")
        else:
            plan.notes.append(f"names: Hosts entries {names} all carry the mark for {mac}: left alone; "
                              "delete the copies or their descriptions")
    managed = {mac: entries[-1] for mac, entries in own.items() if mac not in copies}

    # A name an own entry holds stays its device's (the entry may stay: its device skipped, or no
    # longer named with prune off); another device takes the longer name until it is free. An entry
    # renamed or removed in this run frees its name for the next one.
    name_of = {h["host"].lower(): mac for mac, h in managed.items() if h.get("host")}

    def taken(host: str, mac: str) -> bool:
        return host in used_names or name_of.get(host, mac) != mac

    desired: dict[str, dict] = {}
    skipped: set[str] = set()            # their own entries are left as they are
    waits: dict[str, tuple[str, set[str]]] = {}     # MAC -> (name, the MACs holding the address it wants)
    wait_notes: dict[str, tuple[int, str]] = {}     # MAC -> (its note's index, the address it wants)
    for c in sorted(clients, key=lambda c: norm_mac(c.get("mac"))):
        mac, name = norm_mac(c.get("mac")), (c.get("name") or "").strip()
        tags = tags_of(c.get("note"))
        if not mac or not name or "nodns" in tags:
            continue
        if require_tag and require_tag not in tags:
            continue
        if mac in manual_macs:
            plan.notes.append(f"{name} ({mac}): skipped, it already has a hand-made Dnsmasq host entry")
            continue
        if mac in copies:
            continue
        host = slug_hostname(name)
        if not host:
            plan.notes.append(f"{name} ({mac}): skipped, name has no usable characters for a hostname")
            continue
        if taken(host, mac) or (reserve and dnsmasq_setting(host)):     # without reserve_ip there is no such line
            host = f"{host[:58]}-{mac.replace(':', '')[-4:]}"
            if taken(host, mac):
                plan.notes.append(f"{name} ({mac}): skipped, hostname {host} is already used")
                skipped.add(mac)
                continue
        used_names.add(host)

        fixed = c.get("fixed_ip") if c.get("use_fixedip") else None
        if fixed:
            try:
                fixed = str(ipaddress.IPv4Address(fixed.strip(ASCII_SPACE) if isinstance(fixed, str) else ""))
            except ValueError:
                plan.notes.append(f"{name} ({mac}): skipped, fixed IP {printable(c['fixed_ip'])} is not an IPv4 address")
                skipped.add(mac)
                continue
        ip = fixed or lease_ip.get(mac)
        in_use = next(iter(split_multi(managed[mac].get("ip"))), None) if mac in managed else None
        if not fixed and in_use in ends.get(mac, {}):
            ip = in_use
        others = sorted(set(ends.get(mac, {})) - {ip}, key=address_key)
        if not fixed and ip and others and ip != in_use:            # only when the address is new
            plan.notes.append(f"{name} ({mac}): several DHCP leases; using {ip}, not {', '.join(others)}")
        if not ip and mac in managed:
            ip = next(iter(split_multi(managed[mac].get("ip"))), None)   # keep last known IP
        if not ip:
            plan.notes.append(f"{name} ({mac}): no DHCP lease in OPNsense yet, will add it once it has one")
            continue
        if reserve and mac not in reserved.setdefault(ip, {mac}):
            wait_notes[mac] = (len(plan.notes), ip)
            plan.notes.append(f"{name} ({mac}): skipped, OPNsense already reserves {ip} for another device")
            skipped.add(mac)
            waits[mac] = (name, reserved[ip])
            continue
        desired[mac] = {"host": host, "domain": domain, "ip": ip,
                        "hwaddr": mac if reserve else "", "descr": f"{HOST_MARK}{mac}"}

    # Own entries that wait for each other's address (a swap, a ring) would wait for ever. Each
    # follows the first own entry it waits for: a ring through an address reserved for two MACs may go unseen
    # (then each run notes it, as before).
    for start in waits:
        ring, mac = [start], start
        while (nxt := next((m for m in sorted(waits[mac][1]) if m in waits and m in managed), None)) \
                and nxt not in ring:
            ring.append(nxt)
            mac = nxt
        if nxt == start and start == min(ring):
            who = " and ".join(f"{hide_sent(waits[m][0])} ({m})" for m in ring)
            raise ApiError(f"OPNsense: {who} want each other's address: delete one of their Dnsmasq host "
                           "entries by hand; later runs add it back")

    for mac, want in desired.items():
        have = managed.get(mac)
        fqdn = f"{want['host']}.{want['domain']}".rstrip(".")
        if have is None:
            kind = "DHCP reservation + DNS" if reserve else "DNS"
            plan.actions.append(Action("names", "create", f"OPNsense: add {kind} {fqdn} -> {want['ip']} ({mac})", want))
            continue
        current = {"host": have.get("host", ""), "domain": have.get("domain", ""),
                   "ip": ",".join(split_multi(have.get("ip"))),
                   "hwaddr": ",".join(norm_mac(m) for m in split_multi(have.get("hwaddr"))),
                   "descr": have.get("descr", "")}
        if current != want:
            changed = ", ".join(f"{k} {current[k] or '-'} -> {want[k] or '-'}" for k in want if current[k] != want[k])
            plan.actions.append(Action("names", "update", f"OPNsense: update {fqdn}: {changed}", want, ref=have.get("uuid")))

    removed = {mac for mac in managed if prune and mac not in desired and mac not in skipped}
    for mac, have in managed.items():
        if mac in removed:
            plan.actions.append(Action("names", "delete",
                                       f"OPNsense: remove {have.get('host') or 'an entry'} ({mac}), no longer named/tagged in UniFi",
                                       ref=have.get("uuid")))
    # Deletes go after creates: an address held only by entries removed or moved here is free next run.
    gone = {id(managed[m]) for m in removed}
    for mac, (i, ip) in wait_notes.items():
        held = holders.get(ip, [])
        moves = {id(managed[m]) for m, want in desired.items() if m in managed and want["ip"] != ip}
        if not held or not all(id(h) in gone | moves for h in held):
            continue
        holder = held[0].get("host")
        if id(held[0]) in gone:
            why = f"is still held by {holder}'s entry, removed" if holder else "is still held by an entry removed"
        else:
            why = f"is held by {holder}'s entry, which moves" if holder else "is held by an entry that moves"
        plan.notes[i] = f"{waits[mac][0]} ({mac}): skipped this run: {ip} {why} in this run"
    return plan



def alias_name_reserved(name: str) -> bool:
    """A pf keyword, or a service or protocol name (this machine's list, close to OPNsense's)."""
    if name in PF_RESERVED:
        return True
    try:
        socket.getservbyname(name)
        return True
    except OSError:
        pass
    try:
        socket.getprotobyname(name)
        return True
    except OSError:
        return False


def plan_aliases(clients: list[dict], aliases: list[dict], cfg: dict) -> Plan:
    plan = Plan()
    prefix = setting(cfg, "aliases", "prefix")
    ignore = (setting(cfg, "aliases", "ignore_tag") or "").lstrip("#").lower()
    skip = {"nodns", ignore}
    ignore_re = re.compile(rf"\W*{re.escape(ignore)}\W*", re.IGNORECASE) if ignore else NODNS_PUNCT_RE   # as #nodns

    members: dict[str, set[str]] = {}
    odd: set[str] = set()
    for c in clients:
        mac = norm_mac(c.get("mac"))
        good, bad = split_tags(c.get("note"))
        odd.update(t for t in bad if mac and not NODNS_PUNCT_RE.fullmatch(t) and not ignore_re.fullmatch(t))
        for t in good:
            if mac and t not in skip:
                members.setdefault(t, set()).add(mac)
    for tag in sorted(odd):
        plan.notes.append(f"#{tag}: a tag takes letters, digits and _; skipped")

    by_name = {a.get("name", ""): a for a in aliases}
    desired_names: dict[str, str] = {}
    for tag, macs in sorted(members.items()):
        name = (prefix + tag)[:31]
        if not ALIAS_NAME_RE.fullmatch(name):
            plan.notes.append(f"#{tag}: '{name}' is not a name OPNsense accepts for an alias; skipped")
            continue
        if name not in by_name and alias_name_reserved(name):      # one it has is a name it took
            plan.notes.append(f"#{tag}: '{name}' is a name OPNsense reserves; skipped")
            continue
        if name in desired_names:
            plan.notes.append(f"#{tag}: alias name {name} is already used by #{desired_names[name]}; skipped")
            continue
        desired_names[name] = tag
        content = sorted(macs)
        # No "enabled" in an update: an alias the user switched off stays off.
        payload = {"name": name, "type": "mac", "content": "\n".join(content), "description": ALIAS_MARK}
        have = by_name.get(name)
        if have is None:
            plan.actions.append(Action("aliases", "create", f"OPNsense: create MAC alias {name} ({len(content)} devices)",
                                       dict(payload, enabled="1")))
        elif have.get("description") != ALIAS_MARK:
            plan.notes.append(f"Alias {name} exists but was not made by this script; left alone")
        elif sorted(norm_mac(m) for m in split_multi(have.get("content"))) != content:
            plan.actions.append(Action("aliases", "update", f"OPNsense: set MAC alias {name} to {len(content)} devices",
                                       payload, ref=have.get("uuid")))

    # Keep stale managed aliases (rules may reference them) but empty them.
    for a in aliases:
        if a.get("description") == ALIAS_MARK and a.get("name") not in desired_names and split_multi(a.get("content")):
            payload = {"name": a["name"], "type": "mac", "content": "", "description": ALIAS_MARK}
            plan.actions.append(Action("aliases", "update", f"OPNsense: empty MAC alias {a['name']} (no client has a tag for this name)",
                                       payload, ref=a.get("uuid")))
    return plan


# --------------------------------------------------------------------------- apply

def _ref(a: Action) -> str:
    """The id of the object an update or delete changes; an answer without one is refused."""
    if not a.ref:
        raise ApiError(f"{a.summary}: the server gave this object no id; not changed")   # mostly our words
    return a.ref


RELOAD_RETRY = 10           # seconds before a failed reload is tried again
# After a SIGTERM, systemd, `timeout -k 90` and compose kill the run 90 s later: the requests left
# (reloads) get STOP_WORK seconds from it, the alerts STOP_ALERTS more. urllib's timeout is per read.
STOP_WORK = 60
STOP_ALERTS = 20
_stop_at: float | None = None   # time.monotonic() of this run's first SIGTERM


def _stopped() -> None:
    global _stop_at
    if _stop_at is None:
        _stop_at = time.monotonic()


def time_left(timeout: float, extra: float = 0) -> float:
    """timeout, cut after a SIGTERM to what is left of STOP_WORK (+ extra)."""
    if _stop_at is None:
        return timeout
    return min(timeout, _stop_at + STOP_WORK + extra - time.monotonic())


def message_text(lines: list[str], limit: int = 4000) -> str:
    """The lines as one ntfy message (its limit is 4,096 bytes): those that fit, then how many more."""
    kept, size = 0, 0
    for line in lines:
        size += len(line.encode(errors="replace")) + 1
        if size > limit - 60:                       # room for the last line
            break
        kept += 1
    if kept == len(lines):
        return "\n".join(lines)
    return "\n".join([*lines[:kept], f"... and {len(lines) - kept} more: the run's output lists them all"])


def clients_by_mac(classic: UniFiClassic) -> dict[str, dict]:
    """UniFi's clients read now: the joins job writes its codes in the notes as they are, not as the run's start
    found them (its own names job, or someone in UniFi, can have changed one since)."""
    rows: dict[str, dict] = {}
    for c in classic.known_clients():
        if c.get("_id"):                            # of two with one MAC address the first, as plan_joins
            rows.setdefault(norm_mac(c.get("mac")), c)
    if not rows:                                    # as in run: a bad answer
        raise ApiError("UniFi returned no clients at all")
    return rows


def may_write_notes(classic: UniFiClassic, official: UniFiOfficial | None) -> bool:
    """False: the sign-in that would write the notes is read-only. A key that is one leaves them to the local
    admin, when the config has one (as UniFiClassic._call)."""
    right = classic.may_write()
    if official and not classic.logged_in and (right is False or official.may_write() is False):
        if not classic.can_login():
            return False
        classic.login_for_key()
        right = classic.may_write()
    return right is not False


def drop_codes(a: Action, classic: UniFiClassic) -> None:
    """The joins job's code off the notes of the devices that have a Hosts entry now."""
    clients = clients_by_mac(classic)
    for c in (clients[mac] for mac in a.payload["macs"] if mac in clients):
        note = c.get("note") or ""
        if SEEN_MARK_RE.search(note):
            try:
                classic.update_client(c["_id"], {"note": without_mark(note, SEEN_MARK_RE)})
            except ApiError as err:
                if not not_taken(err):
                    raise
                say(f"warning: UniFi didn't change the note of {norm_mac(c.get('mac'))}; left as is: {err}", file=sys.stderr)


def send_join(a: Action, classic: UniFiClassic, official: UniFiOfficial | None, ntfy: tuple[str, str | None]) -> None:
    """The joins job's message, then its code in each device's note: not sent, no code, and the next run tries
    again. A code not written is an error at the end: that device would be told of again."""
    if not may_write_notes(classic, official):              # each run would send it again
        raise ApiError("joins: no message sent: the UniFi sign-in is read-only, so the devices told of can't be marked")
    clients_by_mac(classic)                                 # nor one while UniFi doesn't answer: no code could be written
    url, token = ntfy
    headers = {"Title": a.payload["title"], "Tags": "new"}
    taken = post_ntfy(url, token, message_text([printable(line) for line in a.payload["message"]]), headers)
    if taken is False:
        raise ApiError("joins: ntfy refused the message (no code written): check alerts.ntfy_url and ntfy_token")
    if not taken:
        say("  ntfy didn't take the message: no code written, the next run tries again")
        return
    marks = a.payload["marks"]
    failed: list[ApiError] = []
    try:
        clients = clients_by_mac(classic)
    except ApiError as err:
        failed, marks = [err] * len(marks), []
    for i, mark in enumerate(marks):
        mac, c = mark["mac"], clients.get(mark["mac"])
        try:
            if c:
                classic.update_client(c["_id"], {"note": with_seen_code(c.get("note"), mac)})
            elif not mark["stored"]:                        # a stored one gone since: no note to mark
                classic.create_client({"mac": mac, "usergroup_id": mark["usergroup_id"], "note": with_seen_code("", mac)})
        except ApiError as err:
            failed.append(err)
            if isinstance(err, (Unreachable, LoginError)) or err.status in (401, 403):    # the rest would fail too
                failed += [err] * (len(marks) - i - 1)
                break
    if failed:
        raise ApiError(f"joins: {count_of(len(failed), 'device')} told of but not marked in UniFi, so the next run "
                       f"tells of them again: {failed[0]}")


class NetworkUpdates:
    """Gives UniFi networks their new names and DHCP Guarding. The official API replaces a whole network: a setting
    it doesn't know (IGMP snooping, for one) goes back to its default. So the classic API gets just what changes.
    Where that can't be done (it refuses the sign-in, answers the change with an error, or doesn't show the network, or
    the change afterwards; more than three guard addresses), nets_api gets the whole network."""

    def __init__(self, classic: UniFiClassic, nets_api: Any):
        self.classic, self.nets_api = classic, nets_api
        self.rows: list[dict] | None = None         # the classic API's networks, asked for once; [] = not told

    def update(self, net: dict[str, Any], name: str, dhcp_guard: list[str] | None) -> None:
        changes: dict[str, Any] = {} if name == net["name"] else {"name": name}
        guard = dhcp_guard if dhcp_guard is not None and dhcp_guard != net["dhcp_guard"] else []
        if guard:                                   # "": a place left out would keep its address
            changes.update(dhcpguard_enabled=True, **{f"dhcpd_ip_{i + 1}": (guard[i:i + 1] or [""])[0] for i in range(3)})
        if len(guard) > 3 or not self._change(net, changes):
            self.nets_api.update_network(net, name, dhcp_guard)

    def _change(self, net: dict[str, Any], changes: dict[str, Any]) -> bool:
        try:
            if self.nets_api is self.classic:
                return self.classic.change_network(net["id"], changes)
            if self.rows is None:
                self.rows = []                      # refused once, it isn't asked (nor signed in to) again
                self.rows = self.classic.networks()
            own = next((n for n in self.rows if net_ids(n) & net_ids(net)), None)
            return own is not None and self.classic.change_network(own["id"], changes)
        except ApiError as err:
            # In trouble (429: too many sign-ins) before the change was sent: the next run can send it as it should be.
            passing = err.status is not None and (err.status == 429 or err.status >= 500)
            if (isinstance(err, (Unreachable, NotReadBack)) or (self.nets_api is self.classic and not not_taken(err))
                    or (passing and (not self.rows or isinstance(err, LoginError)))):
                raise
            if isinstance(err, LoginError):
                self.rows = []                      # nor signed in to again for the next network
            return False


def apply(plan: Plan, opn: OPNsense, classic: UniFiClassic, nets_api: Any, direction: str,
          ntfy: tuple[str, str | None] | None = None) -> None:
    """ntfy: the address and token of the joins job's message."""
    touched = set()
    first: BaseException | None = None
    errors: list[str] = []
    # Changes a server didn't take, an error once the rest is done: networks and client names, aliases.
    refused: dict[str, list[str]] = {"UniFi": [], "OPNsense": []}
    kept: set[str] = set()               # the names of networks whose rename wasn't made: still taken
    as_planned = True                    # False: a network isn't created or named as the joins job's plan took it to be
    late_term: list[int] = []            # a SIGTERM that came during the reloads, held until both ran
    held = None
    fresh = ""                           # the job of an OPNsense write that is that job's first
    networks = NetworkUpdates(classic, nets_api)

    def unless_refused(a: Action, write: Callable[..., None], *args: Any) -> bool:
        # Refused for what it is, as each run's would be: raised here, it would keep the rest from ever being made.
        who = "OPNsense" if a.job == "aliases" else "UniFi"
        try:
            write(*args)
            return True
        except ApiError as err:
            if not (isinstance(err, Refused) if who == "OPNsense" else not_taken(err)):
                raise
            say(f"warning: {who} didn't take it; left as is: {err}", file=sys.stderr)
            refused[who].append(printable(f"{a.summary}: {err}"))      # not only for ApiError, which cleans its text
            return False

    try:
        for a in plan.actions:
            fresh = ""
            say(f"  applying: {printable(a.summary)}")
            if a.job == "vlans":
                name, its = a.payload.get("name", ""), a.payload.get("net", {}).get("name", "")
                if name not in ("", its) and name.casefold() in kept:  # planned as free by then
                    say(f"warning: not done: another UniFi network is still called {printable(name)}", file=sys.stderr)
                    kept.add(its.casefold())
                elif a.op == "create":
                    as_planned &= unless_refused(a, nets_api.create_network, a.payload["name"], a.payload["vlan"],
                                                 a.payload.get("dhcp_guard"))
                elif a.op == "delete":
                    try:
                        nets_api.delete_network(_ref(a))
                    except ApiError as err:
                        if not not_taken(err):
                            raise
                        # UniFi knows a use of it, or it is gone: no reason to stop the rest, now or in every run.
                        say(f"warning: UniFi didn't delete it; left as is: {err}", file=sys.stderr)
                elif a.payload.get("default"):
                    try:
                        classic.rename_network(_ref(a), a.payload["name"])
                    except ApiError as err:
                        if not not_taken(err):
                            raise
                        # Refused, as each run would be: no reason to stop the rest either.
                        say(f"warning: UniFi didn't rename it; left as is: {err}", file=sys.stderr)
                        as_planned = False
                elif (a.op == "update" and not unless_refused(a, networks.update, dict(a.payload["net"], id=_ref(a)),
                                                              name, a.payload.get("dhcp_guard"))
                      and name != its):                    # not DHCP Guarding alone
                    kept.add(its.casefold())
                    as_planned = False
            elif a.job == "joins":
                if a.op != "send":
                    drop_codes(a, classic)
                elif ntfy and not as_planned:        # it could tell of a network in joins.exclude_networks
                    errors.append("joins: no message, as UniFi refused a network or its name; the next run tries again")
                    say(f"warning: {errors[-1]}", file=sys.stderr)
                elif ntfy:
                    send_join(a, classic, nets_api if nets_api is not classic else None, ntfy)
            elif a.job == "names" and direction == "opnsense_to_unifi":
                if a.op == "create":
                    unless_refused(a, classic.create_client, a.payload)
                elif a.op == "delete" and "mac" in a.payload:
                    unless_refused(a, classic.forget_client, a.payload["mac"])
                else:                        # a cleared name is a delete too
                    unless_refused(a, classic.update_client, _ref(a), a.payload)
            elif a.job == "names":
                ref = _ref(a) if a.op != "create" else ""
                fresh = "" if "dnsmasq" in touched else "dnsmasq"
                touched.add("dnsmasq")       # before the write: OPNsense may save it and the answer be lost
                if a.op == "create":
                    opn.add_host(a.payload)
                elif a.op == "update":
                    opn.set_host(ref, a.payload)
                elif a.op == "delete":
                    opn.del_host(ref)
            elif a.job == "aliases":
                ref = _ref(a) if a.op != "create" else ""
                fresh = "" if "aliases" in touched else "aliases"
                touched.add("aliases")
                if not (unless_refused(a, opn.add_alias, a.payload) if a.op == "create" else
                        unless_refused(a, opn.set_alias, ref, a.payload)) and fresh:
                    touched.discard(fresh)          # nothing saved yet: no reload
    except BaseException as exc:
        first = exc
        if isinstance(exc, Refused) and fresh:      # refused, nothing of that job saved: no reload
            touched.discard(fresh)
        raise
    finally:
        # Also when a later change failed: OPNsense has already saved the earlier ones, and
        # the next run sees nothing left to do for them, so it would never make them live.
        try:
            try:
                if touched and signal.getsignal(signal.SIGTERM) is _on_sigterm:
                    def hold(signum: int, frame: Any) -> None:
                        late_term.append(signum)
                        _stopped()
                    held = signal.signal(signal.SIGTERM, hold)
            except Terminated:           # it came just before the hold handler was in place
                late_term.append(signal.SIGTERM)
            for job, reload, done, where in (
                    ("dnsmasq", opn.apply_dnsmasq, "applied Dnsmasq changes", "Services > Dnsmasq DNS & DHCP"),
                    ("aliases", opn.apply_aliases, "reloaded firewall aliases", "Firewall > Aliases")):
                if job in touched:
                    try:
                        try:
                            reload()
                        except ApiError as err:
                            if _stop_at is not None:     # stopping: no time for a second try
                                raise
                            with contextlib.suppress(OSError):     # a full disk mustn't skip the second try
                                say(f"  {job} reload failed ({err}); trying again in {RELOAD_RETRY} s")
                            end = time.monotonic() + RELOAD_RETRY
                            while _stop_at is None and time.monotonic() < end:   # a SIGTERM ends the wait
                                time.sleep(min(0.2, max(0.0, end - time.monotonic())))
                            if _stop_at is not None:     # no second try
                                raise
                            reload()
                        with contextlib.suppress(OSError):         # nor the next reload; the run stops at
                            say(f"  {done}")                       # its next line, or its earlier error
                    except ApiError as reload_err:
                        errors.append(f"{reload_err}; apply it in OPNsense: {where} > Apply")
        finally:
            if held is not None:            # after a held one, a second must not replace its text
                signal.signal(signal.SIGTERM, signal.SIG_IGN if late_term else held)
        not_made = [f"{who} refused {count_of(len(its), 'change')}{', the first' if len(its) > 1 else ''}: {its[0]}"
                    for who, its in refused.items() if its]
        failed = not_made + ([str(first)] if isinstance(first, ApiError) else []) + errors
        if (late_term and (first is None or isinstance(first, ApiError))) or isinstance(first, Terminated):
            # Stopped by SIGTERM: say so, with what failed before or after it.
            raise Terminated("; then ".join(failed))
        if not_made + errors and (first is None or isinstance(first, ApiError)):
            # One error that names all that failed, not only the last.
            raise ApiError("; then ".join(failed)) from first
        for e in not_made + errors:      # Ctrl-C or a bug: it goes on; the others are printed
            say(f"error: {e}", file=sys.stderr)


# --------------------------------------------------------------------------- alerts

def alert_url(a: dict, key: str) -> str | None:
    """[alerts] key's address, resolved; None: not set, false or empty. ConfigError: it can't be used (names
    the variable, not its value)."""
    value = resolve_secret(a.get(key))
    if value and not isinstance(value, str):
        raise ConfigError(f"alerts.{key} must be text")
    return value or None


def ntfy_target(cfg: dict) -> tuple[str, str | None] | None:
    """The ntfy address and its token; None: no address. ConfigError: one that can't be used."""
    a = cfg.get("alerts")
    url = alert_url(a, "ntfy_url") if isinstance(a, dict) else None
    if not url or not isinstance(a, dict):
        return None
    token = resolve_secret(a.get("ntfy_token"))
    if token and not isinstance(token, str):
        raise ConfigError("alerts.ntfy_token must be text")
    if isinstance(token, str) and CONTROL_RE.search(token):     # written in the config: its error would show it
        raise ConfigError("alerts.ntfy_token holds a line break or control character")
    if isinstance(token, str) and not token.isascii():          # http.client can't send it
        raise ConfigError("alerts.ntfy_token must be plain ASCII")
    return url, token or None


def send_alerts(cfg: dict, ok: bool, message: str) -> None:
    """healthchecks.io ping after every run (…/fail when it failed); ntfy message on failure."""
    a = cfg.get("alerts")
    if not isinstance(a, dict):
        return
    message = printable(message)
    hc = ntfy = None
    try:                                                        # each on its own: one bad, the other goes
        hc = alert_url(a, "healthchecks_url")
    except ConfigError as err:
        say(f"warning: healthchecks alert not sent: {err}", file=sys.stderr)
    try:
        ntfy = ntfy_target(cfg)
    except ConfigError as err:
        lead = "ntfy alerts can't be sent" if ok else "ntfy alert not sent"     # this one goes on failure only
        say(f"warning: {lead}: {err}", file=sys.stderr)
    if hc:
        _post(_alert_path(hc, "" if ok else "/fail"), message[:10000], {})
    if ntfy and not ok:
        # ntfy's limit is 4,096 bytes (a longer text goes as an attachment): cut in bytes, not in a character.
        post_ntfy(*ntfy, message.encode()[:4000].decode(errors="ignore"),
                  {"Title": "unifi-opnsense-sync failed", "Tags": "warning", "Priority": "high"})


def post_ntfy(url: str, token: str | None, text: str, headers: dict[str, str]) -> bool | None:
    return _post(_alert_path(url), text, {**headers, **({"Authorization": f"Bearer {token}"} if token else {})})


def alert_url_problem(url: str) -> str | None:
    """Why an alert address is refused (by --check, runs, _post and the guided setup), or None. Its topic
    or ping key is a secret: an address Python would mangle, quote in an error or look up in part is never used."""
    if re.search(r"\s", url) or CONTROL_RE.search(url):
        return "holds a space or control character"
    if not url.lower().startswith(("https://", "http://")):
        return "must start with https:// or http://"
    try:
        parts = urllib.parse.urlsplit(url)
        _ = parts.port                              # a port that isn't a number in 0-65535 raises
    except ValueError:
        return "isn't valid"
    if "@" in parts.netloc:
        return "must not hold a user or password (…@)"
    # Brackets hold only an IPv6 address: Pythons before 3.11.4 split "x[::1]" as host "::1".
    if "[" in parts.netloc and not re.fullmatch(r"\[[0-9A-Fa-f:.]+\](:[0-9]*)?", parts.netloc):
        return "isn't valid"
    # urllib can't send another (the Host header is Latin-1), and a lookalike "/" would put the path in it.
    if not parts.netloc.isascii():
        return "must have an ASCII host (xn--… for an international name)"
    # http.client can't send it; urllib drops what follows the last # (Request), so that may be anything.
    if not (url.rpartition("#")[0] or url).isascii():
        return "must be ASCII (percent-encode it)"
    host = parts.hostname or ""
    if ":" not in host:
        try:
            host.encode("idna")                     # an empty or too long label
        except UnicodeError:
            return "isn't valid"
        # The C library reads these as IPv4 ("010" as octal on Linux): only the plain form is taken.
        last = host.rstrip(".").rsplit(".", 1)[-1]
        if last.isdigit() or last.startswith("0x"):
            try:
                ipaddress.IPv4Address(host.rstrip("."))
            except ValueError:
                return "isn't valid"
    # Only what a host name or IPv6 literal holds: urllib decodes %…, and anything else would send part
    # of the path to DNS.
    if not re.fullmatch(r"[0-9a-f:.]+" if ":" in host else r"[A-Za-z0-9_.-]+", host):
        return "isn't valid"
    return None


def no_topic(url: str) -> bool:
    """An ntfy server's address without a topic: it takes no plain message there. Said by --check and the setup;
    runs try it (a proxy may add the topic)."""
    return not alert_url_problem(url) and not urllib.parse.urlsplit(url).path.strip("/")


def _alert_path(url: str, suffix: str = "") -> str:
    """The address an alert goes to: no trailing / (ntfy topics and healthchecks slugs have no ".../x/"
    route), SUFFIX added ("/fail"), any query ("?create=1") kept."""
    if alert_url_problem(url):                      # as given, so _post refuses it: urlsplit would clean it
        return url
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit(parts._replace(path=parts.path.rstrip("/") + suffix))


def _host(url: str) -> str:
    """An alert address's host and port, for messages: its path is secret (_post refuses a user part)."""
    return printable(urllib.parse.urlsplit(url).netloc) or "?"


def _post(url: str, text: str, headers: dict[str, str]) -> bool | None:
    """Whether the server took it; if not, a warning says why. False: refused, as the next one would be (a wrong
    address or token, a redirect); None: no answer, or one that passes (429, 5xx)."""
    problem = alert_url_problem(url)
    if problem:                                     # never contacted, never quoted
        say(f"warning: alert not sent: its address {problem}", file=sys.stderr)
        return False
    timeout = time_left(10, STOP_ALERTS)
    if timeout <= 0:
        say("warning: alert not sent: no time left after SIGTERM", file=sys.stderr)
        return None
    try:
        req = urllib.request.Request(url, data=text.encode(), method="POST", headers=headers)
        # Not followed: urllib would send the token to wherever the redirect points. The answer isn't read: its
        # status says that the message was taken, and it may never end.
        urllib.request.build_opener(_NoRedirect()).open(req, timeout=timeout).close()
        return True
    except urllib.error.HTTPError as err:
        err.close()
        say(f"warning: alert to {_host(url)} failed: {printable(err)}", file=sys.stderr)
        if err.code < 500 and err.code not in (408, 429):
            return False
    except (http.client.InvalidURL, ValueError):     # its text quotes the URL
        say(f"warning: alert to {_host(url)} failed: its address isn't valid", file=sys.stderr)
        return False
    except (urllib.error.URLError, OSError, http.client.HTTPException) as err:
        say(f"warning: alert to {_host(url)} failed: {printable(err)}", file=sys.stderr)
    return None


# --------------------------------------------------------------------------- env file

ENV_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
ENV_NAME_SHOWN_RE = re.compile(r"[A-Z_][A-Z0-9_]*")    # names people choose (OPN_KEY); secrets mix cases


def read_env_file(path: str) -> dict[str, str]:
    """sync.env: KEY=value lines, '#' comments and blank lines skipped; value may be empty.
    One pair of matching quotes around a value is removed, as systemd and Compose do. Refused, so
    that a check fails where the real runs would: a byte-order mark (so the file reads the same
    everywhere), 'export' (systemd ignores the line) and a backslash (systemd reads it as an escape).
    Lines end at \n or \r and only ASCII blanks are stripped, as systemd does."""
    values: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().split("\n")          # \r and \r\n read as \n
    except UnicodeDecodeError as err:
        raise ConfigError(f"{path} is not UTF-8") from err
    if lines and lines[0].startswith("\ufeff"):
        raise ConfigError(f"{path} starts with a byte-order mark; save it without one")
    for n, line in enumerate(lines, 1):
        line = line.strip(" \t")
        if "\0" in line:                            # the environment can't hold it
            raise ConfigError(f"{path}, line {n}: holds a NUL character")
        if re.search(r"[\v\f\x1c-\x1e\x85\u2028\u2029]", line):      # line ends to Python, not to systemd
            raise ConfigError(f"{path}, line {n}: holds a line break or control character")
        if line.startswith("export "):
            raise ConfigError(f"{path}, line {n}: no 'export'; just KEY=value")
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key = key.strip(" \t")
        if not sep or not ENV_KEY_RE.fullmatch(key):
            raise ConfigError(f"{path}, line {n}: expected KEY=value")
        value = value.strip(" \t")
        if "\\" in value:
            raise ConfigError(f"{path}, line {n}: {key}: no backslashes; systemd and Compose read them differently")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        values[key] = value
    return values


def load_env_file(path: str) -> None:
    """Puts the file's values into the environment; variables already set win."""
    for key, value in read_env_file(path).items():
        os.environ.setdefault(key, value)


# --------------------------------------------------------------------------- check

ALIAS_EDIT = "Firewall: Alias: Edit"          # it covers reading the aliases too
# job -> (OPNsense read probe, the privilege it needs as named on OPNsense's web page)
OPN_PROBES = {
    "vlans": ("interfaces/vlan_settings/search_item?current=1&rowCount=1", "Interfaces: VLAN"),
    "names": ("dnsmasq/settings/search_host?current=1&rowCount=1", "Services: Dnsmasq DNS/DHCP: Settings"),
    "aliases": ("firewall/alias/search_item?current=1&rowCount=1", ALIAS_EDIT),
}
OPN_PROBES["joins"] = OPN_PROBES["names"]     # it reads the Hosts entries too; the wifi job reads at most the VLANs
OPN_WHAT = {"vlans": "VLANs", "names": "Dnsmasq hosts", "aliases": "aliases", "joins": "Dnsmasq hosts"}
LOGIN_REFUSED = (400, 401, 403)                # a local sign-in's wrong username or password


class Report:
    """Prints one line per check and remembers whether one failed."""

    def __init__(self) -> None:
        self.failed = False

    def ok(self, text: str) -> None:
        say(f"ok    {printable(text)}")          # the lines can hold names and versions from the servers

    def note(self, text: str) -> None:
        say(f"note  {printable(text)}")

    def fail(self, text: str, todo: str) -> None:
        say(f"FAIL  {printable(text)} -> {todo}")
        self.failed = True


def check(cfg: dict, jobs: list[str], explicit_jobs: bool = False) -> int:
    """Signs in and checks the privileges of the enabled jobs and the alerts' variables; changes
    nothing. 0 = no FAIL."""
    check_jobs(jobs)
    off = [j for j in jobs if not job_enabled(cfg, j)]
    jobs = [j for j in jobs if j not in off]
    rep = Report()
    if off and explicit_jobs:                       # as a run says it, before any settings error
        rep.note(f"switched off in the config, skipped: {', '.join(off)}")
    if not jobs:                                    # every run would fail: so does the check
        rep.fail("no jobs switched on", "switch one on in the config")
        return 1
    check_settings(cfg, jobs)                       # after, as in run
    if opn_jobs := [j for j in jobs if j in OPN_PROBES and not (j == "joins" and "names" in jobs)]:
        opn = check_opnsense(cfg, opn_jobs, rep)
    else:
        opn = opnsense_client(cfg["opnsense"])      # each run makes it: a missing variable or CA file fails there too
    check_unifi(cfg, jobs, rep, opn)
    alerts = cfg.get("alerts", {})                  # a table: check_config
    ntfy_on = False
    for key, name in (("healthchecks_url", "healthchecks"), ("ntfy_url", "ntfy"), ("ntfy_token", "ntfy")):
        if key == "ntfy_token" and not ntfy_on:     # no ntfy (or its address failed): the token isn't used
            continue
        try:                                        # check_config left these to the runs, which only warn
            value = resolve_secret(alerts.get(key))
        except ConfigError as err:                  # names the variable, not its value
            rep.fail(f"{name} alerts can't be sent: {err}", f"set it, or remove alerts.{key}")
            continue
        if key == "ntfy_url":
            ntfy_on = bool(value)
            if "joins" in jobs and not ntfy_on:
                rep.fail("the joins job has no ntfy address to send to", "set alerts.ntfy_url")
            if ntfy_on and no_topic(value):
                rep.fail("ntfy alerts can't be sent: the address has no topic",
                         "add it to alerts.ntfy_url: https://<server>/<topic>")
    for section, name in (("opnsense", "OPNsense"), ("unifi", "UniFi")):
        if setting(cfg[section], section, "verify_tls") is False:
            rep.note(f"{name}: certificate not checked (verify_tls = false)")
    return 1 if rep.failed else 0


def cert_error(err: ApiError) -> ssl.SSLCertVerificationError | None:
    """The certificate error behind err, if that is what it is."""
    reason = getattr(err.__cause__, "reason", err.__cause__)
    return reason if isinstance(reason, ssl.SSLCertVerificationError) else None


def connect_todo(err: ApiError, section: str) -> str:
    """What to do about a server that can't be reached."""
    if (cert := cert_error(err)) and cert.verify_code in (62, 64):       # X509_V_ERR_HOSTNAME_ and IP_ADDRESS_MISMATCH
        return f"write {section}.url with a name the certificate holds (README, TLS)"
    if cert and cert.verify_code == 10:                                  # X509_V_ERR_CERT_HAS_EXPIRED
        return f"renew the certificate; if {section}.verify_tls is a file, save the new one there (README, TLS)"
    if cert and STRICT_TLS_RE.search(str(cert)):
        return "replace the certificate (README, TLS)"
    if cert:
        return f"set {section}.verify_tls to its CA file, or false (README, TLS)"
    return f"check {section}.url"


def opn_answer(opn: OPNsense, method: str, path: str, body: Any = None) -> tuple[int, Any]:
    """HTTP status and answer of one OPNsense API call. Not OPNsense._call: it raises on result=failed,
    which the alias write probe answers."""
    status, _, data = opn.http.request(method, "/api/" + path, body)
    return status, data


def not_opnsense(opn: OPNsense, method: str, path: str, rep: Report) -> None:
    """A 200 that isn't OPNsense's answer: a web page or another server at opnsense.url."""
    rep.fail(f"OPNsense: {method} {opn.http.base}/api/{path.partition('?')[0]}: not an OPNsense answer",
             "check opnsense.url")


def unifi_version(official: UniFiOfficial) -> tuple[int, str | None]:
    """HTTP status of the official API's /info and the Network version it names; None: an answer
    without one (a web page or another server at the address)."""
    status, _, info = official.http.request("GET", official.base + "/info")
    if status == 200:
        official.note_version(info)
    if not isinstance(info, dict) or "applicationVersion" not in info:
        return status, None
    return status, printable(server_text(info["applicationVersion"]))


def check_opnsense(cfg: dict, jobs: list[str], rep: Report) -> OPNsense | None:
    """The client, once OPNsense has taken the key; None: a FAIL line says why not."""
    o = cfg["opnsense"]
    opn = opnsense_client(o)
    try:
        first = opn_answer(opn, "GET", OPN_PROBES[jobs[0]][0])
    except ApiError as err:
        rep.fail(f"OPNsense: {err}", connect_todo(err, "opnsense"))
        return None
    if first[0] == 401:
        rep.fail("OPNsense: wrong key or secret", "check OPN_KEY and OPN_SECRET")
        return None
    if first[0] not in (200, 403):
        rep.fail(f"OPNsense: {o['url']} answered HTTP {first[0]}", "check opnsense.url")
        return None
    if first[0] == 200 and not (isinstance(first[1], dict) and isinstance(first[1].get("rows"), list)):
        not_opnsense(opn, "GET", OPN_PROBES[jobs[0]][0], rep)       # a 200 from another server
        return None
    rep.ok(f"OPNsense: key accepted at {o['url']}")
    for job in jobs:
        try:
            check_opnsense_job(cfg, opn, job, first if job == jobs[0] else None, rep)
        except ApiError as err:                        # one job's failure; the others still get a line
            rep.fail(f"OPNsense: {err}", "try again")
    return opn


def check_opnsense_job(cfg: dict, opn: OPNsense, job: str, answer: tuple[int, Any] | None,
                       rep: Report) -> None:
    """One job's OPNsense privileges; answer is its read probe's status and answer when already made."""
    path, privilege = OPN_PROBES[job]
    code, data = answer or opn_answer(opn, "GET", path)
    if code == 403:
        rep.fail(f'OPNsense: the API user lacks "{privilege}"', "add it in System > Access > Users")
        return
    if code != 200:
        rep.fail(f"OPNsense: reading {OPN_WHAT[job]} answered HTTP {code}", "needs OPNsense 25.7+")
        return
    if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
        not_opnsense(opn, "GET", path, rep)
        return
    if job == "vlans":
        parents = list(setting(cfg.get("vlans", {}), "vlans", "parents"))
        count = sum(1 for v in opn.vlans() if not parents or v.get("if") in parents)
        rep.ok(f"OPNsense: VLANs readable ({count} on {', '.join(parents) or 'every card'})")
        if not count and parents:
            rep.note(f"OPNsense: no VLANs on {', '.join(parents)}; check vlans.parents")
        check_default_card(cfg.get("vlans", {}), opn, rep)
        return
    rep.ok(f"OPNsense: {OPN_WHAT[job]} readable")
    if job == "aliases":
        # Saves nothing: OPNsense refuses an add without an alias (HTTP 200, result failed).
        code, data = opn_answer(opn, "POST", "firewall/alias/add_item", {})
        if code == 200 and isinstance(data, dict) and data.get("result") == "failed":
            rep.ok("OPNsense: can edit aliases")
        elif code == 200:
            not_opnsense(opn, "POST", "firewall/alias/add_item", rep)
        elif code == 403:
            rep.fail(f'OPNsense: the API user lacks "{ALIAS_EDIT}"', "add it in System > Access > Users")
        else:
            rep.fail(f"OPNsense: alias edit check answered HTTP {code}", "needs OPNsense 25.7+")


def check_default_card(cfg: dict, opn: OPNsense, rep: Report) -> None:
    """What vlans.default_name compares UniFi's default network with."""
    if setting(cfg, "vlans", "default_name") == "off":
        return
    card = default_card(cfg)
    if not card:
        rep.note("vlans.default_name: set vlans.default_card, the OPNsense card UniFi's default network goes with")
        return
    label = card_label(card, opn.vlan_cards().get(card, ""))
    if label:
        rep.ok(f"OPNsense: the interface on {card} is '{label}'")
    else:
        rep.note(f"OPNsense: no interface name for {card}; UniFi's default network's name is not checked")


def check_names(cfg: dict, jobs: list[str], opn: OPNsense | None, official: UniFiOfficial | None,
                nets: list[dict] | None, classic_nets: list[dict] | None, rep: Report) -> None:
    """The names this config's vlans job would give that UniFi may refuse, and a name in joins.exclude_networks that no
    network has, nor gets from that job. nets: that job's networks; None (or no opn, classic_nets): not read, with a
    FAIL line of its own."""
    coming = Plan()
    if "vlans" in jobs:
        if opn is None or nets is None:
            return
        try:
            coming = plan_networks(opn, official, nets, cfg.get("vlans", {}), lambda: classic_nets or [])
        except ApiError:                                # OPNsense's list: said above
            return
        for note in doubtful_names(coming, official is not None):
            rep.note(note)
    exclude = excluded_names(cfg.get("joins", {})) if "joins" in jobs else {}
    if exclude and classic_nets is not None and (gone := excluded_gone(exclude, classic_nets, coming)):
        rep.note(gone)


def check_unifi_reads(cfg: dict, jobs: list[str], has_key: bool, official: UniFiOfficial | None,
                      classic: UniFiClassic | None, rep: Report, opn: OPNsense | None) -> None:
    """What the jobs and the vlans job's options read besides stored clients. official, classic, opn: None
    without an API key, or when they failed above (with a FAIL line of their own)."""
    vlans, joins = cfg.get("vlans", {}), cfg.get("joins", {})
    delete = "vlans" in jobs and setting(vlans, "vlans", "delete_unused")
    rename = "vlans" in jobs and setting(vlans, "vlans", "default_name") == "rename"
    if not has_key:
        for on, what in (("wifi" in jobs, "the wifi job"), (delete, "vlans.delete_unused")):
            if on:
                rep.note(f"UniFi: {what} needs the official API (unifi.api_key): it does nothing here")
    reads: list[tuple[str, Callable[[], Any]]] = []
    nets_api = official or (None if has_key else classic)       # as the runs: with a key, never the classic list
    if nets_api and ("vlans" in jobs or (official and "wifi" in jobs)):
        reads.append(("networks", nets_api.networks))
    if official and ("wifi" in jobs or delete):
        reads.append(("Wi-Fi names", official.broadcasts))
    of_use: list[str] = []
    if official and delete:
        def use_of_one() -> Any:                       # None: there is none a run could ask about, or a note says why
            silent = None
            for net in filter(can_be_unused, found.get("networks") or official.networks()):
                try:
                    return official.references(net["id"])
                except ApiError as err:                # Network 11.1.56 and .58 answer 500 for some: the runs keep those
                    if err.status != 500:
                        raise
                    silent = err
            if silent:
                of_use.append(f"UniFi: can't tell what uses its networks, so vlans.delete_unused deletes none: {silent}")
            return None
        reads.append(("what uses a network", use_of_one))
    of_joins = Plan()
    if classic and (rename or delete or "joins" in jobs) and (classic is not nets_api or "vlans" not in jobs):  # else read above
        nets_of = classic.networks

        def nets_of_joins() -> list[dict] | None:       # as its runs read them; None: a note says why
            nets = joins_nets(joins, nets_of, of_joins)
            return None if of_joins.notes else nets
        reads.append(("networks (classic API)", nets_of if rename or delete else nets_of_joins))
    if classic and delete and has_key:
        reads.append(("port profiles", classic.port_profiles))
    names_cfg = cfg.get("names", {})
    names = "names" in jobs and setting(names_cfg, "names", "direction") == "opnsense_to_unifi"
    if classic and (names or "joins" in jobs or (delete and has_key)):
        reads.append(("connected clients", classic.connected_clients))
    if classic and "joins" in jobs and (official or not has_key):
        reads.append(("UniFi's own devices", (official or classic).device_macs))
    if classic and ("joins" in jobs or (names and (setting(names_cfg, "names", "create_missing")
                                                   or setting(names_cfg, "names", "clear_names")))):
        reads.append(("client groups", classic.usergroups))
    found: dict[str, Any] = {}
    for what, read in reads:
        try:
            with contextlib.redirect_stdout(io.StringIO()):     # the fallback's own note
                found[what] = read()
        except ApiError as err:
            rep.fail(f"UniFi: can't read {what}: {err}", read_todo(err, cfg["unifi"]["url"]))
        else:
            if what == "networks" and "vlans" in jobs and not found[what]:      # each run would stop
                rep.fail("UniFi: no networks at all", "check unifi.site")
            elif found[what] is not None:
                rep.ok(f"UniFi: {what} readable")
    for note in of_use + of_joins.notes:
        rep.note(note)
    nets = found.get("networks")
    check_names(cfg, jobs, opn, official, nets, found.get("networks (classic API)", None if has_key else nets), rep)


def check_unifi(cfg: dict, jobs: list[str], rep: Report, opn: OPNsense | None = None) -> None:
    u = cfg["unifi"]
    url, site, verify = u["url"], setting(u, "unifi", "site"), setting(u, "unifi", "verify_tls")
    classic_site = site                                # with a key, the site's short name (as the runs)
    api_key, username, password = unifi_sign_in(u)
    if not api_key and not (username and password):
        rep.fail("UniFi: no api_key and no username/password", "set one in the config")
        return
    try:
        # A key proves UniFi OS, and unifi_os true or false is taken as runs take it: no root page to probe.
        if not api_key and setting(u, "unifi", "unifi_os") == "auto":
            Http(url, verify).request("GET", "/")
    except Redirected as err:                          # the self-hosted app sends / to /manage
        if not urllib.parse.urlsplit(err.location).path.startswith("/manage"):
            rep.fail(f"UniFi: {err}", "check unifi.url")
            return
    except ApiError as err:
        rep.fail(f"UniFi: {err}", connect_todo(err, "unifi"))
        return
    official, site_found = None, False
    needs_10: list[str] = []                           # jobs this UniFi is too old for
    if api_key:
        official = UniFiOfficial(url, api_key, site=site, verify_tls=verify)
        try:
            status, version = unifi_version(official)
        except ApiError as err:
            rep.fail(f"UniFi: {err}", connect_todo(err, "unifi"))
            return
        try:
            if status in (401, 403):
                rep.fail("UniFi: API key refused", "check UNIFI_API_KEY")
            elif status != 200:
                rep.fail(f"UniFi: official API answered HTTP {status}", "use UniFi OS (server or console)")
            elif version is None:                      # a 200 from another server
                rep.fail(f"UniFi: GET {official.http.base}{official.base}/info: not a UniFi answer", "check unifi.url")
                return
            else:
                rep.ok(f"UniFi: API key accepted (Network {version})")
                if official.below_10():
                    needs_10 = [j for j in ("vlans", "wifi") if j in jobs]
                    for job in needs_10:
                        rep.fail(f"UniFi Network {version}: the {job} job needs 10.0 or later", "update UniFi Network")
                sites = official._paged("sites")
                if find_site(sites, site) is None:
                    rep.fail(f"UniFi: no site '{site}' (found: {site_names(sites)})", no_short_names(sites) or "set unifi.site")
                else:
                    rep.ok(f"UniFi: site '{site}' found")
                    classic_site, site_found = official.short_name(), True
        except ApiError as err:
            rep.fail(f"UniFi: {err}", "try again")
    classic = None
    vlans = cfg.get("vlans", {})
    needs_clients = bool({"names", "aliases", "joins"} & set(jobs)) or (
        "vlans" in jobs and bool(api_key) and setting(vlans, "vlans", "delete_unused"))
    if not api_key or needs_clients or ("vlans" in jobs and setting(vlans, "vlans", "default_name") == "rename"):
        classic = check_unifi_classic(cfg, classic_site, api_key, username, password, rep, needs_clients)
    readable = [j for j in jobs if j not in needs_10]           # those have their FAIL line
    check_unifi_reads(cfg, readable, bool(api_key), official if site_found else None, classic, rep, opn)
    check_unifi_writes(cfg, jobs, official if site_found else None, classic, classic_site, rep)


def check_unifi_writes(cfg: dict, jobs: list[str], official: UniFiOfficial | None, classic: UniFiClassic | None,
                       site: str, rep: Report) -> None:
    """Whether an --apply may write to UniFi, asked per sign-in without changing anything. Networks go with
    the key when there is one; client names too, or with the local admin where the key is refused (as
    UniFiClassic._call). official, classic: None when they failed above, with a FAIL line of their own."""
    u = cfg["unifi"]
    verify = setting(u, "unifi", "verify_tls")
    api_key, username, password = unifi_sign_in(u)
    by_key: list[str] = []
    by_admin: list[str] = []
    if "vlans" in jobs:
        (by_key if api_key else by_admin).append("networks")
    names_to_unifi = "names" in jobs and setting(cfg.get("names", {}), "names", "direction") == "opnsense_to_unifi"
    of_clients = "client names" if names_to_unifi else "client notes"           # one right, both ways to say it
    if classic and (names_to_unifi or "joins" in jobs):
        (by_admin if classic.logged_in else by_key).append(of_clients)
    if (api_key and classic and classic.logged_in and "vlans" in jobs
            and setting(cfg.get("vlans", {}), "vlans", "default_name") == "rename"):
        by_admin.append("the default network's name")                # only the classic API renames it
    asked: list[tuple[list[str], bool | None]] = []
    refused = None
    if by_key and official:
        may = key_may_write(official, UniFiClassic(u["url"], site=site, api_key=api_key, verify_tls=verify))
        asked.append((by_key, may))
        if may is False and of_clients in by_key and username and password:
            by_key.remove(of_clients)
            by_admin.append(of_clients)
            classic = UniFiClassic(u["url"], site=site, username=username, password=password, unifi_os=True,
                                   verify_tls=verify)
    if by_admin and classic:
        try:
            asked.append((by_admin, classic.may_write()))
        except LoginError as err:
            refused = err
    if asked and not asked[0][0] and not refused and asked[-1][1] is not False:
        del asked[0]                       # the key's only job goes with the local admin: no need for the key's right
    for what, may in asked:
        if may:
            how = " (signed in with username/password)" if api_key and what is by_admin else ""
            rep.ok(f"UniFi: can change {' and '.join(what)}{how}")
        elif may is None:
            part = f" for {what[0]}" if len(asked) > 1 else ""
            rep.note(f"UniFi: write rights not known{part}; they show on the first --apply")
        elif what is by_key:
            rep.fail("UniFi: the API key is read-only", "make one with write rights, as a Super Admin")
        else:
            rep.fail("UniFi: the local admin is read-only", "give it Site Admin on this site")
    if refused:
        login_failed(refused, u["url"], rep)


def key_may_write(official: UniFiOfficial, classic: UniFiClassic) -> bool | None:
    """A refused write is a no, whatever the role: the key can be read-only itself. A yes takes the write and
    the admin's role; None: the two at odds, or one not told."""
    role, right = classic.may_write(), official.may_write()
    if right is False:
        return False
    return True if role and right else None


def login_problem(err: LoginError, url: str) -> tuple[str, str]:
    """What is wrong with the sign-in, and what to do."""
    if err.status == 499:
        return "UniFi: this account needs two-step login", "use a local-only admin"
    if err.status == 429:
        return "UniFi limits sign-ins", "wait a few minutes, then try again"
    if err.status in LOGIN_REFUSED:
        return "UniFi: username or password refused", "check UNIFI_USER and UNIFI_PASS"
    return f"UniFi: {url} answered HTTP {err.status} to the sign-in", "check unifi.url"


def login_failed(err: LoginError, url: str, rep: Report) -> None:
    rep.fail(*login_problem(err, url))


def read_todo(err: ApiError, url: str) -> str:
    """What to do about a list UniFi doesn't give, though it took the sign-in."""
    if isinstance(err, LoginError):                     # the local admin's, tried where the key was refused
        return login_problem(err, url)[1]
    return "check the rights of the key or admin" if may_not_read(err) or err.status == 401 else "try again"


def check_unifi_classic(cfg: dict, site: str, api_key: str | None, username: str | None, password: str | None,
                        rep: Report, needs_clients: bool = True) -> UniFiClassic | None:
    """The classic API (client names and notes): with the key, falling back to the login. None: a FAIL.
    needs_clients: a job reads them, so an empty list fails as the run would."""
    u = cfg["unifi"]
    classic = None
    try:
        with contextlib.redirect_stdout(io.StringIO()):       # the fallback's own note
            classic = UniFiClassic(u["url"], site=site, api_key=api_key, username=username, password=password,
                                   unifi_os=setting(u, "unifi", "unifi_os"),
                                   verify_tls=setting(u, "unifi", "verify_tls"))
            clients = classic.known_clients()                  # what the runs read
    except LoginError as err:
        login_failed(err, u["url"], rep)
        return None
    except ApiError as err:
        if err.status in (401, 403) and classic is not None and classic.api_key:
            rep.fail("UniFi: API key refused for client names",
                     "add a local-only admin (UNIFI_USER, UNIFI_PASS); a UniFi Fabric member takes API keys only")
        elif err.status in (401, 403) and classic is not None and classic.logged_in:
            sites: list[dict[str, Any]] = []
            if not api_key:                                    # with one, the official API has found the site
                with contextlib.suppress(ApiError):            # UniFi answers the same for a site it doesn't have
                    sites = [{"name": s.get("desc"), "internalReference": s.get("name")} for s in classic.sites()]
            if sites and all(s["internalReference"] != site for s in sites):
                rep.fail(f"UniFi: the local admin has no site '{site}' (found: {site_names(sites)})", "set unifi.site")
            else:
                rep.fail("UniFi: the local admin can't read client names", "give it Site Admin on this site")
        else:
            rep.fail(f"UniFi: {err}", connect_todo(err, "unifi") + ("" if cert_error(err) else " and unifi.site"))
        return None
    if needs_clients and not clients:
        rep.fail("UniFi returned no clients at all", "check unifi.site")
        return None
    how = "username/password" if classic.logged_in else "API key"
    rep.ok(f"UniFi: client names readable (signed in with {how})")
    return classic


# --------------------------------------------------------------------------- setup

ENV_NAMES = ("OPN_KEY", "OPN_SECRET", "UNIFI_API_KEY", "UNIFI_USER", "UNIFI_PASS", "NTFY_URL", "NTFY_TOKEN",
             "HC_URL")
ENV_BAD_RE = re.compile(r"[\s'\"\\$`;&|<>()]")      # kept out of sync.env (README; systemd, Compose read ' " \ $)
TRIES = 3
VLAN_DEVICE_RE = re.compile(r"(vlan|qinq)\d.*|.+_vlan\d+")   # OPNsense's VLAN device names, new and old
TRY_LATER = ": wait a few minutes, then try again."
SIGN_IN_LIMIT = f"UniFi limits sign-ins{TRY_LATER}"


class SetupFailed(Exception):
    """The setup gave up before writing anything."""


def on_opnsense() -> bool:
    flag = os.environ.get("UNIFISYNC_ON_OPNSENSE")
    if flag in ("0", "1"):
        return flag == "1"
    return os.path.isdir("/usr/local/opnsense")


NOT_TEXT = "Not valid text in this terminal. Type it again."


def _text_ok(value: str) -> bool:
    """False for text no UTF-8 file can hold (a C locale passes undecodable bytes on as surrogates)."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        say(NOT_TEXT)
        return False
    return True


def _typed(prompt: str, hidden: bool = False) -> str:
    """One answer, stripped; hidden: getpass. Asks again for bytes the locale can't decode
    (Python 3.11 reads them strictly under a UTF-8 locale that isn't C)."""
    while True:
        try:
            return (getpass.getpass(prompt) if hidden else input(prompt)).strip()
        except UnicodeDecodeError:
            say(NOT_TEXT)


def _env_safe(value: str) -> bool:
    if value.startswith("~"):
        say("Not possible in sync.env: a value that starts with ~. Use another.")
        return False
    if ENV_BAD_RE.search(value):
        say("Not possible in sync.env: spaces, quotes or \\ $ ` ; & | < > ( ). Use another.")
        return False
    if CONTROL_RE.search(value):                    # the runs refuse them
        say("Not possible in sync.env: control characters. Use another.")
        return False
    return True


def ask(prompt: str, default: str = "", blank_ok: bool = False, env: bool = False) -> str:
    """Asks until there is an answer; env = the answer goes into sync.env."""
    shown = f"{prompt} [{default}]: " if default else f"{prompt}: "
    while True:
        answer = _typed(shown) or default
        if (answer or blank_ok) and _text_ok(answer) and (not env or _env_safe(answer)):
            return answer


def ask_secret(prompt: str, blank_ok: bool = False) -> str:
    """Hidden on a terminal; read as a line when the answers are piped in."""
    while True:
        answer = _typed(f"{prompt}: ", hidden=sys.stdin.isatty())
        if (answer or blank_ok) and _text_ok(answer) and _env_safe(answer):
            return answer


def ask_yes(prompt: str, default: bool) -> bool:
    while True:
        answer = _typed(f"{prompt} [{'Y/n' if default else 'y/N'}]: ").lower()
        if not answer:
            return default
        if answer in ("y", "yes", "n", "no"):
            return answer.startswith("y")


def pick(prompt: str, items: list[str], default: list[int], several: bool,
         under: list[list[str]] | None = None, none_ok: bool = False) -> list[int]:
    """Numbered list, with the lines of under below each item; returns the 0-based indexes picked
    ('1,3' when several); none_ok: a blank answer picks none."""
    for i, text in enumerate(items, 1):
        say(f"  {i}  {printable(text)}")
        for line in under[i - 1] if under else []:
            say(f"       {printable(line)}")
    shown = ",".join(str(i + 1) for i in default)
    while True:
        answer = ask(prompt, shown, blank_ok=none_ok)
        parts = [p.strip() for p in answer.split(",") if p.strip()]
        if none_ok and not answer:
            return []
        if parts and all(re.fullmatch(r"[0-9]{1,4}", p) and 1 <= int(p) <= len(items) for p in parts) \
                and (several or len(parts) == 1):
            return sorted({int(p) - 1 for p in parts})


def with_scheme(url: str) -> str:
    url = url.strip().rstrip("/")
    return url if re.match(r"https?://", url, re.IGNORECASE) else "https://" + url


def ask_alert_url(prompt: str, topic: bool = False) -> str:
    """An alert address runs will take (https:// added when missing), or "" for none. topic: ntfy's, which needs one."""
    while True:
        answer = ask(prompt, blank_ok=True, env=True)
        if not answer:
            return ""
        url = with_scheme(answer)
        problem = alert_url_problem(url)
        # A mistyped or other scheme ("htps://", "https//", "ftp://") would become the host.
        raw = answer.strip()
        if (not re.match(r"https?://", raw, re.IGNORECASE) and re.match(r"[A-Za-z][A-Za-z0-9+.-]*:(/|$)|.*://", raw)) \
                or (not problem and urllib.parse.urlsplit(url).hostname in ("http", "https")):
            problem = "must start with https:// or http://"
        if topic and not problem and no_topic(url):
            problem = "has no topic (https://<server>/<topic>)"
        if not problem:
            return url
        say(f"That address {problem}. Use another.")


def _tried(tries: int, what: str) -> int:
    """Counts a refused sign-in; gives up after TRIES."""
    tries += 1
    if tries >= TRIES:
        raise SetupFailed(f"{what} refused {TRIES} times.")
    say(f"{what} refused; try again.")
    return tries


def certificate_ok(server: str, url: str) -> bool:
    """Whether url's certificate passes the check: then every request to it checks it (verify_tls = true).
    Asked before any key or password is sent. Unreachable: no connection for another reason."""
    if not url.lower().startswith("https://"):
        say(f"{server}: no https, so no certificate to check.")
        return False
    try:
        Http(url, True).request("GET", "/")
    except Unreachable as err:
        if refused := cert_error(err):
            say(f"{server}: certificate not valid ({printable(refused.verify_message)}): not checked (verify_tls = false).")
            return False
        # urllib wraps what fails up to sending the request in a URLError. After it, the certificate has passed: a
        # proxy that closes the connection on / can still serve the API.
        if not isinstance(err.__cause__, (http.client.BadStatusLine, http.client.IncompleteRead, ConnectionError, TimeoutError)):
            raise
    except ApiError:                                    # an answer, whatever it says: the certificate passed
        pass
    say(f"{server}: valid certificate: checked from now on (verify_tls = true).")
    return True


def setup_opnsense() -> tuple[str, str, str, OPNsense, bool]:
    """Address, key, secret, the client made with them, and whether its certificate is checked."""
    url = key = secret = ""
    verify = False
    tries = 0
    while True:
        if not url:
            url = with_scheme(ask("OPNsense address", "https://127.0.0.1" if on_opnsense() else ""))
            try:
                verify = certificate_ok("OPNsense", url)
            except Unreachable as err:
                say(f"Cannot connect to {url}: {err}")
                url = ""
                continue
        if not key:
            key = ask_secret("OPNsense API key")
            secret = ask_secret("OPNsense API secret")
        opn = OPNsense(url, key, secret, verify)
        try:
            status, data = opn_answer(opn, "GET", OPN_PROBES["vlans"][0])
        except ApiError as err:
            say(f"Cannot connect to {url}: {err}")
            url = ""
            continue
        if status == 401:
            tries = _tried(tries, "Key or secret")
            key = ""
            continue
        if status not in (200, 403):
            say(f"{url} answered HTTP {status}; is it OPNsense?")
            url = ""
            continue
        if status == 200 and not (isinstance(data, dict) and isinstance(data.get("rows"), list)):
            say(f"{url}: not an OPNsense answer.")   # a 200 from another server
            url = ""
            continue
        say("OPNsense: key accepted.")
        return url, key, secret, opn, verify


def setup_unifi() -> dict[str, Any]:
    """Address, whether its certificate is checked, API key or local admin (then its client too), site."""
    url, key, user, password = "", None, "", ""
    verify, classic = False, None
    tries = 0
    while True:
        if not url:
            url = with_scheme(ask("UniFi address"))
            try:
                verify = certificate_ok("UniFi", url)
            except Unreachable as err:
                say(f"Cannot connect to {url}: {err}")
                url = ""
                continue
        if key is None:
            key = ask_secret("UniFi API key (blank = local admin login)", blank_ok=True)
            if key:                                      # a login refused before isn't kept
                user = password = ""
            else:
                user = ask("UniFi local admin username", env=True)
                password = ask_secret("UniFi password")
        if key and not key.isascii():                    # it goes in a header: a pasted "…" can't
            say("An API key has only plain letters and digits; type it again.")
            key = None
            continue
        if key:
            official = UniFiOfficial(url, key, site="default", verify_tls=verify)
            try:
                status, version = unifi_version(official)
            except ApiError as err:
                say(f"Cannot connect to {url}: {err}")
                url = ""
                continue
            if status in (401, 403):
                tries = _tried(tries, "API key")
                key = None
                continue
            if status != 200 or version is None:
                say(f"{url} answered HTTP {status}; is it UniFi OS?" if status != 200 else
                      f"{url}: not a UniFi answer; is it UniFi OS?")
                url, key = "", None                      # the key again too: blank = local admin
                continue
            say(f"UniFi: API key accepted (Network {printable(version)}).")
            sites = [(s.get("internalReference") or s.get("id") or "", s.get("name") or "")   # text: unifi.site
                     for s in checked_rows(official._paged("sites"), "UniFi official API GET sites",
                                           ("internalReference", "id", "name"))]
        else:
            try:
                classic = UniFiClassic(url, site="default", api_key=None, username=user, password=password, unifi_os="auto", verify_tls=verify)
                classic.login()
            except LoginError as err:
                if err.status == 429:
                    raise SetupFailed(SIGN_IN_LIMIT) from err
                if err.status not in (*LOGIN_REFUSED, 499):
                    say(f"{url} answered HTTP {err.status} to the sign-in; is it UniFi?")
                    url, key = "", None
                    continue
                if err.status == 499:
                    say("This account needs two-step login; use a local-only admin.")
                tries = _tried(tries, "Username or password")
                key = None
                continue
            except ApiError as err:
                say(f"Cannot connect to {url}: {err}")
                url = ""
                continue
            say("UniFi: signed in.")
            try:
                sites = [(s.get("name") or "", s.get("desc") or s.get("name") or "") for s in classic.sites()]
            except ApiError as err:
                if err.status is None:
                    raise
                raise SetupFailed(f"UniFi: cannot list the sites (HTTP {err.status}).") from err
        site = pick_site(sites)
        if key:
            classic = None
        elif classic:
            classic.site = site
        return {"url": url, "verify": verify, "api_key": key, "username": user, "password": password, "site": site,
                "classic": classic}


def setup_client_names(uni: dict[str, Any], needed: bool = True) -> None:
    """With an API key: tests it on client names; if refused there, asks for a local admin. Once is enough.
    Not needed: a blank username goes on without one (uni["classic"] stays None)."""
    if uni["classic"]:
        return
    user, password, tries = "", "", 0
    while True:
        # The key proved UniFi OS: no root-page probe for the sign-in.
        classic = UniFiClassic(uni["url"], site=uni["site"], api_key=None if user else uni["api_key"],
                               username=user or None, password=password or None, unifi_os=True,
                               verify_tls=uni["verify"])
        try:
            classic.known_clients()
        except LoginError as err:
            if err.status == 429:
                raise SetupFailed(SIGN_IN_LIMIT) from err
            if err.status not in (*LOGIN_REFUSED, 499):
                raise SetupFailed(f"UniFi: {uni['url']} answered HTTP {err.status} to the sign-in.") from err
            if err.status == 499:
                say("This account needs two-step login; use a local-only admin.")
            tries = _tried(tries, "Username or password")
        except ApiError as err:
            if user or err.status not in (401, 403):
                raise SetupFailed(f"UniFi: {err}") from err
            say("UniFi: the API key can't read client names; a local-only admin is needed "
                  "(a UniFi Fabric member takes API keys only).")
        else:
            uni.update(username=user, password=password, classic=classic)
            return
        user = ask("UniFi local admin username" + ("" if needed else " (blank = go on without)"), blank_ok=not needed, env=True)
        if not user:
            return
        password = ask_secret("UniFi password")


def setup_client_names_for_option(uni: dict[str, Any]) -> str:
    """setup_client_names for an option, which what fails there only turns off: why it does; "" = it can be on."""
    try:
        setup_client_names(uni, needed=False)
    except SetupFailed as err:
        return str(err).removesuffix(TRY_LATER).rstrip(".")
    return "" if uni["classic"] else "No local admin"


def pick_site(sites: list[tuple[str, str]]) -> str:
    """The short name of the one site, or of the one picked; sites are (short name, name)."""
    sites = [s for s in sites if s[0]]
    if not sites:
        raise SetupFailed("UniFi: no sites found.")
    if len(sites) == 1:
        ref, name = sites[0]
        say(f"UniFi site: {printable(name)} ({printable(ref)}).")
        return ref
    say("UniFi sites:")
    return sites[pick("Site", [f"{name} ({ref})" for ref, name in sites], [0], False)[0]][0]


def setup_parents(opn: OPNsense) -> list[str]:
    """The OPNsense cards carrying the VLANs, picked from the VLAN form's list; each is shown with its
    VLANs. Preselected: the cards with a VLAN on which a device has a DHCP lease from OPNsense (a provider's
    has none, whatever its interface is called); no lease tells: none, so Enter can't pick a wrong one."""
    try:
        options = opn.vlan_cards()
    except ApiError:
        options = {}
    try:
        rows = sorted(opn.vlans(), key=lambda v: int(v.get("tag") or 0))
    except ApiError:
        rows = None
    card_of: dict[str, str] = {}            # VLAN device -> its card
    on_card: dict[str, list[str]] = {}
    for v in rows or []:
        card = v.get("if") or ""
        # The device, then its interface's name when it is assigned: "vlan01 [Sensors]" (core,
        # Interfaces/Api/VlanSettingsController.php searchItemAction).
        card_of[str(v.get("vlanif") or "").partition(" [")[0]] = card
        on_card.setdefault(card, []).append(f"VLAN {v.get('tag')} {v.get('descr') or ''}".strip())
    # Without the VLAN devices the list ends with: one picked matches no VLAN.
    cards = [(k, text) for k, text in options.items() if k not in card_of and not VLAN_DEVICE_RE.fullmatch(k)]
    if not cards:
        while True:                         # none at all would mean every card
            answer = ask("OPNsense card(s) carrying the VLANs, e.g. igb1")
            if typed := [p.strip() for p in answer.split(",") if p.strip()]:
                return typed
    try:
        leased = {card_of.get(row["if"]) for row in opn.leases() if row.get("if")}
    except ApiError:                        # no Dnsmasq, or the API user may not read it
        leased = set()
    say("OPNsense cards:")
    default = [i for i, (card, _) in enumerate(cards) if card in leased]
    under = [on_card.get(card, ["no VLANs"]) for card, _ in cards] if rows is not None else None
    return [cards[i][0] for i in pick("Cards carrying the VLANs (e.g. 1,2)", [t for _, t in cards], default, True, under)]


def setup_default_name(opn: OPNsense, parents: list[str], nets: list[dict]) -> tuple[str, str]:
    """vlans.default_name and default_card, asked with both current names."""
    what = "UniFi's default network"
    try:
        texts = opn.vlan_cards()
    except ApiError as err:
        say(f"{what}: OPNsense's cards can't be read ({err}): its name is left alone.")
        return "off", ""
    net = default_network(nets)
    if net is None:
        say(f"{what}: can't tell which one it is: its name is left alone.")
        return "off", ""
    if len(parents) == 1:
        card = parents[0]
    else:
        say(f"The card {what} ('{printable(net['name'])}') goes with:")
        picked = pick("Card (blank = none)", [texts.get(p, p) for p in parents], [], False, none_ok=True)
        if not picked:
            say(f"{what}: its name is left alone.")
            return "off", ""
        card = parents[picked[0]]
    label = card_label(card, texts.get(card, ""))
    if not label:
        say(f"{what}: OPNsense has no interface name for {printable(card)}: its name is left alone.")
        return "off", ""
    say(f"{what} is called '{printable(net['name'])}', OPNsense's interface on {printable(card)} '{printable(label)}'.")
    modes = ("off", "warn", "rename")
    mode = modes[pick("If the two differ", ["do nothing", "warn: a note in each run",
                                            "rename: give UniFi's network OPNsense's name"], [1], False)[0]]
    return mode, card if len(parents) > 1 else ""


def setup_checks(opn: OPNsense, uni: dict[str, Any], on: dict[str, Any], ntfy: str) -> dict[str, Any]:
    """The questions about networks and Wi-Fi names, with those found on the two servers; returns their
    settings for config_text. on: the jobs' answers and parents. The names saved are those the networks have
    once this setup's own renames are made (lasting_names)."""
    a: dict[str, Any] = {"default_name": "off", "default_card": "", "delete_unused": False,
                         "joins": False, "exclude_networks": [], "wifi": False, "wifi_networks": {}}
    official = UniFiOfficial(uni["url"], uni["api_key"], site=uni["site"], verify_tls=uni["verify"]) \
        if uni["api_key"] else None
    try:
        nets = (official or uni["classic"]).networks()
    except ApiError as err:
        say(f"UniFi's networks can't be read, so there are no questions about them ({err}).")
        nets = []
    new_names: dict[str, str] = {}
    if on["vlans"] and nets:
        a["default_name"], a["default_card"] = setup_default_name(opn, on["parents"], nets)
        if official:
            a["delete_unused"] = ask_yes("Delete the UniFi networks OPNsense no longer has, when nothing uses them? This "
                                         "also deletes an unused one made by hand in UniFi.", False)
        else:
            say("No UniFi API key: networks OPNsense no longer has are not deleted.")
        # The classic API renames, and tells which clients use a network.
        if (a["default_name"] == "rename" or a["delete_unused"]) and (why := setup_client_names_for_option(uni)):
            a.update(default_name="warn" if a["default_name"] == "rename" else a["default_name"], delete_unused=False)
            note = 'a note when the names differ ("warn"), and ' if a["default_name"] == "warn" else ""
            say(f"{why}: {note}no networks deleted.")
        chosen = {"parents": on["parents"], "default_name": a["default_name"], "default_card": a["default_card"]}
        new_names = lasting_names(opn, official, nets, chosen, uni["classic"].networks if uni["classic"] else lambda: nets)

    def named(net: dict) -> str:
        return name_to_be(net, new_names)

    def shown(net: dict) -> str:
        return net["name"] + (f" (will be {named(net)})" if named(net) != net["name"] else "")
    # Devices can be on these; the classic API lists the WAN and VPN ones too ("purpose" is UniFi's own word).
    local = [n for n in nets if n["raw"].get("purpose") in (None, "corporate", "guest", "vlan-only")]
    if not ntfy:
        say("No ntfy address: no messages about new devices.")
    elif ask_yes("Send an ntfy message when a device without a Hosts entry joins? It holds the device's name, MAC "
                 "address, address and network.", False):
        why = setup_client_names_for_option(uni)
        a["joins"] = not why
        if why:
            say(f"{why}: no messages about new devices.")
        elif local:
            say("UniFi networks:")
            a["exclude_networks"] = list(dict.fromkeys(named(local[i]) for i in pick(
                "Networks to leave out of these messages (e.g. 1,2; blank = none)", [shown(n) for n in local], [],
                True, none_ok=True)))
    if not official:
        say("No UniFi API key: no check of the Wi-Fi names' networks.")
        return a
    try:
        rows = official.broadcasts()
    except ApiError as err:
        say(f"UniFi's Wi-Fi names can't be read, so they are not checked ({err}).")
        return a
    default, by_id = default_network(nets), {n["id"]: n for n in nets}
    expected: dict[str, list[str]] = {}
    say("Wi-Fi names:" if rows else "UniFi has no Wi-Fi names to check.")
    for b, ref in [(row, ref) for row in sorted(rows, key=lambda row: row["name"]) for ref in row["networks"]]:
        net = default if ref == "" else by_id.get(ref)
        saved = net and b["enabled"]
        say(f"  {printable(b['name'])}: {printable(shown(net)) if net else 'network not known'}"
            f"{'' if b['enabled'] else ', turned off'}{'' if saved else ' (not saved)'}")
        if net and saved and named(net) not in expected.setdefault(b["name"], []):
            expected[b["name"]].append(named(net))
    if expected and ask_yes("Save these as expected, and add a note to a run when one changes?", False):
        a["wifi"] = True
        a["wifi_networks"] = {name: on_nets[0] if len(on_nets) == 1 else on_nets for name, on_nets in expected.items()}
    return a


def config_text(a: dict[str, Any]) -> str:
    """config.toml from the setup's answers, laid out like config.example.toml; secrets as env: refs.

    Keys of a: opn_url, unifi_url, site, api_key, login (bools: an API key / a username+password),
    vlans, names, aliases (bools), parents (list), ntfy, hc (bools); opn_verify, unifi_verify (bools) and
    setup_checks's: when missing, as config.example.toml has them."""
    def q(v: Any) -> str:
        if isinstance(v, dict):
            return "{ " + ", ".join(f"{q(k)} = {q(x)}" for k, x in v.items()) + " }" if v else "{}"
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, list):
            return "[" + ", ".join(q(x) for x in v) + "]"
        # A TOML basic string: JSON escapes control characters as TOML does, but ensure_ascii's surrogate
        # pairs and a raw U+007F aren't valid TOML.
        return json.dumps(v, ensure_ascii=False).replace("\x7f", "\\u007f")

    def kv(key: str, value: Any, comment: str = "", on: bool = True) -> str:
        line = f"{'' if on else '# '}{key} = {q(value)}"
        return f"{line.ljust(36)} # {comment}" if comment else line

    login_note = "# Only needed if the API key is refused on the classic API (client names) or there is no key:"
    return "\n".join([
        "# unifi-opnsense-sync config, written by --setup; config.example.toml explains every key.",
        '# Values written as "env:NAME" are read from environment variables: the secrets are in sync.env.',
        "",
        "max_deletes = 10          # safety brake: stop if a run would delete or empty more than this",
        ("max_changes = 50          # safety brake: stop if a run would make more changes than this "
         "(--force to allow)"),
        "",
        "[opnsense]",
        kv("url", a["opn_url"], "OPNsense web page"),
        kv("key", "env:OPN_KEY", "System > Access > Users > (user) > API keys"),
        kv("secret", "env:OPN_SECRET"),
        kv("verify_tls", a.get("opn_verify", False), "true, false, or a CA file's full path"),
        "",
        "[unifi]",
        kv("url", a["unifi_url"], "UniFi OS Server (port 11443); a console is https://<address>"),
        kv("site", a["site"], "the site's short name"),
        kv("api_key", "env:UNIFI_API_KEY" if a["api_key"] else "",
           "UniFi Network > Integrations (before 11: Settings > Control Plane > Integrations) > Create API Key"),
        login_note,
        kv("username", "env:UNIFI_USER", "a local-only admin (Site Admin), no two-step login; "
           "not on a UniFi Fabric member", on=a["login"]),
        kv("password", "env:UNIFI_PASS", on=a["login"]),
        kv("unifi_os", "auto", 'login only: true = UniFi OS, false = self-hosted app; "auto" asks the server', on=False),
        kv("verify_tls", a.get("unifi_verify", False)),
        "",
        "[vlans]".ljust(36) + " # OPNsense -> UniFi Third-party Gateway networks",
        kv("enabled", a["vlans"]),
        kv("parents", a["parents"], "OPNsense card(s) carrying the VLANs (keeps a provider's VLANs out)"),
        kv("exclude_tags", [], "e.g. [99] for a VLAN UniFi should never see"),
        kv("rename", True, "keep UniFi network names equal to the OPNsense VLAN description"),
        kv("dhcp_guard", "", 'e.g. "192.168.{vlan}.1": only OPNsense may hand out addresses (IPv4, official API only)'),
        kv("default_name", a.get("default_name", "off"), "UniFi's default network named unlike OPNsense's interface: "
           '"off", "warn" (a note) or "rename"'),
        kv("default_card", a.get("default_card", ""), 'the OPNsense card it goes with; "" = the only one in parents'),
        kv("delete_unused", a.get("delete_unused", False), "true: delete unused UniFi networks OPNsense no longer has, "
           "also ones made by hand (official API only)"),
        "",
        "[names]".ljust(36) + " # device names",
        kv("enabled", a["names"]),
        kv("direction", "opnsense_to_unifi", "OPNsense owns the names (Hosts entries -> UniFi client names)"),
        " " * 37 + '# "unifi_to_opnsense" = the old direction; "both" is not built yet',
        kv("name_from", "host", '"host" (the Hosts entry\'s host name) or "description" (falls back to host)'),
        kv("create_missing", True, "add devices UniFi hasn't seen yet, so they show up already named"),
        kv("clear_names", False, "true: a name this script gave goes once its Hosts entry is gone (README, Day to day)"),
        kv("list_unreserved", False, "true: each run lists the UniFi clients that have no Hosts entry"),
        kv("networks", [], 'networks that are not /24, e.g. ["172.16.0.0/16"] (README, Day to day)'),
        "# In a Hosts entry's description: #nounifi keeps it out of UniFi; #name=Meeting room TV gives that name",
        "# (up to the next # or the end).",
        '# Settings used only by direction = "unifi_to_opnsense":',
        kv("domain", "home.arpa"),
        kv("reserve_ip", True),
        kv("require_tag", ""),
        kv("prune", True),
        "",
        "[aliases]".ljust(36) + " # UniFi client note #tags -> OPNsense MAC aliases (optional)",
        kv("enabled", a["aliases"]),
        kv("prefix", "unifi_", "#printer -> alias unifi_printer"),
        kv("ignore_tag", "#dns", "one more tag that is a switch, not a group (#nodns always is)"),
        "",
        "[joins]".ljust(36) + " # an ntfy message when UniFi sees a device without a Hosts entry (needs ntfy_url)",
        kv("enabled", a.get("joins", False)),
        kv("exclude_networks", a.get("exclude_networks", []), "UniFi networks whose devices it leaves out"),
        "",
        "[wifi]".ljust(36) + " # a note when a Wi-Fi name is on another UniFi network (official API only)",
        kv("enabled", a.get("wifi", False)),
        kv("networks", a.get("wifi_networks", {}), 'the expected ones: { "Wi-Fi name" = "UniFi network" }'),
        "",
        "[alerts]".ljust(36) + " # optional",
        kv("ntfy_url", "env:NTFY_URL", "full topic address, e.g. https://ntfy.sh/<topic>", on=a["ntfy"]),
        kv("ntfy_token", "env:NTFY_TOKEN", "only for a protected topic", on=False),
        kv("healthchecks_url", "env:HC_URL", 'healthchecks.io ping address; "/fail" is added when a run fails',
           on=a["hc"]),
        "",
    ])


RUN_SETTINGS = ("SYNC_ARGS", "SYNC_INTERVAL")     # in sync.env, not asked by --setup: a new one keeps them


def env_text(values: dict[str, str], keep: dict[str, str] | None = None) -> str:
    """sync.env: SYNC_ARGS first, then the secrets; names not used stay as comments. keep: the
    old file's RUN_SETTINGS."""
    keep = keep or {}
    lines = [f"SYNC_ARGS={keep.get('SYNC_ARGS', '')}",
             "# Above: empty = dry runs (the plan only); SYNC_ARGS=--apply once the plan looks right.",
             "# Secrets for unifi-opnsense-sync, written by --setup. Keep this file private (chmod 600):",
             "# no quotes or backslashes, no spaces around \"=\", no spaces inside a value (but between",
             "# SYNC_ARGS options).",
             ""]
    if keep.get("SYNC_INTERVAL"):
        lines[2:2] = [f"SYNC_INTERVAL={keep['SYNC_INTERVAL']}"]      # after SYNC_ARGS's comment
    lines += [f"{name}={values[name]}" if values.get(name) else f"# {name}=" for name in ENV_NAMES]
    return "\n".join(lines) + "\n"


def free_name(path: str, suffix: str = ".bak") -> str:
    """path.bak, or path.bak.1, .2 ... when that exists too (or another suffix)."""
    bak, n = path + suffix, 0
    while os.path.lexists(bak):
        n += 1
        bak = f"{path}{suffix}.{n}"
    return bak


def write_files(files: list[tuple[str, str, int]]) -> list[str]:
    """Writes each (path, text, mode): all to free .new names first, then swaps them in; an old file
    is renamed to a free .bak name, never deleted (returned), no more readable than the new file.
    On a failure nothing is replaced."""
    new: list[str] = []
    done: list[tuple[str, str]] = []           # renames made, undone on a failure
    kept: list[tuple[str, int]] = []
    modes: list[tuple[str, int]] = []          # .bak files narrowed, with their old mode
    try:
        for path, text, mode in files:
            tmp = free_name(path, ".new")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            new.append(tmp)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                os.fchmod(f.fileno(), mode)    # not narrowed by the umask
                f.write(text)
        for (path, _, mode), tmp in zip(files, new):
            if os.path.lexists(path):
                bak = free_name(path)
                done.append((path, bak))       # noted first: undoing a rename not made only fails
                os.rename(path, bak)
                kept.append((bak, mode))
            done.append((tmp, path))
            os.rename(tmp, path)
        for bak, mode in kept:                 # old secrets no more readable than the new file
            with contextlib.suppress(OSError):
                st = os.lstat(bak)
                if not stat.S_ISLNK(st.st_mode):
                    modes.append((bak, stat.S_IMODE(st.st_mode)))
                    os.chmod(bak, stat.S_IMODE(st.st_mode) & mode)
    except BaseException:                      # a Ctrl-C too: the old files go back as they were
        for bak, old in modes:
            with contextlib.suppress(OSError):
                os.chmod(bak, old)
        for src, dst in reversed(done):
            with contextlib.suppress(OSError):
                os.rename(dst, src)
        for tmp in new:                        # only our own new files
            with contextlib.suppress(OSError):
                os.remove(tmp)
        raise
    return [bak for bak, _ in kept]


def setup_ask(config_path: str, env_path: str) -> tuple[str, dict[str, str]]:
    """Asks everything, testing each sign-in; returns the config text and the sync.env values."""
    say("Guided setup. Ctrl-C stops it without writing anything.")
    existing = [p for p in (config_path, env_path) if os.path.lexists(p)]
    if existing and not ask_yes(f"Replace {' and '.join(existing)}? (the old ones are kept as .bak)", False):
        raise SetupFailed("Kept the files as they are.")
    opn_url, key, secret, opn, opn_verify = setup_opnsense()
    uni = setup_unifi()
    ntfy, hc = "", None
    while True:                                     # with no job on, every run would stop
        vlans = ask_yes("Sync OPNsense VLANs to UniFi networks?", True)
        names = ask_yes("Copy OPNsense host names to UniFi?", True)
        aliases = ask_yes("Make OPNsense MAC aliases from UniFi note #tags?", False)
        if names or aliases:
            setup_client_names(uni)
        parents = setup_parents(opn) if vlans else []
        if not ntfy:                                # the new-device messages need it
            ntfy = ask_alert_url("ntfy topic address for failed runs and new devices (blank = none)", topic=True)
        if hc is None:
            hc = ask_alert_url("healthchecks.io ping address (blank = none)")
        more = setup_checks(opn, uni, {"vlans": vlans, "parents": parents}, ntfy)
        if vlans or names or aliases or more["joins"] or more["wifi"]:
            break
        say("Pick at least one job.")
    env = {"OPN_KEY": key, "OPN_SECRET": secret, "UNIFI_API_KEY": uni["api_key"] or "",
           "UNIFI_USER": uni["username"], "UNIFI_PASS": uni["password"], "NTFY_URL": ntfy, "HC_URL": hc or ""}
    text = config_text({**more, "opn_verify": opn_verify, "unifi_verify": uni["verify"],
                        "opn_url": opn_url, "unifi_url": uni["url"], "site": uni["site"],
                        "api_key": bool(uni["api_key"]), "login": bool(uni["username"]),
                        "vlans": vlans, "names": names, "aliases": aliases, "parents": parents,
                        "ntfy": bool(ntfy), "hc": bool(hc)})
    return text, {k: v for k, v in env.items() if v}


def setup(config_path: str, env_path: str) -> int:
    """Guided setup: writes config.toml and sync.env, then runs the checks and one dry run (no alerts).

    0 = written and the checks passed; 1 = otherwise; 130 = stopped (Ctrl-C, end of input)."""
    config_path, env_path = os.path.abspath(config_path), os.path.abspath(env_path)
    if os.path.realpath(config_path) == os.path.realpath(env_path):
        say("error: config and env file must differ", file=sys.stderr)
        return 1
    for path in (config_path, env_path):    # replacing it would move the folder to .bak
        if os.path.isdir(path):
            say(f"error: {path} is a folder: move it away", file=sys.stderr)
            return 1
    try:
        text, env = setup_ask(config_path, env_path)
    except (KeyboardInterrupt, EOFError):
        say("\nSetup stopped; nothing written.")
        return 130
    except (SetupFailed, ApiError) as err:
        say(f"{err} Nothing written.")
        return 1
    try:
        old = read_env_file(env_path) if os.path.isfile(env_path) else {}
    except (ConfigError, OSError, UnicodeError) as err:     # unreadable: nothing to keep, said
        say(f"Couldn't read the old {os.path.basename(env_path)} ({printable(err)}): "
              f"{' and '.join(RUN_SETTINGS)} not kept.")
        old = {}
    keep = {k: old[k] for k in RUN_SETTINGS if old.get(k)}
    try:                                    # the same in a name only written, never printed
        text.encode("utf-8"), env_text(env, keep).encode("utf-8")
    except UnicodeEncodeError:
        say("OPNsense or UniFi sent a name that is not valid text. Nothing written.")
        return 1
    try:
        os.makedirs(os.path.dirname(env_path), exist_ok=True)
        os.makedirs(os.path.dirname(config_path), exist_ok=True)
        kept = write_files([(env_path, env_text(env, keep), 0o600), (config_path, text, 0o644)])
    except OSError as err:
        say(f"error: cannot write: {err}; nothing replaced", file=sys.stderr)
        return 1
    except KeyboardInterrupt:                # write_files has put the old files back
        say("\nSetup stopped; nothing written.")
        return 130
    try:                                    # the output can fail (a full disk): say what is done
        for bak in kept:
            say(f"Kept the old one as {bak}")
        say(f"Wrote {config_path}\nWrote {env_path}")
        applies = sync_args_apply(keep.get("SYNC_ARGS", ""))
        if applies:                             # even when the check below fails: runs set up before go on
            say(f"Kept SYNC_ARGS={keep['SYNC_ARGS']} from the old {os.path.basename(env_path)}: "
                  "scheduled runs make changes.")
        os.environ.update(env)
        try:
            cfg = load_config(config_path)
            say("\nChecking:")
            if check(cfg, list(JOBS)):
                say("Fix the FAIL lines, then run --check again.")
                return 1
            say("\nDry run:")
            if run(cfg, list(JOBS), do_apply=False, force=False):
                say("The dry run stopped (see above); the runs are not started.")
                return 1
        except (ApiError, ConfigError) as err:
            say(f"error: {err}", file=sys.stderr)
            return 1
        except tomllib.TOMLDecodeError as err:
            say(f"error: cannot read config {config_path}: {err}", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            with contextlib.suppress(OSError):          # still 130: the short sign-out
                say("\nStopped; the files are written.")
            return 130
        except OSError:             # its output (a full disk), the config's read: said below, not "unexpected"
            raise
        except Exception as err:  # noqa: BLE001 - last resort, as the runs'
            say(f"error: unexpected {type(err).__name__}: {printable(err)}; the files are written",
                file=sys.stderr)
            return 1
        if os.environ.get("UNIFISYNC_INSTALLER") != "1":      # the installer prints its own
            script = f"{shlex.quote(sys.executable)} {shlex.quote(os.path.abspath(__file__))}"   # the Python that ran it
            say(f"\nNext:\n  Dry run:      {script} -c {shlex.quote(config_path)} --env-file "
                  f"{shlex.quote(env_path)}\n  Check:        the same with --check\n"
                  "  Apply:        the same with --apply\n"
                  "  Scheduled:    install.sh (README, Install)" + ("" if applies else "; then SYNC_ARGS=--apply in sync.env"))
        return 0
    except OSError as err:
        say(f"error: {err}; the files are written", file=sys.stderr)
        return 1


# --------------------------------------------------------------------------- main

def load_config(path: str) -> dict:
    with open(path, "rb") as f:
        return tomllib.load(f)


def keys_of(kind: str) -> list[tuple[str, str]]:
    """The (section, key) of every config key of this kind, in the table's order."""
    return [k for k, s in CONFIG_KEYS.items() if s.kind == kind]


def check_config(cfg: dict) -> None:
    """The sections and keys every run needs, named when missing (not a bare KeyError)."""
    required = [k for k, s in CONFIG_KEYS.items() if s.required]
    for section in dict.fromkeys(sec for sec, _ in required):
        if not isinstance(cfg.get(section), dict):
            raise ConfigError(f"config has no [{section}] section")
        missing = [k for sec, k in required if sec == section and not cfg[section].get(k)]
        if missing:
            raise ConfigError(f"config: [{section}] has no {', '.join(missing)}")
    for section in SECTIONS:
        if section in cfg and not isinstance(cfg[section], dict):
            raise ConfigError(f"config: {section} must be a table ([{section}])")
    for section in ("", *SECTIONS):                     # a mistyped key would silently get its default
        known = [k for sec, k in CONFIG_KEYS if sec == section] + ([] if section else list(SECTIONS))
        for key in cfg.get(section, {}) if section else cfg:
            if key not in known:
                close = difflib.get_close_matches(key, known, n=1)
                raise ConfigError(f"config: {printable(f'{section}.{key}' if section else key)} is not a setting"
                                  + (f" ({close[0]}?)" if close else ""))
    for section, key in keys_of("text"):
        if key in cfg.get(section, {}) and not isinstance(cfg[section][key], str):
            raise ConfigError(f"config: {section}.{key} must be text")
    for section in ("opnsense", "unifi"):               # every error quotes the URL: the password with it
        url = cfg[section]["url"]
        if "@" in url:                                  # anywhere: a password may hold / ? #
            raise ConfigError(f"config: {section}.url must not hold a user or password (…@)")
    guard = setting(cfg.get("vlans", {}), "vlans", "dhcp_guard")
    if not isinstance(guard, str) and not (isinstance(guard, list) and all(isinstance(g, str) for g in guard)):
        raise ConfigError("config: vlans.dhcp_guard must be text or a list of text")
    for section, key in keys_of("secret"):
        value = cfg.get(section, {}).get(key)
        if value and not isinstance(value, str):
            raise ConfigError(f"config: {section}.{key} must be text")
        if isinstance(value, str) and not value.startswith("env:") and CONTROL_RE.search(value):
            raise ConfigError(f"config: {section}.{key} holds a line break or control character")
    try:
        api_key = resolve_secret(cfg["unifi"].get("api_key"))
    except ConfigError:                             # a variable not set or bad: the run reports it
        api_key = None
    if isinstance(api_key, str) and not api_key.isascii():     # http.client can't send it
        raise ConfigError("config: unifi.api_key must be plain ASCII")
    # A quoted "false" would count as true, and a string parents would match no card.
    for section, key in keys_of("bool") + keys_of("list"):
        sec = cfg.get(section)
        kind = list if CONFIG_KEYS[section, key].kind == "list" else bool
        if not isinstance(sec, dict) or key not in sec or isinstance(sec[key], kind):
            continue
        raise ConfigError(f"config: {section}.{key} must be " + ("a list" if kind is list else "true or false"))
    if not all(isinstance(n, str) for n in setting(cfg.get("joins", {}), "joins", "exclude_networks")):
        raise ConfigError("config: joins.exclude_networks must be a list of network names")
    for net in setting(cfg.get("names", {}), "names", "networks"):
        try:
            ok = isinstance(net, str) and "/" in net and ipaddress.ip_network(net).version == 4
        except ValueError:
            ok = False
        if not ok:
            raise ConfigError(f"config: names.networks: {printable(net)} is not an IPv4 network, like \"172.16.0.0/16\"")
    for section, key in keys_of("map"):
        value = setting(cfg.get(section, {}), section, key)
        if not isinstance(value, dict) or not all(
                isinstance(v, str) or (isinstance(v, list) and v and all(isinstance(x, str) for x in v))
                for v in value.values()):
            raise ConfigError(f"config: {section}.{key} must be a table of names, like {{ \"Wi-Fi name\" = \"Network\" }}")
    vlans = cfg.get("vlans")
    if isinstance(vlans, dict) and not all(isinstance(p, str) for p in vlans.get("parents") or []):
        raise ConfigError("config: vlans.parents must be a list of card names")
    if isinstance(vlans, dict) and not all((isinstance(t, int) and not isinstance(t, bool))
                                           or (isinstance(t, str) and re.fullmatch(r"[0-9]{1,9}", t))
                                           for t in vlans.get("exclude_tags") or []):
        raise ConfigError("config: vlans.exclude_tags must be a list of VLAN numbers")
    unifi_os = setting(cfg["unifi"], "unifi", "unifi_os")
    if not isinstance(unifi_os, (bool, str)) or unifi_os not in CONFIG_KEYS["unifi", "unifi_os"].allowed:
        raise ConfigError('config: unifi.unifi_os must be true, false or "auto"')
    for section, key in keys_of("tls"):
        value = setting(cfg[section], section, key)
        if not isinstance(value, (bool, str)):
            raise ConfigError(f"config: {section}.{key} must be true, false or a CA file's full path")
        if isinstance(value, str) and CONTROL_RE.search(value):        # ssl: ValueError for a NUL
            raise ConfigError(f"config: {section}.{key} holds a line break or control character")
        if isinstance(value, str) and value and not os.path.isabs(value):   # scheduled runs start elsewhere
            raise ConfigError(f"config: {section}.{key}: use a full path")
    alerts = cfg.get("alerts")
    for _, key in keys_of("url"):
        try:
            url = resolve_secret(alerts.get(key)) if isinstance(alerts, dict) else None
        except ConfigError:                         # a variable not set or bad: the run's alerts warn of it
            continue
        problem = alert_url_problem(url) if isinstance(url, str) and url else None
        if problem:
            raise ConfigError(f"config: alerts.{key} {problem}")
        if url and not isinstance(url, str):
            raise ConfigError(f"config: alerts.{key} must be text")
    try:
        token = resolve_secret(alerts.get("ntfy_token")) if isinstance(alerts, dict) else None
    except ConfigError:                             # a variable not set or bad: the run's alerts warn of it
        token = None
    if isinstance(token, str) and not token.isascii():       # not text: the secrets' loop refused it
        raise ConfigError("config: alerts.ntfy_token must be plain ASCII")


def check_settings(cfg: dict, jobs: list[str]) -> None:
    """The settings every run of these (enabled) jobs would refuse, so --check refuses them too."""
    for _, key in keys_of("count"):
        value = setting(cfg, "", key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ConfigError(f"config: {key} must be a whole number, 0 or more")
    allowed = CONFIG_KEYS["vlans", "default_name"].allowed
    if "vlans" in jobs and setting(cfg.get("vlans", {}), "vlans", "default_name") not in allowed:
        raise ConfigError(f"vlans.default_name must be one of {', '.join(allowed)}")
    guard = setting(cfg.get("vlans", {}), "vlans", "dhcp_guard")
    ipv6 = [g for g in (guard if isinstance(guard, list) else [guard]) if ":" in g]
    if "vlans" in jobs and ipv6:                    # UniFi would refuse each network with it
        raise ConfigError(f"vlans.dhcp_guard: UniFi takes only IPv4 addresses, not {printable(ipv6[0])}")
    if "names" not in jobs:
        return
    names_cfg = cfg.get("names", {})
    direction = setting(names_cfg, "names", "direction")
    if direction == "both":
        raise ConfigError("names.direction = 'both' is not built yet; use 'opnsense_to_unifi'")
    if direction not in DIRECTIONS:
        raise ConfigError(f"names.direction must be one of {', '.join(DIRECTIONS)}")
    if (direction == "opnsense_to_unifi"
            and setting(names_cfg, "names", "name_from") not in CONFIG_KEYS["names", "name_from"].allowed):
        raise ConfigError("names.name_from must be 'host' or 'description'")


def jobs_of(only: str) -> list[str]:
    """--only's comma-separated jobs."""
    return [j.strip() for j in only.split(",") if j.strip()]


def check_jobs(jobs: list[str]) -> None:
    if not jobs:                                    # --only "," or "": the option, not the config
        raise ConfigError("--only names no job")
    unknown = [j for j in jobs if j not in JOBS]
    if unknown:
        raise ConfigError(f"unknown job(s): {', '.join(unknown)}")


def job_enabled(cfg: dict, job: str) -> bool:
    return bool(setting(cfg.get(job, {}), job, "enabled"))


def build_clients(cfg: dict) -> tuple[OPNsense, UniFiClassic, UniFiOfficial | None]:
    o = cfg["opnsense"]
    opn = opnsense_client(o)
    u = cfg["unifi"]
    api_key, username, password = unifi_sign_in(u)
    if not api_key and not (username and password):
        raise ConfigError("unifi: set api_key (recommended) or username + password")
    site, verify = setting(u, "unifi", "site"), setting(u, "unifi", "verify_tls")
    classic = UniFiClassic(u["url"], site=site, api_key=api_key, username=username, password=password, unifi_os=setting(u, "unifi", "unifi_os"), verify_tls=verify)
    official = UniFiOfficial(u["url"], api_key, site=site, verify_tls=verify) if api_key else None
    return opn, classic, official


def skip_unifi_devices(plan: Plan, classic: UniFiClassic, official: UniFiOfficial | None) -> None:
    """Leaves out the client creates for UniFi's own devices (access points, switches)."""
    try:
        devices = official.device_macs() if official else classic.device_macs()
    except ApiError as err:
        plan.notes.append(f"UniFi devices not read, so no clients added: {err}")
        plan.actions = [a for a in plan.actions if a.op != "create"]
        return
    for a in [a for a in plan.actions if a.op == "create" and a.payload["mac"] in devices]:
        plan.notes.append(f"{a.payload['name']} ({a.payload['mac']}): a UniFi device, not a client; skipped")
        plan.actions.remove(a)


def joins_nets(cfg: dict, classic_nets: Callable[[], list[dict]], plan: Plan) -> list[dict]:
    """UniFi's networks for the joins job: a client's own record can name its network by an old name. Without
    them, that name is used, unless a network is to be left out: then a wrong one would tell of its devices."""
    try:
        return classic_nets()
    except ApiError as err:
        if no_sign_in(err) or setting(cfg, "joins", "exclude_networks"):
            raise
        plan.notes.append(f"joins: UniFi's networks not read, so the names its clients carry are used: {err}")
        return []


def run(cfg: dict, jobs: list[str], *, do_apply: bool, force: bool,
        stops: list[str] | None = None, explicit_jobs: bool = False, ok_text: list[str] | None = None) -> int:
    """Returns 0 (done or dry run; the ok alert's text appended to ok_text), 2 (stopped by a safety
    check; reason appended to stops)."""
    stops = stops if stops is not None else []
    ok_text = ok_text if ok_text is not None else []
    not_done: list[str] = []                      # the optional jobs that failed, each with its error

    def stop(msg: str) -> int:
        say(msg)
        stops.append("; ".join([msg.rstrip("."), *not_done]) if not_done else msg)
        return 2

    check_jobs(jobs)
    off = [j for j in jobs if not job_enabled(cfg, j)]
    if off and explicit_jobs:
        say(f"note: switched off in the config, skipped: {', '.join(off)}")
    jobs = [j for j in jobs if j not in off]
    if not jobs:
        raise ConfigError("no jobs switched on")
    check_settings(cfg, jobs)
    names_cfg = cfg.get("names", {})
    direction = setting(names_cfg, "names", "direction")

    opn, classic, official = build_clients(cfg)
    nets_api = official or classic
    total = Plan()
    ntfy = None
    if official:                                  # unifi.site may be the site's name or id; a wrong one stops here
        classic.site = official.short_name()

    clients: list[dict] = []
    kept: dict[str, Any] = {}                     # what more than one job reads

    def once(key: str, read: Callable[[], Any]) -> Any:
        if key not in kept:
            kept[key] = read()
        return kept[key]

    def classic_nets() -> list[dict]:
        return once("classic nets", classic.networks)

    def nets_now() -> list[dict]:
        return once("nets", official.networks) if official else classic_nets()

    def clients_now() -> tuple[list[dict], list[dict]]:
        return once("clients", lambda: seen_now(clients or classic.known_clients(), classic.connected_clients()))

    def opn_vlans() -> list[dict]:
        return once("vlans", opn.vlans)

    def opn_tags() -> set[int]:
        # exclude_tags: maybe another OPNsense's on this UniFi site, so not gone.
        return {int(v.get("tag") or 0) for v in opn_vlans()} | {
            int(t) for t in setting(cfg.get("vlans", {}), "vlans", "exclude_tags")}

    def left_out(job: str, why: str, failed: bool) -> None:
        """An optional job that can't be done: a note, and the other jobs go on. failed: once they are done, the
        run is an error, or it would say that all is well for as long as the job doesn't work."""
        total.notes.append(f"{job}: {why}")
        if failed:
            not_done.append(f"{job}: {why}")

    def done(text: str) -> int:
        say(text)
        if not_done:
            raise ApiError("; ".join(not_done))
        return 0

    if "aliases" in jobs or "names" in jobs:
        clients = classic.known_clients()
        if not clients:
            # A real UniFi server always knows some clients; an empty list means a wrong site or a
            # bad answer. Going on would empty the aliases and Hosts entries (UniFi -> OPNsense) or
            # add every Hosts entry to UniFi as a new client (OPNsense -> UniFi).
            return stop("UniFi returned no clients at all; refusing to continue. Check unifi.site.")

    if "vlans" in jobs:
        if official and (old := official.below_10()):
            raise ApiError(f"UniFi Network {old}: the vlans job needs 10.0 or later")
        nets = nets_now()
        if not nets:
            # A real site always has its default network: as with clients, a bad answer.
            return stop("UniFi returned no networks at all; refusing to continue. Check unifi.site.")
        vlans_cfg = cfg.get("vlans", {})
        exclude = excluded_names(cfg.get("joins", {})) if job_enabled(cfg, "joins") else {}
        use = NetworkUse(official, classic_nets, clients_now, classic.port_profiles,
                         setting(vlans_cfg, "vlans", "delete_unused")
                         or setting(vlans_cfg, "vlans", "default_name") == "rename")
        total.add(plan_networks(opn, official, nets, vlans_cfg, classic_nets, use.of, exclude, opn_vlans()))
        total.notes += excluded_changed(exclude, nets, total, opn_tags)

    if "names" in jobs and direction == "opnsense_to_unifi":
        hosts = once("hosts", opn.hosts)
        clients, not_stored = clients_now()
        if not hosts:
            total.notes.append("OPNsense has no Dnsmasq Hosts entries; no names to copy")
        else:
            use_groups = setting(names_cfg, "names", "create_missing") or setting(names_cfg, "names", "clear_names")
            names_plan = plan_names_to_unifi(hosts, clients, classic.usergroups() if use_groups else [], names_cfg,
                                             not_stored, opn.leases)
            if any(a.op == "create" for a in names_plan.actions):
                skip_unifi_devices(names_plan, classic, official)
            total.add(names_plan)
        if setting(names_cfg, "names", "list_unreserved"):
            total.notes += unreserved_notes(hosts, clients + not_stored)

    if "names" in jobs and direction == "unifi_to_opnsense":
        tmpl = opn.host_template()
        missing = [f for f in ("host", "domain", "ip", "hwaddr", "descr") if f not in tmpl]
        if missing:
            return stop(f"OPNsense Dnsmasq host model lacks fields {missing}; this OPNsense version is not "
                        "supported yet.")
        total.add(plan_names_to_opnsense(clients, opn.leases(), once("hosts", opn.hosts), names_cfg))

    aliases: list[dict] = []
    if "aliases" in jobs:
        aliases = opn.aliases()
        total.add(plan_aliases(clients, aliases, cfg.get("aliases", {})))

    if "joins" in jobs:
        try:
            ntfy = ntfy_target(cfg)
            if ntfy is None:
                total.notes.append("joins: no messages: alerts.ntfy_url is not set")
        except ConfigError as err:
            total.notes.append(f"joins: no messages: {err}")
    if ntfy:
        joins_cfg = cfg.get("joins", {})
        try:
            hosts = once("hosts", opn.hosts)
            stored, others = clients_now()
            if stored:
                total.add(plan_joins(hosts, stored, others, joins_nets(joins_cfg, classic_nets, total), joins_cfg, total,
                                     official.device_macs if official else lambda: classic.device_macs(waiting=False),
                                     classic.usergroups, opn_tags))
            else:
                left_out("joins", "UniFi returned no clients at all: no message", True)
        except ApiError as err:
            left_out("joins", f"not checked: {err}", no_sign_in(err) or not may_not_read(err))

    if "wifi" in jobs:
        if official is None:
            total.notes.append("wifi: the Wi-Fi names check needs the official API (unifi.api_key)")
        else:
            broadcasts = None
            try:
                broadcasts = official.broadcasts()
                total.add(plan_wifi(broadcasts, nets_now(), cfg.get("wifi", {}), total, opn_tags))
            except ApiError as err:
                old, no_list = "", err.status == 404 and broadcasts is None
                if no_list:                             # no such list before 10.0
                    with contextlib.suppress(ApiError):
                        old = official.below_10()
                left_out("wifi", f"not checked: UniFi Network {old}: it needs 10.0 or later" if old else
                         f"not checked: {err}", no_sign_in(err) or not may_not_read(err) and not no_list)

    for n in total.notes:
        say(f"note: {printable(n)}")
    if not total.actions:
        return done("No changes to make." if not_done else "Everything is in sync.")
    say(f"{len(total.actions)} change(s):")
    for a in total.actions:
        say(f"  - {printable(a.summary)}")
        for line in a.payload.get("lines", ()):         # the joins job's message, whole
            say(f"      {printable(line)}")

    # Emptying a managed alias, or taking more than half its devices, counts as a delete: its rules
    # then miss those devices.
    def macs(content: Any) -> set[str]:
        return {norm_mac(m) for m in split_multi(content)}
    members = {a.get("uuid"): macs(a.get("content")) for a in aliases
               if a.get("description") == ALIAS_MARK and split_multi(a.get("content"))}
    def empties(a: Action) -> bool:
        return a.job == "aliases" and a.op == "update" and not a.payload.get("content")
    emptied = {a.ref for a in total.actions if empties(a)} - {None}     # for the every-alias stop
    deletes = sum(1 for a in total.actions
                  if a.op == "delete" or empties(a)
                  or (a.job == "aliases" and a.op == "update" and a.ref in members
                      and 2 * len(members[a.ref] - macs(a.payload.get("content"))) > len(members[a.ref])))
    max_deletes = int(setting(cfg, "", "max_deletes"))
    max_changes = int(setting(cfg, "", "max_changes"))
    over = []                                   # the limits --force lets through
    if len(members) >= 2 and set(members) <= emptied:
        if not force:
            return stop(f"Plan empties every managed alias ({len(members)}). Re-run with --force if that is "
                        "intended.")
        over.append(f"plan empties every managed alias ({len(members)})")
    if deletes > max_deletes:
        if not force:
            return stop(f"Plan deletes or empties {deletes} entries (limit {max_deletes}). Re-run with --force if "
                        "that is intended.")
        over.append(f"plan deletes or empties {deletes} entries (limit {max_deletes})")
    if len(total.actions) > max_changes:
        if not force:
            return stop(f"Plan makes {len(total.actions)} changes (limit {max_changes}). Check the list, then "
                        "re-run with --force if that is intended.")
        over.append(f"plan makes {len(total.actions)} changes (limit {max_changes})")
    for line in over:
        say(f"warning: --force: {line}", file=sys.stderr)
    forced = " (forced)" if over else ""
    if not do_apply:
        ok_text.append(f"ok: dry run, {len(total.actions)} change(s) not made{forced}")
        return done("Dry run. Re-run with --apply to make these changes.")
    try:
        apply(total, opn, classic, nets_api, direction, ntfy)
    except ApiError as err:
        if not_done:                                # the alert has room for both
            raise ApiError("; ".join([str(err), *not_done]), err.status) from err
        raise
    ok_text.append(f"ok{forced}")
    return done("Changes made." if not_done else "Done.")


class Terminated(BaseException):
    """SIGTERM during a run (systemd's time limit, a container stop): not an Exception, so only
    apply's finally (the reloads) and main see it."""


def _on_sigterm(signum: int, frame: Any) -> None:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)    # a second one must not cut the reloads short
    _stopped()
    raise Terminated


class ArgParser(argparse.ArgumentParser):
    """A usage error exits 64 (EX_USAGE): argparse's 2 is the exit code of a safety stop."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(64, f"{self.prog}: error: {message}\n")


def arg_parser() -> ArgParser:
    ap = ArgParser(description=(__doc__ or "").split("\n\n")[0])      # python -OO: no __doc__
    ap.add_argument("--version", action="version", version=f"unifi-opnsense-sync {__version__}")
    ap.add_argument("-c", "--config", default=os.environ.get("UNIFI_OPN_SYNC_CONFIG", "config.toml"),
                    help="config file (default: $UNIFI_OPN_SYNC_CONFIG, else ./config.toml)")
    ap.add_argument("--only", default=DEFAULT_JOBS, metavar="JOBS",
                    help=f"comma-separated jobs to run ({DEFAULT_JOBS}); switched-off jobs are skipped")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="make the changes (default: dry run)")
    mode.add_argument("--check", action="store_true",
                      help="check the sign-ins, privileges and alert variables; changes nothing, sends no alerts")
    mode.add_argument("--setup", action="store_true",
                      help="guided setup: writes the config and the env file, then checks and dry-runs")
    ap.add_argument("--force", action="store_true", help="go past the safety stops (many deletes or changes, every alias emptied)")
    ap.add_argument("--env-file", metavar="PATH",
                    help="read KEY=value lines (sync.env) into unset variables; "
                         "with --setup, where to write them (default: sync.env next to the config)")
    ap.add_argument("--run-as", metavar="USER",
                    help="started as root: run as USER once the config and env file are read "
                         "(else ignored; --setup ignores it)")
    return ap


def sync_args_words(sync_args: str) -> list[str]:
    """SYNC_ARGS as the runs get it: sh splits on space, tab and newline only (a no-break space stays)."""
    return [w for w in re.split(r"[ \t\n]+", sync_args) if w]


def sync_args_apply(sync_args: str) -> bool:
    """Whether runs given SYNC_ARGS make changes, read by the script's own option parser: "--appl"
    counts; a value it refuses doesn't (install.sh asks too)."""
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return bool(arg_parser().parse_args(sync_args_words(sync_args)).apply)
    except SystemExit:                              # refused, or --help / --version
        return False


def sync_args_refused(sync_args: str) -> str | None:
    """Why SYNC_ARGS (as the runs get them) are refused: every run would stop at them,
    fail on an unknown job or none, or only print or check; install.sh stops there. None when they're fine."""
    err = io.StringIO()
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            args = arg_parser().parse_args(sync_args_words(sync_args))
    except SystemExit as stop:
        if not stop.code:                           # --help, --version
            return "the runs would only print the help or the version"
        return err.getvalue().strip().partition(": error: ")[2] or f"exit {stop.code}"
    for mode in ("setup", "check"):
        if getattr(args, mode):
            return f"--{mode} is not for the scheduled runs"
    try:
        check_jobs(jobs_of(args.only))
    except ConfigError as e:
        return str(e)
    return None


RAN_AS: str | None = None       # the user --run-as became; None: no drop


def run_as(user: str) -> None:
    """--run-as: as root, becomes USER (its group, no others) for good; not root: nothing to give up."""
    global RAN_AS
    if os.geteuid() != 0:
        return
    import pwd  # Unix only: imported where needed
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        raise ConfigError(f"--run-as: no user {user}") from None
    try:
        os.setgroups([])
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
    except OSError as err:
        raise ConfigError(f"--run-as: cannot become {user}: {err.strerror or err}") from err
    RAN_AS = user


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):          # a pipe (systemd, run.sh): each line at once, in order
        # A name the locale can't encode (Latin-1, Python 3.11) escaped, as on stderr.
        sys.stdout.reconfigure(line_buffering=True, errors="backslashreplace")
    args = arg_parser().parse_args(argv)
    global _stop_at
    _stop_at = None                                 # an earlier run's SIGTERM (in tests: one process)
    jobs = jobs_of(args.only)
    if args.setup:
        env_file = args.env_file or os.path.join(os.path.dirname(os.path.abspath(args.config)), "sync.env")
        rc = 1
        try:
            rc = setup(args.config, env_file)
            return rc
        except OSError as err:                      # its output can't be written (a full disk): no traceback
            say(f"error: {err}", file=sys.stderr)
            return rc
        finally:
            sign_out(rc == 130 or ctrl_c_unwinding())           # 130: setup stopped (Ctrl-C, end of input)
    if args.env_file:
        try:
            load_env_file(args.env_file)
        except OSError as err:
            say(f"error: cannot read env file {args.env_file}: {err}", file=sys.stderr)
            return 1
        except ConfigError as err:
            say(f"error: {err}", file=sys.stderr)
            return 1
    try:
        cfg = load_config(args.config)
    except UnicodeDecodeError:
        say(f"error: cannot read config {args.config}: not UTF-8", file=sys.stderr)
        return 1
    except FileNotFoundError:
        say(f"error: no config file at {os.path.abspath(args.config)}: run --setup", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError, tomllib.TOMLDecodeError) as err:   # int's digit limit; nesting
        say(f"error: cannot read config {args.config}: {err}", file=sys.stderr)
        return 1
    if args.run_as:                                 # config and env file read; before the first request
        try:
            run_as(args.run_as)
        except ConfigError as err:
            say(f"error: {err}", file=sys.stderr)
            return 1                                # no alert: sending it would be a request as root
    try:
        check_config(cfg)
    except ConfigError as err:
        say(f"error: {err}", file=sys.stderr)
        if not args.check:                              # --check never alerts
            send_alerts(cfg, False, f"error: {err}")
        return 1
    if args.check:
        try:
            return check(cfg, jobs, explicit_jobs=args.only != DEFAULT_JOBS)
        except (ApiError, ConfigError, OSError) as err:       # OSError: e.g. a missing CA file
            say(f"error: {err}", file=sys.stderr)
            return 1
        except Exception as err:  # noqa: BLE001 - last resort, as runs (no alert)
            say(f"error: unexpected {type(err).__name__}: {printable(err)}", file=sys.stderr)
            return 1
        finally:
            sign_out(ctrl_c_unwinding())
    stops: list[str] = []
    ok_text: list[str] = []
    rc = -1                                         # -1: run has not returned
    run_err: BaseException | None = None            # set first thing in the finally below
    ctrl_c = False
    old_term = signal.getsignal(signal.SIGTERM)
    try:
        try:
            # Runs only: --check and --setup are run by hand. Set in the try: a SIGTERM just after is caught.
            signal.signal(signal.SIGTERM, _on_sigterm)
            rc = run(cfg, jobs, do_apply=args.apply, force=args.force, stops=stops, explicit_jobs=args.only != DEFAULT_JOBS,
                     ok_text=ok_text)
        finally:                    # signed out with the handler still set: a SIGTERM there is caught too
            try:                    # a SIGTERM from here on still reaches the sign-out below
                run_err = sys.exc_info()[1]             # the run's own error, said with a SIGTERM after it
                ctrl_c = ctrl_c_unwinding()
                sign_out(ctrl_c)
            finally:                # after a SIGTERM, a second one must not stop the alert below
                stopping = isinstance(sys.exc_info()[1], Terminated)     # in the run or the sign-out
                signal.signal(signal.SIGTERM, signal.SIG_IGN if stopping else old_term)
                # A Ctrl-C in the first sign-out, or a SIGTERM before ctrl_c was noted, on a Ctrl-C.
                ctrl_c = ctrl_c or ctrl_c_unwinding()
                sign_out(ctrl_c)    # those a SIGTERM in the first left
    except Terminated as term:
        if rc < 0:                  # else it came after run returned: that run is reported below
            msg = "stopped by SIGTERM (time limit or stop)" + (f"; {term}" if str(term) else "")
            if run_err is None:     # the SIGTERM came before the finally noted the run's error: its context
                run_err = term.__context__
            if isinstance(run_err, (ApiError, ConfigError)):
                msg = f"{run_err}; then {msg}"
            elif isinstance(run_err, Exception) and not isinstance(run_err, Terminated):
                msg = f"unexpected {type(run_err).__name__}: {printable(run_err)}; then {msg}"
            try:
                say(f"error: {msg}", file=sys.stderr)
                send_alerts(cfg, False, msg)
            finally:
                signal.signal(signal.SIGTERM, old_term)
                _stop_at = None
            return 143
    except (ApiError, ConfigError) as err:
        say(f"error: {err}", file=sys.stderr)
        send_alerts(cfg, False, f"error: {err}")
        return 1
    except Exception as err:  # noqa: BLE001 - last resort, still alert
        say(f"error: unexpected {type(err).__name__}: {printable(err)}", file=sys.stderr)
        send_alerts(cfg, False, f"unexpected {type(err).__name__}: {err}")
        return 1
    try:
        send_alerts(cfg, rc == 0, (ok_text[-1] if ok_text else "ok") if rc == 0
                    else "stopped: " + ("; ".join(stops) or f"exit code {rc}"))
    finally:                        # after a SIGTERM that came after run: ignored until here
        signal.signal(signal.SIGTERM, old_term)
        _stop_at = None
    return rc


if __name__ == "__main__":
    try:
        status: Any = main()
    except SystemExit as stop:                      # argparse: --help, --version, a wrong option
        status = stop.code
    for stream in (sys.stdout, sys.stderr):         # a line left for a reader that's gone: the status stays
        to_devnull_if_gone(stream)                  # main's, not 120 (stderr: argparse's usage, run.sh's 2>&1)
    sys.exit(status)
