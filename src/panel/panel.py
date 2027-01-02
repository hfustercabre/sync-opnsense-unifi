#!/usr/bin/env python3
"""The container image's web page: the guided setup, what the runs did, every setting.

entrypoint.sh starts it when it is wanted (--wanted says so with its exit status) and it then does the runs itself,
one at a time, as entrypoint.sh's loop would; when it ends, that loop goes on with them.

/config holds what it keeps, beside config.toml and sync.env (*.panel.bak: each of those two before its own last change):
  panel.json     the password's hash, who is signed in, which certificate is the panel's own
  history.json   what the runs did, 90 days, 4 MiB at most (runs in a row that changed nothing
                 and ended the same way are one entry, from the first of them)
  panel.crt/.key the certificate it makes (put your own two there instead, if you have them)
  paused         there while the runs are paused

Settings, on the container or in sync.env: PANEL=on or off (unset: on without a config.toml, or once a password was
set), PANEL_PORT (8443), PANEL_HTTP=on (no certificate: behind a proxy that has one).

Standard library only.
Technologies: python, docker.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import contextvars
import hashlib
import hmac
import http.client
import http.server
import io
import ipaddress
import json
import os
import re
import secrets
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
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar

HERE = Path(__file__).resolve().parent
sys.path += [str(HERE), str(HERE.parent)]                   # in the image next to the script; in the repository one up
import unifi_opnsense_sync as sync

DIR = Path(os.environ.get("UNIFISYNC_ROOT", "") + "/config")
CONFIG, ENV_FILE, PAUSED = DIR / "config.toml", DIR / "sync.env", DIR / "paused"
STORE, HISTORY, CERT, KEY = DIR / "panel.json", DIR / "history.json", DIR / "panel.crt", DIR / "panel.key"
SCRIPT = Path(sync.__file__).resolve()

PASSWORD_MIN = 12
SIGNED_IN = 7 * 86400               # seconds a sign-in lasts
CODE_LASTS, CODE_WAIT = 30 * 60, 60                         # the log's code; seconds between two new ones
CODE_LETTERS, CODE_LENGTH = "ABCDEFGHJKMNPQRSTUVWXYZ23456789", 12       # none that look alike; too many to guess
SLOW_AFTER, SLOW = 5, 30            # wrong passwords from one address, then seconds between two tries
SLOW_ALL = 50                       # the same for all addresses together: one device can have many
KEEP_DAYS, KEEP_BYTES = 90, 4 * 1024 * 1024
RUN_TIME, STOP_TIME = 300, 90       # as entrypoint.sh's timeout
CERT_DAYS, CERT_RENEW = 825, 30
MAX_BODY, MAX_OPEN, MAX_HEAD = 256 * 1024, 16 * 1024, 64 * 1024     # bytes: the most read of a body, looked into before a sign-in, and of the headers
OPEN = "code", "password", "signin"                         # what needs no sign-in
SESSION = "X-Panel-Session"         # a header, not a cookie: browsers send those to every app on this host, whatever its port
LOCAL_NAMES = ".local", ".lan", ".home", ".internal", ".home.arpa", ".localdomain", ".localhost"    # no website has one
UNDONE = ".panel-new."              # files not in place yet
MAX_AT_ONCE = 40                    # connections
CHECK_WAIT = 60                     # seconds a check from the page waits for a run to end


class Bad(Exception):
    """What was asked can't be done: the page shows the text, at the field if one is named."""

    def __init__(self, text: str, field: str = "", status: int = 400):
        super().__init__(text)
        self.field, self.status = field, status


def log(text: str) -> None:
    # Not sys.stdout: the script's functions take that away for a moment, from every thread.
    with contextlib.suppress(OSError):              # nobody reads it any more
        print(text + "\n", end="", file=sys.__stdout__, flush=True)        # in one write: several threads log


# --------------------------------------------------------------------------- settings

# The page's groups of settings: (key, label, help, kind, choices). Kinds: bool, number, text, secret, pick (choices:
# value, label), tls, commas and lines (lists), map. run.*: not in config.toml but in sync.env.
# .name: a top-level key of config.toml, in no [section].
Field = tuple[str, str, str, str, tuple[tuple[str, str], ...]]
UNIFI_OWNS, NOT_WHEN_UNIFI_OWNS = "Only when UniFi owns the names.", "Not used when UniFi owns the names."
GROUPS: tuple[tuple[str, tuple[Field, ...]], ...] = (
    ("Runs", (
        ("run.apply", "Make changes", "Off: each run only shows what it would change.", "bool", ()),
        ("run.minutes", "Minutes between runs", "", "number", ()),
        (".max_changes", "Stop above this many changes", "A run that would make more stops and tells you.", "number", ()),
        (".max_deletes", "Stop above this many deletions", "An alias that loses more than half its devices counts too.", "number", ()))),
    ("Connections", (
        ("opnsense.url", "OPNsense address", "A new address needs the key and secret again. With http they go unencrypted.", "text", ()),
        ("opnsense.key", "OPNsense API key", "", "secret", ()),
        ("opnsense.secret", "OPNsense API secret", "", "secret", ()),
        ("opnsense.verify_tls", "Check OPNsense's certificate",
         "Changing it to anything but Yes needs the key and secret again.", "tls", ()),
        ("unifi.url", "UniFi address",
         "A new address needs the key and local admin again, whichever are set. With http they go unencrypted.", "text", ()),
        ("unifi.site", "UniFi site", "Its short name, like default.", "text", ()),
        ("unifi.api_key", "UniFi API key", "", "secret", ()),
        ("unifi.username", "UniFi local admin", "Only without a key, or if UniFi refuses the key for names (reading or changing them).",
         "secret", ()),
        ("unifi.password", "UniFi local admin's password", "", "secret", ()),
        ("unifi.verify_tls", "Check UniFi's certificate",
         "Changing it to anything but Yes needs the key and local admin again, whichever are set.", "tls", ()),
        ("unifi.unifi_os", "UniFi's kind", "Only for a sign-in without a key.", "pick",
         (("auto", "Ask the server"), ("true", "UniFi OS"), ("false", "Self-hosted application"))))),
    ("Networks", (
        ("vlans.enabled", "Keep networks in step", "", "bool", ()),
        ("vlans.parents", "OPNsense cards with VLANs", "Separate several with commas. Empty: every card.", "commas", ()),
        ("vlans.exclude_tags", "VLANs to leave out", "Their numbers, with commas.", "commas", ()),
        ("vlans.rename", "Rename in UniFi",
         ("Each run gives networks the VLAN's description in OPNsense, else the name you gave its interface, else VLAN and its number (VLAN204). "
          "Off: only new ones get it."), "bool", ()),
        ("vlans.dhcp_guard", "Only allow this DHCP server",
         ("OPNsense's address in each VLAN, like 192.168.{vlan}.1 ({vlan} is the VLAN's number). Several with commas. "
          "Empty: no change. A wrong one stops DHCP there. Needs a UniFi API key."), "commas", ()),
        ("vlans.default_name", "UniFi's default network", "When its name differs from OPNsense's.", "pick",
         (("off", "Do nothing"), ("warn", "Tell me"), ("rename", "Rename it"))),
        ("vlans.default_card", "Card of the default network",
         "Also used for New devices. Empty: the one in \u201cOPNsense cards with VLANs\u201d, if it names only one.", "text", ()),
        ("vlans.delete_unused", "Delete unused networks",
         ("Networks OPNsense no longer has and UniFi shows no use of (a switch port can still carry one: it is deleted all the "
          "same), also ones made by hand in UniFi. Needs a UniFi API key."), "bool", ()))),
    ("Names", (
        ("names.enabled", "Keep names in step", "", "bool", ()),
        ("names.direction", "Who owns the names",
         ("Both: a device with a Hosts entry that you rename in UniFi is renamed in OPNsense too. Whoever may "
          "edit clients in UniFi can then change DNS names and, with Addresses for new devices, reserve addresses. UniFi is "
          "the old direction. With either, runs write into OPNsense's Dnsmasq Hosts: its API user must not have System: Deny "
          "config write."), "pick",
         (("opnsense_to_unifi", "OPNsense"), ("both", "Both"), ("unifi_to_opnsense", "UniFi"))),
        ("names.name_from", "Name comes from", NOT_WHEN_UNIFI_OWNS, "pick", (("host", "Host name"), ("description", "Description"))),
        ("names.create_missing", "Add devices UniFi hasn't seen", NOT_WHEN_UNIFI_OWNS, "bool", ()),
        ("names.clear_names", "Clear names of removed Hosts entries",
         "Also removes devices the sync added that never connected. " + NOT_WHEN_UNIFI_OWNS, "bool", ()),
        ("names.list_unreserved", "List devices without a Hosts entry", NOT_WHEN_UNIFI_OWNS, "bool", ()),
        ("names.networks", "Networks that aren't /24", "Like 172.16.0.0/16, with commas. " + NOT_WHEN_UNIFI_OWNS, "commas", ()),
        ("names.new_addresses", "Addresses for new devices",
         ("Only with Both: a named, connected device with #reserve in its UniFi note and no Hosts entry yet gets one, with a "
          "free one of these in the network it is on. One range per line: network = first-last, like 198.51.100.0/24 = "
          "198.51.100.100-198.51.100.149."), "map", ()),
        ("names.domain", "Domain", UNIFI_OWNS, "text", ()),
        ("names.reserve_ip", "Reserve the current address", UNIFI_OWNS, "bool", ()),
        ("names.require_tag", "Only devices with this tag", UNIFI_OWNS, "text", ()),
        ("names.prune", "Remove entries of devices no longer named or tagged", UNIFI_OWNS, "bool", ()))),
    ("Aliases", (
        ("aliases.enabled", "Make aliases from tags",
         "OPNsense's API user needs Firewall: Alias: Edit, and no System: Deny config write.", "bool", ()),
        ("aliases.prefix", "Alias prefix", "", "text", ()),
        ("aliases.ignore_tag", "Tag to ignore", "", "text", ()),
        ("aliases.groups", "Client groups to use too", "One per line.", "lines", ()))),
    ("New devices", (
        ("joins.enabled", "Tell me about new devices", "Needs an ntfy address under Alerts. Sent only while changes are on.", "bool", ()),
        ("joins.exclude_networks", "Networks to leave out", "UniFi network names, one per line.", "lines", ()))),
    ("Wi-Fi", (
        ("wifi.enabled", "Check Wi-Fi networks", "Needs a UniFi API key.", "bool", ()),
        ("wifi.networks", "Expected networks", "One per line: Wi-Fi name = network. The same name again for a second one.",
         "map", ()))),
    ("Alerts", (
        ("alerts.ntfy_url", "ntfy address", "A new address needs the token again, if one is set.", "secret", ()),
        ("alerts.ntfy_token", "ntfy token", "Only for a protected topic.", "secret", ()),
        ("alerts.healthchecks_url", "healthchecks.io ping address", "", "secret", ()))),
)
FIELDS: dict[str, Field] = {f[0]: f for _, fields in GROUPS for f in fields}
# The variable of sync.env each secret goes to, unless config.toml names another.
VARIABLES = {"opnsense.key": "OPN_KEY", "opnsense.secret": "OPN_SECRET", "unifi.api_key": "UNIFI_API_KEY",
             "unifi.username": "UNIFI_USER", "unifi.password": "UNIFI_PASS", "alerts.ntfy_url": "NTFY_URL",
             "alerts.ntfy_token": "NTFY_TOKEN", "alerts.healthchecks_url": "HC_URL"}
SET_UP = "There is a config.toml now: change it in Advanced."
RUN_VARIABLES = {"run.apply": "SYNC_ARGS", "run.minutes": "SYNC_INTERVAL"}
# What is sent to an address: a new one, or a change of its certificate check to anything but Yes, needs it again, or it
# could go to someone else.
SENT_TO = {"opnsense.url": ("opnsense.key", "opnsense.secret"),
           "unifi.url": ("unifi.api_key", "unifi.username", "unifi.password"), "alerts.ntfy_url": ("alerts.ntfy_token",)}
SENT_TO.update({"opnsense.verify_tls": SENT_TO["opnsense.url"], "unifi.verify_tls": SENT_TO["unifi.url"]})


def split_key(key: str) -> tuple[str, str]:
    section, _, name = key.partition(".")
    return section, name


def as_text(kind: str, value: Any) -> Any:
    """A setting's value as its field on the page shows it."""
    if kind == "bool":
        return bool(value)
    if kind in ("pick", "tls") and isinstance(value, bool):
        return "true" if value else "false"
    if kind in ("commas", "lines"):
        several = value if isinstance(value, (list, tuple)) else [value] if value else ()
        return (", " if kind == "commas" else "\n").join(str(v) for v in several)
    if kind == "map" and isinstance(value, dict):
        return "\n".join(f"{name} = {net}" for name, nets in value.items()
                         for net in (nets if isinstance(nets, (list, tuple)) else [nets]))
    return "" if value is None else str(value)


def from_text(key: str, given: Any) -> Any:
    """A field's text as config.toml's value; Bad: it can't be one. check_config and check_settings have the last word."""
    _, label, _, kind, choices = FIELDS[key]
    if kind == "bool":
        if not isinstance(given, bool):
            raise Bad("On or off.", key)
        return given
    if not isinstance(given, str):
        raise Bad("Not text.", key)
    text = given.strip()
    if sync.CONTROL_RE.search("".join(line.strip() for line in text.split("\n")) if kind in ("lines", "map") else text):
        raise Bad("It holds a control character.", key)
    if kind == "number":
        if not re.fullmatch(r"[0-9]{1,6}", text):
            raise Bad("A whole number, 0 to 999999.", key)
        return int(text)
    if kind == "tls" and not text:
        raise Bad("The CA file's full path.", key)
    if kind in ("pick", "tls"):
        if kind == "pick" and text not in [value for value, _ in choices]:
            raise Bad(f"Not a choice of \u201c{label}\u201d.", key)
        return {"true": True, "false": False}.get(text, text)
    if kind == "commas":
        parts = list(dict.fromkeys(p.strip() for p in text.split(",") if p.strip()))
        if key == "vlans.exclude_tags":
            if not all(re.fullmatch(r"[0-9]{1,4}", p) for p in parts):
                raise Bad("VLAN numbers, with commas between them.", key)
            return list(dict.fromkeys(int(p) for p in parts))
        if key == "vlans.dhcp_guard" and len(parts) < 2:
            return "".join(parts)
        return parts
    rows = [line.strip() for line in text.split("\n") if line.strip()]
    if kind == "lines":
        return rows
    if kind == "map":
        table: dict[str, list[str]] = {}
        for row in rows:
            left, sep, right = (part.strip() for part in row.rpartition(" = " if key == "wifi.networks" else "="))
            if not sep:
                form = "Wi-Fi name = network" if key == "wifi.networks" else "network = first-last address"
                raise Bad(f"\u201c{row[:60]}\u201d isn't \u201c{form}\u201d.", key)
            table.setdefault(left, []).append(right)
        return {left: its[0] if len(its) == 1 else its for left, its in table.items()}
    if key == "unifi.site" and not text:
        raise Bad("Fill this in.", key)
    return text


# --------------------------------------------------------------------------- files

def toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{toml_value(k)} = {toml_value(v)}" for k, v in value.items()) + " }" if value else "{}"
    if isinstance(value, list):
        return "[" + ", ".join(toml_value(v) for v in value) + "]"
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(str(value), ensure_ascii=False).replace("\x7f", "\\u007f")        # as config_text


def end_comment(line: str) -> str:
    """The comment after a line's value, or ""."""
    for at in (i for i, char in enumerate(line) if char == "#"):
        with contextlib.suppress(tomllib.TOMLDecodeError):
            tomllib.loads(line[:at])
            return line[at:]
    return ""


def parses(line: str) -> bool:
    """Whether a line, commented out or not, is a whole setting: not a sentence, nor the start of a value over several lines."""
    with contextlib.suppress(tomllib.TOMLDecodeError):
        return bool(tomllib.loads(re.sub(r"^\s*#\s*", "", line)))
    return False


def edit_toml(text: str, changes: dict[tuple[str, str], Any]) -> str:
    """config.toml with these values, each on its key's line; comments stay. Where that doesn't give the same settings
    (a value over several lines, say), the file is written anew, without its comments."""
    want = tomllib.loads(text)
    lines = text.split("\n")
    for (section, key), value in changes.items():
        its = want.setdefault(section, {}) if section else want
        if not isinstance(its, dict):
            raise Bad(f"{section} must be a table ([{section}])")
        its[key] = value
        at = 0
        if section:
            header = re.compile(rf"\s*\[\s*{re.escape(section)}\s*\]\s*(#.*)?")
            at = next((i + 1 for i, line in enumerate(lines) if header.fullmatch(line)), 0)
            if not at:
                lines += [f"[{section}]", ""]
                at = len(lines) - 1
        end = next((i for i in range(at, len(lines)) if re.match(r"\s*\[", lines[i])), len(lines))
        # A commented-out [section] has its own lines: none of them are this one's.
        cut = next((i for i in range(at, end) if re.match(r"\s*#\s*\[[\w.-]+\]\s*(#.*)?$", lines[i])), end)
        new = f"{key} = {toml_value(value)}"
        for start, stop in ("", end), (r"#\s*", cut):      # its line, else one that is commented out
            found = next((i for i in range(at, stop) if re.match(rf"\s*{start}{re.escape(key)}\s*=", lines[i])
                          and parses(lines[i])), None)
            if found is not None:
                comment = end_comment(re.sub(r"^\s*#\s*", "", lines[found]))
                lines[found] = f"{new.ljust(36)} {comment}" if comment else new
                break
        else:
            end = cut
            # A comment block right over the next [section], after an empty line, is that one's.
            above = next((i for i in range(end - 1, at - 1, -1) if not lines[i].lstrip().startswith("#")), None)
            if above is not None and not lines[above].strip():
                end = above
            while end > at and not lines[end - 1].strip():
                end -= 1
            lines.insert(end, new)
    edited = "\n".join(lines)
    with contextlib.suppress(tomllib.TOMLDecodeError):
        if tomllib.loads(edited) == want:
            return edited
    log("panel: config.toml can't be changed line by line: saving writes it anew, without its comments")

    def name(key: str) -> str:
        return key if re.fullmatch(r"[A-Za-z0-9_-]+", key) else toml_value(key)
    tables = {k: v for k, v in want.items() if isinstance(v, dict)}
    plain = [f"{name(k)} = {toml_value(v)}" for k, v in want.items() if k not in tables]
    for section, its in tables.items():
        plain += ["", f"[{name(section)}]", *(f"{name(k)} = {toml_value(v)}" for k, v in its.items())]
    return "\n".join(plain) + "\n"


def edit_env(text: str, changes: dict[str, str]) -> str:
    """sync.env with these values, each on its variable's line (all of them, when it is there twice), else on
    the first that is commented out."""
    lines = text.split("\n")
    for name, value in changes.items():
        for start in ("", r"#\s*"):
            found = [i for i, line in enumerate(lines) if re.match(rf"[ \t]*{start}{re.escape(name)}[ \t]*=", line)]
            if found:
                for i in found[:1] if start else found:
                    lines[i] = f"{name}={value}"
                break
        else:
            while lines and not lines[-1].strip():
                lines.pop()
            lines += [f"{name}={value}", ""]
    return "\n".join(lines)


def write_file(path: Path, text: str, mode: int = 0o600, keep: bool = False) -> None:
    """Writes it beside the old one, then swaps it in. keep: the old one stays as <name>.panel.bak."""
    fd, new = tempfile.mkstemp(prefix=f"{UNDONE}{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), mode)
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        if keep and path.exists():
            write_file(path.with_name(path.name + ".panel.bak"), path.read_text(encoding="utf-8"), mode)
        os.replace(new, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(new)
        raise


WRITING = threading.Lock()          # held while both files are written: main waits for it


# Bad once the sign-in of who asks is over. Asked again before anything is kept or a check's result told:
# a server can take its time before that.
STILL_IN: contextvars.ContextVar[Callable[[], None]] = contextvars.ContextVar("still_in", default=lambda: None)


def write_both(env: str, config: str, mode: int) -> None:
    """sync.env and config.toml, each if it changed: both or none, or a new key would go to the old address."""
    with WRITING:
        STILL_IN.get()()
        old = ENV_FILE.read_text(encoding="utf-8") if ENV_FILE.exists() else None
        if env != (old or ""):
            write_file(ENV_FILE, env, keep=True)
        if CONFIG.exists() and config == CONFIG.read_text(encoding="utf-8"):
            return
        try:
            write_file(CONFIG, config, mode, keep=True)
        except OSError:
            if env == (old or ""):                  # not written above
                raise
            if old is None:
                ENV_FILE.unlink()
            else:
                write_file(ENV_FILE, old)
            raise


class Unread(dict[str, Any]):
    """What counts as empty as it couldn't be read: the history doesn't write over it."""


def read_json(path: Path) -> dict[str, Any]:
    """A file of ours; one that is missing or broken counts as empty."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as err:
        log(f"panel: {path.name} can't be read ({err}): counted as empty")
        return Unread() if isinstance(err, OSError) else {}
    return data if isinstance(data, dict) else {}


def env_file() -> dict[str, str]:
    """sync.env's values; none while it can't be opened, only PANEL's while the runs refuse it (a run says why)."""
    try:
        return sync.read_env_file(str(ENV_FILE))
    except OSError:
        return {}
    except sync.ConfigError:                        # PANEL's lines still count: another line mustn't turn the page on or off
        text = ENV_FILE.read_text(encoding="utf-8-sig", errors="replace")
        return dict(re.findall(r"""(?m)^[ \t]*(?:export[ \t]+)?(PANEL(?:_HTTP|_PORT)?)[ \t]*=[ \t]*["']?(\w*)["']?[ \t]*$""", text))


def env_checked() -> tuple[str, dict[str, str]]:
    """sync.env's text and values; Bad: the runs couldn't read it."""
    try:
        values = sync.read_env_file(str(ENV_FILE))          # first: it says best what is wrong
        return ENV_FILE.read_text(encoding="utf-8"), values
    except FileNotFoundError:
        return "", {}
    except (OSError, ValueError, sync.ConfigError) as err:
        raise Bad(f"sync.env can't be read: {err}") from err


def variable(name: str) -> str:
    """Set on the container, else in sync.env."""
    return os.environ[name] if name in os.environ else env_file().get(name, "")


def switched(name: str) -> bool | None:
    value = variable(name).strip().lower()
    return True if value in ("on", "1", "true", "yes") else False if value in ("off", "0", "false", "no") else None


PARSING = threading.Lock()


def sync_args(text: str) -> argparse.Namespace | None:
    """SYNC_ARGS by the script's own parser; None: it refuses them, or they ask for its help or version."""
    # One at a time: the redirects are the whole process's, and two that overlap would leave them so.
    with PARSING, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        try:
            return sync.arg_parser().parse_args(sync.sync_args_words(text))
        except SystemExit:
            return None


def applies(text: str) -> bool:
    with PARSING:
        return sync.sync_args_apply(text)


def wanted() -> bool:
    asked = switched("PANEL")
    if asked is not None:
        return asked
    return not CONFIG.exists() or bool(read_json(STORE).get("hash"))


# --------------------------------------------------------------------------- who may use it

def password_hash(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(errors="surrogatepass"), salt=salt, n=2**14, r=8, p=5, dklen=32).hex()


def whose(address: str) -> str:
    """An address as wrong passwords are counted: one device can take any of an IPv6 network's, and any link-local one."""
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv4Address):
        return str(ip)
    if ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    return "link-local" if ip.is_link_local else str(ipaddress.IPv6Address(int(ip) >> 64 << 64))


class Door:
    """The password, the log's one-time codes, and who is signed in."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.hashing = threading.Lock()             # one at a time: a hash takes memory and time on purpose
        self.store = read_json(STORE)
        self.codes: dict[str, float] = {}           # and when each ends
        self.code_made = float("-inf")
        self.wrong: dict[str, tuple[int, float]] = {}
        self.wrong_all = 0, 0.0
        self.known: set[str] = set()                # addresses someone signed in from: others' wrong passwords don't hold them up

    @property
    def has_password(self) -> bool:
        return bool(self.store.get("hash"))

    def _save(self) -> None:
        write_file(STORE, json.dumps(self.store))

    def new_code(self) -> bool:
        """Prints a new code, at most one a minute. The ones before it stay good: anyone can ask for one."""
        with self.lock:
            now = time.monotonic()
            if now - self.code_made < CODE_WAIT:
                return False
            code = "".join(secrets.choice(CODE_LETTERS) for _ in range(CODE_LENGTH))
            self.codes = {c: end for c, end in self.codes.items() if now <= end} | {code: now + CODE_LASTS}
            self.code_made = now
        log(f"Code to set the panel's password: {'-'.join(re.findall('.{4}', code))} (for {CODE_LASTS // 60} minutes)")
        return True

    def set_password(self, code: str, password: str, address: str) -> str:
        """With a code from the log; the session of who set it. All others end. Wrong codes have no limit: with one,
        anyone could use a code up, and it is too long to be found by trying."""
        if len(password) < PASSWORD_MIN:
            raise Bad(f"At least {PASSWORD_MIN} characters.", "password")
        if len(password) > 1000:
            raise Bad("At most 1,000 characters.", "password")
        plain = re.sub(r"[^A-Z0-9]", "", code.upper())
        if not plain:
            raise Bad("Fill this in.", "code")
        with self.lock:
            now = time.monotonic()
            good = [c for c, end in self.codes.items() if now <= end]
            if not good:
                raise Bad("This code is no longer valid. Print a new one.", "code")
            if not any([hmac.compare_digest(plain.encode(), c.encode()) for c in good]):       # noqa: C419 - each in the same time
                raise Bad("Wrong code. Use the newest one in the log.", "code")
            self.codes.clear()
        salt = secrets.token_bytes(16)
        with self.hashing:
            hashed = password_hash(password, salt)
        with self.lock:
            old, wrong, wrong_all, known = dict(self.store), dict(self.wrong), self.wrong_all, set(self.known)
            self.store.update(salt=salt.hex(), hash=hashed, signed_in={})
            self.codes.clear()                      # also one printed meanwhile
            self.wrong.clear()
            self.wrong_all = 0, 0.0
            self.known.clear()
        try:
            token = self._session(hashed, whose(address))
        except OSError:                             # not on disk: not set
            with self.lock:
                self.store, self.wrong, self.wrong_all, self.known = old, wrong, wrong_all, known
            raise
        log("panel: password set")
        return token

    def sign_in(self, password: str, address: str) -> str:
        address = whose(address)
        with self.lock:
            now = time.monotonic()
            (count, last), (count_all, last_all) = self.wrong.get(address, (0, 0.0)), self.wrong_all
            wait = max(last + SLOW - now if count >= SLOW_AFTER else 0,
                       last_all + SLOW - now if count_all >= SLOW_ALL and address not in self.known else 0)
            if wait > 0:
                left = int(wait) + 1
                raise Bad(f"Too many wrong passwords. Try again in {left} second{'' if left == 1 else 's'}.", "password", 429)
            # Counted before the slow part, so that tries sent together count too.
            if len(self.wrong) > 1000:
                self.wrong.clear()
            self.wrong[address] = count + 1, now
            self.wrong_all = count_all + 1, now
            salt, hashed = self.store.get("salt", ""), self.store.get("hash", "")
        with self.hashing:
            right = bool(hashed) and hmac.compare_digest(password_hash(password, bytes.fromhex(salt)), hashed)
        if not right:
            raise Bad("Wrong password.", "password", 403)
        with self.lock:
            self.wrong.pop(address, None)
            count_all, latest = self.wrong_all      # as if it hadn't been one of them
            self.wrong_all = max(0, count_all - 1), last_all if latest == now else latest
        return self._session(hashed, address)

    def _session(self, hashed: str, address: str) -> str:
        """A new sign-in, with the password of this hash: not if another one was set meanwhile."""
        token = secrets.token_urlsafe(32)
        with self.lock:
            if self.store.get("hash") != hashed:
                raise Bad("Wrong password.", "password", 403)
            now = time.time()
            its = {k: end for k, end in self.store.get("signed_in", {}).items() if end > now}
            its[hashlib.sha256(token.encode()).hexdigest()] = now + SIGNED_IN
            old = self.store.get("signed_in", {})
            self.store["signed_in"] = dict(list(its.items())[-50:])
            try:
                self._save()
            except OSError:                         # nobody gets this token: it takes no other's place
                self.store["signed_in"] = old
                raise
            self.known.add(address)
        return token

    def knows(self, token: str) -> bool:
        with self.lock:
            end = self.store.get("signed_in", {}).get(hashlib.sha256(token.encode()).hexdigest(), 0)
        return self.has_password and end > time.time()

    def sign_out(self, token: str) -> None:
        with self.lock:
            if self.store.get("signed_in", {}).pop(hashlib.sha256(token.encode()).hexdigest(), None):
                try:
                    self._save()
                except OSError as err:              # gone from memory: it has ended until the panel starts again
                    log(f"panel: panel.json can't be written: {err}")


# --------------------------------------------------------------------------- the runs

FORCE_RE = re.compile(r"\. (Check the list, then re-run|Re-run) with --force if that is intended")


class History:
    """What the runs did, newest first: one entry each, runs in a row that changed nothing and ended the same
    way counted in one."""

    def __init__(self) -> None:
        data = read_json(HISTORY)
        entries, recent = (its if isinstance(its := data.get(key), list) else [] for key in ("entries", "recent"))
        self.entries: list[dict[str, Any]] = [e for e in entries if isinstance(e, dict) and "kind" in e and all(
            isinstance(t, (int, float)) for t in (e.get("t"), e.get("to", 0)))]
        self.recent: list[list[Any]] = [r for r in recent if isinstance(r, list) and len(r) == 2 and isinstance(r[0], (int, float))]
        last = data.get("last")
        self.last: dict[str, Any] | None = last if isinstance(last, dict) and "t" in last else None
        self.unread = isinstance(data, Unread)
        self.rev = 0

    @staticmethod
    def _same(old: dict[str, Any], new: dict[str, Any]) -> bool:
        return not new.get("made") and all(old.get(k) == new.get(k) for k in ("kind", "why", "changes", "more"))

    def add(self, result: dict[str, Any]) -> None:
        now = result["t"]
        entry: dict[str, Any] = {k: result[k] for k in (("t", "kind") if result["kind"] == "quiet" else
                                                        ("t", "took", "kind", "why", "changes", "more", "made", "log"))}
        if self.entries and self._same(self.entries[0], entry):
            first = self.entries[0]
            self.entries[0] = {**entry, "t": first["t"], "to": now, "n": first.get("n", 1) + 1}
        else:
            self.entries.insert(0, entry)
        self.last = {k: v for k, v in result.items() if k != "log"}
        self.recent = [r for r in self.recent if r[0] > now - 86400] + [[now, result["kind"]]]
        self.entries = [e for e in self.entries if e.get("to", e["t"]) > now - KEEP_DAYS * 86400]
        text = self._text()
        while len(text.encode()) > KEEP_BYTES and len(self.entries) > 1:
            del self.entries[-max(1, len(self.entries) // 10):]
            text = self._text()
        self.rev += 1
        try:
            if self.unread:
                raise PermissionError("it couldn't be read at the start")
            write_file(HISTORY, text)
        except OSError as err:
            log(f"panel: history.json can't be written: {err}")

    def _text(self) -> str:
        return json.dumps({"last": self.last, "recent": self.recent, "entries": self.entries}, ensure_ascii=False)


class Runner:
    """Does the runs, one at a time, as entrypoint.sh's loop does; and the page's checks between them."""

    def __init__(self) -> None:
        self.history = History()
        self.one = threading.Lock()                 # held by the run or check that is going on
        self.wake = threading.Event()
        self.stopping = threading.Event()
        self.asked = ""                             # what the page asked for: run, dry, apply, force
        self.running = ""
        self.next = time.time()
        self.child: subprocess.Popen[bytes] | None = None
        self.said = ""

    # What it goes by, read again each time: a change needs no restart.
    @staticmethod
    def minutes() -> float | None:
        value = variable("SYNC_INTERVAL") or "600"
        return min(float(value), 1e9) / 60 if re.fullmatch(r"[0-9]+", value) and float(value) else None

    def problem(self) -> str:
        if not CONFIG.exists():
            return "No config.toml in /config yet."
        return "" if self.minutes() else "SYNC_INTERVAL must be a number of seconds over 0: no runs until it is"

    def ask(self, what: str) -> None:
        if problem := self.problem():
            raise Bad(problem)
        if self.asked not in ("", what):
            raise Bad("A run is already waiting.", status=409)
        self.asked = what
        self.wake.set()

    def pause(self, on: bool) -> None:
        if on:
            write_file(PAUSED, "Runs are paused in the panel. Delete this file to go on.\n")
        else:
            PAUSED.unlink(missing_ok=True)
            self.next = time.time()
            self.wake.set()

    def loop(self) -> None:
        """Until stop(), or the panel is no longer wanted."""
        while not self.stopping.is_set() and wanted():
            what, self.asked = self.asked, ""       # before the look for a problem, which ask() has done too
            problem = self.problem()
            said = problem or ("Runs are paused: delete /config/paused to go on" if PAUSED.exists() else "")
            if said and said != self.said and CONFIG.exists():
                log(said)
            self.said = said
            self.next = min(self.next, time.time() + (self.minutes() or 10) * 60)      # a shorter interval, a clock set back
            if not problem and (what or (time.time() >= self.next and not PAUSED.exists())):
                try:
                    self._scheduled(what or "run", not what)
                except (OSError, RuntimeError) as err:      # no process, thread or memory left: the next one may do
                    log(f"panel: the run didn't start: {err}")
                    self._keep(self._result(time.time(), 0, 1, [f"error: The run didn't start: {err}"], {}, False))
                    if what != "dry":               # a dry run isn't followed by one that isn't
                        self.next = time.time() + 60
                continue
            left = self.next - time.time()
            self.wake.wait(min(max(left, 0.2), 5) if not problem and not PAUSED.exists() else 5)
            self.wake.clear()

    def _scheduled(self, what: str, due: bool = False) -> None:
        """due: by the clock, so not once runs are paused."""
        self.running = what                         # also while it waits for a check
        before = self.next
        try:
            with self.one:
                if self.stopping.is_set() or (due and PAUSED.exists()):
                    return
                log(time.strftime("%Y-%m-%d %H:%M:%S %Z"))
                result = self._run(self._options(what), echo=True)
                if result["killed"] and not result["made"]:
                    return
                if result["rc"] and not result["applied"]:         # it ended before them
                    result["changes"] = [c | {"left": 1} for c in result["changes"]]
                result["why"] = result["why"] or "; ".join(fails(result["lines"]))[:2000]       # --check in SYNC_ARGS
                self._keep(result)
        finally:
            self.running = ""
            if what != "dry" or time.time() > self.next == before:      # not when "Resume" set it meanwhile
                self.next = time.time() + (self.minutes() or 10) * 60

    def _keep(self, result: dict[str, Any]) -> None:
        self.history.add({k: v for k, v in result.items() if k not in ("rc", "killed", "lines")})

    @staticmethod
    def _options(what: str) -> list[str]:
        args = variable("SYNC_ARGS")
        if what == "run":
            return sync.sync_args_words(args)
        return [*Runner._others(args), *{"dry": ["--no-alerts"], "apply": ["--apply"], "force": ["--apply", "--force"]}[what]]

    @staticmethod
    def _others(args: str) -> list[str]:
        """What SYNC_ARGS says but for --apply: the jobs, and --force. Refused words stay as they are: the run says why."""
        its = sync_args(args)
        if its is None:
            return sync.sync_args_words(args)
        return ["--only", its.only, *(["--force"] if its.force else [])]

    def check(self, config: str, values: dict[str, str], *modes: str) -> list[dict[str, Any]]:
        """Runs with this config.toml and these variables in place of sync.env's, for the page: nothing is changed, sent or
        kept. modes: --check, or "" for a dry run; the first that fails is the last."""
        if not self.one.acquire(timeout=CHECK_WAIT):
            raise Bad("A run is going on. Try again when it is done.", status=409)
        try:
            fd, name = tempfile.mkstemp(prefix=UNDONE, dir=DIR)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(config)
                results, env = [], {**values, **os.environ}
                others = self._others(env.get("SYNC_ARGS", ""))
                for mode in modes:
                    results.append(self._run([*others, mode or "--no-alerts"], name, env))
                    if results[-1]["rc"]:
                        break
                return results
            finally:
                os.remove(name)
        finally:
            self.one.release()

    def _run(self, options: list[str], config: str = "", env: dict[str, str] | None = None,
             echo: bool = False) -> dict[str, Any]:
        """One run of the script: what it did, for the history or a check. config, env: not /config's own."""
        started, t0 = time.time(), time.monotonic()
        read, write = os.pipe()
        cmd = [sys.executable, str(SCRIPT), "-c", config or str(CONFIG), "--run-as", "nobody", "--report-fd", str(write)]
        if not config and ENV_FILE.exists():
            cmd += ["--env-file", str(ENV_FILE)]
        try:
            child = subprocess.Popen([*cmd, *options], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, pass_fds=(write,), env=env,
                                     start_new_session=True)        # a terminal's Ctrl-C is the panel's: the run gets its TERM
        except BaseException:
            os.close(read)
            raise
        finally:
            os.close(write)
        self.child = child
        lines: list[str] = []
        report: list[bytes] = []

        def listen() -> None:
            assert child.stdout
            with child.stdout as out:
                for raw in out:
                    line = raw.decode(errors="replace").rstrip("\n")
                    lines.append(line)
                    if echo:
                        log(line)

        def collect() -> None:
            with os.fdopen(read, "rb") as f:
                report.append(f.read())
        threads = [threading.Thread(target=t, daemon=True) for t in (listen, collect)]
        try:
            for t in threads:
                t.start()
        except RuntimeError:                        # no thread to be had: the run isn't left behind
            child.kill()
            child.wait()
            os.close(read)                          # collect, the last one, would have
            raise
        if self.stopping.is_set():                  # stop() came before self.child was set
            child.terminate()
        late = False
        try:
            child.wait(RUN_TIME)
        except subprocess.TimeoutExpired:
            late = not self.stopping.is_set()
            child.terminate()
            try:
                child.wait(STOP_TIME)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        for t in threads:
            t.join(5)
        self.child = None
        if late and echo:
            log("stopped: the run took over 5 minutes")
        try:
            data = json.loads(b"".join(report))
        except ValueError:                          # none, or cut short
            data = {}
        return self._result(started, time.monotonic() - t0, child.returncode, lines, data, late)

    def _result(self, started: float, took: float, rc: int, lines: list[str], data: dict[str, Any],
                late: bool) -> dict[str, Any]:
        applied = bool(data.get("applied"))
        changes = [{k: c[k] for k in ("job", "text", "lines") if c.get(k)} | ({"left": 1} if applied and not c["made"] else {})
                   for c in data.get("changes", [])]
        why = ""
        errors = [line.removeprefix("error: ") for line in lines if line.startswith("error: ")]
        if rc < 0 and data.get("planned") and not (errors or late or data.get("stop")):
            rc = 0                                  # stopped while it sent its alerts: the run itself was over
        if rc:
            why = ("The run took over 5 minutes and was stopped." if late else FORCE_RE.sub("", data.get("stop", ""))
                   # Killed (rc < 0): its last line isn't why.
                   or (errors or (rc > 0 and [line for line in lines if line.strip()]) or [f"It ended with {rc}."])[-1])
            if not errors and not late and fails(lines):     # --check: these say it
                why = ""
        elif not data.get("planned"):               # --help, --version or --check in SYNC_ARGS
            why = "The run compared nothing: look at SYNC_ARGS."
        made = sum("left" not in c for c in changes) if applied else 0
        notes = data.get("notes", [])
        if over := notes[200:]:
            notes = sorted(notes, key=lambda n: not n.startswith("Wi-Fi '"))         # the page counts these: they stay
            notes = [*notes[:200], f"and {len(over)} more"]
        kind = "failed" if rc or why else "changed" if made else "waiting" if changes else "quiet"
        return {"t": int(started), "took": round(took, 1), "kind": kind, "why": why[:2000], "changes": changes[:500],
                "more": max(0, len(changes) - 500), "beyond": list({c["job"] for c in changes[500:] if not applied or "left" in c}),
                "limit": rc == 2 and "--force" in data.get("stop", ""),
                "applied": applied, "made": made, "planned": bool(data.get("planned")), "notes": notes,
                "jobs": data.get("jobs", []), "not_done": data.get("not_done", []),
                "log": "\n".join(lines)[-8000:], "rc": rc, "killed": self.stopping.is_set() and rc != 0, "lines": lines}

    def stop(self) -> None:
        """A run in progress finishes its reloads first."""
        self.stopping.set()
        self.wake.set()
        if child := self.child:
            child.terminate()
            timer = threading.Timer(STOP_TIME, child.kill)      # as timeout -k in entrypoint.sh's loop
            timer.daemon = True
            timer.start()


# --------------------------------------------------------------------------- the settings page

class Settings:
    """config.toml and sync.env as the page shows and changes them."""

    def __init__(self, runner: Runner) -> None:
        self.runner, self.lock = runner, threading.Lock()

    @staticmethod
    def read() -> tuple[str | None, dict[str, Any]]:
        """config.toml's text (None: there is none) and its values, both from one look at it."""
        try:
            text = CONFIG.read_text(encoding="utf-8")
            return text, tomllib.loads(text)
        except FileNotFoundError:
            return None, {}
        except (OSError, ValueError, RecursionError) as err:
            raise Bad(f"config.toml can't be read: {err}") from err

    @staticmethod
    def config() -> dict[str, Any]:
        return Settings.read()[1]

    @staticmethod
    def _value(cfg: dict[str, Any], key: str) -> Any:
        section, name = split_key(key)
        its = cfg.get(section, {}) if section else cfg
        return sync.setting(its, section, name) if isinstance(its, dict) else None

    @staticmethod
    def _variable(cfg: dict[str, Any], key: str, kept: dict[str, str]) -> tuple[str, str | None]:
        """The variable a secret is or would be in, and its value (sync.env's from kept); None: none."""
        value = Settings._value(cfg, key)
        if isinstance(value, str) and value.startswith("env:"):
            if not sync.ENV_KEY_RE.fullmatch(name := value[4:]):       # sync.env can't hold it
                return VARIABLES[key], None
            return name, os.environ.get(name, kept.get(name)) or None
        return VARIABLES[key], value or None

    @staticmethod
    def _locked(cfg: dict[str, Any], key: str) -> str:
        """The container's variable that wins over what the page could write, or ""."""
        if key in RUN_VARIABLES:
            name = RUN_VARIABLES[key]
        elif key in VARIABLES:
            name = Settings._variable(cfg, key, {})[0]
        else:
            return ""
        return name if name in os.environ else ""

    @staticmethod
    def _where(cfg: dict[str, Any], key: str, locked: str) -> str:
        if key in VARIABLES and Settings._value(cfg, key) != f"env:{locked}":
            return f"{locked} is set on the container, but config.toml doesn't use it: take it out there first."
        return f"{locked} is set on the container: change it there."

    def show(self) -> dict[str, Any]:
        """Every setting, but of a secret only whether it is set."""
        cfg = self.config()
        _, kept = env_checked()                     # Bad: else all that it holds would show as not set
        minutes = self.runner.minutes()

        def one(field: Field) -> dict[str, Any]:
            key, label, help_, kind, choices = field
            out: dict[str, Any] = {"key": key, "label": label, "help": help_, "kind": kind, "choices": choices}
            if locked := self._locked(cfg, key):
                out["locked"] = self._where(cfg, key, locked)
            if key == "run.apply":
                return out | {"value": applies(variable("SYNC_ARGS"))}
            if key == "run.minutes":
                return out | {"value": f"{round(minutes, 3):.10g}" if minutes else ""}
            if kind == "secret":
                return out | {"set": self._variable(cfg, key, kept)[1] is not None}
            value = self._value(cfg, key)
            if key in ("opnsense.url", "unifi.url") and "@" in str(value):
                value = ""                          # a password in it, which the runs refuse: never sent
            if kind == "tls" and value == "":
                value = True                        # as the runs take it
            return out | {"value": as_text(kind, value)}
        return {"groups": [{"name": name, "fields": [one(f) for f in fields]} for name, fields in GROUPS]}

    @staticmethod
    def servers(given: Any) -> dict[str, str]:
        """The new server addresses among these changes. An http one is asked whether it redirects to https, and can take as
        long as it likes to answer: so before the files are looked at, never between two looks at them."""
        if not isinstance(given, dict) or not given or not all(k in FIELDS for k in given):
            raise Bad("Nothing to change.")
        return {key: sync.https_address(name, address(from_text(key, given[key]), key))
                for key, name in (("opnsense.url", "OPNsense"), ("unifi.url", "UniFi")) if key in given}

    def changed(self, given: Any, servers: dict[str, str] | None = None) -> tuple[str, dict[str, str], str]:
        """config.toml's text with these changes, sync.env's values with them, and sync.env's text; Bad: they can't be.
        Which keys may go to a new address is decided on the values read here, the very ones a check sends."""
        if servers is None:
            servers = self.servers(given)
        text, cfg = self.read()
        if text is None:
            raise Bad("There is no config.toml now: reload the page.", status=409)
        env_text, old = env_checked()
        config: dict[tuple[str, str], Any] = {}
        env: dict[str, str] = {}
        for key, value in given.items():
            if locked := self._locked(cfg, key):
                raise Bad(self._where(cfg, key, locked), key)
            if key == "run.apply":
                env["SYNC_ARGS"] = self._sync_args(from_text(key, value), old)
            elif key == "run.minutes":
                if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,5}([.][0-9]{1,3})?", value.strip()) \
                        or round(float(value) * 60) < 60:
                    raise Bad("A number of minutes, 1 or more (up to 99999, at most 3 decimals).", key)
                env["SYNC_INTERVAL"] = str(round(float(value) * 60))
            elif FIELDS[key][3] == "secret":
                name = self._variable(cfg, key, old)[0]
                env[name] = secret(key, value, empty_ok=not key.startswith("opnsense."))
                if self._value(cfg, key) != f"env:{name}":
                    config[split_key(key)] = f"env:{name}"
            else:
                config[split_key(key)] = servers[key] if key in servers else from_text(key, value)
        self._sent_elsewhere(cfg, given, config, old)
        try:
            new_text = edit_toml(text, config)
            new_cfg = tomllib.loads(new_text)
            sync.check_config(new_cfg)
            its = sync_args({**old, **env, **os.environ}.get("SYNC_ARGS", ""))
            jobs = sync.jobs_of(its.only) if its else sync.JOBS             # as the runs will
            sync.check_settings(new_cfg, [j for j in sync.JOBS if j in jobs and sync.job_enabled(new_cfg, j)])
        except (sync.ConfigError, tomllib.TOMLDecodeError) as err:
            raise Bad(str(err).removeprefix("config: ")) from err
        if given.get("alerts.ntfy_token", "").strip() and not given.get(
                "alerts.ntfy_url", self._variable(cfg, "alerts.ntfy_url", old)[1] or "").strip():
            raise Bad("The ntfy token needs the ntfy address.", "alerts.ntfy_token")
        return new_text, {**old, **env}, edit_env(env_text, env)

    def _sent_elsewhere(self, cfg: dict[str, Any], given: dict[str, Any], config: dict[tuple[str, str], Any],
                        kept: dict[str, str]) -> None:
        """A new address gets no key that was typed for the old one: whoever has the panel's password could read it there.
        Nor does the old one after its certificate check changes to anything but Yes: someone in between could."""
        for key, its in SENT_TO.items():
            if not given.get(key):
                continue
            tls = FIELDS[key][3] == "tls"
            old = self._variable(cfg, key, kept)[1] if key in VARIABLES else self._value(cfg, key)
            new = secret(key, given[key]) if key in VARIABLES else config[split_key(key)]
            old = old.rstrip("/") if isinstance(old, str) else old
            if new is True or type(new) is type(old) and new == old:        # 0 is no False
                continue                            # the same one, or a certificate checked in full
            for secret_key in its:
                if self._variable(cfg, secret_key, kept)[1] is not None and secret_key not in given:
                    if locked := self._locked(cfg, secret_key):
                        if self._value(cfg, secret_key) != f"env:{locked}":
                            raise Bad(self._where(cfg, secret_key, locked), key)
                        where = "sync.env" if str(self._value(cfg, key)).startswith("env:") else "config.toml"
                        raise Bad(f"{locked} is set on the container: change {'the certificate check' if tls else 'the address'} by hand in {where}.", key)
                    raise Bad(f"{'Changing the certificate check' if tls else 'A new address'} needs "
                              f"\u201c{FIELDS[secret_key][1]}\u201d again.", secret_key)

    @staticmethod
    def _sync_args(apply: bool, kept: dict[str, str]) -> str:
        """sync.env's own line with --apply or without; one set on the container stays there."""
        words = [w for w in sync.sync_args_words(kept.get("SYNC_ARGS", "")) if w != "--apply"]
        if applies(" ".join(words)):
            raise Bad("SYNC_ARGS in sync.env has a shortened --apply (like --app): write it out, or take it out there.", "run.apply")
        if apply and not applies(" ".join(["--apply", *words])):       # --check, say
            raise Bad("SYNC_ARGS in sync.env doesn't go with --apply: take the rest out there.", "run.apply")
        return " ".join(["--apply", *words] if apply else words)

    def check(self, given: Any) -> dict[str, Any]:
        """What the next run would do with these changes."""
        servers = self.servers(given)
        with self.lock:
            config, values, _ = self.changed(given, servers)
        result = self.runner.check(config, values, "")[-1]
        STILL_IN.get()()                            # a server can take its time: nothing for a sign-in that is over
        out = shown(result)
        out["not_done"] = out["not_done"] + left_out(config, result)
        return out

    def save(self, given: Any) -> None:
        servers = self.servers(given)
        with self.lock:
            config, _, env = self.changed(given, servers)
            write_both(env, config, stat.S_IMODE(CONFIG.stat().st_mode))        # its mode: it can hold keys
        log(f"panel: settings changed: {', '.join(sorted(RUN_VARIABLES.get(k, k.strip('.')) for k in given))}")
        self.runner.wake.set()


def fails(lines: list[str]) -> list[str]:
    return [re.sub(r"^FAIL\s*", "", line) for line in lines if line.startswith("FAIL")]


def left_out(config: str, result: dict[str, Any]) -> list[str]:
    """The jobs this config.toml switches on that SYNC_ARGS --only kept a check from."""
    cfg = tomllib.loads(config)
    return [job for job in sync.JOBS if sync.job_enabled(cfg, job) and job not in result["jobs"]]


def shown(result: dict[str, Any]) -> dict[str, Any]:
    """A check's result, for the page."""
    return {k: result[k] for k in ("kind", "why", "changes", "more", "limit", "notes", "not_done")} | {"fails": fails(result["lines"])}


def secret(key: str, value: Any, empty_ok: bool = True) -> str:
    """A typed key, password or alert address, as sync.env can hold it."""
    if not isinstance(value, str) or not (value.strip() or empty_ok):
        raise Bad("Fill this in.", key)
    text = value.strip()
    if problem := sync.env_problem(text):
        raise Bad(f"sync.env can't hold {problem}. Use another.", key)
    if not text.isascii() and key in ("unifi.api_key", "alerts.ntfy_token"):
        raise Bad("Only plain letters, digits and signs.", key)
    if text and key in ("alerts.ntfy_url", "alerts.healthchecks_url"):
        text, wrong = sync.alert_answer(text, topic=key == "alerts.ntfy_url")
        if wrong:
            raise Bad(f"This address {wrong}.", key)
    return text


def refused_login(err: sync.LoginError, url: str) -> str:
    """Why, without the variables and settings to look at: here it was typed."""
    why = ": ".join(sync.login_problem(err, url)).removesuffix(": check UNIFI_USER and UNIFI_PASS")
    return why.replace("check unifi.url", "check the address") + "."


def login_field(err: sync.LoginError) -> str:
    return "unifi.password" if err.status in (*sync.LOGIN_REFUSED, 429, 499) else "unifi.url"


def address(value: Any, key: str) -> str:
    """A typed server address, https:// added when missing."""
    if not isinstance(value, str) or not value.strip():
        raise Bad("Fill this in.", key)
    url, problem = sync.alert_answer(value)
    if problem:
        raise Bad(f"This address {problem}.", key)
    return url


# --------------------------------------------------------------------------- the first setup

class Setup:
    """The guided setup's answers, kept here (keys never go back to the page) and written at its end."""

    def __init__(self, runner: Runner) -> None:
        self.runner, self.lock = runner, threading.Lock()
        self.opn: dict[str, Any] = {}
        self.unifi: dict[str, Any] = {}
        self.jobs: dict[str, Any] = {}
        self.alerts: dict[str, Any] | None = None

    def show(self) -> dict[str, Any]:
        opn, unifi, jobs, alerts = self.opn, self.unifi, self.jobs, self.alerts     # finish() can empty them meanwhile
        out: dict[str, Any] = {}
        if opn:
            out["opnsense"] = {k: opn[k] for k in ("url", "certificate", "cards")}
        if unifi:
            out["unifi"] = {k: unifi[k] for k in ("url", "certificate", "site", "sites", "reads_names")} | {
                "key": bool(unifi["key"]), "admin": bool(unifi["user"])}
        if jobs:
            out["jobs"] = jobs
        if alerts is not None:
            out["alerts"] = {"ntfy": bool(alerts["ntfy"]), "token": bool(alerts["token"]),
                             "joins": alerts["joins"], "hc": bool(alerts["hc"])}
        return out

    @staticmethod
    def _reach(server: str, given: dict[str, Any], key: str) -> tuple[str, str]:
        """The address, and why its certificate isn't checked ("" = it is)."""
        url = sync.https_address(server, address(given.get("url"), key))
        try:
            return url, sync.certificate_problem(url) if url.lower().startswith("https://") else "no https"
        except sync.Unreachable as err:
            raise Bad(sync.not_reached(url, err), key) from err

    @staticmethod
    def _own(key: str, value: str) -> str:
        """The typed value; Bad: the container has another one, which would win."""
        its = os.environ.get(name := VARIABLES[key])
        if value and its is not None and value != (its.rstrip("/") if key.endswith("_url") else its):
            raise Bad(f"{name} is set on the container and wins: take it out there first.", key)
        return value

    def opnsense(self, given: dict[str, Any]) -> None:
        with self.lock:
            url, problem = self._reach("OPNsense", given, "opnsense.url")
            key, sec = (self._own(k, secret(k, given.get(n), empty_ok=False))
                        for k, n in (("opnsense.key", "key"), ("opnsense.secret", "secret")))
            opn = sync.OPNsense(url, key, sec, not problem)
            try:
                status, data = sync.opn_answer(opn, "GET", sync.OPN_PROBES["vlans"][0])
            except sync.ApiError as err:
                raise Bad(sync.not_reached(url, err), "opnsense.url") from err
            if status == 401:
                raise Bad("OPNsense refused this key and secret. Paste both again.", "opnsense.secret")
            if status not in (200, 403):
                raise Bad(f"{url} answered HTTP {status}; {sync.unless_busy(status, 'is it OPNsense?')}", "opnsense.url")
            if status == 200 and not (isinstance(data, dict) and isinstance(data.get("rows"), list)):
                raise Bad(f"{url}: not an OPNsense answer.", "opnsense.url")
            cards, vlans, on = sync.parent_choices(opn)
            STILL_IN.get()()
            self.opn = {"url": url, "certificate": problem, "key": key, "secret": sec,
                        "cards": [{"id": card, "text": sync.printable(text), "on": i in on,
                                   "vlans": [sync.printable(v) for v in vlans[i]] if vlans else []}
                                  for i, (card, text) in enumerate(cards)]}
            self.jobs = {}

    def unifi_(self, given: dict[str, Any]) -> None:
        """The UniFi step (self.unifi is its answers), signed out afterwards."""
        with self.lock:
            try:
                self._unifi(given)
            finally:
                sync.sign_out()

    def _unifi(self, given: dict[str, Any]) -> None:
        if given.get("keep") and "url" not in given and not self.unifi:     # the panel started again and forgot
            raise Bad("Connect OPNsense and UniFi first.")
        key = secret("unifi.api_key", given.get("key") or "")
        if given.get("keep") and self.unifi.get("key"):         # a local admin beside the key it has
            url, problem, key = self.unifi["url"], self.unifi["certificate"], self.unifi["key"]
        else:
            url, problem = self._reach("UniFi", given, "unifi.url")
        user = password = ""
        if "user" in given or not key:
            if "user" not in given:
                raise Bad("Fill this in.", "unifi.api_key")
            user, password = (secret(k, given.get(n), empty_ok=False)
                              for k, n in (("unifi.username", "user"), ("unifi.password", "password")))
        for name, value in (("unifi.api_key", key), ("unifi.username", user), ("unifi.password", password)):
            self._own(name, value)
        try:
            sites = self._sites(url, key, user, password, not problem)
        except Bad as err:
            if given.get("keep") and err.field == "unifi.api_key":      # its screen has no field for the key
                raise Bad("UniFi refused the key. Choose Back, then Change, and paste it again.", err.field) from err
            raise
        except sync.LoginError as err:
            raise Bad(refused_login(err, url), login_field(err)) from err
        except sync.ApiError as err:
            if err.status is None and not isinstance(err, sync.Unreachable):        # an answer it can't read
                raise Bad(f"{url}: {err}", "unifi.url") from err
            raise Bad(sync.not_reached(url, err) if err.status in (None, *sync.BUSY) or isinstance(err, sync.Redirected) else
                      f"{url}: its sites can't be listed (HTTP {err.status}).", "unifi.url") from err
        if not sites:
            raise Bad("UniFi: no sites found.", "unifi.url")
        found = {"url": url, "certificate": problem, "key": key, "user": user, "password": password, "sites": sites}
        refs = [ref for ref, _ in sites]
        if self.unifi:                                          # the site it had comes first
            refs.sort(key=lambda ref: ref != self.unifi["site"])
            if self.unifi.get("picked") and url == self.unifi["url"] and refs[0] == self.unifi["site"]:
                found["picked"], refs = True, refs[:1]          # by the user: no other in its place
        reads = self._reads_names(found, refs)
        self._take({**found, "site": reads or refs[0], "reads_names": bool(reads)})

    def _take(self, unifi: dict[str, Any]) -> None:
        """This sign-in and site; if it can't read device names, the answers that need them are dropped."""
        STILL_IN.get()()
        self.unifi = unifi
        if not unifi["reads_names"]:
            if self.jobs.get("names") or self.jobs.get("aliases"):
                self.jobs = {}
            if self.alerts:
                self.alerts["joins"] = False

    @staticmethod
    def _sites(url: str, key: str, user: str, password: str, verify: bool) -> list[tuple[str, str]]:
        if not key:
            classic = sync.UniFiClassic(url, username=user, password=password, verify_tls=verify)
            rows = [(s.get("name") or "", s.get("desc") or "") for s in classic.sites()]
        else:
            official = sync.UniFiOfficial(url, key, verify_tls=verify)
            status, version = sync.unifi_version(official)
            if status in (401, 403):
                raise Bad("UniFi refused this key. Paste it again.", "unifi.api_key")
            if status != 200:
                raise Bad(f"{url} answered HTTP {status}; {sync.unless_busy(status, 'is it UniFi OS?')}", "unifi.url")
            if version is None:
                raise Bad(f"{url}: not a UniFi OS answer.", "unifi.url")
            rows = [(s.get("internalReference") or s.get("id") or "", s.get("name") or "") for s in sync.checked_rows(
                official._paged("sites"), "UniFi official API GET sites", ("internalReference", "id", "name"))]
        found = [(ref, sync.printable(name) or ref) for ref, name in rows if ref]
        names = [name for _, name in found]
        return [(ref, f"{name} ({sync.printable(ref)})" if names.count(name) > 1 else name) for ref, name in found]

    @staticmethod
    def _reads_names(u: dict[str, Any], sites: list[str]) -> str:
        """The first of these sites whose devices' names its sign-in may read, "" for none. Bad: a local admin that can't,
        or the sign-in or the server fails."""
        try:
            classic = sync.UniFiClassic(u["url"], api_key=None if u["user"] else u["key"], username=u["user"] or None,
                                        password=u["password"] or None, unifi_os=True if u["key"] else "auto",
                                        verify_tls=not u["certificate"])
        except sync.ApiError as err:                # it asks the server what it is
            raise Bad(sync.not_reached(u["url"], err), "unifi.url") from err
        for site in sites:
            classic.site = site
            try:
                classic.known_clients()
                return site
            except sync.LoginError as err:
                raise Bad(refused_login(err, u["url"]), login_field(err)) from err
            except sync.ApiError as err:
                if err.status not in (401, 403):
                    said = str(err) if str(err).startswith("UniFi") else f"UniFi: {err}"
                    raise Bad(sync.not_reached(u["url"], err) if err.status in sync.BUSY else said, "unifi.url") from err
        if u["user"]:
            where = f"the site \u201c{dict(u['sites'])[sites[0]]}\u201d" if len(sites) == 1 else "a site"
            raise Bad(f"This admin can't read device names: give it Site Admin on {where}.", "unifi.password")
        return ""

    def site(self, given: dict[str, Any]) -> None:
        with self.lock:
            site: Any = given.get("site")
            if not self.unifi:
                raise Bad("Connect OPNsense and UniFi first.")
            if site not in [ref for ref, _ in self.unifi["sites"]]:
                raise Bad("No such site.")
            try:
                reads = self._reads_names(self.unifi, [site])
            finally:
                sync.sign_out()
            self._take({**self.unifi, "site": site, "reads_names": bool(reads), "picked": True})

    def what(self, given: dict[str, Any]) -> None:
        """What to sync, and the cards."""
        with self.lock:
            if not self.opn or not self.unifi:
                raise Bad("Connect OPNsense and UniFi first.")
            on = {name: given.get(name) is True for name in ("vlans", "names", "aliases")}
            parents = given.get("parents")
            if not any(on.values()):
                raise Bad("Pick at least one.")
            if not isinstance(parents, list) or not all(isinstance(p, str) and p.strip() and not sync.CONTROL_RE.search(p)
                                                        for p in parents):
                raise Bad("Pick the cards.")
            if on["vlans"] and not parents:
                raise Bad("Pick the card that carries the VLANs.", "parents")
            if (on["names"] or on["aliases"]) and not self.unifi["reads_names"]:
                raise Bad("This UniFi key can't read device names. Names and Aliases also need a local admin.", "admin")
            STILL_IN.get()()
            self.jobs = {**on, "parents": list(dict.fromkeys(p.strip() for p in parents)) if on["vlans"] else []}

    def tell(self, given: dict[str, Any]) -> None:
        """The alerts, and whether to tell of new devices."""
        with self.lock:
            if not self.opn or not self.unifi:
                raise Bad("Connect OPNsense and UniFi first.")
            old = self.alerts or {"ntfy": "", "token": "", "hc": ""}
            new: dict[str, Any] = {}
            for name, key in (("ntfy", "alerts.ntfy_url"), ("token", "alerts.ntfy_token"), ("hc", "alerts.healthchecks_url")):
                # Not sent: as it was. The page never had it.
                new[name] = self._own(key, secret(key, given[name])) if name in given else old[name]
            if "ntfy" in given and new["ntfy"] == old["ntfy"] and not new["token"]:         # the page opens the token along with the address
                new["token"] = old["token"]
            if new["ntfy"] != old["ntfy"] and "token" not in given and new["token"]:
                if new["ntfy"]:
                    raise Bad("A new address needs the ntfy token again.", "alerts.ntfy_token")
                new["token"] = ""
            if new["token"] and not new["ntfy"]:
                raise Bad("The ntfy token needs the ntfy address.", "alerts.ntfy_token")
            new["joins"] = given.get("joins") is True and bool(new["ntfy"])
            if new["joins"] and not self.unifi["reads_names"]:
                raise Bad("This UniFi key can't read device names: new devices need a local admin.", "admin")
            STILL_IN.get()()
            self.alerts = new

    def _files(self) -> tuple[str, dict[str, str]]:
        if not (self.opn and self.unifi and self.jobs and self.alerts is not None):
            raise Bad("The setup isn't complete.")
        o, u, a = self.opn, self.unifi, self.alerts
        text = sync.config_text({"opn_url": o["url"], "opn_verify": not o["certificate"], "unifi_url": u["url"],
                                 "unifi_verify": not u["certificate"], "site": u["site"], "api_key": bool(u["key"]),
                                 "login": bool(u["user"]), **self.jobs, "joins": a["joins"], "ntfy": bool(a["ntfy"]),
                                 "hc": bool(a["hc"])})
        if a["token"]:
            text = edit_toml(text, {("alerts", "ntfy_token"): "env:NTFY_TOKEN"})
        env = {"OPN_KEY": o["key"], "OPN_SECRET": o["secret"], "UNIFI_API_KEY": u["key"], "UNIFI_USER": u["user"],
               "UNIFI_PASS": u["password"], "NTFY_URL": a["ntfy"], "NTFY_TOKEN": a["token"], "HC_URL": a["hc"]}
        return text, {k: v for k, v in env.items() if v}

    def dry(self) -> dict[str, Any]:
        text, env = self._files()
        results = self.runner.check(text, {"SYNC_ARGS": variable("SYNC_ARGS"), **env}, "--check", "")
        STILL_IN.get()()                            # as in Settings.check
        out = shown(results[-1])
        # What only --check says.
        out["notes"] = [line.removeprefix("note ").strip() for line in results[0]["lines"] if line.startswith("note ")] + out["notes"]
        out["not_done"] = out["not_done"] + left_out(text, results[-1])
        return out

    def finish(self, given: dict[str, Any]) -> None:
        with self.lock:
            if CONFIG.exists():
                raise Bad(SET_UP, status=409)
            text, env = self._files()
            apply = given.get("apply") is True
            if "SYNC_ARGS" in os.environ and applies(os.environ["SYNC_ARGS"]) != apply:
                raise Bad(f"SYNC_ARGS is set on the container and wins: changes stay {'off' if apply else 'on'}. "
                          "Change it there first.")
            old, kept = env_checked()
            env["SYNC_ARGS"] = Settings._sync_args(apply, kept)
            self.runner.next = time.time() + 60     # the run asked for below comes first, not one by the clock
            write_both(edit_env(old or sync.env_text({}), env), text, 0o644)
            self.opn, self.unifi, self.jobs, self.alerts = {}, {}, {}, None
        log("panel: setup done, changes " + ("on" if apply else "off"))
        PAUSED.unlink(missing_ok=True)
        if not self.runner.problem():               # else the page shows it: the setup itself is done
            self.runner.ask("force" if apply and given.get("force") is True else "run")


# --------------------------------------------------------------------------- the web server

class Panel:
    """What the page asks for, by path. Each takes the request's JSON and gives the answer's."""

    def __init__(self) -> None:
        self.door, self.runner = Door(), Runner()
        self.settings, self.setup = Settings(self.runner), Setup(self.runner)
        self.actions: dict[str, Callable[[dict[str, Any]], Any]] = {
            "setup/opnsense": self.setup.opnsense, "setup/unifi": self.setup.unifi_, "setup/site": self.setup.site,
            "setup/jobs": self.setup.what, "setup/alerts": self.setup.tell, "setup/dry": lambda _: self.setup.dry(),
            "setup/finish": self.setup.finish,
            "run": self.run, "pause": lambda given: self.runner.pause(given.get("on") is True),
            "settings": lambda _: self.settings.show(), "history": lambda _: {"entries": self.runner.history.entries},
            "check": lambda given: self.settings.check(given.get("values")),
            "save": lambda given: self.settings.save(given.get("values")),
        }

    def run(self, given: dict[str, Any]) -> None:
        if given.get("what") not in ("run", "dry", "apply", "force"):
            raise Bad("No such run.")
        self.runner.ask(given["what"])

    def state(self, signed_in: bool) -> dict[str, Any]:
        if not signed_in:
            return {"screen": "signin" if self.door.has_password else "password", "new": not CONFIG.exists()}
        if not CONFIG.exists():
            return {"screen": "setup", "version": sync.__version__, "setup": self.setup.show(), "minutes": self.runner.minutes()}
        jobs, problem = {}, self.runner.problem()
        try:
            cfg = self.settings.config()
            for section in sync.SECTIONS:
                if not isinstance(cfg.get(section, {}), dict):
                    raise Bad(f"{section} must be a table ([{section}])")
            jobs = {job: sync.job_enabled(cfg, job) for job in sync.JOBS}
        except Bad as err:
            problem = str(err)
        runner, args = self.runner, variable("SYNC_ARGS")
        its = sync_args(args)
        apply = its.apply if its else None          # None: the runs refuse SYNC_ARGS or sync.env, and do nothing
        try:
            env_checked()
        except Bad:
            apply = None
        return {"screen": "panel", "version": sync.__version__, "now": time.time(),
                "running": runner.running or runner.asked, "paused": PAUSED.exists(), "next": runner.next, "problem": problem, "jobs": jobs,
                "only": sync.jobs_of(its.only) if its else sync.JOBS, "apply": apply, "last": runner.history.last,
                "recent": runner.history.recent, "rev": runner.history.rev, "minutes": runner.minutes()}


class Head:
    """A request's header lines, MAX_HEAD bytes at most: anyone can send them, and many at once take the memory there is."""

    def __init__(self, file: Any) -> None:
        self.file, self.left = file, MAX_HEAD

    def readline(self, size: int) -> bytes:
        line: bytes = self.file.readline(size)
        self.left -= len(line)
        if self.left < 0:
            raise http.client.LineTooLong("header")
        return line


def public_name(origin: str) -> bool:
    """A page opened by http under a name a website could have: it can point that name here and pass for this page."""
    try:
        url = urllib.parse.urlsplit(origin)
        host = (url.hostname or "").rstrip(".")
    except ValueError:
        return True
    with contextlib.suppress(ValueError):
        ipaddress.ip_address(host)
        return False
    return url.scheme == "http" and "." in host and not host.endswith(LOCAL_NAMES)


class Handler(http.server.BaseHTTPRequestHandler):
    panel: ClassVar[Panel]
    page: ClassVar[bytes]
    icon: ClassVar[bytes]
    policy: ClassVar[str]
    timeout = 30                                    # seconds without a byte: the connection ends
    server_version, sys_version = "panel", ""

    def setup(self) -> None:
        super().setup()
        if isinstance(self.request, ssl.SSLSocket):
            self.request.do_handshake()             # here, in its own thread: a slow one holds up nobody

    def parse_request(self) -> bool:
        file, head = self.rfile, Head(self.rfile)
        self.rfile = head       # type: ignore[assignment]
        try:
            return super().parse_request()
        finally:
            self.rfile = file

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send(self, status: int, body: bytes, kind: str) -> None:
        self.send_response(status)
        for name, value in (("Content-Type", kind), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"),
                            ("Content-Security-Policy", self.policy), ("X-Content-Type-Options", "nosniff"),
                            ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer")):
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """http.server's own answers (a method or request it doesn't know), as ours are."""
        self._json(code, {"error": "Not a request for this page."})

    def _json(self, status: int, data: Any) -> None:
        self._send(status, json.dumps(data).encode(), "application/json")

    def _signed_in(self) -> bool:
        return self.panel.door.knows(self.headers.get(SESSION) or "")

    def do_GET(self) -> None:
        path = self.path.partition("?")[0]
        if path == "/":
            self._send(200, self.page, "text/html; charset=utf-8")
        elif path == "/icon.svg":                   # without signing in, as the page: it says nothing
            self._send(200, self.icon, "image/svg+xml")
        elif path == "/api/state":
            self._json(200, self.panel.state(self._signed_in()))
        else:
            self._json(404, {"error": "Not here."})

    do_HEAD = do_GET

    def _from_here(self) -> bool:
        """Whether a POST is the page's own: another site's can't send JSON here without asking first, and that isn't
        answered; the browser also says where it comes from."""
        if (self.headers.get("Content-Type") or "").partition(";")[0].strip().lower() != "application/json":
            return False
        if self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin":
            return False
        origin = self.headers.get("Origin")
        if not origin:
            return True
        def host(value: str) -> str | None:         # without the port: a proxy can leave it out
            with contextlib.suppress(ValueError):
                return urllib.parse.urlsplit(value if "://" in value else f"//{value}").hostname
            return None
        # "null": a page that hides where it is from; this one never does.
        return origin != "null" and host(origin) in [host(self.headers[h]) for h in ("Host", "X-Forwarded-Host") if self.headers.get(h)]

    def _body(self, most: int) -> dict[str, Any]:
        length = self.headers.get("Content-Length") or ""
        if not re.fullmatch(r"[0-9]{1,9}", length) or int(length) > MAX_BODY:
            raise Bad("No length given, or too long.", status=413)
        body = self.rfile.read(int(length))         # also of a request that is refused: else its answer can get lost
        if not most:
            raise Bad("Sign in first.", status=401)
        if len(body) > most:                        # not looked into: what JSON says can take many times its length
            raise Bad("Too long.", status=413)
        try:
            given = json.loads(body or b"{}")
        except (ValueError, RecursionError) as err:
            raise Bad("Not JSON.") from err
        if not isinstance(given, dict):
            raise Bad("Not a JSON object.")
        return given

    def do_POST(self) -> None:
        try:
            refused = "Not from this page." if not self._from_here() else \
                "Open this page by its IP address or a name like nas or nas.local, or through an HTTPS proxy." \
                if public_name(self.headers.get("Origin") or "") else ""
            if refused:
                with contextlib.suppress(Bad):
                    self._body(0)                   # read, or the answer can get lost
                raise Bad(refused, status=403)
            what = self.path.removeprefix("/api/")
            self._act(what, self._body(MAX_BODY if self._signed_in() else MAX_OPEN if what in OPEN else 0))
        except Bad as err:
            self._json(err.status, {"error": str(err), "field": err.field})
        except (sync.ApiError, sync.ConfigError, OSError) as err:
            if isinstance(err, (ConnectionError, TimeoutError, ssl.SSLError)):
                raise
            self._json(500, {"error": sync.printable(err)})
        except Exception as err:  # noqa: BLE001 - last resort: said without its text, which can hold what was typed
            log(f"panel: unexpected {type(err).__name__} in {self.path[:60]!r}")
            self._json(500, {"error": f"Unexpected error ({type(err).__name__})."})

    def _still_in(self) -> None:
        if not self._signed_in():
            raise Bad("Sign in first.", status=401)

    def _act(self, what: str, given: dict[str, Any]) -> None:
        """Does what is asked for: without a sign-in only what is in OPEN. A sign-in can end while the body is on its way."""
        door = self.panel.door
        text = {k: v if isinstance(v := given.get(k), str) else "" for k in ("code", "password")}
        if what == "code":                          # forgotten, or the last one is over
            if not door.new_code():
                raise Bad("There is a code from the last minute in the log. Use that one." if door.codes else
                          "Wait a minute, then print a new one.", "code", 429)
            return self._json(200, {})
        if what == "password":
            return self._json(200, {"session": door.set_password(text["code"], text["password"], self.client_address[0])})
        if what == "signin":
            return self._json(200, {"session": door.sign_in(text["password"], self.client_address[0])})
        self._still_in()
        STILL_IN.set(self._still_in)
        if what == "signout":
            door.sign_out(self.headers[SESSION])
            return self._json(200, {})
        if what not in self.panel.actions:
            raise Bad("Not here.", status=404)
        if what.startswith("setup/") and CONFIG.exists():           # its answers tell what is set on the container
            raise Bad(SET_UP, status=409)
        return self._json(200, self.panel.actions[what](given) or {})


class Server(http.server.ThreadingHTTPServer):
    def __init__(self, port: int, context: ssl.SSLContext | None):
        self.context, self.free = context, threading.BoundedSemaphore(MAX_AT_ONCE)
        self.address_family = socket.AF_INET6 if socket.has_dualstack_ipv6() else socket.AF_INET
        super().__init__(("::" if self.address_family == socket.AF_INET6 else "0.0.0.0", port), Handler)

    def server_bind(self) -> None:
        if self.address_family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        socketserver.TCPServer.server_bind(self)        # HTTPServer's looks the name up, which can take long

    def get_request(self) -> tuple[Any, Any]:
        sock, addr = self.socket.accept()
        if self.context:
            sock = self.context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, addr

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self.free.acquire(blocking=False):
            return self.shutdown_request(request)
        try:
            super().process_request(request, client_address)
        except BaseException:                       # no thread to be had
            self.free.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.free.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        err = sys.exc_info()[1]
        if not isinstance(err, OSError):            # else a browser that hung up, or doesn't take the certificate
            log(f"panel: unexpected {type(err).__name__}")


def fingerprint(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def own_address() -> str:
    """This machine's address towards others; nothing is sent."""
    for family, towards in (socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1"):
        with contextlib.suppress(OSError), socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.connect((towards, 9))
            return str(sock.getsockname()[0]).partition("%")[0]
    return "127.0.0.1"


def certificate(door: Door) -> None:
    """Makes the certificate when there is none, or ours ends soon; someone's own is never touched."""
    def openssl(*args: str) -> bool:
        done = subprocess.run(["openssl", *args], stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=60)
        if done.returncode and done.stderr:
            log(f"panel: openssl: {done.stderr.decode(errors='replace').splitlines()[-1]}")
        return done.returncode == 0
    ours = CERT.exists() and door.store.get("certificate") == fingerprint(CERT)
    if ours and KEY.exists():
        try:
            load_pair()
        except OSError:                             # a key that doesn't fit is someone's own
            ours = False
    if (os.path.lexists(CERT) or os.path.lexists(KEY)) and not ours:       # a link to nowhere is someone's too
        if CERT.exists() and KEY.exists():
            return
        raise OSError("panel.crt and panel.key go together: one is missing in /config")
    if KEY.exists() and openssl("x509", "-in", str(CERT), "-noout", "-checkend", str(CERT_RENEW * 86400)):
        return
    with tempfile.TemporaryDirectory(prefix=UNDONE, dir=DIR) as tmp:
        crt, key = Path(tmp) / "crt", Path(tmp) / "key"
        host = re.sub(r"[^A-Za-z0-9.-]", "", socket.gethostname())[:63] or "localhost"
        if not openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256",
                       "-days", str(CERT_DAYS), "-subj", "/CN=unifi-opnsense-sync", "-addext",
                       f"subjectAltName=DNS:{host},IP:{own_address()}", "-keyout", str(key), "-out", str(crt)):
            raise OSError("openssl made no certificate")
        os.chmod(key, 0o600)
        for new in crt, key:                        # on disk before they count
            with open(new, "rb") as f:
                os.fsync(f.fileno())
        # In this order: cut short anywhere, there is no certificate or ours without its key, and the next start makes one.
        KEY.unlink(missing_ok=True)
        CERT.unlink(missing_ok=True)
        with door.lock:
            door.store["certificate"] = fingerprint(crt)
            door._save()
        os.replace(crt, CERT)
        os.replace(key, KEY)


def load_pair() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        context.load_cert_chain(CERT, KEY, password="")        # else it asks for one, and waits
    except ssl.SSLError as err:
        raise OSError(f"panel.crt and panel.key can't be used (they must fit, without a passphrase): {err}") from err
    return context


def html_page() -> tuple[bytes, str]:
    """The page, and the policy that lets only its own script run."""
    page = (HERE / "panel.html").read_bytes()
    script = page.partition(b"<script>")[2].partition(b"</script>")[0]
    digest = base64.b64encode(hashlib.sha256(script).digest()).decode()
    return page, (f"default-src 'none'; script-src 'sha256-{digest}'; style-src 'unsafe-inline'; connect-src 'self'; "
                  "img-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")


def main(argv: list[str]) -> int:
    """0: no longer wanted; 143: stopped; 1: it can't go on. With --wanted: 0 when it is wanted, 1 when not; --say after it,
    at the container's start: a PANEL that counts for nothing is told, else nothing says why there is no page."""
    if argv[:1] == ["--wanted"]:
        asked = wanted()
        if not asked and "--say" in argv and variable("PANEL").strip() and switched("PANEL") is None:
            log("panel: PANEL must be on or off: ignored")
        return 0 if asked else 1
    os.umask(0o077)
    for left in DIR.glob(UNDONE + "*"):             # of one that was cut short
        if left.is_dir():
            shutil.rmtree(left, ignore_errors=True)
        else:
            with contextlib.suppress(OSError):
                left.unlink()
    port = variable("PANEL_PORT").strip() or "8443"
    if not port.isdecimal() or not 0 < int(port) < 65536:
        log("panel: PANEL_PORT must be a port number")
        return 1
    for name in "PANEL", "PANEL_HTTP":
        if variable(name).strip() and switched(name) is None:
            log(f"panel: {name} must be on or off: ignored")
    try:
        env_checked()
    except Bad as err:
        log(f"panel: {err}")
    panel = Panel()
    context = None
    try:
        if not switched("PANEL_HTTP"):
            try:
                certificate(panel.door)
            except (OSError, subprocess.SubprocessError) as err:
                if not (CERT.exists() and KEY.exists()):
                    raise
                log(f"panel: certificate not changed: {err}")
            context = load_pair()
        Handler.panel = panel
        Handler.page, Handler.policy = html_page()
        Handler.icon = (HERE / "panel.svg").read_bytes()
        try:
            server = Server(int(port), context)
        except OSError as err:
            raise OSError(f"port {port} (PANEL_PORT): {err}") from err
    except (OSError, subprocess.SubprocessError) as err:
        log(f"panel: it can't start: {err}")
        return 1
    host = own_address()
    url = f"http{'s' if context else ''}://{f'[{host}]' if ':' in host else host}:{port}"
    if not CONFIG.exists():
        log("No config.toml in /config yet. Set it up in the panel, or with: /app/entrypoint.sh --setup")
    log(f"Panel: {url} (or this host's address, where the container's port is published)")
    if not panel.door.has_password:
        panel.door.new_code()
    stopped: list[int] = []

    def stop(signum: int, frame: Any) -> None:
        stopped.append(signum)
        threading.Thread(target=panel.runner.stop, daemon=True).start()
    for sig in signal.SIGTERM, signal.SIGINT:
        signal.signal(sig, stop)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    if context:
        threading.Thread(target=keep_certificate, args=(panel, server), daemon=True).start()
    panel.runner.loop()
    server.shutdown()
    server.server_close()
    if not stopped:
        log("The panel is off: PANEL=off, or a config.toml and no password (PANEL=on: on again)")
    if stopped:                                     # what a request's thread is at: they aren't waited for
        with panel.runner.one:                      # a check's run got the TERM too: its sign-out, its copy of config.toml
            pass
    with WRITING:                                   # a save writes both its files
        return 143 if stopped else 0


def keep_certificate(panel: Panel, server: Server) -> None:
    """Takes a new certificate without a restart: ours renewed, or one put in its place."""
    seen = fingerprint(CERT)
    while not panel.runner.stopping.wait(3600):
        try:
            certificate(panel.door)
            now = fingerprint(CERT)
            if now != seen:
                # A new one: in the one in use, a key of another kind would go beside ours, which would still be served.
                context = load_pair()
                server.context, seen = context, now
        except (OSError, subprocess.SubprocessError) as err:
            log(f"panel: certificate not changed: {err}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
