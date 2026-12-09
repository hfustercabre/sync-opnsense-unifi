#!/usr/bin/env python3
"""unifi-opnsense-sync: keeps OPNsense and a UniFi Network server in step.

Independent jobs, each can be switched off in the config:

  vlans    OPNsense -> UniFi     Every VLAN on OPNsense's LAN card gets a matching
                                 "Third-party Gateway" network in UniFi (same VLAN
                                 number and name), so Wi-Fi names and switch ports
                                 can be put on it. Optional DHCP Guarding: only
                                 OPNsense may hand out addresses on it.
  names    OPNsense -> UniFi     (default, names.direction = "opnsense_to_unifi")
                                 Every Dnsmasq Hosts entry (reservation) in
                                 OPNsense gives its name to that device (by MAC
                                 address) in UniFi's client list. OPNsense owns
                                 the names; UniFi names are never cleared.
           UniFi -> OPNsense     (names.direction = "unifi_to_opnsense", the old
                                 direction, kept for a future two-way mode)
  aliases  UniFi -> OPNsense     #tags in a UniFi client's note (e.g. "#cam #iot")
                                 become OPNsense firewall aliases of type MAC.
                                 Off unless switched on.

UniFi has two APIs and the script uses both:
  official  /proxy/network/integration/v1 (documented, API key): networks.
  classic   /proxy/network/api/s/<site>  (what the web page uses): client names,
            notes. Signs in with the same API key, or with a local admin
            username + password when no key is set (or the key is refused).

Safe by default: without --apply it only prints what it would change. It only
edits objects it created or that it is told to own, never deletes UniFi
networks or clears UniFi names, and stops when a source returns nothing.
Optional alerts: an ntfy message when a run fails, a healthchecks.io ping
after every run.

Setting up: --setup asks for the addresses and keys, tests each sign-in, and
writes config.toml and sync.env (the secrets); --check tests the sign-ins and
privileges at any time; --env-file reads sync.env (KEY=value lines).

Standard library only (Python 3.11+), so it runs anywhere.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import getpass
import http.client
import http.cookiejar
import io
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import stat
import sys
import tomllib
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

__version__ = "0.1.2"                 # set by each release commit

HOST_MARK = "unifi-sync:"          # dnsmasq host descr = "unifi-sync:<mac>" (unifi_to_opnsense only)
ALIAS_MARK = "managed by unifi-sync"
SKIP_TAG = "#nounifi"              # in an OPNsense Hosts description: don't copy this name to UniFi
TAG_RE = re.compile(r"#([A-Za-z0-9_]+)")
# OPNsense's alias names (core, Firewall/FieldTypes/AliasNameField.php): a letter or one
# underscore first, then letters, digits and underscores, at most 31 characters.
ALIAS_NAME_RE = re.compile(r"[a-zA-Z]|([_a-zA-Z][a-zA-Z0-9]|[a-zA-Z][_a-zA-Z0-9])[_a-zA-Z0-9]{0,29}")
# pf keywords OPNsense reserves (AliasNameField.php $reservedWords, those an alias name can
# match); it also refuses service and protocol names (getservbyname, getprotobyname).
PF_RESERVED = frozenset({
    "all", "altq", "anchor", "antispoof", "any", "bandwidth", "binat", "bitmask", "block", "buckets", "cbq",
    "code", "codelq", "debug", "dnpipe", "dnqueue", "drop", "ether", "fairq", "fastroute", "file",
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
JOBS = ("vlans", "names", "aliases")
DEFAULT_JOBS = ",".join(JOBS)
# Optional config sections: each a table when present (check_config).
SECTIONS = ("vlans", "names", "aliases", "alerts")
# Secrets written in the config: control characters refused, as in env: values (check_config).
SECRET_KEYS = (("opnsense", "key"), ("opnsense", "secret"), ("unifi", "api_key"), ("unifi", "username"),
               ("unifi", "password"), ("alerts", "ntfy_token"))
# Config keys that must have one type (check_config).
TYPED_KEYS = (("vlans", "enabled", bool), ("names", "enabled", bool), ("aliases", "enabled", bool),
              ("vlans", "parents", list), ("vlans", "exclude_tags", list), ("vlans", "rename", bool),
              ("names", "create_missing", bool), ("names", "reserve_ip", bool), ("names", "prune", bool))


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
    """'Héctor's iPhone 15' -> 'hectors-iphone-15' (RFC 1123 label, max 63 chars)."""
    ascii_name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    ascii_name = ascii_name.lower().replace("'", "")
    label = re.sub(r"[^a-z0-9]+", "-", ascii_name).strip("-")
    return label[:63].rstrip("-")


def tags_of(note: str | None) -> list[str]:
    return sorted({t.lower() for t in TAG_RE.findall(note or "")})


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


def resolve_secret(value: Any) -> Any:
    """Config values of the form 'env:NAME' are read from the environment."""
    if isinstance(value, str) and value.startswith("env:"):
        name = value[4:]
        if name not in os.environ:
            raise ConfigError(f"config refers to environment variable {name}, which is not set")
        if CONTROL_RE.search(os.environ[name]):
            # http.client would refuse it and put the whole value in the error text and the alert.
            raise ConfigError(f"environment variable {name} holds a line break or control character")
        return os.environ[name]
    return value


@dataclass
class Action:
    job: str            # vlans | names | aliases
    op: str             # create | update | delete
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


# The keys and passwords sent to OPNsense and UniFi: an error that quotes their answer hides them.
# Short ones are left: they would hide ordinary words.
SENT_SECRETS: set[str] = set()


def sent_secret(*values: Any) -> None:
    SENT_SECRETS.update(v for v in values if isinstance(v, str) and len(v) >= 8)


def hide_sent(text: str) -> str:
    """TEXT with the sent secrets as ***, also as a quoted dict or JSON shows them (a \\ doubled)."""
    for secret in sorted(SENT_SECRETS, key=len, reverse=True):
        for form in (secret, repr(secret)[1:-1], json.dumps(secret)[1:-1]):
            text = text.replace(form, "***")
    return text


def server_text(value: Any) -> str:
    """A server's answer for a message: secrets hidden first, then cut (a cut one would keep its start)."""
    return hide_sent(str(value))[:200]


class ApiError(RuntimeError):
    def __init__(self, msg: str, status: int | None = None):
        super().__init__(printable(hide_sent(str(msg))))    # server text: it goes to the log and the alerts
        self.status = status      # HTTP status of the answer; None = no answer


class LoginError(ApiError):
    """The UniFi username/password sign-in was refused."""


class ConfigError(RuntimeError):
    pass


class Redirected(ApiError):
    """The server answered a redirect, which Http does not follow."""

    def __init__(self, msg: str, status: int, location: str):
        super().__init__(msg, status)
        self.location = location


# --------------------------------------------------------------------------- HTTP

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
        elif isinstance(verify_tls, str):
            try:
                ctx = ssl.create_default_context(cafile=verify_tls)
            except OSError as err:                  # ssl.SSLError too: not a PEM file
                raise ConfigError(f"verify_tls: cannot read CA file {verify_tls}: {err.strerror or err}") from err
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

    def request(self, method: str, path: str, body: Any = None,
                headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], Any]:
        data = None
        hdrs = dict(self.headers)
        if headers:
            hdrs.update(headers)
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        try:
            req = urllib.request.Request(self.base + path, data=data, method=method, headers=hdrs)
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read()
                status, resp_headers = resp.status, {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as err:
            with err:                                   # an error is a response: read, then close
                raw = err.read()
                status, resp_headers = err.code, {k.lower(): v for k, v in err.headers.items()}
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as err:
            # ValueError: a URL urllib can't use; HTTPException: a bad port, a cut-off answer.
            raise ApiError(f"{method} {self.base}{path}: cannot connect: {server_text(err)}") from err
        if 300 <= status < 400:
            raise Redirected(f"{method} {self.base}{path}: HTTP {status}, redirect to "
                             f"{server_text(resp_headers.get('location'))} not followed: use the final address as url",
                             status,
                             resp_headers.get("location") or "")
        try:
            parsed = json.loads(raw) if raw else None
        except ValueError:                              # not JSON, or not UTF-8
            parsed = raw.decode(errors="replace")
        return status, resp_headers, parsed


# --------------------------------------------------------------------------- OPNsense

class OPNsense:
    """Thin client for the OPNsense REST API (System > Access > Users > API keys)."""

    def __init__(self, url: str, key: str, secret: str, verify_tls: bool | str = True):
        self.http = Http(url, verify_tls)
        token = base64.b64encode(f"{key}:{secret}".encode()).decode()
        self.http.headers["Authorization"] = f"Basic {token}"
        sent_secret(key, secret, token)

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        status, _, data = self.http.request(method, "/api/" + path.lstrip("/"), body)
        if status >= 400:
            raise ApiError(f"OPNsense {method} {path}: HTTP {status}: {server_text(data)}", status)
        if isinstance(data, dict) and data.get("result") == "failed":
            raise ApiError(f"OPNsense {method} {path} failed: {server_text(data.get('validations') or data)}")
        return data

    def _search(self, path: str) -> list[dict[str, Any]]:
        data = self._call("POST", path, {"current": 1, "rowCount": -1, "searchPhrase": ""})
        if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
            raise ApiError(f"OPNsense POST {path}: unexpected answer {server_text(data)}")
        return data["rows"]

    # VLANs (Interfaces > Devices > VLAN)
    def vlans(self) -> list[dict[str, Any]]:
        return self._search("interfaces/vlan_settings/search_item")

    # Dnsmasq DHCP leases and hosts (Services > Dnsmasq DNS & DHCP)
    def leases(self) -> list[dict[str, Any]]:
        data = self._call("GET", "dnsmasq/leases/search?current=1&rowCount=-1")
        return (data or {}).get("rows", [])

    def hosts(self) -> list[dict[str, Any]]:
        return self._search("dnsmasq/settings/search_host")

    def host_template(self) -> dict[str, Any]:
        data = self._call("GET", "dnsmasq/settings/get_host")
        host = data.get("host") if isinstance(data, dict) else None
        return host if isinstance(host, dict) else {}

    def add_host(self, host: dict[str, Any]) -> None:
        self._call("POST", "dnsmasq/settings/add_host", {"host": host})

    def set_host(self, uuid: str, host: dict[str, Any]) -> None:
        self._call("POST", f"dnsmasq/settings/set_host/{uuid}", {"host": host})

    def del_host(self, uuid: str) -> None:
        self._call("POST", f"dnsmasq/settings/del_host/{uuid}", {})

    def _reconfigure(self, path: str, messages_warn: bool = False) -> None:
        # Both answer {"status": "ok"}. Dnsmasq's, for a service that fails to start or reload:
        # HTTP 200 {"status": "failed", "status_msg": ...} (core, Base/ApiMutableServiceControllerBase.php
        # reconfigureAction). The aliases' throws a UserException, {"errorMessage": ...}, when
        # "filter refresh_aliases" reports messages (Firewall/Api/AliasController.php reconfigureAction).
        status, _, data = self.http.request("POST", "/api/" + path, {})
        if messages_warn and isinstance(data, dict) and data.get("errorMessage") and data.get("errorTitle"):
            # A UserException (only it has a title, api.php error_output): messages about any alias,
            # also ones made by hand; the changes are already saved. A PHP error is a failed reload.
            print(f"warning: OPNsense alias reload: {printable(server_text(data['errorMessage']))}", file=sys.stderr)
            return
        if status >= 400:
            raise ApiError(f"OPNsense POST {path}: HTTP {status}: {server_text(data)}", status)
        if not isinstance(data, dict) or str(data.get("status", "")).lower() != "ok":
            msg = data.get("status_msg") if isinstance(data, dict) else None
            raise ApiError(f"OPNsense POST {path} failed: {server_text(msg or data)}")

    def apply_dnsmasq(self) -> None:
        self._reconfigure("dnsmasq/service/reconfigure")

    # Firewall aliases (Firewall > Aliases)
    def aliases(self) -> list[dict[str, Any]]:
        return self._search("firewall/alias/search_item")

    def add_alias(self, alias: dict[str, Any]) -> None:
        self._call("POST", "firewall/alias/add_item", {"alias": alias})

    def set_alias(self, uuid: str, alias: dict[str, Any]) -> None:
        self._call("POST", f"firewall/alias/set_item/{uuid}", {"alias": alias})

    def apply_aliases(self) -> None:
        self._reconfigure("firewall/alias/reconfigure", messages_warn=True)


# --------------------------------------------------------------------------- UniFi

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Turns every redirect into an HTTPError instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


SELF_HOSTED_MARK = re.compile(rb"<base\s+href=[\"']/manage/[\"']", re.IGNORECASE)


class UniFiClassic:
    """The UniFi Network 'classic' API (the one the web page uses; undocumented).

    With an API key (UniFi OS Server or console): header X-API-KEY, paths
    /proxy/network/api/s/<site>/... . Without a key: a local admin login, on
    UniFi OS (/api/auth/login) or a legacy self-hosted Network Application
    (https://host:8443, /api/login, no /proxy/network prefix).
    """

    def __init__(self, url: str, site: str = "default", api_key: str | None = None,
                 username: str | None = None, password: str | None = None,
                 unifi_os: bool | str = "auto", verify_tls: bool | str = True):
        self.http = Http(url, verify_tls)
        self.site = site
        self.api_key = api_key or None
        self.username, self.password = username, password
        sent_secret(api_key, password)
        self.logged_in = False
        if self.api_key:
            self.unifi_os = True          # API keys only exist on UniFi OS
            self.http.headers["X-API-KEY"] = self.api_key
        else:
            self.unifi_os = self._detect_unifi_os() if unifi_os == "auto" else bool(unifi_os)
        self.prefix = "/proxy/network" if self.unifi_os else ""

    def _detect_unifi_os(self) -> bool:
        # UniFi OS answers its root with 200; the self-hosted app redirects to /manage.
        # A separate opener that does not follow redirects: build_opener() adds the default
        # redirect handler back unless it is given one, so it gets one that refuses.
        handlers: list[Any] = [_NoRedirect()]
        if self.http.ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self.http.ctx))
        no_redirect = urllib.request.build_opener(*handlers)
        try:
            with no_redirect.open(urllib.request.Request(self.http.base + "/"), timeout=10) as r:
                # While it starts, the self-hosted app answers every path with a status page
                # (200) under /manage/; UniFi OS's page has no such marker (as aiounifi checks).
                return r.status == 200 and not SELF_HOSTED_MARK.search(r.read(65536))
        except urllib.error.HTTPError as err:
            err.close()
            return False
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as err:
            raise ApiError(f"UniFi {self.http.base}: cannot connect: {server_text(err)}") from err

    def can_login(self) -> bool:
        return bool(self.username and self.password)

    def login(self) -> None:
        if not self.can_login():
            raise ConfigError("UniFi: no api_key and no username/password in the config")
        self.http.headers.pop("X-API-KEY", None)
        path = "/api/auth/login" if self.unifi_os else "/api/login"
        status, headers, data = self.http.request(
            "POST", path, {"username": self.username, "password": self.password, "remember": True})
        if status >= 400:
            raise LoginError(f"UniFi login failed: HTTP {status}: {server_text(data)}", status)
        token = headers.get("x-csrf-token") or headers.get("x-updated-csrf-token")
        if not token:
            token = next((c.value for c in self.http.cookies if c.name == "csrf_token"), None)
        if token:
            self.http.headers["X-CSRF-Token"] = token
        self.logged_in = True

    def _call(self, method: str, path: str, body: Any = None) -> list[dict[str, Any]]:
        if not self.api_key and not self.logged_in:
            self.login()
        full = f"{self.prefix}/api/s/{self.site}/{path.lstrip('/')}"
        status, headers, data = self.http.request(method, full, body)
        if status in (401, 403) and self.api_key and not self.logged_in and self.can_login():
            # The API key was refused on the classic API: fall back to the local admin login.
            print(f"note: UniFi classic API refused the API key (HTTP {status}); using the username/password login")
            self.api_key = None
            self.login()
            status, headers, data = self.http.request(method, full, body)
        new_token = headers.get("x-updated-csrf-token")
        if new_token:
            self.http.headers["X-CSRF-Token"] = new_token
        if status >= 400 or not isinstance(data, dict) or data.get("meta", {}).get("rc") != "ok":
            hint = ""
            if status in (401, 403) and self.api_key:
                hint = " (the API key was refused here; add a local admin username/password to the config)"
            raise ApiError(f"UniFi {method} {path}: HTTP {status}: {server_text(data)}{hint}", status)
        return data.get("data", [])

    # Networks (Settings > Networks)
    def networks(self) -> list[dict[str, Any]]:
        return [normalize_classic_network(n) for n in self._call("GET", "rest/networkconf")]

    def create_network(self, name: str, vlan: int, dhcp_guard: list[str] | None) -> None:
        self._call("POST", "rest/networkconf", {"name": name, "purpose": "vlan-only", "vlan_enabled": True,
                                                "vlan": vlan, "enabled": True})

    def update_network(self, net: dict[str, Any], name: str, dhcp_guard: list[str] | None) -> None:
        # The server rejects partial payloads here; send the whole object back.
        self._call("PUT", f"rest/networkconf/{net['id']}", dict(net["raw"], name=name))

    # Clients (Client Devices)
    def known_clients(self) -> list[dict[str, Any]]:
        # Every client the server has ever seen, with the name/note you set.
        return self._call("GET", "rest/user")

    def usergroups(self) -> list[dict[str, Any]]:
        return self._call("GET", "list/usergroup")

    def set_client_name(self, client_id: str, name: str) -> None:
        self._call("POST", f"upd/user/{client_id}", {"name": name})

    def create_client(self, mac: str, usergroup_id: str, name: str) -> None:
        self._call("POST", "group/user",
                   {"objects": [{"data": {"mac": mac, "usergroup_id": usergroup_id, "name": name}}]})


class UniFiOfficial:
    """The official UniFi Network API (Settings > Control Plane > Integrations > API key).

    Documented by Ubiquiti; base path /proxy/network/integration/v1. Used here for
    networks only: it can't name clients or change switch ports.
    """

    PAGE = 200

    def __init__(self, url: str, api_key: str, site: str = "default", verify_tls: bool | str = True):
        self.http = Http(url, verify_tls)
        self.http.headers["X-API-KEY"] = api_key
        sent_secret(api_key)
        self.base = "/proxy/network/integration/v1"
        self.site_ref = site
        self._site_id: str | None = None

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        status, _, data = self.http.request(method, f"{self.base}/{path.lstrip('/')}", body)
        if status >= 400:
            msg = data.get("message") if isinstance(data, dict) else data
            raise ApiError(f"UniFi official API {method} {path}: HTTP {status}: {server_text(msg)}", status)
        return data

    def _paged(self, path: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        offset = 0
        while True:
            sep = "&" if "?" in path else "?"
            page = self._call("GET", f"{path}{sep}offset={offset}&limit={self.PAGE}")
            if not isinstance(page, dict) or not isinstance(page.get("data"), list):
                raise ApiError(f"UniFi official API GET {path}: unexpected answer {server_text(page)}")
            rows += page["data"]
            offset += len(page["data"])
            if not page["data"] or offset >= int(page.get("totalCount", offset)):
                return rows

    def site_id(self) -> str:
        if self._site_id is None:
            sites = self._paged("sites")
            match = find_site(sites, self.site_ref)
            if match is None:
                raise ApiError(f"UniFi official API: no site '{self.site_ref}'; found: {site_names(sites)}")
            self._site_id = match["id"]
        return self._site_id

    def networks(self) -> list[dict[str, Any]]:
        out = []
        for n in self._paged(f"sites/{self.site_id()}/networks"):
            if n.get("management") == "UNMANAGED":
                # The list leaves out DHCP Guarding; read the details of the networks we may manage.
                n = self._call("GET", f"sites/{self.site_id()}/networks/{n['id']}") or n
            out.append(normalize_official_network(n))
        return out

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
        self._call("PUT", f"sites/{self.site_id()}/networks/{net['id']}",
                   self._body(name, net["vlan"], bool(net["raw"].get("enabled", True)), guard))


def find_site(sites: list[dict[str, Any]], ref: str) -> dict[str, Any] | None:
    """The site whose short name (internalReference), id or name is ref."""
    return next((s for s in sites if ref in (s.get("internalReference"), s.get("id"), s.get("name"))), None)


def site_names(sites: list[dict[str, Any]]) -> str:
    return (", ".join(f"{s.get('name')} ({s.get('internalReference')})" for s in sites) or "none")[:200]


def normalize_classic_network(n: dict[str, Any]) -> dict[str, Any]:
    vlan = None
    if n.get("vlan_enabled") and str(n.get("vlan", "")).strip().isdigit():
        vlan = int(n["vlan"])
    return {"id": n.get("_id", ""), "name": n.get("name", ""), "vlan": vlan,
            "third_party": n.get("purpose") == "vlan-only", "dhcp_guard": None, "raw": n}


def normalize_official_network(n: dict[str, Any]) -> dict[str, Any]:
    raw_vlan = n.get("vlanId")
    vlan: int | None = None
    if isinstance(raw_vlan, int):
        vlan = int(raw_vlan)
    elif str(raw_vlan or "").isdigit():
        vlan = int(str(raw_vlan))
    guard = (n.get("dhcpGuarding") or {}).get("trustedDhcpServerIpAddresses")
    return {"id": n.get("id", ""), "name": n.get("name", ""),
            "vlan": vlan,
            "third_party": n.get("management") == "UNMANAGED",
            "dhcp_guard": sorted(guard) if guard else [], "raw": n}


# --------------------------------------------------------------------------- planning (pure)

def dhcp_guard_for(template: str | list | None, tag: int) -> list[str] | None:
    """'10.20.{vlan}.1' -> ['10.20.40.1'] for VLAN 40. None = leave DHCP Guarding alone."""
    if not template:
        return None
    templates = template if isinstance(template, list) else [template]
    return sorted(t.replace("{vlan}", str(tag)) for t in templates)


def plan_vlans(opn_vlans: list[dict], unifi_nets: list[dict], cfg: dict,
               supports_guard: bool = True) -> Plan:
    """unifi_nets are normalized networks (normalize_*_network)."""
    plan = Plan()
    parents = set(cfg.get("parents", []))
    exclude = {int(t) for t in cfg.get("exclude_tags", [])}
    rename = cfg.get("rename", True)
    guard_tmpl = cfg.get("dhcp_guard") or None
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
    for v in opn_vlans:
        tag = int(v.get("tag") or 0)
        if tag and tag not in exclude and (not parents or v.get("if") in parents):
            cards.setdefault(tag, set()).add(str(v.get("if") or ""))
    # One tag on two cards would be two UniFi networks with one VLAN number: neither is synced.
    shared = {t for t, c in cards.items() if len(c) > 1}
    for tag in sorted(shared):
        plan.notes.append(f"VLAN {tag} is on two cards ({', '.join(sorted(cards[tag]))}); skipped")
    wanted_tags = set(shared)        # no "no matching OPNsense VLAN" note for them
    for v in sorted(opn_vlans, key=lambda r: int(r.get("tag") or 0)):
        tag = int(v.get("tag") or 0)
        if not tag or tag in exclude or (parents and v.get("if") not in parents) or tag in shared:
            continue
        wanted_tags.add(tag)
        if supports_guard and not 2 <= tag <= 4000:      # the official API's vlanId range
            plan.notes.append(f"VLAN {tag}: UniFi takes VLAN 2-4000; skipped (add it to vlans.exclude_tags)")
            continue
        name = (v.get("descr") or "").strip() or f"VLAN{tag}"
        guard = dhcp_guard_for(guard_tmpl, tag)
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
            if taken.get(name.lower(), existing.get("id")) != existing.get("id"):
                plan.notes.append(f"VLAN {tag}: not renaming '{existing.get('name')}' to '{name}', "
                                  "that name is already used by another UniFi network")
            else:
                taken[name.lower()] = existing.get("id", "")
                new_name = name
                changes.append(f"rename '{existing.get('name')}' -> '{name}'")
        if guard is not None and existing.get("dhcp_guard") != guard:
            changes.append(f"DHCP Guarding {', '.join(existing.get('dhcp_guard') or []) or 'off'} -> {', '.join(guard)}")
        if changes:
            plan.actions.append(Action("vlans", "update", f"UniFi: network VLAN {tag}: {'; '.join(changes)}",
                                       {"name": new_name, "vlan": tag, "dhcp_guard": guard, "net": existing},
                                       ref=existing.get("id")))

    for tag, net in sorted(by_tag.items()):
        if tag not in wanted_tags and net.get("third_party"):
            plan.notes.append(f"UniFi network '{net.get('name')}' (VLAN {tag}) has no matching OPNsense "
                              "VLAN. Left as is; delete it in UniFi if it is stale.")
    return plan


def default_usergroup(groups: list[dict]) -> str | None:
    for g in groups:
        if g.get("attr_hidden_id") == "Default" or g.get("name") == "Default":
            return g.get("_id")
    return groups[0].get("_id") if groups else None


def plan_names_to_unifi(hosts: list[dict], clients: list[dict], groups: list[dict], cfg: dict) -> Plan:
    """OPNsense owns the names: each Dnsmasq Hosts entry names its device(s) in UniFi."""
    plan = Plan()
    name_from = cfg.get("name_from", "host")
    if name_from not in ("host", "description"):
        raise ConfigError("names.name_from must be 'host' or 'description'")
    create_missing = cfg.get("create_missing", True)

    # 1. What OPNsense says each MAC address should be called.
    wanted: dict[str, str] = {}
    conflicts: set[str] = set()
    for h in hosts:
        descr = (h.get("descr") or "").strip()
        if SKIP_TAG in descr.lower():
            continue
        name = (h.get("host") or "").strip()
        if name_from == "description" and descr and not descr.startswith(HOST_MARK):
            name = descr
        name = name.strip()
        if not name:
            continue
        for mac in (norm_mac(m) for m in split_multi(h.get("hwaddr"))):
            if not mac:
                continue
            if mac in wanted and wanted[mac] != name:
                conflicts.add(mac)
            wanted.setdefault(mac, name)
    for mac in sorted(conflicts):
        plan.notes.append(f"{mac}: several OPNsense Hosts entries with different names; skipped until only one "
                          "name is left")
        wanted.pop(mac, None)

    # 2. Compare with UniFi's client list.
    by_mac: dict[str, dict] = {}
    for client in clients:
        mac = norm_mac(client.get("mac"))
        if mac:
            by_mac.setdefault(mac, client)
    group_id = default_usergroup(groups) if create_missing else None

    for mac, name in sorted(wanted.items()):
        c = by_mac.get(mac)
        if c is None:
            if not create_missing:
                plan.notes.append(f"{name} ({mac}): not seen by UniFi yet; named once it shows up")
            elif not group_id:
                plan.notes.append(f"{name} ({mac}): not seen by UniFi yet and no client group found to add it to")
            else:
                plan.actions.append(Action("names", "create",
                                           f"UniFi: add client {mac} named '{name}' (not seen yet)",
                                           {"mac": mac, "name": name, "usergroup_id": group_id}))
            continue
        current = (c.get("name") or "").strip()
        if current != name:
            was = f"'{current}'" if current else "no name"
            plan.actions.append(Action("names", "update", f"UniFi: name {mac} '{name}' (was {was})",
                                       {"name": name}, ref=c.get("_id")))
    return plan


def plan_names_to_opnsense(clients: list[dict], leases: list[dict], hosts: list[dict], cfg: dict) -> Plan:
    """The old direction: UniFi names -> OPNsense Dnsmasq Hosts entries on the device's current lease.

    Kept for a future two-way mode. With static DHCP ranges an unknown device has no
    lease, so on its own this direction can't add new devices.
    """
    plan = Plan()
    domain = cfg.get("domain", "")
    reserve = cfg.get("reserve_ip", True)
    require_tag = (cfg.get("require_tag") or "").lstrip("#").lower()
    prune = cfg.get("prune", True)

    lease_ip = {}
    for row in leases:
        mac = norm_mac(row.get("hwaddr") or row.get("mac"))
        ip = row.get("address") or row.get("ip")
        if mac and ip and ":" not in ip:       # IPv4 only
            lease_ip[mac] = ip

    managed: dict[str, dict] = {}
    manual_macs: set[str] = set()
    used_names: set[str] = set()
    for h in hosts:
        descr = h.get("descr") or ""
        if descr.startswith(HOST_MARK):
            managed[norm_mac(descr[len(HOST_MARK):])] = h
        else:
            manual_macs.update(norm_mac(m) for m in split_multi(h.get("hwaddr")))
            if h.get("host"):
                used_names.add(h["host"].lower())

    desired: dict[str, dict] = {}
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
        host = slug_hostname(name)
        if not host:
            plan.notes.append(f"{name} ({mac}): skipped, name has no usable characters for a hostname")
            continue
        if host in used_names:
            host = f"{host[:58]}-{mac.replace(':', '')[-4:]}"
        used_names.add(host)

        ip = (c.get("fixed_ip") if c.get("use_fixedip") else None) or lease_ip.get(mac)
        if not ip and mac in managed:
            ip = next(iter(split_multi(managed[mac].get("ip"))), None)   # keep last known IP
        if not ip:
            plan.notes.append(f"{name} ({mac}): no DHCP lease in OPNsense yet, will add it once it has one")
            continue
        desired[mac] = {"host": host, "domain": domain, "ip": ip,
                        "hwaddr": mac if reserve else "", "descr": f"{HOST_MARK}{mac}"}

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

    if prune:
        for mac, have in managed.items():
            if mac not in desired:
                plan.actions.append(Action("names", "delete",
                                           f"OPNsense: remove {have.get('host')} ({mac}), no longer named/tagged in UniFi",
                                           ref=have.get("uuid")))
    return plan


# Backwards-compatible name for the old planner.
plan_names = plan_names_to_opnsense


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
    prefix = cfg.get("prefix", "unifi_")
    skip = {"nodns", (cfg.get("ignore_tag") or "").lstrip("#").lower()}

    members: dict[str, set[str]] = {}
    for c in clients:
        mac = norm_mac(c.get("mac"))
        for t in tags_of(c.get("note")):
            if mac and t not in skip:
                members.setdefault(t, set()).add(mac)

    by_name = {a.get("name", ""): a for a in aliases}
    desired_names: dict[str, str] = {}
    for tag, macs in sorted(members.items()):
        name = (prefix + tag)[:31]
        if not ALIAS_NAME_RE.fullmatch(name):
            plan.notes.append(f"#{tag}: '{name}' is not a name OPNsense accepts for an alias; skipped")
            continue
        if alias_name_reserved(name):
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
            plan.actions.append(Action("aliases", "update", f"OPNsense: empty MAC alias {a['name']} (tag no longer used)",
                                       payload, ref=a.get("uuid")))
    return plan


# --------------------------------------------------------------------------- apply

def _ref(a: Action) -> str:
    """The id of the object an update or delete changes; an answer without one is refused."""
    if not a.ref:
        raise ApiError(f"{a.summary}: the server gave this object no id; not changed")
    return a.ref


def apply(plan: Plan, opn: OPNsense, classic: UniFiClassic, nets_api: Any, direction: str) -> None:
    touched = set()
    first: BaseException | None = None
    errors: list[str] = []
    late_term: list[int] = []            # a SIGTERM that came during the reloads, held until both ran
    held = None
    try:
        for a in plan.actions:
            print(f"  applying: {printable(a.summary)}")
            if a.job == "vlans":
                if a.op == "create":
                    nets_api.create_network(a.payload["name"], a.payload["vlan"], a.payload.get("dhcp_guard"))
                elif a.op == "update":
                    nets_api.update_network(a.payload["net"], a.payload["name"], a.payload.get("dhcp_guard"))
            elif a.job == "names" and direction == "opnsense_to_unifi":
                if a.op == "create":
                    classic.create_client(a.payload["mac"], a.payload["usergroup_id"], a.payload["name"])
                elif a.op == "update":
                    classic.set_client_name(_ref(a), a.payload["name"])
            elif a.job == "names":
                ref = _ref(a) if a.op != "create" else ""
                touched.add("dnsmasq")       # before the write: OPNsense may save it and the answer be lost
                if a.op == "create":
                    opn.add_host(a.payload)
                elif a.op == "update":
                    opn.set_host(ref, a.payload)
                elif a.op == "delete":
                    opn.del_host(ref)
            elif a.job == "aliases":
                ref = _ref(a) if a.op != "create" else ""
                touched.add("aliases")
                if a.op == "create":
                    opn.add_alias(a.payload)
                else:
                    opn.set_alias(ref, a.payload)
    except BaseException as exc:
        first = exc
        raise
    finally:
        # Also when a later change failed: OPNsense has already saved the earlier ones, and
        # the next run sees nothing left to do for them, so it would never make them live.
        try:
            try:
                if touched and signal.getsignal(signal.SIGTERM) is _on_sigterm:
                    held = signal.signal(signal.SIGTERM, lambda signum, frame: late_term.append(signum))
            except Terminated:           # it came just before the hold handler was in place
                late_term.append(signal.SIGTERM)
            for job, reload, done in (("dnsmasq", opn.apply_dnsmasq, "applied Dnsmasq changes"),
                                      ("aliases", opn.apply_aliases, "reloaded firewall aliases")):
                if job in touched:
                    try:
                        reload()
                        print(f"  {done}")
                    except ApiError as reload_err:
                        errors.append(str(reload_err))
        finally:
            if held is not None:            # after a held one, a second must not replace its text
                signal.signal(signal.SIGTERM, signal.SIG_IGN if late_term else held)
        if (late_term and (first is None or isinstance(first, ApiError))) or isinstance(first, Terminated):
            # Stopped by SIGTERM: say so, with what failed before or after it.
            raise Terminated("; then ".join(([str(first)] if isinstance(first, ApiError) else []) + errors))
        if errors and (first is None or isinstance(first, ApiError)):
            # One error that names the failed change too, not only the reload after it.
            raise ApiError("; then ".join(([str(first)] if first is not None else []) + errors)) from first
        for e in errors:                 # Ctrl-C or a bug: it goes on; the reload errors are printed
            print(f"error: {e}", file=sys.stderr)


# --------------------------------------------------------------------------- alerts

def send_alerts(cfg: dict, ok: bool, message: str) -> None:
    """healthchecks.io ping after every run (…/fail when it failed); ntfy message on failure."""
    a = cfg.get("alerts")
    if not isinstance(a, dict):
        return
    message = printable(message)
    urls: dict[str, str | None] = {}
    for key, name in (("healthchecks_url", "healthchecks"), ("ntfy_url", "ntfy")):
        try:                                                    # each on its own: one bad, the other goes
            value = resolve_secret(a.get(key))
        except ConfigError as err:                              # names the variable, not its value
            print(f"warning: {name} alert not sent: {err}", file=sys.stderr)
            value = None
        if value and not isinstance(value, str):                # false or empty: turned off
            print(f"warning: {name} alert not sent: alerts.{key} must be text", file=sys.stderr)
        urls[key] = value if isinstance(value, str) else None
    hc, ntfy = urls["healthchecks_url"], urls["ntfy_url"]
    bad_token = None
    try:
        token = resolve_secret(a.get("ntfy_token"))
    except ConfigError as err:                                  # names the variable, not its value
        token, bad_token = None, str(err)
    else:
        if token and not isinstance(token, str):
            bad_token = "alerts.ntfy_token must be text"
        elif isinstance(token, str) and CONTROL_RE.search(token):  # written in the config: its error would show it
            bad_token = "alerts.ntfy_token holds a line break or control character"
        elif isinstance(token, str) and not token.isascii():    # http.client can't send it
            bad_token = "alerts.ntfy_token must be plain ASCII"
    if bad_token and ntfy and not ok:                           # the healthchecks ping still goes
        print(f"warning: ntfy alert not sent: {bad_token}", file=sys.stderr)
        ntfy = None
    if hc:
        _post(_alert_path(hc, "" if ok else "/fail"), message[:10000], {})
    if ntfy and not ok:
        headers = {"Title": "unifi-opnsense-sync failed", "Tags": "warning", "Priority": "high"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        _post(_alert_path(ntfy), message[:4000], headers)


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


def _post(url: str, text: str, headers: dict[str, str]) -> None:
    problem = alert_url_problem(url)
    if problem:                                     # never contacted, never quoted
        print(f"warning: alert not sent: its address {problem}", file=sys.stderr)
        return
    try:
        req = urllib.request.Request(url, data=text.encode(), method="POST", headers=headers)
        # Not followed: urllib would send the token to wherever the redirect points.
        with urllib.request.build_opener(_NoRedirect()).open(req, timeout=10) as resp:
            resp.read()
    except urllib.error.HTTPError as err:
        err.close()
        print(f"warning: alert to {_host(url)} failed: {printable(err)}", file=sys.stderr)
    except (http.client.InvalidURL, ValueError):     # its text quotes the URL
        print(f"warning: alert to {_host(url)} failed: its address isn't valid",
              file=sys.stderr)
    except (urllib.error.URLError, OSError, http.client.HTTPException) as err:
        print(f"warning: alert to {_host(url)} failed: {printable(err)}", file=sys.stderr)


# --------------------------------------------------------------------------- env file

ENV_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def read_env_file(path: str) -> dict[str, str]:
    """sync.env: KEY=value lines, '#' comments and blank lines skipped; value may be empty.
    One pair of matching quotes around a value is removed, as systemd and Compose do. Refused, so
    that a check fails where the real runs would: a byte-order mark (so the file reads the same
    everywhere) and 'export' (systemd ignores the line)."""
    values: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except UnicodeDecodeError as err:
        raise ConfigError(f"{path} is not UTF-8") from err
    if lines and lines[0].startswith("\ufeff"):
        raise ConfigError(f"{path} starts with a byte-order mark; save it without one")
    for n, line in enumerate(lines, 1):
        line = line.strip()
        if line.startswith("export "):
            raise ConfigError(f"{path}, line {n}: no 'export'; just KEY=value")
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or not ENV_KEY_RE.fullmatch(key):
            raise ConfigError(f"{path}, line {n}: expected KEY=value")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        values[key] = value
    return values


def load_env_file(path: str) -> None:
    """Puts the file's values into the environment; variables already set win."""
    for key, value in read_env_file(path).items():
        os.environ.setdefault(key, value)


# --------------------------------------------------------------------------- check

# job -> (OPNsense read probe, the privilege it needs as named on OPNsense's web page)
OPN_PROBES = {
    "vlans": ("interfaces/vlan_settings/search_item?current=1&rowCount=1", "Interfaces: VLAN"),
    "names": ("dnsmasq/settings/search_host?current=1&rowCount=1", "Services: Dnsmasq DNS/DHCP: Settings"),
    "aliases": ("firewall/alias/search_item?current=1&rowCount=1", "Firewall: Aliases"),
}
OPN_WHAT = {"vlans": "VLANs", "names": "Dnsmasq hosts", "aliases": "aliases"}
ALIAS_EDIT = "Firewall: Alias: Edit"


class Report:
    """Prints one line per check and remembers whether one failed."""

    def __init__(self) -> None:
        self.failed = False

    def ok(self, text: str) -> None:
        print(f"ok    {printable(text)}")          # the lines can hold names and versions from the servers

    def note(self, text: str) -> None:
        print(f"note  {printable(text)}")

    def fail(self, text: str, todo: str) -> None:
        print(f"FAIL  {printable(text)} -> {todo}")
        self.failed = True


def check(cfg: dict, jobs: list[str]) -> int:
    """Signs in and checks the privileges of the enabled jobs; changes nothing. 0 = no FAIL."""
    check_jobs(jobs)
    jobs = [j for j in jobs if job_enabled(cfg, j)]
    check_settings(cfg, jobs)
    rep = Report()
    if not jobs:
        rep.note("no jobs switched on; nothing to check")
        return 0
    check_opnsense(cfg, jobs, rep)
    check_unifi(cfg, jobs, rep)
    return 1 if rep.failed else 0


def opn_status(opn: OPNsense, method: str, path: str, body: Any = None) -> int:
    """HTTP status of one OPNsense API call. Not OPNsense._call: it raises on result=failed,
    which the alias write probe answers."""
    return opn.http.request(method, "/api/" + path, body)[0]


def unifi_version(official: UniFiOfficial) -> tuple[int, str]:
    """HTTP status of the official API's /info and the Network version it names."""
    status, _, info = official.http.request("GET", official.base + "/info")
    version = info.get("applicationVersion", "?") if isinstance(info, dict) else "?"
    return status, printable(server_text(version))


def check_opnsense(cfg: dict, jobs: list[str], rep: Report) -> None:
    o = cfg["opnsense"]
    opn = OPNsense(o["url"], resolve_secret(o["key"]), resolve_secret(o["secret"]), o.get("verify_tls", True))
    try:
        first = opn_status(opn, "GET", OPN_PROBES[jobs[0]][0])
    except ApiError as err:
        rep.fail(f"OPNsense: {err}", "check opnsense.url")
        return
    if first == 401:
        rep.fail("OPNsense: wrong key or secret", "check OPN_KEY and OPN_SECRET")
        return
    rep.ok(f"OPNsense: key accepted at {o['url']}")
    for job in jobs:
        try:
            check_opnsense_job(cfg, opn, job, first if job == jobs[0] else None, rep)
        except ApiError as err:                        # one job's failure; the others still get a line
            rep.fail(f"OPNsense: {err}", "try again")


def check_opnsense_job(cfg: dict, opn: OPNsense, job: str, code: int | None, rep: Report) -> None:
    """One job's OPNsense privileges; code is the status of its read probe when already made."""
    path, privilege = OPN_PROBES[job]
    if code is None:
        code = opn_status(opn, "GET", path)
    if code == 403:
        rep.fail(f'OPNsense: the API user lacks "{privilege}"', "add it in System > Access > Users")
        return
    if code != 200:
        rep.fail(f"OPNsense: reading {OPN_WHAT[job]} answered HTTP {code}", "needs OPNsense 25.7+")
        return
    if job == "vlans":
        parents = list(cfg.get("vlans", {}).get("parents", []))
        count = sum(1 for v in opn.vlans() if not parents or v.get("if") in parents)
        rep.ok(f"OPNsense: VLANs readable ({count} on {', '.join(parents) or 'every card'})")
        if not count and parents:
            rep.note(f"OPNsense: no VLANs on {', '.join(parents)}; check vlans.parents")
        return
    rep.ok(f"OPNsense: {OPN_WHAT[job]} readable")
    if job == "aliases":
        # Saves nothing: OPNsense refuses an add without an alias (HTTP 200, result failed).
        code = opn_status(opn, "POST", "firewall/alias/add_item", {})
        if code == 200:
            rep.ok("OPNsense: can edit aliases")
        elif code == 403:
            rep.fail(f'OPNsense: the API user lacks "{ALIAS_EDIT}"', "add it in System > Access > Users")
        else:
            rep.fail(f"OPNsense: alias edit check answered HTTP {code}", "needs OPNsense 25.7+")


def check_unifi(cfg: dict, jobs: list[str], rep: Report) -> None:
    u = cfg["unifi"]
    url, site, verify = u["url"], u.get("site", "default"), u.get("verify_tls", True)
    api_key = resolve_secret(u.get("api_key")) or None
    username = resolve_secret(u.get("username")) if u.get("username") else None
    password = resolve_secret(u.get("password")) if u.get("password") else None
    if not api_key and not (username and password):
        rep.fail("UniFi: no api_key and no username/password", "set one in the config")
        return
    try:
        Http(url, verify).request("GET", "/")
    except Redirected as err:                          # the self-hosted app sends / to /manage
        if not urllib.parse.urlsplit(err.location).path.startswith("/manage"):
            rep.fail(f"UniFi: {err}", "check unifi.url")
            return
    except ApiError as err:
        rep.fail(f"UniFi: {err}", "check unifi.url")
        return
    if api_key:
        official = UniFiOfficial(url, api_key, site, verify)
        try:
            status, version = unifi_version(official)
            if status in (401, 403):
                rep.fail("UniFi: API key refused", "check UNIFI_API_KEY")
            elif status != 200:
                rep.fail(f"UniFi: official API answered HTTP {status}", "use UniFi OS (server or console)")
            else:
                rep.ok(f"UniFi: API key accepted (Network {version})")
                sites = official._paged("sites")
                if find_site(sites, site) is None:
                    rep.fail(f"UniFi: no site '{site}' (found: {site_names(sites)})", "set unifi.site")
                else:
                    rep.ok(f"UniFi: site '{site}' found")
        except ApiError as err:
            rep.fail(f"UniFi: {err}", "try again")
    if not api_key or "names" in jobs or "aliases" in jobs:
        check_unifi_classic(cfg, api_key, username, password, rep)
    rep.note("UniFi: write rights are not checked; they show on the first --apply")


def check_unifi_classic(cfg: dict, api_key: str | None, username: str | None, password: str | None,
                        rep: Report) -> None:
    """The classic API (client names and notes): with the key, falling back to the login."""
    u = cfg["unifi"]
    classic = None
    try:
        with contextlib.redirect_stdout(io.StringIO()):       # the fallback's own note
            classic = UniFiClassic(u["url"], u.get("site", "default"), api_key, username, password,
                                   u.get("unifi_os", "auto"), u.get("verify_tls", True))
            classic.known_clients()                            # what the runs read
    except LoginError as err:
        if err.status == 499:
            rep.fail("UniFi: this account needs two-step login", "use a local-only admin")
        else:
            rep.fail("UniFi: username or password refused", "check UNIFI_USER and UNIFI_PASS")
        return
    except ApiError as err:
        if err.status in (401, 403) and classic is not None and classic.api_key:
            rep.fail("UniFi: API key refused for client names", "add a local-only admin (UNIFI_USER, UNIFI_PASS)")
        elif err.status in (401, 403) and classic is not None and classic.logged_in:
            rep.fail("UniFi: the local admin can't read client names", "give it Site Admin on this site")
        else:
            rep.fail(f"UniFi: {err}", "check unifi.url and unifi.site")
        return
    how = "username/password" if classic.logged_in else "API key"
    rep.ok(f"UniFi: client names readable (signed in with {how})")


# --------------------------------------------------------------------------- setup

ENV_NAMES = ("OPN_KEY", "OPN_SECRET", "UNIFI_API_KEY", "UNIFI_USER", "UNIFI_PASS", "NTFY_URL", "NTFY_TOKEN",
             "HC_URL")
ENV_BAD_RE = re.compile(r"[\s'\"\\$`;&|<>()]")      # kept out of sync.env (README; systemd, Compose read ' " \ $)
TRIES = 3


class SetupFailed(Exception):
    """The setup gave up before writing anything."""


def on_opnsense() -> bool:
    flag = os.environ.get("UNIFISYNC_ON_OPNSENSE")
    if flag in ("0", "1"):
        return flag == "1"
    return os.path.isdir("/usr/local/opnsense")


def _text_ok(value: str) -> bool:
    """False for text no UTF-8 file can hold (a C locale passes undecodable bytes on as surrogates)."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        print("Not valid text in this terminal. Type it again.")
        return False
    return True


def _env_safe(value: str) -> bool:
    if ENV_BAD_RE.search(value) or value.startswith("~"):
        print("Not possible in sync.env: spaces, quotes or \\ $ ` ; & | < > ( ). Use another.")
        return False
    return True


def ask(prompt: str, default: str = "", blank_ok: bool = False, env: bool = False) -> str:
    """Asks until there is an answer; env = the answer goes into sync.env."""
    shown = f"{prompt} [{default}]: " if default else f"{prompt}: "
    while True:
        answer = input(shown).strip() or default
        if (answer or blank_ok) and _text_ok(answer) and (not env or _env_safe(answer)):
            return answer


def ask_secret(prompt: str, blank_ok: bool = False) -> str:
    """Hidden on a terminal; read as a line when the answers are piped in."""
    while True:
        answer = (getpass.getpass(f"{prompt}: ") if sys.stdin.isatty() else input(f"{prompt}: ")).strip()
        if (answer or blank_ok) and _text_ok(answer) and _env_safe(answer):
            return answer


def ask_yes(prompt: str, default: bool) -> bool:
    while True:
        answer = input(f"{prompt} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
        if not answer:
            return default
        if answer in ("y", "yes", "n", "no"):
            return answer.startswith("y")


def pick(prompt: str, items: list[str], default: list[int], several: bool) -> list[int]:
    """Numbered list; returns the 0-based indexes picked ('1,3' when several)."""
    for i, text in enumerate(items, 1):
        print(f"  {i}  {printable(text)}")
    shown = ",".join(str(i + 1) for i in default)
    while True:
        answer = ask(prompt, shown)
        parts = [p.strip() for p in answer.split(",") if p.strip()]
        if parts and all(p.isdigit() and 1 <= int(p) <= len(items) for p in parts) \
                and (several or len(parts) == 1):
            return sorted({int(p) - 1 for p in parts})


def with_scheme(url: str) -> str:
    url = url.strip().rstrip("/")
    return url if re.match(r"https?://", url, re.IGNORECASE) else "https://" + url


def ask_alert_url(prompt: str) -> str:
    """An alert address runs will take (https:// added when missing), or "" for none."""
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
        if not problem:
            return url
        print(f"That address {problem}. Use another.")


def _tried(tries: int, what: str) -> int:
    """Counts a refused sign-in; gives up after TRIES."""
    tries += 1
    if tries >= TRIES:
        raise SetupFailed(f"{what} refused {TRIES} times.")
    print(f"{what} refused; try again.")
    return tries


def setup_opnsense() -> tuple[str, str, str, OPNsense]:
    url = key = secret = ""
    tries = 0
    while True:
        if not url:
            url = with_scheme(ask("OPNsense address", "https://127.0.0.1" if on_opnsense() else ""))
        if not key:
            key = ask_secret("OPNsense API key")
            secret = ask_secret("OPNsense API secret")
        opn = OPNsense(url, key, secret, False)
        try:
            status = opn_status(opn, "GET", OPN_PROBES["vlans"][0])
        except ApiError as err:
            print(f"Cannot connect to {url}: {err}")
            url = ""
            continue
        if status == 401:
            tries = _tried(tries, "Key or secret")
            key = ""
            continue
        if status not in (200, 403):
            print(f"{url} answered HTTP {status}; is it OPNsense?")
            url = ""
            continue
        print("OPNsense: key accepted.")
        return url, key, secret, opn


def setup_unifi() -> dict[str, str]:
    """Address, API key or local admin, site."""
    url, key, user, password = "", None, "", ""
    tries = 0
    while True:
        if not url:
            url = with_scheme(ask("UniFi address"))
        if key is None:
            key = ask_secret("UniFi API key (blank = local admin login)", blank_ok=True)
            if not key:
                user = ask("UniFi local admin username", env=True)
                password = ask_secret("UniFi password")
        if key and not key.isascii():                    # it goes in a header: a pasted "…" can't
            print("An API key has only plain letters and digits; type it again.")
            key = None
            continue
        if key:
            official = UniFiOfficial(url, key, "default", False)
            try:
                status, version = unifi_version(official)
            except ApiError as err:
                print(f"Cannot connect to {url}: {err}")
                url = ""
                continue
            if status in (401, 403):
                tries = _tried(tries, "API key")
                key = None
                continue
            if status != 200:
                print(f"{url} answered HTTP {status}; is it UniFi OS?")
                url, key = "", None                      # the key again too: blank = local admin
                continue
            print(f"UniFi: API key accepted (Network {printable(version)}).")
            sites = [(s.get("internalReference") or s.get("id") or "", s.get("name") or "")
                     for s in official._paged("sites")]
        else:
            try:
                classic = UniFiClassic(url, "default", None, user, password, "auto", False)
                classic.login()
            except LoginError as err:
                if err.status == 499:
                    print("This account needs two-step login; use a local-only admin.")
                tries = _tried(tries, "Username or password")
                key = None
                continue
            except ApiError as err:
                print(f"Cannot connect to {url}: {err}")
                url = ""
                continue
            print("UniFi: signed in.")
            status, _, data = classic.http.request("GET", f"{classic.prefix}/api/self/sites")
            rows = data.get("data") if isinstance(data, dict) else None
            if status != 200 or not isinstance(rows, list):
                raise SetupFailed(f"UniFi: cannot list the sites (HTTP {status}).")
            sites = [(s.get("name") or "", s.get("desc") or s.get("name") or "") for s in rows]
        return {"url": url, "api_key": key, "username": user, "password": password, "site": pick_site(sites)}


def setup_client_names(uni: dict[str, str]) -> None:
    """With an API key: tests it on client names; if refused there, asks for a local admin."""
    user, password, tries = "", "", 0
    while True:
        classic = UniFiClassic(uni["url"], uni["site"], None if user else uni["api_key"],
                               user or None, password or None, "auto", False)
        try:
            classic.known_clients()
        except LoginError as err:
            if err.status == 499:
                print("This account needs two-step login; use a local-only admin.")
            tries = _tried(tries, "Username or password")
        except ApiError as err:
            if user or err.status not in (401, 403):
                raise SetupFailed(f"UniFi: {err}") from err
            print("UniFi: the API key can't read client names; a local-only admin is needed.")
        else:
            uni.update(username=user, password=password)
            return
        user = ask("UniFi local admin username", env=True)
        password = ask_secret("UniFi password")


def pick_site(sites: list[tuple[str, str]]) -> str:
    """The short name of the one site, or of the one picked; sites are (short name, name)."""
    sites = [s for s in sites if s[0]]
    if not sites:
        raise SetupFailed("UniFi: no sites found.")
    if len(sites) == 1:
        ref, name = sites[0]
        print(f"UniFi site: {printable(name)} ({printable(ref)}).")
        return ref
    print("UniFi sites:")
    return sites[pick("Site", [f"{name} ({ref})" for ref, name in sites], [0], False)[0]][0]


def setup_parents(opn: OPNsense) -> list[str]:
    """The OPNsense cards carrying the VLANs, picked from the VLAN form's list."""
    try:
        data = opn._call("GET", "interfaces/vlan_settings/get_item")
    except ApiError:
        data = None
    vlan = data.get("vlan") if isinstance(data, dict) else None
    options = vlan.get("if") if isinstance(vlan, dict) else None
    cards = []
    if isinstance(options, dict):
        cards = [(k, (v.get("value") if isinstance(v, dict) else None) or k) for k, v in options.items() if k]
    if not cards:
        answer = ask("OPNsense card(s) carrying the VLANs, e.g. vtnet1")
        return [p.strip() for p in answer.split(",") if p.strip()]
    print("OPNsense cards:")
    lan = [i for i, (_, text) in enumerate(cards) if "[LAN]" in text]
    return [cards[i][0] for i in pick("Cards carrying the VLANs (e.g. 1,2)", [t for _, t in cards], lan, True)]


def config_text(a: dict[str, Any]) -> str:
    """config.toml from the setup's answers, laid out like config.example.toml; secrets as env: refs.

    Keys of a: opn_url, unifi_url, site, api_key, login (bools: an API key / a username+password),
    vlans, names, aliases (bools), parents (list), ntfy, hc (bools)."""
    def q(v: Any) -> str:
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
        kv("verify_tls", False, "true, false, or a CA file's full path"),
        "",
        "[unifi]",
        kv("url", a["unifi_url"], "UniFi OS Server (port 11443); a console is https://<address>"),
        kv("site", a["site"], "the site's short name"),
        kv("api_key", "env:UNIFI_API_KEY" if a["api_key"] else "",
           "UniFi Network > Settings > Control Plane > Integrations > Create API Key"),
        login_note,
        kv("username", "env:UNIFI_USER", "a local-only admin (Site Admin), no two-step login", on=a["login"]),
        kv("password", "env:UNIFI_PASS", on=a["login"]),
        kv("verify_tls", False),
        "",
        "[vlans]".ljust(36) + " # OPNsense -> UniFi Third-party Gateway networks",
        kv("enabled", a["vlans"]),
        kv("parents", a["parents"], "OPNsense LAN card(s) carrying the VLANs (keeps WAN VLANs out)"),
        kv("exclude_tags", [], "e.g. [99] for a VLAN UniFi should never see"),
        kv("rename", True, "keep UniFi network names equal to the OPNsense VLAN description"),
        kv("dhcp_guard", "", 'e.g. "10.20.{vlan}.1": only OPNsense may hand out addresses (official API only)'),
        "",
        "[names]".ljust(36) + " # device names",
        kv("enabled", a["names"]),
        kv("direction", "opnsense_to_unifi", "OPNsense owns the names (Hosts entries -> UniFi client names)"),
        " " * 37 + '# "unifi_to_opnsense" = the old direction; "both" is not built yet',
        kv("name_from", "host", '"host" (the Hosts entry\'s host name) or "description" (falls back to host)'),
        kv("create_missing", True, "add devices UniFi hasn't seen yet, so they show up already named"),
        "# A Hosts entry whose description contains #nounifi is not copied.",
        '# Settings used only by direction = "unifi_to_opnsense":',
        kv("domain", "home.arpa"),
        kv("reserve_ip", True),
        kv("require_tag", ""),
        kv("prune", True),
        "",
        "[aliases]".ljust(36) + " # UniFi client note #tags -> OPNsense MAC aliases (optional)",
        kv("enabled", a["aliases"]),
        kv("prefix", "unifi_", "#cam -> alias unifi_cam"),
        kv("ignore_tag", "#dns", "one more tag that is a switch, not a group (#nodns always is)"),
        "",
        "[alerts]".ljust(36) + " # optional",
        kv("ntfy_url", "env:NTFY_URL", "full topic address, e.g. https://ntfy.sh/<topic>", on=a["ntfy"]),
        kv("ntfy_token", "env:NTFY_TOKEN", "only for a protected topic", on=False),
        kv("healthchecks_url", "env:HC_URL", 'healthchecks.io ping address; "/fail" is added when a run fails',
           on=a["hc"]),
        "",
    ])


def env_text(values: dict[str, str]) -> str:
    """sync.env: SYNC_ARGS first, then the secrets; names not used stay as comments."""
    lines = ["SYNC_ARGS=",
             "# Above: empty = dry runs (the plan only); SYNC_ARGS=--apply once the plan looks right.",
             "# Secrets for unifi-opnsense-sync, written by --setup. Keep this file private (chmod 600):",
             "# no quotes, no spaces around \"=\", no spaces inside a value (but between SYNC_ARGS options).",
             ""]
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
    except BaseException:
        for src, dst in reversed(done):
            with contextlib.suppress(OSError):
                os.rename(dst, src)
        for tmp in new:                        # only our own new files
            with contextlib.suppress(OSError):
                os.remove(tmp)
        raise
    for bak, mode in kept:                     # old secrets no more readable than the new file
        with contextlib.suppress(OSError):
            st = os.lstat(bak)
            if not stat.S_ISLNK(st.st_mode):
                os.chmod(bak, stat.S_IMODE(st.st_mode) & mode)
    return [bak for bak, _ in kept]


def setup_ask(config_path: str, env_path: str) -> tuple[str, dict[str, str]]:
    """Asks everything, testing each sign-in; returns the config text and the sync.env values."""
    print("Guided setup. Ctrl-C stops it without writing anything.")
    existing = [p for p in (config_path, env_path) if os.path.lexists(p)]
    if existing and not ask_yes(f"Replace {' and '.join(existing)}? (the old ones are kept as .bak)", False):
        raise SetupFailed("Kept the files as they are.")
    opn_url, key, secret, opn = setup_opnsense()
    uni = setup_unifi()
    vlans = ask_yes("Sync OPNsense VLANs to UniFi networks?", True)
    names = ask_yes("Copy OPNsense host names to UniFi?", True)
    aliases = ask_yes("Make OPNsense MAC aliases from UniFi note #tags?", False)
    if (names or aliases) and uni["api_key"]:
        setup_client_names(uni)
    parents = setup_parents(opn) if vlans else []
    ntfy = ask_alert_url("ntfy topic address for failed runs (blank = none)")
    hc = ask_alert_url("healthchecks.io ping address (blank = none)")
    env = {"OPN_KEY": key, "OPN_SECRET": secret, "UNIFI_API_KEY": uni["api_key"] or "",
           "UNIFI_USER": uni["username"], "UNIFI_PASS": uni["password"], "NTFY_URL": ntfy, "HC_URL": hc}
    text = config_text({"opn_url": opn_url, "unifi_url": uni["url"], "site": uni["site"],
                        "api_key": bool(uni["api_key"]), "login": bool(uni["username"]),
                        "vlans": vlans, "names": names, "aliases": aliases, "parents": parents,
                        "ntfy": bool(ntfy), "hc": bool(hc)})
    return text, {k: v for k, v in env.items() if v}


def setup(config_path: str, env_path: str) -> int:
    """Guided setup: writes config.toml and sync.env, then runs the checks and one dry run (no alerts).

    0 = written and the checks passed; 1 = otherwise; 130 = stopped (Ctrl-C, end of input)."""
    config_path, env_path = os.path.abspath(config_path), os.path.abspath(env_path)
    try:
        text, env = setup_ask(config_path, env_path)
    except (KeyboardInterrupt, EOFError):
        print("\nSetup stopped; nothing written.")
        return 130
    except (SetupFailed, ApiError) as err:
        print(f"{err} Nothing written.")
        return 1
    except UnicodeEncodeError:              # printing a name from a server that isn't valid text
        print("OPNsense or UniFi sent a name this terminal can't show. Nothing written.")
        return 1
    try:                                    # the same in a name only written, never printed
        text.encode("utf-8"), env_text(env).encode("utf-8")
    except UnicodeEncodeError:
        print("OPNsense or UniFi sent a name that is not valid text. Nothing written.")
        return 1
    try:
        os.makedirs(os.path.dirname(env_path), exist_ok=True)
        os.makedirs(os.path.dirname(config_path), exist_ok=True)
        kept = write_files([(env_path, env_text(env), 0o600), (config_path, text, 0o644)])
    except OSError as err:
        print(f"error: cannot write: {err}; nothing replaced", file=sys.stderr)
        return 1
    except KeyboardInterrupt:                # write_files has put the old files back
        print("\nSetup stopped; nothing written.")
        return 130
    for bak in kept:
        print(f"Kept the old one as {bak}")
    print(f"Wrote {config_path}\nWrote {env_path}")
    os.environ.update(env)
    try:
        cfg = load_config(config_path)
        print("\nChecking:")
        if check(cfg, list(JOBS)):
            print("Fix the FAIL lines, then run --check again.")
            return 1
        print("\nDry run:")
        if run(cfg, list(JOBS), False, False):
            print("The dry run stopped (see above); the runs are not started.")
            return 1
    except (ApiError, ConfigError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped; the files are written.")
        return 130
    return 0


# --------------------------------------------------------------------------- main

def load_config(path: str) -> dict:
    with open(path, "rb") as f:
        return tomllib.load(f)


def check_config(cfg: dict) -> None:
    """The sections and keys every run needs, named when missing (not a bare KeyError)."""
    for section, keys in (("opnsense", ("url", "key", "secret")), ("unifi", ("url",))):
        if not isinstance(cfg.get(section), dict):
            raise ConfigError(f"config has no [{section}] section")
        missing = [k for k in keys if not cfg[section].get(k)]
        if missing:
            raise ConfigError(f"config: [{section}] has no {', '.join(missing)}")
    for section in SECTIONS:
        if section in cfg and not isinstance(cfg[section], dict):
            raise ConfigError(f"config: {section} must be a table ([{section}])")
    for section, key in SECRET_KEYS:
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
    for section, key, kind in TYPED_KEYS:
        sec = cfg.get(section)
        if not isinstance(sec, dict) or key not in sec or isinstance(sec[key], kind):
            continue
        raise ConfigError(f"config: {section}.{key} must be " + ("a list" if kind is list else "true or false"))
    vlans = cfg.get("vlans")
    if isinstance(vlans, dict) and not all(isinstance(p, str) for p in vlans.get("parents") or []):
        raise ConfigError("config: vlans.parents must be a list of card names")
    if isinstance(vlans, dict) and not all((isinstance(t, int) and not isinstance(t, bool))
                                           or (isinstance(t, str) and t.isdigit() and t.isascii())
                                           for t in vlans.get("exclude_tags") or []):
        raise ConfigError("config: vlans.exclude_tags must be a list of VLAN numbers")
    unifi_os = cfg["unifi"].get("unifi_os", "auto")
    if not isinstance(unifi_os, bool) and unifi_os != "auto":
        raise ConfigError('config: unifi.unifi_os must be true, false or "auto"')
    for section in ("opnsense", "unifi"):
        if not isinstance(cfg[section].get("verify_tls", True), (bool, str)):
            raise ConfigError(f"config: {section}.verify_tls must be true, false or a CA file's full path")
    alerts = cfg.get("alerts")
    for key in ("healthchecks_url", "ntfy_url"):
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
    if token and not isinstance(token, str):
        raise ConfigError("config: alerts.ntfy_token must be text")
    if isinstance(token, str) and not token.isascii():
        raise ConfigError("config: alerts.ntfy_token must be plain ASCII")


def check_settings(cfg: dict, jobs: list[str]) -> None:
    """The settings every run of these (enabled) jobs would refuse, so --check refuses them too."""
    for key in ("max_deletes", "max_changes"):
        value = cfg.get(key, 0)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ConfigError(f"config: {key} must be a whole number, 0 or more")
    if "names" not in jobs:
        return
    names_cfg = cfg.get("names", {})
    direction = names_cfg.get("direction", "opnsense_to_unifi")
    if direction == "both":
        raise ConfigError("names.direction = 'both' is not built yet; use 'opnsense_to_unifi'")
    if direction not in DIRECTIONS:
        raise ConfigError(f"names.direction must be one of {', '.join(DIRECTIONS)}")
    if direction == "opnsense_to_unifi" and names_cfg.get("name_from", "host") not in ("host", "description"):
        raise ConfigError("names.name_from must be 'host' or 'description'")


def check_jobs(jobs: list[str]) -> None:
    unknown = [j for j in jobs if j not in JOBS]
    if unknown:
        raise ConfigError(f"unknown job(s): {', '.join(unknown)}")


def job_enabled(cfg: dict, job: str) -> bool:
    defaults = {"vlans": True, "names": True, "aliases": False}
    return bool(cfg.get(job, {}).get("enabled", defaults[job]))


def build_clients(cfg: dict) -> tuple[OPNsense, UniFiClassic, UniFiOfficial | None]:
    o = cfg["opnsense"]
    opn = OPNsense(o["url"], resolve_secret(o["key"]), resolve_secret(o["secret"]), o.get("verify_tls", True))
    u = cfg["unifi"]
    api_key = resolve_secret(u.get("api_key")) or None
    username = resolve_secret(u.get("username")) if u.get("username") else None
    password = resolve_secret(u.get("password")) if u.get("password") else None
    if not api_key and not (username and password):
        raise ConfigError("unifi: set api_key (recommended) or username + password")
    site, verify = u.get("site", "default"), u.get("verify_tls", True)
    classic = UniFiClassic(u["url"], site, api_key, username, password, u.get("unifi_os", "auto"), verify)
    official = UniFiOfficial(u["url"], api_key, site, verify) if api_key else None
    return opn, classic, official


def run(cfg: dict, jobs: list[str], do_apply: bool, force: bool,
        stops: list[str] | None = None, explicit_jobs: bool = False) -> int:
    """Returns 0 (done or dry run), 2 (stopped by a safety check; reason appended to stops)."""
    stops = stops if stops is not None else []

    def stop(msg: str) -> int:
        print(msg)
        stops.append(msg)
        return 2

    check_jobs(jobs)
    off = [j for j in jobs if not job_enabled(cfg, j)]
    if off and explicit_jobs:
        print(f"note: switched off in the config, skipped: {', '.join(off)}")
    jobs = [j for j in jobs if j not in off]
    check_settings(cfg, jobs)
    names_cfg = cfg.get("names", {})
    direction = names_cfg.get("direction", "opnsense_to_unifi")

    opn, classic, official = build_clients(cfg)
    nets_api = official or classic
    total = Plan()

    clients: list[dict] = []
    if "aliases" in jobs or "names" in jobs:
        clients = classic.known_clients()
        if not clients:
            # A real UniFi server always knows some clients; an empty list means a wrong site or a
            # bad answer. Going on would empty the aliases and Hosts entries (UniFi -> OPNsense) or
            # add every Hosts entry to UniFi as a new client (OPNsense -> UniFi).
            return stop("UniFi returned no clients at all; refusing to continue. Check unifi.site.")

    if "vlans" in jobs:
        nets = nets_api.networks()
        if not nets:
            # A real site always has its default network: as with clients, a bad answer.
            return stop("UniFi returned no networks at all; refusing to continue. Check unifi.site.")
        total.add(plan_vlans(opn.vlans(), nets, cfg.get("vlans", {}), supports_guard=official is not None))

    if "names" in jobs and direction == "opnsense_to_unifi":
        hosts = opn.hosts()
        if not hosts:
            total.notes.append("OPNsense has no Dnsmasq Hosts entries; no names to copy")
        else:
            groups = classic.usergroups() if names_cfg.get("create_missing", True) else []
            total.add(plan_names_to_unifi(hosts, clients, groups, names_cfg))

    if "names" in jobs and direction == "unifi_to_opnsense":
        tmpl = opn.host_template()
        missing = [f for f in ("host", "domain", "ip", "hwaddr", "descr") if f not in tmpl]
        if missing:
            return stop(f"OPNsense Dnsmasq host model lacks fields {missing}; this OPNsense version is not "
                        "supported yet.")
        total.add(plan_names_to_opnsense(clients, opn.leases(), opn.hosts(), names_cfg))

    if "aliases" in jobs:
        total.add(plan_aliases(clients, opn.aliases(), cfg.get("aliases", {})))

    for n in total.notes:
        print(f"note: {printable(n)}")
    if not total.actions:
        print("Everything is in sync.")
        return 0
    print(f"{len(total.actions)} change(s):")
    for a in total.actions:
        print(f"  - {printable(a.summary)}")

    # Emptying a managed alias counts as a delete: its rules then match no device.
    deletes = sum(1 for a in total.actions
                  if a.op == "delete" or (a.job == "aliases" and a.op == "update" and not a.payload.get("content")))
    max_deletes = int(cfg.get("max_deletes", 10))
    max_changes = int(cfg.get("max_changes", 50))
    if deletes > max_deletes and not force:
        return stop(f"Plan deletes or empties {deletes} entries (limit {max_deletes}). Re-run with --force if "
                    "that is intended.")
    if len(total.actions) > max_changes and not force:
        return stop(f"Plan makes {len(total.actions)} changes (limit {max_changes}). Check the list, then re-run "
                    "with --force if that is intended.")
    if not do_apply:
        print("Dry run. Re-run with --apply to make these changes.")
        return 0
    apply(total, opn, classic, nets_api, direction)
    print("Done.")
    return 0


class Terminated(BaseException):
    """SIGTERM during a run (systemd's time limit, a container stop): not an Exception, so only
    apply's finally (the reloads) and main see it."""


def _on_sigterm(signum: int, frame: Any) -> None:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)    # a second one must not cut the reloads short
    raise Terminated


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", action="version", version=f"unifi-opnsense-sync {__version__}")
    ap.add_argument("-c", "--config", default=os.environ.get("UNIFI_OPN_SYNC_CONFIG", "config.toml"),
                    help="config file (default: $UNIFI_OPN_SYNC_CONFIG, else ./config.toml)")
    ap.add_argument("--only", default=DEFAULT_JOBS,
                    help="comma-separated jobs to run (vlans,names,aliases); switched-off jobs are skipped")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="make the changes (default: dry run)")
    mode.add_argument("--check", action="store_true",
                      help="check the sign-ins and privileges; changes nothing, sends no alerts")
    mode.add_argument("--setup", action="store_true",
                      help="guided setup: writes the config and the env file, then checks and dry-runs")
    ap.add_argument("--force", action="store_true", help="allow more deletions/changes than the limits")
    ap.add_argument("--env-file", metavar="PATH",
                    help="read KEY=value lines (sync.env) into unset variables; "
                         "with --setup, where to write them (default: sync.env next to the config)")
    args = ap.parse_args(argv)
    jobs = [j.strip() for j in args.only.split(",") if j.strip()]
    if args.setup:
        env_file = args.env_file or os.path.join(os.path.dirname(os.path.abspath(args.config)), "sync.env")
        return setup(args.config, env_file)
    if args.env_file:
        try:
            load_env_file(args.env_file)
        except OSError as err:
            print(f"error: cannot read env file {args.env_file}: {err}", file=sys.stderr)
            return 1
        except ConfigError as err:
            print(f"error: {err}", file=sys.stderr)
            return 1
    try:
        cfg = load_config(args.config)
    except (OSError, tomllib.TOMLDecodeError) as err:
        print(f"error: cannot read config {args.config}: {err}", file=sys.stderr)
        return 1
    try:
        check_config(cfg)
    except ConfigError as err:
        print(f"error: {err}", file=sys.stderr)
        if not args.check:                              # --check never alerts
            send_alerts(cfg, False, f"error: {err}")
        return 1
    if args.check:
        try:
            return check(cfg, jobs)
        except (ApiError, ConfigError, OSError) as err:       # OSError: e.g. a missing CA file
            print(f"error: {err}", file=sys.stderr)
            return 1
    stops: list[str] = []
    old_term = signal.signal(signal.SIGTERM, _on_sigterm)  # runs only: --check and --setup are run by hand
    try:
        try:
            rc = run(cfg, jobs, args.apply, args.force, stops, explicit_jobs=args.only != DEFAULT_JOBS)
        finally:                    # after a SIGTERM, a second one must not stop the alert below
            stopping = isinstance(sys.exc_info()[1], Terminated)
            signal.signal(signal.SIGTERM, signal.SIG_IGN if stopping else old_term)
    except Terminated as term:
        msg = "stopped by SIGTERM (time limit or stop)" + (f"; {term}" if str(term) else "")
        try:
            print(f"error: {msg}", file=sys.stderr)
            send_alerts(cfg, False, msg)
        finally:
            signal.signal(signal.SIGTERM, old_term)
        return 143
    except (ApiError, ConfigError) as err:
        print(f"error: {err}", file=sys.stderr)
        send_alerts(cfg, False, f"error: {err}")
        return 1
    except Exception as err:  # noqa: BLE001 - last resort, still alert
        print(f"error: unexpected {type(err).__name__}: {printable(err)}", file=sys.stderr)
        send_alerts(cfg, False, f"unexpected {type(err).__name__}: {err}")
        return 1
    send_alerts(cfg, rc == 0, "ok" if rc == 0 else "stopped: " + ("; ".join(stops) or f"exit code {rc}"))
    return rc


if __name__ == "__main__":
    sys.exit(main())
