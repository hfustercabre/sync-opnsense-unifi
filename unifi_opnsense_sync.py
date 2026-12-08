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

Standard library only (Python 3.11+), so it runs anywhere.
"""
from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import os
import re
import ssl
import sys
import tomllib
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

HOST_MARK = "unifi-sync:"          # dnsmasq host descr = "unifi-sync:<mac>" (unifi_to_opnsense only)
ALIAS_MARK = "managed by unifi-sync"
SKIP_TAG = "#nounifi"              # in an OPNsense Hosts description: don't copy this name to UniFi
TAG_RE = re.compile(r"#([A-Za-z0-9_]+)")
DIRECTIONS = ("opnsense_to_unifi", "unifi_to_opnsense")
DEFAULT_JOBS = "vlans,names,aliases"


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


def resolve_secret(value: Any) -> Any:
    """Config values of the form 'env:NAME' are read from the environment."""
    if isinstance(value, str) and value.startswith("env:"):
        name = value[4:]
        if name not in os.environ:
            raise ConfigError(f"config refers to environment variable {name}, which is not set")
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


class ApiError(RuntimeError):
    pass


class ConfigError(RuntimeError):
    pass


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
            ctx = ssl.create_default_context(cafile=verify_tls)
        else:
            ctx = ssl.create_default_context()
        self.ctx = ctx
        self.cookies = http.cookiejar.CookieJar()
        handlers: list[Any] = [urllib.request.HTTPCookieProcessor(self.cookies)]
        if ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self.opener = urllib.request.build_opener(*handlers)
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
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=hdrs)
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read()
                status, resp_headers = resp.status, {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as err:
            raw = err.read()
            status, resp_headers = err.code, {k.lower(): v for k, v in err.headers.items()}
        except (urllib.error.URLError, OSError) as err:
            raise ApiError(f"{method} {self.base}{path}: cannot connect: {err}") from err
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = raw.decode(errors="replace")
        return status, resp_headers, parsed


# --------------------------------------------------------------------------- OPNsense

class OPNsense:
    """Thin client for the OPNsense REST API (System > Access > Users > API keys)."""

    def __init__(self, url: str, key: str, secret: str, verify_tls: bool | str = True):
        self.http = Http(url, verify_tls)
        token = base64.b64encode(f"{key}:{secret}".encode()).decode()
        self.http.headers["Authorization"] = f"Basic {token}"

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        status, _, data = self.http.request(method, "/api/" + path.lstrip("/"), body)
        if status >= 400:
            raise ApiError(f"OPNsense {method} {path}: HTTP {status}: {data}")
        if isinstance(data, dict) and data.get("result") == "failed":
            raise ApiError(f"OPNsense {method} {path} failed: {data.get('validations') or data}")
        return data

    def _search(self, path: str) -> list[dict[str, Any]]:
        data = self._call("POST", path, {"current": 1, "rowCount": -1, "searchPhrase": ""})
        if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
            raise ApiError(f"OPNsense POST {path}: unexpected answer {str(data)[:200]}")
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
        return (self._call("GET", "dnsmasq/settings/get_host") or {}).get("host", {})

    def add_host(self, host: dict[str, Any]) -> None:
        self._call("POST", "dnsmasq/settings/add_host", {"host": host})

    def set_host(self, uuid: str, host: dict[str, Any]) -> None:
        self._call("POST", f"dnsmasq/settings/set_host/{uuid}", {"host": host})

    def del_host(self, uuid: str) -> None:
        self._call("POST", f"dnsmasq/settings/del_host/{uuid}", {})

    def apply_dnsmasq(self) -> None:
        self._call("POST", "dnsmasq/service/reconfigure", {})

    # Firewall aliases (Firewall > Aliases)
    def aliases(self) -> list[dict[str, Any]]:
        return self._search("firewall/alias/search_item")

    def add_alias(self, alias: dict[str, Any]) -> None:
        self._call("POST", "firewall/alias/add_item", {"alias": alias})

    def set_alias(self, uuid: str, alias: dict[str, Any]) -> None:
        self._call("POST", f"firewall/alias/set_item/{uuid}", {"alias": alias})

    def apply_aliases(self) -> None:
        self._call("POST", "firewall/alias/reconfigure", {})


# --------------------------------------------------------------------------- UniFi

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Turns every redirect into an HTTPError instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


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
                return r.status == 200
        except urllib.error.HTTPError as err:
            err.close()
            return False
        except (urllib.error.URLError, OSError) as err:
            raise ApiError(f"UniFi {self.http.base}: cannot connect: {err}") from err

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
            raise ApiError(f"UniFi login failed: HTTP {status}: {data}")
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
            raise ApiError(f"UniFi {method} {path}: HTTP {status}: {data}{hint}")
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
        self.base = "/proxy/network/integration/v1"
        self.site_ref = site
        self._site_id: str | None = None

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        status, _, data = self.http.request(method, f"{self.base}/{path.lstrip('/')}", body)
        if status >= 400:
            msg = data.get("message") if isinstance(data, dict) else data
            raise ApiError(f"UniFi official API {method} {path}: HTTP {status}: {msg}")
        return data

    def _paged(self, path: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        offset = 0
        while True:
            sep = "&" if "?" in path else "?"
            page = self._call("GET", f"{path}{sep}offset={offset}&limit={self.PAGE}")
            if not isinstance(page, dict) or not isinstance(page.get("data"), list):
                raise ApiError(f"UniFi official API GET {path}: unexpected answer {str(page)[:200]}")
            rows += page["data"]
            offset += len(page["data"])
            if not page["data"] or offset >= int(page.get("totalCount", offset)):
                return rows

    def site_id(self) -> str:
        if self._site_id is None:
            sites = self._paged("sites")
            match = [s for s in sites if self.site_ref in (s.get("internalReference"), s.get("id"), s.get("name"))]
            if not match:
                names = ", ".join(f"{s.get('name')} ({s.get('internalReference')})" for s in sites)
                raise ApiError(f"UniFi official API: no site '{self.site_ref}'; found: {names or 'none'}")
            self._site_id = match[0]["id"]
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

    wanted_tags = set()
    for v in sorted(opn_vlans, key=lambda r: int(r.get("tag") or 0)):
        tag = int(v.get("tag") or 0)
        if not tag or tag in exclude or (parents and v.get("if") not in parents):
            continue
        wanted_tags.add(tag)
        name = (v.get("descr") or "").strip() or f"VLAN{tag}"
        guard = dhcp_guard_for(guard_tmpl, tag)
        existing = by_tag.get(tag)
        if existing is None:
            if name.lower() in taken:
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
    desired_names = set()
    for tag, macs in sorted(members.items()):
        name = (prefix + tag)[:32]
        desired_names.add(name)
        content = sorted(macs)
        payload = {"enabled": "1", "name": name, "type": "mac", "content": "\n".join(content),
                   "description": ALIAS_MARK}
        have = by_name.get(name)
        if have is None:
            plan.actions.append(Action("aliases", "create", f"OPNsense: create MAC alias {name} ({len(content)} devices)", payload))
        elif have.get("description") != ALIAS_MARK:
            plan.notes.append(f"Alias {name} exists but was not made by this script; left alone")
        elif sorted(norm_mac(m) for m in split_multi(have.get("content"))) != content:
            plan.actions.append(Action("aliases", "update", f"OPNsense: set MAC alias {name} to {len(content)} devices",
                                       payload, ref=have.get("uuid")))

    # Keep stale managed aliases (rules may reference them) but empty them.
    for a in aliases:
        if a.get("description") == ALIAS_MARK and a.get("name") not in desired_names and split_multi(a.get("content")):
            payload = {"enabled": "1", "name": a["name"], "type": "mac", "content": "", "description": ALIAS_MARK}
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
    try:
        for a in plan.actions:
            print(f"  applying: {a.summary}")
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
                if a.op == "create":
                    opn.add_host(a.payload)
                elif a.op == "update":
                    opn.set_host(_ref(a), a.payload)
                elif a.op == "delete":
                    opn.del_host(_ref(a))
                touched.add("dnsmasq")
            elif a.job == "aliases":
                if a.op == "create":
                    opn.add_alias(a.payload)
                else:
                    opn.set_alias(_ref(a), a.payload)
                touched.add("aliases")
    finally:
        # Also when a later change failed: OPNsense has already saved the earlier ones, and
        # the next run sees nothing left to do for them, so it would never make them live.
        if "dnsmasq" in touched:
            opn.apply_dnsmasq()
            print("  applied Dnsmasq changes")
        if "aliases" in touched:
            opn.apply_aliases()
            print("  reloaded firewall aliases")


# --------------------------------------------------------------------------- alerts

def send_alerts(cfg: dict, ok: bool, message: str) -> None:
    """healthchecks.io ping after every run (…/fail when it failed); ntfy message on failure."""
    a = cfg.get("alerts") or {}
    try:
        hc = resolve_secret(a.get("healthchecks_url"))
        ntfy = resolve_secret(a.get("ntfy_url"))
        token = resolve_secret(a.get("ntfy_token"))
    except ConfigError as err:
        print(f"warning: alerts not sent: {err}", file=sys.stderr)
        return
    if hc:
        _post(hc.rstrip("/") + ("" if ok else "/fail"), message[:10000], {})
    if ntfy and not ok:
        headers = {"Title": "unifi-opnsense-sync failed", "Tags": "warning", "Priority": "high"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        _post(ntfy, message[:4000], headers)


def _post(url: str, text: str, headers: dict[str, str]) -> None:
    req = urllib.request.Request(url, data=text.encode(), method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
    except (urllib.error.URLError, OSError) as err:
        print(f"warning: alert to {urllib.parse.urlsplit(url).netloc} failed: {err}", file=sys.stderr)


# --------------------------------------------------------------------------- main

def load_config(path: str) -> dict:
    with open(path, "rb") as f:
        return tomllib.load(f)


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

    unknown = [j for j in jobs if j not in ("vlans", "names", "aliases")]
    if unknown:
        raise ConfigError(f"unknown job(s): {', '.join(unknown)}")
    off = [j for j in jobs if not job_enabled(cfg, j)]
    if off and explicit_jobs:
        print(f"note: switched off in the config, skipped: {', '.join(off)}")
    jobs = [j for j in jobs if j not in off]
    names_cfg = cfg.get("names", {})
    direction = names_cfg.get("direction", "opnsense_to_unifi")
    if direction == "both":
        raise ConfigError("names.direction = 'both' is not built yet; use 'opnsense_to_unifi'")
    if direction not in DIRECTIONS:
        raise ConfigError(f"names.direction must be one of {', '.join(DIRECTIONS)}")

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
        total.add(plan_vlans(opn.vlans(), nets_api.networks(), cfg.get("vlans", {}),
                             supports_guard=official is not None))

    if "names" in jobs and direction == "opnsense_to_unifi":
        hosts = opn.hosts()
        if not hosts:
            total.notes.append("OPNsense has no Dnsmasq Hosts entries; no names to copy")
        else:
            groups = classic.usergroups() if names_cfg.get("create_missing", True) else []
            total.add(plan_names_to_unifi(hosts, clients, groups, names_cfg))

    if "names" in jobs and direction == "unifi_to_opnsense":
        tmpl = opn.host_template()
        missing = [f for f in ("host", "domain", "ip", "hwaddr", "descr") if tmpl and f not in tmpl]
        if missing:
            return stop(f"OPNsense Dnsmasq host model lacks fields {missing}; this OPNsense version is not "
                        "supported yet.")
        total.add(plan_names_to_opnsense(clients, opn.leases(), opn.hosts(), names_cfg))

    if "aliases" in jobs:
        total.add(plan_aliases(clients, opn.aliases(), cfg.get("aliases", {})))

    for n in total.notes:
        print(f"note: {n}")
    if not total.actions:
        print("Everything is in sync.")
        return 0
    print(f"{len(total.actions)} change(s):")
    for a in total.actions:
        print(f"  - {a.summary}")

    deletes = sum(1 for a in total.actions if a.op == "delete")
    max_deletes = int(cfg.get("max_deletes", 10))
    max_changes = int(cfg.get("max_changes", 50))
    if deletes > max_deletes and not force:
        return stop(f"Plan deletes {deletes} entries (limit {max_deletes}). Re-run with --force if that is intended.")
    if len(total.actions) > max_changes and not force:
        return stop(f"Plan makes {len(total.actions)} changes (limit {max_changes}). Check the list, then re-run "
                    "with --force if that is intended.")
    if not do_apply:
        print("Dry run. Re-run with --apply to make these changes.")
        return 0
    apply(total, opn, classic, nets_api, direction)
    print("Done.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("-c", "--config", default=os.environ.get("UNIFI_OPN_SYNC_CONFIG", "config.toml"))
    ap.add_argument("--only", default=DEFAULT_JOBS,
                    help="comma-separated jobs to run (vlans,names,aliases); switched-off jobs are skipped")
    ap.add_argument("--apply", action="store_true", help="make the changes (default: dry run)")
    ap.add_argument("--force", action="store_true", help="allow more deletions/changes than the limits")
    args = ap.parse_args(argv)
    jobs = [j.strip() for j in args.only.split(",") if j.strip()]
    try:
        cfg = load_config(args.config)
    except (OSError, tomllib.TOMLDecodeError) as err:
        print(f"error: cannot read config {args.config}: {err}", file=sys.stderr)
        return 1
    stops: list[str] = []
    try:
        rc = run(cfg, jobs, args.apply, args.force, stops, explicit_jobs=args.only != DEFAULT_JOBS)
    except (ApiError, ConfigError) as err:
        print(f"error: {err}", file=sys.stderr)
        send_alerts(cfg, False, f"error: {err}")
        return 1
    except Exception as err:  # noqa: BLE001 - last resort, still alert
        print(f"error: unexpected {type(err).__name__}: {err}", file=sys.stderr)
        send_alerts(cfg, False, f"unexpected {type(err).__name__}: {err}")
        return 1
    send_alerts(cfg, rc == 0, "ok" if rc == 0 else "stopped: " + ("; ".join(stops) or f"exit code {rc}"))
    return rc


if __name__ == "__main__":
    sys.exit(main())
