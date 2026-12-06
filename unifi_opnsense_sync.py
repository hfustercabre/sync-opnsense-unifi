#!/usr/bin/env python3
"""unifi-opnsense-sync: one-way syncs between OPNsense and a UniFi Network controller.

Three independent jobs, each can be switched off in the config:

  vlans    OPNsense -> UniFi     Every VLAN on the LAN trunk in OPNsense gets a
                                 matching "VLAN only" network in UniFi (same tag),
                                 so SSIDs and switch ports can be assigned to it.
  names    UniFi -> OPNsense     Every client you give a name in UniFi becomes a
                                 Dnsmasq host entry in OPNsense: a DNS name and,
                                 optionally, a DHCP reservation on its current IP.
  aliases  UniFi -> OPNsense     #tags in a UniFi client's note (e.g. "#cam #iot")
                                 become OPNsense firewall aliases of type MAC
                                 (unifi_cam, unifi_iot) for use in rules.

Safe by default: without --apply it only prints what it would change. It only
ever edits objects it created itself (marked in their description), never
deletes UniFi networks, and refuses to run when a source returns nothing.

Standard library only (Python 3.11+), so it runs anywhere, OPNsense included.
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

HOST_MARK = "unifi-sync:"          # dnsmasq host descr = "unifi-sync:<mac>"
ALIAS_MARK = "managed by unifi-sync"
TAG_RE = re.compile(r"#([A-Za-z0-9_]+)")
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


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
    """OPNsense returns multi-value fields as 'a,b' or 'a\\nb' strings."""
    if not value:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [v.strip() for v in re.split(r"[,\n]", str(value)) if v.strip()]


def resolve_secret(value: str | None) -> str | None:
    """Config values of the form 'env:NAME' are read from the environment."""
    if isinstance(value, str) and value.startswith("env:"):
        name = value[4:]
        if name not in os.environ:
            raise SystemExit(f"config refers to environment variable {name}, which is not set")
        return os.environ[name]
    return value


@dataclass
class Action:
    job: str            # vlans | names | aliases
    op: str             # create | update | delete
    summary: str
    payload: dict[str, Any] = field(default_factory=dict)
    ref: str | None = None   # uuid / _id of the object being changed


@dataclass
class Plan:
    actions: list[Action] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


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
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = raw.decode(errors="replace")
        return status, resp_headers, parsed


class ApiError(RuntimeError):
    pass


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
        return (data or {}).get("rows", [])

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

class UniFi:
    """Client for the UniFi Network 'classic' API (the one the web UI uses).

    Works with a self-hosted Network Application (https://host:8443, paths
    /api/s/<site>/...) and with UniFi OS consoles (https://ip, paths
    /proxy/network/api/s/<site>/...). Needs a local admin account; a
    dedicated 'Site Admin' user without 2FA is the easiest.
    """

    def __init__(self, url: str, username: str, password: str, site: str = "default",
                 unifi_os: bool | str = "auto", verify_tls: bool | str = True):
        self.http = Http(url, verify_tls)
        self.site = site
        self.username, self.password = username, password
        self.unifi_os = self._detect_unifi_os() if unifi_os == "auto" else bool(unifi_os)
        self.prefix = "/proxy/network" if self.unifi_os else ""

    def _detect_unifi_os(self) -> bool:
        # UniFi OS answers its root with 200; the self-hosted app redirects to /manage.
        no_redirect = urllib.request.build_opener(
            *[h for h in self.http.opener.handlers if not isinstance(h, urllib.request.HTTPRedirectHandler)])
        try:
            with no_redirect.open(urllib.request.Request(self.http.base + "/"), timeout=10) as r:
                return r.status == 200
        except urllib.error.HTTPError as err:
            err.close()
            return False

    def login(self) -> None:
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

    def _call(self, method: str, path: str, body: Any = None) -> list[dict[str, Any]]:
        full = f"{self.prefix}/api/s/{self.site}/{path.lstrip('/')}"
        status, headers, data = self.http.request(method, full, body)
        new_token = headers.get("x-updated-csrf-token")
        if new_token:
            self.http.headers["X-CSRF-Token"] = new_token
        if status >= 400 or not isinstance(data, dict) or data.get("meta", {}).get("rc") != "ok":
            raise ApiError(f"UniFi {method} {path}: HTTP {status}: {data}")
        return data.get("data", [])

    def networks(self) -> list[dict[str, Any]]:
        return self._call("GET", "rest/networkconf")

    def create_network(self, net: dict[str, Any]) -> None:
        self._call("POST", "rest/networkconf", net)

    def update_network(self, net_id: str, full_object: dict[str, Any]) -> None:
        # The controller rejects partial payloads here; send the whole object back.
        self._call("PUT", f"rest/networkconf/{net_id}", full_object)

    def known_clients(self) -> list[dict[str, Any]]:
        # Every client the controller has ever seen, with the name/note you set.
        return self._call("GET", "rest/user")


# --------------------------------------------------------------------------- planning (pure)

def plan_vlans(opn_vlans: list[dict], unifi_nets: list[dict], cfg: dict) -> Plan:
    plan = Plan()
    parents = set(cfg.get("parents", []))
    exclude = {int(t) for t in cfg.get("exclude_tags", [])}
    rename = cfg.get("rename", True)
    if not parents:
        plan.notes.append("vlans.parents is empty: syncing VLANs on every parent, including WAN "
                          "VLANs. Set it to your LAN trunk interface(s).")

    by_tag: dict[int, dict] = {}
    for net in unifi_nets:
        if net.get("vlan_enabled") and str(net.get("vlan", "")).strip().isdigit():
            by_tag[int(net["vlan"])] = net
    taken: dict[str, str] = {n.get("name", "").lower(): n.get("_id", "") for n in unifi_nets}

    wanted_tags = set()
    for v in sorted(opn_vlans, key=lambda r: int(r.get("tag") or 0)):
        tag = int(v.get("tag") or 0)
        if not tag or tag in exclude or (parents and v.get("if") not in parents):
            continue
        wanted_tags.add(tag)
        name = (v.get("descr") or "").strip() or f"VLAN{tag}"
        existing = by_tag.get(tag)
        if existing is None:
            if name.lower() in taken:
                name = f"{name} (VLAN {tag})"
            taken[name.lower()] = "new"
            plan.actions.append(Action("vlans", "create", f"UniFi: create VLAN-only network '{name}' (tag {tag})",
                                       {"name": name, "purpose": "vlan-only", "vlan_enabled": True,
                                        "vlan": tag, "enabled": True}))
        elif rename and existing.get("purpose") == "vlan-only" and existing.get("name") != name:
            if taken.get(name.lower(), existing.get("_id")) != existing.get("_id"):
                plan.notes.append(f"VLAN {tag}: not renaming '{existing.get('name')}' to '{name}', "
                                  "that name is already used by another UniFi network")
                continue
            taken[name.lower()] = existing.get("_id", "")
            updated = dict(existing, name=name)
            plan.actions.append(Action("vlans", "update",
                                       f"UniFi: rename network '{existing.get('name')}' -> '{name}' (tag {tag})",
                                       updated, ref=existing.get("_id")))

    for tag, net in sorted(by_tag.items()):
        if tag not in wanted_tags and net.get("purpose") == "vlan-only":
            plan.notes.append(f"UniFi network '{net.get('name')}' (VLAN {tag}) has no matching OPNsense "
                              "VLAN. Left as is; delete it in UniFi if it is stale.")
    return plan


def plan_names(clients: list[dict], leases: list[dict], hosts: list[dict], cfg: dict) -> Plan:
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

def apply(plan: Plan, opn: OPNsense | None, unifi: UniFi | None) -> None:
    touched = set()
    for a in plan.actions:
        print(f"  applying: {a.summary}")
        if a.job == "vlans":
            assert unifi is not None
            if a.op == "create":
                unifi.create_network(a.payload)
            elif a.op == "update":
                unifi.update_network(a.ref, a.payload)
        elif a.job == "names":
            assert opn is not None
            {"create": lambda: opn.add_host(a.payload),
             "update": lambda: opn.set_host(a.ref, a.payload),
             "delete": lambda: opn.del_host(a.ref)}[a.op]()
        elif a.job == "aliases":
            assert opn is not None
            if a.op == "create":
                opn.add_alias(a.payload)
            else:
                opn.set_alias(a.ref, a.payload)
        touched.add(a.job)
    if "names" in touched:
        opn.apply_dnsmasq()
        print("  applied Dnsmasq changes")
    if "aliases" in touched:
        opn.apply_aliases()
        print("  reloaded firewall aliases")


# --------------------------------------------------------------------------- main

def load_config(path: str) -> dict:
    with open(path, "rb") as f:
        return tomllib.load(f)


def build_clients(cfg: dict, need_unifi: bool) -> tuple[OPNsense, UniFi | None]:
    o = cfg["opnsense"]
    opn = OPNsense(o["url"], resolve_secret(o["key"]), resolve_secret(o["secret"]), o.get("verify_tls", True))
    unifi = None
    if need_unifi:
        u = cfg["unifi"]
        unifi = UniFi(u["url"], resolve_secret(u["username"]), resolve_secret(u["password"]),
                      u.get("site", "default"), u.get("unifi_os", "auto"), u.get("verify_tls", True))
        unifi.login()
    return opn, unifi


def run(cfg: dict, jobs: list[str], do_apply: bool, force: bool) -> int:
    opn, unifi = build_clients(cfg, need_unifi=True)
    total = Plan()

    clients: list[dict] | None = None
    if "names" in jobs or "aliases" in jobs:
        clients = unifi.known_clients()
        if not clients:
            print("UniFi returned no clients at all; refusing to continue (would empty everything).")
            return 2

    if "vlans" in jobs and cfg.get("vlans", {}).get("enabled", True):
        p = plan_vlans(opn.vlans(), unifi.networks(), cfg.get("vlans", {}))
        total.actions += p.actions
        total.notes += p.notes

    if "names" in jobs and cfg.get("names", {}).get("enabled", True):
        tmpl = opn.host_template()
        missing = [f for f in ("host", "domain", "ip", "hwaddr", "descr") if tmpl and f not in tmpl]
        if missing:
            print(f"OPNsense Dnsmasq host model lacks fields {missing}; this OPNsense version is not supported yet.")
            return 2
        p = plan_names(clients, opn.leases(), opn.hosts(), cfg.get("names", {}))
        total.actions += p.actions
        total.notes += p.notes

    if "aliases" in jobs and cfg.get("aliases", {}).get("enabled", True):
        p = plan_aliases(clients, opn.aliases(), cfg.get("aliases", {}))
        total.actions += p.actions
        total.notes += p.notes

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
    if deletes > max_deletes and not force:
        print(f"Plan deletes {deletes} entries (limit {max_deletes}). Re-run with --force if that is intended.")
        return 2
    if not do_apply:
        print("Dry run. Re-run with --apply to make these changes.")
        return 0
    apply(total, opn, unifi)
    print("Done.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("-c", "--config", default=os.environ.get("UNIFI_OPN_SYNC_CONFIG", "config.toml"))
    ap.add_argument("--only", default="vlans,names,aliases",
                    help="comma-separated jobs to run (vlans,names,aliases)")
    ap.add_argument("--apply", action="store_true", help="make the changes (default: dry run)")
    ap.add_argument("--force", action="store_true", help="allow more deletions than max_deletes")
    args = ap.parse_args(argv)
    jobs = [j.strip() for j in args.only.split(",") if j.strip()]
    try:
        return run(load_config(args.config), jobs, args.apply, args.force)
    except ApiError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
