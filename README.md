# opnsense-unifi-sync

One Python file, no extra packages (Python 3.11+), that keeps OPNsense and a UniFi Network
server (UniFi OS Server or a console) in step. Homelab prototype: tested against fake servers
only, not yet against a real OPNsense or UniFi.

| Job | Direction | What happens |
|---|---|---|
| `vlans` | OPNsense → UniFi | Each VLAN on OPNsense's LAN card becomes a **Third-party Gateway** network in UniFi with the same number and name. Optional **DHCP Guarding** (only OPNsense may hand out addresses). UniFi networks are never deleted. |
| `names` | OPNsense → UniFi (default) | **OPNsense owns the names.** Each Dnsmasq **Hosts** entry (reservation: name, MAC address, address) gives its name to that device in UniFi's client list. Devices UniFi hasn't seen yet are added already named. UniFi names are never cleared; devices without a Hosts entry are left alone. |
| `aliases` | UniFi → OPNsense (off by default) | `#tags` in a client's UniFi **note** (e.g. `#cam #iot`) become OPNsense firewall aliases of type MAC: `unifi_cam`, `unifi_iot`. |

The old names direction (UniFi → OPNsense, reserving the device's current address) is still
in the code as `names.direction = "unifi_to_opnsense"`, kept for a future two-way mode.

## Which UniFi API does what

| | Official UniFi Network API | Classic API |
|---|---|---|
| Path | `/proxy/network/integration/v1/…` | `/proxy/network/api/s/<site>/…` |
| Documented | yes | no (what the UniFi web page uses) |
| Used for | networks (`vlans` job) | client names and notes (`names`, `aliases`) |
| Sign-in | API key | the same API key; if refused, a local admin username + password |

Without an API key everything goes through the classic API with a username + password
(DHCP Guarding is then not available).

## Requirements

- OPNsense with **Dnsmasq** as DHCP server (default since 25.7).
- An OPNsense API key: System → Access → Users → a dedicated user (for example `synccab`) with
  only the privileges it needs (Dnsmasq settings, VLAN interfaces, plus firewall aliases if that
  job is on), then **API keys → +**.
- A UniFi API key: UniFi Network → Settings → Control Plane → **Integrations** → Create API Key.
  Only if the key is refused for client names: a local-only admin (Site Admin, no two-step login).

## Run

```sh
cp config.example.toml config.toml      # edit: addresses, vlans.parents
export OPN_KEY=... OPN_SECRET=... UNIFI_API_KEY=...
python3 unifi_opnsense_sync.py                   # dry run: prints the plan only
python3 unifi_opnsense_sync.py --apply           # make the changes
python3 unifi_opnsense_sync.py --only vlans      # just one job
```

Exit codes: `0` done (or dry run), `1` error (cannot connect, refused, bad config),
`2` stopped by a safety check (too many changes or deletes, empty source). Use `--force`
only after reading the list of changes.

## Alerts

In `[alerts]`: `ntfy_url` gets a message when a run fails or stops; `healthchecks_url` gets a
ping after every run (`…/fail` when it failed), so a run that stops happening is noticed too.

## Schedule

Every 10 minutes is plenty. Where it runs every day is still open (Unraid User Scripts with the
official Python image, or a timer inside the UniFi OS Server VM).

## Tests

```sh
python3 -m unittest -v test_sync.py
```

The tests check the planning logic and do full runs against fake OPNsense, UniFi (UniFi OS with
API key, UniFi OS with password, legacy self-hosted) and alert servers.

## Day to day

- Add a device = add its Hosts entry in OPNsense (name, MAC address, address). After the next
  run it shows with that name in UniFi.
- Add `#nounifi` to a Hosts entry's description to keep its name out of UniFi.
- Phones and laptops use a different private Wi-Fi address per Wi-Fi name: the Hosts entry needs
  the address shown for that Wi-Fi name.
