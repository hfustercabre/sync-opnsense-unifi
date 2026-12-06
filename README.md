# unifi-opnsense-sync (prototype)

One Python file, no dependencies (Python 3.11+), that keeps three things in step
between OPNsense and the UniFi Network controller:

| Job | Direction | What happens |
|---|---|---|
| `vlans` | OPNsense → UniFi | Each VLAN on your LAN trunk becomes a **VLAN-only** network in UniFi with the same tag and name. UniFi networks are never deleted. |
| `names` | UniFi → OPNsense | Each client you **name** in UniFi gets a Dnsmasq host entry: `name.home.arpa` → its IP, plus a DHCP reservation on that IP. |
| `aliases` | UniFi → OPNsense | `#tags` in a client's UniFi **note** (e.g. `#cam #iot`) become firewall aliases of type MAC: `unifi_cam`, `unifi_iot`. |

It only touches objects it created (Dnsmasq hosts with description `unifi-sync:<mac>`,
aliases with description `managed by unifi-sync`). Your hand-made entries always win.

## Requirements

- OPNsense with **Dnsmasq** as DHCP server (the default on new installs since 25.7).
  Kea/ISC aren't supported yet.
- An OPNsense API key: System → Access → Users → add a dedicated user, give it
  the privileges for Dnsmasq (settings and leases), Firewall aliases and VLAN
  interfaces (or put it in the admins group while testing), then create an API key for it.
- A UniFi local admin account (Settings → Admins & Users → add a local-only admin,
  role Site Admin, no 2FA). The script uses the same API as the UniFi web UI.

## Run

```sh
cp config.example.toml config.toml      # edit: URLs, vlans.parents, domain
export OPN_KEY=... OPN_SECRET=... UNIFI_USER=... UNIFI_PASS=...
python3 unifi_opnsense_sync.py                   # dry run: prints the plan only
python3 unifi_opnsense_sync.py --apply           # make the changes
python3 unifi_opnsense_sync.py --only vlans      # just one job
```

`vlans.parents` matters: list only the OPNsense interface that carries your
LAN VLANs (e.g. `vtnet1` for a virtio NIC in Proxmox) so the Mobistar WAN
VLANs never show up in UniFi.

## Schedule

Every 5–10 minutes is plenty. Easiest options:

- **Unraid**: User Scripts plugin, custom cron `*/10 * * * *`, running
  `python3 /mnt/user/appdata/unifi-sync/unifi_opnsense_sync.py -c /mnt/user/appdata/unifi-sync/config.toml --apply`.
- **Any Linux box / LXC**: a cron entry or systemd timer with the same command.

## Tests

```sh
python3 -m unittest -v test_sync.py
```

The tests run the planner on sample data and do full runs against fake
OPNsense and UniFi servers (self-hosted and UniFi OS login styles). They have
**not** been run against a real OPNsense or UniFi yet: do the first runs as dry runs.

## Using it day to day

- Give a device a name in UniFi → after the next run, `that-name.home.arpa` resolves and its IP is pinned.
- Add `#nodns` to a client's note to keep it out of DNS.
- Add `#cam` to the notes of all cameras → use alias `unifi_cam` in OPNsense rules
  (e.g. block `unifi_cam` → WAN).
- Phones and laptops use a random MAC per network by default: turn that off for
  your home SSID on devices you want to name or tag.
