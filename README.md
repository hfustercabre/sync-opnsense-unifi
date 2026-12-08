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

## Where to run it

Every 10 minutes is plenty. Three ready setups are in [`deploy/`](deploy/); each runs the same
script with the same `config.toml` and the same secrets file, [`sync.env`](deploy/sync.env.example)
(one `KEY=value` per line, readable by root only). `SYNC_ARGS=` empty means dry runs; set
`SYNC_ARGS=--apply` once the logged plan looks right. Wherever it runs, it must reach the
OPNsense and UniFi addresses in `config.toml` (routing, firewall rules, name resolution).

| | Easiest when | Downside |
|---|---|---|
| [LXC](#lxc-systemd-timer) | a Proxmox VE host runs OPNsense and UniFi | one more small system to update |
| [Docker](#docker) | a Docker host (e.g. Unraid) is always on | further from the network it syncs; a stopped loop is only noticed through healthchecks.io |
| [OPNsense](#opnsense-cron-job) | no other always-on machine | not a supported OPNsense setup: a firmware upgrade can change its Python or remove the added files; puts UniFi secrets on the firewall |

### LXC (systemd timer)

A Debian container (Python 3 included). As root inside it:

1. `useradd --system --no-create-home unifisync`
2. Copy `unifi_opnsense_sync.py` to `/opt/unifi-opnsense-sync/`, and `config.toml` plus
   `sync.env` to `/etc/unifi-opnsense-sync/`; then `chmod 600 /etc/unifi-opnsense-sync/sync.env`.
3. Copy [`deploy/lxc/`](deploy/lxc/)'s two files to `/etc/systemd/system/`, then
   `systemctl daemon-reload && systemctl enable --now unifi-opnsense-sync.timer`.
4. Read the runs: `journalctl -u unifi-opnsense-sync`. Run one now:
   `systemctl start unifi-opnsense-sync`.

### Docker

The official `python:3.13-slim` image, nothing to build; the container runs the sync, waits
`SYNC_INTERVAL` seconds (default 600) and repeats.

1. Put [`deploy/docker/compose.yaml`](deploy/docker/compose.yaml), `unifi_opnsense_sync.py`,
   `config.toml` and `sync.env` in one folder (on Unraid, for example
   `/mnt/user/appdata/unifi-opnsense-sync/`). The script and `config.toml` must be readable by
   everyone (the container runs as `nobody`).
2. `docker compose up -d` in that folder (on Unraid: the Docker Compose Manager plugin).
3. Read the runs: `docker compose logs -f`. After changing `sync.env`:
   `docker compose up -d --force-recreate`.

### OPNsense (cron job)

OPNsense's own Python runs the script from a cron job, through a custom configd action. As root
on OPNsense (Diagnostics → Command Prompt, or SSH):

1. Check `/usr/local/bin/python3 --version` says 3.11 or newer.
2. Copy `unifi_opnsense_sync.py`, `config.toml`, `sync.env` and
   [`deploy/opnsense/run.sh`](deploy/opnsense/run.sh) to `/usr/local/etc/unifi-opnsense-sync/`;
   then `chmod 600 sync.env` and `chmod 755 run.sh` there. In `config.toml`, OPNsense's own
   address can be `https://127.0.0.1`.
3. Copy [`deploy/opnsense/actions_unifisync.conf`](deploy/opnsense/actions_unifisync.conf) to
   `/usr/local/opnsense/service/conf/actions.d/`, then `service configd restart`.
4. Try it: `configctl unifisync run`, then read System → Log Files → General (filter
   `unifi-opnsense-sync`).
5. System → Settings → Cron → **+**: minutes `*/10`, command "Sync OPNsense and UniFi".

After a firmware upgrade, check step 1 and that the files from steps 2 and 3 are still there:
the cron job itself is kept in OPNsense's configuration, the files are not. Not yet tried on a
real OPNsense: that the action shows in the cron list comes from its `description` line.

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
