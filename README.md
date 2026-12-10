# unifi-opnsense-sync

One Python file, no extra packages (Python 3.11+), that keeps OPNsense and a UniFi Network
server (UniFi OS Server, a console, or a self-hosted Network Application) in step. Homelab
prototype: tested against fake servers only, not yet against a real OPNsense or UniFi.

| Job | Direction | What happens |
|---|---|---|
| `vlans` | OPNsense → UniFi | Each VLAN on OPNsense's LAN card becomes a **Third-party Gateway** network in UniFi with the same number and name. Optional **DHCP Guarding** (only OPNsense may hand out addresses). UniFi networks are never deleted. |
| `names` | OPNsense → UniFi (default) | **OPNsense owns the names.** Each Dnsmasq **Hosts** entry (reservation: name, MAC address, address) gives its name to that device in UniFi's client list. Devices UniFi hasn't seen yet are added already named. UniFi names are never cleared; devices without a Hosts entry are left alone. |
| `aliases` | UniFi → OPNsense (off by default) | `#tags` in a client's UniFi **note** (e.g. `#cam #iot`) become OPNsense firewall aliases of type MAC: `unifi_cam`, `unifi_iot`. `#nodns` and `ignore_tag` make no alias. |

Alias members are whoever UniFi admins tag, and MAC addresses can be spoofed: use these aliases
to block or group devices, not to grant access.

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
- An OPNsense API key: System → Access → Users → a dedicated user (for example `unifisync`) with
  only the privileges it needs (**Services: Dnsmasq DNS/DHCP: Settings**, **Interfaces: VLAN**,
  plus **Firewall: Alias: Edit** if the aliases job is on), then **API keys → +**.
- A UniFi API key: UniFi Network → Settings → Control Plane → **Integrations** → Create API Key.
  Only if the key is refused for client names: a local-only admin (Site Admin, no two-step login).
- Self-hosted Network Application (`https://<address>:8443`): no API key; a local admin
  (username + password). DHCP Guarding is not available.

## Run

```sh
python3 unifi_opnsense_sync.py --setup           # asks the addresses and keys, writes config.toml + sync.env
python3 unifi_opnsense_sync.py --check --env-file sync.env   # signs in, checks the privileges; changes nothing
python3 unifi_opnsense_sync.py --env-file sync.env           # dry run: prints the plan only
python3 unifi_opnsense_sync.py --env-file sync.env --apply   # make the changes
python3 unifi_opnsense_sync.py --env-file sync.env --only vlans   # just one job
python3 unifi_opnsense_sync.py --version        # which release this is
```

Or by hand: `cp config.example.toml config.toml`, edit it, and set `OPN_KEY`, `OPN_SECRET`,
`UNIFI_API_KEY` in the environment instead of `--env-file`.

`-c FILE` picks the config file (default: `$UNIFI_OPN_SYNC_CONFIG`, else `config.toml` in the
current folder).

Exit codes: `0` done (or dry run), `1` error (cannot connect, refused, bad config),
`2` stopped by a safety check (too many changes or deletes, empty source), `143`
stopped by SIGTERM (time limit or stop). Use `--force`
only after reading the list of changes.

## Alerts

In `[alerts]`: `ntfy_url` gets a message when a run fails or stops; `healthchecks_url` gets a
ping after every run (`…/fail` when it failed), so a run that stops happening is noticed too.
Write an international host name in its `xn--…` form.

## Where to run it

Every 10 minutes is plenty. Wherever it runs, it must reach the OPNsense and UniFi addresses
(routing, firewall rules, name resolution).

| | Easiest when | Downside |
|---|---|---|
| LXC (systemd timer) | a Proxmox VE host runs OPNsense and UniFi | one more small system to update |
| Docker | a Docker host (e.g. Unraid) is always on | further from the network it syncs; a stopped loop is only noticed through healthchecks.io |
| OPNsense (cron job) | no other always-on machine | not a supported OPNsense setup: puts UniFi secrets on the firewall; a reinstall or configuration restore loses it (run the installer again) |

### Install

On the machine that will run it (as root for `lxc` and `opnsense`):

```sh
curl -fsSLO https://github.com/hfustercabre/sync-opnsense-unifi/releases/latest/download/install.sh
sh install.sh lxc          # or: docker, opnsense
```

(A Debian container has `wget -q` instead of `curl -fsSLO`; OPNsense has `fetch`.)

The installer downloads the files of one release, checks them against its `SHA256SUMS`, puts
them in place and, the first time, starts the guided setup: addresses, keys (hidden), site,
jobs, the LAN cards carrying the VLANs, alerts. Each sign-in is tested as you go. Then it runs
the check and one dry run, and starts the 10-minute runs only if the check passed (on a later
run of the installer, it checks again first). Its last lines say how to run one
now, read the logs and switch to `--apply`.

Runs stay dry runs (they only log the plan) until `SYNC_ARGS=--apply` is set in `sync.env`.
To update, download `install.sh` again (the `curl` line above) and run it: `config.toml` and
`sync.env` are kept.

Installer options: `--release vX.Y.Z` (default: the latest release; `--version` also works), `--dir DIR` (Docker; default
`./unifi-opnsense-sync`), `--dry-run` (show the steps, change nothing), `--no-setup`.

| | Files | Runs | Logs |
|---|---|---|---|
| `lxc` | `/opt/unifi-opnsense-sync/`, `/etc/unifi-opnsense-sync/` | systemd timer, as user `unifisync` | `journalctl -u unifi-opnsense-sync` |
| `docker` | the `--dir` folder | Compose, the official `python:3.15-slim` image as user `nobody` | `docker compose logs -f` |
| `opnsense` | `/usr/local/etc/unifi-opnsense-sync/`, a configd action, a cron hook in `/usr/local/etc/inc/plugins.inc.d/unifisync.inc` | cron, as root | System → Log Files → General, filter `unifi-opnsense-sync` |

Notes:

- Docker needs Docker Compose (on Unraid: the Compose Manager Plus plugin). Without Python 3.11+
  on the host, the setup runs in a throwaway `python:3.15-slim` container.
- Docker: a `verify_tls` CA file goes next to `compose.yaml` as `ca.pem`, readable by all (chmod
  644), with `verify_tls = "/app/ca.pem"`; then download `install.sh` again and run it: it mounts
  the file.
- OPNsense: run it over SSH or in the console's shell (option 8); the setup needs a terminal. The job runs
  `configctl unifisync run` every 10 minutes; a run is stopped after 5 minutes, and one that
  starts while the last is still going is skipped. To stop it, remove `unifisync.inc` and run
  `configctl cron restart`.
- LXC: the service runs sandboxed. It can't see `/home`, `/root`, `/tmp`, `/var/tmp` or
  `/run/user`: put a `verify_tls` CA file in `/etc/unifi-opnsense-sync/`. On Proxmox, if runs
  fail with status `226/NAMESPACE`, turn on the container's nesting (Options → Features).
- `sync.env`: one `KEY=value` per line (no `export`), UTF-8 without a byte-order mark; values
  can't hold spaces (but `SYNC_ARGS=--apply --only vlans` works), quotes or `` \ $ ` ; & | < > ( ) ``.

The setup files are in [`deploy/`](deploy/) for installing by hand.

## Tests

```sh
python3 -m unittest -v test_sync.py test_install.py
```

The tests check the planning logic and do full runs against fake OPNsense, UniFi (UniFi OS with
API key, UniFi OS with password, legacy self-hosted) and alert servers. `test_install.py` runs the installer
under `sh` and `dash` against a fake GitHub, into a temporary folder.

`test_properties.py` checks the name and MAC address helpers with generated input. It needs
[Hypothesis](https://hypothesis.readthedocs.io/), which [uv](https://docs.astral.sh/uv/) fetches for
the run, at the version CI pins:

```sh
uv run --no-project --with "$(grep -o '^hypothesis==[0-9.]*' requirements-ci.txt)" \
    python3 -m unittest -v test_properties.py
```

## Day to day

- Add a device = add its Hosts entry in OPNsense (name, MAC address, address). After the next
  run it shows with that name in UniFi.
- Add `#nounifi` to a Hosts entry's description to keep its name out of UniFi.
- Phones and laptops use a different private Wi-Fi address per Wi-Fi name: the Hosts entry needs
  the address shown for that Wi-Fi name.

## Licence

GPL 3.0: see [LICENSE](LICENSE).
