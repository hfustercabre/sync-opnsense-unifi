# Installer

[← README](../README.md) · Prefer the container image? See [Container image](container-image.md).

`install.sh` puts the sync on an LXC container or Linux machine with systemd (`lxc`), a Docker host (`docker`) or
OPNsense itself (`opnsense`). Run it on that machine, as root for `lxc` and `opnsense`:

```sh
curl -fsSLO https://github.com/hfustercabre/sync-opnsense-unifi/releases/latest/download/install.sh
sh install.sh lxc          # or: docker, opnsense
```

Without curl, download the same address with `wget -qO install.sh URL` on Debian or `fetch -o install.sh URL` on OPNsense.

## What it does

1. Downloads the files of one release, checks them against its `SHA256SUMS` and puts them in place.
2. The first time, starts the guided setup. It asks for the addresses, the keys (hidden as you type), the site, the jobs,
   the cards that carry the VLANs and the alerts, and offers the optional checks with the networks and Wi-Fi names it
   finds. It tests each sign-in as you go.
3. Runs the check and one dry run.
4. Starts the 10-minute runs, only if the check passed and the script takes `SYNC_ARGS`. When you run the installer again
   later, it checks again first.

Its last lines say how to run one now, how to read the logs, and how to switch to `--apply` (or that it is on).

Runs stay dry runs, which only log what they would do, until `sync.env` has `SYNC_ARGS=--apply`. With Docker, run
`docker compose up -d --force-recreate` after you change `sync.env`.

## Options

| Option | What it does |
|---|---|
| `--release vX.Y.Z` | installs that release instead of the latest (`--version` works too) |
| `--dir DIR` | Docker: the folder to use (default `./unifi-opnsense-sync`) |
| `--dry-run` | shows the steps, changes nothing |
| `--no-setup` | skips the guided setup |

## Updating

1. Read the Updating notes of each release since yours in the [changelog](../CHANGELOG.md).
2. If they ask for a dry run, take `--apply` out of `SYNC_ARGS`.
3. Download `install.sh` again and run it as above. It keeps `config.toml` and `sync.env`.
4. After the dry run, put `--apply` back (Docker: then run `docker compose up -d --force-recreate`).

## Where everything is

| | Files | Runs | Logs |
|---|---|---|---|
| `lxc` | `/opt/unifi-opnsense-sync/`, `/etc/unifi-opnsense-sync/`, `unifi-opnsense-sync.service` and `.timer` in `/etc/systemd/system/`, the system user `unifisync` | systemd timer, as user `unifisync` | `journalctl -u unifi-opnsense-sync` |
| `docker` | the `--dir` folder | Compose, the official `python:3.15-slim` image as user `nobody` | `docker compose logs -f` |
| `opnsense` | `/usr/local/etc/unifi-opnsense-sync/`, a configd action, a cron hook in `/usr/local/etc/inc/plugins.inc.d/unifisync.inc` | cron, as user `nobody` (after reading `sync.env` as root) | System → Log Files → General, filter `unifi-opnsense-sync` |

To install by hand, take the script from [`src/`](../src/), `config.example.toml` from the repository's top folder and the
rest from [`deploy/`](../deploy/).

## Notes for Docker

- You need Docker Compose. If the host has no Python 3.11+, the setup runs in a throwaway `python:3.15-slim` container.
- After changing `config.toml`, run `docker compose restart`: the container keeps the file it started with.
- Each run of the installer pulls the image again and replaces `compose.yaml`, so put your own additions in
  `compose.override.yaml`, which Compose reads too. If you edited `compose.yaml`, your copy is kept as
  `compose.yaml.bak`, or with the date if that exists (`compose.yaml.sha256` is how it tells).
- It runs every 600 seconds. `SYNC_INTERVAL=<seconds>` in `sync.env` changes that; then run
  `docker compose up -d --force-recreate`. The installer stops on 0 or anything that isn't a number.
- A CA file for `verify_tls` goes next to `compose.yaml` as `ca.pem`, readable by all (chmod 644), with
  `verify_tls = "/app/ca.pem"`. Then download `install.sh` again and run it: it mounts the file.

## Notes for LXC

- The service runs in a sandbox and can't see `/home`, `/root`, `/tmp`, `/var/tmp` or `/run/user`. Put a CA file for
  `verify_tls` in `/etc/unifi-opnsense-sync/`.
- If runs fail with status `226/NAMESPACE`, allow nesting for the container on its host.

## Notes for OPNsense

- This is not a supported OPNsense setup, and it puts your UniFi keys on the firewall.
- Run the installer over SSH or in the console's shell (option 8): the setup needs a terminal.
- The job runs `configctl unifisync run` every 10 minutes. A run is stopped after 5 minutes, and one that starts while the
  last is still going is skipped.
- A CA file for `verify_tls` has to be readable by `nobody`: chmod 644, in a folder others can enter, such as
  `/usr/local/etc/unifi-opnsense-sync/`.
- Reinstalling OPNsense loses the sync, and a configuration backup doesn't hold it. Run the installer again.
- To stop it, remove `unifisync.inc` and run `configctl cron restart`.

## What `sync.env` accepts

One `KEY=value` per line, without `export`, in UTF-8 without a byte-order mark. Values can't:

- hold spaces (`SYNC_ARGS=--apply --only vlans` is fine, though), control characters, quotes or `` \ $ ` ; & | < > ( ) ``;
- start with `~`.

A `\` is refused by `--check --env-file`, by the checks of the LXC and OPNsense installers, by OPNsense's runs and by the
container image.

## Removing it

- **LXC:** run `systemctl disable --now unifi-opnsense-sync.timer`, delete the two units in `/etc/systemd/system/` and run
  `systemctl daemon-reload`. Then delete `/opt/unifi-opnsense-sync/` and `/etc/unifi-opnsense-sync/`, and run
  `userdel unifisync`.
- **Docker:** run `docker compose down` in the folder, then delete the folder.
- **OPNsense:** delete `/usr/local/etc/inc/plugins.inc.d/unifisync.inc` and run `configctl cron restart`, which stops the
  runs. Then delete `/usr/local/etc/unifi-opnsense-sync/`, which holds your keys, and
  `/usr/local/opnsense/service/conf/actions.d/actions_unifisync.conf`, and run `service configd restart`.
