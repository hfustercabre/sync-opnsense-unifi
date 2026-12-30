# unifi-opnsense-sync

One Python file, no extra packages (Python 3.11+), that keeps OPNsense and a UniFi Network
server (UniFi OS Server, a console, or a self-hosted Network Application) in step. Homelab
prototype: tested against fake servers, its `--check` and dry run also on a real OPNsense and UniFi
server. Writing changes is not tested there yet.

| Job | Direction | What happens |
|---|---|---|
| `vlans` | OPNsense → UniFi | Each VLAN on the OPNsense card(s) you name becomes a **Third-party Gateway** network in UniFi with the same number and name. Optional **DHCP Guarding** (only OPNsense may hand out addresses). Optional too: the default network's name, and deleting unused networks (Networks and Wi-Fi). |
| `names` | OPNsense → UniFi (default) | **OPNsense owns the names.** Each Dnsmasq **Hosts** entry (reservation: name, MAC address, address) gives its name to that device in UniFi's client list. Devices UniFi hasn't seen yet are added already named. Devices without a Hosts entry are left alone, unless `clear_names` is on (Day to day). |
| `aliases` | UniFi → OPNsense (off by default) | `#tags` in a client's UniFi **note** (e.g. `#tv #printer`) become OPNsense firewall aliases of type MAC: `unifi_tv`, `unifi_printer`. `#nodns` and `ignore_tag` make no alias. UniFi client groups can fill them too (`groups`). |
| `joins` | UniFi → ntfy (off by default) | A message when UniFi sees a device that has no Hosts entry (Alerts). |
| `wifi` | a check of UniFi (off by default) | A note when a Wi-Fi name is on another network than you expect. It changes nothing (Networks and Wi-Fi). |

Alias members are whoever UniFi admins tag or put in a client group that fills one, and MAC addresses can be spoofed: use
these aliases to block or group devices, not to grant access. OPNsense turns the MAC addresses into IP addresses once a minute: a
device that has just joined is matched up to a minute later, and an address it had before can stay in the alias until
another device takes it, or for the time set in Interfaces → Hostwatch (none by default; before OPNsense 26.7.9:
Interfaces → Neighbors → Automatic Discovery).

`groups = ["Smart TVs"]` in `[aliases]` fills an alias from a UniFi client group too (not a bandwidth profile, which
older UniFi pages call "Client Group"): its devices go into `unifi_smart_tvs`, together with those tagged `#smart_tvs`
(the tags `#nodns` and `ignore_tag` fill no alias, but don't keep a device of the group out). The alias has the group's
name in small letters, without accents, apostrophes, long dashes (`–`) and letters that have no a-z form (`ß`, `ø`),
with one `_` between words, cut to 31 characters with the prefix. When two different names give the same alias, only the
first in `groups` fills it (a group goes before a `#tag` that is the same only once cut), and a note says so; UniFi
groups of one name (capitals don't count) fill it together. Groups you don't name there are left out. A group without
devices, or one you take out of `groups`, empties its alias unless a tag fills it. For a group UniFi doesn't have
(renamed or deleted) a note says so, and its alias is neither made nor changed. UniFi 11.1.61 has these groups; older
versions may not, and without a UniFi gateway UniFi's web page may not offer them. When they can't be read, no alias is
changed and the run fails.

An alias is the script's when its description is exactly `managed by unifi-sync`: keep it. An alias with the wanted name
and another description is left alone, with a note. When a tag is no longer used, its alias is emptied, never deleted
(rules may use it). Don't rename one in OPNsense: the next run makes the old name again and empties the renamed one. For
another name, change the tag (a group: its name in UniFi and in `groups`) and put the new alias in your rules. Emptying
an alias, or taking more than half of its devices, counts as a delete toward `max_deletes`; a plan that empties every
managed alias (two or more; those of `groups` don't count while one of them stays filled) stops the run. `--force` lets
both through.

After a change to an alias OPNsense loads its firewall rules again: rules you saved there but haven't applied yet go
live with it.

The old names direction (UniFi → OPNsense, reserving the device's current address) is still
in the code as `names.direction = "unifi_to_opnsense"`, kept for a future two-way mode.

## Which UniFi API does what

| | Official UniFi Network API | Classic API |
|---|---|---|
| Path | `/proxy/network/integration/v1/…` | `/proxy/network/api/s/<site>/…`; client groups: `/proxy/network/v2/api/site/<site>/…` |
| Documented | yes | no (what the UniFi web page uses) |
| Used for | networks (`vlans` job), Wi-Fi names (`wifi`) | client names and notes (`names`, `aliases`, `joins`), client groups (`aliases`), a network's new name or DHCP Guarding |
| Sign-in | API key | the same API key; if refused, a local admin username + password |

A new name or DHCP Guarding goes over the classic API because it changes only that. Where it can't (the key is refused
and no local admin works, UniFi answers the change with an error, or more than three DHCP servers), the official one
does it, and also puts settings it doesn't know back to their defaults, such as the network's own IGMP snooping. If
UniFi answers the sign-in or the list of networks for that change with HTTP 429 or 5xx, the run stops instead, and the
next one tries again. A list UniFi answers with HTTP 502 or 503 is asked for twice more.

Without an API key everything goes through the classic API with a username + password
(DHCP Guarding, `delete_unused` and the `wifi` job are then not available).

## Requirements

- OPNsense with **Dnsmasq** as DHCP server (default since 25.7).
- An OPNsense API key: System → Access → Users → a dedicated user (for example `unifisync`) with
  only the privileges it needs (**Services: Dnsmasq DNS/DHCP: Settings**, **Interfaces: VLAN**,
  plus **Firewall: Alias: Edit** if the aliases job is on), then **API keys → +**. With the aliases job off the sync
  only reads OPNsense: give the user **System: Deny config write** too. Take it away before you switch on aliases or the
  old names direction: `--check` can't see it, and each change would fail with HTTP 500. Privileges from a group with **Source Networks** count only from those networks.
- With two OPNsense in a cluster, `url` is the primary's own address, not the shared one.
- OPNsense 26.7 can cut off answers over 64 KiB, such as a list of some 200 Hosts entries
  ([core issue 11312](https://github.com/opnsense/core/issues/11312)). The sync then asks again, three times in all.
  If a run still ends with "the answer was cut off" and you chose the web interface's SSL ciphers by hand, go back to
  the default ones (26.7.1 or later), or set the tunable `kern.ipc.tls.enable` to `0` and restart the web interface.
- A UniFi API key: UniFi Network → **Integrations** (before Network 11: Settings → Control Plane →
  Integrations) → Create API Key. Only a Super Admin can make one, and it has its admin's rights at most. With an
  end date, the runs fail from that day on. A key made at unifi.ui.com doesn't work here. For fewer rights, give its
  admin a lower role afterwards: Site Admin is enough. With View Only the key can only read, and `--check` fails if a job
  needs it to write; a local admin in the config still writes, but can't make or delete networks. UniFi can take 5
  minutes to apply a new role: then run `--check` again before you make another key.
  With a key you need UniFi Network 9.1.119 or later, for the `vlans` and `wifi` jobs 10.0; before that, use a
  username and password.
  Only if the key is refused on the classic API (client names, notes and groups, `default_name = "rename"`,
  `delete_unused`): a local-only admin (Site Admin, no two-step login; a UniFi Fabric member takes API
  keys only). The `vlans` job alone then signs in with it too: in each run while UniFi has a network OPNsense lacks
  (to say which clients use it), and to change a network's name or DHCP Guarding. An old password is one failed
  sign-in each time, and UniFi limits sign-ins (next point).
- Self-hosted Network Application (`https://<address>:8443`; its last version is 10.6, UniFi OS Server replaces it): no
  API key; a local admin (username + password). DHCP Guarding, `delete_unused` and the `wifi` job are not available.
  UniFi refuses more than some 5 sign-ins in a few minutes, and an install alone can need that many: wait a few minutes
  before you run it again. If the login takes it for UniFi OS (or the reverse), set `unifi_os = false` (or `true`) in
  `[unifi]`; the default `"auto"` asks the server. Behind a proxy that always answers the first page with HTTP 502 or
  503, set `false` too; neither setup (`--setup`, the panel's) can go on there: write `config.toml` by hand (Run).

## Run

```sh
python3 unifi_opnsense_sync.py --setup           # asks the addresses and keys, writes config.toml + sync.env
python3 unifi_opnsense_sync.py --check --env-file sync.env   # signs in, checks privileges and alerts; changes nothing
python3 unifi_opnsense_sync.py --env-file sync.env           # dry run: prints the plan only
python3 unifi_opnsense_sync.py --env-file sync.env --apply   # make the changes
python3 unifi_opnsense_sync.py --env-file sync.env --only vlans   # just one job
python3 unifi_opnsense_sync.py --version        # which release this is
```

Or by hand: `cp config.example.toml config.toml`, edit it, and set `OPN_KEY`, `OPN_SECRET`,
`UNIFI_API_KEY` in the environment instead of `--env-file`.

`--setup` run again puts back the default of each setting it doesn't ask about (`groups`, `prefix`, `exclude_tags`,
`dhcp_guard` …). First take `--apply` out of `SYNC_ARGS` in `sync.env`, if it is there (Docker: then run
`docker compose up -d --force-recreate`); afterwards take your settings from the old config, and `NTFY_TOKEN` from the
old `sync.env` (`--setup` says where it kept them).

`-c FILE` picks the config file (default: `$UNIFI_OPN_SYNC_CONFIG`, else `config.toml` in the
current folder).

To learn whether a UniFi key may make changes, `--check` (and the `joins` job before it sends a message)
reads its admin's role and asks for a new network without any fields, which UniFi must refuse.

Exit codes: `0` done (or dry run), `1` error (cannot connect, refused, bad config, no job
switched on; `--check`: a FAIL line), `2` stopped by a safety check (too many changes or deletes,
every alias emptied, no network in UniFi), `64` wrong option, `130` `--setup` stopped (Ctrl-C or end of input), `143`
stopped by SIGTERM (time limit or stop). Use `--force` only after reading the list of changes.
When UniFi refuses a VLAN's network or a client's name, or OPNsense an alias, or UniFi lists no client at all (`names`,
`aliases`, `joins`), or its client groups can't be read (`aliases`), or the `joins` or `wifi` job can't do its check,
the other changes are made first, then the run ends with `1`. Only a note, for example: a list the sign-in may not read
(`joins`, `wifi`), OPNsense's leases or VLANs that can't be read to tell a device's address or network (`names`,
`joins`), UniFi's networks or own devices that can't be read (`names`), a client group UniFi doesn't have (`aliases`),
and a UniFi Network before 10.0 (`wifi`). When UniFi lists exactly 3,000 clients, the list may be cut short: each such
run adds no client, changes no alias and deletes nothing, with a note (the alerts still say `ok`), and `joins` doesn't
tell of a connected device missing from the list. Remove old clients in UniFi to end it.

### First real run

Download a backup of both servers first (OPNsense: System → Configuration → Backups). UniFi keeps no old names, and
OPNsense's own history keeps only its last saves (100 by default); each changed alias is one. Before you restore one
server later, take `--apply` out of `SYNC_ARGS` in `sync.env` (Docker: then run
`docker compose up -d --force-recreate`), and do a dry run after it, before you put `--apply` back: an older OPNsense's
VLANs and names go to UniFi, an older UniFi's tags and client groups to OPNsense's aliases.

Before each `--apply`, run the same without it and read the list of changes:

1. `--check`: no line starts with `FAIL`, and one says that UniFi `can change` networks and names
   (or a note that write rights are not known: the first `--apply` shows them).
2. A dry run (no `--apply`).
3. `create_missing = false` in `[names]`, then `--apply --only names`: only renames the clients
   UniFi already knows; the other devices get a note.
4. `create_missing = true`, then `--apply --only names`: adds those devices.
5. `--apply`: the rest (networks, and aliases if switched on).

## TLS

The setup tests each address before it sends a key or password; `--setup` says the result before it asks for them, the
panel once it has connected. If the certificate is valid for that address, it checks it from then on and writes
`verify_tls = true`; if not (a self-signed one), it says so and writes `verify_tls = false`, which `--check` notes: any
certificate is accepted. A device on the LAN that gets between the sync and a server (ARP or DNS spoofing) could then
read the OPNsense key and secret and the UniFi key or password, and answer in the server's place. To check the
certificate:

1. Save the server's certificate (or the CA that signed it) as a PEM file, e.g. from the
   browser's certificate viewer, or OPNsense's System → Trust.
2. Set `verify_tls = "<the file's full path>"` in that server's section (Docker, LXC and
   OPNsense: see the notes under Install). A Docker container trusts only its own list of CAs: it can
   refuse a certificate the setup found valid on the host; give it the CA file.
3. Write the `url` with a name the certificate holds (an IP address works only if the
   certificate lists it), then run `--check`.

Behind a reverse proxy with a valid certificate, `verify_tls = true` works with the proxy's name in
`url` (not tested through a proxy yet).

OPNsense's own certificate names only the firewall's full name, not its address. It lasts 397 days and isn't renewed
by itself: renew it before then, and save the new one in the file. With a certificate from your own CA
(System → Trust) and that CA's file in `verify_tls`, a renewed one needs nothing here.

Python 3.13 and later (the Docker image too) check certificates more strictly (an Authority Key Identifier, critical
Basic Constraints): a home-made certificate that worked on 3.11 can be refused; make a new one. UniFi's own
(`unifi.local`) can be refused too, even as its own CA file: give UniFi another certificate, or leave
`verify_tls = false`.

## Alerts

In `[alerts]`: `ntfy_url` gets a message when a run fails or stops, and the `joins` job's;
`healthchecks_url` gets a ping after every run (`…/fail` when it failed), so a run that stops
happening is noticed too.
Its text says how the run ended: `ok`, `ok: dry run, 3 change(s) not made`, with `(forced)` when
`--force` let it past a limit. A failed run's says why, to both addresses; it can name the first change a server
refused, for a client with its name and MAC address.
Write an international host name in its `xn--…` form; percent-encode any other non-ASCII
character in the address.

### New devices

`enabled = true` in `[joins]` sends one ntfy message per run about the UniFi clients that have no Hosts entry with their
MAC address and that it hasn't told of yet: name, MAC address, address, network, and the maker UniFi knows, or "private
address" when its MAC address is a made-up one (a phone's random one, some virtual machines'). An address or network
UniFi doesn't know comes from the device's IPv4 lease in OPNsense, if it has exactly one and that fits what UniFi knows.
Unless UniFi's default network is on the only card in `parents`, put its card in `default_card` (`[vlans]`), or leases
may be ignored or taken for the wrong network's. The first message lists all those already there; past ntfy's 4,096
bytes it ends with how many more, and a name over 60 characters is cut. The run's output has them all, with their whole
names.

- `exclude_networks = ["Visitors"]` leaves out the devices on these UniFi networks. Any other new
  device then waits until UniFi or a lease tells its network (a lease counts only while the device is connected). When
  UniFi has no network with one of these names (you renamed it), a note says so and no message is sent until you change
  the name here. A run that is about to rename one, or to give its name to another network, says it too.
- UniFi can name the wrong network for a device. While it is connected, its VLAN decides if UniFi tells it (on
  Wi-Fi); once it has left, only UniFi's record is known, so a device you leave out can still be told of.
- A client you added in UniFi that has never connected is told of when it does.
- It remembers a device by a code in its UniFi note, like `unifi-seen:5bed85bd`: leave it there. It
  goes once the device has a Hosts entry. A connected device UniFi keeps no record of (a static address)
  is added to its client list, without a name, for the code.
- The code is written after the message: when ntfy doesn't answer, the next run tries again; when it refuses
  the message (a wrong token), the run fails. A dry run prints the message and sends nothing.
- In a run where UniFi refuses to make or rename a network no message is sent, and the run fails; the next one tries
  again.
- With about 1,000 devices in the first message, writing the codes can take longer than a run may (5 minutes):
  the next runs tell of the rest again.
- With two OPNsense on one UniFi site, each leaves out the other's networks here.
- Without `ntfy_url`, or with no MAC address in the Hosts list, it does nothing and says so.
- Phones and laptops can change their private Wi-Fi address: each new one is a new device.
- Whoever knows the ntfy topic can read these names and addresses: pick one that is hard to guess, or one
  only you may read on the ntfy server (then set `ntfy_token`).

## Where to run it

Every 10 minutes is plenty. Wherever it runs, it must reach the OPNsense and UniFi addresses
(routing, firewall rules, name resolution).

| | Easiest when | Downside |
|---|---|---|
| LXC (systemd timer) | a Linux container or machine is always on | one more small system to update |
| Docker | a Docker host is always on | a stopped loop is only noticed through healthchecks.io |
| Container image | something else runs OCI images, for example as LXC containers | as Docker; no installer, and an update is a new container |
| OPNsense (cron job) | no other always-on machine | not a supported OPNsense setup: puts UniFi secrets on the firewall; a reinstall loses it, and a configuration backup doesn't hold it (run the installer again) |

### Install

On the machine that will run it (as root for `lxc` and `opnsense`):

```sh
curl -fsSLO https://github.com/hfustercabre/sync-opnsense-unifi/releases/latest/download/install.sh
sh install.sh lxc          # or: docker, opnsense
```

(Without curl: `wget -qO install.sh URL` on Debian, `fetch -o install.sh URL` on OPNsense, with
the URL above.)

The installer downloads the files of one release, checks them against its `SHA256SUMS`, puts
them in place and, the first time, starts the guided setup: addresses, keys (hidden), site,
jobs, the cards carrying the VLANs, alerts, and the optional checks with the networks and Wi-Fi names it
finds. Each sign-in is tested as you go. Then it runs
the check and one dry run, and starts the 10-minute runs only if the check passed and the script
takes `SYNC_ARGS` (on a later run of the installer, it checks again first). Its last lines say how to run one
now, read the logs and switch to `--apply` (or that it is on).

Runs stay dry runs (they only log the plan) until `SYNC_ARGS=--apply` is set in `sync.env`.
To update, first read the Updating notes of each release since yours in [CHANGELOG.md](CHANGELOG.md). If they ask for a
dry run, take `--apply` out of `SYNC_ARGS`. Then download `install.sh` again (as above) and run it: `config.toml` and
`sync.env` are kept. After the dry run put `--apply` back (Docker: then run `docker compose up -d --force-recreate`).

Installer options: `--release vX.Y.Z` (default: the latest release; `--version` also works), `--dir DIR` (Docker; default
`./unifi-opnsense-sync`), `--dry-run` (show the steps, change nothing), `--no-setup`.

| | Files | Runs | Logs |
|---|---|---|---|
| `lxc` | `/opt/unifi-opnsense-sync/`, `/etc/unifi-opnsense-sync/`, `unifi-opnsense-sync.service` and `.timer` in `/etc/systemd/system/`, the system user `unifisync` | systemd timer, as user `unifisync` | `journalctl -u unifi-opnsense-sync` |
| `docker` | the `--dir` folder | Compose, the official `python:3.15-slim` image as user `nobody` | `docker compose logs -f` |
| `opnsense` | `/usr/local/etc/unifi-opnsense-sync/`, a configd action, a cron hook in `/usr/local/etc/inc/plugins.inc.d/unifisync.inc` | cron, as user `nobody` (after reading `sync.env` as root) | System → Log Files → General, filter `unifi-opnsense-sync` |

Notes:

- Docker needs Docker Compose. Without Python 3.11+ on the host, the setup runs in a throwaway
  `python:3.15-slim` container.
- Docker: a `verify_tls` CA file goes next to `compose.yaml` as `ca.pem`, readable by all (chmod
  644), with `verify_tls = "/app/ca.pem"`; then download `install.sh` again and run it: it mounts
  the file.
- Docker: after changing `config.toml`, run `docker compose restart` (the container keeps the
  file it started with).
- Docker: each run of the installer pulls the image again and replaces `compose.yaml` (one you
  edited is kept as `compose.yaml.bak`, or with the date if that exists; `compose.yaml.sha256`
  tells it apart): put your own additions in `compose.override.yaml`, which it reads too.
- Docker: runs every 600 seconds; `SYNC_INTERVAL=<seconds>` in `sync.env` changes it (then
  `docker compose up -d --force-recreate`; the installer stops on 0 or one that isn't a number).
- OPNsense: run it over SSH or in the console's shell (option 8); the setup needs a terminal. The job runs
  `configctl unifisync run` every 10 minutes; a run is stopped after 5 minutes, and one that
  starts while the last is still going is skipped. To stop it, remove `unifisync.inc` and run
  `configctl cron restart`.
- OPNsense: a `verify_tls` CA file must be readable by `nobody` (chmod 644, in a folder others
  can enter, e.g. `/usr/local/etc/unifi-opnsense-sync/`).
- LXC: the service runs sandboxed. It can't see `/home`, `/root`, `/tmp`, `/var/tmp` or
  `/run/user`: put a `verify_tls` CA file in `/etc/unifi-opnsense-sync/`. If runs fail with
  status `226/NAMESPACE`, allow nesting for the container on its host.
- `sync.env`: one `KEY=value` per line (no `export`), UTF-8 without a byte-order mark; values
  can't hold spaces (but `SYNC_ARGS=--apply --only vlans` works), control characters, quotes or
  `` \ $ ` ; & | < > ( ) ``, or start with `~` (`--check --env-file`, the LXC and OPNsense
  installers' checks, OPNsense's runs and the container image's refuse a `\`).

### Container image

`ghcr.io/hfustercabre/sync-opnsense-unifi`, for amd64 and arm64: the official Python image with the script, as user
65534 (`nobody`). It needs no privileges, only the volume `/config`, and port 8443 for its [panel](#the-panel) (Docker:
`-p 8443:8443`; another host port works too, for example when a self-hosted UniFi application has 8443).

| Tag | What |
|---|---|
| `latest`, `X.Y`, `X.Y.Z` | the newest release, the newest one of X.Y, that release |
| `X.Y.Z-rc.N`, `X.Y.Z-beta.N` | a candidate or a beta of the next release |
| `stg`, `dev` | what is being tested, what is being worked on |

Start a container with it and a volume or folder at `/config` that user 65534 can write to; the volume keeps the
settings when a new image replaces the container. Then open `https://<its address>:8443` (Docker: the host's address):
the panel's guided setup asks for the addresses and keys. It leaves the default network's name, unused networks,
networks left out of new devices and Wi-Fi names to Advanced. The code it wants first is in the container's log. Or run
the setup in the container's console:

```sh
docker exec -it NAME /app/entrypoint.sh --setup      # elsewhere: the same command in the container's console
```

Or put `config.toml` and `sync.env` in `/config` yourself, readable by user 65534. The container waits for them, runs
every 600 seconds (`SYNC_INTERVAL` in `sync.env`) and reads both again for each run: a change needs no restart. Runs only
log the plan until `SYNC_ARGS=--apply` is set in `sync.env`. The same command with `--check`, or `--only names`, is one
run with these options.

- A variable set on the container (`OPN_KEY`, `SYNC_ARGS` ...) wins over its line in `sync.env`. The host's pages can
  show such variables: keep keys in `sync.env`.
- A `verify_tls` CA file goes into `/config` too: `verify_tls = "/config/ca.pem"`.

#### The panel

A web page in the container image, at port 8443: what its runs did (kept 90 days, 4 MiB at most, in
`/config/history.json`; not ones started in the console), a dry run or a run now, a pause, and under Advanced every
setting of `config.toml`, whether runs make changes and how often they run; "Check changes" shows what the next run
would do before you save.

- It is on while `/config` has no `config.toml`, and stays on once its password is set. With a `config.toml` made
  without it, and no password yet, it is off until `PANEL=on` is set, on the container or in `sync.env`. `PANEL=off`:
  never. `PANEL_PORT=<port>`: another port. After a change to one of these or to `PANEL_HTTP`, restart the container.
- It makes its own certificate, so the browser warns. To use yours, put it in `/config` as `panel.crt` and
  `panel.key` (without a passphrase), readable by user 65534; a running panel takes it within an hour. Behind a proxy
  that has one: `PANEL_HTTP=on`, then the panel speaks plain http. The proxy has to pass the `Host` header on (nginx:
  `proxy_set_header Host $host;`). Serve it at the root of its own name, not under a path. With `PANEL_HTTP=on`
  and no HTTPS proxy, open it by its IP address or a local name (`nas`, `nas.local`): over plain http it takes no sign-in
  under a name a website could have, like `sync.example.com`.
- After five wrong passwords from one address (IPv6: one network), or 50 from all together, tries must be 30 seconds
  apart; the 50 don't hold up an address that has signed in with this password since the panel started. Behind a proxy,
  and in some Docker setups, everyone has the same address. "Forgot it" still gets in.
- A sign-in lasts 7 days, only in the browser where you signed in, at the same address (name or IP) and port.
- A pause also holds while the panel is off or can't start: it is the file `/config/paused`. It stops the pings too, so
  healthchecks.io, if you use it, sends an alert.
- "Dry run", "Check changes" and the setup's dry run send no alert and no ping; "Run now" does, like a scheduled run:
  with changes off it is a dry run, but with alerts.
- "Check changes" doesn't test whether the keys may write: after switching a job on, run `--check` in the container.
- "Make these changes" on Overview runs once with changes on, also while changes are off; it looks again, so it can make
  more or other changes than listed.
- After a run stopped at a limit, "Allow this once" ("Make these changes anyway" while changes are off) runs once with
  changes on and past the limits, like `--force`; the setup's "Allow once and turn on" does so for its first run. These
  look again too.
- Before you turn changes on, back up both servers ([First real run](#first-real-run)).
- Password forgotten: "Forgot it" prints a new code in the container's log. Anyone who can read that log can set the
  password. If you delete `/config/panel.json`, set `PANEL=on` if there is a `config.toml` (or the panel stays off).
  After deleting `panel.json`, or if it was broken when a new password was set, also delete the `panel.crt` and
  `panel.key` the panel made (or they aren't renewed), and restart the container.
- Keys, passwords, tokens and alert addresses are never shown again. The ones typed in the panel are kept in `sync.env`
  in plain text, as the runs need them. Changing a server's address, or its certificate check to anything but
  Yes, needs its keys again (for UniFi the local admin too). With one of them set on
  the container, the panel refuses the change and says what to do.
- Saving keeps the old files as `config.toml.panel.bak` and `sync.env.panel.bak`, each until the panel changes that file
  again. Comments in `config.toml` stay, unless it can't be changed line by line (say the changed value was written over
  several lines): then all of them go.
- Don't make it reachable from the internet.

### Remove it

- LXC: `systemctl disable --now unifi-opnsense-sync.timer`, delete the two units in
  `/etc/systemd/system/` and run `systemctl daemon-reload`; delete `/opt/unifi-opnsense-sync/` and
  `/etc/unifi-opnsense-sync/`; `userdel unifisync`.
- Docker: `docker compose down` in the folder, then delete the folder.
- Container image: delete the container and its volume.

The setup files are in [`deploy/`](deploy/) for installing by hand.

## Tests

```sh
python3 -m unittest -v test_sync.py test_install.py test_image.py test_panel.py
```

The tests check the planning logic and do full runs against fake OPNsense, UniFi (UniFi OS with
API key, UniFi OS with password, legacy self-hosted) and alert servers. `test_install.py` runs the installer
under `sh` and `dash` against a fake GitHub, into a temporary folder. `test_image.py` tests the container image's
start script the same way, and the image itself when `UNIFISYNC_TEST_IMAGE` names one (its first lines say how); it
needs `jq`.
`test_panel.py` tests the panel against the fake servers; it needs the `openssl` command, and `node` for the page's own
script (`test_panel.js`).

`test_properties.py` checks the name and MAC address helpers with generated input. It needs
[Hypothesis](https://hypothesis.readthedocs.io/), which [uv](https://docs.astral.sh/uv/) fetches for
the run, at the version CI pins:

```sh
uv run --no-project --with "$(grep -o '^hypothesis==[0-9.]*' requirements-ci.txt)" \
    python3 -m unittest -v test_properties.py
```

## Networks and Wi-Fi

**Names.** A network is called like the VLAN's description in OPNsense; without one, like the interface the VLAN is
assigned to (not if that is only "OPT" and a number, or if the VLAN's device is `default_card`); else "VLAN" and its
number, like "VLAN201". Each run gives it that name again; with `rename = false` in `[vlans]` only a new network gets
it. One that UniFi Fabric manages keeps its name and DHCP Guarding, with a note: change it there.

**New networks and switch ports.** A port or port profile set to custom VLANs doesn't carry a new network until you add it
there.

**DHCP Guarding.** `dhcp_guard` in `[vlans]` is OPNsense's own IPv4 address in each VLAN, `{vlan}` standing for its
number: `"192.168.{vlan}.1"`, or a list when it has several (with two OPNsense in a cluster, each one's own). A wrong
address there stops DHCP in that VLAN. The value is for all VLANs: leave it empty if one's addresses don't follow its
number. Empty changes nothing: a guard UniFi has stays until you take it out there, and a new network gets none. UniFi's
default network isn't covered.

**Another number for a VLAN.** Change it in UniFi's network too, before the next run: its Wi-Fi names and port profiles stay
on it. Otherwise the sync makes a new network, and they stay on the old one.

**The default network's name.** `default_name` in `[vlans]` compares UniFi's default network (the one without a VLAN)
with OPNsense's interface on the card that carries the VLANs: `"warn"` adds a note when the names differ, `"rename"`
gives UniFi's OPNsense's name, `"off"` (the default) does nothing. With several cards in `parents`, `default_card` says
which one. It never takes a name another UniFi network has or gets, nor one that is only "OPT" and a number (a note
instead). After a rename it reads the network again, and stops with an error if anything but the name changed (or what
UniFi changes itself the first time: `setting_preference` added, a `dhcpdv6_enabled` that is off left out).

**Short and long names.** With an API key, UniFi takes 2 to 32 characters for a new network's name, with the
" (VLAN 60)" that a second one of the same name gets; without a key, and for the default network, 1 to 128 (seen on
Network 11.1.61). For others the dry run and `--check` have a note, also for a new name of a network UniFi has, which
can go through up to 128. The run still tries, and fails if UniFi refuses.

**Networks OPNsense no longer has.** A Third-party Gateway network without an OPNsense VLAN gets a note that
says what still uses it: Wi-Fi names, UniFi devices, switch port profiles, and clients last seen on it.
`delete_unused = true` in `[vlans]` deletes it when all of these show nothing.

- **This also deletes an unused network you made by hand in UniFi.** Put its VLAN number in `exclude_tags`
  to keep it.
- UniFi doesn't list everything: a VLAN that only a switch's trunk port carries shows no use, and a device
  UniFi never saw isn't counted, nor one that has left and whose network UniFi never stored (many old records
  have none). Nor does it show a network that only a RADIUS server or a single WPA3 password's own VLAN puts devices on while
  none is connected there, or the settings of a single switch port. Read the dry run first.
- When a VLAN gets another number in OPNsense only, its new UniFi network is called like "Sensors (VLAN 60)" while
  the old one still has the name. The next run after the old one is gone renames it; with `rename = false`,
  rename it in UniFi. Until then "Sensors" in `exclude_networks` and `[wifi]` means both, unless OPNsense has the
  old number again or it is in `exclude_tags`: then list both in `exclude_networks`, and in `[wifi]` the one the Wi-Fi
  is on. An old one that `exclude_networks` names is yours
  to delete.
- Two VLANs with the same name in OPNsense get such names too, for good. There "Sensors" means only the
  network called just that: list each one you mean.
- Never deleted: the default network, one that isn't a Third-party Gateway network, one UniFi made itself or UniFi Fabric
  manages, one left out by `parents` or `exclude_tags`, one named in `exclude_networks` while `[joins]` is on, one where a
  list can't be read, and any when OPNsense shows no VLAN on your cards, UniFi doesn't tell a connected device's network or
  VLAN (yet), or it lists no connected device or exactly 3,000 clients.
  Deletions count toward `max_deletes`.
- With two OPNsense on one UniFi site, put the other's VLAN numbers in `exclude_tags`, and set `default_name` in
  one only.

**Wi-Fi names.** `[wifi]` holds the network you expect each Wi-Fi name on, and each run adds a note when one is
on another, missing or turned off. `--setup` can save the current state. A name used by several Wi-Fi
networks takes a list, which can also hold the networks its further passwords lead to:

```toml
[wifi]
enabled = true
networks = { "Office Wi-Fi" = "Office", "Two bands" = ["Office", "Sensors"] }
```

For a Wi-Fi with further passwords the script may have to read its whole record in UniFi, passwords too: it uses
only the networks in it, and never shows or saves the rest.

## Day to day

- Add a device = add its Hosts entry in OPNsense (name, MAC address, address). After the next
  run it shows with that name in UniFi. Write the MAC address with colons: OPNsense reserves nothing for one with
  hyphens or dots. An entry with a client ID like `01:02:00:5e:00:53:01` counts as one for the MAC
  address after the `01:`, here `02:00:5e:00:53:01`.
- A fixed address set for a client in UniFi does nothing here (only the old names direction reserves it): OPNsense hands
  out the addresses.
- Add `#nounifi` to a Hosts entry's description to keep its name out of UniFi.
- Add `#name=Meeting room TV` to it to use that name in UniFi instead of the host name (up to the
  next `#` or the end).
- A device reserved in two networks (two Hosts entries, one MAC address) gets the name of the entry
  with the address UniFi last saw it at, else of the one in the same network: a /24, unless `networks` in
  `[names]` says otherwise (`networks = ["172.16.0.0/16"]`). UniFi may know no address
  for a wired device: then its DHCP lease decides, or other devices' in the VLAN of the network UniFi saw it
  in (UniFi's default network has none: in the OPNsense interface of the same name). If that doesn't leave one name, it is
  skipped with a note: add `#nounifi` to one entry, or the same `#name=…` to both.
- `list_unreserved = true` in `[names]` lists, in each run, the UniFi clients without a Hosts entry:
  last address, network and day, as UniFi has them. It changes nothing.
- `clear_names = true` in `[names]` clears a name the script gave once its Hosts entry is gone (one
  with `#nounifi` still counts as there), and removes a device it added that never connected. Both
  count toward `max_deletes`. To know its names, it puts a code after the client's note, like
  `#tablet unifi-sync:5bed85bd`: leave it there. The first run writes one per named device: over
  `max_changes` (50), run it once with `--force`. A name changed since is kept. An empty Hosts list
  clears nothing. Only for one OPNsense per UniFi site.
- Phones and laptops use a different private Wi-Fi address per Wi-Fi name: the Hosts entry needs
  the address shown for that Wi-Fi name.

## Licence

GPL 3.0: see [LICENSE](LICENSE).
