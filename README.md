<p align="center"><img src="src/panel/panel.svg" width="96" height="96" alt=""></p>

<h1 align="center">Sync OPNsense &amp; UniFi</h1>

<p align="center">Set up your networks and name your devices once, in OPNsense. UniFi follows.</p>

If OPNsense is your router and UniFi runs your switches and Wi-Fi, you end up typing the same things twice: every VLAN,
every device name. This does the second half for you. It looks at both servers every 10 minutes and copies over what
changed.

It is one Python file with no dependencies, or a small container image with a web page to control it.

| Job | What it does | Direction |
|---|---|---|
| `vlans` | Creates a UniFi network for each VLAN on the OPNsense cards you choose, with the same number and name. | OPNsense → UniFi |
| `names` | Gives each device in UniFi the name it has in OPNsense's **Hosts** list. | OPNsense → UniFi, or [both ways](docs/names.md#both-ways) |
| `aliases` | Turns a `#tv` in a UniFi client's note into the firewall alias `unifi_tv`. Off until you switch it on. | UniFi → OPNsense |
| `joins` | Sends you an [ntfy](https://ntfy.sh) message when a device you haven't named shows up. Off until you switch it on. | UniFi → you |
| `wifi` | Adds a note to the run when a Wi-Fi name is on another network than you expect. Changes nothing. Off until you switch it on. | – |

**It changes nothing until you tell it to.** A run only lists what it would do until you add `--apply`, and one that wants
to change or delete a lot at once stops and asks you to look first.

This is a homelab project. The tests run against fake servers, and what it writes to UniFi was also tried on a throwaway
UniFi server. On a live OPNsense and UniFi it has so far only added clients and told of new devices; changing OPNsense's
aliases and names has only been tested against a fake one. Take a backup before you let it write.

## Requirements

- **OPNsense** with **Dnsmasq** as its DHCP server (the default since 25.7), and an API key for it.
- **UniFi Network** on UniFi OS Server or a UniFi console, with an API key. A self-hosted Network Application works too,
  with a username and password and [a few features less](docs/requirements.md#self-hosted-network-application).
- Something that is always on to run it: a Docker or Linux machine, an LXC container, or OPNsense itself. Without Docker or
  the container image, it needs Python 3.11 or later.

[Requirements and keys](docs/requirements.md) says how to make both keys and which rights they need. Look there too if a
run ends with "the answer was cut off".

## Install

Choose where it will run. It has to be able to reach both servers (routing, firewall rules, name resolution).

| | Good when | Keep in mind |
|---|---|---|
| **Container image** | you use Docker, or something else that runs container images | the only one with the web panel; you update it like your other containers |
| **Docker** (installer) | you have a Docker host and prefer files you can read | if it stops, only healthchecks.io tells you |
| **LXC** (installer) | you have a Linux container or machine with systemd | one more small system to keep updated |
| **OPNsense** (installer) | nothing else is always on | OPNsense doesn't support it, and your UniFi keys are then on the firewall |

### With the container image

```sh
docker run -d --name unifi-opnsense-sync --restart unless-stopped \
    -p 8443:8443 -v unifi-opnsense-sync:/config ghcr.io/hfustercabre/sync-opnsense-unifi:latest
docker logs unifi-opnsense-sync        # shows the code the panel asks for
```

Open `https://<the host's address>:8443`. Your browser warns about the certificate, because the panel made its own. Enter
the code, choose a password, and the guided setup does the rest. More in [Container image](docs/container-image.md) and
[The panel](docs/panel.md).

### With the installer

On the machine that will run it, as root for `lxc` and `opnsense`:

```sh
curl -fsSLO https://github.com/hfustercabre/sync-opnsense-unifi/releases/latest/download/install.sh
sh install.sh lxc          # or: docker, opnsense
```

No curl? [Installer](docs/install.md) has the same with `wget` and `fetch`.

It asks for the addresses and keys, tests each sign-in as you go, and finishes with a dry run. If its check passes, it
starts the 10-minute runs, still as dry runs. Its last lines say how to run one now, where the logs are and how to switch
the changes on. [Installer](docs/install.md) has the options, the files it puts in place and how to remove it all.

### First real run

1. **Back up both servers.** UniFi doesn't remember old names, and OPNsense keeps only its last saves. (OPNsense: System →
   Configuration → Backups.) Before you ever restore one, [switch the changes off](docs/command-line.md#restoring-a-backup-later).
2. **Read the dry run.** It lists every change it would make. In the panel, press "Run now", which is a dry run while changes
   are off; elsewhere it is in the log.
3. **Switch the changes on:** in the panel, or with `SYNC_ARGS=--apply` in `sync.env` (installed with Docker: then run
   `docker compose up -d --force-recreate`).

If you'd rather go one step at a time, start with
[only renaming the devices UniFi already knows](docs/command-line.md#one-step-at-a-time).

### Updating

Read the Updating notes of each release since yours in the [changelog](CHANGELOG.md). If they ask for a dry run, switch
the changes off first. Then:

- **Container image:** pull the new image and make the container again. The `/config` volume keeps your settings.
- **Installer:** download `install.sh` again and run it like the first time. It keeps `config.toml` and `sync.env`.

If you switched the changes off, look at the dry run and switch them on again.

## Day to day

**A new device:** add its Hosts entry in OPNsense with a name, its MAC address and an address. After the next run it has
that name in UniFi, even if it has never connected. Write the MAC address with colons, or OPNsense reserves nothing for it.

**A new VLAN:** add it in OPNsense, on one of the cards you chose. Its network shows up in UniFi, ready for a Wi-Fi name. A switch port set to custom
VLANs doesn't carry it until you add it there.

In a Hosts entry's description you can write:

- `#nounifi` to keep that name out of UniFi;
- `#name=Meeting room TV` to show another name in UniFi than the host name.

Phones and laptops use a different private address for each Wi-Fi name. Their Hosts entry needs the one shown for that
Wi-Fi name.

[Device names](docs/names.md) covers two-way names, devices in two networks, networks that aren't a /24 (`networks`) and
clearing old names (`clear_names`). [Networks and Wi-Fi](docs/networks.md) covers DHCP Guarding, renumbering a VLAN and
deleting unused networks.

## TLS

The setup tests each server's certificate. If it is valid, it is checked from then on. If it is self-signed, as on most
home servers, the setup says so and writes `verify_tls = false`: the sync then accepts any certificate, and a device on
your network that gets in between could read your keys. [TLS certificates](docs/tls.md) shows how to close that gap.

## Documentation

| Page | What's in it |
|---|---|
| [Requirements and keys](docs/requirements.md) | the API keys and their rights, versions, which UniFi API does what |
| [Installer](docs/install.md) | options, files, notes for Docker, LXC and OPNsense, removing it |
| [Container image](docs/container-image.md) | tags, settings, running it without the panel |
| [The panel](docs/panel.md) | what it can do, certificate and proxy, a forgotten password |
| [Command line](docs/command-line.md) | running it by hand, exit codes, a careful first run |
| [Device names](docs/names.md) | the `names` job in detail |
| [Networks and Wi-Fi](docs/networks.md) | the `vlans` and `wifi` jobs in detail |
| [Firewall aliases](docs/aliases.md) | the `aliases` job in detail |
| [Alerts and new devices](docs/alerts.md) | ntfy, healthchecks.io and the `joins` job |
| [TLS certificates](docs/tls.md) | checking the servers' certificates |
| [Development](docs/development.md) | the folders and the tests |

Every setting is explained in [`config.example.toml`](config.example.toml).

## Licence

GPL 3.0: see [LICENSE](LICENSE).
