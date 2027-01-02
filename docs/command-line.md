# Command line

[← README](../README.md)

```sh
python3 src/unifi_opnsense_sync.py --setup                             # asks the addresses and keys, writes config.toml + sync.env
python3 src/unifi_opnsense_sync.py --check --env-file sync.env         # signs in, checks privileges and alerts; changes nothing
python3 src/unifi_opnsense_sync.py --env-file sync.env                 # dry run: only lists the changes
python3 src/unifi_opnsense_sync.py --env-file sync.env --apply         # makes the changes
python3 src/unifi_opnsense_sync.py --env-file sync.env --only vlans    # just one job
python3 src/unifi_opnsense_sync.py --version                           # which release this is
```

This is from a copy of the repository. In an installed copy the script is where the
[installer](install.md#where-everything-is) put it, and in the [container image](container-image.md#how-it-runs) you use
`/app/entrypoint.sh` with the same options.

`-c FILE` picks the config file. Without it, the sync uses `$UNIFI_OPN_SYNC_CONFIG`, or else `config.toml` in the current
folder.

To learn whether a UniFi key may make changes, `--check` reads its admin's role and asks for a new network without any
fields, which UniFi must refuse. The `joins` job does the same before it sends a message, and `names`, with two-way
names, before it writes anything from UniFi to OPNsense.

## Without the guided setup

Run `cp config.example.toml config.toml` and edit it. Set `OPN_KEY`, `OPN_SECRET` and `UNIFI_API_KEY` in the environment
instead of using `--env-file`.

## Running the setup again

`--setup` puts every setting it doesn't ask about (`direction`, `new_addresses`, `groups`, `prefix`,
`exclude_tags`, `dhcp_guard` …) back to its default.

1. If `SYNC_ARGS` in `sync.env` has `--apply`, take it out first (Docker: then run
   `docker compose up -d --force-recreate`).
2. Run the setup.
3. Take your settings from the old config, and `NTFY_TOKEN` from the old `sync.env`. The setup says where it kept them.

## One step at a time

The careful way to a first `--apply`. [Back up both servers](../README.md#first-real-run) before you start, and before each
`--apply` run the same without it and read the list of changes.

1. Run `--check`. No line should start with `FAIL`, and one should say that UniFi `can change` networks and names. A note
   that write rights are not known is fine too: the first `--apply` shows them.
2. Do a dry run (no `--apply`).
3. Set `create_missing = false` in `[names]` and run `--apply --only names`. This only renames clients UniFi already knows;
   the other devices get a note. With two-way names it can also change and add Hosts entries in OPNsense.
4. Set `create_missing = true` and run `--apply --only names` again. This adds those devices.
5. Run `--apply` for the rest: networks, and aliases if you switched them on.

## Restoring a backup later

UniFi keeps no old names. OPNsense's own history keeps only its last saves (100 by default), and each changed alias or
Hosts entry is one of them.

Before you restore one server, take `--apply` out of `SYNC_ARGS` in `sync.env` (Docker: then run
`docker compose up -d --force-recreate`). After restoring, do a dry run before you put `--apply` back. Otherwise an older
OPNsense's VLANs and names go to UniFi, or an older UniFi's tags and client groups go to OPNsense's aliases.
With [two-way names](names.md#both-ways), a `#reserve` in a restored note gives the device a Hosts entry again,
if it has none.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | done, or a dry run |
| `1` | an error: can't connect, refused, bad config, no job switched on; with `--check`, a FAIL line |
| `2` | stopped by a safety check: too many changes or deletes, every alias emptied, no network in UniFi |
| `64` | wrong option |
| `130` | `--setup` was stopped (Ctrl-C or end of input) |
| `143` | stopped by SIGTERM (time limit or stop) |

Use `--force` to go past a safety check only after you have read the list of changes.

### When only part of a run fails

In these cases the other changes are made first, and then the run ends with `1`:

- UniFi refuses a VLAN's network or a client's name;
- OPNsense refuses an alias or, with [two-way names](names.md#both-ways), a Hosts entry;
- with two-way names, a Hosts entry is to be added or renamed from UniFi, but the UniFi sign-in may only read (another change
  to UniFi in that run is refused and still stops it);
- UniFi lists no client at all (`names`, `aliases`, `joins`);
- UniFi's client groups can't be read (`aliases`);
- the `joins` or `wifi` job can't do its check.

These, for example, only give a note:

- a list the sign-in may not read (`joins`, `wifi`);
- OPNsense's leases or VLANs that can't be read to tell a device's address or network (`names`, `joins`);
- UniFi's networks or own devices that can't be read (`names`);
- a client group UniFi doesn't have (`aliases`);
- a UniFi Network before 10.0 (`wifi`).

### Exactly 3,000 clients

When UniFi lists exactly 3,000 clients, the list may be cut short. Each such run adds no client, changes no alias and
deletes nothing, with a note (the alerts still say `ok`), and `joins` doesn't tell of a connected device missing from the
list. Remove old clients in UniFi to end it.
