# Changelog

All notable changes, newest first. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions: [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Two-way names: with `names.direction = "both"`, a device with a Hosts entry that you rename in UniFi is renamed in
  OPNsense too, and its old DNS name keeps working. Off by default. See [Both ways](docs/names.md#both-ways).
- With it, `#reserve` in a named client's note in UniFi gives the device a Hosts entry, with a free address from
  `names.new_addresses`. The tag then makes no alias.
- In the panel: Both under "Who owns the names", and "Addresses for new devices".

### Changed

- When OPNsense refuses a change because of "System: Deny config write", the run now names that privilege, and makes
  the other changes instead of stopping there (except at a Hosts entry the old names direction writes). It still ends with
  an error.
- The note about Hosts entries made by the old direction now says how to keep using them, instead of telling you to delete
  them.

## [0.7.2] - 2026-12-30

### Changed

- Panel: the icon has no outline any more, and its drawing is bigger, with thinner lines, simpler links
  between the boxes and slightly darker colours.

## [0.7.1] - 2026-12-30

### Changed

- The name shown is now Sync OPNsense & UniFi, in the README and the panel. Commands, folders, services and the image keep
  theirs.
- A shorter README; the details are in `docs/`.
- In the repository, the script is now in `src/`, the tests in `tests/`.

### Updating

- If you run it from a git clone, change your command: the script is now `src/unifi_opnsense_sync.py`. Installed copies and
  the container image need nothing.

## [0.7.0] - 2026-12-30

### Added

- Panel: an icon, for the browser's tab and for pages that list your services (`/icon.svg`, readable without signing in).

## [0.6.2] - 2026-12-29

### Changed

- Nothing for users: one more test of the panel's page. No need to update from 0.6.1.

## [0.6.1] - 2026-12-29

### Changed

- Panel: Pause asks first, and warns of the healthchecks.io alert, if you use it.

## [0.6.0] - 2026-12-28

### Added

- A panel in the container image, at port 8443: a guided setup in the browser, what its runs did (up to 90 days), runs
  and dry runs on request, a pause, turning changes on, and every setting of `config.toml`, with a look at what a change
  would do before it is saved. It has a password and its own certificate (README, The panel). A container without
  `config.toml` serves it from the start (`PANEL=off`: never). One that already has a `config.toml` stays as it is,
  without a panel, until `PANEL=on` is set. Docker: to reach it, publish the port with `-p 8443:8443`. The installer's
  installs (LXC, Docker Compose, OPNsense) have no panel.

## [0.5.0] - 2026-12-26

### Updating

- A VLAN without a description in OPNsense is now called like the interface it is assigned to (not if that is only "OPT"
  and a number, or if the VLAN's device is `default_card`), no longer "VLAN201": with `rename = true` the next run
  renames its UniFi network. Do a dry run first (README, Install), and put the new name in `exclude_networks` and
  `[wifi]` if the old one is there. To keep the old name, write it as the VLAN's description.
- A wired device with several Hosts entries whose address UniFi doesn't know: OPNsense's leases are now matched to its
  UniFi network by VLAN, no longer by the interface's name (still so for UniFi's default network, which has no VLAN). It
  can get another name, or one where it was skipped before: do a dry run first.
- On a UniFi without any client the `names`, `aliases` and `joins` jobs fail and the others go on: the run ends with
  `1`. Before, with `names` or `aliases` on, it ended with `2` before anything was done: if yours does, check
  `unifi.site` first, as the `vlans` job now makes its networks in that site.
- A Hosts entry with a client ID like `01:02:00:5e:00:53:01` now counts as one for the MAC address after the `01:`:
  `joins` and `list_unreserved` no longer tell of its device, and the `names` job gives it the entry's name, in place of
  one it has in UniFi, or adds the device. One that also has an entry by MAC address with another name now has two
  names: see README, Day to day. To keep a name typed in UniFi, also in the case of several entries above, put it in
  each entry as `#name=…`, or add `#nounifi` to each. If no entry had a MAC address of its own, `joins` now sends its
  first message. Do a dry run first.
- With `exclude_networks`, devices that waited for their network are now told of when a DHCP lease in OPNsense tells it.
  Unless UniFi's default network is on the only card in `parents`, set `default_card` first (README, New devices).
- Without an API key, VLANs 4001 to 4009 are now made in UniFi (before: skipped with a note), and a network you made
  there for one gets OPNsense's name: do a dry run first. Put one to leave out in `exclude_tags`, also one an older
  UniFi refuses: each run would fail.
- With UniFi Network before 10.0 too, `--check` now fails for an API key whose admin may only read (there it was a note).
  It also fails for a Hosts or alias list, or in the old names direction the leases, that OPNsense 26.7 cuts off, as the
  runs did already.
- Without an API key, a run now stops when UniFi's first page answers HTTP 502 or 503 three times; before, it took the
  server for the self-hosted Network Application. If a proxy in front of yours always answers so, set
  `unifi_os = false`; `--setup` can't go on there: write `config.toml` by hand (README, Run).
- When a network is made, changed or deleted over the official API and the answer isn't UniFi's, such as a proxy's web
  page, the run now stops; before, the change counted as done.
- When UniFi lists exactly 3,000 clients, its list may be cut short: that run adds no client, changes no alias and
  deletes nothing, with a note; `joins` doesn't tell of a connected device missing from the list. Remove old clients in
  UniFi to end it.

### Added

- A container image, `ghcr.io/hfustercabre/sync-opnsense-unifi`, for Docker and other hosts of OCI images (README,
  Container image). It is built and tested for each release; candidates and betas have their own tags.
- `groups` in `[aliases]`: UniFi client groups fill MAC aliases too, beside the `#tags`. `groups = ["Smart TVs"]` makes
  `unifi_smart_tvs`.
- The message about new devices names each one's maker, or says "private address" when its MAC address is a made-up one
  (a phone's random one, some virtual machines').
- `joins` takes an address or network UniFi doesn't know from the device's IPv4 lease in OPNsense, if it has exactly one.
- `names`, in its default direction, notes a Hosts entry whose MAC address has no colons: OPNsense makes no reservation of
  it.
- `--check` reads the whole Hosts and alias lists, as a run does, and says when the API user lacks **Interfaces: VLAN**,
  which `names`, `joins` and `wifi` can need, when no Hosts entry has a MAC address, when OPNsense's leases can't be read,
  and, for `joins`, when there are IPv4 ones but none on the card it goes by (`default_card`; else the only one in
  `parents`, if another card has one), or when it knows no card and leases are on several.
- `--setup` goes on with the https address when a server redirects an `http://` one there, before it asks for a key;
  else it says that the key goes unencrypted. It also says when `joins` knows no card for UniFi's default network.

### Changed

- A list UniFi answers with HTTP 502 or 503 (busy, or a backup being written) is asked for twice more.
- `delete_unused` deletes nothing while UniFi lists no connected device at all.
- `default_name` no longer gives UniFi's default network a name that is only "OPT" and a number: a note instead.
- A VLAN's network that UniFi Fabric manages is no longer renamed, nor its DHCP Guarding changed: a note instead.
- With Dnsmasq switched off in OPNsense, the old names direction no longer fails when it loads the Hosts entries.
- A Hosts entry or alias that someone deletes in OPNsense during a run is left out of that run, with a warning; the next
  one makes it anew if UniFi still asks for it. Before, the same run did.
- DHCP Guarding is read network by network only when `dhcp_guard` is set: fewer calls.
- `--check` and `--setup` say UniFi's reason for a refused sign-in, for example that the account is locked, no longer only
  that the username or password is wrong.
- When `--check` fails or `--setup` can't go on because a server is only busy (HTTP 502 or 503) or a self-hosted UniFi
  is still starting, they say to try again in a few minutes.
- `--check` without an API key says that `dhcp_guard` does nothing there, as a run does.

### Fixed

- A UniFi OS whose first page redirects to its own sign-in page is no longer taken for the self-hosted Network
  Application, and `--check` no longer fails on it, nor on a self-hosted one behind a proxy that redirects the first page
  to another page of the same server.
- A run no longer fails when UniFi says "Configured network does not exist" while networks are being made: it asks again.
- A network's change that UniFi shows a moment late no longer counts as not made.
- Where a network can only be written whole, a run no longer puts back a name, VLAN, on/off state or (with `dhcp_guard`
  empty) DHCP Guarding that someone changed in UniFi meanwhile, nor turns one given to a UniFi gateway back into a
  Third-party Gateway network.
- When two UniFi networks have the same name and a run renames one of them, no other network gets that name any more.
- A client UniFi has but doesn't list no longer makes each run fail: it gets its name, and `joins` tells of it only once.
- A new client gets only UniFi's Default bandwidth profile. When none was called so, it got the first of the list, with
  its speed limit; without any it wasn't added, and when they couldn't be read, a `names` run and `--check` failed. In
  either of these last two cases `joins` didn't tell of it. A client added with the first of the list keeps that profile:
  change it in UniFi.
- `joins` names the right network for a device connected to one that the same run makes, and leaves it out if
  `exclude_networks` has that one. Before, it went by the device's old network.
- The message about new devices calls a network by the name the same run gives it, not by its old one.
- A wired device with several Hosts entries, last seen before UniFi's default network was renamed, could be skipped or get
  the other entry's name: OPNsense's leases are now matched by the network's present name.
- The alert of a run stopped by its time limit also names the jobs that had failed before.
- A sign-in UniFi answers without a session says to wait, not that rights are missing.
- After an OPNsense reload that took over a minute, the error says that OPNsense may still be working on it. Dnsmasq isn't
  reloaded a second time when it is running by then.
- The README says what `dhcp_guard` has to hold, how to change a VLAN's number, what `delete_unused` can't see, what an
  alias matches and when, and to back up both servers first.

## [0.4.1] - 2026-12-25

### Updating

- `exclude_networks = ["Sensors"]` with both "Sensors" and "Sensors (VLAN 60)" in UniFi: list both before the first
  run, or its message tells of the devices on the second one. Not needed if OPNsense no longer has the first one's VLAN
  and it isn't in `exclude_tags`.
- With `delete_unused = true` and a Wi-Fi name with further passwords, 0.4.0 could keep every unused network ("Not
  known: the network of Wi-Fi ..."). They are now deleted: do a dry run first, and put the VLAN number of one to keep
  in `exclude_tags`.
- From 0.3.2 or earlier: since 0.4.0 the `vlans` job alone also reads UniFi's clients while UniFi has a network
  OPNsense lacks. If UniFi refuses the API key there, each run signs in with the local admin in the config: with an
  old password, that is one failed sign-in per run. Correct it, or take it out if no job needs it.
- If UniFi refuses the API key for client names, the `vlans` job alone now also signs in with the local admin in the
  config to change a network's name or DHCP Guarding.
- With the `vlans` job off, `joins` and `wifi` can need OPNsense's VLANs to tell which network a name means. If the
  API user lacks **Interfaces: VLAN** (it is in the README's list), they then say "not checked".
- While UniFi refuses to make or rename a network, also the default one with `default_name = "rename"`, the `joins`
  message waits, and a run that has one to send fails. Correct the name in OPNsense.
- An IPv6 address in `dhcp_guard` now stops the run and `--check` before anything is done: UniFi takes only IPv4 there,
  and refused every network with it. Take it out.
- With `names.direction = "unifi_to_opnsense"` and `reserve_ip`, a device whose host name Dnsmasq reads as a setting
  (`ignore`, `infinite`, or a number like `201` or `45m`) gets the last four digits of its MAC address added to it.

### Changed

- A VLAN's network or a client name that UniFi refuses no longer stops the run, nor does an alias that OPNsense refuses:
  a warning, the other changes are made, and the run still fails at its end.
- A network name that UniFi may refuse for its length gets a note in the dry run and `--check`: outside 2 to 32
  characters with an API key, else (and for the default network) 1 to 128.

### Fixed

- An OPNsense list that arrives cut off is asked for again, three times in all, and the error says so (OPNsense 26.7
  can cut off answers over 64 KiB).
- With an API key, a network's new name or DHCP Guarding no longer switches off its own IGMP snooping or puts back other
  settings that the official API doesn't know: only what changes is sent, over the classic API. Where that can't be
  done it is as before, or the run stops (README, Which UniFi API does what).
- A network whose DHCP Guarding was saved with empty places can be renamed again.
- `joins` sends no message when the Hosts entries have no MAC address: one entry with just a name was enough for it to
  tell of every device.
- With `prefix = ""`, an alias OPNsense has is no longer emptied because its name is a service on the machine that runs
  the script.
- With an API key and UniFi Network before 9.1.119, the "no site" error says to use a username and password.
- Notes say "UniFi has no record of it" for a device that UniFi may well see, and why an alias is emptied also when it
  was renamed in OPNsense.
- `delete_unused` keeps a network that only one of a Wi-Fi name's further passwords leads to; `[wifi]` can list it.
- `delete_unused` keeps a network that a switch port profile has as its native or voice network. UniFi let it be
  deleted, and put the profile's ports on the default network with every VLAN allowed.
- `default_name = "rename"` no longer fails when UniFi, saving the network, adds its `setting_preference` or leaves
  out a `dhcpdv6_enabled` that is off (Network 11.1.61 does both).
- `--check` no longer fails when UniFi can't tell what uses one network (Network 11.1.56 and 11.1.58 answer HTTP 500
  for some); when it can't for any, a note says so.
- `--check` without an API key says when UniFi has no site called `unifi.site`, with the sites it has.
- `--check` says to renew an expired certificate, and to replace one that Python 3.13 or later refuses (UniFi's own,
  for one).
- The README and the config file say where Network 11 makes API keys; the README and `--check`, that it takes a Super
  Admin.
- "Sensors" in `exclude_networks` or `[wifi]` no longer also means "Sensors (VLAN 60)" while another network is
  called just "Sensors": to leave out both, list both. It still means both when OPNsense no longer has that other
  network's VLAN (and it isn't in `exclude_tags`), as after a VLAN got another number. The run that gives the name to
  another network says so.
- `delete_unused` keeps a network "Sensors (VLAN 60)" that alone stands for a "Sensors" in `exclude_networks`.
- `--setup` goes on when UniFi's clients can't be read for an option: it says why, and leaves the option off.
- `--setup` saves the names its renames give the networks, also one that is free only after another network's rename.
  `default_name = "rename"` takes such a name in the same run.
- `--setup` says why when it skips `delete_unused`, the default network's name or the Wi-Fi check.

## [0.4.0] - 2026-12-24

### Updating

- `--check` has new FAILs, and after one the installer starts no runs (earlier ones go on):
  - the names job can't read UniFi's connected clients or client groups;
  - the vlans job can't read UniFi's networks, or finds none;
  - `ntfy_url` has no topic (`https://ntfy.sh` alone): ntfy took none of those alerts.
- The new jobs and options are off: to use one, copy its lines from `config.example.toml`.

### Added

- New job `joins` (off by default): one ntfy message when UniFi sees devices without a Hosts entry, with
  name, MAC address, address and network. `exclude_networks` leaves networks out; while UniFi has no network
  with one of those names, no message is sent. A code in the client's UniFi note remembers who it told of.
- New job `wifi` (off by default): a note when a Wi-Fi name is on another UniFi network than you expect,
  missing or turned off. Needs a UniFi API key.
- VLANs: `default_name` compares the name of UniFi's default network with OPNsense's interface: a note
  (`"warn"`) or a rename (`"rename"`). `default_card` says which card with several. Off by default.
- VLANs: `delete_unused = true` deletes a UniFi network OPNsense no longer has when nothing uses it, also
  one made by hand. Off by default; needs a UniFi API key.
- Names: `networks` lists the networks that aren't /24, to tell apart the two entries of a device reserved in
  two networks.
- `--setup` asks about all of these but `names.networks`, with the networks and Wi-Fi names it finds.
- `--setup` tests each server's certificate before it asks for a key or password, and writes
  `verify_tls = true` when it is valid.

### Changed

- The note about a UniFi network without an OPNsense VLAN says what still uses it: Wi-Fi names, UniFi
  devices and clients.
- A UniFi network whose VLAN is in `exclude_tags` is noted as left out also when OPNsense doesn't have the VLAN.
- `--check` points to `verify_tls`, not to the address, when a server's certificate isn't trusted.
- `--setup` asks again for an ntfy address without a topic, and for the cards when none is typed.

### Fixed

- An error about UniFi's networks no longer quotes them: they can hold WAN and VPN passwords.
- A connected device whose UniFi network was just renamed is no longer taken for one that moved, so it gets its
  name at once.
- An alert server that takes a message but cuts its answer short gives no warning, and one that never ends
  it no longer holds the run.

## [0.3.2] - 2026-12-23

### Changed

- The README, `config.example.toml` and `--setup` show other example values. Nothing works differently.

## [0.3.1] - 2026-12-23

### Updating

- A wired device with two differently named Hosts entries, skipped until now, gets a name, also over
  one typed in UniFi. To keep that one, put it in both entries as `#name=…`, or add `#nounifi` to both.

### Fixed

- Names: a wired device reserved in two networks is named also when UniFi knows no address for it (a
  UniFi without a gateway of its own): its DHCP lease and the network UniFi saw it in decide.
- `--setup` no longer preselects the card with your provider's VLANs: only cards where a device has a
  DHCP lease on one of the VLANs. When no lease tells, it preselects none.

## [0.3.0] - 2026-12-22

### Updating

- A device with two differently named Hosts entries, skipped until now, gets a name, also over one
  typed in UniFi. To keep that one, put it in both entries as `#name=…`, or add `#nounifi` to both.
- `--check` fails for a read-only UniFi key or admin; the installer then starts no runs (earlier ones
  go on).

### Added

- Names: `#name=Meeting room TV` in a Hosts entry's description is the device's name in UniFi, instead
  of the host name.
- Names: `list_unreserved = true` lists, in each run, the UniFi clients without a Hosts entry (last
  address, network and day). Off by default.
- Names: `clear_names = true` clears a name the script gave once its Hosts entry is gone, and removes a
  client it added that never connected. It marks its names with a code in the client's note. Off by
  default.
- `--check` says whether UniFi lets the sign-in make changes. With a key it asks for a network without
  any fields, which UniFi must refuse.

### Changed

- Names: a device reserved in two networks (two Hosts entries with different names) gets the name of
  the entry for the network it is in, or was last seen in, instead of being skipped for good.
- `--setup` shows the VLANs of each card and preselects the cards with VLANs in use, so it finds a LAN
  card whose interface has another name.

## [0.2.1] - 2026-12-13

### Updating

- A backslash in a `sync.env` value is now refused by `--check --env-file`, the LXC and
  OPNsense installers' checks and OPNsense's runs (systemd and Compose read it differently);
  `--setup` never wrote one.
- Runs and `--check` refuse `opnsense.url` or `unifi.url` with an `@` in it (a user or password,
  `user:pw@`), and a relative CA path in `verify_tls` (scheduled runs start in another folder):
  use a full path.
- `--check` fails when an alert's `env:` variable isn't set: no alert could go out.

### Changed

- The installer stops when `SYNC_ARGS` would make every run fail or do nothing (an option the
  script doesn't take, an inline `# note`, an unknown or empty `--only`, `--setup`, `--check`,
  `--help`, `--version`), naming the reason, even when its check fails. Its check runs with the
  environment the runs get, not the installer's shell, also after the guided setup.
- The LXC installer checks that the service user can open the script, and the LXC and OPNsense
  installers warn about a `config.toml`, `sync.env` or `ca.pem` root doesn't own.
- Names: Hosts entries made by `names.direction = "unifi_to_opnsense"` are skipped in the default
  direction, with a note, instead of overwriting UniFi names with their slugs.
- Names (`unifi_to_opnsense`): Hosts entries that share one mark are left alone, with a note.
- A second `--setup` says when it can't read the old `sync.env` and so can't keep `SYNC_ARGS` and
  `SYNC_INTERVAL`.
- The Docker installer stops on a `SYNC_INTERVAL` the run loop can't use, naming it.
- The LXC and OPNsense installers keep the mode and group set on their folders on updates; a folder
  group or others can write goes back to 0755, and one not owned by root becomes root's.
- Names (`unifi_to_opnsense`): a UniFi fixed IP that isn't one IPv4 address skips the device, with
  a note; an address held by an entry that moves in this run is noted so.
- `--setup` asks again, and `--check` fails, for a server address that answers, but not as OPNsense
  or UniFi; `--setup` also asks again for values with control characters.

### Fixed

- An unreadable UniFi VLAN stops the run as an unexpected answer, instead of counting as "no VLAN"
  (which planned a duplicate network).
- A UniFi network whose VLAN the config leaves out (`vlans.exclude_tags`, `vlans.parents`) is noted as
  left out, not as stale.
- Names (`unifi_to_opnsense`): an own entry edited to another MAC, or with no MAC the sync can read
  after its mark, is left alone, with a note, and words typed after the MAC are ignored, instead
  of planning a second entry OPNsense refuses or deleting the entry.
- Names (`unifi_to_opnsense`): an own entry keeps its name while it holds it (copies, a skipped
  device, or with `prune = false`): another device named the same gets the longer name or waits,
  and takes the name on the run after the entry gives it up.
- `--setup`: an odd site list is an "unexpected answer" and writes nothing; a folder as the config or
  env file is refused; undecodable typed text is asked again; an error after writing is one line.
- `--check` reads the UniFi Network version as runs do, and ends an unexpected error with one line.
- No traceback from: a server answer nested too deep, a UniFi root page with a lone surrogate, a CA
  path with a control character, a config `tomllib` can't read, a name the terminal can't show
  (`--setup` goes on, showing it escaped), a menu answer with thousands of digits, `exclude_tags`
  with a huge number, `python -OO`, the installer's read check on a file it can't open.
- With the output pipe gone (a `logger` that died), runs, `--check` and `--setup` go on, alerts and
  reloads included, and keep their exit status, instead of stopping on the broken pipe (also
  `--help`, `--version`).
- The installer refuses a folder where it writes a file, before it writes any.
- An empty `--only` (`--only ,`, `--only=`) says so, instead of "no jobs switched on" (with
  `--check`'s hint to switch one on in the config).
- The site is matched by short name, then id, then display name: a site displayed "default" can't
  win over the real one.
- A UniFi site or an id with a space or accent is quoted in request paths; a 3xx without an address
  is an unexpected answer, not "redirect to None"; answers without a length are read in steps;
  `--check` reads the Network version once.
- DHCP Guarding lists are compared as addresses: no update every run for a duplicate or another
  IPv6 spelling.
- VLANs: a rename frees its old name in the same run.
- A sign-in secret whose `env:` variable is empty says "environment variable X is empty" (UniFi:
  when no other sign-in is left).
- `SYNC_ARGS` is split on spaces and tabs only, as `sh` does; `sync.env` lines are read as
  systemd reads them; ntfy text is cut at 4000 bytes, never inside a character.
- Ctrl-C while `--setup` keeps the old files leaves them as they were.
- The installer: a backslash in its folder no longer makes a backup on every update; the Docker
  loop no longer expands `*` in `SYNC_ARGS`.

## [0.2.0] - 2026-12-11

### Updating

- OPNsense: a `verify_tls` CA file must be readable by `nobody` (`chmod 644`, in a folder others
  can enter) before you update.

### Added

- `--run-as USER`: started as root, a run goes on as USER once the config and env file are read
  (OPNsense's `run.sh` passes `--run-as nobody`).

### Changed

- The README, the example config and the installer's Docker Compose error: what a host needs is clearer.
- OPNsense: runs read `config.toml` and `sync.env` as root, then go on as `nobody`; the
  installer's check runs the same way.
- The installer's last lines say `Apply: on` when `SYNC_ARGS` in `sync.env` already applies
  (Docker: as the container reads it; no Python needed on the host).
- Docker: the installer stops when `compose.yaml` mounts a `ca.pem` that is gone and the config
  still names it, instead of starting runs that fail.
- A UniFi password sign-in is signed out when a run, `--check` or `--setup` ends, and no longer
  asks for a long session.
- `--check` skips UniFi's root page when `unifi.unifi_os` is `true` or `false`, as runs do.
- Networks made through the classic UniFi API are sent with `networkgroup: "LAN"`.
- Secrets under 8 characters are hidden in the server's part of errors too, where they stand
  alone; a secret is hidden only once it has been sent.
- Advice to add a local-only UniFi admin says a UniFi Fabric member takes API keys only.
- `--setup` writes `unifi_os` as a commented line, as `config.example.toml` has it.
- An alert address with a non-ASCII path or query is refused by `--check` and stops runs, like
  the other refused addresses ("must be ASCII (percent-encode it)"); a fragment isn't checked
  (never sent).
- An unusable `ntfy_url` or `ntfy_token` on an ok run warns "ntfy alerts can't be sent".
- OPNsense: a CA file `nobody` may not read says "Permission denied (read as nobody)".

### Fixed

- Docker: the installer's Compose calls read the override file Compose reads
  (`compose.override.yml` first), not only `compose.override.yaml`. `COMPOSE_FILE` and
  `COMPOSE_ENV_FILES` from the shell are ignored, with a warning.
- `--setup` reads a kept `SYNC_ARGS` as the runs do: `--appl` counts as `--apply`, a value the
  runs refuse doesn't. Its "Next" lines name the Python that ran it, not `python3`.
- Answers with rows or fields of the wrong type end as "unexpected answer", naming it, not as
  "unexpected AttributeError".
- A device waiting for an address held by an entry this run removes says so, not "reserved for
  another device".
- `ignore_tag` with punctuation around it gets no "skipped" note, as `#nodns` doesn't.
- An emptied alias without an id no longer counts every create as a delete.
- A managed OPNsense entry without a name is removed as "an entry", not with a blank name.
- `--check` reports "no jobs switched on" before setting errors, as runs do.
- A SIGTERM while a run signs out of UniFi is reported with an alert, not a silent kill.
- After Ctrl-C, the UniFi sign-out waits 2 s a step, not 10; a second Ctrl-C ends it without a
  traceback.
- A VLAN number with a control character or too many digits is an "unexpected answer" (OPNsense)
  or no VLAN (UniFi), not "unexpected ValueError"; a lease end or UniFi version with too many
  digits is read as unknown. An official-API VLAN of `true` is no VLAN, not VLAN 1.

## [0.1.3] - 2026-12-11

### Updating

- Run `--check` after updating: settings the script doesn't know are now refused, and a `#tag`
  with characters other than letters, digits and `_` no longer makes an alias.

### Changed

- Settings the script doesn't know, or of the wrong type, are refused (with a hint for a near
  miss); a typo was ignored and the job ran with its default.
- `--check` and `--setup` note each server whose certificate isn't checked; the README explains
  TLS. Certificate errors that only Python 3.13+ raises get a hint.
- With an API key, the vlans job refuses UniFi Network below 10.0 (no networks in its API);
  VLANs up to 4009 on Network 10.1.84 and later.
- With an API key, `unifi.site` can be the site's name or id, and the root page isn't probed.
- Aliases: a `#tag` with a character other than letters, digits and `_` is skipped with a note; it
  was cut short, and `#tv-old` joined `#tv`.
- A plan that empties every managed alias (two or more) stops (`--force` allows it); an alias that
  loses more than half its devices counts as a delete.
- A failed reload is tried again after 10 s; then the error says how to apply it in OPNsense.
- After a SIGTERM (a time limit or a stop), the requests left get 60 s and the alerts 20 s more, so
  the alert usually goes out before the kill 90 s later (a slow DNS lookup isn't limited).
- A DHCP Guarding template that gives no address (VLAN 300 in `192.168.{vlan}.1`) leaves the guard
  alone, with a note.
- UniFi's own devices with a reservation are no longer added as clients.
- Docker: the installer pulls the image on each install and update, keeps an edited
  `compose.yaml` as `compose.yaml.bak` (with the date if that one exists; `compose.yaml.sha256`
  tells an edit from an older release's file), and reads `compose.override.yaml` too. The first
  update from 0.1.2 keeps any `compose.yaml` that differs, edited or not.
- LXC: when the service user can't read the config, the installer advises `chgrp unifisync` and
  `chmod 640` instead of `chmod 644`.
- The README says how to remove the LXC and Docker setups and how to set `SYNC_INTERVAL`.
- A dry run that found changes pings healthchecks with "ok: dry run, N change(s) not made".
- No job switched on is an error, with an alert, and `--check` fails (naming a job `--only` asked
  for that is off); the run said "Everything is in sync.". `--setup` asks again when every job is
  answered no.
- `--force` past a limit prints a warning and marks the ping "(forced)".
- A mistyped option exits 64; 2 stays "stopped by a safety check".
- `--setup` run by hand ends with the next steps; a missing config points to `--setup`.
- `--check` fails when UniFi returns no clients and the names or aliases job is on, as the runs do.
- `--setup` refuses one file for both the config and the env file, and lists no VLAN devices as
  interfaces.
- Official UniFi API calls wait up to 45 s (UniFi 11.1.58 notes stalls up to 40 s).
- Without an API key, VLANs outside 2-4000 are skipped with a note too.
- Two VLAN networks that swap names get one note to rename one by hand.
- `--help` shows `--only JOBS`. The README and `config.example.toml` explain `unifi.unifi_os`,
  how the aliases job knows its own aliases, and that the self-hosted Network Application ends
  at 10.6.

### Fixed

- OPNsense: the installer waits for configd's socket before `configctl cron restart`.
- LXC: the installer's read check reads `verify_tls` as the script does: `""` and a CA file for an
  `http://` address no longer stop the timer from starting.
- Log lines under systemd and on OPNsense keep their order: the plan was printed after the error.
- `--check` fails when `opnsense.url` answers HTTP 200 with something that isn't OPNsense, without
  saying "key accepted" first.
- A UniFi sign-in limit (HTTP 429) or a wrong address is no longer reported as a wrong password;
  `--setup` doesn't retry into the limit.
- The aliases job's `--check` names the one privilege it needs; `--setup` says why a value
  starting with `~` is refused.
- A config.toml that isn't UTF-8, or a NUL in sync.env, gives an error instead of a traceback.
- `--setup` no longer saves a refused UniFi username and password once an API key is given, and
  asks again on a digit like "²" instead of crashing.
- A secret typed after `env:` is no longer shown in errors or sent in alerts (when not set, only a
  name in capitals like `OPN_KEY` is shown); a password with an apostrophe is hidden in quoted
  server answers.
- A cut-off error answer is "cannot connect", not a crash; answers over 32 MiB (one, or a list's
  pages together) and endless paging are refused.
- A write OPNsense refused no longer triggers a reload; reloads wait up to 60 s.
- A refused UniFi API key is reported with UniFi's message (it read "None"), and a client create
  refused inside an "ok" answer is reported.
- The password sign-in finds the CSRF token in the UniFi OS session cookie.
- `crop` is skipped as an alias name (reserved on OPNsense 25.7 and 26.1).
- Old direction (UniFi -> OPNsense): a Dnsmasq that stays stopped after the reload is an error,
  and a client whose address another device holds is skipped with a note; two of the script's
  own entries that want each other's address stop the run with an error.
- Docker: a run is stopped after 5 minutes, as on LXC and OPNsense; a hung one held the loop for
  good.
- Docker: a `SYNC_INTERVAL` that isn't a number of seconds is an error and no run starts (the
  runs followed each other with no pause).
- Docker: the installer and the README say to run `docker compose restart` after changing
  `config.toml` (the container kept the file it started with).
- Docker: after a guided setup on the host, the installer runs the check in the container too
  before starting it (the container may not resolve or reach what the host does).
- The installer finds the latest release with BusyBox wget (Alpine), which has no
  `--max-redirect`; a BusyBox wget that doesn't check TLS certificates is refused.
- LXC: the installer finds `useradd` and `runuser` after `su` without `-`, and says when its
  read check could not run instead of blaming the file permissions.
- README: the `wget` and `fetch` lines replace an existing `install.sh` (`wget -q URL` saved the
  update as `install.sh.1`, and the old installer ran).
- `.gitignore` covers the setup's `.bak` and `.new` files beside `config.toml` and `sync.env`.
- `--setup` keeps `SYNC_ARGS` and `SYNC_INTERVAL` from an old `sync.env`, and says when the runs
  still apply (it went back to dry runs every 600 s).
- An OPNsense write not answered "saved" (or "deleted") is an error; any HTTP 200 passed.
- An odd OPNsense leases answer and a classic UniFi list cut short are reported instead of
  crashing or reading part of the list; an official UniFi list without a total is read to its
  last page (it stopped after the first).
- A VLAN network the server sent without an id is not changed.
- A SIGTERM just as a run starts is reported as a stop; one just after it ended isn't.
- Old direction: a hostname still taken after the MAC suffix is skipped with a note; of several
  leases for one device, the address in use stays while its lease lasts, else the newest is used
  (a note when the address is new).

## [0.1.2] - 2026-12-09

### Fixed

- A config section that isn't a table (`names = 1`) is named in the error instead of an
  unexpected error or, with `--check`, a traceback.
- `vlans.exclude_tags` takes VLAN numbers only (`99` or `"99"`): runs and `--check` refuse a name
  (which failed every run) and forms like `99.0` or `"+99"` (which worked).
- A key, secret, user name, password or ntfy token that isn't text, or is written in
  `config.toml` with a line break or control character, is refused, naming the key. A UniFi API
  key or ntfy token that isn't plain ASCII is refused too (its error showed one of its
  characters).
- An error that quotes what OPNsense or UniFi answered hides the keys and password sent to them.
- An alert address is refused, and runs stop with an error naming the key (it used to fail only
  its alert), when it holds a space or control character (one around it, which worked for ntfy,
  too), a user part (`…@`), a host that isn't ASCII (write it as `xn--…`), an IPv4 address in an
  odd form (`192.168.001.010`), or a form Python would misread (`%` or `\` in the host, a bad
  port). It is never contacted, and warnings name only its host (its topic or ping key is
  secret). The guided setup asks again instead of writing it, also for a mistyped scheme
  (`htps://`).
- An `env:` alert address or ntfy token that is unset or holds a control character skips only
  its own alert (it stopped both); with a bad token, the healthchecks.io ping still goes. An
  alert address that isn't text is refused, and its alert skipped instead of a crash.
- A trailing `/` is dropped from the ntfy address (it has no route for it), as it already was
  from a healthchecks.io one, now also before a query (`…/?create=1`). A healthchecks.io address
  with a query gets `/fail` on its path, not in the query, so a failed run is no longer reported
  as a success.
- Docker: the installer mounts a `ca.pem` next to `compose.yaml` as `/app/ca.pem` for
  `verify_tls`, at each install and update (download `install.sh` again to get this), and warns
  when it isn't a file or others can't read it.
- When an update's check fails, the installer says which version the runs go on with (Docker:
  the one before, until the container restarts).

## [0.1.1] - 2026-12-09

### Added

- A run stopped by SIGTERM (systemd's time limit, a container stop) still reloads OPNsense,
  then alerts and exits 143. Docker passes the stop to the run and waits up to 90 s.
- On OPNsense, a run that starts while the last one is still going is skipped and logged; one
  that takes over 5 minutes is stopped, as on LXC.
- The systemd service runs sandboxed (read-only system, no home folders, no capabilities).

### Changed

- `install.sh --version` is now `--release vX.Y.Z` (`--version` still works).
- Runs and `--check` refuse a value of the wrong type (`"false"` in quotes, a `parents` that
  isn't a list of card names, a `max_*`, `unifi_os` or `verify_tls` of the wrong kind) and an
  alert address without `https://` or `http://`. `--check` also refuses a bad
  `names.direction` or `names.name_from`, as runs did. One failing job no longer hides the
  checks of the others.
- `--setup` replaces `config.toml` and `sync.env` only when both are written; on an error
  nothing is replaced. After "is it UniFi OS?" it asks for the API key again too.
- The installer refuses a Docker folder others can write, and checks that the service user
  can read a CA file the config names (a full path the sandboxed service can see).
- Control characters, bidi overrides and characters that can't be printed in names and server
  answers are shown as `?`; server answers in errors and alerts are cut to 200 characters.

### Fixed

- VLAN tags UniFi's API refuses (outside 2-4000) are skipped with a note instead of failing
  every run; so is a network whose fallback name is taken too.
- A secret in an environment variable with a line break is refused, naming the variable,
  instead of showing up in errors and alerts.
- The old names direction stops when OPNsense's host model is empty.
- The setup asks for the VLAN cards by hand when OPNsense's answer is malformed.
- A name with a character that can't be printed no longer stops every run.
- A CA file that can't be read is named in the error.
- A bad alert address no longer shows up whole (with its topic or ping key) in the log.
- The setup's kept `sync.env.bak` is no more readable than the new `sync.env`.

## [0.1.0] - 2026-12-08

First release. Tested against fake servers only, not yet against a real OPNsense or UniFi.

### Added

- Three sync jobs, each one can be switched off:
  - `vlans`: OPNsense VLANs become UniFi Third-party Gateway networks, with optional DHCP Guarding.
  - `names`: OPNsense Dnsmasq Hosts entries name the devices in UniFi.
  - `aliases`: `#tags` in UniFi client notes become OPNsense MAC aliases (off by default).
- Dry run by default; `--apply` makes the changes. Safety stops for too many changes or
  deletes, or an empty source.
- Alerts through ntfy and healthchecks.io.
- `--setup`: a guided setup that writes `config.toml` and `sync.env`.
- `--check`: checks the sign-ins and privileges, changes nothing.
- `--env-file` and `--version`.
- `install.sh`: installs a release, checked against `SHA256SUMS`, as an LXC systemd timer, a
  Docker Compose service, or an OPNsense cron job.

[Unreleased]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.7.2...HEAD
[0.7.2]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/hfustercabre/sync-opnsense-unifi/releases/tag/v0.3.2
