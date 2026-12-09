# Changelog

All notable changes, newest first. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions: [Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/hfustercabre/sync-opnsense-unifi/releases/tag/v0.1.0
