# Changelog

All notable changes, newest first. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions: [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- A config section that isn't a table (`names = 1`) is named in the error instead of an
  unexpected error or, with `--check`, a traceback.
- `vlans.exclude_tags` takes VLAN numbers only (`99` or `"99"`): `--check` refuses a name, which
  failed every run, and forms like `99.0` or `"+99"`.
- A key, secret, user name, password or ntfy token written in `config.toml` with a line break or
  control character is refused, naming the key, as `env:` values already are.
- An alert address with a space, a control character or a user part (`…@`) is refused, and a bad
  address is no longer quoted in the log (its topic or ping key is secret) or stops the run.
- An ntfy token that isn't plain ASCII text is refused, instead of a warning that blamed the
  address. A bad or unset token skips only the ntfy alert: the healthchecks.io ping still goes.
- An unset alert address skips only its own alert (it stopped both); one that isn't text is
  skipped with a warning instead of a crash.
- Docker: the installer mounts a `ca.pem` next to `compose.yaml` for `verify_tls`, at each
  install and update.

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

[Unreleased]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/hfustercabre/sync-opnsense-unifi/releases/tag/v0.1.0
