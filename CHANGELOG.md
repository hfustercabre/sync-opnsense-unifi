# Changelog

All notable changes, newest first. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions: [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `install.sh --release vX.Y.Z` picks a release (`--version vX.Y.Z` still works).
- A run stopped by SIGTERM (systemd's time limit, a container stop) still reloads OPNsense,
  then alerts and exits 143. Docker passes the stop to the run and waits up to 90 s.
- On OPNsense, a run that starts while the last one is still going is skipped and logged.
- The systemd service runs sandboxed (read-only system, no home folders, no capabilities).

### Changed

- `--check` refuses what a run would refuse: a wrong value type (`"false"` in quotes, a
  `parents` that isn't a list), an unknown names direction or field, a bad `max_*` number.
  One failing job no longer hides the checks of the others.
- `--setup` replaces `config.toml` and `sync.env` only when both are written; on an error
  nothing is replaced. After "is it UniFi OS?" it asks for the API key again too.
- The installer refuses a Docker folder others can write, and checks that the service user
  can read a CA file the config names (a full path the sandboxed service can see).
- Control characters in names and server answers are shown as `?`; server answers in
  errors and alerts are cut to 200 characters.

### Fixed

- VLAN tags UniFi's API refuses (outside 2-4000) are skipped with a note instead of failing
  every run; so is a network whose fallback name is taken too.
- A secret in an environment variable with a line break is refused, naming the variable,
  instead of showing up in errors and alerts.
- The old names direction stops when OPNsense's host model is empty.
- The setup asks for the VLAN cards by hand when OPNsense's answer is malformed.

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

[Unreleased]: https://github.com/hfustercabre/sync-opnsense-unifi/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/hfustercabre/sync-opnsense-unifi/releases/tag/v0.1.0
