# The panel

[← README](../README.md)

The panel is a web page in the [container image](container-image.md), at port 8443. **Don't make it reachable from the
internet.**

It shows what its runs did, starts a dry run or a run now, and pauses them. Under Advanced you find every setting of
`config.toml`, whether runs make changes and how often they run. The history goes back 90 days (4 MiB at most, in
`/config/history.json`) and leaves out runs you start in the console.

## Runs and changes

| Button | What it does |
|---|---|
| **Dry run** | lists what would change; sends no alert and no ping. Shown while changes are on, or after a run stopped at a limit |
| **Run now** | the same as a scheduled run, alerts and pings included; with changes off it is a dry run, but with alerts |
| **Check changes** | shows what the next run would do with your new settings, before you save them; sends no alert and no ping |
| **Make these changes** (Overview) | runs once with changes on, even while changes are off |
| **Allow this once** | after a run stopped at a limit, runs once with changes on and past the limits, like `--force`; while changes are off it is called "Make these changes anyway" |

- "Make these changes" and "Allow this once" look at both servers again, so they can make more or other changes than the
  list showed. So does the setup's "Allow once and turn on", which goes past the limits for its first run.
- The setup's dry run sends no alert and no ping either.
- "Check changes" doesn't test whether the keys may write. After you switch a job on, run `--check` in the container.
- Back up both servers before you turn changes on: see [First real run](../README.md#first-real-run).

**Pausing** also holds while the panel is off or can't start, because the pause is a file, `/config/paused`. It stops the
pings too, so healthchecks.io sends an alert if you use it.

## Signing in

A sign-in lasts 7 days, only in the browser you used, at the same address (name or IP) and port.

After five wrong passwords from one address (for IPv6, one network), or 50 from all together, tries have to be 30 seconds
apart. The 50 don't hold up an address that has signed in with this password since the panel started. Behind a proxy, and
in some Docker setups, everyone has the same address. "Forgot it" still gets you in.

### A forgotten password

"Forgot it" prints a new code in the container's log. Anyone who can read that log can set the password.

You can also delete `/config/panel.json`. Then:

- if there is a `config.toml`, set `PANEL=on`, or the panel stays off;
- delete the `panel.crt` and `panel.key` the panel made, or they aren't renewed (do this too if `panel.json` was broken
  when a new password was set);
- restart the container.

## Switching it on or off

The panel is on while `/config` has no `config.toml`, and it stays on once its password is set. If your `config.toml` was
made without it and there is no password yet, it is off until you set `PANEL=on`.

These go on the container or in `sync.env`:

| Setting | What it does |
|---|---|
| `PANEL=on`, `PANEL=off` | turns the panel on; keeps it off for good |
| `PANEL_PORT=<port>` | another port than 8443 |
| `PANEL_HTTP=on` | plain http, for behind a proxy that has a certificate |

Restart the container after changing any of them.

## Certificate and proxy

The panel makes its own certificate, so your browser warns about it. To use your own, put it in `/config` as `panel.crt`
and `panel.key` (without a passphrase), readable by user 65534. A running panel takes it within an hour.

Behind a proxy that has a certificate:

- set `PANEL_HTTP=on`, so the panel speaks plain http;
- have the proxy pass the `Host` header on (nginx: `proxy_set_header Host $host;`);
- serve the panel at the root of its own name, not under a path.

With `PANEL_HTTP=on` and no HTTPS proxy, open the panel by its IP address or a local name (`nas`, `nas.local`). Over plain
http it takes no sign-in under a name a website could have, like `sync.example.com`.

## Keys and settings files

The panel never shows keys, passwords, tokens or alert addresses again once they are saved. Those you type in it are kept
in `sync.env` in plain text, because the runs need them.

If you change a server's address, or set its certificate check to anything but Yes, you have to enter its keys again (for
UniFi, the local admin too). If one of them is set on the container, the panel refuses the change and says what to do.

Saving keeps the old files as `config.toml.panel.bak` and `sync.env.panel.bak`, each until the panel changes that file
again. Your comments in `config.toml` stay, unless the file can't be changed line by line, for example because the changed
value was written over several lines. Then all of them go.
