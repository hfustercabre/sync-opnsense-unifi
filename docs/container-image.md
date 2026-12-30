# Container image

[← README](../README.md)

`ghcr.io/hfustercabre/sync-opnsense-unifi`, for amd64 and arm64, is the official Python image with the sync and its
[panel](panel.md) in it. It runs as user 65534 (`nobody`) and needs no privileges, just a volume at `/config` and port 8443
for the panel. It also runs where container images are used without Docker, for example as LXC containers.

| Tag | What you get |
|---|---|
| `latest`, `X.Y`, `X.Y.Z` | the newest release, the newest one of X.Y, that release |
| `X.Y.Z-rc.N`, `X.Y.Z-beta.N` | a candidate or a beta of the next release |
| `stg`, `dev` | what is being tested, what is being worked on |

## Starting it

```sh
docker run -d --name unifi-opnsense-sync --restart unless-stopped \
    -p 8443:8443 -v unifi-opnsense-sync:/config ghcr.io/hfustercabre/sync-opnsense-unifi:latest
```

`/config` can be a volume or a folder, as long as user 65534 can write to it. It holds your settings, so they are still
there when a new image replaces the container. If 8443 is taken on the host, say by a self-hosted UniFi application, use
another host port.

Then set it up in one of three ways:

- **In the browser.** Open `https://<its address>:8443` (with Docker, the host's address). The panel first asks for a code,
  which is in the container's log, and then for the addresses and keys. It leaves four things to Advanced: the default
  network's name, unused networks, networks left out of new devices, and Wi-Fi names.
- **In the container's console.** With Docker:

  ```sh
  docker exec -it unifi-opnsense-sync /app/entrypoint.sh --setup
  ```

  Elsewhere, run `/app/entrypoint.sh --setup` in the container's console.
- **By hand.** Put `config.toml` and `sync.env` in `/config`, readable by user 65534. The container waits for them.

## How it runs

It runs every 600 seconds, or every `SYNC_INTERVAL` seconds if `sync.env` sets it. Both files are read again for each run,
so a change needs no restart. Runs only log what they would do until `sync.env` has `SYNC_ARGS=--apply`.

For a single run with other options, use the console command with `--check`, or `--only names`, in place of `--setup`.

A variable set on the container itself (`OPN_KEY`, `SYNC_ARGS` and so on) wins over its line in `sync.env`. The host's own
pages can show those variables, so keep keys in `sync.env`. [What `sync.env` accepts](install.md#what-syncenv-accepts)
applies here too.

A CA file for `verify_tls` goes into `/config`: `verify_tls = "/config/ca.pem"`.

If the container stops, nothing tells you unless you use [healthchecks.io](alerts.md).

## Removing it

Delete the container and its volume.
