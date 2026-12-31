# Requirements and keys

[← README](../README.md)

You need OPNsense, a UniFi Network server and an account on each for the sync to sign in with. It is written in Python
3.11+ and uses nothing but the standard library.

## OPNsense

**Dnsmasq** has to be the DHCP server, which is the default since OPNsense 25.7.

### The API key

1. Go to System → Access → Users and add a user just for this, for example `unifisync`.
2. Give it only these privileges:
   - **Services: Dnsmasq DNS/DHCP: Settings**
   - **Interfaces: VLAN**
   - **Firewall: Alias: Edit**, only if you switch on the `aliases` job
   - **System: Deny config write**, only if the sync is to write nothing to OPNsense
3. Under **API keys**, press **+**.

By default the sync only reads OPNsense, and *Deny config write* makes sure of it. Take that privilege away before you
switch on `aliases`, [two-way names](names.md#both-ways) or the [old names direction](names.md#the-old-direction): `--check`
can't see it, and each change would fail with an error that names it.

If the privileges come from a group with **Source Networks**, they count only from those networks.

### A cluster of two

With two OPNsense in a cluster, set `url` to the primary's own address, not the shared one.

### "the answer was cut off"

OPNsense 26.7 can cut off answers over 64 KiB, such as a list of some 200 Hosts entries
([core issue 11312](https://github.com/opnsense/core/issues/11312)). The sync asks again, three times in all. If a run
still ends with "the answer was cut off" and you chose the web interface's SSL ciphers by hand, do one of these:

- go back to the default ciphers (26.7.1 or later);
- set the tunable `kern.ipc.tls.enable` to `0` and restart the web interface.

## UniFi

### The API key

In UniFi Network, go to **Integrations** → Create API Key. (Before Network 11: Settings → Control Plane → Integrations.)

- Only a Super Admin can make a key, and the key can do at most what that admin can.
- To give it fewer rights, lower that admin's role afterwards: Site Admin is enough. UniFi can take 5 minutes to apply a
  new role, so run `--check` again before you make another key.
- With View Only the key can only read, and `--check` fails if a job needs it to write. A local admin in the config still
  writes, but can't make or delete networks.
- If the key has an end date, the runs fail from that day on.
- A key made at unifi.ui.com doesn't work here.

A key needs UniFi Network 9.1.119 or later, and 10.0 for the `vlans` and `wifi` jobs. Before that, use a username and
password.

### When you also need a local admin

Only if UniFi refuses the key on its classic API: that is client names, notes and groups, `default_name = "rename"` and
`delete_unused`. Add a local-only admin (Site Admin, no two-step login) to the config then. A UniFi Fabric member takes
API keys only.

The `vlans` job by itself also signs in with that admin:

- in each run while UniFi has a network OPNsense lacks, to say which clients use it;
- to change a network's name or DHCP Guarding.

An old password means one failed sign-in each time, and UniFi limits sign-ins (see below).

### Self-hosted Network Application

This is the one at `https://<address>:8443`. Its last version is 10.6; UniFi OS Server replaces it. It has no API key, so
the sync uses a local admin's username and password. DHCP Guarding, `delete_unused` and the `wifi` job are not available.

- UniFi refuses more than some 5 sign-ins in a few minutes, and an install alone can need that many. Wait a few minutes
  before you run it again.
- If the login takes it for UniFi OS, or the reverse, set `unifi_os = false` (or `true`) in `[unifi]`. The default,
  `"auto"`, asks the server.
- Behind a proxy that always answers the first page with HTTP 502 or 503, set `unifi_os = false` too. Neither setup
  (`--setup` or the panel's) can go on there: [write `config.toml` by hand](command-line.md#without-the-guided-setup).

## Which UniFi API does what

UniFi has two APIs. With an API key, the sync uses both.

| | Official UniFi Network API | Classic API |
|---|---|---|
| Path | `/proxy/network/integration/v1/…` | `/proxy/network/api/s/<site>/…`; client groups: `/proxy/network/v2/api/site/<site>/…` |
| Documented | yes | no (it is what the UniFi web page uses) |
| Used for | networks (`vlans`), Wi-Fi names (`wifi`) | client names and notes (`names`, `aliases`, `joins`), client groups (`aliases`), a network's new name or DHCP Guarding |
| Sign-in | API key | the same API key; if refused, a local admin's username and password |

Without an API key everything goes through the classic API, with a username and password. DHCP Guarding, `delete_unused`
and the `wifi` job are then not available.

A network's new name or DHCP Guarding goes over the classic API because that changes nothing else. The official API does it
when the classic one can't: the key is refused and no local admin works, UniFi answers the change with an error, or there
are more than three DHCP servers. The official API also puts settings it doesn't know back to their defaults, such as the
network's own IGMP snooping.

If UniFi answers the sign-in or the list of networks for that change with HTTP 429 or 5xx, the run stops, and the next one
tries again. A list that UniFi answers with HTTP 502 or 503 is asked for twice more.
