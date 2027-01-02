# Alerts and new devices

[← README](../README.md)

Both kinds of alert are set in `[alerts]`:

- `ntfy_url` gets a message when a run fails or stops, and those about [new devices](#new-devices).
- `healthchecks_url` gets a ping after every run (`…/fail` when it failed). If the runs stop altogether,
  [healthchecks.io](https://healthchecks.io) notices.

The ping's text says how the run ended: `ok`, or `ok: dry run, 3 change(s) not made`, with `(forced)` when `--force` let it
past a limit. When a run fails, both addresses are told why. That can name the first change a server refused, for a client
with its name and MAC address, for a Hosts entry also with its address.

Write an international host name in its `xn--…` form, and percent-encode any other non-ASCII character in the address.

## New devices

With `enabled = true` in `[joins]`, each run sends one ntfy message about the UniFi clients that have no Hosts entry with
their MAC address and that it hasn't told of yet. You get the name, MAC address, address, network, and the maker UniFi
knows. For a made-up MAC address (a phone's random one, some virtual machines') it says "private address" instead of a maker.

**The first message lists all those already there.** Past ntfy's 4,096 bytes it ends with how many more, and a name over 60
characters is cut. The run's output has them all, with their whole names. With about 1,000 devices, writing the codes can
take longer than a run may (5 minutes): the next runs then tell of the rest again.

**Keep the ntfy topic to yourself.** Whoever knows it can read these names and addresses. Pick one that is hard to guess, or
one only you may read on the ntfy server (then set `ntfy_token`).

Good to know:

- Without `ntfy_url`, or with no MAC address in the Hosts list, the job does nothing and says so.
- Phones and laptops can change their private Wi-Fi address. Each new one is a new device.
- A client you added in UniFi that has never connected is told of when it does.
- A dry run prints the message and sends nothing.

### Leaving networks out

`exclude_networks = ["Visitors"]` leaves out the devices on these UniFi networks. Any other new device then waits until
UniFi or a lease tells its network. (A lease counts only while the device is connected.)

- When UniFi has no network with one of these names, for example because you renamed it, a note says so and no message is
  sent until you change the name here. A run that is about to rename one, or to give its name to another network, says it
  too.
- UniFi can name the wrong network for a device. While the device is connected, its VLAN decides if UniFi tells it (on
  Wi-Fi). Once it has left, only UniFi's record is known, so a device you leave out can still be told of.
- With two OPNsense on one UniFi site, each leaves out the other's networks here.

### Where the address and network come from

When UniFi doesn't know them, the sync takes them from the device's IPv4 lease in OPNsense, if it has exactly one and that
fits what UniFi knows. Unless UniFi's default network is on the only card in `parents`, put its card in `default_card`
(`[vlans]`), or leases may be ignored or taken for the wrong network's.

### How it remembers a device

It writes a code in the device's UniFi note, like `unifi-seen:5bed85bd`. Leave it there; it goes once the device has a Hosts
entry. A connected device UniFi keeps no record of (a static address) is added to its client list, without a name, for the
code.

The code is written after the message:

- when ntfy doesn't answer, the next run tries again;
- when ntfy refuses the message (a wrong token), the run fails;
- when UniFi refuses to make or rename a network in that run, no message is sent and the run fails; the next one tries again.
