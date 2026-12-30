# Device names

[← README](../README.md)

OPNsense owns the names. Each entry in Dnsmasq's **Hosts** list (a name, a MAC address and an address) gives its name to
that device in UniFi's client list. Devices UniFi hasn't seen yet are added already named. Devices without a Hosts entry
are left alone, unless [`clear_names`](#clearing-old-names) is on.

## Writing Hosts entries

- Write the MAC address with colons. OPNsense reserves nothing for one with hyphens or dots.
- An entry with a client ID like `01:02:00:5e:00:53:01` counts as one for the MAC address after the `01:`, here
  `02:00:5e:00:53:01`.
- `#nounifi` in the description keeps the name out of UniFi.
- `#name=Meeting room TV` in the description uses that name in UniFi instead of the host name, up to the next `#` or the
  end.
- Phones and laptops use a different private address for each Wi-Fi name. The Hosts entry needs the one shown for that
  Wi-Fi name.

A fixed address you set for a client in UniFi does nothing here: OPNsense hands out the addresses. (Only the
[old direction](#the-old-direction) reserves it.)

## One device in two networks

A device with two Hosts entries for the same MAC address gets the name of the entry with the address UniFi last saw it at.
If none matches, it gets the name of the entry in the same network. A network is a /24 here, unless `networks` in `[names]`
says otherwise:

```toml
[names]
networks = ["172.16.0.0/16"]
```

UniFi may know no address for a wired device. Then its DHCP lease decides, or the leases of other devices in the VLAN of
the network UniFi saw it in. (UniFi's default network has no VLAN: there, those in the OPNsense interface of the same
name.)

If that doesn't leave one name, the device is skipped with a note. Add `#nounifi` to one entry, or the same `#name=…` to
both.

## Devices without a Hosts entry

`list_unreserved = true` in `[names]` lists them in each run, with the last address, network and day UniFi has. It changes
nothing. For a message when a new one shows up, see [New devices](alerts.md#new-devices).

## Clearing old names

`clear_names = true` in `[names]` clears a name the sync gave once its Hosts entry is gone, and removes a device it added
that never connected. Both count toward `max_deletes`.

- An entry with `#nounifi` still counts as there.
- To know its own names, the sync puts a code after the client's note, like `#tablet unifi-sync:5bed85bd`. Leave it there.
- The first run writes one code per named device. If that is more than `max_changes` (50), run it once with `--force`.
- A name changed since then is kept.
- An empty Hosts list clears nothing.
- Use it with only one OPNsense per UniFi site.

## The old direction

The first version copied names from UniFi to OPNsense and reserved each device's current address. That is still in the code
as `names.direction = "unifi_to_opnsense"`, kept for a future two-way mode.
