# Device names

[← README](../README.md)

OPNsense owns the names, unless you choose [both ways](#both-ways) or [the old direction](#the-old-direction). Each entry in
Dnsmasq's **Hosts** list (a name, a MAC address and an address) gives its name to that device in UniFi's client list. Devices
UniFi hasn't seen yet are added already named. Devices without a Hosts entry are left alone, unless
[`clear_names`](#clearing-old-names) is on or, with both ways, you [ask for an entry](#new-hosts-entries-from-unifi).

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
[old direction](#the-old-direction) reserves it.) With both ways, [`#reserve`](#new-hosts-entries-from-unifi) reserves an
address that the sync picks.

## One device in two networks

A device with two Hosts entries for the same MAC address gets the name of the entry with the address UniFi last saw it at.
If none matches, it gets the name of the entry in the same network. A network is a /24 here, unless `networks` in `[names]`
says otherwise:

```toml
[names]
networks = ["172.16.0.0/16"]
```

With [both ways](#both-ways), set it too for each network that isn't a /24 and whose DHCP range has a domain for the whole
interface. Else the sync can take the wrong domain there: the old name with its domain can be wrong after a rename, and a
device can get a DNS name that, with its domain, is one of your servers' or another entry's.

UniFi may know no address for a wired device. Then its DHCP lease decides, or the leases of other devices in the VLAN of
the network UniFi saw it in. (UniFi's default network has no VLAN: there, those in the OPNsense interface of the same
name.)

If that doesn't leave one name, the device is skipped with a note. Add `#nounifi` to one entry, or the same `#name=…` to
both.

## Both ways

With `direction = "both"` in `[names]`, a device with a Hosts entry that you rename in UniFi is renamed in OPNsense too.
Entries with `#nounifi` are left alone on both sides. An entry with no name in OPNsense is left alone too: give it one there
first. UniFi's own access points and switches are not clients: renaming one in UniFi changes nothing in OPNsense.

| Since the last run | What happens |
|---|---|
| Renamed in UniFi | Its Hosts entry gets the new name. |
| Renamed in OPNsense | UniFi gets the new name. |
| Renamed on both, differently | UniFi gets OPNsense's name, and a note tells you. |
| Name cleared in UniFi | OPNsense's name is put back. |

An entry with `#name=` is named by it. To rename such a device in OPNsense, change or remove the `#name=`: changing the
host name alone changes only the DNS name, not the name in UniFi.

An entry with several MAC addresses has one name: rename one of the devices and the others get it too. Give them different
new names, and OPNsense's name is put back, with a note. If a device has two Hosts entries, those that had the old name get
the new one.

After a rename in UniFi:

- **Links to the old name keep working:** it stays in the entry's aliases, alone and with the domain. Delete them when you no
  longer need them. (A rename in OPNsense keeps no old name.)
- The host name is the UniFi name if OPNsense takes it and it doesn't end in a hyphen, else the name in letters, digits and
  hyphens (accents go, and letters with no a-z form, like `ß` or `ø`, are left out). With
  `name_from = "host"`, the exact name then goes after `#name=` in the description: `Meeting room TV` becomes
  `meeting-room-tv` with `#name=Meeting room TV`.
- With `name_from = "description"`, the new name replaces the description, which is left empty if the new host name is that
  name. In an entry with `#name=` and other text, only the `#name=` part changes.
- If the DNS name can't change, it stays, and the new name is written only in the description. A note says why: for example,
  another device has that name, or the entry has no address. The sync doesn't try again by itself: once the reason is gone,
  set the host name in OPNsense.
- A UniFi name with a `#`, or with a line break or other hidden control character, can't be written in OPNsense. Both sides
  stay as they are, with a note.

The sync changes only the host name, aliases and description of an entry. It never changes an address or a MAC address, and
never deletes an entry. OPNsense restarts Dnsmasq when a run changes or adds entries: a moment without DNS and DHCP.
It also loads its firewall rules again: rules and Dnsmasq settings you saved there but haven't applied yet go live with it.

Before you switch it on:

- Whoever may edit clients in UniFi can then change DNS names in OPNsense and, with
  [`new_addresses`](#new-hosts-entries-from-unifi), give a device a reserved address. No device gets the DNS name `unifi`,
  `wpad`, `isatap` or `localhost`, or one in `url` under `[opnsense]` or `[unifi]` or in an alert address, unless it has it
  in OPNsense. Besides these, only names in Hosts entries count as taken: a device can get a name that another one without
  an entry uses over DHCP.
- A network that isn't a /24 may need [`networks`](#one-device-in-two-networks), also one in `new_addresses`.
- Take **System: Deny config write** away from the [API user](requirements.md#the-api-key).
- The first run writes a code after the note of each client with a Hosts entry, like `#tablet unifi-sync:5bed85bd`, to see
  later which side changed. Leave it there. If that run has more than `max_changes` (50) changes, allow it once (`--force`; in
  the panel, **Allow this once**).
- Until a device has its code, OPNsense's name wins. Codes that `clear_names` or an earlier use of both ways wrote count, so
  then the first run can already rename entries.
- Use it with only one OPNsense per UniFi site.
- Without the panel, if `--apply` is already on, take it out first and look at a dry run.

### New Hosts entries from UniFi

First say which addresses the sync may give out, for each network. Without them, it adds no entry. Write each network with the
size its OPNsense interface has (here a /24): one that spans several VLANs can give a device another VLAN's address.

```toml
[names]
direction = "both"
new_addresses = { "198.51.100.0/24" = "198.51.100.100-198.51.100.149" }
```

A second range in the same network goes in a list: `["198.51.100.20-198.51.100.29", "198.51.100.100-198.51.100.149"]`.

Then give the device a name and write `#reserve` in its note in UniFi. The next run adds a Hosts entry with that name and a
free address, and takes the tag off. The device gets the address when it next asks for one, for example when it reconnects.

- The device has to be connected, with an address from OPNsense's DHCP in one of those networks. Until then the tag waits,
  with a note that says why. A wired device whose address UniFi doesn't show works only on a VLAN, and only while it has
  a single DHCP lease running.
- It keeps its current address if that is in the range and not taken. Else it gets the lowest free one.
- An address counts as taken when a Hosts entry, a DHCP lease or a connected client has it. The sync sees an address set on
  the device itself only if UniFi shows it for a connected client. Leave the others out of the range: those of devices that
  are switched off or not connected through UniFi, of wired ones UniFi shows no address for, and of UniFi access points and
  switches.
- The sync never gives the first two and last two addresses of a network (`.0`, `.1`, `.254` and `.255` in a /24).
- Its host name is made as after a rename. If that one is taken, or Dnsmasq would read it as a setting (like `10m`), it ends
  in the last four digits of the MAC address. If that doesn't work either, or the name has no letters a-z or digits for one, the
  entry has no DNS name.
- A device that already has a Hosts entry keeps it: only the tag goes.
- With [New devices](alerts.md#new-devices) on, a device it hasn't told of yet is still announced in the run that adds its
  entry (unless no Hosts entry had a MAC address yet). If that message isn't sent then (ntfy is down, for example), it
  doesn't come later.

## Devices without a Hosts entry

`list_unreserved = true` in `[names]` lists them in each run, with the last address, network and day UniFi has. It changes
nothing. For a message when a new one shows up, see [New devices](alerts.md#new-devices).

## Clearing old names

`clear_names = true` in `[names]` clears a name the sync gave once its Hosts entry is gone, and removes a device it added
that never connected. Both count toward `max_deletes`.

- An entry with `#nounifi` still counts as there.
- To know its own names, the sync puts a code after the client's note, like `#tablet unifi-sync:5bed85bd`. Leave it there.
- The first run writes one code per named device. If that run has more than `max_changes` (50) changes, allow it once
  (`--force`; in the panel, **Allow this once**).
- With [both ways](#both-ways), a name you typed in UniFi that went to OPNsense counts as one the sync gave: it is cleared
  too.
- A name changed since then is kept.
- An empty Hosts list clears nothing.
- Use it with only one OPNsense per UniFi site.

## The old direction

An older direction copies names only from UniFi to OPNsense, and reserves each device's current address. It still works, with
`names.direction = "unifi_to_opnsense"`, but [both ways](#both-ways) is the better choice.

The other directions skip the entries the old direction made. To bring one over, replace `unifi-sync:…` in its description
with `#name=` and the name the device has in UniFi, and add the MAC address if the entry has none. OPNsense can't have a name
with a `#`: take it out of the name in UniFi first. Don't delete the entry: that would end its DNS name and any reservation.
