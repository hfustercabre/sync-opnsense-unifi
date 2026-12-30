# Networks and Wi-Fi

[← README](../README.md)

The `vlans` job makes a **Third-party Gateway** network in UniFi for each VLAN on the OPNsense card or cards you name in
`parents`, with the same number and name. The `wifi` job checks which network each Wi-Fi name is on.

## Network names

A network gets the VLAN's description in OPNsense as its name. Without a description, it gets the name of the interface the
VLAN is assigned to (not if that is only "OPT" and a number, or if the VLAN's device is `default_card`). Otherwise it is
"VLAN" and the number, like "VLAN201".

Each run gives it that name again. With `rename = false` in `[vlans]`, only new networks get it. A network that UniFi Fabric
manages keeps its name and DHCP Guarding, with a note: change it there.

**Length.** With an API key, UniFi takes 2 to 32 characters for a new network's name, and that includes the " (VLAN 60)" a
second one of the same name gets. Without a key, and for the default network, it takes 1 to 128 (seen on Network 11.1.61).
The dry run and `--check` have a note for names outside that. They have one for a new name of a network UniFi already has
too, though that can go through up to 128. The run still tries, and fails if UniFi refuses.

## New networks and switch ports

A port or port profile set to custom VLANs doesn't carry a new network until you add it there.

## Changing a VLAN's number

Change it in UniFi's network too, before the next run: its Wi-Fi names and port profiles then stay on it. Otherwise the
sync makes a new network, and they stay on the old one.

## DHCP Guarding

With DHCP Guarding, only OPNsense may hand out addresses in a network. Set `dhcp_guard` in `[vlans]` to OPNsense's own IPv4
address in each VLAN, with `{vlan}` for its number:

```toml
[vlans]
dhcp_guard = "192.168.{vlan}.1"
```

- **A wrong address stops DHCP in that VLAN.** The value is for all VLANs, so leave it empty if one's addresses don't follow
  its number.
- If OPNsense has several addresses, use a list. With two OPNsense in a cluster, list each one's own.
- Empty changes nothing: a guard UniFi has stays until you take it out there, and a new network gets none.
- UniFi's default network isn't covered.

## The default network's name

`default_name` in `[vlans]` compares UniFi's default network (the one without a VLAN) with OPNsense's interface on the card
that carries the VLANs:

- `"off"` (the default) does nothing;
- `"warn"` adds a note when the names differ;
- `"rename"` gives UniFi's network OPNsense's name.

With several cards in `parents`, `default_card` says which one. It never takes a name another UniFi network has or gets, nor
one that is only "OPT" and a number; you get a note instead.

After a rename it reads the network again, and stops with an error if anything but the name changed. It accepts what UniFi
changes itself the first time: `setting_preference` added, and a `dhcpdv6_enabled` that is off left out.

## Networks OPNsense no longer has

A Third-party Gateway network without an OPNsense VLAN gets a note that says what still uses it: Wi-Fi names, UniFi devices,
switch port profiles and clients last seen on it. With `delete_unused = true` in `[vlans]`, it is deleted when none of them
does.

**This also deletes an unused network you made by hand in UniFi.** To keep one, put its VLAN number in `exclude_tags`.

**Read the dry run first**, because UniFi doesn't list every use. These don't show:

- a VLAN that only a switch's trunk port carries;
- a device UniFi never saw, or one that has left and whose network UniFi never stored (many old records have none);
- a network that only a RADIUS server or a single WPA3 password's own VLAN puts devices on, while none is connected there;
- the settings of a single switch port.

**Never deleted:**

- the default network, and any that isn't a Third-party Gateway network;
- one UniFi made itself, or that UniFi Fabric manages;
- one left out by `parents` or `exclude_tags`;
- one named in `exclude_networks` while `[joins]` is on;
- one where a list can't be read;
- any at all when OPNsense shows no VLAN on your cards, when UniFi doesn't tell a connected device's network or VLAN (yet),
  or when it lists no connected device or exactly 3,000 clients.

Deletions count toward `max_deletes`.

## Two networks with the same name

When a VLAN gets another number in OPNsense only, its new UniFi network is called something like "Sensors (VLAN 60)" while
the old one still has the name. The next run after the old one is gone renames it. With `rename = false`, rename it in UniFi
yourself.

Until then, "Sensors" in `exclude_networks` and `[wifi]` means both. The exception is when OPNsense has the old number again
or it is in `exclude_tags`: then list both in `exclude_networks`, and in `[wifi]` the one the Wi-Fi is on. An old one that
`exclude_networks` names is yours to delete.

Two VLANs with the same name in OPNsense get such names too, for good. There, "Sensors" means only the network called just
that: list each one you mean.

## Two OPNsense on one UniFi site

Put the other's VLAN numbers in `exclude_tags`, and set `default_name` in one only.

## Checking Wi-Fi names

In `[wifi]` you write the network you expect each Wi-Fi name on. Each run adds a note when one is on another network, is
missing or is turned off. It changes nothing, and `--setup` can save the current state for you.

```toml
[wifi]
enabled = true
networks = { "Office Wi-Fi" = "Office", "Two bands" = ["Office", "Sensors"] }
```

A name used by several Wi-Fi networks takes a list. The list can also hold the networks its further passwords lead to. For a
Wi-Fi like that, the sync may have to read its whole record in UniFi, passwords too. It uses only the networks in it, and
never shows or saves the rest.
