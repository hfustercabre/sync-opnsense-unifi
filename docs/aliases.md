# Firewall aliases

[← README](../README.md)

With the `aliases` job on, you tag devices in UniFi and use the tags in OPNsense's firewall rules. Write `#tv #printer` in a
client's **note** in UniFi, and the device goes into the MAC aliases `unifi_tv` and `unifi_printer`. `#nodns` and the tag in
`ignore_tag` make no alias. With [two-way names](names.md#both-ways), `#reserve` makes none either.

It is off until you set `enabled = true` in `[aliases]`, and the OPNsense user then needs
[one more privilege](requirements.md#the-api-key).

## What to use them for

**Use these aliases to block or group devices, not to grant access.** Whoever is a UniFi admin decides who is in them, and
MAC addresses can be spoofed.

OPNsense turns the MAC addresses into IP addresses once a minute. A device that has just joined is matched up to a minute
later. An address it had before can stay in the alias until another device takes it, or for the time set in Interfaces →
Hostwatch (none by default; before OPNsense 26.7.9: Interfaces → Neighbors → Automatic Discovery).

After a change to an alias, OPNsense loads its firewall rules again. Rules you saved there but haven't applied yet go live
with it.

## Changing and removing tags

An alias is the sync's when its description is exactly `managed by unifi-sync`, so keep that. An alias with the wanted name
and another description is left alone, with a note.

- **A tag you no longer use:** its alias is emptied but never deleted, because rules may use it.
- **Another name:** change the tag (for a group: its name in UniFi and in `groups`) and put the new alias in your rules.
  Don't rename the alias in OPNsense: the next run makes the old name again and empties the renamed one.

Emptying an alias, or taking out more than half of its devices, counts as a delete toward `max_deletes`. If a run would
empty every managed alias (two or more; those of `groups` don't count while one of them stays filled), it stops. `--force`
lets both through.

## UniFi client groups

`groups` in `[aliases]` fills an alias from a UniFi client group too:

```toml
[aliases]
groups = ["Smart TVs"]
```

This puts the group's devices into `unifi_smart_tvs`, together with those tagged `#smart_tvs`. (`#nodns` and `ignore_tag`
fill no alias, but they don't keep a device of the group out.) A bandwidth profile, which older UniFi pages call "Client
Group", is something else and doesn't work here. Groups you don't name are left out.

**The alias's name** is the group's in small letters, with one `_` between words, cut to 31 characters with the prefix. It
leaves out accents, apostrophes, long dashes (`–`) and letters that have no a-z form (`ß`, `ø`). When two different names
give the same alias, only the first in `groups` fills it, and a note says so. A group goes before a `#tag` that is the same
only once cut. UniFi groups of one name (capitals don't count) fill it together.

**When a group is empty or gone:**

- a group without devices, or one you take out of `groups`, empties its alias unless a tag fills it;
- for a group UniFi doesn't have (renamed or deleted), a note says so, and its alias is neither made nor changed;
- when the groups can't be read, no alias is changed and the run fails.

UniFi 11.1.61 has these groups. Older versions may not, and without a UniFi gateway UniFi's web page may not offer them.
