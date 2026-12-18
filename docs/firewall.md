# Firewall operator guide

This guide covers the router's packet filter: object groups, access lists, and how to
see what the firewall does. The acceleration backends (flowtable, XDP) are in
[firewall-acceleration.md](firewall-acceleration.md); NAT and the WAN/LAN zones of a home
router are in [home-router.md](home-router.md).

The firewall is nftables. Everything it loads lives in `table inet bgprouter` (and the NAT
tables), and every change replaces the whole table in one `nft -f` transaction: the kernel
runs either the old ruleset or the new one, never half of each.

## Object groups

Object groups name a set of addresses, services, MAC addresses or interfaces once, so
access lists (and NAT and policy routing) can refer to it by name. The syntax is IOS XE's;
the `mac` and `interface` group types are extensions, because IOS has no equivalent.

```
object-group network SERVERS
 description public web servers
 host 192.0.2.10
 192.0.2.64 255.255.255.192
 range 192.0.2.200 192.0.2.203
 host 2001:db8::10
 2001:db8:1::/64
 group-object MORE-SERVERS
!
object-group service WEB
 tcp eq 80
 tcp eq 443
 tcp-udp range 8000 8010
 udp source range 1000 2000 eq 53
 icmp echo
 icmpv6 echo-request
 gre
 group-object DNS
!
object-group mac PRINTERS
 0011.2233.4455
!
object-group interface INSIDE
 interface eth1
 interface eth2
```

| Group | Members |
|---|---|
| `network` | `host A`, `A.B.C.D MASK` (a subnet mask, not a wildcard), `A.B.C.D/M`, `X:X::X/M`, `range FIRST LAST`. IPv4 and IPv6 may be mixed in one group (IOS XE keeps IPv6 in `v6-network` groups); a list of one family uses only that family's members. |
| `service` | `tcp`, `udp` or `tcp-udp` with an optional `source OP PORT` and a destination `OP PORT` (`eq`, `neq`, `lt`, `gt`, `range A B`); `icmp [TYPE]` (IPv4), `icmpv6 [TYPE]` (IPv6); a protocol name (`gre`, `esp`, `ahp`, `ospf`, `pim`, `igmp`) or number. |
| `mac` | MAC addresses, `H.H.H` or `aa:bb:cc:dd:ee:ff`. |
| `interface` | `interface NAME`. |

Every type takes `description TEXT` and `group-object NAME`, which nests another group of
the same type. A loop of `group-object`s, a group of the wrong type, or a name that is not
configured is rejected when the configuration is applied. Remove one member with its `no`
form (`no host 192.0.2.10`) and a group with `no object-group network SERVERS`.

Use them in extended and IPv6 access lists in place of an address or of the protocol:

```
ip access-list extended WAN-IN
 permit object-group WEB any object-group SERVERS
 permit tcp object-group ADMINS any eq 22
```

A service group replaces the protocol, the ports and the ICMP type of the entry; it is
written once per member into nftables. Network groups become nftables interval sets
(`og4_NAME`, `og6_NAME`) in the table that uses them, so a group of thousands of prefixes
costs one lookup. Changing a group reloads the firewall atomically, like any other change.
An entry that uses a group is enforced by nftables only: the XDP classifier leaves it to
nftables (`show firewall acceleration` names the reason).

`show object-group [NAME]` lists the groups as configured and how many members each has
once nested groups are expanded (`GET /api/object-groups`).

### Object groups for other subsystems

NAT and policy routing resolve groups through `(*Config).objGroups()` in
[objgroup.go](../objgroup.go). The returned `*ogSet` gives each group's members (`Network`,
`Service`, `MACs`, `Interfaces`, with `Contains` and `Match` for reference evaluation), the
nftables match for a group (`NftAddrMatch`, `NftServiceMatches`, `NftIfaceMatch`,
`NftMACMatch`), and `NftDecls`, which writes the `set` declarations a table needs. Named
sets belong to one table: a subsystem with its own table declares the sets it uses there,
in the same script.
