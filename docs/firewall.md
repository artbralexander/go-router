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

## Access lists

Extended (`ip access-list extended NAME`, `access-list 100-199|2000-2699`) and IPv6
(`ipv6 access-list NAME`) access lists filter packets on an interface, bound with
`ip access-group NAME in|out` and `ipv6 traffic-filter NAME in|out`. They are stateless, as
on IOS: every packet is checked, replies included. The first matching entry decides; a list
ends in an implicit deny (IPv6 lists permit neighbor discovery first, as IOS does). Inbound
lists run in nftables' prerouting hook at priority raw, before connection tracking and
destination NAT; outbound lists run in postrouting after source NAT. The router's own
packets are not checked by an outbound list.

### Sequence numbers, remarks and inactive entries

```
ip access-list extended EDGE
 5 remark management from the office
 10 permit tcp 192.0.2.0 0.0.0.255 any eq 22
 15 permit tcp any any eq 443          ! inserted between 10 and 20
 20 deny ip any any log
 30 permit ip any any inactive         ! kept in the configuration, not used
!
ipv6 access-list EDGE6
 remark management
 permit tcp 2001:db8::/32 any eq 22
 sequence 15 permit tcp any any eq 443
```

Every entry of a named list has a sequence number. An entry entered without one gets the
highest number so far plus 10, and the list is kept in number order. `show running-config`
shows the numbers of extended lists (as IOS XE does); IPv6 lists show `sequence N` only
where the number is not the one the entry would have got anyway. Remove an entry with
`no 15` (`no sequence 15` in an IPv6 list) or with its full text (`no permit tcp any any eq
443`). A sequence number used twice in one list is rejected.

`remark TEXT` (up to 100 characters) is a comment that matches nothing. `inactive` at the
end of an entry is an extension: the entry stays in the configuration and in `show
access-lists`, but is not loaded, so a rule can be switched off without losing it.

### Matches

After the addresses (and ports), an entry takes these options in any order:

| Option | Matches |
|---|---|
| `established` | TCP with ACK or RST set (IOS). |
| `ack`, `fin`, `psh`, `rst`, `syn`, `urg` | TCP packets with that flag set; several together mean all of them. |
| `match-all +FLAG -FLAG ...` | TCP packets whose listed flags are set (`+`) or clear (`-`), others ignored. |
| `match-any +FLAG ...` | TCP packets with at least one of the flags set (`+` only). |
| `dscp N` | DSCP value 0-63, or a name: `default`, `ef`, `af11`-`af43` (`af11`, `af12`, `af13`, `af21`, `af22`, `af23`, `af31`, `af32`, `af33`, `af41`, `af42`, `af43`), `cs1`-`cs7` (`cs1`, `cs2`, `cs3`, `cs4`, `cs5`, `cs6`, `cs7`). |
| `ttl eq\|neq\|lt\|gt N`, `ttl range A B` | IPv4 TTL; in an IPv6 list, the hop limit. |
| `packet-length eq\|neq\|lt\|gt N`, `packet-length range A B` | The IP packet length, header included (NX-OS syntax). |
| `time-range NAME` | Only while the time range is active. |
| `mac-source H.H.H`, `mac-source object-group NAME` | The source MAC address (extension). Inbound lists only. |
| `log [COOKIE]`, `log-input` | Log each match to the kernel log; the cookie becomes the message prefix (at most 20 characters, and not an option keyword or the start of one). |

`fragments` is not supported: the kernel reassembles fragments before nftables sees them.

The flags, TTL, length, DSCP, time range and MAC address can change between the packets of
one connection, so an interface whose inbound list uses one of them stays out of the
flowtable, and XDP leaves such entries to nftables ([firewall-acceleration.md](firewall-acceleration.md)).

### Time ranges

```
time-range OFFICE-HOURS
 absolute start 08:00 01 january 2027 end 18:00 31 december 2027
 periodic weekdays 08:00 to 18:00
 periodic saturday 22:00 to 02:00      ! past midnight: until 02:00 on Sunday
!
ip access-list extended GUESTS
 permit tcp any any eq 443 time-range OFFICE-HOURS
```

`absolute [start HH:MM DAY MONTH YEAR] [end HH:MM DAY MONTH YEAR]` names the month in full:
`january`, `february`, `march`, `april`, `may`, `june`, `july`, `august`, `september`,
`october`, `november`, `december`. `periodic DAYS FROM to TO` takes one or more of `monday`, `tuesday`, `wednesday`, `thursday`, `friday`, `saturday`, `sunday`, `daily`, `weekdays`
and `weekend`; `TO` is exclusive. Several `periodic` lines add up; `absolute` limits them
all. With no `periodic` line the range is active between its absolute start and end.
nftables compares the time itself (`meta day`, `meta hour`, `meta time`), in the local time
zone of the router when the ruleset is loaded: change the time zone, then reload the
firewall.

### Logging

`log` writes a kernel log line (`dmesg`, syslog) for each matching packet with the prefix
`acl NAME permit:` or `acl NAME deny:`, or the entry's cookie. `log-level LEVEL` in
`firewall` mode sets the syslog level of every firewall log line (`emerg`, `alert`, `crit`,
`err`, `warn` (default), `notice`, `info`, `debug`):

```
firewall
 log-level info
```
