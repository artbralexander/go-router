# Firewall operator guide

This guide covers the router's packet filter: object groups, access lists, and how to
see what the firewall does. The acceleration backends (flowtable, XDP) are in
[firewall-acceleration.md](firewall-acceleration.md); NAT and the WAN/LAN zones of a home
router are in [home-router.md](home-router.md).

The firewall is nftables. Everything it loads lives in `table inet bgprouter` (and the NAT
tables), and every change replaces the whole table in one `nft -f` transaction: the kernel
runs either the old ruleset or the new one, never half of each. (The sets of
[address lists](#address-lists-from-urls) stay in the kernel across such a change.)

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
| `network` | `host A`, `A.B.C.D MASK` (a subnet mask, not a wildcard), `A.B.C.D/M`, `X:X::X/M`, `range FIRST LAST`, `fqdn [v4\|v6] NAME` (see [DNS names](#dns-names-in-network-groups)), `address-list NAME` (see [lists from URLs](#address-lists-from-urls)). IPv4 and IPv6 may be mixed in one group (IOS XE keeps IPv6 in `v6-network` groups); a list of one family uses only that family's members. |
| `service` | `tcp`, `udp` or `tcp-udp` with an optional `source OP PORT` and a destination `OP PORT` (`eq`, `neq`, `lt`, `gt`, `range A B`); `icmp [TYPE]` (IPv4), `icmpv6 [TYPE]` (IPv6); a protocol name (`gre`, `esp`, `ahp`, `ospf`, `eigrp`, `pim`, `igmp`) or number. |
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

### DNS names in network groups

`fqdn NAME` (as the ASA's `fqdn` network objects; IOS XE has none) makes the addresses a
name resolves to members of the group; `fqdn v4 NAME` and `fqdn v6 NAME` keep one family.

```
object-group network PARTNERS
 fqdn api.partner.example
 fqdn v4 vpn.partner.example
 host 192.0.2.10
ip access-list extended TO-PARTNERS
 permit tcp any object-group PARTNERS eq 443
```

- The router resolves each name itself, through its DNS forwarder when `ip dns server` runs
  (its local records, views and cache apply), otherwise through the servers in
  `/etc/resolv.conf`. It asks for A and AAAA records and follows CNAMEs.
- A and AAAA are separate questions. Each is asked again when the shortest TTL of its answer
  runs out: at least every 5 seconds, at most every hour. A negative answer (NXDOMAIN, no
  such record) removes the name's addresses of that family until the next lookup, after the
  SOA's TTL (30 seconds without an SOA) and 5 minutes at most.
- A failed lookup (timeout, SERVFAIL, REFUSED) keeps the previous addresses of that family,
  for as long as it fails, and is retried after 30 seconds, so a DNS outage does not cut
  traffic that was allowed. While the servers answer for the other family, the wait doubles
  up to an hour: some servers fail for every AAAA question. `show object-group` then says
  `last lookup failed: AAAA: ...`; the IPv4 addresses are up to date all the same.
- With `ip dns server`, only the router's own forwarder is asked, never the servers in
  `/etc/resolv.conf`. Every name is looked up again when the forwarder starts and when its
  configuration changes, so a new `ip host` applies at once. A lookup that is running at that
  moment is repeated.
- Each answer replaces the name's addresses. A name whose servers hand out a rotating
  subset of a large pool matches only the subset of the last answer.
- After each round of lookups the resolver rewrites the group's sets (`og4_NAME`,
  `og6_NAME`) in place, in every `bgprouter*` table that declares them (the firewall,
  NAT, policy routing), with `flush set` and `add element` in one nftables transaction: the
  ruleset is not reloaded, counters and connections are untouched.
- Until the first answer the name contributes no address. Connections already open to an
  address that leaves the set are not cut by that: the firewall checks new connections
  and, with re-evaluation, each original-direction packet of an open connection, so they
  stop when the next packet is dropped.
- The resolver runs only while some group has a name (unit `fqdn-groups`) and forgets the
  addresses when the last name is removed.

`show object-group` prints each name with its current addresses and TTL, or why the last
lookup failed; `GET /api/object-groups/fqdn` gives every name with its groups, addresses,
TTL, time of the last answer, seconds to the next lookup, and the counts of questions (A and
AAAA separately) and failures.
The shadowed-rule analysis never treats a group with names as covering another rule.

### Dynamic groups filled by rules

```
object-group dynamic SCANNERS
 description sources that probed telnet
!
ip access-list extended WAN-IN
 deny ip object-group SCANNERS any
 deny tcp any any eq 23 add-to-group SCANNERS timeout 86400
 permit tcp any any eq 22 add-to-group SSH-SEEN
 permit ...
```

A dynamic group (an extension: IOS has none; VyOS `firewall group dynamic-group` with
`add-address-to-group`) has no configured members. An access-list entry with
`add-to-group NAME [timeout SECONDS]` adds the **source address** of every packet it matches,
permit or deny, to the group, or refreshes its timeout. Without a timeout the address stays
until it is cleared. Other entries, in the same list or any other firewall list, match the
group like a network group: `object-group NAME` as source or destination. IPv4 and IPv6
addresses go into separate sets (`og4_NAME`, `og6_NAME`, at most 65535 addresses each; when
one is full, further addresses are not added).

- `show object-group NAME` lists the learned addresses with the seconds left of their
  timeout; `GET /api/object-groups/dynamic[?name=NAME]`.
- `clear object-group NAME` empties the group; `clear object-group NAME ADDRESS` removes one
  address; `POST /api/object-groups/clear?name=NAME[&address=A]`.
- A configuration change keeps the learned addresses (the loader copies them, with what is
  left of their timeouts, into the new ruleset). A restart of the router starts empty.
  Removing the group, or every list that uses it, discards them.
- Only interface access groups and zone class maps may use a dynamic group or
  `add-to-group`: NAT, policy routing, QoS and `ip conntrack exclude` refuse such entries,
  because their tables cannot share the firewall's sets. A dynamic group cannot be nested
  in a network group.
- Entries that use or fill a dynamic group are decided by nftables for every packet: the
  interface stays out of the flowtable and the XDP classifier passes such packets on
  (`show firewall acceleration` names the reason), so a host added to a block group is
  stopped even inside an established connection.
- `show firewall explain` and the shadowed-rule analysis cannot know the members: explain
  treats the group as empty, and the analysis never says an entry with one covers another.
- An `add-to-group` entry on a busy permit rule costs a set update per packet; match only
  what you need (for example `match-all +syn` for new TCP connections).

### Address lists from URLs

`address-list NAME` is a list of addresses that the router fetches over HTTP or HTTPS on a
schedule: a threat feed, the published ranges of a cloud provider, the prefixes of a
country. A network group takes it as a member (an extension: IOS has none; VyOS
`firewall group remote-group`, FortiOS `external-resource`). Nothing is fetched until a list
is configured.

```
address-list DROP
 description known bad networks
 url https://lists.example.com/drop.txt
 refresh 3600
 exclude private
 exclude connected
!
object-group network BLOCKED
 address-list DROP
 host 198.51.100.7
!
ip access-list extended WAN-IN
 deny ip object-group BLOCKED any
 permit ip any any
interface eth1
 ip access-group WAN-IN in
```

`show address-list` tells whether the list arrived; `show address-list lookup 203.0.113.9`
which lists hold an address, and in which range.

| Command | Meaning | Default |
|---|---|---|
| `url URL` | `http://` or `https://`. Without it nothing is fetched. | none |
| `format ...` | How to read the document, see below. | `text` |
| `refresh SECONDS` | Time between fetches, 300 to 2592000 (10 % more or less, so that routers do not all ask at once). | 21600 (6 hours) |
| `max-size MB` | Refuse a larger document (uncompressed), 1 to 256. | 32 |
| `max-entries N` | Refuse a list with more entries, 1 to 2000000. | 500000 |
| `shrink-limit PERCENT` | Refuse a list with fewer than this share of the entries in use. `0` accepts any list, an empty one too. | 50 |
| `exclude private` | Leave out private, shared, loopback, link-local, multicast and reserved addresses. | off |
| `exclude connected` | Leave out the networks on the router's own interfaces, in every VRF. Followed when addresses change (checked every minute). | off |
| `exclude PREFIX` | Leave out a prefix, IPv4 or IPv6. | none |
| `authentication ...` | `bearer TOKEN`, `basic USER PASSWORD`, `header NAME VALUE` or `query NAME VALUE` (a parameter added to the URL). | none |
| `trustpoint NAME` | Verify the server with this [trustpoint](pki.md)'s CA certificates instead of the system's. | system CAs |
| `vrf NAME` | Connect, and resolve the server's name, in a VRF. | global, or the source interface's VRF |
| `source-interface IF` | Connect from this interface's address. | by the route |

**Where it works.** Everywhere a network group does: access lists, zone firewall classes,
NAT access lists and policy routing, also through `group-object`. (QoS classes take no address groups.) The group may
have other members beside the list, and several groups may use one list.

**Formats.** A byte order mark, CRLF line ends and a `.gz` file are fine in all of them.

- `format text`: one entry per line: an address, a prefix, a range `A-B` or `A - B`, or an
  address and a mask. What follows the entry (after a space, `;`, `#` or `,`) is ignored, and so
  are empty lines and lines that begin with `#`, `;` or `//`.
- `format csv column N`: the entry is in column N, counted from 1. `to M`: a range whose last
  address is in column M. `where K VALUE`: only rows with that value in column K (upper and
  lower case are the same). `delimiter semicolon`, `tab` or `pipe` instead of the comma.
- `format json PATH...`: the strings at one or more paths of field names. Arrays are walked
  through, `*` stands for any field. `format json prefixes.ipv4Prefix prefixes.ipv6Prefix`
  reads `{"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}, {"ipv6Prefix": "2001:db8::/32"}]}`.
  One JSON document per line works too.

**Countries (GeoIP).** The router has no database of its own. Choose a source of prefixes per
country, check its licence, and give its URL. Two forms are common:

```
! one file per country
address-list COUNTRY-AA
 url https://geo.example.com/aa.zone
 refresh 86400
!
! one table for all: first address, last address, country
address-list COUNTRY-BB
 url https://geo.example.com/countries.csv
 format csv column 1 to 2 where 3 BB
 max-size 128
 refresh 86400
!
object-group network ALLOWED-COUNTRIES
 address-list COUNTRY-AA
 address-list COUNTRY-BB
ip access-list extended WAN-IN
 permit tcp object-group ALLOWED-COUNTRIES any eq 443
```

Such data is an estimate: addresses move, and a visitor may use a VPN.

**What an empty list means.** A list that never arrived matches nothing, and so does an empty
one that was accepted with `shrink-limit 0`:

- in a **deny** entry it denies nobody: traffic passes on to the next entries. The router does
  not cut everybody off because a feed is down, but it does not protect either;
- in a **permit** entry it permits nobody: they meet the next entries, normally the implicit
  deny.

Until the first fetch succeeds, the state is `never loaded` and the log says
`no list was ever loaded: it matches nothing`. If a deny must hold from the first minute, put
the essential prefixes into the group as plain members.

**What replaces the list in use.** Only a document that arrived whole, is within the limits,
parses, is not empty and has not lost more than `shrink-limit` allows. Anything else (server
down, HTTP error, cut transfer, error page, wrong format: more than a tenth of the lines are no
entries) leaves the list in use as it is, for as long as it takes. The list is then `stale`,
the log has one warning per kind of failure, and `show address-list NAME` shows the reason. Lists with
fewer than 20 entries may shrink freely, but not to nothing.
`address-list refresh NAME force` accepts the server's list after you have checked that it is
meant to be that small. `refresh` during a running fetch makes one more fetch follow it.

After a failure the router asks again after 10 seconds, then 20, 40 and so on up to an hour (or
`refresh`, if shorter), each wait cut by a random part, and later if the server says
`Retry-After`. A refused document is asked for again after 5 minutes at the earliest. `ETag` and
`Last-Modified` are used, so an unchanged list costs one small request.

**Restart.** The last good document is kept, compressed, in `/var/lib/bgprouter/lists` and read
before the firewall is loaded, so the router boots with the list even without a network. After a
change of `url`, the old list stays in use until the new server has given one.

**What a list may not do.** Someone else decides what is in the list. So:

- `0.0.0.0/0` and `::/0` in a list are ignored, with a warning. A list whose prefixes add up to
  more than half of all IPv4 addresses is used, with a warning.
- If the list holds one of the router's addresses, or private or special ones, it is used as it
  is and the log and `show address-list NAME` warn. Use `exclude connected` and
  `exclude private` in lists that deny. They are not on by default, because a list of your own
  may well be about private addresses.
- Use `https://`. With `http://` anyone on the path can change the list and read the
  credentials.
- Credentials are secrets: they are hidden in displayed configurations, never logged, and not
  sent on when the server redirects to another host. A redirect from https to http is
  refused. A key written into the `url` itself is shown with the configuration: use
  `authentication query` for it.

**Running connections.** A change of the list applies to connections that are already open, like
a change of the configuration. With the flowtable in use, the ruleset is loaded again after a change
so that offloaded connections are checked too. The XDP classifier leaves entries
with groups to nftables ([firewall-acceleration.md](firewall-acceleration.md)).

**Size.** Overlapping and adjacent entries are merged. The router writes the nftables sets
itself over netlink, only the difference, in one transaction, and a reload of the ruleset keeps the
sets. Measured on a shared virtual machine (Linux 6.6), one set of IPv4 ranges:

| Ranges | First fill | 2 % changed | All replaced | Router memory (heap) |
|---|---|---|---|---|
| 100000 | 0.4 s | 0.05 s | 0.7 s | 10 MB |
| 300000 | 1.3 s | 0.6 s | 2.0 s | 26 MB |
| 1000000 | 8.8 s | 0.2 s | 10.7 s | 82 MB |

The same through `nft -f` took 1.9 s and 151 MB, 7 to 11 s and 450 MB, and 28 to 41 s and 1.5 GB.
Loading the ruleset again beside a set of 300000 ranges takes 0.15 s; after a restart of the
router process the sets are written whole once (the old ones filter until then), which took up to
8 s per set on the same machine. The kernel needs memory for the set as well, once for each table that uses the group
(firewall, NAT, policy routing). While a list is read, its document is in memory too. `nft
list ruleset` prints every element and can take minutes with such sets: use `nft -t list
ruleset`. The router's own show commands and `show tech-support` leave the elements out.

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

`ip access-list resequence NAME START STEP` (and `ipv6 access-list resequence ...`)
renumbers an extended or IPv6 list in its current order: the first entry gets START, the
next START+STEP, and so on (`ip access-list resequence WEB 10 10` makes room between every
entry again). As on IOS it is an action, not a setting: `show running-config` shows the new
numbers, never the command. In a configuration file it renumbers the entries read so far.
It fails, and changes nothing, when the list does not exist, is a standard list (those have
no numbers here), or the last number would pass 2147483647 (IPv4) or 4294967295 (IPv6).
Counters of renumbered entries start from zero, as for any changed number. Because the
command shares `ipv6 access-list` with list names, an IPv6 list cannot be named
`resequence` or an abbreviation of it (`r`, `re`, ...).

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

| `hbh`, `routing`, `routing-type N`, `dest-option` | IPv6 lists only (IOS): packets that carry a hop-by-hop options header, a routing header (of type N, 0-255), or a destination options header, wherever it sits in the header chain. `deny ipv6 any any routing-type 0` drops RFC 5095's deprecated RH0. |
| `rate-limit N second\|minute [burst B] [per-source]` | Permit entries only (extension, VyOS `limit rate`): the entry matches while the rate is not exceeded. See [Limits](#limits-on-entries). |
| `connection-limit N [per-source]` | Permit entries only (extension, VyOS `connection-limit`): the entry matches the packets of at most N connections. See [Limits](#limits-on-entries). |

`fragments` is not supported: the kernel reassembles fragments before nftables sees them.
For the same reason an IPv6 list cannot match the fragment header; non-initial fragments
never reach the lists.

The flags, TTL, length, DSCP, time range and MAC address can change between the packets of
one connection, so an interface whose inbound list uses one of them stays out of the
flowtable, and XDP leaves such entries to nftables ([firewall-acceleration.md](firewall-acceleration.md)).

### Limits on entries

A permit entry can carry a rate limit, a connection limit, or both. While under its limits
the entry matches and permits; a packet over a limit **does not match the entry** and goes
on to the next entries, usually to the implicit deny. A deny entry cannot carry a limit.

```
ip access-list extended FROM-WAN
 10 permit tcp any host 192.0.2.10 eq 22 connection-limit 3 per-source   ! 3 SSH sessions per client
 20 permit tcp any host 192.0.2.10 eq 443 rate-limit 50 second burst 100 per-source
 30 permit udp any any eq 53 rate-limit 600 minute                         ! one budget for everyone
 40 deny ip any any log
```

- `rate-limit N second|minute`: packets per second or minute (1-1000000), as a token
  bucket. `burst B` lets B packets through at once above the rate (default: the kernel's,
  5 packets).
- `connection-limit N`: the packets of the first N connections match; a further
  connection's packets do not, while N are open. Closed connections stop counting once
  connection tracking forgets them (TCP after its FIN/RST timeouts).
- `per-source` gives every source address its own budget, kept in a dynamic nftables set
  (`rls4_LIST_SEQ`, `cls4_LIST_SEQ`; 6 for IPv6; up to 65535 sources, rate entries
  expire after a minute idle). Without it, one budget is shared by all the packets the
  entry matches (a named `limit` object `rl4_LIST_SEQ`, or `ct count` in the rule).
  IPv6 sources count per address, not per /64.
- The budget belongs to the entry: a list bound to two interfaces, or also used by a zone
  class map, shares it.
- The kernel counts connections by their original tuple before NAT, in the default
  connection tracking zone.
- `connection-limit` without `per-source` cannot be combined with a service object group
  or a time range of several periods (the entry would become several rules with separate
  counts); with `per-source` it can.
- Only the firewall honours limits: a list with a limited entry is rejected when NAT,
  policy routing, QoS or a management access class uses it.

Limited entries change verdict within a connection, so an interface with one in its
inbound list stays out of the flowtable, and XDP leaves the entry to nftables.
`show firewall explain ... over-limit` shows where a packet over the limits ends up.

### SYN proxy

```
ip access-list extended FROM-WAN
 10 permit tcp any host 192.0.2.10 eq 443 synproxy
 20 permit tcp any host 192.0.2.11 eq 80 synproxy mss 1400 wscale 5
interface eth0
 ip access-group FROM-WAN in
```

`synproxy [mss N] [wscale N]` on a TCP permit entry (an extension; VyOS `synproxy`, and in
spirit IOS `ip tcp intercept`, which this router does not have) makes the router answer the
client's SYN itself, with a SYN cookie. Only when the client's ACK proves the handshake is
real does the router open the connection to the server and splice the two together. A SYN
flood with forged sources never reaches the server and fills no connection-tracking table.

- `mss` (536-65495, default 1460, IPv6 1440) and `wscale` (0-14, default 7) are what the
  router offers the client in its SYN-ACK; they should match the servers behind it, since
  the client keeps them for the whole connection. Timestamps and SACK are always offered.
- The router generates three parts: in the inbound list's chain (before connection
  tracking) the entry's SYNs get `notrack`; in the `input` and `forward` chains, before
  `ct state invalid drop`, the entry's untracked SYNs and invalid ACKs go to nftables
  `synproxy`; and while any bound list has such an entry, `net.netfilter.nf_conntrack_tcp_loose`
  is set to 0, so that the client's ACK counts as invalid instead of opening a tracked
  connection mid-stream. The previous value is restored when the last entry goes (it is
  kept in `/run/bgprouter/conntrack-sysctl.json`, like the `ip nat translation` timeouts).
- With `nf_conntrack_tcp_loose` 0, TCP connections that were open before connection
  tracking saw them (for example after a reboot with the firewall loaded late, or flows
  moved from another router without conntrack synchronisation) are invalid and not picked
  up again: their clients must reconnect. This is global, not only for proxied traffic.
- Only an **inbound** interface access group can use such a list, on an interface that is
  not in a VRF (the proxy's own packets are routed in the main table). Outbound groups,
  zone class maps, NAT, policy routing, QoS and conntrack exclusions refuse it. It cannot be
  combined with `established`, `match-all`/`match-any`, `connection-limit` (the SYN is not
  tracked) or `add-to-group`; `rate-limit` is allowed and counts every packet of the entry.
- A proxied connection needs sequence-number translation on every packet, so the
  interface stays out of the flowtable and XDP leaves the entry to nftables
  (`show firewall acceleration` says "uses the SYN proxy").
- The proxy rules count in the `input` and `forward` chains under the comment
  `synproxy ip LIST seq N` (`show firewall`); `show access-lists` counts the entry itself as
  usual.
- Needs the kernel's `nft_synproxy` (with `nf_synproxy_core`). A kernel without it refuses
  the rule; the router then loads the ruleset without the proxy (the entries permit
  as plain entries, no `notrack`, `nf_conntrack_tcp_loose` unchanged), logs a warning
  ("the kernel refused the SYN proxy") and `show access-lists` marks the entries "SYN proxy
  not active". The VM image's kernel has it; the WSL2 kernel of the Docker labs does not.
- Lab: `bash lab/firewall/vm.sh` boots the VM image under QEMU and runs
  `lab/firewall/synproxy.sh` (and the port access list checks) there; the Docker firewall
  lab runs the same script and checks the fallback.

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

`ip access-list logging interval MS` (IOS) writes at most one log line per entry and
interval (1-3600000 milliseconds; off by default, so every matching packet logs). The
interval becomes an nftables rate (`limit rate 2/second` for 500 ms); the log line is then
a rule of its own in front of the entry, so the limit cannot stop the entry's verdict. For
an entry with a rate or connection limit, that log rule sees the packets before the limit,
so it also logs packets over the limit.

## Port access lists (bridge firewall)

Frames bridged between switch ports never pass the IP hooks of netfilter, so an access
list on a routed interface cannot filter them. On a **layer 2 port** (an access port, a
bare `switchport`, or a `bridge-group` port) the router therefore applies access lists as
IOS port ACLs, in their own table `bridge bgprouter` (hook bridge prerouting):

```
mac access-list extended GUEST-L2
 10 deny any host 0180.c200.000e 0x88cc 0x0      ! LLDP
 20 deny 0011.2200.0000 0000.00ff.ffff any       ! a vendor's OUI
 30 permit any any 0x806 0x0                     ! ARP
!
interface eth3
 switchport mode access
 ip access-group GUEST-IN in                     ! IPv4 frames entering the port
 ipv6 traffic-filter GUEST6-IN in                ! IPv6 frames
 mac access-group GUEST-L2 in                    ! every other frame
```

- `ip access-group NAME in` and `ipv6 traffic-filter NAME in` on such a port filter every
  IPv4 (IPv6) frame that **enters** the port, whether it is bridged to another port or
  addressed to the router through the bridge's VLAN interface. The same extended or IPv6
  list can also be bound to routed interfaces; its entries, object groups, time ranges,
  `mac-source` and `log` work the same, and `show access-lists` adds both counts.
- `mac access-list extended NAME` entries are `[SEQ] permit|deny SRC DST [TYPE MASK]`, where
  SRC and DST are `any`, `host H.H.H` or `H.H.H H.H.H` (address and wildcard bits, as
  IOS: set bits are ignored), and TYPE MASK an EtherType with its wildcard bits (`0x806 0x0`
  is exactly ARP). `mac access-group NAME in` applies the list to the frames that are not
  IPv4 or IPv6 (as on IOS, IP frames are for the IP lists): ARP, LLDP, other EtherTypes, and
  frames that arrive with an 802.1Q tag.
- Every bound list ends in an implicit deny of the frames it sees. A port with only an IP
  list still passes ARP and other non-IP frames; a port with only a MAC list still passes
  IP. Permit ARP in a MAC list (`permit any any 0x806 0x0`), or IPv4 stops working.
- Port lists are **stateless**, as on IOS: there is no connection tracking at the bridge,
  so a list that permits a request must also permit the reply on the other port's list.
- Not supported, and refused: outbound port lists, lists on trunk ports (their tagged
  frames are not IP frames to the bridge hook), and entries with `rate-limit`,
  `connection-limit`, `add-to-group`, dynamic or DNS-name object groups, or `synproxy`.
- Needs a kernel with bridge nftables (`nf_tables_bridge`); the VM image's has it. The
  table exists only while a port list is bound: a router without one loads nothing into
  the bridge family. On VPP, layer 2 ports already run in kernel mode.
- Before this feature, `ip access-group` on a switch port was accepted and filtered
  nothing; such a configuration now filters the port's IP frames.

## Stateful filtering

Every chain starts with the connection-tracking rules:

```
ct state established ct direction reply accept
ct state related accept
ct status expected accept
ct state invalid drop        # input chain
```

Only *replies* of a connection, and related packets (ICMP errors, a data connection a
helper expects), are accepted without a look at the policy. Packets in the original
direction of an established connection go through the policy again. So when you change a
policy so that it now drops a connection, the connection's next packet is dropped: you do
not have to clear connection tracking. The same holds with the flowtable: a connection is
offloaded only by a packet that has just passed the current policy, and a reload of the
ruleset empties the flowtable (it is part of the table that is replaced). The details are
in [firewall-acceleration.md](firewall-acceleration.md#policy-changes).

To match connection state in an access list, use `established` (TCP packets with ACK or
RST) or TCP flags (`match-all +syn -ack` for a new connection).

## Zone-based firewall

The zone-based policy firewall works as on IOS: interfaces are members of security zones,
and traffic from one zone to another is allowed only by a zone-pair's inspect policy.

```
zone security INSIDE
 description the LAN
zone security OUTSIDE
interface eth0
 zone-member security OUTSIDE
interface eth1
 zone-member security INSIDE
!
ip access-list extended WEB-SERVERS
 permit tcp any host 10.3.0.10 eq 443
class-map type inspect match-any OUT-PROTOS
 match protocol tcp
 match protocol udp
 match protocol icmp
class-map type inspect match-all WEB
 match access-group name WEB-SERVERS
 match protocol tcp
parameter-map type inspect LIMITS
 sessions maximum 100
policy-map type inspect IN-OUT
 class type inspect OUT-PROTOS
  police rate 8000000 burst 100000
  inspect LIMITS
 class class-default
  drop log
zone-pair security IN-OUT source INSIDE destination OUTSIDE
 service-policy type inspect IN-OUT
zone-pair security OUT-SELF source OUTSIDE destination self
 service-policy type inspect TO-ROUTER
```

Rules:

| Traffic | Result |
|---|---|
| Between two interfaces of one zone | allowed, unless a zone-pair from the zone to itself has a policy |
| From one zone to another | only what the zone-pair's policy inspects or passes; no zone-pair, nothing |
| Between a zone member and an interface in no zone | dropped |
| Between two interfaces in no zone | not the zone firewall's business: access lists and the rest of the firewall decide |
| To and from the router (zone `self`) | allowed, unless a zone-pair names `self` |
| Replies of an allowed connection | allowed by connection tracking |

- `zone-member security NAME` creates the zone if there is no `zone security NAME`.
  An interface in a VRF is matched by its name too, so zones work in VRFs (the VRF
  device itself is not a member).
- `class-map type inspect [match-any|match-all] NAME` takes `match access-group name
  ACL` (or a number `<100-2699>`), `match protocol APP` and `match class-map NAME`.
  `match-all` is the default. A `match-all` class takes at most one access list.
  The `APP` names are ports: `http` (80), `https` (443), `ssh` (22), `telnet` (23),
  `ftp` (21), `smtp` (25), `pop3` (110), `imap` (143), `bgp` (179), `ntp` (UDP 123),
  `snmp` (UDP 161), `syslog` (UDP 514), `tftp` (UDP 69), `dns` (TCP and UDP 53),
  `isakmp` (UDP 500), `ipsec-nat-t` (UDP 4500), and the protocols `tcp`, `udp`, `icmp`
  (ICMP and ICMPv6), `gre`, `esp`. There is no deep packet inspection: `http` is TCP
  port 80, whatever runs on it.
- Inside a class, an access list's `permit` entries select packets for the class and
  `deny` entries send them on to the next class.
- `policy-map type inspect NAME` lists classes in order; `class class-default` comes last
  and drops by default. Actions:
  - `inspect [PARAMETER-MAP]`: allow, and allow the replies. A parameter map with
    `sessions maximum N` limits the number of connections of the class (nftables
    `ct count`); new connections beyond it are dropped and counted.
  - `pass [log]`: allow. Unlike IOS, replies are allowed too: the router tracks every
    connection, so `pass` and `inspect` differ only in that `pass` takes no parameter
    map.
  - `drop [log]`.
  - `reject [TYPE] [log]` (extension): drop and answer with `tcp-reset` (TCP reset,
    ICMP port unreachable for other protocols), `port-unreachable` (default),
    `host-unreachable`, `no-route` or `admin-prohibited`.
  - `police rate BPS [burst BYTES]` or `police rate PPS pps [burst PACKETS]`: traffic of
    the class above the rate is dropped before the action; combine it with an action.
- `zone-pair security NAME source Z|self destination Z|self` and its `service-policy
  type inspect POLICY`. A zone-pair with no policy drops everything between its zones.
- **NAT outside to NAT inside: only what destination NAT translated.** IPv4 from an
  interface that is a zone member and `ip nat outside` to one that is a zone member and
  `ip nat inside` reaches the zone-pair's policy only if a port forward or a one-to-one
  static translation (`ip nat inside source static`) translated it (`ct status dnat`);
  everything else is dropped first (counter comment `nat outside to inside without
  destination NAT`). The policy's access list names the inside (private) address, as on
  IOS; without this rule an outside host that routes the private subnet to the router
  would reach the server by its private address. Replies to connections opened from the
  inside are accepted before the zones and are not affected. IPv6 is not translated and
  is left to the policy. To publish hosts with routed (public) addresses, put them on an
  interface without `ip nat inside`. `show firewall explain` shows the step: a packet to
  a forward's inside address and port is taken as translated.
- A class has one action. To change it in `configure terminal`, remove the old one first
  (`no inspect`, then `drop`); two actions are refused.
- Order in each chain: inbound access lists, connection tracking, `firewall rule`
  entries, the control-plane accept rules (routing protocols, DHCP and so on; see below),
  the zone firewall, then the LAN/WAN zones and `input-policy`/`forward-policy`.
  A zone-pair to `self` therefore does not cut BGP, OSPF or the other protocols the
  configuration itself runs. Those allowances ([firewall_allow.go](../firewall_allow.go))
  are: ICMP and ICMPv6 to the router from anywhere; BGP and BFD from configured
  neighbors; OSPF, OSPFv3, PIM, IGMP, MLD, MSDP and LDP on the interfaces that run them; the DHCP
  and DHCPv6 server on pool interfaces; the DHCP clients on the WAN interface; WireGuard
  and GRE endpoints; and, when configured, VXLAN and multi-hop BFD from any interface
  that is not `ip nat outside`. A zone-pair to `self` cannot drop these (ping to the router
  in particular); everything else (SSH, the web UI, DNS, SNMP) it can.

`show zone security`, `show zone-pair security` and `show policy-map type inspect
zone-pair` show the zones, the zone-pairs and the packets each class matched.

## Reverse-path and bogon filtering

```
interface eth0
 ip verify unicast source reachable-via rx allow-default
 ipv6 verify unicast source reachable-via any allow-default
 firewall drop-bogons
```

- `ip verify unicast source reachable-via rx|any allow-default` (and the `ipv6` form)
  drops packets whose source address the router could not route back to: `rx` (strict)
  needs the route back to leave through the interface the packet came in on, `any`
  (loose) needs a route back at all. For an interface in a VRF, the VRF's table decides.
  The check is nftables' `fib` expression, in `prerouting` chains of the tables
  `ip bgprouter_rpf` and `ip6 bgprouter_rpf` (priority `raw - 10`, before the access
  lists). It needs the kernel modules `nft_fib_ipv4` and `nft_fib_ipv6`; without one, the
  change is refused with a message naming the module (Docker Desktop's WSL2 kernel has no
  `nft_fib_ipv6`, so IPv6 reverse-path checks need the VM image or another kernel).
  `nft list table ip bgprouter_rpf` shows how many packets each check dropped.
- `allow-default` is required: the kernel's lookup always uses the default route if there
  is one, so the router cannot offer IOS's behaviour without it. A router with a default
  route therefore passes almost everything in `any` mode; `rx` remains useful.
- `firewall drop-bogons` (extension) drops packets that arrive on the interface with a
  source address from special-use space: IPv4 `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`,
  `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`,
  `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, multicast and
  `240.0.0.0/4`; IPv6 `::1`, IPv4-mapped, `100::/64`, `2001:db8::/32`, `3ffe::/16`,
  `fc00::/7`, `fec0::/10` and multicast. Link-local IPv6 is allowed (neighbor discovery
  needs it). Use it on internet-facing interfaces only: it drops the private addresses
  of a LAN.

## Counters and show commands

Every rule the firewall writes counts packets and bytes. The counters of an access list
entry exist where the list is applied (`ip access-group`, `ipv6 traffic-filter`); a list
used only by a zone-pair class is counted per class instead.

```
router# show access-lists EDGE
Extended IP access list EDGE
    10 remark web
    20 permit tcp any any eq 443 (7 matches, 700 bytes)
    30 deny ip any any log (1 match, 60 bytes)
    applied to: eth0 in
router# show policy-map type inspect zone-pair IN-OUT
policy exists on zp IN-OUT
  Zone-pair: IN-OUT

  Service-policy inspect : IN-OUT

    Class-map: ALL (match-any)
      inspect
      5 packets, 500 bytes
      Maximum sessions 5: 2 new sessions dropped

    Class-map: class-default
      drop
      9 packets, 900 bytes
```

- An entry whose time range is not active now shows `time-range inactive`.
- A list applied to several interfaces sums them.
- Counters survive changes to the configuration: when the router replaces the ruleset, it
  writes each rule's current counts into the new one (matched by the rule's comment, which
  names the list and sequence number). An entry whose sequence number changed starts
  from zero.
- `clear access-list counters [NAME]`, `clear ipv6 access-list [NAME]` and `clear
  zone-pair [NAME] counter` reset the counters shown. They do not touch the kernel's
  counters: the router remembers the values at the time of the clear and subtracts them.
  A restart of the router resets everything.
- With the XDP fast path, packets the XDP program drops never reach nftables and are not
  in these counters; `show firewall acceleration statistics` counts them.
- The values are also at `GET /api/firewall/access-lists` and `GET /api/firewall/zones`.

## Explaining a packet

`show firewall explain` runs a packet through the same decision the ruleset makes, in Go,
without sending anything, and names the rule that decided at each stage:

```
router# show firewall explain in eth1 out eth0 tcp 10.1.0.5 10.9.9.9 443
Packet: tcp 10.1.0.5:49152 -> 10.9.9.9:443, from eth1 to eth0, new
Stage          Verdict  Rule
zone firewall  accept   zone-pair IN-OUT (INSIDE -> OUTSIDE), policy-map IN-OUT, class ALL (protocol tcp): inspect (at most 5 sessions)
Result: ACCEPT
```

- `in self` is a packet the router sends; leaving out `out` (or `out self` for a packet to
  the router) makes the router look the destination up in its routing table, in the VRF
  given by `vrf NAME` (by default the input interface's VRF).
- The source port defaults to 49152; a TCP packet is a SYN unless `state` says the
  connection exists or `flags` lists the flags.
- The trace covers the reverse-path check, bogons, inbound access lists, connection state,
  `firewall rule` entries, the zone firewall, the LAN/WAN zones, the default policy and
  outbound access lists. It does not cover NAT (it notes where NAT would rewrite the
  packet) or the kernel's own checks such as `rp_filter`. Rate and connection limits keep
  their state in the kernel: an entry with one is taken as within its limit (the rule says
  so), and `over-limit` explains a packet over every limit instead.
- `ext-header hbh,routing,dest-option` and `routing-type N` describe the IPv6 extension
  headers of the packet, for lists that match them.
- It shows what the configuration says, not what the kernel did with a real packet. When
  the two disagree, compare with the counters (`show access-lists`) and
  `nft list table inet bgprouter`.

## Shadowed and redundant rules

`show firewall shadowed` lists access-list entries and zone classes that can never decide a
packet because one earlier entry (or class, in the same policy-map) matches every packet
they match:

```
router# show firewall shadowed
access-list FROM-WAN: Shadowed
  20 deny tcp host 198.51.100.7 any eq 22
  covered by: 10 permit tcp any any eq 22
  the earlier entry matches every packet this one does, with the other action: this one never takes effect
policy-map TO-DMZ: Redundant
  class WEB
  covered by: class ALL
  ...
```

*Shadowed* means the earlier rule has the other action: the later one was probably meant to
come first. *Redundant* means the same action: the later one only costs a rule. When the
firewall loads, it logs each new finding once (`firewall rule never decides`, level WARN).
Nothing is refused: IOS accepts such lists, and so does the router.

The analysis is conservative: it reports a rule only when **one** earlier rule covers it
(not when several together do), and an earlier rule with a time range, a rate or connection
limit, or an object group with `fqdn` members never counts as covering (its matches change
at run time). Zone classes are compared by their protocols and by the names of their access
lists.

## NAT inside, trust and zones

Without zones, `ip nat inside` does two things: the interface is the inside of NAT, and it
is a trusted LAN (everything from it is accepted, to the router and forwarded). A guest
network that needs NAT would therefore be trusted too. As soon as an interface is a
`zone-member security`, `ip nat inside` means NAT only: the zone firewall decides what the
interface may reach, and traffic to the router with no zone-pair to `self` goes to the
input policy (`input-policy`, default `accept`). `ip nat outside` keeps dropping
unsolicited traffic to the router, unless a zone-pair to `self` allows it first.

Configurations without zones behave as before. To take a guest network out of the
trusted LAN, put every interface in a zone (traffic from a zone member to an interface in
no zone is dropped) and give the guest zone its own pairs:

```
zone security LAN
zone security GUEST
zone security WAN
interface eth0
 ip nat outside
 zone-member security WAN
interface eth1
 ip nat inside
 zone-member security LAN
interface eth2
 ip nat inside
 zone-member security GUEST
!
ip access-list extended GUEST-TO-ROUTER
 permit udp any host 10.2.0.1 eq 53
 permit udp any any eq 67
class-map type inspect match-any ANY
 match protocol tcp
 match protocol udp
 match protocol icmp
class-map type inspect match-all GUEST-SERVICES
 match access-group name GUEST-TO-ROUTER
policy-map type inspect ALLOW
 class type inspect ANY
  inspect
policy-map type inspect GUEST-SELF
 class type inspect GUEST-SERVICES
  pass
zone-pair security LAN-WAN source LAN destination WAN
 service-policy type inspect ALLOW
zone-pair security LAN-SELF source LAN destination self
 service-policy type inspect ALLOW
zone-pair security GUEST-WAN source GUEST destination WAN
 service-policy type inspect ALLOW
zone-pair security GUEST-SELF source GUEST destination self
 service-policy type inspect GUEST-SELF
```

The guest gets DNS on its own gateway address and DHCP, and nothing else of the router;
it cannot reach the LAN because there is no GUEST-LAN pair.

## IPv6 neighbor discovery is protected

The input chain accepts neighbor and router discovery (ICMPv6 types 133-136 with hop limit
255, which only a packet from the link itself can have) and MLD from link-local sources
before any `firewall rule`, zone-pair or input policy. A blanket `rule input drop in IF` or
a zone-pair to `self` with `class-default drop` does not break IPv6 on the link. To drop
them anyway, deny them explicitly in an inbound IPv6 access list (`ipv6 traffic-filter
NAME in`), which runs before the input chain; IPv6 access lists already permit neighbor
discovery implicitly, as on IOS, unless an entry denies it.

## Anti-spoofing defaults

The VM image and the lab set `rp_filter` to 0 on every interface: asymmetric routing,
BFD echo and MPLS need it, and the router cannot know which interfaces carry asymmetric
traffic. So there is no reverse-path check by default. Configure it per interface with
`ip verify unicast source reachable-via rx|any allow-default` (see
[Reverse-path and bogon filtering](#reverse-path-and-bogon-filtering)), and add
`firewall drop-bogons` on internet-facing interfaces.
