# NAT and connection tracking

This is the operator guide for network address translation and the kernel's connection
table: what to configure for a typical home or small-office uplink, how to see what is
translated, how to clear it, and what to check when something does not work. NAT64 has its
own guide, [nat64.md](nat64.md); the firewall zones that `ip nat inside` and
`ip nat outside` also set are in [home-router.md](home-router.md#firewall-and-nat-firewallgo-natgo)
and [firewall.md](firewall.md).

The commands copy Cisco IOS. Where IOS has no equivalent, the command is marked
*bgprouter* below. Nothing translates until a NAT statement says so: marking interfaces
inside and outside only sets the firewall zones.

## How it works

- The statements compile into the nftables tables `ip bgprouter_nat` and
  `ip6 bgprouter_nat`, which exist only while something is translated. They are loaded
  atomically with the rest of the firewall ([firewall.go](../firewall.go), [nat.go](../nat.go)).
- Translation is stateful: the kernel's connection tracking (conntrack) remembers each
  translated connection, and the NAT rules only see its first packet. Reloading the
  ruleset does not touch the connection table, so **changing the configuration does not
  break established connections**, translated or not (checked by `lab/nat/verify.sh`).
- Static translations come before dynamic ones. Statements of one kind apply in the
  order they are written; the first one that translates a connection wins.
- Every NAT rule has a counter. Because the rules see one packet per connection, the
  counters count translations made, not packets. `show ip nat statistics` adds them up
  per statement.

## Sharing an uplink (overload)

```
interface eth0
 ip address dhcp
 ip nat outside
interface lan0
 ip address 192.168.1.1/24
 ip nat inside
!
access-list 1 permit 192.168.1.0 0.0.0.255
ip nat inside source list 1 interface eth0 overload
```

The interface form follows the interface's current address, so it works with DHCP and
PPPoE uplinks whose address changes. `ip nat pool NAME START END netmask M|prefix-length N`
and `ip nat inside source list L pool NAME overload` translate to a range of up to 256
addresses instead; the router answers ARP for them on the outside interfaces.

### VyOS-style source rules (`nat source rule`)

For a configuration coming from VyOS, source NAT can also be written as numbered rules
with VyOS's words. There is no IOS command for this; the block copies `set nat source
rule N ...` line by line:

```
nat source rule 10
 description masquerade to the Internet
 outbound-interface pppoe0               ! VyOS's "outbound-interface name pppoe0" works too
 source address 10.100.0.0/16            ! optional: an address or prefix, !PREFIX for all others
 translation address masquerade          ! or A.B.C.D, or A.B.C.D-A.B.C.D
!
nat source rule 110
 description NAT reflection
 outbound-interface eth1.100
 protocol tcp_udp                        ! tcp, udp, tcp_udp, icmp, all (default) or 0-255
 source address 10.100.100.0/24
 destination address 10.100.100.0/24
 translation address masquerade
!
nat source rule 5
 outbound-interface pppoe0
 destination address 192.0.2.0/24
 exclude                                 ! leave this traffic untranslated
```

| Command | Meaning | Default |
|---|---|---|
| `nat source rule <1-999999>` | Enters the rule. Rules are tried in number order; `no nat source rule N` removes one | |
| `outbound-interface [name] IF` | Translate what leaves through this interface (any interface type, in any VRF) | every interface |
| `source address A` / `destination address A` | Match an IPv4 address or prefix; `!` in front matches every other address | any |
| `source port P` / `destination port P` | Ports: `80`, `80,443`, `1000-2000`, or a service name (`http`, `https`, `ssh`, `domain`, `ntp`, ...). Needs protocol `tcp`, `udp`, `tcp_udp`, 6 or 17 | any |
| `protocol P` | `all`, `tcp`, `udp`, `tcp_udp`, `icmp` or an IP protocol number | all |
| `translation address masquerade\|A.B.C.D\|A.B.C.D-A.B.C.D` | The new source: the address of the interface the packet leaves through, a fixed address, or a range | none |
| `exclude` | Translate nothing that matches; later rules are not tried | |
| `disable` | Keep the rule without using it | |
| `description TEXT` | A note | |

How they relate to the IOS statements:

- A rule needs no `ip nat inside` or `ip nat outside` interfaces. It matches only on what
  it names, as on VyOS, and it makes no interface a WAN zone member: it changes nothing in
  the firewall. Filter inbound traffic with the firewall as usual.
- In the postrouting chain the rules come after the static translations (a host with a
  static translation keeps its global address) and before the IOS dynamic statements
  (`ip nat inside source list|route-map`). The first rule or statement that matches a
  connection decides.
- A rule with neither `translation address` nor `exclude` is inactive, so that a block
  can be typed line by line; `show ip nat statistics` lists it as `inactive`. Both
  together are refused.
- `masquerade` follows the interface's current address, so it suits DHCP and PPPoE
  uplinks; an interface in a VRF works as any other.
- IPv4 only, as VyOS's `nat source`. IPv6 is `nat66` ([IPv6: NAT66](#ipv6-nat66)).
- `show ip nat statistics` lists each rule as `nat source rule N (translation address
  ...)` with its translation count (or *Exempt* count for `exclude`); `show ip nat
  translations` and `clear ip nat translation` cover their connections like any others.
- With `dataplane vpp` the rules put the VPP ports in kernel mode, as all NAT does
  ([Interactions](#interactions)).

### Pool allocation options

IOS has none; these are an extension (VyOS `address-mapping persistent`,
`port-mapping random|fully-random`). They follow the pool's prefix length or netmask:

```
ip nat pool PUB 203.0.113.10 203.0.113.20 prefix-length 24 persistent fully-random
```

| Option | Effect (nftables `snat` flag) |
|---|---|
| `persistent` | A client keeps the same pool address for all its connections (`persistent`). Use it for services that tie a session to the client address (banking sites, some games). |
| `random` | The translated source port is randomised, from a hash of the connection (`random`). |
| `fully-random` | A fully random source port for each connection (`fully-random`): the strongest protection against port prediction, at the cost of port preservation. |

Without options (the default) the kernel keeps the original source port when it is free and
picks the pool address from a hash of the addresses, so a client usually but not always
keeps its address. `random` and `fully-random` exclude each other. The options apply to
`ip nat inside source ... pool NAME` statements only; the interface form (`masquerade`)
takes none. Changing them reloads the ruleset; existing connections keep their translation.

### Pools without overload (one address per host)

`ip nat inside source list L pool NAME` without `overload` is IOS's dynamic one-to-one
translation: each inside host gets an address of the pool to itself, and the outside sees
that address with the host's own ports. Use it when a few hosts each need their own public
address from a small block, without static translations.

```
ip nat pool PUB 203.0.113.10 203.0.113.13 prefix-length 29
ip nat inside source list 1 pool PUB
```

- A host gets the lowest free address with its first packet. nftables cannot allocate from
  a pool, so the router does: the first packet is dropped while the router binds the host
  (within 250 ms), and the host's retransmission goes out translated. A TCP connect or a
  ping takes about one second longer for the first connection of a host.
- The binding stays while the host has connections, and for `ip nat translation timeout`
  seconds (24 hours if not set, as on IOS) after the last one. `clear ip nat translation *`
  (or any clear) releases at once the bindings left without connections.
- When every address is taken, further hosts are **not translated and their packets are
  dropped**, never sent with their inside address. `show ip nat statistics` counts these
  as *misses*: each packet of such a host asks again.
- `show ip nat statistics` lists each binding (`10.0.0.5 -> 203.0.113.10, idle 12s`) and
  the allocation (`type one-to-one, allocated 1 (25%), misses 0`).
- Bindings survive reloads of the ruleset, not a restart of the router (the connections
  keep their translation in conntrack; a host whose connections all end is bound anew).
- Limits: a pool is used with or without `overload`, not both (rejected); no `vrf`, no
  route-map form, no allocation options on such a pool; outside hosts cannot open
  connections to a bound address (IOS allows it while the binding lasts).

### Many subscribers (carrier-grade NAT)

`ip nat settings mode cgn` with `ip nat settings pap ... bpa` gives each inside host one address
of the pool and blocks of its ports, with one log line per block instead of one per
connection; `ip nat inside source deterministic` computes both from the host's address. Limits
per host and VRF, endpoint-independent mapping and the log are there too: [cgnat.md](cgnat.md).

### Access lists, exemptions and object groups

The list may be a standard list (`access-list 1-99`, `ip access-list standard NAME`) or an
extended one (`access-list 100-199|2000-2699`, `ip access-list extended NAME`). As on IOS,
`permit` lines translate and `deny` lines exempt: a denied connection is left untranslated
by this statement. With an extended list you can exempt by destination (traffic into a VPN),
translate only some protocols, and use object groups ([firewall.md](firewall.md#object-groups)):

```
object-group network VPN-SITES
 10.20.0.0 255.255.0.0
 10.30.0.0/16
!
ip access-list extended NAT-OUT
 deny   ip any object-group VPN-SITES          ! to the VPN: keep the real address
 permit ip 192.168.1.0 0.0.0.255 any
!
ip nat inside source list NAT-OUT interface eth0 overload
```

Network groups become nftables sets in the NAT table; a service group writes one rule per
member. An IPv6 member of a group is ignored here (NAT44). A statement that names a list
that does not exist, or a list with no entries, translates nothing; a list naming an
unknown object group is rejected.

### Several uplinks (multi-WAN)

A connection is translated to the address of the interface it leaves by. Give each outside
interface its own statement; the routing table (static routes, policy routing, a
[failover setup](routing.md)) decides which one a connection uses:

```
interface eth0
 ip nat outside
interface eth1
 ip nat outside
!
access-list 1 permit 192.168.1.0 0.0.0.255
access-list 2 permit 192.168.1.0 0.0.0.255
ip nat inside source list 1 interface eth0 overload
ip nat inside source list 2 interface eth1 overload
```

As on IOS, a second statement with the same list replaces the first, so each uplink needs a
list of its own (they can have the same entries). Existing connections keep their
translation when the route changes; clear them (`clear ip nat translation *`) to move them
to the new uplink at once.

With [`wan uplink`](multi-wan.md), each connection stays on the uplink it started on (and so
keeps its translation), new connections are shared by weight, and `flush-connections` clears
a failed uplink's connections.

### Policy NAT with a route-map

`ip nat inside source route-map NAME interface IF|pool P [vrf V] overload` decides by a
route-map instead of one access list, as on IOS. Its entries are tried in sequence order;
the first whose matches all hold decides:

- a `permit` entry translates the connection (to the interface's address or the pool);
- a `deny` entry leaves it untranslated by this statement (later statements may still
  translate it).

NAT reads two matches: `match ip address ACL [ACL...]` (any of the lists permits the
source traffic; a list's `deny` line moves on to the next list or entry) and
`match interface IF [IF...]` (the outgoing interface). An entry without matches matches
everything; traffic no entry matches is not translated. Any other `match` or a `set`
clause is rejected when the configuration is applied, rather than ignored. The lists are
the same ones `ip nat inside source list` takes, object groups included.

```
ip access-list extended TO-VPN
 permit ip 192.168.1.0 0.0.0.255 10.20.0.0 0.0.255.255
access-list 1 permit 192.168.1.0 0.0.0.255
route-map NAT deny 10
 match ip address TO-VPN                ! to the VPN untranslated
route-map NAT permit 20
 match ip address 1
 match interface eth0 eth1              ! only towards these uplinks
ip nat inside source route-map NAT interface eth0 overload
```

A change to the route-map or its lists recompiles the NAT chains in place, like any other
NAT change. In nftables the statement is `chain list_N` and one chain per entry and list
(`list_N_K_J`), linked by `goto`; the counters of `show ip nat statistics` are those of the
statement (`list N`).

## Publishing servers (static translations)

```
ip nat inside source static 192.168.1.20 203.0.113.20                     ! one-to-one, both ways
ip nat inside source static tcp 192.168.1.5 443 interface eth0 8443        ! port forward on the uplink's address
ip nat inside source static tcp 192.168.1.6 80 203.0.113.21 80 extendable  ! on another global address
ip nat inside source static udp 192.168.1.7 27015 interface eth0 27015 range 27030
```

- A static translation also lets the matching inbound connections through the firewall's
  WAN zone. Connections the server opens itself leave with the global address and port.
- `range LAST` (*bgprouter*) forwards the ports from the first one to `LAST` and keeps
  them: the inside port must equal the outside one. Use it for games and RTP media.
- Two forwards may not claim the same outside address, protocol and port; overlapping
  ranges are rejected.
- `extendable` is accepted for IOS compatibility and changes nothing.

### Hairpin NAT

Without it, an inside host that connects to the public address of a port forward is not
translated, and the connection fails. `ip nat hairpin` (*bgprouter*; IOS needs NAT
Virtual Interfaces for this) makes every static translation reachable from the inside by
its outside address:

```
ip nat hairpin
```

The router translates the destination to the server, and the client's address to the
router's own inside address, so that the server's answer comes back through the router. The
server therefore sees the router as the client. For a forward on an interface's address,
a connection from the inside to any of the router's addresses other than the inside
interface's own is hairpinned.

### Ports that hosts open themselves

`ip nat port-mapping` on an inside interface lets its hosts ask for port forwards with UPnP,
NAT-PMP or PCP. It is off by default; the guide, with the policy and its limits, is
[port-mapping.md](port-mapping.md). Static translations win over such mappings.

## Translating outside hosts (`ip nat outside source`)

`ip nat inside source` changes how the outside sees an inside host. `ip nat outside source`
changes how the inside sees an outside host. It is for networks that use the same
addresses as yours: a partner, a customer, a company you merged with.

```
interface eth1
 ip address 10.0.0.1 255.255.255.0
 ip nat inside
interface eth0
 ip address 203.0.113.2 255.255.255.0
 ip nat outside
!
ip nat inside source static 10.0.0.2 198.51.100.2      ! how they see our 10.0.0.2
ip nat outside source static 10.0.0.2 172.16.0.2       ! how we see their 10.0.0.2
ip route 172.16.0.0 255.255.0.0 203.0.113.1
```

Our 10.0.0.2 talks to 172.16.0.2, their 10.0.0.2 to 198.51.100.2, and neither knows that the
other has the same address ("twice NAT").

| Statement | Translates |
|---|---|
| `ip nat outside source static GLOBAL LOCAL` | one outside host. *Outside global* is its own address, *outside local* the one the inside uses. The order is the reverse of the inside statement's, as on IOS |
| `ip nat outside source static tcp\|udp GLOBAL GPORT LOCAL LPORT` | one service of it |
| `ip nat outside source static network GLOBAL LOCAL MASK` (or `/24`) | a whole network, keeping the host part |
| `ip nat outside source list ACL pool POOL` | each outside host the list permits gets an address of the pool to itself. The list sees outside global addresses |

Options, in any order after the statement: `vrf NAME [match-in-vrf]` ([below](#outside-hosts-and-vrfs)),
`add-route`, and `extendable` and `no-alias`, which IOS writes and which change nothing here.

**Order of routing and translation.** As on IOS: a packet from the outside is translated
before it is routed, one to the outside is routed first and translated last. So everything
in the router uses the *outside local* address: the routing table, policy routing, access
lists (on the outside interface too), zones, `show conntrack`. Only the wire and `monitor
capture` on the outside interface have the outside global one.

**The route.** Because of that order, the outside local address needs a route to the
outside interface. `add-route` adds one, a host route to LOCAL with GLOBAL as its next hop
(it is a static route with the name `nat-outside`; `show ip static route` lists it), and
for a dynamic translation when it is made. The next hop is resolved in the routing table,
so with overlapping networks, where GLOBAL is an inside address too, `add-route` would lead to the
inside: write `ip route LOCAL... GATEWAY` there, as in the example. `show ip nat
statistics` and the log warn when a local address is not routed to an outside interface.
A `network` statement has no `add-route`; one `ip route` covers it.

An outside local address inside the subnet of an inside interface works too: the router
answers ARP for it there (for networks up to a /24), once it is routed to the outside.

**Dynamic translations** are made when an outside host's first packet arrives. That packet
is dropped, and the retransmission is translated (as for [pools without
`overload`](#pools-without-overload-one-address-per-host)); a host that finds no free address
is dropped and counted as a miss. The inside cannot open a connection to a host that has no
translation yet. A translation is released `ip nat translation timeout` seconds after its
last connection (24 hours by default) or by `clear ip nat translation`. A pool belongs to
one statement. The list decides over every packet that enters the interface, also those of
your gateway and routing neighbors: do not permit them, and avoid `permit any`.

**The firewall** still decides who may open a connection. `ip nat outside` is the WAN zone,
so an outside host reaches an inside one through a static inside translation, or through
a `rule forward accept` that names the outside local address.

**Everything is translated**, not only what goes to inside hosts: a ping from the router to
the outside local address works, and a BGP neighbor behind a statement is configured by its
outside local address.

### Outside hosts and VRFs

| Option | Outside interface | Inside hosts | `add-route` puts the route |
|---|---|---|---|
| none | global table | global table | in the global table |
| `vrf NAME` | global table | in the VRF | in the VRF, next hop in the global table |
| `vrf NAME match-in-vrf` | in the VRF | in the VRF | in the VRF |

Statements whose outside interfaces are in the same table share one set of addresses: two
statements for the same outside global (or local) address are refused there, and are
independent between a VRF with `match-in-vrf` and the global table. With `vrf NAME` alone,
the inside hosts normally also have an `ip nat inside source ... vrf NAME` statement, which
brings the answers back into the VRF. With `match-in-vrf`, connection tracking has one
table for all VRFs: two VRFs in which the same inside address speaks to the same outside
local address *and* with the same ports disturb each other, so give them different local addresses.

### How outside NAT works

An eBPF program on the ingress and egress of the outside interfaces
([nat_outside_bpf.go](../nat_outside_bpf.go)) replaces the address and corrects the
checksums, for every packet and without state; nftables cannot translate both addresses on
the right side of routing. ICMP errors are translated together with the packet they quote.
Counters in the NAT table count connections per statement, as for the inside ones.

- Later fragments carry no ports, so a port translation does not apply to them; address and network
  translations do. The checksum of a TCP or UDP header quoted in an ICMP error is not
  corrected; hosts do not check it.
- There is no DNS translation (IOS rewrites A records): use a local zone of the
  [DNS forwarder](dns.md) with the outside local addresses.
- Protocols that carry addresses in their data (FTP, SIP) name the outside global address.
- XDP access lists and hardware offload are not used where they would see the wrong
  address ([firewall-acceleration.md](firewall-acceleration.md)); the software flowtable works.

## Inside hosts in VRFs

As on IOS, `vrf NAME` on a statement translates the hosts of a VRF to an outside interface
in the global table. Several VRFs may use the same inside addresses (two customers, or
two copies of one site, behind one uplink):

```
vrf definition red
vrf definition blue
!
interface eth0
 ip address 203.0.113.2 255.255.255.0
 ip nat outside
interface eth1
 vrf forwarding red
 ip address 192.168.1.1 255.255.255.0
 ip nat inside
interface eth2
 vrf forwarding blue
 ip address 192.168.1.1 255.255.255.0
 ip nat inside
!
! the VRFs' way out: a default route through the global uplink
ip route vrf red 0.0.0.0 0.0.0.0 eth0 203.0.113.1 nexthop-vrf default
ip route vrf blue 0.0.0.0 0.0.0.0 eth0 203.0.113.1 nexthop-vrf default
!
access-list 1 permit 192.168.1.0 0.0.0.255
ip nat inside source list 1 interface eth0 vrf red overload
ip nat inside source list 1 interface eth0 vrf blue overload
ip nat inside source static tcp 192.168.1.5 443 interface eth0 8443 vrf red
ip nat inside source static tcp 192.168.1.5 443 interface eth0 9443 vrf blue
ip nat inside source static 192.168.1.20 203.0.113.20 vrf red
```

- A statement with `vrf NAME` translates only what arrives on the VRF's `ip nat inside`
  interfaces. The same list may serve several VRFs, one statement each; a second statement
  with the same list and VRF replaces the first.
- The VRFs need a route to the outside interface (`nexthop-vrf default`, see
  [configuration.md](configuration.md)); the router routes the answers back into the right
  VRF itself.
- Static translations work in both directions. Their outside interface must be in the global
  table, and `ip nat hairpin` does not apply to them.
- Statements without `vrf` keep their behaviour: they translate every inside interface that
  leaves through the outside interface, whatever table each is in, but they do not route the
  answers. When the two are in different tables, the outside interface's table needs a route
  to the inside subnet ([below](#an-uplink-in-a-vrf-of-its-own)). A VRF's own statements come
  first.
- The VRF's table id must be 1-65535 (the default, 1001 and up, is): it is also the
  conntrack zone. A VRF [keeps its table](vrf-vpn.md#table-numbers) when others are removed,
  so its connections go on. When a VRF is removed or gets another table, the connections in
  its old zone are deleted.
- When hosts of two VRFs open a connection with the same address, port and destination in the
  same instant, Linux may choose the same outside port for both, and then drops the first
  packet of one. The next packet of that host gets a port of its own. Measured with nothing
  but such pairs: 5 packets lost in 3500 pairs. `insert_failed` in
  `/proc/net/stat/nf_conntrack` counts them.

### An uplink in a VRF of its own

The uplink may be in a VRF too, for example a PPPoE session in VRF `WAN` with the hosts in
VRF `INSIDE`. The way out is a default route in `INSIDE`. The answers need a way back, and
there are two:

```
vrf definition INSIDE
vrf definition WAN
!
interface eth1.50
 encapsulation dot1q 50
 vrf forwarding INSIDE
 ip address 192.0.2.1 255.255.255.0
 ip nat inside
interface pppoe0
 source interface eth0
 ppp default-route
 vrf forwarding WAN
 ip nat outside
!
ip route vrf INSIDE 0.0.0.0 0.0.0.0 pppoe0 nexthop-vrf WAN
access-list 1 permit 192.0.2.0 0.0.0.255
!
! either: name the VRF of the hosts (not the uplink's); the router routes the answers
ip nat inside source list 1 interface pppoe0 vrf INSIDE overload
!
! or: a statement without vrf, and a route back in the uplink's VRF
ip nat inside source list 1 interface pppoe0 overload
ip route vrf WAN 192.0.2.0 255.255.255.0 eth1.50 nexthop-vrf INSIDE
```

Prefer the first form: it needs no route in `WAN`, so other hosts there get no path to the
inside subnet, and several VRFs may use the same addresses. Port forwards (static
translations) with `vrf` need the outside interface in the global table; with an uplink in a
VRF, use the second form for them. The return route may also name the VRF device,
`... 192.0.2.0 255.255.255.0 INSIDE nexthop-vrf INSIDE`: the packet is then looked up again
in the table of `INSIDE`, which covers several interfaces with one line. (Releases before
this was fixed did not install that form; the log said `static route not installed`.) Do
not use it with the zone firewall: the firewall then sees the device `INSIDE` as the output
interface, not the port and its zone. Leaking the subnet into `WAN` by route target
([vrf-vpn.md](vrf-vpn.md#local-route-leaking)) works like the route through the interface.

None of these opens the inside to the uplink: `ip nat outside`, the zone firewall and
`input-policy` still drop connections from there.

The router's own connections from VRF `INSIDE` (a ping with source 192.0.2.1, for example)
need a way back to 192.0.2.1 itself, not to a host on the port. With a return route or a
leaked one, the router adds it: see
[The router's own addresses](vrf-vpn.md#the-routers-own-addresses). To translate them, use a
[`nat source rule`](#vyos-style-source-rules-nat-source-rule); `ip nat inside source`
translates what arrives on an `ip nat inside` interface.

**Without a way back** the hosts get no answers although everything looks right: `show ip
nat translations` lists their connections. The answer arrives on the uplink, gets the
inside address back, is looked up in the uplink's table and follows its default route out
of the uplink again. The router finds this: `show ip nat statistics` ends with a
`Warning:` line that names the subnet, the interfaces and the missing route, and the log has
the same text once (`nat: ... answers cannot reach ...`), 10 to 20 seconds after it begins. It
also warns about a statement whose `vrf` has no `ip nat inside` interface, usually because
it names the uplink's VRF; such a statement translates nothing. Only certain failures are
reported. Nothing is said about route-map statements, static translations, `nat source
rule` blocks, an uplink with `ip policy route-map`, or lists that test a source object
group.

### How it works

Connection tracking keys connections by their addresses and ports, so the same
host and port in two VRFs would be one connection. Each VRF with statements has a conntrack
zone, its table id, set before tracking (chain `zones` of `ip bgprouter_nat`, prerouting at
priority raw):

- Packets from the VRF's inside interfaces get the zone in the *original* direction only.
  The reply direction stays in zone 0, where the translated tuples (outside address and
  port) are unique anyway, so the answers from the outside find their connection.
- For a static translation, packets to its global address (and port) get the zone in the
  *reply* direction, and packets from its local address (and port) that the global table
  routes to an outside interface get it in both directions.

The answers (and the first packets of static translations) arrive on the outside interface,
whose table cannot tell the VRFs apart. Chain `vrf_routing` (prerouting, priority mangle)
copies the zone into the packet mark (bit 27 and the table id in bits 0-15, mask
`0x0800ffff`), and an ip rule at preference 990 per VRF sends marked packets to the VRF's
table:

```
router# show ip nat translations vrf red verbose
router$ ip rule show pref 990
990:	from all fwmark 0x80003e9/0x800ffff lookup 1001
```

## IPv6: NAT66

IPv6 is not translated unless you ask. For a LAN on a prefix the provider does not route
(for example `fd00::/8`), translate the prefix, as IOS XE does:

```
interface eth0
 nat66 outside
interface lan0
 nat66 inside
!
nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64
```

The prefixes must have the same length. The host part is kept, so each inside host has a
fixed outside address (prefix translation in the spirit of RFC 6296, but stateful: the kernel
tracks each connection, and the checksum-neutral mapping of the RFC is not used). The outside
prefix must be routed to the router. NAT66 lets nothing in by itself; allow inbound
connections with a firewall rule naming the inside address.

### Checksum-neutral NPTv6 (RFC 6296)

```
nat66 prefix inside fd00:10::/48 outside 2001:db8:66::/48 checksum-neutral
```

With `checksum-neutral` (an extension of the IOS XE statement, which has no keyword) the
statement is RFC 6296 Network Prefix Translation: **stateless**, in both directions, and
checksum-neutral. The router replaces the prefix and adjusts one 16-bit word of the address
so that the address's one's-complement sum does not change; TCP, UDP and ICMPv6 checksums
(and those of any protocol that covers the pseudo-header) stay valid without being
rewritten. Compared with the stateful form:

| | `nat66 prefix ...` | `nat66 prefix ... checksum-neutral` |
|---|---|---|
| Where | nftables `snat/dnat ip6 prefix to`, conntrack | eBPF on the `nat66 outside` interfaces, before the firewall inbound and after it outbound |
| State | one conntrack entry per connection | none: every packet is mapped on its own |
| Checksums | rewritten by the kernel for TCP, UDP, ICMPv6 | untouched; ESP, SCTP and other protocols pass too |
| Outside address of a host | same host part | the host part changes in one word (RFC 6296 section 3.2) |
| `nat66 inside` | needed | not needed (the outside interface decides) |
| `show nat66 translations` | lists the connections | lists nothing (nothing is tracked) |
| `show ip nat statistics` | connections per direction | **packets** per direction |

Section 3.2 of the RFC fixes which word changes: for a /48 or shorter prefix the subnet word
(bits 48-63), for /49 to /64 the first word of the interface identifier that is not
`ffff`. A result of `ffff` is written as `0000`. An address whose interface identifier is
all ones cannot be mapped and is dropped. Prefixes longer than /64 are refused.

- Inbound, the destination is mapped before the firewall, connection tracking and routing,
  so the firewall, `show conntrack` and access lists see the inside address; outbound, the
  source is mapped after them. Allow inbound connections with a rule naming the inside
  address, as with the stateful form.
- The outside prefix must be routed to the router (the router does not answer neighbour
  discovery for it).
- Neutral statements may not overlap any other `nat66 prefix`, and need at least one
  `nat66 outside` interface.
- The translator is attached to every `nat66 outside` interface, Ethernet or layer 3 (PPPoE,
  WireGuard, tunnels), at tc priority 0x4e50 on ingress and egress, and attached again when
  the interface is recreated (log: `nptv6: translator attached`). Other tc programs on the
  same interface run after it.
- ICMPv6 error messages are translated in their outer header only, as RFC 6296 allows; the
  embedded packet keeps the other prefix.
- XDP acceleration of an IPv6 inbound list is not used on such an interface (XDP runs before
  the translation and would see the outside prefix); `show firewall acceleration` gives the
  reason. On VPP the ports are in kernel mode, as for every NAT66 statement.

## Connection tracking settings

Linux keeps one connection table for NAT and the stateful firewall. These commands, IOS's
NAT timeouts, set the kernel's timeouts for **every** tracked connection:

| Command | Kernel settings (`/proc/sys/net/netfilter/`) | Kernel default |
|---|---|---|
| `ip nat translation tcp-timeout S` | `nf_conntrack_tcp_timeout_established` | 432000 (5 days) |
| `ip nat translation udp-timeout S` | `nf_conntrack_udp_timeout`, `nf_conntrack_udp_timeout_stream` | 30, 120 |
| `ip nat translation icmp-timeout S` | `nf_conntrack_icmp_timeout`, `nf_conntrack_icmpv6_timeout` | 30 |
| `ip nat translation finrst-timeout S` | `nf_conntrack_tcp_timeout_fin_wait`, `_close_wait`, `_last_ack`, `_time_wait`, `_close` | 120, 60, 30, 120, 10 |
| `ip nat translation syn-timeout S` | `nf_conntrack_tcp_timeout_syn_sent`, `_syn_recv` | 120, 60 |
| `ip nat translation timeout S` | `nf_conntrack_generic_timeout` (other protocols) | 600 |
| `ip nat translation max-entries N` | `nf_conntrack_max`, the size of the table | depends on memory |

`max-entries all-host`, `host`, `all-vrf` and `vrf` limit the translations of hosts and VRFs
instead: [cgnat.md](cgnat.md#limits).

- Unset, the kernel's own values apply. The values found before the first change are kept
  in `/run/bgprouter/conntrack-sysctl.json`; `no ip nat translation ...` writes them back,
  also after a restart of the daemon.
- A setting the kernel refuses is logged (`conntrack: kernel refused setting`) and shown in
  `show conntrack statistics`; the others still apply. In a container `/proc/sys` is often
  read-only, and `nf_conntrack_max` can only be changed in the host's own network
  namespace.
- A full table drops new connections (the kernel logs `nf_conntrack: table full`). Raise
  `max-entries`, or shorten `udp-timeout` when many short UDP flows (DNS) fill it.
- A new value applies to connections as their next packet arrives.

## Excluding traffic from connection tracking

```
ip access-list extended NOTRACK
 permit udp any host 192.0.2.53 eq 53
 permit udp host 192.0.2.53 eq 53 any
ip conntrack exclude access-list NOTRACK
ipv6 access-list NOTRACK6
 permit udp any any eq 4789
ipv6 conntrack exclude access-list NOTRACK6
```

`ip conntrack exclude access-list NAME` and `ipv6 conntrack exclude access-list NAME`
(an extension: IOS has none; VyOS `system conntrack ignore`) stop the kernel from tracking
the packets the list **permits**: they create no connection and use no table entry. A
`deny` entry, and the end of the list, leave packets tracked as usual. The list is an
ordinary extended (or IPv6) access list and may use object groups; it applies to packets
the router forwards and receives (prerouting) and to those it sends (output), in table
`inet bgprouter`, chains `ct_exclude_pre` and `ct_exclude_out`, before connection
tracking. Nothing is excluded until configured; several lists may be given.

Use it for heavy stateless traffic that would only fill the table: DNS to and from a busy
resolver, a VXLAN or GRE underlay, a monitoring feed. What it costs:

- Untracked packets are **not translated**: no NAT, no NAT66, no conntrack helper.
- The stateful firewall never sees them as replies: with `input-policy drop`, a zone pair
  or an access list, both directions must be permitted explicitly.
- They are never offloaded to the flowtable and never appear in `show conntrack`.
- Entries with `rate-limit`, `connection-limit`, `add-to-group`, a dynamic object group or
  `mac-source` are refused.

`show conntrack exclude` lists each list with the matches per entry and whether the entry
excludes (`not tracked`) or not (`tracked`); `GET /api/conntrack/exclude`. The counters
are the firewall's (`ctx ip NAME seq N` in `show firewall`). On VPP, traffic VPP forwards
is never tracked in the first place; the exclusion applies to what the kernel handles.

## Connection tracking helpers (ALGs)

Protocols that announce addresses and ports inside their payload (FTP's `PORT` and `PASV`,
SIP's media, H.323, PPTP's GRE calls, TFTP's data port) need a helper that reads the
control connection, expects the data connections it announces and, with NAT, rewrites the
addresses in the payload. IOS runs its ALGs by default; here **none runs until it is
configured**, with IOS's command:

```
ip nat service ftp                    ! the standard port: tcp 21
ip nat service ftp tcp port 2121      ! one more port (each line adds one)
ip nat service sip                    ! udp and tcp 5060
ip nat service h323                   ! tcp 1720 (Q.931) and udp 1719 (RAS)
ip nat service pptp                   ! tcp 1723
ip nat service tftp                   ! udp 69
ip nat service irc                    ! tcp 6667
```

| Service | Standard ports | Kernel helper |
|---|---|---|
| `ftp` | tcp 21 | `ftp` (and `nf_nat_ftp` with NAT) |
| `tftp` | udp 69 | `tftp` |
| `sip` | udp 5060, tcp 5060 | `sip` |
| `h323` | tcp 1720, udp 1719 | `Q.931`, `RAS` |
| `pptp` | tcp 1723 | `pptp` |
| `irc` | tcp 6667 | `irc` |

`ip nat service NAME tcp|udp port N` uses that port instead of the standard ones (only a
protocol the helper speaks); give the plain line too to keep the standard port. Each
port carries one service. The helpers apply to every connection to that port, with or
without NAT, in any VRF: in table `inet bgprouter`, chain `ct_helpers` (prerouting, after
destination NAT, so a port forward's inside port counts) attaches a `ct helper` object to
new connections. The firewall accepts the connections a helper expects as *related*,
before the zone policy and `forward-policy`.

`show conntrack helpers` lists the helpers with the number of connections each was
attached to, and the connections they currently expect (`/proc/net/nf_conntrack_expect`).

- The kernel must have the helper (`nf_conntrack_ftp`, ...); a missing one makes the
  firewall fail to load with `nft: ... No such file or directory` on the `ct helper` line.
  The kernel loads it by itself, but not its NAT part (`nf_nat_ftp`, `nf_nat_sip`, ...): the
  router runs `modprobe nf_nat_SERVICE` when it loads the firewall. If that fails, it logs
  `conntrack helper: the kernel cannot rewrite addresses for this service behind NAT` once,
  the `NAT` column of `show conntrack helpers` says `no (nf_nat_ftp not loaded)`, and the
  helper still tracks connections without NAT; behind NAT the server is told the inside
  address. (The Docker lab on WSL2 is such a kernel: a container cannot load modules.)
- A helper only sees cleartext: FTPS (TLS) and SIP over TLS cannot be helped.
- Helpers widen what the firewall accepts (a data connection the control connection
  announced). Configure only the ones you need.
- Under `dataplane vpp`, helpers send every port to the kernel (`show dataplane`).

## Watching it work

| Command | What it shows |
|---|---|
| `show ip nat translations` | Static translations, then every translated IPv4 connection in IOS's four columns: inside global, inside local, outside local and outside global (the two outside ones differ for hosts of [`ip nat outside source`](#translating-outside-hosts-ip-nat-outside-source), whose dynamic translations are listed too) |
| `show ip nat translations tcp\|udp\|icmp` | One protocol |
| `show ip nat translations inside A.B.C.D` | The connections of one inside host (its inside local address) |
| `show ip nat translations outside A.B.C.D` | The translations and connections of one outside host, by its local or global address |
| `show ip nat translations vrf NAME [verbose]` | The static translations and connections of one VRF's statements (`vrf default`: those of the global table) |
| `... verbose` | Also the time left, TCP state, flags, packets, bytes, the conntrack id, and the zone and VRF of a VRF's translation |
| `show ip nat statistics` | Active translations, inside and outside interfaces, per statement the translations made (inbound, outbound, hairpin) and the connections exempted by `deny` lines, pool use, the size of the connection table |
| `show nat66 translations [verbose]` | Translated IPv6 connections |
| `show conntrack [FILTERS] [detail]` | The whole connection table, translated or not. Filters, in any order: `ipv4`, `ipv6`, `protocol P`, `address A[/M]` (either end, either direction), `source A[/M]`, `destination A[/M]`, `port N`, `zone N`, `vrf NAME` (the zone of a VRF's statements), `nat` |
| `show conntrack statistics` | Entries against the limit, by protocol and TCP state, and every timeout as the kernel has it |

Example:

```
router# show ip nat translations
Pro   Inside global        Inside local       Outside local     Outside global
tcp   203.0.113.2:8443     192.168.1.5:443    ---               ---
tcp   203.0.113.2:40000    192.168.1.10:40000 198.51.100.7:443  198.51.100.7:443
Total number of translations: 2
```

The statistics count since the ruleset was last loaded (any firewall or NAT change reloads
it) or since `clear ip nat statistics`.

## Clearing

| Command | Effect |
|---|---|
| `clear ip nat translation *` | Deletes every translated IPv4 connection (not NAT64's, see [nat64.md](nat64.md)). The hosts open new connections, which are translated by the current statements |
| `clear ip nat translation inside GLOBAL LOCAL [outside LOCAL GLOBAL]` | The connections of one inside host translated to one global address |
| `clear ip nat translation outside LOCAL GLOBAL` | The connections to one outside host (local and global are the same without `ip nat outside source`), and its dynamic outside translation |
| `clear ip nat translation vrf NAME` | Every translated connection of one VRF's statements |
| `clear nat66 translation *` | Every translated IPv6 connection |
| `clear ip nat statistics` | Resets the per-statement counters |
| `clear conntrack FILTERS` | Deletes the connections the filters select, translated or not (same filters as `show conntrack`) |
| `clear conntrack all` | Empties the connection table |

Clearing a connection does not send anything to its ends. An open TCP connection usually
breaks: its next packet starts a new entry, with a new translation or refused by the
firewall, and the application reconnects. Clear after changing NAT statements when existing
connections must take the new translation.

## Interactions

- **Firewall:** `ip nat outside` is also the WAN zone: unsolicited inbound traffic is
  dropped except port forwards (`ct status dnat`). Your `rule forward` lines come first.
- **Firewall acceleration:** offloaded connections keep their translation; the flowtable
  applies it ([firewall-acceleration.md](firewall-acceleration.md)).
- **VRFs:** inside and outside interfaces may be in a VRF, the same one or two different
  ones ([above](#an-uplink-in-a-vrf-of-its-own)): the
  forward chain marks connections from inside interfaces in a VRF, because past routing the
  kernel names the VRF device as the input interface. Inside hosts of VRFs behind a global
  uplink, with overlapping addresses, need `vrf NAME` on the statements
  ([above](#inside-hosts-in-vrfs)).
- **Packet marks and ip rules:** VRF translations use packet mark bit 27 with the table id in
  bits 0-15, and ip rules at preference 990. Do not use these for anything else.
- **VPP:** NAT, NAT66 and NAT64 act on forwarded traffic, which only the kernel's netfilter
  sees, so with `dataplane vpp` they put every VPP port in kernel mode
  (`show dataplane` names "NAT"). The connection tracking settings apply to the kernel's
  table only. See [vpp.md](vpp.md).
- **WireGuard and GRE:** tunnel interfaces can be inside or outside like any other.

## Not supported

Pools without `overload` with `vrf` or a route-map, route-map `set` clauses and matches
other than `match ip address` and `match interface` in route-map NAT,
`vrf NAME` with an outside interface in another VRF than the global table for static
translations, NAT66 per VRF, NPTv6 between prefixes of different lengths, and the
translation of addresses inside ICMPv6 error messages by NPTv6.

## Troubleshooting

| Symptom | Check |
|---|---|
| Nothing is translated | `show ip nat statistics`: both an inside and an outside interface must be listed, and the statement's counter must grow. A statement whose list or pool does not exist, or whose interface is not `ip nat outside`, does nothing. `show firewall` shows the NAT table. |
| A host is not translated | `show ip nat statistics`: a growing *Exempt* count means a `deny` line of the list matched. |
| An outside host cannot be reached by its outside local address | `show ip nat statistics` warns when the address is not routed to an outside interface: add the route, or `add-route`. The log says `nat outside: translator attached` for each outside interface; `tc filter show dev IF ingress` lists `bgprouter_onat`. A dynamic translation exists only after the outside host has sent something (`show ip nat translations outside A.B.C.D`). |
| An outside neighbor or gateway is unreachable since `ip nat outside source list` | The list permits its address, so it is translated: add a `deny` line. |
| A host behind a pool without `overload` cannot reach anything | `show ip nat statistics`: *misses* growing means every pool address is bound to another host. Bindings are released `ip nat translation timeout` seconds after a host's last connection (24 hours by default); `clear ip nat translation *` releases idle ones at once. The log says `nat: one-to-one pool binding not installed` when nft refused a binding. |
| A port forward does not answer from the outside | `show ip nat translations` must list it; `show conntrack destination OUTSIDE-ADDR port N` shows whether connections arrive. The server's default route must point at the router. |
| A port forward works from outside but not from the LAN | Configure `ip nat hairpin`. |
| Connections use the wrong uplink after a failover | They keep their translation: `clear ip nat translation *`. |
| New connections fail under load; the kernel logs `table full` | `show conntrack statistics`: raise `ip nat translation max-entries` or shorten the timeouts. |
| A timeout is shown as *not applied* | The kernel refused it: in a container `/proc/sys` is read-only, and `nf_conntrack_max` is writable only in the host's network namespace. |
| A VRF's hosts are not translated | The VRF needs a route to the outside interface (`show ip route vrf NAME`); `show ip nat statistics` must count for its statement. |
| Hosts are translated (`show ip nat translations` lists them) but get no answers, and the uplink is in another VRF | `show ip nat statistics` ends with a `Warning:` when the uplink's table has no route to the hosts. Name the hosts' VRF on the statement (`vrf INSIDE`), or add `ip route vrf WAN SUBNET MASK IF nexthop-vrf INSIDE`; `show ip static route vrf WAN` says why such a route is not used. `monitor capture` on the uplink shows the answer coming in and going out again. See [above](#an-uplink-in-a-vrf-of-its-own). |
| `Warning: ... translates nothing: there is no ip nat inside interface in vrf NAME` | `vrf` on a statement is the VRF of the inside hosts, not the uplink's. |
| A VRF's hosts send, but the answers do not arrive | `ip rule show pref 990` must list the VRF's table; the log says `nat: vrf translation rule not installed` when the kernel refused it. `show conntrack vrf NAME detail` shows the zones. |
| A VRF's static translation does not answer from the outside | Its outside interface must be in the global table, and the global table must route the outside host through an `ip nat outside` interface. |
| `vrf NAME is not configured` | The statement names a VRF without `vrf definition NAME`. |
| A `nat source rule` translates nothing | `show ip nat statistics`: `inactive` means the rule has no `translation address` (or `exclude`); `disabled` that it has `disable`. Otherwise its counter must grow: check `outbound-interface` is the interface the traffic leaves through (`show ip route`) and that an earlier rule, an `exclude` or a static translation did not match first. |
| `show ip nat statistics` says `rule counters: ...` | `nft` could not list the NAT table: is `nft` installed, does the router run as root? |

## Lab

`bash lab/nat/verify.sh` (in your private Docker daemon, after `docker compose build
gorouter`) runs one privileged router container with an inside bridge, two uplinks and
hosts in network namespaces. It checks overload, multi-WAN, an extended list with an object
group and an exemption, port forwards and a port range, hairpin, NAT66, two VRFs with the same inside host behind
one uplink (the same UDP tuple from both at once, the answers reaching each, a static
translation into each, `show`/`clear ... vrf`), a TCP connection
that keeps running through firewall, NAT and interface changes with the same conntrack
entry, the show and clear commands, the timeouts and their restoration, a pool without
`overload` (binding, exhaustion with nothing leaking, release by clear, reload), and removal.

`bash lab/nat/outside.sh` checks outside NAT: two sites with the same subnet and hosts with
the same address, in both directions with ICMP, TCP, UDP, fragments and ICMP errors; port
and network translations, a pool (first packet, exhaustion, release), `add-route`, the same
in VRFs with and without `match-in-vrf`, proxy ARP, show, counters, clear and removal.

`bash lab/nat/vrf-return.sh` has the inside hosts and the uplink in two VRFs, with the uplink
a veth and then a real PPPoE session: ICMP, TCP and UDP with the return route through the
interface and through the VRF device, with the zone firewall and `input-policy drop`, and with
`vrf` on the statement; the failure without a return route and its warnings; and that the
outside never opens a connection to the inside. The router's own traffic from the inside VRF
is checked with a static, a leaked and a device return route, in IPv4 (translated) and IPv6,
with zones, and against new connections from outside. `SCRIPT=nat/vrf-return-inside.sh bash
lab/qos-vm.sh` runs the same in the VM image, with its kernel.
