# Segment routing

With segment routing the IGP itself hands out the MPLS labels. Each router gives its
loopback a number that is the same in the whole network (a **SID**), IS-IS or OSPF spreads
it with the prefix, and every router can work out the label its neighbor expects. There is
no label protocol to run next to the IGP and none to keep in step with it.

bgprouter runs segment routing with the MPLS data plane (RFC 8402, RFC 8660) in IS-IS
(RFC 8667), OSPFv2 (RFC 8665), OSPFv3 (RFC 8666) and [BGP](#bgp-prefix-sids) (RFC 8669). It is off by default. It needs `mpls` forwarding in the
kernel, like [LDP](mpls.md) and [MPLS with BGP labels](mpls-bgp.md).

Use it instead of LDP in a new network, or next to LDP while you migrate. The VPN services
([VPNv4/VPNv6](vrf-vpn.md), [L2VPN](l2vpn.md) next hops, BGP labeled unicast) use its
labels to reach the other PE without further configuration.

Segment routing with IPv6 addresses instead of labels is in [srv6.md](srv6.md). Both can run
at once.

- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Labels and blocks](#labels-and-blocks)
- [SR, LDP and BGP labels for one prefix](#sr-ldp-and-bgp-labels-for-one-prefix)
- [How SIDs are advertised and used](#how-sids-are-advertised-and-used)
- [OSPFv3](#ospfv3)
- [Flexible algorithms](#flexible-algorithms)
- [BGP prefix SIDs](#bgp-prefix-sids)
- [Policies](#policies)
- [Conflicts](#conflicts)
- [Forwarding backends](#forwarding-backends)
- [Restarts](#restarts)
- [Commands](#commands)
- [Limits](#limits)
- [Internals](#internals)
- [Lab](#lab)

## Quick start

On every router, with its own address and index:

```
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip router isis
!
segment-routing mpls
 connected-prefix-sid-map
  address-family ipv4
   192.0.2.1/32 index 1 range 1
  exit-address-family
!
router isis
 net 49.0001.0000.0000.0001.00
 segment-routing mpls
```

With OSPF it is `segment-routing mpls` under `router ospf 1`, `ipv6 router ospf 1` or
`router ospfv3 1`. Then:

```
router# show isis segment-routing
router# show mpls forwarding-table
```

The router with index 2 has label 16002 everywhere (16000, the start of the global block,
plus the index).

## Configuration

| Command | Default | Meaning |
|---|---|---|
| `segment-routing mpls` | off | Opens the block and sets the label blocks aside. Alone it advertises nothing |
| ` global-block FIRST LAST` | 16000 23999 | Labels of prefix SIDs (SRGB). Use the same block on all routers: the label then stays the same along the path |
| ` local-block FIRST LAST` | 15000 15999 | Labels set aside for SIDs that only mean something on this router (SRLB), advertised for controllers. The router takes none of them itself |
| ` connected-prefix-sid-map` / `address-family ipv4\|ipv6` / `P/L index N [range N]` | none | The SID of a prefix on one of this router's interfaces. `range` numbers the prefixes that follow too |
| ` ... P/L absolute LABEL [range N]` | | The same, given as the label in the global block |
| ` set-attributes` / `address-family ipv4\|ipv6` / `sr-label-preferred` | LDP first | Use the SR label where LDP has one too |
| ` ... explicit-null` | off | Neighbors send packets for this router's SIDs with an explicit null label instead of none, so that the traffic class survives the last hop |
| ` mapping-server` / `prefix-sid-map` / `address-family ipv4\|ipv6` / `P/L index N [range N]` | none | SIDs for prefixes of routers without segment routing (RFC 8661) |
| `segment-routing mpls` in `router isis`, `router ospf N`, `ipv6 router ospf N`, `router ospfv3 N` or an address family of it | off | The IGP advertises SIDs and uses the others' |
| `segment-routing prefix-sid-map advertise-local` (same place) | off | Advertise this router's mapping server entries |
| `segment-routing prefix-sid-map receive disable` (same place) | received | Ignore the entries of other mapping servers |
| `isis prefix-attributes n-flag-clear`, `ip ospf prefix-attributes n-flag-clear` (interface) | N flag set for a /32 or /128 | The address does not name this router: use it for an **anycast** address |

A connected-prefix-sid-map line has an effect when the prefix is on an interface the IGP
runs on (a passive one too), or is a connected route the IGP redistributes. IS-IS carries
IPv4 and IPv6 SIDs, OSPFv2 IPv4, OSPFv3 those of its address family ([below](#ospfv3)).

IS-IS needs wide metrics (`metric-style wide`, the default, or `transition`): the narrow
ones have no room for SIDs, and `show isis segment-routing` says so.

JSON: `segment_routing.mpls`, `isis.segment_routing`, `ospf.segment_routing`,
`ospf6.segment_routing` (and in `ospfv3` processes) and `n_flag_clear` on the interfaces.

**An anycast SID.** Give the same address and index to two routers, with
`prefix-attributes n-flag-clear` on both. Packets go to the nearer one, and to the other
when it fails. Both routers need the same global block.

**Migrating from LDP.** Turn on segment routing on all routers next to LDP. Nothing changes
in the paths, as LDP's labels are still used. Check `show isis segment-routing`, then set
`sr-label-preferred` router by router, then remove `mpls ip`.
Keep LDP on every link of the paths until then. A neighbor whose own next hop has no LDP may
announce implicit null for the prefix (FRR does): plain IP still passes, but a VPN packet
reaches that neighbor with only the VPN's label and is lost. `show mpls ldp bindings` shows
`imp-null` from a neighbor that is not the destination; `sr-label-preferred` avoids it.

**Routers without segment routing** (LDP only). Two things join the parts of the network:

- A mapping server, any one router (better two), gives the prefixes of the LDP part SIDs.
- A router that runs both passes packets from SIDs to LDP labels and back by itself: where
  the next router toward a prefix does not run segment routing, the SID's label is swapped
  for LDP's, and where it does not run LDP, LDP's label is swapped for the SID's.

## Labels and blocks

Both blocks belong to segment routing in the router's one label space, next to LDP, BGP,
the VRFs and pseudowires (`show mpls label table`).

- **A label that is in use is never taken away.** If a label of the block is held, for
  example because LDP gave it out before segment routing was configured, segment routing
  waits: `show segment-routing mpls state` shows `WAITING` and who holds what, and the log
  has a warning. Dynamic labels are no longer given out in the range, and the router tries
  again every 5 seconds. LDP keeps a prefix's label as long as the prefix is there, so
  either choose another `global-block`, set an `mpls label range` outside it, or restart the
  router: at boot segment routing gets its block first.
- **Configured labels win.** A VRF with `mpls label` inside the block, or an
  `mpls label range` that lies wholly inside it, keeps segment routing waiting until the
  configuration changes. It is reported, not refused, and the result is the same at boot
  and in a running router.
- The default local block is left out when it overlaps a `global-block` you chose. Two
  configured blocks that overlap are an error.
- **Changing `global-block`** changes the labels at once. The neighbors learn it from the
  IGP; until they have, packets with the old labels are dropped.
- An entry whose index does not fit in the block is not used, and shown as a problem.

## SR, LDP and BGP labels for one prefix

As on IOS XE:

1. For each path of a route to a labelled next hop, **LDP's label is used if there is one,
   else the SID's**. With `sr-label-preferred` it is the other way round, per address family.
2. **BGP labels sit on top.** A labeled unicast or VPN route keeps the label it came with;
   the route to its next hop gets the transport label by rule 1.
3. A prefix without a SID and without an LDP label goes out as plain IP. A VPN route whose
   next hop has neither is not usable, the same as with LDP.

The choice is per path: with two equal-cost neighbors, one may be reached with LDP and the
other with segment routing.

## How SIDs are advertised and used

- **Prefix SIDs** are advertised as an index, for algorithm 0 (shortest path). The label is
  the neighbor's global block plus the index, so routers may have different blocks, also
  ones made of several ranges.
- **The last hop.** The router before the owner removes the label (penultimate hop popping).
  With `explicit-null` on the owner it sends label 0 (IPv4) or 2 (IPv6) instead. The owner
  also accepts packets with its own SID label.
- **Between areas and levels.** An IS-IS level-1-2 router passes SIDs on with the prefix
  (from level 2 to level 1 only with `redistribute isis level-2 into level-1`), an OSPF area
  border router with its summaries, and an NSSA border router with the externals it
  translates. The router before a border router then does not pop, because the packet still
  has to be switched there. A summary (`area N range`, `summary-address`) has no SID; do not
  summarise loopbacks that are SIDs.
- **Adjacency SIDs.** Each adjacency gets a dynamic label, one for IPv4 and in IS-IS one for
  IPv6. A packet with it goes over that adjacency whatever the shortest path is. On a LAN there
  is one for each neighbor. They have no backup. The label stays the same for 30 minutes
  after an adjacency is lost, so a flap does not change it; it changes when the router
  restarts.
- **Equal-cost paths** each get their own label.
- **IS-IS multi-topology.** With `multi-topology` under `address-family ipv6` the SIDs of IPv6
  prefixes and the adjacency SIDs for IPv6 are advertised in the IPv6 topology (TLVs 237 and
  222) and follow its paths; the label blocks are the same for both. `multi-topology
  transition` advertises them in both forms.
- **[Fast reroute](routing.md#fast-reroute)**: a repair path to a neighbor uses that neighbor's
  label for the same SID; with [TI-LFA](routing.md#ti-lfa) the labels of the segments come before
  it. The switch covers the packets this router puts the label on and those that arrive with
  a prefix SID's label, in every forwarding backend, also when other packets to the prefix
  take a tunnel; `show mpls forwarding-table` shows the repair path while it is in use. A
  neighbor without a label for the SID gets the packet without one, as on any path. Adjacency
  SIDs are not repaired: they name the link that failed.
- **LDP-IGP synchronisation** (`mpls ldp sync`) raises the metric of a link with `mpls ip`
  while its LDP session is not up. SIDs follow the metric, so they avoid that link too. A link
  without `mpls ip` keeps its metric.
- **Mapping server entries** are used for a prefix only when no reachable router advertises
  a SID for it. Among servers the one with the highest preference wins (this router
  announces 128), then the one with the lowest ID. OSPF floods them in every area this
  router is in; border routers do not pass on entries of others, so put a server in each area.

## OSPFv3

```
segment-routing mpls
 connected-prefix-sid-map
  address-family ipv6
   2001:db8::1/128 index 1 range 1
  exit-address-family
!
ipv6 router ospf 1
 segment-routing mpls
```

For [address families](configuration.md#ospfv3-address-families) it is `segment-routing mpls`
under `router ospfv3 1`, for both, or in one `address-family`. Each family is an instance of
its own: it has its own nodes and adjacency SIDs, and takes the SIDs of its family from the
common map. `show ipv6 ospf segment-routing` and `show ospfv3 [N] [ipv4|ipv6] segment-routing`
show them.

The LSAs of RFC 5340 have no room for SIDs, so they travel in **extended LSAs** (RFC 8362).
There are two ways, and all routers of the network must use the same one:

| | What is sent | Use it when |
|---|---|---|
| Default (sparse) | The LSAs of RFC 5340 as always, and beside them extended ones for what has a SID. Paths are computed from the first alone | Some routers do not know extended LSAs: they pass them on and work as before |
| `extended-lsa only` | Extended LSAs instead of the others, also without segment routing | The other routers do so, such as Holo with `extended-lsa-support` |

A router with `extended-lsa only` and one without do not find each other's networks: the
adjacency comes up and there are no routes. The command applies to the whole instance, in
every area, and changing it announces everything again, without resetting an adjacency.

The rest is as in OSPFv2, with these differences:

- `ipv6 ospf prefix-attributes n-flag-clear` or `ospfv3 [N [ipv4|ipv6]] prefix-attributes
  n-flag-clear` marks an anycast address.
- The mapping server's entries are sent as Extended Prefix Range TLVs, those of the instance's
  family.
- SIDs of external prefixes are sent and used. freeRtr and Holo 0.9 know no such SIDs and drop
  packets with their label: give no SID to an external prefix that is reached through them.
- [Flexible algorithms](#flexible-algorithms-in-ospfv3) have some rules of their own.

## Flexible algorithms

The ordinary SIDs all follow one kind of path: the shortest by the IGP's metric. A
**flexible algorithm** (RFC 9350) is a second set of paths in the same IGP for another
purpose, for example the lowest delay, or only links of one network plane. It has a number
from 128 to 255 and a **definition**: which metric counts and which links stay out. A
router that takes part gives its loopback one more SID for the algorithm, and a packet with
that SID's label follows the algorithm's paths all the way. No state is kept per flow or
per tunnel.

Use it when a whole class of traffic needs other paths. It is off until `flex-algo N` is
configured, works in IS-IS (IPv4 and IPv6), OSPFv2 and [OSPFv3](#flexible-algorithms-in-ospfv3),
and needs segment routing with MPLS or [SRv6](srv6.md#flexible-algorithms).

```
segment-routing mpls
 connected-prefix-sid-map
  address-family ipv4
   192.0.2.1/32 index 1 range 1
  exit-address-family
  address-family ipv4 algorithm 128
   192.0.2.1/32 index 801 range 1
  exit-address-family
!
router isis
 net 49.0001.0000.0000.0001.00
 segment-routing mpls
 affinity-map SATELLITE bit-position 0
 flex-algo 128
  advertise-definition
  metric-type delay
  affinity
   exclude-any
    name SATELLITE
!
interface Ethernet1
 isis affinity flex-algo
  name SATELLITE
!
performance-measurement
 interface Ethernet1
  delay-measurement
   advertise-delay 250000
```

| Command | Default | Meaning |
|---|---|---|
| `flex-algo N` in `router isis`, `router ospf N`, `ipv6 router ospf N` or `router ospfv3 N` | none | Take part in the algorithm. Every router on its paths needs it |
| ` advertise-definition` | off | Advertise this block as the definition. Do it on two routers, with the same content |
| ` metric-type delay` | IGP metric | Minimise the delay of the links |
| ` metric-type te` (IS-IS), `te-metric` (OSPF) | | Minimise the traffic engineering metric |
| ` priority N` | 128 | The definition with the highest priority wins, then the highest system or router ID |
| ` affinity` / `exclude-any`, `include-any`, `include-all` / `name NAME` | no rule | Leave out links with one of the affinities; use only links with one, or all, of them |
| ` srlg exclude-any N` | no rule | Leave out links of a shared risk link group |
| ` prefix-metric` | off | Prefixes of other areas and levels need a metric of the algorithm (the M flag), see below |
| `affinity-map NAME bit-position N` (same place as `flex-algo`) | none | The bit (0-255) of an affinity. It must be the same on all routers; the name is local |
| `isis affinity flex-algo`, `ip ospf affinity flex-algo`, `ipv6 ospf affinity flex-algo`, `ospfv3 [N [ipv4\|ipv6]] affinity flex-algo` / `name NAME` (interface) | none | Affinities of the link |
| `isis te-metric flex-algo N`, `ip ospf te-metric flex-algo N`, `ipv6 ospf te-metric flex-algo N`, `ospfv3 [N [ipv4\|ipv6]] te-metric flex-algo N` (interface) | none | Traffic engineering metric of the link for flexible algorithms; `mpls traffic-eng administrative-weight` is for [tunnels](mpls-te.md) only |
| `srlg gid N` (interface) | none | Shared risk link group of the link |
| `performance-measurement` / `interface IF` / `delay-measurement` / `advertise-delay N` | none | Delay of the link in microseconds. It is the value typed here: nothing is measured |
| `address-family ipv4\|ipv6 algorithm N` in `connected-prefix-sid-map` | none | Prefix SIDs of the algorithm. The indexes share the global block with all others: every index is used once |

**What to expect**

- **All routers must agree on the definition**, so each one elects it from what it
  receives. A router's own block counts only when it is advertised. Only definitions of
  reachable routers count, and when nobody advertises one any more the algorithm stops
  everywhere: its labels are removed.
- **A definition this router cannot follow** (an unknown metric type, or a rule from a later
  standard) still wins the election. The router then leaves the algorithm, stops
  announcing it, and `show isis flex-algo` gives the reason. The others route around it.
- **A rule with an affinity that has no `affinity-map`** makes the block incomplete: the
  definition is not advertised, and the reason is shown. An interface's affinity without
  a map is listed by `show segment-routing mpls state`.
- **A link without the metric is not used.** With `metric-type delay` or `te` every link of
  the paths needs a value in both directions. Delay 0 is advertised as 1: a link without
  cost could make a loop.
- **There is no fallback.** A prefix the algorithm cannot reach has no label in it, even if
  the ordinary path exists. A neighbor that takes part but advertises no label block is not
  used as a next hop either.
- **With FRR** (seen with 10.2): isisd looks for definitions in level 1 only, so run level 1
  (`is-type level-1`) on both sides, and it computes algorithms with the IGP metric only,
  not with delay or TE. Its ospfd has no flexible algorithms.
- **Traffic enters by label.** The router forwards packets that arrive with an algorithm's
  label. Its own IP routes and VPN routes keep using the ordinary SIDs, as on IOS XE;
  a policy has to choose an algorithm for them.
- **Other areas and levels.** Border routers pass the algorithm's SIDs on with the prefix.
  Without `prefix-metric` the path to a prefix of another area is the shortest to its
  border router by the algorithm, plus the ordinary metric behind it. With `prefix-metric` the border
  router also advertises the algorithm's own metric (FAPM) and prefixes without one are left
  out: use it in networks with several areas, with border routers that all support it.
  Between IS-IS levels a prefix is passed on only when the border router reaches it in the
  algorithm.
- **Equal-cost paths** are used as in the ordinary algorithm.
- **SRv6** uses the same algorithms in IS-IS and OSPFv3, with a locator for each instead of labels, and
  without `segment-routing mpls` if you like: see [srv6.md](srv6.md#flexible-algorithms).

`show isis flex-algo`, `show ip ospf flex-algo` and `show ipv6 ospf flex-algo` show the elected definition, those that
lost, and whether the algorithm runs; `... topology flex-algo N` the paths to the routers;
`... rib flex-algo N` the prefixes. The labels are in `show mpls forwarding-table`, as
`192.0.2.4/32 algo 128`.

### Flexible algorithms in OSPFv3

```
segment-routing mpls
 connected-prefix-sid-map
  address-family ipv6 algorithm 128
   2001:db8::1/128 index 801 range 1
  exit-address-family
!
ipv6 router ospf 1
 segment-routing mpls
 affinity-map RED bit-position 0
 flex-algo 128
  advertise-definition
  prefix-metric
  affinity
   exclude-any
    name RED
!
interface Ethernet1
 ipv6 ospf 1 area 0
 ipv6 ospf affinity flex-algo
  name RED
```

`router ospfv3 N` takes the same commands, for both address families or in one of them. IPv4 over
OSPFv3 is an instance of its own, with its own election, and takes the SIDs of
`address-family ipv4 algorithm N`.

- **Definitions and who takes part** are in the Router Information LSA of each area. A definition
  that another router sends with AS scope is read too; of one router, that of the area goes first.
- **A router that does not take part, or knows nothing of all this** (no extended LSAs, no
  Router Information LSA, FRR's ospf6d for example) does no harm: it floods the LSAs, does not say
  that it takes part, and the algorithm's paths go around it. If there is no way around, the
  prefixes behind it have no path in the algorithm. As a border router it passes no SID, metric or
  locator of an algorithm on, so what is behind it is unknown to the algorithm in the next area.
- **Between areas** a border router passes on the SIDs of the prefixes that it reaches in the
  algorithm. With `prefix-metric` it adds the algorithm's metric for each prefix (FAPM) and for each
  AS boundary router (FAAM), and what has none is not used. **Use `prefix-metric` with several
  areas.** Without it a border router's ordinary metric counts, and nothing says that it reaches
  an AS boundary router in the algorithm: traffic to external prefixes can be lost there
  (RFC 9350 section 13.1). A border router that has the AS boundary router in its own area and does
  not reach it in the algorithm drops the packets; over another border router they could loop.
- **Keep the backbone in one piece for the algorithm.** As in ordinary OSPF, a border router uses the
  ways of other border routers in the backbone only. If the algorithm's rules split the backbone,
  a border router can be on the path to another one through a common area and drop the packets
  there. Look at `show ipv6 ospf topology flex-algo N` on a border router: area 0 should have the others.
- **External prefixes** without a forwarding address are reached through the router that
  advertises them. With one, as in an NSSA, the way is that to the address, so the
  address has to be in a prefix which exactly one router announces as its own. Give the AS boundary
  router of an NSSA a loopback in that area; the address of a LAN is not enough, because
  OSPFv3 does not say whose it is. With `prefix-metric`, that loopback needs a SID of the
  algorithm for the other areas to have a metric for it.
- **`max-metric router-lsa`** makes the router's links long and keeps it in the algorithms that
  use the IGP metric. Delay and traffic engineering metrics do not change with it.
- **Graceful restart** keeps the labels and locators as for the ordinary ones.
- **Other implementations.** None was found that has definitions or SIDs of flexible algorithms
  in OSPFv3 and could be tested: Holo 0.9 has no flexible algorithms, FRR's ospf6d has no segment
  routing, and freeRtr says which algorithms it takes part in without definitions, link attributes
  or SIDs for them. It would drop the labelled packets of an algorithm: do not let it take part.
  Wireshark 4.4 reads the definition and the list of algorithms, and does not know extended LSAs.
  So the link attributes, SIDs and metrics in them are checked by unit tests against the
  formats in the RFCs only, and the paths between bgprouters only.

## BGP prefix SIDs

BGP can carry prefix SIDs in labeled unicast routes (RFC 8669). That gives segment routing to
networks that have only BGP as routing protocol, such as a data centre with eBGP on every
link, and takes the SIDs of an IGP across the border of its area or AS. The route carries a
**label index** in the BGP Prefix-SID attribute, and each router on the way takes the start of
its global block plus the index as its own label for the prefix, instead of a dynamic one. With
the same block everywhere the prefix has the same label everywhere, also after a restart.

```
segment-routing mpls
 connected-prefix-sid-map
  address-family ipv4
   203.0.113.1/32 index 1 range 1
  exit-address-family
!
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 address-family ipv4 unicast
  segment-routing mpls                   ! off by default, per address family
  network 203.0.113.1 mask 255.255.255.255
  neighbor 192.0.2.2 activate
  neighbor 192.0.2.2 send-label
  neighbor 192.0.2.2 prefix-sid          ! eBGP: this neighbor is in our domain
 exit-address-family
```

No IGP is needed. IPv6 works the same way under `address-family ipv6 unicast`.

**Which index a route gets that starts here** (`network`, `redistribute`), the first that there is:

1. `set label-index N` in the route-map of the `network` or `redistribute` line;
2. the entry of `connected-prefix-sid-map`, for a prefix of this router;
3. the index an IGP of this router uses for the prefix, so that `redistribute isis` or
   `redistribute ospf` passes the IGP's SIDs on.

The attribute also names this router's global block (Originator SRGB). That is information only.
`set label-index N` in a neighbor's inbound route-map gives a received route an index, or another
one. A route without an index has a dynamic label as before.

**Received indexes.** The label is used when

- `segment-routing mpls` is on globally and in BGP's address family,
- the index fits into the global block,
- no other best path has the same index, and
- no IGP uses the index for another prefix.

Otherwise the prefix gets a dynamic label and works as without segment routing. The log and the
show commands name the reason, and the label comes back when the reason is gone. When two
prefixes have one index, both lose it: which is right cannot be known, and every router must
decide the same way. The attribute goes on unchanged in all of these cases, because it may fit
at the next router.

The label sent to neighbors is this router's own; the one put on packets is the one the
neighbor sent with the route. So routers may have different global blocks. For its own prefix
a router still sends implicit null (or explicit null), and also accepts packets with the SID's
label.

**With an IGP beside it.** The IGPs come first: an index they use for another prefix is not
available to BGP. When both have the prefix with the same index there is one label, which
follows the IGP's path. When they give one prefix different indexes, both labels work.

**Who may send indexes** (RFC 8669 sections 5 and 8). An index decides about a label of this
router, so it must not come from strangers:

| Neighbor | Default | |
|---|---|---|
| iBGP, confederation | accepted and sent | `neighbor X prefix-sid disable` turns it off |
| eBGP | neither accepted nor sent | `neighbor X prefix-sid` turns it on |

A route from a neighbor outside of the domain is used, without the attribute, and gets a dynamic
label; this is logged once and shown by `show ip bgp neighbors`. IOS XE has no such command
and sends and accepts the attribute wherever labels are exchanged. FRR accepts it from
everyone. In a network with eBGP on every link each neighbor of the domain needs the line, or
its peer group. The rule does not depend on `segment-routing mpls`: a
route reflector without segment routing passes the attribute between its iBGP neighbors.

**Errors.** A labeled unicast route whose attribute has no label index, or one of an impossible
length, loses the attribute and stays (RFC 8669 section 6). Of several TLVs of one type the
first counts. Unknown TLVs are passed on. On a route without a label an index has no meaning
and is taken off; TLVs of [SRv6 services](srv6.md) stay.

**Restarts.** With `bgp graceful-restart` the entries stay in the kernel while the router restarts, and
the new process gives each prefix the same label again. Labelled packets are forwarded all the
time. The neighbors must keep their routes too: FRR 10.2.1 dropped its labeled unicast routes
although graceful restart was on at both ends, and had them back one to two seconds later. With
[`reload live`](live-upgrade.md) the sessions stay and nothing is lost.

## Policies

A segment routing policy (RFC 9256) sends chosen traffic another way than the IGP's shortest
path: over a list of segments, each a label of this network, or each an [SRv6](srv6.md) SID
([policies over SRv6](#policies-over-srv6)). A policy has a **colour** and an
**end point**. A BGP route takes it when the route carries the colour, as an extended
community, and its next hop is the end point. Nothing else changes: no tunnel interface, no
state in the routers on the way.

```
segment-routing mpls
!
segment-routing traffic-eng
 segment-list name VIA-P2
  index 10 mpls label 16003                 ! the node SID of P2
  index 20 mpls label 16004                 ! then that of PE2
 policy TO-PE2
  color 10 end-point ipv4 192.0.2.4
  binding-sid mpls 15001                    ! optional
  candidate-paths
   preference 200
    explicit segment-list VIA-P2
   preference 100
    dynamic
!
route-map GOLD permit 10
 set extcommunity color 10
router bgp 65000
 address-family vpnv4 unicast
  neighbor 192.0.2.4 route-map GOLD in
```

The colour can be set by the router that announces the route (`route-map ... out`), as is
usual, or here on receipt. Check with `show segment-routing traffic-eng policy`.

There are no policies unless you configure or receive one, and a colour without a policy
means nothing.

### Candidate paths

A policy may have several candidate paths. The valid one with the highest preference is used;
between equals one of the configuration goes before one of BGP, then the lower originator (AS,
router ID), then the higher discriminator. The next best takes over when it becomes invalid.

| Path | Meaning |
|---|---|
| `explicit segment-list NAME [weight W]` | The labels of the list. Several lists in one path share the traffic by weight. |
| `dynamic` | The end point's own node SID: the IGP's path, but as a policy with a binding SID, and the usual last resort below explicit paths |
| `dynamic` with `constraints`, `segments`, `algorithm N` | The end point's SID of a [flexible algorithm](#flexible-algorithms): the way with the lowest delay, or without certain links |

`metric`, `type te` or `type delay` only works together with an algorithm that has this
metric: the router does not compute paths by itself.

A segment is a label (`mpls label L`) or the link to a neighbor (`mpls adjacency ADDRESS`, the
neighbor's address on the link). Adjacency SIDs change when a router restarts, so name the link
by its address. For a link of this router that always works. For one between other routers the
IGP must tell the address: IS-IS does, OSPFv2 where there is a single point-to-point link
between the two.

A segment list is valid while the router knows how to reach its **first** segment. What
happens to the labels behind it is not checked: RFC 9256 leaves that to whoever wrote the list. If the
first segment has fast reroute, the policy uses its repair path too.

### Policies over SRv6

The segments can be SRv6 SIDs instead of labels. Everything above stays the same: colour and end
point, candidate paths, preferences, weights. What the router needs is
[`segment-routing srv6`](srv6.md#configuration) with a source address and interfaces in the SR
domain; `segment-routing mpls` is not needed.

```
segment-routing traffic-eng
 segment-list name VIA-P2
  index 10 srv6 sid 2001:db8:a2:1::          ! the End SID of P2
 policy TO-PE2
  color 10 end-point ipv6 2001:db8:ffff::4   ! the next hop of PE2's routes
  candidate-paths
   preference 200
    explicit segment-list VIA-P2
   preference 100
    dynamic
```

VPN routes with colour 10 and this next hop now travel over P2: the router sends them to P2's
SID with a routing header, in which PE2's SID for the VRF comes last. So a list names the way
only; for VPN routes it does not have to name the end point.

| Command | Meaning |
|---|---|
| `index N srv6 sid X:X::X` (segment list) | A SID of another router, or an End.X of this one |
| `no topology-check` (segment list) | Trust SIDs that are in no locator this router knows |
| `srv6` (policy) | The policy is one of SRv6. Only needed where nothing else says so: a policy with nothing but `dynamic` paths and no binding SID |
| `srv6` / `locator NAME binding-sid dynamic` | Give the policy a binding SID out of this locator |
| `binding-sid srv6 X:X::X` (policy) | This binding SID. It must be in a locator of this router, with a function below 0x40, or 0xfe00-0xffff in a micro-SID locator: the router gives out the others itself |

**One data plane.** A policy is one of MPLS or one of SRv6: `srv6` or `binding-sid srv6` decide,
otherwise the first segment of its best candidate path. A list with labels and SIDs is
invalid (RFC 9256 section 5.1), and so is a list of the other kind; the show command says so.

**Dynamic paths** lead to the End SID of the router that has the end point's address, as IS-IS or
OSPFv3 announce it, or to the one in a locator of `algorithm N`. The end point can also be an address inside
a locator. OSPFv3 knows the End SIDs of its own areas only.

**When a list is valid.** The first SID must be reachable: a route more specific than the default, over
an interface of the SR domain. Each of the others must be in a locator that this router
knows, and there must be a route to it, so a path is given up when the IGP loses any of its
routers. With `no topology-check` only the first SID is checked. SIDs of this router at the
beginning are skipped. A list has at most 10 SIDs, a path at most 8 lists.

**Which traffic.** VPNv4 and VPNv6 routes with an SRv6 service SID
(`encapsulation-type srv6`), and IPv4 and IPv6 unicast of BGP in the default table, whatever the family of the
end point. For **unicast** there is no service SID, so the last segment of the list must take the
outer header off: an End.DT4, DT6 or DT46, or an End with USD (RFC 8986 section 4.16.3). If the IGP announces
another behavior for it, unicast routes stay on the ordinary path, and the show command gives the
reason. **bgprouter's own End SIDs have no USD**, because the Linux kernel has none; as the
last segment for unicast they do not work. Routes that contain a segment of the policy
are never sent into it.

**Binding SID.** Off unless configured or asked for by the controller. Packets to it get the
policy's header in front of the one they have (End.B6.Encaps, RFC 8986 section 4.13). They are packed whole,
so here too the last segment must decapsulate, otherwise the policy works without a binding
SID and says why. The Linux kernel has neither the reduced form (End.B6.Encaps.Red) nor one for
micro-SIDs: the header has all SIDs in the routing header, 16 bytes more than necessary. The SID keeps
its number over restarts, as [all SIDs](srv6.md#sids-across-restarts).

**When a policy is down** its routes go straight to their service SID, or as plain IP, as with
MPLS. The [border](srv6.md#the-border-of-the-domain) is closed for binding SIDs like for every SID.

**MTU.** The device `srv6pol` has the MTU of the domain's links less the longest header of all
policies: 40 bytes, 8 for the routing header and 16 for each further SID. A list of two SIDs and a VPN's SID
make 80, so 1420 on Ethernet. `show segment-routing srv6 manager` has the number, and senders
are told as for [the rest of SRv6](srv6.md#mtu). Raise the MTU of the core.

**Compared with Cisco.** `binding-sid srv6`, `segment-routing traffic-eng` and the candidate paths are written
as for MPLS on IOS XE. IOS XE documents only dynamic paths for SRv6; `srv6 sid` in a list, `topology-check` and the
`srv6` block of a policy follow IOS XR's words, in the shape of this router's lists. They were compared with the
published command references, not with a router.

### Which traffic takes a policy

- IPv4 and IPv6 unicast, [VPNv4/VPNv6](vrf-vpn.md) and labeled unicast routes of BGP, also as
  swaps at an inter-AS border and as transport for routes that resolve through a coloured
  labeled unicast route. With several colours the highest counts.
- Packets that arrive with the **binding SID**, from any router: one label for the whole list.
  Take it from the local block (`binding-sid mpls 15001`), so that it survives a restart;
  without the command the policy gets a dynamic label. A label somebody else holds, or one of
  the global block, is refused and the policy works without a binding SID.

**The order** of what can lead to a BGP next hop is: the policy of the route's colour, then a
[traffic engineering tunnel](mpls-te.md), then the label switched path of LDP or segment
routing.

**When a policy is down** (no valid path, `shutdown`, an unknown end point), its routes go
where they would go without it, as on IOS XE. The change is logged once with the reason, and
the show command says so. Traffic that must not take the IGP's path under any circumstances
needs something else: `steering invalid drop` is not implemented. The next hop must be reachable
in the IGP in any case: a policy makes no route valid.

### Policies from BGP

A controller can send policies over BGP (SAFI 73, RFC 9830). The router uses them and passes
them on; it does not originate any.

```
router bgp 65000
 neighbor 192.0.2.99 remote-as 65000
 address-family ipv4 sr-policy
  neighbor 192.0.2.99 activate
 address-family ipv6 sr-policy
  neighbor 192.0.2.99 activate
```

- Only from neighbors with the family activated. Whoever can send policies decides where your
  traffic goes: activate it for your controllers and route reflectors only, and use
  `neighbor X maximum-prefix` there. Of all policies together the first 2000 are used; the show
  command says how many are not.
- A route is **for this router** if one of its route targets is `ROUTER-ID:anything` (type IPv4
  address), or if it has the community `NO_ADVERTISE` and no route target. The others are only
  passed on. `show bgp ipv4 sr-policy` has a column for it.
- They are passed on to internal neighbors only, never to an external one.
- A route with neither a route target of type IPv4 address nor `NO_ADVERTISE`, or without a well-formed Tunnel
  Encapsulation attribute, is treated as withdrawn (RFC 9830 section 5). The session stays.
- Paths from BGP join a configured policy with the same colour and end point.
- Read: preference, binding SID and its S flag (no path without it), segment lists of labels (type A)
  or [SRv6](#policies-over-srv6) SIDs (type B) with weights, names, and the SRv6 binding SID with its behavior. A list with
  a segment of another type is shown as not usable, and so is a path with a sub-TLV this
  router does not know. A SID counts as trusted (`no topology-check`) unless its V flag asks
  for verification. The behavior and structure of a segment are passed on and change nothing here. The Explicit
  NULL policy and the priority are accepted and have no effect.

### How many labels

A segment list has at most 12 segments. With the labels of the route under it (VPN, labeled
unicast) this stays below what the backends can push: 30 labels in Linux, 16 in VPP. The
[eBPF fast path](mpls-ebpf.md) pushes 3. It is only asked for binding SIDs, because routes are
always labelled by the kernel or VPP; a binding SID with more than 3 labels is left to
the kernel, and `show mpls acceleration errors` says so. Routers in the way must read deep
enough for load balancing, and the neighbors' MTU must have room for 4 bytes per label.

### What is not there

- Originating policies in BGP, and `steering invalid drop`.
- The null end point (0.0.0.0) and the colour-only bits of the community (`CO`, RFC 9830 section 3).
- Other segment types than labels (A) and SRv6 SIDs (B), the I flag, the ENLP and priority of
  BGP policies.
- Static routes, IGP routes, pseudowires, EVPN over MPLS or SRv6 and multicast VPNs do not take
  policies. EVPN over SRv6 has its own encapsulation programs, which write one SID and no
  routing header.
- Over SRv6: compressed lists (several micro-SIDs in one address are only sent if you write such an
  address as one SID), fast reroute for the first segment, and dynamic paths into another OSPFv3 area.
- IPv6 packets without a label of their own under them do not take a policy with an IPv4 end
  point (and the reverse), because the last router might not expect them.
- Policies in VRFs; per-flow steering.

## Conflicts

Two prefixes with one SID, or two SIDs for one prefix, are configuration errors somewhere in
the network. Every router must decide them the same way (RFC 8660 section 2.5):

- **One SID, several prefixes:** the prefix from the IGP with the lower administrative
  distance keeps it, then IPv4 before IPv6, the shorter prefix, the lower address. The
  others have no SID; packets to them go by LDP or as IP.
- **One prefix, several SIDs:** each label is accepted and forwarded. Packets sent from here
  use the SID of the nearest advertiser, then the lowest index. In OSPF, several SIDs for one
  prefix in one advertisement of one router are all ignored (RFC 8665 section 5).

For indexes that BGP carries see [BGP prefix SIDs](#bgp-prefix-sids).

Conflicts are logged once and listed by `show segment-routing mpls state` and the
`connected-prefix-sid-map` command.

## Forwarding backends

| Backend | Prefix and adjacency SIDs in transit | The router's own SID, explicit null |
|---|---|---|
| Linux kernel | yes | yes: the label is popped into the loopback |
| [eBPF fast path](mpls-ebpf.md) | yes | handed to the kernel |
| [VPP](vpp.md) | yes, in VPP's label table | with another label under it: VPP pops it and forwards by the next; otherwise handed to the kernel |

The interfaces of the IGP take labelled packets without `mpls ip`. The router answers
traceroute for them as it does with LDP.

A kernel without `CONFIG_MPLS_ROUTING` still advertises and learns SIDs, but installs no
labels; its own packets go out as plain IP and `show mpls forwarding-table` says so. Do not leave such a router in a network that
uses the SIDs: its neighbors send it labels that it drops.

## Restarts

- **A new configuration** is applied in place. No adjacency is reset by turning segment
  routing on or off or by changing SIDs.
- **OSPF graceful restart** (`nsf ietf`, [routing.md](routing.md#igp-graceful-restart)): the
  labels of prefix SIDs stay in the kernel with the routes. The new process writes them again
  and removes, once every IGP has computed its routes, those nobody wants any more.
  Adjacency SIDs get new labels.
- **IS-IS graceful restart** (`nsf ietf`,
  [configuration.md](configuration.md#is-is-graceful-restart)) does the same. Both neighbors of a
  path must be helpers; FRR's isisd is none, so next to it the labels go with the adjacency.
- **BGP graceful restart** keeps the labels of [BGP prefix SIDs](#bgp-prefix-sids).
- **FRR 10.7 with OSPF keeps SIDs that were withdrawn**: its `ospfd` ignores the flush of the
  LSAs that carry them. After `no segment-routing mpls` or a removed SID on this
  router, such a neighbor goes on sending the old label, and that traffic is lost. Restart
  `ospfd` there. FRR 10.2 is not affected, nor is IS-IS.

## Commands

| Command | Shows |
|---|---|
| `show segment-routing mpls state` | Enabled or waiting, blocks, who is in the way, conflicts, labels the kernel refused |
| `show segment-routing mpls gb`, `lb` | The global and the local block |
| `show segment-routing mpls connected-prefix-sid-map ipv4\|ipv6` | The configured SIDs, and all SIDs in use with their label and outgoing labels |
| `show segment-routing mpls mapping-server ipv4\|ipv6` | Mapping server entries, configured and received |
| `show isis segment-routing`, `show ip ospf segment-routing`, `show ipv6 ospf segment-routing`, `show ospfv3 segment-routing` | Nodes with their blocks, adjacency SIDs, prefix SIDs |
| `show isis flex-algo [N]`, `show ip ospf flex-algo [N]`, `show ipv6 ospf flex-algo [N]`, `show ospfv3 flex-algo [N]` | [Flexible algorithms](#flexible-algorithms): definition, who advertises it, whether it runs and why not |
| `show isis topology flex-algo N`, `show ip ospf topology flex-algo N`, the same with `ipv6 ospf` and `ospfv3` | Paths to the routers that take part |
| `show isis rib flex-algo N`, `show ip ospf rib flex-algo N`, the same with `ipv6 ospf` and `ospfv3` | The algorithm's prefix SIDs with metric and paths |
| `show ip bgp PREFIX`, `show bgp ipv6 unicast PREFIX` | A BGP route's label index, this router's label for it or why there is none, the originator's global block |
| `show segment-routing traffic-eng policy [all]`, `... policy name NAME`, `... policy summary` | [Policies](#policies): state and reason, data plane, binding SID, candidate paths with their labels or SIDs, next hops, over SRv6 packet counters |
| `show bgp ipv4\|ipv6 sr-policy` | Policies in BGP, and which are for this router |
| `show mpls forwarding-table` | The label table; a label that ends here has no next hop |
| `show mpls interfaces` | `Yes (SR)`: segment routing takes labels from the interface |

Flags of a prefix SID: `R` passed on from another level or protocol, `N` names a router, `P`
do not pop at the penultimate hop, `E` explicit null, `M` from a mapping server.

`GET /api/segment-routing` has all of it, with each node's links and adjacency SIDs;
`GET /api/segment-routing/policies` has the policies.

## Limits

- [BGP prefix SIDs](#bgp-prefix-sids): in the default table only; transit follows the best path,
  without equal-cost paths, as all labeled unicast here; adjacency SIDs of BGP peers (BGP EPE) and
  the BGP prefix SID of BGP link state (RFC 9085) are not advertised; a policy needs an IGP to
  run, and can then use labels of BGP prefix SIDs. When a prefix changes between its SID's label
  and a dynamic one, the old label is freed at once: packets with it are lost until the
  neighbors have the new one.
- OSPFv3: extended LSAs are used either beside the others or instead of them in the whole
  instance, not per area (AreaExtendedLSASupport of RFC 8362).
- The default routing table only, not IGP instances in VRFs (`router ospf 2 vrf red`): a
  configuration with it is refused. A VRF's address family of `router ospfv3` ignores the
  command of its process.
- What policies leave out is [with them](#what-is-not-there). Strict SPF SIDs (algorithm 1) and SIDs advertised as an
  absolute label are read and not used.
- Flexible algorithms: no fast reroute in an algorithm (it converges with SPF); no mapping
  server entries for one; no delay measurement; not over OSPF virtual or sham links; not in VRFs. In
  OSPFv2 an external prefix is reached through the router that advertises it: the forwarding
  address is not used, and a border router's reachability in an algorithm is not passed to
  other areas (FAAM), so externals from an ASBR in another area have no path in it.
  [OSPFv3](#flexible-algorithms-in-ospfv3) has both.
- Of the IS-IS topologies only the standard one and IPv6 unicast (MT 2) carry SIDs here.

## Internals

| File | Content |
|---|---|
| [sr_config.go](../sr_config.go) | Model, validation, the compiled form (`srParams`) |
| [sr_block.go](../sr_block.go) | Blocks in the shared label space |
| [sr_msg.go](../sr_msg.go) | Codecs of both IGPs |
| [sr_isis.go](../sr_isis.go), [sr_ospf.go](../sr_ospf.go) | What an IGP originates and reads; it publishes an `srView` |
| [sr_ospf6.go](../sr_ospf6.go), [ospf6_ext.go](../ospf6_ext.go) | The same for OSPFv3; extended LSAs: `extendLSA6` and its inverse `contractLSA6`. The rest of OSPFv3 reads the database through `view()`, where every LSA has the form of RFC 5340, and originates that form |
| [sr_compute.go](../sr_compute.go) | `srCompute`: views and configuration to label table and labels to push. Pure |
| [sr.go](../sr.go), [sr_unit.go](../sr_unit.go) | The manager (`SR`), its reconciler unit, the LDP hand-over, status |
| [sr_rib.go](../sr_rib.go) | How the RIB combines LDP's labels and segment routing's |
| [bgp_prefixsid.go](../bgp_prefixsid.go) | BGP prefix SIDs: the TLVs, who may send them, which index gives a label, hand-over to `SR` |
| [ios_sr.go](../ios_sr.go), [cli_sr.go](../cli_sr.go) | Grammar and show commands |
| [srte_config.go](../srte_config.go), [cli_srte.go](../cli_srte.go) | Policies: model, validation and grammar; show commands and API |
| [srte.go](../srte.go) | `srteCompute`: configured and received candidate paths and the label table to active paths, pure; the manager's part in `SR.Run`, binding SIDs |
| [srte_srv6.go](../srte_srv6.go) | The part of the computation for SRv6: which SIDs are known, dynamic paths, binding SIDs, pure; what the IGPs tell of the other routers |
| [srv6_policy.go](../srv6_policy.go), [srv6_policy_bpf.go](../srv6_policy_bpf.go), [srv6_policy_linux.go](../srv6_policy_linux.go) | SRv6 policies in the kernel: numbers, lists, restarts; the program; the device |
| [srte_rib.go](../srte_rib.go) | Colours, and the policy as the first choice for a next hop |
| [bgp_srpolicy.go](../bgp_srpolicy.go) | SAFI 73: codec, which routes are malformed and which are for this router |
| [flexalgo.go](../flexalgo.go) | Flexible algorithms, pure: definitions, election, link attributes and their codec, which links a definition allows, SPF |
| [flexalgo_isis.go](../flexalgo_isis.go), [flexalgo_ospf.go](../flexalgo_ospf.go), [flexalgo_ospf6.go](../flexalgo_ospf6.go) | The same in each IGP: what is advertised, the graph from the database, prefixes; the result goes into `srView.Flex` |
| [flexalgo_config.go](../flexalgo_config.go), [cli_flexalgo.go](../cli_flexalgo.go) | Model, validation and grammar; show commands |

**Order of events.** After SPF an IGP calls `SR.publish` with its own lock held, then gives
its routes to the RIB. The labels are therefore known when the RIB looks for them. `publish`
only stores and computes; everything that needs another component's lock (label table,
`Relabel`, LDP) happens in `SR.Run`.

**For what builds on it.** `srView` has the topology: every node with its blocks, prefix
SIDs (`nodeSIDs`), links and their adjacency SIDs, LANs as nodes of their own, and this
router's adjacency SIDs with next hop and interface. `SR.view(proto)` returns the last one;
it never changes once published. SRv6 adds its IS-IS sub-TLVs
in `capabilityTLVs` and `adjSubTLVs` ([sr_isis.go](../sr_isis.go)), and its commands beside
`mpls` under the same `segment-routing` keywords (`srv6Keyword`, `srShowNode`).

**BGP prefix SIDs.** BGP decides with its own lock held (`sidJudge`), from the last `srResult`,
which it reads without a lock, and from its own list of indexes. The label then is a binding of
[bgp_labels.go](../bgp_labels.go) like a dynamic one, except that it lies in the block that
`sr-global` holds and is never allocated or freed. The entries go to `SR.setBGP`, and `SR.Run`
stays the only writer of labels in the global block, so an IGP's SID can never be overwritten.
When the IGPs' SIDs or the block change, `SR.Run` signals BGP (`bgpTell`), and
`BGP.SIDReview` decides again in a goroutine of its own. Neither takes the other's lock while it
holds its own.

**Flexible algorithms.** The attributes of a link are sent as application-specific ones for
flexible algorithms (RFC 9479 in IS-IS, RFC 9492 in OSPF), never as the older traffic
engineering attributes, so they do not mix with RSVP-TE's. SPF runs per algorithm and per
level or area, right after the ordinary one and under the same lock. A prefix counts in an
algorithm only through routers that advertise a SID of that algorithm for it. In OSPF an
area's border routers must agree which area carries an AS-external prefix: it is the
non-backbone area with the highest ID that reaches the ASBR, then the backbone.
`TestFlex...` compares the paths with a brute-force search in random networks and follows
packets label by label.

In OSPFv3 ([flexalgo_ospf6.go](../flexalgo_ospf6.go)) the topology, the IGP metrics and who has a
prefix come from the LSAs of RFC 5340 through `view()`, and the extended LSAs add only what those
cannot say, so sparse mode and `extended-lsa only` give the same result. SRv6 locators of an
algorithm are in Locator LSAs only (RFC 9513) with the algorithm's metric in every area; an
external one from an NSSA goes before its translation with AS scope, because a border router
that chose the translator could make a loop with a router inside.
`TestFlexOSPF6RandomNetworks` runs whole networks with several areas, LANs, routers that take no
part and competing definitions (`LAB_SEED`, `LAB_ITER`).

**Policies.** `SR.Run` computes them on the label table it is about to write, repair paths
included, so a policy moves together with its first segment. The outcome is an atomic
snapshot that the RIB reads with its own lock held (`policyPaths`). A route keeps its colour
(`Route.Color`, `PathNH.Color`); `resolveRoute` and `TransportColor` ask for the policy first,
and `Relabel` resolves the routes again when a policy changes. The kernel never sees a colour
(`plainColor`). The choice between candidate paths does not depend on which one was in use
(RFC 9256 allows to prefer it), so that the same inputs always give the same path. BGP hands
its candidates over with its own lock held: `setBGPPolicy` only stores.

**Policies over SRv6.** `SR.Run` gives the lists to the SRv6 runtime (`setPolicies`), which has
the kernel side. A route points at the dummy device `srv6pol` with the number of the policy and,
for a VPN, the service SID as tunnel metadata. A tc program on that device looks the number up, picks a list by the flow's
hash, writes the outer header (H.Encaps.Red: the first SID is only the destination), and lets the
packet come in again as if it had arrived there. So a change of path is one write to a map
however many routes use the policy, the firewall and the MTU see an ordinary route, and the outer packet is
routed like any other. The kernel's own `seg6` routes would have needed a new route per prefix with
the full list, and [would skip both](srv6.md#design). When a policy goes down, its number leads straight to the
service SID for a minute, while the routes are written again.

**Cost for an old configuration:** none. Without `segment-routing mpls` no block is taken and
the IGPs send the same bytes as before.

## Lab

`bash lab/sr/run.sh` (QEMU, in the private daemon) runs bgprouter and FRR 10 routers on a
kernel with MPLS, once with IS-IS and once with OSPF: SIDs in both directions, ping through
SID labels, a VPN over them, explicit null, a changed block, a link failure, LDP next to
segment routing. `bash lab/sr/verify.sh` is the control plane part, which needs no MPLS in the
kernel. `bash lab/ospf6sr/verify.sh` is OSPFv3 with freeRtr (sparse) and Holo (extended LSAs
only, IPv6 and IPv4). `bash lab/sr-forward/verify.sh` and `bash lab/vpp/verify.sh sr` send labelled packets
through every forwarding backend (kernel, eBPF with XDP and with tc, VPP) and measure what a
link failure costs with fast reroute; policies have a section there: steering of IPv4 and VPN routes, binding
SIDs, weights, more labels than the fast path pushes, and a policy that goes down. The labs for
flexible algorithms and for traffic engineering tunnels have a policy too. `bash lab/srv6/vm.sh policy.sh`
is the one for policies over SRv6. See [operations.md](operations.md#segment-routing-lab).

`bash lab/bgpsid/verify.sh` and `bash lab/vpp/verify.sh bgpsid` test BGP prefix SIDs between FRR routers
without an IGP, see [operations.md](operations.md#bgp-prefix-sid-lab).

`bash lab/flexalgo/run.sh` and `bash lab/flexalgo/verify.sh` do the same for flexible algorithms,
see [operations.md](operations.md#flexible-algorithms-lab).
