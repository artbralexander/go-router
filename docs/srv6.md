# Segment routing over IPv6 (SRv6)

With SRv6 a router gives IPv6 addresses to the things it does with packets: forward
them (End), send them to a certain neighbor (End.X), deliver them into a VRF (End.DT46).
Such an address is a SID (segment identifier). Who wants a packet delivered into VRF `red`
of another router puts it in an IPv6 packet to that router's SID for `red`. The routers in
between only forward IPv6, so an L3VPN needs neither MPLS nor VXLAN.

| Works | Standard |
|---|---|
| Locators and SIDs, micro-SIDs in the F3216 format | RFC 8402, 8986, 9800 (NEXT-C-SID) |
| End, End.X, End.DT4, End.DT6, End.DT46, and uN, uA, uDT | RFC 8986, 9800 |
| VPNv4 and VPNv6 over SRv6, with other vendors' routers | RFC 9252 |
| IS-IS announces locators, End and End.X SIDs | RFC 9352 |
| Locators of [flexible algorithms](#flexible-algorithms) in IS-IS and OSPFv3 | RFC 9350, 9352, 9513 |
| [OSPFv3](#ospfv3) announces locators, End and End.X SIDs | RFC 9513 |
| [EVPN over SRv6](evpn-mpls.md#evpn-over-srv6): bridge domains, segments, routing, point-to-point services (End.DT2U, End.DT2M, End.DX2, and uDT2U, uDT2M, uDX2) | RFC 9252, 9819 |
| [Policies](segment-routing.md#policies-over-srv6): chosen traffic over a list of SIDs, binding SIDs (End.B6.Encaps), policies from a controller | RFC 9256, 8986, 9830 |
| A closed border of the SR domain | RFC 8754 section 5.1 |

Nothing of it is on by default. [What is missing](#what-is-missing) is at the end.

## Configuration

```
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ipv6 address 2001:db8:ffff::1/128
 ip router isis
!
interface GigabitEthernet0/0
 description core
 ip address 10.0.1.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
 ip router isis
 segment-routing srv6
!
interface GigabitEthernet0/1
 description customer
 vrf forwarding red
 ip address 192.0.2.1 255.255.255.0
!
segment-routing srv6
 encapsulation source-address 2001:db8:ffff::1
 locators
  locator MAIN
   prefix fc00:0:1::/48 block-len 32 node-len 16 func-bits 16
!
router isis
 net 49.0001.0000.0000.0001.00
 segment-routing srv6 locator MAIN
!
router bgp 65000
 neighbor 2001:db8:ffff::2 remote-as 65000
 neighbor 2001:db8:ffff::2 update-source Loopback0
 address-family vpnv4
  neighbor 2001:db8:ffff::2 activate
  neighbor 2001:db8:ffff::2 encapsulation-type srv6
 address-family vpnv6
  neighbor 2001:db8:ffff::2 activate
  neighbor 2001:db8:ffff::2 encapsulation-type srv6
 address-family ipv4 vrf red
  redistribute connected
  segment-routing srv6 locator MAIN
  segment-routing srv6 alloc mode per-vrf
 address-family ipv6 vrf red
  redistribute connected
  segment-routing srv6 locator MAIN
```

| Command | Meaning |
|---|---|
| `segment-routing srv6` | Turns SRv6 on. `no segment-routing srv6` takes the configuration below it and everything in the kernel away |
| `encapsulation source-address X:X::X` | Outer source address of the packets this router encapsulates. Default: the first global address of a loopback interface |
| `locators` / `locator NAME` | A block of addresses for this router's SIDs |
| `prefix X:X::/N [block-len N] [node-len N] [func-bits N]` | The locator. Prefix length 16-112; block and node length add up to it (default: 24 bits of node); `func-bits` 8-20, default 16. Prefix and function use at most 120 bits |
| `format usid-f3216` | Micro-SIDs: a /48 made of 32 bits of block and 16 of node, 16 bits of function |
| `algorithm N` (locator) | The locator belongs to [flexible algorithm](#flexible-algorithms) N, 128-255. Without it, packets to it follow the shortest path |
| `segment-routing srv6` (interface) | The interface belongs to the SR domain. **Packets to SIDs are accepted here only**, and packets are sent to other routers' SIDs through such interfaces only |
| `segment-routing srv6 locator NAME` (address family of a VRF) | The VRF's routes are sent with a SID of this locator. One SID (End.DT46) serves both families when both name the same locator |
| `segment-routing srv6 alloc mode per-vrf` | One SID per VRF: the only mode, and the default |
| `segment-routing srv6 locator NAME` (`router isis`) | IS-IS announces the locator, its End SID, and an End.X SID per adjacency |
| `segment-routing srv6 locator NAME` (`ipv6 router ospf N`, `router ospfv3 N` or its IPv6 address family) | [OSPFv3](#ospfv3) does the same |
| `neighbor X encapsulation-type srv6` (VPNv4, VPNv6, L2VPN EVPN) | VPN routes are exchanged with this neighbor with SIDs. Changing it resets the session |

The syntax is that of IOS XE, and of IOS XR where IOS XE has none. `encapsulation-type
srv6` stands in the configuration of every neighbor, reflectors and routers of the same AS
included: it decides between SIDs and MPLS labels.

Every router that forwards packets of the domain needs `segment-routing srv6` globally and
on its core interfaces, also one without locators: that is what makes it
[guard the border](#the-border-of-the-domain).

Choose locators from a block that is used for nothing else, for instance a unique local or
documentation prefix of your own. A locator is not configured on any interface.

## OSPFv3

```
interface GigabitEthernet0/0
 ipv6 address 2001:db8:1::1/64
 ipv6 ospf 1 area 0
 segment-routing srv6
!
ipv6 router ospf 1
 segment-routing srv6 locator MAIN
```

The rest of the configuration, the VPNs and the [border](#the-border-of-the-domain) are the
same as with IS-IS. `router ospfv3 1` takes the command too, there or in its IPv6 address
family. IS-IS and OSPFv3 can announce the same locator at the same time; each adjacency then
has a SID per protocol.

- Every router of an area gets a route to the locator, also one without SRv6: the locator is
  in the ordinary Intra-Area-Prefix LSA of the router as well. This is why other
  implementations in between do no harm.
- Border routers announce the locators of an area in the others, as inter-area prefixes and as
  locators, when they have a `segment-routing srv6 locator` of their own. So the routers
  there know that the prefix is one of SIDs and guard it. An `area N range` that
  covers locators hides them: VPNs work, but routers in other areas do not know these SIDs
  and do not guard them. Give locators a range of their own outside of it, or none.
- The router that translates the type 7 LSAs of an NSSA passes locators on in the same way, with
  AS scope.
- `extended-lsa only` and `segment-routing mpls` in the same OSPFv3 work together with SRv6.
- `graceful-restart` keeps SRv6 going, as described [below](#sids-across-restarts).

Not with OSPFv3: the IPv4 address family, and instances in a VRF. Locators of
[flexible algorithms](#flexible-algorithms) are not in ordinary LSAs: only routers that take
part in the algorithm have a route to them.

## Flexible algorithms

A [flexible algorithm](segment-routing.md#flexible-algorithms) is a second set of paths in
the same IGP: the lowest delay, or no links of a certain colour. With SRv6 a locator belongs
to an algorithm, and **every packet to a SID in it follows the algorithm's paths**. Nothing
in the packet says so: all routers on the way have a route to the locator that was computed
that way. A VRF chooses its paths by its locator:

```
segment-routing srv6
 locators
  locator MAIN
   prefix fc00:0:1::/48 block-len 32 node-len 16
  locator FAST
   algorithm 128
   prefix fc00:80:1::/48 block-len 32 node-len 16
!
performance-measurement
 interface GigabitEthernet0/0
  delay-measurement
   advertise-delay 1500
!
router isis                                    ! or ipv6 router ospf N, router ospfv3 N
 flex-algo 128
  advertise-definition
  metric-type delay
 segment-routing srv6 locator MAIN
 segment-routing srv6 locator FAST
!
router bgp 65000
 address-family ipv4 vrf voice
  segment-routing srv6 locator FAST
```

This sends other routers' packets *to* this router's VRF `voice` over the fast paths. The
other direction is the choice of the router at the other end.

- Definitions, metrics, affinities and shared risk groups are those of
  [segment routing with MPLS](segment-routing.md#flexible-algorithms), under `router isis`,
  `ipv6 router ospf N` or `router ospfv3 N`.
  `segment-routing mpls` is not needed; when both run, they share the algorithms.
- **Every router on the paths needs `flex-algo N` and `segment-routing srv6`**, also without
  a locator. One that takes part has the routes to all locators of the algorithm.
- **There is no fallback.** A locator the algorithm cannot reach has no route, and VPN routes
  behind it are not installed. For another way, give the VRF an ordinary locator.
- The locator is announced while this router takes part in the algorithm.
  `show segment-routing srv6 manager` says when it is not, and why.
- It is not announced as an ordinary IPv6 prefix, so routers without SRv6 or without the
  algorithm have no route to it. If another vendor's router announces its own both ways,
  the ordinary route is used, as RFC 9352 and RFC 9513 want (section 5 of both).
- **Give each algorithm prefixes of its own.** A prefix that is announced for two algorithms
  gets no route: the routers would not agree about its paths.
- Between IS-IS levels, a border router passes locators on that it reaches in the algorithm:
  up always, down with `redistribute isis ip level-2 into level-1`, whose route-map applies.
  The metric is the algorithm's own, with or without `prefix-metric`.
- Between OSPFv3 areas, a border router that takes part passes locators on that it reaches in the
  algorithm, with the algorithm's metric; it needs no locator of its own. `area N range` does not
  summarise them, for the summary would belong to no algorithm, but `area N range PREFIX
  not-advertise` keeps them in. The translator of an NSSA passes external ones on with AS scope.
- [Fast reroute](routing.md#fast-reroute) has no repair paths for these locators: after a
  failure they wait for the IGP.

`show isis rib flex-algo N` (`show ipv6 ospf rib flex-algo N`, `show ospfv3 rib flex-algo N`) lists
the locators with their paths:

```
Flex-algo 128, level-2, SRv6 locators
Locator         Metric  Source  Next-Hop                  Interface
fc00:80:3::/48  2000    r3      fe80::5054:ff:fe00:4      eth4
```

## Seeing what happens

```
show segment-routing srv6 manager      ready or not and why, domain, border, problems
show segment-routing srv6 locator      locators and their state
show segment-routing srv6 sid          SIDs, what they do, packet and error counters
show isis segment-routing srv6 locators    what every router announces
show ospfv3 segment-routing srv6 locators  the same in OSPFv3
show bgp ipv4 vpn 10.2.0.0/24              the SID of a route and its behavior
show ip route vrf red                  "SID ..." at each path
```

`/api/srv6`, `/api/isis/srv6` and `/api/ospf6/srv6` have the same as JSON.

### When a VPN route is not installed

A VPN route with a SID is in the VRF's table only while its packets have a safe way:

- there is a route to the SID that is more specific than a default route,
- all its next hops are on interfaces of the SR domain,
- the SID is not one of this router.

Otherwise the log says so once per SID (`VPN routes are not installed: their SID cannot be
reached`, with the reason), and another path is used if there is one. Several usable SIDs
for a prefix (`maximum-paths`) share the traffic.

| Symptom | Cause |
|---|---|
| `encapsulation: not possible` in `show ... manager` | No source address, no interface in the domain, or the kernel has no SRv6 (the reason is printed) |
| A SID is `not installed: the device of vrf X is not up` | The VRF is not there yet. BGP announces the SID once the kernel has it |
| The neighbor gets no VPNv4 routes; the log says it offers no IPv6 next hops | VPNv4 over SRv6 has an IPv6 next hop (RFC 8950). FRR: `neighbor X capability extended-nexthop` |
| VPN routes arrive but are not imported | `encapsulation-type srv6` is missing for the neighbor that sent them, or the SID is of a kind that does not fit the family: `show bgp ipv4 vpn PREFIX` says `unusable` and why |
| Packets of 1461 bytes and more are lost | Something filters ICMP "fragmentation needed" / "packet too big" |

## The border of the domain

A SID does its work for whoever sends a packet to it: a packet to the SID of VRF `red` is
in VRF `red`. So SRv6 is only as safe as the border of the domain. bgprouter closes it
twice, and there is no switch to open it:

1. **SIDs exist only for packets from interfaces of the domain.** They are in a routing
   table of their own that is consulted for packets arriving on interfaces with
   `segment-routing srv6`. For a packet from any other interface, from a VRF, or from this
   router itself, there is no SID.
2. **Packets to SIDs do not cross the border.** An nftables table (`inet bgprouter_srv6`)
   drops packets that arrive on an interface outside the domain and go to a known SID, on
   this router or beyond, those that would leave the domain, and those out of a VRF. Known
   are the router's own locators (the whole block when `block-len` or a micro-SID format
   names it), all locators IS-IS and OSPFv3 learned, of whatever algorithm and reachable or not, and the
   locators of imported VPN and EVPN routes.

If nftables refuses the table, no SID is installed: the router fails closed. The table is
set up before the first SID and removed after the last.

More that follows from it:

- An interface in a VRF is never part of the domain, whatever it is configured to be.
- The kernel's processing of routing headers sent to ordinary addresses
  (`net.ipv6.conf.*.seg6_enabled`) stays off.
- The device `srv6`, which encapsulates, would also accept IP-in-IPv6 packets sent to the
  router's addresses. Whatever comes in through it is dropped.
- SIDs are taken from BGP neighbors in other ASes only with `encapsulation-type srv6`, and
  not sent to them without it (RFC 9252 section 9). A customer's route never brings a SID
  into the VPN: the attribute is removed at the VRF.
- With [fast reroute](routing.md#fast-reroute), a repair path over an interface outside the
  domain carries no SRv6 packets. While it is in use, the SIDs behind it count as
  unreachable: their VPN routes use another path if there is one, and return when the IGP has
  converged. Put every core interface that may be a repair path into the domain. The same goes for
  [TI-LFA](routing.md#ti-lfa), whose repair paths put MPLS labels before the packet: only the
  interface it leaves on counts here, and every router further on guards its own border.
- [MPLS tunnels](mpls-te.md) take no routes to locators by themselves: `autoroute announce` is
  for IPv4. A static route to a locator may point to a tunnel; what counts is the interface
  the tunnel's packets leave on, which must be in the domain.
- The function of a SID stays reserved for its VRF after the VRF is gone, so that packets
  still on their way never end in another VRF.

What it does not do: packets with a routing header that only pass through (source and
destination outside, no SID of yours) are ordinary IPv6 and forwarded. There is no HMAC
check (RFC 8754 section 2.1.2); it is of use only for hosts that send into the domain
themselves. **Every** router at the edge has to guard the border, also those of other
vendors: use a filter on the locator block there.

The [firewall](firewall.md) does not need rules for SIDs: packets to them are not delivered to
the router itself. In the forward chain a packet that was taken out of its IPv6 header
appears with the VRF as input interface (`iifname "red"`), one that goes into it with the
output interface `srv6`. With a zone-based firewall neither belongs to a zone, as with
VXLAN and MPLS VPNs.

## MTU

A packet grows by 40 bytes, and by more [in a policy](segment-routing.md#policies-over-srv6), whose device `srv6pol` has its own MTU. The device `srv6` has the smallest MTU of the domain's
interfaces less 40 (1460 on Ethernet), and senders of larger packets are told by ICMP. To
give customers 1500 bytes, set `mtu 1540` or more on all core interfaces.

A link with a smaller MTU deeper in the core is found when a packet does not fit: the
router there says so, and within 5 seconds the device `srv6` follows, for all destinations.
`show segment-routing srv6 manager` then shows `(a link further away carries 1400 only)`. The value is
kept for an hour after the kernel has forgotten it (10 minutes); after a change in the core,
a restart of the router takes the new one at once. The first packets are lost, so an equal
MTU on all core links is still the better design. Below 1280 the device cannot go, because
IPv6 needs that much: core links must carry 1320.

Other routers can add more: FRR's kernel encapsulation has a routing header and needs 64
bytes, and it does not tell the sender. Lower the customers' MTU there, or raise the core's.

## SIDs across restarts

Functions are given out by the router, the first at 0x40 (0xe000 with micro-SIDs), and End
is function 1. They are remembered in `srv6-sids.json` next to the configuration, so a VRF
or adjacency has the same SID after a restart. If the file is lost, new SIDs are given out
and BGP, IS-IS and OSPFv3 announce them.

With a graceful restart (`bgp graceful-restart`, `nsf ietf` in `router isis`,
`graceful-restart` in `ipv6 router ospf`) SRv6 goes on
in the kernel while the router is away: its SIDs, End.X included, the encapsulation and the
border. The runtime keeps the adjacencies and the locators of the other routers in
`api.sock.srv6-domain` next to the API socket, so that the new process has them before the IGP
and BGP have learned anything. It keeps these locators in its border for 30 minutes more,
also when nobody announces them any longer. [Policies](segment-routing.md#policies-over-srv6) that were up are in the file with
their numbers: they stay as they were until 10 seconds after the IGPs are back, one from BGP for up to 5 minutes until its
controller has sent it again. The file is used after a crash too; a full stop
removes it, and all of SRv6 from the kernel.

## Requirements and what the kernel gets

The kernel needs `CONFIG_IPV6_SEG6_LWTUNNEL` (the VM image has it; the WSL2 kernel of
Docker Desktop has not) and, for micro-SIDs, Linux 6.1, for uA 6.6. Reverse-path filtering
(`rp_filter`) must be off for the VRF devices, as in the VM image: a packet out of a SID
arrives on the VRF's device. Policies also need `CONFIG_NET_CLS_BPF` and `CONFIG_BPF_SYSCALL`.

| Object | What for |
|---|---|
| Table 1000320, `ip -6 rule` 960 per domain interface | The SIDs (`seg6local` routes) |
| Device `srv6` (`ip6tnl external`) | Encapsulation; VPN routes in the VRFs point at it |
| Device `srv6pol` (dummy) with a tc program, and `ip sr tunsrc` | [Policies](segment-routing.md#policies-over-srv6); only while there are any. The source address of `ip sr tunsrc` is for binding SIDs |
| nftables table `inet bgprouter_srv6` | The border |
| `net.vrf.strict_mode=1` | One VRF per table, which End.DT4 and End.DT46 need. The value before is restored |
| A route `unreachable` per locator, protocol `srv6` | A SID that does not exist is not looked for elsewhere |

**VPP.** With `dataplane vpp`, the ports of the domain and those of VRFs with a locator are
forwarded by the kernel; `show dataplane` gives the reason. VPP has SRv6 of its own, but no
SID that serves both families of a VRF, and the VRFs' routes over SIDs would have to be in
VPP as well. [Policies](segment-routing.md#policies-over-srv6) are the kernel's too, although VPP has an API for them: their traffic comes out of
and goes into those ports.

## Design

**Why a tunnel device and not the kernel's `seg6` encapsulation.** Routes with
`encap seg6` replace the packet's way out during the route lookup: it leaves without
passing the firewall's forward chain with its own addresses, and without a check of the
MTU. A route through an `ip6tnl` in external mode with the SID as metadata is an ordinary
route to an interface: the firewall sees the packet, the MTU of the device is checked, and
the outer packet is routed in the default table. On the wire both are the same for one segment (H.Encaps.Red
of RFC 8986: an IPv6 header and nothing else). Policies need a routing header,
which such a tunnel cannot write; they have [a device and a program of their own](segment-routing.md#internals).

**"Packet too big" for IPv6.** The kernel looks for the way back of this message in the table
of the device the packet would have left by. `srv6` is in no VRF, so the message would be
lost in the default table, and IPv6 customers would have a black hole. The router sends it
itself: a packet socket on each customer port, whose filter passes only packets above the
MTU, and an ICMPv6 socket on the same port for the answer, at most 100 per second. The
kernel's switch for this (`fwmark_reflect`) would change how the whole router answers
marked packets, which policy routing and multi-WAN rely on. What the kernel says about a
path MTU at the outer packet does not reach customers either, hence the device follows it.

**Next hops of End.X.** A link-local address does not say which interface it is on, and the
kernel looks an End.X next hop up as a plain address. Each End.X SID therefore has a
made-up neighbor address, the SID with its last bit set, that is routed to the neighbor's
link-local address in the SID table.

**Transposition.** The function travels in the label field of the VPN route, its high bits
first, so that all VRFs share one attribute. Label and attribute belong together: a router
that changes the next hop would make both wrong, so such a route is not passed on
(`next-hop-self all`, and option B toward another AS).

**Metrics and TLVs in IS-IS.** The locator is announced in the locator TLV and as an IPv6
prefix, for routers without SRv6. The SIDs of adjacencies are in the wide neighbor TLV: with
`metric-style narrow` they are missing. `show isis database detail` lists all of it.

With `multi-topology` (RFC 5120) locators belong to the topology of IPv6: the locator TLV
says so, and the SIDs of adjacencies are in the neighbor TLV of that topology (222) only,
since they must be in a topology of their locator (RFC 9352). Routes to locators then avoid links
without IPv6. With `multi-topology transition` both forms are announced. A router reads the
locators of the topologies it takes part in; those of others close its border all the same.

**LSAs in OSPFv3** ([srv6_ospf6.go](../srv6_ospf6.go)). One SRv6 Locator LSA per locator, with
the End SID; the Router Information LSA with the capability and the MSDs; the End.X SIDs in
the extended Router LSA (RFC 8362), which is sent beside the ordinary one and has only the links
with a SID. The last two are shared with segment routing with MPLS. Where a prefix is both in
an ordinary LSA and in a Locator LSA, the ordinary one makes the route, as RFC 9513 section 5
demands; a locator that is in Locator LSAs alone gets a route by the rules of its route type.
`show ospfv3 database detail` lists all of it.

**For later features.** `srv6State` ([srv6.go](../srv6.go)) has the locators, SIDs and
structure of this router; IS-IS keeps those of the others per node (`isisSRv6Info`, `ospf6SRv6Node`). The
topology itself is in the `srView` of [segment routing with MPLS](segment-routing.md#internals).
[Policies](segment-routing.md#policies-over-srv6) use a short form of it (`srv6TopoNode`), and TI-LFA can build on it.

**Beside segment routing with MPLS.** Both can run at once. IS-IS then announces both in the
same TLVs: one Router Capability TLV, and the End.X SID beside the adjacency SID of a
neighbor. Neither needs the other: VPN routes with a SID use SRv6, all others use labels.
They share the flexible algorithms, because a router says once for both that it takes part
(RFC 9350): with `flex-algo N` it must serve labels and locators of the algorithm alike, so it
installs routes to locators also where only MPLS is configured for its own SIDs.

## What is missing

| Missing | Why |
|---|---|
| Locators of flexible algorithms in OSPFv3 with another implementation | [none was found](segment-routing.md#flexible-algorithms-in-ospfv3) that has them: tested between bgprouters |
| OSPFv3 with another implementation of RFC 9513 | tested in one direction only: freeRtr announces locators with their End SID, and this router uses them, but freeRtr, FRR, BIRD and Holo do not read any. End.X SIDs are not tested with another implementation |
| Global IPv4 and IPv6 unicast over SRv6 | The kernel's End.DT4 needs a VRF device: it cannot deliver into the default table. Put the Internet table in a VRF |
| `alloc mode per-ce` / End.DX4, End.DX6 | received ones are used, own ones are not given out |
| Flavors PSP, USP, USD | not announced, received ones are fine |
| The DSCP and hop limit of the packet in the outer header | the outer DSCP is 0, the hop limit 64 |
| Many SIDs of one router in a row in one packet | the Linux kernel handles them recursively and drops the packet at its limit (7 End SIDs before the last one pass on Linux 6.12); segments over several routers are not affected |
| TI-LFA | a separate feature |
| End.B6.Encaps.Red, the micro-SID form of binding SIDs | the kernel has only End.B6.Encaps |
| Fast reroute for locators of a flexible algorithm | repair paths would have to be computed per algorithm |
| Leaking locator TLVs between IS-IS levels | the prefix is passed on, so VPNs work (for a flexible algorithm in the locator TLV); the End SIDs are seen in their own level only |
| IS-IS and OSPFv3 in a VRF | locators are announced by the default instance |
| IS-IS on links without IPv4 | IS-IS needs an IPv4 address on its interfaces here |

## Lab

`bash lab/srv6/vm.sh` boots the kernel of the VM image under QEMU (`bash lab/test.sh srv6`
runs it with the kernel tests), with four routers in network namespaces: two bgprouters
with SIDs, one with micro-SIDs, one that only forwards, and FRR 10.2. It checks IS-IS and
L3VPN in both directions, the packets on the wire, MTU, ECMP, routing headers and micro-SID
lists, changes at run time and restarts, and tries to get into a VRF from outside, from
another VRF and across a transit router. `bash lab/srv6/vm.sh flex.sh` has two VRFs between
the same routers, one on the shortest path and one on the path with the lowest delay, a
border router between two levels, failures and the border. `bash lab/srv6/vm.sh ospf6.sh` is
[OSPFv3](#ospfv3) in two areas with a router in between that knows no SRv6 (FRR). `bash lab/srv6/vm.sh policy.sh` has [policies](segment-routing.md#policies-over-srv6). `bash lab/srv6/vm.sh evpn.sh` runs EVPN
between three PEs. `bash lab/vpp/verify.sh srv6`
runs SRv6 on a router with VPP. See [operations.md](operations.md#srv6-lab).
