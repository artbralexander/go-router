# Joining VXLAN fabrics, EVPN over MPLS and VPLS at layer 2

A bridge domain can have several sides at once: a VNI of EVPN over VXLAN, the VNI of a second fabric,
an EVPN instance over MPLS, and VPLS pseudowires. The router is then a gateway: a VLAN and its subnet reach from a
VXLAN fabric [into another one](#two-vxlan-fabrics) or into an MPLS network (RFC 9014), or a VPLS is joined to a fabric or moved to EVPN
one PE at a time (RFC 8560). Two gateways can share the work, and one of them forwards.
Nothing of this is on by default.

The sides themselves are in [evpn.md](evpn.md), [evpn-mpls.md](evpn-mpls.md) and
[l2vpn.md](l2vpn.md). Gateways at layer 3, between VRFs, are another feature: see
[vrf-vpn.md](vrf-vpn.md).

## Configure it

```
l2vpn evpn
 vtep source 10.0.0.1                     ! the address of Loopback0
 vni 10100                                ! no "member interface": the ports are in the bridge domain
  route-target both 65000:10100
!
l2vpn evpn instance 10 vlan-based
 route-target both 65000:10
!
bridge-domain 10
 member vni 10100
 member evpn-instance 10
!
evpn multisite border-gateway 100         ! with two gateways, on both
```

| Command | Meaning |
|---|---|
| `member vni VNI` (in `bridge-domain`) | The VXLAN side. At most one; the `vni` block of `l2vpn evpn` has its route targets and RD |
| `member evpn-instance N` | EVPN over MPLS |
| `member vfi NAME` | Pseudowires. Together with an instance they are **in its split horizon group** (seamless migration, below) |
| `member access-vfi NAME` | Pseudowires as a side of their own, as on IOS XE. Not together with an instance |
| `evpn multisite border-gateway SITE` | This router is one of the gateways between the same two sides. 1 to 281474976710655, the same number on each (NX-OS) |

What a bridge domain may have:

| Members | What it is |
|---|---|
| `vni` with a `stitching` route target | a gateway between [two VXLAN fabrics](#two-vxlan-fabrics) |
| `vni` + `evpn-instance` | a gateway between a VXLAN fabric and EVPN over MPLS |
| `vni` + `vfi` | a gateway between a VXLAN fabric and a VPLS |
| `evpn-instance` + `vfi` | a PE of a VPLS that moves to EVPN |
| all three | the last one, joined to a fabric too |

The lines can come in any order. While something is missing, the bridge domain does not join its
sides, and `show evpn multisite` says what. Interfaces are members of the bridge domain, not of the
VNI. One on an [Ethernet segment](evpn-multihoming.md) is refused in a bridge domain with a VNI.

The route targets of the two sides are independent: the ones in the `vni` block are used
toward VTEPs, those of the instance toward PEs. A gateway passes no route on as it is, so only a second
VXLAN fabric needs `stitching` route targets.

## Two VXLAN fabrics

A VNI of our fabric and one of another fabric are the two sides of a bridge domain: what NX-OS calls
EVPN Multi-Site. The gateway ends the tunnels of both. A leaf has only the VTEPs of its own fabric
and the gateway as neighbors, so the fabrics need no route to each other's VTEPs.

```
router bgp 65011
 neighbor 192.0.2.1 remote-as 65100       ! a spine or leaf of our fabric
 neighbor 198.51.100.1 remote-as 65200    ! one of the other fabric
 address-family l2vpn evpn
  neighbor 192.0.2.1 activate
  neighbor 198.51.100.1 activate
  neighbor 198.51.100.1 peer-type fabric-external
!
l2vpn evpn
 vtep source 10.0.0.11
 vni 10100                                ! our fabric
  route-target both 65000:10100
  route-target both 65200:20100 stitching ! the route targets of the other fabric
  stitching vni 20100                     ! its number there; without the line the same
!
bridge-domain 10
 member vni 10100
!
evpn multisite border-gateway 100         ! with two gateways, on both
```

| Command (in the `vni` block) | Meaning |
|---|---|
| `route-target import RT stitching`, `route-target export RT stitching` | Route targets in the other fabric (IOS XE). Both directions are needed; `both` writes the two lines. Repeat for more |
| `stitching vni N` | The number of the VNI in the other fabric, 1 to 16777215. Default: the same number |
| `stitching rd RD` | Route distinguisher of this router's routes there. Default: `ROUTER-ID:N`, or the next free number when that one is taken |
| `neighbor X peer-type fabric-external` (in `address-family l2vpn evpn`) | X is in the other fabric. The same line makes the [layer 3 gateway](vrf-vpn.md#border-gateways) |

**Mark the neighbors.** With `peer-type fabric-external` this router sends the layer 2 routes for the other
fabric only to the marked neighbors, sends them none of our fabric, and takes the routes of a fabric only
from its neighbors. Without a mark, only the route targets keep the fabrics apart, and every neighbor gets the routes of
both. That is enough when every leaf has explicit route targets. It is not when leaves make them from the VNI
number (FRR without `route-target` lines accepts `*:VNI`) and the numbers are the same: such leaves would import the routes of the
other fabric directly. With one number *and* one route target on both sides the bridge domain stays
idle until the neighbors are marked.

What the gateway does is the same as toward MPLS, described below, with the other fabric in the place of the PEs. In
particular:

- It sends its own type 2 and type 3 routes into each fabric, with itself as next hop, its own route
  distinguisher and the VNI and route targets of that fabric. No route is passed on as it is.
- Frames flooded in one fabric go to the VTEPs of the other and to the gateway's own interfaces, and never back.
- With two gateways, one forwards per bridge domain. **The other one is an ordinary VTEP of our fabric**: its own
  interfaces go on working, through the gateway that forwards. "Our" fabric is the one without `stitching`:
  use the same one on both gateways.
- In our fabric, the routes that a gateway makes for hosts of the other one carry the Site of Origin community `0003` with the number of `evpn
  multisite border-gateway`. The other gateways recognize them by it. A route reflector must not remove it.

**The same number on both sides.** The Linux kernel has one device per VNI number, so the device of the other fabric gets
an unused number (from 16777215 down). It sends with the real one, and an nftables table
(`bgprouter_evpnfar`) gives received frames the device's number by the sender's address, before the kernel looks for the device.
The frames of a sender that is in neither fabric are dropped. With different numbers there is no such table.

## What a gateway does

- **Flooding.** The gateway sends its own type 3 route on each side. A frame flooded by a VTEP goes
  to the PEs and to the local ports; it never goes back to a VTEP. One from a PE or a pseudowire goes
  to the VTEPs and the local ports, never to a PE or another pseudowire.
- **MAC addresses.** An address behind a VTEP is advertised to the PEs as if it were on the gateway,
  and the other way round: with its next hop, its VNI or label, and the route targets of that side.
  Addresses learned on a pseudowire are advertised to the VTEPs. IP addresses of hosts and the
  router flag go with the MAC address.
- **Moves.** The mobility number is kept, so a host that moves from one side to the other takes the
  next one and both sides agree. A change of side is one move: what the gateways repeat of it does
  not count again.
- **Static addresses.** A [static MAC](evpn.md#static-mac-addresses) wins over a learned one, whichever
  side it is on, and does not move. The gateway passes it on with the sticky mark, so the routers of the
  other side obey it too.

  The same static address on both sides is a wrong configuration. One router has it, the same for
  everybody, and it does not alternate, but **which one depends on the order in which they were
  configured**: normally the first keeps it, because a working address is not moved for the sake of a
  rule. (Each router compares its own with the route it hears, and that of the other side has the gateway's
  address: a later one wins only if its own address is lower than the gateway's.) To see the owner:
  `show evpn multisite mac` on the forwarding gateway; `show l2vpn evpn mac evi N` on the standby gateway
  and on PEs. The router that gives way logs `a static mac is configured at two vteps`. Remove one of the two lines.

  A gateway can have static addresses itself: `mac-address static` in the `vni`
  block, with an interface of the bridge domain. Nothing that another router has learned removes that
  entry; only a static one that wins does.
- **Duplicates.** An address that keeps changing sides exists twice or there is a loop. After more moves
  than `mac duplication limit` allows (5 in 180 seconds, [the same limits](evpn.md) as in a
  VNI) the gateway leaves it where it is, does not raise its number any more, and `show evpn multisite
  mac` shows `duplicate`. The limit is per address and bridge domain: the address is frozen on
  both sides, and `clear evpn dup-addr` releases both.
- **MTU.** The two sides usually differ: a VXLAN device has 1450 bytes over an Ethernet of 1500, a
  bridge domain over MPLS 1500. A longer frame is dropped at the gateway, without a message to the host,
  because a bridge has no address to send one from. `show evpn multisite` shows both and warns. Give the hosts of the
  stretched subnet the smaller MTU, or the underlay of the fabric 50 bytes more.

## Two gateways

Two routers that join the same two sides are a loop, unless only one forwards. Both need `evpn
multisite border-gateway` with the same number. The gateways are then on one Ethernet segment, whose
identifier is made of the number (`03`, 6 octets of the number, `00:03:09`, as NX-OS does).
For each bridge domain one of them forwards between the sides (single-active). The other keeps one side
only, so that its own interfaces go on working: it is an ordinary PE of the instance and leaves the VNI, or, when
the other side is a VPLS, an ordinary VTEP that blocks its pseudowires (LDP status "not forwarding").

- **Who.** The election of RFC 7432 (VNI modulo the number of gateways, by address), among
  those that can do it. Several bridge domains are therefore spread over the gateways.
- **Seen over both sides.** The routes for the election (type 4 and type 1) go over every BGP
  session with the EVPN family, so the gateways know of each other as long as one path is left.
- **Start.** A gateway that starts, or has lost all sessions, waits until its neighbors have sent all
  routes (End-of-RIB) and 3 seconds more, on standby. It says meanwhile that it starts, so that of two
  that start together only the one that will be elected goes on. The same 3 seconds apply to a VNI or an instance
  that is added later.
  While another gateway forwards, it also waits until every PE of the bridge domain can be reached: a pseudowire
  can come up half a minute after the BGP routes, when LDP is refused at first and tries again. It does so
  for a minute at most, because a PE may be down; nothing is lost meanwhile.
  `show evpn multisite` names the PE meanwhile (`PE 10.255.0.4 cannot be reached yet`).
- **Handover.** The gateway that gives the role up stops first and then says so; the other one
  starts when it has heard it. When a gateway fails, the other one starts when BGP
  has withdrawn its routes and nothing was heard of it on the sides (below) for a second. Use
  [BFD](routing.md) on the sessions.
- **A lost side.** A gateway that sees no VTEP, or no PE, for 3 seconds gives the role up. The other gateway does
  not count as either. A PE counts while there is a labelled path to it: that ends at once
  when the link to the MPLS core goes down, otherwise with the IGP's or LDP's timers. It is a
  candidate again when the side was back for 10 seconds. If that is true for all gateways, the
  elected one stays: nothing would be gained.

### When the gateways cannot hear each other

If *all* BGP paths between two gateways are lost but both still reach both sides, neither knows of the other,
and both would forward: a loop. As a safety net a forwarding gateway sends a small frame into both
sides every 300 ms (to `01:80:c2:00:00:0e`, EtherType `0x88b5`; no host receives it, bridges do not pass it on).

- A gateway on standby that receives them does not take over.
- Of two that forward, the one with the higher VTEP address stops when it receives the
  other's frames, logs an error and stays blocked for 10 seconds, longer each time, up to 300.

### A gateway without its daemon

When the daemon of a gateway crashes, or stands still, its kernel goes on forwarding while the other gateway takes over.
The VXLAN device of such a bridge domain therefore passes frames only while the daemon lives, as the
ports of a [designated forwarder](evpn-multihoming.md) do. The programs on the device (`bgpr_evpn_fence`, tc) need
nothing from the daemon to close:

| What happens | The device closes | Who forwards |
|---|---|---|
| The process ends (crash, `kill -9`) | within milliseconds, before another gateway starts | The other gateway, after it has heard nothing on the sides for a second |
| The process stands still (stopped, starved) for less than the neighbors' timers | not at all | This one: nobody else does |
| It stands still for longer | just before the first neighbor (BGP hold time, BFD, IGP) may give this router up | Nobody, until the neighbors' timers end; then the other gateway |

`show evpn multisite` says how long that would be, and which timer it comes from:

```
If this daemon stood still, this router would stop joining the sides in 2.8s (BGP hold time of 10.255.0.10)
```

What is left is a router with one side: its own hosts still reach the PEs and pseudowires. When the daemon
goes on after such a pause, it logs `evpn multisite: this router stood still`, leaves its bridge domains, and
takes part in the election again as after a start.

A gateway *without* `evpn multisite border-gateway` has no such program: nobody takes over, so its kernel goes on
joining the sides until the daemon is back.

### What remains

If one gateway starts while the other stands still, it learns about that one only from a route reflector. With nothing but
direct sessions in a full mesh it would take the role, and both would forward until the first BGP timer of the other one ends:
give two gateways a common route reflector.

A gateway that goes on after it stood still can make the other one give up the role at once, before it can take the role itself.
Then nobody forwards until it has its BGP sessions again and has listened: 3 to 4 seconds in the labs, once 10. It happened in about one
of six such pauses. Nothing loops meanwhile.

Back to gateways that do not hear each other: until the first frame arrives, both can forward, for about 300 ms.
If the
frames are lost too (a VTEP or PE that drops them, or the gateways do not have each other as
VTEP or PE), the loop is not noticed. A BGP session directly between
the gateways, besides those to the route reflectors, makes this case unlikely.

### Without the command

A gateway without `evpn multisite border-gateway` always forwards. That is right when it is the only
one. It still sends and hears the frames above; when another router joins the same two sides and is
not of the same site, both log an error and `show evpn multisite` warns that frames loop. It
does not stop by itself, because without a common number neither router knows that the other one can take over.

## Moving a VPLS to EVPN (RFC 8560)

```
bridge-domain 10
 member eth2
 member vfi SITES                         ! as before
 member evpn-instance 10                  ! new, PE by PE
```

All PEs keep their pseudowires. Two PEs that both have the instance find each other by the type 3
routes and stop using the pseudowire between them: it is down with the reason `the
peer is in the EVPN instance of the bridge domain`. Toward the others the pseudowires go on. Nothing that
came from a PE goes to another one, on whichever way it came. When all PEs have the instance, remove
`member vfi`.

- An address that is learned on a pseudowire is **not** advertised to the PEs of the instance: they
  have their own pseudowire to it (RFC 8560 section 3.2).
- An Ethernet segment with all links in use does not work across the VPLS side. RFC 8560
  allows single-active there.
- A host that moves from an EVPN PE to a VPLS PE is found again when it sends a frame that is
  flooded, or when its old route is withdrawn (the MAC address ages out there, 300 seconds by
  default).
- A host that moves from an EVPN PE to a VPLS PE and back, before its PE has noticed, sends no new
  route. A third PE that heard it over a pseudowire meanwhile goes on using the pseudowire, until the host sends a
  flooded frame or the entry ages out there: up to 300 seconds without traffic from that PE.

## Check it

```
show evpn multisite                   role, reason, sides, MTU, warnings
show evpn multisite mac               addresses and the side they are on
show l2vpn evpn evi 10 detail
show evpn vni
show bridge-domain
show l2vpn
```

`/api/evpn/multisite` has the same. [operations.md](operations.md#gateways-between-vxlan-fabrics-and-to-mpls)
has a table for when something does not work.

## Limits and deviations

Between two VXLAN fabrics:

- **A gateway joins two sides, not three.** A VNI with `stitching` route targets whose bridge domain also has an `evpn-instance` or a
  VFI is idle.
- **Deviations from NX-OS.** The gateways have no common virtual address (`multisite border-gateway interface`): one
  forwards for a bridge domain, with its own VTEP address, and known unicast is not spread over both. NX-OS elects a
  designated forwarder for flooded frames only. There is no `evpn multisite fabric-tracking` or `dci-tracking`: a gateway that sees
  no VTEP on a side gives the role up by itself. No storm control per site.
- **Deviations from IOS XE.** `route-target ... stitching` is in the `vni` block, not in a VRF, and a VRF does not have it.
- The addresses of an [anycast gateway](evpn-irb.md) of a VNI are not announced into the other fabric.
- [Selective multicast](evpn-multicast.md) does not reach over the gateway: groups are flooded in these VNIs, and
  route types 6 to 8 are not made for the other side.
- With equal numbers, each MAC address is sent to one VTEP: a multihomed host of the other fabric is reached through one of its VTEPs at a time.
- The far number must not be used for something else on this router (another VNI, an L3VNI, a
  `vxlan` interface): the bridge domain is idle, with the reason.

In general:

- An instance with `encapsulation srv6` is not joined with anything: it stays idle in a bridge domain
  that has a VNI or a VFI, and `show l2vpn evpn` says why. The VNI and the VFI go on.
- **Route reflectors.** The gateways tell each other their roles in type 1 routes. FRR before 10.3 clears the
  label of these routes when it reflects them, which has the VNI: the gateway then finds the VNI by the
  route target. Give each VNI its own route targets (as by default), or two VNIs with the same ones are
  told apart only by the number in the route distinguisher (`router-id:VNI`).
- **Single-active only.** RFC 9014 has gateways that all forward known unicast; here one does
  everything for a bridge domain. Use several bridge domains to spread the load.
- **Toward VTEPs the segment identifier is 0** in the type 2 routes, where RFC 9014 asks for the
  interconnect segment. With it, a VTEP would spread traffic over both gateways (aliasing), and the one on
  standby would drop its part. Toward PEs the identifier is set.
- The number of `evpn multisite border-gateway` is not the AS number.
- A VPLS signalled with BGP (RFC 4761) has no status per pseudowire and no MAC withdrawal. After a
  handover its PEs send to the old gateway until the MAC address is heard from the new one or ages out. LDP
  has both.
- With `dataplane vpp`, the kernel forwards these bridge domains, and with them every VNI of the router
  ([all or nothing](vpp.md#evpn)); `show dataplane` says why. Bridge domains without a VNI stay in VPP.
- `suppress-arp`, `advertise-svi-ip`, `default-gateway` and `ip local-learning` of a VNI
  in a bridge domain have no effect.

## How it works

The engines of EVPN over VXLAN and over MPLS stay what they are and share one lock. An `evpnGW` ties a
VNI to the instance: the VXLAN device becomes one port of the bridge `l2bd<ID>`, where the ports toward
PEs and pseudowires are isolated from each other already, and that is the split horizon. With both sides open, one
function (`evpnGW.selectMAC`) decides where an address is and tells the other side. The pseudowire
manager and EVPN do not call each other: `bdGates` holds what each needs to know, and a gateway on standby
joins its VNI only when the manager has confirmed that no pseudowire forwards.

The role is in the L2 attributes community (RFC 8214) of the type 1 route of the VNI:
P for "forwards", B for "could".

A second VXLAN fabric is a second instance of the VXLAN engine ("far") under the same lock, with devices (`vxlanNs`), segment and
routes of its own. An `evpnGW` there ties its VNI to ours: our fabric is what the PEs are toward MPLS, and the device of the other
fabric is the one that is closed, fenced and probed. The gateways elect on a segment of their own (it ends in `:0a`, where that toward MPLS ends in
`:09`), because a router may be a gateway of both kinds. Each instance ignores what BGP learned from neighbors of the other fabric (`otherSide`), and
`evpnSends` decides who gets a route. Files: [evpn_sites_config.go](../evpn_sites_config.go) (model, what can run, grammar),
[evpn_sites.go](../evpn_sites.go) (the two instances, BGP, the nftables rules), [evpn_sites_linux.go](../evpn_sites_linux.go).

Files: [evpn_multisite_config.go](../evpn_multisite_config.go) (model, plan, grammar, the safety
frame), [evpn_multisite.go](../evpn_multisite.go) (role, election, routes),
[evpn_multisite_mac.go](../evpn_multisite_mac.go) (where addresses are),
[evpn_multisite_gate.go](../evpn_multisite_gate.go) (pseudowires),
[evpn_multisite_linux.go](../evpn_multisite_linux.go) (`Fence` is the program without the daemon; the time it runs for is [evpn_lease.go](../evpn_lease.go)'s), [evpn_multisite_show.go](../evpn_multisite_show.go).
`evpn_multisite_test.go` runs whole networks with a model of the bridges and checks in random
sequences that no frame arrives twice (`LAB_FULL=1` for more, `MS_SEED=N` for one).

## Lab

`bash lab/evpnsites/verify.sh` (in the private Docker daemon; `interop:evpnsites` of `lab/test.sh`) joins two VXLAN fabrics whose
leaves and spines are FRR by two bgprouters, one subnet with different VNI numbers and one with the same number. It counts
flooded frames at every leaf, moves a machine between the fabrics, and measures flows and broadcasts while a gateway stops, starts,
loses its daemon or a link, or stands still. Measured there, in containers with BGP timers of 3 and 9 seconds; "silent" is
the longest gap of 400 packets a second between the fabrics:

| Event at the gateway that forwards | Silent |
|---|---|
| It stops properly | 0.9 s |
| Its daemon is killed, the kernel goes on | 0.8 to 1.1 s |
| Its daemon stands still for 14 s | 0.7 s |
| It starts again and takes the role back | 0.1 s |
| It loses its link to the other fabric | 3.1 s (the 3 seconds of a lost side) |
| A machine moves to the other fabric | 0.1 to 0.3 s |

Bridge domains that the other gateway forwards lost nothing, and no frame arrived twice.

`bash lab/evpn-interwork/run.sh` (in the private Docker daemon; `vmkernel:evpn-interwork` of `lab/test.sh`) boots a
VM whose kernel has MPLS. FRR is the VTEP, the P router, both route reflectors and an LDP neighbor of the
VPLS; bgprouter are two gateways, a PE and a PE that has only the VPLS. It counts flooded frames at
every host, moves a machine between the sides and measures flows while a gateway, its links or the routes between
the gateways fail. It kills the daemon of a gateway, and stops it for a while, with the links up and broadcasts
running all the time. FRR has no dataplane for pseudowires on Linux, so frames over the VPLS are between bgprouters.
