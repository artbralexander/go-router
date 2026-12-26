# Multicast VPN

The IPv4 and IPv6 multicast of a VRF crosses an MPLS core (RFC 6513, RFC 6514): a customer's
receivers behind one router (PE) get what a source behind another one sends. The core needs no
multicast routing. The PEs tell each other over BGP which flows they want, and the PE of the
source sends **one labelled copy to each PE that asked** (ingress replication, RFC 7988). Nothing
is on by default.

PIM inside the VRFs is in [routing.md](routing.md#multicast-in-vrfs), VRFs and VPN routes in
[vrf-vpn.md](vrf-vpn.md), the core in [mpls.md](mpls.md) and [mpls-bgp.md](mpls-bgp.md).

## Configure it

On every PE:

```
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ip ospf 1 area 0
interface eth0                            ! the core
 ip address 10.1.1.1 255.255.255.252
 ip ospf 1 area 0
 mpls ip
router ospf 1
mpls ldp router-id 10.255.0.1
!
router bgp 65000
 neighbor 10.255.0.10 remote-as 65000
 neighbor 10.255.0.10 update-source Loopback0
 address-family vpnv4
  neighbor 10.255.0.10 activate
 exit-address-family
 address-family ipv4 mvpn
  neighbor 10.255.0.10 activate
 exit-address-family
!
vrf definition RED
 rd 65000:1                               ! another one on every PE
 route-target both 65000:100
 address-family ipv4
  mdt auto-discovery ingress-replication
  mdt default ingress-replication
  mdt overlay use-bgp spt-only
 exit-address-family
!
ip multicast-routing vrf RED              ! before "ip pim" on the VRF's interfaces
interface eth1                            ! the customer
 vrf forwarding RED
 ip address 192.168.1.1 255.255.255.0
 ip pim sparse-mode
!
router bgp 65000
 address-family ipv4 vrf RED
  redistribute connected
 exit-address-family
```

For IPv6, `address-family ipv6` in the VRF with the same lines, `ipv6 multicast-routing vrf RED`,
and `vpnv6` and `ipv6 mvpn` in BGP. The core stays IPv4.

| Command (in `vrf definition X`, `address-family ipv4\|ipv6`) | Default | Meaning |
|---|---|---|
| `mdt auto-discovery ingress-replication` | off | Announce this PE to the others of the VPN, and find them |
| `mdt default ingress-replication` | off | Multicast crosses the core as labelled copies per PE |
| `mdt overlay use-bgp spt-only` | off | Joins travel as BGP routes, for source trees |
| `mdt overlay use-bgp` | off | Accepted, but works like `spt-only`: shared trees do not cross the core (below), and `show mvpn` says so |
| `mdt limit joins N` | 1000 | Flows that the VRF may join across the core, and as many that other PEs may join here |
| `mdt limit sources N` | 1000 | Active sources that the VRF may announce, and as many that it takes from other PEs |

All three `mdt` lines are needed, in any order; until everything is there, `show mvpn` says what
is missing. Enter `ip multicast-routing vrf NAME` before `ip pim` on an interface of the VRF: without
it, that line turns multicast routing on in the default table
([why](routing.md#multicast-in-vrfs)). The PE address is the one of the other MPLS services: `l2vpn
router-id`, then the LDP router ID.

**Use a different RD on every PE.** With the same one, a route reflector passes on only one PE's
route to a source that two PEs reach, and a change from one to the other takes as long as BGP
needs.

**MTU.** A packet grows by the labels (4 octets each, two or three with one transport label) in
the core. Multicast packets that do not fit are dropped, and the kernel cannot tell the source. Give the core
interfaces a larger `mtu`. `show mvpn` shows the MTU that customers can use.

**`rp_filter`.** The multicast from the core enters each VRF through an internal device (`show
mvpn` names it), and the kernel's reverse path check would drop it. The router turns the check off
for that device alone. The kernel applies the larger of a device's setting and
`net.ipv4.conf.all.rp_filter`, so that one must be 0; `show mvpn` has a note if it is not. Use `ip
verify unicast` on interfaces instead. The device is no way in for forged packets: its program
passes nothing but what carried a label of that VRF, on a core interface, for a flow joined from
exactly that PE.

## Source trees only

The core carries trees for one source and group each, never a shared tree. For source specific
multicast (232.0.0.0/8, ff3x::/32) there is no difference. Groups with a rendezvous point (RP)
need a PE that knows the active sources, because it announces them to the others (source active
routes) and these then join them for their receivers. **An operator used to shared trees across the
core has to plan for this.** One of these is needed:

- a PE is the RP of the VRF's groups. Several PEs can be, with one anycast address (`ip pim
  rp-address` with an address of the VRF that each of them has);
- a PE has an MSDP session in the VRF with the customer's RP.

A PE with receivers does not need to be an RP. When a VRF uses sparse mode groups and this PE is
neither, `show mvpn` has a note and the log a warning, once. That is no fault if another PE is.
Dense mode and bidirectional groups do not cross the core.

## What happens

1. Each PE announces itself for the VRF (intra-AS I-PMSI A-D route, type 1). Its VPN routes
   carry two more communities, *VRF Route Import* and *Source AS*, that tell other PEs to whom to
   send a join.
2. A receiver's PE that wants (S, G) looks for the VPN route to S. Of several PEs that have one, it
   takes **the PE with the highest address** to which there is a usable path, and sends a *source
   tree join* (type 7) meant for that one.
3. The source's PE joins S in its site by PIM and announces the flow (S-PMSI A-D route, type 3).
   The PEs that want it answer (leaf A-D route, type 4) with a label they chose **for this
   sender**. Each gets a copy.
4. The receiver's PE checks the label: it belongs to the VRF and to one sender, and it takes each
   flow from one sender.

Every PE follows the same rule in step 2, so normally one PE sends a flow. While the source's
routes change, two may do so for a while; since each receiver's PE takes the flow from one
of them only, **its receivers do not see packets twice**. It moves over when the new sender's
packets arrive, when the old one has stopped or withdrawn, or after 3 seconds. Packets from the core
are never sent back into the core, so there is no loop.

Copies follow the labelled unicast path to each PE, and its repair: when the core reroutes ([fast
reroute](routing.md#fast-reroute), [backup paths](routing.md#backup-paths-pic)), so do the copies.

### Protection of the core

A customer cannot fill the core's BGP:

- `mdt limit` bounds the flows and sources per VRF and address family. Those already there keep
  their place; `show mvpn` tells how many were refused. The whole router announces no more than
  10000 joins, answers and sources.
- What appears at once goes out as 500 routes and then 50 per second.
- A route that comes and goes gets a penalty of 1000 per withdrawal, halved every 10 seconds. From
  3000, its withdrawal is held back until the penalty is at 1500: the flow stays up for a few
  seconds although nobody wants it, and BGP is quiet.
- Communities that name a PE are removed from the routes that customers send.
- One flow goes to at most 128 PEs.

## Look at it

```
pe1# show mvpn detail
Multicast VPN, PE address 10.255.0.1, core interfaces eth0
BGP routes announced: 3

VRF RED, ipv4: up, ingress replication
  RD 65000:1, interface mv1001i, MTU 1586, VRF number 1, inclusive label 100004
  Other PEs: 10.255.0.2, 10.255.0.3
  Limits: 1000 joins, 1000 active sources
  Packets of flows that nobody joined: 0
  Source        Group      Direction  PE          Packets
  192.168.1.10  232.1.1.1  to-core    10.255.0.3  4711
    PE 10.255.0.3: label 100007, transport labels 17, 4711 packets sent
```

- `show mvpn [vrf NAME] [detail]`: state and reason, notes, other PEs, flows in each direction.
- `show bgp ipv4 mvpn`, `show bgp ipv6 mvpn` (and `summary`): the routes, written
  `[type][RD]...`.
- `show ip mroute vrf NAME`: the core is the interface named by `show mvpn`.
- `GET /api/mvpn`: the same as JSON.

## With the VPP dataplane

The kernel forwards multicast with `dataplane vpp` too ([vpp.md](vpp.md)), so it also makes the
copies. VPP hands it the labels of the multicast VPNs; other labelled traffic stays in VPP.

## What is not there

- Shared tree joins (type 6), several ASes (inter-AS routes, type 2), P2MP LSPs (mLDP, RSVP-TE)
  and draft-rosen (GRE).
- Extranets (a source in one VPN, receivers in another) are not tested.
- A PE's own packets (a ping from the PE to a group) do not cross the core.

**Interoperability.** Replicated traffic has been tested only between bgprouters. FRR has no
multicast VPN. freeRtr has the BGP routes but uses mLDP tunnels only, so with it only BGP is
tested, not traffic.

## How it works

- [pim_core.go](../pim_core.go): the core as one more interface of the VRF's PIM instance. The
  multicast VPN tells PIM who joined and where a source is; PIM tells what it wants.
- [mvpn.go](../mvpn.go): the manager. `pass` works out everything again from BGP and PIM and
  sends the difference. [mvpn_msg.go](../mvpn_msg.go) has the routes and communities.
- [mvpn_bpf.go](../mvpn_bpf.go), [mvpn_dp.go](../mvpn_dp.go),
  [mvpn_dp_linux.go](../mvpn_dp_linux.go): a pair of devices per VRF. What the kernel's multicast
  routing sends out of the inner one is copied by a tc program, with labels, to the core
  interfaces; the program that takes labelled packets there is shared with
  [pseudowires](l2vpn.md), and puts these on the outer device, where a filter compares the
  sender with the flow's.

`mvpn_sim_test.go` joins five PEs in memory and changes sources, receivers and paths at random
with BGP's routes in any order: never a loop, never a packet twice, exactly one copy at rest.
`MVPN_SEED=N` runs one seed, `LAB_FULL=1` more of them. The lab is `bash lab/mvpn/run.sh` (a VM
with kernel MPLS), [operations.md](operations.md#multicast-vpn).
