# EVPN over MPLS and SRv6

EVPN (RFC 7432) with an MPLS core instead of VXLAN: the sites of a bridge domain are joined
with labels, MAC addresses are learned over BGP, a server can be connected to several routers
(PEs) with all links in use, and the router routes for the hosts (symmetric IRB, type 5
routes). It replaces VPLS where MAC flooding between PEs, or one active link per site, is a
problem. [Point-to-point services](#point-to-point-services-evpn-vpws) (EVPN-VPWS, RFC 8214)
replace pseudowires in the same way. The same services run over IPv6 without labels:
[EVPN over SRv6](#evpn-over-srv6). Nothing is on by default.

EVPN over VXLAN is in [evpn.md](evpn.md), Ethernet segments in
[evpn-multihoming.md](evpn-multihoming.md), gateways and host routes in
[evpn-irb.md](evpn-irb.md), VPLS in [l2vpn.md](l2vpn.md), the MPLS core in [mpls.md](mpls.md)
and [mpls-bgp.md](mpls-bgp.md). Both encapsulations can run on one router. One bridge
domain can also join them, with each other and with a VPLS: [evpn-multisite.md](evpn-multisite.md).

## Configure it

```
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ip ospf 1 area 0
interface eth0                            ! the core
 ip address 10.1.1.1 255.255.255.252
 ip ospf 1 area 0
 mtu 1600
 mpls ip
router ospf 1
mpls ldp router-id 10.255.0.1
!
router bgp 65000
 neighbor 10.255.0.10 remote-as 65000
 neighbor 10.255.0.10 update-source Loopback0
 address-family l2vpn evpn
  neighbor 10.255.0.10 activate
!
l2vpn evpn instance 10 vlan-based
 encapsulation mpls
 route-target both 65000:10
!
bridge-domain 10
 member eth2                              ! ports or VLAN subinterfaces
 member evpn-instance 10
```

| Command | Default | Meaning |
|---|---|---|
| `l2vpn evpn instance N vlan-based` | none | An EVPN instance (EVI), 1-65535, for one bridge domain |
| `encapsulation mpls\|srv6` | `mpls` | What is between the PEs: labels, or [SRv6](#evpn-over-srv6). A VXLAN service is a `vni` of `l2vpn evpn` |
| `segment-routing srv6 locator NAME` | none | With `encapsulation srv6`: the [locator](srv6.md#configuration) the SIDs of the instance come from |
| `rd ASN:NN` | `PE-address:N` | Route distinguisher; it must differ between PEs, as the default does |
| `route-target import\|export\|both ASN:NN` | `ASN:N` | Route targets. Only these decide which PEs' routes an instance uses |
| `control-word` | off | Ask the other PEs for the control word on known unicast (below) |
| `member evpn-instance N` (in `bridge-domain`) | none | Connects the instance to the bridge domain |
| `router-id A.B.C.D\|INTERFACE` (in `l2vpn evpn`) | `l2vpn router-id`, then the LDP router ID | The PE address: the next hop of the routes. The other PEs need a labelled path to it |

The lines can come in any order. An instance that is not complete is idle, and `show l2vpn
evpn evi` says why.

**A path to every PE.** Frames go to a PE through the labelled path the router has to the PE's
address: from LDP, from [BGP labeled unicast](mpls-bgp.md), or none at all when the PE is
directly connected. It needs no more than two transport labels. The path follows the routing table; with
several equal paths, the first one is used. The core must carry the frame with its Ethernet
header (14 octets) and up to four labels and the control word (20): an MTU of 1600 is enough for hosts
with 1500.

The decapsulation runs on the interfaces with `mpls ip`, and on the connected interfaces
toward the EVPN neighbors. `show l2vpn core` lists them, with the place it runs in: the network
card's driver where that is possible ([l2vpn.md](l2vpn.md#the-hook-of-the-decapsulation)).

### A server on two PEs

The commands are those of [EVPN multihoming](evpn-multihoming.md). The port-channel is a member
of the bridge domain, and may carry several instances as VLAN subinterfaces:

```
interface eth1
 channel-group 1 mode active
interface po1
 evpn ethernet-segment 1
l2vpn evpn ethernet-segment 1
 identifier type 3 system-mac 0200.0000.ee01       ! the same on both PEs
bridge-domain 10
 member po1
 member evpn-instance 10
```

Segments are all-active, or [single-active](evpn-multihoming.md#single-active-segments) with
`redundancy single-active`. If the daemon of the designated forwarder dies or stands still, its ports
[stop forwarding for the segment](evpn-multihoming.md#when-the-daemon-dies-or-stands-still) before
another PE takes over; with MPLS the hold times of LDP count too. A segment is either in VNIs or in instances over MPLS: with a port in
a VNI it stays with VXLAN, and `show evpn es` says so for the other.

### Routing

The router's address in an instance is on the bridge of the bridge domain, `interface BDI10`
(the kernel's `l2bd10`, which is also the name `show running-config` uses):

```
fabric forwarding anycast-gateway-mac 0200.5e00.0001
vrf definition red
 rd 65000:101
 route-target both 65000:100
interface BDI10
 vrf forwarding red
 ip address 192.168.10.254 255.255.255.0
 fabric forwarding mode anycast-gateway
router bgp 65000
 address-family ipv4 vrf red
  advertise l2vpn evpn
  redistribute connected
```

- **`advertise l2vpn evpn`** (in `address-family ipv4 vrf` or `ipv6 vrf`, off by default) sends
  the VRF's routes as type 5 routes with the VRF's MPLS label, and takes those of other
  PEs by the VRF's route targets. The VRF has no `vni`; one that has routes over VXLAN. The
  next hop is this router's address on the BGP session, as in VPN routes: use `update-source`
  with the loopback that the other PEs have a label for. The VPNv4 and VPNv6 routes of the VRF are still sent to neighbors with these families. When a
  prefix comes both ways, BGP chooses one path as always.
- **Host routes.** Once the interface has an address, the addresses of the hosts there are
  learned from ARP and neighbor discovery and advertised with a second label, the VRF's. The
  VRFs of the other PEs route straight to the PE of each host. That is symmetric IRB: each PE
  routes into the VRF, and the frame is bridged only at the PE of the host.
- **The anycast gateway** is the same address and MAC on every PE that has the instance. What
  hosts send to it never leaves their PE.

Routed traffic needs the kernel's MPLS, as all [MPLS VPN](vrf-vpn.md) traffic does; layer 2
does not.

## Point-to-point services (EVPN-VPWS)

A service joins two interfaces, as a [pseudowire](l2vpn.md) does, without MAC addresses, and
signalled over BGP only: no targeted LDP session, and an end can be on two PEs.

```
l2vpn evpn instance 11 point-to-point
 encapsulation mpls
 route-target both 65000:11
 vpws context SITE-A
  service target 200 source 100           ! the other end has: target 100 source 200
  member eth3
```

| Command | Default | Meaning |
|---|---|---|
| `l2vpn evpn instance N point-to-point` | none | An instance that holds services instead of a bridge domain. `rd`, `route-target` and `control-word` are as above. The type of an instance cannot be changed: remove it first |
| `vpws context NAME` | none | One service. An instance can have many |
| `service target N source N` | none | The numbers (1-16777214) of the other end and of this one. A source is used once per instance and PE; PEs of one segment use the same |
| `member INTERFACE` | none | A port, port-channel or VLAN subinterface that is in no bridge, VNI, bridge domain or xconnect |
| `shutdown` | no | Withdraws the service |
| `redundancy all-active\|single-active` (in `l2vpn evpn ethernet-segment N`) | `all-active` | How PEs of a segment share its services (below) |

- **Everything crosses**: spanning tree, LLDP, LACP and VLAN tags. On a subinterface only its VLAN
  is in the service, and its tag is removed; the ends may have different VLANs.
- **The MTU** of the interfaces must be the same at both ends. If not, the service is down and says
  so.
- **A failure** at one end is heard at the other: when the interface goes down, the PE
  withdraws its route and the service goes down. The other PE does not take its interface
  down.
- Both ends on one PE are not connected with each other: use a bridge domain.

**An end on two PEs.** Put the interface, or subinterfaces of it, on a port-channel with an Ethernet
segment, and give both PEs the same service with the same source.

- **All-active**: the server has one LACP bundle to both PEs. Both forward, and the PE of the
  other end spreads flows over them.
- **Single-active**: for a site that cannot bundle over two PEs, for example a switch with two links. The
  designated forwarder of each service carries it; the next in the election says that it is
  the backup, and the other end uses it at once when the primary PE's routes go. The standby PE's port
  stays up and drops what arrives. So the site must have a **separate** link or bundle to each PE,
  not one bundle over both: use `channel-group N mode on`, or LACP without `lacp system-mac`
  on the segment (the system MAC of the ESI is not used then). After a failover the site finds the new
  path when it sees the first frame from there, as a switch does.

```
interface eth4
 channel-group 2 mode on
interface po2
 evpn ethernet-segment 2
l2vpn evpn ethernet-segment 2
 identifier type 0 00.00.00.00.00.00.00.ee.02
 redundancy single-active
 df-election preference 200                ! the PE that carries the services
l2vpn evpn instance 11 point-to-point
 vpws context SITE-B
  service target 201 source 101
  member po2
```

A segment can carry services and, on other subinterfaces, bridge domains. For bridge domains
`single-active` works as [described for VNIs](evpn-multihoming.md#single-active-segments): the
designated forwarder of the instance forwards, the ports of the others are blocked. All PEs
send their Ethernet A-D route per instance there, with the flag in the per-segment one.

`show l2vpn evpn vc` lists the services; `show l2vpn evpn evi N detail` has the role of
this PE, the labels and the counters.

## EVPN over SRv6

The PEs reach each other over plain IPv6 (RFC 9252, RFC 9819): a frame travels in an IPv6
packet to a SID of the other PE, which names the instance. The routers between need
[SRv6](srv6.md) for the closed border only, and no labels, LDP or MPLS in the kernel. Bridge
domains, segments, gateways, type 5 routes and point-to-point services are configured as
above; what differs is this:

```
interface eth0                            ! the core
 mtu 1600
 ipv6 address 2001:db8:1::1/64
 ip router isis
 segment-routing srv6                     ! part of the SR domain
!
segment-routing srv6
 encapsulation source-address 2001:db8:ffff::1
 locators
  locator MAIN
   prefix fc00:0:1::/48 block-len 32 node-len 16
!
router isis
 segment-routing srv6 locator MAIN
!
router bgp 65000
 neighbor 2001:db8:ffff::2 remote-as 65000
 neighbor 2001:db8:ffff::2 update-source Loopback0
 address-family l2vpn evpn
  neighbor 2001:db8:ffff::2 activate
  neighbor 2001:db8:ffff::2 encapsulation-type srv6
 address-family ipv4 vrf red              ! only for routing
  advertise l2vpn evpn
  redistribute connected
  segment-routing srv6 locator MAIN
!
l2vpn evpn instance 10 vlan-based
 encapsulation srv6
 segment-routing srv6 locator MAIN
```

- **The PE address** is the `encapsulation source-address`. It must be the address the other
  PEs see as next hop: use it as `update-source` too. The default `rd` uses the IPv4
  address of `router-id`.
- **`neighbor X encapsulation-type srv6`** is needed for every neighbor in `address-family l2vpn
  evpn`, route reflectors included. Without it a neighbor gets no routes of these instances, and
  SIDs it sends are not used. Changing it resets the session.
- **Routing** between the PEs needs a SID for the VRF: `segment-routing srv6 locator` in its
  address family. Without one the gateway serves its own PE only, and
  `show fabric forwarding anycast-gateway` says so.
- **One encapsulation per router.** All instances of a router run over MPLS or all over SRv6,
  because segments and elections know a PE by one address. If both are configured, the instance with
  the lowest number that can run decides, and the others are idle and say so. VNIs over VXLAN
  can run beside either.
- **MTU.** A frame grows by 40 octets: for hosts with 1500 the core needs 1554, or 1558 with a
  VLAN tag inside. Larger frames are dropped and counted; nobody can tell a host behind a
  bridge.
- **The border** is that of [the SR domain](srv6.md#the-border-of-the-domain): a packet to the SID
  of an instance is a frame in it, so SIDs are reached from interfaces of the domain only. The
  locators in the EVPN routes of other PEs are guarded as well.
- **Paths.** Frames go to a SID only while there is a route to it, better than a default route and
  with all next hops in the SR domain. `show l2vpn evpn evi N detail` has the reason otherwise.
  Flows are spread over all equal paths.

| Route | SID |
|---|---|
| Type 3 | End.DT2M, with room for a 16-bit argument |
| Type 2, type 1 per instance | End.DT2U |
| Type 2 with an address in a VRF, type 5 | the VRF's, End.DT4, End.DT6 or End.DT46 |
| Type 1 per service | End.DX2 |
| Type 1 per segment | no SID, but the argument: who floods a frame of the segment adds it to the PE's End.DT2M SID, and that PE does not send the frame to the segment again |

With `format usid-f3216` they are uDT2M, uDT2U and uDX2. The label fields hold 3 (implicit
null); this router writes no part of a SID there (transposition), and reads it from others.

**How it works.** The engine, bridges and devices are those of [the kernel's
part](#how-the-kernel-does-it). The programs of `l2ev`, `l2et` and `l2ew` add an IPv6 header
(H.Encaps.L2.Red: no routing header) instead of labels. Frames are received by the kernel's End.DX2,
which puts them out of the device of the instance; the bridge behind it then does what End.DT2U and
End.DT2M say. A segment's argument has a route and a device of its own. Inside the engine a SID
has a number in the place of a label ([evpn_srv6.go](../evpn_srv6.go)); the programs are in
[evpn_srv6_bpf.go](../evpn_srv6_bpf.go). The kernel needs what [SRv6](srv6.md#requirements-and-what-the-kernel-gets)
needs. With `dataplane vpp` the kernel forwards these instances and their ports.

**Limits of SRv6 only:**

- **Not joined to VXLAN or pseudowires.** With `member vni`, `member vfi` or `member access-vfi` in its
  bridge domain the instance stays idle and `show l2vpn evpn` gives the reason; the other members
  run. [Joining](evpn-multisite.md) needs an instance over MPLS.
- **Spanning tree and CDP frames do not cross.** The kernel's End.DX2 drops frames with a length
  instead of a type (IEEE 802.3). Do not build a loop through two services and trust in spanning
  tree to find it. LLDP, LACP and everything with an EtherType passes.
- `control-word` has no meaning and is ignored.
- A PE is known by the next hop of its routes. It must be the originator address of its type 3 and 4
  routes; a route reflector must not change it.
- With SIDs of another implementation: checked against the RFCs in unit tests only. FRR has
  no EVPN over SRv6.

## What travels between the PEs

| Route | Label | Notes |
|---|---|---|
| Type 3, inclusive multicast | the instance's flood label, in the PMSI attribute (ingress replication) | Layer 2 attributes community with the MTU and, if set, the control word |
| Type 2, MAC and IP | the instance's unicast label; with an IP address in a VRF also the VRF's | MAC mobility as over VXLAN |
| Type 1 per instance | the unicast label | aliasing: other PEs also use a PE of the segment that has not learned the MAC. Layer 2 attributes: [who is the forwarder](evpn-multihoming.md#how-it-works), and the control word |
| Type 1 per service (tag = source) | the service's label | Layer 2 attributes with the MTU, the control word, and primary (P) or backup (B) |
| Type 1 per segment | the ESI label community, with a flag for single-active | withdrawn first when the segment fails |
| Type 4 | none | the election of the designated forwarder |
| Type 5 | the VRF's label | with `advertise l2vpn evpn` |

Labels come from the [shared label space](mpls-bgp.md), owner `evpn` in `show mpls label
table`. A route without an encapsulation community, or with MPLS in it, is an MPLS route
(RFC 8365 section 5.1.3); one that says VXLAN is left to the VNIs. A label is one per instance,
not one per MAC.

**Split horizon.** A frame a server floods goes to the other PEs of its segment with the
label that PE advertised for the segment, under the flood label. That PE does not send it to
the segment again. RFC 8365's "local bias" of VXLAN is not used: the label identifies the
segment exactly, so the frame is delivered once whichever PE it arrived at.

**Control word.** Without it, a P router that looks behind the labels to spread flows may take
an Ethernet frame whose destination MAC starts with 4 or 6 for an IP packet, and reorder it.
Each PE says in its type 3 route whether it wants the word, and the others add it for that PE.
Set it on every PE when P routers hash on IP headers.

## How the kernel does it

The bridge `l2bd<ID>` switches; eBPF programs on veth pairs encapsulate, and the program that
[pseudowires](l2vpn.md) use on core interfaces takes the labels off. Both features share the
programs and devices (`l2Share` in [l2vpn_share.go](../l2vpn_share.go)) and can run together.

| Device | What for |
|---|---|
| `l2ev<EVI>` | known unicast. The bridge has the MACs of other PEs on it; the program finds the next hop, or spreads flows over the PEs of a segment |
| `l2et<n>` | what is flooded to one PE: the bridge makes the copies |
| `l2eb<EVI>` | where the other PEs' flooded frames come out |
| `l2es<n>` | the same with the label of one of this router's segments |
| `l2ew<n>` | a point-to-point service; it is connected to the interface by eBPF, as a pseudowire is, without a bridge |

These ports are isolated from each other, so nothing from the core goes back to it. The designated forwarder
is the only one whose bridge floods to the segment's port. When the last PE of a MAC goes,
frames for it are dropped until the MAC route is withdrawn, and then flooded as unknown.

Files: [evpn_mpls_config.go](../evpn_mpls_config.go) (model, plan, grammar),
[evpn_mpls.go](../evpn_mpls.go) (labels, paths, devices; the rest of the engine is that of
VXLAN in [evpn.go](../evpn.go)), [evpn_mpls_bpf.go](../evpn_mpls_bpf.go) (the programs),
[evpn_mpls_linux.go](../evpn_mpls_linux.go), [evpn_mpls_l3.go](../evpn_mpls_l3.go) (routing),
[evpn_mpls_unit.go](../evpn_mpls_unit.go) (unit, API, show commands),
[evpn_vpws.go](../evpn_vpws.go) (point-to-point services).

## Check it

```
show l2vpn evpn summary
show l2vpn evpn evi [N] [detail]     labels, PEs with their transport labels, counters
show l2vpn evpn vc                   point-to-point services, and why one is down
show l2vpn evpn mac [evi N]          MACs with their PEs or port
show evpn es [detail]                segments (of both encapsulations)
show fabric forwarding anycast-gateway
show bgp l2vpn evpn
show ip route vrf red
```

`/api/evpn/mpls` has the same. [operations.md](operations.md#evpn-over-mpls) has a table for when
something does not work.

## With the VPP dataplane

With `dataplane vpp` and `mpls forwarding backend vpp`, VPP forwards EVPN over MPLS itself:
instances with their `interface BDI` and point-to-point services. It needs
every core interface to be a VPP port in the default VRF that no other feature
puts in kernel mode. `show dataplane` says for each port `VPP, bridge-domain 10` or
`VPP, point-to-point service`, and counts the tunnels, labels and MAC addresses under
`Ethernet over MPLS`.

Some things VPP cannot do. The kernel then forwards that service, and only its own ports are
in kernel mode, with the reason in `show dataplane`. The core and the other services stay in VPP, which hands the
kernel the packets with the labels of that service:

| The service has | Why the kernel forwards it |
|---|---|
| `control-word` | VPP can take a control word off, not put one on |
| an [Ethernet segment](evpn-multihoming.md) on one of its ports | VPP has nothing for a second label (split horizon) or for the designated forwarder |
| `fabric forwarding mode anycast-gateway` | ARP for the gateway must stay at each PE; a filter in the kernel does that |
| a VLAN subinterface, a port outside `dataplane vpp`, or a feature on a port or on the `BDI` that needs the kernel (VRRP, DHCP server...) | see [vpp.md](vpp.md#parity-with-the-kernel-dataplane) |

- **A PE that asks for a control word** (`control-word` there, not here) gets no traffic from an instance that VPP
  forwards: `show l2vpn evpn evi 10 detail` says why. Configure `control-word` here too, or on neither PE.
- **Moving between VPP and the kernel**, for example when a segment is configured, interrupts
  the service for a few seconds. It keeps its labels.
- **Counters**: VPP counts received frames per instance, but not what it sends into MPLS;
  the show commands say so.

How it is built is in [vpp.md](vpp.md#ethernet-over-mpls).

## Differences from Cisco IOS XE

- Services end on interfaces and VLAN subinterfaces: there is no `service-instance` (EFP) in
  `member`. As on IOS XE, `vpws context` is where a service is described; `l2vpn xconnect
  context` is for pseudowires.
- An instance has the service types `vlan-based` and `point-to-point`, without `vlan-aware` and
  `vlan-bundle`.
- `show running-config` prints `interface l2bd10` for `interface BDI10`.
- `l2vpn evpn` has `ethernet-segment` settings of its own ([evpn-multihoming.md](evpn-multihoming.md));
  a segment is assigned with `evpn ethernet-segment` on the port-channel.
- `advertise l2vpn evpn` uses the VRF's normal route targets; there is no `stitching`.

## Limits

- The port of a point-to-point service on a single-active segment stays open when its PE's
  daemon dies. It joins two ports only, so nothing can loop, but frames of the site can still go in there.
- PE addresses are IPv4 with MPLS and IPv6 with SRv6. Hosts and VRFs have IPv4 and IPv6.
- Labelled transport uses one of several equal paths, and at most two labels. A path over a link that goes
  down is given up at once, for pseudowires too. EVPN keeps the MAC addresses meanwhile. A
  pseudowire stays up for one second and goes down when there is no other path by then.
- No multicast routes (types 6 to 8): multicast is flooded.
- FRR has no EVPN with MPLS labels. It works as P router and as route reflector, which the lab
  checks, but not as a PE.
- FRR before 10.3 as route reflector clears the label of type 1 routes. Point-to-point services
  then stay down with `the route of PE has no label (label 0): check the route reflector`; use a
  newer FRR, or sessions between the PEs. In bridge domains only aliasing suffers: a PE of a
  segment gets traffic for a MAC only when it advertises a MAC of that segment itself.
- With another implementation as PE, only point-to-point services are tested (freeRtr, below).
  **Not tested** against one: bridged instances, segments and type 5 routes with labels, whose
  encodings are checked against the RFCs in unit tests only. freeRtr cannot be the partner there:
  - its bridged instances use the instance number as Ethernet Tag (the VLAN-aware service of RFC
    7432, section 6.3); ours are VLAN-based, with the tag 0 (section 6.1);
  - its type 5 routes carry the address size as prefix length and the mask in the gateway
    field, not the prefix length that RFC 9136, section 3.1, asks for. A /24 of its arrives as a /32;
  - it has no Ethernet segments.

## Lab

`bash lab/evpn-mpls/run.sh` (in the private Docker daemon) boots a VM whose kernel has MPLS,
with three PEs and an FRR router between them that is also the route reflector. It
counts flooded frames at every host, and measures flows while a link or a PE fails, and while the
daemon of the forwarder is killed or stands still (all-active and single-active).

`bash lab/evpnrtr/verify.sh` runs a point-to-point service between bgprouter and
[freeRtr](http://www.freertr.org/), with frames both ways, and takes the service down and up from
both ends. It needs no kernel MPLS, and compiles freeRtr from a fixed commit of its source once.

`bash lab/srv6/vm.sh evpn.sh` has three PEs with SRv6 around a router without EVPN: bridging with a
server on two PEs, routing, a point-to-point service, attempts to get in from outside, and failures.

`TestEVPNMPLSKernel` and `TestEVPNVPWSKernel` (they need root, no kernel MPLS) send frames through the programs in a real kernel.
