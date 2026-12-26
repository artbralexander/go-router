# EVPN over MPLS

EVPN (RFC 7432) with an MPLS core instead of VXLAN: the sites of a bridge domain are joined
with labels, MAC addresses are learned over BGP, a server can be connected to several routers
(PEs) with all links in use, and the router routes for the hosts (symmetric IRB, type 5
routes). It replaces VPLS where MAC flooding between PEs, or one active link per site, is a
problem. [Point-to-point services](#point-to-point-services-evpn-vpws) (EVPN-VPWS, RFC 8214)
replace pseudowires in the same way. Nothing is on by default.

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
| `encapsulation mpls` | `mpls` | The only encapsulation of an instance. A VXLAN service is a `vni` of `l2vpn evpn` |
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

## What travels between the PEs

| Route | Label | Notes |
|---|---|---|
| Type 3, inclusive multicast | the instance's flood label, in the PMSI attribute (ingress replication) | Layer 2 attributes community with the MTU and, if set, the control word |
| Type 2, MAC and IP | the instance's unicast label; with an IP address in a VRF also the VRF's | MAC mobility as over VXLAN |
| Type 1 per instance | the unicast label | aliasing: other PEs also use a PE of the segment that has not learned the MAC |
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
- PE addresses are IPv4. Hosts and VRFs have IPv4 and IPv6.
- Transport uses one of several equal paths, and at most two labels. A path over a link that goes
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

`TestEVPNMPLSKernel` and `TestEVPNVPWSKernel` (they need root, no kernel MPLS) send frames through the programs in a real kernel.
