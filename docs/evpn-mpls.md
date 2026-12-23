# EVPN over MPLS

EVPN (RFC 7432) with an MPLS core instead of VXLAN: the sites of a bridge domain are joined
with labels, MAC addresses are learned over BGP, a server can be connected to several routers
(PEs) with all links in use, and the router routes for the hosts (symmetric IRB, type 5
routes). It replaces VPLS where MAC flooding between PEs, or one active link per site, is a
problem. Nothing is on by default.

EVPN over VXLAN is in [evpn.md](evpn.md), Ethernet segments in
[evpn-multihoming.md](evpn-multihoming.md), gateways and host routes in
[evpn-irb.md](evpn-irb.md), VPLS in [l2vpn.md](l2vpn.md), the MPLS core in [mpls.md](mpls.md)
and [mpls-bgp.md](mpls-bgp.md). Both encapsulations can run on one router, but one bridge
domain uses one of them.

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
toward the EVPN neighbors.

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

Segments are all-active. A segment is either in VNIs or in instances over MPLS: with a port in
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
  VPNv4 and VPNv6 routes of the VRF are still sent to neighbors with these families. When a
  prefix comes both ways, BGP chooses one path as always.
- **Host routes.** Once the interface has an address, the addresses of the hosts there are
  learned from ARP and neighbor discovery and advertised with a second label, the VRF's. The
  VRFs of the other PEs route straight to the PE of each host. That is symmetric IRB: each PE
  routes into the VRF, and the frame is bridged only at the PE of the host.
- **The anycast gateway** is the same address and MAC on every PE that has the instance. What
  hosts send to it never leaves their PE.

Routed traffic needs the kernel's MPLS, as all [MPLS VPN](vrf-vpn.md) traffic does; layer 2
does not.

## What travels between the PEs

| Route | Label | Notes |
|---|---|---|
| Type 3, inclusive multicast | the instance's flood label, in the PMSI attribute (ingress replication) | Layer 2 attributes community with the MTU and, if set, the control word |
| Type 2, MAC and IP | the instance's unicast label; with an IP address in a VRF also the VRF's | MAC mobility as over VXLAN |
| Type 1 per instance | the unicast label | aliasing: other PEs also use a PE of the segment that has not learned the MAC |
| Type 1 per segment | the ESI label community | withdrawn first when the segment fails |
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

These ports are isolated from each other, so nothing from the core goes back to it. The designated forwarder
is the only one whose bridge floods to the segment's port. When the last PE of a MAC goes,
frames for it are dropped until the MAC route is withdrawn, and then flooded as unknown.

Files: [evpn_mpls_config.go](../evpn_mpls_config.go) (model, plan, grammar),
[evpn_mpls.go](../evpn_mpls.go) (labels, paths, devices; the rest of the engine is that of
VXLAN in [evpn.go](../evpn.go)), [evpn_mpls_bpf.go](../evpn_mpls_bpf.go) (the programs),
[evpn_mpls_linux.go](../evpn_mpls_linux.go), [evpn_mpls_l3.go](../evpn_mpls_l3.go) (routing),
[evpn_mpls_unit.go](../evpn_mpls_unit.go) (unit, API, show commands).

## Check it

```
show l2vpn evpn summary
show l2vpn evpn evi [N] [detail]     labels, PEs with their transport labels, counters
show l2vpn evpn mac [evi N]          MACs with their PEs or port
show evpn es [detail]                segments (of both encapsulations)
show fabric forwarding anycast-gateway
show bgp l2vpn evpn
show ip route vrf red
```

`/api/evpn/mpls` has the same. [operations.md](operations.md#evpn-over-mpls) has a table for when
something does not work.

## With the VPP dataplane

EVPN over MPLS runs in the kernel. The ports of its bridge domains and its core interfaces are in kernel mode, with the reason in
`show dataplane`, as for [pseudowires](l2vpn.md): VPP's FIB would drop the labels, which only
the kernel's programs know.

## Differences from Cisco IOS XE

- An instance has the service type `vlan-based` only, without `vlan-aware` and
  `vlan-bundle`.
- `show running-config` prints `interface l2bd10` for `interface BDI10`.
- `l2vpn evpn` has `ethernet-segment` settings of its own ([evpn-multihoming.md](evpn-multihoming.md));
  a segment is assigned with `evpn ethernet-segment` on the port-channel.
- `advertise l2vpn evpn` uses the VRF's normal route targets; there is no `stitching`.

## Limits

- Segments are all-active; a single-active segment of another PE is not treated as one (tracked
  with the rest of the EVPN queue in [feature-tracker.md](feature-tracker.md)).
- PE addresses are IPv4. Hosts and VRFs have IPv4 and IPv6.
- Transport uses one of several equal paths, and at most two labels.
- No multicast routes (types 6 to 8): multicast is flooded.
- FRR has no EVPN with MPLS labels. It works as P router and as route reflector, which the lab
  checks, but not as a PE. Interoperability with another PE implementation is therefore **not
  tested**; the encodings are checked against the RFCs in unit tests only.

## Lab

`bash lab/evpn-mpls/run.sh` (in the private Docker daemon) boots a VM whose kernel has MPLS,
with three PEs and an FRR router between them that is also the route reflector. It
counts flooded frames at every host, and measures flows while a link or a PE fails.
`TestEVPNMPLSKernel` (needs root, no kernel MPLS) sends frames through the programs in a real kernel.
