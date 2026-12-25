# EVPN gateways and host routes

How bgprouter routes for the hosts of its VNIs: the distributed anycast gateway, the
addresses of hosts in type 2 routes (symmetric IRB), ARP and ND suppression, and a central
gateway. Bridging, VTEPs and MAC moves are in [evpn.md](evpn.md), VRFs and type 5 routes in
[vrf-vpn.md](vrf-vpn.md), servers on two VTEPs in [evpn-multihoming.md](evpn-multihoming.md).

Nothing here is on by default.

## Configure it

The router's own interface in a VNI (the SVI of a switch) is the VNI's bridge,
`interface br<VNI>`. On every VTEP of the fabric:

```
ip routing                                ! forwarding is off unless something needs it
ipv6 unicast-routing
fabric forwarding anycast-gateway-mac 0200.5e00.0001     ! the same MAC on every VTEP
!
vrf definition red
 vni 5000                                 ! L3VNI: routing between VTEPs
 route-target both 65000:5000
!
interface br10100
 vrf forwarding red
 ip address 192.168.100.1 255.255.255.0   ! the same address on every VTEP
 ipv6 address 2001:db8:100::1/64
 fabric forwarding mode anycast-gateway
!
router bgp 65001
 address-family l2vpn evpn
  neighbor 10.0.0.100 activate
 address-family ipv4 vrf red
  redistribute connected                  ! type 5 routes for the subnets
!
l2vpn evpn
 vtep source 10.0.0.1
 vni 10100
  route-target both 65000:10100
  member interface eth1
```

A VTEP needs only the VNIs its own hosts are in, plus the L3VNI. Every VTEP that has the VNI
must have the gateway ([why](#the-gateway)).

| Command | Default | Meaning |
|---|---|---|
| `fabric forwarding anycast-gateway-mac H.H.H` | none | The MAC of all anycast gateways |
| `fabric forwarding mode anycast-gateway` (on `br<VNI>`) | off | The interface has the fabric's MAC, and its addresses are on every VTEP |
| `ip local-learning enable\|disable` (in `vni N`) | on with an anycast gateway or `suppress-arp`, otherwise off | Learn the addresses of local hosts and advertise them in type 2 routes |
| `suppress-arp` (in `vni N`) | off | Answer ARP requests and neighbor solicitations for hosts of other VTEPs here instead of flooding them |
| `advertise-svi-ip` (in `vni N`) | off | Advertise this router's own address in the VNI (not an anycast one) |
| `default-gateway advertise` (in `vni N`) | off | The same, marked as the default gateway, for VTEPs that only bridge |
| `rd ASN:NN` (in `vni N`) | `router-id:VNI` | Route distinguisher of the VNI's routes |
| `evpn host-routes` (in `vrf definition`) | on when an interface of the VRF is in a VNI that learns addresses, otherwise off | Install a /32 or /128 for each host another VTEP advertises. Set it on a router that has only the L3VNI, such as a border router |

Lines that do not fit together are never an error: `show fabric forwarding
anycast-gateway` lists them with the reason, for example an anycast gateway without a
gateway MAC, or on an interface that is not the bridge of a VNI. So the lines can be
entered in any order.

**Why this syntax.** `l2vpn evpn`, `vni`, `member interface` and `suppress-arp` already
follow NX-OS here, and NX-OS needs one line for the MAC of the fabric and one line on each
interface. The IOS XE form (`mac-address` on each SVI and `l2vpn evpn instance ...
vlan-based` with `default-gateway advertise`) repeats the MAC and refers to VLANs and EVPN
instances that bgprouter does not have.

## How it works

### The gateway

The bridge gets the fabric's MAC and the link-local IPv6 address made from it, so ARP and ND
answers, forwarded packets and router advertisements (`ipv6 nd ...`) all come from it. A host
that moves keeps its ARP entry. The MAC it had returns with `no fabric forwarding mode
anycast-gateway`. A `mac-address` line on the same interface has no effect meanwhile, and
is listed as such.

The same address on several VTEPs of one broadcast domain would normally be a conflict. Three
things prevent it:

- A tc filter on the VNI's VXLAN device (`bgpr_evpn_gw`, priority 8, both directions) drops
  ARP and ND messages that ask for a gateway address or answer for it, and router
  advertisements from the gateway MAC. A host hears its own VTEP's gateway only, once.
  The gateways' own questions about hosts pass. It also drops packets addressed to the
  gateway MAC: each VTEP routes for its own hosts, and a VTEP whose bridge floods such
  packets (FRR on a VLAN-aware Linux bridge does) would have them delivered twice.
- The VXLAN port does not learn MACs, so the gateway MAC never seems to move.
- IPv6 duplicate address detection is off on the interface. The original settings return
  with the mode.

The gateway is not advertised, and routes of other VTEPs for its MAC or its addresses are
ignored. Because the filter also stops the questions of hosts behind other VTEPs, a VTEP
with the VNI but without the gateway leaves its hosts without one: use a
[central gateway](#a-central-gateway) for that.

### Addresses of hosts

A host is an address whose MAC is on an access port. The router learns addresses from:

- the kernel's neighbour table of the bridge;
- ARP, ND and RARP messages arriving on the access ports (a packet socket per port, with a
  filter), so that a host is known before it talks to the router, and a move is seen at
  once, about 0.1 s later.

Only addresses in the interface's subnets are taken, where it has some; at most 256 per MAC.
Each becomes a type 2 route with MAC and address. When the interface is in a VRF with an L3VNI, the
route also carries the L3VNI as second label, the VRF's route targets and the router MAC. The
MAC keeps its own route without an address, as before.

The bridge forgets the MAC of a silent host after 300 s. The router asks each address again after
220 to 240 s, so that a host that only listens keeps its routes.

What another VTEP does with such a route:

- In the VNI: a neighbour entry (`extern_learn`), so the router does not have to ask.
- In the VRF: a /32 or /128 route through the L3VNI to that VTEP. This is **symmetric IRB**: the
  first VTEP routes from the host's VNI into the L3VNI, the last one from the L3VNI into
  the other host's VNI. A VTEP installs no route for a host that is on its own ports.

A host nobody has heard is found through the subnet's type 5 route: the VTEP the packet arrives at
asks for the address in the VNI, and the answer makes the host known.

**Asymmetric IRB** works where both VTEPs have both VNIs and the VRF has no L3VNI: the first VTEP
routes straight into the other VNI with the neighbour and FDB entries above. There is nothing
to configure. It does not work toward a VTEP that lacks one of the VNIs, which is why the
L3VNI is recommended.

### A host that moves

Addresses follow their MAC ([evpn.md](evpn.md#mac-moves)): when the MAC turns up on another VTEP,
that VTEP advertises MAC and addresses with the next sequence number, and asks the host
to confirm the addresses it has not heard itself. An address that appears with **another
MAC** (a replaced machine, a failover pair) has moved as well: the new MAC takes a higher number than
the old route had.

Two hosts with one address make it move for ever. After 5 moves to this VTEP in 180 seconds the
router logs `duplicate ip address` and leaves the address where the other VTEP says it is for
180 seconds. `show evpn duplicate` lists moving and frozen addresses, `clear evpn dup-addr`
releases them earlier. `ip duplication limit N time S [freeze S|permanent]` in `l2vpn evpn`
[changes the limits](evpn.md#mac-moves).

### A network behind a host that moves

A virtual router or firewall in the VNI, with networks behind it, can move between VTEPs like any
host. Its networks are static routes (or BGP routes) on some VTEP, and their type 5 routes lead to
that VTEP, wherever the virtual router is. With a gateway address in the route (RFC 9136), the
other VTEPs send straight to where it is now: see
[gateway address in type 5 routes](vrf-vpn.md#a-gateway-address-in-type-5-routes).

### Servers on two VTEPs

On an [Ethernet segment](evpn-multihoming.md) each VTEP keeps the addresses the other one hears:
it has the neighbour entry, so it routes to its own link, and advertises the address too, marked
as a proxy. Remote VTEPs get one host route with both VTEPs as next hops, without
`maximum-paths`. When one of them loses the segment, all host routes move to the other with one
message ([mass withdrawal](evpn-multihoming.md#how-it-works)). When no VTEP of the segment hears the host any more, each asks it; the address
goes when nobody gets an answer.

### Suppression

With `suppress-arp` the bridge answers ARP requests and neighbor solicitations itself when it has
an entry for the address (`neigh_suppress` on the VXLAN port). Questions about unknown addresses are
still flooded. It needs no gateway: a VTEP that only bridges can use it.

### A central gateway

```
! the VTEP that routes                    ! a VTEP that only bridges
interface br10400                         l2vpn evpn
 ip address 192.168.104.1/24               vni 10400
l2vpn evpn                                  member interface eth5
 vni 10400                                  suppress-arp        ! optional
  default-gateway advertise
```

The gateway's address is advertised with the default gateway community (RFC 7432 section 10.1) and
as sticky, so no host can take it over. `advertise-svi-ip` advertises it as an ordinary
address, for monitoring for example.

## Things to know

- **MAC and address routes are off without a line.** FRR and NX-OS advertise addresses whenever
  they have an interface in the VNI. Here an existing configuration keeps advertising MACs only,
  until the VNI gets an anycast gateway, `suppress-arp` or `ip local-learning enable`.
- **Host routes and your other neighbors.** Host routes are BGP routes of the VRF and are advertised
  to its CE neighbors. Filter them there with a prefix list (`deny 0.0.0.0/0 ge 32`) or
  advertise an aggregate.
- **VRRP and anycast.** Both on one interface make no sense, since every VTEP answers already. It is
  accepted and listed as a conflict in `show fabric forwarding anycast-gateway`.
- **DHCP relay.** `ip helper-address` on an anycast interface sends the interface's address
  as `giaddr`. The server answers to it, and the answer reaches the nearest VTEP with that
  address, not always the one that asked. There is no option for another source address
  yet, so use a DHCP server in the VNI, or one VTEP with the VNI as relay.
- **Reverse path filter.** Traffic between two VNIs can come back another way than it went. With
  strict `rp_filter` on `br<VNI>` the kernel drops it. The router turns the filter off on the L3VNI's
  bridge; `net.ipv4.conf.all.rp_filter` must be 0 too, as in the VM image.
- **Large fabrics.** Each remote host is an entry in the kernel's neighbour table. The kernel's
  limit is 1024 by default (`net.ipv4.neigh.default.gc_thresh3`, and the same for
  `ipv6`); raise it with `sysctl` for more hosts. The log then says `neighbour table overflow` in
  the kernel's messages.
- **128 gateway addresses** per VNI at most.

## With FRR 10.2.1 VTEPs

Two faults in FRR 10.2.1 show as soon as another VTEP, of any make, sends it host routes. Both have a
line that avoids them:

- **bgpd crashes** on a host route whose host is on an Ethernet segment (a null pointer in
  `bgp_evpn_path_nh_add`, corrected in FRR's current source), as soon as the VTEP has the VRF,
  and again after each restart. Set `no use-es-l3nhg` under `address-family l2vpn evpn`.
- **A host that moves to the FRR VTEP is not advertised by it**: with `bgp deterministic-med` (on
  with `frr defaults datacenter`) the old remote route wins over the new local one despite the lower sequence number, and
  traffic keeps going to the old VTEP. Set `no bgp deterministic-med` in `router bgp`.

## With the VPP dataplane

VPP has neither the filter for the gateway nor the bridge's neighbour table that all of this reads.
With an anycast gateway, `ip local-learning enable`, `suppress-arp`, `advertise-svi-ip`,
`default-gateway advertise` or `evpn host-routes`, EVPN runs in the kernel, and `show dataplane`
says so: `EVPN: kernel (anycast gateways, ARP learning and suppression, and host routes need the
kernel's bridge and neighbour table)`. Everything works as described here, at the kernel's
speed.

## Inspect it

| Command | Shows |
|---|---|
| `show fabric forwarding anycast-gateway` | The gateway MAC; per VNI the interface, VRF, L3VNI, what is on, and the number of hosts; lines without effect and why |
| `show evpn arp-cache [vni N\|all]` | Each address with MAC, port or VTEP, sequence number; `proxy` for one that another VTEP of its segment hears |
| `show evpn duplicate` | Addresses that moved lately, and frozen ones |
| `clear evpn dup-addr vni all`, `clear evpn dup-addr vni N [mac M \| ip A]` | Lets them move again |
| `show bgp l2vpn evpn`, `show ip route vrf NAME` | The routes |

JSON: `/api/evpn/irb`, and `POST /api/evpn/duplicates/clear?vni=N[&address=A]` (`vni=0`: all).

In the kernel: `ip neigh show dev br10100`, `bridge -d link show dev vxlan10100`,
`tc -s filter show dev vxlan10100 ingress`.

Configuration in JSON: `fabric.anycast_gateway_mac`, `anycast_gateway` on an interface,
`rd`, `ip_local_learning`, `suppress_arp`, `advertise_svi_ip` and `default_gateway_advertise` on
a VNI, `evpn_host_routes` on a VRF.

## Compared with FRR and NX-OS

FRR 10.2.1 and NX-OS 10; `-` where we have not checked.

| Feature | bgprouter | FRR | NX-OS |
|---|---|---|---|
| Distributed anycast gateway | yes | yes, address and MAC set in Linux | yes |
| Gateway ARP and ND kept to the VTEP | yes, own tc filter | left to the switch chip or ebtables | yes |
| Type 2 with address, symmetric IRB | yes | yes | yes |
| Asymmetric IRB | yes, without an L3VNI | yes | no |
| Addresses advertised without a line | no | yes | yes, with an SVI |
| ARP and ND suppression | `suppress-arp` | bridge port flag in Linux | `suppress-arp` |
| Host moves, sequence numbers | MAC and address | MAC and address | MAC and address |
| Duplicate detection | MAC and address, 5 in 180 s, frozen 180 s; [tunable](evpn.md#mac-moves), also `freeze permanent` | tunable (`dup-addr-detection`), only logs unless `freeze` is set | tunable |
| Clear duplicates | yes | yes | yes |
| Sticky (static) MACs of others | obeyed | obeyed | obeyed |
| Own sticky MACs | [`mac-address static`](evpn.md#static-mac-addresses) | yes, from static bridge entries | yes |
| Own SVI address | `advertise-svi-ip` | `advertise-svi-ip` | - |
| Default gateway community | `default-gateway advertise` (the form of IOS XE) | `advertise-default-gw` | - |
| RD and RT per VNI | yes | yes | yes |
| Primary address for type 5 (`advertise-pip`) | not needed: no VTEP address is shared between routers here | yes | yes, for vPC |
| Host routes on several VTEPs of a segment | equal cost, automatic | equal cost, with next hop groups | equal cost |
| BUM traffic | ingress replication | ingress replication, or PIM | both |
| IPv6 underlay | [yes](evpn.md#ipv6-underlay) | yes, since 10.6 | yes, on some models |
| Type 5 with a gateway address (RFC 9136 overlay index) | [`export-gateway-ip`, `enable-resolve-overlay-index`](vrf-vpn.md#a-gateway-address-in-type-5-routes) | yes (`gateway-ip`, `enable-resolve-overlay-index`) | yes, with some releases |
| Type 6, 7, 8 (IGMP proxy) | no | no | yes, on some models |
| VLAN-aware bundle service | no | no | no |

What is missing and why:

- **Multicast underlay**: replaces ingress replication in fabrics with many VTEPs and needs PIM
  between them; ingress replication serves the sizes a software router is used in.
- **Types 6 to 8**: only with multicast receivers behind many VTEPs.

## Lab

`bash lab/evpnirb/verify.sh` (in your private Docker daemon, or
`bash lab/test.sh interop:evpnirb`): two bgprouter VTEPs and an FRR 10.2.1 one with the same gateway,
routing between VNIs in IPv4 and IPv6, a host that moves between all three while flows
are measured, a silent host, suppression checked on the hosts' wires, a central gateway, a
server on two VTEPs, a network behind the moving host (gateway address in type 5 routes, sent and
resolved by both sides), a static MAC, two hosts with one address, a VTEP that loses its power, and the
removal of the configuration.

Longest silence of any flow, measured there with 100 packets per second in each of 8 flows per pair of
hosts, on a shared machine:

| Event | Silence |
|---|---|
| Host moves between bgprouter VTEPs | 180 ms |
| Host moves from bgprouter to FRR, and back | 110 ms, 170 ms |
| Link of a server on two VTEPs fails, returns | 180 ms, 120 ms |
| VTEP loses its power, server on two VTEPs | 130 ms |
