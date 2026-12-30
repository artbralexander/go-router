# EVPN / VXLAN

bgprouter is a VXLAN tunnel endpoint (VTEP) with a BGP EVPN control plane
(RFC 7432, RFC 8365). It extends layer-2 segments between VTEPs over an IP underlay.
Type-5 routes belong to VRFs and are covered in [vrf-vpn.md](vrf-vpn.md); gateways in the
VNIs, the addresses of hosts and ARP suppression in [evpn-irb.md](evpn-irb.md); a VNI that
continues in an MPLS network or in another VXLAN fabric in [evpn-multisite.md](evpn-multisite.md).

The code is in [evpn.go](../evpn.go) (control plane), [evpn_msg.go](../evpn_msg.go)
(route encoding) and [dp_linux.go](../dp_linux.go) (kernel bridge, VXLAN and FDB over
netlink).

## Model

- **VLAN-based service:** each VNI is one broadcast domain, with its own Linux bridge
  (`br<VNI>` by default) and VXLAN device (`vxlan<VNI>`). The VXLAN device uses UDP 4789
  and `local <vtep>`, with learning off. The access ports (`member interface`) are
  enslaved to the bridge. One whose device is deleted and recreated is put back within
  about two seconds, by the rules of [layer 2 ports](layer2.md#ports-that-disappear-and-come-back).
- **Ingress replication:** broadcast, unknown-unicast and multicast traffic is copied to
  every remote VTEP of the VNI. No underlay multicast is needed.
- **Route distinguishers and targets:** the RD is `router-id:VNI` unless `rd` sets it. Route targets default
  to `ASN:VNI`; `route-target both|import|export` overrides them.

## Routes

| Type | Originated when | Effect at the receiving VTEP |
|---|---|---|
| 3: inclusive multicast (IMET) | Per local VNI, with a PMSI tunnel attribute (ingress replication) | Flood entry `00:00:00:00:00:00 dst VTEP` on the VXLAN device |
| 2: MAC/IP advertisement | Per MAC learned on a local bridge port | FDB entry `MAC dst VTEP` on the VXLAN device |
| 2 with an IP address | Per address of a local host, where the VNI learns addresses ([evpn-irb.md](evpn-irb.md)) | Neighbour entry, and a host route in the VRF |
| 1: Ethernet auto-discovery, 4: Ethernet segment | Per Ethernet segment ([evpn-multihoming.md](evpn-multihoming.md)) | Next hop groups toward the segment's VTEPs, designated forwarder election |
| 5: IP prefix | Per VRF route, when the VRF has a `vni` | Route in the VRF over the L3VNI ([vrf-vpn.md](vrf-vpn.md)) |
| 6, 7, 8: selective multicast, join and leave synch | Per group with receivers, where the VNI has `multicast advertise enable` ([evpn-multicast.md](evpn-multicast.md)) | Groups go only to VTEPs with receivers |

A received route is used only if one of its route targets is in the VNI's import list.

## IPv6 underlay

`vtep source` takes an IPv4 or an IPv6 address:

```
interface Loopback0
 ipv6 address 2001:db8:0:ff::1/128
router bgp 65001
 neighbor 2001:db8:1::1 remote-as 65100
 address-family ipv6 unicast
  neighbor 2001:db8:1::1 activate
  network 2001:db8:0:ff::1/128
 address-family l2vpn evpn
  neighbor 2001:db8:1::1 activate
l2vpn evpn
 vtep source 2001:db8:0:ff::1
 vni 10100
  member interface eth2
```

Everything works as over IPv4: VNIs, type 5 routes and symmetric IRB (IPv4 and IPv6 routes of the
VRFs then have the VTEP's IPv6 address as gateway), Ethernet segments, and VPP. What to know:

- **One family per fabric.** A VTEP has one address. Routes of VTEPs of the other family are not
  used, with one log line per VTEP: `routes of a vtep not used`. To change a fabric, change all
  VTEPs of a VNI in one go; a new `vtep source` rebuilds the VXLAN devices.
- **70 bytes of overhead** instead of 50: hosts with an MTU of 1500 need 1570 in the underlay.
- The address must be global or unique local, not link-local. The BGP sessions can still be
  [unnumbered](routing.md#bgp-unnumbered).
- **UDP checksums** are sent, and packets with a zero checksum are accepted too, as RFC 7348 asks and
  hardware VTEPs send them.
- FRR can do it from release 10.6; the lab uses 10.7.1.

## How local MACs are learned

Every 2 seconds the router reads the bridge FDB. MACs learned on access ports are
advertised as type-2 routes, and withdrawn when the kernel ages them out.

## MAC moves

A host that moves to another VTEP (a virtual machine, a laptop) sends its frames there.
That VTEP learns the MAC on an access port although a remote route exists, and advertises
it with the MAC mobility community and a sequence number one higher (RFC 7432 section
15). The old VTEP sees the higher number and withdraws its own route. With equal numbers
the lower VTEP address wins, so all VTEPs agree. `show bgp l2vpn evpn` shows the number
as `MM:N`. A route marked *sticky* (a static MAC of another VTEP) is never overridden.

**A segment that fails** takes the MACs and host routes behind it along with one message; see
[mass withdrawal](evpn-multihoming.md#how-it-works).

**Lost entries.** The router compares the bridge's table with its own every second. An entry of a
remote MAC that has gone (another host used the address, and its port went down) is written again, at
most once a minute; until then frames to it are flooded.

**Duplicate addresses.** If a MAC moves to this VTEP more than 5 times in 180 seconds,
two hosts use one address or there is a loop. The router logs `duplicate mac` and leaves
the MAC where the other VTEP says it is for 180 seconds; after that it may move again.
The limits can be changed, for MAC addresses and for the
[IP addresses of hosts](evpn-irb.md#a-host-that-moves):

```
l2vpn evpn
 mac duplication limit 10 time 60                     ! more than 10 moves in 60 s
 ip duplication limit 3 time 180 freeze permanent     ! default: frozen as long as "time"
```

`limit` is 2-1000 moves, `time` 2-36000 seconds, and `freeze` 1-86400 seconds or `permanent`:
until `clear evpn dup-addr`. The lines are IOS XE's with `freeze` added; FRR has
`dup-addr-detection max-moves N time S` and `freeze`. They change in place, also for
[EVPN over MPLS](evpn-mpls.md). `show evpn duplicate` lists what has moved lately and what is
frozen. JSON: `evpn.mac_duplication` and `evpn.ip_duplication` with `limit`, `time` and `freeze`
(0: as `time`, -1: permanent).

## Static MAC addresses

A server or firewall that never moves can be tied to its port:

```
l2vpn evpn
 vni 10100
  member interface eth1
  mac-address static 0200.0000.00aa interface eth1
```

- The router advertises the MAC while the port is up, also before the host has said anything, and
  marks the route *sticky* (`MM:0, sticky MAC`). The routes with its IP addresses are marked too.
- No other VTEP takes it: a frame with that source address elsewhere, from a second host with the
  address or from a loop, does not move it. That VTEP logs once `a mac that is static at another
  vtep was heard here`. FRR and other vendors' VTEPs obey the mark as well.
- On this VTEP the bridge has a static, sticky entry, so the address does not move to another
  port of the VNI either.
- **When the port goes down** the route is withdrawn, and the MAC may be learned elsewhere until
  the port is up again.
- **Configured at two VTEPs**, only one has it: the one with the lower address when both routes have
  the same number. Both log `a static mac is configured at two vteps`.
- On the port-channel of an [Ethernet segment](evpn-multihoming.md) one VTEP is enough: the others
  repeat the route, with the mark. Configure it on all, so that the MAC stays static when the
  first VTEP fails.
- A line for a port that is not a `member interface` of the VNI does nothing until it is one.

With the [VPP dataplane](vpp.md#layer-2-vnis-type-2-and-type-3) the entry is in VPP. It is written
and removed with the port's administrative state there: VPP does not report a lost carrier, so a
pulled cable alone does not withdraw the route. Static MACs are for VNIs, also for one
that is joined to other sides in a [bridge domain](evpn-multisite.md): `interface` is then an interface of the
bridge domain, and the PEs hear of the address too. An [EVPN over MPLS](evpn-mpls.md) instance without a
VNI has none. JSON: `static_macs` of the VNI, with `mac` and
`interface`.

## With the VPP dataplane

With `dataplane vpp`, VPP forwards EVPN when the VTEP source is an address of a
VPP-forwarded port and every access port is a VPP port: one bridge domain per VNI, one
VXLAN tunnel per remote VTEP, type-2 routes as static L2 FIB entries, type-3 routes as
flooding, local MACs learned by VPP (read every 2 seconds instead of the kernel FDB),
and the L3VNIs of VRFs through a BVI with the router MAC. The bridge name (`br<VNI>`)
is then the BVI's Linux mirror, where the router's own address in the VNI goes.
Otherwise EVPN stays in the kernel, as described here. See [vpp.md](vpp.md#evpn).

## Inspecting

```
show evpn vni                     ! VNIs, bridge/VXLAN devices, MAC counts, remote VTEPs, RTs
show evpn mac [vni all]           ! local and remote MACs
show bgp l2vpn evpn               ! the EVPN table
bridge fdb show dev vxlan10100    ! kernel view
```

## Lab

[lab/verify.sh](../lab/verify.sh) checks EVPN against `frr-evpn` on VNI 10100:
- IMET exchange and the kernel flood entries;
- type-2 MAC exchange in both directions;
- ping between `host1` (a netns behind the Go router) and `host2` (a netns behind FRR);
- no MAC flapping.

[lab/evpnirb/verify.sh](../lab/evpnirb/verify.sh) covers gateways and host routes
([evpn-irb.md](evpn-irb.md#lab)), and
[lab/evpnmh/verify.sh](../lab/evpnmh/verify.sh) covers Ethernet segments
([evpn-multihoming.md](evpn-multihoming.md#lab)).
