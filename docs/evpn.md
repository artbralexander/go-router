# EVPN / VXLAN

bgprouter is a VXLAN tunnel endpoint (VTEP) with a BGP EVPN control plane
(RFC 7432, RFC 8365). It extends layer-2 segments between VTEPs over an IP underlay.
Layer-3 EVPN (type-5 routes, symmetric IRB) belongs to VRFs and is covered in
[vrf-vpn.md](vrf-vpn.md).

The code is in [evpn.go](../evpn.go) (control plane), [evpn_msg.go](../evpn_msg.go)
(route encoding) and [dp_linux.go](../dp_linux.go) (kernel bridge, VXLAN and FDB over
netlink).

## Model

- **VLAN-based service:** each VNI is one broadcast domain, with its own Linux bridge
  (`br<VNI>` by default) and VXLAN device (`vxlan<VNI>`). The VXLAN device uses UDP 4789
  and `local <vtep>`, with learning off. The access ports (`member interface`) are
  enslaved to the bridge.
- **Ingress replication:** broadcast, unknown-unicast and multicast traffic is copied to
  every remote VTEP of the VNI. No underlay multicast is needed.
- **Route distinguishers and targets:** the RD is `router-id:VNI`. Route targets default
  to `ASN:VNI`; `route-target both|import|export` overrides them.

## Routes

| Type | Originated when | Effect at the receiving VTEP |
|---|---|---|
| 3: inclusive multicast (IMET) | Per local VNI, with a PMSI tunnel attribute (ingress replication) | Flood entry `00:00:00:00:00:00 dst VTEP` on the VXLAN device |
| 2: MAC/IP advertisement | Per MAC learned on a local bridge port | FDB entry `MAC dst VTEP` on the VXLAN device |
| 5: IP prefix | Per VRF route, when the VRF has a `vni` | Route in the VRF over the L3VNI ([vrf-vpn.md](vrf-vpn.md)) |

A received route is used only if one of its route targets is in the VNI's import list.

## How local MACs are learned

Every 2 seconds the router reads the bridge FDB. MACs learned on access ports are
advertised as type-2 routes, and withdrawn when the kernel ages them out. A MAC that is
already known from a remote type-2 route is never advertised as local, so it cannot flap
between VTEPs.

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
