# Routing: RIB, BGP, OSPF and IS-IS

This document explains how bgprouter picks routes and how each protocol behaves.
Configuration syntax is in [configuration.md](configuration.md).

## RIB and FIB

Each routing table (the default one and one per VRF) has a `MainRIB` ([rib.go](../rib.go)):

- Every protocol offers candidate routes. The RIB keeps all of them and selects one per
  prefix by administrative distance; `show ip route` lists every candidate.
- In the output, `>` marks the selected route and `*` marks a route programmed in the
  kernel.
- Selected routes are written to the kernel over netlink with a protocol tag, so
  `ip route` shows `proto bgp`, `ospf`, `isis` or `static`.
- **Connected routes** are owned by the kernel. The RIB keeps them in sync with interface
  addresses but never programs them itself.
- **Redistribution** works on what is selected in the RIB. For example, `redistribute ospf`
  in BGP originates the OSPF routes that won the RIB.
- **`no fib-install`** keeps all of this but writes nothing to the kernel. Use it for
  route servers, or for testing on a workstation.

## BGP

The code is in [bgp.go](../bgp.go) (sessions), [bgp_rib.go](../bgp_rib.go) (RIB) and
[bgp_msg.go](../bgp_msg.go) (wire codec).

### Sessions

- BGP-4 with 4-byte AS numbers.
- Capabilities: multiprotocol, route refresh and 4-byte AS.
- Families: IPv4 and IPv6 unicast, VPNv4 and VPNv6, and L2VPN EVPN. Each neighbor
  activates its own set.
- The router listens on `:179` and also dials out every `connect-retry` seconds, unless
  the neighbor is `passive`. A connection collision is resolved by router ID.
- An iBGP neighbor is one whose `remote-as` equals the local AS.

### Best path

The comparison stops at the first step that differs:

1. Highest weight. Locally originated paths have weight 32768; a neighbor's `weight` or
   `set weight` changes it.
2. Locally originated paths over learned ones.
3. Highest local preference (default 100).
4. Shortest AS path.
5. Lowest origin: IGP, then EGP, then incomplete.
6. Lowest MED, compared only between paths from the same neighboring AS.
7. eBGP over iBGP. Paths imported into a VRF from VPN/EVPN routes count as iBGP.
8. Lowest router ID, then lowest peer address.

The winner goes into the RIB with distance 20 (eBGP) or 200 (iBGP).

### Advertisement

- **Split horizon:** routes learned over iBGP are not sent to other iBGP neighbors (no
  route reflection). Routes are never sent back to the neighbor they came from, nor to an
  eBGP neighbor whose AS is already in the AS path.
- **Toward eBGP neighbors:**
  - the local AS is prepended;
  - local preference is removed;
  - MED is removed from learned routes;
  - the next hop is set to self.
- **Toward iBGP neighbors:** the next hop is left unchanged, unless `next-hop-self` is set
  or the route is local.
- **IPv6 over an IPv4 session:** the IPv6 next hop is the session's IPv6 address, or
  `next-hop-ipv6`.
- **VPN routes:** the next hop is the local IPv4 address (IPv4-mapped for VPNv6).
- **EVPN routes** keep the VTEP address as their next hop.
- **Well-known communities:**
  - `no-advertise` routes are not sent to anyone.
  - `no-export` and `local-AS` routes are not sent to eBGP neighbors.
  - `graceful-shutdown` sets local preference to 0 on receipt (RFC 8326).

### Communities

| Type | Formats |
|---|---|
| Standard (RFC 1997) | `AA:NN`, a 32-bit number, or a name: `no-export`, `no-advertise`, `local-AS` (also `no-export-subconfed`), `no-peer`, `blackhole`, `graceful-shutdown`, `accept-own`, `llgr-stale`, `no-llgr`, `internet`, … |
| Large (RFC 8092) | `GA:LD1:LD2` |
| Extended (RFC 4360) | `rt ASN:NN` / `rt A.B.C.D:NN` (route target), `soo ...` (site of origin), link bandwidth |

`no neighbor X send-community ...` strips each type separately on output.

### Policy

[policy.go](../policy.go) implements route-maps as FRR does:
- Entries run in sequence order. The first entry that matches decides `permit` or `deny`.
- `on-match next` continues with the next entry after a match; `on-match goto N` jumps to
  entry N.
- `call NAME` runs another route-map; if that denies, the route is denied.

Policy is applied at these points:

| Where | What applies |
|---|---|
| Inbound | The neighbor's prefix-list, then its route-map. A denied route counts as withdrawn. |
| Outbound | The neighbor's prefix-list and route-map, then `send-community` filtering. |
| Origination | The route-map of a `network` or `redistribute` statement. |
| VRF leaking | `import map` and `export map`. |

### Soft reconfiguration and route refresh

- With `neighbor X soft-reconfiguration inbound`, the router stores every route it
  receives from X before policy (Adj-RIB-In).
  - `show ip bgp neighbors X received-routes` lists them.
  - An inbound policy change is re-applied from that store.
- Without it, the router asks the neighbor to resend its routes with ROUTE-REFRESH
  (RFC 2918).
- `clear ip bgp X soft [in|out]` does the same by hand.
- A plain `clear ip bgp X` resets the session.
- Changing only policy in the configuration triggers a soft reset of every session; no
  session goes down.

## OSPFv2

[ospf.go](../ospf.go) and [ospf_pkt.go](../ospf_pkt.go) implement RFC 2328 for one area:

- Interfaces can be broadcast (with DR/BDR election) or point-to-point.
- The full adjacency state machine runs: Hello, database description, LS request,
  update and acknowledgement, with reliable flooding.
- Router (type 1), network (type 2) and AS-external (type 5) LSAs. There are no
  summary LSAs (single area).
- Dijkstra SPF; the routes go into the RIB with distance 110.
- Redistributed routes are originated as type-5 external LSAs. Received E1 and E2
  externals are both handled.
- Passive interfaces are advertised but form no adjacencies.

## IS-IS

[isis.go](../isis.go) implements ISO 10589 / RFC 1195:

- Level 2 only, over point-to-point circuits on Ethernet, with RFC 5303 three-way
  adjacencies.
- Wide metrics (TLV 22/135); IPv6 reachability and interface addresses (TLV 236/232);
  dynamic hostname (TLV 137).
- LSP flooding with SRM/SSN flags, CSNPs and PSNPs, and SPF. Routes enter the RIB with
  distance 115.
- Broadcast circuits (DIS election) are not implemented.
