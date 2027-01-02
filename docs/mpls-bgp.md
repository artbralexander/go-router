# MPLS with BGP labels: inter-AS VPNs and BGP-only MPLS

BGP can distribute labels itself: VPNv4/VPNv6 routes carry a VPN label (RFC 4364), and
labeled unicast (BGP-LU, SAFI 4, [RFC 8277](https://www.rfc-editor.org/rfc/rfc8277)) carries
a label for an IPv4 or IPv6 prefix. With them, MPLS works without LDP and without an IGP,
and VPNs span autonomous systems ([RFC 4364 section 10](https://www.rfc-editor.org/rfc/rfc4364#section-10)).
bgprouter behaves as Cisco IOS XE does. The code is in [bgp_labels.go](../bgp_labels.go)
(BGP's labels, the route-target filter), [mpls_bgp.go](../mpls_bgp.go) (the kernel, the
interfaces, the label table entries) and [label_alloc.go](../label_alloc.go) (the label space).
LDP is described in [mpls.md](mpls.md), VRFs and VPN routes in [vrf-vpn.md](vrf-vpn.md).

## What the router does

- **Kernel MPLS without LDP.** The kernel forwards labelled packets whenever BGP uses
  labels: a VRF with an `rd`, a neighbor active in VPNv4 or VPNv6, or a neighbor with
  `send-label`; or when `mpls bgp forwarding` or any `mpls` command is configured. The
  `mpls-kernel` unit loads `mpls_router`/`mpls_iptunnel`, sets `platform_labels` and opens
  the label table. LDP, BGP and the VRFs share it through the one writer in
  [mpls_fwd.go](../mpls_fwd.go), so every forwarding backend (kernel, eBPF, VPP) gets every
  label.
- **Interfaces accept labelled packets** (`net.mpls.conf.IF.input`) when they have `mpls ip`
  (LDP), `mpls bgp forwarding`, or lead to a **directly connected** BGP neighbor that is
  active in VPNv4/VPNv6 or has `send-label`. IOS turns `mpls bgp forwarding` on by itself
  for such eBGP neighbors; bgprouter does it for directly connected iBGP neighbors too. The
  neighbor's interface is found from the configured addresses and, for interfaces
  addressed by DHCP, from the connected routes (checked on every RIB change and every
  10 s). A multihop neighbor (`ebgp-multihop` above 1) needs `mpls bgp forwarding` on the
  interfaces its labelled packets arrive on, or `mpls ip`.
- **VRFs follow the kernel.** A VRF started before MPLS was available installs its VPN label
  and its VPN routes as soon as it is, without a restart. A VPN route that cannot be
  installed is logged once per reason (`VPN routes are not installed: ...`): a warning when
  the kernel has no MPLS, at info level while there is no path to the next hop yet, which
  is normal while the IGP, LDP or labeled unicast converges.
- **Labels for routes passed on (option B, BGP-LU transit).** A VPNv4/VPNv6 or labeled
  unicast route learned from a neighbor and advertised with this router as next hop (eBGP,
  where next-hop-self is the default, or iBGP with `next-hop-self`) gets a label of this
  router, per prefix (per RD for VPN routes). The label table swaps it for the label the
  route was received with, toward the next hop it was received from; implicit null, or a
  route received without a label, pops. When that next hop is not directly connected, the
  transport labels toward it are pushed too (LDP, or a labeled unicast route). Advertising
  the received label instead, as before, handed the neighbor a label only the previous hop
  knows, and the traffic was dropped.
- **Labels from an index.** With `segment-routing mpls` in the address family, a labeled unicast
  route that carries a label index gets the label of the segment routing global block instead of
  a dynamic one: [BGP prefix SIDs](segment-routing.md#bgp-prefix-sids).
- **Labels kept.** iBGP without `next-hop-self` and eBGP with `neighbor X next-hop-unchanged`
  (option C between route reflectors) pass the received label and next hop on unchanged.
  A route a VRF exports carries the VRF's label. A route this router originates in labeled
  unicast (`network`, `redistribute`) carries implicit null (`send-label explicit-null`:
  label 0 or 2) when its prefix is the router's own (connected); when the RIB forwards the
  prefix to another router (an IGP or static route, such as the PE loopback an option C
  ASBR names in `network`), it gets a label of this router that swaps to the label toward
  that prefix (LDP) or pops, as on IOS. BGP asks the RIB again on every change, so a route
  originated before the IGP had the prefix is advertised again with its label.
- **Lifetime.** A label is allocated the first time the route is advertised with next hop
  self, and freed when no neighbor gets it that way any more (withdrawn, denied by
  outbound policy, the neighbor's session ended) or the best path is gone or local. The
  label table entry follows, and so does a new best path or a changed route to its next
  hop.
- **Route-target filter** (`bgp default route-target filter`, on by default as on IOS):
  received VPN routes whose route targets no local VRF imports are dropped, unless the
  router has VPN route reflector clients. An inter-AS option B ASBR without VRFs needs
  `no bgp default route-target filter`. When a VRF imports a new route target, or the
  filter is relaxed, the router asks the VPN neighbors for their routes again (route
  refresh, or the stored routes with `soft-reconfiguration inbound`); when an import goes,
  the routes no VRF wants are dropped. Extended communities pass through unchanged.
- **Next hops through labeled unicast (option C).** A VPN next hop, or a swap's next hop,
  whose longest match is a BGP labeled unicast route is reached through that route: the
  transport toward the LU route's next hop (none when connected, the LDP label otherwise),
  then the LU label, then the VPN label.
- **6PE-style IPv6 LU.** IPv6 labeled unicast over an IPv4 session carries this router's
  IPv4 address IPv4-mapped (`::ffff:a.b.c.d`) as next hop, as IOS does; VPNv6 over an IPv4
  session already did.

## The label space

LDP, BGP, the VRFs, L2VPN and [segment routing](segment-routing.md) take labels from one space with an owner per label (`ldp`,
`bgp-vpn`, `bgp-lu`, `vrf:NAME`, `l2vpn`, `sr-global`, `sr-local`, `sr-adj`), so they never collide. Dynamic labels come from
`mpls label range` (default 16-1048575); a VRF's label is the configured number.
`show mpls label table` lists every label and its owner.

Labels that a crashed process left in the kernel's table stay for three minutes, or for
`bgp graceful-restart select-defer-time` plus 10 seconds if that is longer, because neighbors
that keep its routes still send them; those that nobody has written again are deleted then
(log: `labels of an earlier process deleted`).

## Choosing which prefixes get labels

- Labels are allocated only for routes actually advertised to a labelled neighbor with
  next hop self, after outbound policy: an outbound `route-map` or `prefix-list` on the
  `send-label` neighbor limits both what is sent and what gets a label. A full Internet
  table sent to an LU neighbor would get a label per prefix: filter it.
- `set mpls-label` in a route-map (IOS): when the neighbor's outbound route-map has the
  clause, only the routes it sets it on are sent to that labeled unicast neighbor. When a
  `network` or `redistribute` route-map of the instance has it, only the local routes it
  set it on are sent to labeled unicast neighbors.

## The three inter-AS options

**Option A** (back-to-back VRFs): each ASBR has the VRFs, with one eBGP session per VRF
(`address-family ipv4 vrf NAME`, `neighbor ... remote-as`) over a subinterface. Unlabelled
IP crosses the boundary; nothing in this document is needed.

**Option B** (ASBRs exchange VPN routes):

```
interface eth2                       ! toward the other AS's ASBR (automatic when directly connected)
 ip address 192.0.2.1 255.255.255.0
 mpls bgp forwarding
!
router bgp 64500
 no bgp default route-target filter  ! an ASBR without VRFs keeps every VPN route
 neighbor 192.0.2.2 remote-as 64501  ! ASBR of the other AS
 neighbor 10.255.0.2 remote-as 64500 ! PE or route reflector of this AS
 neighbor 10.255.0.2 update-source Loopback0
 address-family vpnv4 unicast
  neighbor 192.0.2.2 activate
  neighbor 10.255.0.2 activate
  neighbor 10.255.0.2 next-hop-self  ! the PEs reach the other AS through this ASBR
 exit-address-family
```

**Option C** (PEs or route reflectors exchange VPN routes over a multihop eBGP session;
the ASBRs carry only labelled PE loopbacks):

```
! ASBR
router bgp 64500
 neighbor 192.0.2.2 remote-as 64501
 address-family ipv4 unicast
  neighbor 192.0.2.2 send-label
  network 10.255.0.1 mask 255.255.255.255  ! the PE loopbacks (or redistribute)
 exit-address-family
! PE or route reflector
router bgp 64500
 neighbor 10.255.1.1 remote-as 64501
 neighbor 10.255.1.1 ebgp-multihop 255
 neighbor 10.255.1.1 update-source Loopback0
 address-family vpnv4 unicast
  neighbor 10.255.1.1 activate
  neighbor 10.255.1.1 next-hop-unchanged    ! between route reflectors
 exit-address-family
```

## BGP-only MPLS

No IGP and no LDP: every router runs eBGP labeled unicast with its neighbors on the links
(`send-label`), advertises its loopback (`network`), and passes routes on with next hop
self, so each hop swaps labels. VPNv4/VPNv6 run between the PEs' loopbacks over multihop
eBGP (or iBGP) and resolve their next hops through the labeled unicast routes.

## Verifying

```
show mpls forwarding-table             ! BGP's labels: "RD:prefix" or the prefix, swap or Pop Label
show mpls interfaces                   ! the BGP column: labelled packets accepted from BGP
show mpls label table                  ! every label and its owner
show bgp vpnv4 unicast all labels      ! In (ours) / Out (received) per route distinguisher
show bgp ipv4 unicast labels
show ip route vrf NAME                 ! the label stack of each VPN route
```

A BGP label the kernel does not have is listed under the table with the reason (no kernel
MPLS, no path to the next hop). The first line of `show mpls forwarding-table` says when
the kernel forwards no MPLS at all.

## Lab

`bash lab/mpls-bgp/run.sh`, run in the worktree's private Docker daemon, boots the VM image
under QEMU with FRR in network namespaces, without any IGP or LDP: bgprouter is an
option B ASBR between two FRR PEs (VPNv4, its own swap labels, its own VRF), a BGP-only
labeled unicast hop between two more FRR PEs, and an option C PE (multihop VPNv4 whose next
hop resolves through labeled unicast). tcpdump checks the labels on the wire; the
route-target filter, route refresh and the release of a withdrawn route's label are tested
too. It takes about 15 minutes without KVM.

## Limits

- `next-hop-self`, `next-hop-unchanged`, `route-map`, `prefix-list` given inside an address
  family apply to the neighbor in every family (they are written under `router bgp`).
- A labeled unicast route whose own next hop is reached only through another BGP route is
  not selected (a labelled packet needs a labelled or IGP path, see [routing](routing.md#next-hop-resolution)):
  hierarchical LU over LU is not supported; use next-hop-self on each LU hop.
- Labels are per prefix; per-VRF or per-next-hop allocation modes are not offered.
- A VRF instance's own BGP neighbors (CE side) with `send-label` get implicit null only.
- The Docker lab's WSL2 kernel has no MPLS: there the label table is computed and shown
  with `not installed: no kernel MPLS table`. Forwarding is tested in the VM labs.
