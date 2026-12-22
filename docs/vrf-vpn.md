# VRFs, MPLS VPNv4/VPNv6 and EVPN type-5

This document explains how VRFs and route leaking work in bgprouter: what each VRF gets,
how routes move between a VRF and the VPN address families, and how they reach the kernel.
The code is in [vrf.go](../vrf.go), [vrf_config.go](../vrf_config.go) and
[vpn_msg.go](../vpn_msg.go), with the netlink side in [dp_linux.go](../dp_linux.go) and
[netlink_msg.go](../netlink_msg.go).

## WireGuard forwarding

An overlay neighbor exchanges VPNv4 or VPNv6 routes over the WireGuard
control interface. An importing VRF needs a `wireguard-overlay` block and
an import target shared by the VPN route and the signed remote site.
The site ID selects a peer on `wg-<vrf>`. Once the selected prefix belongs
to that peer in WireGuard, the VRF FIB installs a device route without a
gateway or label stack. A missing site or unhealthy path removes that
candidate. See [WireGuard mesh](wg-mesh.md) for a working topology.

## What a VRF is here

Each `vrf definition NAME` gets:

- **A Linux VRF device** `NAME`, bound to its own kernel routing table. The router attaches
  interfaces with `vrf forwarding NAME` before assigning configured addresses.
  Attaching a link can drop IPv6 addresses. PPP interfaces join their session
  VRF when pppd creates them on each dial. The device is internal: the CLI and web UI
  neither list it nor let you configure it. Addresses that belong to the VRF itself go on
  a [loopback interface](configuration.md#loopback-interfaces) in it.
- **An unreachable default route in its table**, IPv4 and IPv6, with metric 4278198272
  (`unreachable default metric 4278198272` in `ip route show vrf NAME`), as the kernel's
  VRF documentation recommends. Without it, a lookup that finds nothing in the VRF's
  table goes on to the next `ip rule` (the main table, after the l3mdev rule at 1000),
  and hosts in the VRF reach global destinations. With it, a packet to a destination the
  VRF has no route for is dropped and the sender gets ICMP unreachable. Any default
  route the VRF's RIB installs (static, BGP, `nexthop-vrf default`, a leaked route) has a
  lower metric and wins. The route has protocol `boot`, which the RIB never uses, so the
  RIB neither replaces nor removes it; the router removes it when it removes the VRF
  (unreachable routes have no device, so they would outlive the VRF device). To give a
  VRF a way out to the internet, configure a default route in it, for example
  `ip route vrf NAME 0.0.0.0 0.0.0.0 eth0 203.0.113.1 nexthop-vrf default`.
  On `dataplane vpp`, a VRF is a FIB of its own whose default entry drops, so traffic
  VPP forwards never leaves the VRF either; ports the kernel forwards use the kernel table.
- **Its own RIB.** Its connected routes come only from the VRF's interfaces. The default
  RIB in turn ignores those interfaces.
- **Its own BGP instance**, with the same AS and router ID as the default instance. It
  holds the VRF's `network`/`redistribute` statements and its CE neighbors. A VRF instance
  never listens on its own. It dials out bound to the VRF device (`SO_BINDTODEVICE`), and
  the default instance's listener hands it incoming connections. Accepting in a VRF needs
  `net.ipv4.tcp_l3mdev_accept=1`; the router sets it, or it must come from the container
  runtime when `/proc/sys` is read-only.

| Setting | Default |
|---|---|
| `table` | 1001, 1002, … (in definition order) |
| `mpls label` | 1000, 1001, … (one label per VRF) |
| EVPN RD | `router-id:VNI` |
| EVPN route targets (when none are configured) | `ASN:VNI` (FRR's "auto") |

## WAN, LAN and tunnel interfaces

| Setting | Routing table or link selected |
|---|---|
| `vrf forwarding NAME` on a DHCP WAN | The WAN uses this VRF for its leased IPv4 gateway. |
| `vrf forwarding NAME` on a DHCP LAN | DHCPv4 and DHCPv6 servers bind to the named LAN port in this VRF. |
| `tunnel vrf NAME` on GRE | Outer destination lookup. The tunnel's `vrf forwarding` selects the inner table. |
| `source interface eth0` on a PPPoE client | Discovery and session frames use eth0. The dial interface's `vrf forwarding` selects the PPP routes. |
| `vrf NAME` at the end of a PPPoE server command | All subscriber links and delegated prefix routes on this concentrator use the named VRF. |

Each table selection defaults independently to the global table. See
[GRE](configuration.md#point-to-point-gre), [PPPoE](configuration.md#pppoe)
and [DHCP in VRFs](home-router.md#services-in-vrfs) for examples and limits.

## Address families

| Command | Family | Wire format |
|---|---|---|
| `address-family vpnv4 unicast` | AFI 1 / SAFI 128 | label, RD, IPv4 prefix (RFC 4364, RFC 8277) |
| `address-family vpnv6 unicast` | AFI 2 / SAFI 128 | label, RD, IPv6 prefix (RFC 4659) |
| `address-family l2vpn evpn` | AFI 25 / SAFI 70 | type-5: RD, prefix, gateway IP 0, label = L3VNI (RFC 9136) |

The VPN next hop carries a zero RD. Over an IPv4 session, a VPNv6 next hop is sent
IPv4-mapped (24 bytes). Withdrawals carry the label `0x800000`.

## Route leaking

The leaker runs in its own goroutine. BGP instances call its hooks (`onBest`, `onVPN`)
with their own lock held, so the leaker only queues events from those calls. It then
processes the queue taking one instance's lock at a time, which avoids lock-order
inversion between the default and the VRF instances.

### Export: VRF to VPN

A best path in the VRF can be learned from a CE, or come from a `network` or
`redistribute` statement. When it changes:

1. The VRF's `export map` route-map runs (if configured).
2. If the VRF has an `rd` and export route targets, the path is originated in the default
   instance as a VPNv4/VPNv6 route: `{RD, prefix}`, the VRF label, and the export RTs
   (replacing any RTs it carried).
3. If the VRF has a `vni`, the path is also originated as an EVPN type-5 route. It
   carries the EVPN RD and route targets, label = VNI, encapsulation VXLAN, the router-MAC
   extended community, and the VTEP as next hop.

Paths that were themselves imported into the VRF are never exported again: there is no
transit between PEs. A path a VRF learned from an eBGP neighbor in the VRF is exported
like a local one, which is what an inter-AS option A ASBR relies on; see
[interas.md](interas.md) for VPNs that span two ASes.

### Import: VPN to VRF

A VPN or type-5 best path is a candidate when it was learned from a peer and carries
a route target in the VRF's import list. Type-5 paths additionally need a router MAC and
a VNI. The leaker then:

1. Runs the VRF's `import map` route-map.
2. Adds the path to the VRF's BGP instance as an *imported* path. Imported paths take
   part in best-path selection as internal (iBGP) paths, and are advertised to the VRF's
   CEs like any other best path.
3. Lets the VRF RIB install the result with the BGP administrative distance: 200 when
   the VPN route came from an iBGP neighbor, 20 when it came from an eBGP neighbor
   (inter-AS option B, or a PE in another AS), as on IOS. `distance bgp` changes both.

A live route-map change re-runs both directions for every route (`VRFs.ApplyPolicy`).

VPN routes that carry no route target any local VRF imports are dropped on receipt
(`bgp default route-target filter`, on by default as on IOS), unless the router has VPN
route reflector clients. A router that passes VPN routes on without importing them, such
as an inter-AS option B ASBR, needs `no bgp default route-target filter`. A new import
target asks the neighbors for their routes again (route refresh). See
[mpls-bgp.md](mpls-bgp.md).

### Local route leaking

VRFs on the same router leak routes to each other by route target, without BGP, an `rd`
or MPLS, as on IOS and FRR: VRF B imports the routes of VRF A when one of A's export route
targets (`route-target export` or `both`) is among B's import route targets.

```
vrf definition shared
 route-target export 65000:100
 route-target import 65000:200
vrf definition cust1
 route-target export 65000:200          ! cust1's routes go to shared
 route-target import 65000:100          ! and shared's to cust1
 import map FROM-SHARED                 ! optional: filter and set attributes
```

- What is leaked: every route selected in A's table (connected, static, OSPF, IS-IS, BGP
  from A's CEs, discard routes). Routes A itself imported (VPN, EVPN, WireGuard, or
  leaked from another VRF) are not passed on: each leaked route carries its source VRF
  (the origin-VRF marker), so nothing goes A -> B -> A or A -> B -> C, and `redistribute`
  in both VRFs cannot make a loop (leaked routes are protocol `leak`, which no
  `redistribute` takes).
- How: the route goes into B's RIB as protocol `leak` (`V` in `show ip route vrf B`),
  distance 200, with A's gateway and interface (on-link), so the kernel or VPP forwards it
  straight out of A's interface. A route of B's own for the same prefix wins. When several
  VRFs export a prefix to B, the first by name is used.
- Filters: A's `export map` and B's `import map` run on each route, in that order. A
  route-map deny drops it (from B's RIB and B's BGP alike). The maps see the route's BGP
  attributes when it is in A's BGP table (else origin incomplete and the metric as MED),
  A's export route targets as extended communities, the source protocol
  (`match source-protocol`) and the tag (`match tag`). `set metric` and `set tag` change
  the leaked RIB route; every BGP set clause (`set local-preference`, `set community`,
  `set large-community`, `set extcommunity`, `set comm-list ... delete`, `set as-path
  prepend`, `set origin`, ...) changes the path B's BGP gets.
- Return traffic needs the reverse leak (B's routes in A), as in the example.
- Changes follow A's table at once (within about 200 ms) and every 2 seconds. Removing the
  route targets, or a VRF, takes the leaked routes away.
- Before this, route targets on a VRF without `rd` or `vni` had no effect. Two VRFs that
  share a route target now leak, also when they export to BGP VPN as well: that is what
  IOS does.
- BGP: as on IOS and FRR, a leaked route that is in A's BGP table (learned from A's
  neighbors, or originated by A's `redistribute PROTO` or `network` statements) is
  imported into B's BGP as a path with A's attributes: AS path, origin, MED, local
  preference, standard, extended and large communities, plus A's export route targets,
  then changed by the maps. B advertises it to its neighbors like any other path (our AS
  in front for eBGP, next hop self), and, if B has an `rd`, to VPN peers with B's route
  targets. The path takes part in B's best-path selection as an internal path: a better
  path of B's own (eBGP, shorter AS path, higher local preference) wins, and then the
  RIB keeps B's own route. The path adds no BGP route to B's RIB: the `leak` route
  forwards it, through A's next hop. A leaked connected or static route that A's BGP does
  not have stays out of B's BGP; `show ip route vrf B` lists both kinds as `V`.
- Changes follow: next hop changes and withdrawals through A's table, attribute-only
  changes (a new community) through A's BGP best-path changes, both within about 200 ms.
- Overlapping address spaces: a prefix B has itself is never replaced by the leaked one
  in B's RIB (B's route has a lower distance) and competes with it in B's BGP by the
  usual rules. Prefixes that only some VRFs have may overlap freely.
- The global table does not take part: use a static route with `nexthop-vrf`
  ([configuration.md](configuration.md#static-routes)) for that.

A static `nexthop-vrf` route carries one direction only. Traffic from VRF A through an
uplink in VRF B needs a route in B back to A's subnet, also when it is translated: the
answer is looked up in B with the inside address already restored. NAT with `vrf A` on the
statement routes its answers itself. See
[An uplink in a VRF of its own](nat.md#an-uplink-in-a-vrf-of-its-own). The interface of such
a route is a port of the other VRF, or the other VRF's device
(`ip route vrf B 192.0.2.0 255.255.255.0 A nexthop-vrf A`), which looks the packet up again
in A's table. Prefer the port when zones are in use: behind the device, the zone firewall
and forward rules see the device A as the output interface, not the port.

#### The router's own addresses

A leaked or `nexthop-vrf` route covers the router's own address on that port too, and that
address is local in A's table only. Sent out of the port like the rest of the subnet, the
packet would never arrive: the router would ask for itself with ARP. So for each address of
A that B routes out of a port of A, the router adds a host route through A's device
to B's table: protocol `local`, `L` in `show ip route vrf B`. This is how traffic the router
itself sends from A through an uplink in B (a ping with `source`, DNS, NTP, BGP) gets its
answers, with NAT and without. The routes follow the addresses and the routes they stand
on within about two seconds, are not leaked or redistributed, and an address that B has
itself, or a more specific route in B to somewhere else, takes precedence. On VPP they are
forwarded by the kernel, like everything that ends in the router.

With a firewall configured (any `firewall`, zone or NAT setting), **only answers may take
these routes**: new connections from B to the router's address in A are dropped in the
table `inet bgprouter_own`, which counts them. Otherwise they would pass the input rules
meant for the hosts on A's port, because after the second lookup the kernel names that
port as the input interface. If nftables refuses the table, the routes are not installed
and the log says so. Without a firewall, B reaches the address like any other in the
subnet. Services bound to a VRF are then reachable from B through it: do not leak the
subnet, or use an access class, where that is not wanted.

`show vrf leaks [VRF]` lists each direction (route targets, maps) and every leaked
route with its source VRF, next hop, metric, tag and, for routes B's BGP got, the AS
path. `show ip route vrf B` writes `(vrf A)` after a leaked route's interface,
`show bgp vrf B` writes the next hop of a leaked path as `NEXTHOP@A`, and
`show bgp vrf B PREFIX` says `Imported from vrf A`. The API is `GET /api/vrf-leak` and
`GET /api/vrf-leak/routes[?vrf=B]`.

## Forwarding

### EVPN type-5 (symmetric IRB)

Per VRF, the router creates an L3VNI bridge `l3br<VNI>` (its MAC is the router MAC) and a
VXLAN device `l3vx<VNI>`, with learning off. Both are enslaved to the VRF. For each
imported prefix:

```
ip route add PREFIX via VTEP dev l3br<VNI> onlink vrf NAME                (IPv4)
ip -6 route add PREFIX via ::ffff:VTEP dev l3br<VNI> onlink vrf NAME      (IPv6)
ip neigh add VTEP and ::ffff:VTEP lladdr REMOTE-RMAC dev l3br<VNI> nud permanent
bridge fdb add REMOTE-RMAC dev l3vx<VNI> dst VTEP
```

IPv6 routes cannot use `RTA_VIA` with an IPv4 address, so the IPv4-mapped gateway is used,
as FRR does. Neighbor and FDB entries are reference-counted per (VRF, VTEP, router MAC).

### MPLS VPN

An imported VPN route becomes `PREFIX encap mpls [TRANSPORT/]VPN via NEXT-HOP` in the VRF
table. The next hop toward the remote PE is resolved through the default table:

- to a neighboring PE, only the VPN label is pushed;
- across a core, the LDP transport label toward the PE is pushed above it (see
  [mpls.md](mpls.md)). With several equal paths, each gets its own transport label;
- through a BGP labeled unicast route to the PE (inter-AS option C), the LU label is
  pushed between the transport label and the VPN label;
- with LDP running but no label switched path to the PE, the route is not installed.

Incoming packets are handled by a per-VRF label entry, "pop and look up in the VRF". The
VRF's routes are reprogrammed when the default table or the LDP labels change.

This needs kernel MPLS (`CONFIG_MPLS_ROUTING`, `/proc/sys/net/mpls/platform_labels`). When
it is missing:
- the router logs one warning;
- a VRF started before kernel MPLS was available programs its routes once it is;
- VPN routes are still exchanged and shown in the VRF RIB (`show ip route vrf NAME`), but
  are not programmed;
- in the RIB they stay without the `*` (FIB) flag.

## Inspecting

```
show vrf [detail]
show ip route vrf NAME              show ipv6 route vrf NAME
show ip bgp vrf NAME [PREFIX]       show bgp vrf NAME summary
show bgp ipv4 vpn                   show bgp ipv6 vpn         show bgp l2vpn evpn
```

The API exposes the same data: `GET /api/vrfs`, plus `?vrf=NAME` on `/api/rib`,
`/api/routes` and `/api/bgp/*`.

## Lab coverage

[lab/verify.sh](../lab/verify.sh) checks the following.

**VRF `red`** (EVPN type-5, against `frr-evpn`):
- route exchange in both directions, IPv4 and IPv6;
- kernel routes and router-MAC neighbor entries;
- isolation from the default table;
- the IPv4 and IPv6 unreachable defaults in the VRF table, lookups that stop in the VRF
  (`ip route get ... vrf red` fails), and `host3` getting ICMP unreachable for an address
  only the main table has;
- ping and ping6 between `host3` and `host4`.

**VRF `blue`** (MPLS VPN, against `frr-bgp`):
- VPNv4/VPNv6 exchange with RDs and labels;
- import into the VRF on both sides;
- route-target separation between the VRFs.

MPLS forwarding, including VPNs over LDP, is covered by [lab/mpls](../lab/mpls/run.sh).

Not covered by the labs:
- BGP sessions with CEs inside a VRF. The unit tests cover leaking with CE paths, but not the VRF-bound TCP session itself.

## Route Target Constraints

RFC 4684 membership uses AFI 1 and SAFI 132. Each imported VRF route target generates one membership with the local ASN, shared until the last VRF stops importing it. These routes stay in BGP. For peers negotiating rtfilter, VPNv4 and VPNv6 export starts empty. An exact target or target prefix from that peer permits matching routes after outbound policy. A default membership requests all routes. Withdrawals recheck the remaining ranges. Receivers track interests even on non-winning paths. The filter does not cover EVPN. Sessions without negotiated RTC retain normal VPN export.

The sender groups membership changes within an UPDATE before scanning the VPN table. Large sets of individual updates can still require multiple scans. Configure the RT family on every required reflector hop or request the default membership explicitly.
