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
  See [joining and leaving a VRF](#joining-and-leaving-a-vrf). PPP interfaces join their session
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
  holds the VRF's `network`/`redistribute` statements and its CE neighbors. It
  listens on the default instance's address and port (`bgp listen`) and dials out, both
  bound to the VRF device (`SO_BINDTODEVICE`), so neighbors in different VRFs may have the
  same address, each with its own MD5 or TCP-AO key
  ([session protection](routing.md#session-protection)). A connection in a VRF that
  has no neighbor with its address goes to the default instance's configured neighbor, if
  that has no key: it may be reached through the VRF (`nexthop-vrf`).
  Its `redistribute` takes `connected`, `static`
  and the VRF's own `ospf`, `ospf6` and `isis`.
- **Its own OSPF, OSPFv3 and IS-IS instances**, when configured: see
  [IGP instances in a VRF](#igp-instances-in-a-vrf).

| Setting | Default |
|---|---|
| `table` | 1001, 1002, … ([below](#table-numbers)) |
| `mpls label` | 1000, 1001, … (one label per VRF, [below](#table-numbers)) |
| EVPN RD | `router-id:VNI` |
| EVPN route targets (when none are configured) | `ASN:VNI` (FRR's "auto") |

### Table numbers

A VRF without `table N` and `mpls label N` gets both from the router: table 1001 and label
1000, 1002 and 1001, and so on. The table is more than the place of the VRF's routes. It is
also the conntrack zone and part of the packet mark of [NAT](nat.md#inside-hosts-in-vrfs),
and what policy routing (`set vrf`), multi-WAN, LISP and the WireGuard mesh look up. All of
them read one number, which belongs to the VRF and not to its place in the configuration:

- When the router starts from nothing, VRFs are numbered in the order of their definitions.
- **A VRF keeps its number while the router runs**, whatever happens to the VRFs before it:
  removal, another order, `configure replace`, a rollback. So `show running-config` and the
  position do not tell the table. `show vrf detail` and `ip -d link show type vrf` do.
- A new VRF gets a number that no other VRF has had since the router booted. Otherwise it would take over
  the conntrack zone of a VRF that is gone. A VRF that is defined again gets its old number.
- **`table N` and `mpls label N` win.** When N is what the router had chosen for another VRF,
  that VRF moves to a free number. It is restarted for that: its device is made again, and its
  sessions and NAT connections start anew.
- The numbers survive a restart, a crash and an upgrade of the daemon, in
  `/run/bgprouter/api.sock.vrfs` (next to the API socket; the file counts only for the same
  boot and network namespace). Without it the router reads the tables of the VRF devices in the
  kernel. After a reboot of the machine the numbering starts again in the order of the
  definitions.

Type `table N` where something outside the router depends on the number: your own `ip rule`,
a script, or the other router of a pair with
[conntrack synchronisation](ha.md), which must use the same tables.

How it works is described in [vrf_number.go](../vrf_number.go).

### Joining and leaving a VRF

`vrf forwarding NAME`, `no vrf forwarding`, a move to another VRF, the deletion of the VRF
and a rollback of any of them leave the kernel as a boot of the resulting configuration
would: the interface's master, its IPv4, IPv6 and link-local addresses, and its connected
routes. The link goes down and up for a moment, which Linux does on every such change.

- The router compares with the kernel, not only with the previous configuration. An
  interface configured without a VRF that is found in one of the router's VRFs is taken
  out with the next change, whatever that change is, and one that is missing from its VRF
  is put back. `show logging` has `configuration change unit=interfaces action=resync
  reason="eth1 is still in VRF red in the kernel"`.
- An interface that something else enslaved is left alone when it has no `vrf forwarding`:
  a port of a bridge or bond, or a member of a VRF device the router does not run. So is a
  VRF member that the configuration has never mentioned.
- An interface that is `shutdown` changes VRF without being brought up.
- On `dataplane vpp` this applies to the ports' Linux mirrors; VPP's own table for the port
  changes with it.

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

## BFD in VRFs

`neighbor X bfd` under `address-family ipv4|ipv6 vrf NAME`, `ip route vrf NAME ... bfd` and
`peer X vrf NAME` under `bfd` run their sessions in the VRF. VRFs with overlapping addresses
do not disturb each other: the VRF a packet arrived in decides which session gets it.
`show bfd peers` names the VRF. See [routing.md](routing.md#bfd).

```
vrf definition red
interface eth1
 vrf forwarding red
 ip address 192.0.2.1 255.255.255.0
router bgp 65000
 address-family ipv4 vrf red
  neighbor 192.0.2.2 remote-as 65001
  neighbor 192.0.2.2 update-source eth1
  neighbor 192.0.2.2 bfd
  neighbor 192.0.2.2 activate
```

## Address families

| Command | Family | Wire format |
|---|---|---|
| `address-family vpnv4 unicast` | AFI 1 / SAFI 128 | label, RD, IPv4 prefix (RFC 4364, RFC 8277) |
| `address-family vpnv6 unicast` | AFI 2 / SAFI 128 | label, RD, IPv6 prefix (RFC 4659) |
| `address-family l2vpn evpn` | AFI 25 / SAFI 70 | type-5: RD, prefix, [gateway IP](#a-gateway-address-in-type-5-routes) (default 0), label = L3VNI (RFC 9136) |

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

`show bgp vpnv4 unicast all neighbors X advertised-routes` (and `vpnv6`) lists what a
neighbor was sent, with label and route targets. A new route of a VRF is sent at once, but
a PE that imports none of its route targets drops it on receipt, without telling us; it
asks for the routes again (route refresh) when its own import list changes. Changing the
VRF's route targets here withdraws its routes and sends them with the new targets, which
is why a route may appear at the neighbor only then.

When a VRF is removed or restarted, every route it exported is withdrawn, from a record of
what was exported: the VRF's BGP table may already have lost a route whose withdrawal the
leaker had not processed.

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

- What is leaked: the routes selected in A's table (connected, OSPF, IS-IS, BGP from A's
  CEs, and static ones as the next point says). Routes A itself imported (VPN, EVPN, WireGuard, or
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
- **Static routes stay in their VRF unless something says otherwise**, as on IOS, where route
  targets act on the VRF's BGP table. A static route of A is leaked when A's BGP has it
  (`redistribute static`, if need be with a route-map, or `network`, in `address-family
  ipv4|ipv6 vrf A`), or with `export static` in `vrf definition A`, which leaks all of them
  and needs no BGP. Where the choice matters, the running configuration shows
  `no export static`, and `show vrf leaks` counts the routes that were held back. Up to
  0.12.0 every static route was leaked; a configuration saved by such a release is loaded
  with `export static` ([upgrades.md](upgrades.md#static-routes-leaked-between-vrfs)).
- **Be careful with a default route** that does leak. An importer without a default of its own
  then sends everything it has no route for through A. A default of B's own stays in use:
  static, eBGP, an IGP's, or a [PPPoE client's](home-router.md#pppoe) (distance 19). A DHCP
  default (distance 254) does not: the leaked one, distance 200, displaces it. On IOS a
  default needs `default-information originate` besides `redistribute static`; here
  `redistribute static` takes it along. To keep it out, set an import map (enter it before the
  route target; on the exporting side `export map` does the same for every importer):

  ```
  ip prefix-list DEFAULT seq 5 permit 0.0.0.0/0
  ipv6 prefix-list DEFAULT6 seq 5 permit ::/0
  route-map NO-DEFAULT deny 10
   match ip address prefix-list DEFAULT
  route-map NO-DEFAULT deny 20
   match ipv6 address prefix-list DEFAULT6
  route-map NO-DEFAULT permit 30
  vrf definition WAN
   import map NO-DEFAULT
   route-target import 65000:200
  ```
- A PPPoE client's default route is not leaked.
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

### Static routes into another table

`ip route vrf RED 192.0.2.0 255.255.255.0 192.0.2.254 nexthop-vrf default` looks its next hop
up in the global table only, through any protocol there including BGP
([rules](routing.md#next-hop-resolution)): BGP to its next hop, that through OSPF to a
gateway and interface, which is what VRF RED's table gets (on-link), in the kernel and in
VPP. A change at any step is taken up at once. If the global table has no way to the next
hop, the route is not used. RED's own routes, its default route included, are never used in
its place.

Over an MPLS core the labels toward the BGP next hop are pushed as for the global table's
own BGP routes. Two tables may have static routes into each other; a route is never resolved
through one that itself leads back to it, so they stop working together when the last real
route below them goes.

A static `nexthop-vrf` route carries one direction only. Traffic from VRF A through an
uplink in VRF B needs a route in B back to A's subnet, also when it is translated: the
answer is looked up in B with the inside address already restored. NAT with `vrf A` on the
statement routes its answers itself. See
[An uplink in a VRF of its own](nat.md#an-uplink-in-a-vrf-of-its-own). The interface of such
a route is a port of the other VRF, or the other VRF's device
(`ip route vrf B 192.0.2.0 255.255.255.0 A nexthop-vrf A`), which looks the packet up again
in A's table. Prefer the port when zones are in use: behind the device, the zone firewall
and forward rules see the device A as the output interface, not the port.

### The router's own addresses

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

In a VRF's kernel table every IPv4 host route the router writes has metric 1, so that an
address of the VRF itself (metric 0) is found first and is known as the router's own at once.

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

Besides the ways below, VPNv4 and VPNv6 routes can be carried over IPv6 without labels:
see [srv6.md](srv6.md).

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

Type 2 routes with an IP address and the L3VNI as second label add a /32 or /128 for the host
in the same way, when the VRF has an interface in a VNI that learns addresses, or `evpn
host-routes` ([evpn-irb.md](evpn-irb.md)). A host on this VTEP's own ports gets none.

#### A gateway address in type 5 routes

A route whose next hop in the VRF is a machine in a VNI (a virtual router that may move) can name
that machine in its type 5 route, as RFC 9136's gateway IP overlay index. A VTEP that resolves it
sends to the VTEP the machine is behind now, not to the one that has the route:

```
router bgp 65001
 address-family ipv4 vrf red
  redistribute static
  export-gateway-ip                      ! sending; also in "ipv6 vrf NAME"
 address-family l2vpn evpn
  neighbor 10.91.4.1 activate
  enable-resolve-overlay-index           ! receiving, for all VRFs
```

Both are off by default and change in place.

- **Sending.** The route gets a gateway when it has one next hop of its own address family, inside a
  subnet of a VNI whose hosts are advertised (an anycast gateway or `ip local-learning enable`),
  and the next hop is not this router. The VNI and the router MAC stay in the route, so a VTEP that
  does not resolve gateways uses it as before. Routes with several next hops, and routes sent over
  MPLS, go without one.
- **Receiving.** The route's next hop is the gateway, resolved in the VRF's table: the host route
  (type 2) of the gateway leads to its VTEP, a gateway on this router's own ports is reached
  directly, and otherwise the gateway's subnet decides. When the gateway moves, only its host route
  changes and the prefixes follow. The VRF needs the host routes, so an interface in the VNI or
  `evpn host-routes`; without them it sends to the VTEP that advertises the subnet.
- A gateway that nothing leads to makes the route unusable until something does.
- Without `enable-resolve-overlay-index` a route with a gateway and a VNI is used through its
  VNI. One without a VNI has only its gateway, and is always resolved.
- Several VTEPs that advertise the prefix with the same gateway are one path; different gateways
  are equal-cost paths.
- A route with an ESI and a gateway, or with a multicast or link-local gateway, is treated as
  withdrawn, as the RFC asks.
- Routes resolved through a gateway are not leaked to other VRFs.

`show bgp l2vpn evpn` prints `GW:ADDRESS` with the route, and `show ip bgp vrf NAME PREFIX`
the line `Gateway in the VRF`. JSON: `export_gateway_ip` in `af_options` of the VRF's
BGP, `resolve_overlay_index` in `af_options.evpn` of `bgp`. FRR calls the two `advertise ipv4 unicast
gateway-ip` and `enable-resolve-overlay-index`. In our lab FRR 10.2.1 accepts a gateway in a route with
a VNI, but goes on using the VNI. FRR 10.2.1 between two VTEPs (a spine or route reflector)
passes the route on **without** its gateway, whatever its own settings: use sessions between the VTEPs, or a
route reflector that keeps it. NX-OS has `export-gateway-ip`.

### Border gateways

A VRF takes routes from EVPN and from VPNv4/VPNv6, and gives neither back: a VTEP or PE is the end
of the network, not a way through it. A **border gateway** joins two domains: two VXLAN fabrics, or a
VXLAN fabric and an MPLS VPN (RFC 10039). It sends the routes that a VRF took from one domain to the
other as its own, with its next hop, RD, and VNI and router MAC or label. Each domain only needs a way
to the gateway, not to the VTEPs and PEs behind it, and packets are routed in the VRF from one tunnel into
the other.

```
vrf definition red
 rd 65001:11
 route-target both 65001:1
 vni 5000
!
router bgp 65001
 neighbor 10.0.0.1 remote-as 65001          ! a leaf or route reflector of our fabric
 neighbor 192.0.2.2 remote-as 65002         ! the gateway or spine of another fabric
 neighbor 10.0.1.1 remote-as 65001          ! a PE or route reflector of the MPLS VPN
 address-family l2vpn evpn
  neighbor 10.0.0.1 activate
  neighbor 192.0.2.2 activate
  neighbor 192.0.2.2 peer-type fabric-external
  import vpnv4 unicast re-originate         ! MPLS VPN -> EVPN (vpnv6: IPv6)
  domain identifier 65001:1                 ! our fabric
  domain identifier 65001:2 remote          ! the fabrics behind fabric-external neighbors
 address-family vpnv4
  neighbor 10.0.1.1 activate
  import l2vpn evpn re-originate            ! EVPN -> MPLS VPN
  domain identifier 65001:3
```

Nothing of this is on by default, and it changes in place. The names are those of IOS XE (`import ...
re-originate`) and NX-OS (`peer-type fabric-external`).

- **Between fabrics** `peer-type fabric-external` is all that is needed; it can be set on a peer group. EVPN
  routes are then not passed on between a neighbor of our fabric and an external one: they get the type 5
  routes of the VRFs from this router. Only layer 3 crosses. An external neighbor gets no MAC, multicast
  or segment routes, and those it sends are ignored, unless a VNI is
  [joined to one of the other fabric at layer 2](evpn-multisite.md#two-vxlan-fabrics): then it gets the routes of that VNI.
- **Host routes** of our fabric that the VRF has ([evpn-irb.md](evpn-irb.md)) are sent on as /32 and /128
  prefixes. To send only the subnets, filter them with the VRF's export map or an outbound route-map.
- **Between EVPN and MPLS VPN** the VRF needs an `rd`, and kernel MPLS ([mpls-bgp.md](mpls-bgp.md)).
- The two sides use the VRF's route targets and its L3VNI. If the domains have different route
  targets, import and export both. If the other fabric has another L3VNI, give the VRF
  [a second one](#another-l3vni-in-the-other-fabric).
- The VRF's import and export maps apply to what is sent on, in this order.

**Two gateways need domain identifiers.** Each gateway hears the other's routes from the far side, and
would send them back into the domain they came from. The D-PATH attribute lists the domains a route has left:

- a gateway puts the identifier of the domain it took the route from in front. All gateways of a domain
  use the same one, and different domains have different ones (vpnv4 and vpnv6 may share theirs);
- a route with one of the gateway's own identifiers in it is not sent on. It can still be used, for example
  through the other gateway when the link to a fabric fails;
- in a VRF, after the local preference, the path with fewer domains is better, so an original wins over its echo.
  Without the attribute the number is 0, and nothing changes for VRFs that never see it.

Without identifiers there is only BGP's AS path to stop such a loop, which does nothing between iBGP
neighbors. `show ip bgp vrf NAME PREFIX` prints `Domain path: 65001:2 (EVPN)`, and `best (Domain Path)` where it
decided. JSON: `import_l2vpn_evpn`, `import_vpnv4`, `import_vpnv6`, `domain_identifier` and
`domain_identifier_remote` in `af_options` of `bgp`, `peer_type` in `af_options.evpn` of a neighbor.

D-PATH belongs to EVPN and VPN routes: it is never sent with others, and a malformed one, or one
on a unicast route, makes the routes count as withdrawn. Routers that do not know the attribute, FRR 10.2.1 for example, pass
it on unchanged.

Not supported: `route-target ... stitching` in a VRF, whose place `route-target ... fabric-external` takes here.
VNIs that reach into another fabric at layer 2 are in [evpn-multisite.md](evpn-multisite.md#two-vxlan-fabrics). The lab is `bash lab/evpngw/verify.sh`.

#### Another L3VNI in the other fabric

Two fabrics that were built apart seldom number a VRF alike. The gateway's VRF can have two L3VNIs: that of our
fabric, and that of the fabrics behind the `fabric-external` neighbors.

```
vrf definition red
 rd 65001:11
 vni 5000                                       ! our fabric
 route-target both 65001:5000
 vni 6000 fabric-external                       ! the other fabric
 route-target both 65002:6000 fabric-external   ! and its route targets; also import, export
 evpn host-routes                               ! take the hosts' addresses in type 2 routes, too
```

The rest is as above: `peer-type fabric-external` says who is on the other side, and the domain identifiers
stop loops.

- **Routes** go to our fabric with the VNI, route distinguisher and route targets of the plain lines, and to
  `fabric-external` neighbors with those of the `fabric-external` lines. That includes the VRF's own networks and what comes
  from an MPLS VPN. The router MAC is the same on both sides. The second route distinguisher is
  `ROUTER-ID:VNI` (the VNI modulo 65536): the two are different routes to BGP. A VRF of this router that has the same one
  already is an error.
- **Packets** that arrive with either VNI are routed in the VRF's one table. They leave with the VNI of the route
  they follow, whichever neighbor it came from. A route with a VNI that the VRF does not have is not used.
- **Route targets:** with any `route-target ... fabric-external` line, those lines alone count for
  `fabric-external` neighbors. Without one, the VRF's route targets count for both sides, and when it has none at all,
  `ASN:VNI` with this router's AS number and the second VNI.
- **Host routes:** with `evpn host-routes` (or an interface in a VNI that learns addresses) the VRF also takes type 2 routes with an IP
  address and the second VNI from `fabric-external` neighbors, for the case that they are the other fabric's leaves. They
  become /32 and /128 routes of the VRF, and go to our fabric as prefix routes. Nothing of them is
  bridged, and MAC addresses do not cross with it: that is what
  [stitched VNIs](evpn-multisite.md#two-vxlan-fabrics) are for. Both can be used at once.
- **Without a plain `vni`** the `fabric-external` lines wait, and `show vrf detail` says so. A VRF without the second VNI
  works as before.

All `fabric-external` neighbors have the same second VNI and route targets. A change of either restarts the VRF, as a change of
its first VNI does; other VRFs are not touched. JSON: `vni_external`, `route_targets_external`, `import_rt_external`
and `export_rt_external` of the VRF.

In the kernel the second VNI has its own bridge and VXLAN device, `l3br6000` and `l3vx6000`, in the VRF. VPP
has a second bridge domain whose BVI is in the VRF's table. `evpn host-routes` keeps EVPN in the kernel there, as always
([vpp.md](vpp.md#evpn)); `show dataplane` gives the reason.

The syntax is this router's own. NX-OS solves the same with downstream VNIs, where a VTEP sends with a VNI that it does not
have itself, and IOS XE marks the route targets of the fabric with `stitching`, not those of the other side.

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

## IGP instances in a VRF

A VRF can run its own OSPF, OSPFv3 and IS-IS instances, as FRR's `router ospf vrf NAME`
does: the usual way to learn a customer's routes on a PE (OSPF or IS-IS as the PE-CE
protocol), or to run a separate IGP domain per VRF on a VRF-lite router.

```
vrf definition red
 rd 65000:1
 route-target both 65000:1
!
interface eth1
 vrf forwarding red
 ip address 10.88.2.2 255.255.255.0
 ip ospf 2 area 0                 ! the process of the VRF's instance
 ipv6 ospf 2 area 0
 ip router isis CE
!
router ospf 2 vrf red              ! FRR's "router ospf vrf red" reads the same
 router-id 10.88.0.11             ! this instance's router ID (default: the global one)
 redistribute bgp                 ! VPN routes imported into the VRF, to the CE
!
ipv6 router ospf 2 vrf red
!
router isis CE vrf red             ! area tag optional: "router isis vrf red"
 net 49.0002.0000.0000.0001.00
!
router bgp 65000
 address-family ipv4 vrf red
  redistribute ospf                ! the CE's routes, exported as VPNv4
  redistribute isis
```

What each instance is:

- **The same engine as the default instance**, with every option of its protocol (areas,
  authentication, network statements, redistribution with route-maps, BFD, timers),
  run against the VRF's RIB. Its routes are installed in the VRF's table, and the VRF's
  BGP can redistribute them.
- **Only the VRF's interfaces.** An instance opens only interfaces enslaved to its VRF
  device; `network` statements and interfaces named by address match only them, so the
  same subnet in two VRFs is no conflict. The sockets are bound to the member port
  (`SO_BINDTODEVICE`), which the kernel delivers to in a VRF too; IS-IS uses its packet
  socket unchanged.
- **One instance of each protocol per VRF.** The interface lines (`ip ospf N area A`,
  `ipv6 ospf N area A`, `ip router isis [TAG]`) of a VRF member belong to its VRF's
  instance; the process ID or tag on them is not used to choose. In JSON the instance is
  `vrfs[].ospf`, `vrfs[].ospf6` and `vrfs[].isis`, with the same fields as the top-level
  `ospf`, `ospf6` and `isis`, plus `process` and `router_id` (OSPF, OSPFv3) and `tag`
  (IS-IS); its interfaces must be the VRF's members.
- **Its own units.** `ospf vrf NAME`, `ospf6 vrf NAME` and `isis vrf NAME` start, change
  and stop without touching the default instances or other VRFs. A new router ID
  restarts the instance; most other changes apply in place, as in the default instance.
  `no router ospf N vrf NAME` also removes the `ip ospf` lines of the VRF's interfaces.

**Configurations from before.** A configuration that runs the default instance on an
interface in a VRF (`ip ospf 1 area 0` under `vrf forwarding red` with only `router ospf
1`) loads and runs as it did: the interface stays in the default instance and its routes
go to the default table. The router logs `interface of the default instance is in a vrf`
once at start. Add `router ospf N vrf red` to move it; the interface lines then belong to
the VRF's instance.

Limits:

- Graceful restart (the restarting side) and `mpls ldp sync` run in
  the default instance only, and a VRF instance that sets them is refused. The helper
  side of graceful restart works in a VRF, and [`reload live`](live-upgrade.md#routing-protocols-other-than-bgp)
  restarts these instances gracefully without configuration.
- A route that BGP gets from OSPF at one PE and gives back to OSPF at another arrives as an
  external (type 5) unless the instance has a [domain ID](#ospf-as-pe-ce-protocol). Without
  one, use tags (`set tag`, `match tag`) in the redistribution route-maps to stop loops where
  a site is multi-homed.
- SNMP's OSPF-MIB and the Prometheus neighbor gauges describe the default instances.

On `dataplane vpp` the VRF's members are VPP ports whose Linux mirrors are in the kernel
VRF: hellos and LSAs reach the instance through them, and its routes are written to the
VRF's VPP FIB like the VRF's other routes.

The lab is [lab/igpvrf](../lab/igpvrf/verify.sh): FRR in the default table and FRR in VRF
`red` advertise the same loopbacks over OSPF, OSPFv3 and IS-IS; the lab checks that each
copy lands in its own table, traffic in both, redistribution into the VRF's BGP and to the
CE only, and removing and adding the VRF's instance while the default one stays up.

OSPFv3 with address families ([configuration.md](configuration.md#ospfv3-address-families))
is configured the other way round, as on IOS: the VRF is named in the address family
(`router ospfv3 1` / `address-family ipv4 unicast vrf red`), and an interface with
`ospfv3 1 ipv4 area 0` belongs to the family of the VRF it is in. Its IPv4 and IPv6 routes
go into the VRF's tables, and `redistribute ospf6` takes them into the VRF's BGP.

## OSPF as PE-CE protocol

With `redistribute ospf` (OSPFv3: `redistribute ospf6`) in the VRF's BGP and `redistribute
bgp` in its OSPF, two sites exchange routes over the VPN, but each sees the other's as externals. A **domain ID** makes
the PE behave as RFC 4577 (OSPFv2) and RFC 6565 (OSPFv3) describe:

```
router ospf 10 vrf red
 domain-id 192.0.2.1                          ! the same on every PE of the customer
 domain-id type 0105 value 0A0B0C0D0E0F secondary   ! also accepted from other PEs
 domain-tag 65010                             ! OSPFv2: tag of externals from the VPN
 redistribute bgp
!
ipv6 router ospf 10 vrf red
 domain-id 192.0.2.1
 redistribute bgp
```

**It is off until configured.** An instance in a VRF becomes a PE instance with any of
`domain-id` (also `domain-id null`), a secondary domain ID, `domain-tag` or a
[sham link](#sham-links), and `capability vrf-lite` turns it off again whatever else is set.
An instance without them does exactly what it did before. On IOS every instance in a VRF is
a PE instance, with a domain ID made from the process number; here an instance that has a
sham link or tag but no `domain-id` uses the NULL domain, which matches other NULL domains.

What a PE instance does:

- **OSPF to BGP.** The VPN route carries the domain ID, the OSPF route type (area, type and
  metric type) and the router ID as extended communities, and the OSPF metric as MED.
  Networks of the VRF's OSPF interfaces are exported by `redistribute ospf` too, as on IOS;
  otherwise `redistribute connected` is needed for them.
- **BGP to OSPF.** An intra- or inter-area route of the same domain (primary or secondary)
  is advertised to the CEs as an inter-area route, type 3 (OSPFv3: inter-area-prefix), with
  the MED as metric. Anything else is an external: it keeps the metric type it had in the
  other site, or is type 2 with metric 20. `metric`, `metric-type` and `route-map` on
  `redistribute bgp` win over all of this.
- **Loop prevention.** What it advertises from the VPN has the DN bit; externals of OSPFv2
  also have the domain tag (`0xD0000000` plus the BGP AS number when that fits 16 bits). LSAs
  with the DN bit or its own tag that come back through a multi-homed site are not used for
  routes.
- **Border router.** The PE is an ABR toward the VPN even without area 0. It uses summaries
  from area 0 only, so a PE whose CE is an ABR needs that CE link in area 0 to see the areas
  behind it.

`capability vrf-lite` belongs on a router that has a VRF but is a customer's router (a
multi-VRF CE): it must accept routes with the DN bit, or it loses everything the PEs say.

`show ip ospf vrf NAME` and `show ipv6 ospf vrf NAME` print the domain, the tag and how many
VPN routes are advertised as inter-area. `show bgp ipv4 vpn PREFIX` prints the communities.

It works the same whether the VPN is MPLS (VPNv4, VPNv6) or EVPN type-5, on both dataplanes.

Differences from RFC 4577: the MED is the OSPF metric, not the metric plus one (as on IOS).

## Sham links

Two sites of one VPN that are in the same OSPF area and also have a direct link between them
(a "backdoor", usually a slow backup line) use the direct link for everything: OSPF prefers
an intra-area route to any inter-area route, whatever the cost, and what comes through the
VPN is inter-area at best. A **sham link** is an OSPF link between the two PEs inside that
area, so the VPN becomes an intra-area path with a cost and the lower cost wins.

```
interface Loopback1                    ! the endpoint: a /32 (/128) in the VRF
 vrf forwarding red
 ip address 10.83.0.1 255.255.255.255
 ipv6 address 2001:db8:83::1/128
!
router ospf 10 vrf red
 domain-id 192.0.2.1
 redistribute bgp
 area 1 sham-link 10.83.0.1 10.83.0.2 cost 5          ! source, destination
!
ipv6 router ospf 10 vrf red
 domain-id 192.0.2.1
 redistribute bgp
 area 1 sham-link 2001:db8:83::1 2001:db8:83::2 cost 5
!
router bgp 65000
 address-family ipv4 vrf red
  redistribute ospf
  network 10.83.0.1 mask 255.255.255.255              ! the endpoint, through BGP only
 address-family ipv6 vrf red
  redistribute ospf6
  network 2001:db8:83::1/128
```

The other PE has the same with source and destination swapped. The backdoor's cost must be
above the cost through the VPN: CE to PE, the sham link's `cost` (default 1) and PE to CE.
Set it at both ends of the sham link, or the two directions take different paths. Options
are listed in [configuration.md](configuration.md#ospf-sham-links).

Under `router ospfv3` the same lines go into the VRF's address family, IPv4 or IPv6:

```
router ospfv3 1
 address-family ipv4 unicast vrf red
  domain-id 192.0.2.1
  redistribute bgp
  area 1 sham-link 2001:db8:83::1 2001:db8:83::2 cost 5   ! IPv6 addresses for IPv4 routes too
```

How it works:

- **The link** is an unnumbered point-to-point link in both PEs' router LSAs. Its packets go
  from endpoint to endpoint as ordinary traffic of the VRF, over whatever carries the VPN.
- **When it is up.** Only while the route to the far endpoint comes from the VPN, is the
  selected one and is in the forwarding table. If it were reached through the backdoor, the
  link would run over what it is meant to replace. For the same reason the endpoints are
  never redistributed from BGP into this OSPF instance; do not add them to OSPF with
  `ip ospf` or `network` either. An OSPF packet for a sham link that arrives on one of the
  instance's own interfaces is dropped.
- **Forwarding.** A route whose best path crosses the sham link is in OSPF's own table (`show
  ip ospf route`) but not in the VRF's: the BGP route from the other PE forwards, with its
  labels or VXLAN encapsulation. So the other PE must export each such prefix, which
  `redistribute ospf` (`ospf6`) does. If BGP does not have it, traffic for it is dropped, and `show ip
  ospf sham-links` names the prefix. With equal costs the VPN is used, not both.
- **What stays out of OSPF and BGP.** A BGP route for a prefix that OSPF already reaches over
  the sham link is not redistributed into OSPF, and what OSPF learned over it is not exported
  to BGP again.
- **When it goes down** (the VPN route is gone, no hellos for the dead interval, BFD), OSPF
  computes the path over the backdoor and this route is in the VRF's table at once. At either
  change there is a moment, milliseconds normally, in which the one route is gone and the
  other not yet there.

`bfd` watches the far endpoint with multihop BFD in the VRF. `ttl-security hops N` drops
packets that crossed more than N routers; packets leave with TTL 255. The firewall's
`input-policy drop` lets OSPF (and BFD) from the configured far endpoints in. Links, costs,
timers, keys, `bfd` and `ttl-security` change in place; the link's own adjacency stays
(except for OSPFv3's authentication trailer), and others are not touched.

Limits:

- **No demand circuit.** RFC 4577 4.2.7.1 suggests treating the link as one (no periodic
  hellos and refreshes, RFC 1793); this router does not implement that, and sends both.
- **Not verified against another implementation.** FRR has neither sham links nor domain IDs,
  so in the labs both PEs are bgprouter and only the CEs are FRR. The encodings between the
  PEs (domain ID, route type and router ID communities, the link in the router LSA) are tested
  against bytes worked out from the RFCs. Use it with PEs of another vendor only after a test.
- Sham links run in VRF instances only. In the default instance the lines are accepted, do
  nothing and are named in a warning at start.
- The endpoints of a sham link are IPv6 addresses in both address families of `router ospfv3`.
  With a sham link in the IPv4 family only, keep the endpoints out of the IPv6 family yourself
  (a route-map on its `redistribute bgp`): only the instance with the link excludes them.
- **Short loops while converging.** When traffic moves between the VPN and the backdoor, a CE
  and its PE can point at each other until both have computed the new topology, as in any
  link-state network. By default the PE computes once a second and sends a changed LSA at most
  every 5 seconds, so two changes within 5 seconds can make such a loop last seconds. With
  `timers throttle spf 20 100 400` and `timers throttle lsa 0 1200 1200` in the VRF's
  instances (the lab uses them) the longest was usually about one second or less, but one of three
  runs of the MPLS lab, in a slow emulated VM, had a loop of 4.2 seconds after a core link
  was cut; its cause is not known. Do not give SPF a long maximum wait there: a PE that
  computes seconds after its CE is what makes the loop. Keep the LSA hold time above
  the CEs' minimum LSA arrival interval (1 s by default), or they refuse the LSA and get it
  again only after the retransmit interval. `clear ip ospf vrf NAME process` on a PE can make
  a loop of 5 to 7 seconds while a backdoor exists: the CE's router LSA changes twice, and
  many implementations (FRR among them) send it again only after 5 seconds.
- A [key chain](configuration.md#key-chains-and-ospf-hmac-sha-authentication) cannot be used
  on them. Graceful restart of the PE itself does not cover VRF instances: at a restart the
  sites move to the backdoor and back.

The lab is [lab/shamlink](../lab/shamlink/verify.sh)
([operations.md](operations.md#sham-link-lab)).

## Inspecting

```
show vrf [detail]
show ip route vrf NAME              show ipv6 route vrf NAME
show ip bgp vrf NAME [PREFIX]       show bgp vrf NAME summary
show bgp ipv4 vpn                   show bgp ipv6 vpn         show bgp l2vpn evpn
show ip ospf vrf NAME [neighbor|interface|database|route]
show ospfv3 [N] [ipv4|ipv6] vrf NAME|* [neighbor|interface|database]
show ip ospf vrf NAME sham-links    show ipv6 ospf vrf NAME sham-links
show ipv6 ospf vrf NAME [...]       show isis vrf NAME [neighbors|interface|database|...]
```

The API exposes the same data: `GET /api/vrfs`, plus `?vrf=NAME` on `/api/rib`,
`/api/routes`, `/api/bgp/*`, `/api/ospf`, `/api/ospf6` and `/api/isis`.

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

[lab/interfaces/vrf.sh](../lab/interfaces/vrf.sh) checks attaching, moving, detaching, VRF
deletion, rollback and drift for a port, a subinterface, loopbacks, a WireGuard and a GRE
interface, each time against a fresh boot (see
[operations.md](operations.md#interfaces-lab)).

MPLS forwarding, including VPNs over LDP, is covered by [lab/mpls](../lab/mpls/run.sh).

BGP sessions with neighbors inside VRFs, with BFD and with the same addresses in every VRF,
are covered by [lab/bfdvrf](../lab/bfdvrf/verify.sh).

## Route Target Constraints

RFC 4684 membership uses AFI 1 and SAFI 132. Each imported VRF route target generates one membership with the local ASN, shared until the last VRF stops importing it. These routes stay in BGP. For peers negotiating rtfilter, VPNv4 and VPNv6 export starts empty. An exact target or target prefix from that peer permits matching routes after outbound policy. A default membership requests all routes. Withdrawals recheck the remaining ranges. Receivers track interests even on non-winning paths. The filter does not cover EVPN. Sessions without negotiated RTC retain normal VPN export.

The sender groups membership changes within an UPDATE before scanning the VPN table. Large sets of individual updates can still require multiple scans. Configure the RT family on every required reflector hop or request the default membership explicitly.
