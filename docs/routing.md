# Routing: RIB, BGP, OSPF and IS-IS

This document explains how bgprouter picks routes and how each protocol behaves.
Configuration syntax is in [configuration.md](configuration.md).

## RIB and FIB

Each routing table (the default one and one per VRF) has a `MainRIB` ([rib.go](../rib.go)):

- Every protocol offers candidate routes. The RIB keeps all of them and selects one per
  prefix by administrative distance; `show ip route` lists every candidate.
- **A candidate whose next hop is unreachable is not selected.** A static or BGP route
  through a gateway that is not on a connected network needs a route to that gateway, of
  any protocol (see [Next hop resolution](#next-hop-resolution)). Without it the
  candidate is passed over and the next one by distance is used: a floating static route
  or an IGP route for the same prefix. It takes over again as soon as the gateway is
  reachable. `/api/rib` marks such a candidate `unresolved`, and it is not redistributed.
- In the output, `>` marks the selected route and `*` marks a route programmed in the
  kernel.
- Selected routes are written to the kernel over netlink with a protocol tag, so
  `ip route` shows `proto bgp`, `ospf`, `isis` or `static`. When a prefix moves to
  another protocol, the route is replaced in place: there is no moment without one.
- **The kernel is followed, not trusted to keep routes.** Linux drops every route
  through an interface that goes administratively down, loses its address or is deleted
  (a PPPoE redial, a DHCP address change, `ip link set down`), and for IPv4 it does not
  say so. The router listens to the kernel's link, address and route events
  ([fibwatch.go](../fibwatch.go)):
  - when an interface changes between up and down, appears, disappears, or gains or
    loses an address, the attached subnets are read again at once and every installed
    route through that interface is written again;
  - when the kernel reports that one of our routes was deleted by something else
    (`ip route del`, another daemon), the route is written again, in the main table and
    in VRF tables (before this release the VPP tee in front of every kernel table hid
    the table from the monitor, so such a route stayed missing until the next interface
    event, while `show ip route` still showed it installed);
  - a route the kernel refuses, because its interface is down or not there yet, is
    marked not installed (no `*` in `show ip route`) and tried again after each such
    event and every 30 seconds.
  The component is `fib-monitor` in `show processes`. It does not run with
  `no fib-install`.
- **Connected routes** are owned by the kernel. The RIB keeps them in sync with interface
  addresses but does not program them, with one exception. In IPv4 the kernel lets a route of
  a protocol replace its connected one: after a link failure, the way around for the link's own
  subnet, written again just when the link returns. When the RIB takes such a route out and the
  connected one is missing, it writes that again and logs `connected route written again`. An
  address with `noprefixroute` gets none.
  <a id="one-subnet-on-two-interfaces"></a>When several interfaces of a table have the same
  subnet (IOS refuses that), one of them carries it: a port rather than a loopback, and else the
  interface whose name sorts first, whatever order they came up in. That holds for IPv4 and
  IPv6, for every next hop in the subnet, and for the subnet's own hosts, a BGP neighbor say:
  the router puts the kernel's connected routes in this order, because the kernel uses the
  first of them. Avoid such configurations all the same. Hosts behind the other interface are
  not reached, and an address on a second interface can move the traffic of a running router
  to it: name the interface in the static route (`ip route 0.0.0.0 0.0.0.0 up0 192.0.2.9`), or
  bridge two ports of one network ([layer2.md](layer2.md)).
- **Redistribution** works on what is selected in the RIB. For example, `redistribute ospf`
  in BGP originates the OSPF routes that won the RIB.
- **A PPPoE client's default route** (`ppp default-route`) is a candidate of protocol
  `pppoe`, distance 19, while the session is up. It forwards and does nothing else: see
  [home-router.md](home-router.md#pppoe).
- **`no fib-install`** keeps all of this but writes nothing to the kernel. Use it for
  route servers, or for testing on a workstation.

### Next hop resolution

A next hop that is not on a connected network is looked up in the table (longest match),
then the next hop of the route found, and so on until the chain ends at a gateway on a
known interface ([rib_resolve.go](../rib_resolve.go)). The kernel and VPP always get those
gateways, never a next hop they would have to resolve. For example, with
`192.0.2.0/24` learned over iBGP from `10.255.0.5`, and `10.255.0.5/32` from OSPF through
`10.0.0.1`, a route with next hop `192.0.2.254` is installed through `10.0.0.1`.

What can carry a next hop:

| Route that covers it | Used |
|---|---|
| Connected | Yes, and it ends the chain. An address on a connected network is a neighbor even if BGP has a more specific route to it. |
| Static, OSPF, IS-IS, DHCP and so on, the default route included | Yes |
| BGP | Yes, since after 0.3.0 ([upgrade note](upgrades.md#next-hops-reached-through-bgp-routes)) |
| BGP default route | No: it would make every next hop reachable. |
| Default route of a PPPoE session (`pppoe`) | Only while another protocol's default (not BGP's) stands behind it; the next hop is then reached through the session. By itself the session's default carries no next hop. |
| `Null0`, `unreachable`, `prohibit` | No: the next hop is unreachable, also when a less specific route exists. |
| VPN, EVPN or WireGuard route | No, in the same way. |

- **No loops.** A route never resolves through its own prefix or through one already in the
  chain: that prefix is passed over and the next less specific route is used, as FRR does.
  Two routes whose next hops lie in each other are used while something below them (an IGP
  default route, say) carries both, and neither is used otherwise. Each chain is followed
  to its end every time, so routes cannot keep each other alive, and one route taking over
  from another does not make a third one unusable, so the selection settles.
- **Same prefix in two protocols.** While the IGP's route for a prefix is preferred, a BGP
  path for the same prefix may have its next hop in it (a loopback in OSPF and in iBGP, with
  itself as the next hop). A path that would replace the only route to its next hop, such as
  an eBGP route for the loopback it comes from, is not used.
- **Limits.** A chain has at most 32 routes; a longer one is unreachable. If a selection
  ever failed to settle, the router would stop repeating it and log
  `route selection does not settle`.
- **Changes** at any level select and program again every route that depends on it. A
  `nexthop-vrf` route follows the other table in the same way.
- **Labels.** Over a chain of BGP routes the LDP label pushed is the one for the last BGP
  next hop. LDP never binds a BGP route. A plain route over a labeled unicast route gets that
  route's label below the transport label; if LDP runs and no neighbor has given a transport
  label, the path is left out rather than sent without. Labeled unicast routes themselves and
  VPN next hops resolve as before: through connected, static and IGP routes and labeled
  unicast (VPN), never through a plain BGP route, whose far end does not know the label.

## BGP

The code is in [bgp.go](../bgp.go) (sessions), [bgp_rib.go](../bgp_rib.go) (RIB) and
[bgp_msg.go](../bgp_msg.go) (wire codec).

### Sessions

- BGP-4 with 4-byte AS numbers.
  - A neighbor without the 4-byte AS capability (RFC 6793 calls it an OLD speaker)
    sees AS_TRANS (23456) for every AS number above 65535, and the real numbers in the
    AS4_PATH and AS4_AGGREGATOR attributes, which the router adds for it. What such a
    neighbor sends is put back together the same way, so best path selection, loop
    detection and policy see the real path. A malformed AS4_PATH is dropped and the
    routes kept; behind an AGGREGATOR that is not AS_TRANS, AS4_PATH is ignored, as the
    RFC says. From a 4-byte neighbor the two attributes are ignored and not passed on.
- Capabilities: multiprotocol, route refresh and 4-byte AS. When the capabilities do
  not fit in the OPEN's 255-byte parameter field (many address families), the
  extended format of RFC 9072 is used; FRR and current IOS XR and Junos accept it.
- Families: IPv4 and IPv6 unicast and multicast, labeled unicast, VPNv4 and VPNv6, RTC,
  FlowSpec, L2VPN EVPN and VPLS. Each neighbor activates its own set, as on IOS: IPv4
  unicast by default (`bgp default ipv4-unicast`), everything else with `neighbor X
  activate`, per family inherited from the peer group
  ([configuration.md](configuration.md#bgp-address-family-activation)). The OPEN offers
  exactly those families, and the session carries the ones both sides offer; a change
  resets the session. A neighbor in no family does not connect.
- Fast external fallover (`bgp fast-external-fallover`, on by default as on IOS): a
  directly connected eBGP session is reset as soon as its interface goes down, instead of
  after the hold time ([configuration.md](configuration.md#bgp)).
- The router listens on `:179` and also dials out every `connect-retry` seconds, unless
  the neighbor is `passive`. A connection collision is resolved by router ID; with
  equal router IDs, the connection opened by the side with the higher AS is kept
  (RFC 6286).
- **Connections to another address than `update-source`:** a neighbor that connects to
  another address of this router is accepted, because it may know only that one. As soon as
  a connection with the `update-source` address opens, it takes over, and later connections
  to other addresses are refused. The log says `session replaced by one with the
  update-source address`, once. This matters when a neighbor has lines for two of our
  addresses, and in a VRF: the kernel also accepts connections there to the default
  table's addresses.
- **Router ID:** an OPEN with the router's own ID is refused from an iBGP or
  confederation neighbor (`Bad BGP Identifier`). An eBGP neighbor may have the same ID
  (RFC 6286).
- **A neighbor that does not read:** each session queues at most 256 MiB of updates.
  A neighbor that takes them slower than they are produced, for that long, is reset with
  `Cease/Out of Resources` rather than let the queue take the router's memory; the
  session then starts again from the beginning. A full Internet table is some tens of
  megabytes. A write that makes no progress for 30 seconds also ends the session.
- **Message size:** a route whose path attributes do not fit in a 4096-byte UPDATE (an
  AS path of hundreds of ASes, or thousands of communities) is not advertised, and is
  withdrawn if an earlier version was. A longer message would make the neighbor reset
  the session. `show bgp neighbors` counts these routes.
- **Timers:** `timers bgp` and `neighbor ... timers` take a hold time of 0 (neighbor
  only: no keepalives) or 3 to 65535 seconds; `connect_retry` is 1 to 65535 seconds.
- An iBGP neighbor is one whose `remote-as` equals the local AS, or `remote-as internal`.
  `remote-as external` accepts any AS other than our own or a confederation member's, and
  learns it from the neighbor's OPEN; `show bgp summary` shows the learned AS.
  VRF address families accept both keywords and preserve them in the running
  configuration. For explicit neighbors, VRF neighbors and listen-range groups,
  route-server roles require eBGP and route-reflector clients require iBGP.
  Overlapping dynamic listen ranges use the longest matching prefix. A full
  range rejects new sessions without falling back to a less specific group.
  [WireGuard discovery](wg-mesh.md) uses a separate table for signed host
  routes. Only sessions inside the mesh's tunnel take part in it and in the exchange of its
  VPN routes.
- **First-AS check** (FRR's and Cisco's `enforce-first-as`, always on): a path from an
  eBGP neighbor whose AS_PATH does not start with that neighbor's AS is treated as a
  withdrawal. Confederation neighbors and neighbors marked `route-server` are exempt.
- **Route server (RFC 7947):** toward a `route-server-client` we do not prepend our AS
  to learned paths, and keep their next hop and MED. Our own routes still carry our AS.
  `next-hop-self` still applies when it is configured.

### Best path

The comparison stops at the first step that differs:

1. Highest weight. Locally originated paths have weight 32768; a neighbor's `weight` or
   `set weight` changes it.
2. Locally originated paths over learned ones.
3. Highest local preference (default 100). Then, only for paths that carry an
   [AIGP metric](#aigp), the lower accumulated metric.
4. Shortest AS path.
5. Lowest origin: IGP, then EGP, then incomplete.
6. Lowest MED, compared only between paths from the same neighboring AS.
7. eBGP over iBGP. Paths imported into a VRF from VPN/EVPN routes count as iBGP.
8. Lowest IGP metric to the next hop (the nearest exit). A next hop on a connected
   network has metric 0.
9. Lowest router ID, then lowest peer address.

The winner goes into the RIB with distance 20 (eBGP) or 200 (iBGP).

`show ip bgp PREFIX` names the step that made the best path win over the next best usable
path, with FRR's words: `best (Weight)`, `(Local Route)`, `(Local Pref)`, `(AIGP)`, `(AS Path)`,
`(Origin)`, `(MED)`, `(Peer Type)`, `(IGP Metric)`, `(Older Path)`, `(Router ID)`,
`(Cluster length)`, `(Neighbor IP)`, `(Path ID)`, `(Nothing left to compare)`, or `(First path
received)` when it is the only usable path. The API has it as `best_reason`. With
`bgp deterministic-med` the paths are first compared within each neighboring AS, so the
step named is the one between the winner and the runner-up overall.

**Next hop tracking.** An IPv4 or IPv6 unicast path learned from a neighbor takes part
in this comparison only while its next hop is reachable, by the rule the RIB uses
([above](#next-hop-resolution)): through a route of any protocol, but not through a BGP
default route and not through the path's own prefix. A path with an unreachable next hop stays in the table,
shown without `*` in `show bgp ipv4 unicast` and as `(inaccessible)` in the prefix
detail. It is not installed and not advertised, and another path for the prefix is used.

- The speaker follows the RIB: when the route to a next hop appears, goes away or
  changes its metric, the prefixes behind that next hop are selected again. The log
  says `next hop changed`.
- Equal-cost multipath (`maximum-paths`) takes only paths with the same IGP metric as
  the best one.
- The IGP metric is the cost to where the chain ends. If the next hop is reached through
  another BGP route, that is the metric to *that* route's next hop, never its MED.
- This is always on, as on IOS. An iBGP neighbor's routes are unusable until some route
  reaches their next hops: run `next-hop-self` on the border routers or
  carry the border subnets in the IGP.
- Not checked: locally originated routes, and the VPN, EVPN, FlowSpec and RTC families,
  which do not forward through this next hop lookup.

### Advertisement

- **Split horizon and route reflection:** routes learned over iBGP are not sent to other
  iBGP neighbors, unless one side is a route-reflector client (RFC 4456). Client routes
  are reflected to everyone, non-client routes only to clients. Reflected routes get
  ORIGINATOR_ID and the cluster id prepended to CLUSTER_LIST (`bgp cluster-id`, default
  the router id); a route that carries our router id or cluster id is dropped.
  Reflected routes keep their next hop even with `next-hop-self`; only
  `next-hop-self all` changes it (see "Toward iBGP neighbors" below). Both
  attributes are removed toward eBGP. Routes are never sent back to the neighbor they came from, nor to an
  eBGP neighbor whose AS is already in the AS path.
- **Malformed UPDATE messages (RFC 7606):** a bad path attribute does not reset the
  session. One malformed route that travels through many networks would otherwise take
  down every session it crosses, again each time it is re-sent.
  - **Treat-as-withdraw:** the routes the message announces (the NLRI field and
    MP_REACH_NLRI) are removed as if the neighbor had withdrawn them; the withdrawals in
    the same message still apply. This is done for:
    - a wrong length or value in ORIGIN, AS_PATH (also an unknown segment type or an
      empty segment), NEXT_HOP, MULTI_EXIT_DISC, LOCAL_PREF, COMMUNITIES, EXTENDED
      COMMUNITIES, LARGE_COMMUNITY (an empty community attribute counts), ORIGINATOR_ID
      and CLUSTER_LIST;
    - wrong Optional or Transitive flags on one of those attributes or on
      ATOMIC_AGGREGATE or AGGREGATOR;
    - a missing ORIGIN or AS_PATH, or a missing NEXT_HOP when the NLRI field has routes;
    - an attribute that is longer than the path attributes field.
  - **Attribute discard:** a malformed ATOMIC_AGGREGATE or AGGREGATOR is dropped and the
    route is used without it. When an attribute appears twice, the first one counts.
  - **From an eBGP neighbor**, LOCAL_PREF, ORIGINATOR_ID and CLUSTER_LIST are ignored,
    well-formed or not. Confederation peers count as internal here.
  - **Still a session reset** (NOTIFICATION, UPDATE Message Error): a message whose
    lengths do not add up, an NLRI field or MP_REACH_NLRI / MP_UNREACH_NLRI that cannot
    be parsed, either of those two attributes appearing twice, and an unrecognized
    well-known attribute. Nothing can be withdrawn when the routes cannot be read.
  - A withdrawn route stays out until the neighbor sends it again well-formed. If the
    neighbor keeps sending the bad attribute, that prefix is missing: see
    [operations](operations.md#failure-handling) for how to notice.
- **Unknown and tunnel attributes:**
  - Unknown optional transitive attributes are passed on with the Partial bit set.
    Unknown non-transitive ones are dropped.
  - The Tunnel Encapsulation attribute (type 23, RFC 9012) is parsed and passed on
    byte for byte, whatever its tunnel types are, keeping a received Partial bit.
  - A malformed one, or one without the optional and transitive flags, is discarded
    (RFC 9012 section 13). The route and the session are kept.
  - When we send it in an MP update, it goes after MP_REACH_NLRI, as the last attribute:
    FRR's parser reads sub-TLVs to the end of the packet and withdraws a route that has
    anything after the attribute.
  - The WireGuard mesh ([wg-mesh-internals.md](wg-mesh-internals.md)) carries its site
    advertisements in this attribute. FRR accepts such routes but does not pass the attribute
    on in unicast updates ([FRR notes](wg-mesh-internals.md#14-compatibility-with-other-bgp-implementations)).
- **Toward eBGP neighbors:**
  - the local AS is prepended;
  - local preference is removed;
  - MED is removed from learned routes;
  - the next hop is set to self.
- **Toward iBGP neighbors:** the next hop is left unchanged, unless `next-hop-self` is set
  or the route is local.
  - `neighbor X next-hop-self` sets this router as the next hop of routes learned from
    eBGP (and confederation) neighbors. **Reflected iBGP routes keep the next hop of the
    client that sent them**, as on IOS and FRR: the clients usually reach each other's
    next hops through the IGP, and a route reflector that is not in the forwarding path
    must not pull the traffic through itself.
  - `neighbor X next-hop-self all` (IOS; FRR's spelling `force` is accepted and saved as
    `all`) rewrites reflected routes too. Use it on a route reflector that is also the
    forwarding hop between its clients, for example a hub whose clients cannot reach each
    other's next hops. JSON: `"next_hop_self_all": true`, which implies `next_hop_self`.
  - Before this was fixed, plain `next-hop-self` rewrote reflected routes too. See
    [upgrades.md](upgrades.md#next-hop-self-and-reflected-routes).
  - Adding, removing or changing `next-hop-self` on a running router does not reset the
    session: the routes are sent again with the new next hop (soft outbound refresh).
    The same holds for `next-hop-unchanged`, `as-override` and `remove-private-as`.
- **IPv6 over an IPv4 session:** the IPv6 next hop is the session's IPv6 address, or
  `next-hop-ipv6`. On receive, IOS XE may instead send a mapped gateway such as
  `::ffff:10.40.0.2` for an IPv6 prefix. BGP retains that attribute and resolves
  `10.40.0.2` through the IPv4 RIB. Linux sends native IPv6 frames to the MAC
  learned by ARP on the resolved link. The router refreshes the dynamic mapped
  neighbor every five seconds while referenced, leaving static neighbors alone.
  The adjacent router must forward IPv6. This does not tunnel IPv6 through IPv4.
- **VPN routes:** the next hop is the local IPv4 address (IPv4-mapped for VPNv6).
- **EVPN routes** keep the VTEP address as their next hop.
- **Well-known communities:**
  - `no-advertise` routes are not sent to anyone.
  - `no-export` and `local-AS` routes are not sent to eBGP neighbors.
  - `graceful-shutdown` sets local preference to 0 on receipt (RFC 8326).

### Labeled unicast

BGP-LU ([RFC 8277](https://www.rfc-editor.org/rfc/rfc8277)) exchanges an IPv4
or IPv6 prefix and one label using SAFI 4. Each neighbor uses one SAFI per
unicast family. Negotiation requires a matching peer. Labeled and plain
paths compete in the same unicast table and use the same route policies.
ADD-PATH and the Multiple Labels capability are not negotiated for SAFI 4.

The selected path pushes the advertised label, except implicit null (3),
which sends IP. Recursive resolution puts an LDP transport label outside
the BGP label when available. A replacement updates the binding in place.
An unchanged labeled next hop keeps its label on reflection. For local
origination or next-hop-self the router terminates the LSP and routes IP.
It signals implicit null by default or explicit null (IPv4 0, IPv6 2)
when requested. A route learned from a neighbor and passed on with next hop
self gets a transit label of this router per prefix, and the label table
swaps it for the received label (or pops on implicit null). A VPN or LU next
hop reached through a labeled unicast route stacks that route's label under
the transport (inter-AS option C). IPv6 LU over an IPv4 session carries an
IPv4-mapped next hop (6PE). `set mpls-label` in a route-map limits which
routes are sent with labels. See [mpls-bgp.md](mpls-bgp.md). With
[BGP prefix SIDs](segment-routing.md#bgp-prefix-sids) the labels come from the segment
routing global block.

### Multicast address families

`address-family ipv4 multicast` and `ipv6 multicast` (AFI 1/2, SAFI 2) carry routes used for
multicast RPF lookups. They have their own table, are negotiated per neighbor with
`neighbor X activate` inside the family, accept `network` statements
(`multicast_networks` in JSON), and honour the neighbor's prefix-lists and route-maps. They
are never installed in the FIB. `show bgp ipv4 multicast` and `show bgp ipv6 multicast`
(with `summary`, a prefix, and `neighbors`) show them. Verified against FRR: FRR accepts
the router's routes into its RPF table. FRR 10.2 itself will not originate a locally
sourced multicast route in the lab, so that direction is covered by unit tests only.

### Neighbor options

- **Peer groups:** a neighbor inherits every setting it leaves unset from its group.
  `bgp listen range PREFIX peer-group NAME` accepts sessions from any address in the
  prefix and creates a passive dynamic neighbor from the group (`bgp listen limit N`).
  A neighbor configured for an address in the range replaces the dynamic one, and its
  session is made again. A group may hold neighbors of both families: an `update-source`
  address applies to those of its own family, and the others use the default source.
  `no neighbor NAME peer-group` removes the group with all its lines, its listen ranges
  and the memberships; a member keeps the settings of its own.
  A VRF has peer groups of its own: see [Peer groups in a VRF](#peer-groups-in-a-vrf).
- **Peer templates** ([bgp_template.go](../bgp_template.go)): `template peer-session` and
  `template peer-policy`, inherited with `neighbor X inherit peer-session|peer-policy NAME`,
  are resolved into each neighbor in the same merge as peer groups: the neighbor's own
  lines win, then the template it names, then what that inherits (for policy templates, a
  higher sequence first). Up to 7 levels; a neighbor uses either a peer group or templates.
  Templates belong to the router: neighbors in a VRF inherit them too.
  See [configuration.md](configuration.md#bgp-peer-templates).
- A session that fails before it is established (refused, or closed during OPEN) is
  retried at the `bgp connect-retry` interval; only the loss of an established session is
  retried at once. Unless it flaps: an established session that ends in an error (not a
  Cease) within 60 s holds the neighbor idle, refusing incoming connections too, for 1 s,
  doubling at each further flap up to 2 minutes (RFC 4271 peer oscillation damping).
  Otherwise a peer whose UPDATEs are rejected, or that rejects ours, would reconnect and
  fail many times a second.
- When the router stops, the sessions end first (Cease/Administrative Shutdown), and from then
  on every connection is refused (`rejecting connection ... this router is stopping`) while
  the rest stops. A neighbor that connected again in that second would otherwise get a session
  that dies silently, and keep the routes until its hold timer expires.
- **maximum-prefix N [warning-only] [restart MIN]:** exceeding the limit sends
  Cease/Maximum Prefixes (6/1), or only logs with `warning-only`. `restart` keeps the
  neighbor down for that many minutes.
- **allowas-in [N]**, **as-override**, **remove-private-as [all [replace-as]]**: AS path
  rewriting as in FRR.
- **local-as N [no-prepend [replace-as]]**: see [local-as](#local-as) below.
- **default-originate [route-map NAME]:** under `router bgp` it sends 0.0.0.0/0 and ::/0;
  inside `address-family ipv4|ipv6 unicast` only the default of that family, as in FRR. A
  neighbor adds its own families to those of its peer group. Outbound policy does
  not apply to it; the route-map is applied to the default route itself, and a deny
  suppresses it (FRR's conditional matching against the RIB is not implemented).
- **advertise-map A exist-map|non-exist-map C:** conditional advertisement. Routes
  matching route-map A are sent to the neighbor only while route-map C matches (exist-map)
  or matches nothing (non-exist-map) among the best IPv4/IPv6 unicast routes. Other routes
  are unaffected. The condition is re-evaluated one second after the table changes (FRR
  polls every 60 s) and when the session comes up. Verified against FRR in `lab/condadv`.
- **capability extended-nexthop:** IPv4 routes with IPv6 next hops (RFC 8950), for a
  session over IPv6 between links that may have no IPv4 addresses. Both ends must offer
  it (FRR: `neighbor X capability extended-nexthop`). The kernel route is `ip route
  PREFIX via inet6 ADDRESS`, which needs Linux 5.2 or later. A neighbor without the
  capability is sent our IPv4 address in place of an IPv6 next hop, and if we have none
  on that session it is sent nothing. It is turned on by itself only for interface
  neighbors ([BGP unnumbered](#bgp-unnumbered)).
- **IPv6 next hops to internal peers:** a route learned with a global and a link-local
  next hop is passed to iBGP peers with the global address alone.
- **Our own link-local address as next hop** (RFC 2545): routes with this router as next hop
  (its own, to eBGP neighbors, with `next-hop-self`) carry it beside the global address only
  when the neighbor shares a link with us: its address is in a subnet of the interface that
  has our address, is link-local itself, is routed directly to that interface (a host
  address on a tunnel), or the neighbor is an [interface neighbor](#bgp-unnumbered).
  A neighbor between loopbacks or over several hops gets the global address alone. Up to
  0.12.0 it got the link-local address of our loopback too, and FRR, which prefers that one,
  rejected the routes. With IPv6 routes over an IPv4 session the same is decided by the IPv4
  addresses. A next hop set with `next-hop-ipv6` or `set ipv6 next-hop global` that is not
  an address of ours goes alone too. If the interface has no IPv6 address that the neighbor
  can use, the log says so when the session comes up, and the routes are not sent.
- **next-hop-unchanged**, **shutdown**, **timers KEEPALIVE HOLD** (per neighbor),
  **disable-connected-check**: as in FRR.
- **password:** TCP MD5 signatures (RFC 2385), for sessions either end opens, in every
  VRF and for `bgp listen range` neighbors. See [Session protection](#session-protection).
- **ttl-security hops N** (RFC 5082) sends with TTL 255 and drops packets with a TTL below
  256-N (`IP_MINTTL`). **ebgp-multihop N** sets the outgoing TTL. With `bfd`, iBGP,
  multihop and GTSM neighbors use multihop BFD. For directly connected eBGP
  with `ttl-security hops 1`, bgprouter also watches single-hop BFD (IOS XE)
  alongside multihop BFD (FRR). A transition out of Up on either resets BGP.
  An unused session that never reached Up does not reset the connection.
  Single-hop BFD still requires TTL 255.
- **aggregate-address PREFIX [as-set] [summary-only]:** originated while at least one
  more specific route is selected. `summary-only` stops the more specifics being
  advertised. Without `as-set` the route carries ATOMIC_AGGREGATE.
- **Best path options:** `bgp always-compare-med`, `bgp deterministic-med`,
  `bgp bestpath as-path ignore`, `bgp bestpath as-path multipath-relax`,
  `bgp bestpath compare-routerid`, `bgp bestpath med missing-as-worst`,
  `bgp default local-preference N`. The older eBGP path wins before the router id unless
  `compare-routerid` is set.
- **maximum-paths N / maximum-paths ibgp N:** installs equal-cost paths as a kernel
  multipath route.

### BGP unnumbered

`neighbor IFNAME interface remote-as AS` is a neighbor known by the interface it is on, not
by an address ([bgp_unnum.go](../bgp_unnum.go)). The session runs between the two routers'
IPv6 link-local addresses and carries IPv4 as well as IPv6, so the link needs no addresses
at all. Use it for router-to-router links, typically between the leaves and spines of a
data center fabric, where numbering every link is work with no benefit. It is FRR's
feature and syntax and interoperates with FRR and Cumulus; NX-OS writes it
`neighbor Ethernet1/1`, and IOS XE has no equivalent.

```
router bgp 65001
 maximum-paths 8
 neighbor FABRIC peer-group
 neighbor FABRIC remote-as external
 neighbor FABRIC bfd
 neighbor eth1 interface peer-group FABRIC
 neighbor eth2 interface peer-group FABRIC
 neighbor eth3 interface remote-as 65010
 address-family ipv4 unicast
  neighbor FABRIC activate
  neighbor eth3 activate
  network 192.0.2.1 mask 255.255.255.255
 address-family ipv6 unicast
  neighbor FABRIC activate
  neighbor eth3 activate
  network 2001:db8::1/128
```

**What it needs.** The interface must be up, with IPv6 enabled (a link-local address), and
in the VRF the neighbor is configured in. There must be exactly one other router on the
link. The rest of the neighbor commands work with the interface name in place of the
address; `update-source`, `ebgp-multihop` and `bfd multi-hop` are refused on the neighbor
and ignored when they come from its peer group. IPv4 unicast is active by default and IPv6
unicast is not (`neighbor IFNAME activate`), as for any neighbor.

**Discovery.**

- The neighbor's address is the source of the IPv6 router advertisements heard on the
  interface. Only advertisements with hop limit 255 from a link-local address count
  (RFC 4861). An incoming connection also tells it, if no router is known yet.
- This router announces itself the same way: an advertisement every 10 s, and an answer to
  router solicitations. It has **router lifetime 0**, no prefixes and no flags, so a host
  on the link does not take the router for a default gateway or make an address from it.
  (FRR's own advertisements for its interface neighbors do carry a lifetime: a host on
  such a link takes the FRR router as its default gateway.)
- These advertisements are sent only on interfaces that have an interface neighbor. If
  the interface has its own `ipv6 nd` configuration, that is used unchanged and nothing is
  added. With `ipv6 nd ra suppress all` there the neighbor cannot learn this router,
  unless this router connects first; with `ipv6 nd ra suppress` only if it asks (bgprouter
  does, FRR does not).
- A router is remembered for 30 minutes after its last advertisement. A second router
  heard on the link makes the link **ambiguous**: both are asked for an advertisement, and
  one that does not answer for 25 s is forgotten. That is how a neighbor with a new address
  (a replaced router or a changed MAC address) is followed. When both answer, no new
  session is opened or accepted, the neighbor stays `Idle`, and a WARN log line and `show
  bgp neighbors IFNAME` name the addresses. An established session is kept. The router
  never picks one of them.
- The interface may appear later than the router, disappear and return: discovery starts
  again each time. A link that goes down ends the session at once (iBGP too), unless
  `no bgp fast-external-fallover` is set; the routes over the link are not used meanwhile
  either way.

**Identity.** The neighbor is `eth1` in the configuration, the logs, the show commands, the
API, the metrics and in `clear ip bgp eth1`. The same link-local address may be on several
links (VLANs of one port, for example); sessions, BFD and routes are kept apart by
interface.

**Next hops.**

- The extended next hop capability (RFC 8950) is always offered. IPv4 routes are installed
  as `192.0.2.2 via inet6 fe80::1 dev eth1`, and `maximum-paths` spreads them over several
  such links. Without the capability on the other end IPv4 routes need an IPv4 address on
  the link; a log line says so when there is none.
- Routes from an interface neighbor always use its link-local address on the session's
  interface, even if it also sends a global one. `show ip bgp` shows them so.
- Toward the neighbor, the next hop is the interface's global IPv6 address with the
  link-local one, or the link-local address in both places when there is no global one, as
  FRR does.
- A link-local next hop means nothing beyond its link. Routes passed on to another
  neighbor, iBGP without `next-hop-self` included, get this router's own address. If it has
  none of the family for that session, the route is not sent.
- VPNv4, VPNv6 and labeled unicast need a next hop that others can reach: use a numbered
  session (between loopbacks, for example) for them. EVPN works, since its next hop is
  the VTEP.

**Security.** A connection is accepted only from a link-local address, on the configured
interface, and only from the router known there. Link-local packets are never forwarded, so
nobody beyond the link can reach the session; `ttl-security hops 1` adds the hop limit check.
Anyone *on* the link can claim to be the neighbor, so use `password` or TCP-AO where the
link is shared. A neighbor with a key gets a listening socket of its own on the
interface's link-local address, so neighbors with the same link-local address on two links
can have different keys, in one VRF or several
([session protection](#session-protection)). Such a key needs Linux 4.13.

**BFD** (`neighbor IFNAME bfd`) runs single-hop on the interface to the learned address, for
iBGP too.

**Differences from FRR.** `v6only` is accepted and kept, but changes nothing: FRR without
it may use the other end of an IPv4 /30 or /31 on the link instead, bgprouter always uses
link-local addresses. `peer-group` in a VRF names a [group of that VRF](#peer-groups-in-a-vrf).

FRR lab, with duplicate link-local addresses, ECMP, a VRF, link failures and a host on the
link: `bash lab/bgp-unnumbered/verify.sh`.

### Scale

`BGP_SCALE_N=1000000 go test -count=1 -run TestBGPFullTable -v -timeout 30m .` loads a
1M IPv4 + 200k IPv6 table from two peers: about 4.5 s for the first full feed, 3.3 s to
export it to an iBGP peer, 1.8 GB of heap (about 1.5 KB per destination with two paths).
Attribute sets are shared between routes, UPDATEs pack routes with identical attributes,
and the main RIB keeps one entry per prefix.

### ADD-PATH

RFC 7911 for the IPv4 and IPv6 unicast and multicast families. `neighbor X addpath-rx`
advertises the receive capability: a path identifier then accompanies every prefix, and
paths from one peer with different identifiers live side by side in the RIB, each taking
part in best-path selection. `neighbor X addpath-tx-all-paths` sends every usable path of a
prefix (best first) under a stable identifier; `addpath-tx-bestpath-per-AS` sends the best
path of each neighboring AS; `addpath-limit N` caps the paths per prefix. Both directions
can be combined. The capability is only advertised when configured (FRR advertises receive
by default). `show bgp neighbors` lists the negotiated mode. EVPN/VPN families have no
ADD-PATH. Verified against FRR with `bash lab/addpath/verify.sh`.

Receiving from a neighbor that sends all paths (`addpath-tx-all-paths` on FRR or IOS):

- Equal paths from that neighbor are decided by the lower path identifier, as on FRR
  (`best (Path ID)`), so the choice does not depend on the order they arrived in. The
  ECMP set (`maximum-paths`) is ordered by neighbor and identifier.
- Such a neighbor sends every path of a prefix again when one of them changes. A path
  that arrives unchanged (same identifier, attributes, weight and validation state) is
  ignored: it keeps its age, so the eBGP `Older Path` rule does not swap the best path,
  and nothing is re-advertised or written to the FIB. Before this, such re-sends made
  the best path and the kernel route flip between equal paths. The same applies to any
  neighbor that repeats an unchanged route.
- Soft-reconfiguration inbound stores every path by prefix and identifier; a withdrawal
  removes only the path it names, and `show ip bgp neighbors X received-routes` lists
  each path.
- Dampening keeps a flap history per path, so one flapping path does not suppress the
  neighbor's other paths to the prefix.

`lab/addpath/verify.sh` checks this against an FRR hub with `addpath-tx-all-paths`: the hub
re-sends its two equal paths (`clear bgp ... soft out`) and the best path and the kernel
route must stay put; the stored received routes must hold both paths.

### Backup paths (PIC)

```
router bgp 65000
 address-family ipv4 unicast
  bgp additional-paths install
 address-family vpnv4 unicast
  bgp additional-paths install
```

Without this, a failed exit is repaired in this order: the failure is noticed, the session
goes down, every route of the neighbor is removed, the best path of every prefix is selected
again, and the new routes are written. With `bgp additional-paths install` the second choice
of each prefix is computed beforehand and handed to the routing table with the best path. When
the best path can no longer forward, the routing table switches by itself, before BGP has done
anything. BGP converges afterwards and usually finds the kernel already right.

- **What triggers the switch:** the link to the next hop goes down, the next hop no longer
  resolves, BFD reports the neighbor down (`neighbor X fall-over bfd`), or, for a VPN
  route in a VRF, the label switched path or VTEP toward the remote PE is lost.
- **Which path is the backup:** the best of the remaining usable paths that leaves through
  another next hop, and is not already used by multipath. A second path with the same next
  hop is no backup, because it fails together with the first.
- `bgp additional-paths select backup` only computes and shows the backup. `install`
  computes and installs it; `select backup` is not needed with it.
- Families: IPv4 and IPv6 unicast, in the default table and in VRFs
  (`address-family ipv4 vrf NAME`), VPNv4 and VPNv6. The option under
  `address-family vpnv4` or `vpnv6` holds for the routes of all VRFs. There, a second PE's route
  with the same route distinguisher is imported as the backup; normally only the best one is.
- `show ip bgp` marks the backup with `b`; `show ip route PREFIX` has a line
  `Backup via ...`, with `in use` after a switch.

What to expect:

- The backup router must forward the traffic. If it still points back to this router for the
  prefix, packets loop until it has converged too.
- The switch writes each affected prefix, so it takes longer with more prefixes. The Linux
  kernel has shared next hop objects, but it deletes such an object together with all its routes when the
  interface goes down, so they are not used. VPP gets the same change in batches.
- A failure that nobody notices is not repaired faster. For a neighbor that goes silent
  behind a switch, configure BFD; otherwise the hold time decides.
- It costs memory for one more route per prefix.

### Best external

When the best path is internal, a border router tells the other routers of its AS nothing
about its own external path, so they cannot prepare for the loss of the exit in use.
`neighbor X advertise best-external` (for one internal neighbor) or
`bgp additional-paths select best-external` (for all of them) advertises the best external
path to internal neighbors that would otherwise get nothing for the prefix. The router itself keeps
forwarding through its best path. Under `address-family vpnv4` or `vpnv6` a VRF's CE
route is exported to the other PEs although the VRF prefers another PE's route; this needs
different route distinguishers on the PEs. Combine it with `additional-paths install` on the
receiving routers. `show ip bgp` marks the path with `x`.

### Outbound route filtering

```
router bgp 65000
 address-family ipv4 unicast
  neighbor 192.0.2.2 prefix-list WANTED in
  neighbor 192.0.2.2 capability orf prefix-list send
```

RFC 5291 and 5292: the router sends its inbound prefix-list to the neighbor, which then does
not send the routes that the list would refuse. `receive` accepts and applies the neighbor's list, `both`
does both. The other side must be configured with the opposite direction; `show ip bgp
neighbors X` shows what was negotiated, `show ip bgp neighbors X received prefix-filter` the
neighbor's list.

- The inbound prefix-list is still applied here. ORF saves messages; it is not a
  security measure.
- A changed prefix-list is sent again without a session reset. `clear ip bgp X in
  prefix-filter` sends it by hand and asks for the routes again.
- Changing the capability itself resets the session, as every OPEN capability does.
- With `receive`, routes are held back until the neighbor's list arrives, at most 30 seconds.
- The capability and type are the standard ones (3 and 64). The pre-standard codes of old
  IOS releases are not understood.

### Backdoor, table-map and unsuppress-map

- `network 203.0.113.0 mask 255.255.255.0 backdoor`: the eBGP route for this prefix gets
  the distance of local routes (200, or the third value of `distance bgp`) instead of 20, so that an IGP
  route is preferred and BGP is the way out when it is gone. The network is not originated.
- `table-map NAME`: the route-map's `set metric` and `set tag` change the route in the
  routing table, not the one advertised. With `filter`, routes that the map denies are not installed, but
  still advertised. Use that only on a route reflector that is not in the forwarding path:
  anybody who sends traffic here for such a route loses it.
- `neighbor X unsuppress-map NAME`: a neighbor also gets those routes hidden by an
  `aggregate-address ... summary-only` that the route-map permits.

### AIGP

```
route-map ORIGIN permit 10
 set aigp-metric igp-metric
router bgp 65000
 address-family ipv4 unicast
  network 203.0.113.0 mask 255.255.255.0 route-map ORIGIN
  neighbor 192.0.2.2 aigp
```

RFC 7311, for several ASes under one administration: the attribute carries the accumulated
IGP metric, so that a router can choose the shortest way overall. A route with it is
preferred to one without, and among those with it the lowest sum of the attribute and the own metric to
the next hop wins, after local preference and before the AS path length.

- It is exchanged **only** with neighbors that have `neighbor X aigp`; from others it is
  discarded. Enable it on all routers of the AS (or on none): routers that rank paths differently
  can form loops.
- `set aigp-metric N` or `igp-metric` puts the attribute on a route. In an inbound route-map
  `igp-metric` counts as 0, because the metric is not known yet.
- A router that sets itself as next hop adds its metric to the previous next hop.
- `neighbor X aigp send med` also sends the value as MED, for a neighbor that does not know the
  attribute.
- `bgp bestpath aigp ignore` leaves it out of the comparison. FRR has the opposite default:
  it compares the attribute only with `bgp bestpath aigp`.
- A malformed attribute, or one flagged transitive, is discarded and the route is kept.

### Slow peers

A neighbor that reads its updates more slowly than they are produced makes its output queue
grow. Each session has its own queue, so it delays no other neighbor, but a flapping prefix is
queued again and again, and the session is reset when the queue reaches its limit.

- `bgp slow-peer detection [threshold SECONDS]` (300 by default, 5 to 3600) reports a neighbor whose oldest
  waiting message is older than that: a log line, `show ip bgp summary slow`, and the
  metric `bgprouter_bgp_neighbor_slow`. The state ends when the queue is empty.
- `bgp slow-peer split-update-group dynamic [permanent]` also relieves the queue. On IOS
  it moves the neighbor out of its update group. There are no update groups here; instead, further
  changes for the slow neighbor are remembered per prefix and each is sent once, in its last state, when the
  queue has drained. With `permanent` this stays until `clear ip bgp X slow` or the end of the session.
- `neighbor X slow-peer detection [threshold N|disable]` and `neighbor X slow-peer
  split-update-group static|dynamic [permanent|disable]` set it per neighbor or peer group. `static`
  treats the neighbor as slow all the time.

### Waiting for the forwarding table

`bgp suppress-fib-pending`: a route learned from a neighbor is advertised only when this
router can forward it.

- **Refused** by the kernel or VPP: withdrawn from the neighbors until a retry succeeds.
- **Pending** (VPP is still writing it, or a VPN route has no label switched path yet): a new
  route is held back; one that was advertised before stays.
- **Not installed on purpose** (another protocol's route forwards, `table-map ... filter`,
  a kernel without MPLS): advertised as without the command.

`show ip bgp PREFIX` says `Not advertised: installation in the forwarding table pending` or
`failed`. The kernel answers every write at once, so on the kernel dataplane the command only matters for routes that
are refused; on VPP it also delays the first advertisement by the time of a batch.

### Link bandwidth

```
router bgp 65000
 maximum-paths 4
 address-family ipv4 unicast
  bgp dmzlink-bw
  neighbor 192.0.2.2 dmzlink-bw
```

- `neighbor X dmzlink-bw` gives the routes of a directly connected eBGP neighbor the speed of
  the link as a link bandwidth community, which internal neighbors with
  `send-community extended` receive.
- `bgp dmzlink-bw` shares the traffic of multiple paths (`maximum-paths`) in proportion to their
  communities. If one of the paths has none, all share equally. A route that is passed on with this
  router as next hop carries the sum of its paths (cumulative bandwidth).
- `set extcommunity bandwidth MBPS` sets it by route-map, `cumulative` to the sum of the
  multiple paths, `num-multipaths` to their number. The community stays in the AS unless
  `transitive` is given. FRR makes it transitive unless told `non-transitive`.
- `maximum-paths [ibgp] N` also works in `address-family ipv4|ipv6 vrf NAME`, per family.
- Linux weights are whole numbers up to 256, so shares are rounded.

### Confederations

`bgp confederation identifier N` and `bgp confederation peers M` (one line per member AS)
implement RFC 5065. `router bgp` holds this router's member AS; a neighbor whose AS is a
listed peer is a confederation eBGP session (shown as "external (confederation member)").
Inside the confederation the router announces its member AS in OPEN, prepends it as an
AS_CONFED_SEQUENCE segment (types 3 and 4 are decoded and printed as `(65001 65002)` and
`[...]`), keeps LOCAL_PREF, MED and the next hop, and treats the path as internal in best-path
selection. Toward true eBGP peers the confederation segments are removed, the identifier is
prepended and OPEN announces the identifier. Confederation segments do not count toward the
path length or the neighboring AS. A path containing the member AS in a confederation
segment, or the identifier from outside, is a loop. `no-export` stops at the confederation
border, `local-AS` (no-export-subconfed) at the member border. Verified against FRR with
`bash lab/confed/verify.sh`.

### Graceful shutdown

`bgp graceful-shutdown` (FRR's command; RFC 8326) drains the router before maintenance
without dropping a session. While it is configured:

- every route sent to any neighbor carries the GRACEFUL_SHUTDOWN community (65535:0),
  added after the outbound route-map so that a map cannot remove it (`no neighbor X
  send-community` still does);
- routes sent to iBGP and confederation neighbors have local preference 0;
- routes received from eBGP neighbors get local preference 0 and the community here too,
  so this router prefers any other exit as well.

Neighbors that honour the community (FRR, this router, IOS with a route-map matching it)
move traffic to other paths; the router keeps forwarding meanwhile. It applies to every
BGP instance, VRFs included. Turning it on or off evaluates the stored routes again and
re-advertises them (route refresh where no Adj-RIB-In is kept), logged as `graceful
shutdown on=true|false`; sessions are not reset. Default: off. Check the effect with
`show ip bgp neighbors X advertised-routes` and `show ip bgp PREFIX` (`localpref 0`,
`Community: graceful-shutdown`). Neighbors that ignore the community are not drained.

### Graceful restart

[bgp_gr.go](../bgp_gr.go) is the helper side, [bgp_grrestart.go](../bgp_grrestart.go) the
restarting side (RFC 4724, with the N bit of RFC 8538); configuration and operation are in
[configuration.md](configuration.md#bgp-graceful-restart) and
[operations.md](operations.md#bgp-graceful-restart).

- **Capability (64).** Flags: R (0x8000) while this process defers after a restart, N
  (0x4000) always, restart time in 12 bits. Each family the session carries is listed;
  the F bit (0x80) is set for IPv4/IPv6 unicast and VPNv4/VPNv6 when the kernel kept the
  routes over the restart (not on VPP), and after the process has converged. On a fresh
  start the F bit is clear until then, so neighbors that still hold routes from before a
  reboot flush them at once.
- **What survives a graceful stop.** The kernel FIBs ignore deletions of protocol `bgp`
  routes and every write once the stop begins (`grExiting`), so a fallback route never
  replaces a BGP route on the way down. VRF and L3VNI devices are left in place: deleting
  them detaches their ports, and the kernel would flush the VRF tables. Layer 2 does not
  survive: the devices of L2 VNIs, of EVPN over MPLS and of VPLS go with the daemon. So the
  router withdraws its own EVPN routes except type 5, and its VPLS routes, and waits up to a
  second until they are sent (`grWithdrawDead`): helpers would keep them as stale and send
  frames here. Then the sessions are closed without a NOTIFICATION. The marker file `<api socket>.gr` tells the next process
  that the stop was planned.
- **Restart.** At startup the router lists the `proto bgp` routes in the main table and
  the VRF tables (a netlink dump). Every BGP instance created during the startup (the
  default one and the VRF instances) waits until each of its neighbors that advertised
  graceful restart has sent End-of-RIB for every family; shut-down, dynamic and mesh
  neighbors are not waited for, and neither are neighbors without graceful restart once
  they are up. Until then its End-of-RIB markers are held back (its UPDATEs are not: they
  only refresh what the helpers hold). When the last instance is done, or
  `select-defer-time` expires, the router deletes the listed kernel routes that the new
  process did not write or delete itself (a delete names table, prefix and protocol, so a
  route someone else replaced is left alone), except those that [only wait for a
  path](#routes-that-wait-for-a-path). Best-path selection is not deferred: a route
  learned again replaces the old one in place, so forwarding never has a gap.
- **Helper.** Routes are kept for every family the peer listed (RFC 4724 4.2), unless a
  NOTIFICATION ended the session (without the N bit, or a Hard Reset with it). The
  peer's next OPEN decides: families without the F bit are flushed at once, the others on
  End-of-RIB or after `stalepath-time`.
- **A NOTIFICATION is always read.** A neighbor that stops for good sends one and closes
  the connection. If a message of ours cannot be written because of that, the session
  still reads what the neighbor sent before it ends, so the routes of a router that is
  gone are not kept as those of one that restarts.
- **Connection collisions.** When both routers connect at once, the connection that loses
  (by router ID) never comes up, even if the neighbor's KEEPALIVE arrives before it is
  closed: it cannot leave stale routes behind.
- **Hard Reset.** With the N bit, administrative Ceases (maximum prefixes, shutdown,
  neighbor removed, reset) are sent as Cease/Hard Reset (subcode 9) whose data is the
  inner error code, subcode and data. FRR 10.2.1's bgpd aborts on a Hard Reset whose data
  is shorter than code and subcode, so the encoding matters.
- **A stop is final.** From the moment a full stop has closed the sessions, no session comes
  up any more, from either side, while the rest of the router stops. Such a session would
  announce the routes again and end without a NOTIFICATION, and the neighbor would keep
  forwarding to a router that is gone until the restart time is over.

#### Routes that wait for a path

After a restart, BGP often has its routes back before the router knows the way to their next hops:
an LDP neighbor comes up later, or the IGP does. A VPN route cannot be written without the transport
label. The kernel still has the old route, which usually works. So at convergence the router keeps
each old route that a neighbor still announces and that only lacks its path
([bgp_grhold.go](../bgp_grhold.go)). This holds for every restart that keeps routes, `reload live`
included, and for every transport: LDP, segment routing, labeled unicast, RSVP-TE and SRv6.

Such a route goes

- when the new one is written: in place, without a gap;
- at once, when its last announcement is withdrawn or the route changes its VPN label, labeled unicast
  label or SID. Packets with the old one could end in another VRF;
- when `select-defer-time` has passed since the start (default: `restart-time`, 120 s). A route
  whose next hop never returns does not stay.

Nothing needs to be configured. The log says `graceful restart: converged ... waiting_for_a_path=N`, later `no kept
route waits for a path any more` with `given_up=N` for those deleted by the timer. `show ip bgp neighbors`
shows how many wait.

What the router cannot know:

- Whether the old **transport** label is still valid, because that is what it waits for. A neighbor
  that kept its labels forwards the traffic; one that has forgotten them drops it, as it would be dropped
  without the route. A neighbor that has given the number to something else meanwhile
  could send it astray, for `select-defer-time` at most. Routers avoid that: LDP implementations do not
  reuse labels at once.
- Whether a route is still good when its only remaining announcement has a next hop that the IGP no longer
  reaches. It is kept until the timer too.

The entries for labels that neighbors send to this router (`show mpls forwarding-table`) are a different
matter: they are never removed at convergence. Entries of the previous process stay until they are written again, and at
least three minutes or `select-defer-time` plus 10 seconds, whichever is longer.

A router that runs LDP or segment routing also waits for these to start before it writes a route
without a transport label. Before, such a route took the place of a working one for a moment.

### Long-lived graceful restart

[bgp_llgr.go](../bgp_llgr.go) implements RFC 9494 on top of the helper:
`bgp long-lived-graceful-restart stale-time N` adds the LLGR capability (71: per family
AFI, SAFI, flags with the F bit, 24-bit stale time) to every OPEN that carries graceful
restart, for the same families. When a neighbor that sent it goes away, its routes are
graceful restart stale for its restart time, then long-lived stale for min(its stale time,
ours): the paths are copied with `LLGR_STALE` (65535:6) added, lose best path to any path
without it (the first step of the decision, `LLGR stale` in the reason), and are not
exported to neighbors without the capability. Paths with `NO_LLGR` (65535:7) are dropped
then. A family the returning neighbor no longer lists with the LLGR F bit is flushed, as for
graceful restart; End-of-RIB ends the phase. See
[configuration.md](configuration.md#bgp-long-lived-graceful-restart).

### Route flap dampening

`bgp dampening [HALF-LIFE [REUSE SUPPRESS MAX-SUPPRESS]]` (defaults 15 min, 750, 2000,
60 min) applies RFC 2439 dampening to eBGP routes, with FRR's penalties: 1000 per
withdrawal and 500 per attribute change. A route whose penalty reaches the suppress limit
stays in the table but is not selected or advertised until the penalty decays below the
reuse limit (checked every 5 s). iBGP routes are never dampened. `show ip bgp
dampened-paths` (also `flap-statistics`) lists routes with a history. With ADD-PATH each
received path has its own history; a route sent again unchanged is not a flap. Not implemented:
per-neighbor or route-map dampening parameters, and clearing history on session reset.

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
| Inbound | The neighbor's prefix-list, its filter-list (an as-path access list: `neighbor X filter-list NAME in`), then its route-map. A denied route counts as withdrawn. |
| Outbound | The neighbor's prefix-list, filter-list and route-map, then `send-community` filtering. |
| Origination | The route-map of a `network` or `redistribute` statement. |
| VRF leaking | `import map` and `export map`. |

The neighbor's prefix-list, filter-list and route-map are taken per address family: a
filter configured inside `address-family FAMILY` ([bgp_afpolicy.go](../bgp_afpolicy.go))
applies to routes of that family and replaces, for that family, the one configured under
`router bgp`, which applies to every family. Labeled unicast routes use their unicast
family's filters. A peer group's filters fill in what the neighbor leaves unset, filter by
filter and family by family.

A filter-list is an as-path access list (`bgp as-path access-list`); a path that matches
no entry is denied, as on IOS. Changing a neighbor's prefix-list, filter-list or route-map,
or a list it names, applies by soft reset without resetting the session.
`show ip bgp filter-list|prefix-list|route-map NAME` shows which paths of the table a
list or map permits (a route-map's sets applied to the copy shown).

### Peer groups in a VRF

A peer group is defined and used inside the VRF, as on IOS, and does there what it does in the
default instance ([bgp_vrfgroup.go](../bgp_vrfgroup.go)):

```
router bgp 65000
 address-family ipv4 vrf RED
  neighbor CE peer-group
  neighbor CE remote-as 65010
  neighbor CE password SECRET
  neighbor CE prefix-list CE-V4 in
  neighbor 192.0.2.2 peer-group CE
  neighbor 192.0.2.3 peer-group CE
  neighbor 192.0.2.3 remote-as 65011          ! its own setting wins
  bgp listen range 198.51.100.0/24 peer-group CE
  bgp listen limit 50
 exit-address-family
 address-family ipv6 vrf RED
  neighbor CE peer-group
  neighbor CE prefix-list CE-V6 in
  neighbor 2001:db8::2 peer-group CE
 exit-address-family
```

- **A group belongs to one VRF.** The same name in two VRFs, or in a VRF and in the default
  instance, means separate groups. A group of the default instance cannot be used in a VRF: a
  neighbor that names a group its VRF does not have runs on its own settings, and
  `configure terminal` and the log warn about it. It needs a `remote-as` of its own then.
- **The IPv4 and IPv6 address families of one VRF share the group**, as they share the neighbor
  and its session. AS, password, TCP-AO, timers, BFD, `update-source` and every other setting that
  is not kept per family is one setting: it is shown in both blocks, and typing or removing it in
  one changes both. `prefix-list`, `route-map`, `filter-list`, `capability orf`, `aigp`,
  `unsuppress-map`, `advertise best-external` and `dmzlink-bw` belong to the block they are typed in.
  A member takes from the group what its block has: a group's IPv4 filter never applies to IPv6.
- **Activation.** A member is active in each family whose block it appears in, unless the group
  is not: `no neighbor GROUP activate` in a block takes its members out of that family, except
  one with `neighbor X activate` of its own. `no neighbor X activate` takes out one member.
- **Listen ranges** accept neighbors that connect to the VRF. The range belongs in the block of its
  own address family, and `bgp listen limit` holds for the ranges of that block. The group's password
  protects the range on the VRF's own listening socket; TCP-AO needs configured neighbors, as in the
  default instance. Dynamic neighbors carry all the families the group is active in. A range
  in the VRF comes before a neighbor of the default instance with the same address.
- **Removing.** `no neighbor GROUP peer-group` in either block removes the group from the VRF:
  its lines in both blocks, its listen ranges and the memberships. A member that had no
  settings of its own goes with it, and one that has some needs a `remote-as` to stay.
- **Changes on a running router** are those of the default instance: filters and what only
  changes the routes sent are applied without a reset, BFD on the running session, a changed session
  setting resets the members that inherit it, and a change of the listen ranges restarts BGP
  in that VRF ([reconfiguration.md](reconfiguration.md)).

`show bgp vrf RED peer-group [CE]` lists the groups with their members, `show bgp vrf RED
neighbors` names each neighbor's group. JSON: `peer_groups` and `listen_ranges` in the VRF's `bgp`,
as in the default instance's. A neighbor's `inherited_families` are the blocks it appears in
without an activation of its own; without that list, `families` and `deactivated_families` it
is in both.

BGP sessions of a VRF end in the router whichever dataplane forwards, so all of this is the same
with `dataplane vpp`. FRR lab: `bash lab/vrfgroup/verify.sh`.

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

### A link that goes down

OSPFv2, OSPFv3, IS-IS, Babel, EIGRP and RIP follow the link of their interfaces, always; there is
no command for it. When an interface loses its carrier, is shut down or is deleted
([igp_linkdown.go](../igp_linkdown.go)):

- **Its neighbors go down at once,** without waiting for the dead interval or the hold time.
  The router gives up the role of DR or DIS there. The link and its network leave the router
  LSA or LSP, a network LSA of this router is flushed, and SPF runs. In the
  [lab](operations.md#fast-reroute-lab) the traffic moves to the other path in well under a
  second, as with FRR.
  Babel drops the routes through those neighbors and tells the others in the same moment. EIGRP
  goes on with its feasible successors, or asks the other neighbors; RIP sends a triggered update.
- **When the link returns** the interface starts over: hellos at once, and on a broadcast
  network the state `Waiting`, so that the router does not take the DR's role from another.
- **Covered:** the default table and VRFs, subinterfaces, bundles, bridges and unnumbered
  links. The kernel reports each of these itself. On VPP the port's own link counts, for its
  subinterfaces too; see [vpp.md](vpp.md).
- **Passive interfaces and loopbacks** have no neighbors: only their network is withdrawn.
  A bridge or VLAN interface without any active port has no link, so its network is not
  advertised either, as on IOS.
- **Not covered:** sham links and virtual links, which depend on a route, not on an interface.
- **A failure behind a switch** leaves the carrier up. Only BFD or the dead interval sees it.
- **A flapping link** does not cause a storm of SPF runs. The first event runs SPF at once; the
  following ones wait as `timers throttle spf` says. Without that command they use a hold time
  of 200 ms that doubles up to 5 seconds, or the protocol's own tick when that comes first:
  once a second for OSPF, twice for IS-IS. IS-IS follows `spf-interval MAX INITIAL SECOND` or
  `spf-delay-ietf` in the same way, and only that: with an initial delay, the first run waits
  for it too. LSAs keep their minimum interval. There is no `carrier-delay` command.
- **Graceful restart:** a router that helps a neighbor stops when the link to it goes down.
  A router that restarts itself waits up to 10 seconds for a link that goes away meanwhile:
  a flap does not end the restart, and a link that stays away does not hold it up.
  That limit also holds when the kernel is slow to answer about the interface. An interface
  that is only not open yet, whose link is not known to be lost, is waited for without it.
  All this holds for the only link of an area as well, and also when the instance's own look
  at its interfaces, every two seconds, finds the loss before the kernel's report.
- **Order:** backup paths ([PIC](#backup-paths-pic), fast reroute) switch first, then the IGPs
  act and end the BFD sessions of the neighbors they drop. With `mpls ldp sync` (OSPFv2 and
  IS-IS), the first router LSA or LSP with the returned link already has the metric that LDP's
  state asks for, and the holddown starts again.
  None of this waits for a configuration change that is being applied.

`show ip ospf interface`, `show ipv6 ospf interface` and `show isis interface` show such an
interface as down. An event that gets lost is noticed within two seconds, by the check that
also finds deleted interfaces.

### Fast reroute

```
router ospf 1
 fast-reroute per-prefix enable prefix-priority low
ipv6 router ospf 1
 fast-reroute per-prefix enable prefix-priority low
router isis
 fast-reroute per-prefix level-2 all
```

Loop-free alternates (LFA, RFC 5286) for OSPFv2, OSPFv3 and IS-IS, off by default. After
each SPF run the router computes, for each prefix, another neighbor that can take the
traffic when the next hop fails: one whose own shortest path does not lead back through this
router. The routing table keeps it beside the route and switches to it by itself, before the
protocol has noticed the failure. The protocol converges afterwards at its own speed.
All options are in [configuration.md](configuration.md#fast-reroute).

- **What triggers the switch:** the link to the next hop loses its carrier or goes down,
  or BFD reports the neighbor (`ip ospf bfd`, `ipv6 ospf bfd`, `isis bfd`). Configure BFD
  wherever a neighbor can disappear while the link stays up, behind a switch for example.
  Otherwise the dead interval or hold time decides, as without fast reroute. A lost link is
  [acted on at once](#a-link-that-goes-down) without fast reroute too: what it saves then is
  the time of the SPF run and the route updates.
- **Equal-cost paths** need no alternate: with fast reroute, a path over a failed link or to
  a lost neighbor is left out at once and the others carry on.
- **Which alternate:** the policy of IOS as far as it applies: a path that is a shortest path
  itself, then one through another interface, then the lowest metric, then one that avoids the
  next hop router, then one that avoids its LAN. `tie-break` lines replace this list.
- **Which routes:** those inside the area, from other areas and external ones. The alternate
  is a neighbor in the area the route is computed in. An external route whose AS boundary
  router is reached through several areas gets none, because a neighbor may prefer another
  area. Routes over virtual links and sham links get none either.
- **Not before the neighbor's LSA or LSP shows its link to this router.** Until then its way
  back through this router would not be seen. After an adjacency comes up, alternates
  through it therefore come with the neighbor's next LSA, usually within seconds.
- **IS-IS multi-topology:** IPv6 alternates come from the IPv6 topology with its own metrics, IPv4
  ones from the IPv4 topology. With `multi-topology transition` or without it there is one graph for both.
- `show ip route PREFIX` prints `Backup via ...`, with `in use` after a switch. `show ip
  route repair-paths` lists the routes that have one. `show ip ospf fast-reroute`, `show ipv6
  ospf fast-reroute` and `show isis fast-reroute` say what an alternate protects against, or
  why a prefix has none.
- Traffic that LDP label switches through this router follows the alternate too, if the
  alternate has sent a label for the prefix.

What to expect:

- **Not every prefix has an alternate.** It depends on the topology and the metrics. In a
  ring, the routers opposite the destination often have none. `show ... fast-reroute
  prefix-summary` gives the share. [TI-LFA](#ti-lfa) covers the others; remote LFA (RFC
  7490) is not implemented.
- An alternate that is not `node-protecting` may fail with the primary if the whole next hop
  router is gone, not only the link to it. Prefer node protection with `tie-break
  node-protecting index 1`, or insist on it with `required`.
- The distances the choice is based on are those before the failure. While the network
  converges, routers can disagree for a moment and loop packets, as after any change;
  [microloop avoidance](#microloop-avoidance) helps against the most common case.
- The computation takes one SPF run per neighbor after each own run.
- Changing it does not touch adjacencies.

**Measured** in `bash lab/fastreroute/verify.sh`: see
[operations.md](operations.md#fast-reroute-lab).

Internals: [igp_lfa.go](../igp_lfa.go) has the computation, which knows no protocol: a
graph, adjacencies, and per route the nodes that attach the prefix.
[igp_lfa_proto.go](../igp_lfa_proto.go) fills it from each protocol's SPF tree,
[igp_frr.go](../igp_frr.go) has the configuration, and the switch is the one of the
[BGP backup paths](#backup-paths-pic) ([rib_pic.go](../rib_pic.go)). A route knows only the
nodes that attach its prefix at this router's best cost, so the distance computed for a
neighbor is an upper bound; it stands on the smaller side of every inequality, which keeps
the result loop-free.

#### TI-LFA

```
segment-routing mpls
!
router isis
 segment-routing mpls
 fast-reroute per-prefix level-2 all
 fast-reroute ti-lfa level-2
router ospf 1
 segment-routing mpls
 fast-reroute per-prefix enable prefix-priority low
 fast-reroute per-prefix ti-lfa
```

Topology-independent LFA (RFC 9855) for OSPFv2 and IS-IS, off by default. It repairs also
where no neighbor is a loop-free alternate, by sending the packet along the path the
network will use once it has converged without the failed link. The path is written down as
[segments](segment-routing.md): the label of a router as far as the others already
forward clear of the failure, the label of a single link where they would send the packet
back. As long as a path is left and its routers run segment routing, there is a repair.

- **`fast-reroute per-prefix ...` chooses the prefixes, `ti-lfa` the kind of repair.** Without the
  first line nothing is computed. Where TI-LFA finds nothing (no segment routing on the way,
  `maximum-metric`), a plain alternate is used if there is one.
- **It replaces the plain alternate** also where one exists: the repair is then the path the
  traffic takes after convergence anyway, so it moves once, not twice. Often it needs no label.
- **What it protects against:** the link to the next hop; the next hop router as well when
  that costs neither a longer path nor more labels. `tie-break node-protecting index N` asks for
  a path clear of that router wherever one exists, and `broadcast-interface-disjoint` for one
  clear of the LAN; with `required` there is no repair otherwise. The other `tie-break`
  attributes are for plain alternates and do not apply. Shared risk groups are not known.
- **Labelled traffic is repaired too:** packets that arrive with a prefix SID's label, and
  so VPN traffic that only passes through, get the repair's labels as soon as the failure is
  noticed. A plain alternate serves such packets the same way.
- **A prefix without a SID** is repaired for IP packets. At the end of the segments they
  go on by their address. Labelled traffic (LDP, a VPN toward that prefix) is not, because
  nothing says which label the router there expects.
- `show isis fast-reroute` and `show ip ospf fast-reroute` print the segments, as routers and
  links (`FROM-TO`), and the whole label stack; `prefix-summary` counts the prefixes that need them.

Limits: OSPFv3 has plain alternates only, also with segment routing; segments of the prefix's own address family only; adjacency SIDs that
others put on packets are not repaired; at most 8 segments. The kernel and VPP take such
stacks; a pseudowire or EVPN over MPLS carries at most two transport labels and is not repaired over more, and
the [eBPF fast path](mpls-ebpf.md) leaves stacks of more than three labels to the kernel.

- **With [traffic engineering](mpls-te.md):** a prefix that `autoroute announce` sends into a tunnel
  keeps the IGP's own path, and under that the repair path. Packets take the first of the three
  that works; labelled ones that the tail would not know never take the tunnel, and are repaired
  as if there were none.
- **With [SRv6](srv6.md):** a locator is repaired like any IPv6 prefix, with MPLS labels, not with
  SIDs. Its packets may use the repair if the interface they leave on is in the SR domain; the
  routers after that decide for themselves, at their own border. Each label takes 4 bytes that the
  [MTU of the domain](srv6.md#mtu) does not count, so packets of full size may not fit while
  the repair is in use: leave the customers' MTU some bytes below the limit.
- **With [flexible algorithms](segment-routing.md#flexible-algorithms):** their labels are never
  repaired, because the repair may use links that the algorithm leaves out.

#### Microloop avoidance

```
router isis
 microloop avoidance protected
 microloop avoidance rib-update-delay 3000    ! ms, default 5000
```

After a failure the router that saw it computes its new path first. If it uses that path at
once, the next router may still know only the old one and send the packets back, until it has
converged too. With this option (RFC 8333; OSPFv2, OSPFv3, IS-IS; off by default) routes that
are on their repair path stay there for the delay, while the others converge; then the new
route is used.

- It helps with failures of a link or neighbor of this router, for the prefixes that have a
  repair path. A failure further away, and a link that comes back, change routes at once.
- Sometimes only the router at the other end notices, or notices first (it lost the carrier, its
  BFD timer ran out before ours). When its link state stops listing the link while the adjacency
  still stands here, that counts as a failure of the link: the routes go to their repair path and
  wait. OSPFv2 does so on every kind of link, OSPFv3 and IS-IS on point-to-point links; on their
  broadcast networks such a failure changes routes at once.
- An adjacency that ends for another reason counts too, on every kind of link: its dead or hold
  timer ran out, the neighbor does not hear this router any more, or the databases are exchanged
  again, or the neighbor [stopped](#stopping-an-igp) and said goodbye. The routes take their repair path at that moment. When the adjacency is back before the delay is over, the routes never left the link.
- A neighbor that restarts with [graceful restart](#graceful-restart) has not failed: while this
  router helps it, its routes stay as they are, without repair or delay.
- A route waits only while the new path costs what the repair path costs. If anything else has
  changed since, the new route is used at once. With TI-LFA the two are the same path, so
  they agree; a plain alternate often costs more, and then nothing is delayed.
- Choose a delay longer than the slowest router needs for SPF and its forwarding table.

Internals: [igp_tilfa.go](../igp_tilfa.go) searches the shortest paths that remain
without the failure, router by router, one label a step, for the first router from which the
destination is reached clear of the failure on *every* equal-cost path (`taint`). It gets node and
adjacency SIDs as a `tiTopo` from [sr_isis.go](../sr_isis.go) and
[sr_ospf.go](../sr_ospf.go). A node SID that two routers or two prefixes claim is not used.
The repair carries the segments and the router they lead to (`PathNH.end`), not the destination's
own label: the RIB asks segment routing for it (`repairLabels`), so a changed SID or a conflict needs
no new SPF. For labelled packets `srCompute` keeps a repaired entry beside each label
(`srResult.guard`), and the RIB's `OnFailure` makes `SR.Run` use them. They come from the IGP's
own paths and not from the RIB, where the prefix may be in a tunnel or belong to another protocol. `TestTILFAProperties`
follows every repair through random networks in which the others have not noticed the failure.
[igp_microloop.go](../igp_microloop.go) is the delay (`keep`) and compares what the neighbors
list from one SPF run to the next (`farEnd`); adjacencies that end without BFD or the link
saying so are reported as they end (`lost`), not with the next SPF run; `release` takes such a report back when no route here needs it any
more, because another protocol may use the same next hop. Lab: `bash lab/tilfa/run.sh`
([operations.md](operations.md#ti-lfa-lab)).

### Stopping an IGP

When the router stops, restarts without a graceful restart, or an OSPF, OSPFv3 or IS-IS
instance is removed or has to start again, the instance says goodbye
([igp_goodbye.go](../igp_goodbye.go)): on every interface with a neighbor it sends one more
hello that lists no neighbor. A neighbor takes the adjacency down at once and moves its traffic
to another path, instead of sending it to a stopped router until its dead interval (OSPF, 40 s
by default) or hold time (IS-IS, 30 s) ends. There is nothing to configure.

- OSPFv2 and OSPFv3: the empty neighbor list is the 1-WayReceived event of RFC 2328. On
  non-broadcast networks each neighbor gets its own, virtual links and sham links are included.
- IS-IS: on a LAN the hello of each level lacks the neighbor's address, on a point-to-point
  circuit its three-way state is Down (RFC 5303). Its hold time is 1 s, for a neighbor
  that does not do the three-way handshake.
  Before that hello it purges its own LSPs (remaining lifetime 0). Without this, a LAN whose
  designated router stops is worse off than after a crash: FRR (10.2) goes on announcing its
  link to the pseudonode when no neighbor is left there, and all routers would compute paths
  through the stopped one while its LSPs live, up to 20 minutes. After a restart the router
  continues above the purges' sequence numbers, which its neighbors give back to it.
- The goodbye is sent once. Where it is lost, the timers do their work as before.
- With a planned [graceful restart](#igp-graceful-restart) of the instance, or of
  [BGP](#graceful-restart), whose next hops the IGP finds, no goodbye is sent: the neighbors
  are to keep their routes. A crash or a loss of power sends none either.
- Protocols that share a BFD session with FRR: when one instance is removed, FRR's protocol
  leaves the session and FRR says plain Down on it, so another IGP over the same link loses its
  adjacency for about a second. This was so before too, at the end of the dead interval.

`lab/igpgoodbye/verify.sh` measures the outage at FRR neighbors.

### IGP graceful restart

[igp_gr.go](../igp_gr.go) holds what OSPFv2 ([ospf_gr.go](../ospf_gr.go), RFC 3623) and
OSPFv3 ([ospf6_gr.go](../ospf6_gr.go), RFC 5187) share; the helper side is in
[ospf_grace.go](../ospf_grace.go). Configuration: [configuration.md](configuration.md#ospf-graceful-restart).

- **Graceful stop.** Before the routers' units are taken down, each instance with `nsf ietf`
  (or `graceful-restart`) originates a grace LSA per non-passive interface: OSPFv2 type 9
  (link-local opaque), Link State ID 3.0.0.0 (opaque type 3, instance 0); OSPFv3 type 0x000B,
  Link State ID the interface ID. TLVs: grace period (type 1, 4 bytes), restart reason (type 2,
  1 byte: 1 = software restart) and, OSPFv2 on broadcast networks, the interface address (type
  3). It waits up to a second for acknowledgements (retransmitting every 250 ms), then freezes:
  no LSA is originated and no SPF runs while the instance is torn down. The kernel FIBs ignore
  deletions of the kept protocols' routes during the stop (`grKeptProtos`, as for BGP), and the
  marker `<api socket>.gr-ospf` / `.gr-ospf6` holds the stop time and the grace period.
  An address family of `router ospfv3` has a marker of its own (`.gr-ospf6-ipv4` for IPv4).
- **Restart.** At startup the router lists the main table's routes with kernel protocol 188
  (`ospf`; OSPFv3 routes use the same number, IPv6 family, as FRR's) and hands them, with the
  end of the grace period, to the starting instance. The instance runs hellos and database
  exchange as usual, but keeps `originateAll` and SPF frozen: received copies of its own LSAs
  are installed without being flushed or re-originated. On broadcast networks it takes the DR
  and BDR from its neighbors' hellos while its interface is still waiting. Exit: every
  point-to-point neighbor and the DR (or, as DR, every router in the pre-restart network
  LSA) of each link in its pre-restart router LSA is full again, and no neighbor is still exchanging or loading; or a
  full neighbor's router LSA (point-to-point) or the DR's network LSA no longer lists this
  router; or the grace period ends. Exit originates every LSA (sequence number above the copy
  the neighbors gave back), flushes the grace LSAs, runs SPF (the RIB writes the routes) and
  deletes the listed kernel routes that were not written again. Without a copy of its router
  LSA it exits once every neighbor it forms an adjacency with is full, or after a dead
  interval with none.
  An interface the kernel has not answered about yet (`interface not ready, will retry ...
  waiting for the kernel`) counts as missing neighbors, so the restart goes on until it is
  open; IS-IS does the same. An interface that does not exist is not waited for.
  Nobody finishes the restart of a protocol or address family that was removed from the
  configuration between the stop and the start: its kernel routes are deleted at the end of
  startup (log line `graceful restart: no longer configured`). OSPFv2 and OSPFv3's IPv4
  family have the same kernel protocol number, so when only one of the two is left, the
  routes go when that one has finished. A start after the grace period deletes the kept
  routes at once (`graceful restart: too late, starting normally`).
- **Live upgrade** ([igp_live.go](../igp_live.go)). `reload live` does the same for every instance, also
  without `nsf ietf` and in VRFs. Those in VRFs have no marker files: the handover lists them, with
  the sham links that were up, which the restart waits for before it originates. What one protocol
  redistributes from another is offered by the RIB until the source has its routes again
  ([live_redist.go](../live_redist.go)): otherwise an IGP that is back before BGP would withdraw them.
- **Helper.** A helped neighbor's hellos are taken only as a sign of life: neither a missing
  1-way listing nor a changed DR/BDR changes its state or triggers an election (RFC 3623 3.2,
  as FRR does), so the segment's DR stays the restarting router. Its database description
  packets restart the exchange (sequence mismatch from Full), and it stays in our router and
  network LSAs until helper mode ends.
- **BGP.** BGP's sweep (`grRestart.finish`) waits until no IGP is restarting, plus two
  seconds, so that BGP paths whose next hops resolve through IGP routes are usable again
  before stale BGP routes are deleted.

### local-as

`neighbor X local-as N` makes the router appear to that neighbor as AS N instead of the
`router bgp` AS, as on IOS and FRR. Use it to move a router to a new AS without
reconfiguring every neighbor at once, or to show one AS to a provider from a VRF.

- **The OPEN carries N.** The neighbor must be configured with `remote-as N`; with the real
  AS it refuses the session (Bad Peer AS).
- **The session is external** whenever the neighbor's `remote-as` differs from N, even
  when it equals the `router bgp` AS. That is the usual migration: `router bgp 64500`,
  `neighbor 192.0.2.2 remote-as 64500`, `neighbor 192.0.2.2 local-as 65005 no-prepend
  replace-as`, and the neighbor, still in AS 64500, configured with `remote-as 65005`.
  `show ip bgp neighbors` then says `local AS 65005 no-prepend replace-as, external link`.
- **Outbound:** N is prepended in front of our AS (`N 64500 ...`). With `replace-as` our
  real AS is left out and N alone is sent (`N ...`).
- **Inbound:** N is prepended to routes learned from the neighbor, so they look as if
  they came through AS N; `no-prepend` leaves the path as received.
- **Loop check:** a route whose AS path contains N, or our real AS, more often than
  `allowas-in` permits (default 0) is dropped, as on IOS. In the migration example the
  neighbor's routes carry 64500, so they are dropped unless `allowas-in` is set.

A `local-as` that cannot describe an external session is **ignored**, with a warning in
the log (`local-as ignored`), and the neighbor behaves as if it had none. Older releases
accepted these, so they are not configuration errors: the router still boots. That is a
`local-as` equal to the `router bgp` AS or to the neighbor's `remote-as`, and one on a
`remote-as internal` neighbor, a confederation peer or a `route-reflector-client`.
`show ip bgp neighbors` prints the real AS for them.

Releases up to 0.3.0 sent the real AS in the OPEN and treated a neighbor whose
`remote-as` was the `router bgp` AS as internal, whatever its `local-as`; see
[upgrades](upgrades.md#behaviour-changes).

## OSPFv2

[ospf.go](../ospf.go), [ospf_area.go](../ospf_area.go), [ospf_auth.go](../ospf_auth.go)
and [ospf_pkt.go](../ospf_pkt.go) implement RFC 2328 and the NSSA of RFC 3101:

- Interfaces can be broadcast (with DR/BDR election), point-to-point, point-to-multipoint,
  point-to-multipoint non-broadcast or non-broadcast (NBMA), each with its own area, hello
  and dead intervals, cost, priority and authentication. [ospf_p2mp.go](../ospf_p2mp.go)
  has the last three: on point-to-multipoint the router LSA has a point-to-point link per
  Full neighbor and a /32 stub for the interface address (RFC 2328 12.4.1.4); on the
  non-broadcast types every packet goes by unicast to the neighbors of `router ospf`
  `neighbor` lines, which are polled at `poll-interval` while silent, and on NBMA a router
  that cannot become DR sends hellos only to the DR candidates (RFC 2328 9.5.1).
- **Joining a LAN.** An interface that comes up on a broadcast or NBMA network first listens
  for the dead interval (40 seconds by default), in state `Waiting`. The wait ends early when
  the backup DR answers, or a DR that has no backup, so joining a running network is quick. No
  election takes place before that: a router with a higher router ID does not take the role
  from the DR. On a LAN where every router starts at once, adjacencies form only after the
  wait; use `ip ospf network point-to-point` (`ipv6 ospf network point-to-point`) on links
  with two routers, or a shorter dead interval. OSPFv3 behaves the same.
- The full adjacency state machine runs: Hello, database description, LS request,
  update and acknowledgement, with reliable flooding.
- **Areas.** Each area has its own link state database. A router with interfaces in the
  backbone and another area is an ABR: it originates router LSAs with the B bit, and
  summary LSAs (type 3) and ASBR summaries (type 4) into every attached area. Routes
  learned from a non-backbone area are not re-advertised into other non-backbone areas.
  An ABR looks only at the backbone's summaries.
- **Area ranges** summarize an area's intra-area routes toward the others, with the
  highest component cost or a fixed one; `not-advertise` hides the range and its
  components, `substitute` announces another prefix.
- **Summaries of externals** ([ospf_summary.go](../ospf_summary.go)): `summary-address`
  replaces the type 5 and 7 LSAs this router would originate, redistributed or translated, by
  one; `area ID nssa range` does so for the translated LSAs of one area and is tried first.
  Both run when externals are collected and translated, before origination, so a component
  is never announced and withdrawn again. A translated type 2 summary has the highest metric
  plus one (RFC 3101 3.2). An active summary installs a blackhole route as an OSPF route with
  distance 254, which the RIB, the kernel and VPP take like any other; for `area range` that is
  opt-in (`discard-route internal`).
- **Area settings change in place** ([ospf_areaopts.go](../ospf_areaopts.go)): `applyAreas`
  rebuilds them from the configuration and marks origination and SPF as due. Only the area type,
  which hellos carry, restarts the instance.
- **Area filter lists:** `area ID filter-list prefix NAME in|out` drops type 3 summaries
  an ABR would originate into (`in`) or out of (`out`) an area, through a prefix list.
  Type 4 (ASBR) summaries and external routes are not filtered.
- **Stub areas** get no AS-external LSAs or ASBR summaries and a default route from the
  ABR (`default-cost`). With `no-summary` (totally stubby) the default is all there is.
  The E bit in hellos must match, or no adjacency forms.
- **NSSA** areas carry type 7 LSAs. An ASBR in the NSSA originates them with a forwarding
  address; the reachable NSSA ABR with the highest router id translates them, unless
  another one sets the Nt bit (always translates), into type 5 LSAs for
  the rest of the AS and sets its E bit. An NSSA ABR floods a type 7 default into the
  area (a type 3 default for `no-summary`) unless `no-default-information` is set.
- **Route selection** follows RFC 2328 16.4: intra-area, inter-area, type 1 external,
  type 2 external. Equal-cost paths are installed as a multipath route (`maximum-paths`, 8
  by default; up to 32 are collected, and the lowest next hops are kept).
- **Authentication:** simple password and MD5 (RFC 2328 appendix D), with a monotonic
  cryptographic sequence number against replays. With several MD5 keys the last one signs, and
  while a neighbor has not used it yet every packet is sent once per key
  ([ospf_ifopts.go](../ospf_ifopts.go)). Keys are read per packet, so a change resets nothing.
- **Fast hellos** (`dead-interval minimal`) announce a hello interval of 0 and a dead interval
  of 1 s, and the received hello interval is not compared. A second ticker runs while an
  interface uses them.
- **Virtual links** ([ospf_vlink.go](../ospf_vlink.go)) are added, changed and removed in place,
  with timers and authentication of their own. Grace LSAs on them (FRR sends them) are
  acknowledged and ignored: a virtual link goes down while its far end restarts.
- **A database exchange that fails five times in a row** is tried again once per
  retransmission interval (OSPFv2 and OSPFv3, [ospf_ddguard.go](../ospf_ddguard.go)), instead
  of at once. The log says `db exchange restart` with the reason.
- Redistributed routes are originated as type-5 external LSAs (type 7 in an NSSA).
  Received E1 and E2 externals are both handled, and their route tag is on the route.
  An external with a forwarding address follows the route to that address; on a connected
  network the address itself is the next hop. When the address is unreachable the LSA is
  not used (RFC 2328 16.4). Each `redistribute` line can set the
  metric (default 20), the type (default E2) and a route-map that filters routes and
  sets metric, type and the LSA's route tag ([igp_policy.go](../igp_policy.go)).
- **Link state IDs.** Prefixes with the same network address and different lengths
  (10.0.0.0/8 and 10.0.0.0/16) get distinct IDs: the longest keeps the address, the others
  set host bits (RFC 2328 appendix E, [ospf_lsid.go](../ospf_lsid.go)). A prefix keeps its ID
  as long as it is announced, and a new one does not take the ID of an LSA that is still out
  there: FRR 10.2.1 keeps the old route when the mask of an LSA changes.
- **Opaque LSAs** (RFC 5250, [ospf_opaque.go](../ospf_opaque.go)) of type 9, 10 and 11
  are stored and flooded, to neighbors that set the O-bit in their database
  descriptions (this router sets it there and nowhere else), whatever they contain: this
  router sits between traffic engineering routers without taking part.
  It originates and reads the grace LSA and, with [segment routing](segment-routing.md) on,
  router information, extended prefix and extended link LSAs, and with
  [traffic engineering](mpls-te.md) on, TE LSAs.
- `default-information originate` adds a type 5 default, conditional on a default in the
  RIB unless `always`; it takes the same metric, type and route-map options.
- **Unnumbered links.** An interface whose only IPv4 address is a /32 and that is not a
  loopback, which is what `ip unnumbered Loopback0` leaves, is an unnumbered link. It
  runs as point-to-point whatever `ip ospf network` says (another type is logged as
  `unnumbered interface runs as point-to-point`). Every packet on it goes to
  224.0.0.5, because the neighbor's address is on no subnet of the link. The router LSA
  names the link by its ifindex in the Link Data field (RFC 2328 12.4.1.1) and adds no
  stub network for it, so several unnumbered links can borrow the same address. Routes
  through it are installed `onlink` (`via 10.255.0.2 dev eth1 onlink`), since the kernel
  has no connected route to the neighbor. This is the form FRR and IOS use, and FRR
  treats a /32 on a point-to-point interface the same way. The borrowed address itself
  is advertised only if OSPF runs on the loopback that owns it. FRR lab:
  `bash lab/ospfunnum/verify.sh`.
- Passive interfaces are advertised but form no adjacencies; `passive-interface default`
  makes that the rule and `no passive-interface NAME` the exception.
- `network PREFIX WILDCARD area A` statements ([ospf_network.go](../ospf_network.go))
  are expanded into interfaces from a scan of the kernel's IPv4 addresses every 2
  seconds; the expanded set is applied with the same in-place reconfiguration as a
  configuration change. The primary address decides, as on IOS; if only a secondary matches,
  OSPF runs from that secondary (IOS would not run at all).
- **Secondary addresses.** Hellos, adjacencies, network LSAs and the transit link use the
  interface's primary address only. The network of every secondary address is a stub
  network in the router LSA with the interface's cost (a loopback's /32: metric 0), and an
  ABR summarises it. With `ip ospf N area A` all secondaries are advertised; on an
  interface that a `network` statement enabled, those that a statement of the same area
  covers, as on IOS. A change is picked up within 2 seconds and re-originates the router
  LSA; no adjacency is touched. `redistribute connected` leaves out what OSPF advertises
  itself, and still exports an uncovered secondary. Not advertised: a host address inside
  another subnet of the same link (a VRRP virtual address), and anything on an unnumbered
  link. IOS's `secondaries none` does not exist here: use `network` statements to
  leave a secondary out. FRR lab for OSPFv2, OSPFv3 and IS-IS:
  `bash lab/igpsecondary/verify.sh`.
- `max-metric router-lsa` (RFC 6987) sets the metric of transit, point-to-point and
  virtual links in our router LSAs to 65535 (stub links keep theirs), permanently or for
  `on-startup` seconds after the process starts; OSPFv3 does the same to all its router
  LSA links. `distance` changes the administrative distance of OSPF routes, and `distance
  ospf intra-area|inter-area|external` per route type.
- `auto-cost reference-bandwidth` derives the cost of interfaces without a configured
  cost from the kernel's link speed ([ospf_autocost.go](../ospf_autocost.go)); unknown
  speeds count as 10 Mbit/s. Without it the cost stays 10.
- **Graceful restart** (RFC 3623), both sides; see [IGP graceful restart](#igp-graceful-restart).
- `timers throttle spf|lsa` and `timers lsa arrival` ([ospf_throttle.go](../ospf_throttle.go),
  OSPFv2 and OSPFv3) replace the one-second timer by an event-driven schedule with
  the IOS exponential back-off (START, then HOLD, doubling to MAX; reset after twice MAX
  without a run). A wake-up timer runs the pending SPF or origination pass under the
  instance lock; without the commands the engine behaves exactly as before.
- Authentication: none, simple password, keyed MD5 (`ip ospf message-digest-key`) or a key
  chain with HMAC-SHA-1/256/384/512 (RFC 5709) or MD5 keys, selected by lifetime
  ([ospf_keychain.go](../ospf_keychain.go), [keychain.go](../keychain.go)). FRR lab:
  `bash lab/ospfauth/verify.sh` (also checks SPF/LSA throttling).
- **Preference of paths**: between several ways to an AS boundary router or a forwarding address,
  intra-area paths win over inter-area ones, and then the cost decides. This is `compatible rfc1583`,
  on by default as on IOS. With `no compatible rfc1583` (RFC 2328 16.4.1), intra-area paths through
  another area than the backbone win over all others whatever they cost, and among the rest,
  intra-area through the backbone or inter-area, the cost decides. An external route's metric
  type and type 2 metric come first in both. An area range has the highest cost of its parts either way,
  where IOS and FRR in RFC 1583 mode take the lowest: give it one with `area ID range ... cost N`.
  OSPFv3 has the default rules only.
- **Border routers** (RFC 3509): a router with an interface in the backbone and in another area is one,
  and uses only the backbone's summaries while it has a full neighbor there (virtual links
  count). Without one it uses those of its other areas for itself and passes none on.
  `ospf abr-type` changes that ([ospf2_opts.go](../ospf2_opts.go)); a PE instance always looks at the
  backbone only.
- Prefix suppression, TTL security, `max-lsa` and the other
  [options](configuration.md#ospfv2-options) are in the same file. OSPF packets are always sent with DSCP CS6.
- Loop-free alternates: [fast reroute](#fast-reroute).
- Several areas on one link: [multi-area adjacencies](configuration.md#ospf-multi-area-adjacency) (RFC 5185).
- Not implemented: demand circuits.
  [igp-parity.md](igp-parity.md) compares every feature with FRR.

## OSPFv3

OSPFv3 (RFC 5340) is in [ospf6.go](../ospf6.go) (neighbors, DR election, flooding),
[ospf6_spf.go](../ospf6_spf.go) (origination, SPF, status), [ospf6_pkt.go](../ospf6_pkt.go)
(codecs) and [ospf6_sock_linux.go](../ospf6_sock_linux.go) (raw IPv6 protocol 89).

- **Per link:** adjacencies run over link-local addresses (`ff02::5`/`ff02::6`); next
  hops are the neighbor's link-local address plus the interface index. An interface is
  named by name or by one of its addresses. The kernel fills in and checks the
  pseudo-header checksum (`IPV6_CHECKSUM`).
- **Addresses may change.** A global address added to or removed from a running
  interface is advertised or withdrawn within about two seconds, and the adjacencies
  stay (log: `interface prefixes changed`). The same holds for the IPv6 prefixes in
  IS-IS. A recreated device gets its link-local address first, so OSPFv3 usually starts
  before the global one is there.
- **No global address needed.** A link with only its link-local address forms
  adjacencies and carries routes: an IPv4-unnumbered link runs OSPFv3 unchanged. The
  same link-local address on several interfaces (`fe80::1` set by hand on each) is fine,
  because next hops carry the interface index. An interface without even a link-local
  address (IPv6 disabled on it) is retried every 2 seconds until it has one.
- **Every global address** of an interface is advertised. One added or removed while OSPFv3
  runs is picked up within 2 seconds, without touching the adjacency.
- **LSAs:** router, network, link (link-local scope), intra-area-prefix, inter-area-prefix,
  inter-area-router and AS-external, each flooded in its own scope (link, area or AS).
  DR and BDR are router IDs, and the DR's network LSA is identified by its interface ID.
- **Areas:** several areas per router (ABR), inter-area summaries, `area X range` with
  `not-advertise` or `cost`.
- **Stub areas:** `area X stub [no-summary]` and `area X default-cost N`. Interfaces in a
  stub area clear the E-bit in hellos and database descriptions, and a neighbor whose E-bit
  disagrees is ignored (RFC 5340 section 4.2.2). No AS-external LSA is flooded into, accepted
  from or listed for a stub area; the ABR originates a default inter-area prefix (`::/0`,
  cost 1 or the default cost), and with `no-summary` (totally stubby) nothing else, no
  inter-area routers either. Verified against FRR with `bash lab/ospf6stub/verify.sh`.
- **LSA types this router does not know** are stored and flooded in the scope their type
  names when their U-bit is set, else only on the link (RFC 5340 section 4.5.2), so a
  neighbor with extensions forms an adjacency ([ospf6_interop.go](../ospf6_interop.go)).
- **Virtual links** ([ospf6_vlink.go](../ospf6_vlink.go)): a backbone link through a transit
  area, a type 4 link in the router LSA. After each SPF run the link is created, moved or
  removed according to the path to the far router inside the transit area, whose length is its
  cost. Its packets go between global addresses: each end announces one in the transit area as
  a /128 with the LA-bit, whatever prefix suppression says, and takes the other's lowest such
  address. The interface IDs start at 2^29, which no kernel interface has. AS-external LSAs do
  not go over the link, because the transit area has them. Routes over the link leave through the
  next hops of that path and are not announced back into the transit area. As in OSPFv2, a shorter path
  through the transit area to something behind another border router (RFC 2328 16.3) is not looked for.
- **Point-to-multipoint and NBMA** ([ospf6_ifopts.go](../ospf6_ifopts.go)): as in OSPFv2, with
  neighbors configured by link-local address on the interface. A point-to-multipoint interface
  announces its addresses as host prefixes with metric 0 and the LA-bit instead of the link's
  prefix (RFC 5340 4.4.3.9), because not all routers on it hear each other.
- **Prefix suppression** (RFC 6860): the prefixes are left out of the intra-area-prefix LSA of
  a point-to-point link and, on a broadcast link, out of the link LSA (so that no designated router
  announces them) and of the network's prefix LSA. The topology does not need them in OSPFv3.
- **Area and external options** ([ospf6_opts.go](../ospf6_opts.go)): summaries, NSSA options,
  filter lists and discard routes share the code of OSPFv2 where the formats allow it. The
  settings are copied into the running areas; only a change of the area type restarts the
  instance, because the type is in every hello.
- **Router bits:** a router with the R-bit clear (FRR `stub-router administrative`) is
  reached but not used as transit, one with the V6-bit clear is left out. All router LSAs
  of a router with several are read.
- **Authentication:** the RFC 7166 authentication trailer with HMAC-SHA-1, -256, -384 or
  -512 (`ipv6 ospf authentication key-id N hash-algo ALG key SECRET`). Hello and database
  description packets carry the AT-bit; the digest covers the packet, the trailer and the
  sender's link-local address, the key is derived as in RFC 7166 section 4.5 (key plus the
  protocol id 0x0001, hashed when longer than the digest), and a per-neighbor 64-bit
  sequence number stops replays. The kernel checksum is switched off on such an interface
  (the checksum field is zero, as FRR sends it). The implementation reproduces a Hello
  captured from FRR byte for byte (`TestOSPF6AuthFRRVector`) and interoperates with ospf6d
  (`bash lab/ospf6auth/verify.sh`). IPsec authentication of OSPFv3 packets (RFC 4552) is not implemented.
- **Redistribution:** IPv6 routes are originated as AS-external LSAs, type 2 by default,
  with their route tag; the router sets the E flag in its router LSA. An ABR announces
  the ASBRs of its area and of the backbone into its other areas. Forwarding addresses and
  tags of received externals work as in OSPFv2. A type 7 LSA carries a global address of
  the router in the area as forwarding address, a loopback's first; without one it is not
  translated.
- **Routes:** intra > inter > E1 > E2, equal-cost multipath (up to 8). Routes enter the
  RIB with protocol `ospf6` (distance 110) and show as `O` in `show ipv6 route`.
- **Instances:** an instance ID per interface (`ipv6 ospf 1 area 0 instance N`, default 0).

Show commands: `show ipv6 ospf`, `show ipv6 ospf neighbor|interface|database|route|border-routers|summary-prefix|virtual-links`, and
`show ospfv3` for every instance.

### OSPFv3 address families

OSPFv3 carries IPv4 as well (RFC 5838): `router ospfv3 N` with `address-family ipv4
unicast` and `address-family ipv6 unicast`
([configuration.md](configuration.md#ospfv3-address-families)). Use it to run one IGP for
both protocols, over links that need no more than link-local IPv6 between the routers.
The engine's part is [ospf6_af.go](../ospf6_af.go); the model, and how it resolves into
instances, [ospfv3_config.go](../ospfv3_config.go).

- **One instance per family and table.** Both run the code above, side by side on the
  same interfaces, and the instance ID in every packet tells them apart: 0-31 is IPv6
  unicast, 64-95 IPv4 unicast (32-63 and 96-127, multicast, are not used). A problem in
  one family leaves the other's adjacencies alone. The price is two hellos per link.
- **Packets are IPv6 in both**, between link-local addresses. An interface needs IPv6
  for OSPFv3 to carry IPv4.
- **AF-bit.** Hellos, database descriptions and LSAs carry the AF-bit (options
  0x000100). An IPv4 instance ignores neighbors without it; IPv6 accepts them, so plain
  RFC 5340 routers (FRR) keep working. An IPv6 instance configured with an instance ID
  above 31 does not set the bit and is what it was before RFC 5838.
- **IPv4 in LSAs:** prefixes of up to 32 bits in one word; addresses (the next hop in the
  link LSA, forwarding addresses) in the first four of the sixteen bytes. The V6-bit is
  for IPv6 only. Prefixes longer than /32 are ignored in an IPv4 instance.
- **Next hops** of IPv4 routes come from the neighbor's link LSA, which holds the first
  IPv4 address of its interface. It need not be in one of our subnets: the route is then
  installed `onlink`. An unnumbered link (a borrowed /32) works the same way. BIRD 3
  does the same; BIRD 2 only when its own address on the link is a /32: with different
  subnets on the two ends it has no routes through us.
- **A neighbor without IPv4 on the link** announces 0.0.0.0, and we use its IPv6
  link-local address as the next hop of the IPv4 routes (`via inet6 fe80::...`), which
  Linux and VPP forward. BIRD 3 announces another address of its own instead, if it has
  one, and we use that. RFC 5838 leaves this case open, and others may not do it: BIRD 2
  drops the routes through a router without IPv4 on the link. Give both ends an address,
  or borrow a loopback's with `ip unnumbered`.
- **MTU.** Database descriptions carry the IPv4 MTU in an IPv4 instance and set the
  M6-bit when the IPv6 MTU differs (section 2.7). The neighbor's IPv6 MTU, which it may
  send in a link-local signalling block, is not read.
- **Routes** have the RIB protocol `ospf6`, code `O` and distance 110. **Beside OSPFv2:**
  at the same distance a prefix that both know goes through OSPFv2, whatever the metrics,
  which do not compare; `distance 109` in the address family turns that around for a
  migration. LDP binds labels to OSPFv3's IPv4 routes as to any IGP's.
- **BFD** runs between the link-local addresses, one session for both families.
- **Graceful restart**, both sides, works per family. The kernel does not tell OSPFv2's
  IPv4 routes from OSPFv3's: with both restarting, stale ones go when both are done.
  With BIRD as the helper, a restart that is over within about two seconds can still
  interrupt traffic for some seconds: BIRD may recompute its routes while the adjacency
  is not Full, or see the old BFD session time out when it no longer helps. FRR as
  another neighbor on the LAN needs `graceful-restart helper enable`, or its new LSAs end
  BIRD's help (strict LSA checking).
- **Not there:** virtual links (RFC 5838 has none for IPv4), multicast families, the
  IPv6 MTU TLV.

Tested against BIRD 2 and 3, which implement RFC 5838 (FRR does not), as DR and not, on a LAN
and a point-to-point link, with areas and externals in both directions:
`bash lab/ospf6af/verify.sh` ([operations.md](operations.md#ospfv3-address-family-lab)).

## IS-IS

The engine is split over `isis*.go` ([isis.go](../isis.go) state and timers,
[isis_adj.go](../isis_adj.go) hellos, adjacencies and DIS, [isis_lsp.go](../isis_lsp.go)
flooding and origination, [isis_spf.go](../isis_spf.go), [isis_auth.go](../isis_auth.go)).

- **Levels:** Level 1, Level 2 or both (`is-type`), one link-state database per level.
  A Level-1/2 router sets the attached bit when its Level-2 topology reaches another
  area; Level-1-only routers then install `0.0.0.0/0` and `::/0` towards the closest
  attached router (`ignore-attached-bit` turns that off). Level-1 prefixes are leaked into
  Level 2 with the up/down bit clear; `redistribute isis level-2 into level-1` leaks
  Level-2 routes down with the bit set, filtered by its optional route-map
  ([isis_levels.go](../isis_levels.go)). `redistribute PROTO level-1|level-2|level-1-2`
  chooses the levels a redistributed protocol enters; without it, Level 2 if the router
  runs it, else Level 1. A Level-1 route beats a Level-2 route to the same
  prefix unless it was leaked down.
- **Circuits:** point-to-point (RFC 5303 three-way handshake, the default; a neighbor
  that does not do it is up as soon as it is heard) and
  `isis network broadcast` with DIS election by priority then MAC, pseudonode LSPs,
  periodic CSNPs from the DIS and one-shot flooding repaired by CSNP/PSNP. The DIS sends
  hellos three times as often.
- **Metrics:** wide (TLV 22/135), narrow (TLV 2/128, metric capped at 63) or transition
  (both); both styles are always parsed. IPv6 uses TLV 236/232. A link with metric
  16777215 and a prefix with a metric above 0xFE000000 are not used (RFC 5305). The
  up/down bit is honoured in both styles.
- **LSPs:** fragmentation across `lsp-mtu`, per-fragment sequence numbers, purge of
  fragments and pseudonodes that are no longer generated, regeneration after a neighbor
  returns one of our LSPs with a higher sequence number. Overload bit (`set-overload-bit`,
  optionally `on-startup N` seconds) stops other routers using us as transit.
- **Authentication:** cleartext, HMAC-MD5 (RFC 5304) and HMAC-SHA-1/256/384/512
  (RFC 5310 with key id) on hellos (per interface), and on LSPs and SNPs (`area-password`
  for Level 1, `domain-password` for Level 2). Packets with a missing or wrong digest are
  dropped.
- **Topologies:** one for both families by default. With `multi-topology` IPv6 has its own
  (RFC 5120): hellos and the first LSP fragment list the topologies (TLV 229), links are in TLV
  222 and prefixes in TLV 237 instead of 236, and SPF runs once per topology
  ([isis_mt.go](../isis_mt.go)). Overload and attached bits are per topology.
- **SPF scheduling:** on the engine's half-second tick, or event driven with a back-off
  ([isis_spfdelay.go](../isis_spfdelay.go)).
- **Graceful restart** (RFC 8706, restarting router and helper, [isis_gr.go](../isis_gr.go)):
  the marker file, the kept kernel routes and the sweep are the ones of all IGPs. The planned
  stop uses the PR bit; a neighbor that ignores it still sees a long hold time, but a
  new process then has to form a new adjacency. The SA bit is not implemented.
- **Other options:** purge originator (RFC 6232, [isis_purge.go](../isis_purge.go)), LDP
  synchronization ([isis_ldpsync.go](../isis_ldpsync.go)), summaries with a Null0 route, and the
  distance per family ([isis_summary.go](../isis_summary.go)).
- **ECMP:** equal-cost paths are installed as one multipath route (`maximum-paths`,
  default 8; 1 turns it off). Routes with `Alt` paths use `RTA_MULTIPATH`.
- **Other:** `default-information originate`, `advertise passive-only`, per-interface
  `prefix-suppression`, `hello-padding disable`, tunable hello/CSNP/LSP/SPF timers,
  `ignore-lsp-errors`.
- **Verified against FRR 10.2.1** in the lab: Level-2 point-to-point with MD5 hellos, and a
  Level-1/2 broadcast LAN where this router wins the DIS election, with MD5 area and
  domain authentication. Multipath, narrow metrics, SHA authentication and leaking are
  covered by in-process tests (`isis_test.go`, two or more speakers over an in-memory
  network) only.
- **Addresses:** the networks of all IPv4 (primary and secondary) and IPv6 addresses of a
  circuit's interface are advertised with its metric (a loopback's with 0), and follow
  changes within 2 seconds without resetting the adjacency. An unnumbered link advertises
  no secondaries.
- Redistributed prefixes are carried at the redistribution level with metric 10, or the
  `metric N` of their `redistribute` line; a `route-map` there filters them and can set the
  metric ([isis_redist.go](../isis_redist.go)).
- Loop-free alternates: [fast reroute](#fast-reroute); with multi-topology each topology has its own.
- Not implemented: topologies other than IPv4 and IPv6 unicast, per-level
  circuit settings.

Show commands: `show isis summary|interface [detail]|neighbors [detail]|database
[level-1|level-2] [detail]|topology|hostname|route`.

## BFD

Bidirectional Forwarding Detection (RFC 5880) finds a dead neighbor in a fraction of a
second, long before a BGP hold timer (90 s by default) or an OSPF dead interval (40 s).
It runs as its own engine (`bfd.go`, `bfd_pkt.go`) and BGP, OSPFv2, OSPFv3 and IS-IS use
it as clients.

Sending and receiving never wait for the kernel's list of links. The engine asks which VRF an
interface is in, and opens the sockets of other sessions, in the background, and uses the last
answer until the new one is there: the kernel can take more than a second for it while links are
created or changed, also by containers beside the router. So an interface that moves to another
VRF is noticed about a second later.

- **Session types:** single hop (RFC 5881, UDP 3784, directly connected, also IPv6
  link-local with an interface) and multihop (RFC 5883, UDP 4784, needs `local-address`).
  Packets leave with TTL/hop limit 255 from a source port in 49152-65535.
- **Protocol:** asynchronous mode, the full Down/Init/Up state machine, jittered
  transmit timers, poll/final sequences, a 1 s start-up rate until the session is Up,
  detect time computed from the negotiated intervals, passive mode, admin shutdown
  signalled with the AdminDown state and diagnostic 7, diagnostics 1, 3 and 7.
  A router that stops sends no AdminDown: a neighbor's clients must not take that for a failure
  (RFC 5882), so one without a goodbye of its own, such as a static route, would keep sending to
  the stopped router, where it now switches after the detection time.
- **Defaults:** detect multiplier 3, receive and transmit interval 300 ms (as FRR).
  Intervals are 10-60000 ms, the multiplier 2-255. Profiles hold shared timers; a peer
  entry overrides the profile.
- **Clients:** `neighbor X bfd [profile P]` (also `fall-over bfd`) resets the BGP session
  when BFD reports the peer down. When the peer, or a `shutdown` in the profile, puts the
  BFD session in AdminDown, BGP stays up (RFC 5882 section 4.2). Adding, changing and
  removing it [does not reset the session](reconfiguration.md#bfd-of-a-running-neighbor). `ip ospf bfd`, `ipv6 ospf bfd` and `isis bfd` watch an
  interface's neighbors once they are Full (OSPF) or Up (IS-IS, both the IPv4 and the
  link-local IPv6 address) and drop them when BFD goes down. The session stays while OSPF
  exchanges its databases again, as with a neighbor that restarts gracefully, and ends with
  the adjacency. Clients create their BFD
  session on demand; a configured `peer` entry with the same address only sets timers.
- **Two sessions with one peer:** BGP and static routes name no interface and OSPF and IS-IS
  do, so between two bgprouters each has a session of its own. When the peer begins one of
  them again, its first packets do not say which. They are given to the session that has
  become silent. While both are heard, they are ignored, for at most one and a half intervals. They are also ignored
  when this router has dropped its end of that session a moment ago and only the other one is left.
- **Static routes:** `ip route PREFIX NEXTHOP [DISTANCE] bfd [multi-hop] [source ADDR]
  [profile NAME]` (and `ipv6 route`) installs the route only while the BFD session to the
  next hop is up and withdraws it when the session goes down.
- **Live upgrade:** `reload live` hands the sessions over and asks the neighbors for a longer
  detection time meanwhile, see [live-upgrade.md](live-upgrade.md#bfd).
- **VRFs:** a session belongs to one table. A BGP neighbor under `address-family ipv4|ipv6
  vrf NAME`, a static route in a VRF (`ip route vrf NAME ...`) and `peer ADDRESS vrf NAME`
  send from sockets bound to the VRF device; a session with an interface (OSPF, OSPFv3,
  IS-IS, `peer ... interface IF`) is in the VRF of its interface and moves with it. The
  same peer address in two VRFs is two sessions with their own state. Single hop,
  multihop, echo, IPv4 and IPv6 all work in a VRF.
  - One listener per port takes the packets of every VRF
    (`net.ipv4.udp_l3mdev_accept`, which the router turns on). The kernel reports the
    interface each packet arrived on, and a packet is only given to a session of that
    interface's VRF, whatever discriminator it carries. One exception: a peer reached
    through a leaked route (`nexthop-vrf`) answers in the VRF of the outgoing interface,
    so the session also accepts packets from there.
    A multihop session's first packets must also have its local address as destination
    (RFC 5883), so two sessions with one peer stay apart.
  - A VRF, interface or address that disappears takes the session down; the socket is
    opened again every second until it is back. The log says so once, then at most every
    five minutes, and once more when the socket is open again.
  - When the address of a neighbor's `update-source` interface changes, its BFD session
    moves to the new address with the next connection attempt.
- **TTL check (GTSM):** the listener reads the received TTL or hop limit. Single-hop
  packets must arrive with 255; multihop packets need at least `minimum-ttl` (default 254).
  Others are dropped and counted.
- **Echo and demand mode:** see
  [configuration.md](configuration.md#bfd-echo-and-demand-mode).
- **Not implemented:** authentication.

Show commands: `show bfd peers [brief|counters]` and `show bfd peer ADDRESS`, in FRR's
layout, with each session's VRF. `lab/bfdvrf` runs nine sessions against three FRR routers
that all have the same addresses, in two VRFs and the default table.

## Multicast: PIM sparse mode and IGMP

IPv4 PIM-SM (RFC 7761) with IGMPv2/v3 for receivers, forwarding through the kernel's
multicast routing (`MRT_*`, `/proc/net/ip_mr_cache`). Enable it with `ip multicast-routing`
and `ip pim sparse-mode` on each interface. Off by default.

- **Neighbors and DR:** hellos with holdtime, DR priority, generation ID and LAN prune
  delay; DR election by priority, then address (by address alone when any neighbor omits the
  priority option); a restarted neighbor is detected by its generation ID. An interface that
  appears, disappears or changes its address joins, leaves or restarts by itself, without
  touching the others.
- **Rendezvous points:** static, from a bootstrap router, or from Auto-RP, see
  [below](#how-a-group-gets-its-rp).
- **Trees:** `(*,G)` shared tree toward the RP, `(S,G)` source trees, and `(S,G,rpt)` prunes.
  A last-hop router switches to the shortest-path tree on the first packet (IOS and FRR do
  the same) and prunes the source from the shared tree; `ip pim spt-threshold infinity`
  keeps it on the shared tree. Joins refresh every 60 s with a 210 s
  holdtime (`ip pim join-prune-interval`, `ip pim keep-alive-timer`). On shared links a prune
  to another router's upstream is overridden with a join when we still need the traffic.
- **Assert:** when two routers forward the same packet onto one link, they compare their
  route to the source (or to the RP for the shared tree): the lower administrative distance
  wins, then the lower metric, then the higher address. The loser stops forwarding onto that
  link, and routers behind the link send their Joins to the winner. The winner repeats its
  Assert before the 180 s of the loser end, and cancels it when it stops forwarding.
  `show ip pim assert` lists both kinds. FRR 10.2.1 does not take part for a
  directly connected SSM source: next to an FRR router on the source's own LAN, both may
  forward and receivers get SSM packets twice. An FRR 10.2.1 router that loses an Assert
  also keeps forwarding until a router behind the link prunes it. bgprouter sends that prune;
  FRR does not, so with FRR both as the loser and as the router that had joined it the link
  carries two copies. If all downstream routers have the same next hop towards the
  source, only one router forwards and no Assert is needed.
- **SSM:** 232.0.0.0/8 by default (`ip pim ssm range`). Source-specific IGMPv3 reports
  create `(S,G)` joins with no RP and no register.
- **Register:** a first-hop router registers sources to the RP through the kernel's register
  VIF, honours Register-Stop, suppresses for about 60 s (a random time, so that many sources
  do not probe at once) and probes with null registers 5 s before
  it ends. The RP replies with Register-Stop when it has no receivers or once the source
  reaches it natively. The kernel decapsulates registers; the daemon only steers the entry.
- **IGMP:** querier election (lowest address), general queries every 125 s (IOS uses 60;
  `ip igmp query-interval`), group- and source-specific queries on leave, IGMPv2 reports
  and leaves, and the full IGMPv3 state table of RFC 3376: sources in INCLUDE mode, blocked
  sources in EXCLUDE mode, both with their own timers. An interface keeps at most 10000
  groups and the instance 100000 multicast routes.
- **RPF:** the IPv4 multicast BGP table (SAFI 2) is consulted first (default table only),
  then the unicast RIB. Among equal-cost paths the first one with a PIM neighbor is used.
- **Not implemented:** dense mode and with it state refresh, and join suppression (every
  router sends its own periodic Joins, which RFC 7761 allows).

### Groups without hosts, limits and filters

- **`ip igmp static-group G [source S]`** forwards the group onto the interface as if a host
  had asked; use it for receivers that do not speak IGMP. Only the DR of the link pulls the
  stream. **`ip igmp join-group`** does the same and also makes the router itself a member, so
  that its kernel answers pings to the group and reports the membership to snooping
  switches. The packets then reach the CPU: prefer `static-group` for real streams.
- **`ip igmp access-group ACL`** decides what hosts may join. A standard list names groups; an
  extended one also the sources (`permit ip host SOURCE GROUP WILDCARD`); an IGMPv2 join counts
  as source 0.0.0.0. Static and joined groups are not filtered. As on IOS, a list that does
  not exist permits everything.
- **`ip igmp limit N [except ACL]`** on an interface, and globally for the instance, caps the
  memberships of hosts: a group, or each source of an SSM group, is one. What is there stays,
  what comes later is refused until one goes. Groups of the `except` list are neither counted
  nor refused. `show ip igmp interface` has the count and the refusals.
- **`ip pim accept-register list ACL`** on the RP: an extended list of (source, group) that may
  register. A refused source gets a Register-Stop and its packets are dropped; a changed list
  applies to running sources at once. It filters Registers only: a source on a link of the RP
  itself never registers.
- **`ip mroute SOURCE MASK {NEIGHBOR | INTERFACE} [DISTANCE]`** sets where multicast from these
  sources is expected (RPF), and so which way the Joins go, without touching unicast routing.
  It also applies to the address of an RP. The longest prefix wins among static lines, and a
  static route wins over multicast BGP and unicast routes while its distance (default 0) is not
  higher than theirs. A line whose interface is down is passed over. Sources on a connected
  link always use that link. `show ip rpf ADDRESS` tells which route decides.

### How a group gets its RP

In this order; within one kind the longest matching group range wins:

1. A static RP (`ip pim rp-address`). **This differs from IOS**, where a learned RP comes
   first unless the line says `override`. Here a router set up with static RPs never follows
   whoever claims to be a bootstrap router; `override` is accepted and changes nothing. FRR
   does the same.
2. Auto-RP, when `ip pim autorp listener` or one of the Auto-RP roles is configured.
3. The bootstrap router (BSR, RFC 5059): among the RPs of the range the lowest priority
   value, then the highest hash of group and RP, then the highest address.

`show ip pim rp mapping` lists everything known, `show ip pim rp-hash GROUP` what is used.

**Bootstrap router.** Every PIM router takes part without any configuration: it accepts the
RP-set only from the RPF neighbor toward the BSR and floods it on, and sends it to a neighbor
that has just started. Two roles need a line:

- `ip pim bsr-candidate IF [HASH-LENGTH [PRIORITY]]`: the highest priority wins the election,
  then the highest address. When the BSR is silent for 130 s, the next candidate takes over;
  a BSR that loses its role by configuration or shutdown says so, and the others elect at once.
- `ip pim rp-candidate IF [group-list X] [interval S] [priority P] [bidir]`: announces this router
  as an RP to the BSR, by default for 224.0.0.0/4 every 60 s. Removing it withdraws it.

`ip pim bsr-border` on an interface keeps bootstrap messages from crossing it, at the edge of
the PIM domain. The hash length spreads groups over several RPs: with 30, four consecutive
groups share an RP; with 0 (default, as on IOS) all groups use the same one.
FRR 10.2.1 seems to hash the range instead of the group (seen in the lab): with a hash length above 0 it takes
another RP than this router (and IOS) for part of the groups, and those are not delivered.
With FRR in the domain, give the candidate RPs of a range different priorities, or make the
hash length 0. FRR as the BSR always announces 30.

**Auto-RP** (Cisco's older protocol): RPs announce themselves to 224.0.1.39
(`ip pim send-rp-announce`), mapping agents publish the choice (highest address) to
224.0.1.40 (`ip pim send-rp-discovery`). With any Auto-RP line, those two groups are flooded
in dense mode, so every router on the way needs at least `ip pim autorp listener`. A deny
line in the group list is announced as a negative range: its groups get no RP.
Auto-RP uses UDP port 496, opened by the firewall's automatic rules.

**Anycast RP** (RFC 4610): several routers have the same RP address, usually on a loopback,
and the unicast routing leads each router to the nearest one. The members tell each other
about active sources with Registers:

```
interface Loopback1
 ip address 10.9.9.9 255.255.255.255     ! the shared address, on every member
 ip pim sparse-mode
ip pim rp-address 10.9.9.9
ip pim anycast-rp 10.9.9.9 10.0.0.1      ! one line per member, this router included
ip pim anycast-rp 10.9.9.9 10.0.0.2
```

The syntax is NX-OS's; IOS XE has no such command and uses [MSDP](#msdp) instead, which works here too. A Register from a
member is never passed on again, so the lists must name every member. When a member dies,
the unicast routing moves its routers to another one, and their next Joins and Registers go
there.

### IGMP and MLD proxy

An Internet provider's IPTV usually expects a host, not a PIM router. With the proxy (RFC 4605)
the router joins the groups on the upstream interface that hosts behind it ask for, and
forwards the streams to them. No RP and no PIM neighbor is needed:

```
ip multicast-routing
ip mroute 0.0.0.0 0.0.0.0 eth0           ! only when the sources are not routed over eth0
interface eth0
 ip igmp proxy-service                   ! upstream: a host, no PIM hellos, no queries
interface eth1
 ip igmp mroute-proxy eth0               ! downstream
 ip igmp access-group IPTV               ! keep local groups (UPnP, 239.255.255.250) at home
```

For IPv6 one line on the upstream interface is enough: `ipv6 mld host-proxy`, for the members on
every other interface. The words are IOS's, but there `ip igmp proxy-service` belongs to
unidirectional links and goes on a loopback; here it goes on the upstream interface. Memberships of
downstream PIM routers count as well. `show ip igmp interface` lists what is joined upstream.
A firewall must let the streams in: a rule for UDP to the groups from the upstream
interface, since nothing went out that they would answer.

### MSDP

With MSDP (RFC 3618) RPs tell each other which sources are active. Use it to receive from
another PIM domain that has its own RP, or between the members of an anycast RP set that
includes Cisco routers. IPv4 only, over TCP port 639; the router with the lower address opens
the session, and the firewall's automatic rules admit the configured peers.

```
interface Loopback0
 ip address 10.0.0.1 255.255.255.255
 ip pim sparse-mode
ip pim rp-address 10.0.0.1
ip msdp peer 192.0.2.2 connect-source Loopback0 remote-as 65002
```

An RP announces the sources that registered with it or are attached to it: at once, then every
60 s. A peer keeps them for 150 s after the last announcement, and also while the session is down. When it has
receivers for the group on its shared tree, it joins the source's own tree; PIM and a unicast
route to the source are needed all the way. Source-specific and Auto-RP groups are never announced.

**Which peer is believed.** To keep announcements from circling, those of an RP are accepted only
from the peer on the way to that RP: the RP itself, the next hop of the route to it, the BGP
neighbor or BGP next hop of that route, or, with `remote-as`, the peer in the first AS of its path.
A router with a single peer accepts everything from it, and so does `ip msdp default-peer`.
Everything accepted is passed on to the other peers. In a **mesh group** every member has a session
with every other one; nothing is passed on inside it, and there is no such check.

**Anycast RP with MSDP:** every member has the shared address as its RP, a session to each other
member from its own loopback, a mesh group, and `ip msdp originator-id` with that loopback. Without the
last line all members announce with the same RP address, and each takes the others' messages for its own.

Limits: 20000 learned sources per instance, fewer per peer with `ip msdp sa-limit`. Data
packets inside announcements are ignored, so a source that sends one packet every few minutes
does not reach other domains. An access list that does not exist permits everything.

### Bidirectional PIM

For groups with many senders (conferences, trading floors, discovery protocols) sparse mode
keeps a tree and a kernel entry per source on every router, and sends each new source
through the RP first. A bidirectional group (RFC 5015) has one tree for all its sources:
packets go up toward the RP address and down to the receivers on the way. There are no
Registers, no source trees and no asserts.

```
ip pim bidir-enable
ip pim rp-address 10.99.0.99 group-list 239.7.0.0/16 bidir
```

- **Every router of the domain needs both lines** (or learns the RP: `bidir` also ends `ip pim
  rp-candidate` and `ip pim send-rp-announce`). It is off by default. Without `bidir-enable`,
  bidirectional RPs are ignored, configured and learned ones; `show ip pim rp mapping` says so.
  IPv6 has the same: `ipv6 pim bidir-enable`, `ipv6 pim rp-address ... bidir`, `ipv6 pim bsr
  candidate rp ... bidir`.
- **The RP is only an address.** Its network is the root of the tree, no router has to own the
  address. An unused address in a network that two routers share (with PIM on both of their
  interfaces there) gives a root that survives one of them. An address on a router's loopback
  works as well.
- **Designated forwarder (DF).** On every link the routers elect, for each RP address, the
  one with the best unicast route to it: lowest distance, then lowest metric, then highest
  address. Only the DF takes packets off the link toward the RP and forwards packets onto it.
  `show ip pim interface df` lists them; `*` marks this router. There is no DF on the RP's own
  link. The election takes about 0.4 s, a handover to a better router 1 s, without a gap.
  When a DF dies, a new one is elected after its hello holdtime (3.5 x `ip pim query-interval`).
- Sources need nothing: a host's packets to a bidirectional group reach the RP's link even
  when nobody listens. IGMPv3 and MLDv2 source lists are treated as membership in the whole
  group. SSM groups are never bidirectional.
- A neighbor that does not announce the capability is logged. It does not take part in the
  election, so packets can be lost or loop there: enable it on all routers or on none.
- Of two equal group ranges learned from the BSR or Auto-RP, the bidirectional one is used.
- **State:** the router makes one kernel entry per source, with its first packet, as in sparse
  mode (at most 100000 routes). The entries of the kernel that need none, (\*,G) together with
  (\*,\*), would also swallow the first packets of new sparse mode sources, and no such source
  would be registered any more. So the routers save the trees and the Joins, but not the
  kernel's entries. On VPP the kernel forwards multicast, as in sparse mode.

`lab/multicast` runs it against `pimbd` for IPv6. For IPv4 no free implementation was found
(FRR and BIRD have none, freeRtr knows only the message names, pimbd sends IPv6 messages
only), so it runs between bgprouters there.

### Multicast in VRFs

`ip multicast-routing vrf NAME` starts an instance of its own for a VRF: interfaces, RPs
(`ip pim vrf NAME ...`), the BSR and Auto-RP, the RPF lookups and the forwarding table are the
VRF's. The interface lines are the same as in the default table. The kernel keeps a multicast
table per VRF (it needs `CONFIG_IP_MROUTE_MULTIPLE_TABLES`); its number is that of the
VRF's routing table (`ip mroute show table N`). Traffic is never forwarded between VRFs.
Between the sites of a VPN on different PEs it crosses the core with a [multicast VPN](mvpn.md).

An `ip pim` line on an interface of a VRF **without** `ip multicast-routing vrf NAME` stays
with the default instance, as in 0.3.0 and earlier, where it cannot forward to other interfaces; the
log says so.

Show commands: `show ip pim [vrf NAME] neighbor | interface | rp [mapping] | rp-hash |
bsr-router | assert`, `show ip mroute [vrf NAME] [GROUP [SOURCE] | count]`,
`show ip igmp [vrf NAME] groups [detail] | interface`. The flags of `show ip mroute` are
those of IOS. `lab/multicast` runs all of this with real streams against FRR's pimd.

### IPv6 multicast: PIM and MLD

`ipv6 multicast-routing` starts PIM sparse mode for IPv6 and MLDv2 (with MLDv1 hosts) on every
interface that has an IPv6 address, except loopbacks; `ipv6 multicast-routing vrf NAME` does it
for a VRF, with an instance of its own. Off by default. It is the same engine as for IPv4:
trees, asserts, registers, the DR, the bootstrap router, anycast RP, groups without hosts,
limits and filters behave as described above. What differs:

- PIM neighbors are link-local addresses. A router's hello lists its other addresses, so a
  unicast next hop that is a global address is matched to its neighbor.
- **Source-specific groups** are ff3x::/32; there is no command to change the range.
- **Embedded RP** (RFC 3956): a group of ff70::/12 carries its RP in the address
  (`ff7e:140:2001:db8::1` means the RP `2001:db8::1`), so no router needs configuration for it.
  On by default as on IOS. It wins over other RPs, except a static one for a range inside
  ff70::/12. The RP itself must have its address as `ipv6 pim rp-address`, or it does not act as
  RP. `no ipv6 pim rp embedded` turns it off, on every router of the domain.
- Candidates name an address of the router instead of an interface:
  `ipv6 pim bsr candidate bsr ADDRESS`, `ipv6 pim bsr candidate rp ADDRESS`.
- Auto-RP does not exist for IPv6. There is no static multicast route for IPv6 (IOS:
  `ipv6 route ... multicast`), and Joins are always sent every 60 s.

FRR's `pim6d` 10.2.1 interoperates as first hop, last hop and RP; the lab runs the bootstrap
router and embedded RPs on bgprouter. The kernel needs `CONFIG_IPV6_MROUTE`, and
`CONFIG_IPV6_MROUTE_MULTIPLE_TABLES` for VRFs.

Show commands: `show ipv6 pim [vrf NAME] neighbor | interface | group-map [GROUP] |
bsr election | bsr rp-cache | assert`, `show ipv6 mroute [vrf NAME] [GROUP [SOURCE] | count]`,
`show ipv6 mld [vrf NAME] groups [detail] | interface`, `show ipv6 rpf [vrf NAME] ADDRESS`.

### BFD startup for BGP

Explicit single-hop and multi-hop override GTSM and AS-based selection. Strict mode advertises capability 74. After exchanging OPEN, it waits for BFD Up before sending KEEPALIVE, even with legacy peers. It checks again before entering Established. The wait is limited to the negotiated hold time or 30 seconds, whichever is shorter (30 seconds for zero hold). In automatic dual mode either watcher can satisfy startup. Loss of an Up watcher resets the BGP session and bypasses graceful restart retention. A Cease/BFD Down notification is attempted with a bounded close delay.

### RPKI origin validation

Use a trusted validating cache on loopback or an isolated management path. The router consumes validated prefix/ASN records over plain TCP (RTR version 1, RFC 8210; version 2 with [ASPA](#aspa-path-validation); version 0, RFC 6810, when a cache knows nothing newer). The validator is responsible for signatures, repositories and trust anchors. BGP origin validation does not authenticate the whole path: a neighbor that leaks a route keeps the right origin. [Roles](#bgp-roles-and-only-to-customer) and [ASPA](#aspa-path-validation) are for that.

For received IPv4 and IPv6 unicast routes, including labeled unicast, the router checks the origin AS before inbound policy. A covering record authorizing both origin and prefix length yields valid. A covered route with no authorization is invalid. AS zero never authorizes an origin. Routes without covering data are not-found. Only invalid routes are dropped by reject-invalid. This means routes can be accepted before initial sync and after cache expiry.

With several caches (`bgp rpki server`), each has its own session and its own records. BGP validates against the union of the synchronized caches of the best (lowest) preference, so two caches of equal preference back each other up without either one's withdrawals hiding the other's records; when all of them are down the next preference is used, and when no cache is connected the best preference with unexpired data. The switch is immediate and only routes whose state changes are imported again. The log line `RPKI caches in use` names the caches after each change.

A cache that closes the connection or cannot be reached is tried again after 1 second, then after 2, 4 and so on up to a minute, so one that restarts is used again soon. The waits start again at 1 second once a connection has brought records and lasted longer than the last wait. The same waits apply to a cache that reports `no data available`, a restart or `corrupt data`. Each new connection asks for the whole table, so a cache that restarted, and has another session ID, need not refuse the query: the old records stay in use until the new ones have all arrived, or until they expire. After any other error report the router waits for the cache's Retry Interval (30 seconds before the first answer).

**Version.** Every connection asks for the highest version first. A cache that refuses it with an error report, or answers in a lower version, is asked in that version at once. One that only closes the connection (or says nothing for 3 minutes) may be older than the version negotiation, or may be starting:

- A version that the cache has served before is not given up because of closed connections, unless it has closed every one for 10 minutes and its records have expired.
- A cache not seen before is asked twice, a second apart, before a lower version is tried. If a lower one then works, the router asks once more from the top after 10 minutes, so that a cache which was only starting does not stay without ASPA records.
- When a cache serves a lower version than before, the log says `RPKI cache serves an older RTR version than before`, with the number of ASPA records that are left.

A completed End-of-Data replaces the active records. Serial queries and notifications update them. Incomplete batches never replace the current snapshot. A lost connection leaves the data in use until its Expire Interval, also while the cache restarts; a protocol error (malformed or inconsistent records, or an Error Report of the cache) ends its use at once, and the cache is sent an Error Report. A route-map can match the state with `match rpki valid|invalid|not-found`. The router retains the received paths (including ADD-PATH IDs) for revalidation, so allow memory for a second route index, even for rejected paths. VPN and EVPN routes are outside the validation scope.

### BGP roles and Only to Customer

A route leak is a route that goes where the business relation does not allow it: typically a
customer with two providers passes the routes of one to the other. BGP roles (RFC 9234) stop
this without any registry. Tell the router what it is toward an external neighbor:

```
router bgp 65001
 neighbor 192.0.2.1 remote-as 65010
 neighbor 192.0.2.1 local-role customer          ! 192.0.2.1 is our transit provider
 neighbor 192.0.2.5 remote-as 65020
 neighbor 192.0.2.5 local-role provider strict-mode
```

| `local-role` | We are | The neighbor must be |
|---|---|---|
| `provider` | its transit provider | `customer` |
| `customer` | its customer | `provider` |
| `peer` | a lateral peer | `peer` |
| `rs-server` | a route server | `rs-client` |
| `rs-client` | a client of its route server | `rs-server` |

The keywords are FRR's. The role is off by default. Three things follow from it:

- **The OPEN carries the role** (capability 9). If the neighbor announces one that does not
  fit, the session does not come up: NOTIFICATION 2/11, Role Mismatch. A neighbor that
  announces none is accepted, unless `strict-mode` is set. Changing the role resets the
  session, because it is negotiated.
- **Routes are marked** with the Only to Customer attribute (OTC, attribute 35), which says
  from which AS on a route may only go down to customers. A route received from a provider,
  peer or route server without it gets the neighbor's AS; a route sent to a customer, peer
  or route server client without it gets ours (the `local-as` or confederation identifier the
  neighbor knows us by).
- **Leaks are refused.** A route with OTC is not sent to a provider, peer or route server. A
  route that arrives with OTC from a customer or route server client, or from a peer with
  another AS than the peer's, is a leak and not used.

This applies to IPv4 and IPv6 unicast on external sessions, in VRFs too; not to labeled
unicast, VPN or EVPN routes, iBGP or confederation members (`local-role` is refused there).
The attribute travels unchanged through iBGP, so all border routers of an AS protect each
other. No route-map changes it, because RFC 9234 forbids that. `route-server-client` goes with `rs-server`
and `route-server` with `rs-client`.

`show ip bgp leaks` lists the refused routes with the reason, `show ip bgp neighbors` both
roles and the number of refused routes, `show ip bgp PREFIX` the attribute as `Only to customer: AS`.
The log has `route leak refused` at most once a minute per session. Refused routes are kept
in memory, only to be shown.

A neighbor that is a provider for some prefixes and a peer for others has no single role: do
not configure one (RFC 9234 section 6), or use one session per relation.

### ASPA path validation

An Autonomous System Provider Authorization is an RPKI record in which an AS lists its
transit providers. With the records of the ASes on a path, a router can tell that a route climbed
from customer to provider, descended, and then climbed again: a leak, or a forged path. It
catches leaks that happened several ASes away and by networks without roles.

Implemented: verification as in draft-ietf-sidrops-aspa-verification-34, records over RTR
version 2 as in draft-ietf-sidrops-8210bis-31 (both of December 2026). These are drafts: the
PDU layout changed between revisions, and a cache that implements an old one is refused with
an error, not misread. Off by default.

```
router bgp 65001
 bgp rpki server tcp 192.0.2.10 port 3323
 bgp rpki aspa validate                 ! mark the paths
 bgp rpki aspa reject-invalid           ! and do not use the invalid ones
 neighbor 192.0.2.1 remote-as 65010
 neighbor 192.0.2.1 local-role customer
```

**The role decides which procedure applies**, so only neighbors with a `local-role` are
validated; `show ip bgp rpki aspa` lists the external neighbors without one.

| Received from a | Our `local-role` | Procedure | The path may |
|---|---|---|---|
| customer, peer, route server client, route server | `provider`, `peer`, `rs-server`, `rs-client` | upstream | only climb from the origin to the neighbor |
| provider | `customer` | downstream | climb, cross once, and descend to us |

Every pair of neighboring ASes is looked up: the customer side's record lists the other AS
(authorized), does not list it (not a provider), or does not exist. The result:

- `valid`: the records prove the path is as it should be;
- `invalid`: they prove it is not;
- `unknown`: nothing is wrong, but records are missing.

Details that matter:

- The path checked is the one received, with repetitions (prepending) removed. For a neighbor
  with 2-byte AS numbers AS4_PATH was merged before; an AS_TRANS (23456) that is left is an AS like any other,
  normally without a record. Our own AS and `local-as` are not on that path.
- A path with an AS_SET or confederation segment, an empty one, and one whose first AS is not
  the neighbor's are invalid. A route server does not add its AS: with `rs-client` the first AS may be another.
  Configure `neighbor X route-server` as well, or BGP itself refuses such paths.
- A record with provider AS 0 says that the AS has no provider.
- Only IPv4 and IPv6 unicast from external neighbors are validated: not iBGP, not
  confederation members, not labeled unicast, and not the BGP instances of VRFs, which have no RPKI
  configuration of their own.

**Using the result.** `validate` only marks: `show ip bgp PREFIX` shows it, and a
route-map can match it, inbound and outbound:

```
route-map FROM-PEER deny 10
 match aspa invalid
route-map FROM-PEER permit 20
 match aspa unknown
 set local-preference 90
route-map FROM-PEER permit 30
```

`reject-invalid` keeps invalid paths out of best path selection, as `bgp rpki reject-invalid`
does for origins; they stay in memory and return when the records change. The state is not
sent to other routers and is not a best path criterion by itself. Start with `validate`, look at
`show ip bgp leaks`, then reject.

**Records.** With `aspa` configured the router asks each cache for version 2. A cache that
answers with an error, in an older version, or by closing the connection is asked again in the older version at
once and serves origins only; `show ip bgp rpki servers` says so. The rules for several
caches are those of origin validation, by preference and as a union: an AS's providers are those
any cache in use lists, and AS 0 counts only if no cache lists a real one. Without any record every path
is `unknown` (one with an AS_SET is still invalid), so a missing cache never drops
good routes.

**Changes** of the records, and turning validation on or off, never reset a session. New
records are checked against every stored path; only the routes whose state changes go through policy and best path
again. Turning it on asks neighbors for their routes with route refresh, or uses the
routes of `soft-reconfiguration inbound`. A neighbor that offers neither keeps its routes
unvalidated until it is cleared, which the log says. Stale routes of a neighbor in graceful restart
keep the state they had.

**Cost.** Measured with `TestASPAFullTable`, 1,000,000 routes from one provider and 40,000
records on a desktop PC: loading took 11.7 s instead of 10.9 s, revalidation after one changed
record 0.8 s, after replacing every record 4.1 s (390,000 routes changed state). BGP processes nothing else in that
time. The received paths are kept a second time, about 350 bytes a route; origin validation
keeps the same copy, so with both there is one.

**Finding the culprit.** `show ip bgp rpki aspa route PREFIX` explains every received path:

```
r1# show ip bgp rpki aspa route 198.51.100.0/24
198.51.100.0/24 from 192.0.2.5 (AS 65020), not used
  AS path: 65020 65099
  ASPA: invalid (upstream procedure, our role: provider)
  Reason: AS 65099 does not list AS 65020 as a provider, so AS 65020 did not get the route from a customer and must not pass it to a provider or peer
    up   AS 65099 -> AS 65020: NOT an authorized provider
    path length 2, up-ramp 1 to 1
```

`show ip bgp rpki aspa path ROLE LINE` does the same for a path typed by hand. An invalid
result is a leak only if the record is right: an AS that forgot a new provider in its record makes its own routes
invalid. Compare with `show ip bgp rpki aspa customer ASN`.

Code: [aspa.go](../aspa.go), [bgp_role.go](../bgp_role.go), [rpki_rtr.go](../rpki_rtr.go). Lab:
[lab/aspa](../lab/aspa/verify.sh) (FRR for the roles, caches of three RTR versions).

**StayRTR** 0.6.4 is tested in [lab/stayrtr](../lab/stayrtr/verify.sh): origin validation in
RTR versions 1 and 0, 600,000 records, live changes, a restart of the cache and the change to
another cache. It serves no ASPA records: it refuses RTR version 2, and started with
`-protocol 2` it answers in version 0. Leave `-protocol` out, and use a cache that speaks
version 2 for ASPA.

**RTRTR** 0.3.3 is such a cache, tested in [lab/rtrtr](../lab/rtrtr/verify.sh): RTR version 2
with ASPA records from a JSON file, records added, changed and removed while the session is
up, a restart, and paths of FRR that turn valid, invalid and unknown accordingly. RTRTR
repeats the providers when it withdraws an ASPA record, which the draft forbids; bgprouter
ignores the list and removes the record.

### FlowSpec

IPv4 and IPv6 SAFI 133 use MP_REACH with no next hop and a zero traffic-rate-bytes community for discard. The router accepts destination, optional source, protocol, destination or source port, either-port equality, ICMP type and code, packet length and DSCP. Numeric tests allow comparisons joined with AND. Unsupported components such as TCP flags, fragment conditions, IPv6 nonzero offsets or OR chains invalidate the whole rule. Rate limiting, marking and redirects are unsupported. These rules do not program IP routes or survive graceful restart.

Best-path changes wake a worker that compiles a complete eBPF classifier and replaces one tc filter. A matching packet is discarded. Other traffic continues to the next classifier. The classifier reads Ethernet IPv4/IPv6 directly. Transport tests require ordinary headers, TCP/UDP or ICMP as appropriate, and no noninitial IPv4 fragment. Tagged frames, IPv4 options and IPv6 extension chains can bypass transport matches. No reassembly is performed. Use separate firewall policy for traffic requiring complete coverage.

### BGP link state

The router can put the topology of OSPFv2, OSPFv3 and IS-IS into BGP (RFC 9552, AFI 16388,
SAFI 71), and pass on such routes from others. Configuration:
[configuration.md](configuration.md#bgp-link-state). It is control plane only, so it is the
same with the kernel and with VPP: link-state routes never reach the routing table.

**What an IGP becomes.** Each database is read once a second, as a copy, and the difference
to what was advertised is sent.

| Object | OSPFv2 | OSPFv3 | IS-IS |
|---|---|---|---|
| Node: routers and the pseudonode of each LAN | Router and network LSAs. Flags for ABR and ASBR, the hostname from the router information LSA, the TE router address | The same, with the R and V6 bits | LSPs: overload and attached flags, hostname, areas, topologies, TE router IDs |
| Link | Point-to-point (numbered or not) and transit links with their addresses or interface indexes; metrics and SRLGs from TE LSAs | Links named by interface IDs | Extended reachability with its addresses, link IDs, TE sub-TLVs; narrow metrics only when a router has no wide ones; links of other topologies with their MT-ID |
| Prefix | Stub networks, LAN prefixes, summaries, externals, NSSA, with route type, metric, tag and forwarding address | The same, with the NU, LA and P options | IPv4 and IPv6 reachability with metric, down flag and tags; other topologies with their MT-ID |

- A link is reported only when both ends report it, and an object only when its node can be reached
  from this router. The rest may be left over from a router that is gone, and RFC 9552
  (section 5.9) wants it withdrawn.
- Every router of an area derives the same routes from the same database, byte for byte. So two
  routers can distribute one domain, with the same `instance-id`, for redundancy.
- A router reports the areas and levels it is in. To see all areas, distribute on a router in
  each, or on the ABRs.
- Virtual links count for the reachability but are not reported. Type 4 LSAs have no object either.
- The link from an OSPF LAN's pseudonode to a router carries the router's address on that LAN
  (OSPFv3: its interface ID) as the neighbor address, from the router's own LSA. So a router with two
  interfaces on one LAN has two links.
- A link has no descriptors when the IGP says nothing about its addresses: links of an IS-IS
  pseudonode, and IS-IS links of routers that do not advertise them. RFC 9552 (section 5.2.2) allows that, but
  FRR 10.7.1 does not: it answers with a NOTIFICATION and the session comes and goes. Do not
  send IS-IS link state to such an FRR.
- This router's own IS-IS does not put addresses into its LSPs' link entries. Parallel links between two
  such routers have the same description and appear as one link, with the lowest metric.

**Passing on.** Routes from neighbors are kept as they are. NLRI types, TLVs and values this
router does not know are sent on unchanged. Between iBGP
neighbors the usual rules hold (route reflection, ADD-PATH when negotiated: useful for a consumer that wants
the view of every producer). A next hop that this router sets is its address on the session.
Route refresh, soft reconfiguration, graceful restart and long-lived graceful restart work as for
the other families.
When this router restarts, its neighbors keep its link-state routes until the session is back (with graceful
restart). It then has to read its databases again, so a consumer misses this router's own objects until
the IGPs have converged. A second producer of the same domain closes that gap.

**Errors.** Following RFC 7606 and section 8.2.2 of RFC 9552, only the syntax is checked:

| What is wrong | Effect |
|---|---|
| TLVs of an NLRI out of order, a node sub-TLV twice, lengths inside the NLRI | That NLRI is ignored, the others are used. Counted as `Malformed link-state routes ignored` in `show ip bgp neighbors` |
| The BGP-LS attribute's lengths or flags | The attribute is dropped, the object stays |
| The NLRI field cannot be split into NLRI | The family is ignored until the session is reset, and what came from the neighbor is removed. A session with no other family is reset |
| A route is too large for a message after its AS path or communities grew | It is sent without the BGP-LS attribute. A consumer sees an object without properties and knows that something was lost |

**Segment routing** (RFC 9085, with the MPLS data plane). What the IGPs say about SIDs goes into the
attribute of the object it belongs to, with the flags of that protocol:

| Attribute (name in `detail` and in the API) | TLV | OSPFv2 | IS-IS |
|---|---|---|---|
| Node: `sr_capabilities` (global block), `sr_algorithms`, `sr_local_block`, `srms_preference`, `node_msd` | 1034 to 1037, 266 | Router information LSA | Router capability TLV; of several the one in the lowest fragment |
| Link: `adjacency_sid`, `lan_adjacency_sid`, `link_msd` | 1099, 1100, 267 | Extended link LSA | Sub-TLVs of the link. A link that takes several entries is one object with all SIDs |
| Prefix: `prefix_sid`, one per algorithm; `prefix_attributes` (such as `N`, the prefix names a router); `source_router_id`, `source_ospf_router_id` | 1158, 1170, 1171, 1174 | Extended prefix LSA with the prefix's route type | Sub-TLVs of the prefix |
| Prefix: `prefix_sid_range`, a mapping server's entry | 1159 | Extended prefix range TLV; the object has no route type | SID/label binding TLV |

- They are there as soon as a router of the network runs segment routing. The router that distributes
  need not run it.
- A mapping server's entry for a prefix that the server does not reach itself is an object without a
  `metric`: it says which SID the prefix has, not that it can be reached.
- An OSPF LAN's prefix belongs to its pseudonode, so a SID that a router gives to such a prefix is not
  reported. Give SIDs to loopbacks.
- OSPFv3 says the same in its router information LSA and in extended LSAs (RFC 8666, RFC 8362), whether an
  instance sends them beside the ordinary LSAs or `extended-lsa only`. `prefix_attributes` are its prefix options.
- Not reported: members of layer 2 bundles.
- FRR 10.7.1 reads and makes the global block (the first range) and one prefix SID per prefix, and ignores the
  rest.

**SRv6** (RFC 9514), from IS-IS and OSPFv3:

| Object or attribute | TLV | Contents |
|---|---|---|
| A SID that belongs to the router (End, End with micro-SIDs), an object of its own: `[S]`, type `srv6-sid` | NLRI type 6 | `srv6_endpoint_behavior` with the algorithm, `srv6_sid_structure`. In IS-IS with the topology of its locator |
| Node: `srv6_capabilities`, `node_msd` | 1038, 266 | The O flag; how many segments the router handles |
| Link: `srv6_endx_sid`, `srv6_lan_endx_sid` | 1106 to 1108 | The SIDs of the adjacency, with behavior, algorithm, weight, flags and structure |
| Prefix: `srv6_locator` | 1162 | Algorithm, metric and flags of the locator |

- A locator that the IGP also announces as an ordinary prefix is one object with a `metric` and
  `srv6_locator`. Without `metric` it is only a locator, such as one of a flexible algorithm: packets reach it
  only along that algorithm's paths.
- What the IGPs themselves ignore is left out: a SID outside its locator, an adjacency's SID whose algorithm
  has no locator, a locator with an unreachable metric.
- SIDs of services (VRFs, EVPN) are in BGP's own routes and not here.
- SIDs of BGP peers (`srv6_bgp_peer_node_sid`) are shown and passed on, but not made.

**Flexible algorithms** (RFC 9351), from IS-IS, OSPFv2 and OSPFv3:

| Attribute | TLV | Contents |
|---|---|---|
| Node: `flex_algorithm`, one per algorithm that the router defines | 1039 | Metric type, calculation type, priority, affinities as bit numbers, shared risk groups, the M flag |
| Prefix: `flex_algorithm_metric` | 1044 | The prefix's metric in an algorithm |

- Which algorithms a router takes part in is in `sr_algorithms`. Several routers may define one algorithm; the
  controller picks the definition as the routers do (highest priority, then highest router or system ID).
- A definition is reported as it was sent, also when this router does not support it. Parts that RFC 9351 has no
  code for are listed as `parts that the producer does not know`: whoever computes paths must then not use the
  definition.
- The affinities and delays that a link has for flexible algorithms only (application-specific link attributes, RFC 9294)
  are not reported yet. Those for traffic engineering are.

**Not there:** link state in VPNs (SAFI 72) and of IGPs in VRFs, direct and static routes as a source, SRLGs from IS-IS,
extended messages (RFC 8654), the BGP-LS identifier (deprecated, shown when others send it) and
egress peer engineering (RFC 9086).

**In the code:** [bgp_ls_msg.go](../bgp_ls_msg.go) has the wire format, [bgp_ls_db.go](../bgp_ls_db.go) the
interface to the databases, [bgp_ls_sr.go](../bgp_ls_sr.go) segment routing with MPLS, [bgp_ls_sr6.go](../bgp_ls_sr6.go) what OSPFv3 says about
either kind, [bgp_ls_srv6.go](../bgp_ls_srv6.go) SRv6, [bgp_ls_flex.go](../bgp_ls_flex.go) flexible algorithms, and [bgp_ls.go](../bgp_ls.go) the
producer. An IGP's lock is held only while its database is copied, never while BGP is called.

### BGP Monitoring Protocol

The global BGP speaker opens an outbound BMP v3 connection (RFC 7854) for pre-policy monitoring. Initiation identifies the router. Peer Up includes both OPENs. Route Monitoring forwards received UPDATEs and Peer Down reports session loss. The router stores an additional pre-policy index by family, NLRI and path ID when monitoring is enabled. On reconnect it snapshots the current peers, sends their routes and End-of-RIB markers, then catches up on queued events. Private mesh peers are excluded. There is no post-policy feed, route mirroring or statistics stream.

### Session protection

`neighbor X password KEY` (TCP MD5) and `neighbor X tcp-ao ...` protect the TCP connection
whichever end opens it. The kernel signs and checks the segments: for connections this
router opens with a key on the connecting socket, for those the neighbor opens with a key on
the listening socket.

- **Keys belong to a VRF.** The default instance listens on `bgp listen` (default `:179`),
  every VRF with a BGP instance on the same address and port bound to the VRF device, and
  every interface neighbor with a key on its interface's link-local address. Each socket
  holds only its own neighbors' keys, so the same address can be a different neighbor, with
  another key or none, in each VRF. `show control-plane host open-ports` lists the sockets.
- **Listen ranges** (`bgp listen range P peer-group G`): the peer group's key applies to the
  whole range. Configured neighbors and more specific ranges inside it keep their own key,
  or none. An unsigned or wrongly signed connection creates no dynamic neighbor.
- **Checked twice.** The kernel drops the unsigned and wrongly signed. In addition the
  router checks every accepted connection of a neighbor with a key and closes it unless it
  carries the configured key; that covers connections that completed before the key was
  configured or changed and those that reached another socket. The log says
  `rejecting connection` with `reason="it is not signed with the neighbor's key"`. It asks
  the kernel for the connection's MD5 key (`sock_diag`, Linux 4.14). On a kernel without
  `inet_diag`, and after a TCP-AO key change that keeps the key IDs, the router instead
  refuses connections for a second after the change; the neighbor tries again.
- **Never open instead.** When a key cannot be put on the socket, or the VRF's socket cannot
  be opened, connections the neighbor opens are refused, the log says why once, and
  `show bgp neighbors` prints `Incoming connections are refused: REASON` (JSON
  `inbound_refused`). Sessions this router opens still work. For a TCP-AO key added to a
  running router the change itself is refused.
- **Many keys.** The kernel keeps the keys of a socket in its option memory
  (`net.core.optmem_max`, about 150 MD5 keys with the 20 KB default before Linux 6.9). The
  reason then says so; raise it with `sysctl net.core.optmem_max 131072`: the
  router tries again every 10 seconds.
- A neighbor in a VRF whose VRF device is created again is reachable again within a second:
  the socket is opened on the new device.

Why a socket per VRF, and not the VRF index the kernel allows on a key
(`TCP_MD5SIG_FLAG_IFINDEX`): that needs Linux 5.6, cannot tell apart two links with one
link-local address, and puts every key on one socket's memory budget.

FRR lab, both directions, right, wrong and no keys, one neighbor address in three tables:
`bash lab/bgp-keys/verify.sh`. TCP-AO on a kernel that has it: `bash lab/bgp-keys/ao-vm.sh`.

### TCP-AO

The Linux kernel signs and verifies segments (RFC 5925 and RFC 5926). The daemon installs the master keys on the listening socket of the neighbor's VRF and before active connect (see [session protection](#session-protection)). It requests 96-bit MACs and disables multipath TCP. An AO peer must also pass a socket check on the established connection before the BGP OPEN. Unsupported operating systems, unsigned connections and failed AO key installation cannot silently fall back to an unauthenticated BGP session. AO provides authentication and integrity. It does not encrypt BGP traffic.
