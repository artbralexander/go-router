# OSPF, OSPFv3 and IS-IS compared with FRR

What the three IGPs do next to FRR's `ospfd`, `ospf6d` and `isisd`. The reference is
**FRR 10.7.1** (its user manual and, where the manual is silent, its behaviour as read from
the source); the labs run against FRR 10.2.1. Commands follow Cisco IOS where IOS has one.

Status: **yes**; **partial**, with what is missing; **no**; **not planned**, with the
reason. The order in which gaps are closed: wrong or non-interoperable behaviour, commonly
used features, convergence (loop-free alternates), then segment routing and traffic
engineering. How the protocols work is in [routing.md](routing.md); every command is in
[configuration.md](configuration.md).

All three run in the default table and in VRFs, on both dataplanes, and take most changes
in place.

SRv6 in IS-IS (RFC 9352) and OSPFv3 (RFC 9513), which FRR has in IS-IS only, is described in
[srv6.md](srv6.md), with what is missing.

## Interoperability problems fixed

Found while making this comparison, and fixed together with it or later. `lab/igpinterop` checks
those marked with a star against FRR, and the lab is named where it is another; the others
have unit tests only.

| Protocol | Before | Now |
|---|---|---|
| OSPFv2 * | No adjacency with a router that has type 10 or 11 opaque LSAs (traffic engineering, router information, segment routing) | They are stored, synchronized and flooded (RFC 5250), to O-bit neighbors only |
| OSPFv2 *, OSPFv3 | An LSA announced again after a withdrawal restarted at the first sequence number; a neighbor that still had the flushed copy (FRR keeps it up to a minute) ignored it until then | The numbering continues, so the new LSA is taken at once |
| OSPFv2 * | The O-bit was set in hellos too; FRR logs "O-bit abuse?" for each one | It is set in database descriptions only (RFC 5250 3.1) |
| OSPFv2, OSPFv3 | An ABR never refreshed its summaries and translated externals: they expired after an hour and came back | Refreshed every 30 minutes |
| OSPFv2, OSPFv3 | A summary held back by the minimum LSA interval waited for the next SPF | Sent when the interval has passed |
| OSPFv2 *, OSPFv3 * | A forwarding address on a connected network lost the route (v2) or was ignored (v3); an unreachable one sent traffic to the ASBR | RFC 2328 16.4: the route follows the forwarding address, and is not used when that is unreachable |
| OSPFv2 * | Prefixes with the same network address and different lengths fought over one link state ID | Distinct IDs (RFC 2328 appendix E) that stay with their prefix |
| OSPFv2 (`lab/ospfareas`) | A new external or summary took over the link state ID of an LSA with another mask; FRR kept the old route until its next SPF | The ID stays with its prefix, a new one avoids those in use |
| OSPFv2 (`lab/ospfareas`) | FRR lists its grace LSA on a virtual link; the database exchange started over without end | Acknowledged and ignored |
| OSPFv2, OSPFv3 | A database exchange that kept failing was repeated without a pause | Once per retransmission interval after five failures |
| OSPFv2, OSPFv3 | An unreachable ABR with a higher router ID stopped NSSA translation until its LSA expired | Only reachable ABRs count, and one that always translates (Nt) is honoured |
| OSPFv3 | An LSA type this router does not know kept the adjacency from forming | Stored and flooded by its U-bit and scope (RFC 5340 4.5.2) |
| OSPFv3 | The R-bit and V6-bit were ignored, so an FRR `stub-router` was used as transit | RFC 5340 4.8.1 |
| OSPFv3 | Only the first of several router LSAs of a router was read | All are |
| OSPFv3 * | An ABR did not pass on ASBRs it knew from the backbone: externals were missing two areas away | It originates the inter-area-router LSA |
| OSPFv3 * | Type 7 LSAs had no forwarding address, so an FRR ABR did not translate them | A global address of this router in the area |
| OSPFv2 *, OSPFv3 * | Route tags were not taken from received externals (nor sent, OSPFv3), and translation dropped them | Sent, received, kept in translation, visible to route-maps (`match tag`) |
| IS-IS | This router's own LSP could expire when other changes kept resetting the refresh timer | The age of each LSP counts |
| IS-IS * | No adjacency with a neighbor without the three-way handshake | Up when heard, as RFC 5303 says |
| IS-IS * | With narrow metrics, a point-to-point link metric above 63 gave no routes at all | The capped metric is used |
| IS-IS | The up/down bit of narrow prefixes was ignored; metrics above the RFC 5305 limits were used | Honoured; such links and prefixes are not used |
| IS-IS | `no ip router isis` did nothing on an interface with another `isis ...` line | Stops IS-IS there and removes those lines |
| IS-IS | CSNP ranges left gaps, and CSNPs and PSNPs did not fit links with an MTU below 1500 | Contiguous ranges, sized to the circuit |
| IS-IS | A link's MTU was read only when IS-IS started on it: after a smaller one was set, padded hellos could not be sent, and the adjacency stayed down | Hellos follow the MTU |
| IS-IS | After a cold restart, the second neighbor's copy of an old LSP could make this router purge its own LSP for up to half a second | The sequence number is raised at once, and the LSP stays; a neighbor that sends an old copy is sent the present one |
| IS-IS (`lab/sr`) | No adjacency on a link with an MTU above 1500 with a neighbor that pads its hellos to the MTU (FRR): long LLC frames (type 0x8870) were dropped | They are received, and sent for a PDU that needs one |

## OSPFv2

| Feature | FRR | bgprouter | Status |
|---|---|---|---|
| Instances, VRFs | `router ospf [N] [vrf NAME]` | `router ospf N [vrf NAME]` | yes (one instance per table) |
| Router ID | `ospf router-id A.B.C.D` | `router-id A.B.C.D` | yes |
| Interface activation | `ip ospf area A`, `network P area A` | `ip ospf N area A`, `network P WILDCARD area A` | yes |
| Network types | `ip ospf network ...` | the same: broadcast, point-to-point, point-to-multipoint [non-broadcast], non-broadcast | partial: no `point-to-point dmvpn`, no `delay-reflood` |
| NBMA neighbors | `neighbor A [poll-interval] [priority]` | the same | yes |
| Unnumbered links | /32 on the interface | `ip unnumbered`, /32 | yes |
| Interface loses its link | neighbors down, LSA and SPF at once | the same, always on, also on VPP ([routing.md](routing.md#a-link-that-goes-down)) | yes |
| Hello, dead interval | `ip ospf hello-interval`, `dead-interval` | the same, with `dead-interval minimal hello-multiplier` | partial: no `dead-timer-reset` |
| Retransmit interval and window | `ip ospf retransmit-interval`, `retransmit-window` | `ip ospf retransmit-interval` | partial: no `retransmit-window` |
| Transmit delay | `ip ospf transmit-delay` | the same | yes |
| Cost, reference bandwidth, priority, MTU check | `ip ospf cost`, `auto-cost`, `priority`, `mtu-ignore` | the same | yes |
| Passive interfaces | `ip ospf passive`, `passive-interface default` | `passive-interface IF`, `passive-interface default` | yes |
| DSCP of packets | `ip ospf dscp` (default CS6) | CS6, always | partial: fixed, as on IOS |
| Prefix suppression | `ip ospf prefix-suppression` | the same, `disable`, and for the whole router | yes (more than FRR) |
| Neighbor filter | `ip ospf neighbor-filter` | - | no: use an access list or keys |
| TTL security, LSAs kept from a neighbor, `max-lsa`, `redistribute maximum-prefix`, `shutdown` | - | as on IOS | more than FRR |
| Multi-area adjacency (RFC 5185) | - | `ip ospf multi-area A [cost N]`, as on IOS | more than FRR |
| Authentication per interface | simple, MD5, `key-chain` | the same, `authentication null`, several MD5 keys with the IOS key change | yes |
| Authentication per area | `area A authentication [message-digest]` | the same | yes |
| Stub, totally stubby, NSSA, totally NSSA | `area A stub\|nssa [no-summary]` | the same | yes |
| NSSA options | `translate-*`, `suppress-fa`, `default-information-originate metric`, `nssa range` | `translate type7 always\|never\|suppress-fa`, `default-information-originate metric`, `nssa range`, `no-redistribution` | yes |
| Default cost | `area A default-cost N` | the same | yes |
| Area ranges | `area A range P [cost\|not-advertise\|substitute]` | the same; the discard route is opt-in | yes |
| Summarising externals | `summary-address P [tag\|no-advertise]`, `aggregation timer` | `summary-address P [tag\|not-advertise]` | partial: no `aggregation timer` |
| Inter-area filters | `filter-list prefix`, `export-list`, `import-list` | `filter-list prefix` | partial: no access-list forms |
| Virtual links | `area A virtual-link R` with timers and authentication | the same, with key chains, in VRFs too | yes |
| ABR types | `ospf abr-type cisco\|ibm\|shortcut\|standard` | the same without `shortcut` | partial |
| RFC 1583 preference | `ospf rfc1583compatibility` | `compatible rfc1583`, on by default as on IOS; `no` gives the RFC 2328 rules (FRR's default). Range costs stay the highest in both | yes |
| Redistribution | `redistribute P [metric] [metric-type] [route-map]` | the same | partial: no `table N`; `default-metric N` and `distribute-list prefix NAME in\|out` as on IOS |
| Default route | `default-information originate [always] [metric] [metric-type] [route-map]` | the same | yes |
| Forwarding address in own type 5 LSAs | set when the next hop is on an OSPF network | always 0.0.0.0 | partial: traffic may take one extra hop through this router |
| Distances | `distance N`, `distance ospf ...` | the same | yes |
| Multipath | `maximum-paths N` | `maximum-paths N`, default 8, up to 32 | yes |
| SPF and LSA throttling | `timers throttle spf\|lsa`, `timers lsa min-arrival` | the same, `timers lsa arrival` | yes |
| Stub router | `max-metric router-lsa [on-startup\|on-shutdown]` | permanent, `on-startup`, `include-stub`, `external-lsa`, `summary-lsa` | partial: no `on-shutdown`, no `wait-for-bgp` |
| Graceful restart | `graceful-restart`, `prepare`, `hello-delay` | `graceful-restart`; planned stops prepare themselves | yes |
| Graceful restart helper | `helper enable [R]`, `strict-lsa-checking`, `supported-grace-time`, `planned-only` | the same; on by default, `disable` | yes |
| BFD | `ip ospf bfd [profile]` | `ip ospf bfd` | partial: no profile per interface |
| LDP synchronization | `mpls ldp-sync` | `mpls ldp sync` | yes |
| Opaque LSAs | `capability opaque` | stored and flooded; the grace LSA and those of segment routing and traffic engineering are originated | partial |
| Traffic engineering | `mpls-te` | `mpls traffic-eng area N`, with RSVP-TE tunnels, which FRR has not ([mpls-te.md](mpls-te.md)); `lab/te` | yes |
| Inter-AS TE links, PCE | `mpls-te inter-as`, `pce` | - | no |
| Segment routing (MPLS) | `segment-routing ...` | [`segment-routing mpls`](segment-routing.md) | yes, with adjacency SIDs, a mapping server and LDP interworking |
| Fast reroute | `fast-reroute ti-lfa [node-protection]` | `fast-reroute per-prefix ...` (LFA, RFC 5286), OSPFv2 and OSPFv3 | yes for OSPFv2 (`fast-reroute per-prefix ti-lfa`); OSPFv3 has LFA only. FRR has no LFA for OSPF |
| Restarting neighbors by hand | `clear ip ospf process\|neighbor` | `clear ip ospf process\|neighbor` | yes |
| Logging adjacency changes | `log-adjacency-changes [detail]` | the same; every change without the line | yes |
| Show: process, neighbors, interfaces, database, routes | `show ip ospf ...` | the same, with LSA contents, `border-routers`, `summary-address`, `virtual-links` | partial: no `reachable-routers`; JSON through `/api/ospf` |
| Debugging | `debug ospf packet\|nsm\|lsa\|...` | `debug ip ospf` | partial: one topic |
| Socket buffers, `write-multiplier`, `proactive-arp`, `socket-per-interface` | yes | - | not planned: they tune how ospfd is built |
| PE-CE in VRFs: domain ID, DN bit, domain tag (RFC 4577) | no; ignores the DN bit | `domain-id`, `domain-tag`, `capability vrf-lite`; off without them | yes (more than FRR) |
| Sham links | - | `area A sham-link SRC DST ...` | yes (more than FRR); no demand circuit |
| Client API (`ospfclient`) | yes | - | not planned: specific to FRR; bgprouter has its HTTP API |

## OSPFv3

| Feature | FRR | bgprouter | Status |
|---|---|---|---|
| Instances, VRFs | `router ospf6 [vrf NAME]` | `ipv6 router ospf N [vrf NAME]` | yes |
| Interface activation | `ipv6 ospf6 area A` | `ipv6 ospf N area A` | yes |
| Instance ID | `ipv6 ospf6 instance-id` | `ipv6 ospf N area A instance I` | yes |
| Segment routing (MPLS, RFC 8666), extended LSAs (RFC 8362) | - | [`segment-routing mpls`](segment-routing.md#ospfv3), `extended-lsa only` | more than FRR |
| Flexible algorithms (RFC 9350), for MPLS and SRv6 | - | [`flex-algo N`, `affinity-map`](segment-routing.md#flexible-algorithms-in-ospfv3) | more than FRR |
| Address families (RFC 5838), OSPFv3 for IPv4 | - | `router ospfv3 N`, `address-family ipv4\|ipv6 unicast [vrf NAME]` | more than FRR; [configuration](configuration.md#ospfv3-address-families) |
| Network types | broadcast, point-to-point, point-to-multipoint | broadcast, point-to-point, point-to-multipoint [non-broadcast], non-broadcast | yes (NBMA is more than FRR) |
| Configured neighbors | `ipv6 ospf6 neighbor X` | `ipv6 ospf neighbor X [priority\|poll-interval\|cost]` | yes |
| Interface loses its link | neighbors down, LSA and SPF at once | the same, always on, also on VPP | yes |
| Hello, dead interval, cost, priority, MTU check, reference bandwidth | `ipv6 ospf6 ...` | `ipv6 ospf ...` | yes |
| Retransmit interval, transmit delay, `ifmtu` | yes | `retransmit-interval`, `transmit-delay`; the MTU is the interface's | yes |
| Prefix suppression, LSAs kept from a neighbor | - | `prefix-suppression`, `database-filter all out` | more than FRR |
| Prefixes to advertise | `advertise-prefix-list` | `prefix-suppression` | partial: all of an interface or none |
| Authentication trailer | HMAC-SHA, MD5, `keychain` | HMAC-SHA-1/256/384/512, key chains; `area A authentication key-chain` with `router ospfv3` | partial: no MD5 |
| Stub, NSSA and totally stubby areas | yes | the same | yes, with the NSSA options and ranges of OSPFv2 |
| Area ranges | `area A range P [cost\|not-advertise]` | the same | yes; the discard route is opt-in (`discard-route internal`) |
| Summarising externals | `summary-address` | `summary-prefix P [not-advertise\|tag]` | partial: no `aggregation timer` |
| Inter-area filters | `filter-list`, `export-list`, `import-list` | `filter-list prefix` | partial: no access-list forms |
| Virtual links | not implemented | `area A virtual-link R` with timers and authentication | yes (more than FRR) |
| PE-CE in VRFs (RFC 6565), sham links | - | `domain-id`, `capability vrf-lite`, `area A sham-link SRC DST ...`, for IPv4 and IPv6 | yes (more than FRR) |
| Redistribution, default route | yes | the same, with `default-metric` and `distribute-list prefix-list` | partial: no `table N` |
| Route tags | yes | yes | yes |
| Distances, throttling | yes | the same | yes |
| Multipath | `maximum-paths N` | `maximum-paths N`, default 8, up to 32 | yes |
| Stub router | `stub-router administrative` (R-bit) | `max-metric router-lsa`; the R-bit of others is honoured | partial: cannot clear its own R-bit |
| Graceful restart, helper | as OSPFv2 | as OSPFv2 | yes |
| BFD | `ipv6 ospf6 bfd [profile]` | `ipv6 ospf bfd` | partial: no profile per interface |
| Clearing | `clear ipv6 ospf6 process\|interface` | `clear ospfv3` and `clear ipv6 ospf`: `process\|force-spf\|redistribution\|neighbor [ID\|IF]` | yes |
| Show | `show ipv6 ospf6 ...` | `show ipv6 ospf ...` | partial: no SPF tree or route types; LSA contents with `database detail`, `border-routers`, `summary-prefix`, `virtual-links`; JSON through `/api/ospf6` |

## IS-IS

| Feature | FRR | bgprouter | Status |
|---|---|---|---|
| Instances, VRFs | `router isis TAG [vrf NAME]` | `router isis [TAG] [vrf NAME]` | yes (one instance per table) |
| NET | several `net` lines | one | partial: no area migration with several NETs |
| Levels | `is-type`, `isis circuit-type` | the same | yes |
| Address families on a circuit | `ip router isis`, `ipv6 router isis` | `ip router isis` carries both | partial: needs an IPv4 address, no IPv6-only circuit |
| Multi-topology (RFC 5120) | `topology ipv6-unicast` and others | `address-family ipv6`, `multi-topology [transition]`; `isis ipv6 metric` | yes for IPv6 unicast; no multicast, management or dst-src topologies |
| Metric styles | `metric-style` | the same | yes |
| Circuit settings | metric, hello, multiplier, CSNP, priority, **per level** | the same, for both levels | partial: not per level, no `psnp-interval`, no metric 0 |
| Three-way handshake | `no isis three-way-handshake` | always sent; not required of the neighbor | partial: cannot be turned off |
| Interface loses its link | adjacencies down, LSP and SPF at once | the same, always on, also on VPP ([routing.md](routing.md#a-link-that-goes-down)) | yes |
| Passive circuits | `isis passive` | `passive-interface` | yes |
| Hello padding | `isis hello padding [during-adjacency-formation]` | on, or `isis hello-padding disable` | partial: no `during-adjacency-formation` |
| Authentication | clear, MD5, `authenticate snp ...` | clear, HMAC-MD5, HMAC-SHA (RFC 5310) | partial: SNPs always authenticated, no key chain |
| Overload bit | `set-overload-bit [on-startup S]` | the same | yes |
| Attached bit | `attached-bit receive ignore\|send` | `set-attached-bit`, `ignore-attached-bit` | yes |
| LSP and SPF timers | per level | for both levels | partial: not per level |
| SPF back-off (RFC 8405) | `spf-delay-ietf` | the same, and IOS's `spf-interval MAX INITIAL SECOND` | yes |
| Prefix priority | `spf prefix-priority` | - | no |
| Default route | `default-information originate ipv4\|ipv6 LEVEL [always] [metric] [route-map]` | `default-information originate` | partial: both families, always, metric 0 |
| Redistribution | per family and level, metric, route-map | per level, metric, route-map | partial: not per family, no `table N` |
| Route leaking | not implemented | `redistribute isis level-2 into level-1 [route-map]` | yes |
| Summaries | not implemented | `summary-address`, `summary-prefix` | yes |
| Distance | not implemented for a whole instance | `distance`, per family | yes |
| Multipath | as built (no command) | `maximum-paths N`, default 8 | yes |
| Purge originator (RFC 6232) | `purge-originator` | the same | yes |
| `log-pdu-drops`, `advertise-high-metrics` | yes | - | no |
| BFD | `isis bfd [profile]` | `isis bfd` | partial: no profile per circuit |
| LDP synchronization | `mpls ldp-sync` | `mpls ldp sync` | yes |
| Graceful restart (RFC 8706) | not implemented | `nsf ietf`, helper on by default | yes, but for the SA bit |
| Fast reroute | LFA, remote LFA, TI-LFA | `fast-reroute per-prefix ...` (LFA) | partial: LFA and TI-LFA, no remote LFA (it needs targeted LDP sessions set up on demand) |
| Traffic engineering | `mpls-te` | `mpls traffic-eng level-1\|level-2` ([mpls-te.md](mpls-te.md)); `lab/te` | yes |
| Segment routing (MPLS) | `segment-routing ...` | [`segment-routing mpls`](segment-routing.md) | yes |
| Flexible algorithms | `flex-algo N`, `affinity-map` | [the same](segment-routing.md#flexible-algorithms) | yes, and `prefix-metric` |
| SRv6 | `segment-routing srv6` | [`segment-routing srv6 locator NAME`](srv6.md) | yes, and locators of flexible algorithms |
| Clearing | `clear isis neighbor` | `clear isis *`, `clear isis neighbors [WHO]` | yes |
| Show | `show isis ...` | the same | partial: no database of one LSP, no `vrf all`; JSON through `/api/isis` |
| Debugging | 14 topics | `debug isis` | partial: one topic |

## Differences that stay

- **Commands.** `ip ospf N area A` and `ipv6 ospf`, not `ospf6`, as on IOS.
- **An NSSA border router injects a type 7 default** (type 3 with `no-summary`). IOS and
  FRR do so only with `default-information-originate`; existing networks rely on it.
  `area A nssa no-default-information` turns it off.
- **Discard routes.** IOS and FRR install a Null0 route for an area range. bgprouter does so
  only with `discard-route internal`, so that running routers do not change; for the newer
  `summary-address` (`summary-prefix`) and `nssa range` it is on by default, as on IOS.
- **An OSPFv3 border router needs no backbone.** A router with interfaces in two areas
  summarises between them even if neither is area 0, as FRR's `ospf6d` does; IOS does not.
  OSPFv2 needs the backbone, as IOS and FRR do (`cisco` ABR type).
- **An interface with an OSPF key authenticates** without `ip ospf authentication`.
