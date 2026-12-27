# Feature tracker

The goal is the feature set of a Cisco IOS XE router, and of a Catalyst switch where Linux
allows it, with IOS commands. This page lists what is missing next to IOS XE and who is
next. What already works is described in the [README](../README.md); feature by feature
comparisons with other routers are in [igp-parity.md](igp-parity.md) (FRR) and
[vyos-parity.md](vyos-parity.md) (VyOS).

The list was made on 2026-12-22 by searching the command grammar and the documents. Whoever
starts a feature checks its row against the code first and corrects it.

**Status**

| Status | Meaning |
|---|---|
| done | in `main`, documented and tested |
| merging | finished on its branch, in the coordinator's test run |
| testing | written, its own tests or labs are not all passed |
| building | somebody works on it |
| wave N | not started; waves are worked through in order. Waves 4 and 5 were scheduled on 2026-12-23: 4 has the protocols, 5 the features that need other software, hardware or a decision |
| next | not started; the first new wave, after waves 1 and 2 are done and before wave 3 |
| later | wanted, not scheduled: the captive portal, VLAN-aware EVPN instances |
| no | not planned, with the reason |

**A feature is done** when it has the IOS commands with rendering and `no`, a show command,
unit tests, a lab with real packets (against another implementation where one exists), both
dataplanes (or the reason in `show dataplane`), documentation, and old configurations load
unchanged. The change that finishes a feature updates its row here.

## In progress

| Feature | Branch | Status |
|---|---|---|
| OSPFv2 area options, `summary-address`, timers, key rollover, detailed show commands | ospf-areas | done |
| DNS blocklists | dns-blocklists | done |
| Configuration sync between the routers of an HA pair | ha-config-sync | done |
| BGP roles (RFC 9234), ASPA, RTR version 2 | aspa | done; tested with RTRTR as the cache |
| EVPN multihoming (ESI, types 1 and 4) | evpn-mh | done |
| EVPN over an IPv6 underlay, kernel and VPP, with multihoming | `vtep source X:X::X` ([evpn.md](evpn.md#ipv6-underlay)) | done; one address family per fabric |
| EVPN: all host routes of a segment move when its Ethernet A-D route goes | automatic ([evpn-multihoming.md](evpn-multihoming.md#how-it-works)) | done |
| EVPN gateway address in type 5 routes (RFC 9136) | `export-gateway-ip`, `enable-resolve-overlay-index` ([vrf-vpn.md](vrf-vpn.md#a-gateway-address-in-type-5-routes)) | done; ESI as overlay index not |
| EVPN border gateways, layer 3: between VXLAN fabrics, and VXLAN to MPLS VPN, with D-PATH (RFC 10039) | `peer-type fabric-external`, `import ... re-originate`, `domain identifier` ([vrf-vpn.md](vrf-vpn.md#border-gateways)) | done for layer 3; stretched VNIs, stitching route targets and L3VNIs that differ not |
| EVPN static (sticky) MACs, limits of duplicate detection | `mac-address static`, `mac\|ip duplication` ([evpn.md](evpn.md#static-mac-addresses)) | done for VNIs; the limits also over MPLS |
| EVPN single-active segments; HRW, lowest-preference, non-revertive and access-driven election (RFC 8584, RFC 9785) | `redundancy single-active`, `df-election ...` ([evpn-multihoming.md](evpn-multihoming.md#single-active-segments)) | done; FRR cannot share such a segment |
| EVPN segments: a forwarder whose daemon dies or stands still stops forwarding before another takes over, VXLAN and MPLS | automatic ([evpn-multihoming.md](evpn-multihoming.md#when-the-daemon-dies-or-stands-still)) | done; FRR as the other VTEP takes over without the safety margin |
| OSPFv3 address families (RFC 5838, `router ospfv3`) | ospf6-af | done |
| OSPFv2 and OSPFv3 sham links, domain ID, DN bit | ospf-sham | done |
| IPsec with IKEv2, `tunnel mode ipsec`, certificates | ipsec | done |
| ACME certificates (`enrollment protocol acme`) | acme | done |
| Traffic, load and session history with graphs | history | done |
| Layer 2 ports that return after their device is recreated | l2-recreated-port | done |
| EVPN anycast gateway, symmetric IRB with type 2 host routes, ARP/ND suppression | evpn-irb | done |
| OpenAPI description, configuration merge and check mode, Ansible collection ([automation.md](automation.md)) | automation | done |

## Routing

| Feature | IOS | Status |
|---|---|---|
| RIPv2 and RIPng ([rip.md](rip.md)); open: triggered RIP (RFC 2091), `metric transparent`, SHA authentication (RFC 4822), several RIPng processes per table | `router rip`, `ipv6 router rip` | done |
| Babel ([babel.md](babel.md)); not RFC 9079, source-specific routing: the routing table and VPP's are keyed by destination alone | `router babel`, `babel enable` (no Cisco equivalent) | done |
| EIGRP (RFC 7868), classic and named mode ([eigrp.md](eigrp.md)); open: nonstop forwarding, leak maps, `traffic-share`, `ip bandwidth-percent eigrp`, distance per source, several processes per table, `distribute-list gateway`; type 7 passwords, which no part of the router reads | `router eigrp` | done |
| Remaining OSPFv3 options: `summary-prefix`, `default-metric`, `distribute-list`, `filter-list`, NSSA options, virtual links, point-to-multipoint and NBMA, prefix suppression, timers, PE settings and sham links in address families | `router ospfv3` | done |
| OSPFv3 demand circuits and flood reduction (DoNotAge LSAs), `manet` networks, IPsec authentication (RFC 4552) | `ospfv3 demand-circuit`, `flood-reduction`, `authentication ipsec` | not planned: IPsec on the link does the last |
| Remaining OSPFv2 options: prefix suppression, ABR types, RFC 1583 preference, TTL security, `max-lsa`, `redistribute maximum-prefix`, `max-metric` options, `database-filter`, `shutdown`, key chains on virtual links | `router ospf` | done (ospf2-parity) |
| OSPFv2 multi-area adjacency (RFC 5185), virtual links in a VRF | `ip ospf multi-area` | not scheduled |
| IS-IS: multi-topology, `clear isis`, SPF back-off, purge originator, LDP sync, graceful restart, summaries, distance | `router isis` | done (isis-parity) |
| Fast reroute: LFA (RFC 5286) for OSPFv2, OSPFv3 and IS-IS, kernel and VPP | `fast-reroute per-prefix` | done |
| OSPF, OSPFv3 and IS-IS act on a lost link at once, kernel and VPP | always on | done |
| TI-LFA (RFC 9855) with MPLS labels for OSPFv2 and IS-IS, and microloop avoidance (RFC 8333) | `fast-reroute ti-lfa`, `fast-reroute per-prefix ti-lfa`, `microloop avoidance` | done (ti-lfa) |
| Remote LFA (RFC 7490) | `fast-reroute per-prefix remote-lfa tunnel mpls-ldp` | not planned: it needs targeted LDP sessions opened on demand toward the repair node and a label stack; TI-LFA covers every case it does without them |
| BGP PIC: backup path installed in the forwarding table | `bgp additional-paths install` | done |
| BGP outbound route filtering (RFC 5292) | `neighbor X capability orf prefix-list` | done |
| BGP `network ... backdoor`, `table-map`, `unsuppress-map`, best external, AIGP | the same | done |
| BGP slow peer detection, `bgp suppress-fib-pending` (wait for the FIB) | `neighbor X slow-peer` | done |
| BGP link bandwidth and weighted multipath: check what exists, complete it | `bgp dmzlink-bw` | done |
| Segment routing (MPLS) for OSPF, IS-IS and BGP | `segment-routing mpls` | done for IS-IS, OSPFv2 and OSPFv3 (RFC 8666, with extended LSAs beside the others or alone; left out: flexible algorithms and BGP link state for OSPFv3); BGP prefix SIDs (RFC 8669): open, not started |
| Flexible algorithms (RFC 9350) in IS-IS and OSPFv2 with MPLS: definitions, election, delay, TE and IGP metric, affinities, SRLG, prefix metric between areas. Left out: fast reroute per algorithm, measured delay, ASBR metric (FAAM), BGP link state (RFC 9351) | `flex-algo N` | done |
| SR policies (RFC 9256) with explicit segment lists, dynamic paths by node SID or flexible algorithm, binding SIDs, steering of BGP, VPN and labeled unicast routes by colour, policies received and reflected in BGP (RFC 9830). Left out: originating them in BGP, null end point, `steering invalid drop`, segment types other than labels, SRv6 | `segment-routing traffic-eng` | done |
| SRv6: locators, micro-SIDs, L3VPN (RFC 9252), IS-IS (RFC 9352), locators of flexible algorithms (RFC 9350), closed border ([srv6.md](srv6.md)) | `segment-routing srv6` | done |
| EVPN over SRv6 (RFC 9252, RFC 9819): bridge domains, segments, symmetric IRB, type 5, EVPN-VPWS ([evpn-mpls.md](evpn-mpls.md#evpn-over-srv6)) | `encapsulation srv6` in `l2vpn evpn instance N` | done; not tested with another PE implementation; spanning tree and CDP frames do not cross (the kernel's End.DX2 drops 802.3 frames) |
| SRv6 in OSPFv3 (RFC 9513) ([srv6.md](srv6.md#ospfv3)) | `segment-routing srv6 locator NAME` in `ipv6 router ospf`, `router ospfv3` | done; no flexible algorithms in OSPFv3; reading locators and End SIDs is tested with freeRtr, which does not read those of others |
| SRv6: global unicast in the default table | `segment-routing srv6` | no: the kernel's End.DT4 needs a VRF device; use a VRF |
| SRv6: locators announced by an IGP in a VRF ([srv6.md](srv6.md#what-is-missing)) | - | open; the default instance announces them |
| SRv6: flexible algorithms in OSPFv3 | - | open; use IS-IS |
| SRv6 in BGP link state (RFC 9514), SR policies and TI-LFA with SIDs | - | open |
| BGP link state (RFC 9552) with the segment routing attributes for MPLS (RFC 9085) from IS-IS and OSPFv2; not planned: SAFI 72 (VPN), direct and static routes as a source | `address-family link-state`, `distribute link-state` | done |
| MPLS traffic engineering with RSVP ([mpls-te.md](mpls-te.md)): TE database in OSPFv2 and IS-IS, RSVP-TE, `autoroute announce`, link protection. Left out: inter-area tunnels, node protection, RSVP authentication, tunnels in VRFs, graceful restart | `mpls traffic-eng` | done |
| LISP ([lisp.md](lisp.md)): control plane, forwarding with eBPF in the kernel, proxies, instances in VRFs. Left out: LISP-DDT, LISP-SEC, publish/subscribe, NAT traversal | `router lisp` | done |
| On-demand routing, IGRP | `router odr` | no: obsolete |

## Multicast

| Feature | IOS | Status |
|---|---|---|
| PIM assert, prunes and override, IGMPv3 state table, live interfaces (state refresh belongs to dense mode, see below) | `ip pim` | done |
| Bootstrap router, Auto-RP, anycast RP (RFC 4610, NX-OS syntax: IOS XE uses MSDP) | `ip pim bsr-candidate`, `rp-candidate`, `send-rp-announce`, `send-rp-discovery`, `autorp listener`, `anycast-rp` | done |
| Multicast in VRFs | `ip multicast-routing vrf`, `ip pim vrf` | done |
| IPv6 multicast routing: PIM6 and MLD, embedded RP, in VRFs | `ipv6 multicast-routing`, `ipv6 pim`, `ipv6 mld` | done |
| Static multicast routes, Register filter, static and joined groups, group limits | `ip mroute`, `ip pim accept-register`, `ip igmp static-group`, `join-group`, `access-group`, `limit` | done |
| Dense mode with state refresh | `ip pim dense-mode` | no: obsolete |
| MSDP: mesh groups, filters, limits, passwords, in VRFs | `ip msdp peer`, `mesh-group`, `sa-filter` | done |
| IGMP and MLD proxy | `ip igmp proxy-service`, `mroute-proxy`, `ipv6 mld host-proxy` | done |
| Bidirectional PIM, IPv4 and IPv6 | `ip pim bidir-enable`, `rp-address ... bidir` | done |
| EVPN over MPLS: types 1 to 5 with labels, segments, symmetric IRB | `l2vpn evpn instance N vlan-based` ([evpn-mpls.md](evpn-mpls.md)) | done; not tested with another PE implementation |
| EVPN-VPWS (RFC 8214), single- and all-active | `l2vpn evpn instance N point-to-point`, `vpws context` | done; single-homed service tested with freeRtr |
| Ethernet over MPLS forwarded in VPP: EVPN over MPLS, EVPN-VPWS, pseudowires and VPLS; what VPP cannot do (control word, Ethernet segments, anycast gateways) stays in the kernel per service, with its reason in `show dataplane` | `mpls forwarding backend vpp` ([vpp.md](vpp.md#ethernet-over-mpls)) | done |
| VLAN-aware EVPN instances: several bridge domains in one instance, by the Ethernet Tag of route types 1 to 3 (RFC 7432 section 6.3); interoperability with freeRtr, whose bridged EVPN over MPLS works that way | `l2vpn evpn instance N vlan-aware` | later |
| EVPN over VXLAN: IPv6 underlay, single-active segments with preference-based election (RFC 8584, RFC 9785), host routes of a segment that move at once | [evpn-multihoming.md](evpn-multihoming.md) | done |
| Multicast VPN, IPv4 and IPv6: BGP (RFC 6514), ingress replication, source trees | `mdt`, `address-family ipv4 mvpn` ([mvpn.md](mvpn.md)) | done |
| Multicast VPN with GRE (draft-rosen); EVPN multicast | `mdt default A.B.C.D` | wave 3 |

## Gateway redundancy

| Feature | IOS | Status |
|---|---|---|
| HSRP versions 1 and 2, IPv4 and IPv6 ([hsrp.md](hsrp.md)) | `standby` | done; checked against captures of real routers, not against a live Cisco |
| GLBP | `glbp` | no: Cisco never published the packet format. The public source, Wireshark's `packet-glbp.c`, says of itself "This dissector has been written without specs, so much of it is guesswork". A protocol built on that could not be called GLBP; for load sharing use two HSRP or VRRP groups with half of the hosts on each |
| VRRPv2 for IPv4 ([vrrp.md](vrrp.md#version-2)) | `fhrp version vrrp v2` | done; tested against FRR |

## Switching

| Feature | IOS | Status |
|---|---|---|
| MSTP (802.1s) | `spanning-tree mode mst` | done ([layer2.md](layer2.md#mstp-mode-mst)); missing: PVST simulation toward PVST+ neighbors |
| Spanning tree per VLAN (Rapid PVST+) | `spanning-tree mode rapid-pvst` | done ([layer2.md](layer2.md#rapid-pvst-mode-rapid-pvst)); plain `mode pvst` is not offered: Rapid PVST+ falls back to it toward an old neighbor |
| Port mirroring, also remote | `monitor session`, ERSPAN types II and III | done: [switching.md](switching.md#port-mirroring). Not RSPAN (`remote-span`), IPv6 ERSPAN, or `ingress` on a destination port |
| Storm control | `storm-control`, `errdisable recovery` | done: [switching.md](switching.md#storm-control) |
| Private VLANs | `private-vlan` | done: [switching.md](switching.md#private-vlans). Not isolated and promiscuous trunk ports |
| CDP, UDLD, voice VLAN | `cdp run`, `udld`, `switchport voice vlan` | done: [switching.md](switching.md#cdp). CDP is off by default |
| Loop and root protection beyond BPDU guard: loop guard, BPDU filter | `spanning-tree guard loop` | done ([layer2.md](layer2.md#port-settings-and-guards)); missing: Bridge Assurance |
| Multichassis port-channel without EVPN | `vpc domain`, `vpc N`, `vpc peer-link` | done, with spanning tree, `peer-switch`, `peer-gateway`, `track`, `show vpc consistency-parameters` and shared IGMP and MLD snooping: [vpc.md](vpc.md). |
| Ethernet CFM | `ethernet cfm` | done: [ethernet-oam.md](ethernet-oam.md#connectivity-fault-management). Not intervals below 100 ms, AIS, LCK |
| Link OAM (802.3ah) | `ethernet oam` | done: [ethernet-oam.md](ethernet-oam.md#link-oam). Not variable retrieval |
| ERPS | `ethernet ring g8032` | done: [ethernet-oam.md](ethernet-oam.md#ring-protection). Not a virtual channel for sub-rings |
| VTP | `vtp` | no: a wrong revision deletes the VLANs of a whole network |

## Security and VPN

| Feature | IOS | Status |
|---|---|---|
| IPsec protection of GRE and DMVPN | `tunnel protection ipsec profile` on GRE and mGRE | done |
| Policing of traffic to the router | `control-plane`, `service-policy input` | done |
| 802.1X and MAB with RADIUS, VLAN from the server | `dot1x`, `authentication` | done: [dot1x.md](dot1x.md); what it lacks is in [802.1X extras](#8021x-extras) |
| MACsec with MKA | `macsec`, `mka policy` | done: [macsec.md](macsec.md), pre-shared keys and keys from 802.1X logins (one host per port). Not possible in Linux: a confidentiality offset of 30 or 50 (it encrypts whole frames). Not in VPP (no plugin): the kernel forwards those ports. Without extended packet numbers and delay protection |
| CRL and OCSP | `revocation-check` | done |
| IPsec remote access (IKEv2 with EAP) | FlexVPN | done |
| [MOBIKE for remote access clients](ipsec.md#clients-that-change-networks) (RFC 4555) | FlexVPN | done |
| Crypto maps (policy-based IPsec) | `crypto map` | done: [ipsec.md](ipsec.md#crypto-maps), static and dynamic maps with IKEv2; no IKEv1, inside and outside in the same VRF |
| [Role-based CLI views](roles.md), `privilege exec level`, `enable secret` | `parser view` | done |
| [L2TPv3 pseudowires](l2vpn.md#l2tpv3-pseudowires), signalled and manual | `l2tp-class`, `pseudowire-class`, `encapsulation l2tpv3` | done |
| [L2TPv2](l2tp.md): LNS, and LAC for PPPoE sessions, also over IPsec (IKEv2) | `vpdn-group`, `virtual-template` | done; no client in the router, no IKEv1 |
| [RADIUS for PPP users](aaa.md#ppp-users) of the PPPoE server and of L2TP: addresses, prefixes, routes, limits, accounting, CoA | `aaa authentication ppp`, `ppp authorization`, `ppp accounting` | done; [speed](aaa.md#speed) per user by policy-map or rate, also by CoA; no Framed-Interface-Id, which pppd's plugin cannot pass on |
| GETVPN | `crypto gkm` | done: [getvpn.md](getvpn.md), key server and member with G-IKEv2 (RFC 9838), unicast rekey, fail-close; no GDOI, no cooperative key servers, no anti-replay and no GCM; interoperability untested |
| SSL VPN (AnyConnect) | `webvpn` | no: closed client protocol; WireGuard and IKEv2 cover remote access |
| Application recognition | NBAR: `ip nbar protocol-discovery`, `ip nbar custom`, `match protocol` | done: [nbar.md](nbar.md), an own recogniser (server names in TLS, QUIC and HTTP, openings, ports) for statistics, QoS and policy routing; no NBAR2 protocol packs or attributes |
| Intrusion detection | `utd`, Snort | not started, measured: by connecting to Suricata, with no engine of our own. Alpine 3.25 has 8.0.8, with NFQUEUE and AF_PACKET. Its package needs Python only for `suricata-update` and helper scripts. The libraries from apk and only the binary and its configuration out of the package add 32 MiB to the image (9 MiB compressed), and it runs. Memory while idle, on 2 cores: 315 MB without rules, 477 MB with 22,216 rules of ET Open (severity Major or Critical, confidence High), 603 MB with 35,571 (Major or Critical), 709 MB with all 53,291; loading takes 40 to 101 s. Lower memory limits are not measured, nor is throughput |

## Services, QoS and NAT

| Feature | IOS | Status |
|---|---|---|
| `ip nat outside source` | the same | done |
| IP SLA: UDP echo, UDP jitter with MOS, ICMP jitter, path echo, DNS, responder (RFC 6812; the older protocol of IOS on UDP port 1967 is unpublished), reactions, statistics, history | `ip sla responder`, `ip sla reaction-configuration` | done |
| TWAMP (RFC 5357, unauthenticated mode) server, reflector and client; TWAMP Light and STAMP (RFC 8762, RFC 8972 TLVs) reflector and sender | `ip sla server twamp`, `ip sla responder twamp`, `ip sla responder twamp-light` | done |
| QoS: two-rate policer, match input interface, VLAN and 802.1p, shaping of received traffic | `police cir pir`, `match cos` | done |
| Carrier-grade NAT: port blocks, logging | `ip nat settings mode cgn` | done ([cgnat.md](cgnat.md)): pairing, port blocks, deterministic NAT, limits, log. Not possible with the Linux kernel: `step-size` above 1, endpoint-independent filtering in VRFs |
| IPv4 over IPv6 access: DS-Lite, MAP-E and MAP-T, 6rd | `nat64 map-t`, `tunnel mode ipv6ip 6rd` | done ([ipv4-over-ipv6.md](ipv4-over-ipv6.md), [6rd](tunnels.md#6rd)). Not possible with Linux: 6rd with `suffix-len`. Not done: `nat64 provisioning` (rules from a provider's HTTP server), an eBPF fast path for MAP border relays, the AFTR side of DS-Lite |
| Precision time (PTP, IEEE 1588-2019) | `ptp clock`, `clock-port` | done ([ptp.md](ptp.md)): ordinary and boundary clock over UDP and Ethernet, both delay mechanisms, G.8275.1, hardware and software time stamps, the system clock shared with NTP. Left out with reasons: G.8275.2 and unicast negotiation, 802.1AS, transparent clocks, authentication |
| WCCP | `ip wccp` | no: obsolete |

## Management

| Feature | IOS | Status |
|---|---|---|
| RESTCONF with YANG models | `restconf` | done ([restconf.md](restconf.md)): `ietf-interfaces`, `ietf-ip`, `ietf-routing`, `ietf-system` with deviations, and the router's own models for everything. `openconfig-bgp` is left out: with what the router can fill in, most of it would be deviations |
| NETCONF | `netconf-yang` | done ([netconf.md](netconf.md)): over SSH, candidate datastore, confirmed commit, locks, validate, notifications, `get-schema`. No XPath filters, no NACM |
| gNMI | `gnxi` | done ([gnmi.md](gnmi.md)): Capabilities, Get, Set, Subscribe (once, poll, sample, on change), JSON_IETF, JSON and PROTO. No extensions, `union_replace` or client certificates |
| Model-driven telemetry | `telemetry ietf subscription` | done ([restconf.md](restconf.md#model-driven-telemetry)): periodic and on change, to gRPC dial-out and HTTP receivers and as RESTCONF event streams |
| SNMP views, contexts for VRFs and write access | `snmp-server view`, `snmp-server group` | done |
| [CLI macros](macros.md) | `macro name`, `macro apply` | done. Without the macros that IOS ships with |
| In-service software upgrade with two supervisors | ISSU, NSF/SSO | no: one machine; graceful restart and HA pairs cover it |

## Planned additions

Asked for on 2026-12-23. Nobody works on them before waves 1 and 2 are done. "None found"
under IOS XE means that a search of Cisco's documents showed no such command: look again
when the work starts. The other plans are proposals too, until then.

| Feature | Status | Size | Needs before or during the work |
|---|---|---|---|
| [UPnP IGD, NAT-PMP and PCP](#upnp-igd-nat-pmp-and-pcp) | done | L | - |
| [464XLAT, customer side](#464xlat-customer-side-clat) | done | M | - |
| [Captive portal](#captive-portal-for-guest-networks) | later | M | decision |
| [IPoE subscriber sessions with RADIUS policy](#ipoe-subscriber-sessions-with-radius-policy) | done | XL | - |
| [Y.1731 performance measurement](#y1731-performance-measurement) | done ([ethernet-oam.md](ethernet-oam.md#performance-measurement)), with time stamps in software | M | hardware for exact times |
| [Application hosting](#application-hosting) | wave 5 | L | decision, third-party software |

Size: S is one protocol message exchange or a few commands; M a feature like VRRP; L one
like multi-WAN with its labs; XL one like IPsec.

### UPnP IGD, NAT-PMP and PCP

Lets hosts on the LAN ask the router to open and forward ports, for games, calls and peer
to peer programs. Off by default.

- **IOS XE:** none found; IOS XR has a PCP server for DS-Lite. The commands will be our own.
- **Standard:** UPnP IGD 1 and 2, NAT-PMP (RFC 6886), PCP (RFC 6887), UPnP to PCP
  interworking (RFC 6970).
- **Depends on:** NAT port forwards and the firewall. Mappings also have to survive a
  ruleset reload and, later, a takeover in an HA pair.
- **Dataplanes:** both. On VPP, NAT already puts the ports in kernel mode, so the kernel
  forwards this traffic there too.
- **Test against:** the clients of miniupnpc and libnatpmp, as packages in the lab image.
- **Done:** `ip nat port-mapping`, see [port-mapping.md](port-mapping.md). Left out: copying mappings
  to the other router of an HA pair, PCP's PEER opcode and FILTER option, UPnP DeviceProtection.
- **Decided on 2026-12-23,** who may open which ports: only on interfaces and for hosts named
  in the configuration, only to the asking host's own address, ports 1024 and up, with a
  limit per host and an expiry time.

### 464XLAT, customer side (CLAT)

Gives hosts that need IPv4 a way out through an uplink that has only IPv6: the router
translates their packets to IPv6, and the provider's NAT64 translates them back. The
provider side is the stateful [NAT64](nat64.md) that exists.

- **Done:** `tunnel mode nat64 clat`, see [ipv4-over-ipv6.md](ipv4-over-ipv6.md).
- **IOS XE:** none found. The commands are our own.
- **Standard:** RFC 6877; translation by RFC 7915; prefix discovery by RFC 7050 and RFC 8781.
- **Depends on:** the RFC 7915 translator of NAT64, and an IPv6 prefix from the uplink.
  Shares its work with DS-Lite and MAP (in [Services, QoS and NAT](#services-qos-and-nat)).
- **Dataplanes:** the kernel with the existing translator and its eBPF fast path. VPP
  26.10 has the plugins `map` and `dslite`; they are not used, the port runs in kernel mode.
- **Test against:** TAYGA as the provider's translator, and our own NAT64.

### Captive portal for guest networks

Holds a guest's traffic until they accept the terms or log in on a web page.

- **IOS XE:** `ip admission name NAME consent`, `parameter-map type consent` on routers;
  `parameter-map type webauth` on wireless controllers.
- **Standard:** RFC 8908 (portal API), RFC 8910 (announcing it by DHCP and router
  advertisements).
- **Depends on:** the DHCP server, router advertisements, the firewall, a web server apart
  from the management UI, and a certificate that guests' devices trust. RADIUS for logins.
- **Dataplanes:** both; on VPP the guest port runs in kernel mode, as with the firewall.
- **Test against:** no counterpart to talk to: scripted HTTP and RFC 8908 clients, and
  FreeRADIUS for logins. Phones and laptops need a check by hand.
- **Decision:** which ways in (accept terms, voucher, account), and what is recorded about
  guests and for how long.

### IPoE subscriber sessions with RADIUS policy

Treats each customer who connects by plain Ethernet as a session, with the address, speed
and limits that RADIUS gives. The same policy should serve PPPoE sessions and L2TP (its row
is in [Security and VPN](#security-and-vpn)).

- **IOS XE:** ISG: `ip subscriber l2-connected`, `initiator dhcp`, `policy-map type control`,
  `service-policy type control`.
- **Standard:** RADIUS (RFC 2865, 2866), changes to a running session (RFC 5176). IPoE has
  no protocol of its own: DHCP starts the session.
- **Depends on:** the DHCP server and relay, the PPPoE server, QoS per session, RADIUS accounting
  per subscriber, and RFC 5176. 802.1X in wave 2 brings both for switch ports. [PPP users](aaa.md#ppp-users)
  have both too, and a record per session (`/api/ppp/sessions`) that a policy can start from.
- **Dataplanes:** both; on VPP the subscriber port runs in kernel mode at first, which
  limits the speed.
- **Test against:** FreeRADIUS, and ordinary DHCP clients.
- **Decided:** of ISG's control policies the authorization of new sessions; at most 16384 sessions;
  the interface is closed by default. What there is: [subscribers.md](subscribers.md).
- **Left out:** the [captive portal](#captive-portal-for-guest-networks) and L4 redirect, services
  activated by name and accounting per service, sessions shared by two routers (VRRP, HSRP), policies with
  several classes per session, access lists sent by the server, DHCPv6 as the beginning of a
  session, and sessions in VPP itself.

### Y.1731 performance measurement

Measures delay, its variation and frame loss between two ends of an Ethernet service. The
fault detection it builds on (CFM) is in [Switching](#switching).

- **IOS XE:** `ip sla` with `ethernet y1731 delay DMM` and `ethernet y1731 loss SLM`.
- **Standard:** ITU-T G.8013/Y.1731.
- **Depends on:** Ethernet CFM, and the IP SLA operations of wave 2.
- **Dataplanes:** both; on VPP the port runs in kernel mode, as its frames must reach the
  router.
- **Test against:** Wireshark decodes the frames. A free implementation to measure against
  is still to be found; a Cisco image would need a licence.
- **Hardware:** exact delays need a network card with hardware time stamps. In software the
  results include the delay of the kernel.


### Application hosting

Runs containers on the router, for small services next to the network. Off by default.

- **IOS XE:** `iox`, `app-hosting appid NAME`, with `interface VirtualPortGroup`.
- **Standard:** OCI image and runtime specifications.
- **Depends on:** a container runtime in the VM image (an external program, as pppd is),
  disk space that upgrades keep, and memory and CPU limits.
- **Dataplanes:** both: a container's port is a kernel interface, so on VPP its traffic goes
  through the kernel.
- **Test against:** any OCI image; there is no protocol to compare.
- **Decision:** which runtime, whether images may come from registries or only from files,
  and whether a container may ever have more rights than a normal user.

### EVPN: over MPLS, and what VXLAN is missing

Queued on 2026-12-23, EVPN over MPLS first. MAC and host routes, type 5 routes, the anycast gateway with symmetric
IRB, suppression and all-active multihoming are done over VXLAN ([evpn.md](evpn.md),
[evpn-irb.md](evpn-irb.md), [evpn-multihoming.md](evpn-multihoming.md)). In the order of work:

| Feature | Size | Needs before the work |
|---|---|---|
| VPLS and EVPN interworking. In one MPLS network (RFC 8560): a PE speaks both for the same service, uses EVPN toward the PEs that have it and pseudowires toward the others, so that a VPLS moves to EVPN one PE at a time. Between networks: a gateway joins a VPLS to an EVPN over VXLAN. No loops or duplicate frames between the two, and a MAC address may move from one side to the other. All-active multihoming does not work across the VPLS side: RFC 8560 allows single-active there. IOS commands to be looked up; against FRR for the VPLS side | L | EVPN over MPLS |
| EVPN over VXLAN and EVPN over MPLS stitched at layer 2: a gateway has one bridge domain on both, so that a VLAN and its subnet reach from a VXLAN fabric into an MPLS network. It passes type 2 and 3 routes on with its own next hop and with the VNI or label of the other side, translates the route targets, never floods a frame back to the side it came from, and lets a MAC address move between the sides. Two gateways for one domain: one forwarder for flooded frames, and no loop. Built together with the VPLS interworking, which needs the same parts (split horizon between sides, one forwarder). What can run in VPP is to be found out; the rest stays in the kernel with its reason in `show dataplane`. IOS XE commands to be looked up; layer 3 is the border gateway row below | L | EVPN over MPLS, border gateways |
| VNIs between sites: border gateways that pass type 2 routes on between two fabrics (type 5 routes are done, also from VXLAN to an MPLS VPN), route targets for stitching, and an L3VNI that differs between the fabrics | L | - |
| Multicast in the overlay: types 6 to 8, IGMP and MLD proxy (RFC 9251) | L | multicast branch |
| Multicast underlay instead of ingress replication | M | multicast branch |

### Building since 2026-12-23, and what follows

The rows above keep their wave until the branch is merged. These are being built now, ahead
of their wave:

| Feature | Branch |
|---|---|
| SRv6: locators and SIDs, VPNv4 and VPNv6 over SRv6 (RFC 9252), IS-IS (RFC 9352); then EVPN and OSPFv3 (RFC 9513) | srv6, srv6-more |
| Multichassis port-channel (vPC) without EVPN | mlag |
| Ethernet CFM, Y.1731, link OAM, ERPS | ethernet-oam |
| VPLS and EVPN interworking; EVPN over VXLAN and MPLS stitched at layer 2 | evpn-interwork |
| Fast reroute with segment routing (TI-LFA) | ti-lfa |
| Multicast in the EVPN overlay | evpn-mcast |

These follow when what they build on is merged, in this order:

| Feature | Size | Needs before the work |
|---|---|---|
| TI-LFA with SRv6 (with MPLS labels it is done) | M | `srv6`, `ti-lfa` |
| SR policies with SRv6 segment lists; with MPLS they are done | M | `srv6` |
| Link-state attributes for segment routing in BGP: RFC 9085 is done; RFC 9514 (SRv6) and OSPFv3 are open | S | `segment-routing`, `srv6`, `bgp-ls` |

## Known defects next to these features

- EVPN over MPLS lab, `crash` section: the check "single-active, pe1 stands still for 30 s: at most 600 lost" failed once in 14
  runs, with 636 (3.2 s at 200 a second; 210 to 290 is usual). It is the
  [known extra interruption](evpn-multihoming.md#when-the-daemon-dies-or-stands-still) of up to one keepalive interval
  with several BGP sessions, 3 s there, and the handover back. The check allows a little less than the worst case.
- MPLS lab: once, after the link to P1 came back, the second labelled path did not return, and traffic to PE2 failed until
  the end of the run (13 checks). The run after it passed all 83. The cause is not known.

## 802.1X extras

What [port access control](dot1x.md) does not have yet, and what of it is worth having.

| Feature | IOS | Status |
|---|---|---|
| Downloadable access lists by name: the server names a list, the router fetches it with a request of its own and keeps it while a host uses it | `ACS:CiscoSecure-Defined-ACL` (ISE sends every list this way) | done: [dot1x.md](dot1x.md#downloadable-access-lists) |
| An access list for hosts before they authenticate, which the server's list replaces (low-impact mode) | `ip access-group` with `authentication open` | done: [dot1x.md](dot1x.md#access-before-the-login) |
| Hosts that are in go to the critical VLAN too when the servers die | `authentication event server dead action reinitialize vlan` | done |
| Hosts leave the critical VLAN one after the other when a server is back, so that it is not flooded | `authentication critical recovery delay` | done |
| A host that spoke 802.1X once does not get into the guest VLAN, unless this is set | `dot1x guest-vlan supplicant` | done: the router always kept such hosts out; the command that lets them in is new |
| The router logs in at the switch it is connected to | `dot1x pae supplicant`, `dot1x credentials`, `eap profile` | done: EAP-TLS and PEAP with MSCHAPv2, [dot1x.md](dot1x.md#the-router-logs-in-itself) |
| MACsec toward the switch with the key of that login | `macsec` with `dot1x pae supplicant` | not planned: a pre-shared key does the same for a router, and few switches offer it to anything but PCs |

Not planned, with the reason:

| Feature | Why not |
|---|---|
| IBNS 2.0 policies: `policy-map type control subscriber`, `class-map type control subscriber`, `access-session` | It is another way to write what the `authentication` commands say: IOS XE translates one into the other (`authentication display new-style`). An engine for free combinations of events and actions adds ways to leave a port open by mistake, and no access decision that the other commands lack, except running 802.1X and MAB at the same time. [dot1x.md](dot1x.md#from-an-ibns-20-policy) has a table from the usual policies to the commands here. The commands are not accepted in part: a port with `access-session port-control auto` and no `access-session closed` is open on IOS XE, which nobody expects who copies half of it |
| `service-template` | A bundle of VLAN, access list and timers under a name. The server can send each of them, and a list by name |
| Web authentication, `url-redirect` | A captive portal, which is not scheduled |
| `authentication event linksec fail action` | `macsec access-control should-secure` lets hosts without MACsec in |
| Security group tags | Mean something only where the whole network carries and enforces them; Linux has no such tag in the Ethernet frame |
| More than one data VLAN per port | The bridge gives untagged frames of a port one VLAN. Per host it needs a VLAN by source MAC address, in both directions |
