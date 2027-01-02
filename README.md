# bgprouter

A Linux router written from scratch in Go, using only the standard library. It runs the
routing protocols itself, programs the kernel over netlink, and is configured and
operated like a Cisco/FRR box: an IOS-style configuration file, `configure terminal`,
and FRR-style `show` output. A Docker lab checks it against FRR.

## Documentation

| Document | Covers |
|---|---|
| [docs/configuration.md](docs/configuration.md) | Every configuration command, how changes are applied, the JSON format |
| [docs/reconfiguration.md](docs/reconfiguration.md) | What each configuration change interrupts, commit mode, rollback |
| [docs/config-management.md](docs/config-management.md) | Configuration archive and revisions, comparing, rollback and `configure replace`, confirmed changes, locking, backups, secrets, startup recovery, factory reset |
| [docs/automation.md](docs/automation.md) | Managing the router from tools: merging lines with check mode and differences, the OpenAPI description, the Ansible collection, `api get/post` over SSH |
| [docs/restconf.md](docs/restconf.md) | RESTCONF (RFC 8040) with YANG models, model-driven telemetry over gRPC, HTTP and event streams |
| [docs/netconf.md](docs/netconf.md) | NETCONF over SSH (RFC 6241): candidate, confirmed commit, locks, notifications, on the same YANG models |
| [docs/gnmi.md](docs/gnmi.md) | gNMI over gRPC and TLS: Get, Set and Subscribe on the same YANG models |
| [docs/interfaces.md](docs/interfaces.md) | Interface settings: shutdown, MAC address, speed/duplex, unnumbered, QinQ, proxy ARP/ND, static ARP/ND, counters and link monitoring |
| [docs/layer2.md](docs/layer2.md) | VLANs, trunks, bridging, spanning tree, port-channels, LLDP |
| [docs/vpc.md](docs/vpc.md) | Multichassis port-channels (vPC): two routers as one LACP system to a switch or server, for plain VLANs |
| [docs/switching.md](docs/switching.md) | Port mirroring and ERSPAN, storm control, err-disable recovery, private VLANs, CDP, UDLD, voice VLAN |
| [docs/ethernet-oam.md](docs/ethernet-oam.md) | Ethernet OAM: connectivity fault management (802.1ag) with continuity checks, loopback and linktrace; delay and loss measurement (Y.1731); link OAM (802.3ah) with remote loopback; ring protection (G.8032) |
| [docs/lan-guard.md](docs/lan-guard.md) | Rogue hosts on the LAN: DHCP snooping, ARP inspection, source guard, RA guard, DHCPv6 guard, ND inspection |
| [docs/subscribers.md](docs/subscribers.md) | Subscriber sessions on Ethernet (IPoE): RADIUS decides who gets in, with which address, speed, access list and limits, with accounting |
| [docs/dot1x.md](docs/dot1x.md) | Port access control: 802.1X and MAC authentication with RADIUS, host modes, VLAN and access list from the server, CoA |
| [docs/macsec.md](docs/macsec.md) | MACsec: encrypted Ethernet links with MACsec Key Agreement, with pre-shared keys and their rollover or keys from 802.1X logins |
| [docs/routing.md](docs/routing.md) | RIB and distances; BGP best path, advertisement, communities and policy; OSPF; IS-IS |
| [docs/babel.md](docs/babel.md) | Babel: mesh and tunnel networks, link costs by loss and round-trip time, authentication |
| [docs/feature-tracker.md](docs/feature-tracker.md) | What is missing next to Cisco IOS XE: features not started, missing parts, and what is not planned and why |
| [docs/vyos-parity.md](docs/vyos-parity.md) | Feature by feature next to VyOS |
| [docs/igp-parity.md](docs/igp-parity.md) | OSPF, OSPFv3 and IS-IS feature by feature next to FRR: what is there, what is missing |
| [docs/vrf-vpn.md](docs/vrf-vpn.md) | VRFs, MPLS VPNv4/VPNv6, EVPN type-5 and symmetric IRB |
| [docs/rip.md](docs/rip.md) | RIPv2, RIPv1 and RIPng: commands, redistribution, timers, authentication |
| [docs/eigrp.md](docs/eigrp.md) | EIGRP for IPv4 and IPv6, classic and named mode: commands, metrics, DUAL, authentication, interoperability |
| [docs/policy-routing.md](docs/policy-routing.md) | IP SLA probes, track objects and policy-based routing |
| [docs/multi-wan.md](docs/multi-wan.md) | Several Internet uplinks: health checks, failover, weighted balancing, connection persistence, per-uplink NAT |
| [docs/vrrp.md](docs/vrrp.md) | VRRPv3 (IPv4 and IPv6): a redundant gateway address, tracking, preemption, sync groups |
| [docs/hsrp.md](docs/hsrp.md) | HSRP versions 1 and 2 (`standby`), IPv4 and IPv6: Cisco's redundant gateway protocol |
| [docs/ha.md](docs/ha.md) | HA pairs of stateful firewall/NAT routers: conntrack and configuration synchronisation, split brain, VRRP delays, `show redundancy` |
| [docs/wireguard.md](docs/wireguard.md) | WireGuard interfaces (`interface wgN`): keys, peers, routes and checks |
| [docs/ipsec.md](docs/ipsec.md) | IPsec with IKEv2 for tunnels to other vendors and clouds, for GRE and DMVPN, and crypto maps: configuration, certificates, NAT, VRFs, what is and is not protected |
| [docs/getvpn.md](docs/getvpn.md) | GETVPN: sites of a private WAN share keys from a key server (G-IKEv2, `crypto gkm`), packets keep their addresses; what it does not protect against |
| [docs/qos.md](docs/qos.md) | Quality of service (IOS MQC): class-maps, policy-maps, shaping, priority and bandwidth classes, policing, DSCP marking, fq_codel and cake, shaping of received traffic, control plane policing, `show policy-map interface` |
| [docs/tunnels.md](docs/tunnels.md) | IP tunnels (`interface TunnelN`): GRE over IPv4 and IPv6, IPIP, 6in4, IPv6 tunnels, tunnel options, TCP MSS clamping; Ethernet over GRE, standalone VXLAN and GENEVE as bridge ports; GRE keepalives and host-name destinations |
| [docs/dmvpn.md](docs/dmvpn.md) | DMVPN: multipoint GRE and NHRP (phases 1 to 3), hubs and spokes, interoperability with IOS and FRR nhrpd |
| [docs/wg-mesh.md](docs/wg-mesh.md) | WireGuard mesh operator guide: site certificates that renew themselves, join tokens, revocation lists, encrypted enrollment, anchors, sites behind NAT with relay and hole punching, per-VRF tunnels and the three-site lab |
| [docs/wg-anchor.md](docs/wg-anchor.md) | A small anchor for the WireGuard mesh on a rented server (`bgprouter anchor`): setup with systemd or Docker, what it changes on its host |
| [docs/wg-mesh-internals.md](docs/wg-mesh-internals.md) | WireGuard mesh technical reference: enrollment, wire format, trust and admission rules, worker, path selection, security |
| [docs/wg-mesh-design.md](docs/wg-mesh-design.md) | WireGuard mesh design history and decisions |
| [docs/wg-mesh-overnight.md](docs/wg-mesh-overnight.md) | Report on the site cache, direct peering, key rotation, observability and shared-secret work: what passed, what failed, decisions to review |
| [docs/interas.md](docs/interas.md) | Inter-AS MPLS VPNs: options A, B and C, BGP-only MPLS, side by side with IOS, status and the multi-AS VM lab |
| [docs/mpls.md](docs/mpls.md) | MPLS forwarding and LDP: what gets a label, push/swap/pop, the VM lab against FRR |
| [docs/srv6.md](docs/srv6.md) | Segment routing over IPv6: locators, SIDs and micro-SIDs, L3VPN over SRv6, IS-IS and OSPFv3, the border of the SR domain |
| [docs/mpls-bgp.md](docs/mpls-bgp.md) | MPLS with BGP labels: inter-AS options B and C, transit labels, BGP-only MPLS without LDP or IGP |
| [docs/mpls-te.md](docs/mpls-te.md) | MPLS traffic engineering: RSVP-TE tunnels, the TE database in OSPF and IS-IS, fast reroute, limits |
| [docs/segment-routing.md](docs/segment-routing.md) | Segment routing with MPLS (IS-IS, OSPFv2, OSPFv3): SIDs, label blocks, how it meets LDP, mapping server, flexible algorithms, policies (also over SRv6), limits |
| [docs/l2vpn.md](docs/l2vpn.md) | Ethernet pseudowires (EoMPLS) and VPLS: signalling, label blocks, the eBPF dataplane, limits |
| [docs/l2tp.md](docs/l2tp.md) | L2TP version 2: remote access server (LNS), PPPoE sessions forwarded to another one (LAC), with IPsec |
| [docs/l2vpn-interop.md](docs/l2vpn-interop.md) | L2VPN test results against Cisco IOS XE and between bgprouter PEs |
| [docs/mpls-ebpf.md](docs/mpls-ebpf.md) | Experimental eBPF MPLS fast path (tc, XDP, hybrid): design, fallback rules, commands |
| [docs/vpp.md](docs/vpp.md) | Experimental VPP/DPDK dataplane: bgprouter programs VPP over its binary API; design, configuration, MPLS, limits, the lab |
| [docs/mpls-ebpf-bench.md](docs/mpls-ebpf-bench.md) | Measured comparison of the MPLS forwarding backends, and what we recommend |
| [docs/evpn.md](docs/evpn.md) | Layer-2 EVPN/VXLAN |
| [docs/evpn-irb.md](docs/evpn-irb.md) | EVPN gateways: distributed anycast gateway, host routes (symmetric IRB), ARP/ND suppression |
| [docs/evpn-multicast.md](docs/evpn-multicast.md) | Selective multicast in EVPN (RFC 9251): IGMP and MLD proxy, groups only to VTEPs with receivers |
| [docs/evpn-multihoming.md](docs/evpn-multihoming.md) | EVPN multihoming: a server's LACP bond to several VTEPs (Ethernet segments) |
| [docs/evpn-mpls.md](docs/evpn-mpls.md) | EVPN over MPLS: bridge domains over an LDP or BGP labelled core, segments, type 5 routes and symmetric IRB |
| [docs/evpn-multisite.md](docs/evpn-multisite.md) | A bridge domain on one or two VXLAN fabrics, EVPN over MPLS and VPLS at once: gateways between them, two gateways without a loop, moving a VPLS to EVPN |
| [docs/mvpn.md](docs/mvpn.md) | Multicast VPN: IPv4 and IPv6 multicast of VRFs over an MPLS core, with BGP (RFC 6514) and ingress replication |
| [docs/home-router.md](docs/home-router.md) | WAN, PPPoE, DHCP, router advertisements, DNS, firewall and NAT |
| [docs/dhcp.md](docs/dhcp.md) | DHCPv4 server pools, DHCP relays (IPv4, IPv6, option 82), the WAN DHCP and PD clients, router advertisement options |
| [docs/dns.md](docs/dns.md) | DNS forwarder: listeners and client ACL, upstreams with DoT/DoH, local records, split DNS views, cache, DNS64, rebinding protection, DNSSEC validation, blocklists, dynamic DNS |
| [docs/firewall.md](docs/firewall.md) | Firewall operator guide: object groups, access lists, policies, and how to see what the firewall decides |
| [docs/firewall-acceleration.md](docs/firewall-acceleration.md) | Extended access lists (`ip access-group`), and the optional nftables flowtable and XDP backends: eligibility, security properties, `show firewall acceleration`, measured results |
| [docs/nat.md](docs/nat.md) | NAT operator guide: overload, multi-WAN, exemptions, port forwards and ranges, hairpin, NAT66, connection tracking timeouts, show and clear commands, troubleshooting |
| [docs/port-mapping.md](docs/port-mapping.md) | Port mapping: LAN hosts open ports themselves with UPnP IGD, NAT-PMP and PCP (off by default): policy, limits, security, troubleshooting |
| [docs/lisp.md](docs/lisp.md) | LISP (RFC 9300, 9301): sites whose addresses do not depend on their providers; xTR, proxies, map server and resolver, commands, security, troubleshooting |
| [docs/cgnat.md](docs/cgnat.md) | Carrier-grade NAT: address pairing, port blocks, deterministic NAT, limits per subscriber, endpoint-independent mapping, logging |
| [docs/ipv4-over-ipv6.md](docs/ipv4-over-ipv6.md) | IPv4 through an IPv6-only provider: 464XLAT customer side (CLAT), DS-Lite (B4), MAP-E and MAP-T |
| [docs/nat64.md](docs/nat64.md) | Stateful NAT64 for IPv6-only networks, in VRFs too: configuration, the eBPF kernel fast path, troubleshooting |
| [docs/vm.md](docs/vm.md#install-on-hardware) | Installing on hardware from the bootable ISO (USB stick or DVD, BIOS or UEFI) |
| [docs/upgrades.md](docs/upgrades.md) | Upgrading the VM from a URL or USB stick, fallback and rollback |
| [docs/live-upgrade.md](docs/live-upgrade.md) | Upgrading without an outage: `reload live`, kernel live patches, maintenance mode, `reload fast` |
| [docs/releases.md](docs/releases.md) | Automatic builds on GitHub: the ISO and the upgrade package as releases |
| [docs/pki.md](docs/pki.md) | PKI: trustpoints, self-signed and local-CA certificates, ACME (Let's Encrypt) with automatic renewal, CSRs and imports, keys in the key store, HTTPS for the web UI and mutual-TLS syslog from a trustpoint, expiry warnings |
| [docs/aaa.md](docs/aaa.md) | AAA: RADIUS and TACACS+ method lists for the web UI and the CLI (authentication, exec and command authorization, accounting), the management VRF for SSH, `show users` and `clear line` |
| [docs/roles.md](docs/roles.md) | Role-based CLI: parser views and superviews, privilege levels of commands, `enable`, views from RADIUS and TACACS+ |
| [docs/macros.md](docs/macros.md) | CLI macros: configuration lines under a name, applied to interfaces with keywords (`macro name`, `macro apply`) |
| [docs/ptp.md](docs/ptp.md) | Precision time (PTP, IEEE 1588): ordinary and boundary clock, time stamps of the network card, who sets the system clock, wrong masters |
| [docs/system.md](docs/system.md) | System management: host name, time zone, NTP client and server, the router's own DNS, banners, users and privilege levels, access classes and the management VRF, session timeouts, syslog and persistent logging, scheduled reloads, resources and hardware |
| [docs/monitoring.md](docs/monitoring.md) | Monitoring: alerts by webhook and e-mail (`call-home`), history graphs in the web UI and the CLI (`history`), SNMP agent (v1/v2c/v3 USM, IF-MIB, IP-MIB, BGP4-MIB, OSPF-MIB, traps), NetFlow v9/IPFIX flow export from connection tracking, Prometheus `/metrics` |
| [docs/nbar.md](docs/nbar.md) | Application recognition: traffic statistics per application, `match protocol` for QoS and policy routing, applications of your own, what it cannot see, limits, privacy |
| [docs/intrusion-detection.md](docs/intrusion-detection.md) | Intrusion detection and prevention with Suricata (`utd`): choosing signatures, detection or protection, what happens when the engine fails, memory, measurements |
| [docs/diagnostics.md](docs/diagnostics.md) | Diagnostics: ping, traceroute, mtr and TCP tests per VRF, the kernel's forwarding decision (`show ip cef`), open ports, packet capture, `debug`, the support archive |
| [docs/operations.md](docs/operations.md) | Running the daemon, CLI, web UI, API, the lab, troubleshooting |
| [docs/cli-reference.md](docs/cli-reference.md) | Every `show` command and every HTTP endpoint (a test keeps it complete) |
| [docs/architecture.md](docs/architecture.md) | How the parts fit together |
| [AGENTS.md](AGENTS.md) | Rules, code map and testing patterns for contributors and coding agents |

## Features

Features are configured with commands in the style of Cisco IOS, and services and protocols
stay off until they are configured. **Experimental** marks what is not recommended for production yet. The linked
documents have the commands, the defaults and the limits of each feature. What is missing
next to Cisco IOS XE is in the [feature tracker](docs/feature-tracker.md).

The labs test against other implementations where one exists, among them FRR, BIRD, freeRtr,
strongSwan, FreeRADIUS and Wireshark's decoders.

[BGP](#bgp) ·
[OSPF, IS-IS and other IGPs](#ospf-is-is-and-other-igps) ·
[Static and policy routing](#static-and-policy-routing) ·
[Failure detection and fast recovery](#failure-detection-and-fast-recovery) ·
[Multicast](#multicast) ·
[VRFs and layer 3 VPNs](#vrfs-and-layer-3-vpns) ·
[MPLS and segment routing](#mpls-and-segment-routing) ·
[EVPN](#evpn) ·
[Layer 2 VPNs](#layer-2-vpns) ·
[Interfaces](#interfaces) ·
[Switching](#switching) ·
[LAN security and access control](#lan-security-and-access-control) ·
[Tunnels](#tunnels) ·
[VPNs and encryption](#vpns-and-encryption) ·
[Firewall](#firewall) ·
[NAT and IPv6 transition](#nat-and-ipv6-transition) ·
[Quality of service](#quality-of-service) ·
[Internet access and LAN services](#internet-access-and-lan-services) ·
[High availability](#high-availability) ·
[Management](#management) ·
[Monitoring and diagnostics](#monitoring-and-diagnostics) ·
[System and platform](#system-and-platform)

### BGP

Details: [docs/routing.md](docs/routing.md#bgp). Tested with a full Internet table (more than 1M routes).

- **Address families:** IPv4 and IPv6 unicast, multicast and labeled unicast (RFC 8277),
  VPNv4 and VPNv6, multicast VPN, L2VPN EVPN and VPLS, FlowSpec, link state (RFC 9552) with
  segment routing, SRv6 and flexible algorithms (RFC 9085, 9514, 9351), route
  target constraints (RFC 4684), segment routing policies (RFC 9830)
- **Sessions:** 4-byte AS numbers, peer groups, peer templates, dynamic neighbors
  (`bgp listen range`), [unnumbered sessions](docs/routing.md#bgp-unnumbered) by interface,
  `local-as`, route reflection, confederations, one instance per VRF
- **Session protection:** TCP MD5, TCP-AO, TTL security, `maximum-prefix`, malformed UPDATEs
  handled without a session reset (RFC 7606)
- **Policy:** route-maps with `continue`, `on-match`, `goto` and `call`; prefix lists and AS path
  lists; standard, extended, large and link bandwidth communities; filters per address family.
  Policy changes apply without a session reset
- **Path selection:** multipath with link bandwidth weights, ADD-PATH, best external, AIGP
  (RFC 7311), `table-map`, `backdoor`, route flap dampening
- **Convergence:** backup paths in the forwarding table (PIC), BFD, `fast-external-fallover`,
  graceful restart in both roles, long-lived graceful restart (RFC 9494), graceful shutdown (RFC 8326)
- **Route security:** RPKI origin validation with several caches (RTR versions 0 to 2), ASPA path
  validation, [BGP roles](docs/routing.md#bgp-roles-and-only-to-customer) with the Only to Customer
  attribute (RFC 9234)
- **Refresh and scale:** route refresh, soft reconfiguration, outbound route filtering (RFC 5291,
  5292), slow peer detection, waiting for the forwarding table before advertising
- **Monitoring:** BMP version 3

### OSPF, IS-IS and other IGPs

Compared with FRR feature by feature in [docs/igp-parity.md](docs/igp-parity.md). OSPFv2, OSPFv3
and IS-IS run in the default table and [in VRFs](docs/vrf-vpn.md#igp-instances-in-a-vrf).

- **[OSPFv2](docs/routing.md#ospfv2):** multiple areas, stub and NSSA areas, virtual links, [multi-area
  adjacencies](docs/configuration.md#ospf-multi-area-adjacency) (RFC 5185), summaries, unnumbered links, broadcast, point-to-point, NBMA and point-to-multipoint networks, simple, MD5 and
  HMAC-SHA authentication with key chains, fast hellos, prefix suppression, `max-metric`,
  graceful restart (RFC 3623)
- **[OSPFv3](docs/routing.md#ospfv3):** the same areas, virtual links and network types;
  [address families](docs/routing.md#ospfv3-address-families) for IPv6 and IPv4 (RFC 5838);
  graceful restart (RFC 5187)
- **[IS-IS](docs/routing.md#is-is):** Level 1 and 2, IPv4 and IPv6, multi-topology (RFC 5120),
  authentication, summaries, route leaking between levels, SPF back-off (RFC 8405), graceful restart
  (RFC 8706)
- **[EIGRP](docs/eigrp.md):** IPv4 and IPv6, classic and named mode, wide metrics, authentication
- **[RIP](docs/rip.md):** RIPv1, RIPv2 and RIPng
- **[Babel](docs/babel.md):** mesh and tunnel networks, costs by loss and round-trip time, authentication
- **PE-CE routing:** OSPF domain IDs and [sham links](docs/vrf-vpn.md#sham-links)
- **[LISP](docs/lisp.md):** tunnel routers, proxies, map server and map resolver
- Redistribution between protocols with route-maps, and administrative distances per protocol

### Static and policy routing

- **Static routes:** ECMP with weights, floating routes, next hops followed by BFD or `track`,
  next hops in another VRF, discard routes
- **[Policy-based routing](docs/policy-routing.md#policy-based-routing):** by access list, packet length
  or application, to a next hop, interface, VRF or table, for forwarded and own traffic
- **[IP SLA](docs/policy-routing.md#ip-sla-operations):** ICMP echo and jitter, UDP echo and jitter with MOS,
  TCP connect, HTTP, DNS, path echo, Ethernet delay and loss; responder, reactions, history
- **[TWAMP and STAMP](docs/policy-routing.md#twamp-and-stamp):** sender, server and reflector
- **[Track objects](docs/policy-routing.md#track-objects):** probes, interfaces, routes and boolean lists,
  with delays

### Failure detection and fast recovery

- **[BFD](docs/routing.md#bfd):** single hop and multihop, IPv4 and IPv6, in VRFs, for BGP, OSPF, IS-IS,
  Babel and static routes
- **[Fast reroute](docs/routing.md#fast-reroute):** LFA (RFC 5286) in OSPFv2, OSPFv3 and IS-IS;
  [TI-LFA](docs/routing.md#ti-lfa) (RFC 9855) in OSPFv2 and IS-IS with SR-MPLS; microloop avoidance (RFC 8333)
- **MPLS traffic engineering:** link protection (RFC 4090)
- [A lost link](docs/routing.md#a-link-that-goes-down) is acted on at once, and a stopping router
  [tells its neighbors](docs/routing.md#stopping-an-igp)

### Multicast

Details: [docs/routing.md](docs/routing.md#multicast-pim-sparse-mode-and-igmp). For IPv4 and IPv6, in VRFs too.

- PIM sparse mode, source-specific multicast and [bidirectional PIM](docs/routing.md#bidirectional-pim)
- Rendezvous points: static, bootstrap router, Auto-RP, anycast RP, embedded RP (IPv6)
- [MSDP](docs/routing.md#msdp) with mesh groups and filters
- IGMPv2, IGMPv3 and MLD, static groups, limits and filters, [IGMP and MLD proxy](docs/routing.md#igmp-and-mld-proxy)
- Static multicast routes
- [Multicast VPN](docs/mvpn.md) over MPLS with BGP and ingress replication (RFC 6514)

### VRFs and layer 3 VPNs

Details: [docs/vrf-vpn.md](docs/vrf-vpn.md).

- VRFs as Linux VRF devices, each with its own routing table and its own BGP, OSPF, IS-IS, RIP, EIGRP
  and Babel instances
- [Route leaking](docs/vrf-vpn.md#local-route-leaking) between VRFs, with route-maps
- MPLS VPNs for IPv4 and IPv6 (VPNv4, VPNv6)
- [Inter-AS VPNs](docs/interas.md), options A, B and C
- [Border gateways](docs/vrf-vpn.md#border-gateways) between EVPN fabrics and MPLS VPNs, also with
  [another L3VNI in each fabric](docs/vrf-vpn.md#another-l3vni-in-the-other-fabric)
- [Router services per VRF](docs/system.md#services-in-vrfs): SSH, DNS, NTP and others

### MPLS and segment routing

- **[LDP](docs/mpls.md):** link and targeted sessions, session protection, synchronisation with the IGP
- **[MPLS with BGP labels](docs/mpls-bgp.md):** MPLS without LDP or an IGP
- **[Traffic engineering](docs/mpls-te.md):** RSVP-TE tunnels with bandwidth, priorities, affinities,
  explicit paths and make-before-break
- **[SR-MPLS](docs/segment-routing.md):** in OSPFv2, OSPFv3 and IS-IS, with interworking with LDP and a
  mapping server
- **[Flexible algorithms](docs/segment-routing.md#flexible-algorithms)** (RFC 9350) in OSPFv2, OSPFv3 and IS-IS
- **[SR policies](docs/segment-routing.md#policies)** (RFC 9256): explicit and dynamic paths over labels or SRv6 SIDs, traffic steered by colour
- **[SRv6](docs/srv6.md):** locators and micro-SIDs in IS-IS and OSPFv3, layer 3 VPNs (RFC 9252)
- **[Forwarding](docs/mpls-ebpf.md):** the Linux kernel, or an eBPF fast path (experimental)

### EVPN

- **[EVPN over VXLAN](docs/evpn.md):** route types 1 to 8, IPv4 or IPv6 underlay, MAC mobility, duplicate
  detection, static MAC addresses
- **[Gateways](docs/evpn-irb.md):** distributed anycast gateway, symmetric IRB, ARP and ND suppression
- **[Multihoming](docs/evpn-multihoming.md):** all-active and single-active Ethernet segments, with a choice of
  designated forwarder elections
- **[Selective multicast](docs/evpn-multicast.md)** (RFC 9251)
- **[EVPN over MPLS and SRv6](docs/evpn-mpls.md):** bridge domains, multihoming, routing, and
  [point-to-point services](docs/evpn-mpls.md#point-to-point-services-evpn-vpws) (EVPN-VPWS)
- **[Two VXLAN fabrics](docs/evpn-multisite.md#two-vxlan-fabrics):** border gateways that join layer 2 VNIs (EVPN Multi-Site), also with
  different VNI numbers, `route-target ... stitching`, one or two gateways per site.
- **[Interworking](docs/evpn-multisite.md):** one bridge domain across VXLAN, EVPN over MPLS and VPLS, with
  redundant gateways

### Layer 2 VPNs

- **[Ethernet pseudowires](docs/l2vpn.md)** over MPLS, on ports and VLAN subinterfaces, or
  [ending in the router](docs/l2vpn.md#ending-a-pseudowire-in-the-router-pw-ether)
- **[VPLS](docs/l2vpn.md):** members by hand, or found by BGP with LDP or BGP signalling
- **[L2TPv3 pseudowires](docs/l2vpn.md#l2tpv3-pseudowires)** over IP, signalled or manual

### Interfaces

Details: [docs/interfaces.md](docs/interfaces.md).

- MTU and [jumbo frames](docs/configuration.md#mtu-and-jumbo-frames), MAC address, speed and duplex, loopbacks
- VLAN subinterfaces, QinQ, secondary addresses, unnumbered interfaces
- Proxy ARP and ND, static ARP and neighbor entries, TCP MSS clamping
- Counters, rates and link flap history
- Interfaces that disappear and come back are set up again

### Switching

- **[VLANs](docs/layer2.md):** access and trunk ports, routed VLAN interfaces, bridge groups
- **[Spanning tree](docs/layer2.md#spanning-tree):** 802.1D, RSTP, MSTP and Rapid PVST+, with root, loop and BPDU guard and
  BPDU filter
- **[Port-channels](docs/layer2.md#port-channels):** LACP and static, and
  [across two routers](docs/vpc.md) (vPC)
- **Discovery:** [LLDP](docs/layer2.md#lldp) with LLDP-MED, [CDP](docs/switching.md#cdp),
  [voice VLANs](docs/switching.md#voice-vlan)
- **[Port mirroring](docs/switching.md#port-mirroring)** and ERSPAN
- **Protection:** [storm control](docs/switching.md#storm-control), [private VLANs](docs/switching.md#private-vlans),
  [UDLD](docs/switching.md#udld), err-disable recovery
- **[Ethernet OAM](docs/ethernet-oam.md):** connectivity fault management (802.1ag), delay and loss measurement
  (Y.1731), link OAM (802.3ah), ring protection (G.8032)
- IGMP and MLD snooping

### LAN security and access control

- **[802.1X and MAC authentication](docs/dot1x.md)** with RADIUS: VLAN and access list from the server, changes to a
  running session (CoA); the router can also log in to a switch itself
- **[MACsec](docs/macsec.md)** with pre-shared keys or keys from 802.1X
- **[LAN guard](docs/lan-guard.md):** DHCP snooping, ARP inspection, source guard, RA guard, DHCPv6 guard, ND inspection
- **[Port security](docs/layer2.md#port-security):** a limited number of MAC addresses per port
- **[Subscriber sessions](docs/subscribers.md)** on Ethernet (IPoE): login, address, speed, limits and accounting by RADIUS

### Tunnels

Details: [docs/tunnels.md](docs/tunnels.md).

- GRE over IPv4 and IPv6, IP-in-IP, 6in4 and IPv6 tunnels, with the transport in another VRF
- Ethernet over GRE, VXLAN and GENEVE as bridge ports
- GRE keepalives, destinations by host name
- [DMVPN](docs/dmvpn.md), phases 1 to 3

### VPNs and encryption

- **[WireGuard](docs/wireguard.md)** interfaces, and a [WireGuard mesh](docs/wg-mesh.md) that carries VRFs between sites
  and finds its peers with BGP; its anchor also runs alone, on a [small server or in Docker](docs/wg-anchor.md)
- **[IPsec with IKEv2](docs/ipsec.md):** route-based tunnels, [protected GRE and DMVPN](docs/ipsec.md#gre-and-dmvpn),
  [crypto maps](docs/ipsec.md#crypto-maps), pre-shared keys or certificates. It has had no external security review
- **[Remote access](docs/ipsec.md#remote-access)** with IKEv2 and EAP for laptops and phones, MOBIKE, accounting
- **[GETVPN](docs/getvpn.md)** with G-IKEv2: key server and group member
- **[L2TP version 2](docs/l2tp.md):** remote access server (LNS) and PPPoE forwarding (LAC)
- **[PKI](docs/pki.md):** trustpoints, a local CA, [ACME](docs/pki.md#acme-lets-encrypt) (Let's Encrypt) with renewal,
  CRL and OCSP

### Firewall

Details: [docs/firewall.md](docs/firewall.md).

- Stateful filtering for IPv4 and IPv6 with extended access lists, time ranges and object groups
- [Zone-based firewall](docs/firewall.md#zone-based-firewall)
- [Address lists from URLs](docs/firewall.md#address-lists-from-urls), DNS names in groups, groups filled by rules
- Rate and connection limits, [SYN proxy](docs/firewall.md#syn-proxy), reverse-path and bogon filtering
- [Filters on switch ports](docs/firewall.md#port-access-lists-bridge-firewall) by IP and MAC address
- `show firewall explain`, which tells what happens to a packet and why, and detection of shadowed rules
- Optional [acceleration](docs/firewall-acceleration.md) with an nftables flowtable and XDP

### NAT and IPv6 transition

Details: [docs/nat.md](docs/nat.md).

- Source NAT with overload, pools and route-maps; port forwards, hairpin NAT, NAT for outside hosts, NAT per VRF
- NAT66 and stateless prefix translation (NPTv6)
- [Port mapping](docs/port-mapping.md) by the hosts: UPnP IGD, NAT-PMP and PCP
- [Carrier-grade NAT](docs/cgnat.md): port blocks, deterministic NAT, limits, logging
- [NAT64](docs/nat64.md) with an eBPF fast path
- [IPv4 through an IPv6-only provider](docs/ipv4-over-ipv6.md): 464XLAT, DS-Lite, MAP-E and MAP-T
- [6rd](docs/tunnels.md#6rd): IPv6 through an IPv4-only provider
- [Connection tracking helpers](docs/nat.md#connection-tracking-helpers-algs) for FTP, SIP and others

### Quality of service

Details: [docs/qos.md](docs/qos.md).

- Class-maps and policy-maps: shaping, a priority class, bandwidth shares, two- and three-colour policing,
  DSCP and 802.1p marking
- Queue disciplines fq_codel and [cake](docs/qos.md#cakes-options), fair between hosts also behind NAT
- [An order for spare bandwidth](docs/qos.md#who-gets-spare-bandwidth-first), and shapers that
  [count what the line adds](docs/qos.md#what-a-packet-costs-on-the-line) to a packet
- [Classes for traffic inside WireGuard tunnels](docs/qos.md#wireguard-classes-from-inside-a-tunnel) and the mesh, without a trace outside
- [Matching by site name](docs/qos.md#site-names)
- Changes in place: queues and counters stay
- [Shaping of received traffic](docs/qos.md#shaping-received-traffic)
- [Speed per user](docs/qos.md#speed-of-single-users) from RADIUS
- [Control plane policing](docs/qos.md#control-plane-policing)
- [Application recognition](docs/nbar.md) for statistics, QoS and policy routing

### Internet access and LAN services

- **Uplinks:** DHCP, static addresses and [PPPoE](docs/home-router.md#pppoe), with DHCPv6 prefix delegation
- **[Multi-WAN](docs/multi-wan.md):** health checks, failover, weighted balancing
- **[DHCP](docs/dhcp.md):** servers and relays for IPv4 and IPv6, and a prefix delegation server
- **[Router advertisements](docs/dhcp.md#router-advertisements)** with DNS and NAT64 options
- **[DNS forwarder](docs/dns.md):** DNS over TLS and HTTPS, DNSSEC validation, blocklists, split DNS, local names, DNS64
- **[Dynamic DNS](docs/dns.md#dynamic-dns)** client
- **PPPoE server** with [RADIUS](docs/aaa.md#ppp-users)
- **mDNS reflection** between networks, TFTP server, UDP broadcast forwarding

### High availability

- **Gateway redundancy:** [VRRP](docs/vrrp.md) versions 2 and 3, [HSRP](docs/hsrp.md) versions 1 and 2
- **[Firewall pairs](docs/ha.md):** connections and configuration synchronised between two routers, split-brain detection
- **Planned restarts** that keep forwarding: graceful restart of BGP, OSPF and IS-IS
- **Containment:** a component that fails is restarted alone; a hardware watchdog covers the rest

### Management

- **CLI** in the style of Cisco IOS, with completion, `?` help, output filters and [macros](docs/macros.md)
- **Web UI** and a JSON [HTTP API](#http-api) with an OpenAPI description
- **[RESTCONF](docs/restconf.md), [NETCONF](docs/netconf.md) and [gNMI](docs/gnmi.md)** on the same YANG models
- **[Ansible collection](docs/automation.md#ansible)**
- **[Configuration management](docs/config-management.md):** revisions, comparing, rollback, confirmed changes that
  undo themselves, locking, remote backups
- **[Changes in place](docs/reconfiguration.md):** a change interrupts only what it concerns, and a failed one is rolled back
- **[AAA](docs/aaa.md)** with RADIUS and TACACS+, and [role-based views](docs/roles.md) of the CLI
- **SSH** access with access classes and a management VRF

### Monitoring and diagnostics

- **[SNMP](docs/monitoring.md#snmp)** v1, v2c and v3, with views, traps and informs
- **[Flow export](docs/monitoring.md#flow-export)** with NetFlow v9 and IPFIX, and [sFlow](docs/monitoring.md#sflow)
- **[Prometheus metrics](docs/monitoring.md#metrics)** and [streaming telemetry](docs/restconf.md#model-driven-telemetry)
- **[Alerts](docs/monitoring.md#alerts)** by webhook and e-mail, and [history graphs](docs/monitoring.md#history)
- **[Logging](docs/system.md#logging)** to memory, files and syslog, also over TLS
- **[Diagnostics](docs/diagnostics.md):** ping, traceroute, mtr and TCP tests per VRF, packet capture, `debug`, a support archive

### System and platform

- **Installation:** a [bootable ISO](docs/vm.md#install-on-hardware) for BIOS and UEFI machines, and
  [VM images](docs/vm.md) for Hyper-V and QEMU
- **[Upgrades](docs/upgrades.md)** into a second system slot, with a trial boot, fallback, and optional signatures
- **[Upgrades without an outage](docs/live-upgrade.md):** new router software while traffic goes on, kernel live
  patches, maintenance mode for a pair of routers, and a restart that skips the firmware
- **Time:** [NTP](docs/system.md#ntp) client and server, and [PTP](docs/ptp.md) (IEEE 1588) as ordinary or boundary clock
- **Automation on the router:** [event manager](docs/system.md#event-manager) and [scheduled commands](docs/system.md#scheduled-commands-kron)
- **Dataplanes:** the Linux kernel, or [VPP with DPDK](docs/vpp.md) (experimental), where the kernel forwards what VPP cannot

## Quick start

```sh
go build -o bgprouter .                       # Linux binary (GOOS=linux on other systems)
sudo ./bgprouter -config /etc/bgprouter/config.json [-debug]
./bgprouter cli                               # interactive CLI against the local daemon
./bgprouter cli -c "show ip route" -c "show bgp summary"
```

The daemon needs `CAP_NET_ADMIN` (plus `CAP_NET_RAW` for OSPF/IS-IS/DHCP). It serves its
API on a Unix socket, `/run/bgprouter/api.sock`, which the CLI connects to; the web UI
serves the same API on its own listener.

### The lab

```sh
docker compose up -d --build     # go-router plus FRR 10.2.1 peers
bash lab/verify.sh               # around 70 control- and data-plane checks
docker exec -it go-router bgprouter cli
```

| Container | Talks to the Go router over |
|---|---|
| `frr-bgp` | eBGP: IPv4/IPv6 unicast with communities and route-maps, plus VPNv4/VPNv6 for VRF `blue` |
| `frr-ospf` | OSPFv2 (two areas), OSPFv3, BFD, PIM-SM and IGMP (test hosts `msrc` and `mrcv`) |
| `frr-isis` | IS-IS (IPv4 and IPv6) |
| `frr-evpn` | EVPN: L2 VNI 10100 (hosts `host1` and `host2`), and type-5 routes on L3VNI 5000 for VRF `red` (hosts `host3` and `host4`) |

The test hosts are network namespaces inside the VTEP containers.

### The network lab

`labnet/` builds a larger network: 12 routers (Go and FRR mixed) in a core with two route
reflectors, two edge routers, two ISPs sending 2000 prefixes each, a customer and an
IS-IS branch, dual stack throughout.

```sh
python labnet/gen.py 2000          # regenerate configs and docker-compose.yml (N prefixes per ISP)
cd labnet && docker compose up -d --force-recreate && bash verify.sh
```

`verify.sh` checks adjacencies, sessions, propagation into every FIB, best path, the data
plane (IPv4 and IPv6) and failures: ISP loss, link loss, route reflector loss, edge loss,
router restart with graceful restart, BFD detection of frozen peers. It takes about 25
minutes. Run only one lab script at a time.

**MPLS forwarding cannot be tested in this lab.** The Docker Desktop / WSL2 kernel has no
`CONFIG_MPLS_ROUTING`. Here VPNv4/VPNv6 is checked at the control plane only: the router
warns once and keeps the VPN routes in the VRF RIB without programming them. MPLS
forwarding and LDP are tested against FRR in a VM with its own kernel:
`bash lab/mpls/run.sh`. EVPN type-5 forwarding is tested end to end.

## Configuration

The configuration file is either IOS-style text or JSON; the format is detected
automatically. `show running-config` always renders IOS text. Changes made with
`configure terminal` or the web UI are validated as a whole, then applied to the running
router part by part: a change interrupts only what it concerns, and one that fails is
rolled back. With `service commit-mode` the CLI collects changes until `commit`. See
[docs/reconfiguration.md](docs/reconfiguration.md).

```
hostname pe1
router-id 10.255.0.1
!
vrf definition blue                 ! MPLS L3VPN
 rd 65001:1
 route-target both 65000:300
!
vrf definition red                  ! EVPN type-5, symmetric IRB
 route-target both 65000:5000
 vni 5000
!
interface eth1
 vrf forwarding red
 ip address 10.200.1.1 255.255.255.0
!
l2vpn evpn
 vtep source 10.91.4.2
!
router bgp 65001
 neighbor 10.91.1.3 remote-as 65002
 neighbor 10.91.4.3 remote-as 65004
 address-family vpnv4 unicast
  neighbor 10.91.1.3 activate
 exit-address-family
 address-family l2vpn evpn
  neighbor 10.91.4.3 activate
 exit-address-family
 address-family ipv4 vrf red
  redistribute connected
  neighbor 10.200.1.2 remote-as 65100      ! a CE inside the VRF
 exit-address-family
!
ip route vrf blue 10.50.0.0 255.255.0.0 10.210.1.2
```

[lab/gorouter.json](lab/gorouter.json) is a complete JSON example. The JSON field names
are the `json:` tags in [config.go](config.go) and [vrf_config.go](vrf_config.go).
[docs/vrf-vpn.md](docs/vrf-vpn.md) covers how VRFs, VPNv4/VPNv6 and type-5 routes work.

## CLI

Exec mode follows Cisco/FRR. Some examples:

```
show ip route [vrf NAME] [A.B.C.D | A.B.C.D/M | summary | bgp | ospf | ...]
show ip bgp [vrf NAME] [A.B.C.D/M | summary | neighbors [A.B.C.D [routes|received-routes|advertised-routes]]]
show bgp ipv4|ipv6 vpn          show bgp l2vpn evpn           show bgp vrf NAME summary
show vrf [detail]               show evpn vni | mac           show ip ospf neighbor
show isis neighbors             show route-map | prefix-list  show running-config
clear ip bgp (*|A.B.C.D|IFNAME) [soft [in|out]]
configure terminal
```

Any output can be filtered with `| include`, `| exclude`, `| begin`, `| section` (followed by a regex) or `| count`.

## HTTP API

The table lists the main endpoints; [docs/cli-reference.md](docs/cli-reference.md) lists all of them and every `show` command.

The API listens on the Unix socket `/run/bgprouter/api.sock` and returns JSON
(`bgprouter api /api/...`, or `curl --unix-socket`). Endpoints marked `?vrf=NAME`
accept a VRF name; leave it out for the default table.

| Endpoint | Content |
|---|---|
| `GET /api/system` | Hostname, router ID, version, protocols |
| `GET /api/routes`, `/api/rib` `?vrf=` | Selected routes, or every candidate route with its selection and FIB state |
| `GET /api/bgp/neighbors`, `/api/bgp/rib` `?vrf=` | BGP sessions; BGP paths for every family |
| `GET /api/bgp/received`, `/api/bgp/advertised` `?neighbor=&vrf=` | Adj-RIB-In (needs soft reconfiguration) and Adj-RIB-Out |
| `POST /api/bgp/clear` `?neighbor=&mode=soft\|in\|out&vrf=` | Session reset or soft reset |
| `GET /api/vrfs` | VRFs: table, RD, route targets, label, L3VNI, router MAC, route counts |
| `GET /api/ospf`, `/api/ospf6`, `/api/isis`, `/api/bfd`, `/api/evpn`, `/api/dhcp/leases`, `/api/dhcp6/leases`, `/api/pppoe`, `/api/wan`, `/api/firewall`, `/api/interfaces` | Protocol and service state |
| `GET /api/config`, `/api/config/ios`, `/api/config/raw` | Current configuration (passwords redacted) |
| `POST /api/config`, `/api/config/validate` | Save and apply, or only check, a configuration |
| `POST /api/config/merge` `?check=1` | Apply configuration lines as one change, or only say what they would change ([automation](docs/automation.md)) |
| `GET /api/openapi.json` | OpenAPI description of every endpoint |
| `/api/config/archive`, `/diff`, `/rollback`, `/replace`, `/confirm`, `/lock`, `/export` | Revisions, comparisons, rollback, confirmed changes, locks, export ([config-management](docs/config-management.md)) |

Requests that change state must carry the header `X-Requested-With: bgprouter`
(CSRF protection for the web UI).

## Development

```sh
go vet . && GOOS=linux go vet .   # both platforms: netlink code lives in *_linux.go
go test .                         # unit tests and in-process live session tests
docker compose up -d --build && bash lab/verify.sh
```

The Docker build also runs `go vet` and `go test`. [AGENTS.md](AGENTS.md) describes the
code layout and the project's conventions.
