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
| [docs/feature-tracker.md](docs/feature-tracker.md) | What is missing next to Cisco IOS XE, what is being built and what comes next |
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
| [docs/wg-mesh.md](docs/wg-mesh.md) | WireGuard mesh operator guide: site certificates, BGP discovery, per-VRF tunnels and the three-site lab |
| [docs/wg-mesh-internals.md](docs/wg-mesh-internals.md) | WireGuard mesh technical reference: wire format, trust and admission rules, worker, path selection, security |
| [docs/wg-mesh-design.md](docs/wg-mesh-design.md) | WireGuard mesh design history and decisions |
| [docs/wg-mesh-overnight.md](docs/wg-mesh-overnight.md) | Report on the site cache, direct peering, key rotation, observability and shared-secret work: what passed, what failed, decisions to review |
| [docs/interas.md](docs/interas.md) | Inter-AS MPLS VPNs: options A, B and C, BGP-only MPLS, side by side with IOS, status and the multi-AS VM lab |
| [docs/mpls.md](docs/mpls.md) | MPLS forwarding and LDP: what gets a label, push/swap/pop, the VM lab against FRR |
| [docs/srv6.md](docs/srv6.md) | Segment routing over IPv6: locators, SIDs and micro-SIDs, L3VPN over SRv6, IS-IS and OSPFv3, the border of the SR domain |
| [docs/mpls-bgp.md](docs/mpls-bgp.md) | MPLS with BGP labels: inter-AS options B and C, transit labels, BGP-only MPLS without LDP or IGP |
| [docs/mpls-te.md](docs/mpls-te.md) | MPLS traffic engineering: RSVP-TE tunnels, the TE database in OSPF and IS-IS, fast reroute, limits |
| [docs/segment-routing.md](docs/segment-routing.md) | Segment routing with MPLS (IS-IS, OSPFv2, OSPFv3): SIDs, label blocks, how it meets LDP, mapping server, flexible algorithms, policies, limits |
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
| [docs/evpn-multisite.md](docs/evpn-multisite.md) | A bridge domain on VXLAN, EVPN over MPLS and VPLS at once: gateways between them, two gateways without a loop, moving a VPLS to EVPN |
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
| [docs/releases.md](docs/releases.md) | Automatic builds on GitHub: the ISO and the upgrade package as releases |
| [docs/pki.md](docs/pki.md) | PKI: trustpoints, self-signed and local-CA certificates, ACME (Let's Encrypt) with automatic renewal, CSRs and imports, keys in the key store, HTTPS for the web UI and mutual-TLS syslog from a trustpoint, expiry warnings |
| [docs/aaa.md](docs/aaa.md) | AAA: RADIUS and TACACS+ method lists for the web UI and the CLI (authentication, exec and command authorization, accounting), the management VRF for SSH, `show users` and `clear line` |
| [docs/roles.md](docs/roles.md) | Role-based CLI: parser views and superviews, privilege levels of commands, `enable`, views from RADIUS and TACACS+ |
| [docs/macros.md](docs/macros.md) | CLI macros: configuration lines under a name, applied to interfaces with keywords (`macro name`, `macro apply`) |
| [docs/ptp.md](docs/ptp.md) | Precision time (PTP, IEEE 1588): ordinary and boundary clock, time stamps of the network card, who sets the system clock, wrong masters |
| [docs/system.md](docs/system.md) | System management: host name, time zone, NTP client and server, the router's own DNS, banners, users and privilege levels, access classes and the management VRF, session timeouts, syslog and persistent logging, scheduled reloads, resources and hardware |
| [docs/monitoring.md](docs/monitoring.md) | Monitoring: alerts by webhook and e-mail (`call-home`), history graphs in the web UI and the CLI (`history`), SNMP agent (v1/v2c/v3 USM, IF-MIB, IP-MIB, BGP4-MIB, OSPF-MIB, traps), NetFlow v9/IPFIX flow export from connection tracking, Prometheus `/metrics` |
| [docs/nbar.md](docs/nbar.md) | Application recognition: traffic statistics per application, `match protocol` for QoS and policy routing, applications of your own, what it cannot see, limits, privacy |
| [docs/diagnostics.md](docs/diagnostics.md) | Diagnostics: ping, traceroute, mtr and TCP tests per VRF, the kernel's forwarding decision (`show ip cef`), open ports, packet capture, `debug`, the support archive |
| [docs/operations.md](docs/operations.md) | Running the daemon, CLI, web UI, API, the lab, troubleshooting |
| [docs/cli-reference.md](docs/cli-reference.md) | Every `show` command and every HTTP endpoint (a test keeps it complete) |
| [docs/architecture.md](docs/architecture.md) | How the parts fit together |
| [AGENTS.md](AGENTS.md) | Rules, code map and testing patterns for contributors and coding agents |

## Features

| Area | What is implemented |
|---|---|
| BGP | BGP-4 with 4-byte AS numbers. MP-BGP for IPv4/IPv6 unicast, VPNv4/VPNv6 (RFC 4364/4659) and L2VPN EVPN. Route refresh, soft reconfiguration inbound, graceful restart (helper and restarting speaker: a planned restart keeps forwarding, RFC 4724 and 8538), route reflection, peer groups, network and redistribute statements. Unnumbered sessions by interface (`neighbor eth1 interface`) over IPv6 link-local addresses, as in FRR. Route leak protection: BGP roles with the Only to Customer attribute (RFC 9234), RPKI origin validation and ASPA path validation (RTR versions 0 to 2). A full internet table (1M+ routes) is tested. |
| Policy | Prefix-lists. Standard, expanded, large and extended community lists. AS-path lists. Route-maps with on-match/goto/call. Every FRR community type. Policy changes are applied live, with no session reset. |
| IGPs | OSPFv2 (multi-area, ABR, NSSA, virtual links, graceful restart as helper and restarting router (RFC 3623), summarisation, authentication) and OSPFv3 for IPv6 and IPv4 (RFC 5340, address families RFC 5838, multi-area, stub and NSSA areas, ECMP, graceful restart RFC 5187). IS-IS Level 1/2 with broadcast and point-to-point circuits, authentication, attached bit, ECMP, IPv4 and IPv6, also in a topology of its own (RFC 5120), summaries, SPF back-off (RFC 8405) and graceful restart (RFC 8706). Interfaces that vanish and return are picked up again. |
| Layer 2 | VLANs with access/trunk ports and SVIs, classic bridge groups, 802.1D spanning tree, and RSTP, MSTP and Rapid PVST+ (implemented natively) with root, loop and BPDU guard, LACP and static port-channels, MAC table, LLDP (tested against lldpd). IOS commands; see [docs/layer2.md](docs/layer2.md). |
| Multicast | PIM sparse mode (static RPs, bootstrap router, Auto-RP, anycast RP, MSDP, SSM, asserts, SPT switchover) with IGMPv2/v3, the same for IPv6 with MLD and embedded RPs, static groups, limits, static multicast routes and an IGMP/MLD proxy, in the default table and in VRFs, kernel forwarding, and IPv4/IPv6 multicast BGP address families. Interoperates with FRR pimd and pim6d. |
| BFD | RFC 5880/5881/5883 sessions (single hop and multihop, IPv4 and IPv6) with BGP, OSPFv2, OSPFv3, IS-IS and static-route clients. Interoperates with FRR bfdd. |
| MPLS / LDP | LDP (RFC 5036) with link and targeted sessions and TCP MD5; label push, swap and penultimate hop popping; BGP-free core; VPNv4/VPNv6 (6VPE) over LDP transport, as PE or P. Tested against FRR ldpd; see [docs/mpls.md](docs/mpls.md). |
| Segment routing | SR-MPLS in IS-IS (RFC 8667), OSPFv2 (RFC 8665) and OSPFv3 (RFC 8666): prefix, anycast and adjacency SIDs, policies by colour (RFC 9256, and from BGP, RFC 9830), mapping server and LDP interworking (RFC 8661), as transport for VPNs. Tested against FRR, freeRtr and Holo; see [docs/segment-routing.md](docs/segment-routing.md). SRv6: locators, micro-SIDs, L3VPN (RFC 9252) and IS-IS (RFC 9352), with a closed border, tested against FRR; see [docs/srv6.md](docs/srv6.md). |
| MPLS traffic engineering | RSVP-TE tunnels (RFC 3209) over a TE database in OSPFv2 (RFC 3630) and IS-IS (RFC 5305): bandwidth, priorities, affinities, explicit paths, make-before-break, `autoroute announce`, refresh reduction (RFC 2961), link protection (RFC 4090). Tested with FRR (TE database) and freeRtr (RSVP); see [docs/mpls-te.md](docs/mpls-te.md). |
| L2VPN | Ethernet pseudowires (`xconnect`, RFC 4447/4448) on ports and VLAN subinterfaces, and VPLS: manual LDP members (RFC 4762), BGP auto-discovery with LDP FEC 129 (RFC 6074) or BGP signalling (RFC 4761). Bridge domains with MAC withdrawal and split horizon; an eBPF dataplane over the kernel bridge. L2TPv3 pseudowires (RFC 3931, 4719) over plain IP, signalled or manual. See [docs/l2vpn.md](docs/l2vpn.md). |
| EVPN / VXLAN | Type 2/3 routes (VLAN-based service, ingress replication), MAC mobility. All-active multihoming (Ethernet segments, types 1 and 4) with FRR-compatible designated forwarder election. Type 5 IP prefix routes with symmetric IRB (L3VNI per VRF). |
| VRFs | Linux VRF devices, a separate RIB and BGP instance per VRF, and import/export by route target into VPNv4/VPNv6 (MPLS) and/or EVPN type 5. Import and export route-maps. |
| Tracking | [IP SLA probes](docs/policy-routing.md) (ICMP echo, TCP connect, HTTP GET; IPv4 and IPv6, per VRF) and `track` objects over probes, interfaces, routes and boolean lists, with hold-down delays. |
| Policy routing | [`ip policy route-map`](docs/policy-routing.md#policy-based-routing) on interfaces and `ip local policy route-map`: match access lists (object groups too) and packet length, `set ip next-hop` (with `verify-availability` and track), `set ip default next-hop`, `set interface`, `set vrf`, `set table`; IPv4 and IPv6, VRF-aware, counters in `show ip policy`. |
| Multi-WAN | [`wan uplink`](docs/multi-wan.md): several DHCP, static or PPPoE uplinks, health by `ip sla`/`track`, failover and recovery, weighted balancing per connection or per source, connections kept on their uplink by conntrack marks, flush on failure; IPv4 and IPv6. |
| VRRP, HSRP | [HSRP](docs/hsrp.md) versions 1 and 2 for IPv4 and IPv6; [VRRPv3](docs/vrrp.md) for IPv4 and IPv6, VRRPv2 for IPv4: priority, preemption with delay, tracking, sync groups, gratuitous ARP/unsolicited NA, optional virtual MAC, VRFs; `show vrrp`. [HA pairs](docs/ha.md): conntrack synchronisation (NAT bindings, zones, marks) so connections survive a failover, configuration synchronisation (firewall, NAT, DHCP, DNS, policy and more, over TLS), split-brain detection, `vrrp delay`, `show redundancy`. |
| RIB / FIB | One RIB per VRF, selecting by administrative distance. Routes go into the kernel over netlink with `proto bgp/ospf/isis/static`. |
| WireGuard mesh | VRFs carried between sites in per-VRF WireGuard tunnels, with signed BGP discovery through anchor route servers, root-signed (or, less securely, shared-secret) certificates, a site cache, automatic direct eBGP sessions between sites, coordinated key rotation, and a `/metrics` endpoint. |
| WireGuard | [`interface wgN`](docs/wireguard.md) with hand-configured peers, preshared keys and a key store, and `show wireguard`. |
| IPsec | [IKEv2 site-to-site tunnels](docs/ipsec.md) in Cisco syntax (`crypto ikev2`, `tunnel mode ipsec ipv4`), with pre-shared keys or certificates, protected GRE and DMVPN, and [remote access](docs/ipsec.md#remote-access) for laptops and phones (EAP, address pools); ESP in the kernel. No external security review. |
| Interfaces | [`mtu` on any interface](docs/configuration.md#mtu-and-jumbo-frames): jumbo frames, room for MPLS labels, and 1500-byte PPPoE sessions (RFC 4638). |
| VRF access | [GRE](docs/configuration.md#point-to-point-gre) and [PPPoE](docs/configuration.md#pppoe) with separate transport and session VRFs. DHCP clients and servers follow their interfaces. See the [VRF access lab](docs/operations.md#vrf-access-lab). |
| Home router | DHCPv4 and [DHCPv6 address servers](docs/configuration.md#dhcpv6-lan-server), a [DHCPv6 prefix delegation server and relay agent](docs/dhcp.md#dhcpv6-prefix-delegation-server), IPv6 router advertisements (SLAAC, RDNSS), WAN DHCPv4 client with DHCPv6 prefix delegation, a caching DNS forwarder, and an nftables firewall with NAT, port forwards and IOS extended access lists, optionally [accelerated](docs/firewall-acceleration.md) by an nftables flowtable and XDP programs that never override the nftables decision. [Stateful NAT64](docs/nat64.md) for IPv6-only networks, per VRF, translated in the kernel by an eBPF program, with the prefix advertised in RAs (PREF64). |
| Management | Cisco-style CLI with line editing, history, Ctrl-R, Tab and instant `?`. HTTP JSON API. Embedded web UI. |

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
