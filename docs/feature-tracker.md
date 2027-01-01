# Feature tracker

The goal is the feature set of a Cisco IOS XE router, and of a Catalyst switch where Linux
allows it, with IOS commands. This page lists what is missing next to IOS XE, and why. What
works is in the [README](../README.md#features); feature by feature comparisons with other
routers are in [igp-parity.md](igp-parity.md) (FRR) and [vyos-parity.md](vyos-parity.md) (VyOS).

Last reviewed on 2026-12-29, against the code. **Features below are not started without a decision:**
since 2026-12-27 bugs are fixed first.

- [Features not started](#features-not-started)
- [Missing parts of finished features](#missing-parts-of-finished-features)
- [Not planned](#not-planned)
- [Known defects](#known-defects)

**A feature is done** when it has the IOS commands with rendering and `no`, a show command,
unit tests, a lab with real packets (against another implementation where one exists), both
dataplanes (or the reason in `show dataplane`), documentation, and old configurations load
unchanged. The change that finishes a feature removes its row here and adds it to the README's
list; what it leaves out goes into [the second table](#missing-parts-of-finished-features).
Whoever starts a feature checks its row against the code first.

## Features not started

The sizes are estimates: S is one protocol message exchange or a few commands; M a feature like VRRP; L one
like multi-WAN with its labs.

| Feature | IOS | Size | Needs first |
|---|---|---|---|
| [Intrusion detection](#intrusion-detection) with Suricata | `utd` | L | third-party software |
| [Application hosting](#application-hosting) | `iox`, `app-hosting` | L | a decision, third-party software |
| [Captive portal](#captive-portal-for-guest-networks) for guest networks | `ip admission`, `parameter-map type consent` | M | a decision |
| Multicast underlay for EVPN instead of ingress replication (type 3 with a PIM tunnel) | `mcast-group` (NX-OS) | M | - |
| VLAN-aware EVPN instances: several bridge domains in one instance, by the Ethernet Tag of route types 1 to 3 (RFC 7432 section 6.3). freeRtr's bridged EVPN over MPLS works that way | `l2vpn evpn instance N vlan-aware` | M | - |
| Joining [EVPN over SRv6](evpn-mpls.md#evpn-over-srv6) to VXLAN and VPLS in a bridge domain; over MPLS [it is done](evpn-multisite.md) | `bridge-domain` | M | - |
| Multicast VPN with GRE (draft-rosen); with BGP and MPLS [it is done](mvpn.md) | `mdt default A.B.C.D` | M | - |
| TI-LFA with SRv6; with MPLS labels [it is done](routing.md#ti-lfa) | `fast-reroute ti-lfa` | M | - |
| EVPN over SRv6 in [SR policies](segment-routing.md#policies-over-srv6); VPNs and unicast are done | `set extcommunity color` | M | - |
| SRv6 locators announced by an IGP in a VRF; the default instance announces them | - | M | - |

### Intrusion detection

Finds attacks in the traffic that passes the router, by connecting to Suricata, with no engine
of our own. Off by default.

- **IOS XE:** `utd`, with Snort.
- **Package:** Alpine 3.25 has 8.0.8, with NFQUEUE and AF_PACKET. Its package needs Python only for `suricata-update` and helper scripts. The libraries from apk and only the binary and its configuration out of the package add 32 MiB to the image (9 MiB compressed), and it runs.
- **Memory while idle, on 2 cores:** 315 MB without rules, 477 MB with 22,216 rules of ET Open (severity Major or Critical, confidence High), 603 MB with 35,571 (Major or Critical), 709 MB with all 53,291; loading takes 40 to 101 s. Lower memory limits are not measured, nor is throughput.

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

## Missing parts of finished features

Not scheduled. The linked documents have the reasons and the ways around them.

| Feature | Missing |
|---|---|
| [RIP](rip.md) | triggered RIP (RFC 2091), `metric transparent`, SHA authentication (RFC 4822), several RIPng processes per table |
| [EIGRP](eigrp.md) | nonstop forwarding, leak maps, `traffic-share`, `ip bandwidth-percent eigrp`, distance per source, several processes per table, `distribute-list gateway`; type 7 passwords, which no part of the router reads |
| [Babel](babel.md) | source-specific routing (RFC 9079): the routing table and VPP's are keyed by destination alone |
| [Flexible algorithms](segment-routing.md#flexible-algorithms) | fast reroute per algorithm, measured delay, ASBR metric (FAAM) and forwarding addresses in OSPFv2; OSPFv3 has both |
| [SR policies](segment-routing.md#policies) | originating them in BGP, null end point, `steering invalid drop`, segment types other than labels and SRv6 SIDs; over SRv6 also fast reroute and compressed SID lists |
| [BGP prefix SIDs](segment-routing.md#bgp-prefix-sids) | equal-cost paths in transit, policies without an IGP, the prefix SID of BGP in BGP link state (RFC 9085), VRFs |
| [OSPF multi-area adjacencies](configuration.md#ospf-multi-area-adjacency) | adjacency SIDs, traffic engineering attributes and fast reroute on these links; OSPFv3 |
| [BGP link state](routing.md#bgp-link-state) | application-specific link attributes (RFC 9294), such as a link's colours and delay for flexible algorithms; egress peer engineering (RFC 9086) |
| [SRv6](srv6.md#what-is-missing) | see its list |
| [TI-LFA](routing.md#ti-lfa) | a proof on `dataplane vpp`: no lab has shown it with traffic there |
| [MPLS traffic engineering](mpls-te.md) | inter-area tunnels, node protection, RSVP authentication, tunnels in VRFs, graceful restart |
| [LISP](lisp.md) | LISP-DDT, LISP-SEC, publish/subscribe, NAT traversal |
| [EVPN type 5 routes](vrf-vpn.md#a-gateway-address-in-type-5-routes) | the Ethernet segment as overlay index |
| [Border gateways with two L3VNIs](vrf-vpn.md#another-l3vni-in-the-other-fabric) | a VNI and route targets for each of several other fabrics; own route targets for a fabric with the same L3VNI; a route distinguisher of choice; a change without restarting the VRF |
| [EVPN static MAC addresses](evpn.md#static-mac-addresses) | in an MPLS instance without a VNI |
| [EVPN over MPLS and SRv6](evpn-mpls.md) | a test of bridge domains with another PE implementation (EVPN-VPWS is tested with freeRtr); over SRv6, spanning tree and CDP frames do not cross, because the kernel's End.DX2 drops 802.3 frames |
| [Selective multicast in EVPN](evpn-multicast.md#limits) | instances over MPLS and SRv6; a test with another implementation |
| [EVPN joined to MPLS, VPLS and a second VXLAN fabric](evpn-multisite.md#limits-and-deviations) | all-active gateways (a common virtual address), forwarding in VPP; between fabrics: selective multicast, the anycast gateway's address in the other fabric, a third side in the same bridge domain, a test with a Cisco gateway |
| [Decapsulation in the driver](l2vpn.md#the-hook-of-the-decapsulation) | a measurement on a physical network card |
| [HSRP](hsrp.md) | a test with a live Cisco router; it is checked against captures of real ones |
| [MSTP](layer2.md#mstp-mode-mst) | PVST simulation toward PVST+ neighbors |
| [Spanning tree guards](layer2.md#port-settings-and-guards) | Bridge Assurance |
| [Port mirroring](switching.md#port-mirroring) | RSPAN (`remote-span`), IPv6 ERSPAN, `ingress` on a destination port |
| [Private VLANs](switching.md#private-vlans) | isolated and promiscuous trunk ports |
| [Ethernet CFM](ethernet-oam.md#connectivity-fault-management) | intervals below 100 ms, AIS, LCK |
| [Link OAM](ethernet-oam.md#link-oam) | variable retrieval |
| [ERPS](ethernet-oam.md#ring-protection) | a virtual channel for sub-rings |
| [Y.1731](ethernet-oam.md#performance-measurement) | time stamps of the network card: the delays include that of the kernel |
| [vPC](vpc.md#what-it-does-not-do-yet) | forwarding in VPP |
| [MACsec](macsec.md) | extended packet numbers, delay protection; forwarding in VPP, which has no plugin for it |
| [IPsec](ipsec.md#what-is-missing) | IKEv1; crypto maps with inside and outside in different VRFs; see its list |
| [L2TPv2](l2tp.md#what-is-missing) | a client in the router; see its list |
| [RADIUS for PPP users](aaa.md#ppp-users) | Framed-Interface-Id, which pppd's plugin cannot pass on |
| [GETVPN](getvpn.md#limits) | GDOI, cooperative key servers, anti-replay, GCM; a test with another implementation |
| [Subscriber sessions](subscribers.md#differences-from-ios-and-limits) | L4 redirect, services activated by name and accounting per service, sessions shared by two routers, policies with several classes per session, access lists sent by the server, DHCPv6 as the beginning of a session, forwarding in VPP |
| [Application recognition](nbar.md) | NBAR2 protocol packs and attributes |
| [Port mapping](port-mapping.md#not-supported) | copying mappings to the other router of an HA pair, PCP's PEER opcode and FILTER option, UPnP DeviceProtection |
| [Carrier-grade NAT](cgnat.md#what-linux-cannot-do) | not possible with the Linux kernel: `step-size` above 1, endpoint-independent filtering in VRFs |
| [IPv4 over IPv6](ipv4-over-ipv6.md) | `nat64 provisioning` (rules from a provider's HTTP server), an eBPF fast path for MAP border relays, the AFTR side of DS-Lite |
| [6rd](tunnels.md#6rd) | not possible with Linux: `suffix-len` |
| [Live upgrade](live-upgrade.md) | handing over what [starts again](live-upgrade.md#new-router-software-reload-live): VPP, GETVPN, L2TP, LDP, RSVP-TE, RIP, EIGRP, Babel, IGPs in VRFs, pseudowires, MACsec, vPC and others; a new kernel version without an outage on one router, which Linux cannot do |
| [PTP](ptp.md#what-is-left-out) | G.8275.2 and unicast negotiation, 802.1AS, transparent clocks, authentication |
| [RESTCONF](restconf.md#what-is-not-there) | `openconfig-bgp`: with what the router can fill in, most of it would be deviations |
| [NETCONF](netconf.md#what-it-supports) | XPath filters, NACM |
| [gNMI](gnmi.md#differences-from-the-specification) | extensions, `union_replace`, client certificates |
| [CLI macros](macros.md) | the macros that IOS ships with |

## Not planned

| Feature | Why not |
|---|---|
| GLBP | Cisco never published the packet format. The public source, Wireshark's `packet-glbp.c`, says of itself "This dissector has been written without specs, so much of it is guesswork". A protocol built on that could not be called GLBP; for load sharing use two HSRP or VRRP groups with half of the hosts on each |
| Remote LFA (RFC 7490) | It needs targeted LDP sessions opened on demand toward the repair node and a label stack; TI-LFA covers every case it does without them |
| OSPFv3 demand circuits and flood reduction, `manet` networks | Left out when the feature was built; can be added if somebody needs it |
| OSPFv3 authentication with IPsec (RFC 4552) | IPsec on the link does the same |
| SRv6 for global unicast in the default table | The kernel's End.DT4 needs a VRF device; use a VRF |
| BGP link state: SAFI 72 (VPN), direct and static routes as a source | Left out when the feature was built; can be added if somebody needs it |
| PIM dense mode, WCCP, on-demand routing, IGRP | Obsolete |
| Spanning tree `mode pvst` | Rapid PVST+ falls back to it toward an old neighbor |
| VTP | A wrong revision deletes the VLANs of a whole network |
| SSL VPN (AnyConnect) | Closed client protocol; WireGuard and IKEv2 cover remote access |
| MACsec with a confidentiality offset of 30 or 50 | Linux encrypts whole frames |
| MACsec toward a switch with the key of the router's own 802.1X login | A pre-shared key does the same for a router, and few switches offer it to anything but PCs |
| In-service software upgrade with two supervisors | One machine; graceful restart and HA pairs cover it |
| IBNS 2.0 policies: `policy-map type control subscriber`, `class-map type control subscriber`, `access-session` | It is another way to write what the `authentication` commands say: IOS XE translates one into the other (`authentication display new-style`). An engine for free combinations of events and actions adds ways to leave a port open by mistake, and no access decision that the other commands lack, except running 802.1X and MAB at the same time. [dot1x.md](dot1x.md#from-an-ibns-20-policy) has a table from the usual policies to the commands here. The commands are not accepted in part: a port with `access-session port-control auto` and no `access-session closed` is open on IOS XE, which nobody expects who copies half of it |
| `service-template` | A bundle of VLAN, access list and timers under a name. The server can send each of them, and a list by name |
| `authentication event linksec fail action` | `macsec access-control should-secure` lets hosts without MACsec in |
| Security group tags | Mean something only where the whole network carries and enforces them; Linux has no such tag in the Ethernet frame |
| More than one data VLAN per port | The bridge gives untagged frames of a port one VLAN. Per host it needs a VLAN by source MAC address, in both directions |

## Known defects

- EVPN over MPLS lab, `crash` section: the check "single-active, pe1 stands still for 30 s: at most 600 lost" failed once in 14
  runs, with 636 (3.2 s at 200 a second; 210 to 290 is usual). It is the
  [known extra interruption](evpn-multihoming.md#when-the-daemon-dies-or-stands-still) of up to one keepalive interval
  with several BGP sessions, 3 s there, and the handover back. The check allows a little less than the worst case.
- EVPN multicast lab: one run lost 9.2 s of a flow. The cause was not found, and it has not happened again.
- vPC: when the daemon of one router starts again, up to about 1.5 s of traffic can be lost.
