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
| wave N | not started; waves are worked through in order |
| later | wanted, not scheduled |
| no | not planned, with the reason |

**A feature is done** when it has the IOS commands with rendering and `no`, a show command,
unit tests, a lab with real packets (against another implementation where one exists), both
dataplanes (or the reason in `show dataplane`), documentation, and old configurations load
unchanged. The change that finishes a feature updates its row here.

## In progress

| Feature | Branch | Status |
|---|---|---|
| OSPFv2 area options, `summary-address`, timers, key rollover, detailed show commands | ospf-areas | merging (batch 8) |
| DNS blocklists | dns-blocklists | merging (batch 8) |
| Configuration sync between the routers of an HA pair | ha-config-sync | merging (batch 8) |
| BGP roles (RFC 9234), ASPA, RTR version 2 | aspa | merging (batch 9) |
| EVPN multihoming (ESI, types 1 and 4) | evpn-mh | merging (batch 9) |
| OSPFv3 address families (RFC 5838, `router ospfv3`) | ospf6-af | testing |
| OSPFv2 and OSPFv3 sham links, domain ID, DN bit | ospf-sham | testing |
| IPsec with IKEv2, `tunnel mode ipsec`, certificates | ipsec | testing |
| ACME certificates (`enrollment protocol acme`) | acme | testing |
| Traffic, load and session history with graphs | history | testing |
| Layer 2 ports that return after their device is recreated | l2-recreated-port | testing |
| EVPN anycast gateway, symmetric IRB with type 2 host routes, ARP/ND suppression | evpn-irb | building |
| OpenAPI description, configuration merge and check mode, Ansible collection | automation | building |

## Routing

| Feature | IOS | Status |
|---|---|---|
| RIPv2 and RIPng | `router rip`, `ipv6 router rip` | wave 1 |
| EIGRP (RFC 7868), classic and named mode | `router eigrp` | wave 1 |
| Remaining OSPFv3 options: `summary-prefix`, `default-metric`, `distribute-list`, virtual links in address families, timers | `router ospfv3` | wave 1 |
| Remaining OSPFv2 options: prefix suppression, ABR types, RFC 1583 preference, DSCP | `router ospf` | wave 1 |
| IS-IS: multi-topology, `clear isis`, SPF back-off, purge originator, LDP sync, graceful restart | `router isis` | wave 1 |
| Fast reroute: LFA, remote LFA, TI-LFA | `fast-reroute` | wave 2 |
| BGP PIC: backup path installed in the forwarding table | `bgp additional-paths install` | wave 2 |
| BGP outbound route filtering (RFC 5292) | `neighbor X capability orf prefix-list` | wave 2 |
| BGP `network ... backdoor`, `table-map`, `unsuppress-map`, best external, AIGP | the same | wave 2 |
| BGP slow peer detection, `bgp suppress-fib-pending` (wait for the FIB) | `neighbor X slow-peer` | wave 2 |
| BGP link bandwidth and weighted multipath: check what exists, complete it | `bgp dmzlink-bw` | wave 2 |
| Segment routing (MPLS) for OSPF, IS-IS and BGP | `segment-routing mpls` | wave 3 |
| SR policies, Flex-Algo | `segment-routing traffic-eng` | wave 3 |
| SRv6 | `segment-routing srv6` | wave 3 |
| BGP link state (RFC 9552) | `address-family link-state` | wave 3 |
| MPLS traffic engineering with RSVP | `mpls traffic-eng` | later: segment routing covers most uses |
| LISP | `router lisp` | later |
| On-demand routing, IGRP | `router odr` | no: obsolete |

## Multicast

| Feature | IOS | Status |
|---|---|---|
| PIM assert, prunes and override, IGMPv3 state table, live interfaces (state refresh belongs to dense mode, see below) | `ip pim` | testing |
| Bootstrap router, Auto-RP, anycast RP (RFC 4610, NX-OS syntax: IOS XE uses MSDP) | `ip pim bsr-candidate`, `rp-candidate`, `send-rp-announce`, `send-rp-discovery`, `autorp listener`, `anycast-rp` | testing |
| Multicast in VRFs | `ip multicast-routing vrf`, `ip pim vrf` | testing |
| IPv6 multicast routing: PIM6 and MLD | `ipv6 multicast-routing` | building |
| Static multicast routes, Register filter, static and joined groups, group limits | `ip mroute`, `ip pim accept-register`, `ip igmp static-group`, `join-group`, `limit` | wave 2 |
| Dense mode with state refresh | `ip pim dense-mode` | no: obsolete |
| MSDP | `ip msdp peer` | wave 2 |
| Bidirectional PIM, IGMP proxy | `ip pim bidir-enable` | wave 2 |
| Multicast VPN (MVPN), EVPN multicast | `mdt`, `address-family ipv4 mvpn` | wave 3 |

## Gateway redundancy

| Feature | IOS | Status |
|---|---|---|
| HSRP versions 1 and 2, IPv4 and IPv6 | `standby` | wave 1 |
| GLBP | `glbp` | wave 1: the protocol is not published, so interoperability with IOS may not be reachable |
| VRRPv2 | `fhrp version vrrp v2` | wave 1 |

## Switching

| Feature | IOS | Status |
|---|---|---|
| MSTP (802.1s) | `spanning-tree mode mst` | wave 2 |
| Spanning tree per VLAN (PVST+) | `spanning-tree mode rapid-pvst` (today an alias of RSTP) | wave 2 |
| Port mirroring, also remote | `monitor session`, ERSPAN | wave 2 |
| Storm control | `storm-control` | wave 2 |
| Private VLANs | `private-vlan` | wave 2 |
| CDP, UDLD, voice VLAN | `cdp run`, `udld`, `switchport voice vlan` | wave 2 |
| Loop and root protection beyond BPDU guard: loop guard, BPDU filter | `spanning-tree guard loop` | wave 2 |
| Multichassis port-channel without EVPN | vPC, StackWise Virtual | later: EVPN multihoming does this |
| Ethernet CFM, link OAM, ERPS | `ethernet cfm` | later |
| VTP | `vtp` | no: a wrong revision deletes the VLANs of a whole network |

## Security and VPN

| Feature | IOS | Status |
|---|---|---|
| IPsec protection of GRE and DMVPN | `tunnel protection ipsec profile` on mGRE | wave 1, after `ipsec` is merged |
| Policing of traffic to the router | `control-plane`, `service-policy input` | wave 2 |
| 802.1X and MAB with RADIUS, VLAN from the server | `dot1x`, `authentication` | wave 2 |
| MACsec with MKA | `macsec`, `mka policy` | wave 2 |
| IPsec remote access (IKEv2 with EAP), crypto maps, CRL and OCSP | FlexVPN, `crypto map` | wave 2 |
| Role-based CLI views, `privilege exec level`: check and complete | `parser view` | wave 2 |
| L2TPv3 and L2TP | `pseudowire-class`, `encapsulation l2tpv3` | wave 3 |
| GETVPN | `crypto gdoi` | later |
| SSL VPN (AnyConnect) | `webvpn` | no: closed client protocol; WireGuard and IKEv2 cover remote access |
| Intrusion detection, application recognition | Snort, NBAR | later: needs signatures kept up to date |

## Services, QoS and NAT

| Feature | IOS | Status |
|---|---|---|
| `ip nat outside source` | the same | wave 2 |
| IP SLA: UDP echo, UDP jitter, DNS, responder, reaction triggers | `ip sla responder`, `ip sla reaction-configuration` | wave 2 |
| QoS: two-rate policer, match input interface, VLAN and 802.1p, shaping of received traffic | `police cir pir`, `match cos` | wave 2 |
| Carrier-grade NAT: port blocks, logging | `ip nat settings mode cgn` | wave 3 |
| IPv4 over IPv6 access: DS-Lite, MAP-E and MAP-T, 6rd | `nat64 map-t`, `tunnel mode ipv6ip 6rd` | wave 3 |
| Precision time (PTP) | `ptp` | later: needs hardware time stamps |
| WCCP | `ip wccp` | no: obsolete |

## Management

| Feature | IOS | Status |
|---|---|---|
| RESTCONF and NETCONF with YANG, gNMI | `restconf`, `netconf-yang` | wave 3, after OpenAPI: RESTCONF first, it needs only HTTP and JSON |
| Model-driven telemetry | `telemetry ietf subscription` | wave 3 |
| SNMP views and write access | `snmp-server view` | wave 2 |
| CLI macros | `macro name` | later |
| In-service software upgrade with two supervisors | ISSU, NSF/SSO | no: one machine; graceful restart and HA pairs cover it |

## Known defects next to these features

- `tcp_l3mdev_accept` and `udp_l3mdev_accept` stay on after the last BGP session of a VRF is
  removed: fixed on `integ-8`, merging with batch 8.
- `ip dhcp snooping verify mac-address` as the only snooping line is lost when saved: fixed
  on `integ-8`, merging with batch 8.
