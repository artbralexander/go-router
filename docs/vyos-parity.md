# VyOS feature parity

This matrix compares bgprouter with VyOS (1.4 LTS "Sagitta", 1.5 "Circinus" and the rolling
release) for the everyday features a router needs to replace VyOS in a homelab or small
production network. It records what was there when the work began (**Before**) and what is
there now (**Now**). The progress log and the rules the work follows are in
[vyos-parity-progress.md](vyos-parity-progress.md).

Statuses: COMPLETE (implemented, configurable, inspectable, tested, dataplane verified),
PARTIAL, MISSING, IMPLEMENTED BUT UNTESTED, NOT APPLICABLE, DEFERRED. A feature is never
COMPLETE on configuration parsing alone.

Priorities: P0 needed to replace a typical homelab or production router; P1 commonly
expected; P2 useful advanced; P3 specialist.

Columns: **Cfg** configuration (grammar, render, `no`), **Show** operational commands, **Tests**
unit tests, **DP** verified with real traffic in a lab (`-` where not applicable).

## Summary

_Filled in by the coordinator at the end of each wave._

## 1. Firewall and security policy

Owner: branch `vp-firewall`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for firewall and security policy: none yet.


## 2. NAT and connection tracking

Owner: branch `vp-nat`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for nat and connection tracking: none yet.


## 3. DNS

Owner: branch `vp-dns`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for dns: none yet.


## 4. DHCP, DHCPv6 and router advertisements

Owner: branch `vp-dhcp`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for dhcp, dhcpv6 and router advertisements: none yet.


## 5. Interfaces and layer 2

Owner: branch `vp-interfaces`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| Description | `interfaces ethernet X description` | COMPLETE | COMPLETE | P0 | yes | yes | yes | - |  |
| Administrative shutdown | `... disable` | MISSING | COMPLETE | P0 | yes | yes | yes | yes | Not on `lo` or PPPoE dialers. VPP: port admin-down in VPP and its mirror |
| MTU | `mtu` | COMPLETE | COMPLETE | P0 | yes | yes | yes | yes | Verified, unchanged (`lab/mtu.sh`) |
| MAC address override | `mac` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | Refused on VPP ports |
| Multiple / secondary addresses | `address` (repeated) | PARTIAL | COMPLETE | P0 | yes | yes | yes | yes | Before: `show interfaces` printed secondaries as the primary address |
| Unnumbered | `ip source-validation`/n.a. (VyOS has no unnumbered) | MISSING | COMPLETE | P2 | yes | yes | yes | yes | IPv4 only (as IOS). VPP: port in kernel mode |
| Loopback / dummy | `interfaces dummy`, `loopback` | COMPLETE | COMPLETE | P0 | yes | yes | yes | yes | Verified, unchanged (`lab/loopback.sh`) |
| 802.1Q subinterfaces | `vif` | COMPLETE | COMPLETE | P0 | yes | yes | yes | yes |  |
| QinQ / 802.1ad | `vif-s ... vif-c`, `protocol 802.1ad` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | Outer device `PARENT.qN`/`PARENT.adN` is shared by its inner VLANs; names must fit 15 characters |
| VLAN-aware bridge, access/trunk, native VLAN | `interfaces bridge ... enable-vlan`, `native-vlan` | COMPLETE | COMPLETE | P0 | yes | yes | yes | yes | Kernel only (VPP: ports in kernel mode) |
| Trunk allowed VLAN add/remove/except/none | `allowed-vlan` (repeated) | MISSING | COMPLETE | P1 | yes | yes | yes | yes | Running config shows the resulting list, as IOS |
| Protected ports | `isolated` (bridge member) | COMPLETE | COMPLETE | P2 | yes | yes | yes | - | Verified unchanged in `lab/l2` |
| Bridge MAC ageing, static MAC | `aging`, static FDB | COMPLETE | COMPLETE | P1 | yes | yes | yes | yes |  |
| MAC table show / clear | `show bridge X macs`, `clear ...` | PARTIAL | COMPLETE | P1 | - | yes | yes | yes | Clear needs Linux 5.19 (bulk FDB flush) |
| Port security | n.a. in VyOS | MISSING | MISSING | P2 | - | - | - | - | Not implemented (would need nft bridge rules) |
| LACP: rate, system priority, min-links | `bonding ... lacp-rate`, `system-mac`, `min-links` | PARTIAL | COMPLETE | P1 | yes | yes | yes | partial | Before: rate only. LACP port priority is not implemented (recent kernels only) |
| Bonding modes active-backup, balance-xor, broadcast, rr, tlb, alb; primary | `bonding mode`, `primary` | PARTIAL | COMPLETE | P1 | yes | yes | yes | yes | Before: 802.3ad and balance-xor only. Mode/hash/system-priority changes and removing `primary` recreate the bond |
| MII / ARP link monitoring | `arp-monitor`, MII | PARTIAL | COMPLETE | P1 | yes | yes | yes | yes | Before: MII 100 ms fixed. ARP only for static channels |
| Bond member state | `show interfaces bonding X slaves` | PARTIAL | COMPLETE | P1 | - | yes | yes | yes | `show etherchannel detail`: mode, monitor, active member, link failures, speed, partner |
| Speed / duplex / autonegotiation | `speed`, `duplex` | MISSING | COMPLETE | P1 | yes | yes | yes | partial | Legacy ETHTOOL_GSET/SSET ioctl; lab has only veths (refusal path and read-back verified, real NIC not). Refused on VPP ports |
| Counters, error counters, rates, clear counters | `show interfaces counters`, `clear interfaces counters` | PARTIAL | COMPLETE | P0 | - | yes | yes | yes | Clear keeps an offset; kernel counters unchanged. VPP ports: mirror counters |
| Link state monitoring, flaps, last change, logging | `show log`, interface events | MISSING | COMPLETE | P1 | - | yes | yes | yes | rtnetlink link events; history since daemon start |
| Proxy ARP per interface | `ip enable-proxy-arp` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | VPP: port in kernel mode |
| Proxy NDP | `ipv6 ... ndp-proxy` (rolling) | MISSING | COMPLETE | P2 | yes | yes | yes | yes | Per address (`ipv6 nd proxy X`). VPP: kernel mode |
| Static ARP / ND | `protocols static arp`, neighbor | MISSING | COMPLETE | P1 | yes | yes | yes | yes | Per VRF. VPP: port in kernel mode |
| ARP / ND tables show and clear (VRF) | `show arp`, `reset arp` | PARTIAL | COMPLETE | P0 | - | yes | yes | yes | Before: raw `ip neigh` output, local CLI only, no VRF filter, no clear |
| IGMP/MLD snooping, querier | `igmp snooping`, `querier` | PARTIAL | COMPLETE | P1 | yes | yes | yes | partial | Before: kernel default on, not configurable or visible. One switch for IGMP and MLD; groups verified with a static MDB entry, not a real report |
| LLDP | `service lldp` | COMPLETE | COMPLETE | P1 | yes | yes | yes | yes | Verified unchanged |

Notes for interfaces and layer 2: everything is applied by reconciler units (`links`,
`neighbors`, `link-monitor`, and the existing `layer2` planner) that remember the kernel's
original value and restore it when the setting is removed; settings are not undone when the
daemon stops. Operator guide: [interfaces.md](interfaces.md); switching:
[layer2.md](layer2.md). Lab: `lab/interfaces/verify.sh`.


## 6. Static routing, VRFs and policy routing

Owner: branch `vp-routing`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for static routing, vrfs and policy routing: none yet.


## 7. Multi-WAN and high availability

Owner: branch `vp-wan-ha`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for multi-wan and high availability: none yet.


## 8. VPN and tunnels

Owner: branch `vp-tunnels`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for vpn and tunnels: none yet.


## 9. Quality of service

Owner: branch `vp-qos`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for quality of service: none yet.


## 10. System management and services

Owner: branch `vp-system`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for system management and services: none yet.


## 11. Configuration management and recovery

Owner: branch `vp-config`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for configuration management and recovery: none yet.


## 12. Operational commands and diagnostics

Owner: branch `vp-diag`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for operational commands and diagnostics: none yet.


## 13. Monitoring and telemetry

Owner: branch `vp-monitoring`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for monitoring and telemetry: none yet.


## 14. Routing protocol quality of life

Owner: branch `vp-protocols`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for routing protocol quality of life: none yet.


## 15. CLI and web UI consistency

Owner: branch `vp-cli`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for cli and web ui consistency: none yet.

