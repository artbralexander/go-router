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

Owner: branch `vp-dhcp`. Guide: [dhcp.md](dhcp.md).

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| DHCPv4 server, pool per LAN | `service dhcp-server shared-network-name ... subnet` | PARTIAL (one range, router, DNS, domain, lease) | COMPLETE | P0 | yes | `show ip dhcp binding`, `pool` | yes | yes | |
| Multiple ranges, exclusions | `range N start/stop`, `exclude` | MISSING | COMPLETE | P0 | yes | `show ip dhcp pool` | yes | yes | |
| Several subnets per interface, network pools | `subnet` per shared network | MISSING | COMPLETE | P1 | yes | yes | yes | yes | |
| Reservations by MAC and client ID | `static-mapping ... mac` / `duid` | PARTIAL (MAC) | COMPLETE | P0 | yes | yes (`manual`) | yes | yes | |
| Lease times incl. infinite | `lease` | PARTIAL | COMPLETE | P0 | yes | yes | yes | yes | |
| Lease persistence | (built in) | PARTIAL (no fsync, 0644) | COMPLETE | P0 | yes | - | yes | yes | written atomically, mode 0600 |
| Clear bindings, conflicts, statistics | `clear dhcp-server lease` | MISSING | COMPLETE | P1 | - | `show ip dhcp conflict`, `server statistics` | yes | yes | |
| Pool exhaustion visible | `show dhcp server statistics` | MISSING | COMPLETE | P1 | - | `exhausted`, log | yes | yes | |
| Options: routers, DNS, domain, search (119), classless routes (121), NTP, PXE, custom | `option ...`, `static-route`, `bootfile-*`, `tftp-server-name` | PARTIAL (3, 6, 15) | COMPLETE | P0 | yes | - | yes | yes | NTP, TFTP name etc. via `option N` |
| Server in VRFs | `vrf` (1.5) | PARTIAL (interface VRF) | COMPLETE | P1 | yes | VRF column | yes | no | relayed VRF path unit-tested only |
| In-place pool changes | commit without restart | MISSING (unit restart) | COMPLETE | P1 | - | log | yes | yes | adding/moving pools restarts the server (leases kept) |
| DHCP relay with option 82 | `service dhcp-relay` | MISSING | COMPLETE | P0 | yes | `show ip dhcp relay` | yes | yes | |
| Server answers relayed requests | (built in) | MISSING (dropped) | COMPLETE | P0 | yes | yes | yes | yes | |
| DHCPv6 relay | `service dhcpv6-relay` | MISSING | IMPLEMENTED BUT UNTESTED | P1 | yes | `show ip dhcp relay` | yes | no | no lab with a real DHCPv6 server behind it |
| WAN DHCPv4 client | `address dhcp` | PARTIAL (UDP socket: wrong source, rp_filter) | COMPLETE | P0 | yes | `show wan` | yes | yes | |
| Client ID, vendor class, hostname | `dhcp-options client-id`, `vendor-class-id`, `host-name` | PARTIAL (hostname) | COMPLETE | P1 | yes | - | yes | yes | |
| Default route distance | `dhcp-options default-route-distance` | MISSING (254 fixed) | COMPLETE | P1 | yes | `show wan` | yes | yes | |
| Classless static routes (121) | (built in) | MISSING | COMPLETE | P1 | yes | `show wan` | yes | yes | |
| Release on removal, T1/T2 sanity | `release` | MISSING | COMPLETE | P1 | - | - | yes | yes | lease kept at router shutdown (on purpose) |
| DHCPv6 server IA_NA | `service dhcpv6-server` | COMPLETE | COMPLETE | P1 | yes | `show ipv6 dhcp binding` | yes | yes (existing lab) | |
| DHCPv6 reservations by DUID, clear | `static-mapping ... duid` | MISSING | COMPLETE | P1 | yes | yes | yes | no | |
| DHCPv6 IA_PD server | `prefix-delegation` | MISSING (PPPoE only) | MISSING | P1 | | | | | delegation to downstream routers on Ethernet not implemented |
| DHCPv6 server for relayed messages | (built in) | MISSING | MISSING | P2 | | | | | |
| DHCPv6-PD client, several LANs | `dhcpv6-options pd N interface` | COMPLETE | COMPLETE | P0 | yes | `show wan` | yes | yes | |
| PD renumbering | (built in) | PARTIAL (NoBinding looped; Ethernet stop left addresses) | COMPLETE | P0 | - | `show wan`, `show ipv6 ra` | yes | yes (Kea) | |
| RA: interval, lifetime, M/O, RDNSS, MTU, PREF64 | `service router-advert` | COMPLETE | COMPLETE | P0 | yes | `show ipv6 ra` | yes | yes | |
| RA: prefix lifetimes, off-link, no-autoconfig | `prefix ... valid-lifetime`, `no-on-link-flag`, `no-autonomous-flag` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | |
| RA: router preference, route information, DNSSL, min interval | `default-preference`, `route`, `name-server`/`dnssl`, `interval min` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | |
| RA: suppression | `no-send-advert` | MISSING | COMPLETE | P2 | yes | yes | yes | yes | no final RA with lifetime 0 |
| VPP dataplane | - | PARTIAL (server ports in kernel mode) | COMPLETE | P1 | - | `show dataplane` | yes | no | relay ports in kernel mode; not run in the VPP lab |

Notes for dhcp, dhcpv6 and router advertisements:
- The lease API the DNS service uses: `GET /api/dhcp/leases` (`DHCPServer.Leases()`, `Hosts()`); the RA's own DNS addresses: `RADaemon.DNSAddrs()` and `OnDNSChange`.
- Labs: `lab/dhcp/verify.sh` (udhcpc clients, relay router, CPE), `lab/dhcp/pd-renumber.sh` (Kea), QA scenarios `home` and `lifecycle`.
- No DHCP failover/HA and no DDNS updates from the server (P2/P3).


## 5. Interfaces and layer 2

Owner: branch `vp-interfaces`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| _audit pending_ | | | | | | | | | |

Notes for interfaces and layer 2: none yet.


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

