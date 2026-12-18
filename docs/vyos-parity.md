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
| _audit pending_ | | | | | | | | | |

Notes for interfaces and layer 2: none yet.


## 6. Static routing, VRFs and policy routing

Owner: branch `vp-routing`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| Static routes IPv4/IPv6, next hop and interface | `protocols static route` | COMPLETE | COMPLETE | P0 | yes | `show ip[v6] static route`, `show ip route` | yes | yes | |
| Floating statics (distance) | `route ... distance` | PARTIAL (the last line per prefix won, whatever its distance) | COMPLETE | P0 | yes | `B` backup lines | yes | yes | |
| ECMP with weights | multiple `next-hop` | PARTIAL (one line per prefix) | COMPLETE | P1 | `weight N` | weights in `show ip route` | yes | yes (kernel `weight`) | max 16 paths |
| Recursive next hops | default | COMPLETE | COMPLETE | P0 | | | yes | yes | a route never resolves through itself |
| Blackhole / unreachable / prohibit | `blackhole`, `reject` | PARTIAL (Null0 only) | COMPLETE | P1 | `Null0`, `unreachable`, `prohibit` | yes | yes | yes | |
| Tag, name, permanent | `tag`, `description` | MISSING | COMPLETE | P2 | yes | detail | yes | - | `tag` is not yet matched by route-maps |
| Static route tracking | `next-hop ... ` + health checks | MISSING | COMPLETE | P1 | `track N` | `show track` | yes | yes | |
| IP SLA / track objects | `service ... health-check`, wan load-balancing checks | MISSING | COMPLETE | P1 | `ip sla`, `track` (sla, interface, route, list) | `show ip sla`, `show track` | yes | yes (ICMP) | TCP/HTTP probes unit tested only |
| VRF static routes, default routes | `vrf name X protocols static` | COMPLETE | COMPLETE | P0 | | | yes | yes | |
| Inter-VRF static (`nexthop-vrf`) | `next-hop-vrf` | PARTIAL (interface required) | COMPLETE | P1 | yes | yes | yes | yes | |
| BFD on static routes in VRFs | `bfd` | PARTIAL (silently ignored in VRFs) | PARTIAL | P2 | | | yes | - | rejected in a VRF with a clear error |
| Local VRF route leaking by RT | `vrf ... route-target`, leak via BGP | MISSING (RTs without rd ignored) | COMPLETE | P1 | route-target, import/export map | `show ip route vrf` (`V`), `/api/vrf-leak` | yes | yes | not advertised to the importer's BGP peers; global table only via `nexthop-vrf` |
| Overlapping VRFs, isolation | | COMPLETE | COMPLETE | P0 | | | | yes | |
| PBR (interface) | `policy route`, `set table` | MISSING | COMPLETE | P1 | `ip policy route-map`, `ipv6 policy route-map` | `show ip[v6] policy`, `show route-map` counters | yes | yes | |
| PBR matches | `source/destination/protocol/port`, `packet-length` | MISSING | PARTIAL | P1 | ACLs (std/ext/IPv6, object groups), `match length` | | yes | yes | no DSCP match (ACLs lack `dscp`) |
| PBR actions | `set table`, `set nexthop`, `set vrf` | MISSING | COMPLETE | P1 | next-hop (+verify-availability/track), default next-hop, interface, vrf, table | state per entry | yes | yes (next-hop, track, vrf, IPv6) | one action per entry and family; next hop must be connected |
| Local policy | `policy local-route` | MISSING | COMPLETE | P2 | `ip local policy route-map` | yes | yes | yes | sockets bound to a VRF are routed by their VRF first |
| PBR on VPP | | - | PARTIAL | P2 | | `show dataplane` | yes | - | ports with a policy are forwarded by the kernel |

Notes for static routing, VRFs and policy routing: labs `lab/routing.sh` (static,
tracking, leaking, PBR; kernel). The lab kernel (WSL2) has no `nft_fib`: PBR falls back
to the configured addresses there. Not built here: per-VRF diagnostics (diagnostics area).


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

