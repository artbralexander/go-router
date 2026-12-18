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

