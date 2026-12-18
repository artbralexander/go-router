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
| Access lists per interface and direction (named rule sets) | `firewall ipv4 name`, `interface ... in/out name` | PARTIAL: extended, standard and IPv6 lists on `ip access-group`/`ipv6 traffic-filter`; protocol, ports, ICMP, `established`, `log` | COMPLETE: plus sequence numbers, object groups, further matches, counters; IPv4, IPv6, VRF members | P0 | yes | yes | yes | yes | — |
| Sequence numbers, remarks, inactive entries | rule numbers, `description`, `disable` | MISSING | PARTIAL: `N permit ...`, `sequence N`, `remark`, `inactive`; renumbering on insert | P1 | yes | yes | yes | yes | no `ip access-list resequence` (P2) |
| Zone-based firewall | `firewall zone` | PARTIAL: two fixed zones from `ip nat inside`/`outside` | COMPLETE: IOS ZBFW zones, zone-pairs incl. `self`, inspect class/policy/parameter maps, intra-zone default, VRF members | P0 | yes | `show zone security`, `show zone-pair security`, `show policy-map type inspect zone-pair` | yes | yes (IPv4, IPv6, VRF) | no application inspection (`match protocol http` is a port) |
| Trust independent of NAT | separate firewall and NAT config | MISSING: `ip nat inside` always trusted | COMPLETE: a zone member is not trusted by `ip nat inside`; old configs unchanged | P0 | yes | explain | yes | yes (guest zone) | — |
| Stateful filtering | `state established/related/invalid` | PARTIAL: blanket `ct state established,related accept` before the policy | COMPLETE: replies and related accepted, invalid dropped on input, original direction re-checked by the current policy | P0 | automatic | explain | yes | yes (running connection stops on policy change) | no per-entry `ct state` match (IOS has none; use zone-pairs) |
| Default actions | `default-action` | COMPLETE: `input-policy`, `forward-policy` | COMPLETE: plus `class class-default` per zone-pair | P0 | yes | yes | yes | yes | — |
| Object groups | `firewall group address/network/port/interface/mac-group` | MISSING | COMPLETE: network, service, MAC, interface groups, nesting, IPv4+IPv6, nftables sets; API for NAT and policy routing | P0 | yes | `show object-group` | yes | yes | no domain or dynamic groups (P2) |
| Matches: port ranges, ICMP type/code, TCP flags, DSCP, length, TTL/hop limit, MAC source | same | PARTIAL: ports, ICMP type, `established` | COMPLETE | P1 | yes | yes | yes | yes (flags, TTL); others unit-tested | fragments not matched (P2); negation only by deny-then-permit, as IOS |
| Time-based rules | `time` | MISSING | COMPLETE: `time-range` periodic and absolute | P2 | yes | `show access-lists` marks inactive | yes | yes | judged in the router's time zone at load |
| Connection limits | `connection-limit` | MISSING | PARTIAL: `parameter-map type inspect` `sessions maximum` per zone-pair class | P2 | yes | counted per class | yes | no | not per access-list entry |
| Rate limits with burst | `limit rate/burst` | MISSING | PARTIAL: `police rate N [pps] burst M` per zone-pair class | P1 | yes | counted per class | yes | no | not per access-list entry |
| Actions: accept, drop, reject with type | `action accept/drop/reject` | PARTIAL: `firewall rule` reject; lists permit/deny | COMPLETE: zone classes `reject tcp-reset/port-unreachable/host-unreachable/no-route/admin-prohibited` | P1 | yes | yes | yes | yes (drop); reject unit-tested | lists deny silently, as IOS |
| Logging with prefixes and levels | `log`, `log-level` | PARTIAL: `log` with a fixed prefix | COMPLETE: per-entry cookie (`log WORD`), `log-input`, zone class `log`, `firewall log-level` | P1 | yes | kernel log | yes | yes (legacy rules) | no rate limit on log lines |
| Rule counters, show and clear | `show firewall`, `clear firewall` counters | PARTIAL: raw `nft` counters in `show firewall` | COMPLETE: per entry and per class, kept across reloads, `show access-lists`, `clear access-list counters`, `clear ipv6 access-list`, `clear zone-pair counter`, JSON API | P0 | — | yes | yes | yes | reset by a router restart |
| Reverse-path filtering | `ip source-validation strict/loose` | MISSING (rp_filter 0) | COMPLETE: `ip/ipv6 verify unicast source reachable-via rx|any allow-default`, VRF-aware | P1 | yes | nft counters | yes | IPv4 (IPv6 needs `nft_fib_ipv6`, absent in WSL2) | `allow-default` required (kernel uses the default route) |
| Bogon protection | `firewall group network-group` + rule | MISSING | COMPLETE: `firewall drop-bogons` per interface | P2 | yes | nft counters | yes | yes | fixed list |
| IPv6 neighbor discovery protected | VyOS default rules | MISSING: user rules came first | COMPLETE: NDP (hop limit 255) and MLD accepted before rules and zone-pairs | P0 | automatic | explain | yes | yes | only an inbound IPv6 access list can drop them |
| Atomic updates, no bypass by acceleration | atomic commit | PARTIAL: atomic table swap; established and offloaded flows kept running after a permit was removed | COMPLETE: offload only after the current policy, reply tuple checked; test proves the ruleset structure | P0 | — | `show firewall acceleration` | yes | yes without flowtable (WSL2 has none); flowtable needs `lab/fwaccel/vm.sh` | — |
| Packet tracer | — (VyOS has none) | MISSING | COMPLETE: `show firewall explain` | P1 | — | yes | yes | yes | NAT, rate and connection limits not evaluated |
| VPP dataplane | — | PARTIAL: some features sent ports to the kernel | COMPLETE: zones, RPF, bogons, rules without a chain also send ports to the kernel, with the reason in `show dataplane` | P1 | — | `show dataplane` | yes | no (VPP lab not run) | — |
| GeoIP and domain groups | `geoip`, `domain-group` | MISSING | MISSING | P3 | — | — | — | — | — |

Notes for firewall and security policy: the zone-based firewall follows IOS, so between
zones nothing passes without a zone-pair, and an interface in a zone cannot talk to one in
no zone. `pass` allows replies too (everything is connection-tracked). Operator guide:
[firewall.md](firewall.md).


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

