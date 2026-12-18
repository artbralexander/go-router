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
| Caching forwarder, LAN listeners | `service dns forwarding listen-address` | PARTIAL: DHCPv4 pool addresses and 127.0.0.1 only; IPv6 RDNSS address not served | COMPLETE: 127.0.0.1, ::1, DHCP/DHCPv6/RA interfaces, `ip dns listen [interface]`, follows address changes, bound per interface | P0 | yes | yes | yes | yes | |
| Client ACL, never an open resolver | `allow-from` | MISSING: answered anyone who reached the port | COMPLETE: LAN subnets by default, `ip dns server access-group`, WAN refused | P0 | yes | yes | yes | yes | |
| Port 53 under input-policy drop | (firewall) | MISSING: not opened | COMPLETE: opened on listening interfaces only | P0 | - | yes | yes | yes | |
| Multiple upstreams, failover, health, timeout, retry | `name-server`, `system name-server` | PARTIAL: tried in order, no health, no timeout setting | COMPLETE: health hold-down, SERVFAIL/REFUSED move on, `ip domain timeout/retry` | P0 | yes | yes | yes | yes | |
| Upstreams per VRF, source interface | `vrf` (1.4: limited) | MISSING | COMPLETE: `ip name-server vrf`, VRF listeners, WAN-learned servers in the WAN VRF, `ip domain lookup source-interface` | P1 | yes | yes | yes | yes | |
| Conditional forwarding, split DNS views | `domain NAME name-server` | MISSING | COMPLETE: IOS XE `ip dns view`, `view-list`, `name-list`, interface `ip dns view-group` | P1 | yes | yes | yes | yes | |
| Local domain, search list | `system domain-name`, `domain-search` | PARTIAL: domain only | COMPLETE: `ip domain name`, `ip domain list` for single-label names | P1 | yes | yes | yes | yes | DHCP/RA hand out the domain through their own settings |
| Local records A/AAAA/CNAME/MX/SRV/TXT/NS/PTR, wildcards, auto PTR | `static-host-mapping`, authoritative-domain records | PARTIAL: A/AAAA via `ip host` | COMPLETE | P1 | yes | yes (`show hosts`) | yes | yes | no authoritative zones beyond local records |
| Hosts-file import | (none) | MISSING | COMPLETE: `ip dns hosts-file`, reloaded on change | P2 | yes | yes | yes | yes | |
| DHCP lease names | `dhcp-server hostfile-update` | PARTIAL: DHCPv4 names | COMPLETE for DHCPv4 (names filtered, static wins) | P1 | - | yes | yes | yes | DHCPv6 leases have no names (DHCP area) |
| Cache size, TTL limits, negative caching | `cache-size`, `negative-ttl` | PARTIAL: size only, negative answers 60 s regardless of SOA | COMPLETE: RFC 2308, `ip dns cache min-ttl/max-ttl/negative-ttl` | P1 | yes | yes | yes | yes | |
| show/clear cache, statistics, query logging | `show dns forwarding statistics`, `reset dns forwarding` | PARTIAL: counters | COMPLETE: `show dns`, `show dns cache`, `clear dns cache`, `ip dns logging` | P1 | yes | yes | yes | yes | |
| Rebinding protection | (dnsmasq `stop-dns-rebind`; not in 1.4 pdns) | MISSING | COMPLETE with allow list | P2 | yes | yes | yes | yes | |
| Rate limit | (none) | MISSING | COMPLETE: per client, IPv6 per /64 | P2 | yes | yes | yes | - | silent drop, not lab-tested under load |
| EDNS(0), TCP, TC, malformed input | (pdns-recursor) | PARTIAL: no EDNS, no TC handling | COMPLETE: 1232 buffer, TC to TCP upstream, BADVERS, FORMERR, fuzz test | P0 | - | yes | yes | yes | |
| Serve stale | (pdns-recursor `serve-stale-extensions`) | MISSING | COMPLETE: `ip dns cache serve-stale` (RFC 8767), off by default | P2 | yes | yes | yes | - | |
| Live reconfiguration keeps the cache | (restarts) | MISSING: every change restarted, cache dropped | COMPLETE | P1 | - | - | yes | yes | |
| DoT / DoH upstreams | (none in 1.4) | MISSING | COMPLETE: RFC 7858/8484, certificate and SNI checked | P2 | yes | yes | yes | - | lab has no trusted CA; unit-tested with a test CA |
| DNS64 | `dns64-prefix` | MISSING | COMPLETE: per VRF, NAT64 prefix by default, PTR | P2 | yes | yes | yes | yes | |
| Private reverse zones | (pdns default) | MISSING | COMPLETE: `ip dns private-reverse-zones` | P2 | yes | - | yes | - | |
| DNSSEC | `dnssec` | MISSING | PARTIAL: DO/CD/AD pass-through, no validation (stated in dns.md) | P2 | - | - | yes | - | no validation |
| Dynamic DNS client | `service dns dynamic` | MISSING | COMPLETE: dyndns2 HTTP and RFC 2136 + TSIG (HMAC-SHA256/512), `show ip ddns update` | P1 | yes | yes | yes | yes (HTTP) | RFC 2136 lab-tested against the unit-test server only |
| VPP dataplane | | - | COMPLETE: host service through the mirrors, no kernel-mode port needed | P1 | - | - | - | no | not run in lab/vpp |

Notes for dns: see [dns.md](dns.md). Lab `bash lab/dns/verify.sh`. Defects found and fixed in
existing code: RDNSS announced the router where nothing listened (IPv6 clients had no
DNS); `ip host` without `ip dns server` was dropped silently; port 53 was closed under
`input-policy drop`; WAN-learned servers ignored the WAN VRF; every DNS change dropped
the cache; negative answers ignored the SOA; `ip name-server A B` kept only the last.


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

