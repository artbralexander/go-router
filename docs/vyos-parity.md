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
| Source NAT overload on an interface (DHCP/PPPoE address) | nat source ... translation address masquerade | PARTIAL: `ip nat inside source list L interface IF overload` worked (lab-tested), nothing to inspect it with | COMPLETE | P0 | yes | yes | yes | yes | - |
| Pools and ranges | translation address A-B | PARTIAL: pool with `overload` only, proxy ARP | PARTIAL | P1 | yes | yes (pool use in statistics) | yes | yes (firewall lab) | pools without `overload` (IOS one-to-one dynamic) rejected by the grammar |
| Static one-to-one NAT | static/bidirectional rules | PARTIAL: worked (lab-tested), not shown anywhere but the raw ruleset | COMPLETE | P0 | yes | yes (listed in translations) | yes | yes | - |
| Port forwards (destination NAT) | nat destination ... translation port | PARTIAL: single ports worked (lab-tested), no counters or translations view | COMPLETE | P0 | yes | yes | yes | yes | - |
| Port-range forwards | destination port 60000-61000 | MISSING | COMPLETE: `... GPORT range LAST` | P1 | yes | yes | yes | yes | ports kept (inside port must equal outside); no offset mapping |
| Hairpin NAT | separate hairpin source+destination rules | MISSING | COMPLETE: `ip nat hairpin` | P0 | yes | yes (hairpin counters) | yes | yes | interface-address forwards hairpin any router address except the inside interface's own |
| NAT exemptions / negated matches | exclude, `!` matches | PARTIAL: deny lines of standard lists (source only) | COMPLETE: deny lines of standard and extended lists (destination, protocol, ports) | P1 | yes | yes (exempt counters) | yes | yes | - |
| Extended ACL / protocol-specific NAT | protocol, destination in source rules | MISSING: only standard lists; an extended list name silently translated nothing | COMPLETE | P1 | yes | yes | yes | yes | - |
| Object-group matches | group address-group / port-group | MISSING | COMPLETE through extended access lists (network groups as nft sets, service groups expanded) | P1 | yes | yes | yes | yes | IPv4 members only (NAT44) |
| Route-map based NAT | - | MISSING | MISSING | P2 | - | - | - | - | needs route-map `match ip address` / `match interface`, owned by routing (vp-routing); pending |
| Ordered rules | rule numbers | PARTIAL: statics first, dynamics in configuration order | PARTIAL (unchanged, documented) | P2 | yes | yes | yes | - | no explicit rule numbers (IOS has none either) |
| Multiple WAN interfaces | one rule per outbound-interface | PARTIAL: worked with one list per interface, undocumented | COMPLETE: per-egress-interface statements, documented, lab-tested | P0 | yes | yes | yes | yes | the same list cannot be used twice (IOS replaces); route-map form pending |
| VRF-aware NAT, overlapping VRFs | - | PARTIAL: inside and outside in the same VRF work (mark); no `vrf` keyword, no zones | PARTIAL (unchanged) | P2 | - | - | yes | yes (firewall lab, VRF pass) | `vrf NAME` on statements and conntrack zones per VRF not implemented: overlapping inside addresses in different VRFs unsupported |
| NAT66 / NPTv6 | nat66 source/destination prefix | COMPLETE (stateful prefix translation) | COMPLETE; counters, `show nat66 translations`, `clear nat66 translation *` | P1 | yes | yes | yes | yes | not checksum-neutral RFC 6296 NPTv6; no IPv6 port forwards |
| NAT64 | nat64 | COMPLETE (own area docs) | COMPLETE, unchanged; excluded from `show/clear ip nat translations` | P2 | yes | yes | yes | yes (nat64 lab) | - |
| Conntrack timeouts | system conntrack timeout ... | MISSING | COMPLETE: `ip nat translation tcp-timeout\|udp-timeout\|icmp-timeout\|finrst-timeout\|syn-timeout\|timeout`, originals restored | P1 | yes | yes (`show conntrack statistics`) | yes | yes | global for all connections (Linux has one table); per-rule timeouts not offered |
| Conntrack table size | system conntrack table-size | MISSING | COMPLETE: `ip nat translation max-entries` | P1 | yes | yes | yes | - (writable only in the host netns) | hash size not set |
| Show translations | show nat source/destination translations | MISSING | COMPLETE: `show ip nat translations [tcp\|udp\|icmp\|inside A\|outside A] [verbose]` | P0 | - | yes | yes | yes | - |
| NAT statistics with per-rule counters | show nat ... statistics | MISSING (only raw `show firewall`) | COMPLETE: `show ip nat statistics`, `clear ip nat statistics` | P1 | - | yes | yes | yes | counters reset when the ruleset reloads |
| Show conntrack with filters | show conntrack table ipv4 | MISSING | COMPLETE: `show conntrack [ipv4\|ipv6\|protocol\|address\|source\|destination\|port\|zone\|nat] [detail]`, `show conntrack statistics` | P1 | - | yes | yes | yes | VRF filter needs zones (not set) |
| Selective clearing | reset conntrack, reset nat translation | MISSING | COMPLETE: `clear ip nat translation *\|inside\|outside`, `clear nat66 translation *`, `clear conntrack FILTERS\|all` | P1 | - | yes | yes | yes | - |
| Conntrack API for other areas | - | MISSING (only offloaded-flow dump) | COMPLETE: foundation in `parity` (ct_msg.go, ct_linux.go) | P1 | - | - | yes (incl. kernel test) | yes | - |
| Connections survive unrelated reconfiguration | commit without flush | IMPLEMENTED BUT UNTESTED | COMPLETE: lab checks a NAT'd TCP connection through firewall, NAT and interface changes keeps its conntrack entry | P0 | - | - | - | yes | - |
| Conntrack helpers (FTP, SIP, ...) | system conntrack modules | MISSING | MISSING | P2 | - | - | - | - | not started |
| `ip nat outside source` | - | MISSING | MISSING | P3 | - | - | - | - | not started |
| VPP dataplane | - | NAT puts all ports in kernel mode (named in `show dataplane`) | unchanged: new NAT features ride on the same fallback; conntrack settings apply to the kernel table | - | - | - | yes (existing) | - | no NAT in VPP itself |

Notes for nat and connection tracking: operator guide [nat.md](nat.md); lab `lab/nat/verify.sh` (45 checks). Bug found: an `ip nat inside source list` naming an extended access list compiled to nothing without an error (now translated). Route-map NAT waits for route-map `match ip address`/`match interface` from the routing area.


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

Owner: branch `vp-dhcp`. Guide: [dhcp.md](dhcp.md).

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| DHCPv4 server, pool per LAN | `service dhcp-server shared-network-name ... subnet` | PARTIAL (one range, router, DNS, domain, lease) | COMPLETE | P0 | yes | `show ip dhcp binding`, `pool` | yes | yes | |
| Multiple ranges, exclusions | `range N start/stop`, `exclude` | MISSING | COMPLETE | P0 | yes | `show ip dhcp pool` | yes | yes | |
| Several subnets per interface, network pools | `subnet` per shared network | MISSING | COMPLETE | P1 | yes | yes | yes | yes | |
| Reservations by MAC and client ID | `static-mapping ... mac` / `duid` | PARTIAL (MAC) | COMPLETE | P0 | yes | yes (`manual`) | yes | yes | |
| Lease times incl. infinite | `lease` | PARTIAL | COMPLETE | P0 | yes | yes | yes | yes | |
| Lease persistence | (built in) | PARTIAL (file mode 0644) | COMPLETE | P0 | yes | - | yes | yes | written atomically, mode 0600 |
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

