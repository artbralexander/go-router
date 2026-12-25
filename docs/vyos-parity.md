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

Counted from the **Now** column after development wave B (one row per feature; a few rows
that only note "unchanged" are left out). The progress log has the evidence for each merge.

| Section | Complete | Partial | Untested | Missing | Deferred / n.a. | Before: complete |
|---|---|---|---|---|---|---|
| 1. Firewall | 24 | 0 | 0 | 2 | 0 | 1 of 26 |
| 2. NAT and conntrack | 24 | 1 | 0 | 1 | 0 | 2 of 26 |
| 3. DNS | 24 | 0 | 0 | 0 | 0 | 0 of 22 |
| 4. DHCP, DHCPv6, RA | 31 | 0 | 0 | 0 | 0 | 3 of 31 |
| 5. Interfaces and layer 2 | 28 | 0 | 0 | 0 | 0 | 8 of 28 |
| 6. Static routing, VRFs, PBR | 17 | 1 | 0 | 0 | 0 | 4 of 17 |
| 7. Multi-WAN and HA | 25 | 1 | 0 | 0 | 1 | 2 of 25 |
| 8. VPN and tunnels | 23 | 0 | 0 | 1 | 6 | 5 of 30 |
| 9. QoS | 16 | 3 | 0 | 2 | 2 | 0 of 22 |
| 10. System and services | 31 | 0 | 0 | 11 | 0 | 1 of 42 |
| 11. Configuration management | 19 | 0 | 0 | 0 | 0 | 0 of 17 |
| 12. Operational commands | 10 | 0 | 0 | 0 | 0 | 0 of 11 |
| 13. Monitoring | 9 | 0 | 0 | 1 | 0 | 2 of 12 |
| 14. Routing protocols | 41 | 0 | 0 | 0 | 0 | 11 of 39 |
| 15. CLI and web UI | 12 | 0 | 0 | 0 | 0 | 2 of 11 |
| **Total** | **333** | **6** | **0** | **18** | **9** | **41 of 359** |

Not done, by design or by decision:

- **OpenVPN** is a separate project (NOT APPLICABLE here). WireGuard covers site-to-site and
  remote access, [IPsec with IKEv2](ipsec.md) site-to-site with other vendors.
- **Deferred tunnel types:** ERSPAN, 6to4/ISATAP, and WireGuard endpoints by host
  name and fwmark.
- **Multi-WAN on VPP is refused** on purpose. VRRP and policy routing on VPP run through the
  kernel fallback (PARTIAL rows).

Still open (no P0 or P1 row is open):

- **PARTIAL, P2/P3:** the ordered-rules model of the firewall (kept, documented), the VPP
  dataplane as a whole, policy routing and VRRP on VPP (kernel fallback), fair queue (SFQ)
  and weighted round robin in QoS.
- **MISSING, P2:** configuration sync between routers.
- **MISSING, P3:** GeoIP, URL address lists, the IPv6 encapsulation
  limit and flow label, QoS matches on input interface/mark/VLAN/802.1p, the two-rate
  policer, IPoE server, web proxy, intrusion detection, stunnel, console server, the system
  download proxy, serial console settings, LCD display, containers, reverse proxy, and
  Telegraf/InfluxDB/Zabbix agents.

## 1. Firewall and security policy

Owner: branch `vp-firewall`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| Access lists per interface and direction (named rule sets) | `firewall ipv4 name`, `interface ... in/out name` | PARTIAL: extended, standard and IPv6 lists on `ip access-group`/`ipv6 traffic-filter`; protocol, ports, ICMP, `established`, `log` | COMPLETE: plus sequence numbers, object groups, further matches, counters; IPv4, IPv6, VRF members | P0 | yes | yes | yes | yes | — |
| Sequence numbers, remarks, inactive entries | rule numbers, `description`, `disable` | MISSING | COMPLETE: `N permit ...`, `sequence N`, `remark`, `inactive`; renumbering on insert; `ip\|ipv6 access-list resequence NAME START STEP` (vp-finish: an action in configure terminal and in files, never stored) | P1 | yes | yes | yes | yes (firewall lab: resequenced list still enforced) | standard lists have no numbers; an IPv6 list cannot be named `resequence` or an abbreviation of it |
| Zone-based firewall | `firewall zone` | PARTIAL: two fixed zones from `ip nat inside`/`outside` | COMPLETE: IOS ZBFW zones, zone-pairs incl. `self`, inspect class/policy/parameter maps, intra-zone default, VRF members | P0 | yes | `show zone security`, `show zone-pair security`, `show policy-map type inspect zone-pair` | yes | yes (IPv4, IPv6, VRF) | no application inspection (`match protocol http` is a port) |
| Trust independent of NAT | separate firewall and NAT config | MISSING: `ip nat inside` always trusted | COMPLETE: a zone member is not trusted by `ip nat inside`; old configs unchanged | P0 | yes | explain | yes | yes (guest zone) | — |
| Stateful filtering | `state established/related/invalid` | PARTIAL: blanket `ct state established,related accept` before the policy | COMPLETE: replies and related accepted, invalid dropped on input, original direction re-checked by the current policy | P0 | automatic | explain | yes | yes (running connection stops on policy change) | no per-entry `ct state` match (IOS has none; use zone-pairs) |
| Default actions | `default-action` | COMPLETE: `input-policy`, `forward-policy` | COMPLETE: plus `class class-default` per zone-pair | P0 | yes | yes | yes | yes | — |
| Object groups | `firewall group address/network/port/interface/mac-group`, `domain-group` | MISSING | COMPLETE: network, service, MAC, interface groups, nesting, IPv4+IPv6, nftables sets; API for NAT and policy routing; `fqdn [v4\|v6] NAME` members resolved by the router and kept in step with DNS (TTL, 5 s to 1 h) without a ruleset reload (vp-firewall2); `object-group dynamic NAME` filled by `add-to-group NAME [timeout N]` on access-list entries (vp-firewall3) | P0 | yes | `show object-group` (addresses and TTL), `/api/object-groups/fqdn` | yes | yes (limits lab: set follows a DNS change, table not reloaded) | FQDN members only in network groups; learned members of dynamic groups are lost on a router restart (kept across reloads) |
| Matches: port ranges, ICMP type/code, TCP flags, DSCP, length, TTL/hop limit, MAC source, IPv6 extension headers | same, `ipv6 ... exthdr` | PARTIAL: ports, ICMP type, `established` | COMPLETE: plus `hbh`, `routing`, `routing-type N`, `dest-option` on IPv6 entries (vp-firewall2) | P1 | yes | yes | yes | yes (flags, TTL, extension headers with a raw-socket probe); others unit-tested | fragments not matched (P2); negation only by deny-then-permit, as IOS; extension headers keep the interface out of XDP |
| Time-based rules | `time` | MISSING | COMPLETE: `time-range` periodic and absolute | P2 | yes | `show access-lists` marks inactive | yes | yes | judged in the router's time zone at load |
| Connection limits | `connection-limit` | MISSING | COMPLETE: `parameter-map type inspect` `sessions maximum` per zone-pair class; per access-list entry `connection-limit N [per-source]` (nft `ct count`, vp-firewall2) | P2 | yes | counted per class and entry | yes | yes (limits lab: third connection refused, other source unaffected) | permit entries only; over the limit falls through to the next entry; not in NAT/PBR/QoS lists |
| Rate limits with burst | `limit rate/burst` | MISSING | COMPLETE: `police rate N [pps] burst M` per zone-pair class; per access-list entry `rate-limit N second\|minute [burst B] [per-source]` (vp-firewall2) | P1 | yes | counted per class and entry | yes | yes (limits lab: flood cut to rate+burst per source) | permit entries only; per-source sets hold 65535 sources |
| Actions: accept, drop, reject with type | `action accept/drop/reject` | PARTIAL: `firewall rule` reject; lists permit/deny | COMPLETE: zone classes `reject tcp-reset/port-unreachable/host-unreachable/no-route/admin-prohibited` | P1 | yes | yes | yes | yes (drop); reject unit-tested | lists deny silently, as IOS |
| Logging with prefixes and levels | `log`, `log-level` | PARTIAL: `log` with a fixed prefix | COMPLETE: per-entry cookie (`log WORD`), `log-input`, zone class `log`, `firewall log-level`; `ip access-list logging interval MS` rate-limits log lines, never the verdict (vp-firewall2) | P1 | yes | kernel log | yes | yes | one global interval, as IOS |
| Rule counters, show and clear | `show firewall`, `clear firewall` counters | PARTIAL: raw `nft` counters in `show firewall` | COMPLETE: per entry and per class, kept across reloads, `show access-lists`, `clear access-list counters`, `clear ipv6 access-list`, `clear zone-pair counter`, JSON API | P0 | — | yes | yes | yes | reset by a router restart |
| Reverse-path filtering | `ip source-validation strict/loose` | MISSING (rp_filter 0) | COMPLETE: `ip/ipv6 verify unicast source reachable-via rx|any allow-default`, VRF-aware | P1 | yes | nft counters | yes | IPv4 (IPv6 needs `nft_fib_ipv6`, absent in WSL2) | `allow-default` required (kernel uses the default route) |
| Bogon protection | `firewall group network-group` + rule | MISSING | COMPLETE: `firewall drop-bogons` per interface | P2 | yes | nft counters | yes | yes | fixed list |
| IPv6 neighbor discovery protected | VyOS default rules | MISSING: user rules came first | COMPLETE: NDP (hop limit 255) and MLD accepted before rules and zone-pairs | P0 | automatic | explain | yes | yes | only an inbound IPv6 access list can drop them |
| Atomic updates, no bypass by acceleration | atomic commit | PARTIAL: atomic table swap; established and offloaded flows kept running after a permit was removed | COMPLETE: offload only after the current policy, reply tuple checked; test proves the ruleset structure | P0 | — | `show firewall acceleration` | yes | yes without flowtable (WSL2 has none); flowtable needs `lab/fwaccel/vm.sh` | — |
| Packet tracer | - (VyOS has none) | MISSING | COMPLETE: `show firewall explain`, plus `over-limit`, `ext-header`, `routing-type` (vp-firewall2) | P1 | - | yes | yes | yes | NAT not evaluated; limits are a parameter (the tracer cannot know the live count) |
| VPP dataplane | — | PARTIAL: some features sent ports to the kernel | COMPLETE: zones, RPF, bogons, rules without a chain also send ports to the kernel, with the reason in `show dataplane` | P1 | — | `show dataplane` | yes | yes | — QA phase 3 (`lab/vpp/home.sh`): zones and NAT added live move the port to the kernel and WAN to LAN is dropped; before f73e368 a live change did not reach VPP. QA wave B (`lab/vpp/verify.sh services`, 79/0): `firewall` input rules (TCP and ICMP to the router) enforced on a VPP port that stays in VPP; an interface ACL added live sends every port to the kernel (reason `an interface access-group`), is enforced, and removed returns them to VPP; the router stays reachable through the mirror afterwards (fixed: the tap dropped Linux's frames after leaving kernel mode). |
| Shadowed-rule detection | - | MISSING | COMPLETE: `show firewall shadowed`, warning at load for entries an earlier entry or class always decides (vp-firewall2) | P2 | automatic | yes, `/api/firewall/shadowed` | yes (soundness test against the evaluator) | yes (limits lab) | conservative: never flags what it cannot prove (time ranges, limits, FQDN groups) |
| GeoIP | `geoip` | MISSING | PARTIAL: no database; per-country prefix lists from a URL the operator chooses (`address-list`, also a CSV table filtered by country) | P3 | yes | `show address-list` | yes | yes | [firewall.md](firewall.md#address-lists-from-urls) |
| Dynamic address groups filled by rules | `firewall group dynamic-group`, rule `add-address-to-group ... timeout` | MISSING | COMPLETE (vp-firewall3): `object-group dynamic NAME`, entry option `add-to-group NAME [timeout 1-2147483]` (nft dynamic set, `update @set`), usable in any list or zone class; `show object-group NAME` lists members with time left, `clear object-group NAME [ADDR]` | P2 | yes | `show object-group`, `/api/object-groups/dynamic` | yes | yes (limits lab: learn, block, survive a reload, clear, expire) | per-packet: XDP and the flowtable stay off for lists that use it (named in `show firewall acceleration`); `show firewall explain` treats a dynamic group as empty; members lost on a restart; 65535 addresses per family |
| Remote address groups (URL lists) | `firewall group remote-group url` | MISSING | COMPLETE: `address-list NAME` as a member of network groups; text, CSV, JSON; last good list kept on disk; shrink limit, exclusions | P3 | yes | `show address-list`, `show address-list lookup` | yes | yes | `lab/addrlist/verify.sh` |
| SYN proxy | `firewall ... synproxy` | MISSING | COMPLETE (vp-services3): access-list entry option `synproxy [mss N] [wscale N]` (VyOS semantics; IOS `ip tcp intercept` not copied), `notrack` for the entry's SYNs in the inbound list chain, nft `synproxy` in input and forward before `ct state invalid drop`, `nf_conntrack_tcp_loose` 0 while used (old value restored) | P3 | yes | counters (`synproxy ip LIST seq N`), `show access-lists` | yes | yes (VM lab, lab/firewall/vm.sh: data through the proxy v4/v6, a closed port answers with the proxy's SYN-ACK, 50 bare SYNs never reach the server, removal restores loose; the Docker firewall lab checks the fallback on a kernel without nft synproxy) | inbound access groups only, not on VRF interfaces; loose 0 is global (untracked mid-stream TCP not picked up); flowtable/XDP off for the interface; VPP: kernel mode (access group) |
| Bridge firewall | `firewall bridge` | MISSING | COMPLETE (vp-services3): IOS port ACLs: `ip access-group`/`ipv6 traffic-filter ... in` on an access or bridge-group port filter its IP frames, bridged or to the router; `mac access-list extended` (source/destination MAC with wildcard, EtherType with mask) with `mac access-group NAME in` for non-IP frames; table `bridge bgprouter` | P2 | yes | `show access-lists` (both tables' counters) | yes | yes (VM lab, lab/firewall/vm.sh: bridged IPv4/IPv6 denied per entry, ARP filtered by a MAC list, removal) | stateless (no bridge conntrack); inbound only; not on trunk ports; no limits, dynamic/FQDN groups or synproxy in port lists; needs nf_tables_bridge (absent in WSL2, present in the VM image); before, an access group on a switch port was accepted and did nothing |

Notes for firewall and security policy: the zone-based firewall follows IOS, so between
zones nothing passes without a zone-pair, and an interface in a zone cannot talk to one in
no zone. `pass` allows replies too (everything is connection-tracked). Operator guide:
[firewall.md](firewall.md). Isolation fix: with zones, IPv4 from an `ip nat outside` member to an
`ip nat inside` member passes only when destination NAT translated it (`ct status dnat`), so a
WAN host no longer reaches a port-forward target by its private address (lab/scenarios
home-zones; `TestZoneNATGuard`). IPv6 (no NAT) is left to the zone-pair policy. vp-firewall2 added per-entry limits, IPv6
extension headers, the log interval, FQDN groups and shadowed-rule detection; lab
`lab/firewall/limits.sh`, run by `lab/firewall/verify.sh`. vp-firewall3 added dynamic
object groups filled by `add-to-group` (`fw_dyngroup.go`); acceleration never fails open
with them: XDP and the flowtable stay off for any list that adds to or reads a dynamic
group, and XDP stays off on an interface where checksum-neutral NPTv6 translates (the
IPv6 list would see the outside prefix). Newly listed, not started: remote groups, SYN
proxy, bridge firewall.


## 2. NAT and connection tracking

Owner: branch `vp-nat`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| Source NAT overload on an interface (DHCP/PPPoE address) | nat source ... translation address masquerade | PARTIAL: `ip nat inside source list L interface IF overload` worked (lab-tested), nothing to inspect it with | COMPLETE | P0 | yes | yes | yes | yes | - |
| VyOS-style source NAT rules | `nat source rule N` (outbound-interface, source/destination address and port, protocol, translation address masquerade/address/range, exclude, disable) | MISSING | COMPLETE: `nat source rule N` with the same words, beside the IOS statements; no inside/outside needed | P1 | yes | `show ip nat statistics` | yes | yes (`lab/nat/verify.sh`) | Copies the VyOS command set; IPv4 only |
| Pools and ranges | translation address A-B | PARTIAL: pool with `overload` only, proxy ARP | COMPLETE: plus allocation options `persistent`, `random`, `fully-random` on `ip nat pool` (vp-firewall3); pools without `overload` (vp-finish): IOS dynamic one-to-one, one address per inside host allocated by the router (nft map + request set), released after `ip nat translation timeout` idle or by clear, misses counted, bindings kept across reloads | P1 | yes | yes (pool use, bindings, misses in statistics) | yes | yes (firewall lab; options and one-to-one in the nat lab: binding, exhaustion without leaks, release, reload) | one-to-one: first packet of a new host dropped while it is bound (~1 s delay); no vrf/route-map form; no inbound to a bound address; bindings lost on restart |
| Static one-to-one NAT | static/bidirectional rules | PARTIAL: worked (lab-tested), not shown anywhere but the raw ruleset | COMPLETE | P0 | yes | yes (listed in translations) | yes | yes | - |
| Port forwards (destination NAT) | nat destination ... translation port | PARTIAL: single ports worked (lab-tested), no counters or translations view | COMPLETE | P0 | yes | yes | yes | yes | - |
| Port-range forwards | destination port 60000-61000 | MISSING | COMPLETE: `... GPORT range LAST` | P1 | yes | yes | yes | yes | ports kept (inside port must equal outside); no offset mapping |
| Hairpin NAT | separate hairpin source+destination rules | MISSING | COMPLETE: `ip nat hairpin` | P0 | yes | yes (hairpin counters) | yes | yes | interface-address forwards hairpin any router address except the inside interface's own |
| NAT exemptions / negated matches | exclude, `!` matches | PARTIAL: deny lines of standard lists (source only) | COMPLETE: deny lines of standard and extended lists (destination, protocol, ports) | P1 | yes | yes (exempt counters) | yes | yes | - |
| Extended ACL / protocol-specific NAT | protocol, destination in source rules | MISSING: only standard lists; an extended list name silently translated nothing | COMPLETE | P1 | yes | yes | yes | yes | - |
| Object-group matches | group address-group / port-group | MISSING | COMPLETE through extended access lists (network groups as nft sets, service groups expanded) | P1 | yes | yes | yes | yes | IPv4 members only (NAT44) |
| Route-map based NAT | - | MISSING | COMPLETE: `ip nat inside source route-map NAME interface IF\|pool P [vrf V] overload`; permit entries translate, deny entries exempt; `match ip address` (any list) and `match interface` (vp-firewall2) | P2 | yes | yes (statement counters) | yes | yes (nat lab: deny entry exempts, live change) | other matches and `set` clauses rejected |
| Ordered rules | rule numbers | PARTIAL: statics first, dynamics in configuration order | PARTIAL (unchanged, documented) | P2 | yes | yes | yes | - | no explicit rule numbers (IOS has none either) |
| Multiple WAN interfaces | one rule per outbound-interface | PARTIAL: worked with one list per interface, undocumented | COMPLETE: per-egress-interface statements, documented, lab-tested | P0 | yes | yes | yes | yes | the same list cannot be used twice (IOS replaces); route-map form with `match interface` available |
| VRF-aware NAT, overlapping VRFs | - | PARTIAL: inside and outside in the same VRF work (mark); no `vrf` keyword, no zones | COMPLETE: `vrf NAME` on `ip nat inside source list ... overload` and on every `static` form; directional conntrack zones per VRF (table id) at prerouting raw, mark + ip rule (pref 990) route answers into the VRF; `show ip nat translations vrf NAME`, `clear ip nat translation vrf NAME`, `show/clear conntrack vrf NAME` | P1 | yes | yes | yes (unit + lab: same tuple from two VRFs behind one WAN) | yes (nat lab, 16 VRF checks) | outside interface of a VRF static translation must be in the global table; no hairpin for VRF statics; VRF table id must be 1-65535; IPv4 only (no NAT66 per VRF) |
| NAT66 / NPTv6 | nat66 source/destination prefix | COMPLETE (stateful prefix translation) | COMPLETE; counters, `show nat66 translations`, `clear nat66 translation *`; checksum-neutral RFC 6296 NPTv6 with `nat66 prefix ... checksum-neutral`, stateless, in a tc eBPF program (vp-firewall3) | P1 | yes | yes | yes | yes | no IPv6 port forwards; NPTv6: /64 or shorter, same length both sides, ICMPv6 error payloads not translated, packets whose adjustment word is 0xFFFF are dropped (RFC 6296), XDP acceleration off on its outside interfaces |
| NAT64 | nat64 | COMPLETE (own area docs) | COMPLETE, unchanged; excluded from `show/clear ip nat translations` | P2 | yes | yes | yes | yes (nat64 lab) | - |
| Conntrack timeouts | system conntrack timeout ... | MISSING | COMPLETE: `ip nat translation tcp-timeout\|udp-timeout\|icmp-timeout\|finrst-timeout\|syn-timeout\|timeout`, originals restored | P1 | yes | yes (`show conntrack statistics`) | yes | yes | global for all connections (Linux has one table); per-rule timeouts not offered |
| Conntrack table size | system conntrack table-size | MISSING | COMPLETE: `ip nat translation max-entries` | P1 | yes | yes | yes | - (writable only in the host netns) | hash size not set |
| Conntrack exclusions (notrack) | `system conntrack ignore` | MISSING | COMPLETE (vp-firewall3): `ip\|ipv6 conntrack exclude access-list NAME`, permit entries are not tracked (raw prerouting and output), any extended-list match, object groups | P2 | yes | `show conntrack exclude` (matches per entry), `/api/conntrack/exclude` | yes | yes (nat lab: excluded UDP leaves no entry, the rest is tracked) | untracked traffic gets no NAT and no stateful replies; limits, `add-to-group`, `mac-source` rejected |
| Show translations | show nat source/destination translations | MISSING | COMPLETE: `show ip nat translations [tcp\|udp\|icmp\|inside A\|outside A] [verbose]` | P0 | - | yes | yes | yes | - |
| NAT statistics with per-rule counters | show nat ... statistics | MISSING (only raw `show firewall`) | COMPLETE: `show ip nat statistics`, `clear ip nat statistics` | P1 | - | yes | yes | yes | counters reset when the ruleset reloads |
| Show conntrack with filters | show conntrack table ipv4 | MISSING | COMPLETE: `show conntrack [ipv4\|ipv6\|protocol\|address\|source\|destination\|port\|zone\|nat] [detail]`, `show conntrack statistics` | P1 | - | yes | yes | yes | `vrf NAME` filter selects the zone of a VRF's NAT statements; directional zones shown (`reply zone`) |
| Selective clearing | reset conntrack, reset nat translation | MISSING | COMPLETE: `clear ip nat translation *\|inside\|outside`, `clear nat66 translation *`, `clear conntrack FILTERS\|all` | P1 | - | yes | yes | yes | - |
| Conntrack API for other areas | - | MISSING (only offloaded-flow dump) | COMPLETE: foundation in `parity` (ct_msg.go, ct_linux.go) | P1 | - | - | yes (incl. kernel test) | yes | - |
| Connections survive unrelated reconfiguration | commit without flush | IMPLEMENTED BUT UNTESTED | COMPLETE: lab checks a NAT'd TCP connection through firewall, NAT and interface changes keeps its conntrack entry | P0 | - | - | - | yes | - |
| Conntrack helpers (FTP, SIP, ...) | system conntrack modules | MISSING | COMPLETE: `ip nat service ftp\|tftp\|sip\|h323\|pptp\|irc [tcp\|udp port N]`, off by default, nft `ct helper` objects (vp-firewall2) | P2 | yes | `show conntrack helpers` (connections, expectations) | yes | yes (nat lab: active FTP through NAT fails without, works with the helper) | needs the kernel helper modules (nf_conntrack_ftp, nf_nat_ftp, ...); VPP: ports go to the kernel |
| `ip nat outside source` | - | MISSING | COMPLETE | P3 | yes | yes | yes | yes | static, network, port and pool forms, per VRF, `add-route`; eBPF on the outside interfaces ([nat.md](nat.md)) |
| VPP dataplane | - | NAT puts all ports in kernel mode (named in `show dataplane`) | unchanged: new NAT features ride on the same fallback; conntrack settings apply to the kernel table | - | - | - | yes (existing) | yes | no NAT in VPP itself QA phase 3: translated to the outside address through the VPP fallback, shown in `show ip nat translations` (DP yes). QA wave B (`lab/vpp/verify.sh services`, 79/0): NAT overload and a port forward added live on VPP (reason `NAT`, previously misreported as `a WAN zone`), translated both ways, removed live (ports back in VPP, untranslated). |

Notes for nat and connection tracking: operator guide [nat.md](nat.md); lab `lab/nat/verify.sh` (75 checks). Bug found: an `ip nat inside source list` naming an extended access list compiled to nothing without an error (now translated). Route-map NAT and conntrack helpers added in vp-firewall2 (`nat_routemap.go`, `ct_helper.go`). vp-firewall3 added checksum-neutral NPTv6 (`npt.go`, `npt_linux.go`), pool allocation options (`nat_pool.go`) and conntrack exclusions (`ct_notrack.go`); lab `lab/nat/verify.sh` (117 checks). On VPP all of them ride on the existing NAT fallback (ports in kernel mode). Not done: per-rule conntrack timeouts.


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
| Rate limit | (none) | MISSING | COMPLETE: per client, IPv6 per /64 | P2 | yes | yes | yes | yes | silent drop, not lab-tested under load QA phase 3: a burst of 40 queries at rate-limit 5 got 10 answers, on VPP (DP yes). |
| EDNS(0), TCP, TC, malformed input | (pdns-recursor) | PARTIAL: no EDNS, no TC handling | COMPLETE: 1232 buffer, TC to TCP upstream, BADVERS, FORMERR, fuzz test | P0 | - | yes | yes | yes | |
| Serve stale | (pdns-recursor `serve-stale-extensions`) | MISSING | COMPLETE: `ip dns cache serve-stale` (RFC 8767), off by default | P2 | yes | yes | yes | - | |
| Live reconfiguration keeps the cache | (restarts) | MISSING: every change restarted, cache dropped | COMPLETE | P1 | - | - | yes | yes | |
| DoT / DoH upstreams | (none in 1.4) | MISSING | COMPLETE: RFC 7858/8484, certificate and SNI checked | P2 | yes | yes | yes | - | lab has no trusted CA; unit-tested with a test CA |
| DNS64 | `dns64-prefix` | MISSING | COMPLETE: per VRF, NAT64 prefix by default, PTR | P2 | yes | yes | yes | yes | |
| Private reverse zones | (pdns default) | MISSING | COMPLETE: `ip dns private-reverse-zones` | P2 | yes | - | yes | - | |
| DNSSEC | `dnssec` (`process-no-validate`, `validate`, `log-fail`) | MISSING | COMPLETE: `ip dns dnssec validate` (RFC 4033-4035, NSEC3, RFC 6840, RFC 8624 algorithms 8/10/13/14/15, RFC 9276 iteration limit), IANA root KSK-2017/2024 built in, `trust-anchor` DS/DNSKEY, `negative-trust-anchor`, per-view `dns dnssec insecure`, AD/DO/CD, EDE (RFC 8914), DNS64 per RFC 6147 5.5, `show ip dns dnssec`, `test ip dns dnssec` | P2 | yes | yes | yes | yes (BIND-signed hierarchy) | no RFC 5011 rollover; no RSA/SHA-1 or Ed448; validates through the upstreams (no recursion) |
| Blocklists | (none in 1.4; pdns-recursor RPZ) | MISSING | COMPLETE: `ip dns blocklist` (domains, hosts, adblock; from a URL or configured), `ip dns filter` per client group, VRF or view, allow lists, aliases, pause; no RPZ | P3 | yes | `show ip dns blocklist` | yes | yes | [dns.md](dns.md#blocklists), `lab/dnsblock` |
| Dynamic DNS client | `service dns dynamic` | MISSING | COMPLETE: dyndns2 HTTP and RFC 2136 + TSIG (HMAC-SHA256/512), `show ip ddns update` | P1 | yes | yes | yes | yes (HTTP) | RFC 2136 lab-tested against the unit-test server only |
| VPP dataplane | | - | COMPLETE: host service through the mirrors, no kernel-mode port needed | P1 | - | - | - | yes | QA phase 3: IPv4 and IPv6 answers on VPP ports (DP yes); a port without DHCP or RA needs `ip dns listen interface`. |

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
| Server in VRFs | `vrf` (1.5) | PARTIAL (interface VRF) | COMPLETE | P1 | yes | VRF column | yes | yes | relayed VRF path unit-tested only QA phase 3: lease from a `vrf red` network pool on a VPP port (DP yes from f73e368: network pools left their ports in VPP before). |
| In-place pool changes | commit without restart | MISSING (unit restart) | COMPLETE | P1 | - | log | yes | yes | adding/moving pools restarts the server (leases kept) |
| DHCP relay with option 82 | `service dhcp-relay` | MISSING | COMPLETE | P0 | yes | `show ip dhcp relay` | yes | yes | QA wave B (`lab/vpp/verify.sh services`, 79/0): relay on a VPP port (kernel mode, reason `DHCP relay`) to a server behind a VPP-forwarded port: lease, router option, traffic. |
| Server answers relayed requests | (built in) | MISSING (dropped) | COMPLETE | P0 | yes | yes | yes | yes | |
| DHCPv6 relay | `service dhcpv6-relay` | MISSING | COMPLETE: Interface-Id, Remote-Id (`ipv6 dhcp-relay option remote-id`), hop limit, several destinations, VRFs | P1 | yes | `show ip dhcp relay` | yes | yes (lab/dhcp/pd.sh: bgprouter server and Kea behind it) | relay ports in kernel mode on VPP (not run in the VPP lab) |
| DHCPv6 PD through the relay agent | `service dhcpv6-relay` (routes as IOS) | MISSING | COMPLETE: the agent routes prefixes seen in relayed Replies, removes them on lifetime 0, Release/Decline, expiry, stop | P1 | - | `show ipv6 dhcp relay binding` | yes | yes (lab/dhcp/pd.sh, with our server and with Kea) | routes are relearned at the next renewal after the relay restarts |
| WAN DHCPv4 client | `address dhcp` | PARTIAL (UDP socket: wrong source, rp_filter) | COMPLETE | P0 | yes | `show wan` | yes | yes | |
| Client ID, vendor class, hostname | `dhcp-options client-id`, `vendor-class-id`, `host-name` | PARTIAL (hostname) | COMPLETE | P1 | yes | - | yes | yes | |
| Default route distance | `dhcp-options default-route-distance` | MISSING (254 fixed) | COMPLETE | P1 | yes | `show wan` | yes | yes | |
| Classless static routes (121) | (built in) | MISSING | COMPLETE | P1 | yes | `show wan` | yes | yes | |
| Release on removal, T1/T2 sanity | `release` | MISSING | COMPLETE | P1 | - | - | yes | yes | lease kept at router shutdown (on purpose) |
| DHCPv6 server IA_NA | `service dhcpv6-server` | COMPLETE | COMPLETE | P1 | yes | `show ipv6 dhcp binding` | yes | yes (existing lab) | |
| DHCPv6 reservations by DUID, clear | `static-mapping ... duid` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | QA phase 3: dhclient with a DUID-LL got its reserved address (DP yes). |
| DHCPv6 IA_PD server | `prefix-delegation` | MISSING (PPPoE only) | COMPLETE: `ipv6 local pool`, `prefix-delegation pool ... lifetime`, reservations by DUID, Renew/Rebind/Release/Decline, persistent bindings, routes (`dhcp6-pd`) installed and removed with the binding, in the pool's VRF, in-place changes | P1 | yes | `show ipv6 dhcp binding`, `show ipv6 local pool`, `show ipv6 dhcp statistics`, `clear ipv6 dhcp binding PREFIX` | yes | yes (lab/dhcp/pd.sh: two downstream bgprouters, traffic through the prefixes, restart) | no sub-delegation of a WAN prefix; one prefix per IA; delegating port in kernel mode on VPP (unit-tested with the fake VPP, not in the VPP lab); VRF unit-tested only |
| DHCPv6 server for relayed messages | (built in) | MISSING | COMPLETE: pools with `link-address` (and `vrf`), IA_NA and IA_PD, nested relays | P2 | yes | `show ipv6 dhcp statistics` | yes | yes (lab/dhcp/pd.sh) | |
| DHCPv6-PD client, several LANs | `dhcpv6-options pd N interface` | COMPLETE | COMPLETE | P0 | yes | `show wan` | yes | yes | |
| PD renumbering | (built in) | PARTIAL (NoBinding looped; Ethernet stop left addresses) | COMPLETE | P0 | - | `show wan`, `show ipv6 ra` | yes | yes (Kea) | |
| RA: interval, lifetime, M/O, RDNSS, MTU, PREF64 | `service router-advert` | COMPLETE | COMPLETE | P0 | yes | `show ipv6 ra` | yes | yes | |
| RA: prefix lifetimes, off-link, no-autoconfig | `prefix ... valid-lifetime`, `no-on-link-flag`, `no-autonomous-flag` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | |
| RA: router preference, route information, DNSSL, min interval | `default-preference`, `route`, `name-server`/`dnssl`, `interval min` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | |
| RA: suppression | `no-send-advert` | MISSING | COMPLETE | P2 | yes | yes | yes | yes | no final RA with lifetime 0 |
| VPP dataplane | - | PARTIAL (server ports in kernel mode) | COMPLETE | P1 | - | `show dataplane` | yes | yes | relay ports in kernel mode; not run in the VPP lab QA phase 3: interface and network pools proven on VPP (network pools from f73e368); relay untested. QA wave B (`lab/vpp/verify.sh services`, 79/0): DHCPv4 relay proven on VPP (lease through `ip helper-address`); DHCPv6 relay still not run on VPP. |

Notes for dhcp, dhcpv6 and router advertisements:
- The lease API the DNS service uses: `GET /api/dhcp/leases` (`DHCPServer.Leases()`, `Hosts()`); the RA's own DNS addresses: `RADaemon.DNSAddrs()` and `OnDNSChange`.
- Labs: `lab/dhcp/verify.sh` (udhcpc clients, relay router, CPE), `lab/dhcp/pd-renumber.sh` (Kea), `lab/dhcp/pd.sh` (PD server and DHCPv6 relay: two downstream routers, relay hop, Kea), QA scenarios `home` and `lifecycle`.
- No DHCP failover/HA and no DDNS updates from the server (P2/P3).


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
| Port security | n.a. in VyOS | MISSING | COMPLETE | P2 | yes | yes | yes | yes | IOS `switchport port-security [maximum\|violation shutdown\|restrict\|protect\|mac-address]`, `show port-security [interface\|address]`, `clear port-security`; table `bridge bgprouter_portsec`. `lab/portsec.sh` (26 checks) runs in the VM image (`SCRIPT=portsec.sh lab/qos-vm.sh`): the WSL2 kernel has no nftables bridge family, where the router reports it and keeps running. No sticky or aging addresses, no `errdisable recovery`. VPP: switch ports stay in the kernel |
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
| BFD on static routes in VRFs | `bfd` | PARTIAL (silently ignored in VRFs) | COMPLETE | P2 | yes | yes | yes | yes | `ip route vrf NAME P NH bfd`: the session's socket is bound to the VRF device. `lab/routing.sh`: a second bgprouter in vrf red is the peer; the route follows BFD up, down, up and goes with the line. A peer address used in two VRFs at once can confuse the first packets. VPP: BFD is punted to Linux as in the default table (the VPP lab runs BFD in the default table only) |
| Local VRF route leaking by RT | `vrf ... route-target`, leak via BGP | MISSING (RTs without rd ignored) | COMPLETE | P1 | route-target, import/export map | `show ip route vrf` (`V`), `/api/vrf-leak` | yes | yes | wave B (`vp-protocols2`): leaked routes keep the source VRF's next hop and are advertised by the importing VRF's BGP with AS path, communities (standard, extended, large), MED, local-pref and origin; export/import maps see all attributes and tags; origin-VRF marker stops A→B→C re-leaks; `(vrf X)` marker in `show ip route vrf`, `show vrf leaks [VRF]`, `/api/vrf-leak/routes` (`vrfleak_bgp_test.go`, FRR checks in `lab/verify.sh` VRF blue, `lab/routing.sh`). Global table only via `nexthop-vrf` |
| Overlapping VRFs, isolation | | COMPLETE | COMPLETE | P0 | | | | yes | |
| PBR (interface) | `policy route`, `set table` | MISSING | COMPLETE | P1 | `ip policy route-map`, `ipv6 policy route-map` | `show ip[v6] policy`, `show route-map` counters | yes | yes | |
| PBR matches | `source/destination/protocol/port`, `packet-length`, `dscp` | MISSING | COMPLETE | P1 | ACLs (std/ext/IPv6, object groups, `dscp`), `match length` | | yes | yes | DSCP through the ACL `dscp` keyword (TestPBRMatchesDSCP; unit-tested only); no packet-mark match (not IOS) |
| PBR actions | `set table`, `set nexthop`, `set vrf` | MISSING | COMPLETE | P1 | next-hop (+verify-availability/track), default next-hop, interface, vrf, table | state per entry | yes | yes (next-hop, track, vrf, IPv6) | one action per entry and family; next hop must be connected |
| Local policy | `policy local-route` | MISSING | COMPLETE | P2 | `ip local policy route-map` | yes | yes | yes | sockets bound to a VRF are routed by their VRF first |
| PBR on VPP | | - | PARTIAL | P2 | | `show dataplane` | yes | - | ports with a policy are forwarded by the kernel |

Notes for static routing, VRFs and policy routing: labs `lab/routing.sh` (static,
tracking, leaking, PBR; kernel). The lab kernel (WSL2) has no `nft_fib`: PBR falls back
to the configured addresses there. Not built here: per-VRF diagnostics (diagnostics area).
Isolation fix: each VRF table gets an IPv4 and IPv6 `unreachable default` (metric 4278198272),
so a VRF without a default route no longer falls through to the main table; removed with the
VRF. On VPP the VRF's own FIB drops unmatched traffic. Checks in `lab/verify.sh` (VRF red),
`TestVRFUnreachableMsg`, `TestVRFUnreachableKernel` (root), `TestVPPVRFTableDropsUnmatched`. On real VPP (`lab/vpp/services.sh`): no traffic between VRF `red`, VRF `mgmt` and the default VRF in either direction, none to the router's default-VRF address, VPP's red table has no route to the default VRF's subnet; a port moved out of its VRF and back live.


## 7. Multi-WAN and high availability

Owner: branch `vp-wan-ha`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| Several WAN uplinks, each with a default route | `load-balancing wan interface-health` | MISSING: one WAN interface only ("only one WAN interface is supported"); failover by tracked floating statics | COMPLETE: `wan uplink NAME` with `interface`, `ip next-hop A.B.C.D\|dhcp\|interface`, `ipv6 next-hop X:X::X\|autoconfig\|interface`; several DHCP clients (`ip address dhcp` on every uplink); per-uplink tables; up to 7 | P0 | yes | `show wan uplinks [detail]`, `/api/multi-wan` | yes | yes (2 DHCP uplinks) | static and PPPoE (`interface`) uplinks unit-tested only; further DHCP clients take no classless routes or distance (DHCPv6-PD: see Multi-WAN IPv6) |
| Health monitoring bound to an uplink | `interface-health ... test ... type ping/ttl/user-defined` | PARTIAL: `ip sla` ICMP/TCP/HTTP/DNS and `track`, not tied to an uplink | COMPLETE: `track N` per uplink; probes with `source-interface` always leave through their uplink (oif rule to its table, also while down) | P0 | yes | yes | yes | yes (upstream failure with the link up) | - |
| Thresholds and hold-down | `failure-count`, `success-count` | PARTIAL: track `delay up/down`, lists with thresholds | COMPLETE: track delays and threshold lists apply to uplinks | P1 | yes | yes | yes | yes | no count-based thresholds (use delays) |
| Failover and recovery | failover mode | PARTIAL: floating static routes | COMPLETE: link, gateway (DHCP lease) and track health; `metric` orders uplinks; log `multi-wan uplink down/up` | P0 | yes | yes | yes | yes (upstream and link failure, recovery) | existing connections are not moved back |
| Weighted load balancing | `weight` | MISSING | COMPLETE: `weight`, per connection (nft numgen) or per source (`wan load-balance hash source-address`, jhash); router's own traffic: weighted multipath default | P1 | yes | shares in `show wan uplinks` | yes | yes (3:1, hashing) | - |
| Connection persistence | sticky connections (conntrack marks) | MISSING | COMPLETE: conntrack mark per connection (bits 24-26), restored on every packet; inbound connections keep their uplink | P0 | automatic | `show conntrack` mark | yes | yes (long-lived TCP through a weight change) | - |
| Per-uplink NAT and reply routing | `nat` per interface, connmark | PARTIAL: NAT per outside interface | COMPLETE: NAT per uplink interface; replies by connmark and `from ADDR` rules | P0 | yes | yes | yes | yes (no un-NATed packets) | - |
| PBR to a chosen uplink | `rule ... interface` | COMPLETE (routing area): `set ip next-hop verify-availability ... track` | COMPLETE: documented with multi-WAN | P1 | yes | yes | yes | yes (routing lab) | - |
| DHCP gateway tracking | dhcp interface default route | PARTIAL: one DHCP client | COMPLETE: tables follow lease gateway changes | P1 | yes | yes | yes | yes (gateway change) | - |
| Flush connections on failover | `flush-connections` | MISSING | COMPLETE: `flush-connections` deletes the failed uplink's connections (mark and address) | P1 | yes | count in detail | yes | yes | - |
| Multi-WAN IPv6 | IPv6 in load-balancing | MISSING | COMPLETE: per-uplink IPv6 gateways, balancing and multipath default; DHCPv6-PD on every DHCP uplink | P1 | yes | yes | yes | yes (lab/mwan: PD from two ISPs, source routing past BCP 38, deprecation and recovery on the host) | no NPTv6/NAT66 per uplink here (NAT area); DHCPv6-PD on every DHCP uplink with source routing (`ip -6 rule` 600+N/610+N) and RA deprecation of a failed uplink's LAN prefix; the DHCPv6 server's address pools follow the first uplink's prefix only; an IPv6-only (PD without DHCPv4) uplink must be the first WAN interface |
| Multi-WAN in a VRF | - | MISSING | COMPLETE: all uplinks in one VRF, rules use its table | P2 | yes | yes | yes | yes | one VRF per router. `lab/mwan/vrf.sh` (run by `lab/mwan/verify.sh`): multipath default in the VRF only, rules on the VRF table, 40 flows split 19/21, failover by probe and by link, recovery, removal. VPP: multi-WAN is refused under `dataplane vpp` (validation) |
| Multi-WAN on VPP | - | - | NOT APPLICABLE: rejected with `dataplane vpp` (conntrack marks and ip rules) | P2 | - | - | yes | - | - QA wave B (`lab/vpp/verify.sh services`, 79/0): the refusal is checked on real VPP (message names the kernel dataplane; nothing added to the running configuration). |
| VRRP IPv4/IPv6 | `high-availability vrrp group` | MISSING (unmerged `vrrp` branch) | COMPLETE: VRRPv3 (RFC 9568), IOS `vrrp N address-family ipv4\|ipv6` and the VRRPv2 one-liners, priority, timers in ms, several addresses | P0 | yes | `show vrrp [brief\|detail\|interface\|vrf]`, `/api/vrrp` | yes | yes (two-router lab) | no address owner (255), no VRRPv2 speaker, no authentication |
| Preemption and delay | `preempt`, `preempt-delay` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | - |
| Tracking with priority decrement | `track interface/script`, `health-check` | MISSING | COMPLETE: `track N decrement D` on any track object | P1 | yes | yes | yes | yes (uplink failure) | - |
| Sync groups | `sync-group` | MISSING | COMPLETE (extension): `sync-group WORD`, lowest member priority, a fault takes all members to backup | P1 | yes | yes | yes | yes | members in one VRF |
| GARP / unsolicited NA | `garp` | MISSING | COMPLETE: 3 at takeover, one with each of the first advertisements | P1 | automatic | - | yes | yes (host follows the new master) | count and interval not configurable |
| Virtual MAC | `rfc3768-compatibility` | MISSING | COMPLETE: `virtual-mac` (macvlan, alias `bgprouter:vrrp`) | P2 | yes | MAC in detail | yes | yes | interface features do not see traffic to the macvlan (documented) |
| VRRP in a VRF | VRF in vrrp | MISSING | COMPLETE | P1 | yes | `show vrrp vrf` | yes | yes (VRF lab pass) | - |
| VRRP on VPP | - | - | PARTIAL: the group's interface stays in the kernel (`show dataplane` reason `VRRP`) | P2 | - | yes | yes | yes | - QA wave B (`lab/vpp/verify.sh services`, 79/0): master on a VPP port in kernel mode, failover to a kernel-dataplane peer (VIP MAC moves), preemption back; VRRP kept through NAT moving every port. |
| Transition scripts | `transition-script` | MISSING | COMPLETE (vp-finish): through the event manager, as on IOS: `event manager applet` with `event syslog pattern "VRRP state interface=IF group=N .*state=Master"` and `action L script PATH` (extension; event in the environment, run as root, `maxrun` timeout, logged) or `cli command` actions | P2 | yes | `show event manager policy registered`, `show event manager history events` | yes | yes (vrrp lab: r2's script runs once when it takes over; track event on r1) | no dedicated per-group `notify` command (VyOS's `transition-script` is a pattern on the `VRRP state` log line); scripts must be absolute paths |
| Conntrack synchronisation | `service conntrack-sync` (conntrackd FT-FW) | MISSING | COMPLETE (in process, no conntrackd): `redundancy` / `conntrack sync interface IF [peer A]`, `key` (HMAC-SHA256), `group`, `port`, `resync-interval`, `purge-timeout`, `mark-mask`, `ignore`; ctnetlink events, UDP unicast or multicast, sequence numbers, bulk on start/loss/overflow/periodic, external cache committed before the VRRP takeover with NAT bindings, zones (VRFs), masked marks, TCP state with per-connection be-liberal | P1 | yes | `show conntrack sync [statistics\|cache]`, `clear conntrack sync`, `/api/conntrack/sync` | unit (codec, random input, engine with fake kernel) + lab | yes (`lab/ha`: TCP and UDP through NAT and zones survive planned and `kill -9` failovers, same outside port, global and VRF) | no expectations, helpers' sequence adjustment or labels; connections opened in the last milliseconds before a crash are lost; two routers per link |
| Split-brain detection | (keepalived logs) | MISSING | COMPLETE: VRRP (another master keeps advertising) and over the sync link (peer master too); log, counter, `show vrrp`/`show redundancy` flag | P2 | automatic | yes | yes | yes (one-way VRRP loss) | no automatic action |
| Startup and recovery delay | `vrrp ... startup-delay` | MISSING | COMPLETE: `vrrp delay minimum N reload M` under the interface (IOS) | P2 | yes | reason in `show vrrp` | yes | yes (`lab/ha`: reload delay after a restart) | - |
| Route and IP SLA tracking for VRRP | `track`, `health-check` | COMPLETE (tracking with decrement) | COMPLETE: `track N ip route ...`/`ip sla` objects through the tracker; the sync link can be tracked as an interface | P1 | yes | yes | yes | yes | - |
| HA summary | `show vrrp`, `show conntrack-sync` | MISSING | COMPLETE: `show redundancy` (groups, sync groups, delays, sync state, last transitions), `/api/redundancy` | P2 | - | yes | yes | yes | - |

Notes for multi-wan and high availability: labs `lab/mwan/verify.sh` (40 checks) and
`lab/vrrp/verify.sh` (77 checks, global table and VRF), `lab/ha/verify.sh` (conntrack sync, see
[ha.md](ha.md)). Packet and connection marks use
bits 24-26 (mask `0x07000000`); ip rules 601-647; routing tables 1000301-1000307; nftables
table `inet bgprouter_mwan`.


## 8. VPN and tunnels

Owner: branch `vp-tunnels`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| GRE over IPv4: key, TTL, MTU, interface source | `tunnel X encapsulation gre`, `parameters ip key/ttl`, `source-interface` | COMPLETE | COMPLETE | P0 | yes | yes | yes | yes | Before: no show command beyond `show interfaces`; now `show tunnel`. VPP carries it (`lab/vpp`). `lab/gre.sh` rerun |
| GRE over IPv6 | `encapsulation ip6gre` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | `tunnel mode gre ipv6`. VPP: kernel, its source port in kernel mode (VPP's API could carry it; not done) |
| IPv4 in IPv4 | `encapsulation ipip` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | `tunnel mode ipip`; Linux `ipip` pinned to mode ipip. VPP: kernel |
| 6in4 (SIT), tunnel brokers | `encapsulation sit` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | `tunnel mode ipv6ip`; `sit` pinned to mode ip6ip. 6rd: below. VPP: kernel |
| IPv4/IPv6 over IPv6 | `encapsulation ip6ip6`, `ipip6` | MISSING | COMPLETE | P2 | yes | yes | yes | yes | `tunnel mode ipv6` (one `ip6tnl mode any` carries both). VPP: kernel |
| Ethernet over GRE | `encapsulation gretap`, `ip6gretap` | MISSING | COMPLETE | P2 | yes | yes | yes | kernel | Wave B: `tunnel mode ethernet gre ipv4\|ipv6`, a bridge port (VLAN-aware bridges carry VLANs across, `lab/tunnels2/l2.sh`). VPP: kernel, named reason |
| ERSPAN | `encapsulation erspan`, `ip6erspan` | MISSING | DEFERRED | P3 | - | - | - | - |  |
| Multipoint GRE with NHRP (DMVPN) | `protocols nhrp` | MISSING | COMPLETE | P2 | yes | yes | yes | kernel | Wave B: `tunnel mode gre multipoint`, `ip nhrp` (network-id, authentication, holdtime, nhs, map, redirect, shortcut), phases 1-3, `show dmvpn`, `show ip nhrp`, `clear ip nhrp` ([dmvpn.md](dmvpn.md)). Interop with FRR 10.2.1 nhrpd verified both ways (`lab/tunnels2/frr-interop.sh`). No `tunnel protection` on GRE yet: unencrypted, or over a WireGuard underlay. IPv4 only; no multicast replication, so no OSPF over mGRE; no NAT extension, purge, `registration no-unique`. VPP: kernel |
| 6rd | `6rd-prefix`, `6rd-relay_prefix` | MISSING | COMPLETE | P3 | yes | yes | yes | kernel | `tunnel mode ipv6ip 6rd`, also from DHCP option 212 ([tunnels.md](tunnels.md#6rd)) |
| 6to4, ISATAP | - | MISSING | DEFERRED | P3 | - | - | - | - |  |
| Tunnel key | `parameters ip key` | COMPLETE | COMPLETE | P1 | yes | yes | yes | yes | GRE over IPv4 and IPv6; refused for other modes |
| Outer TTL / hop limit | `parameters ip ttl`, `ipv6 hoplimit` | PARTIAL | COMPLETE | P1 | yes | yes | yes | yes | Before: GRE over IPv4 only. Refused on a tunnel VPP carries (VPP sends with TTL 254) |
| Outer TOS / traffic class | `parameters ip tos`, `ipv6 tclass` | MISSING | COMPLETE | P2 | yes | yes | yes | yes | `tunnel tos <0-254>`, even values (Linux reads bit 0 as inherit); on the wire checked with tcpdump. Refused on a tunnel VPP carries. No "inherit" |
| Path MTU discovery / DF | `parameters ip no-pmtu-discovery`, `ignore-df` | MISSING | COMPLETE | P2 | yes | yes | yes | yes | `no tunnel path-mtu-discovery` (IPv4 transport, without `tunnel ttl`). Default stays Linux's (DF set), unlike IOS. No `ignore-df` |
| IPv6 encapsulation limit, flow label | `parameters ipv6 encaplimit`, `flowlabel` | MISSING | MISSING | P3 | - | - | - | - | Linux defaults (limit 4, flow label 0) |
| Underlay (transport) VRF | `vrf` of the source interface | PARTIAL | COMPLETE | P1 | yes | yes | yes | yes | `tunnel vrf`; before: GRE only (`lab/vrf-access.sh`); now every mode, `ipip` over a VRF verified in `lab/tunnels.sh` |
| Overlay VRF | `interfaces tunnel X vrf` | COMPLETE | COMPLETE | P1 | yes | yes | yes | partial | `vrf forwarding` on the tunnel, same code path for every mode; traffic verified for GRE (`lab/vrf-access.sh`), not for the new modes |
| Tunnel source as interface, IPv6 | `source-interface` | PARTIAL | COMPLETE | P1 | yes | yes | yes | yes | Before: IPv4 only. Uses the address in the configuration (not DHCP/SLAAC) |
| TCP MSS clamping per interface | `interfaces X ip adjust-mss`, `ipv6 adjust-mss` | PARTIAL | COMPLETE | P1 | yes | yes | yes | yes | `ip/ipv6 tcp adjust-mss N` on any interface, both directions, counters in `show tunnel`. Before: only the global `firewall mss-clamp` (to path MTU). No per-interface `clamp-mss-to-pmtu`. VPP: port in kernel mode |
| Tunnel status | `show interfaces tunnel` | PARTIAL | COMPLETE | P1 | - | yes | yes | yes | `show tunnel`, `GET /api/tunnels`: mode, endpoints, options, device state, dataplane |
| GRE keepalives | none (IOS `keepalive`) | MISSING | COMPLETE | P2 | yes | yes | yes | kernel | Wave B: `keepalive [P [R]]` on `tunnel mode gre ip`, IOS packet format; line protocol down after R misses, so routes through it are withdrawn; counters in `show tunnel` and `show interfaces TunnelN` |
| Tunnel destination by host name | `remote` (FQDN) | MISSING | COMPLETE | P2 | yes | yes | yes | kernel | Wave B: `tunnel destination HOSTNAME`, resolved every minute, the device follows the address |
| Tunnel `shutdown` | `disable` | PARTIAL | COMPLETE | P2 | yes | yes | yes | yes | Wave B: every tunnel type including VXLAN/GENEVE; the monitor never brings a shut tunnel up |
| WireGuard interfaces: keys, peers, preshared keys, allowed IPs, endpoint, keepalive, listen port, MTU | `interfaces wireguard` | COMPLETE | COMPLETE | P0 | yes | yes | yes | yes | Unchanged; verified by `lab/wireguard.sh` (not rerun in this work) |
| WireGuard peer endpoint by host name | `peer X address` (host name) | MISSING | DEFERRED | P2 | - | - | - | - | IP:port only; needs periodic re-resolution |
| WireGuard fwmark | `fwmark` | MISSING | DEFERRED | P3 | - | - | - | - | Mark bits are allocated by the coordinator. The router sets its own mark for an underlay VRF (next row); a free-form mark is still not offered |
| WireGuard over an underlay in a VRF (plain and mesh) | `vrf` on the uplink (VyOS has no underlay VRF for WireGuard) | MISSING | COMPLETE: `wireguard vrf NAME`, mesh `vrf NAME`; device fwmark + ip rule 970 + `udp_l3mdev_accept`; VPP peers take the VRF's table | P1 | yes | `show wireguard`, `show wireguard mesh paths` | yes | yes (`lab/wg-vrf.sh`, `UNDERLAY=1 lab/wgmesh/verify.sh`; VPP by unit test only) | beyond VyOS |
| WireGuard mesh with BGP discovery | none (beyond VyOS) | COMPLETE | COMPLETE | P2 | yes | yes | yes | yes | Unchanged |
| VXLAN with static peers or multicast, outside EVPN | `interfaces vxlan` | MISSING | COMPLETE | P2 | yes | yes | yes | kernel | Wave B: `interface vxlanN` with `vxlan vni`, `source`, `ingress-replication` (all-zero FDB), `mcast-group`, `udp-port`, `vrf`, `ttl`, `tos`, MTU, bridge membership; EVPN VNIs and L3VNIs refused. A peer change rebuilds the device. VPP: kernel |
| GENEVE | `interfaces geneve` | MISSING | COMPLETE | P3 | yes | yes | yes | kernel | Wave B: `interface geneveN` with `geneve vni`, `destination`, `udp-port`, `ttl`, `tos`; bridge port. VPP: kernel |
| L2TPv3 (static) | `interfaces l2tpv3` | MISSING | COMPLETE | P3 | yes | yes | yes | kernel | Static and signalled, over IP, not UDP ([l2vpn.md](l2vpn.md#l2tpv3-pseudowires)) |
| L2TP remote access | `vpn l2tp remote-access` | MISSING | PARTIAL | P3 | yes | yes | yes | kernel | [l2tp.md](l2tp.md): IPsec with IKEv2 only (VyOS: IKEv1), local users, no RADIUS |
| IPsec site-to-site | `vpn ipsec` | MISSING | PARTIAL | P0 | yes | yes | yes | kernel | [ipsec.md](ipsec.md): IKEv2, route-based tunnels, pre-shared keys and certificates, NAT traversal, VRFs; verified against strongSwan (`lab/ipsec/run.sh`). Missing: IKEv1, policy-based tunnels, transport mode for GRE/DMVPN, remote access (EAP), CRL. VPP: kernel |
| OpenVPN | `interfaces openvpn` | MISSING | NOT APPLICABLE | P0 | - | - | - | - | Separate project, out of this scope |

Notes for vpn and tunnels: every new mode is a kernel device with the alias `bgprouter:gre`
in the existing per-tunnel unit (`gre TunnelN`), so the JSON key stays `gre` (with `mode`).
Under `dataplane vpp` only GRE over IPv4 is forwarded by VPP; the other modes and MSS
clamping put the source port in kernel mode. Wave B (branch `vp-tunnels2`) added `ethernet gre`,
VXLAN, GENEVE, keepalives, host-name destinations and DMVPN in the same unit; the
`layer2` unit moved after the tunnel units so bridges can take them as ports. Fixed on the way: cp1252 en dashes in
`docs/configuration.md` (invalid UTF-8).


## 9. Quality of service

Owner: branch `vp-qos`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| Egress shaper with classes: guaranteed rate and ceiling | `qos policy shaper`, `class N bandwidth/ceiling` | MISSING | COMPLETE | P0 | yes | yes | yes | yes | IOS MQC: `policy-map`, `bandwidth [percent\|remaining percent]`, `shape average`; HTB tree, root `4242:`. `lab/qos.sh`: TCP through a 4 Mbit/s shaper measures 3.83 Mbit/s of payload |
| Simple interface shaper (home WAN) | `rate-control`, shaper `default` class | MISSING | COMPLETE | P0 | yes | yes | yes | yes | `class class-default` + `shape average` + `fair-queue`, two lines of policy |
| Hierarchical shaping | shaper classes inside a parent rate, `shaper-hfsc` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | `service-policy CHILD` under a shaped class, two levels. HTB, not HFSC |
| Priority / low-latency class | `priority-queue`, shaper class `priority` | MISSING | COMPLETE | P0 | yes | yes | yes | yes | `priority KBPS\|percent N [burst]`, capped at its rate. Lab: EF pings 0 ms average while best effort queues ~480 ms behind a bulk flow |
| fq_codel | `fq-codel`, `queue-type fq-codel` | MISSING | COMPLETE | P0 | yes | yes | yes | yes | `fair-queue`. Lab: a sparse flow stays at 2-3 ms under load |
| CAKE | `qos policy cake` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | `fair-queue cake` (extension); a lone shaped class-default becomes one cake root. WSL2 has no `sch_cake` (the failure is reported, checked in `lab/qos.sh`); `lab/qos-vm.sh` runs the lab in the VM image: 3 Mbit/s cake carries 2.98 Mbit/s, two flows get 1.49/1.49 Mbit/s, a sparse flow keeps 2 ms RTT under load. VPP: QoS ports stay in the kernel |
| Fair queue (SFQ) | `fair-queue` | MISSING | PARTIAL | P2 | yes | yes | yes | yes | IOS's `fair-queue` is fq_codel here; no SFQ |
| Drop-tail / queue length | `drop-tail`, `queue-limit` | MISSING | COMPLETE | P2 | yes | yes | yes | yes | `queue-limit N packets` (pfifo); the lab's priority test runs over a 1000-packet FIFO |
| Random early detection | `random-detect` | MISSING | COMPLETE | P2 | yes | yes | yes | yes | `random-detect`: adaptive RED with hard drop; no per-DSCP WRED profiles. Lab: TCP through a 4 Mbit/s class with RED, 30-42 early drops counted by tc; `show policy-map interface` prints random/tail drops |
| Weighted round robin | `round-robin` (DRR) | MISSING | PARTIAL | P3 | yes | yes | yes | yes | Weighted sharing through `bandwidth remaining percent` (HTB); no DRR quantum per class |
| Policing on input | `limiter`, `qos interface X ingress` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | `police cir BPS [bc] conform-action/exceed-action` in an input policy (nftables `limit rate over`). Lab: 1 Mbit/s policer holds TCP at 1.07 Mbit/s over 8 s, drops counted. nftables' bucket adds one second at the CIR to `bc` |
| Policing on output | shaper class `ceiling` with drop | MISSING | COMPLETE | P1 | yes | yes | yes | yes | Same chains as input, in postrouting. Lab: a 1 Mbit/s output policer on wan holds TCP at 1.01 Mbit/s with drops, other traffic unpoliced |
| DSCP marking | `set-dscp` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | `set dscp`, `set precedence`, `set-dscp-transmit` actions; IPv4 marking checked at the far end in the lab, IPv6 unit-tested |
| Match DSCP / precedence | `match ip dscp` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | Up to 8 values, names or numbers, `match not`; IPv4 and IPv6 |
| Match addresses, ports, protocol, TCP flags | `match ip source/destination address/port`, `protocol`, `tcp` | MISSING | COMPLETE | P1 | yes | yes | yes | yes | `match access-group` with IPv4 and IPv6 extended lists (lab: ports 5002/5003); no address object groups, MAC or time ranges in QoS lists |
| Match packet length, IP version | `max-length`, `ip`/`ipv6` | MISSING | COMPLETE | P3 | yes | yes | yes | yes | `match packet length min/max`, `match protocol ip\|ipv6`. Lab: small and large pings and IPv4/IPv6 probes, marking counted at the far end |
| Match input interface, firewall mark, VLAN, 802.1p | `match interface`, `mark`, `vif`, `ether` | MISSING | MISSING | P3 | - | - | - | - | Marks would need bits 28-31 from the coordinator |
| Ingress shaping (IFB) | `qos interface X ingress` with a shaper via IFB | MISSING | DEFERRED | P2 | - | - | - | - | Shape downloads on the LAN interface's output instead |
| HFSC, network emulator | `shaper-hfsc`, `network-emulator` | MISSING | DEFERRED | P3 | - | - | - | - |  |
| Two-rate policer | none (IOS `pir`, `violate-action`) | MISSING | MISSING | P3 | - | - | - | - |  |
| Per-class counters | `show qos`, `show queueing` | MISSING | COMPLETE | P1 | - | yes | yes | yes | `show policy-map interface [IF]`: classified packets, policer verdicts, HTB rate/ceiling/drops/overlimits/sent; `GET /api/qos`. Lab checks VOICE and policer counters |
| Removal, ownership, recreated devices | (VyOS re-applies on commit) | MISSING | COMPLETE | P1 | - | yes | yes | yes | Only `4242:` roots are removed (foreign qdisc kept, lab); a keeper rebuilds queues on a recreated or late device within 10 s (lab) |
| VPP dataplane | - | - | PARTIAL | P2 | yes | yes | yes | no | A port with a `service-policy` is a kernel port (`service-policy (QoS)` in `show dataplane`); VPP's policer is not programmed |

Notes for quality of service: there was no QoS before (only TCP MSS clamping and the zone
firewall's `police rate`, which are other areas). Classification, policing and marking are
one nftables table (`inet bgprouter_qos`); the output queues are an HTB tree built with
`tc` whose leaves are selected through `meta priority`, so no tc filters and no packet
marks are used (bits 28-31 stay free). Design and limits in [qos.md](qos.md).


## 10. System management and services

Owner: branch `vp-system`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| Host name, domain | `system host-name`, `domain-name` | PARTIAL: in the configuration and prompts only, the kernel host name was never set | COMPLETE: kernel and `/etc/hostname`, restored on removal; domain from `ip domain name` | P0 | yes | yes | yes | - | |
| Time zone | `system time-zone` | MISSING | COMPLETE: `clock timezone NAME` or fixed offset, `/etc/localtime` from the embedded zone database, used by logs and `show clock` | P0 | yes | yes | yes | - | no `clock summer-time` (use a zone name) |
| NTP client | `service ntp server` (chrony) | MISSING: nothing set the clock | COMPLETE: Go client, several servers, selection with falseticker rejection, prefer, iburst, poll range, slew/step discipline, kernel sync status | P0 | yes | yes | yes | - | SNTP-grade discipline (no frequency estimation of its own), no peering, broadcast, NTS |
| NTP in a VRF, source, authentication | `vrf`, `source-address`, (no auth in 1.4) | MISSING | COMPLETE: `ntp server vrf`, `ntp source`/`source`, MD5/SHA-1/SHA-256 keys, `ntp authenticate`, `trusted-key` | P1 | yes | yes | yes | - | |
| NTP server for clients | `service ntp allow-client` | MISSING | COMPLETE: `ntp access-group serve-only`, `ntp master`, rate limit per client, firewall entry | P2 | yes | yes | yes | - | |
| Router's own DNS resolution | `system name-server` | MISSING: `/etc/resolv.conf` unmanaged (the VM shipped the build container's) | COMPLETE: `ip domain lookup` manages resolv.conf (local forwarder, configured or WAN-learned servers, search list) and `ip host` in `/etc/hosts` | P0 | yes | - | yes | - | |
| Management VRF | `vrf bind-to-all`, `service ssh vrf` | MISSING | COMPLETE: `ip ssh server vrf` (sshd `ListenAddress ... rdomain`), web UI (`ip http vrf`), NTP, syslog, SNMP traps and RADIUS/TACACS+ groups (`ip vrf forwarding`, `ip radius\|tacacs source-interface`) per VRF | P1 | yes | yes | yes | - QA wave B (`lab/vpp/verify.sh services`, 79/0): `ip ssh server vrf mgmt` added live with the VRF's port forwarded by VPP: SSH through it works, none through the default VRF (fixed: SSH users could not reach the API socket on VPP, and SSH accounts could not be created on Debian/Ubuntu). | no `vrf bind-to-all` equivalent (each service names its VRF) |
| Access classes for SSH and web | `service ssh access-control`, firewall | MISSING | COMPLETE: `line vty` `access-class`/`ipv6 access-class`, `ip http access-class [ipv6]`, nftables table `inet bgprouter_mgmt` plus a check in the web server | P0 | yes | yes (nft counters) | yes | yes | not lab-tested on VPP: there SSH and web traffic reach the kernel through the punt path, where the nft input hook sees it QA phase 3: web `ip http access-class` proven on a VPP port; SSH access-class not lab-tested. QA wave B (`lab/vpp/verify.sh services`, 79/0): `line vty` access-class enforced for SSH on a VPP-forwarded port, default VRF and VRF `mgmt` (permitted and refused source each). |
| Local users, hashed passwords | `system login user` | PARTIAL: one web user; a second `username secret` replaced the first | COMPLETE: several web users, `$6$` hashes, redacted in exports | P0 | yes | - | yes | - | |
| Privilege levels (admin / operator) | `level admin/operator` (removed in 1.4) | MISSING | COMPLETE: privilege 1-15 for web and SSH users; below 15 the API is read only, CLI prompt `>` and `configure` refused; local root stays 15; per-command authorisation through TACACS+ | P1 | yes | yes (`/api/system/session`) | yes | - | two effective levels (read only, full) besides TACACS+ command authorisation |
| RADIUS and TACACS+ (AAA) | `system login radius`, `system login tacacs` | MISSING | COMPLETE: `aaa new-model`, `radius server`, `tacacs server`, `aaa group server`, method lists for login authentication, exec and command authorisation, exec and command accounting, ordered fallback only when no server answers, `max-fail` lockout; web UI logins and SSH users' CLI sessions; Message-Authenticator required (BlastRADIUS) | P1 | yes | yes (`show aaa servers`) | yes | - | SSH password logins stay local (no PAM in the image): AAA applies to the web UI login and to everything after an SSH login; no RADIUS challenge, no TACACS+ single-connection; lab/aaa |
| Sessions | `show login`, `reset ...` | MISSING | COMPLETE: `show users`, `clear line vty\|con\|http N`, `clear users NAME` for CLI and web sessions; `line vty` `session-limit N` caps concurrent SSH CLI sessions (wave B `vp-system2`; root on the API socket and the console are never refused) | P2 | yes | yes | yes | - | |
| Session timeout | `service ssh client-keepalive-interval`, login timeout | MISSING | COMPLETE: `line vty`/`line console` `exec-timeout` in the CLI | P1 | yes | - | - | - | applies to the CLI, not to an SSH shell outside it |
| Banners | `system login banner pre-login/post-login` | MISSING | COMPLETE: `banner motd/login/exec` (`/etc/motd`, sshd `Banner`, CLI start) | P2 | yes | - | yes | - | |
| SSH server | `service ssh` | COMPLETE: OS sshd | COMPLETE (unchanged; login banner and user privilege added) | P0 | yes | yes | yes | - | |
| Remote syslog | `system syslog host` | MISSING | COMPLETE: UDP and TCP (RFC 5424, RFC 6587 framing), VRF, source interface, facility, trap level, queue with drop counter ; TLS (RFC 5425, `transport tls [port N] [ca-file PATH]`, certificate and host name checked; wave B `vp-system2`) | P0 | yes | yes | yes | lab/system (UDP and TLS) | mutual TLS with `trustpoint NAME` (vp-pki, lab/pki.sh) |
| Per-subsystem log levels | (`system syslog global facility`) | PARTIAL: one global `-debug` | COMPLETE: `logging level SUBSYSTEM LEVEL`, console and buffer levels | P1 | yes | yes | yes | - | |
| Persistent logging with rotation | journald, logrotate | PARTIAL: OpenRC log file, never rotated | COMPLETE: `logging persistent` with size and file size | P1 | yes | yes | yes | - | the OpenRC output file of the VM is rotated only when the service starts (over 1 MiB) |
| show / clear logging | `show log`, `delete log` | PARTIAL: buffer only | COMPLETE: destinations and counters, buffer, persistent files, `clear logging` | P1 | - | yes | yes | - | |
| Uptime, CPU, memory, disk | `show system uptime/cpu/memory/storage` | PARTIAL: daemon uptime in `show version` | COMPLETE: system uptime, `show processes cpu [sorted]`, `show processes memory`, `show file systems` | P1 | - | yes | yes | - | |
| Hardware, temperatures | `show hardware`, `show system sensors` | MISSING | COMPLETE: `show platform`, `show inventory`, `show environment [temperature]` from DMI, sysfs and hwmon | P2 | - | yes | yes | - | virtual machines expose no sensors |
| Login policy | `system login max-login-session`, (PAM `faillock`) | PARTIAL: fixed web UI blocking after failures | COMPLETE (wave B `vp-system2`): `login block-for S attempts N within S` for web UI logins, `security passwords min-length N` for new web and SSH secrets, `show login` with blocked sources | P1 | yes | `show login` | unit + lab/system | - | SSH password logins are sshd's (`MaxAuthTries`), not covered by block-for; the API socket is never blocked |
| Hardware watchdog | `system watchdog` (1.5) | MISSING | COMPLETE (wave B `vp-system2`): `watchdog [device PATH] [timeout 5-3600]` keeps `/dev/watchdog` alive only while the RIB and BGP locks can be taken; magic close on removal; `show watchdog` | P2 | yes | `show watchdog` | unit (fake device) | - | not lab-tested on a real device (a host `/dev/watchdog` would reset the test machine); health covers the RIB and BGP only |
| Task scheduler | `system task-scheduler task` | MISSING | COMPLETE (wave B `vp-system2`): IOS `kron policy-list` (`cli` exec commands) and `kron occurrence NAME in [[DD:]HH:]MM \| at HH:MM [DAY] recurring\|oneshot`; `show kron schedule [detail]` | P2 | yes | yes | unit + lab/system | - | exec commands only (no `configure`); oneshot runs again after a daemon restart; times in the configured time zone |
| Log time stamps | (none) | PARTIAL: fixed RFC 3339 | COMPLETE (wave B `vp-system2`): `service timestamps log\|debug datetime [msec] [localtime] [show-timezone] [year] \| uptime` | P3 | yes | `show logging` | unit | - | RFC 5424 syslog keeps its own time format |
| Reboot, scheduled reload | `reboot`, `reboot at/in`, `reboot cancel` | PARTIAL: `reload` now | COMPLETE: `reload in/at/cancel`, `show reload`, warnings, kept across a daemon restart, warns during a confirmed-commit trial | P1 | - | yes | yes | - | needs the VM or installed image; no `poweroff` command |
| TFTP server | `service tftp-server` | MISSING | COMPLETE (vp-firewall3): IOS `tftp-server PATH [alias NAME] [ACL]`, read-only, octet and netascii, `blksize`, `tsize`, `timeout` options, IPv4 and IPv6, access list per file, firewall entry | P2 | yes | `show tftp-server`, `/api/tftp-server` | yes (live transfers) | yes (nat lab, busybox client) | default VRF only; files are named one by one (VyOS publishes a directory); write requests refused |
| PPPoE server (access concentrator) | `service pppoe-server` | MISSING | COMPLETE (vp-pki; the server itself existed before the sweep): `pppoe server IF LOCAL FIRST COUNT\|pool NAME [ipv6 POOL [pd PD LEN]] [vrf NAME]` on rp-pppoe `pppoe-server -k` with pppd per session (no new daemon); `username NAME password` written into a marked block of chap-secrets and pap-secrets (0600, operator lines kept, redacted, live), `ip local pool` ranges, `pppoe server IF ppp authentication chap\|pap\|chap pap\|pap chap`, `ppp timeout idle\|absolute`, `sessions per-mac limit`, `ac name`, `service name`; client `ppp chap password`; IPv4 pool, IPv6 /64 per session, DHCPv6-PD, VRF, session MTU from the port | P2 | yes | `show pppoe`, `show pppoe server sessions`, `clear pppoe session all\|device\|username`, `/api/pppoe/sessions` | yes | yes (lab/pppoe-server.sh with bgprouter clients as subscribers; lab/verify-pppoe.sh, lab/mtu.sh, lab/vrf-access.sh); VPP: kernel-mode port (unit-tested) | no RADIUS (pppd's radius plugin, Alpine `ppp-radius`, is not in the images: adding it is a package and a radiusclient configuration, decision pending); PAP not lab-tested (the bgprouter client refuses PAP); one concentrator per interface; no per-session shaping; a Go concentrator on AF_PPPOX was not written |
| IPoE server | `service ipoe-server` | MISSING | MISSING | P3 | | | | | not started |
| UDP broadcast relay | `service broadcast-relay` | MISSING | COMPLETE (vp-services3): IOS `ip forward-protocol udp PORT\|NAME` with the existing `ip helper-address` list: broadcasts (limited or the subnet's) to a listed port go to each helper with the client's source address and port, TTL-1; a helper that is another subnet's broadcast re-broadcasts there (VyOS semantics); own re-broadcasts recognised (no loops); input-policy drop opens the ports | P2 | yes | `show ip forward-protocol`, `/api/ip/forward-protocol` | yes | yes (lab/udp-forward.sh: re-broadcast with client source, server answer reaches the client, unlisted port not forwarded, no loop, live removal) | IPv4 only; no port is forwarded by default (IOS forwards six); VPP: helper interfaces in kernel mode; VRF helpers unit-tested only |
| Web proxy | `service webproxy` (Squid) | MISSING | MISSING | P3 | | | | | out of scope for the router binary |
| Intrusion detection | `service suricata` | MISSING | MISSING | P3 | | | | | out of scope (external package) |
| TLS tunnel (stunnel) | `service stunnel` | MISSING | MISSING | P3 | | | | | not started |
| Console server | `service console-server` | MISSING | MISSING | P3 | | | | | not started |
| Configuration sync between routers | `service config-sync` | MISSING | MISSING | P2 | | | | | not started |
| Kernel sysctls | `system sysctl parameter` | MISSING | COMPLETE (vp-services3): `sysctl NAME VALUE` (extension), dotted or slashed names, multi-field values, originals saved in /run and restored on removal (also across a daemon restart), parameters the router manages refused naming their owner | P2 | yes | `show sysctl`, `/api/system/sysctl` | yes | yes (lab/system.sh: set, show, restore on removal) | per-device parameters of devices created later start from `conf.default`; VPP-forwarded traffic unaffected |
| System proxy for router downloads | `system proxy` | MISSING | MISSING | P3 | | | | | not started (upgrades and archive use direct connections) |
| Serial console settings | `system console device ... speed` | MISSING | MISSING | P3 | | | | | not started; the VM images fix the console |
| LCD display | `system lcd` | MISSING | MISSING | P3 | | | | | specialist hardware |
| Containers | `container name ...` (Podman) | MISSING | MISSING | P3 | | | | | out of scope |
| PKI store | `pki ca/certificate` | MISSING | COMPLETE (vp-pki): IOS `crypto pki trustpoint` (`enrollment selfsigned\|terminal\|trustpoint ISSUER` local CA, `subject-name`, `subject-alt-name`, `validity`, `rsakeypair`/`eckeypair`), certificates in the configuration as `crypto pki certificate chain` (hex, IOS layout), RSA/EC keys only in the key store (0600, never in the configuration); `crypto pki enroll` (self-signed, local CA, or PKCS#10 CSR), `crypto pki import NAME pem\|ca terminal\|url`, `authenticate`, `export`, `crypto key generate rsa\|ec`, `import pem`, `zeroize`; users: `ip http secure-trustpoint` (renewal served without restart), `logging host ... transport tls trustpoint` (mutual TLS); expired certificates refused on import and use, expiry warnings at 30 days and daily | P2 | yes | `show crypto pki certificates [NAME]`, `show crypto pki trustpoints`, `show crypto key mypubkey [rsa\|ec]`, `/api/pki/...` | yes | yes (lab/pki.sh: curl --cacert, CSR flow, mutual-TLS syslog receiver) | no CRL/OCSP, no SCEP/EST/ACME, one local CA level, encrypted PEM keys refused, BGP/RPKI/WireGuard mesh do not use trustpoints |
| Reverse proxy / load balancer | `load-balancing haproxy` | MISSING | MISSING | P3 | | | | | out of scope |

Notes for system management and services:

- Everything is in the router binary; no OS package was added. The VM image needs none
  (zone data is embedded, sshd was already there).
- Behaviour that changed for existing configurations: `hostname` now sets the system
  host name (the IOS meaning). Everything else is off until configured.
- Not done: `clock summer-time`. Done in wave B (`vp-system2`): TLS syslog, watchdog, kron,
  login policy, session limit, log time stamps. Done in wave B (`vp-aaa`): sshd in a VRF,
  AAA (RADIUS/TACACS+) with per-command authorisation, see [aaa.md](aaa.md).


## 11. Configuration management and recovery

Owner: branch `vp-config`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| Candidate configuration and commit | `configure`, `commit`, `discard`, `exit discard` | PARTIAL: `service commit-mode` with commit, commit check, show configuration, discard, abort; a commit posted the whole candidate and silently undid another session's change | COMPLETE: plus commit comment, commit confirmed, conflict detection by base hash with the lines entered again on top, `service commit-mode` takes effect in the session it is typed in, `?` help in piped sessions | P0 | yes | yes | yes | lab/cfgmgmt, scenario D | Commit mode is CLI only; the web UI posts whole configurations |
| Compare configurations | `compare`, `compare N M`, `show \| compare` | PARTIAL: `show configuration` in commit mode only | COMPLETE: `show archive config differences [A [B]]` over running, startup, revisions and files; `show configuration commit changes ID`; `show configuration rollback changes`; `GET /api/config/diff`; contextual IOS diff, secrets hidden | P1 | - | yes | yes | - |  |
| Validate without applying | `commit` dry run, `compare` | PARTIAL: `commit check`, `POST /api/config?plan=1` | COMPLETE: plus `POST /api/config/validate`, `configure replace ... list` shows the change first | P1 | - | yes | yes | - |  |
| Commit comments | `commit comment` | MISSING | COMPLETE: `commit comment TEXT`, `commit confirmed ... comment TEXT`, `?comment=` on the API; shown in `show archive` and the commit list | P1 | yes | yes | yes | lab/cfgmgmt |  |
| Commit history | `show system commit` | MISSING | COMPLETE: every change is a revision with ID, time, user, session, source, comment, saved flag and content hash; `show archive`, `show configuration commit list [detail]`, `GET /api/config/archive[/{id}]` | P0 | - | yes | yes | lab/cfgmgmt | The user name is what the CLI reports; socket permissions are the access control |
| Revision archive on disk, configurable maximum | `system config-management commit-revisions N` | MISSING (only `<config>.bak` on save) | COMPLETE: `archive` / `path` / `maximum <1-1000>` (default 100, next to the configuration); atomic files with a verified hash, survive restarts and upgrades; saved, running and trial revisions are never pruned | P0 | yes | yes | yes | lab/cfgmgmt (survives reboot) | |
| Remote archive | `system config-management commit-archive location` | MISSING | COMPLETE (wave B `vp-system2`): `archive` `path scp://\|sftp://\|http://\|https://...` (`$h`, `$t`) `[vrf NAME] [include-secrets]`, `write-memory`, `time-period N`, exec `archive config`; redacted unless asked; status in `show archive` | P1 | yes | `show archive` | unit + lab/system (HTTP PUT, scp) | - | no FTP/TFTP; scp/sftp use root's SSH keys (no password); one remote URL |
| Rollback | `rollback N`, `rollback-soft` | MISSING | COMPLETE: `rollback configuration last N` / `to ID`, applied incrementally through the reconciler (only what differs is touched), recorded as a revision | P0 | - | yes | yes | lab/cfgmgmt (kernel state equals a fresh start) |  |
| Commit confirm | `commit-confirm [minutes]`, `confirm` | MISSING | COMPLETE: `commit confirmed [SECONDS \| minutes N]`, `configure terminal revert timer N`, `configure replace ... time N`, `configure confirm`, `configure revert now\|timer N`, `?confirm=` on the API; the timer runs in the daemon (survives the session); a restart during the trial boots the saved configuration and says so (marker file); trials cannot be saved | P0 | yes | yes | yes | lab/cfgmgmt: web UI lock-out by `input-policy drop` rolled back; scenario D | VyOS reboots to roll back; here the rollback is a live change |
| Locking and concurrent sessions | configuration sessions | MISSING: last writer wins, silently | COMPLETE: session registry (`show configuration sessions`), `configure terminal lock`, `configuration mode exclusive`, `show configuration lock`, `clear configuration lock` (holder is told), lock released when the session's connection drops; base-hash conflict detection for every CLI change | P1 | yes | yes | yes | lab/cfgmgmt | The web UI and API do not take the lock or send a base unless they choose to |
| Save | `save` | PARTIAL: `write memory`, `.bak`; no fsync | COMPLETE: atomic write with fsync of file and directory, mode 0600, `.bak`; marks the revision saved; refused during a trial | P0 | - | yes | yes | scenario D, lab/cfgmgmt |  |
| Load, merge, replace, import, export | `load`, `merge`, `save FILE` | PARTIAL: web UI raw editor and `POST /api/config` (whole configuration) | COMPLETE: `configure replace SOURCE [list] [force] [time N]`, `copy FILE running-config` (merge), `copy running-config FILE`, `copy startup-config FILE`, `copy FILE startup-config`, `copy startup-config running-config`, `GET /api/config/export`, `POST /api/config/replace`; IOS text or JSON | P0 | - | yes | yes | lab/cfgmgmt, scenario D | Files are local paths on the router; no scp/http/tftp URLs; merge is CLI only |
| Automatic backup on every commit | commit-revisions | MISSING | COMPLETE: every change is archived before and after (checkpoint) | P1 | - | yes | yes | lab/cfgmgmt |  |
| Crash-safe persistence | - | PARTIAL: rename without fsync | COMPLETE: every write (startup, `.bak`, revisions, marker, copies) is temp file, fsync, rename, directory fsync | P0 | - | - | yes | scenario D, lab/cfgmgmt |  |
| Startup recovery | boot config fallback | MISSING: a saved configuration that did not load stopped the daemon | COMPLETE: falls back to the newest saved revision, then `.bak`, then any revision; logs `STARTUP CONFIGURATION FAILED TO LOAD`, keeps `<config>.failed`, warns in `show archive` and `/api/system`; an empty file is handled the same way | P0 | - | yes | yes | lab/cfgmgmt, scenario D |  |
| Factory reset | `load /opt/vyatta/etc/config.boot.default` | MISSING | COMPLETE: `erase startup-config`, `write erase` (asks; refused during a trial; the erased configuration is archived) | P2 | - | - | yes | lab/cfgmgmt | Takes effect at the next restart, as on IOS |
| Secret redaction | `show configuration` hides secrets, `commands \| strip-private` | PARTIAL: only the web password | COMPLETE: BGP/LDP passwords, TCP-AO, OSPF/OSPFv3/IS-IS keys and the web hash shown as `********` in show, API, diffs and exports; posting the hidden text back keeps the secrets; `more system:running-config` and `?secrets=1` only on the local socket | P0 | - | yes | yes | lab/cfgmgmt | SSH user hashes stay visible, as IOS `secret 9` |
| Configuration migration | config migration scripts | PARTIAL: no policy, no test | COMPLETE: policy in config-management.md; `TestOlderConfigurationsStillLoad` over `testdata/config-compat/` | P1 | - | - | yes | - | One release's configurations so far |
| Render coverage and equivalence tests | - | MISSING | COMPLETE: `TestEveryConfigFieldIsRendered` (from the source), `TestIncrementalChangesEqualAFreshStart` (all units), kernel state compared in lab/cfgmgmt | P1 | - | - | yes | lab/cfgmgmt | The render test is a necessary condition (field names), not a proof |

Notes for configuration management and recovery: the commands follow IOS (`archive`,
`configure replace`, `configure confirm`, `configure terminal lock|revert timer`) and IOS XR
(`commit confirmed`, `commit comment`, `rollback configuration`, `show configuration commit
list`). A confirmed change is rolled back live by the daemon rather than by a reboot as on
VyOS. See [config-management.md](config-management.md).


## 12. Operational commands and diagnostics

Owner: branch `vp-diag`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| ping, VRF-aware, IOS options | `ping HOST [vrf] [count] [size] [interface] [ttl] [tos] [do-not-fragment] ...` | PARTIAL (CLI shelled out to iputils/busybox `ping`, output parsed by regex; `ip vrf exec`; no ttl/tos/interval/data, no IPv6 link-local zone, no extended ping) | COMPLETE: in the daemon over ICMP sockets bound to the VRF; source address or interface; size, repeat, timeout, interval, df-bit, ttl, tos, data; extended (interactive) ping; Ctrl-C | P0 | exec | `ping` | unit + lab | kernel and VPP (own traffic) | IOS `sweep` and `validate` not done |
| traceroute | `traceroute HOST [vrf] ...` | PARTIAL (shell-out, destination only, no VRF) | COMPLETE: UDP (IOS) or ICMP probes, probe count, ttl range, port, timeout, numeric, VRF, source; IOS marks | P0 | exec | `traceroute` | unit + lab | both | TCP probes |
| mtr | `mtr HOST` | MISSING | COMPLETE (extension `mtr`): rounds of ICMP echo per hop, loss/last/avg/best/worst/stdev, multiple addresses per hop | P1 | exec | `mtr` | unit + lab | both | report mode only (no live screen) |
| TCP connect test | `telnet HOST PORT`, `monitor ... ` | MISSING | COMPLETE (extension `test tcp`): connect time, banner, refused/timeout/unreachable, VRF, source | P1 | exec | `test tcp` | unit + lab | both | |
| Route lookup with the kernel's decision | `show ip route A.B.C.D`, `ip route get` | PARTIAL (`show ip route A.B.C.D`: RIB only) | COMPLETE: `show ip[v6] cef [vrf] A [exact-route SRC] [input-interface IF] [detail]` (RTM_GETROUTE, fib-match, RIB comparison) | P0 | - | `show ip cef` | unit + lab | kernel table (VPP mirrors it) | PBR marks are set in nftables before the lookup, so its effect is not shown (pointer to `show ip policy`) |
| Open ports / sockets per VRF | `show system connections`? (`ss`) | MISSING | COMPLETE: `show control-plane host open-ports [vrf]` via sock_diag, VRF/device, process | P1 | - | yes | unit + lab | both | |
| Packet capture | `monitor traffic interface X [filter]`, `tcpdump` | MISSING (no tcpdump in the image) | COMPLETE: IOS XE `monitor capture` points: interfaces/direction, filter, limits, start/stop/clear/delete, decoded buffer and hex dump, pcap export and API download | P1 | exec | `show monitor capture` | unit + lab | kernel; on VPP ports only punted traffic | filter is our own language (no or/not); filtering in the daemon (no kernel BPF), so costly on busy links; no live display |
| Debug per subsystem | `monitor log`, `set system ... debug` | MISSING (only the `-debug` flag for everything) | COMPLETE: `debug ip bgp\|ip ospf\|ipv6 ospf\|isis\|mpls ldp\|ip pim\|ip dhcp server\|domain\|spanning-tree\|lldp\|all`, `undebug`, `show debugging`; runtime overlay on the system area's `logging level` | P1 | runtime | `show debugging`, `show logging` | unit + lab | n/a | only topics whose components log at debug level; BGP got state/UPDATE debug lines; no `terminal monitor` streaming |
| Support bundle | `generate tech-support archive` | PARTIAL (`show tech-support` printed 11 shows, with the running configuration) | COMPLETE: `show tech-support archive [FILE]`: redacted config (IOS+JSON), 22 show commands, kernel state, logs, keeps 5 | P0 | - | yes | unit + lab | both | |
| MAC address lookup | `show bridge X mac` | PARTIAL (table by VLAN/interface) | COMPLETE: `show mac address-table address H.H.H` | P2 | - | yes | unit | kernel | |
| Live interface rates | `monitor interfaces` | PARTIAL (rates in `show interfaces counters`, interfaces area) | unchanged | P2 | - | - | - | - | no refreshing screen |
| Logs | `show log`, `monitor log` | system area (`show logging`) | reused; debug output goes there | - | | | | | |

Notes for operational commands and diagnostics: ping/traceroute/mtr/test tcp, capture, debug and
the archive answer only on the local API socket and need privilege 15 (captured packets too);
the web UI cannot run them. Concurrency is capped (16 probes, 8 capture points, 64 MB per
capture). Guide: [diagnostics.md](diagnostics.md).


## 13. Monitoring and telemetry

Owner: branch `vp-monitoring`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| SNMP agent v1/v2c, communities with ACLs | `service snmp community X authorization ro`, `network` | MISSING | COMPLETE: in-process agent (own BER codec), `snmp-server community NAME ro [ipv6 ACL] [ACL]`, get/getnext/getbulk, IPv4 and IPv6 listeners, `snmp-server vrf` | P0 | `snmp-server` | `show snmp` | unit + lab (net-snmp client) | kernel and VPP (VPP port counters read from `vppctl show interface`) | read-only: SET answers noAccess; no views |
| SNMPv3 USM | `service snmp v3 user/group` | MISSING | COMPLETE: `snmp-server group NAME v3 noauth\|auth\|priv [access ACL]`, `snmp-server user NAME GROUP v3 auth md5\|sha PW [priv aes 128 PW]` (RFC 3414 keys, RFC 3826 AES-128), discovery, time window, usmStats reports, persisted engine boots, `snmp-server engineID local`; HMAC-SHA-2 auth `sha-224\|sha-256\|sha-384\|sha-512` (RFC 7860, wave B `vp-system2`) | P0 | yes | `show snmp`, `show snmp engineID` | unit (RFC 3414 vectors) + lab | both | no DES or AES-192/256 privacy; no views or contexts |
| MIBs | IF-MIB, IP-MIB, BGP4-MIB, HOST-RESOURCES, UCD (net-snmp) | MISSING | COMPLETE for SNMPv2-MIB system, IF-MIB ifTable/ifXTable (HC counters, alias, last change), IP-MIB ipAddrTable and forwarding counters, inetCidrRouteNumber, BGP4-MIB bgpPeerTable, OSPF-MIB neighbours, HOST-RESOURCES and UCD memory/load, SNMP and USM counters | P0 | - | walk | unit + lab | both | BGP4-MIB IPv4 global peers only; no OSPFv3/IS-IS MIBs; no ipCidrRouteTable rows |
| Notifications | `service snmp trap-target` | MISSING | COMPLETE: `snmp-server host A traps version 2c COMM\|3 LEVEL USER [udp-port]` (VRF), `enable traps snmp linkdown linkup coldstart authentication`, `enable traps bgp` (bgpEstablished/BackwardTransition), `trap-source`; wave B `vp-system2`: `snmp-server host A informs ...` with `snmp-server inform retries N timeout S` (v3 informs discover the receiver's engine), `enable traps vrrp` (VRRPv3-MIB vrrpv3NewMaster) | P1 | yes | `show snmp` | unit + lab (snmptrapd, v2c and v3 traps and informs) | both | no v1 traps; BGP traps for IPv4 global peers, polled every second |
| Location, contact | `service snmp location/contact` | MISSING | COMPLETE: `snmp-server location`, `snmp-server contact` | P1 | yes | walk | unit | - | |
| Flow export (NetFlow v9, IPFIX) | `system flow-accounting` (pmacct, NetFlow v5/v9/IPFIX, sFlow) | MISSING | COMPLETE: Flexible NetFlow `flow record` (match/collect fields, predefined `netflow ipv4\|ipv6 original-input`), `flow exporter` (destination, VRF, source, transport udp, export-protocol netflow-v9\|ipfix, template timeout, dscp), `flow monitor` (record, exporters, active timeout), `ip\|ipv6 flow monitor NAME input\|output`; fed by conntrack events with interface marks in ct labels | P0 | yes | `show flow monitor [NAME] [cache]`, `show flow exporter [statistics]`, `show flow interface` | unit + lab (own collector, v9 and IPFIX) | kernel; VPP ports forced to kernel mode (`vppPortModes`) | flows are connections, not packet samples: no sampling, no inactive timeout, last = conntrack removal; no NetFlow v5 (sFlow has its own row); at most 64 monitored interfaces; connections older than the monitor are not labelled |
| Prometheus metrics | `service monitoring prometheus` (node/frr exporters) | PARTIAL (`/metrics` for the WireGuard mesh only) | COMPLETE: `ip http metrics` serves `/metrics` (and `/api/metrics`) on the web listener with its logins, privilege and access class: interfaces, BGP, OSPF, IS-IS, RIB, conntrack, DHCP leases, resources, file systems, SNMP and flow counters | P1 | yes | HTTP | unit + lab | both (VPP port counters) | no histograms; no push (telegraf/influx) |
| Interface statistics | `show interfaces counters` | COMPLETE (interfaces area) | reused by SNMP and metrics | - | | | | | |
| LLDP | `service lldp` | COMPLETE | unchanged | - | | | | | LLDP-MIB not exported |
| Event handlers | `service event-handler` | MISSING | COMPLETE (vp-finish): IOS EEM applets: `event syslog pattern "RE" [occurs N] [period S]`, `event track N state up\|down\|any`, `event none` (`event manager run NAME`), `maxrun`; actions `cli command` (one session, configuration included, as IOS), `syslog msg`, `wait`, `script PATH` (extension), IOS variables `$_syslog_msg`, `$_track_state`, ... | P2 | yes | `show event manager policy registered`, `show event manager history events [detail]`, `/api/event-manager` | yes (triggers, occurs/period, maxrun cancel, skip while running, variables) | yes (vrrp lab: syslog and track events run a script) | one event per applet; no SNMP/timer/interface-counter events, no `if`/`set` actions or Tcl policies; log lines below info are not seen; runs are not queued |
| sFlow | `system sflow` | MISSING | COMPLETE | P2 | yes | yes | yes | yes | sFlow v5 agent, NX-OS `sflow collector-ip A [vrf V]`, `collector-port`, `sampling-rate`, `counter-poll-interval`, `max-sampled-size`, `max-datagram-size`, `agent-ip`, `data-source interface`; `show sflow`. Sampling by a cBPF filter on a packet socket per data source (no psample needed). `lab/sflow.sh` (15 checks): tcpdump decodes the datagrams, 400 packets at 1:10 give 18-42 samples, frame length and ifIndex right, egress and other ports not sampled, collector moved into a VRF live, removal. Ingress sampling only, one collector, output ifIndex 0. VPP: data sources forced to kernel mode |
| Telegraf / InfluxDB / Zabbix agent | `service monitoring telegraf/zabbix-agent` | MISSING | MISSING | P3 | | | | | Prometheus scrape covers it; no third-party daemons |

Notes for monitoring and telemetry: SNMP, flow export and metrics are off unless configured,
and the SNMP port is opened in the firewall on non-WAN interfaces (`firewall_allow.go`); the community and group ACLs filter sources.
Communities, v3 passwords and trap communities are redacted in archives and diffs. Flow export
needs `nf_conntrack` with labels and ctnetlink events; it turns on `nf_conntrack_acct` while
running and restores it. Guide: [monitoring.md](monitoring.md).


## 14. Routing protocol quality of life

Owner: branch `vp-protocols`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| BGP peer groups, dynamic neighbors | `peer-group`, `listen range` | COMPLETE | COMPLETE | P1 | `neighbor X peer-group`, `bgp listen range` | `show bgp summary` | yes | yes (FRR) | |
| BGP address-family activation | `address-family ... neighbor X activate`, `parameters default no-ipv4-unicast` | PARTIAL: a neighbor without `activate` lines was active in IPv4 and IPv6 unicast, so its last `no neighbor X activate` came back and an IPv6 neighbor could not leave a family | COMPLETE: per-family activated/deactivated/inherited state for neighbors, peer groups (members override, dynamic neighbors inherit) and VRF neighbors; `bgp default ipv4-unicast` (on, as IOS); `no neighbor X activate` kept; session reset only on a family change, with its log line; older configurations converted to explicit states that negotiate the same families (`TestBGPAFOldConfigurationsNegotiateTheSame`) | P1 | `bgp default ipv4-unicast`, `[no] neighbor X activate` | `show ip bgp neighbors` (configured/negotiated), `show bgp all summary` | unit + live + lab (FRR: IPv6-only and VPN-only sessions) | n/a (control plane) | a hand-written configuration without the `bgp default` line is read with the old rule (documented); `no bgp default ipv4-unicast` does not touch neighbors already shown with `activate` |
| `remote-as internal/external`, `local-as no-prepend replace-as`, `allowas-in`, `as-override`, `remove-private-as` | same | COMPLETE | COMPLETE | P1 | yes | neighbors | yes | yes (FRR) | |
| Maximum prefix with warning-only / restart | `maximum-prefix` | COMPLETE | COMPLETE | P1 | yes | neighbors | yes | yes | |
| `default-originate route-map`, conditional advertisement | `default-originate`, `advertise-map exist/non-exist-map` | COMPLETE | COMPLETE | P1 | yes | | yes | yes (lab/condadv) | |
| Multipath, `as-path multipath-relax`, aggregates `summary-only`/`as-set` | `maximum-paths`, `bestpath`, `aggregate-address` | COMPLETE | COMPLETE | P1 | yes | yes | yes | yes | |
| `network`/`redistribute ... route-map` into BGP | same | COMPLETE | COMPLETE | P0 | yes | | yes | yes | the route-map now sees the RIB protocol and tag |
| Redistribution into OSPF/OSPFv3 with metric, metric-type, route-map | `redistribute X metric/metric-type/route-map` | MISSING (fixed E2/20, no filter) | COMPLETE | P1 | `redistribute P [metric N] [metric-type 1\|2] [route-map M]` | `show ip ospf database` | yes | yes (FRR sees E1, tag 77) | OSPFv3 LSAs carry no route tag; IS-IS has no redistribute route-map (P2) |
| Default origination into OSPF/OSPFv3 | `default-information originate [always] [metric] [metric-type] [route-map]` | MISSING (NSSA type 7 only) | COMPLETE | P0 | yes | `show ip ospf` line | yes | yes (FRR E1 default, OSPFv3 ::/0) | not flooded into NSSAs (use `area N nssa default-information-originate`) |
| OSPF `network ... area` statements | `area N network` | MISSING (per-interface `ip ospf area` only) | COMPLETE | P1 | `network A W area X`, `network P/M area X` | `show ip ospf interface` | yes | yes (FRR learns 10.95.0.0/24, PIM RPF over it) | one address per interface; default VRF only; 2 s rescan |
| Interface settings do not enable OSPF | `interface X cost` without `area` | MISSING (`ip ospf cost`, `ip ospf bfd` put the interface in the default area) | COMPLETE | P1 | `ip ospf 1 area`, `network` or `passive-interface` enables; settings alone wait (JSON `inactive`) | `show running-config` | yes | - | bare `passive-interface X` still enables, as before |
| Interface completion for `bgp flowspec interface`, route-map `match interface` | Tab | MISSING | COMPLETE | P2 | - | - | yes | - | |
| `passive-interface default` | `passive-interface default` | MISSING | COMPLETE | P1 | `passive-interface default`, `no passive-interface IF\|ADDR` | `show ip ospf interface` | yes | yes (lab) | `no passive-interface` takes a name (or, OSPFv2, the address) |
| `max-metric router-lsa [on-startup]` | `max-metric router-lsa` | MISSING | COMPLETE | P2 | yes, OSPFv2 and OSPFv3 (wave B 2) | `show ip ospf`, `show ipv6 ospf` line | yes (incl. on-startup expiry, OSPFv3 three-router lab) | - | no `wait-for-bgp`; OSPFv3 uses the metric, not the R-bit |
| Administrative distance | `distance bgp`, `distance ospf` | MISSING | COMPLETE | P2 | `distance bgp E I L` (global and, wave B 2, in `address-family ipv4\|ipv6 vrf`), OSPF `distance N`, `distance ospf intra-area\|inter-area\|external N` (v2 and v3) | `show ip route` | yes | yes (eBGP at 21; lab/ospfauth: intra-area 90, external 150) | VPN routes imported into a VRF keep 20/200; one VRF distance for both families |
| Route-map `match source-protocol`, `match tag`, `set tag`, `set metric-type`, `continue` | same | MISSING (`on-match` only) | COMPLETE | P1 | yes | `show route-map` | yes | yes (tag 77 in FRR) | `set tag` acts on OSPF redistribution only; `continue` is shown as `on-match` |
| `set metric +/-`, `set as-path prepend last-as` | same | COMPLETE | COMPLETE | P2 | yes | | yes | - | |
| `show ip bgp regexp / community / longer-prefixes` | `show ip bgp regexp`, `community` | MISSING | COMPLETE | P1 | - | yes | yes | yes (regexp in lab) | `prefix-list`/`route-map`/`filter-list` filters added in wave B 2 |
| Neighbor routes, received/advertised routes, soft clear | `show ip bgp neighbors X ...`, `clear ip bgp X soft in/out` | COMPLETE | COMPLETE | P0 | - | yes | yes | yes | |
| OSPF point-to-multipoint and non-broadcast networks (RFC 2328) | `ip ospf network point-to-multipoint [non-broadcast]`, `non-broadcast`, `area neighbor` | MISSING (broadcast and point-to-point only; other network types were not rejected) | COMPLETE | P3 | interface `ip ospf network point-to-multipoint [non-broadcast]\|non-broadcast`; `router ospf` `neighbor A.B.C.D [priority N] [poll-interval N]`; all live | `show ip ospf interface` (type), `show ip ospf neighbor` (configured neighbors not heard: `Down`) | unit + in-memory labs (multicast p2mp, p2mp non-broadcast, NBMA DR election, hello targets) | yes: lab/protocols4 vs FRR 10.2.1 (all three types, both directions) | OSPFv2 only, not OSPFv3; NBMA and p2mp non-broadcast need every neighbor configured (no discovery); `ip ospf network` types are validated now |
| BGP peer templates | `template peer-session`, `template peer-policy`, `inherit peer-session\|peer-policy` | MISSING | COMPLETE | P3 | `template peer-session\|peer-policy NAME` ... `exit-peer-session\|policy`, `inherit peer-session NAME`, `inherit peer-policy NAME SEQ`, `neighbor X inherit peer-session\|peer-policy NAME`; live: a policy template change re-applies policy without a reset, a session template change resets only the sessions whose effective settings changed | `show ip bgp template peer-session\|peer-policy [NAME]`, `show ip bgp neighbors` (`Inherits from template`) | unit (inheritance, overrides, loops, depth, validation, live changes, CLI) | yes: lab/protocols4 (timers and route-map from templates, live changes) | a neighbor uses either a peer group or templates, not both; at most 7 levels of `inherit` |
| BGP long-lived graceful restart (RFC 9494) | `bgp long-lived-graceful-restart stale-time` | MISSING | COMPLETE | P2 | `bgp long-lived-graceful-restart stale-time 1-16777215` (needs `bgp graceful-restart`); live | `show ip bgp neighbors` (`Long-lived graceful restart:`, `Long-lived stale routes kept:`), `llgr-stale` community in `show ip bgp PREFIX` | unit (capability codec, GR then LLGR phase, LLGR without GR, End-of-RIB, NO_LLGR, export only to LLGR peers, best-path demotion) | yes: lab/protocols4 vs FRR 10.2.1 (both directions, kernel route kept, LLGR_STALE seen downstream) | the same stale time for every family; as restarting speaker the forwarding (F) bit follows the GR families |
| LDP session protection (RFC 7552 style targeted hellos) | `mpls ldp session protection` | MISSING | COMPLETE | P2 | `mpls ldp session protection [for ACL] [duration N\|infinite]`; live | `show mpls ldp neighbor` (`LDP Session Protection:`) | unit + in-memory LDP lab (targeted adjacency kept after the link adjacency is lost, expiry, ACL) | control plane only: LDP needs kernel MPLS, absent in Docker; forwarding unchanged, so no QEMU run | the ACL is a standard access list over the peer's LDP router ID |
| Graceful shutdown | `bgp graceful-shutdown`, GSHUT community | PARTIAL (received GSHUT lowers local-pref) | COMPLETE | P2 | `bgp graceful-shutdown` | `show ip bgp PREFIX`, `advertised-routes` | unit + live | yes (FRR sees `graceful-shutdown`) | all instances at once (as FRR); no per-neighbor form |
| BGP graceful restart, restarting speaker | `bgp graceful-restart`, `graceful-restart select-defer-time`, `restart-time`, `stalepath-time` | PARTIAL: helper only; a stop removed the routes and sent a Cease (planned restart lost 11% of pings) | COMPLETE: a planned stop (`SIGTERM`, `rc-service bgprouter restart`, full-restart changes) keeps the kernel BGP routes (main and VRF tables) and closes without a NOTIFICATION; R and F bits after the restart, End-of-RIB deferred until the neighbors' (or `select-defer-time`), then a sweep of the kernel routes not learned again; RFC 8538 N bit and Hard Reset; helper fixed to keep every listed family and honour the F bit; crash restarts treated the same | P1 | `bgp graceful-restart select-defer-time N` | `show ip bgp neighbors` (`Graceful restart:`), stale paths in `show ip bgp PREFIX` | yes | yes: lab/gr vs FRR 10.2.1 (0% loss of 300 pings each over IPv4, IPv6 and a VRF across planned and crash restarts), lab/scenarios restart.sh (0%) | OSPF/OSPFv3 restarting side: next row; no IS-IS GR; VPP: forwarding state not preserved (VPP restarts with the daemon), so no F bit; long-lived GR: see its own row |
| Neighbor shutdown with message | `shutdown message` | PARTIAL (`neighbor X shutdown`) | COMPLETE | P3 | `neighbor X shutdown message TEXT` (RFC 8203/9003, 255 bytes) | `show ip bgp neighbors` (`Last reset: Cease (subcode 2): "TEXT"`) | unit + live | yes (lab/ospfauth: FRR receives ours, we show FRR's) | |
| OSPF/OSPFv3 graceful restart, restarting side and strict helper | `protocols ospf graceful-restart [grace-period]`, `graceful-restart helper strict-lsa-checking` | PARTIAL: helper only; a restart rewrote the OSPF routes and the neighbors dropped the adjacency | COMPLETE: `nsf ietf [restart-interval N]` / `graceful-restart [grace-period\|restart-interval N]` (OSPFv2 RFC 3623, OSPFv3 RFC 5187): grace LSAs before a planned stop, kernel OSPF routes kept, re-formed adjacencies without originating or SPF, DR taken from the neighbors, exit on re-formed adjacencies, inconsistency or grace expiry, then a sweep; BGP's sweep waits for it; helper: `strict-lsa-checking`, the helped neighbor's hellos no longer reset it or the DR; fixed link-local LSA requests | P1 | yes | `show ip ospf`, `show ipv6 ospf` | unit (codec, marker, sweep, in-memory restarts p2p and broadcast DR, strict helper, grace expiry) | yes: lab/gr/igp.sh vs FRR 10.2.1, both directions, 0% loss of 300 pings per family | no unplanned (crash) restart; IS-IS GR (RFC 8706) not implemented: FRR isisd has neither side; VPP restarts with the daemon |
| OSPF stub, NSSA, totally stubby, area range, authentication, per-interface cost/priority/network | `area`, `interface` | COMPLETE | COMPLETE | P0 | yes | yes | yes | yes (FRR) | `auto-cost reference-bandwidth` added in wave B; HMAC-SHA key chains for OSPFv2 added in wave B 2 (MD5 only, P2) |
| IS-IS levels, metric style, overload, default-information, authentication | `protocols isis` | COMPLETE | COMPLETE | P1 | yes | yes | yes | yes (FRR) | redistribute metric/route-map added in wave B |
| BFD per protocol with profiles | `bfd profile`, `neighbor X bfd profile` | COMPLETE | COMPLETE | P1 | yes | `show bfd peers` | yes | yes | |
| Local VRF leaks in the importing VRF's BGP | `import vrf` / RT import | MISSING (not advertised) | COMPLETE | P1 | (automatic, as on IOS) | `show ip route vrf` (`(vrf X)`), `show vrf leaks`, `show bgp vrf X` (`NH@VRF`) | unit + lab (FRR sees AS path, community, large community, origin) | yes (kernel; VPP through the same RIB) | every leaked route is offered to the importing VRF's BGP, with the source's BGP attributes when it has them (MED = metric, origin incomplete otherwise); a leaked path competes by normal best-path rules, so a shorter leaked AS path can win over a local one |
| VRF leak attributes and maps | `route-map` on `import vrf` | PARTIAL (maps saw prefix and metric only) | COMPLETE | P1 | `export map`, `import map` in `vrf definition` | `show vrf leaks` | `TestVRFLeakMaps` | n/a | `set` actions apply to the BGP copy; the RIB copy takes metric (MED) and tag |
| OSPF/OSPFv3 auto-cost | `auto-cost reference-bandwidth` | MISSING | COMPLETE | P2 | `auto-cost reference-bandwidth MBPS` | `show ip ospf interface` (cost) | unit + in-memory lab | yes (FRR sees cost 20/110) | speed read from sysfs when the interface starts or the process is reconfigured; a renegotiated link speed is not followed; unknown speed counts as 10 Mbit/s |
| IS-IS redistribution metric and route-map | `redistribute X metric N route-map M` | MISSING (fixed metric) | COMPLETE | P2 | `redistribute P [metric N] [route-map M]` | `show isis database` | unit + lab (FRR sees metric 510) | yes | per-level redistribution added in wave B 2; was: no per-level redistribution, no `level-1`/`level-2` keyword |
| OSPF area filter-list | `area X filter-list prefix NAME in/out` | MISSING | COMPLETE | P2 | `area ID filter-list prefix NAME in\|out` | `show running-config` | unit + in-memory ABR lab + FRR lab (summary removed and restored) | yes | OSPFv2 only; type 3 only; the no-form needs the dotted area ID as shown in running-config |
| BGP best-path reason | `show ip bgp PREFIX` (FRR "bestpath reason") | MISSING | COMPLETE | P3 | - | `show ip bgp PREFIX` (`best (AS Path)`) | unit + lab | n/a | reason against the next best usable path |
| `neighbor X filter-list N in\|out`, `show ip bgp filter-list\|prefix-list\|route-map WORD` | `filter-list`, FRR show filters | MISSING | COMPLETE | P2 | `neighbor X filter-list N in\|out` (peer groups too), applied by soft reset, no session reset | `show ip bgp filter-list\|prefix-list\|route-map WORD`, `show bgp ipv4\|ipv6 unicast ...`, `/api/bgp/rib/filtered` | unit | yes (lab/ospfauth: AS 65002 route dropped and restored without reset) | the show route-map applies sets to a copy |
| SPF and LSA throttling | `timers throttle spf/lsa`, `timers lsa min-arrival` | MISSING (SPF on a 1 s tick) | COMPLETE | P2 | `timers throttle spf S H M`, `timers throttle lsa S H M`, `timers lsa arrival MS` (OSPFv2 and OSPFv3), live | `show ip ospf`, `show ipv6 ospf` (schedule, runs, last duration) | unit (back-off) + in-memory labs | yes (lab/ospfauth: 40 FRR changes, few SPF runs) | SPF is still started from the one-second tick when no throttle is set |
| OSPFv2 HMAC-SHA (RFC 5709) with key chains | `authentication ... hmac-sha` | MISSING (MD5 only) | COMPLETE | P2 | `key chain NAME / key N / key-string / cryptographic-algorithm md5\|hmac-sha-1\|-256\|-384\|-512 / send-lifetime / accept-lifetime`, `ip ospf authentication key-chain NAME`; keys redacted | `show key chain [WORD]`, `show ip ospf interface` (key in use) | unit (FRR packets as vectors) | yes (lab/ospfauth: SHA-256 with FRR, rollover without adjacency loss) | the FRR image signs SHA-256 only (no OpenSSL), so SHA-1/384/512 are checked against vectors, not live; key chains used by OSPFv2 only |
| IS-IS per-level redistribution and L2-to-L1 leak policy | `redistribute ... level-1\|level-2`, `redistribute isis level-2 into level-1` | MISSING | COMPLETE | P2 | `redistribute P level-1\|level-2\|level-1-2 ...`, `redistribute isis ip level-2 into level-1 route-map M` | `show isis database` | unit + in-memory two-level lab | - (FRR lab runs level-2 only) | leak filter is a route-map (no `distribute-list`) |
| More than one RPKI cache | `rpki cache ... preference` | MISSING (one cache) | COMPLETE | P2 | `bgp rpki server tcp ADDR port P [preference N]` (and `bgp rpki cache`), added and removed live | `show ip bgp rpki servers`, `/api/bgp/rpki` | unit + live (two fake RTR caches: failover, union, removal) | yes (lab/aspa: three caches of the lab, preference and failover) | RTR over plain TCP only (no SSH/TLS transport) |
| LDP-IGP synchronization (RFC 5443) | `mpls ldp-sync` | MISSING | COMPLETE | P2 | `mpls ldp sync` (router ospf), `mpls ldp igp sync holddown MS`, interface `no mpls ldp igp sync`; all live | `show ip ospf interface` (sync state) | unit + in-memory lab | yes (lab/ospfauth: FRR sees 65535 until FRR ldpd is up, then 10) | OSPFv2 only (not IS-IS, OSPFv3); `mpls label range` and `mpls ldp explicit-null` already existed; session protection: see its own row |

Notes for routing protocol quality of life: code in `igp_policy.go`, `ospf_network.go`,
`bgp_qol.go`, `vrfleak_bgp.go`, `ios_protocols.go`, `cli_protocols.go`; tests in
`protocols_test.go` (grammar round trips, validation, route-map semantics, in-memory OSPF
labs for redistribution, default origination, distance, passive default, max-metric expiry,
network statements, OSPFv3 default). FRR interop in `lab/verify.sh` section "routing
protocol options" (the lab configuration now uses a network statement, `passive-interface
default`, `default-information originate always`, a redistribute route-map with
`match source-protocol`/`set tag` and `distance bgp 21 200 200`). All of it is control
plane: both dataplanes receive routes through the same RIB, nothing VPP-specific changed.

Wave B (`vp-protocols2`) code: `vrfleak.go`, `vrfleak_bgp.go`, `cli_vrfleak.go`,
`bgp_gshut.go`, `ospf_autocost.go`, `isis_redist.go`, `ospf_filter.go`, best-path reasons
in `bgp_rib.go`. All control plane; both dataplanes take the result through the RIB.

Wave B 2 (`vp-protocols3`) code: `bgp_filterlist.go`, `ospf_throttle.go`, `keychain.go`,
`ospf_keychain.go`, `isis_levels.go`, `bgp_rpki_multi.go`, `ldp_igp_sync.go`,
`bgp_shutdown_msg.go`, `ospf_distance.go`, `ospf6_maxmetric.go`; FRR lab `lab/ospfauth`.
All control plane; both dataplanes take the result through the RIB.

Wave B 4 (`vp-protocols4`) code: `ospf_p2mp.go`, `bgp_template.go`, `bgp_llgr.go`,
`ldp_protect.go`; FRR lab `lab/protocols4`. All control plane; both dataplanes take the
result through the RIB.

Still MISSING against FRR/VyOS (priority):

| Gap | Pri | Note |
|---|---|---|
| OSPFv3 point-to-multipoint and non-broadcast networks | P3 | OSPFv2 has them |
| LDP-IGP sync for IS-IS and OSPFv3 | P2 | MPLS area |
| IS-IS L2-to-L1 leak `distribute-list` | P3 | the leak takes a route-map |
| RPKI over SSH or TLS | P3 | plain TCP only |
| VPLS MAC limit, pseudowire MTU mismatch reporting | P3 | L2VPN area |



## 15. CLI and web UI consistency

Owner: branch `vp-cli`.

| Feature | VyOS equivalent | Before | Now | Pri | Cfg | Show | Tests | DP | Missing / limitations |
|---|---|---|---|---|---|---|---|---|---|
| Help for `?` on every command | `?` / Tab in `op` and `conf` mode | PARTIAL: help present but never checked; new areas added their own | COMPLETE: every node of the exec tree and of every configuration mode has help, keywords are lower case (IOS's `Null0`, `DDNS`, `HTTP` excepted), no word is offered twice (`TestGrammarHelpAndKeywords`) | P1 | - | `?`, Tab | yes | - | help style (capitalisation) still varies between areas; IOS itself mixes it |
| `no` form of every configuration line | `delete` | PARTIAL: generic `no`, untested; `no description two words` (any free-text argument) silently did nothing; `no router ospf`, `no ipv6 router ospf`, `no zone security`, `no lldp run`, `no spanning-tree mode` were undone by lines that imply them | COMPLETE: free text compared word by word; removing those takes the lines that would bring them back (interface `ip ospf`/`ipv6 ospf` lines when the last process goes, as IOS does; `zone-member security`; `lldp ...`; `spanning-tree ...`). `TestEveryConfigLineHasNoForm` negates all 883 lines of the lab configurations and each area's full test configuration and checks that each stays removed once applied | P0 | yes | - | yes | lab/verify.sh, lab/reconfig.sh | known exceptions, listed in the test: `switchport mode` is implied by access/trunk settings (layer 2 design); OSPF interface settings and `passive-interface` imply area 0, and `address-family ipv4 unicast` comes back while `bgp default ipv4-unicast` activates neighbors there (as on IOS) |
| Abbreviations | unique prefixes, Tab | PARTIAL: new top-level words could silently break habits | COMPLETE: 50 exec and 30 configuration abbreviations IOS users type (`sh run`, `sh ip int br`, `conf t`, `int`, `host`, ...) must stay unique (`TestCommonAbbreviationsResolve`) | P1 | - | - | yes | - | `cl` is ambiguous (`clear`, `clock`), as on IOS |
| `show running-config` filters | `show configuration commands \| match` | COMPLETE: `\| include/exclude/begin/section/count`, `show running-config interface X` | COMPLETE: unchanged; work on every new section | P1 | - | yes | yes | - | no `show running-config vrf NAME` or per-protocol forms; use `\| section` |
| `do` in configuration mode | `run` | COMPLETE | COMPLETE: every exec command, the new ones included | P1 | - | - | yes | - | - |
| IOS session commands | `show` system | PARTIAL | COMPLETE: `show privilege`, `show ip vrf [detail]` added | P2 | - | yes | yes | - | no `show users`, `show history`, `show terminal` |
| Interface completion | Tab on interface names | COMPLETE for interface arguments | COMPLETE: audited; every interface argument of the new areas completes from the inventory | P2 | - | - | yes | - | (`bgp flowspec interface` and route-map `match interface` were fixed by the routing protocols area) |
| Endpoint documentation | - | PARTIAL: the test covered `main.go` only; endpoints of the areas' own files were unchecked | COMPLETE: every `HandleFunc` in every file must be in docs/cli-reference.md, with or without a method in its pattern | P1 | - | - | yes | - | - |
| API conventions | HTTP API | PARTIAL: `/api/system` and `/api/system/resources` mixed capitalised and `snake_case` keys | COMPLETE: `snake_case` keys added (`/api/system` keeps the old ones for clients), conventions for names, methods, errors, `?vrf=` and local-only endpoints documented; a `GET` never runs an action (`TestAPIActionsRefuseGET`) | P1 | - | - | yes | - | `/api/wgmesh/...` keeps capitalised keys |
| Web UI status | GUI: not in VyOS (CLI/API only) | PARTIAL: system, WAN, DNS, DHCP clients, interfaces, BGP, firewall acceleration | COMPLETE: read-only panels, each shown only when configured, for NTP, multi-WAN uplinks, VRRP, firewall zone pairs and applied access lists with counters, QoS policies with class counters; DHCP pool column | P2 | - | yes | yes (page/script consistency, read-only login sees every panel) | - | no panels for DNS cache, NAT translations, conntrack, tunnels, routing protocols beyond BGP; no browser-driven test |
| Web UI configuration editor | - | PARTIAL: JSON only; the setup form dropped TLS, extra users, privilege levels, access classes and the VRF of the web login on save | COMPLETE: IOS text editor next to JSON (validate, save, hidden secrets kept); the setup form keeps what it does not show | P2 | yes | - | yes (IOS round trip through the web listener) | - | - |
| Web UI privilege levels | - | PARTIAL: the API refused changes below privilege 15, the page still offered them | COMPLETE: below 15 the page says `Read-only (privilege N)` and disables every save | P1 | - | - | yes | - | - |

Notes for cli and web ui consistency: the tests in `cli_consistency_test.go` and
`web_consistency_test.go` walk the grammar, the API and the page, so a new command,
endpoint or panel is checked without being listed. For the routing protocols area: OSPF
interface settings (`ip ospf cost`, `ip ospf bfd`, `passive-interface X`) create the
interface's OSPF membership in area 0 on their own, which is implicit enabling. (BGP
activation now has explicit states, see section 14.)

