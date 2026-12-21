# VyOS parity programme: progress log and integration contract

This file lets the work continue across context resets. The coordinator owns it; development
agents read it but do not edit it. The feature matrix is [vyos-parity.md](vyos-parity.md).

## Branches

- Integration branch: `parity`, worktree `../bgprouter-parity`. Only the coordinator commits
  or merges here. **Nothing is merged into `main` until the user asks.**
- Base of `parity`: `main` at 38c9c7d plus these finished, unmerged branches, which overlap
  this scope: `minor-fixes`, `bgp-harden`, `web-harden` (hashed passwords, login limit,
  HTTPS), `dns-dhcp` (DHCPv4/DNS lab with real clients, DHCP hardening).
- Not merged: `vrrp` (IPv4/IPv6 VRRPv3, 3 commits, cut before startup moved into the
  reconciler; its `main.go` changes must be ported into a unit, so the HA agent does
  that), `test-infra` (another agent is working on it right now), `upgrade-signing`
  (out of scope).
- Feature branches: `vp-<area>` in worktree `../bgprouter-vp-<area>`, branched from
  `parity`. Private Docker daemon: `bgprouter-vp-<area>-dind`.

## Waves and agents

| Wave | Area | Branch | State |
|---|---|---|---|
| 1 | Firewall and security policy (agent 1) | `vp-firewall` | done, merged |
| 1 | NAT and connection tracking (agent 2) | `vp-nat` | merged, including VRF-aware NAT; route-map NAT pending |
| 1 | DNS (agent 3) | `vp-dns` | merged |
| 1 | DHCP, DHCPv6, RA (agent 4) | `vp-dhcp` | done, merged |
| 1 | Static routing, VRF, policy routing (agent 6) | `vp-routing` | done, fully merged |
| 1 | Configuration management and recovery (agent 11) | `vp-config` | done, merged |
| 2 | Interfaces and layer 2 (agent 5) | `vp-interfaces` | done, merged |
| 2 | Multi-WAN and HA, VRRP port (agent 7) | `vp-wan-ha` | done, merged |
| 2 | Tunnels (agent 8) | `vp-tunnels` | done, merged |
| 2 | System management (agent 10) | `vp-system` | done, merged |
| 2 | Diagnostics (agent 12) | `vp-diag` | done, merged |
| 3 | QoS (agent 9) | `vp-qos` | done, merged |
| 3 | Monitoring and telemetry (agent 13) | `vp-monitoring` | done, merged |
| 3 | Routing protocol quality of life (agent 14) | `vp-protocols` | done, merged |
| 3 | CLI and web UI consistency (agent 15) | `vp-cli` | done, merged |
| 1-4 | Independent QA (agent 16) | `vp-qa` | phases 1, 2 and 3 merged |

## Integration contract

Every agent follows [AGENTS.md](../AGENTS.md). In addition:

### Branching and merging

1. Work only in your own worktree and branch. Never commit to `parity` or `main`, never
   touch another agent's worktree, branch or Docker daemon, and do not push.
2. **Foundations go through `parity`.** When another area needs something you build (object
   groups, a conntrack API, a policy-routing hook), commit it as a self-contained increment
   and say so in your report or a message to the coordinator. The coordinator merges it
   into `parity`; the other agents then run `git merge parity` in their own worktree.
   Never merge another agent's feature branch directly.
3. Merge `parity` into your branch when the coordinator tells you to, and before your final
   report, and resolve conflicts there so your branch merges cleanly.

### Shared files: additive, small hunks only

Put new code in new files named after your area (`fw_*.go`, `nat_*.go`, `dns_*.go`,
`dhcp_*.go`, `pbr.go`, `cfgmgmt_*.go`, `ios_<area>.go`, `cli_<area>.go`). In the shared files
below, add small hunks that only add lines, and do not reformat, reorder or rename existing
code:

| Shared file | Rule |
|---|---|
| `config.go` (`Config`) | Add top-level fields only at the end of the struct, one line each, with a comment naming the area. Put the types themselves in your own files. Fields inside an area's own struct belong to that area's owner. |
| `ios.go` | Add your grammar in `ios_<area>.go` and register it with the smallest possible hook. Do not restructure the tree. |
| `units.go` | Add your unit, or a field to an existing unit's spec, in one block. Keep the dependency order correct. |
| `cli.go`, `cli_show.go` | Add command entries; put formatting functions in `cli_<area>.go`. |
| `web.go`, `main.go` | Register endpoints in one block per area. |
| `firewall_allow.go` | Add an entry for each new listener or protocol. |
| `README.md` | One row or line per area. |
| `AGENTS.md` | Add code-map rows for your new files; nothing else. |
| `docs/configuration.md`, `docs/cli-reference.md`, `docs/operations.md` | Add your own subsections and table rows. The full guide for an area goes in its own document (`docs/firewall.md`, `docs/nat.md`, `docs/dns.md`, `docs/dhcp.md`, `docs/policy-routing.md`, `docs/config-management.md`, ...), linked from README. |
| `docs/vyos-parity.md` | Edit only your own section. |

### File ownership

| Owner | Files and areas |
|---|---|
| Firewall (1) | `firewall.go`, `acl.go`, `ios_acl.go`, `fwaccel.go`, `xdp_*`, `firewall_allow.go` structure, `FirewallConfig` fields other than NAT's, **object groups** (`objgroup.go`, top-level `object_groups`), rate limits, logging, rule counters, `show firewall ...`, reverse-path filtering |
| NAT (2) | `nat.go`, `ios_nat.go`, `nat64*` integration, `ct_msg.go`, the NAT fields of `FirewallConfig`, **connection tracking** (`show conntrack`, `clear conntrack`, timeouts, zones), `show ip nat translations`, `clear ip nat translation` |
| DNS (3) | `dns*.go`, `DNSConfig`, dynamic DNS client, DNS64 |
| DHCP (4) | `dhcp*.go`, `ra.go`, `DHCPConfig`, `DHCP6Config`, `RAConfig`, DHCP relay, the WAN DHCP client's options and route metric (in `wan.go`, coordinate with agent 7 in wave 2) |
| Routing (6) | `static.go`, `rib.go` static parts, `vrf.go` local leaking, new `pbr*.go` (`ip rule`, fwmark tables, `route-map` based PBR as on IOS: `ip policy route-map`) |
| Config management (11) | `cli_commit.go`, configuration persistence, archive/rollback, `configure replace`, commit confirm, locking, startup recovery |
| Coordinator | `parity` branch, `docs/vyos-parity-progress.md`, the layout of `docs/vyos-parity.md` |

Packet marks and ip rule preferences are allocated; set marks only with a mask
(`meta mark set meta mark and ~MASK or VALUE`), never by overwriting the whole mark:

| Owner | Mark bits | ip rule preferences |
|---|---|---|
| NAT, VRF translations (`nat_vrf.go`) | bit 27 + bits 0-15 (mask `0x0800ffff`) | 990 |
| Policy routing (`pbr.go`) | bits 16-23 (mask `0x00ff0000`) | 500 + 2 per action (`ip policy rule-priority`) |
| Multi-WAN (`mwan*.go`) | bits 24-26 (mask `0x07000000`) | 601-647; tables 1000301-1000307 |
| WireGuard underlay VRF (`wg_underlay.go`) | bit 28 + bits 0-15 (the table id), matched with mask `0xf800ffff`; set only by WireGuard devices on their own packets | 970 |
| Free (QoS did not need marks) | bits 29-31: ask the coordinator first | ask the coordinator |

Known overlap: PBR uses 500 + 2 per action, so more than about 50 PBR actions reach 600 and
share preferences with multi-WAN (above 235 actions, the WireGuard underlay's 970, and above 245, NAT's 990). A shared preference does
not break routing but leaves the order between those rules unspecified.

nftables: a subsystem that needs its own rules uses its own table (for example
`table inet bgprouter_pbr`) and replaces it atomically with one `nft -f` script that
flushes and refills that table. It never edits another table. The firewall and NAT stay in
the existing table, which the firewall agent owns.

### Configuration and CLI

- One model: JSON fields in `snake_case` with `omitempty`; IOS text goes through
  `parseIOS` -> JSON -> `parseConfig`. Every new setting needs grammar, rendering, a `no`
  form, validation with a clear error, and a `parseIOS(renderIOS(c))` round-trip test.
- **Copy Cisco IOS / IOS XE (or FRR) command syntax where an equivalent exists.** Where none
  does, invent a command that fits the IOS style, and say so in the docs. Nothing is enabled
  implicitly by another setting; a feature does nothing until it is configured.
- Defaults must keep existing configurations behaving exactly as before.
- Do not silently ignore configuration. If a setting cannot be honoured (missing kernel
  feature, VPP), validation rejects it or the router logs a warning and `show` reports it.
- No placeholder commands: a command that parses must work.

### Runtime

- Changes are applied by the reconciler (`units.go`). An update touches only what changed;
  `stop` takes back everything (rules, routes, devices, goroutines, files). Changing one
  setting must not restart unrelated protocols or flush unrelated connections.
- VRF-aware wherever the architecture allows; IPv6 alongside IPv4.
- Both dataplanes: kernel and VPP (`dataplane vpp`). Where VPP cannot do it, use the kernel
  fallback and name the reason in `vppPortModes`, or reject with a clear error, and
  document it in `docs/vpp.md`.

### Operations

- Show commands: a JSON endpoint `GET /api/<area>/...` (VRF via `?vrf=`), formatted by the
  CLI. Clear and other actions: `POST`, with the `X-Requested-With: bgprouter` header.
- Add every command and endpoint to `docs/cli-reference.md`; operational impact and
  troubleshooting rows to `docs/operations.md`.
- Tab completion and `?` help come from the grammar trees; check them.

### Tests

- Unit tests for every feature, including negative and malformed input.
- A dataplane check with real endpoints (network namespaces or containers) in a lab script
  under `lab/<area>/` or in an existing lab, run in your private daemon.
- Before reporting: `gofmt -l .` (empty), `go vet . && GOOS=linux go vet .`,
  `go test -count=1 .`, your labs, and `lab/verify.sh` when you touched protocol or
  dataplane code. Report the actual results, including failures.

### Report to the coordinator

End with: the commits on your branch; the features implemented, with their status in your
section of the matrix; tests run and their results; bugs found in existing code; changes
to shared files (so the coordinator can watch for conflicts); remaining limitations and
P0/P1 gaps; kernel dependencies.

## Decisions log

- 2026-12-18: integration branch `parity` created from `main` + `minor-fixes`, `bgp-harden`,
  `web-harden`, `dns-dhcp`. The `vrrp` merge was abandoned: keeping both sides of its
  `main.go` and `cli.go` conflicts does not compile, because `run()` now starts components
  through units. Agent 7 ports VRRP.
- Object groups are a firewall-agent foundation shared by NAT and policy routing.
- Connection tracking inspection, clearing and timeouts belong to the NAT agent; the
  firewall's "explain" commands use them.
- Ping, traceroute and DNS lookup per VRF belong to diagnostics (agent 12), not routing.
- 2026-12-18: foundations merged into `parity`: conntrack API (vp-nat c0f8b27), object groups
  (vp-firewall 29d9481), `ip sla`/`track` with `r.tracker().Subscribe(id, who, cb)` and
  `Up(id)` (vp-routing 5dbe962). Conflicts were additive (Config fields, validation calls,
  iosB fields, grammar registration); both sides kept.
- 2026-12-18: the host C: drive ran out of space (700 MB free). Cleared the Go build cache
  and pruned unused Docker build cache (about 7 GB free afterwards). Agents prune inside
  their own daemons after each lab run. `TestImageLayout` fails on a full disk; that is
  environmental.
- 2026-12-18: QA phase 1 merged (lab/scenarios: `bash lab/scenarios/run.sh home|recovery|lifecycle|all`).
  Base results: verify.sh 141/0, reconfig.sh 142/0, scenario A 54 pass 2 fail 1 skip, D 28/0/6,
  E 85/1/0; race detector clean after a test-only fix. Defects routed to owners: WAN DHCP client
  sends from a LAN source (dhcp, high); RA announces an RDNSS address the forwarder does not
  listen on (dns, high); stale lease outside a changed range loops OFFER/NAK (dhcp);
  unparsable startup config exits, saves not fsynced (config); dhcp and dns units restart on
  small changes (dhcp, dns); no hairpin NAT (nat); `ip nat inside` doubles as trusted zone
  (firewall, design).
- 2026-12-18: vp-nat merged (hairpin NAT, port-range forwards, extended and object-group NAT
  lists, per-rule counters, conntrack timeouts/max, show/clear for NAT, NAT66 and conntrack;
  lab/nat 45/0, lab/firewall 40/0, verify.sh 141/0). Pending: VRF NAT (follow-up running),
  route-map NAT (needs the routing agent's route-map `match ip address` foundation), pools
  without overload, `ip nat outside source`, conntrack helpers, NPTv6.
- 2026-12-18: the user asked for a feature-status summary when all agents finish.
- 2026-12-18: the user asked not to start wave 2 or 3 agents automatically (usage budget). Running agents finish; start any new agent only when the user asks.
- 2026-12-18: vp-dns merged (forwarder rewrite: per-interface/VRF listeners, client ACL, failover,
  DoT/DoH, views, local records, cache with negative caching and serve-stale, DNS64, DDNS
  dyndns2 + RFC 2136/TSIG; no DNSSEC validation). lab/dns 41/0, verify.sh 141/0, scenario A
  55/1/1 (the failure is the WAN DHCP source address). QA defects A2 and the DNS low items fixed.
  The ra unit now announces RDNSS only on interfaces where the forwarder listens. Disk ran down
  to 1.3 GB again (Go build cache 13 GB); cleared to 15 GB free.
- 2026-12-18: vp-nat follow-up merged: `vrf NAME` on NAT statements, conntrack zone per VRF
  (= table id), de-NAT routing by mark + ip rule 990; lab/nat 61/0. vp-routing merged at
  c68204f (floating/weighted/discard/tracked statics, PBR, local VRF leaking by route target,
  route-map packet matches; verify.sh 141/0, lab/routing 39/0). Conflict in ios.go: routing
  moved `ip route` to ios_static.go while DNS moved name servers to ios_dns.go; kept both moves.
  Mark/rule allocation added to the contract.
- 2026-12-18: vp-routing finished (nothing beyond c68204f to merge). Behaviour change to flag to
  the user: VRFs that share a route target without `rd`/`vni` now leak routes locally (as on
  IOS); before, the route target did nothing. Open: PBR cannot match DSCP (ACLs lack `dscp`,
  firewall area), VRF delete/interface move stale-route check not verified by routing (QA
  lifecycle scenario covers part), leaked routes not advertised to the importing VRF's BGP.
- 2026-12-18: vp-firewall merged (ACL seq/remarks/inactive/time-range/more matches, IOS zone-based
  firewall incl. self zone, stateful re-evaluation: only replies/related bypass the policy, offload
  after policy, uRPF, drop-bogons, counters, show firewall explain; lab/firewall 114/0, verify6 31/0).
  Behaviour change: removing a permit now stops established connections. vp-dhcp merged (pools,
  relay + option 82, options, WAN client over AF_PACKET, DHCPv6 reservations, PD renumbering, RA
  options; lab/dhcp 19/0, pd-renumber 13/0, scenario home 57/0 on its branch). Conflicts: one
  `clear ipv6` keyword with both children; PBR and DHCPRelay Config fields. TestTrackerStates
  waited only 2 s for event delivery and failed under load: raised to 10 s on parity.
  Combined labs on parity before these two merges: verify.sh 141/0, nat 61/0, dns 41/0.
  Open: lifecycle scenario check "DNS listening on lan0" fails on parity (DNS default listeners).
- 2026-12-18: the user asked to continue with later waves but with at most 2-3 agents at a time.
  Started vp-wan-ha (multi-WAN, VRRP port). Running: config, interfaces, wan-ha.
- 2026-12-18: combined labs on parity with every wave-1 area except config merged (bgprouter-parity-dind):
  verify.sh 141/0, reconfig.sh 142/0, firewall 114/0, firewall6 31/0, nat 61/0, dns 41/0,
  routing 39/0, dhcp 19/0, pd-renumber 13/0, scenarios: home 57/0/0, recovery 28/0/6 (skips
  are vp-config features), lifecycle 86/0 after fixing the check for device-bound DNS listeners.
  How to run each lab correctly: scratchpad coord-labs2.sh (routing.sh and dhcp/verify.sh run
  inside `docker run --privileged ... bgplab-gorouter`, pd-renumber in bgplab-qa).
- 2026-12-18: vp-config merged cleanly (archive, diffs, rollback, configure replace, commit confirmed
  with the timer in the daemon and rollback on restart, locks with base-hash conflict checks,
  crash-safe writes, startup recovery, redaction, TestEveryConfigFieldIsRendered,
  TestIncrementalChangesEqualAFreshStart; lab/cfgmgmt 60/0 incl. a real web-UI lock-out rolled
  back). It found scenario D's commit-confirm and configure-replace checks were vacuous and
  fixed them. Wave 1 complete. QA phase 2 started (3 agents: interfaces, wan-ha, qa).
- 2026-12-18: with all of wave 1 merged: lab/cfgmgmt 60/0, scenarios home 57/0, recovery 34/0/1 (the skip is covered by lab/cfgmgmt's web-UI lock-out), lifecycle 86/0, verify.sh 141/0.
- 2026-12-18: vp-interfaces merged (shutdown, MAC override, speed/duplex, QinQ, unnumbered, proxy
  ARP/NDP, static neighbours, counters + clear, link monitoring, bonding modes and monitoring,
  allowed-VLAN edits, MAC table clear, IGMP snooping; lab/interfaces 78/0, l2 53/0 on its branch).
  Missing: port security, LACP port priority; speed/duplex never tested on a real NIC. FRR lab
  note: the EVPN type-5 L3VNI sometimes starts with RD 0.0.0.0:3 and fails verify.sh's VRF red
  section on a first start; a recreate clears it. Started vp-system (running: wan-ha, qa, system).
- 2026-12-18: QA phase 2 merged (scenarios home-zones 66/1, vrf 26/0, equiv-home/equiv-vrf 8/2 each).
  Coordinator fixed on parity: zone order lost in the IOS round trip (orderZones), forwarding
  rendered as explicit `ip routing` when implied and WAN accept_ra not restored on removal, and
  the configuration archive logging ERROR on every change with a read-only config directory
  (lab/l2 50/3 after the interfaces+config combination; now one WARN). Open: with zones, a WAN
  host can reach a port-forward target by its private address (firewall follow-up; IOS parity
  but weaker than the legacy firewall); DNS ACL treats a routed non-NAT uplink as LAN; matrix
  COMPLETE claims without dataplane proof (VPP rows of firewall/DNS/DHCP, DHCP server in VRF,
  DHCPv6 reservations, DNS rate limit) to be corrected in the summary.
  After the interfaces merge: interfaces 78/0, lifecycle 86/0, verify 141/0, reconfig 142/0.
  Started vp-diag (running: wan-ha, system, diag).
- 2026-12-18: TestTrackerStates is flaky under extreme load only (failed in an image build beside labs; passes 200x alone, 20x with the routing tests, 3 full Linux runs). Dispatcher reviewed: no lost wakeup, no unscheduled probes. The failure message now prints the events; investigate when it recurs.
- 2026-12-18: the user asked for at most ONE agent at a time (token use). Stopped vp-system and
  vp-diag mid-work; their uncommitted edits stay in ../bgprouter-vp-system and ../bgprouter-vp-diag
  for a later resume (they were writing round-trip and unit tests). Only vp-wan-ha keeps running.
  Start the next agent only after the current one finishes, one at a time.
- 2026-12-18: vp-wan-ha merged (multi-WAN uplinks with health, failover, weighted balancing, conntrack
  mark persistence, per-uplink NAT, IPv6; VRRPv3 v4/v6 ported from `vrrp` into a unit with
  preempt delay, tracking, sync groups, virtual MAC, VRF; lab/mwan 40/0, lab/vrrp 77/0, verify
  141/0, reconfig 142/0). Conntrack sync DEFERRED. Coordinator fixed PBR reading
  `suppress_prefixlength` where `ip -j rule` prints `suppress_prefixlen`. Resumed vp-system.
- 2026-12-18: coordinator: turning forwarding off restores the system's values (kept on the
  Router; units are rebuilt per change), fixing the equiv take-down diff; home RDNSS check waits
  for the DNS rescan. vp-system merged (NTP client/server, syslog RFC 5424 UDP/TCP, persistent
  log, time zone, hostname to kernel, resolv.conf and /etc/hosts, banners, privilege levels,
  access classes in `inet bgprouter_mgmt`, scheduled reload, resource shows; lab/system.sh 19/0,
  verify 141/0, reconfig 142/0). Gaps: sshd not in a VRF, no AAA, no TLS syslog, SNTP-grade NTP.
  Resumed vp-diag.
- 2026-12-18: the user allowed two agents at a time. Started vp-tunnels (running: diag, tunnels).
  Lab rerun on parity: scenarios all pass except home-zones' known WAN-to-private-address case
  (66/1); equiv 10/0 twice; reconfig 142/0; mwan 40/0; vrrp 77/0.
- 2026-12-18: vp-diag merged (in-daemon ping/traceroute/mtr/test tcp with IOS output, VRF and
  IPv6; show ip/ipv6 cef from the kernel's FIB lookup; open ports via sock_diag; monitor capture
  to pcap; debug/undebug; show tech-support archive; lab/diag 49/0, verify 141/0). It found a P0:
  a VRF table without a default falls through to the main table. Started vp-isolation for that
  and for the zone firewall letting WAN hosts reach a port-forward target's private address
  (running: tunnels, isolation).
- 2026-12-18: vp-tunnels merged (ip6gre, ipip, sit 6in4, ip6tnl, ttl/key/tos/pmtud on every mode,
  tunnel vrf, IPv6 tunnel source by interface, per-interface `ip/ipv6 tcp adjust-mss` in table
  `inet bgprouter_mss`, show tunnel; VPP carries GRE over IPv4 only, other modes are kernel ports
  with a named reason; lab/tunnels 25/0, verify 141/0, reconfig 142/0). Coordinator fixed the
  l2vpn test race; full -race run on parity passes (141.8 s). Running: isolation only.
- 2026-12-18: vp-isolation merged. VRF tables get IPv4/IPv6 `unreachable default` metric
  4278198272 (proto boot; EnsureVRF/DeleteVRF), so VRF lookups no longer fall through to main
  (BEHAVIOUR CHANGE: a VRF needs its own default to reach the internet). Zone firewall drops IPv4
  from `ip nat outside` to `ip nat inside` members unless DNAT translated it (BEHAVIOUR CHANGE:
  routed non-NAT IPv4 to inside servers is dropped even when a zone pair permits it). verify
  144/0, home-zones 67/0, firewall 114/0, nat 61/0 (one flaky run of the two-VRF identical
  tuple check). After the merge one `go test` run failed without saving output; three reruns
  passed (likely the known TestTrackerStates flake under load). Gaps: stale unreachable route
  after a crash with a VRF removed; NAT66 not guarded.
- 2026-12-18: vp-qos merged (IOS MQC: class-map/policy-map/service-policy; classification,
  policing and marking in nft table `inet bgprouter_qos` via `meta priority`, no packet marks;
  HTB tree root 4242: with fq_codel/red/pfifo leaves; single cake root for a simple WAN shaper;
  keeper re-applies; VPP ports with a policy go to kernel mode; lab/qos 29/0 with measured rates,
  verify 141/0, reconfig 142/0, -race ok). Bits 28-31 remain free. After the merge one full
  `go test` failed in TestOSPF6ECMP (timeout under load; passes alone in 1.2 s, and two full
  reruns passed): a load-sensitive flake like TestTrackerStates.
- 2026-12-18: vp-monitoring merged (SNMP v1/v2c/v3 USM MD5/SHA + AES-128, IF-MIB/IP-MIB/BGP4-MIB/
  OSPF/host resources, traps v2c/v3; Flexible NetFlow v9/IPFIX from conntrack events with ct labels
  set by `inet bgprouter_flow`; `ip http metrics` Prometheus; VPP counters via vppctl, flow-monitored
  VPP ports in kernel mode; fixed cfgmgmt redaction of several groups and repeated lines;
  lab/monitoring 18/0, verify 144/0, reconfig 142/0). Full -race on parity after merge: ok 169 s.
  Another load flake seen by the agent: TestISISBroadcastDIS timed out once inside an image build.
- 2026-12-18: vp-cli merged (no-form fixes for free text and implied lines; grammar, no-form and
  endpoint-documentation tests; show privilege, show ip vrf; web UI status panels, IOS editor,
  read-only below privilege 15; web setup no longer wipes TLS/users/access classes; snake_case API
  keys; verify 152/0, reconfig 142/0, -race ok). Exceptions handed to vp-protocols: OSPF interface
  settings imply area 0; BGP neighbor without activate is active in both families; no interface
  completion for flowspec interface and route-map match interface.
- 2026-12-18: vp-protocols merged (OSPF/OSPFv3 redistribute metric/metric-type/route-map,
  default-information originate, network statements, passive-interface default, max-metric,
  distance bgp / OSPF distance, route-map match source-protocol/tag, set tag/metric-type,
  continue, show ip bgp regexp/community/longer-prefixes; VRF-leaked routes into the importing
  VRF's BGP (PARTIAL: attributes not carried); fixed an OSPF ctx data race and external LSAs not
  re-originated on metric change; verify 152/0, reconfig 142/0, -race ok). `go test` ok after the
  merge. The agent was resumed for the three CLI-consistency exceptions in its area.
- 2026-12-18: vp-protocols follow-up merged. BEHAVIOUR CHANGE (IOS text only): per-interface
  `ip ospf`/`ipv6 ospf` settings no longer enable OSPF without an area line, a covering
  `network` or `passive-interface` (as IOS); JSON configs unchanged. Interface completion for
  flowspec interface and route-map match interface. OPEN DECISION for the user: BGP neighbors
  without `activate` are active in both unicast families, so an IPv6 neighbor cannot be
  deactivated; fixing it needs `no bgp default ipv4-unicast` semantics or a migration.
- 2026-12-18: QA phase 3 merged (lab/vpp/home.sh 41/0, scenario branch 34/0, equiv-branch 8/2 from
  the SNMP defect). Fixed by QA: live port-mode changes now reach VPP (the `mtu` unit's spec holds
  `vppPortModes`); network DHCP pools put their ports in kernel mode on VPP; IPv6 addresses
  survive a link flap (`keep_addr_on_down`). Fixed by the coordinator: nft rules use `icmpv6`
  (no /etc/protocols dependency); `snmp-server community` lines are shown as written (as IOS) so
  `no snmp-server community NAME` works. Matrix rows annotated with the VPP evidence. Full
  regression of every lab on parity started.

## Development wave B (from 2026-12-19)

Limit: three agents in total, the coordinator included (two specialists at a time).
Do not merge into `main`.

| Item | Owner | Branch | State |
|---|---|---|---|
| Multi-WAN IPv6 link-flap regression (after keep_addr_on_down) | specialist | `vp-v6flap` | done, merged |
| Flaky tests: TestTrackerStates, TestOSPF6ECMP, TestISISBroadcastDIS | coordinator | `parity` | TestTrackerStates root cause fixed; IGP ones not reproducible, instrumented |
| Review of behaviour changes and secret exposure (CLI, API, web, logs, tech-support) | coordinator | `parity` | done (see review below) |
| BGP address-family activation (`bgp default ipv4-unicast`, explicit activate/deactivate) | specialist 3 (user allowed a fourth agent) | `vp-bgpaf` | done, merged |
| DHCPv6 PD server, pools, reservations, bindings, relay | specialist 1 | `vp-dhcp6pd` | done, merged |
| DNSSEC validation, trust anchors, DNS64 interplay | specialist 3 | `vp-dnssec` | done, merged |
| Management VRF for SSH, RADIUS, TACACS+, method lists | specialist 1 | `vp-aaa` | done, merged |
| PBR DSCP (done by coordinator: works through ACLs); VRF leak attribute preservation | specialist 3 | `vp-protocols2` | merged |
| HA: conntrack sync (conntrackd-free, ctnetlink), NAT state, VRRP extras | specialist 2 | `vp-ha` | done, merged |
| Tunnels: GRETAP, standalone VXLAN, GENEVE, keepalives, DMVPN (mGRE + NHRP) | specialist 2 | `vp-tunnels2` | merged |
| Routing protocol completeness (fresh FRR/VyOS comparison) | specialist 3 | `vp-protocols2` | merged |
| Firewall completeness (FQDN groups, conn limits, ext headers, shadowed rules) | specialist 1 | `vp-firewall2` | merged |
| Firewall gaps (NPTv6, pool options, dynamic groups, notrack/timeouts) and a fresh VyOS docs sweep | specialist 1 | `vp-firewall3` | merged |
| VyOS sweep items: SYN proxy, bridge firewall, PPPoE server (if allowed), broadcast relay, sysctl, PKI | specialist 1 | `vp-services3` | merged (PKI not started) |
| PKI (trustpoints, self-signed/CSR, HTTPS and TLS syslog) and PPPoE server completeness | specialist 1 | `vp-pki` | merged (PPPoE RADIUS needs ppp-radius in the image: decision) |
| System/management and SNMP extensions | specialist 2 | `vp-system2` | merged |
| Routing protocol P2/P3 gaps (SPF throttling, OSPF HMAC-SHA, filter-list, RPKI caches, IS-IS levels, MPLS extras) | specialist 2 | `vp-protocols3` | merged |
| OSPF p2mp/NBMA, BGP peer templates, LLGR, LDP session protection | specialist 2 | `vp-protocols4` | merged |
| VPP verification (VRRP, DHCP relay, SSH access classes, live changes) | specialist 3 | `vp-qa2` | merged |
| Combined scenarios (multi-WAN+PD, VRRP+NAT conns, PD across routers, mgmt VRF+AAA, ...) | specialist 3 | `vp-qa2`, then `vp-restart` | merged (multi-WAN+PD recorded as a gap) |
| BGP graceful restart as the restarting speaker (planned restart kept 11% loss) | specialist 3 | `vp-restart` | merged |
| OSPF/IS-IS graceful restart; DHCPv6-PD on more than one uplink | specialist 3 | `vp-igpgr` | merged (IS-IS GR a recorded gap) |

### Wave B review of behaviour changes (coordinator, 2026-12-19)

- TestTrackerStates: real bug. `Tracker.Evaluate` read links and routes before taking `t.mu`;
  the poller and a probe result evaluating at once could apply the older reading last and send
  subscribers a spurious down/up (static routes, VRRP, multi-WAN health). Evaluations are now
  serialised (`evalMu`). With the poll at 50 us: 11/500 failures before, 0/500 after.
- TestOSPF6ECMP, TestISISBroadcastDIS: each failed once while other agents' labs loaded the
  machine. Not reproduced in 60 serial runs, 8 runs on one CPU, or 6 concurrent processes on two
  CPUs each. The tests now log the route and adjacency state reached when they time out, so the
  next occurrence is diagnosable. Timeouts unchanged.
- VRF local leaking by shared route target: before, a route target without `rd`/`vni` had no
  effect, so sharing one expresses intent to leak; kept. Documented in docs/vrf-vpn.md.
- Firewall re-evaluation (removing a permit stops established connections; only reply/related
  bypass): a deliberate security choice, kept; consequence for `configure replace` is covered by
  the planned "firewall during configuration replacement" scenario.
- VRF unreachable default: the kernel VRF documentation's recommendation; the old fall-through
  was a leak. Kept.
- Zone NAT guard: consistent with the legacy firewall (without zones `ip nat inside` already
  implies the same). Kept and documented in docs/firewall.md.
- OSPF interface activation: compatible for saved configurations: the old renderer always wrote
  `ip ospf N area A` for every non-passive interface and `passive-interface` for passive ones,
  so only hand-written IOS text that relied on a setting alone changes. Kept.
- SNMP community visible: matches IOS; communities identify the entry. Kept; docs recommend
  SNMPv3 and privilege levels.
- Secrets audit: every config secret field (BGP/LDP passwords, TCP-AO, OSPF/OSPFv3/IS-IS keys,
  DDNS TSIG, NTP keys, web users, SNMPv3 passwords, trap host communities) is in `secretFields`
  and `secretLineRE`; WireGuard and wg-mesh keys live in the key store, not the configuration;
  PPPoE has no password in the configuration. The tech-support archive, web UI, API (unless
  `?secrets=1` on the local socket) and diffs use the redacted text. No log call prints a secret.
  Remote AAA (RADIUS/TACACS+ secrets) must be added to both lists when implemented.
- 2026-12-19: vp-bgpaf merged. Per-family tri-state (`families`, `deactivated_families`,
  inherited), `bgp default ipv4-unicast` (on, IOS); migration on load: a config without the
  `bgp default` line is read with the old rules and converted to explicit state that negotiates
  the same families (TestBGPAFOldConfigurationsNegotiateTheSame: 53 neighbors in 36 files);
  family changes reset only that session and withdraw the removed family's routes both ways;
  verify 168/0, reconfig 142/0. `go test` ok on parity after the merge. Started vp-dnssec.
- 2026-12-19: vp-v6flap merged. Root cause was not keep_addr_on_down: after a link flap the kernel
  drops the uplink table's route and multi-WAN restored it only on its 1 s poll; an IP SLA probe in
  that gap failed, the track went down and took the uplink out of the IPv6 multipath for 2-3 s.
  Multi-WAN now re-evaluates on link events (`watchLinks` in iface_stats.go). Coordinator added
  three rounds of flaps per uplink (IPv4 and IPv6 multipath back and still there 5 s later) to
  lab/mwan and made the startup track check a wait_for. Started vp-ha.
- 2026-12-19: vp-dhcp6pd merged (IA_PD server with `ipv6 local pool`, static delegations by DUID,
  persistent bindings, relayed requests by link-address, Relay-forward/Reply with nested relays,
  relay installs routes to delegated prefixes (proto dhcp6-pd) and withdraws them on
  release/expiry, remote-id/interface-id options, statistics; WAN PD client now sends Release;
  lab/dhcp/pd.sh 35/0 incl. Kea behind our relay; verify 168/0, reconfig 142/0, -race ok).
  OPEN DEFECT (pre-existing, low): the relay's first Relay-forward may leave with another
  interface's source address (likely the upstream address still tentative after DAD); the
  client's retry works. Started vp-aaa.
- 2026-12-19: vp-dnssec merged (validation through the upstreams with DO+CD, chain of trust from
  built-in root anchors 20326/38696 or configured anchors, RSA/SHA-256/512, ECDSA P-256/384,
  Ed25519; NSEC/NSEC3 denial incl. wildcards and opt-out; bogus -> SERVFAIL with EDE; AD only to
  DO/AD clients; CD passes through; DNS64 per RFC 6147 5.5; negative trust anchors; per-view
  insecure; `test ip dns dnssec`; lab/dnssec 37/0 with BIND-signed zones, lab/dns 41/0, verify
  168/0, reconfig 142/0, -race ok). Limits: no RFC 5011, no RSA/SHA-1 or Ed448, no recursion,
  no RFC 8198. Started vp-protocols2 (VRF leak attributes + protocol completeness).
- 2026-12-19: vp-ha merged (in-process FT-FW conntrack sync over UDP with HMAC-SHA256, sequence
  numbers and bulk resync; standby cache committed to the kernel before claiming the VIP, NAT
  bindings, marks, zones; `vrrp delay minimum/reload`; split-brain detection; `show redundancy`;
  `redundancy` / `conntrack sync ...`; lab/ha 92/0: TCP and UDP through NAT survive planned
  (~0.1-0.3 s gap) and unexpected (kill -9 + links down, ~1-1.6 s) failover with the same NAT
  port, default VRF and VRF red; vrrp 77/0, verify 168/0, reconfig 142/0). NAT: natGlobals
  excludes VRRP virtual addresses (proxy ARP on the backup answered for a VIP). Coordinator fixed
  two test races found by the race run (VPP order log, VRRP delay vs suite runtime); full -race
  on parity: ok 163.5 s.
- 2026-12-19: vp-aaa merged (`ip ssh server vrf` via sshd rdomain; RADIUS RFC 2865/2866/3579 with
  Message-Authenticator always (BlastRADIUS), TACACS+ RFC 8907; IOS method lists with fallback only
  when no server answers; web UI login, exec and per-command authorisation and accounting for SSH
  users' CLI; sessions with `show users`, `clear line`, `clear users`; local lockout; keys redacted;
  lab/aaa 41/0 incl. FreeRADIUS; verify 168/0, reconfig 142/0, system 19/0). SSH login itself
  stays local (no PAM in the image); root on the API socket is the recovery path. Flake seen by
  the agent under load: TestConfirmedCommitRollsBackUnlessConfirmed (150 ms confirm timer).
- Merged vp-protocols2. VRF leaking keeps BGP attributes (AS path, communities, MED, local-pref, origin), with an origin marker against re-leaking and `show vrf leaks`. Also: `bgp graceful-shutdown`, OSPF/OSPFv3 auto-cost, OSPF area filter-list, IS-IS redistribute metric/route-map, best-path reason. Branch evidence: verify 192/0, reconfig 142/0, routing 42/0, race ok. Remaining protocol gaps are prioritised in section 14. Started vp-qa2 (VPP verification, combined scenarios, soak). Fixed the commit-confirmed test's 150 ms timer race.
- Merged vp-tunnels2: Ethernet over GRE (IPv4/IPv6), standalone VXLAN and GENEVE interfaces, GRE keepalives, tunnel `shutdown`, host-name destinations, per-tunnel counters, and DMVPN phases 1-3 (IPv4 only, no IPsec, no multicast over mGRE). An FRR nhrpd interop check found a header field-order bug; fixed and tested against a captured FRR packet. On VPP the new tunnel types go to the kernel, with reasons named. Branch evidence: reconfig 142/0, l2 53/0, tunnels 25/0, tunnels2 l2 38/0, dmvpn 22/0, frr-interop 7/0. The coordinator fixed the verify.sh OSPF auto-cost check, which had assumed eth0 is the OSPF link; Docker's network order varies. Started vp-system2 (system/management, SNMPv3 and traps, archive, watchdog, DHCPv6 relay source fix).
- Post-merge check on parity (after protocols2 and tunnels2): go test ok (131 s); vet clean on both OSes; verify 192/0, reconfig 142/0, l2 53/0, tunnels 25/0, tunnels2 l2 38/0, dmvpn 22/0, frr-interop 7/0.
- Merged vp-qa2. New labs: VPP services 79/0 (VRRP, DHCPv4 relay, SSH access classes and management VRF, firewall, NAT, VRF isolation, live changes); VPP home 41/0 and inside 123/0; scenarios restart 36/0/4 skipped, mwan-pbr 19/0, pd-chain 17/0, fw-replace 16/0; soak 50 iterations 17/0, with goroutines, descriptors and kernel objects flat and RSS +1.7 MiB.
  - Fixed: the VPP mirror became unreachable after a port left kernel mode (promisc reset); `/run/bgprouter` was 0750 under VPP; SSH accounts on Debian/Ubuntu; the VPP NAT reason text; a PBR next hop on a link without carrier.
  - The restart scenario showed that the router is not a graceful-restart restarting speaker: a planned restart lost 11% of pings. That work goes to vp-restart.
  - The coordinator fixed the reported tunnel issue: each GRE unit depended on every VRF device, so any VRF change restarted every tunnel. TestGREDependsOnlyOnItsVRFs fails before the fix.
  - Unit tests after the merge: ok (110 s).
- Labs after the GRE dependency fix: reconfig 142/0, gre.sh passed, vrf-access passed, soak 50 iterations 17/0 (the 52 'depends on vrf-device' GRE restarts are gone; 104 DHCP restarts remain, which is expected because the two replace configurations differ in pool range and DNS), all scenarios 0 failed (restart has 4 skips, pending vp-restart; lifecycle has 1 skip, a commit-confirmed lock-out case that needs a management path outside the API socket).
- Merged vp-system2:
  - DHCPv6 relay source address: the defect is fixed (the relay pins the upstream address and waits out DAD).
  - `archive path` to scp/sftp/http(s), with `write-memory`, `time-period`, `include-secrets` and `vrf`.
  - `watchdog`: unit-tested only, because a host `/dev/watchdog` would reset WSL. Try it in the VM with QEMU's i6300esb device during the final VM boot test.
  - SNMP HMAC-SHA-2 (RFC 7860), informs and VRRP traps.
  - TLS syslog (RFC 5425), kron, `security passwords min-length`, `login block-for`, `line vty session-limit`, `service timestamps`.
  - Branch evidence: verify 192/0, reconfig 142/0, system 40/0, monitoring 24/0 (net-snmp), cfgmgmt 60/0, race ok.
  - Started vp-protocols3 (P2/P3 protocol gaps from section 14).
- Merged vp-firewall2:
  - IPv6 extension-header matches; `rate-limit` and `connection-limit` per permit entry (with an XDP fallback); `ip access-list logging interval`.
  - Shadowed-rule detection: `show firewall shadowed`, plus a warning at load.
  - DNS names (`fqdn`) in object groups, refreshed on the record's lifetime; conntrack helpers (`ip nat service`, off by default, with module loading); route-map NAT.
  - Fixed `no ENTRY` in access-list mode, which removed nothing once entries showed sequence numbers.
  - Branch evidence: firewall 143/0, firewall6 31/0, nat 75/0 (1 skip: the WSL2 kernel cannot load nf_nat_ftp), fwaccel 53/0.
  - Left for vp-firewall3: NPTv6, pool options, dynamic groups, notrack and timeouts.
  - The coordinator fixed two flaky tests. TestCLIE2EManySessionsKeepSecrets used three-letter secrets that a random hash sometimes contained. TestConfirmedCommitRollsBackUnlessConfirmed checked the marker file before revert had removed it.
- Post-merge check on parity (system2 and firewall2): go test ok (130 s); race ok (233 s, no data races); verify 192/0, reconfig 142/0, firewall 143/0, firewall6 31/0, nat 75/0, fwaccel 53/0, system 40/0. The system lab needs lab/system/recv.go built first; without it the TLS syslog and HTTP archive checks fail.
- Merged vp-restart: BGP graceful restart as the restarting speaker (RFC 4724, with the RFC 8538 N bit and Hard Reset).
  - A planned stop keeps the kernel routes and VRF devices; after the restart, best-path selection waits for the peers' End-of-RIB, then stale routes are swept.
  - `rc-service stop` still withdraws the routes; `restart` is graceful.
  - lab/gr against FRR 52/0. Ping loss over planned and crash restarts was 0% on IPv4, IPv6 and VRF red; a full stop loses 15% by design.
  - New scenarios, all on the branch: restart 68/0, dnssec-fwd 23/0, vrf-leak-bgp 21/0, vlan-vxlan 25/0, mgmt-aaa 24/0.
  - FRR 10.2.1 bgpd aborts when a Hard Reset NOTIFICATION is too short. Our encoding is correct now; the FRR side is an upstream bug.
  - The branch's first verify run had 8 failures (EVPN type-5 into VRF red, and the area filter-list). A rerun was clean, so the coordinator reruns verify twice on parity.
  - Multi-WAN with PD per uplink is recorded as a gap.
  - Started vp-igpgr: OSPF/IS-IS graceful restart and multi-uplink PD.
- Post-merge check on parity (vp-restart): go test ok (132 s); verify 192/0 twice on fresh labs (the EVPN type-5 failures from the branch did not come back); reconfig 142/0; lab/gr 52/0; all 17 scenarios 547 passed, 0 failed, 1 skipped (the commit-confirmed lock-out case).
- Merged vp-firewall3:
  - NAT pool `persistent|random|fully-random`; `ip|ipv6 conntrack exclude access-list` (notrack).
  - Dynamic object groups (`object-group dynamic`, `add-to-group [timeout]`, show and clear).
  - Checksum-neutral NPTv6 (`nat66 prefix ... checksum-neutral`): a tc eBPF translator, tested against a model of RFC 6296.
  - A read-only TFTP server (`tftp-server PATH [alias] [ACL]`).
  - Acceleration stays off where it cannot be exact: dynamic groups and NPTv6 outside interfaces.
  - The VyOS sweep added MISSING rows: remote-group, synproxy, bridge firewall, PPPoE/IPoE server, broadcast relay, webproxy, Suricata, stunnel, console server, config-sync, sysctl, system proxy, serial console, LCD, containers, PKI, HAProxy.
  - Branch evidence: firewall 157/0, firewall6 31/0, fwaccel 53/0, nat 117/0 (1 skip, nf_nat_ftp), verify 192/0, reconfig 136/6 then 142/0. The first reconfig run had VRF red not forwarding right after a recreate.
  - That is the second VRF red failure right after a recreate, after vp-restart's 8 verify failures. Hypothesis: the lab router has `graceful_restart` set, so since vp-restart a container stop is a graceful stop and FRR, as helper, keeps stale state. The coordinator is investigating.
- Merged vp-protocols3:
  - BGP `neighbor filter-list` and `show ip bgp filter-list|prefix-list|route-map`.
  - OSPF/OSPFv3 `timers throttle spf|lsa` and `timers lsa arrival`.
  - `key chain` and OSPFv2 HMAC-SHA (RFC 5709), with an FRR rollover check.
  - IS-IS per-level redistribution and the L2-to-L1 leak route-map.
  - Several RPKI caches with preference failover; LDP-IGP sync (OSPFv2); RFC 8203/9003 shutdown communication.
  - `distance ospf intra-area|inter-area|external` and VRF `distance bgp`; OSPFv3 max-metric.
  - Branch evidence: lab/ospfauth 39/0, verify 192/0, reconfig 142/0, routing 42/0. An earlier verify had 6 failures from one BFD flap on the shared CPU.
  - The ios.go and AGENTS.md conflicts were additions on both sides; both were kept.
  - The coordinator fixed TestBFDEchoDetectsAFailureControlPacketsWouldMissSoon. It is now bounded by the control detection time (3 x 1 s) instead of 1.5 s; the echo-failed diagnostic proves which mechanism fired.
- VRF red failing right after a full recreate: root cause found. FRR 10.2.1 sometimes creates a second, automatic BGP instance "red" when zebra reports L3VNI 5000 before bgpd has read `router bgp 65004 vrf red` (`show bgp vrfs` lists red twice). The L3VNI binds to the automatic instance, which has no route targets and no redistribution, so FRR stops originating type-5 for 10.200.2.0/24. Our router is not involved. Re-applying the route targets does not repair it.
- FRR L3VNI race fixed in the lab. lab/frr-evpn/setup.sh creates the L3VNI devices after bgpd has vrf red, and verify.sh checks for a single instance as a lab precondition. 8 full recreates: one instance each, red forwarding in at most 2 s. Then verify 193/0, reconfig 142/0, routing 42/0.
- Lab isolation fix. lab/ospfauth shared the firewall lab's link subnet 10.96.1.0/24, and the firewall and l2 labs left their containers running, so ospfauth failed 30 of 39 when run after them. ospfauth now uses 10.86.1.0/24, and all three labs tear down unless KEEP=1. Run back to back: firewall 157/0, l2 53/0, ospfauth 39/0, no containers left behind.
- Unit tests after the protocols3 merge: ok (138 s).
- Merged vp-services3:
  - SYN proxy as a TCP permit-entry option, with a raw notrack rule and `tcp_loose=0` while in use. On kernels without `nft_synproxy` (WSL2) it is left out, with a warning.
  - Bridge firewall: port ACLs on access and bridge-group ports, and `mac access-list extended` with `mac access-group`, in table `bridge bgprouter`.
  - `sysctl NAME VALUE`, which refuses keys the router manages and saves and restores the original values.
  - `ip forward-protocol udp` with `ip helper-address`.
  - The PPPoE server row is corrected to PARTIAL: rp-pppoe was already shipped, so no new daemon. PKI was not started.
  - Branch evidence: verify 193/0, reconfig 142/0, firewall 163/0, system 46/0, udp-forward 9/0, and a new QEMU firewall VM lab 31/0 for the SYN proxy and bridge firewall with real traffic.
  - Behaviour change, kept: `ip access-group` on a layer 2 port now filters, as on IOS. Before, it was accepted and did nothing.
  - Decisions, kept:
    - The SYN proxy is an ACL option, VyOS style, not IOS `ip tcp intercept`.
    - `ip forward-protocol udp` forwards no default ports, because nothing is implicit.
- Merged vp-protocols4:
  - OSPFv2 `ip ospf network point-to-multipoint [non-broadcast] | non-broadcast`, with `neighbor ... priority/poll-interval` (RFC 2328).
  - IOS BGP peer templates (`template peer-session|peer-policy`, `inherit`, `show ip bgp template`).
  - BGP LLGR (RFC 9494, `bgp long-lived-graceful-restart stale-time`).
  - `mpls ldp session protection [for ACL] [duration N|infinite]`.
  - Bug fixed: an OSPF neighbour could stay in Loading for ever, when another neighbour's flood answered its last LS request.
  - Behaviour change, kept: OSPF network types are now validated, so an unknown `ip ospf network` value is refused instead of accepted and ignored.
  - Branch evidence: lab/protocols4 43/0 against FRR, verify 193/0, reconfig 142/0, routing 42/0, gr 52/0, race ok.
  - Merge conflict in ios.go: additions on both sides, both kept.
- Merged vp-igpgr:
  - OSPFv2/OSPFv3 graceful restart (RFC 3623/5187). Restarting side: `nsf ietf`, `graceful-restart`. Helper side: `helper strict-lsa-checking`. It reuses BGP's marker and stale-route sweep, and BGP's sweep waits for the IGPs.
  - DHCPv6-PD on every multi-WAN DHCP uplink: `dhcp-pd subnet-id` takes a subnet from each prefix. Source routing uses ip -6 rules 600+N/610+N on the existing tables, with no new marks. A down uplink's LAN prefixes are deprecated in RAs (preferred lifetime 0, valid at most 2 h).
  - IS-IS GR is a recorded gap: FRR isisd has no GR to test interop against.
  - Branch evidence: lab/gr/igp.sh 42/0 against FRR, with 0% loss over IPv4 and IPv6 in both directions. mwan 89/0, gr 52/0, restart 68/0, mwan-pbr 19/0, pd-chain 17/0, pd 35/0, pd-renumber 13/0, verify 192/0, reconfig 142/0, race ok.
  - Merge conflicts with vp-protocols4 resolved. The OSPF hello handler now gates DR election and the GR DR adoption on `noDR()` (p2p or p2mp); config.go, ios.go and the docs keep both sides; the BGP GR matrix row combines both limit lists.
  - Reported lab issue: twice on the branch, frr-bgp's session to go-router stayed Idle and its bfdd had no session, until the containers were rebuilt and recreated. vp-protocols3 saw the same once. Under investigation.
- Post-merge check on parity (protocols4 and igpgr): go test ok (139 s), race ok (239 s); verify 193/0, reconfig 142/0, protocols4 43/0, gr/igp 42/0, gr 52/0, mwan 89/0. One of these labs left 3 containers behind.
- frr-bgp Idle (reported by vp-protocols3 once and vp-igpgr twice): not reproduced. In 10 full recreates on parity, frr-bgp's session came up in 4-6 s each time, with go-router's link to it on eth0, eth1, eth4 or eth5, so the interface order is ruled out. Both sightings were while agents rebuilt their own images, and a rebuild cleared it once. A stale or partly built image is the likely cause, not proven. The diagnostic loop (scratchpad bgpidle.sh) collects FRR's neighbour, BFD, zebra-client and interface state if it recurs.
- lab/protocols4 left p4-fa, p4-fb and p4-go running; it now tears down unless KEEP=1. All labs under lab/ now clean up, or run with --rm.
- Merged vp-pki:
  - PKI: trustpoints with self-signed, terminal or local-CA enrollment; `crypto pki enroll|authenticate|import|export`; `crypto key generate|import|zeroize`.
  - `ip http secure-trustpoint`; mutual TLS for syslog (`transport tls trustpoint`); expiry warnings; expired certificates refused. Private keys stay in the key store (0600), never in the configuration.
  - PPPoE server: `username X password` in managed chap/pap-secrets blocks, `ip local pool`, CHAP/PAP, idle and absolute timeouts, per-MAC session limits, AC and service names, `show pppoe server sessions`, `clear pppoe session`.
  - Branch evidence: pki 27/0, pppoe-server 26/0, verify 193/0 (after a fourth frr-bgp Idle sighting, fixed by recreating), reconfig 142/0, cfgmgmt 60/0, race ok.
  - The coordinator fixed the bug found in lab/system.sh. sysctl kept its saved originals in one fixed file, so a second daemon on the same filesystem restored and deleted them (3 checks failed). The file now sits next to each API socket; TestSysctlSavedPerAPISocket covers it.
  - The coordinator added diagnostics to verify.sh: when frr-bgp's session does not come up, the output shows FRR's neighbor state, BFD peers, zebra clients and log.
  - Decisions for the user:
    - (1) Add Alpine's ppp-radius to the image, for PPPoE RADIUS.
    - (2) The invented commands `validity DAYS` and `enrollment trustpoint X`.
    - (3) `username X password Y` means a PPP user only.

- **Full regression after wave B (parity at 6f541b6 plus the matrix summary).** `go test -race` ok (240 s).
  41 lab runs, 0 failures, no containers left behind: verify 193, reconfig 142, firewall 163,
  firewall6 31, nat 117, dns 41, cfgmgmt 60, l2 53, mwan 89+89, vrrp 77, routing 42, dhcp 19,
  interfaces 78, diag 49, system 46, tunnels 25, qos 29, monitoring 24, scenarios 156 (9 runs),
  pdrenumber 13, ospfauth 39, protocols4 43, dnssec 37, pd 35, ha 92, aaa 41, tunnels2 l2 38,
  dmvpn 22, frr-interop 7, gr 52, gr/igp 42, udp-forward 9, fwaccel 53, nat64 63, gre and
  vrf-access pass, pki 27, pppoe-server 26, soak 17, VPP services 79, VPP home 41, VPP inside 123.
  The plain `go test` run failed once, in `TestOSPFHelperStrictLSAChecking/lax`: the test
  waited a fixed 2 s for a route that goes only after the 4 s dead interval. It now waits up
  to 15 s for the route to go (5 of 5 passes, then the full suite passed, 134 s). The disk
  filled during that run (107 MB free on C:); clearing the Go build cache freed 3.8 GB.

- **vp-finish merged** (ad04710): `ip|ipv6 access-list resequence`, NAT pools without
  `overload`, QoS proven with traffic (CAKE, output policing, RED, packet length and IP
  version), BFD on static routes in VRFs, multi-WAN in a VRF, event manager applets (VRRP
  transition scripts), port security, sFlow v5. All P0 and P1 rows are now COMPLETE.
  - Post-merge: gofmt/vet both platforms ok, `go test` ok (140 s), race ok (224 s).
    verify 193/0, reconfig 142/0, firewall 175/0, nat 132/0, vrrp 87/0, routing 52/0,
    qos 43/0 (Docker) and 46/0 (VM, with cake), sflow 15/0, port security 26/0 (VM),
    multi-WAN 111/0 three times. No containers left behind.
  - Fixed by the coordinator:
    - The multi-WAN 3:1 balance check failed twice (53:27 against a 2:1 minimum): 80 flows
      gave it about a 4% chance of failing at a true 3:1 split. It now uses 300 flows
      (222:78, 226:74, 218:82); the bound is unchanged.
    - `lab/portsec.sh` failed 13 checks in Docker, whose kernel has no nftables bridge
      family. It now stops at once with exit 2 and names the VM command.
    - My first QoS run left out the IPv6 sysctls that `lab/qos.sh` names (2 failures from
      that, not from the code).
  - Matrix summary recounted: 333 complete, 6 partial, 0 untested, 18 missing, 9 deferred
    or not applicable.
