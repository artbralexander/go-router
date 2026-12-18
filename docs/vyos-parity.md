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
| Candidate configuration and commit | `configure`, `commit`, `discard`, `exit discard` | PARTIAL: `service commit-mode` with commit, commit check, show configuration, discard, abort; a commit posted the whole candidate and silently undid another session's change | COMPLETE: plus commit comment, commit confirmed, conflict detection by base hash with the lines entered again on top, `service commit-mode` takes effect in the session it is typed in, `?` help in piped sessions | P0 | yes | yes | yes | lab/cfgmgmt, scenario D | Commit mode is CLI only; the web UI posts whole configurations |
| Compare configurations | `compare`, `compare N M`, `show \| compare` | PARTIAL: `show configuration` in commit mode only | COMPLETE: `show archive config differences [A [B]]` over running, startup, revisions and files; `show configuration commit changes ID`; `show configuration rollback changes`; `GET /api/config/diff`; contextual IOS diff, secrets hidden | P1 | - | yes | yes | - |  |
| Validate without applying | `commit` dry run, `compare` | PARTIAL: `commit check`, `POST /api/config?plan=1` | COMPLETE: plus `POST /api/config/validate`, `configure replace ... list` shows the change first | P1 | - | yes | yes | - |  |
| Commit comments | `commit comment` | MISSING | COMPLETE: `commit comment TEXT`, `commit confirmed ... comment TEXT`, `?comment=` on the API; shown in `show archive` and the commit list | P1 | yes | yes | yes | lab/cfgmgmt |  |
| Commit history | `show system commit` | MISSING | COMPLETE: every change is a revision with ID, time, user, session, source, comment, saved flag and content hash; `show archive`, `show configuration commit list [detail]`, `GET /api/config/archive[/{id}]` | P0 | - | yes | yes | lab/cfgmgmt | The user name is what the CLI reports; socket permissions are the access control |
| Revision archive on disk, configurable maximum | `system config-management commit-revisions N` | MISSING (only `<config>.bak` on save) | COMPLETE: `archive` / `path` / `maximum <1-1000>` (default 100, next to the configuration); atomic files with a verified hash, survive restarts and upgrades; saved, running and trial revisions are never pruned | P0 | yes | yes | yes | lab/cfgmgmt (survives reboot) | No remote archive (VyOS `commit-archive location` scp/ftp) |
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

