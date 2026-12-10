# Notes for coding agents

bgprouter is a from-scratch Linux router in Go: BGP/MP-BGP, OSPFv2, IS-IS, EVPN/VXLAN,
VRFs with VPNv4/VPNv6, home-router services, a Cisco-style CLI and a web UI.
[README.md](README.md) describes the features, and [docs/](docs/) explains each area
(configuration, routing, VRF/VPN, EVPN, home-router services, operations,
architecture). This file covers how to work on the code.

When you change behaviour, update the matching document in `docs/`. When you add a
configuration command, add it to [docs/configuration.md](docs/configuration.md).

## Hard rules

- **Standard library only.** No third-party modules: `go.mod` has no `require`, and it
  must stay that way. Netlink, nftables scripts, packet codecs and the line editor are
  all written by hand.
- **Go 1.24.** That is the version in `go.mod` and in the Docker build image. Do not use
  language or library features newer than that.
- **One package (`main`), flat layout.** Platform code is split by build tags:
  `*_linux.go` for netlink, VRF/VXLAN devices and sockets; `sys_other.go` and
  `term_*.go`/`sig_*.go` for stubs and the rest. Any new Linux-only function needs a stub
  in `sys_other.go`, or the Windows/macOS build breaks.
- **Keep encoders portable and tested.** Byte-level encoders
  ([netlink_msg.go](netlink_msg.go), `*_msg.go`, [ospf_pkt.go](ospf_pkt.go)) carry no
  build tags, so they are unit-tested on every platform.
- **Shell scripts, lab configs and Go files must use LF line endings.** `.gitattributes`
  enforces this. When you edit with Python on Windows, use `open(p, 'w', newline='')`: a
  CRLF shebang makes the container exit with "no such file or directory".
- **Add unit tests with every feature.** The user asks for this explicitly.

## Checks before you finish

```sh
gofmt -l .                       # must print nothing
go vet . && GOOS=linux go vet .  # both platforms
go test -count=1 .               # about 7 s
docker compose up -d --build && bash lab/verify.sh   # when protocol or dataplane code changed
```

`lab/verify.sh` must end with `failed: 0`. The router runs from a writable copy of
[lab/gorouter.json](lab/gorouter.json), and the verify script changes policy through the
CLI. Before running it again, recreate the container with
`docker compose up -d --force-recreate gorouter`, or the community and
soft-reconfiguration checks fail on stale state. Do not use `docker compose restart`:
it keeps stale `/var/run/netns` entries, the test-host veths are not created, and the
router exits at startup.

## Code map

| File(s) | Role |
|---|---|
| [main.go](main.go) | `run()` wires everything: RIB, interfaces, BGP, EVPN, VRFs, IGPs, services, HTTP API. Reload loop with rollback. |
| [config.go](config.go), [vrf_config.go](vrf_config.go) | JSON configuration model, defaults and validation (`parseConfig`). |
| [ios.go](ios.go), [ios_policy.go](ios_policy.go) | IOS grammar (one `cliNode` tree per configuration mode), `parseIOS`, `renderIOS`. |
| [rib.go](rib.go) | `MainRIB`: per-protocol candidates, selection by distance, FIB sync, connected routes. One instance per VRF. |
| [bgp.go](bgp.go), [bgp_rib.go](bgp_rib.go), [bgp_msg.go](bgp_msg.go) | BGP sessions and FSM; Loc-RIB, best path, export, Adj-RIB-In/Out; wire codec. |
| [vpn_msg.go](vpn_msg.go), [vrf.go](vrf.go) | VPN NLRI, RDs and labels; VRF runtime, route leaking, VRF FIB. See [docs/vrf-vpn.md](docs/vrf-vpn.md). |
| [evpn.go](evpn.go), [evpn_msg.go](evpn_msg.go), [dp_linux.go](dp_linux.go) | EVPN type 2/3/5; bridge, VXLAN, FDB, neighbor and VRF devices over netlink. |
| [policy.go](policy.go) | Communities, prefix/community/as-path lists, route-maps (`routePolicy.Apply`). |
| [ospf.go](ospf.go), [ospf_pkt.go](ospf_pkt.go), [isis.go](isis.go) | IGPs. |
| [sys_linux.go](sys_linux.go), [netlink_msg.go](netlink_msg.go) | Netlink socket, route messages (tables, onlink, MPLS encap), sysctls. |
| [cli.go](cli.go), [cli_show.go](cli_show.go), [cli_config.go](cli_config.go), [lineedit.go](lineedit.go) | Exec-mode command tree, show output, `configure terminal`, line editor. |
| [web.go](web.go), [webui/](webui/) | HTTP API helpers and the embedded single-page UI. |
| dhcp, dns, ra, wan, firewall `.go` | Home-router services. |

## How things fit together

- **The CLI is a client.** Every command goes through the daemon's HTTP API on
  `127.0.0.1:8179`. Show commands fetch JSON and format it client-side. VRF-scoped
  commands set `cliCtx.vrf`, which `get`/`post` turn into `?vrf=` (see `inVRF` in
  [cli.go](cli.go)).
- **Configuration has one model.** JSON and IOS text both end in `parseConfig`. `parseIOS`
  builds a `Config`, marshals it to JSON and runs that through the same validation.
  - `parseIOS(renderIOS(c))` must reproduce `c` exactly. Tests check this for the lab
    configuration (`TestPolicyOnlyChange`) and for VRF configurations.
  - When you add a setting, add both the grammar and the rendering, plus a round-trip
    test.
- **`configure terminal` edits text.** It edits the configuration as a text tree
  (`cfgLine`), then posts the whole text. Apply functions run only inside `parseIOS`.
  Sub-modes that reuse another mode's commands swap state during the walk; see
  `inVRFBGP`.
- **Policy-only changes are applied live.** `policyOnlyChange` compares two
  configurations with the policy fields stripped. When only policy differs, `web.go`
  calls `BGP.ApplyPolicy` and `VRFs.ApplyPolicy` instead of restarting.
- **Lock discipline.**
  - BGP calls its hooks (`onBest`, `onVPN`, `onEVPN`) with `b.mu` held.
  - A hook may queue work, but must never call back into a BGP instance.
  - The EVPN and VRF leakers process their queues in their own goroutines.
- **Not programming a route on purpose.** A FIB returns an error wrapping
  `errFIBSkipped`; it is logged at debug level, not as a failure. The VRF FIB does this
  for MPLS routes when the kernel lacks MPLS.

## Testing patterns

- **BGP RIB tests** build instances directly: `policyBGP` / `softBGP` create a speaker with
  fake eBGP and iBGP sessions. Call `addPath`/`withdrawPath`, then inspect `b.dests` or
  `RIBStatus()`.
- **VRF tests** use `newVRFRig` in [vrf_test.go](vrf_test.go): a default instance, one
  VRF instance and a leaker with no dataplane. Call `m.drain()` to process the leak
  queue synchronously.
- **Live tests** ([live_test.go](live_test.go)) run real TCP sessions in-process.
- **CLI tests** run commands against a fake HTTP API (`newFakeRouter`, `newVRFCLI`) and
  check the rendered output with `wantLines`.
- **Kernel FIB** is replaced by `fakeFIB` in unit tests. Netlink message bytes are tested
  through the portable encoders (`TestRouteMsgVRF`).

## Lab facts (Docker Desktop on WSL2)

- **Kernel features:**
  - VRF and VXLAN work.
  - `CONFIG_MPLS_ROUTING` is missing, and modules cannot be loaded. MPLS VPN is verified
    at the control plane only.
- **`/proc/sys` is read-only in the containers.** Set sysctls in `docker-compose.yml`.
- **EVPN test hosts live in network namespaces inside the VTEP containers**, not in
  separate containers. Docker's bridge ports use hairpin mode, which reflects floods and
  loops EVPN bridges.
- **FRR 10.2.1** prints IPv4-mapped IPv6 next hops in hex (`::ffff:a5b:402`).
