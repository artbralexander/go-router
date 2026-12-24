# Notes for coding agents

bgprouter is a from-scratch Linux router in Go: BGP/MP-BGP, OSPFv2, IS-IS, EVPN/VXLAN,
VRFs with VPNv4/VPNv6, home-router services, a Cisco-style CLI and a web UI.
[README.md](README.md) describes the features, and [docs/](docs/) explains each area
(configuration, routing, VRF/VPN, EVPN, home-router services, operations,
architecture). This file covers how to work on the code.

## Work in a worktree on a feature branch

**Start every new feature in its own git worktree on its own branch.** Several agents and
the user work in this repository at once; a shared working tree means half-finished edits
break each other's builds and tests.

```sh
git worktree add ../bgprouter-<feature> -b <feature> main   # one worktree and branch per feature
cd ../bgprouter-<feature>                                     # work, test and commit here
```

- One feature per branch. Do not mix unrelated changes, and do not edit `main` directly
  while a feature is in progress.
- Commit small and often on the branch. Run the checks below before you merge.
- Merge into `main` only when the checks pass and the user wants it.
- Always run `git push origin main` after merging into `main` or committing directly
  to `main`. No separate push request is needed. Verify that the push succeeded.
- **After every merge into `main`, rebuild the VM images and the installer ISO from
  `main` and boot-test them.** This step is required: the Hyper-V and QEMU images and the
  ISO must never lag the code. Build in a private daemon named after the main checkout, as
  in [the VM image commands](#give-each-worktree-its-own-test-environment), but from the
  `main` checkout and with `VERSION` set, because the source copy has no `.git`:
  `VERSION=<version>-$(git rev-parse --short HEAD)-$(date +%Y%m%d%H%M)`. The build must
  produce `vm/out/bgprouter.iso` too. Copy `vm/out/` back to the host. Then:
  - boot `vm/out/bgprouter.raw` under QEMU: log in on the serial console (`linux` /
    `bgprouter`) and check that `rc-service bgprouter status` says started and that
    `bgprouter cli -c "show version"` shows the merged commit. `lab/wgmesh/vm-boot.sh`
    shows how to drive QEMU with `expect` in a container.
  - boot `vm/out/bgprouter.iso` under QEMU, install it onto a blank disk, boot the
    installed disk and make the same two checks there. `lab/install/vm.sh` does it (run it
    inside the private daemon; `/dev/kvm` makes it fast), with `EXPECT=<commit>`:
    `EXPECT=$(git rev-parse --short HEAD) bash lab/install/vm.sh vm/out/bgprouter.iso`
- When the branch is merged, remove it: `git worktree remove ../bgprouter-<feature>` and
  `git branch -d <feature>`.
- Do not touch another agent's worktree or branch.
- Small fixes and documentation-only changes may go straight to `main` when the user asks.

## Give each worktree its own test environment

A worktree keeps your source apart, but not the Docker that runs it. The lab has a fixed
project name (`bgplab`), fixed container names, fixed subnets and a fixed image tag
(`bgplab-gorouter`). On the shared daemon, `docker compose up` from one worktree replaces
the containers another agent is testing against, and `vm/build.sh` can package another
branch's binary.

**So run every lab, and everything that builds or reuses a lab image, inside a private
Docker daemon named after your worktree.** It has its own containers, images and
networks. In Git Bash, from your worktree:

```sh
export MSYS_NO_PATHCONV=1
lab=$(basename "$PWD")-dind

# once per branch
docker run -d --name $lab --privileged -e DOCKER_TLS_CERTDIR= docker:dind
until docker exec $lab docker info >/dev/null 2>&1; do sleep 2; done
docker exec $lab apk add -q bash
# saves downloads: the images this machine keeps (bash lab/images.sh fill $lab keeps missing ones)
bash lab/images.sh load $lab

# after every change: copy the source (uncommitted files too) into a new directory, then
# test the copy. A new directory needs no `rm -rf` to drop deleted files.
src=/src-$(date +%s)
docker exec $lab mkdir $src
git ls-files -co --exclude-standard -z | tar --null -T - -c | docker exec -i $lab tar x -C $src
# --force-recreate: running containers still hold the config files of the previous copy
docker exec -w $src $lab sh -c 'docker compose up -d --build --force-recreate && bash lab/verify.sh'

# VM images and installer ISO: when needed on a branch, and always after a merge into
# main (see above). vm/build.sh writes vm/out/bgprouter.iso as well, and the docker cp
# below brings it back with the rest of vm/out/
# build the lab image first: vm/build.sh reuses an existing one, even if it is stale.
# The copy has no .git, so pass VERSION or the image loses its commit.
ver="$(sed -n 's/^var version = "\(.*\)"$/\1/p' main.go)-$(git rev-parse --short HEAD)-$(date +%Y%m%d%H%M)"
docker exec -w $src $lab sh -c "docker compose build && VERSION=$ver bash vm/build.sh"
mkdir -p vm/out && docker cp $lab:$src/vm/out/. vm/out/

# when the branch is merged
docker rm -f -v $lab
```

- `bash lab/test.sh SUITE...` does all of this for any suite: the daemon, the images, the
  copy, the run and the results ([docs/operations.md](docs/operations.md#running-the-test-suites)).
- Run the other labs under `lab/` the same way. Use `docker exec $lab ...` for the
  `docker logs` and `docker exec` debugging commands below.
- Do not run `docker compose up`, `down` or `restart`, `lab/verify.sh` or `vm/build.sh`
  against the host daemon, unless the user asks you to start the lab there for their own use.
- Anything you do start on the host daemon gets your worktree's name in its container,
  image and volume names. Never use a fixed name that another agent could also use.
- Remove or stop only what you started. For compose containers, this shows the owner:
  `docker ps --format '{{.Names}} {{.Label "com.docker.compose.project.working_dir"}}'`.
- The CPU is still shared. Run every heavy job (a lab, an image build, the whole Go suite)
  through the queue: `bash lab/slot.sh CMD...` waits for one of the machine's slots;
  `lab/test.sh` does it itself. A timing-sensitive check can still fail on a loaded
  machine, so rerun it before you treat it as a bug. A unit test that fails only under load
  is a bug of the test: fix its cause, do not raise its limit.
- `lab/gotest.sh` and unnamed `docker run --rm` containers need no private daemon.

## Document every feature

**A feature is not finished until it is documented.** Code without documentation is
invisible to operators: they cannot configure, run or debug what they do not know exists.
Write the documentation in the same change as the code, not afterwards, and treat a missing
or stale document as a failing check.

- **Behaviour change:** update the matching document in `docs/`. If no document covers the
  area, write one and link it from [README.md](README.md).
- **Configuration command:** add it to [docs/configuration.md](docs/configuration.md), with
  an example.
- **`show` command or HTTP endpoint:** add it to [docs/cli-reference.md](docs/cli-reference.md).
- **Operational impact** (a new failure mode, metric, log line or lab check): add it to
  [docs/operations.md](docs/operations.md), including a troubleshooting row where an operator
  could get stuck.
- **Design that is not obvious from the code** (why, trade-offs, wire formats, security
  cost): put it in the area's internals or design document.
- **Code map:** add new files to the table below.
- **Removed or renamed behaviour:** delete or fix every mention. Stale documentation is
  worse than none.

`TestOperatorReferenceCoversCommands` and `TestConfigKeywordsDocumented` fail if you forget
commands, endpoints or keywords, but they cannot judge whether the explanation is good.
Describe what the feature does, when to use it, its defaults, and what can go wrong.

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
- **Old configurations must keep booting.** bgprouter runs on real systems, and they
  boot from the configuration an older release saved. A change to the configuration
  syntax (IOS text or JSON) that would make an older configuration fail to load, or
  load with a different meaning, must translate the old form to the new one at load
  time, in `parseIOS`/`parseConfig`, so the router comes up with the same behaviour.
  - Prefer additive changes: new keywords and fields with defaults that keep the old
    behaviour. Never repurpose an existing keyword or JSON field.
  - When a break cannot be avoided, write a one-time conversion (as
    `migrateActivation` in [bgp_af.go](bgp_af.go) does), log once at info level what
    it changed, and let the next save write the new form.
  - Do not turn something an old configuration contains into a validation error.
    Translate it, or ignore it with a warning, but never stop the boot.
  - Add a test that loads the old form and checks the result. When a release changes
    the syntax, add its configurations to `testdata/config-compat/` (with the
    `.expected` rendering): `TestOlderConfigurationsStillLoad` must keep passing for every older file.
  - Document the change and the translation in the area's document and in
    [docs/upgrades.md](docs/upgrades.md).
- **Every new feature must work on both dataplanes: the Linux kernel and VPP
  (`dataplane vpp`, see [docs/vpp.md](docs/vpp.md)).** On VPP, forward in VPP where
  VPP can: program it over the binary API ([vppapi_msg.go](vppapi_msg.go),
  [vpp_fib.go](vpp_fib.go)). Where it cannot, hand the traffic to the kernel through
  the fallback (a kernel-mode port or the door), and name the reason in
  `vppPortModes` so that `show dataplane` shows it. A feature that only works on the
  kernel dataplane is not finished. Test both: unit tests with the fake VPP API in
  `vpp_fib_test.go`, and a check in `lab/vpp/inside.sh` (run with
  `bash lab/vpp/verify.sh`) next to the kernel lab's check.

## Checks before you finish

```sh
gofmt -l .                       # must print nothing
go vet . && GOOS=linux go vet .  # both platforms
bash lab/gotest.sh -count=1 .    # 2-3 min on a busy machine
docker compose up -d --build && bash lab/verify.sh   # when protocol or dataplane code changed
```

Run the lab command in your worktree's
[private Docker daemon](#give-each-worktree-its-own-test-environment).

[Running the tests](#running-the-tests) below covers each layer in detail.

## Running the tests

`bash lab/test.sh list` shows every suite; `bash lab/test.sh quick` is the one to run after
each change. There are three layers. Run the cheapest layer that can show your change works, then the
others before you finish.

| Layer | Command | Time | Needs |
|---|---|---|---|
| Unit and in-process tests | `bash lab/gotest.sh -count=1 .` | 2-3 min on a machine shared with other agents | Go only, any OS |
| Linux and race detector | `docker run --rm -v "$(pwd -W):/src" -w /src golang:1.24 go test -race -count=1 .` | ~1-2 min (first run pulls the image) | Docker |
| Lab against FRR | `docker compose up -d --build && bash lab/verify.sh` | checks ~3–4 min, plus the image build | Docker, Bash |

### Unit tests

- **On Windows, never run `go test`, `go run` or a built `bgprouter.exe` directly.** Every
  test run is a new program that listens on the network, and Windows interrupts the user with a
  permission prompt each time. `bash lab/gotest.sh ARGS` is `go test ARGS` in a Linux container
  (and plain `go test` on other systems); `lab/test.sh` uses it too. `go vet`, `go build` and
  `gofmt` are fine. Do nothing else that asks for administrator rights either.
- Everything is in package `main`, so `go test .` runs all of it. Use `-count=1`: cached
  results hide flaky tests.
- **Keep the suite fast.** Most of its time is spent waiting, not computing.
  - A test that runs protocol labs on real timers calls `t.Parallel()`, and so do its
    slow subtests.
  - Parallel tests share package variables. A lab that needs short timers sets them once
    in an `init` in its `_test.go` file; it never changes and restores them per test.
  - The CLI end-to-end rig (`newE2ERig`) applies a reload before it answers, so tests do
    not sleep waiting for one. Do not add fixed sleeps to it.
    Tests that use it (`newModelRig` too) do not call `t.Parallel()`: the routers share
    package state, and one test then sees the configuration of another.
- **Run a subset** with `-run`, which takes a regex over test names. Areas use common
  prefixes:

  | Area | Pattern | File |
  |---|---|---|
  | VRF / VPN / type-5 | `-run 'VRF\|VPN\|ParseRD\|RouteMsg'` | vrf_test.go |
  | Policy, communities, route-maps | `-run 'Community\|RouteMap\|Prefix\|Policy'` | policy_test.go |
  | Soft reconfiguration, route refresh | `-run 'Soft\|Refresh\|ApplyPolicy'` | soft_test.go |
  | BGP/OSPF/IS-IS/EVPN codecs and best path | `-run 'BGP\|OSPF\|ISIS\|EVPN'` | codec_test.go |
  | Real TCP sessions (two speakers on 127.0.0.1/127.0.0.2) | `-run Live` | live_test.go |
  | CLI show output and `configure terminal` | `-run CLI` | cli_show_test.go, cli_test.go |
  | IOS parse/render round trips | `-run IOS` | ios_test.go |
  | DHCP, RA, firewall, DNS, WAN | `-run 'DHCP\|RA\|Firewall\|DNS\|WAN'` | services_test.go, dns_test.go, wan_test.go |
  | Line editor | `-run 'LineEditor\|Complete'` | lineedit_test.go |
  | Web UI and config API | `-run 'Web\|ConfigValidation'` | web_test.go |

- **Look at real output** with `go test -count=1 -v -run TestName .`; tests log with
  `t.Log`. To see what a CLI command prints, write a throwaway test that calls
  `cliRun(t, c, out, "show ...")` on `newVRFCLI` or `newFakeRouter`, run it with `-v`, and
  delete it.
- **Platform differences:**
  - `-race` needs cgo, which the Windows setup lacks. Use the `golang:1.24` container
    command from the table, which also runs the tests on Linux with the minimum
    supported Go.
  - `TestWriteSysctlPath` skips when `/proc/sys` is absent.
  - The live tests skip if they cannot listen on 127.0.0.2.
- **No root or kernel needed.** Unit tests never touch the kernel: RIBs use `fakeFIB`
  (or `nil`), and the VRF leaker runs with a nil dataplane. Kernel behaviour is only
  verified in the lab.
- **The Docker image build** also runs `go vet` and `go test`, beside the compiler. If either fails,
  `docker compose up --build` fails with the test output.

### General tests that find new bugs by themselves

These read the grammar, the lab configurations and the documentation examples, so a new
command, endpoint or parser is covered without a new test, and a failure may be about your
feature although its name says nothing of it.

| Test | What must hold |
|---|---|
| `TestDiff...` ([cfgdiff_test.go](cfgdiff_test.go)) | Typing a configuration line by line, in any order, removing each line and typing it again, saving and loading: always the router that a fresh start gives. `LAB_FULL=1` takes every configuration |
| `TestCLITypedLineKeepsTheOthers` ([clikeep_test.go](clikeep_test.go)) | A typed line removes no other line, except where a rule says that it replaces it |
| `TestNoOverwrite...` ([overwrite_test.go](overwrite_test.go)) | A setting of one address family, VRF or neighbor survives the same setting of another |
| `TestSweepGrammar` ([cfgsweep_test.go](cfgsweep_test.go)) | Every configuration command is accepted, saved, loaded and removed. `LAB_SWEEP=all` |
| `TestStatefulConfig` ([cfgstateful_test.go](cfgstateful_test.go)) | The same after random sequences of operations; a failure is reduced |
| `TestAPIStalledClientBlocksNobody` ([api_block_test.go](api_block_test.go)) | No endpoint keeps the state lock while it waits for its client |
| `TestParsersReject...`, `FuzzWire` ([wire_fuzz_test.go](wire_fuzz_test.go)) | No message makes a parser panic. Add a new parser to `wireParsers` and a valid message to `wireSeeds` |
| `bash lab/test.sh kernel` ([lab/kernel](lab/kernel/run.sh)) | After changes, reverts and rollbacks the kernel equals a fresh boot. Run it when a unit's `start`, `stop` or `update` changes |

Bugs that are known and not fixed yet are listed next to these tests with the reason. A
rule whose bug is gone fails the test: delete the rule in the change that fixes the bug.

### The network lab

`labnet/` is a 12-node Go+FRR network (see [README](README.md)). `python labnet/gen.py N`
regenerates every config. Rules learned the hard way:

- Run one `verify.sh` at a time (the BFD sections pause containers), and do not edit a
  running script: bash reads it incrementally.
- Link-failure tests use `ip link set ... down`, not `docker network disconnect`, because
  Docker cannot re-attach while the router holds a route for the subnet. Linux flushes
  IPv6 global addresses on link down; `linkset` restores them.
- Do not edit repository files while `docker build` copies the context: the build runs
  `go vet` and `go test` on whatever it copied.

### The lab

**Start or refresh it** (run these in your
[private Docker daemon](#give-each-worktree-its-own-test-environment), not on the host):

```sh
docker compose up -d --build                 # after Go or lab file changes (rebuilds go-router)
docker compose up -d --force-recreate gorouter   # fresh router state, no rebuild
docker compose up -d --force-recreate        # also restart the FRR routers (after editing lab/frr-*)
```

- The FRR containers mount their `frr.conf` and `setup.sh` from `lab/`. Changing those
  needs a recreate of that container, not a rebuild.
- Never use `docker compose restart`: stale `/var/run/netns` entries stop the test-host
  veths from being created, and the router exits at startup with `evpn vni 10100: ... no
  such network interface`.

**Agents on Windows: use Git Bash, not the `bash` that PowerShell finds.**
- From PowerShell, `bash` resolves to `C:\WINDOWS\system32\bash.exe`, which starts WSL
  Ubuntu. Docker Desktop's WSL integration is not enabled for that distro, so every
  `docker` call in the script fails with "The command 'docker' could not be found in
  this WSL 2 distro".
- `check` throws away command output, so the checks fail without explanation. Each
  `wait_for` also retries for its full timeout (up to 90 s), so the run usually hits the
  tool's 2-minute timeout before it prints anything.
- Run it with the Bash tool, which is Git Bash here, or from PowerShell with
  `& "C:\Program Files\Git\bin\bash.exe" lab/verify.sh`.
- `verify.sh` now checks this itself: if `docker ps` does not list `go-router` and the four
  `frr-*` containers, it exits at once with code 2 and says why. Treat that as "wrong shell
  or lab not started", not as a test failure.
- Run it in the background, or with a timeout of at least 10 minutes. A healthy run
  takes 3–4 minutes.

**Live configuration changes:** `bash lab/reconfig.sh` (about 6 minutes, fresh lab) checks
that changing the running router disturbs only what it should. Run it after changing
[units.go](units.go), [reconcile.go](reconcile.go), a `reconfig_*.go` file or the way a
component starts and stops.

**Run the checks** from the repo root in Git Bash: `bash lab/verify.sh`.
- The script sets `MSYS_NO_PATHCONV=1` itself. Set it too when you run `docker exec`
  by hand, or Git Bash rewrites paths like `/api/...`.
- It prints `PASS`/`FAIL` per check under `== section ==` headings, then
  `passed: N  failed: M`, and exits non-zero on any failure.
- It takes minutes, so run it in the background with output to a file in your scratch
  directory, and read the file once it finishes:
  `bash lab/verify.sh > /path/to/scratch/verify.out 2>&1; grep -v '^  PASS' /path/to/scratch/verify.out`
  (substitute your scratch directory).
  Do not pipe it through `tail`, which shows nothing until the end.
- **Run it on a fresh router.** Each run changes the router's policy live (soft
  reconfiguration section) and leaves it changed. Recreate `gorouter` before every run.

**Sections, in order:**
1. Control plane: BGP, OSPF and IS-IS adjacencies and route exchange.
2. Communities and route-maps.
3. Soft reconfiguration.
4. Kernel FIB.
5. IPv4 forwarding.
6. IPv6 / MP-BGP.
7. EVPN L2 (VNI 10100).
8. VRF `red` (type-5).
9. VRF `blue` (VPNv4/VPNv6).
10. Stability.

There is no option to run one section. To re-check a single item, copy its `sh -c '...'`
command out of `lab/verify.sh` and run it on its own.

**Writing a check:**
- Use `wait_for SECONDS "name" cmd...` for anything that depends on convergence. Use
  `check` only for state that must already be true.
- After `gorouter` is recreated, FRR keeps the old session, and its routes, until the
  30 s hold timer expires. So a check that runs right after a recreate needs 60 s, not
  30 s.
- **Grep the output each daemon actually prints:**
  - Our CLI prints the interface before `onlink` (`via 10.91.4.3, l3br5000 onlink, vni 5000`).
  - FRR prints IPv4-mapped next hops in hex (`::ffff:a5b:402`).
  - FRR's `bgpTimerUpEstablishedEpoch` jitters by ±1 s; compare it with a tolerance.

**Debugging a failure:**

```sh
docker logs go-router 2>&1 | grep -E 'WARN|ERROR'      # router errors (fib install failed, session down)
docker exec go-router bgprouter cli -c "show bgp summary" -c "show ip route vrf red"
docker logs frr-bgp 2>&1 | tail -20                    # FRR states why it rejected an UPDATE
docker exec frr-bgp vtysh -c "show bgp ipv4 vpn"
docker exec go-router ip route show vrf red            # kernel state; also ip neigh, bridge fdb
docker exec go-router ip netns exec host3 ping -c2 10.200.2.10
```

- **A container exits at startup with "no such file or directory":** a script has CRLF
  line endings. Check with `grep -lU $'\r' lab/* lab/*/*`.
- **A session flaps:** the peer's log names the attribute it rejected.

**Known limit:** the lab kernel (WSL2) has no `CONFIG_MPLS_ROUTING`. MPLS VPN routes
never reach the kernel, which is expected and logged at debug level. Do not add MPLS
forwarding checks here; they go in the VM lab, `bash lab/mpls/run.sh` (about 10 minutes;
`--shell` boots the VM with SSH for debugging). In that VM, detach daemons' stdio or SSH
sessions never end, and note that Go 1.24 listens with Multipath TCP unless told not to,
which breaks TCP MD5 on kernels that have MPTCP.

## Code map

| File(s) | Role |
|---|---|
| [main.go](main.go) | `run()` starts the router through the reconciler and serves the HTTP API; `applyConfig`, `planConfig`, and the reload loop for the few settings that need a restart. |
| [reconcile.go](reconcile.go), [units.go](units.go), [reconfig_net.go](reconfig_net.go), [reconfig_bgp.go](reconfig_bgp.go), [reconfig_igp.go](reconfig_igp.go), [reconfig_vrf.go](reconfig_vrf.go), [reconfig_svc.go](reconfig_svc.go), [cli_commit.go](cli_commit.go) | Incremental configuration: the reconciler, the units, in-place updates per protocol and service, commit mode. See [docs/reconfiguration.md](docs/reconfiguration.md). Lab: `lab/reconfig.sh`. |
| [supervise.go](supervise.go), [guard.go](guard.go), [cli_processes.go](cli_processes.go) | Failure containment: components are retried alone, panics in parsers become errors. Start new long-running parts with `supervisor.start`; defer `recoverInput` in new parsers and add them to `TestParsersRejectRandomInput`. |
| [config.go](config.go), [vrf_config.go](vrf_config.go) | JSON configuration model, defaults and validation (`parseConfig`). |
| [ios.go](ios.go), [ios_policy.go](ios_policy.go) | IOS grammar (one `cliNode` tree per configuration mode), `parseIOS`, `renderIOS`. |
| [rib.go](rib.go) | `MainRIB`: per-protocol candidates, selection by distance, FIB sync, connected routes. One instance per VRF. |
| [flowspec.go](flowspec.go), [flowspec_bpf.go](flowspec_bpf.go), [flowspec_linux.go](flowspec_linux.go) | FlowSpec SAFI 133, validation, tc classifier and attachment. |
| [bgp_ao.go](bgp_ao.go), [bgp_ao_linux.go](bgp_ao_linux.go) | TCP-AO socket key layout, installation and verification. |
| [bmp.go](bmp.go) | BMP v3 collector stream and pre-policy routing snapshots. |
| [rpki.go](rpki.go) (VRPs and origin validation), [rpki_rtr.go](rpki_rtr.go) (RTR versions 0 to 2, router side), [bgp_rpki_multi.go](bgp_rpki_multi.go) (several caches: preference, failover, union), [bgp.go](bgp.go), [bgp_rib.go](bgp_rib.go), [bgp_msg.go](bgp_msg.go) | BGP sessions and FSM; Loc-RIB, best path, export, Adj-RIB-In/Out; wire codec. |
| [aspa.go](aspa.go), [bgp_role.go](bgp_role.go), [rpki_rtr.go](rpki_rtr.go), [lab/aspa](lab/aspa/verify.sh), [lab/stayrtr](lab/stayrtr/verify.sh) (StayRTR as the cache), [lab/rtrtr](lab/rtrtr/verify.sh) (RTRTR: ASPA over RTR version 2) | Route leak protection, see [docs/routing.md](docs/routing.md#bgp-roles-and-only-to-customer): BGP roles and the Only to Customer attribute (RFC 9234: `checkRole` on the OPEN, `otcMark`/`otcLeak` on receipt, `otcOut` on sending); ASPA verification (`verify`, draft-ietf-sidrops-aspa-verification-34, tested with its examples in `aspa_test.go`), `match rpki`/`match aspa`, the explanations (`explain`) and `/api/bgp/aspa`, `/api/bgp/leaks`; the RTR client with its version fallback. Every path that has a validation state is kept in `session.rovIn`, so new records revalidate without asking the neighbor (`installRPKI`). When a new draft revision changes the ASPA PDU or the procedure, change the version named in the docs too. The lab has its own cache (`rtrd.go`) and FRR for the roles. |
| [bgp_rfc7606_test.go](bgp_rfc7606_test.go) | Error handling for malformed UPDATEs (RFC 7606), implemented in `decodeUpdateOpts` ([bgp_msg.go](bgp_msg.go)) and `handleUpdate`: which errors withdraw the routes, which drop the attribute, which still reset the session. A new attribute needs its case here. |
| [bgp_as4.go](bgp_as4.go), [bgp_harden_test.go](bgp_harden_test.go) | Neighbors without 4-byte AS support (RFC 6793): AS4_PATH and AS4_AGGREGATOR merged on receipt and added on sending. The test file also covers the router ID check, OPEN parameter packing, oversize routes, the output queue cap and timer validation. |
| [bgp_localas.go](bgp_localas.go), [bgp_localas_test.go](bgp_localas_test.go) | `neighbor X local-as`: which local-as is in effect (`effectiveLocalAS`; impossible ones are ignored, never refused), the session kind it gives (`neighborKind`, set on the peer by `setKind`), used by `openAS`, the inbound loop check and the AS path rewriting in [bgp_rib.go](bgp_rib.go). See [docs/routing.md](docs/routing.md#local-as). |
| [bgp_afpolicy.go](bgp_afpolicy.go), [bgp_afpolicy_test.go](bgp_afpolicy_test.go) | Neighbor prefix-list, route-map and filter-list per address family (`AFPolicy`): `familyPolicy` picks the filters for a route's family in `importPolicy`/`exportPolicy`, `mergeAFPolicy` inherits them from the peer group per filter, `settleAFPolicy` (in `parseConfig`) checks the keys and keeps VRF neighbors in one canonical form so the round trip holds. |
| [bgp_af.go](bgp_af.go), [bgp_af_test.go](bgp_af_test.go) | BGP address-family activation: per-family activated/deactivated/inherited state, `bgp default ipv4-unicast`, peer-group inheritance (`effective` resolves `Families`), and the one-time conversion of configurations from before (`migrateActivation`). `TestBGPAFOldConfigurationsNegotiateTheSame` compares the OPEN families of every lab and compatibility configuration with the old rule. |
| [bgp_gr.go](bgp_gr.go), [bgp_grrestart.go](bgp_grrestart.go), [bgp_gr_linux.go](bgp_gr_linux.go), [cli_bgpgr.go](cli_bgpgr.go) | BGP graceful restart: helper (stale paths) and restarting speaker (graceful stop keeps kernel routes, `grExiting` freezes the FIB, marker file, R/F/N bits, End-of-RIB deferral, sweep of kernel routes not written again, Hard Reset); `show ip bgp neighbors` GR lines. See [docs/routing.md](docs/routing.md#graceful-restart). Labs: `lab/gr/verify.sh` (FRR helper, ping loss across restarts), `lab/scenarios/restart.sh`. |
| [bgp_rtc.go](bgp_rtc.go), [bgp_rtc_test.go](bgp_rtc_test.go) | Route Target Constraints (RFC 4684), membership and VPN export filtering. |
| [bgp_afopts.go](bgp_afopts.go), [bgp_pic.go](bgp_pic.go), [rib_pic.go](rib_pic.go), [bgp_bestext.go](bgp_bestext.go), [bgp_orf.go](bgp_orf.go), [bgp_ribpolicy.go](bgp_ribpolicy.go), [bgp_aigp.go](bgp_aigp.go), [bgp_slowpeer.go](bgp_slowpeer.go), [bgp_fibpending.go](bgp_fibpending.go), [bgp_linkbw.go](bgp_linkbw.go) | BGP options per address family, see [docs/routing.md](docs/routing.md#backup-paths-pic): grammar, rendering and in-place changes (`extrasChanged`); backup paths (BGP's choice; the RIB's switch on link, next hop, BFD or LSP loss); best external; outbound route filtering (RFC 5291/5292); `table-map`, `backdoor`, `unsuppress-map`; AIGP (RFC 7311); slow peers; `suppress-fib-pending` (`fibTrack` has its own lock: the VPP writer reports to it and must never take the RIB's); link bandwidth and weights. FRR lab with loss measurement: [lab/bgpextras](lab/bgpextras/verify.sh). |
| [bgp_template.go](bgp_template.go), [bgp_llgr.go](bgp_llgr.go) | BGP peer templates (`template peer-session/peer-policy`, resolved into each neighbor in `merged()`, grammar cloned from the peer-group commands, `show ip bgp template`); long-lived graceful restart (RFC 9494, capability 71, the long-lived phase after the GR helper's). FRR lab: [lab/protocols4](lab/protocols4/verify.sh). |
| [bgp_ls_msg.go](bgp_ls_msg.go), [bgp_ls.go](bgp_ls.go), [bgp_ls_db.go](bgp_ls_db.go), [bgp_ls_ospf.go](bgp_ls_ospf.go), [bgp_ls_ospf6.go](bgp_ls_ospf6.go), [bgp_ls_isis.go](bgp_ls_isis.go), [bgp_ls_show.go](bgp_ls_show.go), [cli_bgpls.go](cli_bgpls.go) | BGP link state (RFC 9552), see [docs/routing.md](docs/routing.md#bgp-link-state): NLRI and attribute codec, which checks syntax only and keeps both as received (`nlri.EVPN`, `pathAttrs.LinkState`); `distribute link-state`, the producer (unit `bgp-link-state`: copy a database under the IGP's lock, then translate and call BGP without it) and the family's error handling in the RIB; the `lsDB` interface and one translation per IGP, where `SR:` marks the places of the segment routing TLVs (RFC 9085); text of routes and TLVs, `/api/bgp/link-state`, `show bgp link-state`. All routers of an area must derive the same routes (`lsAgree` in the tests). Lab: [lab/bgpls](lab/bgpls/verify.sh). |
| [bgp_lu.go](bgp_lu.go), [bgp_lu_test.go](bgp_lu_test.go) | BGP labeled unicast (SAFI 4), label bindings and tests. FRR lab in [lab/bgp-lu](lab/bgp-lu/verify.sh). |
| [vpn_msg.go](vpn_msg.go), [vrf.go](vrf.go) | VPN NLRI, RDs and labels; VRF runtime, route leaking, VRF FIB. See [docs/vrf-vpn.md](docs/vrf-vpn.md). |
| [vpn_export_test.go](vpn_export_test.go), [lab/vpnexport](lab/vpnexport/verify.sh) | VPN export in any order of events: `TestVPNExportAnyOrder` changes VRFs, routes, route targets, sessions and RFC 4684 membership at random and compares the UPDATEs, and `AdjRIBOut`, with the expected table; the lab does it against FRR (one that keeps every route, one that keeps only imported route targets) and a bgprouter with rtfilter. |
| [evpn.go](evpn.go), [evpn_msg.go](evpn_msg.go), [dp_linux.go](dp_linux.go) | EVPN type 2/3/5; bridge, VXLAN, FDB, neighbor and VRF devices over netlink. |
| [evpn_mac.go](evpn_mac.go), [evpn_mh.go](evpn_mh.go), [evpn_mh_config.go](evpn_mh_config.go), [evpn_mh_msg.go](evpn_mh_msg.go), [evpn_mh_bpf.go](evpn_mh_bpf.go), [evpn_mh_linux.go](evpn_mh_linux.go), [cli_evpn_mh.go](cli_evpn_mh.go) | EVPN MAC table and multihoming, see [docs/evpn-multihoming.md](docs/evpn-multihoming.md): `selectMAC` decides where each MAC is (mobility, duplicates, proxies of a segment, hold time) and is the only caller of the FDB writers; the segments' state machine (`evpnMH.run`: links, delay-restore, election, groups, adverts), under `EVPN.mu`, over the `mhDataplane` interface (faked in `evpn_mh_test.go`, whose rig exchanges routes between several VTEPs); model, grammar, `planMH`, `electDF`; route types 1/4, extended communities, nexthop messages; the tc egress filter and the nft marks; the kernel side. `mhHeld` tells `planL2` which member links stay down. Lab: `lab/evpnmh/verify.sh`. |
| [policy.go](policy.go) | Communities, prefix/community/as-path lists, route-maps (`routePolicy.Apply`). |
| [igp_policy.go](igp_policy.go), [ospf_network.go](ospf_network.go), [bgp_qol.go](bgp_qol.go), [vrfleak_bgp.go](vrfleak_bgp.go), [ios_protocols.go](ios_protocols.go), [cli_protocols.go](cli_protocols.go), [protocols_test.go](protocols_test.go) | Routing protocol options: OSPF/OSPFv3 redistribute metric, type and route-map, `default-information originate`, `passive-interface default`, `distance`, `max-metric router-lsa`, `network ... area` (expanded from an interface scan); `distance bgp`; route-map `match source-protocol`/`match tag`/`set tag`/`set metric-type`/`continue`; leaked VRF routes in the importing VRF's BGP; `show ip bgp regexp/community/longer-prefixes`. |
| [ospf.go](ospf.go), [ospf_pkt.go](ospf_pkt.go), [ospf6.go](ospf6.go), [isis.go](isis.go) | IGPs (OSPFv2, OSPFv3, IS-IS). Each watches its interfaces and re-opens one that vanishes and returns. |
| [bgp_bfd_test.go](bgp_bfd_test.go) (strict startup), [bfd.go](bfd.go), [bfd_pkt.go](bfd_pkt.go), [bfd_sock.go](bfd_sock.go) | BFD engine and sockets. Clients (BGP, OSPF, IS-IS, static routes) call `BFD.Watch`; callbacks run with no BFD lock held. |
| [bfd_vrf.go](bfd_vrf.go), [bfd_vrf_test.go](bfd_vrf_test.go), [lab/bfdvrf](lab/bfdvrf/verify.sh) | BFD in VRFs: a session's key names the device its sockets are bound to (an interface or the VRF device), the VRF of a received packet comes from its interface (PKTINFO) and must be the session's (`takes`), repeated socket errors are limited (`mayWarn`). BGP neighbors: `bfdWant`, `followBFD` in [bgp.go](bgp.go). FRR lab with the same addresses in two VRFs and the default table. |
| [track.go](track.go), [sla.go](sla.go), [ios_track.go](ios_track.go), [cli_track.go](cli_track.go), [routing.go](routing.go) | `ip sla` operations and `track` objects, see [docs/policy-routing.md](docs/policy-routing.md): model, validation and the engine (`Tracker`: probes, evaluation with delays, a dispatcher that calls subscribers in order without its lock); ICMP/TCP/HTTP probes bound to a VRF or interface; grammar and rendering; `show ip sla`, `show track`. [routing.go](routing.go) is the routing area's glue: `r.tracker()`, `r.ribOf(vrf)` (a snapshot safe to read while a reconciliation runs), the `track` unit, `/api/ip-sla` and `/api/track`, `validateRouting`. Clients call `r.tracker().Subscribe(id, who, cb)` and `Up(id)`. |
| [sla_msg.go](sla_msg.go), [sla_config.go](sla_config.go), [sla_udp.go](sla_udp.go), [sla_jitter.go](sla_jitter.go), [sla_stats.go](sla_stats.go), [sla_react.go](sla_react.go), [sla_responder.go](sla_responder.go), [sla_snmp.go](sla_snmp.go), [ios_sla.go](ios_sla.go), [cli_sla.go](cli_sla.go) | IP SLA beyond echo and connect, see [docs/policy-routing.md](docs/policy-routing.md#udp-jitter): the RFC 6812 codec (never claim interoperability with IOS's unpublished protocol on port 1967); model and validation; the UDP echo, UDP and ICMP jitter, path echo and DNS probes; jitter, loss, MOS; statistics by hour and history; reactions and triggers, reported by `slaReport` to SNMP, call-home and the event manager; the responder (units `ip-sla-responder`, `ip-sla-key-chain`), which must never answer with more bytes than it got or to another host; grammar; show commands. |
| [static.go](static.go), [ios_static.go](ios_static.go), [cli_static.go](cli_static.go) | Static routes: one manager per table (`staticLinks`) owns the `static` candidate of each prefix and combines its lines: which can forward (track, BFD, link, next hop resolved without the route itself, `nexthop-vrf` lookup in another table through `ribOf`), the lowest distance as one ECMP route with weights, the rest as floating backups; discard routes (`Null0`, `unreachable`, `prohibit`). Grammar (options in any order) and rendering; `show ip static route`, `/api/static`. |
| [pbr.go](pbr.go), [pbr_linux.go](pbr_linux.go), [ios_pbr.go](ios_pbr.go), [cli_pbr.go](cli_pbr.go) | Policy-based routing, see [docs/policy-routing.md](docs/policy-routing.md#policy-based-routing): model and validation (a route-map with PBR clauses is rejected where BGP uses it, `pbrOnlyClause`), the compiler (`compilePBR`: one nft script for `table inet bgprouter_pbr` that marks bits 16-23, depending on the configuration only), the resolver (marks to ip rules and the default route of tables 1000001-1000255; next hops directly connected, tracks, links), the manager that follows state every 2 s and on track changes, `nft`/`ip` backend (`pbrBackend`, faked in `pbr_test.go`), grammar, `show ip policy`, `/api/pbr`. |
| [vrfleak.go](vrfleak.go) | Local route leaking between VRFs by route target, without BGP or MPLS (see [docs/vrf-vpn.md](docs/vrf-vpn.md#local-route-leaking)): pairs from the route targets, the source tables' selected routes copied as protocol `leak` (distance 200, on-link through the source's gateways), export and import maps, `/api/vrf-leak`. |
| [vrfleak_bgp.go](vrfleak_bgp.go), [cli_vrfleak.go](cli_vrfleak.go), [vrfleak_bgp_test.go](vrfleak_bgp_test.go) | Leaked routes in the importing VRF's BGP with the source's attributes (imported paths with `vpnImport.SrcVRF`, which the RIB does not install: the `leak` route forwards), the origin-VRF marker (`Route.LeakFrom`) that stops re-leaking, `show vrf leaks`, `/api/vrf-leak/routes`. One `leakFilter` run decides both copies. |
| [igp_gr.go](igp_gr.go), [igp_gr_linux.go](igp_gr_linux.go), [ospf_gr.go](ospf_gr.go), [ospf6_gr.go](ospf6_gr.go), [ios_igpgr.go](ios_igpgr.go), [igp_gr_test.go](igp_gr_test.go) | OSPF/OSPFv3 graceful restart, restarting side (helper in [ospf_grace.go](ospf_grace.go)): markers, kept protocols (`grKeptProtos`), kernel route listing and the sweep, grace LSA codec, BGP's sweep held back during IGP restarts; grace LSAs at a planned stop, frozen origination and SPF while restarting, exit conditions; grammar and `show` lines. See [docs/routing.md](docs/routing.md#igp-graceful-restart). Lab: `lab/gr/igp.sh` (FRR, both directions, ping loss). |
| [bgp_gshut.go](bgp_gshut.go), [ospf_autocost.go](ospf_autocost.go), [isis_redist.go](isis_redist.go), [ospf_filter.go](ospf_filter.go) | `bgp graceful-shutdown` (RFC 8326), OSPF/OSPFv3 `auto-cost reference-bandwidth` (link speed from sysfs), IS-IS `redistribute ... metric/route-map`, OSPF `area ID filter-list prefix NAME in\|out` on ABR type 3 summaries. Best-path reasons (`betterWhy`) are in [bgp_rib.go](bgp_rib.go). |
| [lab/interas](lab/interas/run.sh) | Inter-AS MPLS VPN lab in the VM (options A, B, C, BGP-only; FRR in any role with `SCENARIO@ROUTER=frr`), see [docs/interas.md](docs/interas.md): `run.sh` (image, binary from `--src`, QEMU), `vm/topo.sh` (namespaces), `vm/cfg.sh` (bgprouter and FRR configurations per scenario), `vm/routers.sh`, `vm/common.sh` (traffic, label stack and failure checks), one script per scenario, `vm/up.sh` for `--shell` debugging; `regress.sh` runs the MPLS-related regression labs. |
| [lab/parity](lab/parity/verify.sh) | An FRR router's deployment over WireGuard, with bgprouter in its place. |
| [lab/frr-flap](lab/frr-flap/verify.sh) | iBGP to an FRR 8.3.1 or 10.2.1 route reflector with `capability dynamic` and `addpath-tx-all-paths`: watches for resets and update loops under churn, and shows where FRR's `No AFI/SAFI activated for peer` reset reason comes from; `loopback.sh` runs the session between loopbacks with BFD while the route to the peer's loopback blips, is deleted from the kernel, and flaps. See [docs/operations.md](docs/operations.md#replacing-an-frr-router). |
| [rib_resolve.go](rib_resolve.go), [bgp_nexthop.go](bgp_nexthop.go) | Next hop resolution, see [docs/routing.md](docs/routing.md#next-hop-resolution): BGP and static routes with a non-connected next hop resolve through the selected routes of any protocol, BGP included, to final gateways (rules and why it settles at the top of the file; `TestResolveSettles` tries random tables). `resolve` caches per address, and evaluates again for a route whose own prefix is in the chain. A candidate that does not resolve is not selected (`usable`), so the next one by distance is used; every address looked up is a dependency (`setDeps`), and `reselect` works through the prefixes a change affects. `labelHop` adds the labels; LDP, LU and VPN transport resolve without plain BGP routes (`igp`). `Gateways` answers for other tables and refuses routes that lead back to the asking one (`Route.via`). BGP asks per path (`pathUsable`), always the RIB as it is now, follows RIB changes (`nextHopLoop`) and uses the IGP metric as a tie-break. |
| [fibwatch.go](fibwatch.go), [fibwatch_linux.go](fibwatch_linux.go) | Keeping the kernel in step with the RIB: the kernel drops routes when an interface goes down or loses an address, without telling for IPv4. The monitor reads rtnetlink link, address and route-delete events (a socket filter drops the route additions), writes the routes through a changed interface again and retries what the kernel refused. `e.inst` must only be set when the kernel has the route. `fibwatch_linux_test.go` needs root and iproute2 (the command is in the file). |
| [sys_linux.go](sys_linux.go), [netlink_msg.go](netlink_msg.go) | Netlink socket, route messages (tables, onlink, MPLS encap), sysctls. |
| [cli.go](cli.go), [cli_show.go](cli_show.go), [cli_config.go](cli_config.go), [lineedit.go](lineedit.go) | Exec-mode command tree, show output, `configure terminal`, line editor. |
| [apisock.go](apisock.go) | The local API's Unix socket: listener (permissions set before the socket gets its name), the client every CLI request uses, `bgprouter api`. `localOnly` handlers answer only requests that arrived on it. A lab that runs several daemons on one filesystem gives each its own `api socket`. |
| [web.go](web.go), [web_auth.go](web_auth.go), [web_tls.go](web_tls.go), [webui/](webui/) | HTTP API helpers and the embedded single-page UI. |
| [l2_config.go](l2_config.go), [l2_plan.go](l2_plan.go), [l2_exec.go](l2_exec.go), [l2_status.go](l2_status.go), [ios_l2.go](ios_l2.go), [cli_l2.go](cli_l2.go) | Layer 2: model and validation, `planL2` (pure: config + kernel state -> `ip`/`bridge` commands), executor and kernel readers, status for `show`, IOS grammar. See [docs/layer2.md](docs/layer2.md); lab in `lab/l2`. |
| [l2_keeper.go](l2_keeper.go), [l2_keeper_test.go](l2_keeper_test.go) | Layer 2 ports whose device was deleted and recreated, see [docs/layer2.md](docs/layer2.md#ports-that-disappear-and-come-back): the `layer2` unit's keeper runs the commands of `planL2` that carry the port's name (`l2Cmd.Dev`: a new per-port command needs it), `portWatch` decides which ports (also for EVPN access ports, `KeepPorts` in [dp_linux.go](dp_linux.go)), `l2Drift` puts ports back that somebody moved, at the next configuration change. Lab: `lab/l2/verify.sh`. |
| [learned.go](learned.go), [learned_test.go](learned_test.go) | Addresses the router assigns by itself (DHCP lease, delegated and general prefixes): the one store behind `WAN.setAddr` and `numberLAN`. It gives them to VPP (`vppDP.setLearned`, merged into the configured ones for ports VPP forwards), ends them with their lifetime, and puts back what a VPP restart or a VRF change took (`restore`, from `applyIfaces`). A new source of learned addresses must use it, not `addrReplace`. |
| [tunnelencap.go](tunnelencap.go), [wgmesh_msg.go](wgmesh_msg.go), [wgmesh_cert.go](wgmesh_cert.go), [wgmesh_config.go](wgmesh_config.go), [keystore.go](keystore.go), [wg_msg.go](wg_msg.go), [wg_linux.go](wg_linux.go), [wgmesh_bgp.go](wgmesh_bgp.go), [wgmesh_local.go](wgmesh_local.go), [wgmesh_plan.go](wgmesh_plan.go), [wgmesh_runtime.go](wgmesh_runtime.go), [wgmesh_cache.go](wgmesh_cache.go), [wgmesh_shared.go](wgmesh_shared.go), [wgmesh_direct.go](wgmesh_direct.go), [wgmesh_rotate.go](wgmesh_rotate.go), [wgmesh_metrics.go](wgmesh_metrics.go), [wgmesh_tool.go](wgmesh_tool.go), [cli_wgmesh.go](cli_wgmesh.go), [wg_underlay.go](wg_underlay.go) | WireGuard mesh, see [docs/wg-mesh-internals.md](docs/wg-mesh-internals.md) (how it works) and [docs/wg-mesh.md](docs/wg-mesh.md) (operating it): RFC 9012 attribute, signed site adverts and certificates, discovery and VPN route admission, a single worker that owns every OS change, a pure planner, and the generic-netlink client (devices it creates carry the alias `bgprouter:wg-mesh`; others are never touched). Lab: `lab/wgmesh/verify.sh`, VM check: `lab/wgmesh/vm-boot.sh`. `TestWGKernel` needs root: run it in `docker run --privileged golang:1.24`. `wg_underlay.go`: WireGuard (plain and mesh) over an underlay VRF: device fwmark `0x10000000 \| table`, ip rules at preference 970, `udp_l3mdev_accept`; unit `wg-underlay`. |
| [ldp.go](ldp.go), [ldp_pkt.go](ldp_pkt.go), [ldp_sock_linux.go](ldp_sock_linux.go), [mpls.go](mpls.go), [mpls_config.go](mpls_config.go), [mpls_setup.go](mpls_setup.go), [label.go](label.go), [ios_mpls.go](ios_mpls.go), [cli_mpls.go](cli_mpls.go), [mpls_ttl.go](mpls_ttl.go), [mpls_ttl_linux.go](mpls_ttl_linux.go) (ICMP time exceeded for labelled packets), [ldp_igp_sync.go](ldp_igp_sync.go) (LDP-IGP synchronization: LDP publishes per-link state, OSPFv2 reads it), [ldp_label.go](ldp_label.go) (what LDP binds: connected/static/IGP routes only, the `mpls ldp label` filter, `No Label` entries, why-no-binding diagnostics) | MPLS and LDP, see [docs/mpls.md](docs/mpls.md): engine and codec, label forwarding table, kernel setup, and label push in the RIB. LDP publishes an atomic label snapshot that the RIB reads with its lock held, so LDP must never call the RIB while holding its own lock in a way the RIB could wait on. Lab: `lab/mpls/run.sh` (QEMU). |
| [label_alloc.go](label_alloc.go), [bgp_labels.go](bgp_labels.go), [mpls_bgp.go](mpls_bgp.go), [mpls_bgp_test.go](mpls_bgp_test.go) | MPLS with BGP labels, see [docs/mpls-bgp.md](docs/mpls-bgp.md): the shared label space with owners (`ldp`, `bgp-vpn`, `bgp-lu`, `vrf:NAME`, `l2vpn`); BGP's own labels for routes passed on with next hop self (inter-AS option B, LU transit), their lifetime, `set mpls-label`, the route-target filter and its route refresh; the `mpls-kernel` unit (kernel MPLS without LDP), labelled input interfaces (`mpls bgp forwarding`, automatic toward connected labelled neighbors), the BGP swap entries in the label table, `show mpls` without LDP. Option C transport through LU routes is in `MainRIB.transport` ([label.go](label.go)). Lab: `lab/mpls-bgp/run.sh` (QEMU, FRR; no IGP, no LDP). |
| [bgp_listen.go](bgp_listen.go), [bgp_listen_linux.go](bgp_listen_linux.go), [bgp_listen_test.go](bgp_listen_test.go), [bgp_listen_linux_test.go](bgp_listen_linux_test.go) | BGP's listening sockets and their TCP MD5 and TCP-AO keys, see [docs/routing.md](docs/routing.md#session-protection): one `bgpListener` per instance (VRFs bound to their device) and per interface neighbor with a key; `wantKeys` (neighbors and listen ranges, made disjoint where the kernel needs it) and `apply` (the difference to what the socket holds; call `syncKeys` after changing `b.peers` or a peer group); `verify` checks every accepted connection's own key through sock_diag: never hand a connection of a neighbor with a key to BGP without it. The Linux tests need root and iproute2 (command in the file); lab: [lab/bgp-keys](lab/bgp-keys/verify.sh), with TCP-AO in QEMU (`ao-vm.sh`). |
| [bgp_unnum.go](bgp_unnum.go), [bgp_unnum_linux.go](bgp_unnum_linux.go), [ios_unnum.go](ios_unnum.go), [cli_unnum.go](cli_unnum.go) | BGP unnumbered (`neighbor IFNAME interface`), see [docs/routing.md](docs/routing.md#bgp-unnumbered): the neighbor's key in `BGP.peers` is `fe80::%IFNAME`, never its address (use `p.name()` to print it, `s.remoteAddr` for the address); router discovery (`raTable`, pure; `ndBackend` faked in the tests), which connections are admitted, the listening socket of a neighbor with a key (`syncListener`), link state for best path selection; the ICMPv6 socket; grammar, rendering and `no`; show lines. FRR lab: [lab/bgp-unnumbered](lab/bgp-unnumbered/verify.sh); on VPP in `lab/vpp/inside.sh`. |
| [bgp_nhself_test.go](bgp_nhself_test.go) | `next-hop-self [all\|force]`: eBGP-learned and local routes get this router's next hop, reflected iBGP routes only with `all` (`exportAttrs` in [bgp_rib.go](bgp_rib.go)); outbound-only neighbor settings are applied by a soft outbound refresh, no session reset (`neighborOutOnly` in [reconfig_bgp.go](reconfig_bgp.go)). |
| [bgp_fallover.go](bgp_fallover.go) | `bgp fast-external-fallover` (on by default): the link monitor ([iface_stats.go](iface_stats.go)) reports an interface going down, and the directly connected eBGP sessions over it (default instance and VRFs) are reset at once. |
| [mpls_fwd.go](mpls_fwd.go), [mpls_bpf.go](mpls_bpf.go), [mpls_bpf_linux.go](mpls_bpf_linux.go), [cli_mpls_fwd.go](cli_mpls_fwd.go) | MPLS forwarding backends, see [docs/mpls-ebpf.md](docs/mpls-ebpf.md): the one writer of the label table (kernel first, then the fast path map; removal in the other order), backend plan and validation; the eBPF program generator (XDP and tc); the runtime (maps, attach, egress table, cleanup); the show commands. `mpls_bpf_test.go` runs the program in the interpreter against a model of the kernel; `mpls_bpf_linux_test.go` (root) and `mpls_dataplane_linux_test.go` (root and kernel MPLS: `lab/mpls/run.sh --bench`) run it in a kernel; `mpls_bench_linux_test.go` is the benchmark ([docs/mpls-ebpf-bench.md](docs/mpls-ebpf-bench.md)); `lab/mpls/hyperv-bench.ps1` runs both in the VM image under Hyper-V. |
| [evpn_irb_config.go](evpn_irb_config.go), [evpn_irb.go](evpn_irb.go), [evpn_host.go](evpn_host.go), [evpn_vrfhost.go](evpn_vrfhost.go), [evpn_irb_msg.go](evpn_irb_msg.go), [evpn_irb_linux.go](evpn_irb_linux.go), [cli_evpn_irb.go](cli_evpn_irb.go) | Gateways and host addresses in VNIs, see [docs/evpn-irb.md](docs/evpn-irb.md): model, grammar, `planIRB` (lines that do not fit are idle, never an error) and the unit `evpn-svi`, which creates the bridges before `interfaces`; the runtime (`evpnIRB`, under `EVPN.mu`) over the `irbDataplane` interface, faked in `evpn_irb_test.go`; `selectHost`, which decides where an address is, called for every address of a MAC when `selectMAC` moves it; host routes in the VRFs, and `localHosts`, which tells them who is here; ARP/ND parser, socket filter and the tc program that keeps the gateway to its VTEP; the kernel side (`TestEVPNIRBKernel` needs root); show and clear. Lab: `lab/evpnirb/verify.sh`. |
| [vpp_evpn.go](vpp_evpn.go), [vpp_evpn_test.go](vpp_evpn_test.go) | EVPN in VPP, see [docs/vpp.md](docs/vpp.md#evpn): when it can run there, bridge domains, VXLAN tunnels, BVIs and static MACs programmed in stages by the VPP writer, learned MACs read back from VPP, the L3VNI wrapper of the VRF dataplane. Lab: `lab/vpp/verify.sh`. |
| [igp_vrf.go](igp_vrf.go), [igp_vrf_test.go](igp_vrf_test.go), [lab/igpvrf](lab/igpvrf/verify.sh) | OSPF, OSPFv3 and IS-IS instances in VRFs (`router ospf N vrf NAME`, `ipv6 router ospf N vrf NAME`, `router isis [TAG] vrf NAME`), see [docs/vrf-vpn.md](docs/vrf-vpn.md#igp-instances-in-a-vrf): `igpInstances` and `igpView` (the default instances' validators, renderers and planners run on a view with a VRF's sections), the IOS builder state and `moveVRFIGPIfaces` (interface lines of a VRF member go to its VRF's instance only when the text defines one, so old configurations load unchanged), units `ospf vrf NAME` etc. on the VRF's RIB, interfaces limited to the VRF's members (`resolveIfaceIn`, `scanIPv4In`), `?vrf=` on the APIs, the `no router` cascade per instance. FRR lab: `lab/igpvrf/verify.sh`. |
| [ospf_external.go](ospf_external.go), [ospf_lsid.go](ospf_lsid.go), [ospf_opaque.go](ospf_opaque.go), [ospf_seq.go](ospf_seq.go), [ospf6_interop.go](ospf6_interop.go), [isis_interop.go](isis_interop.go), [lab/igpinterop](lab/igpinterop/verify.sh) | What only shows with another implementation: OSPFv2 forwarding addresses, NSSA translation and the summary pass between SPF runs; link state IDs of prefixes that share an address (RFC 2328 appendix E); opaque LSAs; sequence numbers that continue after a flush; OSPFv3 unknown LSA types, R and V6 bits, router LSAs in parts, forwarding addresses, tags; IS-IS metric limits, SNP sizes and ranges, LSP refresh. The comparison with FRR, with the gaps still open, is [docs/igp-parity.md](docs/igp-parity.md): update it with every IGP feature. |
| [ospf6_af.go](ospf6_af.go), [ospfv3_config.go](ospfv3_config.go), [ios_ospfv3.go](ios_ospfv3.go), [cli_ospfv3.go](cli_ospfv3.go), [ospfv3_redist.go](ospfv3_redist.go) | OSPFv3 address families (RFC 5838), see [docs/routing.md](docs/routing.md#ospfv3-address-families): what differs in the engine between an IPv6 and an IPv4 instance (options, prefixes and next hops on the wire, MTU, RIB routes per family); the `router ospfv3` model as typed, and `settleOSPFv3`, which resolves it into one `OSPF6Config` per family and table (`Config.ospf6In`, returned by `igpInstances`, never saved); IOS XE grammar (router-mode nodes copied from `ipv6 router ospf`, so a command added there must be listed in `addOSPFv3Grammar`) and rendering; `redistribute ospfv3 N`, a checked spelling of `redistribute ospf6`; `show`/`clear ospfv3` and `/api/ospfv3`. No source file may end in `_ios.go`: Go reads that as a build constraint. Lab against BIRD 2: `lab/ospf6af/verify.sh`. |
| [ospf_summary.go](ospf_summary.go), [ospf_areaopts.go](ospf_areaopts.go), [ospf_ifopts.go](ospf_ifopts.go), [ospf_show.go](ospf_show.go), [ospf_ddguard.go](ospf_ddguard.go), [ospf_cli.go](ospf_cli.go), [ospf_areas_test.go](ospf_areas_test.go), [lab/ospfareas](lab/ospfareas/verify.sh) | OSPFv2 options, see [docs/configuration.md](docs/configuration.md#ospf-areas-summaries-and-timers): `summary-address`, `nssa range` and the discard routes; area settings applied in place (`applyAreas`), NSSA options, area authentication, virtual-link options; per-interface timers, fast hellos, MD5 keys and their rollover, `maximum-paths`; the detailed `show ip ospf` views, `/api/ospf/database`, `/api/ospf/border-routers` and `clear ip ospf`; the one spelling `configure terminal` gives area IDs and masks (`ospfSpelling`), so that a line finds the one it means. FRR lab: `lab/ospfareas/verify.sh`. |
| [ospf6_opts.go](ospf6_opts.go), [ospf6_ifopts.go](ospf6_ifopts.go), [ospf6_vlink.go](ospf6_vlink.go), [ospf_redistopts.go](ospf_redistopts.go), [ios_ospf6opts.go](ios_ospf6opts.go), [cli_ospf6opts.go](cli_ospf6opts.go), [ospf6_opts_test.go](ospf6_opts_test.go), [ospf6_vlink_test.go](ospf6_vlink_test.go), [lab/ospf6parity](lab/ospf6parity/verify.sh) | OSPFv3 options, see [docs/configuration.md](docs/configuration.md#ospfv3-options): area and external options applied in place (`applyAreas`; the summary code is shared with OSPFv2, `summariseExt`), prefix suppression; interface options, point-to-multipoint and NBMA; virtual links over the sham link socket (`remote` is the one address such a link talks to; skip `virtual()` interfaces wherever kernel interfaces are meant); `default-metric`, `distribute-list` and `log-adjacency-changes` of OSPFv2 and OSPFv3; grammar for both `ipv6 router ospf` and `router ospfv3` (which commands belong to an address family only is in `addOSPFv3Grammar`); LSA contents, border routers and the clear commands. FRR and BIRD lab: `lab/ospf6parity/verify.sh`. |
| [ospf_p2mp.go](ospf_p2mp.go) | OSPFv2 point-to-multipoint, point-to-multipoint non-broadcast and NBMA networks: configured neighbors, unicast hellos and flooding, polling, the p2mp router LSA links. Small hooks in `ospf.go`; FRR lab: [lab/protocols4](lab/protocols4/verify.sh). |
| [ospf_pe.go](ospf_pe.go), [ospf6_pe.go](ospf6_pe.go), [ospf_sham.go](ospf_sham.go), [ospf6_sham.go](ospf6_sham.go), [ospf_sham_linux.go](ospf_sham_linux.go), [lab/shamlink](lab/shamlink/verify.sh) | OSPF as PE-CE protocol and sham links, see [docs/vrf-vpn.md](docs/vrf-vpn.md#ospf-as-pe-ce-protocol): domain IDs and the OSPF communities (`Route.ospf`, `pathAttrs.ospf`), type 3 or 5 for VPN routes (`ospfPE.fromVPN`), DN bit and tag checks, all off unless the instance is a PE (`peActive`); sham links as interfaces without a device (`ospfIface.sham`), up while `MainRIB.shamDown` finds the far end's VPN route, whose routes stay out of the RIB because BGP's forward (`viaSham`); connected networks exported as OSPF's (`SetAttached`); the raw socket. Labs: `lab/shamlink/verify.sh` (EVPN type-5), `lab/shamlink/vm.sh` (MPLS, VM). |
| [igp_secondary_test.go](igp_secondary_test.go), [lab/igpsecondary](lab/igpsecondary/verify.sh) | Secondary addresses in OSPFv2 (`secondaries` in [ospf_network.go](ospf_network.go): all with `ip ospf N area`, those covered by a statement of the same area with `network`) and IS-IS (`secondaryNets` in [iface.go](iface.go)), and address changes picked up live by OSPF, OSPFv3 and IS-IS without a reset. FRR lab for all three. |
| [ospf_unnumbered_test.go](ospf_unnumbered_test.go), [lab/ospfunnum](lab/ospfunnum/verify.sh) | Unnumbered OSPF links (a /32 on a non-loopback interface, `isUnnumbered` in [ospf.go](ospf.go)): point-to-point, packets to AllSPFRouters, ifindex as Link Data (`ifaceInArea` matches it), no stub, on-link routes (`nhOnlink`); OSPFv3 over link-local addresses only. The FRR lab runs both in real kernels with two links borrowing one address. |
| [ldp_protect.go](ldp_protect.go) | LDP session protection: targeted adjacencies to neighbors with a link adjacency, kept for the duration after the link goes; its own reconciler unit. In-memory test only (no kernel MPLS in Docker). |
| [tcprog.go](tcprog.go), [tcprog_linux.go](tcprog_linux.go), [tcprog_test.go](tcprog_test.go), [tcprog_linux_test.go](tcprog_linux_test.go) (root: the verifier) | The switching features' classifiers (eBPF, tc ingress and egress): the order of all programs on a port, programs with shared maps, attaching and following ports, removing what is not configured any more at the start. `fakePorts` runs them in the interpreter, several features on one port. A classifier that lets a frame pass must answer `tcActUnspec`. |
| [span.go](span.go), [span_bpf.go](span_bpf.go), [ios_span.go](ios_span.go), [cli_span.go](cli_span.go) | Port mirroring (`monitor session`), see [docs/switching.md](docs/switching.md): model and validation, the plan (which slots each port feeds), the engine and the `erspan` devices `spanN`; programs; grammar; show. |
| [storm.go](storm.go), [storm_bpf.go](storm_bpf.go), [errdisable.go](errdisable.go) | Storm control (levels, thresholds, actions, grammar, show; the program counts per second and blocks) and the registry of err-disabled ports with `errdisable recovery`: a feature that shuts a port down goes through `errDisabled.disable` and `clear`, never `ip link` itself; a feature that keeps a port down for a reason of its own raises it with `errDisabled.raise`. |
| [pvlan.go](pvlan.go), [pvlan_bpf.go](pvlan_bpf.go) | Private VLANs: the whole domain is the primary VLAN on the bridge, two classifiers decide who reaches whom (`skb->tc_index` carries the secondary VLAN). Fails closed: `planL2` gives a private port no VLAN until `pvlanFence` says that the classifiers are on it. |
| [snap.go](snap.go), [snap_pkt.go](snap_pkt.go), [snap_linux.go](snap_linux.go), [cdp.go](cdp.go), [cdp_pkt.go](cdp_pkt.go), [udld.go](udld.go), [udld_pkt.go](udld_pkt.go), [voice.go](voice.go), [snap_test.go](snap_test.go) | CDP and UDLD (RFC 5171): the runtime (one packet socket per port, link state, the program that keeps the frames from being bridged) around two pure engines that get ports, messages and the time; SNAP frames and Cisco's checksum; codecs, checked against captures of Cisco switches; grammar and show. `snapWorld` in the test joins routers by fibres that can fail one way. `voice.go`: voice VLAN and the LLDP-MED codec. Lab for all switching features: [lab/switching](lab/switching/verify.sh). |
| [lldp.go](lldp.go), [lldp_pkt.go](lldp_pkt.go), [lldp_sock_linux.go](lldp_sock_linux.go) | LLDP agent, TLV codec, AF_PACKET socket. |
| [l2vpn.go](l2vpn.go), [l2vpn_config.go](l2vpn_config.go), [l2vpn_dp.go](l2vpn_dp.go), [l2vpn_bpf.go](l2vpn_bpf.go), [l2vpn_linux.go](l2vpn_linux.go), [ldp_pw.go](ldp_pw.go), [pw_msg.go](pw_msg.go), [vpls_msg.go](vpls_msg.go), [ios_l2vpn.go](ios_l2vpn.go), [cli_l2vpn.go](cli_l2vpn.go), [pwether.go](pwether.go) | Pseudowires and VPLS, see [docs/l2vpn.md](docs/l2vpn.md): the manager (desired pseudowires from configuration, BGP and LDP; one sync pass recomputes everything), model and validation, the dataplane interface and its fake, the eBPF encapsulation, decapsulation and cross-connect programs, the Linux dataplane (veth pairs, bridges, devices with the alias `bgprouter:l2vpn`), LDP pseudowire signalling (FEC 128/129, status, MAC withdrawal), the PW TLV and VPLS NLRI codecs, the IOS grammar and the show commands; `interface pw-etherN`, a pseudowire that ends in the router (unit `pw-ether`, veth pairs with the alias `bgprouter:pw-ether`). |
| [l2tp2.go](l2tp2.go), [vpdn.go](vpdn.go), [vpdn_run.go](vpdn_run.go), [vpdn_linux.go](vpdn_linux.go), [cli_vpdn.go](cli_vpdn.go) | L2TP version 2, see [docs/l2tp.md](docs/l2tp.md#internals): the pure engine (LNS and LAC, limits against floods; it acts through `l2tp2Env` with its lock held, which must not call back); model, validation, reasons of idle groups (`vpdnProblem`), grammar, `PPPTemplate` of a `Virtual-Template`; the runner over a `vpdnKernel` (faked in `vpdn_test.go`), the relay that takes PPPoE sessions from pppoe-server, status and API; sockets, pppd and the PPP channel bridge; show and clear. A group with `l2tp security` is an interface `vpdn:GROUP` for the IPsec code (`protectedIfaces`). Lab: `lab/ipsec/l2tp.sh` (`bash lab/test.sh l2tp`, VM). |
| [l2tp_msg.go](l2tp_msg.go), [l2tp_chan.go](l2tp_chan.go), [l2tp3.go](l2tp3.go), [l2tp_config.go](l2tp_config.go), [l2tp_run.go](l2tp_run.go), [l2tp_nl.go](l2tp_nl.go), [l2tp_linux.go](l2tp_linux.go), [ios_l2tp.go](ios_l2tp.go), [cli_l2tp.go](cli_l2tp.go) | L2TPv3 pseudowires, see [docs/l2vpn.md](docs/l2vpn.md#l2tpv3-pseudowires): the message codec (versions 2 and 3, hidden AVPs, digests) and reliable delivery, both portable; the pure control protocol engine (`l2tp3_test.go` runs two over a lossy network in simulated time); `l2tp-class` and the L2TPv3 part of pseudowire classes and xconnects; the runner, and an L2TPv3 pseudowire as a kind of the L2VPN manager (`l2pw.l2tp`); the kernel's generic netlink messages, the control socket and the data path (a kernel tunnel per pseudowire, the table `ip bgprouter_l2tp`); grammar; show and clear. Labs: `lab/l2tp.sh`, in the VM image (WSL2 has no L2TP), `lab/l2tp-decode.sh` (Wireshark reads the messages) and `lab/l2tp-freertr.sh` (signalling and traffic with freeRtr): `bash lab/test.sh vmkernel:l2tp`. |
| [rstp.go](rstp.go), [rstp_pkt.go](rstp_pkt.go), [rstp_agent.go](rstp_agent.go), [rstp_linux.go](rstp_linux.go) | RSTP (802.1w): pure engine (tests wire several into a network), BPDU codec, agent that drives it from sysfs and sets kernel port states. Needs a real kernel (`stp_state 2`); lab in `lab/rstp` boots the VM image under QEMU. |
| [mstp.go](mstp.go), [mstp_pkt.go](mstp_pkt.go), [pvst.go](pvst.go), [stp_common.go](stp_common.go), [stp_agent.go](stp_agent.go), [stp_msg.go](stp_msg.go), [stp_linux.go](stp_linux.go), [stp_config.go](stp_config.go), [ios_stp.go](ios_stp.go), [cli_stp.go](cli_stp.go), [stp_text.go](stp_text.go) | The other spanning trees, see [docs/layer2.md](docs/layer2.md#spanning-tree): the MSTP engine (802.1Q clause 13) and its codec with the region digest and SSTP frames; Rapid PVST+ as one RSTP engine per VLAN; the status shared by all engines; port states per VLAN in the kernel, the SSTP socket and the bridge-stp helper (it must answer for `sw0` only); model, IOS grammar (VLAN lists that add up in a session: `stpEdit`; what an old `mode rapid-pvst` means: `settleSTP`), `show spanning-tree`, BPDU texts for the debug. `stpErrDisabled` is told about ports that BPDU guard takes down. [stp_sim_test.go](stp_sim_test.go) checks random networks of mixed engines (`LAB_FULL=1` for more, `STP_SEED=N` for one). Lab: `lab/rstp`. |
| [wg_if.go](wg_if.go), [wg_if_api.go](wg_if_api.go), [cli_wg_if.go](cli_wg_if.go) | Plain WireGuard interfaces (`interface wgN`): model, validation, grammar, lifecycle, key and status API, `show wireguard` and `crypto key`. Uses the netlink client of the mesh with its own owner alias. Unlike GRE, the devices survive a reload and are updated in place. See [docs/wireguard.md](docs/wireguard.md); lab `lab/wireguard.sh`, and `lab/wg-vrf.sh` for an underlay in a VRF (`wg_underlay.go`). |
| [ike_msg.go](ike_msg.go), [ike_crypto.go](ike_crypto.go), [ike_prop.go](ike_prop.go), [ike_sa.go](ike_sa.go), [ike_child.go](ike_child.go), [ike_cert.go](ike_cert.go), [xfrm_msg.go](xfrm_msg.go), [ipsec_config.go](ipsec_config.go), [ios_ipsec.go](ios_ipsec.go), [ipsec_run.go](ipsec_run.go), [ipsec_status.go](ipsec_status.go), [ipsec_guard.go](ipsec_guard.go) (guard routes that may go early), [ipsec_linux.go](ipsec_linux.go), [cli_ipsec.go](cli_ipsec.go) | IPsec with IKEv2, see [docs/ipsec.md](docs/ipsec.md): message codec; key derivation, Diffie-Hellman and ciphers (standard library only); proposals; the engine (one lock, driven by `Input` and `Tick`, acting through `ikeEnv`; `ike_engine_test.go` runs two over a lossy network); child SAs and rekeying; certificates from PKI trustpoints; XFRM netlink encoders; model, validation and how the blocks combine for a tunnel; grammar; the `ipsec` unit, sockets, XFRM interfaces and MTU; status and the guard routes that keep traffic from leaving in clear while the router restarts (`ipsecHold`); the kernel. A tunnel is a `GREConfig` with mode `ipsec-ipv4`/`ipsec-ipv6`; its device belongs to the unit `gre NAME`, its SAs to `ipsec`. Nothing may log or show a key. Lab: `lab/ipsec/run.sh` (VM, strongSwan). |
| [ipsec_gre.go](ipsec_gre.go), [xfrm_gre.go](xfrm_gre.go), [ike_gre.go](ike_gre.go), [nhrp_secure.go](nhrp_secure.go) | `tunnel protection` on GRE and DMVPN, see [docs/ipsec.md](docs/ipsec.md#gre-and-dmvpn): validation, MTU and the shield that keeps the tunnel closed around the device's life; policy encoders; the engine's part (key choice from a keyring, connections made from a template per NHRP peer, GRE selectors and NAT); NHRP waiting for SAs, the NAT address extension. `ipsec_gre_test.go` simulates whole DMVPNs with IKE, NHRP and a kernel model; `ipsec_gre_linux_test.go` (root; command in the file) proves in a real kernel that nothing passes in clear: extend it with every change to a policy. |
| [ike_access.go](ike_access.go), [ipsec_access.go](ipsec_access.go), [eap.go](eap.go), [eap_mschapv2.go](eap_mschapv2.go), [eap_radius.go](eap_radius.go), [md4.go](md4.go) | IKEv2 remote access, see [docs/ipsec.md](docs/ipsec.md#remote-access): the engine's part (clients made from the template, configuration payloads, address assignment, selectors, limits); authorization policies, `interface Virtual-TemplateN`, grammar and the routes to the pools (RIB protocol `ikev2`); EAP conversations (run outside the engine lock, polled by it), MSCHAPv2 as the server, RADIUS pass-through with the MS-MPPE keys. `ike_access_test.go` has an IKEv2 client of its own: a change of the engine cannot fool it. Lab: `lab/ipsec/run.sh --vpn` (strongSwan clients, FreeRADIUS), which has protected GRE, DMVPN and revocation too. |
| [gre.go](gre.go), [gre_test.go](gre_test.go), [lab/gre.sh](lab/gre.sh) | GRE interface grammar, validation, Linux iproute2 lifecycle, unit and dual-stack traffic tests. |
| [tcp_mss.go](tcp_mss.go), [cli_tunnel.go](cli_tunnel.go), [tunnel_test.go](tunnel_test.go), [lab/tunnels.sh](lab/tunnels.sh) | The other tunnel modes live in `gre.go` (`tunnelModes`: `gre ipv6`, `ipip`, `ipv6ip`, `ipv6`, with `tunnel tos` and `path-mtu-discovery`); `ip`/`ipv6 tcp adjust-mss` (nft table `inet bgprouter_mss`, unit `tcp-mss`) and what VPP does with kernel-only tunnels; `show tunnel` and `/api/tunnels`. See [docs/tunnels.md](docs/tunnels.md). |
| [tunnel_l2.go](tunnel_l2.go), [gre_keepalive.go](gre_keepalive.go), [gre_keepalive_linux.go](gre_keepalive_linux.go), [tunnel_monitor.go](tunnel_monitor.go), [tunnel_fw.go](tunnel_fw.go), [tunnel_scope.go](tunnel_scope.go), [tunnel_waveb_test.go](tunnel_waveb_test.go), [lab/tunnels2/l2.sh](lab/tunnels2/l2.sh) | More tunnel types in the `gre` unit: `ethernet gre`, `interface vxlanN`/`geneveN` (validation, EVPN collisions, grammar, creation with static flood entries); the per-tunnel monitor (IOS keepalive packets and line protocol, `tunnel destination HOSTNAME` re-resolution, counters for `show tunnel`); firewall rules and VPP kernel reasons; configuration-mode scopes. The `layer2` unit comes after the tunnel units so bridges can take them as ports. See [docs/tunnels.md](docs/tunnels.md). |
| [nhrp_msg.go](nhrp_msg.go), [nhrp.go](nhrp.go), [nhrp_run.go](nhrp_run.go), [nhrp_linux.go](nhrp_linux.go), [cli_nhrp.go](cli_nhrp.go), [lab/tunnels2/dmvpn.sh](lab/tunnels2/dmvpn.sh), [lab/tunnels2/frr-interop.sh](lab/tunnels2/frr-interop.sh) | DMVPN: the NHRP codec (RFC 2332 header: checksum at offset 12, extension offset at 14), the pure engine (registration, resolution, redirect and shortcut; tests wire a hub and spokes together), its kernel side (neighbour entries, shortcut routes as RIB protocol `nhrp`, AF_PACKET sockets for NHRP and for redirects), `show dmvpn`, `show ip nhrp`, `clear ip nhrp`. See [docs/dmvpn.md](docs/dmvpn.md). |
| [sockfd_linux.go](sockfd_linux.go) | `sockFD`: every raw socket with a receive loop goes through it, so that `Close` wakes the loop. Never `syscall.Close` a descriptor another goroutine is blocked on: the loop stays, and later reads whichever socket reuses the number. |
| [cli_scope.go](cli_scope.go) | Narrows a configuration mode's grammar to the interface type or BGP address family being configured. A new interface command may need an entry in `notInterface`. |
| [iface_ipv6.go](iface_ipv6.go) | `show ipv6 interface [brief \| IF \| vrf NAME]`: the kernel's IPv6 state per interface (`ifaceView.IPv6`: sysctls and `/proc/net/igmp6`), the VRF from the configuration (`ifaceView.VRF`), RA lines from `/api/ra`. See [docs/interfaces.md](docs/interfaces.md#ipv6-interface-status). |
| [mtu.go](mtu.go) | Interface `mtu`: validation, the keeper that sets and restores kernel MTUs and watches for late devices. PPPoE session MTUs come from `pppSessions`. Lab: `lab/mtu.sh`. |
| [iface_names.go](iface_names.go) | Cisco/Linux interface name mapping at the text boundary (`parseIOS`/`renderIOS`, CLI JSON); dot1q subinterfaces `ethN.M`. |
| [iface_config.go](iface_config.go), [ios_iface.go](ios_iface.go), [iface_links.go](iface_links.go), [iface_neigh.go](iface_neigh.go), [ethtool_msg.go](ethtool_msg.go), [ethtool_linux.go](ethtool_linux.go), [iface_stats.go](iface_stats.go), [iface_mon.go](iface_mon.go), [iface_mon_linux.go](iface_mon_linux.go), [iface_api.go](iface_api.go), [cli_iface.go](cli_iface.go) | Interface settings, see [docs/interfaces.md](docs/interfaces.md): model and validation (shutdown, MAC, speed/duplex, QinQ, unnumbered, proxy ARP/ND, static neighbors), grammar; the `links` and `neighbors` units' keepers (remember the original kernel value, restore it on `no`); the ethtool codec and ioctl; counter offsets, rates and link flap history fed by rtnetlink link events (`link-monitor` unit); the clear-counters, neighbor, MAC table flush and snooping endpoints; `show interfaces counters`, `show ip arp`, `show ipv6 neighbors`, `show ip igmp snooping`, the clear commands. Lab: `lab/interfaces/verify.sh` (one privileged container). |
| [loopback.go](loopback.go), [lab/loopback.sh](lab/loopback.sh) | `interface LoopbackN` as dummy devices, and the list of devices internal to VRFs that the CLI hides. |
| [iface_keeper.go](iface_keeper.go), [iface_keeper_test.go](iface_keeper_test.go) | Routed interfaces whose device was deleted and recreated, see [docs/interfaces.md](docs/interfaces.md#interfaces-that-disappear-and-come-back): `keepIfaces` runs beside the units (it takes `stateMu` with `TryLock`), `portWatch` ([l2_keeper.go](l2_keeper.go)) knows the devices that are set up (`applyIfaces` notes them), `applyIface` sets up one. Subinterfaces are made again by the layer 2 keeper. Lab: `lab/interfaces/verify.sh`. |
| [vrf_member.go](vrf_member.go), [vrf_member_test.go](vrf_member_test.go) | VRF membership of configured interfaces, converging on the kernel's masters (`strayMember`, `ifaceDrift`, the reconciler's `drift` hook), the address handling around a VRF change (`moveMember`), link-local addresses the kernel does not make. The routes that silence a shut interface's addresses are in [iface_links.go](iface_links.go) (`quietLinks`). Lab: `lab/interfaces/vrf.sh` (each state compared with a fresh boot). |
| [source.go](source.go), [bgp_source_test.go](bgp_source_test.go), [lab/peersource](lab/peersource/verify.sh) | Resolving `update-source` and `tunnel source` given as an interface name; an update-source address of the other family is ignored (`otherFamily`). The FRR lab also covers family changes on a group and a dynamic neighbor that becomes a configured one. |
| [addresses.go](addresses.go) | Dropping an interface's addresses when `vrf forwarding` changes, as on IOS. Removing them from the kernel is in [reconfig_net.go](reconfig_net.go) (`staleAddresses`, which also keeps the primary first). Replacing or promoting the primary: `ifAddr` in [ios.go](ios.go) and `promotes`. Lab: `lab/secondary-addr.sh`. |
| [cli_interfaces.go](cli_interfaces.go) | Interface inventory and which ports are physical, Tab completion of names, checks on `interface` and `no interface`. Mark new grammar parameters that take an interface with `interfaceParam`. |
| [lab/scenarios/](lab/scenarios/run.sh) | Independent QA scenarios with real packets: home router (with input rules or zones), a VRF homelab with VRF NAT, PBR and leaking, configuration recovery, mixed lifecycle and step-by-step build-up/take-down diffed against fresh boots; `lib.sh` holds the PASS/FAIL/SKIP helpers. See [docs/operations.md](docs/operations.md#qa-scenarios). |
| [lab/dhcp-dns.sh](lab/dhcp-dns.sh) | DHCPv4 leases and DNS answers against busybox `udhcpc` and `nslookup`, in one disposable container. |
| [lab/vrf-access.sh](lab/vrf-access.sh) | DHCP, GRE and PPPoE traffic across separate transport and service VRFs. |
| [pim.go](pim.go), [pim_tree.go](pim_tree.go), [pim_assert.go](pim_assert.go), [pim_bsr.go](pim_bsr.go), [pim_autorp.go](pim_autorp.go), [pim_rp.go](pim_rp.go), [pim_igmp.go](pim_igmp.go), [pim_pkt.go](pim_pkt.go), [igmp_pkt.go](igmp_pkt.go), [pim_dp.go](pim_dp.go), [pim_sock_linux.go](pim_sock_linux.go), [pim_unit.go](pim_unit.go), [ios_pim.go](ios_pim.go), [cli_pim.go](cli_pim.go) | Multicast routing, see [docs/routing.md](docs/routing.md#multicast-pim-sparse-mode-and-igmp): the instance (one goroutine, interfaces that follow the kernel, hellos and the DR); the trees, where every event only marks the state dirty (`recompute`) and `settle` derives the outgoing lists, writes the kernel's entries and sends the difference between the Joins wanted and sent (`upstreamWanted`); asserts; the bootstrap router; Auto-RP; which RP a group gets (`rpFor`) and anycast RP; the IGMPv3 state table; codecs; the kernel's multicast tables, one per VRF; units `pim` and `pim vrf NAME`, API; grammar (`movePIMIfaces`); show commands. Tests run whole networks in memory on short timers (`pim_lab_test.go`). FRR lab: [lab/multicast](lab/multicast/verify.sh). |
| [mdns.go](mdns.go), [mdns_linux.go](mdns_linux.go), [mdns_filter.go](mdns_filter.go), [mdns_test.go](mdns_test.go) | Interface groups, dual-stack multicast reflection, private BGP transport and service-list filtering (DNS-SD record parsing and rewriting). |
| dhcp, dns, ra, wan, firewall `.go` | Home-router services. |
| [dhcp.go](dhcp.go), [dhcp_opts.go](dhcp_opts.go), [dhcp_server.go](dhcp_server.go), [dhcp_config.go](dhcp_config.go), [dhcp_sock.go](dhcp_sock.go), [dhcp_sock_linux.go](dhcp_sock_linux.go), [dhcp_relay.go](dhcp_relay.go), [ios_dhcp.go](ios_dhcp.go), [cli_dhcp.go](cli_dhcp.go), [wan_dhcp.go](wan_dhcp.go), [dhcp_rawpkt.go](dhcp_rawpkt.go), [dhcp_rawpkt_linux.go](dhcp_rawpkt_linux.go), [ra_opts.go](ra_opts.go) | DHCP area, see [docs/dhcp.md](docs/dhcp.md): pools and address choice, option encoders (119, 121, custom), the server (pool choice, relayed requests, lease database, in-place reconfiguration, lease API), validation, shared port-67/547 sockets with PKTINFO, the relay agents (option 82, DHCPv6 Relay-forward), grammar and rendering, show/clear and the endpoints, the WAN client's options, the client's IPv4/UDP codec and packet socket (sends from 0.0.0.0, immune to rp_filter), RA options (prefix flags, RFC 4191, DNSSL, suppression) and `RADaemon.DNSAddrs`. Lab: `lab/dhcp/verify.sh`. |
| [dhcp6_msg.go](dhcp6_msg.go), [dhcp6_pd.go](dhcp6_pd.go), [dhcp6_relayed.go](dhcp6_relayed.go), [dhcp6_relay_pd.go](dhcp6_relay_pd.go), [dhcp6_route.go](dhcp6_route.go), [ios_dhcp6pd.go](ios_dhcp6pd.go), [cli_dhcp6pd.go](cli_dhcp6pd.go) | DHCPv6 prefix delegation, see [docs/dhcp.md](docs/dhcp.md#dhcpv6-prefix-delegation-server): IA_PD and relay-chain codecs (portable); local pools, allocation, bindings and their route operations (pure, `dh6PDState`); the server's side of relaying (pool by link address, Relay-reply); delegations learned by the relay agent; the `dhcp6-pd` RIB routes; grammar (`ipv6 local pool`, `prefix-delegation`, `link-address`, `ipv6 dhcp-relay option remote-id`); show commands and endpoints. Lab: `lab/dhcp/pd.sh` (QA image, Kea). |
| [dns.go](dns.go), [dns_msg.go](dns_msg.go), [dns_cache.go](dns_cache.go), [dns_upstream.go](dns_upstream.go), [dns_local.go](dns_local.go), [dns_listen.go](dns_listen.go), [dns_config.go](dns_config.go), [dns_unit.go](dns_unit.go), [ios_dns.go](ios_dns.go), [cli_dns.go](cli_dns.go) | DNS forwarder, see [docs/dns.md](docs/dns.md): plan (views, ACLs, VRFs) and resolution; message codec with compression and EDNS; LRU cache (RFC 2308, serve-stale); upstreams over UDP/TCP/DoT/DoH with health; local zone (records, hosts files, DHCP names, PTR); listeners, client ACL and rate limit; model and validation; units and API; grammar; show/clear. Never answer a client `allowed` refuses. Lab: `lab/dns/verify.sh`. |
| [dns_block.go](dns_block.go), [dns_block_list.go](dns_block_list.go), [dns_block_config.go](dns_block_config.go), [ios_dns_block.go](ios_dns_block.go), [cli_dns_block.go](cli_dns_block.go) | DNS blocklists, see [docs/dns.md](docs/dns.md#blocklists): filters (which one a query meets, allow lists, aliases, answers), counters and pauses, the `dns-blocklists` unit on the list engine of [listfetch.go](listfetch.go), API; formats and the hash table of names (a parser must not change the document: it is saved afterwards); model and validation; grammar; show and exec commands. The hook is in `answer` ([dns.go](dns.go)): after the local zones, before the cache, and on the answer; nothing blocked enters the cache. Lab: `lab/dnsblock/verify.sh`. |
| [dns_dnssec.go](dns_dnssec.go), [dns_dnssec_msg.go](dns_dnssec_msg.go), [dns_dnssec_config.go](dns_dnssec_config.go), [ios_dns_dnssec.go](ios_dns_dnssec.go), [dns_dnssec_api.go](dns_dnssec_api.go) | DNSSEC validation in the forwarder, see [docs/dns.md](docs/dns.md#dnssec): chain of trust walked through the upstreams, RRSIG, NSEC/NSEC3 proofs, states, cache; DNSKEY/DS/RRSIG/NSEC/NSEC3 codecs, canonical form and stdlib crypto; model, trust anchors (IANA root KSKs built in); grammar; API, show and `test ip dns dnssec`. Tests: `dns_dnssec_zone_test.go` signs a whole test hierarchy; `dns_dnssec_vectors_test.go` has RFC and real root zone vectors. Lab: `lab/dnssec/verify.sh` (BIND as test server). |
| [dns_ddns.go](dns_ddns.go), [dns_tsig.go](dns_tsig.go) | Dynamic DNS client (dyndns2 HTTP, RFC 2136 with TSIG), its schedule and permanent-error handling; `ddns` unit in [dns_unit.go](dns_unit.go). |
| [upgrade.go](upgrade.go), [upgrade_api.go](upgrade_api.go), [cli_upgrade.go](cli_upgrade.go), [upgrade_sign.go](upgrade_sign.go), [vm/sign.sh](vm/sign.sh) | VM upgrades: package format, image sources, A/B slot install, trial boot and configuration migration (`bgprouter system`, run by `vm/bgprouter.initd`); local-only API. The disk layout comes from [bootdisk.go](bootdisk.go). See [docs/upgrades.md](docs/upgrades.md). `upgrade_sign.go`: Ed25519 signatures over the manifest, trusted and revoked keys, what `install` admits, `system sign-image`; never create or handle the real private key, tests and labs use throwaway keys, and `vm/build.sh` leaves the package unsigned. VM test: `lab/upgrade/vm.sh` (`bash lab/test.sh upgrade`). |
| [.github/workflows/release.yml](.github/workflows/release.yml), [.github/release.sh](.github/release.sh) | Automatic releases, see [docs/releases.md](docs/releases.md): every push to `main` builds the ISO and the upgrade package, installs them in VMs and replaces the pre-release `main-latest`; a tag `vX.Y.Z` makes a permanent release. A new build step in `vm/build.sh` must also work on GitHub's Ubuntu runner. |
| [bootdisk.go](bootdisk.go), [install.go](install.go), [vm/mkimage.sh](vm/mkimage.sh), [vm/iso/](vm/iso/) | The installer ISO and `bgprouter system install`, see [docs/vm.md](docs/vm.md#install-on-hardware): partition layout, MBR, syslinux and GRUB menus and disk choice (pure; `mkimage.sh` builds the VM images with the same code); the installer; the live system's init and boot menus. A step added to the installer must keep the order that leaves a failed disk unbootable. Lab: `lab/install/vm.sh` (QEMU). |
| [nat.go](nat.go), [ios_nat.go](ios_nat.go) | IOS-style NAT: standard access lists, pools, static and dynamic statements, NAT66, proxy ARP for global addresses; grammar and rendering. Lab: the NAT part of `lab/firewall/verify.sh`. |
| [nat_api.go](nat_api.go), [cli_nat.go](cli_nat.go), [ct_msg.go](ct_msg.go), [ct_linux.go](ct_linux.go), [ct_config.go](ct_config.go) | NAT inspection and connection tracking, see [docs/nat.md](docs/nat.md): translations, per-statement counters (each NAT rule carries a comment naming its statement) and clearing; the conntrack API (ctnetlink codec and filter, portable; dump and delete on Linux) that other areas reuse; `ip nat translation ...` timeouts as sysctls with the originals kept under /run (unit `conntrack`); the show and clear commands. `TestConntrackKernel` needs root. Lab: `lab/nat/verify.sh`. |
| [nat_check.go](nat_check.go) | Dynamic NAT statements that cannot work because the inside hosts and the uplink are in different tables: `natProblems` (config plus RIBs; reports only certain failures), warnings in `show ip nat statistics`, unit `nat-check` logs new ones. Lab: `lab/nat/vrf-return.sh`; the VM kernel with `SCRIPT=nat/vrf-return-inside.sh bash lab/qos-vm.sh`. |
| [vrf_own.go](vrf_own.go) | The router's own addresses in other VRFs: host routes (RIB protocol `local`, code `L`) through the owning VRF's device, wherever a table would send them out of that VRF's port; the guard table `inet bgprouter_own` that lets only answers use them when there is a firewall (the input chain cannot tell: in IPv6 the kernel names the owner's port as input). Unit `vrf-own-addresses`. Lab: `lab/nat/vrf-return.sh`, `lab/vpp/inside.sh`. |
| [nat_vrf.go](nat_vrf.go) | `vrf NAME` on NAT statements: per-VRF conntrack zones (directional, set at prerouting raw), the mark rules and ip rules (pref 990) that route answers into the VRF, the zone-to-VRF map of the show and clear commands. See [docs/nat.md](docs/nat.md#inside-hosts-in-vrfs). |
| [v6access.go](v6access.go), [v6access_linux.go](v6access_linux.go), [clat.go](clat.go), [dslite.go](dslite.go) | IPv4 through an IPv6-only provider, see [docs/ipv4-over-ipv6.md](docs/ipv4-over-ipv6.md): `tunnel mode nat64 clat` and `ds-lite` in the per-tunnel unit. One runner per interface follows the uplink (address, delegated prefix, MTU, DHCPv6 options through `accessDHCP`, lookups, PREF64) over the `accessOps` interface, faked in `v6access_test.go`; what is missing is a reason in `show tunnel`, never an error. The translator is `siit` of [nat64_xlat.go](nat64_xlat.go) with the mapper `clatXlat`; `clat_bpf_linux_test.go` (root) compares the eBPF program with it. Lab: `lab/v4overv6/verify.sh`. |
| [map_rule.go](map_rule.go), [mapxlat.go](mapxlat.go), [map_config.go](map_config.go), [map_run.go](map_run.go), [sixrd.go](sixrd.go) | MAP-E, MAP-T and 6rd, more modes of the runner in [v6access.go](v6access.go), see [docs/ipv4-over-ipv6.md](docs/ipv4-over-ipv6.md#map-e-and-map-t) and [docs/tunnels.md](docs/tunnels.md#6rd): the address and port-set arithmetic with the RFCs' examples and the DHCPv6 containers (RFC 7598); the packets (translation, encapsulation, source checks, fragments); domains, grammar, rendering, `show nat64 map-e`; the plan of an interface (`planMAP`), its port-set NAT table and `/api/nat64/map`. 6rd: DHCP option 212, the `sit` device, `sixrdLinks`, which gives routes through it the border relay as next hop when they reach the kernel, the source check, `ipv6 general-prefix` and the LANs numbered from it. Labs: `lab/v4overv6/map.sh`, `sixrd.sh`. |
| [nat64.go](nat64.go), [nat64_xlat.go](nat64_xlat.go), [nat64_bpf.go](nat64_bpf.go), [bpf_asm.go](bpf_asm.go), [bpf_linux.go](bpf_linux.go), [nat64_linux.go](nat64_linux.go), [ios_nat64.go](ios_nat64.go), [cli_nat64.go](cli_nat64.go) | Stateful NAT64 per VRF, see [docs/nat64.md](docs/nat64.md): model, planner and runtime (TUN device, routes, nft rules); the RFC 7915 translator and bindings; the eBPF tc fast path, generated by a hand-written assembler and loaded with `bpf(2)` and rtnetlink; IOS XE grammar and `show nat64`. The program must produce exactly what the translator does: `nat64_bpf_linux_test.go` checks that against the kernel and needs root (`docker run --privileged golang:1.24`). Lab: `lab/nat64/verify.sh`. |
| [acl.go](acl.go), [ios_acl.go](ios_acl.go), [fwaccel.go](fwaccel.go), [xdp_acl.go](xdp_acl.go), [xdp_linux.go](xdp_linux.go), [bpf_disasm.go](bpf_disasm.go), [ct_msg.go](ct_msg.go), [cli_fwaccel.go](cli_fwaccel.go) | Extended access lists and firewall acceleration, see [docs/firewall-acceleration.md](docs/firewall-acceleration.md): the shared policy form (`buildFWPolicy`) and its reference evaluator, the nftables chains, eligibility (`planAccel`), the bit-vector XDP classifier and its program, eBPF validation and disassembly, XDP attachment and the runtime that reloads incrementally and never fails open, conntrack flow dump, `show firewall acceleration`. `bpf_interp_test.go` is an eBPF interpreter for differential tests; `xdp_acl_linux_test.go` needs root. Labs: `lab/fwaccel/verify.sh` (Docker), `lab/fwaccel/vm.sh [--bench]` (QEMU, flowtable). |
| [vpp_config.go](vpp_config.go), [vpp.go](vpp.go), [vpp_fib.go](vpp_fib.go), [vpp_mpls.go](vpp_mpls.go), [vpp_tunnel.go](vpp_tunnel.go), [vppapi.go](vppapi.go), [vppapi_msg.go](vppapi_msg.go), [vpp_linux.go](vpp_linux.go), [cli_vpp.go](cli_vpp.go) | The VPP dataplane (`dataplane vpp`), see [docs/vpp.md](docs/vpp.md): model, validation, port modes (`vppPortModes`: which ports the kernel must forward), VPP's startup files, plugins and grammar; the supervised VPP process and restart recovery; `vppDP`, the only writer of VPP's FIB and ports (a tee in front of each kernel FIB, a batched writer, reconcile against dumps, the kernel fallback through each table's door); GRE and WireGuard tunnels created in VPP with TUN mirrors; the `vpp` MPLS backend; the binary API client and its portable codec (message CRCs of VPP 26.10); `show dataplane`. A fake VPP is in `vpp_fib_test.go`; `TestVPPAPILive` needs a real VPP. Labs: `lab/vpp/verify.sh` (Ubuntu + fd.io VPP + FRR, in the private daemon), and `lab/vpp/parity.sh`, the main lab's `lab/verify.sh` against go-router on VPP. |
| [objgroup.go](objgroup.go), [ios_objgroup.go](ios_objgroup.go), [fw_api.go](fw_api.go), [cli_fw.go](cli_fw.go) | Object groups (`object-group network|service|mac|interface`): model, flattening of nested groups, reference matching, nftables sets and matches; the API NAT and policy routing call (`(*Config).objGroups()`, see the file header and [docs/firewall.md](docs/firewall.md#object-groups)); the firewall's show endpoints and commands. |
| [fw_zone.go](fw_zone.go), [ios_zone.go](ios_zone.go), [fw_rpf.go](fw_rpf.go), [fw_timerange.go](fw_timerange.go), [ios_fw.go](ios_fw.go), [fw_explain.go](fw_explain.go), [fw_counters.go](fw_counters.go) | Firewall policy, see [docs/firewall.md](docs/firewall.md): the zone-based firewall (zones, inspect class/policy/parameter maps, zone-pairs incl. `self`; planner, nftables chains and the Go evaluator) and its grammar; `ip verify unicast` and `firewall drop-bogons` (tables `ip`/`ip6 bgprouter_rpf`); time ranges and log levels; `show firewall explain`, a packet tracer over the reference evaluators; rule counters read from `nft -j`, kept across reloads by comment key and cleared in software. The input and forward chains accept only replies and related packets before the policy (`fwStateRules`), and the flowtable is fed by `ft_offload` after it ([fwaccel.go](fwaccel.go)), so a policy change applies to running connections: keep both. Tests: `fw_zone_test.go`, `fw_cli_test.go`, `fw_offload_test.go`, `acl_ext_test.go`; lab: `lab/firewall/zones.sh` (run by `lab/firewall/verify.sh`). |
| [mwan.go](mwan.go), [mwan_run.go](mwan_run.go), [mwan_linux.go](mwan_linux.go), [mwan_pd.go](mwan_pd.go), [ios_mwan.go](ios_mwan.go), [ha.go](ha.go), [cli_ha.go](cli_ha.go) | Multi-WAN (`wan uplink`), see [docs/multi-wan.md](docs/multi-wan.md): model, validation and the pure planner (nftables script, ip rules 600-647, tables 1000301-1000307, marks in bits 24-26); the manager (health from link, gateway and track, failover, flush, default routes in the RIB) over a backend interface (`fakeMWAN` in `mwan_test.go`); grammar; further DHCP clients (`wan_extra`); DHCPv6-PD per uplink (source rules for each delegated prefix, RA deprecation while the uplink is down, `r.st.pd` keyed by WAN and LAN interface and prefix); the `multi-wan` and `vrrp` units and the API; `show wan uplinks` and `show vrrp`. Lab: `lab/mwan/verify.sh`. |
| [vrrp.go](vrrp.go), [vrrp_run.go](vrrp_run.go), [vrrp_linux.go](vrrp_linux.go), [ios_vrrp.go](ios_vrrp.go) | VRRPv3, see [docs/vrrp.md](docs/vrrp.md): model, validation, packet codec and the pure election (`vrrpElection`, tested by a simulated LAN in `vrrp_test.go`); the manager (in-place changes, sync groups, sysctls); sockets, addresses, GARP/NA and macvlan (alias `bgprouter:vrrp`); grammar. Lab: `lab/vrrp/verify.sh`. |
| [fhrp.go](fhrp.go), [fhrp_linux.go](fhrp_linux.go), [fhrp_vmac.go](fhrp_vmac.go), [fhrp_vmac_linux.go](fhrp_vmac_linux.go), [vrrp2.go](vrrp2.go) | What VRRP and HSRP share: supervision and takeover hooks (`fhrpRun`), addresses, announcements and sockets (`fhrpLink`), duplicate address checks, `fhrp version vrrp v2`; the tc eBPF program that accepts a virtual MAC on the interface itself, with ARP and ND answers from userland; the VRRPv2 codec. Lab for version 2: `lab/vrrp/v2-frr.sh` (FRR). |
| [hsrp.go](hsrp.go), [hsrp_run.go](hsrp_run.go), [hsrp_linux.go](hsrp_linux.go), [ios_hsrp.go](ios_hsrp.go), [cli_hsrp.go](cli_hsrp.go) | HSRP versions 1 and 2, see [docs/hsrp.md](docs/hsrp.md): model, validation, codec (vectors from captures in `hsrp_test.go`) and the pure election (simulated LAN); the manager and the `hsrp` unit; sockets and the group loop; `standby` grammar; `show standby`. Lab: `lab/hsrp/verify.sh`, and `FHRP=hsrp` in `lab/ha`. |
| [ctsync.go](ctsync.go), [ctsync_msg.go](ctsync_msg.go), [ctsync_linux.go](ctsync_linux.go), [ctsync_unit.go](ctsync_unit.go), [vrrp_ha.go](vrrp_ha.go), [ios_ha.go](ios_ha.go), [cli_redundancy.go](cli_redundancy.go) | HA pairs, see [docs/ha.md](docs/ha.md): conntrack synchronisation (model and validation, the portable engine with its external cache, sequence numbers, bulk transfers, commit at takeover and purge on failback, over a `ctsBackend` faked in `ctsync_test.go`); the HMAC-authenticated wire format and the ctnetlink create/update messages (NAT bindings, zones, marks under a mask, TCP "be liberal"); ctnetlink events and the UDP socket; the `conntrack-sync` unit, its VRRP hooks and API; `vrrp delay`, split-brain detection, the transition hook and history; grammar (`redundancy`); `show redundancy`, `show conntrack sync`. Lab: `lab/ha/verify.sh` (flows from `lab/ha/flow.go`). |
| [cfgsync.go](cfgsync.go), [cfgsync_store.go](cfgsync_store.go), [cfgsync_run.go](cfgsync_run.go), [cfgsync_net.go](cfgsync_net.go), [cfgsync_unit.go](cfgsync_unit.go), [ios_cfgsync.go](ios_cfgsync.go), [cli_cfgsync.go](cli_cfgsync.go) | Configuration synchronisation of an HA pair, see [docs/ha.md](docs/ha.md#configuration-synchronisation): sections of the canonical IOS text (`csRules`: every new top-level command needs an entry, shared or local, or `TestCfgSyncClassifiesEveryCommand` fails; new interface commands that apply a policy go into `csIfPolicyLines`), split and merge (the merge refuses anything outside the sent sections); the persistent state that tells who changed what (`csCompare`); the engine (state exchange, automatic copy, push/pull; applies through `changeConfig`, holds during confirmed commits); TLS 1.3 with a key pair derived from the shared key; `noteSync`, the hook in [cfgmgmt.go](cfgmgmt.go). Never wait for `cm.mu` in the loop: a change may be waiting for the unit to stop. Lab: `lab/ha/config.sh`. |
| [cfgmgmt.go](cfgmgmt.go), [cfgmgmt_store.go](cfgmgmt_store.go), [cfgmgmt_api.go](cfgmgmt_api.go), [cfgmgmt_redact.go](cfgmgmt_redact.go), [cfgmgmt_diff.go](cfgmgmt_diff.go), [ios_cfgmgmt.go](ios_cfgmgmt.go), [cli_cfgmgmt.go](cli_cfgmgmt.go), [cli_commit.go](cli_commit.go) | Configuration management, see [docs/config-management.md](docs/config-management.md): `changeConfig` is the one way a change reaches the running configuration (lock, trial and conflict checks, apply, save, record); the revision archive and atomic file writes; confirmed commits with a daemon-side timer and a restart marker; sessions and the exclusive lock; startup recovery (`loadStartup`); secret redaction and restoration (`secretLineRE` and `secretFields` must list the same secrets: a new secret needs both, `TestRedactionHidesEverySecret` checks); contextual diffs; the API and CLI commands. `testdata/config-compat/` holds old configurations that must keep loading. Lab: `lab/cfgmgmt/verify.sh`. |
| [system.go](system.go), [system_unit.go](system_unit.go), [system_linux.go](system_linux.go), [ntp.go](ntp.go), [ntp_msg.go](ntp_msg.go), [syslog.go](syslog.go), [reload.go](reload.go), [mgmt.go](mgmt.go), [sysinfo.go](sysinfo.go), [ios_system.go](ios_system.go), [cli_system.go](cli_system.go) | System management, see [docs/system.md](docs/system.md): model and validation, managed system files (`/etc/hostname`, `/etc/localtime` written as TZif from the embedded zone database, `/etc/motd`, `/etc/issue`, `/etc/resolv.conf`, `/etc/hosts`; originals kept under `/var/lib/bgprouter/orig`) and the units; NTP client and server (RFC 5905 codec and MAC, selection, slew/step discipline through `clockControl`, fake clock and fake server in `system_more_test.go`); the slog hub that fans out to console, buffer, syslog (RFC 5424, TCP octet counting) and rotated files, with per-subsystem levels; scheduled reload; privilege levels (`requestPrivilege`, read only below 15, SSH users through `SO_PEERCRED`) and access classes (nft table `inet bgprouter_mgmt`); `/proc` and `/sys` readers for resources and hardware; grammar; CLI. Lab: `lab/system.sh` (one privileged container, two routers). |
| [diag.go](diag.go), [diag_icmp.go](diag_icmp.go), [diag_ping.go](diag_ping.go), [diag_trace.go](diag_trace.go), [diag_tcp.go](diag_tcp.go), [diag_route.go](diag_route.go), [diag_sock.go](diag_sock.go), [diag_capture.go](diag_capture.go), [diag_capture_linux.go](diag_capture_linux.go), [diag_debug.go](diag_debug.go), [diag_tech.go](diag_tech.go), [diag_api.go](diag_api.go), [diag_linux.go](diag_linux.go), [cli_diag.go](cli_diag.go), [cli_capture.go](cli_capture.go) | Diagnostics, see [docs/diagnostics.md](docs/diagnostics.md): target resolution (VRF, source address or interface, names resolved in the VRF), NDJSON streaming and limits; the ICMP answer parser and probe sockets (bound to the VRF device before the source; `openDiagICMP`/`openDiagUDP` are faked by `fakeNet` in `diag_test.go`); ping, traceroute, mtr, test tcp; `show ip cef` (RTM_GETROUTE codec); open ports (sock_diag codec, process owners from /proc); packet capture (filter language, pcap writer, capture points, cooked AF_PACKET sockets); runtime `debug` topics, which the logging hub in [syslog.go](syslog.go) asks through `debugging()`; the tech-support archive; the endpoints (`/api/diag/*`, local socket only) and CLI. The exec option lists are shared grammar levels (`diagOptions`), and handlers read their options back from `c.line` with `parseCanon`. |
| [qos_config.go](qos_config.go), [qos_plan.go](qos_plan.go), [qos_unit.go](qos_unit.go), [ios_qos.go](ios_qos.go), [cli_qos.go](cli_qos.go) | QoS (IOS MQC), see [docs/qos.md](docs/qos.md): model and validation; the pure planners (the nftables table `inet bgprouter_qos` that classifies, polices and marks, and selects HTB leaves with `meta priority`; the tc batch of the HTB tree, root handle `4242:`, and the rates); the `qos` unit (removes only `4242:` roots, keeper for recreated devices); grammar and rendering (`class-map`/`policy-map` shared with the zone firewall's `type inspect`); `show policy-map [interface]`, `show class-map`, `/api/qos`. Lab: `lab/qos.sh`; `lab/qos-vm.sh` runs it in the VM image under QEMU (cake). |
| [qos_police.go](qos_police.go), [qos_vlan.go](qos_vlan.go), [qos_ingress.go](qos_ingress.go), [copp.go](copp.go), [copp_linux.go](copp_linux.go) | More of QoS: the two- and three-colour policers as nftables limits (`TestQoSPolicerColours` holds them against RFC 2697 and 2698) and the `police` grammar; matches on the input interface, VLAN and 802.1p and `set cos` (packet priorities `4243:` to `4245:`, the VLAN devices' priority maps, which devices a policy covers: `qosAt`); queues for received traffic on an ifb device (redirect last on, first off); control plane policing with the guard that accepts established sessions and known neighbors before the policy. A new routing protocol over IP or UDP adds its neighbors to `coppPeerSources`, one over TCP its port to `coppTCPPorts`. |
| [cli_consistency.go](cli_consistency.go), [cli_negate.go](cli_negate.go), [cli_consistency_test.go](cli_consistency_test.go), [web_consistency_test.go](web_consistency_test.go) | CLI and web UI consistency: IOS session commands (`show privilege`, `show ip vrf`); the lines a `no` takes with it so that it is not undone by lines that imply what it removed; `default COMMAND`, which takes back a command and its `no` form; tests that walk the grammar (help, keywords, abbreviations, a working `no` for every rendered line of the test corpus), the API (endpoints documented, `GET` never acts) and the web page. A new configuration line that comes back after `no` fails `TestEveryConfigLineHasNoForm`. |
| [aaa_config.go](aaa_config.go), [aaa.go](aaa.go), [aaa_radius.go](aaa_radius.go), [aaa_tacacs.go](aaa_tacacs.go), [radius_msg.go](radius_msg.go), [tacacs_msg.go](tacacs_msg.go), [aaa_session.go](aaa_session.go), [aaa_linux.go](aaa_linux.go), [ios_aaa.go](ios_aaa.go), [cli_aaa.go](cli_aaa.go) | AAA, see [docs/aaa.md](docs/aaa.md): model and validation; method lists (next method only when no server answered); RADIUS (RFC 2865/2866, Message-Authenticator required in answers) and TACACS+ (RFC 8907) clients and portable codecs; management sessions (CLI sessions bound to the socket peer's user and process, web logins), the request guard that applies a session's privilege and command authorization, `show users`/`clear line`; IOS grammar incl. `ip ssh server vrf`; the CLI's session and per-line authorization. Root on the socket is never subject to AAA. Lab: `lab/aaa/verify.sh`. |
| [roles.go](roles.go), [role_change.go](role_change.go), [role_guard.go](role_guard.go), [cli_host.go](cli_host.go), [cli_attach.go](cli_attach.go), [cli_roles.go](cli_roles.go), [ios_roles.go](ios_roles.go), [role_test.go](role_test.go) | Role-based CLI, see [docs/roles.md](docs/roles.md#how-it-works): parser views, superviews, `privilege` levels and `enable`. A restricted user's CLI runs **inside the daemon** (`hostedCLI`), the program is only its terminal; every other request of such a user is refused (`roleGuard`). So a CLI command must not use files, processes or the environment of its own process (`TestCLIFilesTouchNothingLocal`), it reaches the API through `c.client()`, and a handler that shows or changes the configuration outside `changeConfig` and `visibleConfig` must stay out of `hostedConfigAPI`. |
| [svc_vrf.go](svc_vrf.go), [svc_vrf_linux.go](svc_vrf_linux.go), [svc_vrf_test.go](svc_vrf_test.go), [dns_vrf_test.go](dns_vrf_test.go) | Services bound to sets of VRFs, see [docs/system.md](docs/system.md#services-in-vrfs): the choice (`svcVRFs`, nil means everywhere) and its canonical JSON form, the shared grammar node and Tab completion of VRF names, warnings for missing VRFs, the unit `service-vrfs` (table `inet bgprouter_svcvrf`), `vrfBinder` (one socket set per VRF device; follows late and recreated devices; changes in place), UDP sockets that answer from the address and VRF asked (`svcConn`). sshd's listeners are in [ssh_config.go](ssh_config.go). A new service of the router should use these. Lab: `lab/svcvrf/verify.sh`. |
| [system2.go](system2.go), [ios_system2.go](ios_system2.go), [cli_system2.go](cli_system2.go), [watchdog.go](watchdog.go), [watchdog_linux.go](watchdog_linux.go), [kron.go](kron.go), [login.go](login.go), [log_timestamps.go](log_timestamps.go), [syslog_tls.go](syslog_tls.go) | System extras, see [docs/system.md](docs/system.md): their units and API, grammar and show commands; the hardware watchdog (kept alive only while the RIB and BGP locks can be taken); kron policy lists and occurrences (run through the CLI on the API socket); login block-for, password min-length and session-limit; `service timestamps`; syslog over TLS. Lab: `lab/system.sh` (receiver in `lab/system/recv.go`). |
| [api_mux.go](api_mux.go), [openapi.go](openapi.go), [openapi_doc.go](openapi_doc.go), [cfgmerge.go](cfgmerge.go), [cli_api.go](cli_api.go), [ansible/](ansible/) | Automation, see [docs/automation.md](docs/automation.md): the table of registered endpoints (register with an `apiMux`; a test wants a line in `apiDocs` for each new endpoint, with the type it answers); the OpenAPI description from it; `POST /api/config/merge` and `check=1` (the lines go through `cfgSession` with `offline`), stable password hashes (`stableSecrets`); `api get/post`, whose header `hdrRemote` takes the local socket's rights away; the Ansible collection (action plugins, one `Router` class for SSH and HTTPS). Lab: `lab/automation/verify.sh`. |
| [yang.go](yang.go), [yang_xml.go](yang_xml.go), [yang_native.go](yang_native.go), [yang_ietf.go](yang_ietf.go), [yang_lib.go](yang_lib.go), [restconf.go](restconf.go), [telemetry.go](telemetry.go), [telemetry_msg.go](telemetry_msg.go), [telemetry_send.go](telemetry_send.go), [telemetry_unit.go](telemetry_unit.go), [ios_telemetry.go](ios_telemetry.go) | RESTCONF and model-driven telemetry, see [docs/restconf.md](docs/restconf.md#how-it-works): schema and data trees with strict JSON and XML readers; the native and state modules made from the Go types (a new configuration list with a natural key needs a line in `yKeys`; a new state endpoint goes into `yStateEndpoints`); the published models as one table where `!` marks what is not supported and becomes a deviation, and their edits as configuration lines; the YANG library; the protocol, whose edits all go through `changeConfig` or `mergeConfigText`; the telemetry engine (one goroutine per subscription that never waits for a receiver), filter, YANG push and hand-written protobuf, gRPC dial-out and HTTP; units, API, show; grammar. Never call `yangData.build` with the state lock held: the endpoints take it. Lab: `lab/restconf/verify.sh`. |
| [cfgmgmt_backup.go](cfgmgmt_backup.go) | Remote archive copies (`archive path URL`, `write-memory`, `time-period`, exec `archive config`): HTTP PUT and OpenSSH scp/sftp, redaction, status. See [docs/config-management.md](docs/config-management.md). |
| [snmp_inform.go](snmp_inform.go) | SNMP informs (retries, v3 engine discovery) and the VRRPv3 new-master notification. Lab: `lab/monitoring.sh`. |
| [dhcp6_relay_src.go](dhcp6_relay_src.go) | The DHCPv6 relay's upstream source address, pinned with IPV6_PKTINFO and waiting out duplicate address detection. |
| [fw_aclx.go](fw_aclx.go), [fw_shadow.go](fw_shadow.go), [fw_fqdn.go](fw_fqdn.go), [ct_helper.go](ct_helper.go), [nat_routemap.go](nat_routemap.go) | Firewall additions, see [docs/firewall.md](docs/firewall.md) and [docs/nat.md](docs/nat.md): per-entry rate and connection limits and IPv6 extension headers (firewall-only; NAT, PBR and QoS reject them), the access-list log interval; shadowed-rule detection (`ruleCovers` must stay sound: `TestRuleCoversIsSound`); DNS-name members of network groups (unit `fqdn-groups` refreshes the sets in place); conntrack helpers (`ip nat service`); route-map NAT. Lab: `lab/firewall/limits.sh` (run by `lab/firewall/verify.sh`) and `lab/nat/verify.sh`. |
| [nat_outside.go](nat_outside.go), [nat_outside_bpf.go](nat_outside_bpf.go), [nat_outside_run.go](nat_outside_run.go), [nat_outside_linux.go](nat_outside_linux.go) | `ip nat outside source`, see [docs/nat.md](docs/nat.md#translating-outside-hosts-ip-nat-outside-source): model, validation per table (`natOutCtxs`), the nftables counters and request sets, proxy ARP, grammar, the translations for show and clear (`natOutView`); the eBPF translator on the outside interfaces and its reference (`natOutMapper`), compared in `nat_outside_test.go`; dynamic translations, `add-route` (extra lines of the static route managers, `staticLinks.extra`); loading and attaching. Everything between the two hooks sees the outside local address. Lab: `lab/nat/outside.sh`. |
| [npt.go](npt.go), [npt_linux.go](npt_linux.go), [fw_dyngroup.go](fw_dyngroup.go), [ct_notrack.go](ct_notrack.go), [nat_pool.go](nat_pool.go) | Checksum-neutral NPTv6 (RFC 6296): reference translator `nptMap`, the eBPF tc program generated per rule set (differential test against `nptMap` in `npt_test.go`), unit `nptv6` attaching it to the `nat66 outside` interfaces; dynamic object groups filled by `add-to-group` ACL entries (members kept across ruleset reloads); `ip/ipv6 conntrack exclude access-list` (notrack); NAT pool allocation options. Lab: `lab/nat/verify.sh`, `lab/firewall/verify.sh`. |
| [lab/soak](lab/soak/run.sh), [lab/vpp/services.sh](lab/vpp/services.sh) | Lifecycle soak (link flaps, VRF and tunnel add/remove, `configure replace` in a loop; goroutines, descriptors, memory and kernel objects must not grow; `bash lab/soak/run.sh [N]`), and router services on real VPP with traffic (VRRP, DHCP relay, SSH access classes and management VRF, input firewall, ACL, NAT, VRF isolation, live mode changes; `bash lab/vpp/verify.sh services`). See [docs/operations.md](docs/operations.md#lifecycle-soak) and [docs/vpp.md](docs/vpp.md). |
| [tftp.go](tftp.go) | Read-only TFTP server (`tftp-server`): grammar, validation, the server (RFC 1350, 2348, 2349), `show tftp-server`. See [docs/home-router.md](docs/home-router.md#tftp-server-tftpgo). |
| [fw_synproxy.go](fw_synproxy.go) | SYN proxy: the `synproxy [mss N] [wscale N]` access-list entry option, its `notrack` rule in the inbound list chain, the `synproxy` rules in `input`/`forward`, and `nf_conntrack_tcp_loose` 0 through the conntrack unit. Lab: `lab/firewall/synproxy.sh` (from `lab/firewall/verify.sh`). |
| [listfetch.go](listfetch.go), [addrlist.go](addrlist.go), [addrlist_parse.go](addrlist_parse.go), [ios_addrlist.go](ios_addrlist.go), [cli_addrlist.go](cli_addrlist.go), [iprange.go](iprange.go), [nftset.go](nftset.go), [nftset_msg.go](nftset_msg.go), [nftset_linux.go](nftset_linux.go), [nftset_script.go](nftset_script.go) | Address lists from URLs, see [docs/firewall.md](docs/firewall.md#address-lists-from-urls): the engine for any list fetched from a URL (`listEngine`: schedule, what may replace the list in use, disk copy; `listSourceNodes`/`renderListSource`/`showListStatus` are its grammar and show lines); model, exclusions and the `address-lists` unit; text, CSV and JSON parsers; merged address ranges; the nftables sets, which stay in the kernel across ruleset reloads and are changed by differences (`applyFirewall` goes through `listSets.loadRuleset`: load every ruleset with it, and list tables with `nftListArgs`, terse while such sets exist); the nfnetlink codec; the rewriting of scripts whose element commands would make nft read every interval set in the kernel. `nftset_linux_test.go` needs root. Lab: `lab/addrlist/verify.sh`. |
| [fw_bridge.go](fw_bridge.go), [ios_fwbridge.go](ios_fwbridge.go) | Bridge firewall: IP access groups on layer 2 ports become port ACLs and `mac access-list extended` / `mac access-group` filter non-IP frames, in table `bridge bgprouter` (written only when a port list is bound; removed otherwise); counters of both tables merged for `show access-lists`. Lab: `lab/firewall/vm.sh` (the VM kernel; WSL2 has no bridge nftables). |
| [udp_forward.go](udp_forward.go), [udp_forward_linux.go](udp_forward_linux.go) | `ip forward-protocol udp PORT`: UDP broadcasts on helper-address interfaces sent on to the helpers with the client's source (raw socket), loop suppression of the router's own re-broadcasts, `show ip forward-protocol`. Lab: `lab/udp-forward.sh`. |
| [l3mdev.go](l3mdev.go) | The one owner of `net.ipv4.{tcp,udp}_l3mdev_accept` (unit `l3mdev-accept`): on while the configuration needs sockets outside VRFs to hear VRFs (`l3mdevNeeds`), the previous value otherwise. A feature that needs them adds itself there. |
| [sysctl.go](sysctl.go) | `sysctl NAME VALUE`: validation (refuses parameters the router manages), the `sysctl` unit that writes them and restores the originals (`/run/bgprouter/sysctl-saved.json`), `show sysctl`. |
| [bgp_filterlist.go](bgp_filterlist.go), [ospf_throttle.go](ospf_throttle.go), [keychain.go](keychain.go), [ospf_keychain.go](ospf_keychain.go), [isis_levels.go](isis_levels.go), [bgp_shutdown_msg.go](bgp_shutdown_msg.go), [ospf_distance.go](ospf_distance.go), [ospf6_maxmetric.go](ospf6_maxmetric.go) | Protocols wave B (2): OSPFv3 max-metric router-lsa; RFC 8203 shutdown communication; `distance ospf` per route type; `neighbor X filter-list`, `show ip bgp filter-list/prefix-list/route-map`; OSPF/OSPFv3 SPF and LSA throttling (IOS back-off, wake-up timer under the instance lock); `key chain` (registry replaced by the `key-chains` unit, read per packet) and OSPFv2 RFC 5709 HMAC-SHA; IS-IS redistribution per level and the L2-into-L1 leak route-map. FRR lab: `lab/ospfauth/verify.sh`. |
| [acl_reseq.go](acl_reseq.go) | `ip\|ipv6 access-list resequence`: an action in configure terminal (rewrites the entry lines in the candidate, `aclResequenceEdit` called from `set`) and in files (renumbers the entries read). |
| [nat_rule.go](nat_rule.go) | VyOS-style `nat source rule N` blocks (masquerade, address or range, exclude, ports, protocol, negated prefixes): model, the postrouting lines (after static translations, before the IOS dynamic statements; comments `rule N out\|exempt`), grammar and rendering. No inside/outside interfaces and no zone effect. See [docs/nat.md](docs/nat.md#vyos-style-source-rules-nat-source-rule). |
| [nat_pool11.go](nat_pool11.go) | Pools without `overload` (dynamic one-to-one NAT): the pool chain (map + request set), the binder that allocates addresses from the request set, releases idle bindings by conntrack and writes them into every reloaded ruleset (`natBind.keep` in `loadFirewall`). |
| [portmap.go](portmap.go), [ios_portmap.go](ios_portmap.go), [portmap_engine.go](portmap_engine.go), [portmap_cgn.go](portmap_cgn.go), [portmap_pmp.go](portmap_pmp.go), [portmap_ssdp.go](portmap_ssdp.go), [portmap_soap.go](portmap_soap.go), [portmap_http.go](portmap_http.go), [portmap_gena.go](portmap_gena.go), [portmap_run.go](portmap_run.go), [portmap_linux.go](portmap_linux.go), [cli_portmap.go](cli_portmap.go) | Port mapping for inside hosts (`ip nat port-mapping`), see [docs/port-mapping.md](docs/port-mapping.md): model, plan and firewall rules; grammar; where a host's ports are when carrier-grade NAT or the provider shares the address (`place`; the allocator is never called with the engine's `mu` held); the engine every protocol goes through (policy, limits, leases, its nftables table, the sets of the forward chain refilled by `portMaps.keep` in `loadFirewall`, the state file); NAT-PMP and PCP; SSDP; the UPnP services and SOAP; HTTP; events; the server (sockets per interface, who may ask, outside address, announcements), unit `port-mapping` and API. A request's host is always its sender (`pmPeer`): never add a parameter for another inside address. Lab: `lab/portmap/verify.sh`. |
| [cgnat.go](cgnat.go), [cgnat_alloc.go](cgnat_alloc.go), [cgnat_run.go](cgnat_run.go), [cgnat_nft.go](cgnat_nft.go), [cgnat_linux.go](cgnat_linux.go), [cgnat_log.go](cgnat_log.go), [ios_cgnat.go](ios_cgnat.go), [cli_cgnat.go](cli_cgnat.go) | Carrier-grade NAT, see [docs/cgnat.md](docs/cgnat.md): model, validation, the deterministic map (`detMap`) and the rules of table `ip bgprouter_cgn`, which is no part of the firewall's ruleset; the allocator of addresses and port blocks (no I/O; `reservePort` for port mapping protocols); the engine over a `cgnBackend` (faked in `cgnat_test.go`, whose random test finds every subscriber from the log), state file and the `cgnat` unit; set listing and conntrack events; the log (syslog, NetFlow v9 and IPFIX with RFC 8158 events); grammar; show commands, API and metrics. A block may only change hands after `cgnHold`. Lab: `lab/cgnat/verify.sh`. |
| [eem.go](eem.go), [eem_unit.go](eem_unit.go), [ios_eem.go](ios_eem.go), [cli_eem.go](cli_eem.go) | Event manager applets (IOS EEM, see [docs/system.md](docs/system.md#event-manager)): model, validation and engine (log lines from the hub's tap `eemTap` in [syslog.go](syslog.go), track subscriptions, one run at a time, maxrun, history); the `event-manager` unit and endpoints; grammar; show and `event manager run`. Lab: the event manager checks of `lab/vrrp/verify.sh`. |
| [portsec.go](portsec.go), [ios_portsec.go](ios_portsec.go), [cli_portsec.go](cli_portsec.go) | Port security (`switchport port-security`), see [docs/layer2.md](docs/layer2.md#port-security): model, validation, the nftables table `bridge bgprouter_portsec` (a size-limited dynamic set per port), the poller that acts on violations (err-disable, log) and forgets addresses on link loss; grammar and rendering; `show port-security`, `clear port-security`. Lab: `lab/portsec.sh`, in the VM image with `SCRIPT=portsec.sh bash lab/qos-vm.sh` (needs the nftables bridge family). |
| [pppoe_route.go](pppoe_route.go), [pppoe_route_test.go](pppoe_route_test.go) | The PPPoE client's default routes as RIB candidates (protocol `pppoe`, distance 19): follows the session, leaves a foreign kernel default alone (`claimRoute`), steps back for multi-WAN. What the route must not do (be leaked, originate a default, resolve next hops) is decided by `leakable`, `selectedBehindPPPoE` and `ribEntry.resolving`. Lab: `lab/pppoe-default.sh`. |
| [languard_config.go](languard_config.go), [languard_bpf.go](languard_bpf.go), [languard_bind.go](languard_bind.go), [languard.go](languard.go), [languard_linux.go](languard_linux.go), [ios_languard.go](ios_languard.go), [cli_languard.go](cli_languard.go) | LAN guard (DHCP snooping, ARP inspection, IP/IPv6 source guard, RA guard, DHCPv6 guard, ND inspection), see [docs/lan-guard.md](docs/lan-guard.md): model, validation and the plan per port and VLAN; the eBPF tc program (generated, all enforcement); the binding table and what it learns from, its file; the runtime over a `guardBackend` (the tests' runs the program in the interpreter, and as root in the kernel too); maps, attachment and packet sockets; grammar, and VLAN lists that add up in a session (`guardListEdit`); show and clear. The program stays on the ports when the daemon crashes or restarts, and the kernel never expires a binding. Lab: `lab/languard/verify.sh`, in the VM image `lab/languard/vm.sh`. |
| [dot1x_config.go](dot1x_config.go), [eapol_msg.go](eapol_msg.go), [dot1x_radius.go](dot1x_radius.go), [dot1x_bpf.go](dot1x_bpf.go), [dot1x.go](dot1x.go), [dot1x_ports.go](dot1x_ports.go), [dot1x_acl.go](dot1x_acl.go), [dot1x_linux.go](dot1x_linux.go), [dot1x_coa.go](dot1x_coa.go), [dot1x_unit.go](dot1x_unit.go), [ios_dot1x.go](ios_dot1x.go), [cli_dot1x.go](cli_dot1x.go) | Port access control (802.1X, MAB), see [docs/dot1x.md](docs/dot1x.md): model, warnings; EAPOL and EAP codec; RADIUS requests, grants and the client; the eBPF tc programs (a host is open until a time that the daemon keeps moving: no entry means closed); the state machine per host under one lock, driven by `tick`; ports, links, saved sessions and the VLAN overlay: who asks for a port's VLAN goes through `dot1xOverlay`, who learns from a packet socket asks `dot1xAdmits` first; access lists from the server (`table netdev bgprouter_dot1x`); RFC 5176 requests; units `dot1x` (before `layer2`) and `radius-dynamic-author`. `dot1x_test.go` runs whole ports in the interpreter; `dot1x_linux_test.go` needs root, iproute2 and nftables. Lab: `lab/dot1x/verify.sh`. |
| [callhome.go](callhome.go), [ios_callhome.go](ios_callhome.go), [callhome_collect.go](callhome_collect.go), [callhome_engine.go](callhome_engine.go), [callhome_send.go](callhome_send.go), [callhome_unit.go](callhome_unit.go) | Alerts by webhook and e-mail (`call-home`), see [docs/monitoring.md](docs/monitoring.md#alerts): model, validation and body templates; IOS XE grammar; the conditions read once a second (a new thing to watch is a `chCond` here; something without a state calls `callHome.note`, which never blocks); the engine (hold time, flapping, grouping, rate limit, queues, retries), driven by `tick` with simulated time in the tests; HTTP and SMTP delivery (error texts never carry secrets); unit, API and commands. Lab: `lab/alerts/verify.sh`. |
| [history.go](history.go), [history_collect.go](history_collect.go), [history_file.go](history_file.go), [history_unit.go](history_unit.go), [ios_history.go](ios_history.go), [cli_history.go](cli_history.go), [webui/history.js](webui/history.js) | History graphs (`history`), see [docs/monitoring.md](docs/monitoring.md#history): the round-robin store with 16-bit values and `histClock`; the collector (add a metric in `histMetrics` and in `histReader.read`, and a graph in `HIST_GROUPS` of the script; never walk a table there); the saved file; engine, unit and API; grammar; text graphs; the web UI's graphs. Lab: `lab/history/verify.sh`. |
| [sflow.go](sflow.go), [sflow_linux.go](sflow_linux.go), [sflow_unit.go](sflow_unit.go), [ios_sflow.go](ios_sflow.go) | sFlow v5 agent, see [docs/monitoring.md](docs/monitoring.md#sflow): model and validation, the portable XDR encoder and the cBPF sampling filter, the agent (samplers, counter polling, datagram batching); the `AF_PACKET` sampling socket; unit, `/api/sflow` and `show sflow`; NX-OS grammar. Lab: `lab/sflow.sh` (tcpdump as the decoder). |
| [firewall_allow.go](firewall_allow.go) | The accept rules the router's own configuration needs under `input-policy drop` or a WAN zone. A new protocol or listener needs an entry here. Labs: `lab/firewall/verify.sh` (IPv4) and `verify6.sh` (IPv6, and interfaces in a VRF). |
| [pki.go](pki.go), [pki_api.go](pki_api.go), [ios_pki.go](ios_pki.go), [cli_pki.go](cli_pki.go), [pki_test.go](pki_test.go) | PKI, see [docs/pki.md](docs/pki.md): trustpoints, certificate validation and chains, RSA/EC key pairs in the key store (kinds `rsa`, `ec`), self-signed and local-CA issuing, CSRs, import; the `pki` unit publishes trustpoints to the web UI (`ip http secure-trustpoint`, certificate looked up per handshake) and TLS syslog (`trustpoint`, mutual TLS); enroll and import change the running configuration from beside the configuration API (`registerPKIChangeAPI`, outside the API read lock); IOS grammar with `crypto pki certificate chain` hex blocks; exec and show commands, and the PPPoE server's session commands. Lab: `lab/pki.sh`. |
| [pki_revoke.go](pki_revoke.go), [ocsp_msg.go](ocsp_msg.go), [pki_revoke_test.go](pki_revoke_test.go) | Revocation of peers' certificates (`revocation-check`), see [docs/pki.md](docs/pki.md#revocation): CRL checks, the cache that fetches in the background and never waits (`errRevokePending`: the IKE engine parks IKE_AUTH and asks again), the OCSP codec. Verify a peer's signature before anything is fetched for it. |
| [acme.go](acme.go), [acme_solve.go](acme_solve.go), [acme_run.go](acme_run.go), [acme_test.go](acme_test.go) | ACME enrollment of trustpoints (RFC 8555), see [docs/pki.md](docs/pki.md#acme-lets-encrypt): the client (JWS, account with terms and external binding, order, validation, chain; everything from the server is outside data); the challenges (`http-01` listener through `vrfBinder` and `acmeHTTPHandler` in front of the web UI, the firewall rule that exists only while `acmeOpen` is set, `dns-01` with `ddnsSend`); model and validation, the state files in `<config dir>/acme`, `acmeOverlay`, which lays the certificate over the trustpoint (never in the configuration), and the schedule. A change to the schedule must keep `TestACMENeverLoops`: CAs block clients that loop. Lab: `lab/acme/verify.sh` (Pebble and BIND). |
| [pppoe_server.go](pppoe_server.go), [pppoe_server_test.go](pppoe_server_test.go) | PPPoE server completeness on rp-pppoe and pppd: `username NAME password` (unit `ppp-users`, a marked block in `/etc/ppp/chap-secrets` and `pap-secrets`), `ip local pool`, the `pppoe server IF ...` option lines (authentication, timeouts, per-MAC limit, AC and service names), the client's `ppp chap password`, session records written by generated ip-up/ip-down scripts, `show pppoe server sessions`, `clear pppoe session`. Lab: `lab/pppoe-server.sh`. |
| [snmp_msg.go](snmp_msg.go), [snmp_config.go](snmp_config.go), [ios_snmp.go](ios_snmp.go), [snmp_mib.go](snmp_mib.go), [snmp_agent.go](snmp_agent.go), [flow_config.go](flow_config.go), [ios_flow.go](ios_flow.go), [flow_msg.go](flow_msg.go), [flow.go](flow.go), [flow_linux.go](flow_linux.go), [metrics.go](metrics.go), [metrics_config.go](metrics_config.go), [mon_unit.go](mon_unit.go), [mon_vpp.go](mon_vpp.go), [cli_monitoring.go](cli_monitoring.go) | Monitoring, see [docs/monitoring.md](docs/monitoring.md): BER and SNMP v1/v2c/v3 USM codec (RFC 3414 vectors), configuration and grammar, the MIB snapshot (IF-MIB, IP-MIB, BGP4-MIB, OSPF-MIB, host resources), the agent and its traps (link hook in iface_stats.go); flow export from conntrack events with interface labels (`inet bgprouter_flow`), NetFlow v9/IPFIX encoder and test collector; the Prometheus exposition (`ip http metrics`); units, API, VPP port counters via `show interface`, show commands. Lab: `lab/monitoring.sh`. |
| [snmp_vacm.go](snmp_vacm.go), [snmp_set.go](snmp_set.go), [api_lowpriv.go](api_lowpriv.go) | SNMP access control, see [docs/monitoring.md](docs/monitoring.md): views, groups, contexts of VRFs, access lists, the VACM MIB; the few writable objects, which change the configuration through `changeConfig`. `api_lowpriv.go`: what the API keeps from sessions below privilege 15 (secrets, files): a new endpoint that returns either must be covered there. |

| [cfgdiff_test.go](cfgdiff_test.go), [cfgsweep_test.go](cfgsweep_test.go), [cfgstateful_test.go](cfgstateful_test.go), [cfgcover_test.go](cfgcover_test.go), [clikeep_test.go](clikeep_test.go), [overwrite_test.go](overwrite_test.go), [cli_regress_test.go](cli_regress_test.go), [testsupport_test.go](testsupport_test.go) | General configuration tests on a model of the router whose units are recorded instead of started (`newModelRig`, `freshState`); see [above](#general-tests-that-find-new-bugs-by-themselves). |
| [ktruth_test.go](ktruth_test.go), [ktruth_linux_test.go](ktruth_linux_test.go), [lab/kernel](lab/kernel/run.sh) | Kernel truth: operations and their text form, random sequences, reduction and the comparable kernel state (portable); the routers in namespaces and the snapshots (Linux, root). |
| [lab/test.sh](lab/test.sh), [lab/gotest.sh](lab/gotest.sh) (`go test`, in a container on Windows), [lab/lib.sh](lab/lib.sh), [lab/slot.sh](lab/slot.sh), [lab/watch.sh](lab/watch.sh) (machine stalls next to failures, the FRR startup race; tested by `lab/watch-test.sh`), [lab/images.sh](lab/images.sh), [lab_images_test.go](lab_images_test.go), [.github/workflows/test.yml](.github/workflows/test.yml) | The suite runner, the helpers of the lab scripts (sections, evidence of failures), the queue for the machine's slots, the kept images, and a CI workflow that only runs by hand. |

## How things fit together

- **The CLI is a client.** Every command goes through the daemon's HTTP API on
  the Unix socket `/run/bgprouter/api.sock`. Show commands fetch JSON and format it client-side. VRF-scoped
  commands set `cliCtx.vrf`, which `get`/`post` turn into `?vrf=` (see `inVRF` in
  [cli.go](cli.go)).
- **Configuration has one model.** JSON and IOS text both end in `parseConfig`. `parseIOS`
  builds a `Config`, marshals it to JSON and runs that through the same validation.
  - `parseIOS(renderIOS(c))` must reproduce `c` exactly. Tests check this for the lab
    configuration (`TestLabConfigRendersUnchanged`) and for VRF configurations.
  - When you add a setting, add both the grammar and the rendering, plus a round-trip
    test.
- **`configure terminal` edits text.** It edits the configuration as a text tree
  (`cfgLine`), then posts the whole text. Apply functions run only inside `parseIOS`.
  Sub-modes that reuse another mode's commands swap state during the walk; see
  `inVRFBGP`.
- **Changes are reconciled, not reloaded.** [units.go](units.go) lists the router as units
  in dependency order, each with its slice of the configuration (`spec`) and how to start,
  stop, restart or update it; [reconcile.go](reconcile.go) applies the difference and rolls
  back a failure. Startup is the same walk from nothing. A new feature needs a unit (or a
  place in one), and everything its `update` or `stop` leaves behind (routes,
  subscriptions, goroutines, kernel objects) must be taken back. See
  [docs/reconfiguration.md](docs/reconfiguration.md).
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
- **Next hops must be reachable in tests too.** A static or BGP route is selected only if
  the test RIB has a route to its next hop: add the subnet with `testConnected(m, ...)`, or
  use `loopRIB()` for speakers on 127.0.0.0/8. Speakers built directly (`policyBGP`) do not
  track next hops unless the test sets `b.nhTrack`; `newBGP` always does.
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
    at the control plane only here, and in full by the VM lab.
- **`/proc/sys` is read-only in the containers.** Set sysctls in `docker-compose.yml`.
- **EVPN test hosts live in network namespaces inside the VTEP containers**, not in
  separate containers. Docker's bridge ports use hairpin mode, which reflects floods and
  loops EVPN bridges.
- **FRR 10.2.1** prints IPv4-mapped IPv6 next hops in hex (`::ffff:a5b:402`).
- **FRR 10.2.1 L3VNI startup race:** if zebra reports an L3VNI before bgpd has read
  `router bgp ... vrf NAME`, bgpd creates a second, automatic instance for that VRF
  (`show bgp vrfs` lists it twice) and binds the VNI to it, so FRR originates no type-5
  routes. `lab/frr-evpn/setup.sh` creates the L3VNI devices only after bgpd has the VRF;
  `lab/verify.sh` checks for it as a lab precondition. Do the same in new FRR EVPN labs.

## Known bugs seen in production

Found on a production router (bgprouter 0.3.0) on 2026-12-21.
Not fixed yet. When you fix one, add a unit test, update the docs, and remove its entry.

- **Not reproduced: iBGP to FRR 8.3.1 flapped every 3-5 minutes.** FRR's peer-group had
  `capability dynamic` and `addpath-tx-all-paths`; FRR showed the last reset as
  `No AFI/SAFI activated for peer`, after ~430 resets and ~43M updates sent.
  `lab/frr-flap/verify.sh` (FRR 8.3.1 and 10.2.1 as route reflector, IPv6 session with
  IPv4 and IPv6 unicast, both options, each alone, with and without `addpath-rx` on our
  side, up to 20000+5000 prefixes with churn, 5-10 minutes each) never reset and showed no
  update loop, neither on current main nor on dc3c056, the build production ran (before
  the addpath-rx change d6fce55; FRR 8.3.1, defaults and 20000+5000 prefixes, 600 s each).
  FRR's reason is not the cause: FRR gives the temporary peer of every accepted
  connection that reason and copies it into the real peer when the session comes up
  (`peer_xfer_conn`), so it is shown whenever bgprouter opened the connection, whatever
  ended the previous session (the lab's last section shows it after a plain
  `clear bgp`). 43M updates over ~430 sessions is a full table sent again per session,
  not a loop. `lab/frr-flap/loopback.sh` covers the likelier trigger (session between
  loopbacks with BFD, the route to the peer's loopback flapping): bgprouter resets only
  when BFD says down and recovers after each flap; it found that a route deleted from the
  kernel by something else was never written again (fixed, see docs/routing.md). If the
  flap returns, bgprouter's log (`session down` with `err`) tells which side ended it.
