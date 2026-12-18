# Operating bgprouter

This document covers running the daemon, the CLI, the web UI, the HTTP API, the lab and
troubleshooting.

## WireGuard mesh

Start with the [deployment guide](wg-mesh.md). The mesh worker runs when a
global BGP instance and a mesh block are configured. It retries incomplete
configuration and checks the devices, keys and WAN addresses every second.

Use `show wireguard mesh paths` or `GET /api/wgmesh/paths` for the current
site IDs, devices, selected endpoints, key fingerprints, epochs, handshake
times, byte counters and AllowedIPs. The result includes rejected advertisement
counts and the last reconciliation error while idle. A path can be waiting
for its first handshake, stale, down in BFD, or missing a common endpoint.
`show wireguard mesh sites` or `GET /api/wgmesh/sites` lists every known site with its ASN, epoch,
certificate serial and time left, whether it is stale (no anchor vouches for it) and whether a direct
neighbor exists for it (`show bgp summary` says if that session is established). With `metrics listen ADDRESS:PORT` configured, the same state is served
as Prometheus text on `/metrics` (handshake age, probe results, rejected advertisements by reason,
sites, stale sites, direct sessions, certificate expiry); it is unauthenticated, so bind it to
loopback or a management address. A certificate within 7 days of expiry logs a daily
`certificate expires soon` warning.
Inspect `show bgp summary` for separate unicast discovery and VPN sessions.
Signed discovery prefixes count towards neighbor statistics but do not enter
the ordinary unicast routing table.

Run `show wireguard mesh` or request `GET /api/wgmesh/status`. Each request
checks the running configuration, current interface addresses and named files
in the `keys` directory beside the configuration file.

| State | Meaning |
|---|---|
| `disabled` | No global mesh block. Any configured overlays list their missing prerequisites. |
| `idle` | The daemon could not prepare the local advertisement. Check the listed reasons and the system clock. |
| `prepared` | The local advertisement passed the signing, certificate and encoding checks. The output includes a public key fingerprint and control endpoints. |

This read-only check reports local readiness. Check individual VRF rows as well. An incomplete
overlay is omitted, while a certificate that excludes an advertised export target
blocks the whole advertisement.

For an endpoint without an explicit address, the check chooses the lowest
global-unicast address of that family on `source-interface`. A missing family
is skipped when the other family is available. Verify public reachability
separately since private unicast addresses also qualify.

## Running the daemon

```sh
bgprouter -config /etc/bgprouter/config.json [-debug]
```

- **Privileges:** the process needs `CAP_NET_ADMIN` (routes, links, addresses, sysctls)
  and `CAP_NET_RAW` (OSPF, IS-IS, DHCP). Run it as root or grant both capabilities.
- **Logging:** structured, to stderr (`level=INFO msg=... proto=bgp peer=...`). Use
  `-debug` to include routes the FIB skipped on purpose and protocol detail.
- **Signals:** `SIGHUP` reloads the configuration file. `SIGINT` and `SIGTERM` shut down
  cleanly; VRF and L3VNI devices and the routes the router installed are removed.
- **Saved configuration:** changes saved through the API, CLI or web UI are written back
  to the `-config` file, with the previous version kept as `.bak`, so that file must be
  writable. The Docker lab copies a read-only file to `/var/lib/bgprouter/config.json`
  for this reason.

### Failure handling

One failing part must not take the router down. There are three layers:

| What goes wrong | What happens |
|---|---|
| A parser hits an internal error (a panic) on a packet from the network | The packet is dropped as malformed, which for BGP or LDP resets that one session. The log has `recovered from a panic` with a stack trace; `show processes` counts it. |
| A component cannot start or stops with an error (a port in use, an address or interface not there yet) | Only that component is retried, after 1 s and then twice as long each time, up to 1 minute. The log says `component failed, restarting it`. |
| A service cannot be created at boot (DHCP, DHCPv6, RA, PIM, EVPN, PPPoE) | It stays off (`failed` in `show processes`) until the configuration is applied again. The rest runs. |
| Anything else crashes the daemon | The VM image runs it under OpenRC `supervise-daemon`, which starts it again after 2 s. Under Docker, set a restart policy. |

Some failures still stop the start, on purpose: an invalid configuration, the firewall
(running without it would be open), VRF, GRE and WireGuard devices, and the local API.

**A configuration you have just applied is held to a higher standard.** If a component
fails within 10 s of a reload, the router goes back to the previous configuration, as
before. Only at boot is a failing component left to retry.

Limits:

- Panics in protocol loops are not recovered in place: they hold locks, and a hung router
  is worse than a restarted one. The daemon restart covers them.
- After a crash, routes the dead process installed stay in the kernel and keep
  forwarding. The new process replaces the ones it learns again; a route that
  disappeared in between remains until the next reboot.
- A restart after a crash loses changes not saved with `write memory`.
- An upgrade on trial is rejected while any component is `retrying` or `failed`.

### Docker image

The [Dockerfile](../Dockerfile) builds a static binary, running `go vet` and `go test`
during the build, into an Alpine image that has iproute2, nftables, iputils and tcpdump.
The entrypoint is [lab/gorouter-start.sh](../lab/gorouter-start.sh). The container needs
`NET_ADMIN`, `NET_RAW` and `SYS_ADMIN` (`SYS_ADMIN` for network namespaces in the lab).
`/proc/sys` is read-only in containers, so set sysctls such as `ip_forward` and
`tcp_l3mdev_accept` with `docker run --sysctl` or in compose.

## CLI

```sh
bgprouter cli                         # interactive
bgprouter cli -c "show ip route" -c "show bgp summary"     # script
bgprouter cli -a 10.0.0.1:8179        # another daemon (or set BGPROUTER_API)
bgprouter show routes|bgp|bgp-rib|ospf|isis                 # raw JSON
```

The CLI is a client of the HTTP API. It works from any machine that can reach the API;
by default the API listens on loopback only.

### Line editor

| Keys | Action |
|---|---|
| ←/→, Ctrl-B/F | Move one character |
| Ctrl-←/→, Alt-B/F | Move one word |
| Home/End, Ctrl-A/E | Start or end of line |
| ↑/↓, Ctrl-P/N | History |
| Ctrl-R | Reverse history search (press again for older matches) |
| Ctrl-K / Ctrl-U / Ctrl-W | Delete to end of line / to start of line / the previous word |
| Tab | Complete |
| `?` | Help, shown immediately |
| Ctrl-L | Clear the screen |
| Ctrl-C | Abandon the line |
| Ctrl-D | Exit (on an empty line) |
| Ctrl-Z | `end` in configuration mode |

### Commands

Every word can be abbreviated as long as it stays unique (`sh ip ro`). Output filters:
`| include RE`, `| exclude RE`, `| begin RE`, `| section RE`, `| count`.

| Area | Commands |
|---|---|
| System | `show version`, `show running-config`, `show interfaces [brief]` |
| Routes | `show ip route [vrf NAME] [A.B.C.D \| A.B.C.D/M \| summary \| connected \| static \| bgp \| ospf \| isis \| dhcp]`, `show ipv6 route ...` |
| BGP | `show ip bgp [vrf NAME] [PREFIX \| summary \| neighbors [ADDR [routes \| received-routes \| advertised-routes]]]`, `show bgp summary`, `show bgp ipv4\|ipv6 unicast\|vpn ...`, `show bgp l2vpn evpn`, `show bgp vrf NAME [summary \| ipv4 unicast \| ipv6 unicast]` |
| Policy | `show route-map [NAME]`, `show ip prefix-list [NAME]`, `show ipv6 prefix-list`, `show bgp community-list`, `large-community-list`, `extcommunity-list`, `as-path-access-list` |
| VRFs | `show vrf [detail]` |
| IGPs | `show ip ospf [neighbor \| interface \| database \| route]`, `show isis neighbors \| database \| route` |
| EVPN | `show evpn vni`, `show evpn mac [vni all]` |
| Services | `show ip dhcp binding`, `show ipv6 ra`, `show wan`, `show dns`, `show firewall` |
| Layer 2 | `show vlan [brief]`, `show spanning-tree`, `show mac address-table`, `show etherchannel [summary]`, `show lldp neighbors [detail]` |
| BFD | `show bfd peers [brief \| counters]` |
| MPLS | `show mpls ldp neighbor \| discovery \| bindings`, `show mpls forwarding-table`, `show mpls interfaces`, `show mpls label range`, `show mpls forwarding backend \| statistics`, `show mpls acceleration [errors]` |
| Multicast | `show ip pim neighbor \| interface \| rp mapping`, `show ip mroute`, `show ip igmp groups \| interface` |
| WireGuard mesh | `show wireguard mesh [paths \| sites]` |
| Access and DHCPv6 | `show pppoe`, `show ipv6 dhcp binding` |
| Actions | `clear ip bgp (* \| ADDR) [soft [in \| out] \| in \| out]`, `configure terminal` |

Every `show` command is listed in the [CLI and API reference](cli-reference.md), which a test keeps
complete. [configuration.md](configuration.md) covers configuration mode.

## Web UI

Enable the web UI with `ip http server ADDR:PORT` and `username NAME secret PASSWORD`.
It is a single page embedded in the binary, with no external assets. It shows system
status, interfaces, the routing table, BGP neighbors, DHCP clients, WAN status, static
routes and DNS. It can also edit the configuration as JSON: validate it, then save it.

Security:
- HTTP basic authentication is required unless the listener is on loopback.
- Requests that change state must carry `X-Requested-With: bgprouter`.
- A strict Content-Security-Policy is set, and the page cannot be framed.
- Passwords are redacted in every API response.

## HTTP API

The main endpoints are in the [README](../README.md#http-api); every endpoint is listed in the
[CLI and API reference](cli-reference.md#http-api). The API is meant
for local tools; protect it with the listen address (default `127.0.0.1:8179`).

```sh
curl -s localhost:8179/api/bgp/neighbors
curl -s 'localhost:8179/api/rib?vrf=red'
curl -s -X POST -H 'X-Requested-With: bgprouter' 'localhost:8179/api/bgp/clear?neighbor=10.91.1.3&mode=soft'
curl -s -X POST -H 'X-Requested-With: bgprouter' --data-binary @new.conf localhost:8179/api/config
```

A successful `POST /api/config` answers
`{"ok":true,"reloading":false,"applied":"incremental","changes":[...]}`, where `changes`
lists each part that was started, stopped, restarted or updated. `reloading` is `true`
only when the daemon has to restart. `?plan=1` returns the list without applying anything.

## Configuration changes

A change is applied to the running router part by part; see
[reconfiguration.md](reconfiguration.md). To find out why something reset, look for
`configuration change disrupts` in the log: it names the unit, the reason and the class.

## The lab

[docker-compose.yml](../docker-compose.yml) starts the Go router and four FRR 10.2.1
routers. [lab/verify.sh](../lab/verify.sh) checks the setup end to end; the
[README](../README.md#the-lab) shows the topology.

```sh
docker compose up -d --build
bash lab/verify.sh                       # prints PASS/FAIL per check and a total
docker compose up -d --force-recreate gorouter          # before re-running: verify.sh changes policy live
docker exec -it go-router bgprouter cli
docker exec frr-bgp vtysh -c "show bgp summary"
docker compose down
```

`bash lab/reconfig.sh` changes the configuration of the converged lab while traffic flows
and checks that each change disturbs only what it concerns (about 6 minutes). Run it on a
fresh lab. See [reconfiguration.md](reconfiguration.md#measured-disruption).

MPLS forwarding and LDP need a kernel with MPLS, which Docker Desktop's lacks, so they have
their own lab in a VM: `bash lab/mpls/run.sh` (see [mpls.md](mpls.md#testing)).

What the checks cover:
- **Control plane:** adjacencies and sessions, route exchange between all protocols,
  communities and route-maps, soft reconfiguration without a session reset.
- **Kernel FIB:** IPv4 and IPv6 routes with their protocol tags.
- **Forwarding:** pings between FRR loopbacks through the Go router.
- **EVPN:** L2 VNI, MAC exchange and pings between hosts.
- **VRFs:** type-5 routes with pings; VPNv4/VPNv6 exchange and import.
- **Stability:** IS-IS LSPs stop changing.

## MTU lab

`lab/mtu.sh` checks interface MTUs against a real kernel and pppd: a 1500-byte PPPoE
session over a 1508-byte port, subinterfaces, tunnels, SVIs, and removal of `mtu`. Run it
in a private Docker daemon on a host with PPP support:

```sh
docker build -t mtu-lab . && bash lab/mtu.sh
```

The MPLS VM lab (`lab/mpls/run.sh`) checks that 1500-byte packets cross a two-label
core with `mtu 1508`.

## NAT64 lab

[lab/nat64/verify.sh](../lab/nat64/verify.sh) runs NAT64 against a real kernel, once in
the default instance and once with both interfaces in a VRF. Each pass runs in a
privileged container (for the TUN device and the eBPF program), with an IPv6-only LAN and an
IPv4 host in network namespaces. It checks ping, TCP and UDP through
`64:ff9b::/96`, 3 MB transfers both ways, and that most packets went through the kernel
fast path. It also checks the access list, a static mapping reached from IPv4 (with proxy
ARP), path MTU discovery over a narrower uplink, a prefix change on the running router,
and that the device goes away with the configuration.

```sh
docker build -t bgplab-gorouter . && bash lab/nat64/verify.sh   # in your private daemon
```

The eBPF program itself is tested against the translator with `BPF_PROG_TEST_RUN`; those
tests need root:
`docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 go test -count=1 -run 'BPF|NAT64' .`

## Firewall acceleration lab

[lab/fwaccel/verify.sh](../lab/fwaccel/verify.sh) runs
[lab/fwaccel/accel.sh](../lab/fwaccel/accel.sh) in a privileged container. It routes
between two network namespaces with access lists on the WAN interface. Each probe runs
under all three backends (nftables, flowtable, XDP), and the decisions must be identical.
The lab then revokes permits under a running stream, adds VLAN upper devices, recreates
interfaces, kills and restarts the router, and runs NAT, NAT64 and VRFs next to it.
Docker Desktop's kernel has no flowtable, so there the lab checks that the router reports
the refusal and runs on nftables. [lab/fwaccel/vm.sh](../lab/fwaccel/vm.sh) runs the same
script in the VM image under QEMU, whose kernel has the flowtable; `--bench` runs the
benchmarks instead.

```sh
docker build -t bgplab-gorouter . && bash lab/fwaccel/verify.sh   # in your private daemon
bash lab/fwaccel/vm.sh [--bench]                                   # needs vm/out/bgprouter.raw
```

The XDP program's kernel tests need root:
`docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 go test -count=1 -run XDPKernel .`

Acceleration problems are logged at WARN as `firewall acceleration: falling back to
nftables` with `area` (flowtable, xdp, verifier, kernel), `interface` and `err`. The
firewall is still in force when this happens; `show firewall acceleration errors` keeps
the last 64.

## VRF access lab

Build with `docker build -t vrf-access-test .` and run the isolated
DHCP, GRE and PPPoE test from the repository root on a Linux Docker host
with PPP and VRF support.

```sh
docker run --rm --network none --privileged -v "$PWD/lab:/checks:ro" --entrypoint sh vrf-access-test /checks/vrf-access.sh
```

## GRE tunnels

Linux needs GRE support, iproute2 and network administration privileges.
A full reload briefly interrupts traffic as the daemon removes and recreates
its tunnels. Shutdown and startup clean up GRE links marked with the alias
`bgprouter:gre`. Reserve that alias for the daemon. An existing unmarked link
with the requested name blocks startup. Check the logged `ip link` error.

Check `show interfaces` and `ip -d link show Tunnel1` for the local state,
then ping the peer's inner address. An up interface alone cannot establish
peer reachability. To run the isolated dual-stack GRE test after building the
lab image, run this from the repository root in Bash.

```sh
MSYS_NO_PATHCONV=1 docker run -i --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --entrypoint sh bgplab-gorouter -s < lab/gre.sh
```

## Loopback interfaces

`interface LoopbackN` is a dummy device with the alias `bgprouter:loopback`
(`ip -d link show Loopback0`). Like GRE links, these are removed at shutdown and on every
reload that restarts the router, and created again from the configuration. A dummy device
of the same name without the alias is used as it is and never removed. A link of another
type with that name stops startup with a `loopback: ip link add ...` error.

To check loopbacks and VRFs against a real kernel after building the lab image:

```sh
MSYS_NO_PATHCONV=1 docker run --rm --privileged -v "$(pwd -W)/lab:/lab:ro" \
  --entrypoint sh bgplab-gorouter /lab/loopback.sh
```

## Replacing an FRR router

`lab/parity` copies an FRR deployment: WireGuard tunnels and a VRF created outside the
router, OSPFv2/v3 and BFD over the tunnels, iBGP between loopbacks with route reflection,
an eBGP peer on an IPv6-only tunnel inside the VRF, and a multihop eBGP upstream. Run it
when changing static routes, next-hop handling or BGP export:

```sh
docker build -t bgplab-gorouter . && bash lab/parity/verify.sh
```

The configuration is IOS syntax, not FRR's. When converting one, watch for:

- OSPF on a WireGuard interface needs `ip ospf network point-to-point` (FRR infers it).
- Forwarding needs `ip routing` and `ipv6 unicast-routing`.
- `route-reflector-client`, `addpath-tx-all-paths` and `remove-private-as` go under
  `router bgp`, not under `address-family`.
- A prefix list rejects `ge` equal to the prefix length: write `P/44`, or `P/44 le 48`.
- A neighbor with no `activate` line carries both IPv4 and IPv6 unicast.

## WireGuard interfaces

See [wireguard.md](wireguard.md). Start with `show wireguard`. To run the
two-router test with real kernel WireGuard, build the lab image, then in Bash
from the repository root:

```sh
MSYS_NO_PATHCONV=1 docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --security-opt apparmor=unconfined --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  --entrypoint sh -v "$PWD/lab/wireguard.sh:/wireguard.sh" bgplab-gorouter /wireguard.sh
```

## MPLS forwarding backends

The eBPF MPLS fast path ([mpls-ebpf.md](mpls-ebpf.md)) is off by default. When it runs:

- `show mpls acceleration` counts packets it forwarded (`forwarded_swap`, `forwarded_pop`,
  `forwarded_vrf`) and handed to the kernel (`punt_*`, by reason). Handing over is
  normal: the kernel forwards those packets as before.
- Log lines start with `mpls fast path:` (level WARN): an attach that failed and is
  retried every 5 seconds, a detach that failed, or the egress map. The last 50 are in
  `show mpls acceleration errors`.
- At start the daemon removes any XDP program and tc filter named `bgpr_mpls` that a
  previous run left behind (log: `mpls: removed an XDP fast path left by an earlier run`).
- XDP-redirected frames are invisible to tcpdump on the router.
- Labs: `bash lab/mpls/run.sh --backend ebpf-xdp` (also `ebpf-tc`, `hybrid`) runs the FRR
  interop lab with a backend (`ebpf-xdp-native` forces native XDP on the lab's veths);
  `bash lab/mpls/run.sh --equiv` runs the byte-level equivalence tests in the VM, and
  `--bench` adds the benchmark ([mpls-ebpf-bench.md](mpls-ebpf-bench.md)).

## VPP dataplane

With `dataplane vpp` ([vpp.md](vpp.md)) VPP forwards for its ports, and bgprouter writes
VPP's FIB itself.

- `show dataplane` should say `running`, and every port's mirror `up`.
  `show dataplane vpp fib` should show `Routes in VPP` equal to `forwarded by VPP` plus
  `handed to the kernel`, and nothing pending or failed. Ports and tunnels show which
  dataplane forwards them (`VPP`, `VPP, door`, `kernel (reason)`).
- Log lines (proto `vpp`): `vpp running` (pid, start count), `vpp reconciled`
  (unchanged, to add, to remove, time), `vpp restarted: restoring interfaces, routes and
  labels`, `vpp route` and `vpp interface` (a write VPP refused, with its error),
  `stopping the VPP an earlier run left`, `vpp evpn` (a VNI step VPP refused: bridge
  domain, BVI, tunnel, static MAC or neighbour, with the VNI), `evpn stays in the kernel`
  (proto `evpn`, at start: why EVPN does not run in VPP), `vpp tunnel` (a tunnel VPP refused, with the
  step: create, mirror, peer).
- VPP's own log is `/run/bgprouter/vpp/vpp.log`, what it printed `vpp.out`. Its CLI:
  `vppctl -s /run/bgprouter/vpp/cli.sock`.
- Lab: `bash lab/vpp/verify.sh` (in the worktree's private Docker daemon) builds an
  Ubuntu image with VPP 26.10 and FRR and runs the checks in [vpp.md](vpp.md#tests).

## Troubleshooting

| Symptom | Where to look |
|---|---|
| No bootable device after installing from the ISO, or the stick does not boot | Secure Boot must be off. Check that the disk is in the firmware's boot order, and on an old BIOS that legacy boot is enabled. A stick must be written as a disk image (`dd`, or Rufus in DD mode), not by copying the file or in ISO mode. |
| Stuck in the emergency shell, `root not found` or `Mounting root: failed` | The kernel cannot find the disk named on its command line. Run `cat /proc/cmdline` and `blkid`: the `root=UUID=` must be listed. If the disk is missing altogether, set the controller to AHCI (not RAID) in the firmware. A live system that says the boot medium was not found: try another USB port, and check that the stick was written completely. |
| `bgprouter system install` refuses my disk, or does not list it | The message gives the reason: it is the boot medium, something on it is mounted or swap or in a RAID or volume group (`swapoff`, `umount`, `mdadm --stop`), it is read-only, it is under 2 GB, or it has 4096-byte sectors (some NVMe drives can be switched to 512-byte sectors with the vendor's tool; the image has none). A disk that is not listed at all was not detected: check `dmesg`, and the controller mode (AHCI). "runs on the installer's live system" means you are not booted from the ISO. |
| NIC ports missing after installing on hardware | `ip link` in the `linux` shell shows what the kernel found. If a card is missing, `lspci -k` shows whether a driver claimed it and `dmesg` whether it wants firmware: the image ships no firmware files (`linux-firmware-none`), which some Realtek, Broadcom and Intel cards need. |
| A protocol or service is missing but the router is up | `show processes`: `retrying` or `failed` with the reason ([failure handling](#failure-handling)). |
| The router restarted by itself | `/var/log/bgprouter.log` has the Go panic trace before the new start. |
| A slot change is refused | Check `show boot`. Reload for a scheduled trial, then wait for the running slot to become the default. If the slots still disagree, inspect the boot log and `/boot/syslinux.cfg` before retrying. |
| `% Invalid interface` for a VRF name, or a VRF missing from `show interfaces` | A VRF is not an interface. `show vrf` lists its members; put addresses on the member ports or on an `interface LoopbackN` with `vrf forwarding NAME`. |
| A BGP neighbor stays `Active` with `update-source: NAME has no IPv4 address` (or `no interface NAME`) | `show ip interface brief`: the interface named by `update-source` must exist and have an address of the neighbor's family. |
| An interface lost its address after `vrf forwarding` | Intended, as on IOS. Enter `ip address` and `ipv6 address` again inside the interface block. |
| A BGP peer behind an interface in a VRF never establishes | `sysctl net.ipv4.tcp_l3mdev_accept` must be 1. The router sets it for a `nexthop-vrf` static route, but cannot in a container with a read-only `/proc/sys`. |
| An interface static route is missing from `show ip route` | The interface must exist and be up, and with `nexthop-vrf` it must be in that VRF (`show vrf`; the log says `static route not installed`). The router looks again every two seconds. |
| WireGuard `latest handshake: never` | Traffic must flow first, or set `persistent-keepalive`. Check the peer has our public key from `show crypto key wireguard`, the preshared keys match, the `endpoint` is right and UDP `listen-port` gets through. Both routers' clocks must not go backwards. |
| WireGuard handshakes but no traffic | The source and destination must be inside the peer's `allowed-ips` on each end, and a subnet behind a peer needs an `ip route` ([wireguard.md](wireguard.md#routes)). |
| `WireGuard interface left out` in the log | The named key is missing or unreadable. `show crypto key wireguard`; the key file must be mode 0600. |
| `show boot` says the last upgrade failed | The new version did not come up healthy and the router returned to the old one. `/var/log/bgprouter.log` of the failed boot is in that slot: `mount /dev/sda2` or `sda3` from the Linux shell. Often the new version rejects the configuration. |
| `install` or `copy` says the system has no second slot | The VM was installed from an image without upgrade support; reinstall it once. See [upgrades.md](upgrades.md). |
| `dir usb:` finds nothing | The stick or DVD is not visible to the VM (Hyper-V generation 1 has no USB pass-through; use a DVD ISO), or its file system is not FAT, exFAT, ISO 9660 or ext4. |
| DHCP binds but traffic uses the wrong table | Check `ip link show master transit` and `ip route show vrf transit`. Startup fails if a configured VRF member cannot be attached. Check the interface name and creation order. |
| PPP session missing from blue | Verify pppd supports net-pre-up-script, the temporary directory permits execution and `ip link show master blue` includes the dial device. Check both `ip route show vrf blue` and `ip -6 route show vrf blue`. |
| GRE with a transport VRF has no replies | Check `ip route get 192.0.2.2 vrf transit` and `ip -d link show Tunnel1`. The tunnel's master selects the inner table. |
| GRE up but no replies | Check `ip route get 192.0.2.2` for an underlay path, reverse the endpoints on the peer, match the keys and allow IP protocol 47. If only large packets fail, check the [tunnel MTU](configuration.md#point-to-point-gre). |
| Something stopped working after `input-policy drop` | `show firewall` shows the counters. The router opens only what it is configured to run ([home-router.md](home-router.md#what-the-router-opens-for-itself)): a BGP neighbor must be configured by the address it connects from, and SSH and the web UI need their own rule unless they come in from a LAN interface. |
| `% the router did not answer within 2m0s; it may still apply the change` | The daemon took longer than the CLI waits for one change. Loading a firewall with thousands of access-list entries on a slow machine can do that. The CLI rereads the running configuration and goes on from it, so the next command does not undo the change. Check `show running-config` once the router answers. |
| `firewall acceleration: falling back to nftables` in the log | Nothing is open: nftables enforces the whole policy. `show firewall acceleration` gives the reason per interface; [firewall-acceleration.md](firewall-acceleration.md#troubleshooting) lists the causes. |
| Replies to LAN connections dropped after `ip access-group ... in` on the WAN | Extended access lists are stateless, as on IOS: permit the replies (`permit tcp any any established`, `permit udp any eq 53 any`). |
| `waiting for the interface` from `svc=ra` | The LAN port has no IPv6 link-local address yet: no cable, or the address is still being checked. Advertisements start by themselves; `show interfaces` shows the link state. |
| A LAN host cannot reach the internet over IPv6 | Check which source address it uses. A `fd00::/8` address needs `nat66`; a global one needs a route back from the provider (IPv6 is not translated by default). |
| NAT logs `cannot answer ARP` or `cannot remove host route` | Check the outside interface, `ip neigh show proxy` and `ip route show table all dev bgprouter-nat`. The next firewall update retries failed route deletions. |
| IPv6-only hosts cannot reach IPv4 through NAT64 | `show nat64 statistics`: *not translating* means a piece of the configuration is missing; growing *access list* drops mean the list does not permit the host. [nat64.md](nat64.md#troubleshooting) has the full table. |
| NAT64 logs `no eBPF fast path, translating every packet in user space` | NAT64 works, but slower. The reason follows: no BPF permission (the container needs `--privileged` or `CAP_BPF`), a prefix that is not /96, or an old kernel. |
| A LAN host cannot reach the internet over IPv4 | NAT is off until configured: you need `ip nat inside` and `ip nat outside` on the interfaces, an access list that permits the host, and `ip nat inside source list ... overload`. `show firewall` should list `table ip bgprouter_nat`. |
| A new drop rule does not stop an existing connection | Established connections are accepted before the rules. They end when the connection closes or its conntrack entry expires. |
| No IPv4 routes from or to a neighbor on an IPv6 session | Without `capability extended-nexthop` on both ends, IPv4 routes need IPv4 next hops: each side needs an IPv4 address on the session's interface. |
| BGP session flaps with "UPDATE Message Error" | The peer's log says which attribute it rejected. Check the families both sides activate. |
| `LDP is not running: cannot use transport address` | No interface has the LSR ID (by default the router ID). Configure it, for example on `lo` ([mpls.md](mpls.md)). LDP starts by itself. |
| An LDP neighbor is missing from `show mpls ldp discovery` | `mpls ip` on both ends, UDP 646 not filtered, and `show mpls interfaces` says operational. Targeted neighbors need `targeted` (or `targeted-hello accept`) on the far end too. |
| Discovery works but the session never reaches `Oper` | The transport address (by default the LSR ID) must be reachable in the IGP and configured on a local interface. TCP 646 must pass, and both ends need the same password. Log lines: `session down`, `rejecting session: no hello adjacency`. |
| A route has no label | `show mpls ldp bindings P/L`: is there a remote binding from the neighbor that owns the next hop? BGP and default routes never get labels; `host-routes` limits them to /32s. |
| A VPN route is in the VRF RIB without `*` | No label switched path to the PE: a router on the way runs no LDP, or the PE's loopback is only in the IGP as part of a summary. |
| `traceroute` shows `*` for an MPLS hop | bgprouter answers for labelled packets itself (`ttl_expired_replies` in `/api/mpls` counts them). Other Linux routers never do. With `-debug`, `ttl exceeded reply` says why one was not sent, for example no ARP entry. See [mpls.md](mpls.md#traceroute). |
| `mpls forwarding backend` is set but `show mpls forwarding backend` says `linux` on an interface | `show mpls acceleration errors`: the kernel lacks MPLS, the interface is not Ethernet, another XDP program or firewall acceleration holds the hook, or the attach failed (retried every 5 s). The log has `mpls fast path: IF: ...`. |
| The fast path is attached but `punt_*` counters grow | `show mpls acceleration` names the reason ([mpls-ebpf.md](mpls-ebpf.md#what-is-always-handed-to-the-kernel)). `punt_no_neighbor` falls when ARP resolves; `punt_egress_unavailable` on veth means the peer needs GRO or XDP; `punt_tc_cannot_pop` is normal with `ebpf-tc`. The kernel still forwards these packets. |
| Ping crosses an MPLS router with `xdp-mode native` on veth, but TCP (BGP, LDP between other routers) fails | The veth peers leave checksums to offload, and native XDP loses that on a redirect. Turn off tx checksumming on the peers (`ethtool -K PEER tx off`), or use `xdp-mode auto`, which takes generic XDP on veth. The log warns `native XDP on veth`. |
| tcpdump does not see MPLS traffic that clearly flows | XDP redirects frames past the kernel's packet taps. Capture on the neighbour, or set the interface to `mpls forwarding backend linux` while capturing. |
| `errors` in `show mpls acceleration` is not 0 | A frame was dropped after being rewritten; this should not happen. Switch the backend to `linux` and report it with `show mpls acceleration errors`. |
| `show dataplane` says VPP is not running | `vpp.out` and `vpp.log` in `/run/bgprouter/vpp/`: VPP refused a `startup.conf` setting, found no huge pages (`hugepages`), or DPDK could not take the NIC (the kernel interface was up, no `vfio-pci`, no IOMMU). `show processes` shows the retries. |
| `dataplane vpp: linux-cp needs /dev/vhost-net` | The kernel has no `vhost_net` module, or a container has no device node for it (`mknod /dev/vhost-net c 10 238`). Without it VPP cannot create a single mirror (`vpp.log`: `open '/dev/vhost-net'`). |
| `vpp api: VPP lacks message ...` | The installed VPP is not 26.10 and has changed that message (another CRC), or the `linux_cp` plugin is not loaded. Install VPP 26.10 with `vpp-plugin-core`. |
| `vpp did not bring up its ports ... missing NAME` | `setup.vpp` failed for that port: `vpp.log` has the command's error. For `af-packet`, the device must exist; for `dpdk`, `show dataplane vpp hardware` lists what DPDK took. |
| `Routes in VPP` is lower than `through VPP ports` | `Pending` drains on its own. `Failed` counts routes VPP refused: `show dataplane vpp fib` has the last error, the log `vpp route` each one. A route through a port with no VPP interface is reported, not sent. |
| Traffic from a VPP port to a kernel interface, tunnel or kernel-mode port is dropped | VPP hands it to the kernel through the table's door: `show dataplane` must show a port marked `VPP, door` in that table (a table with no VPP-forwarded port has none, and `show dataplane vpp fib` counts its routes as failed). The kernel must forward: `ip routing` / `ipv6 unicast-routing`, or `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding`. |
| A GRE or WireGuard tunnel is `kernel (...)` in `show dataplane` | Its source is not an address of a VPP-forwarded port (the reason names it). It works, at the kernel's speed. Put the source on a port, or leave it. |
| A tunnel is `failed: ...` in `show dataplane` | VPP refused a step (create, mirror, peer); the log has a `vpp tunnel` line. `VPP lacks message`: the `gre` or `wireguard` plugin did not load (`vpp.log`). A mirror name taken by an existing Linux device fails the mirror step. |
| WireGuard to a VPP tunnel never completes a handshake | `show dataplane vpp errors` counting "Peer error" under `wg4-input`: VPP has no crypto engine for ChaCha20-Poly1305. Install `vpp-crypto-engines` (VPP 26.10). Otherwise check the keys and that the endpoint reaches the port's address. |
| OSPF or BGP over a VPP port does not come up | The protocols use the mirror: `ip addr show PORT` must have the address and be up, and `show dataplane vpp errors` shows whether VPP dropped the packets instead of punting them. "Multicast RPF check failed" means the port has no mFIB entry for link-local multicast (the log has a `vpp interface` warning for `multicast punt`). OSPF stuck in ExStart/Exchange is an MTU mismatch: the port's `mtu` (default 1500) must match the neighbour's. |
| IPv6 hosts on a VPP port in a VRF get no neighbour advertisement from the router | `show dataplane vpp errors` counts "Multicast RPF check failed" for their solicitations: the port's IPv6 was enabled in another table. `show dataplane vpp fib` has the `ip6 enable` error, if any; a restart of VPP (or of the router) rebuilds the port in the right order. |
| `show dataplane` says `EVPN: kernel (...)` | The VTEP source is not an address of a VPP-forwarded port, or an access port is in kernel mode for another feature (the reason names it). EVPN works, in the kernel. Put the VTEP address on a VPP port (not a loopback), and keep the access ports free of kernel-mode features. |
| At start, `interface address if=br<VNI> ... no such network interface` | Expected once with EVPN in VPP: the interfaces are set up before the evpn unit creates the VNI's BVI and its mirror. The addresses follow when the mirror appears; a lasting failure has a `vpp: interfaces after a new mirror` line. |
| A VNI is `failed` or stays `pending` in `show dataplane` | The log has `vpp evpn` lines with VPP's error. `VPP lacks message`: the `vxlan` plugin did not load (`vpp.log`). A mirror name (the VNI's bridge name) taken by an existing Linux device fails the BVI mirror step. |
| EVPN hosts in VPP cannot reach a remote VTEP's hosts | `show evpn vni` must list the remote VTEP (its IMET route), `show dataplane vpp interfaces` a `vxlan_tunnelN` whose counters move, and `vppctl ... show bridge-domain VNI detail` the tunnel with split-horizon group 1. `show errors` counting `no such tunnel` under `vxlan4-input`: a VTEP sends VXLAN to the router with no tunnel for it (no IMET or type-2 route from it yet). In a lab over AF_PACKET and veths, frames decapsulated by VPP and dropped by the kernel on the way out mean TX checksum offload is on at the sender: `ethtool -K DEV tx off` ([vpp.md](vpp.md#a-lab-caveat-checksum-offload-over-af_packet)). |
| Type-5 traffic from a VPP port into a VRF's L3VNI is dropped | `show dataplane vpp fib` has `L3VNI N is not in VPP yet` while the VNI is pending. `vppctl ... show ip neighbor` must map the remote VTEP to its router MAC on the BVI (from the type-5 route); `show ip fib table T PREFIX` must point at the VTEP on the BVI. |
| Labelled packets arriving on a VPP port are dropped | Labels VPP cannot forward itself (VPN labels, next hops not through a VPP port) go to the kernel through the main table's door: the kernel needs `CONFIG_MPLS_ROUTING` and must have the label (`show mpls forwarding`). `show dataplane vpp mpls` shows VPP's entries. |
| Labels are exchanged but traffic is dropped | `ip -f mpls route`; `/proc/sys/net/mpls/conf/IF/input` must be 1; a kernel without MPLS logs `kernel MPLS routing not available`. |
| Small pings pass across the core, large transfers stall | MTU: each label adds 4 bytes. Set `mtu` on both ends of every core link ([MTU](configuration.md#mtu-and-jumbo-frames)) and check with `ping -M do -s 1472` from a customer host. |
| `cannot set interface MTU` in the log | The driver or a parent device does not allow the size. `ip -d link show IF` lists `maxmtu`; the parent of a VLAN device must be at least as large. |
| OSPF neighbor stuck with `dbd mtu mismatch` | The two ends of the link have different MTUs. Set the same `mtu` on both. |
| PPPoE session stays at 1492 with `mtu 1500` | The concentrator does not offer RFC 4638. The source interface must really be 1508 (`show interfaces`), including the parent of a VLAN. |
| IPv6 prefix has a mapped BGP next hop but traffic stalls | Compare `show bgp ipv6 unicast`, `ip -6 route`, `ip neigh` and `ip -6 neigh` on the egress link. Check IPv4 reachability, ARP and IPv6 forwarding at the peer. Allow a five-second scan after ARP resolves. Check logs for `mapped gateway neighbor dump failed` or `mapped gateway neighbor update failed` and check for a conflicting permanent entry. |
| Two BFD sessions for one eBGP peer with TTL security | With one hop, `show bfd peers` can show one Up and one Down. IOS XE typically answers single-hop and FRR multihop. The FRR lab checks the multihop session explicitly. If both stay Down, verify UDP 3784 or 4784 and the local address. A session that never came Up provides no failure detection. |
| Labeled unicast shows NoNeg or no routes | Run `bash lab/bgp-lu/verify.sh` after building the private lab image to check dual-stack exchange with FRR. Check `show bgp summary` on both peers for SAFI 4, then the unicast prefix detail for Label. FRR uses `address-family ipv4 labeled-unicast`. On IOS XE check `show ip bgp labels` and the neighbor's Invalid Labels counter. An outbound route map may need `set mpls-label`. For actual label push check `ip -d route`, `ip -6 route` and kernel MPLS support. Implicit null (3) leaves the packet unlabeled. |
| Route selected (`>`) but not in the kernel (`*` missing) | `-debug` log lines `fib install failed` / `fib install skipped`. MPLS routes are skipped when the kernel has no MPLS. |
| VRF routes missing | `show vrf detail` (route targets), `show bgp ipv4 vpn` / `show bgp l2vpn evpn` (were the routes received?), and the VRF's import map. |
| Type-5 traffic not flowing | `ip neigh show dev l3br<VNI>` (router MAC entries), `bridge fdb show dev l3vx<VNI>`, and `ip route show vrf NAME`. |
| A WireGuard mesh site is missing or marked stale | `show wireguard mesh sites` (is its certificate near expiry, is it stale?), `show wireguard mesh paths` (handshakes, probes), and the log for `discovery route rejected` (the reason says which check failed). A stale site is one no anchor vouches for: it stays only while a direct session to it is established. |
| Direct sessions between mesh sites do not come up | `direct-peering` must be on at both ends, with a shared route target and a shared family; look for `unsupported capability` (the capability code differs) and check `max-sessions` at the far end. |
| Mesh certificates are refused | Check the clock and `trust root-key` (or that every site holds the same `shared-secret key`); `show wireguard mesh sites` shows the serial and time left. |
| A new PPPoE client is missing from running configuration | Enter both `source interface eth0` and `ppp chap hostname USER` under the dial interface. Use `show pppoe` to verify the source. |
| A PPPoE session does not come up | `show pppoe` (worker state, kernel session), the log for the PPP negotiation, and that `/dev/ppp` exists (kernel PPP support). |
| No DHCPv6 leases | `show ipv6 dhcp binding`; the LAN needs an `ipv6 dhcp pool` whose address range lies in the interface's on-link /64, and clients must ask for IA_NA (SLAAC-only hosts never appear). |
| A saved configuration was rolled back | The log line after `configuration saved` gives the start error. The previous file is `<config>.bak`. |
| `% Configuration rejected:` after a pause | The change was valid but could not start (for example a missing device or helper). The router went back to the configuration it ran before; the log line `unsaved configuration failed` has the reason. |
| A new VM has no address and SSH cannot reach it | Expected. Configure one from the console: `ip address ...` or `ip address dhcp` on the uplink ([vm.md](vm.md)). |
| `% Invalid interface` in configuration mode | The name is mistyped, or the link does not exist: check `show interfaces`. See [valid names](configuration.md#valid-interface-names-in-configuration-mode). |
| `% Command does not apply to ...` | The command is for another kind of interface or address family: see [the table](configuration.md#commands-offered-for-each-interface-and-address-family). |
| `% Cannot remove physical interface` | Expected: physical ports stay in the configuration. Remove the settings inside the block instead. |
| `configure terminal` reports an error at `end` | The candidate is validated as a whole. Fix it, or type `abort`. |

## mDNS reflection

Linux joins 224.0.0.251 and ff02::fb on each configured link and resends multicast DNS
from UDP 5353 to UDP 5353 with TTL or hop limit 255 and the router's source
address. IPv6 stays IPv6 and IPv4 stays IPv4. Queries from ephemeral ports and unicast replies are
unsupported. Automatic input rules cover the configured links and group
only. Explicit drops still apply.

Private BGP OPEN capability 241 carries ASCII `MDNS2`. It is offered only to
neighbors activated in `address-family mdns`. Upgrade both ends together:
older releases numbered groups differently. Ordinary BGP routing works without
this capability. Keep the direct WireGuard mesh capability on a different code
(default 249) or mDNS negotiation is disabled on those sessions.
Type 241 messages contain the group number in eight bytes, one control byte and
up to 4068 bytes of DNS. Bit 7 selects IPv6 when set. Bits 0 through 6 carry the
remaining BGP hop budget (15 on first transmission, zero for local delivery
only). A router sends to every other negotiated session except the incoming
peer. There is no route advertisement or replay.
Use trusted, protected sessions because discovery reveals service details
and consumes BGP bandwidth. Each group admits 100 distinct payloads per
one-second window, and 256 groups can be active in one window. Duplicates
within the window and queue overflow drop.

| Symptom | Action |
|---|---|
| Startup reports an mdns socket error | Check the interface exists, supports multicast and has addresses for the desired families. Reload after recreating a link. |
| Local discovery fails | Capture with `tcpdump -ni eth1 udp port 5353` on both links. Check firewall rules and competing reflectors. |
| Remote discovery fails | Check `show bgp summary`, that both ends activate each other under `address-family mdns`, every router on the path does too, and group numbers match. |
| Some services are missing on a LAN or remote router | Check `mdns service-list ... in` where they are advertised, `out` where they should appear, and neighbor lists on every router in between. Lists only permit what they `match`; check the service type with `tcpdump`. |
| A limited LAN lists a service but cannot resolve its address | The router learns a host's addresses from its SRV records. Wait for the device to re-announce (usually within two minutes) after a reload. |
| Discovery works but connections fail | Check routing and firewall access to advertised addresses and ports. |

To verify reflection on two veth pairs, run `TestMDNSKernel` in a disposable
Linux container with iproute2 and NET_ADMIN. Inside the private lab daemon
with the source copied to the working directory, run the following command.
Only this test needs to accept locally sourced packets because both
simulated hosts share the router's network namespace.

```sh
docker run --rm --cap-add NET_ADMIN -e BGPROUTER_MDNS_LAB=1 \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  --sysctl net.ipv4.conf.all.accept_local=1 \
  --sysctl net.ipv4.conf.all.rp_filter=0 --sysctl net.ipv4.conf.default.rp_filter=0 \
  -v "$PWD:/src" -w /src golang:1.24-alpine \
  sh -c 'apk add -q iproute2 && go test -count=1 -v -run MDNS .'
```

## Diagnosing RTC

| Symptom | Check | Action |
|---|---|---|
| VPN session up but advertised routes missing | Check Route Target Filter in `show bgp summary` and the peer's import RTs against the exported extended communities | Correct the importing VRF targets or request default membership on a collector. Check outbound policies on each hop. |

### BGP waiting for BFD

| Symptom | Check | Action |
|---|---|---|
| Strict peer retries OPEN or reports Cease 6/10 | Compare `show bfd peers` with the BGP source and both peers' modes | Match UDP 3784 for single-hop or 4784 for multi-hop, check TTL and ensure at least one BFD speaker is active. |

### RPKI and eBGP troubleshooting

| Symptom | Check | Action |
|---|---|---|
| All origins are not-found | Look for RPKI cache synchronized, unavailable or data expired in the log | Check the validator, address, RTR version and TCP connectivity. Last good data survives a disconnect until the advertised expiration. |
| External BGP session up with no prefixes | Check ebgp-requires-policy and inbound and outbound neighbor filters | Define and attach explicit filters before enabling the requirement. Review default route export separately. |

### FlowSpec troubleshooting

| Symptom | Check | Action |
|---|---|---|
| Received rule absent | Check neighbor scope, AF activation, route-map and discard action | Check all match components and use a destination within the authorized range. |
| Rule present but no drop | Check FlowSpec installed or install failed logs and `tc filter show dev eth2 ingress` | Check interface, privileges and packet headers. The limit is 128 installed rules. Failed updates retry after five seconds and can leave the previous rule set active. |

Reserve clsact ingress preference 49150 and handle 0x464c for this program. A normal stop removes it. After an unclean exit check for a stale bgp_flow filter before repurposing the interface. Test with `FLOW_KERNEL=1 go test -run TestFlowSpecKernel .` in a privileged Linux container.

### BMP collector availability

| Symptom | Check | Action |
|---|---|---|
| Collector keeps receiving full tables | Check BMP collector disconnected logs for a write timeout or full queue | Check collector throughput and the management path. A backlog of 4096 events triggers a fresh snapshot. The router retries after five seconds without resetting BGP. |

### TCP-AO troubleshooting

| Symptom | Check | Action |
|---|---|---|
| TCP-AO listener key failed, protocol unavailable, or connection timeouts | Verify Linux CONFIG_TCP_AO, algorithm support and reciprocal key IDs | Use a kernel built with AO. Check the far-end key, source address and both IDs. Authentication failure can look like silent TCP loss. |

The stock Alpine VM kernel may omit AO. Verify kernel support before rollout. To require signed IPv4 and IPv6 sockets, wrong-key rejection, unsigned rejection and a live BGP route in tests, run `AO_KERNEL=1 go test -count=1 -run TCPAO .` on the target kernel. Without that variable the socket test can skip unsupported kernels.
