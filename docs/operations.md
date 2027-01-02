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
counts and what fails at the moment: `Problems` for the mesh, `Problem` at a path. A
failure of one device, site or file leaves the other tunnels alone. Only an idle mesh
(`Problem` at the top, `Wireguard mesh idle`) has removed its devices. A path can be waiting
for its first handshake, stale, down in BFD, missing a common endpoint, in conflict about its
tunnel address, or on a device outside of its VRF.
`show wireguard mesh sites` or `GET /api/wgmesh/sites` lists every known site with its ASN, epoch,
certificate serial and time left, whether it is stale (no anchor vouches for it) and whether a direct
neighbor exists for it (`show bgp summary` says if that session is established). With `metrics listen ADDRESS:PORT` configured, the same state is served
as Prometheus text on `/metrics` (handshake age, probe results, rejected advertisements by reason,
sites, stale sites, direct sessions, certificate expiry); it is unauthenticated, so bind it to
loopback or a management address. A certificate within 7 days of expiry logs a daily
`certificate expires soon` warning.
Inspect `show bgp summary` for the one session with each anchor or site: it carries the sites
(unicast) and the VPN routes.
Signed discovery prefixes count towards neighbor statistics but do not enter
the ordinary unicast routing table.

`show wireguard mesh` starts with this site and goes on with [enrollment](wg-mesh.md#configure-the-routers).
A spoke lists each anchor: `enrolling`, `enrolled` or `enrolling again` (the tunnel or the session was
lost), the last reason and whether the BGP session is up. All are `idle` while this site's own mesh is, for example because its
certificate has ended. An anchor lists its enrolled sites, its
requests by result, and the last one that it refused. Nothing invalid is ever answered, so a spoke
only sees `no answer`; the reason is at the anchor.

| Result of a request | Meaning |
|---|---|
| `accepted` | The site is a peer of `wg-ctl` and was answered. |
| `malformed` | Not a request, or made with another anchor key: a wrong `anchor ... key`, or a scan. `test wireguard mesh` tells the two apart. |
| `rate-limited` | More than 2 a second (20 at once) from one address or IPv6 /64, or 100 a second in total. |
| `undecryptable` | Made for this anchor, but damaged or forged. |
| `certificate` | Expired, revoked, of another root, for another key, AS or site ID family. |
| `replayed` | Not newer than the site's last request: recorded and sent again, or the site lost its state and its clock is behind. `clear wireguard mesh enrollment SITE-ID` helps the latter. |
| `clock` | The site's clock is more than a day past the end of its certificate. |
| `duplicate-key` | Another site has the same WireGuard key. |
| `renewed` | The site's certificate was prolonged by this anchor's issuer. |
| `joined` | A new site came with a join token, or asked again with the same keys. |
| `not-renewed` | The certificate was not prolonged: no approval of the root (`-renew-for`), or it is over, revoked, a recorded request, the issuer can go no further, or it is too early: the certificate still lasts longer than what this issuer gives. `test wireguard mesh` has the reasons of the last hour. |
| `not-joined` | The token is used, expired, revoked, for another issuer, or the record of used tokens cannot be read. `test wireguard mesh` says which, and what to do. |
| `no-issuer` | A certificate was asked for, and this anchor has no `issuer` that works. |
| `full` | `enrollment maximum-sites` are enrolled. One that was gone for a day gives way by itself. |
| `idle` | The anchor's own mesh is not ready. |

A spoke's line `Note: the "anchor" line has the old key` means that the anchor has
[rotated its key](wg-mesh.md#rotating-a-sites-wireguard-key). The tunnel works; write the key shown there into the
`anchor` line.

The debug log has every refusal with its reason, except malformed ones. The state is in
`wg-enroll.json` beside `wg-mesh-state.json`: public data and the time of the newest request of each site.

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
  cleanly; VRF and L3VNI devices and the routes the router installed are removed. With
  `bgp graceful-restart` the stop is graceful instead: the BGP routes stay in the kernel
  and the neighbors keep ours (see [BGP graceful restart](#bgp-graceful-restart)).
- **Saved configuration:** changes saved through the API, CLI or web UI are written back
  to the `-config` file, with the previous version kept as `.bak`, so that file must be
  writable. The Docker lab copies a read-only file to `/var/lib/bgprouter/config.json`
  for this reason. Every write is atomic (temporary file, flush, rename, flush of the
  directory).
- **Configuration archive:** every change is kept as a revision in `archive/` next to the
  configuration file (or `archive path`), at most 100 by default; see
  [config-management.md](config-management.md). It needs a little disk: one file the size
  of the configuration per revision. A confirmed change on trial leaves
  `<config>.confirm-pending` until it is confirmed or rolled back.

### Failure handling

One failing part must not take the router down. There are three layers:

| What goes wrong | What happens |
|---|---|
| A parser hits an internal error (a panic) on a packet from the network | The packet is dropped as malformed, which for BGP or LDP resets that one session. The log has `recovered from a panic` with a stack trace; `show processes` counts it. |
| A BGP neighbor stops reading its updates | Its output queue is capped at 256 MiB; past that the session is reset with Cease/Out of Resources and the log says `output queue full: the neighbor does not read its updates`. The router's memory is not at risk. |
| The router runs out of file descriptors | The BGP listener retries `accept` with a backoff of up to one second instead of spinning, and logs `accept` with `retry_in`. Raise the descriptor limit or find the leak. |
| A BGP neighbor sends an UPDATE with a malformed attribute | The session stays up (RFC 7606, see [routing](routing.md)). The routes of that message are withdrawn, or only the attribute is dropped. The log has `malformed UPDATE: routes treated as withdrawn, session kept` with the reason, or `malformed attribute discarded, routes kept`, at most once a minute per session. `show bgp neighbors` counts both under `Malformed updates`. A prefix that is missing from one neighbor while that counter grows is being sent malformed: capture it with BMP or on the wire and report it to the neighbor. |
| An interface goes down and up, loses an address, or is deleted and created again; or a route is deleted from the kernel by hand | Linux drops the routes through it. The `fib-monitor` component writes them again: `interface or address change: routes through it written again` in the log. See [routing](routing.md#rib-and-fib). |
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
  disappeared in between remains until the next reboot. Not so with RIP, EIGRP and Babel:
  when they start, they remove what the dead process left (`removed the routes of an earlier
  process` in the log), and have their routes back when the neighbors have answered, usually
  after some seconds. That includes routes of any other program with the same kernel protocol number (42,
  189, 190, 192) in the same table, unless `no fib-install` keeps this router from
  installing routes at all.
- A restart after a crash loses changes not saved with `write memory`.
- An upgrade on trial is rejected while any component is `retrying` or `failed`.

### Docker image

The [Dockerfile](../Dockerfile) builds a static binary, with `go vet` and `go test` beside
it (there is no image if they fail), into an Alpine image that has iproute2, nftables, iputils and tcpdump.
The entrypoint is [lab/gorouter-start.sh](../lab/gorouter-start.sh). The container needs
`NET_ADMIN`, `NET_RAW` and `SYS_ADMIN` (`SYS_ADMIN` for network namespaces in the lab).
`/proc/sys` is read-only in containers, so set sysctls such as `ip_forward` and
`tcp_l3mdev_accept` with `docker run --sysctl` or in compose. With VRFs, set
`net.ipv4.udp_l3mdev_accept=1` as well: without it the BFD packets of a VRF never reach the
router, and its sessions stay `down`.

## CLI

```sh
bgprouter cli                         # interactive
bgprouter cli -c "show ip route" -c "show bgp summary"     # script
bgprouter cli -a /run/r2/api.sock     # another daemon on this machine (or set BGPROUTER_API)
bgprouter show routes|bgp|bgp-rib|ospf|isis                 # raw JSON
bgprouter api /api/bgp/neighbors      # any endpoint, as it is answered
```

The CLI is a client of the HTTP API, which it reaches through the daemon's Unix socket
(see [HTTP API](#http-api)). It works on the router only, as root or as a member of the
group `bgprouter`; from another machine, log in over SSH.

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
| System | `show version`, `show running-config`, `show interfaces [brief]`, `show ip interface [brief \| IF]`, `show ipv6 interface [brief \| IF \| vrf NAME]` |
| Routes | `show ip route [vrf NAME] [A.B.C.D \| A.B.C.D/M \| summary \| connected \| static \| bgp \| ospf \| isis \| dhcp]`, `show ipv6 route ...` |
| BGP | `show ip bgp [vrf NAME] [PREFIX \| summary \| neighbors [ADDR [routes \| received-routes \| advertised-routes]]]`, `show bgp summary`, `show bgp ipv4\|ipv6 unicast\|vpn ...`, `show bgp l2vpn evpn`, `show bgp vrf NAME [summary \| ipv4 unicast \| ipv6 unicast]` |
| Policy | `show route-map [NAME]`, `show ip prefix-list [NAME]`, `show ipv6 prefix-list`, `show bgp community-list`, `large-community-list`, `extcommunity-list`, `as-path-access-list` |
| VRFs | `show vrf [detail]` |
| IGPs | `show ip ospf [vrf NAME] [neighbor \| interface \| database \| route]`, `show isis [vrf NAME] neighbors \| database \| route` |
| EVPN | `show evpn vni`, `show evpn mac [vni all]`, `show evpn arp-cache`, `show evpn duplicate`, `show fabric forwarding anycast-gateway` |
| Services | `show ip dhcp binding`, `show ip dhcp pool`, `show ip dhcp server statistics`, `show ip dhcp relay`, `show ipv6 ra`, `show wan`, `show dns`, `show dns cache`, `show hosts`, `show ip ddns update`, `show firewall` |
| Layer 2 | `show vlan [brief]`, `show spanning-tree`, `show mac address-table`, `show etherchannel [summary]`, `show lldp neighbors [detail]`, `show port-security`, `show first-hop-security`, `show ip dhcp snooping binding` |
| BFD | `show bfd peers [brief \| counters]` |
| MPLS | `show mpls ldp neighbor \| discovery \| bindings`, `show mpls forwarding-table`, `show mpls interfaces`, `show mpls label range`, `show mpls forwarding backend \| statistics`, `show mpls acceleration [errors]` |
| Multicast | `show ip pim neighbor \| interface \| rp mapping \| rp-hash GROUP \| bsr-router \| assert`, `show ip mroute [GROUP]`, `show ip igmp groups [detail] \| interface`; `vrf NAME` after the first word for a VRF; `show ip rpf ADDRESS`, `show ip msdp summary \| peer \| sa-cache`. IPv6: `show ipv6 pim neighbor \| interface \| group-map \| bsr election`, `show ipv6 mroute`, `show ipv6 mld groups \| interface`, `show ipv6 rpf ADDRESS` |
| WireGuard mesh | `show wireguard mesh [paths \| sites]` |
| Access and DHCPv6 | `show pppoe`, `show ppp all`, `show vpdn`, `show ipv6 dhcp binding`, `show ipv6 dhcp statistics`, `show ipv6 local pool`, `show ipv6 dhcp relay binding` |
| Actions | `clear ip bgp (* \| ADDR \| IFNAME) [soft [in \| out] \| in [prefix-filter] \| out \| slow]`, `configure terminal` |

Every `show` command is listed in the [CLI and API reference](cli-reference.md), which a test keeps
complete. [configuration.md](configuration.md) covers configuration mode.

## Web UI

Enable the web UI with `ip http server ADDR:PORT` and `username NAME secret PASSWORD`.
It is a single page embedded in the binary, with no external assets. Four tabs:

- **Status** (refreshed every 5 s): system, WAN and DNS; interfaces; DHCP clients with
  their pool; and, each only when configured, NTP, multi-WAN uplinks (state, gateway,
  weight, share of new connections), VRRP groups (state, effective priority, master),
  firewall zone pairs with per-class counters, access lists that are applied with
  per-entry counters, QoS service policies with per-class counters, BGP neighbors and
  firewall acceleration. These panels are read-only views of the endpoints the CLI's
  `show` commands use (`/api/ntp`, `/api/multi-wan`, `/api/vrrp`, `/api/firewall/zones`,
  `/api/firewall/access-lists`, `/api/qos`); configure the features in the CLI.
- **Setup**: WAN, LAN, DHCP, router advertisements, DNS forwarder, NAT, port forwards,
  reservations and the web login. Saving keeps everything the form does not show (other
  pools, CLI-written NAT, TLS, more web users, privilege levels, access classes).
- **Routing**: static routes and the routing table.
- **Advanced**: the whole configuration as IOS text (as `show running-config` prints it)
  and as JSON. Both validate (`POST /api/config/validate`) and save (`POST /api/config`)
  through the same parser and validation as the CLI, so every section the CLI accepts
  (zones, QoS, VRRP, multi-WAN, ...) can be edited here. Secrets show as `********` and
  keep their running value when saved unchanged.

**Privilege levels:** a login below privilege 15 (`username NAME privilege N secret ...`,
see [system.md](system.md)) sees every tab, but the router refuses its changes with
`403 privilege level 15 is required to change the router`; the page marks itself
`Read-only (privilege N)` and disables its save buttons. `ip http access-class` limits
which addresses reach the UI at all.

**Parser views:** a login in a view (`username NAME view V ...`, or `cli-view-name` from a server) can only
use `POST /api/cli/run`; the pages of the web UI stay empty for it ([roles.md](roles.md#automation-and-the-web-ui)).

Security:
- **A password is required**, on every address. The configuration keeps it as a
  SHA-512 crypt hash (`username admin secret $6$...`), as IOS keeps a `secret`: a
  plaintext password is hashed when the configuration is read. A configuration from an
  older version with a loopback web UI and no password still loads, but the web UI then
  answers every request with `the web UI needs a password` until one is set.
- **HTTPS:** `ip http secure-server` makes the listener serve HTTPS (TLS 1.2 or later).
  The first start creates a self-signed certificate for the hostname, `localhost` and the
  listen address, in `/var/lib/bgprouter/web.crt` and `web.key`, and keeps it; the log
  line `web UI serves HTTPS` gives its SHA-256 fingerprint to compare with what the
  browser shows. Replace the two files with a certificate from your own CA and restart
  the web UI (`no ip http server`, then `ip http server` again); a file that does not
  load is reported, never overwritten. Without HTTPS on a non-loopback address the log
  warns that the password crosses the network readable (`web UI over plain HTTP`).
- **Failed logins** are limited to five a minute per source address; after that the
  address gets `429 Too Many Requests` for a minute, even with the right password, and
  the log says `web UI: too many failed logins, source blocked for a minute`.
- Requests that change state must carry `X-Requested-With: bgprouter`.
- A strict Content-Security-Policy is set, and the page cannot be framed.
- Passwords are redacted in every API response.

## HTTP API

The main endpoints are in the [README](../README.md#http-api); every endpoint is listed in the
[CLI and API reference](cli-reference.md#http-api). 

The API is served on a Unix socket, `/run/bgprouter/api.sock` (`api socket PATH` moves
it). There is no TCP listener for it: the only way to the API over the network is the
web UI's listener, with its password.

**The socket's file permissions are the access control.** Whoever can open it has the
whole router: every `show`, the configuration with its secrets, and `configure`. It is
created with mode `0660`, owner root, and the group `bgprouter` when that group exists,
so it answers root and the members of that group and nobody else. The router creates the
group and puts the SSH users of `username NAME ssh ...` in it, because their login shell
is the CLI. To let another local account use the CLI, add it to the group
(`addgroup NAME bgprouter`); do not loosen the mode.

`bgprouter api` makes one request and prints the answer, and `curl` can use the socket
too:

```sh
bgprouter api /api/bgp/neighbors
bgprouter api '/api/rib?vrf=red'
bgprouter api -X POST '/api/bgp/clear?neighbor=10.91.1.3&mode=soft'
bgprouter api -d @new.conf /api/config          # "-d -" reads standard input; a body means POST
curl -s --unix-socket /run/bgprouter/api.sock http://router/api/bgp/neighbors
curl -s --unix-socket /run/bgprouter/api.sock -X POST -H 'X-Requested-With: bgprouter' --data-binary @new.conf http://router/api/config
```

`bgprouter api` exits 0 on success and 1, with the answer on standard error, when the
daemon refuses the request. `-a SOCKET` or `BGPROUTER_API` names another daemon's socket.

- **Several daemons on one machine** (network namespaces, tests) each need their own
  `api socket`: namespaces separate TCP ports, not file names. A second daemon on the
  same path refuses to start: `another daemon is serving it`.
- **A socket left by a daemon that was killed** is replaced at the next start.
- **Upgrading from a version with `api listen` or the JSON key `"api": "HOST:PORT"`:**
  the address is ignored, the default socket is used, and the log warns once at start.
  Scripts that used `curl localhost:8179/...` must change to one of the forms above; a
  remote `bgprouter cli -a HOST:PORT` no longer works, use SSH to the router instead.

A request never holds up another one while it waits for its client or for the network: the
answer is made under the router's state lock and sent after it, and the diagnostics and
`test ip dns dnssec` take no lock while they wait. A browser on a dead link therefore does
not delay a configuration change (`TestAPIStalledClientBlocksNobody`).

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

`bash lab/verify.sh --list` shows the sections of the lab and `--section ID[,ID...]` runs
some of them: each waits for what it needs. The output of a failed check and the state of
the routers concerned are kept in `lab/out/`.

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

## Running the test suites

[lab/test.sh](../lab/test.sh) is one entry to every suite of the repository. It creates the
worktree's private Docker daemon when it is missing, copies the source into it, builds the
images and runs the suite there.

```sh
bash lab/test.sh list                   # the suites, their tier and what they need
bash lab/test.sh quick                  # tier 1: after every change
bash lab/test.sh unit kernel            # several suites
bash lab/test.sh routing:bgp-af,bfd     # sections of the FRR lab
bash lab/test.sh --repeat 5 --seed 7 stateful
bash lab/test.sh --tier 3               # every suite up to that tier
```

A lab suite starts as soon as the router is compiled. `go vet` and the whole `go test` run beside it, once
per copy of the source, and count as part of the suite: `PASS`/`FAIL  go vet and go test` at the
end, output in `image-tests.log`. For `reconfig`, whose timing the load would disturb, they
run first.

On Windows the unit tests run in a Linux container, through
[lab/gotest.sh](../lab/gotest.sh) (`bash lab/gotest.sh ARGS` is `go test ARGS`). `go test` on
Windows itself makes a new program for every run, and Windows asks for permission each time
one listens on the network. The container keeps its build cache in the Docker volume
`bgprouter-gocache`.

Results are in `lab/out/run-TIME/`: `summary.txt`, `summary.json`, and the log and failure
diagnostics of each suite. The exit status tells three things apart:

| Status | Meaning |
|---|---|
| 0 | Everything passed; a skipped check says why |
| 1 | A check failed: look at the code |
| 2 | `INFRASTRUCTURE`: an image could not be built or downloaded, Docker does not answer. It says nothing about the code |

- **Images without a network.** [lab/images.sh](../lab/images.sh) keeps the images the labs
  start from, packages installed, as files under `~/.cache/bgplab` (`BGPLAB_CACHE`; about
  0.5 GB). `bash lab/images.sh fill DAEMON` builds and downloads what is missing, where
  DAEMON is the container of a private daemon; `lab/test.sh` loads them into each daemon it
  uses. A changed package list gives the file a new name, so an old one is never used.
  Labs with packages of their own (AAA, DNSSEC, graceful restart, `lldpd`, VPP) still
  download those.
- **Several worktrees, one CPU.** Heavy runs wait for one of the machine's slots
  ([lab/slot.sh](../lab/slot.sh), a quarter of the CPUs; `LAB_SLOTS` changes it, 0 turns it
  off), because too many labs at once fail timing checks that have nothing wrong with
  them. `bash lab/slot.sh CMD...` does the same for any command, first come, first served;
  `LAB_WEIGHT=N` takes N slots for a lab that others must not starve. `lab/test.sh
  reconfig` takes four.
- **Machine stalls.** When the host gives a lab no CPU for a second, BFD (3 x 300 ms) takes
  every session down, and checks fail that have nothing wrong with them. `lab/verify.sh` and
  `lab/reconfig.sh` run a watcher that only sleeps ([lab/watch.sh](../lab/watch.sh)) and print
  the stalls over 350 ms (`STALL_MS`) of the same section below each failure, then
  `RERUN NEEDED: N of M failures came after a machine stall`. Such a failure still counts, and
  the run still exits with 1: run it again. A failure without a stall is about the code.
- **The FRR 10.2.1 startup race.** Now and then bgpd starts with its neighbor `Idle` for
  ever, no entry for it in `show bgp nexthop` and nothing in `show bfd peers`. Both scripts
  wait until FRR's daemons answer, recognise exactly that state on `frr-bgp` when it lasts 20 seconds, say so, and recreate
  that one container, once. If the new one loses the race too, they stop with status 2: such a
  run says nothing about the code, so start it again. Any other reason for a missing session
  fails as before.

| Variable | Used by | Meaning |
|---|---|---|
| `LAB_SEED` | the random tests and suites | The seed; every failure prints the one to repeat it with |
| `LAB_ITER`, `LAB_STEPS` | `stateful`, `kernel`, the parser mutations | How many sequences or messages, and how long |
| `LAB_FULL=1` | `go test -run TestDiff` | Compares every configuration of the repository instead of a sixth of them |
| `LAB_SWEEP=all` | `go test -run 'TestSweep\|TestCLITyped\|TestNoOverwrite'` | Every configuration command instead of a sample; `bash lab/test.sh sweep` sets it |
| `LAB_SWEEP_JOBS` | the full sweep | How many processes share it (default: one per CPU, at most 6) |
| `LAB_FUZZ=NAME` | `go test -run '^$' -fuzz '^FuzzWire$'` | Fuzzes the parser of that name in [wire_fuzz_test.go](../wire_fuzz_test.go) |

`bash lab/test.sh sweep` types every configuration command, not a tenth of them as the unit
suite does. Run it after a change to the grammar or the rendering. It reports only what no rule
explains: a new finding is either a bug, or needs a line in `sweepKnown`, `keepKnown` or
`overwriteRules` that says why it is meant to be so. A rule in `sweepKnown` that matches nothing
any more fails too.

The sweep of the configuration grammar knows two kinds of behaviour that IOS does not have.
They are deliberate for now, and worth knowing at the keyboard:

- A parameter of a feature turns the feature on: `lldp timer` starts LLDP, an `ip ospf cost`
  puts the interface into area 0. `no` of that line then leaves the feature on.
- A setting of a service that is off is accepted and says nothing: `ip ssh` lines without
  `ip ssh server`, `ntp update-clock` without a server.

### Kernel truth

After any sequence of changes, removals, reverts, expired confirmed commits and rollbacks,
the kernel must be what a fresh boot of the same configuration makes it. `lab/kernel` checks
that with the real daemon in network namespaces: after every step it boots a second router
on the running configuration and compares links and their VRFs, addresses and their order,
routes of every table, ip rules, neighbours, nftables, sysctls, tc and listening sockets
per VRF.

```sh
bash lab/test.sh kernel                           # the sequences, and some random ones
bash lab/kernel/run.sh --sequence vrf-detach      # one file of lab/kernel/sequences
bash lab/kernel/run.sh --iter 20 --seed 100       # random sequences, seeds 100 to 119
```

A random sequence that fails is reduced to the fewest steps that still fail and printed
with its seed. Save the reduced steps in `lab/kernel/sequences/NAME.txt` with the fix. A
line `# known bug: WHY` marks a sequence that is expected to fail; once it passes, the lab
fails until the line is deleted.

| Step | Meaning |
|---|---|
| `cfg: LINE / LINE` | The lines typed in one `configure terminal` session |
| `revert: LINE / LINE` | The same as a confirmed commit, then `configure revert now` |
| `expire: LINE / LINE` | The same, and nobody confirms: the timer takes it back |
| `rollback:` | `rollback configuration last 1` |
| `back N:` | `configure replace` with the configuration of N steps before |
| `flap IF:` | The link goes down and comes back |
| `recreate IF:` | The port is deleted and made again |
| `order:` | The last VRF becomes the first (`configure replace`) |

A random sequence draws from the VRF changes and one more area: `address`, `route`,
`service`, `protocol`, `vrfsvc` (NAT, policy routing, leaks and typed table numbers of VRFs),
`tunnel` (GRE and WireGuard, inside and outside in VRFs), `overlay` (LISP, EVPN gateways,
L2TPv3) or `crypto` (MACsec, crypto maps, IPsec tunnels). `--areas a,b` chooses others. The
number of a VRF's table depends on what the router went through, so the comparison puts the
VRF's name in its place: in routes, ip rules, NAT zones, and the marks of NAT and WireGuard.
A number that does not belong to the VRF stays a difference. The kernel modules `l2tp_eth`,
`macsec` and `wireguard` must be loaded; without one, the router reports it on both sides of
the comparison, and nothing of that feature is tested.

### The kernel of the image

`bash lab/test.sh vmkernel:go` (about 15 minutes) runs the Go tests that need root and a kernel, netlink,
nftables and above all every eBPF program, on the kernel of the VM image ([lab/kernel/gotests.sh](../lab/kernel/gotests.sh)). Run
it after a change of an eBPF program, and whenever the image moves to another Alpine release: each
kernel's verifier accepts and refuses other programs, and the kernel of the machine that runs
Docker says nothing about it. (Linux 7 refused the decapsulation of Ethernet over MPLS that Linux
6.12 took.)

## MTU lab

## PKI and PPPoE server labs

`bash lab/acme/verify.sh` (or `lab/test.sh management:acme`) runs ACME enrollment against
Pebble, Let's Encrypt's test server, and BIND in one container without a network: `http01`
through a closed firewall that opens for the validation only, a renewal by itself with
certificates of two minutes, a restart, a failed renewal, `dns01` with TSIG and a wildcard,
external account binding, a VRF, and port 80 shared with the web UI. No lab talks to a real CA.

`lab/pki.sh` runs in the lab image (`docker run --rm --privileged -v "$PWD/lab:/lab:ro"
--entrypoint sh bgplab-gorouter /lab/pki.sh`, after building `lab/pki/pkitool` as its
header says): a local CA and the web UI checked with `curl --cacert` (or the helper when
the image has no curl), a CSR signed by an outside CA and imported, live renewal, an
expired certificate refused, TLS syslog with mutual authentication to a receiver that
requires the router's client certificate, key files at 0600 and no key in the
configuration. `lab/pppoe-server.sh` runs two bgprouter containers (the PPPoE client is
the subscriber): users from the configuration, a pool, PAP and CHAP, the per-MAC limit,
`show pppoe server sessions` and `clear pppoe session`.

## Alerts lab

`bash lab/alerts/verify.sh` (in the private daemon, or `bash lab/test.sh containers:alerts`)
runs a router with an FRR neighbor, a webhook receiver and Postfix as the mail server
(STARTTLS, TLS and authentication, certificates of a lab CA), all without a way out: links
and sessions really fail, the way to the receivers is cut and restored, and what arrived is
compared with what happened.

## History lab

`bash lab/history/verify.sh` (in the private daemon, or `bash lab/test.sh containers:history`,
about 5 minutes, 34 checks) compares the recorded rate with the kernel's byte counter, breaks a link, a
BGP session and an uplink and looks for the dip, the gap and the mark, recreates a device,
and restarts the router: in order, by `kill -9` and with a damaged file. Clock steps are only
unit-tested (`TestHistoryClock`): a container has no clock of its own. The counters of VPP
are checked by `lab/vpp/verify.sh`.

`lab/mtu.sh` checks interface MTUs against a real kernel and pppd: a 1500-byte PPPoE
session over a 1508-byte port, subinterfaces, tunnels, SVIs, and removal of `mtu`. Run it
in a private Docker daemon on a host with PPP support:

```sh
docker build -t mtu-lab . && bash lab/mtu.sh
```

The MPLS VM lab (`lab/mpls/run.sh`) checks that 1500-byte packets cross a two-label
core with `mtu 1508`.

## NAT lab

[lab/nat/verify.sh](../lab/nat/verify.sh) runs NAT in one privileged router container
with an inside bridge, two uplinks and hosts in network namespaces: overload, multi-WAN,
an extended list with an object group and an exemption, port forwards and a port range,
hairpin, NAT66, two VRFs with the same inside host behind one uplink (identical tuples from
both, answers and static translations reaching the right VRF, `show`/`clear ... vrf`), a
TCP connection that survives firewall, NAT and interface changes (same conntrack entry),
the show and clear commands, conntrack timeouts and their restoration.

```sh
docker compose build gorouter && bash lab/nat/verify.sh   # in your private daemon
bash lab/nat/outside.sh      # ip nat outside source: overlapping networks on both sides
bash lab/nat/vrf-return.sh   # inside hosts and uplink (veth, then PPPoE) in two VRFs
```

[lab/cgnat/verify.sh](../lab/cgnat/verify.sh) does the same for carrier-grade NAT with up to
10000 subscribers ([cgnat.md](cgnat.md#lab)).

The conntrack netlink code has a test against a real kernel, `TestConntrackKernel`
(root and nft; the command is in [ct_linux_test.go](../ct_linux_test.go)).

Operational notes for NAT and connection tracking ([nat.md](nat.md)):

- Firewall and NAT changes reload the ruleset but leave the connection table alone:
  established connections keep their translation. `clear ip nat translation *` or
  `clear conntrack ...` delete entries on purpose.
- `vrf NAME` statements add ip rules at preference 990 (one per VRF, `fwmark
  0x0800XXXX/0x0800ffff lookup TABLE`) and use packet mark bit 27 and bits 0-15. The router
  replaces whatever is at that preference when it starts; it logs `nat: vrf translation
  rule not installed` when the kernel refuses a rule, and retries with the next change.
- `ip nat outside source` puts an eBPF filter (`bgprouter_onat`, tc priority 20049) on the
  ingress and egress of the outside interfaces. It is checked every 2 seconds and put back
  when a device is recreated; the log says `nat outside: translator attached`. It goes away
  with the statements and when the router stops. `nat: outside translation` logs each
  dynamic translation.
- Carrier-grade NAT ([cgnat.md](cgnat.md)) has a table of its own, `ip bgprouter_cgn`, which
  stays when the router stops, and saves its port blocks in `/var/lib/bgprouter/cgnat.json`.
  `cgnat: no address left for a new subscriber` and `cgnat: no free port block left on the
  subscriber's address` mean that the pool is too small; `show ip nat cgn` has the numbers.
  List the table with `nft -t` only: it can hold a million elements.
- `ip nat translation ...` writes kernel sysctls. The router logs
  `conntrack: kernel refused setting` (with the sysctl) when it cannot, and
  `show conntrack statistics` marks it *not applied*. The original values are kept in
  `/run/bgprouter/conntrack-sysctl.json`.
- NAT rule counters (`show ip nat statistics`) start at zero whenever the ruleset is
  reloaded.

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

`--hooks` (both scripts; `bash lab/test.sh firewall:hooks`) runs
[lab/fwaccel/hooks.sh](../lab/fwaccel/hooks.sh): service policies, policy routing, zone
policies, access lists, NAT, sFlow and connection counters are each measured with the same
connection under plain nftables and with the flowtable. `LOST with the flowtable` means that
the feature does not see offloaded packets: its interfaces must be excluded in
[fwaccel.go](../fwaccel.go). Add every feature that works on each packet in a netfilter hook.

```sh
docker build -t bgplab-gorouter . && bash lab/fwaccel/verify.sh   # in your private daemon
bash lab/fwaccel/vm.sh [--bench|--hooks]                           # needs vm/out/bgprouter.raw
```

The XDP program's kernel tests need root:
`docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 go test -count=1 -run XDPKernel .`

Acceleration problems are logged at WARN as `firewall acceleration: falling back to
nftables` with `area` (flowtable, xdp, verifier, kernel), `interface` and `err`. The
firewall is still in force when this happens; `show firewall acceleration errors` keeps
the last 64.

## Firewall lab

[lab/firewall/verify.sh](../lab/firewall/verify.sh) checks the firewall against FRR
(`input-policy drop` with BGP, OSPF and BFD), then runs
[lab/firewall/nat-inside.sh](../lab/firewall/nat-inside.sh) and
[lab/firewall/zones.sh](../lab/firewall/zones.sh) in a router container with network
namespaces as hosts, once with plain interfaces and once with every interface in a VRF.
`zones.sh` covers the zone firewall in IPv4 and IPv6 (zone to zone, to `self`, a guest
zone with NAT that is not trusted), neighbor discovery under a drop policy, access-list
matches (TCP flags, TTL, time ranges, object groups) and their counters across a reload,
`clear` commands, `show firewall explain`, reverse-path and bogon filtering, and a running
TCP connection that stops when the policy no longer allows it.
[lab/firewall/verify6.sh](../lab/firewall/verify6.sh) checks the IPv6 allowances.
[lab/firewall/vm.sh](../lab/firewall/vm.sh) (about 5 minutes with `/dev/kvm`, `--keep`
reuses the image) boots the VM image under QEMU and runs the checks that need its kernel:
the SYN proxy (`synproxy.sh`; the Docker lab only checks the fallback) and port access
lists (`bridge.sh`). It ends with `FIREWALL VM DONE passed=N failed=M`.

```sh
docker build -t bgplab-gorouter . && bash lab/firewall/verify.sh   # in your private daemon
bash lab/firewall/vm.sh                                            # in your private daemon
```

## RIP lab

`bash lab/rip/verify.sh` (about 4 minutes, in your private Docker daemon after the lab image
is built) runs go-router between two FRR routers with ripd and ripngd: `core` in the default
table with MD5 authentication and BFD, `ce` in VRF `red` with a plain text password. It
checks routes, metrics and tags in both directions, separation of the tables, traffic,
withdrawals, filters and summaries changed on the running router, key changes, a killed
daemon whose old routes must go, version 1 and removal. `KEEP=1` leaves the lab up. RIP's own
troubleshooting table is in [rip.md](rip.md#troubleshooting).

## EIGRP lab

`bash lab/eigrp/verify.sh` (about 5 minutes, in your private Docker daemon after the lab
image is built) runs go-router between an FRR router with eigrpd (`eth0`, IPv4, classic
metrics) and a second bgprouter (`eth1`: classic with MD5, IPv6 and named mode with
HMAC-SHA-256 in VRF `red`), because eigrpd lacks most of the protocol; see
[eigrp.md](eigrp.md#interoperability). It checks routes in both directions, traffic, queries
after a loss, summaries, variance, stub, authentication, a killed daemon and removal.
`KEEP=1` leaves the lab up. EIGRP's own troubleshooting table is in [eigrp.md](eigrp.md#troubleshooting).

`bash lab/eigrpfreertr/verify.sh` (about 3 minutes, and a few more for the first build) puts
freeRtr, built from a pinned commit of its source, between a bgprouter in classic mode and one
in named mode: IPv4 and IPv6, external routes, queries, stub and loss of the neighbor. Without
network access for the first build it ends with `INFRASTRUCTURE` and exit code 2.

## IGP-in-VRF lab

`bash lab/multicast/verify.sh [rp|bsr|hash|autorp|anycast|msdp|assert|vrf|groups|proxy|rp6|bsr6|embedded6|vrf6|bidir|bidir6]` (about 35 minutes for all,
the BSR scenario waits for real timeouts) runs multicast routing with numbered streams against
FRR's pimd, each router, host and link a namespace in one container: a static RP on either
implementation, SSM, a bootstrap router that dies, Auto-RP, anycast RP, asserts with exactly
one copy on the shared LAN, a VRF with the same addresses and groups as the default table, static
and joined groups with limits and filters, and the same for IPv6 against `pim6d` (names ending in
`6`). `bidir` and `bidir6` run bidirectional PIM: streams in both directions, the first packets, a
forwarder that loses its way and one that dies, a sparse group beside it, and for IPv6 mixed
networks with `pimbd`, which is built from a fixed version with one correction: it skips Hello options
that it does not know instead of dropping the Hello (skipped without internet).
When packets are missing or repeated, the check says which ones and which router sent them.

`bash lab/igpvrf/verify.sh` (about 3 minutes, in your private Docker daemon after the lab
image is built) runs go-router between two FRR routers: `core` in the default table and
`ce` in VRF `red`, with OSPF, OSPFv3 and IS-IS on both links and the same loopbacks on
both FRR routers. It checks that each instance sees only its own neighbor, that each copy
of an overlapping prefix lands in its own kernel table, traffic in both tables,
redistribution into the VRF's BGP and to the CE only, and that removing and adding the
VRF's OSPF instance leaves the default instance's adjacency and routes alone. `KEEP=1`
leaves the lab up.

## EVPN multihoming lab

`bash lab/evpnmh/verify.sh` (about 50 minutes, in your private Docker daemon after the lab
image is built) runs a server with an LACP bond to two VTEPs, first two bgprouter VTEPs,
then bgprouter and FRR, with a remote VTEP of each kind; both again over an IPv6 underlay; and
a switch without spanning tree on a single-active segment, also with the daemon of the blocked VTEP
killed, and of the forwarder killed or standing still (all-active too). It counts every flooded frame at every
host and measures what numbered UDP flows lose when a link, an uplink or a VTEP fails
and returns. `--section go,frr,go6,frr6,single,crash,crashall` picks parts, `KEEP=1` leaves the lab up,
`BIN=/path/bgprouter` uses another static binary. See
[evpn-multihoming.md](evpn-multihoming.md#lab).

## Multichassis port-channels

`bash lab/mlag/verify.sh` (`bash lab/test.sh interop:mlag`) runs two routers with a
[vPC domain](vpc.md), a server and an upstream host with an LACP bond to both, and a host on each router
alone. It counts every flooded frame at every host and what numbered UDP flows lose or get twice while
cables, the peer link, the keepalive path, a router or a daemon fail and return; a leg that returns while
the other daemon is dead or frozen; and a wrong key. Sections: `links`, `peerlink`, `router`, `daemon`,
`config`. `KEEP=1` leaves it up, `BIN=` uses another static binary.

`bash lab/mlag/vm.sh` (`bash lab/test.sh rstp:vpc`) is the part with a spanning tree, which user space can run
only in the first network namespace: three virtual machines, two with a vPC domain and one with a bundle to both
and a cable to each beside it. In the modes `rstp`, `mst` and `rapid-pvst` it counts every broadcast at every host, and what
pings lose, while cables, the peer link, a daemon and a router fail and return, with `peer-switch` too, and looks at
routers with different modes. `MODES=mst` runs one, and `PART=switch REPEAT=5` only the failure of the peer link with `peer-switch`, five times. `PART=daemon` does so with the restarts of a daemon, `PART=legs` with the cables of the vPC.

| What you see | Meaning and what to do |
|---|---|
| `show vpc`: *State: idle* | The reason is behind it: something is missing (`key`, `peer-keepalive`, the peer link or its trunk mode) or `spanning-tree mode stp` is configured. The port-channels are ordinary ones then |
| *has another "key"* in `show vpc peer-keepalive`, `vpc: hello refused` (WARN) | The keys differ. Type `key` again on one router |
| *waiting for the other router* | It was not heard since the start. After `auto-recovery reload-delay` (240 s) this router carries on alone, unless `no auto-recovery` |
| *... differs (A, the other router: B)* as the reason of a vPC, *the routers are not configured alike* | A setting that must be alike is not: `show vpc consistency-parameters`. The secondary keeps such vPCs closed until both have the same value |
| Half of the packets to the gateway cross the peer link | `peer-gateway` on both routers; `show vpc` counts the addresses it routes for |
| A vPC is down: *track is down, and the other router carries it* | `show track`: the object that `track N` of the domain names |
| *peer-switch has no effect* | Both routers need it, with the same spanning tree priorities |
| *the peer link does not carry VLANs ... of vpc N* | Allow them on the peer link: frames that have to take it are lost |
| *the kernel keeps its own spanning tree, which knows nothing of the other router* | The spanning tree could not run in user space, so the vPCs stay closed: see [layer2.md](layer2.md#spanning-tree). Repair that, or remove the spanning tree |
| *Multicast: all of it goes to every vPC* | Normal for four and a half minutes after the routers met. If it stays: there is no session |
| *delay restore, N s left* | Normal after a start or a return of the peer link |
| *the other router's daemon does not answer, but its kernel does: nothing changes until it is back* | That router forwards without its daemon. Look at it: `rc-service bgprouter status` and its log. A leg of this router that fails and returns stays closed meanwhile |
| *closed for frames until both routers agree again* under *Peer-link* | After a time alone. It ends with the session. If it does not: *Session* says why there is none |
| *Session: down* with the peer link *alive* | TCP port 3782 does not pass in the control VLAN, or the keys differ |
| *no link* or *LACP has no partner yet* | The cable, or LACP is not active on the device's port. A device whose other link is up uses only one bundle: both links must be in one LACP port-channel there |
| *the routers have different system-macs* | The domain numbers or `system-mac` differ: the device uses the links to one router only |
| *the peer-keepalive path is down* | Traffic goes on. Repair it before the peer link fails too |
| `VLAN 4094 is reserved for the vpc peer link` | Use another VLAN there, or `peer-link control-vlan N` on both routers |
| `vpc: the peer link cannot be used yet` (WARN) | `err` says why: the port-channel does not exist, or the kernel refused a classifier (it needs `CONFIG_NET_CLS_BPF` and `CONFIG_NET_CLS_ACT`) |
| `vpc N is closed: ...`, `the other router is gone ...`, `the peer link is lost ...` (INFO) | State changes; `show vpc history` keeps the last ones |

## EVPN gateway lab

`bash lab/evpnirb/verify.sh` (about 6 minutes, in your private Docker daemon after the lab
image is built) runs two bgprouter VTEPs and an FRR one with the same anycast gateway: host
routes, moving hosts, ARP suppression, a central gateway, a server on two VTEPs, duplicate
addresses, a network behind a moving host, a static MAC and a VTEP that fails. Sections:
`gateway`, `routes`, `moves`, `silent`, `suppression`, `central`, `segment`, `gatewayip`, `static`, `duplicate`, `vtepfail`, `config`. `KEEP=1` and `BIN=`
as above. See [evpn-irb.md](evpn-irb.md#lab).

## EVPN multicast lab

`bash lab/evpnmcast/verify.sh` (about 15 minutes, in your private Docker daemon after the lab
image is built; suite `interop:evpnmcast`; Linux 6.4) runs selective multicast between three
bgprouter VTEPs, an FRR one without it and a route reflector: who gets which group, IGMPv2, IGMPv3
and MLD, a multihomed host, failures, a dead and a frozen daemon, turning it off and on under
traffic, and PIM on the VNI. Sections and what is measured:
[evpn-multicast.md](evpn-multicast.md#lab). `KEEP=1` as above.

## EVPN border gateway lab

`bash lab/evpngw/verify.sh` (in your private Docker daemon after the lab image is built; suite
`interop:evpngw`) runs two bgprouters between two VXLAN fabrics and an MPLS VPN, each with an FRR router:
prefixes and traffic in every direction, routes that come back through the other gateway, a
link and a gateway that fail, and the lines taken back. A second VRF has another L3VNI in each fabric:
both address families, host routes from type 2 routes in both directions, the packets counted per VNI,
a lost link, and the second VNI removed and added. Sections: `fabrics`, `loop`, `vnis`, `vpn`, `failure`,
`config`. Without kernel MPLS (WSL2) the traffic to the MPLS VPN is skipped. See
[vrf-vpn.md](vrf-vpn.md#border-gateways).

## EVPN lab with two fabrics at layer 2

`bash lab/evpnsites/verify.sh` (about 12 minutes, in your private Docker daemon after the lab image is built; suite
`interop:evpnsites`) runs two bgprouters as border gateways between two VXLAN fabrics of FRR routers. Frames are counted one by one:
nothing may arrive twice or come back, also while a gateway fails. Sections: `reach`, `flood`, `move`, `failure`, `config`.
`KEEP=1` and `BIN=` as above. See [evpn-multisite.md](evpn-multisite.md#two-vxlan-fabrics).

## IGP interoperability lab

`bash lab/igpinterop/verify.sh` (about 3 minutes, in your private Docker daemon after the
lab image is built) checks details of OSPF, OSPFv3 and IS-IS that only show with another
implementation, with three FRR routers in four areas: opaque LSAs in FRR's database,
forwarding addresses, prefixes that share a network address, route tags, an ASBR two areas
away, type 7 LSAs of a VRF instance that FRR translates (withdrawn and announced again), and IS-IS with narrow metrics and a
neighbor without the three-way handshake. `KEEP=1` leaves the lab up.

## OSPFv3 address family lab

`bash lab/ospf6af/verify.sh` (about 5 minutes, in your private Docker daemon after the lab
image is built; suite `interop:ospf6af`) runs go-router between routers with BIRD 3 and
FRR from Alpine's packages, all in one container: a LAN with BIRD (both families) and FRR
(IPv6 only), an authenticated point-to-point link with BIRD in another area, and BIRD in
a VRF. It checks both families' adjacencies with go-router as DR and not, inter-area and
external routes and traffic both ways, a BIRD restart, one family removed while the other
keeps its adjacency, an FRR neighbor on instance 64 without the AF-bit, next hops without
a common subnet and without IPv4, a graceful restart under traffic, clean removal, and no
routes left when the IPv4 family is removed from the configuration during a graceful stop.
`HOLD=1` keeps the container (`qa-ospf6af`).

## Babel lab

`bash lab/babel/verify.sh` (about 6 minutes, in your private Docker daemon after the lab
image is built; suite `interop:babel`) runs go-router between babeld, BIRD 2 and FRR's
babeld: a LAN with all three, a link without IPv4 addresses and with HMAC-SHA-256, a VRF
with keyed BLAKE2s, and a WireGuard tunnel with a round-trip time. It checks routes, metrics
and traffic in both directions, a link failure with a second way, killed and restarted
routers on both sides, filters, cost, keys and passive interfaces changed on the running
router, and removal. `HOLD=1` keeps the container (`qa-babel`). Babel's troubleshooting
table is in [babel.md](babel.md#troubleshooting).

## OSPFv3 options lab

`bash lab/ospf6parity/verify.sh` (about 6 minutes, in your private Docker daemon after the lab
image is built; suite `interop:ospf6parity`) runs go-router, FRR and BIRD 3 in namespaces of one container. It
checks in their databases and routing tables, and with traffic: summaries, NSSA options and
ranges, filter lists, distribute lists, prefix suppression, point-to-multipoint with FRR and
BIRD, NBMA with BIRD, a virtual link to BIRD through an FRR transit router, key chains, clearing
one neighbor, and that no change loses an adjacency. `HOLD=1` keeps the container
(`qa-ospf6parity`).

## LISP lab

`bash lab/lisp/verify.sh` (about 12 minutes, in your private Docker daemon after the lab image is
built; suite `interop:lisp`) puts two bgprouter sites, one of Open Overlay Router and one of
lispers.net on one underlay, and makes bgprouter, Open Overlay Router and lispers.net the map
server in turn: registrations, requests, answers in both directions, packets both ways for IPv4 and
IPv6 EIDs, instances in a VRF, proxies, probing, SMR, withdrawals and wrong keys. `bash lab/lisp/verify.sh oor` runs one of the parts `freertr` (its LISP
tunnel), `ours`, `vrf`, `vpp` (VPP's LISP plugin as a site), `oor`, `lispers`. All peers are built from pinned source, which the first run downloads. `HOLD=1` keeps the container
(`qa-lisp`); the daemons' files and logs are in `/run/NAME`.

## OSPF areas lab

`bash lab/ospfareas/verify.sh` (about 5 minutes, in your private Docker daemon after the lab
image is built) puts go-router as area border router between FRR routers in the backbone, an
NSSA and a normal area, and checks in FRR's databases and routes, and with traffic:
`summary-address` and its discard route, area range options, the NSSA options and ranges,
area authentication, MD5 key changes and fast hellos without losing an adjacency, a
virtual link with its own timers and key, `maximum-paths`, the helper options, `show` and
`clear`. `KEEP=1` leaves the lab up.

## OSPFv2 options lab

`bash lab/ospf2opts/verify.sh` (about 6 minutes, in your private Docker daemon after the lab image is
built; suite `interop:ospf2opts`) puts go-router between two FRR routers and a second
bgprouter: prefix suppression with either side as DR, `max-metric` options, the cost of a range,
the preference of paths with and without `compatible rfc1583` on both sides, a key chain on a virtual link to FRR, `redistribute maximum-prefix`,
`max-lsa`, TTL security, `database-filter` and `shutdown`. `KEEP=1` leaves the lab up.

## IS-IS options lab

`bash lab/isisopts/verify.sh` (about 5 minutes, in your private Docker daemon after the lab image is
built; suite `interop:isisopts`) runs three bgprouters and FRR's isisd in namespaces of one
container: multi-topology with FRR, also with a link that has no IPv6 on the shortest path,
the change over with `transition`, summaries and distance, LDP synchronization, SPF back-off, purge
originator, `clear isis`, and a graceful restart with a ping running through the router.
`HOLD=1` keeps the container.

## IGP goodbye lab

`bash lab/igpgoodbye/verify.sh` (about 3 minutes, in your private Docker daemon after the lab
image is built; suite `interop:igpgoodbye`) stops a bgprouter that carries the traffic between
two FRR routers with a second path, once each for OSPFv2, OSPFv3 and IS-IS on point-to-point and
broadcast networks, all with default timers. It prints the longest gap of a ping every 20 ms and
fails from 3 s on; without the [goodbye](routing.md#stopping-an-igp) it is the dead or hold time.
Three more triangles (`ospf-fast`, `ospf6-fast`, `isis-fast`) have a bgprouter with
[fast reroute and microloop avoidance](routing.md#microloop-avoidance) next to the one that stops:
its route must be on the repair path at once and wait there, and at most 0.3 s may be lost.

## Sham link lab

`bash lab/shamlink/verify.sh` (about 6 minutes, in your private Docker daemon after the lab
image is built) runs three PEs and a core router (bgprouter) and three customer routers (FRR
with OSPFv2 and OSPFv3) in namespaces of one container. The VPN is EVPN type-5 over VXLAN.
Sites 1 and 2 are in one area and joined by a backdoor link. It checks the route types at the
CEs with the same and with another domain, the path without and with a sham link, cost,
authentication, `ttl-security` and BFD changes on the running link, and moves to the backdoor
and back when the core link fails, a PE stops, the process is cleared, the link is removed or
the VRF deleted. Pings run between the sites all the time in both families: a
duplicate fails the lab, and so does a loop (answers that are TTL errors) of more than 2 s,
or 7 s after `clear ip ospf process`, where FRR as the CE waits 5 s before it sends its
router LSA again. Shorter ones are the convergence of any link-state protocol, and the lab prints how long each
was, with the packets that each event lost.

`bash lab/shamlink/vm.sh` runs the same over MPLS (LDP, VPNv4 and VPNv6) in the VM of the
[inter-AS lab](#inter-as-mpls-lab), and also turns LDP off and on (`lab/test.sh
vmkernel:shamlink-vm`; `--keep` reuses the image, `--shell` boots the VM for debugging).

## VRF access lab

Build with `docker build -t vrf-access-test .` and run the isolated
DHCP, GRE and PPPoE test from the repository root on a Linux Docker host
with PPP and VRF support.

```sh
docker run --rm --network none --privileged -v "$PWD/lab:/checks:ro" --entrypoint sh vrf-access-test /checks/vrf-access.sh
```

### PPPoE default route lab

`lab/pppoe-default.sh` runs in the same image in the same way (about 3 minutes). Two PPPoE
clients, one in a VRF and one in the global table, dial a concentrator in a network
namespace. It checks that a static default leaked into the VRF by route target does not
displace the session's default (IPv4 and IPv6, with pings) or redial the session, that the
leaked one takes over when the session is lost and gives way after the redial, floating and
preferred static defaults, a multi-WAN uplink over the session, `no ppp default-route`, a
default route something else installed, `no fib-install`, and that after `reload live` both sessions
go on with their defaults in the RIB. `TestPPPDefaultKernel` (root, iproute2) asks a kernel which
defaults the client takes for its own.

```sh
docker run --rm --network none --privileged -v "$PWD/lab:/checks:ro" --entrypoint sh vrf-access-test /checks/pppoe-default.sh
```

## AAA lab

`bash lab/aaa/verify.sh` (in the worktree's private Docker daemon, about 4 minutes with the
image builds) runs the router in one privileged container with two network namespaces: a
management station reached through VRF `mgmt`, running FreeRADIUS 3.0 and the TACACS+
test server (the package's test binary, `TestAAALabServer`), and a host in the default
VRF. It checks that sshd answers only through the VRF; web logins through RADIUS
(Cisco-AVPair level 15, NAS-Prompt read only, a reject that does not fall back, accounting
start and stop in FreeRADIUS's detail files, `clear users`); SSH CLI sessions with TACACS+
exec authorization, a denied command, configuration lines authorized one by one and
accounted; web logins through TACACS+; with the servers stopped, the local fallback and the
`max-fail` lockout; and that removing AAA restores local logins. See [aaa.md](aaa.md).

[lab/aaa/roles.sh](../lab/aaa/roles.sh) is a part of it: parser views and command levels
([roles.md](roles.md)) with real logins. SSH users in a view of their own line, of TACACS+ and
in one that does not exist; `enable`; configuration inside and outside the view; the same users
going past the CLI program to the API socket with `curl`; and web logins that RADIUS puts into a
view.

## IP SLA lab

`bash lab/sla/verify.sh`, or `bash lab/test.sh containers:sla`, runs two bgprouters with a
plain Linux router between them in one privileged container ([policy-routing.md](policy-routing.md#ip-sla-operations)). It
checks every operation over IPv4, IPv6 and in a VRF against the responder, which sits
behind `input-policy drop`; jitter operations while the router between drops every fifth
packet of one port in one direction, which must show as loss of that direction; signed and wrongly signed
control messages; a responder limited to one VRF; and a reaction with its log line, SNMP
notification (received by net-snmp), event manager applet and triggered operation. The
one-way delay is checked only where the kernel says that its clock is synchronised.

## TWAMP lab

`bash lab/twamp/verify.sh`, or `bash lab/test.sh containers:twamp`, runs two bgprouters with a plain
Linux router between them, on which perfSONAR's `twping` and `twampd` run, built from pinned sources
([policy-routing.md](policy-routing.md#twamp-and-stamp)). It checks `twamp` and `twamp-light`
operations over IPv4, IPv6 and in a VRF against a server behind `input-policy drop`; loss that is made
in one direction and must be shown there; DSCP and TTL of the answers; `twping` against
bgprouter and the operation against `twampd`; that Wireshark reads the packets and that answers are no
longer than questions; access list, VRF and port changes on the running router; and that nothing listens
after removal.

## Intrusion detection lab

`bash lab/utd/verify.sh`, or `bash lab/test.sh containers:utd`, runs [intrusion detection](intrusion-detection.md)
with the real Suricata, installed as in the VM image, and a few signatures that look for harmless words: detection and
protection for IPv4, IPv6 and a VRF, with NAT and a flowtable; an engine that is killed, stopped and out of
memory; fail close; broken signatures; a crash of the router. One container with at most 1.5 GB. `bash
lab/utd/verify.sh bench` also measures throughput, latency and memory, and takes 15 minutes more.

## PTP labs

`bash lab/ptp/verify.sh`, or `bash lab/test.sh containers:ptp`, runs [PTP](ptp.md) against
linuxptp's `ptp4l`: as its slave and its master over IPv4, IPv6 and Ethernet with both delay
mechanisms, the election on a LAN, G.8275.1, unicast between two bgprouters, a VRF, Wireshark's
reading of the messages, and that nothing is left after `no ptp clock`. All containers of a machine share its
clock, so the lab runs without the right to set it and checks measurements only.

`bash lab/ptp/vm.sh`, or `bash lab/test.sh vmkernel:ptp`, sets clocks: two virtual machines (1 GB
each) with the VM image, one of them an hour off. `ptp4l` in another domain judges how far the two
clocks are apart. It checks the first step, a master that jumps forward and back, `ptp clock step`, holdover,
the handover between NTP and PTP both ways, and that BGP, BFD and OSPF sessions live through every step.
On QEMU's `igb` card it runs `TestPTPCard`: reading, stepping and tuning the card's clock, and its time
stamps of sent messages. That card gives no time stamps of received messages, to linuxptp neither: the lab
asks linuxptp first, says `SKIP` for following a master with the card, and checks that the port falls back
to software time stamps. To follow with a real card, use two machines that have one. `PTP_PART=hw` runs
the part about the card only.

## Configuration management lab

[lab/cfgmgmt/verify.sh](../lab/cfgmgmt/verify.sh) runs one router (the `bgplab-qa` image,
container `qa-cfgmgmt`, configuration in a volume so that recreating the container is a
reboot) with a management host in a network namespace that uses the web UI. It checks
that a confirmed change that locks the operator out (`input-policy drop` posted with
`?confirm=30`) is rolled back by the router, a confirmed one stays, a restart during a
trial starts the saved configuration, the lock refuses the CLI and the web UI until
`clear configuration lock`, the web listener never gets secrets, `configure replace`,
`rollback` and a reboot leave the same addresses, routes and nftables rules, a broken or
empty startup file boots the last good configuration, and `erase startup-config` works.
About 4 minutes; see [config-management.md](config-management.md).

```sh
docker compose build gorouter
bash lab/cfgmgmt/verify.sh            # in your private daemon
```

## Automation lab

`bash lab/test.sh management:automation` runs a real ansible-core (Alpine's package) in a network
namespace against a router in the same container, over SSH and over HTTPS, with the collection
in [ansible/](../ansible/); see [automation.md](automation.md#testing-it). About 5 minutes.

## RESTCONF lab

`bash lab/test.sh management:restconf` checks [RESTCONF and telemetry](restconf.md) with clients
that share no code with the router: curl and Python for the protocol, libyang (`yanglint`)
and pyang for the router's modules and answers against the published modules, and Telegraf's
`cisco_telemetry_mdt` as the telemetry collector, also over TLS. It also goes through the web
interface without a browser: login, page, requests of other sites, command line, errors. About 3 minutes.

## NETCONF lab

`bash lab/test.sh management:netconf` checks [NETCONF](netconf.md) over the router's real SSH
server: with ncclient (edits, locks, candidate, confirmed commit, a client that dies during
one, notifications), with OpenSSH's client on both ports, and with libyang for what `get`,
`get-config` and the notifications hold. It also checks who may connect: VRF, access class, privilege levels and
parser views. About 3 minutes; it builds the RESTCONF lab's image first.

## gNMI lab

`bash lab/test.sh management:gnmi` checks [gNMI](gnmi.md) with gnmic (OpenConfig's client; a fixed version,
checked by its hash): TLS with the self-signed certificate and one from a trustpoint, logins, `Get`, `Set` and `Subscribe` in every mode
and encoding, connections that never log in, access class and VRF, and that no password or value reaches the log or the
tech-support archive. About 4 minutes; it builds the RESTCONF lab's image first.

## QA scenarios

`lab/scenarios/` checks whole-router behaviour with real packets, as an operator would
see it, independently of the feature labs. Each scenario runs in privileged containers
of the `bgplab-qa` image (the lab image plus kea, dnsmasq, socat, dig, rdisc6, tcpdump and
jq); the endpoints are network namespaces inside the container, so a run needs no Docker
networks. Build the lab image, then run one scenario or all, in your
[private Docker daemon](../AGENTS.md#give-each-worktree-its-own-test-environment):

```sh
docker compose build gorouter
bash lab/scenarios/run.sh home        # or home-zones, vrf, branch, recovery, lifecycle, restart, mwan-pbr, pd-chain, fw-replace, dnssec-fwd, vrf-leak-bgp, vrf-tables, vlan-vxlan, live-upgrade, mgmt-aaa, equiv-home, equiv-vrf, equiv-branch, all
```

| Scenario | Script | What it checks | Time |
|---|---|---|---|
| A, home router | `home.sh` | DHCPv4 and DHCPv6-PD on the WAN (kea), SLAAC from the ISP's RAs, PD subnets and RAs on two LANs and a guest LAN, DHCP pools, DNS forwarder (also on the RA's RDNSS address, and closed on the WAN), masquerade, a port forward, firewall with `input-policy drop`, guest isolation. Positive and negative checks, IPv4 and IPv6. | ~2 min |
| D, configuration recovery | `recovery.sh` | A disruptive CLI change applies at once, is lost on a reboot (the container recreated with its configuration volume) until `write memory`, then persists; `POST /api/config`; invalid changes leave the running configuration alone; commit-confirm and startup recovery. | ~2 min |
| E, mixed lifecycle | `lifecycle.sh` | Ten steps that add, change and remove DHCP, DNS, firewall rules, static routes, a VLAN and VRFs. After each: no BGP session reset to an unrelated peer, no daemon restart, no ERROR logged. At the end the kernel state (links, addresses, all route tables, rules, nftables, sysctls, listening sockets) and the goroutine count are diffed against a fresh boot of the final configuration. | ~3 min |
| A2, home router with zones | `home.sh` with `QA_HOME_CONF=home-zones.conf` (`run.sh home-zones`) | Scenario A with the guest LAN isolated by an IOS zone-based firewall (`self` zone, zone-pairs) instead of input rules, a port forward with hairpin NAT, a DNS view for the guest LAN, and DHCP options 42, 119 and 121 as a client receives them; `show policy-map type inspect zone-pair` counters and `show firewall explain`. | ~2 min |
| B, VRF homelab | `vrf.sh` (`vrf.conf`) | Two VRFs with the same subnet NATed out of one WAN (including the same 5-tuple from both at once) with a port forward each, PBR sending the global LAN out of a second uplink (IPv4 and IPv6) while the router's own traffic and the VRFs keep the main uplink, a shared-services VRF leaked by route target to one VRF only, and zones per VRF. | ~1 min |
| C, branch office | `branch.sh` (`branch.conf`) | Two bgprouters as a VRRP pair (IPv4 and IPv6 groups); r1 with two uplinks in failover (multi-WAN, IP SLA tracks), NAT per uplink, zones (LAN, WAN, HQ), a GRE tunnel to HQ, a QoS shaper with a priority child on the WAN, NetFlow v9 export, SNMP with a community ACL, NTP and syslog to a management host. Checks traffic through the VIP, the tunnel unNATed, zone drops, the uplink failover when ISP1's upstream fails and its recovery, the VRRP failover to r2 and preemption back, and that syslog received the transitions. | ~3 min |
| Restart with active sessions | `restart.sh` (`run.sh restart`) | The daemon is stopped and started again three times, with `SIGTERM` (planned, graceful restart), `kill -9` (crash) and `SIGTERM` after a full-stop request (what `rc-service bgprouter stop` does), while a TCP connection runs through its NAT, pings cross it, a bgprouter BGP peer with graceful restart holds its routes, and probes every 0.1 s try ports the firewall (`input-policy drop`, `forward-policy drop`) closes. Checks the nftables rules and the NAT binding stay while the daemon is down, the connection continues with the same port, nothing closed is ever reachable, the session and routes come back, the peer's route is fresh afterwards. Planned and crash: the kernel keeps the BGP routes, the peer keeps ours as stale, no ping is lost, the peer sees the restart and forwarding bits, the router reports convergence and sweeps a leftover `proto bgp` route (not a static one). Full stop: routes removed, the peer flushes at once (Hard Reset). | ~3 min |
| Multi-WAN with policy routing | `mwan-pbr.sh` (`run.sh mwan-pbr`) | Two uplinks in failover with NAT each and a route-map on the LAN sending one host to the second uplink. Checks that every packet and connection mark is set with a mask (policy routing bits 16-23, multi-WAN 24-26), the ip rule preferences (policy routing from 500, multi-WAN 601-647), that the policy-routed host keeps its uplink while the other follows the failover and recovery, and falls back to normal routing while its next hop is down. | ~1 min |
| Prefix delegation across routers | `pd-chain.sh` (`run.sh pd-chain`) | A bgprouter delegates /56s from `ipv6 local pool`; the router under test requests one with `ipv6 dhcp client pd`, numbers its LAN with `ipv6 address dhcp-pd subnet-id 7` and announces it; a host autoconfigures and reaches the delegating router through it. Removing the client releases the binding and the route at the server and the LAN address; adding it again brings them back. | ~1 min |
| Firewall during configure replace | `fw-replace.sh` (`run.sh fw-replace`) | Ten `configure replace` between two configurations with the same firewall policy, while an outbound NAT connection and an inbound permitted connection run and probes try closed ports every 0.1 s: no stall, nothing closed reachable at any moment; then a replacement that removes the inbound permit stops that connection (re-evaluation of established connections). | ~1 min |
| DNSSEC with conditional forwarding | `dnssec-fwd.sh` (`run.sh dnssec-fwd`, image `bgplab-dnssec`) | The router validates answers from a "public" BIND (signed root, `test.`, `sec.test.`, a bogus zone) and forwards `corp.test.` to an internal unsigned BIND through a view with `dns dnssec insecure`. Public names secure (AD), bogus SERVFAIL, internal names answered without AD; both servers' query logs prove no internal name reaches the public server and no public name the internal one, also with the internal server down (SERVFAIL, no leak). Live: validation turned on for the view (SERVFAIL, the public tree denies `corp.test.`), a negative trust anchor restores it, then the insecure view again. | ~1 min |
| VRF table numbers | `vrf-tables.sh` (`run.sh vrf-tables`) | VRFs with the same subnet, each with NAT, one with policy routing (`set vrf`) into it, two that leak to each other. The first VRF is removed, one is removed and another added in one change, the order changes, the daemon crashes and restarts (also without the file of the numbers, as after an upgrade), and an operator types a table that another VRF has. After each step the VRF devices, the routes and the NAT rules must use the same tables, every VRF must reach the internet, policy routing and leaking must work, and a TCP connection through NAT must go on. | ~2 min |
| VRF leaking with BGP policy to FRR | `vrf-leak-bgp.sh` (`run.sh vrf-leak-bgp`, image `bgplab-gr`) | VRF `svc` originates two prefixes with a community; VRF `cust` imports them through an `import map` (one prefix, adds a community) and advertises them to FRR over eBGP; the reverse leak carries FRR's prefix back. FRR gets only the permitted prefix with both communities and AS path `65000`, pings the server across the leak, cannot reach the denied prefix. Live: a new map entry, a changed set clause and a changed origin route-map reach FRR (communities checked), removing the entry withdraws the prefix, the session is never reset. | ~1 min |
| VLAN-aware bridge over VXLAN | `vlan-vxlan.sh` (`run.sh vlan-vxlan`) | Two routers with switch `sw0`, access ports in VLANs 10 and 20, a trunk, and one VXLAN interface per VLAN (VNI 10010/10020, static flood lists) as an access port. All hosts share one subnet, so only the VLANs separate them: same-VLAN pings across the overlay (access and trunk, 1422-byte frames at MTU 1450), no cross-VLAN reachability locally or remotely, MACs learned behind the right VTEP and VLAN, VLAN 20 carried in VNI 10020 only (tcpdump), a port moved to another VLAN live moves its host. | ~1 min |
| Live upgrade | `live-upgrade.sh` (`run.sh live-upgrade`) | The daemon is replaced with `SIGTERM`, `kill -9` and `reload live` while hosts send a ping every 10 ms over static routes, OSPF and BGP (all three with BFD and its default timers), GRE, WireGuard, a VRF, a switch and its SVI, VXLAN, EVPN, NAT, VRRP and HSRP addresses and PPPoE. Prints what each lost; `reload live` must lose nothing, and the other router must lose no neighbor (`lost-neighbors.awk` says which log lines count: a new database exchange while it helps a graceful restart does not). `MODES="live live"` runs only that, twice. | ~4 min |
| Management VRF with AAA | `mgmt-aaa.sh` (`run.sh mgmt-aaa`, image `bgplab-qa-aaa`) | Web UI only in VRF `mgmt` (`ip http vrf`), FreeRADIUS reachable only through VRF `mgmt`, `aaa authentication login default group RADS local`. RADIUS users log in from the management network with their privilege, the default VRF reaches neither the web UI nor the server, a reject does not fall back, accounting arrives; with the server killed, and with the group's `ip vrf forwarding` removed live, the local user logs in and RADIUS users do not; back to RADIUS afterwards. | ~1 min |
| Incremental equivalence | `equiv.sh CONF` (`run.sh equiv-home`, `equiv-vrf`, `equiv-branch`) | Builds the configuration up one top-level block per CLI session, then takes it down in reverse. After the build-up the running configuration and kernel state must equal a fresh boot of the configuration; after the take-down the kernel state must equal a fresh boot of the base (`hostname`, `router-id`, the web user and listener). No block refused, no daemon restart, no ERROR. | ~2 min each |

Every check prints `PASS`, `FAIL` or `SKIP`, then a summary listing the failed checks; the
exit status is non-zero on any `FAIL`. `SKIP` names a feature the router does not have
yet (for example `commit confirmed` or hairpin NAT): the check is written against the
expected behaviour, so it becomes a `PASS` or a `FAIL` once the feature exists. A failing
scenario prints the router log, `show wan`, the ruleset and the servers' logs.

| Symptom | Cause |
|---|---|
| `cannot build bgplab-qa` | The lab image `bgplab-gorouter` is missing: `docker compose build gorouter`. |
| WAN checks fail, router log `no lease ... i/o timeout` | The ISP's DHCP server did not answer. The client reads replies through a packet socket, so reverse-path filtering no longer drops them. |
| Scenario E's diff names a route table by number (`table 1001`) | No VRF device owns that table any more: a stale table. |
| An equivalence run's `running configuration equals the final one` fails with lines only reordered | The rendering of that section depends on the order in which its parts were configured: `parseIOS(renderIOS(c))` is not stable for it. |
| An equivalence take-down leaves sysctls (`forwarding`, `accept_ra`) changed | The removed feature set them and nothing restores them, or an implicit default was rendered as an explicit command (`ip routing`) and survives the removal. |

## Live upgrade lab

`lab/liveupgrade/vm.sh` boots the VM image under QEMU between two hosts that ping through it every
10 ms, and counts the loss during a kernel live patch, a broken version (the old one must come back),
`reload live`, another image installed and started live before the first has booted, the way back with
`install previous`, `reload fast`, `reload`, and a kernel that crashes. It needs the images and a patch:

```sh
bash vm/livepatch.sh version lab/liveupgrade/patch "a test"
bash lab/liveupgrade/vm.sh vm/out/bgprouter.raw vm/out/bgprouter.upg vm/out/version.klp
```

It takes about 9 minutes with KVM. See [live-upgrade.md](live-upgrade.md).

### Live upgrade and routing protocols

`bash lab/livedv/verify.sh` (about 8 minutes, in your private Docker daemon after the lab image is built;
suite `interop:livedv`) runs `reload live` on a router with OSPF, OSPFv3, IS-IS, EIGRP, Babel, RIP and RIPng,
most of them also in VRF `red`, between FRR, babeld, BIRD and another bgprouter. Hosts send a ping every
10 ms to a loopback behind each neighbor; none may be lost, and no neighbor may delete its route
back. It then takes a network away while no protocol runs, and lets a trial fail so that the old version
comes back. `HOLD=1` keeps the container (`qa-livedv`).

The unit tests `TestLive...RandomNetworks` replace routers of random networks at random moments in
virtual time and look for loops after every packet.

## Lifecycle soak

`lab/soak/` repeats reconfiguration on one running router and checks that nothing
accumulates: goroutines, file descriptors, memory or kernel objects. Run it in your
[private Docker daemon](../AGENTS.md#give-each-worktree-its-own-test-environment) after
`docker compose build gorouter`:

```sh
bash lab/soak/run.sh        # 50 iterations, about 5 minutes; bash lab/soak/run.sh 200 for longer
```

Each iteration flaps both LAN links, adds and removes a VRF (with a port and a static
route), adds and removes a GRE tunnel, and runs `configure replace` to a second
configuration (no NAT; a VLAN subinterface, an interface ACL, the DNS forwarder, other
routes and DHCP range) and back, while an unrelated BGP session to a second bgprouter must
stay up. After two unmeasured warm-up iterations and again at the end it samples the
daemon's goroutines (`/api/processes`), open descriptors and resident memory (from
`/proc/PID`), and the router namespace's links, links with a `bgprouter` alias, ip rules,
nftables lines and routes of every table; every tenth iteration prints a sample line, so a
trend is visible. It fails if any configuration step reports an error, the daemon
restarts, the BGP session resets, an ERROR is logged, a panic is recovered, goroutines
grow by more than 10, descriptors by more than 10, memory by more than 40 MiB overall or
16 MiB over the second half, or the normalised kernel state (the same dump as scenario E)
differs from the baseline.

`show processes` and `/api/processes` report the daemon's open descriptors and resident
memory (`open_fds`, `rss_bytes`) next to the goroutine count, so the same numbers can be
watched on a production router: steady growth across configuration changes that return
to the same configuration is a leak worth reporting.

## DNS lab

`bash lab/dns/verify.sh` (in your private daemon, after `docker compose build gorouter`;
about a minute) runs the router in one privileged container with dnsmasq upstreams and
dig clients in namespaces. It checks forwarding over UDP and TCP, truncation and the TCP
retry upstream, EDNS, the RDNSS address over IPv6, caching, every local record type,
DHCP client names, hosts files, split DNS views, a VRF with its own upstream, DNS64,
rebinding protection, that the WAN and a guest LAN reaching another LAN's address get
nothing, live changes keeping the cache, and a dyndns2 update. It reuses the QA scenario
image (`lab/scenarios/Dockerfile`).

`bash lab/dnssec/verify.sh` (same preparation, about a minute) checks DNSSEC
validation against a real signed hierarchy: BIND 9, as a test server only, serves a
root, a TLD and child zones signed by `dnssec-signzone`, and the router validates with
that root's key as its trust anchor. dig checks the AD bit, the DNSSEC records for DO
clients, SERVFAIL and the extended error for bogus answers, CD, a negative trust anchor
added live, DNS64 with DO, and `test ip dns dnssec`.

`bash lab/dnsblock/verify.sh` (same preparation, about three minutes, also `bash lab/test.sh
network:dnsblock`) checks [DNS blocklists](dns.md#blocklists) with dig and a list server of
its own, whose name the router resolves through its own forwarder: DNS while the list
server is down, the formats, each kind of answer, aliases, allow lists, filters for a group
of clients and a VRF, pauses, documents that must be refused, a restart without the server,
and a million names, with the router's memory.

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

The other tunnel modes (`gre ipv6`, `ipip`, `ipv6ip`, `ipv6`) use the same alias and the
same cleanup; each is a unit (`gre TunnelN` in the log), so changing a tunnel recreates
that tunnel only, and the log says `configuration change disrupts unit="gre TunnelN"
action=restart`. `show tunnel` lists every tunnel with the kernel's state of its device,
and the `ip`/`ipv6 tcp adjust-mss` rules with the number of SYNs each has clamped (the
table `inet bgprouter_mss`, removed with the last rule and at shutdown).
`lab/tunnels.sh` checks every mode with dual-stack traffic, a VRF underlay, the TOS on
the wire, MSS clamping in both families and a live mode change (25 checks):

```sh
MSYS_NO_PATHCONV=1 docker run -i --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --sysctl net.ipv6.conf.all.forwarding=1 --entrypoint sh bgplab-gorouter -s < lab/tunnels.sh
```

Layer 2 tunnels (`ethernet gre`, VXLAN, GENEVE), keepalives and DMVPN use the same unit
and alias ([tunnels.md](tunnels.md), [dmvpn.md](dmvpn.md)). VXLAN and GENEVE devices
are `vxlanN` and `geneveN`; a router's own devices of those names without the alias
stay untouched, and EVPN's VXLAN devices are never touched. `show tunnel` and
`show interfaces TunnelN` show the resolved destination of `tunnel destination
HOSTNAME`, the keepalive state and counters (sent, received, missed). The log says
`tunnel keepalive` when the line protocol changes and `tunnel destination` when a host
name resolves to a new address or fails to resolve (the tunnel then keeps the last
address, or stays down with `0.0.0.1` as its remote before the first success). The
`layer2` unit runs after the tunnel units, so a bridge can take a tunnel as a port.

Labs (unnamed containers from the lab image, Linux binary in `BIN`):

```sh
MSYS_NO_PATHCONV=1 docker run -i --rm --privileged --network none \
  -v "$BIN:/usr/local/bin/bgprouter:ro" --entrypoint sh bgplab-gorouter -s < lab/tunnels2/l2.sh    # 38 checks
MSYS_NO_PATHCONV=1 docker run -i --rm --privileged --network none \
  -v "$BIN:/usr/local/bin/bgprouter:ro" --entrypoint sh bgplab-gorouter -s < lab/tunnels2/dmvpn.sh # 22 checks
LAB_PREFIX=$(basename "$PWD")-interop BGPROUTER_BIN="$BIN" bash lab/tunnels2/frr-interop.sh       # FRR nhrpd, 7 checks
```

| Symptom | Cause and fix |
|---|---|
| A spoke stays `NHRP` in `show dmvpn`, never `UP` | The hub does not answer registrations: check `ip nhrp network-id` and `authentication` match (the hub counts `authentication failures` in `/api/nhrp`), the NBMA address in `ip nhrp nhs ... nbma`, and that GRE (protocol 47) is allowed between the outer addresses |
| Spokes register but traffic between them always goes through the hub | Phase 2: the spoke needs a route to the other spoke's subnet through the tunnel. Phase 3: `ip nhrp redirect` on the hub and `ip nhrp shortcut` on the spokes; `show ip nhrp` lists `shortcut` entries once a redirect arrived |
| An FRR spoke never answers resolution requests | Route the tunnel subnet through the hub's tunnel address on FRR, not out of the interface ([dmvpn.md](dmvpn.md#interoperability)) |
| `tunnel keepalive` says down, the far end is up | The far end must reflect keepalives: IOS does by default; Linux needs `accept_local` on its tunnel (the router sets it on its own tunnels with `keepalive`) and a route back to our outer address |
| A VXLAN peer gets no flooded traffic | Check `bridge fdb show dev vxlanN` for an all-zero entry to it, the UDP port on both ends, and that the firewall lets UDP 4789 in from it (the accept rule is per configured peer) |
| `vxlan vni N` is rejected | The VNI is EVPN's (`evpn vni` or an L3VNI): pick another, or let EVPN own it |

## QoS

QoS ([qos.md](qos.md)) needs `tc` (iproute2), nftables, and the kernel's `sch_htb`,
`sch_fq_codel`, `sch_red`, `sch_pfifo` and, for `fair-queue cake`, `sch_cake`. The `qos`
unit loads the table `inet bgprouter_qos` and builds each output policy's HTB tree (root
handle `4242:`); it logs `qos: queues applied interface=IF policy=P classes=N` when it
builds a tree, `qos: queues changed in place interface=IF policy=P changes=N` when it changes one, and `qos: queues not applied interface=IF err=...` (once per new error) when
it cannot. A keeper rebuilds missing trees every 10 seconds, so a PPP or WireGuard device
that comes back gets its queues again without a configuration change. Shutdown removes the
table and every `4242:` root; other root qdiscs are never removed.

Queues for received traffic also need `ifb`, `cls_matchall`, `act_mirred` and nftables'
netdev egress hook (Linux 5.16). The router creates `ifb-IF` devices with the alias
`bgprouter:qos:IF` and a tc filter at preference 61680 on the port's ingress. `modprobe
ifb` leaves `ifb0` and `ifb1` behind, which are nobody's. The control plane's policy logs
`control plane policing: the guard for routing sessions was not updated` when nftables
refuses the sessions; those already in the sets stay protected.

`lab/qos.sh` checks shaping, priority under congestion, fq_codel, input and output
policing, marking, packet length and IP version matches (IPv4 and IPv6), RED, removal
and the keeper with real traffic (43 checks in Docker, about 3 minutes); the cake checks
only see the reported failure there. `bash lab/qos-vm.sh` (private daemon) runs the same
script in the VM image under QEMU, whose kernel has `sch_cake` (46 checks).
`lab/qos-more.sh` (about 5 minutes; `bash lab/test.sh network:qos-more`) checks three-colour
policers, VLAN tags and 802.1p, shaping of received traffic, three levels, and control plane
policing under a flood with BGP and OSPF up. `lab/qos-ingress.sh` (`network:qos-ingress`, and
`vmkernel:qos-ingress` with the VM image's kernel) counts received packets per class queue, for
every kind of match, and runs again as a kernel without nftables' `fwd`. `lab/qos-tunnel.sh`
(`network:qos-tunnel`) has two routers with a plain WireGuard tunnel and the mesh over one shaped uplink: the queue of
calls inside tunnels, their delay under load, the order for spare bandwidth, changes under traffic, and that the outer
packets show nothing. To run the first lab by hand:

```sh
MSYS_NO_PATHCONV=1 docker run -i --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --entrypoint sh bgplab-gorouter -s < lab/qos.sh
```

### LAN guard lab

`bash lab/languard/verify.sh` (or `bash lab/test.sh containers:languard`) puts a switch with
real DHCP clients, a static host and an attacker into one container: rogue DHCP server, ARP
spoofing, address theft, rogue RAs (extension headers, fragments, SNAP, VLAN tags) and a DHCP
flood, first in monitoring mode, where every attack must arrive, then enforced. It also
checks renewal, moving to another port, trunks, bridge groups, and a crash and an orderly
restart. `bash lab/languard/vm.sh` (`lab/test.sh languard-vm`) runs it in the VM image.
The guard together with port security on one port is in `lab/portsec.sh` (`lab/test.sh
vmkernel:portsec`), on VPP's mirrors, also after a VPP restart, in `lab/vpp/inside.sh`.

### L2TPv3 lab

`bash lab/test.sh vmkernel:l2tp` runs three scripts. `lab/l2tp-decode.sh` has Wireshark read
the control messages and compute their digests, as an independent check.
`lab/l2tp-freertr.sh` builds freeRtr from a pinned commit of its source and sets up a session
with it, with traffic, once as the end that opens the connection and once as the end that answers;
it is skipped where the kernel has no L2TP. `lab/l2tp.sh` runs in the
VM image, whose kernel has L2TP (Docker Desktop's has not): two routers across a third one with
port, VLAN, bridge domain, `pw-ether` and VRF pseudowires, the outer header, path MTU
discovery, link and router failures, changes of the secret, a static session with the
kernel's `ip l2tp`, a sender that is not a peer, and what is left after removal.

### L2TP version 2 lab

`bash lab/test.sh l2tp` (or `bash lab/ipsec/run.sh --l2tp`) boots the VM image with xl2tpd and
strongSwan. Sections: `lns` (xl2tpd clients: tunnel and user passwords, IPv4 and IPv6, groups
by name, users and tunnels in VRFs, a client that vanishes, live changes), `lac` (PPPoE clients
through a bgprouter LAC to a bgprouter LNS and to xl2tpd), `ipsec` (IKEv2 transport mode with
strongSwan, also behind NAT; packets in clear are refused). The network is recorded: nothing
of the protected address may have gone out in clear.

### RADIUS for PPP users lab

`bash lab/test.sh ppp-radius` (or `bash lab/ipsec/run.sh --ppp`) boots the VM image with
FreeRADIUS, PPPoE clients and xl2tpd. Sections: `pppoe` (PAP, CHAP and MS-CHAPv2, users' own
addresses, prefixes, routes, MTU, DNS and pools, somebody who guesses beside somebody who logs
in, accounting against the packets sent, Idle-Timeout, CoA and Disconnect, the same user twice), `l2tp`
(users in a VRF), `speed` (the rate of TCP transfers against the policies and rates that RADIUS
names, for users and after a CoA) and `dead` (the server does not answer: local users, a bounded refusal,
records that arrive later).

### Layer 2 lab

`bash lab/l2/verify.sh` (`bash lab/test.sh l2`) runs three switches, hosts and an `lldpd`
system in one container: VLANs, trunks, spanning tree, LACP, bridge groups and LLDP. It also
deletes and recreates an access port, a trunk, a port-channel member, a bridge-group port and
the device under a subinterface, and checks that each returns with its settings while other
ports lose no packet, and that a device somebody put elsewhere stays there until the next
configuration change. The EVPN access port is in the `evpn` section of `lab/verify.sh`.

### Port access control lab

`bash lab/dot1x/verify.sh` (or `bash lab/test.sh management:dot1x`) runs the router with
real peers in one container: wpa_supplicant as the hosts, FreeRADIUS as the server and
`radclient` for CoA. It checks EAP-TLS, PEAP and MD5 logins, MAB, the guest and critical VLAN,
VLANs and access lists from the server, multi-auth with an unknown host, a phone with a PC,
routed and bridge-group ports, CoA and Disconnect, accounting, and that a closed port leaks
nothing. A second bgprouter logs in at a controlled port itself, with PEAP and EAP-TLS.
The router is killed, stopped and started under running traffic: no packet of an
authorized host may be lost, no stranger may get in, and a port whose router stays away
closes after two minutes. `bash lab/dot1x/vm.sh` (`lab/test.sh vmkernel:dot1x`) runs it in
the VM image, with port security on top.

### Subscriber sessions lab

`bash lab/subscriber/verify.sh` (or `bash lab/test.sh management:subscriber`) runs the router with
FreeRADIUS, DHCP clients, hosts with fixed addresses and hosts behind a router in one container. It
checks that a refused host hears nothing, that the first ARP or neighbor solicitation gets a host in
without waiting for its next one, addresses from the server, a second host that uses an address of the first, speed by TCP transfers, access
lists, CoA and Disconnect, the accounting records and their causes, time limits, a flood of invented
hosts beside real logins, a server that is away, and that a crash, a restart and two minutes without
the program do what [subscribers.md](subscribers.md#when-the-router-stops-or-restarts) says.
`bash lab/subscriber/verify.sh scale` measures 5000 sessions (`COUNT` in `inside.sh`): how
long the logins take, memory, processor time and packets per second.

### MACsec lab

`bash lab/macsec/verify.sh` (or `bash lab/test.sh containers:macsec`) runs two routers and
`wpa_supplicant`, the other implementation of MACsec Key Agreement, in one container: a routed
link with OSPF and a VLAN, a trunk, a port-channel, and wpa_supplicant as key server and as
client, and a host that logs in with 802.1X at FreeRADIUS (EAP-TLS, PEAP) for its key. A capture on the cable must hold nothing readable; injected, recorded and changed
frames must be refused; traffic keys, a key with a lifetime and the fallback key must change
without losing a ping; and a stopped, crashed or cleared router must never open the port.
It needs a kernel with MACsec, which WSL2 does not have: there it says SKIP.
`bash lab/macsec/vm.sh` (`lab/test.sh vmkernel:macsec`) runs it on the kernel of the VM image.

### Switching lab

`bash lab/switching/verify.sh` (or `bash lab/test.sh containers:switching`) runs two routers
with a trunk between them and hosts in network namespaces, in one container: which private
VLAN port reaches which, over the trunk and through the gateway; mirroring to a port and
ERSPAN types II and III, decoded by tshark and by the second router; storm control with
its shutdown and recovery; CDP and LLDP-MED against `lldpd`, a telephone that asks for its
voice VLAN; UDLD with a broken fibre; everything on one port at once, a crash, and clean
removal. `bash lab/switching/vm.sh` (`lab/test.sh switching-vm`) runs it in the VM image.

### Ethernet OAM lab

`bash lab/ethernetoam/verify.sh` (or `bash lab/test.sh containers:ethernetoam`): three routers in
a row with two CFM domains, in one container. Continuity checks, what tshark reads in them,
loopback and linktrace through the router in between; a customer's port that goes down, a link
that loses frames in one direction, wrong intervals; dot1ag-utils as the other implementation; a
crashed, a restarted and a stopped daemon. `y1731.sh` measures a link with a delay and a loss that
the lab sets, and compares. `oam.sh` runs link OAM with a remote loopback on a routed link and between
two switches, and kills the daemon that sends the frames back. `erps.sh` runs a ring of four switches
with a sub-ring: how long traffic stops when a link fails and comes back, switches by the operator, crashed and
restarted daemons, wrong configurations; a watcher counts frames all the time, so that a loop of a moment is
found too. Name a script to run only that one:
`bash lab/ethernetoam/verify.sh y1731`.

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

`lab/secondary-addr.sh` runs in the same way (under a minute). It changes, promotes and
removes primary and secondary addresses on a loopback and a LAN port and compares the
kernel's addresses and their order, with `promote_secondaries` off and on.

## Address list lab

`bash lab/addrlist/verify.sh` (in your private Docker daemon, after `docker compose build`;
about two minutes, also `bash lab/test.sh containers:addrlist`) runs the router with a list server of
its own in a VRF and clients on both sides, and contacts nothing outside. It checks
[address lists](firewall.md#address-lists-from-urls): a list that never arrived, text, CSV and JSON
lists in access lists and NAT, refresh in place without packet loss, a running connection
that is stopped, documents that must be refused (error, cut transfer, error page, shrunk, empty), a
restart with the server down, HTTPS with a trustpoint, a key header, and 300000 entries. The checks of the
nftables sets alone need root: `TestNFTSetKernel`, `TestNFTSetKernelLarge` and
`TestListSetsKernel` in `nftset_linux_test.go`.

## Interfaces lab

`bash lab/bfdvrf/verify.sh` (in your private Docker daemon, after `docker compose build`)
checks BFD for BGP neighbors in two VRFs and the default table, all with the same addresses,
against three FRR routers: single hop with echo, multihop and IPv6, under `input-policy drop`;
a frozen peer, forged packets from another VRF, a source interface that goes and returns.

`lab/interfaces/verify.sh` checks the interface settings of [interfaces.md](interfaces.md)
and the port-channel, trunk, MAC table and snooping commands of [layer2.md](layer2.md)
against a real kernel, with hosts in network namespaces, in one privileged container
(about 2 minutes):

```sh
MSYS_NO_PATHCONV=1 docker run --rm --privileged --network none -v "$(pwd -W)/lab:/lab:ro" \
  --entrypoint sh bgplab-gorouter /lab/interfaces/verify.sh
```

`lab/interfaces/vrf.sh` (same command with `/lab/interfaces/vrf.sh`, about 6 minutes) moves
interfaces into, between and out of VRFs, reverts and expires timed changes, deletes a VRF
under its members, makes the kernel drift, and shuts interfaces. After each step it boots a
second router with the running configuration in a namespace of its own and compares masters,
addresses, every routing table, ip rules and interface sysctls. A failure prints the
difference: `boot` lines are missing here, `here` lines should not be there.

`lab/vpnlocal/inside.sh` (same command with `/lab/vpnlocal/inside.sh`, or `bash lab/test.sh
containers:vpnlocal`) has two PEs with a host behind each. It reaches a PE's own addresses in
the VRF, of an interface and of a loopback, IPv4 and IPv6, from the host behind the other PE
over the VPN label: pings, TCP connections and TCP resets. It needs a kernel with MPLS and is
skipped without one.

Log lines of the interfaces area: `interface left the VRF if=IF vrf=NAME`, a WARN `cannot
take the interface out of the VRF` (tried again with the next change), `interface has no
link-local address and the kernel makes none: adding it`, `link state changed interface=IF state=up|down flaps=N`
(carrier changes of an administratively up interface), `interface state changed:
administratively up|down`, and a WARN naming the interface when the kernel or the driver
refuses `speed`, `duplex`, `negotiation`, `mac-address` or `shutdown` (also shown by
`show interfaces IF` as `Not in effect:`).

Static routes, tracking, local VRF leaking and policy routing have the same kind of lab,
`/lab/routing.sh` ([policy-routing.md](policy-routing.md#lab)).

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

`lab/frr-flap/verify.sh` checks the session to an FRR route reflector whose peer-group
has `capability dynamic` and `addpath-tx-all-paths` (FRR 8.3.1 by default, `FRR=10.2.1`
for the other): an iBGP session over IPv6 carrying IPv4 and IPv6 unicast, two paths per
prefix, upstream churn, and no reset or update loop allowed while it watches. `MODE`
(`both`, `dyn`, `addpath`, `none`), `GOADDPATH=0`, `ROUTES`, `ROUTES6` and `WATCH`
(seconds, default 300) vary it. Its last section shows FRR's misleading reset reason
(below). `lab/frr-flap/loopback.sh` runs the same session between loopbacks with BFD
on both sides (multihop) and checks that a blip of the route to the peer's loopback
shorter than BFD's detection time resets nothing, that a route deleted from the kernel
by hand is written again, and that each 10-second loss of the route takes the session
down once and it comes back (`FLAPS`, `WATCH`). Run both in your private Docker daemon
after `docker compose build gorouter`; on a loaded machine a BFD or hold timer expiry can
be the load, not a bug.

**FRR's "No AFI/SAFI activated for peer".** `show bgp neighbors` on FRR shows this as
the last reset whenever bgprouter opened the TCP connection of the current session: FRR
creates a temporary peer for an accepted connection with that reason and copies it into
the real peer when the session comes up. It says nothing about why the previous session
ended. Look at bgprouter's log instead: `session down` names the error (hold timer,
notification received or sent, connection closed).

## WireGuard interfaces

See [wireguard.md](wireguard.md). Start with `show wireguard`. To run the
two-router test with real kernel WireGuard, build the lab image, then in Bash
from the repository root:

```sh
MSYS_NO_PATHCONV=1 docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --security-opt apparmor=unconfined --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  --entrypoint sh -v "$PWD/lab/wireguard.sh:/wireguard.sh" bgplab-gorouter /wireguard.sh
```

`lab/wg-vrf.sh` checks a tunnel over an underlay in a VRF (`wireguard vrf`) the same way;
give the container `--sysctl net.ipv4.udp_l3mdev_accept=1` as well, because its
`/proc/sys` is read-only (the command is in the script's header). `UNDERLAY=1 bash
lab/wgmesh/verify.sh` runs the mesh lab with every underlay in a VRF.

## WireGuard mesh lab

[lab/wgmesh/verify.sh](../lab/wgmesh/verify.sh) runs an anchor and two or three spokes with the
kernel's WireGuard; [wgmesh_lab_test.go](../wgmesh_lab_test.go) generates their keys, certificates
and configurations, and [wgmesh_labtool_test.go](../wgmesh_labtool_test.go) is the hostile host and
the judge of the recorded packets. The scenarios and switches are listed in
[wg-mesh.md](wg-mesh.md#try-the-lab-first).

```sh
bash lab/test.sh wgmesh                 # the base mesh
bash lab/test.sh wgmesh:SHARED+DIRECT   # switches joined with +
bash lab/test.sh wgmesh:all             # every scenario, about two hours
bash lab/test.sh anchor                 # the small anchor (docs/wg-anchor.md): image, systemd, its host, relay
```

| Line in the output | Meaning |
|---|---|
| `NAME: longest silence: N s` | The longest time without a reply in a stream of five pings a second. It is a measurement; the check after it has the limit. |
| `NAME: whole again after: N s` | From the moment the anchor was stopped until it has every session and the spokes have every route. |
| `underlay: ...` | What the recorder counted on the underlay. `BAD ...` names something that must not be there: a port that is not of the mesh, or a site ID, key or route target that can be read. |
| `the underlay was recorded without a gap` fails | The machine was too slow for the recorder. The result of the capture is then incomplete; run it again. |
| `INFRASTRUCTURE: ...` (exit 2) | The lab did not start; nothing was tested. |

What the scenarios measured, in one to four runs each, on a virtual machine with 8 cores. The lab has a
BGP hold time of 9 seconds (30 in `ROTATE`; the router's default is 90) and a WireGuard keepalive of 2
seconds (25 in blue in `ROTATE`, which is the default), so what depends on these timers takes longer with
the defaults. The commit is the last one of the router's code in the run.

| Scenario | Commit | Lost pings (five a second) | Longest silence |
|---|---|---|---|
| `DUAL=1`, the preferred path blocked in both directions | fac536ff | 8 to 16 | 3.5 s |
| `DUAL=1`, blocked in one direction | fac536ff | 13 and 22 | 4.7 s |
| `DUAL=1`, return to the preferred path | fac536ff | 0 | 0.2 s |
| `RESTART=1`, the anchor restarts | bd701575, be3f8dda | 9 and 10 | 2.3 s |
| `RESTART=1`, the anchor is killed and starts after 5 seconds | bd701575, be3f8dda | 36 to 40 | 8.4 s |
| `RESTART=1`, a site's enrollment is cleared | bd701575, be3f8dda | 3 to 7 | 1.6 s |
| `RESTART=1`, the anchor loses `wg-enroll.json` | be3f8dda, 21 restarts | 9 to 20 | 4.3 s |
| `RESTART=1 DIRECT=1`, all four | bd701575 | 0 | 0.2 s |
| `ANCHOR=1`, `ANCHOR=before` | cc1bfbe4 | 0 of about 320 | 0.2 s |
| `ROTATE=1`, also with `SHARED=1` | cc1bfbe4 | 1 to 7 | 1.2 s |
| `NAT=1`, another public address, also with `V6=1` | 69711773 and, with `V6=1`, ed7d8b7e | 0 or 1 | 0.4 s |
| `HOSTILE=1`, with the flood | fac536ff | 0 | 0.2 s |

`lab/wgmesh/relay.sh`, two sites behind NAT, sends ten pings a second. Red has BFD, blue has not. Three to four
runs, code of cf36d906; in the rows with a dead path or anchor nothing passes until the sites notice:

| What happens | Lost pings, red and blue | Longest silence, red | Longest silence, blue |
|---|---|---|---|
| Hole punching works, relay to direct path | 0 | 0.1 s | 0.1 s |
| A site changes its key on a direct path | 0 or 1 | 0.2 s | 0.2 s |
| The direct path dies, back to the relay | 9 to 17, 21 and 22; within 30 s of a key rotation 38 and 45 in blue | 1.1 to 1.9 s | 2.3 and 2.4 s; within 30 s of a key rotation 4.1 and 4.9 s |
| The anchor in use dies, to the other one's relay | 24 to 27, 40 to 43 | 2.6 to 2.9 s | 4.3 to 4.6 s |
| An anchor dies while the path is direct | 0 | 0.1 s | 0.1 s |

The same script checks IPv6 with a firewall in front of each site that lets only answers in: the tunnels were direct 9 seconds after
both sites advertised their addresses, without an anchor's help; with `endpoint advertise ipv6 nat` they were relayed, then punched.

## IPsec lab

See [ipsec.md](ipsec.md); start with `show crypto session`. The WSL2 kernel has no XFRM
interfaces, so the lab runs in the VM image, in the private daemon:

```sh
bash lab/ipsec/run.sh                 # or: bash lab/test.sh ipsec
bash lab/ipsec/run.sh --keep nat vrf  # some sections, with the image of the last run
bash lab/ipsec/run.sh --shell         # boot the VM with SSH, for debugging
```

Sections: `basic` (both roles, IPv4 and IPv6, show commands), `suites` (every encryption, hash
and group in both roles against strongSwan), `mtu`, `nat` (either end behind one), `rekey`
(under traffic, no packet may be lost), `failures` (peer killed, wrong key), `change`
(configuration changes with and without effect on the SAs), `cert`, `vrf` (two bgprouters,
IPv6 outside in a front-door VRF, BGP inside), `stop` (daemon stopped, killed, full stop,
with a default route that would take the traffic out in clear) and `live` (`reload live` under pings
every 10 ms, of which none may be lost, among rekeyings, and killed half way). The router's outside link is
recorded for the whole run: at the end the recording may hold nothing but IKE and ESP.

```sh
bash lab/ipsec/run.sh --maps          # or: bash lab/test.sh ipsec-maps
```

runs `cmap.sh`: [crypto maps](ipsec.md#crypto-maps) against strongSwan and between two bgprouters.
Sections: `basic` (on demand, IPv4 and IPv6, rekeying), `nat`, `selectors` (a peer that
narrows, deny lines, ports), `change` (configuration changes, policies flushed by hand, an
interface made anew, clear traffic from the peer), `stop` (restarts and kills), `failover`,
`dynamic` (also behind a NAT), `pair`, `tunnels` (beside a tunnel interface), `vrf` and `live`
(`reload live` without a lost ping, with a static and a dynamic entry).
Traffic runs through all of it, and the recorded Internet may hold none of it in clear.

```sh
bash lab/ipsec/run.sh --gkm           # or: bash lab/test.sh getvpn
```

runs `gkm.sh`: [GETVPN](getvpn.md) with a key server, a spare one and three members with hosts behind
them. Sections: `basic` (closed before the registration, all pairs, the packets' addresses kept,
no key in logs), `size` (fragments, MTU, TCP, ESP fragmented on the way), `rekey` (by hand, by
lifetime, with a member that does not hear it: no packet may be lost), `clear` (forged packets),
`restart` (member and key server killed under traffic), `lost`, `second`, `revoke` and `open`. The
provider's network is recorded: nothing between the sites may be in clear.

```sh
bash lab/ipsec/run.sh --vpn           # or: bash lab/test.sh ipsec-vpn
```

runs the second script, `vpn.sh`, with a hub, four spokes and two VPN clients around a
recorded "Internet". Sections: `gre` (strongSwan, transport and tunnel mode, GRE sent in clear
is refused), `dmvpn` (phases 1 to 3 in front-door and inside VRFs, a spoke behind a NAT, SAs
between spokes come and go, routers killed and restarted), `dmvpn-nat` (two spokes behind
one address), `frr` (FRR's nhrpd with strongSwan as a spoke), `revoke` (an HTTP server with
the CA's list, OpenSSL's OCSP responder), `access` (strongSwan clients behind one NAT: EAP,
certificates, addresses, spoofing, lockout, rekeying), `mobike` (a client
changes between two networks, with and without NAT, under traffic), `live` (`reload live` of a hub, a spoke
and a VPN server without a lost ping) and `radius` (FreeRADIUS: MSCHAPv2,
EAP-TLS, Session-Timeout, users' own addresses and pools, accounting records with a dead server
and at the router's stop, CoA and Disconnect). No router may have sent GRE or an inner packet in clear.

Four Go tests need root and a kernel with XFRM, and skip elsewhere: `TestIPsecGREKernel`,
`TestCMapKernel` (two gateways with crypto maps under constant traffic through start, policy
changes, `reload live`, crash, restart, loss of the peer and of the link: no packet may leave in clear,
and no ESP sequence number twice), `TestMobikeKernel` (an SA that moves keeps its counters) and
`TestLiveIPsecPoliciesKernel` (a live upgrade finds the policies it keeps). `GRE_KERNEL=1` makes a missing
requirement a failure:

```sh
docker run --rm --privileged -v "$PWD:/src" -w /src golang:1.24 sh -c \
  'apt-get -qq update; apt-get -qqy install nftables iproute2 iputils-ping
   GRE_KERNEL=1 go test -count=1 -run "TestIPsecGREKernel|TestCMapKernel|TestMobikeKernel|TestLiveIPsecPoliciesKernel" .'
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

## Segment routing lab

Four parts, all in the private daemon. The first and the last have the topology in `lab/sr/vm/test.sh`: two
bgprouter and two FRR 10 routers in a square, a VRF at each end, once with IS-IS and once
with OSPFv2.

- `bash lab/sr/verify.sh` (`bash lab/test.sh interop:sr`), in a container: the control plane,
  and the traffic below too when the kernel has MPLS (Docker Desktop's has not).
  Each side reads the other's blocks, prefix SIDs and adjacency SIDs.
- `bash lab/ospf6sr/verify.sh [freertr|holo]` (`bash lab/test.sh interop:ospf6sr`), in containers:
  OSPFv3 between four bgprouters and another implementation in their middle, freeRtr beside
  the LSAs of RFC 5340 and Holo with extended LSAs only, there for IPv6 and IPv4: blocks,
  prefix and adjacency SIDs, an external prefix, traffic with the labels on the wire (with
  MPLS in the kernel), a link failure, a new index. freeRtr sends OSPFv2's sub-TLV numbers in
  OSPFv3; the lab's `freertr/patch.sh` gives it those of RFC 8666, so it checks our reading
  of the RFC less independently than Holo does. freeRtr also announces an SRv6 locator (RFC
  9513), which the lab reads and sends to.
- `bash lab/srpolicy/verify.sh` (`bash lab/test.sh interop:srpolicy`): segment routing policies
  in BGP, with ExaBGP as the controller that sends them, and behind the route reflector to read
  what is passed on, with labels and with SRv6 SIDs. Control plane only, so any kernel will do.
- `bash lab/ldplive/verify.sh` (`bash lab/test.sh interop:ldplive`): [`reload live` with LDP](mpls.md#live-upgrade):
  bgprouter as PE and as transit router between FRR routers, pinged every 10 ms through a VPN and through
  the label switched path. No packet may be lost, FRR's LDP sessions must keep their uptime, and labels and
  kernel entries must be the same afterwards. `RETURN=0` leaves out the return to the old version.
  It needs MPLS in the kernel, and about 9 minutes.
- `bash lab/sr-forward/verify.sh [BACKEND...]` (`bash lab/test.sh interop:sr-forward`), in
  containers, for the backends `linux`, `ebpf-xdp` and `ebpf-tc`, and `bash lab/vpp/verify.sh sr`
  for VPP: a bgprouter between FRR routers swaps, pops and pushes SID labels, single and
  stacked, its own SID and adjacency SIDs among them, IPv4 and IPv6; the backend's counters
  must show that it forwarded. Then the link in use fails, by loss of carrier and silently,
  and the lab counts the pings lost of packets the router labels and of packets that arrive
  with a label. At the end the other neighbor stops being an alternate, and the same is done with
  [TI-LFA](routing.md#ti-lfa) and microloop avoidance: loss, both labels of the repair on the
  wire, and on VPP that VPP itself forwards them. SKIP without MPLS in the kernel. Its section on
  [policies](segment-routing.md#policies) has FRR's BGP as the source of coloured routes: which
  packets go through which router and with which labels, a binding SID, weights, a stack
  deeper than the fast path pushes, a policy that goes down with its link and comes back.
- `bash lab/sr/run.sh` (`bash lab/test.sh vmkernel:sr-vm`; `--keep`, `--shell` as for the
  inter-AS lab), in the VM, with traffic: kernel labels over both paths, labels on the wire,
  a VPN whose only transport is segment routing, own and adjacency SIDs, explicit null, a
  changed global block, a link failure, LDP next to it, an OSPF graceful restart without
  loss, and removal without an adjacency reset.

See [segment-routing.md](segment-routing.md).

## BGP prefix SID lab

`bash lab/bgpsid/verify.sh [BACKEND...]` (`bash lab/test.sh interop:bgpsid`), in containers, for the
backends `linux` and `ebpf-xdp`, and `bash lab/vpp/verify.sh bgpsid` for VPP. A bgprouter is the
second of four routers in a row, the others are FRR; eBGP with labeled unicast is the only
routing protocol, for IPv4 and IPv6, and one FRR router has another global block, so that
bgprouter must swap one label for another. The lab checks that neighbors outside of the domain
give and get no index, the labels and indexes that FRR receives, the labels on the wire in both
directions, a ping without loss, the router's own SID, two prefixes with one index and the way
back, a restart with graceful restart (labelled packets go on, the labels are the same),
`reload live` without a lost ping, and that nothing stays when it is turned off. SKIP without MPLS in
the kernel.

## Flexible algorithms lab

The square of the segment routing lab in `lab/flexalgo/vm/test.sh`, with one algorithm that
minimises the delay and one that stays off a coloured link.

- `bash lab/flexalgo/verify.sh` (`bash lab/test.sh interop:flexalgo`), in a container: with
  IS-IS between bgprouter and FRR, each electing the other's definition; with OSPFv2 between
  four bgprouters in two areas and an FRR border router that takes no part, and Wireshark's
  dissector as the second reader of the LSAs (FRR and freeRtr have no definitions in OSPF); and
  the same network with OSPFv3, for IPv6 and IPv4. `IGPS=ospf6` in the environment runs one
  protocol only (`isis`, `ospf`, `ospf6`). `lab/ospf6sr` checks what freeRtr says about flexible
  algorithms in OSPFv3 (only that it takes part).
- `bash lab/flexalgo/run.sh` (`bash lab/test.sh vmkernel:flexalgo-vm`), in the VM: the same
  with labelled packets on the algorithms' paths, before and after changes and failures.

See [segment-routing.md](segment-routing.md#flexible-algorithms).

## Traffic engineering labs

- `bash lab/te/verify.sh` (`bash lab/test.sh interop:te`), in a container, and
  `bash lab/te/run.sh` (`bash lab/test.sh vmkernel:te-vm`), in the VM: four bgprouters and FRR, once with
  OSPF and once with IS-IS. FRR's TE database is compared in both directions; explicit
  paths, affinity, bandwidth, preemption. With MPLS in the kernel also traffic: autoroute, a VPN whose
  only transport is the tunnels, a static route over a tunnel, make-before-break without a lost packet,
  the eBPF backends on the transit router, fallback to the IGP's path, a link failure without and with
  fast reroute, a killed process, and nothing left after a clean stop.
- `bash lab/vpp/verify.sh te`: a router on VPP pushes, swaps and pops the labels, and gets the
  Path messages that are for others.
- `bash lab/tertr/verify.sh` (`interop:tertr`): freeRtr as transit router, tail and head end.

See [mpls-te.md](mpls-te.md).

## MPLS with BGP labels lab

`bash lab/mpls-bgp/run.sh` (QEMU, in the private daemon; `--shell` boots the VM with SSH
for debugging, `--keep` reuses the image) tests forwarding with BGP labels only, against
FRR: inter-AS option B and C, BGP-only labeled unicast and the route-target filter. See
[mpls-bgp.md](mpls-bgp.md#lab). It prints `PASS`/`FAIL` lines and
`MPLS BGP VM TEST DONE passed=N failed=M`; on failure it adds the router's warnings and the
kernel's label table.

## SRv6 lab

`bash lab/test.sh srv6` boots a small VM with the kernel of the VM image (QEMU; the WSL2
kernel has no SRv6) and runs [SRv6](srv6.md) between two bgprouters, a bgprouter without
SIDs in the middle and FRR 10.2, each in a network namespace: IS-IS and L3VPN both ways,
packets on the wire, MTU, ECMP, routing headers, micro-SIDs, multi-topology, a graceful restart with
measured loss, the attempts to get into a VRF
from outside, changes, a crash and a clean stop. Then `lab/srv6/flex.sh` (alone:
`bash lab/srv6/vm.sh flex.sh`, and `flex.sh ospf` for OSPFv3 in two areas) has five bgprouters with
[locators of a flexible algorithm](srv6.md#flexible-algorithms): which way the packets of each VRF
take, two IS-IS levels, failures, and the border. `lab/srv6/evpn.sh` has
[EVPN over SRv6](evpn-mpls.md#evpn-over-srv6) between three PEs: it counts broadcasts at every host of an
instance with a server on two PEs, routes between subnets, joins two ports, sends frames to the SIDs
from inside and outside the domain, and changes a locator. `lab/srv6/ospf6.sh` has SRv6 in
[OSPFv3](srv6.md#ospfv3) over FRR, which only floods the LSAs, and a border router between two
areas: VPN traffic, the border, a crash, a planned restart, failures and changes. `lab/srv6/policy.sh` has
[policies over SRv6](segment-routing.md#policies-over-srv6): the SIDs on every link, a VPN and IPv6 unicast by colour, a binding
SID used by another router and refused to an outsider, the MTU, weights, the next candidate path
after a failure, and the pings lost during a graceful restart and `reload live`. Then `TestSRv6Kernel` runs as root in the
same VM. `bash lab/srv6/vm.sh --keep` reuses the root file system; the output is in
`vm/stage/srv6/out.txt`. `bash lab/vpp/verify.sh srv6` checks SRv6 on a router with
[VPP](vpp.md).

## IPv6 next hop lab

`bash lab/nhlinklocal/verify.sh` (in the private daemon, after `docker compose build`; about
a minute; suite `interop:nhlinklocal`) has an iBGP session between loopbacks and a directly
connected one with FRR. Routes of our own (`network`) and with `next-hop-self` must reach the
first with the global address alone and be used there, and the second with the link-local
address as well.

## BGP unnumbered lab

`bash lab/bgp-unnumbered/verify.sh` (in the private daemon, after `docker compose build`;
about 5 minutes) runs [unnumbered neighbors](routing.md#bgp-unnumbered) against two FRR
10.2.1 routers and a second bgprouter, on links with nothing but link-local addresses:
two links to one FRR router that uses the same link-local address on both, two in a VRF
with TCP MD5 and BFD, and one iBGP link. It checks the sessions and `show` output, kernel
routes and ping in IPv4 and IPv6, ECMP, link failure, a renamed interface, a neighbor
that restarts or changes its address, a third router on the link, configuration changes
that leave the other sessions alone, and that a plain host on such a link gets no default
route. `KEEP=1` leaves the containers up. `lab/vpp/verify.sh` has the check on VPP.

### Fast reroute

| Symptom | Check | Action |
|---|---|---|
| A prefix has no repair path | `show ip ospf fast-reroute PREFIX` (`show isis fast-reroute PREFIX`) gives the reason | `no loop-free alternate`: every other neighbor would send the packets back. Lower the metric between that neighbor and the destination, raise the one of its link to this router, or add a link. |
| `show ... fast-reroute` lists nothing | `Fast reroute is not enabled` for the area or level, or `prefix-priority high` without a route-map, which protects host routes only | Add the `fast-reroute per-prefix` line; use `prefix-priority low` for every prefix |
| `TI-LFA is configured but not used` | The reason follows on the same line | Usually `segment-routing mpls` is missing for the protocol, or the kernel has no MPLS |
| `no repair path` although TI-LFA is on | `show isis segment-routing`: does every router on the way round have a label block, a node SID and adjacency SIDs? | Enable segment routing there and give each router its own index; two routers with the same prefix SID are not used as segments |
| Traffic is lost a moment *after* the switch to the repair path | The other routers were slower than this one | `microloop avoidance protected`; a longer `rib-update-delay` if it happens when that ends |
| Traffic stops for the dead interval although there is a repair path | The log line `backup paths: forwarding changed` is missing; `show bfd peers` | Nobody noticed the failure: the link stayed up. Configure BFD with the IGP neighbor. |
| OSPF or IS-IS does not run on an interface, or its network is not advertised | `show ip ospf interface` or `show isis interface` says down; the log has `interface changed or gone` or `interface not ready` with `has no link` | The interface has no carrier or is shut down. A bridge or VLAN interface needs an active port. |
| Loss after a switch, longer than expected | `show ip route PREFIX`: `in use`, and the other router's route for the prefix | The way back may fail over the same link: the router at the other end needs fast reroute and BFD too |

## Fast reroute lab

`bash lab/fastreroute/verify.sh` (in the private daemon, after `docker compose build
gorouter`; also `bash lab/test.sh network:fastreroute`; about 8 minutes) runs OSPFv2 with
OSPFv3, then IS-IS, against three FRR 10.2.1 routers and pings every 10 ms, IPv4 and IPv6,
while the link to the next hop fails: with a loss of carrier, and behind a switch, where only
BFD notices. Without fast reroute it also shuts the interface down and lets the link flap for ten
seconds, counting the SPF runs. On the kernel an FRR router then takes bgprouter's place. It prints the pings lost with and without fast reroute. `bash
lab/vpp/verify.sh lfa` does the same with VPP forwarding.

Traffic lost on the test VM (IPv4 / IPv6, in ms; three runs on the kernel, one on VPP; BFD at
its default of 3 x 300 ms, dead interval and hold time 8 s). FRR 10.2.1 has bgprouter's place
in the lab, with its defaults and also without fast reroute:

| Dataplane, protocol | Failure | Without fast reroute | With it | FRR |
|---|---|---|---|---|
| kernel, OSPFv2 / OSPFv3 | loss of carrier | 0-10 / 10-20 | 0-10 / 0-10 | 0-20 / 10-1540 |
| kernel, OSPFv2 / OSPFv3 | behind a switch, BFD | 680-850 / 690-840 | 430-550 / 480-540 | |
| kernel, IS-IS | loss of carrier | 10-20 / 0-30 | 0-10 / 0-10 | 470-520 / 470-530 |
| kernel, IS-IS | behind a switch, BFD | 420-660 / 420-670 | 400-490 / 400-500 | |
| VPP, OSPFv2 / OSPFv3 | loss of carrier | 10 / 80 | 0 / 0 | |
| VPP, OSPFv2 / OSPFv3 | behind a switch, BFD | 830 / 850 | 510 / 520 | |
| VPP, IS-IS | loss of carrier | 30 / 30 | 10 / 0 | |
| VPP, IS-IS | behind a switch, BFD | 570 / 520 | 540 / 540 | |

Until the IGPs followed the link ([routing.md](routing.md#a-link-that-goes-down)), a loss of
carrier cost 3880 to 5220 ms without fast reroute.

The lab lets the failure begin only when the answers already come back through the other
router. Shortly after a start they may still use the failing link, because FRR waits five
seconds between two versions of an LSA; three of four runs without that condition lost 1400
to 1700 ms, although this router had switched within 10 ms.

Behind a switch almost all of the loss is BFD's detection time, which fast reroute cannot
shorten: use shorter BFD intervals for that. What it saves there is the SPF run and the
update of the routes, which is little in a network of four routers. In one of the runs made while the
lab was written, IS-IS on VPP lost 520 ms without it and 530 ms with it.

## TI-LFA lab

`bash lab/tilfa/run.sh` (`bash lab/test.sh vmkernel:tilfa`; `--keep`, `--shell` as for the
inter-AS lab) runs in the VM, once with IS-IS and once with OSPFv2: a ring of one bgprouter
and four FRR 10 routers in which no neighbor can be a loop-free alternate, with a second
bgprouter behind it as PE. Two of the FRR routers wait two seconds before their SPF, so that
a microloop shows. It measures one way, with a packet every 10 to 20 ms, a VPN that passes through the
repairing router by label, and that router's own IPv4 and (IS-IS) IPv6 packets: loss of carrier without
TI-LFA, with it, and with microloop avoidance too; then, still with it, a loss of carrier at the
other end only, and a failure that only BFD notices. `isis` or `ospf` as an argument runs one
protocol, `repeat=N` the last three failures N times. FRR's ospfd 10.2.1 can crash when it starts
with an SPF delay of seconds and segment routing LSAs arrive before its first SPF, so the lab
sets that delay after the network has converged.

Measured there (traffic lost): about 2 s without TI-LFA, and the same with TI-LFA alone, because of
the microloop; 0 to 20 ms with microloop avoidance as well. A loss of carrier at the other end
only costs 0.05 to 0.8 s, until its link state arrives or BFD (3 x 300 ms) notices, and a failure
that only BFD notices 0.6 to 0.9 s.

The captures that count the packets are kept in memory, and one that dropped a packet fails the run.
On the disk they once showed 3 to 11 s of loss that no router had: the disk of the VM waited for a
busy host, `tcpdump` waited with its file, and the kernel dropped what it did not read. A failed
check prints the changes in the routers' kernels and the times when the machine stood still.

## BGP options lab

`bash lab/bgpextras/verify.sh` (in the private daemon, after `docker compose build`; about
10 minutes) runs [backup paths](routing.md#backup-paths-pic) and the sections after it against
three FRR 10.2.1 routers: outbound route filtering both ways, `table-map`, `backdoor`,
`unsuppress-map`, AIGP both ways, best external, link bandwidth weights in the kernel,
`suppress-fib-pending` with a route the kernel refuses, and a neighbor that stops reading. It
measures the longest outage of 16 flows spread over 20000 prefixes (`PREFIXES=N`), when the
router's own link goes down and when BFD reports the neighbor, with and without
`bgp additional-paths install`; the times are printed on the lines with `----`. `KEEP=1` leaves
the containers up.

## BGP keys lab

`bash lab/bgp-keys/verify.sh` (in the private daemon, after `docker compose build`; about 6
minutes) checks [session protection](routing.md#session-protection) against FRR 10.2.1: one
neighbor address in the default table and in two VRFs, IPv4 and IPv6, each with its own MD5
key, first with FRR opening every session and then this router; wrong keys, another VRF's
key and no key; live password changes in one VRF; a listen range; and two unnumbered links
with one link-local address and two keys. `KEEP=1` leaves the containers up.

`bash lab/vrfgroup/verify.sh` (about 4 minutes) checks [peer groups in
VRFs](routing.md#peer-groups-in-a-vrf): FRR neighbors in two VRFs whose password, timers, BFD and filters
per address family come only from a group of the same name in each VRF; live changes of the
group's filters (no reset) and password; a listen range; the group's activation; saving and a
restart; and the group's removal.

`bash lab/bgp-keys/ao-vm.sh` (run inside the private daemon) boots a kernel with
TCP-AO under QEMU and runs the socket tests with TCP-AO and MD5 on it. The same tests with
MD5 only run in any privileged container with `iproute2`: `KEYS_KERNEL=1 go test -count=1
-run TestBGPKeys .`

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
  `bash lab/vpp/verify.sh home` runs the home-router services (DHCP, DNS, access classes,
  NAT, zones, the kernel-mode fallbacks) on VPP instead.

## L2VPN: pseudowires and VPLS

How it works: [l2vpn.md](l2vpn.md). Configuration:
[configuration.md](configuration.md#l2vpn-pseudowires-and-vpls).

- `show l2vpn` gives the counts of pseudowires up and down per kind, and the dataplane
  errors. Start here.
- `show l2vpn atom vc` (or `show mpls l2transport vc`) lists every pseudowire.
  `... detail` shows a pseudowire's labels, imposed label stack, out interface, next hop,
  what the peer signalled (MTU, PW type, status, VCCV, description), the control word,
  the counters and, when it is down, the reason.
- `show l2vpn vfi` shows each VFI's discovery and signalling, its label blocks and its
  pseudowires with the reason they are down. `show bridge-domain` lists ports and their
  state, and `show l2vpn mac` (or `show bridge-domain ID mac`) the learned MACs. A MAC
  learned from a pseudowire is shown as `pw PEER`.
- `show bgp l2vpn vpls` lists the auto-discovery routes (`RD ... PE ...`) and the label
  blocks (`RD ... VE N offset M`, with their label range).
- The manager computes everything again every few seconds and on every LDP, BGP or link
  event, so a missed event costs at most one pass.

Log lines (all start with `l2vpn:`):

| Line | Level | Meaning |
|---|---|---|
| `l2vpn: pseudowire up` / `l2vpn: pseudowire down` | INFO | State change, with `pw`, `peer` and `reason` |
| `l2vpn: MAC withdrawal received` | INFO | A peer asked us to flush MACs (`macs=0`: all but those learned from it) |
| `l2vpn: attachment circuit down, MAC withdrawal sent` | INFO | An AC of a bridge domain went down; the LDP pseudowires of its VFI were told |
| `l2vpn: program pseudowire` / `remove pseudowire` / `program bridge-domain` / `remove bridge-domain` / `cross-connect` | WARN | The kernel refused a dataplane change. It is also in `show l2vpn` under `Dataplane errors` and is retried on the next pass |
| `l2vpn: decapsulation on core interfaces` | WARN | The receive program could not be attached to an `mpls ip` interface, usually because another XDP program (the MPLS XDP fast path) is there |
| `l2vpn: decapsulation in the driver` | INFO | A core interface takes pseudowire and EVPN frames in its driver's XDP hook |
| `l2vpn: the driver does not take the decapsulation, the generic hook has it` | WARN | `l2vpn xdp-mode native` is configured and the driver refused, with its error. Slower, nothing is lost |
| `l2vpn: decapsulation moves to the generic hook` | WARN | A pseudowire's device cannot take frames from a driver; all core interfaces use the generic hook now |
| `l2vpn: frames decapsulated in the driver do not arrive` | WARN | The counters rise and the pseudowire's device receives nothing. `l2vpn xdp-mode generic` helps; report the driver |
| `l2tp: control connection up` / `down` | INFO | L2TPv3, with `path` (local and remote address, VRF) and the reason |
| `l2tp: control socket` | WARN | The socket of a peer cannot be opened (no route, address missing); tried again every 3 seconds |
| `l2vpn: MAC flush` | WARN | Flushing MACs from a bridge failed |
| `l2vpn: out of labels for a VPLS label block` | WARN | The label range has no room for a block (`mpls label range`) |
| `l2vpn: cannot turn GRO off` / `cannot turn LRO off` | WARN | The AC's driver keeps aggregating frames. Frames above the MTU are dropped, so large TCP transfers stall |
| `l2vpn: removed a device left by an earlier run` / `removed a decapsulation program left by an earlier run` | INFO | Startup cleanup of objects with the alias `bgprouter:l2vpn` |

### Pseudowire down: the reason

`show l2vpn atom vc detail` and `show l2vpn vfi` give the reason a pseudowire is down:

| Reason | What to check |
|---|---|
| `no LDP session with the peer` | `show mpls ldp neighbor`: the targeted session to the peer's router ID. The peer must answer targeted hellos (a peer that has no pseudowire to us yet needs `mpls ldp discovery targeted-hello accept` or its equivalent), and its router ID must be reachable. |
| `waiting for the peer's label` | The peer has no matching pseudowire: compare the peer address, VC ID (or `vpn id`), and for BGP-AD the `vpls-id` and route targets. Check the peer's own `show` output for its reason. |
| `the peer released our label: ...` | The peer refused our mapping; the text is its status code (often a type or MTU it does not accept). |
| `MTU mismatch: local A, remote B` | Make `mtu` equal at both ends (xconnect `mtu`, VFI `mtu`, or the peer's interface MTU). |
| `PW type mismatch: local ..., remote ...` | `vc type ethernet` or `vlan` must be the same on both PEs. |
| `control word mismatch: ...` / `control word negotiation: ...` | One end requires the control word and the other has none. Remove `control-word` / `no control-word` on one side (negotiate), or set both the same. With BGP signalling the flag must match. |
| `no labelled path to the peer` | `show mpls forwarding-table` and `show ip route PEER`: there must be an LDP (or labelled BGP) path to the peer's router ID, a /32. |
| `no control connection to the peer: ...` (L2TPv3) | `the peer does not answer`: check that the peer has a pseudowire back to our `ip local interface` address, the route, and that protocol 115 passes on the way. `the peer's digest does not match` / `the peer requires a digest`: `digest secret` must be equal in both `l2tp-class`es. `cleared` or `being shut down`: opened again by itself. |
| `no session: ...` (L2TPv3) | `no such circuit at the peer`: the peer has no pseudowire with this VC ID to our address yet; tried again for up to a minute. `interface MTU mismatch` / `MTU mismatch`, `pseudowire type not supported` / `PW type mismatch`: as below and above. |
| `another pseudowire to this peer uses l2tp-class X` | One control connection serves all pseudowires between two addresses: use the same class, or another `ip local interface`. |
| `the pseudowire-class has no "ip local interface"`, `no session IDs (l2tp id LOCAL REMOTE)`, `protocol none: ...` | The configuration is not complete. |
| `remote attachment circuit down` | L2TPv3: the peer's port is down. |
| `the kernel has no L2TPv3` in `show l2vpn` (`Dataplane errors`) | The kernel lacks `l2tp_eth`, `l2tp_ip` or `l2tp_netlink` (Docker Desktop's WSL2 kernel does). The VM image has them. |
| `in a VRF the kernel sends from A` | `ip local interface` must be the interface toward the peer when it is in a VRF. |
| L2TPv3 up, `receive` stays 0 or `transit packet drops` rises | Manual sessions: the IDs or cookies are not the peer's the other way round, or one side has `sequencing` (an L2-specific sublayer) and the other has not. Linux needs `l2spec_type none` without `sequencing`. |
| L2TPv3 to a Linux `ip l2tp` peer: small frames pass, full-size ones do not | The peer's l2tp device has an MTU below 1500, and Linux drops larger frames on receipt: `ip link set l2 mtu 1500` there. |
| `attachment circuit down` | The xconnect's port or subinterface is down (`show interfaces`). |
| `local fault ...` / `remote fault: ...` | Status signalled in the PW Status TLV or by label withdrawal; the remote text says which side (AC or PSN) is faulty. |
| `VE ID collision: PE uses our VE ID` / `VE ID used by more than one PE` | Two sites of the VFI share a `ve id`. Every PE needs its own. |
| `waiting for a label block covering VE N` | The remote PE has not advertised a block that covers our VE ID N yet: `show bgp l2vpn vpls`. Check its `ve range`, route targets, and the `l2vpn vpls` family on the session. |
| `remote encapsulation type N is not VPLS` | The remote PE's Layer2 Info community is for another service. |
| `no local label block` | No label block for this VFI: see `out of labels` in the log. |
| `not signalled (no labels left?)` | LDP has not allocated a label for the pseudowire: check `mpls label range`. |
| Pseudowire up, ping works, but TCP between the CEs stalls or large pings are lost | Core MTU: the core must carry the customer frame plus 22 bytes, plus 4 per transport label or core VLAN tag. Raise the core MTU, or lower the CEs' MTU (1478 over a 1500-byte core). |
| `pw-etherN` is down, or has no carrier | Its pseudowire is down: `show l2vpn atom vc detail` gives the reason. The interface keeps its addresses; the carrier follows the pseudowire. |
| `interface pw-etherN: a device of that name exists and is not managed by the router` | A device of that name, without the alias `bgprouter:pw-ether`, was there first. Delete it or use another number. |
| VFI shows `Not active: ...` and has no pseudowires | The VFI is not complete yet: `no vpn id`, `not a member of any bridge-domain` (add `member vfi NAME` to a `bridge-domain`), `autodiscovery bgp needs router bgp`, or `no ve id (signaling bgp)`. Add the missing line. |

If pseudowires are up but no traffic passes: compare the counters in
`show l2vpn atom vc detail` at both ends. `send` that rises while the peer's `receive`
stays flat points to the core, or to the decapsulation program missing on the peer's
core interface (`show l2vpn`, `Dataplane errors`). A rising `no neighbour` count means the
next hop has no ARP entry. If small frames pass but large ones do not, check GRO/LRO on
the AC (log) and the MTU of the core path, which must fit the frame plus 4 bytes per
label, 4 for the control word and 14 for the inner Ethernet header.

## EVPN over MPLS

Start with `show l2vpn evpn summary` (dataplane errors are the lines with `%`) and `show l2vpn
evpn evi detail` ([evpn-mpls.md](evpn-mpls.md)).

| Symptom | What to check |
|---|---|
| An instance is `idle` | The line below the table says why: `no router bgp`, `not a member of any bridge-domain` (add `member evpn-instance N`), `no PE address` (`router-id` in `l2vpn evpn` names an interface without an IPv4 address), or a VNI with the same route distinguisher |
| A PE is missing in `show l2vpn evpn evi N detail` | Its type 3 route: `show bgp l2vpn evpn`. Not there: the family is not activated on a session, or the route reflector does not pass it on. There: the route targets differ (the default is `ASN:N`, so it differs between ASes), or the route says VXLAN |
| A PE is `down: no labelled path to the PE` | `show ip route` and `show mpls forwarding-table` for the next hop of its routes: LDP or BGP must give a label for exactly this /32, unless the PE is directly connected |
| `the path to the PE has N labels, at most 2 are possible` | Too many transport labels (for example BGP labeled unicast over LDP with further tunnels) |
| Small packets cross, large ones do not | The MTU of the core: 1600 for hosts with 1500 |
| Counters of a PE rise on the sender, not on the receiver | The receiver's core interface: `Core interfaces` in the summary must list it (`mpls ip`, or a connected EVPN neighbor). `l2vpn: decapsulation on core interfaces` in the log: another XDP program is on it |
| MACs are learned, but the hosts' packets arrive out of order | A P router spreads the flows of an instance by what it takes for an IP header: `control-word` on every PE |
| Layer 2 works, routing between subnets does not | `show ip route vrf NAME` must have a route with labels. Missing: `advertise l2vpn evpn` in the VRF on **both** PEs, the VRF's `rd` and route targets. Present but not in the kernel: the kernel has no MPLS |
| `show fabric forwarding anycast-gateway` has a line `routing over MPLS: ...` | The VRF has a `vni` (then it routes over VXLAN) or no `rd` |
| A point-to-point service is down: `no PE advertises service N` | N is this end's target: the other end needs it as its source, the same route target, and its interface up |
| `MTU mismatch: local A, PE has B` | Set the same `mtu` on the interfaces of both ends |
| `no Ethernet A-D route of PE for its segment` | The segment is down at the other PE, or its route is filtered on the way |
| `standby: PE is the designated forwarder` | Normal on the backup PE of a single-active segment. If the site hangs on this PE, look at the segment on the other one: `show evpn es detail` |
| A single-active site loses half its packets | One bundle over both PEs: the standby PE drops what arrives. Use one link or bundle per PE |
| `show evpn es`: `a segment is either in VXLAN or in MPLS instances` | A port of the segment is in a VNI and another in a bridge domain with an instance: use two segments |

Log lines have `proto=evpn encapsulation=mpls`: `evpn instance up` with its labels, and the
lines of [multihoming](evpn-multihoming.md).

`bash lab/evpn-mpls/run.sh` (in your private Docker daemon) tests it in a VM with
kernel MPLS: three PEs and FRR as P router and route reflector. It is `vmkernel:evpn-mpls` of
`lab/test.sh`. `bash lab/evpnrtr/verify.sh` (`interop:evpnrtr`, no VM) has freeRtr as the other
PE of a point-to-point service; the first run downloads and compiles it.

## Gateways between VXLAN fabrics and to MPLS

Start with `show evpn multisite` ([evpn-multisite.md](evpn-multisite.md)).

| Symptom | What to check |
|---|---|
| A bridge domain is `idle` | The reason is on the line: the VNI has no block in `l2vpn evpn`, the instance or the VFI is not complete |
| `Role: standby`, `waiting for a BGP session and its routes` | No session with the `l2vpn evpn` family is up, or a neighbor has not sent End-of-RIB (at most 30 seconds) |
| `Role: standby` on every gateway | `Elected gateway` must be the same on all. `taking over from X, which still forwards`: X has not said yet that it stopped; look there |
| `here no other VTEP` or `here no PE` | This gateway has no type 3 route of that side: route targets, sessions, or the labelled path to the PEs |
| `blocked: frames of gateway X, which forwards too, arrived here` | The gateways do not see each other in BGP: `show bgp l2vpn evpn` must have the type 4 route of the other. It tries again after the time in the log |
| `role of this gateway` changes, `this router stood still` in the log | The daemon did not run for longer than the BGP hold time or BFD allows: an overloaded or paused machine. The gateway left its bridge domains, and comes back like after a start. Longer timers (`neighbor X timers`) tolerate longer pauses |
| `idle: stitching: ...` or `idle: no "route-target import ... stitching"` | A line of the [second fabric](evpn-multisite.md#two-vxlan-fabrics) is missing, or its number is used by something else on this router |
| `both fabrics have vni N and route target X` | Mark the neighbors of the other fabric with `peer-type fabric-external`, or give the fabrics different route targets |
| Leaves have the VTEPs of the other fabric in their flood lists | The neighbors are not marked `peer-type fabric-external`, and the leaves import by the VNI number |
| No VTEP `in the other fabric`, but BGP has its type 3 route | `route-target import ... stitching` must be one that the leaves there export, and the route must come from a neighbor that is marked (if any is) |
| `the frames of two fabrics with one VNI number cannot be told apart` | The nftables table `bgprouter_evpnfar` could not be loaded; the log line has the reason |
| One VTEP of a fabric with equal numbers is not heard | `nft list table ip bgprouter_evpnfar`: it must be in `home` or `far`; it is when its type 3 route is here |
| Warning `joins the same two sides, frames loop` | A second router joins them without the same `evpn multisite border-gateway` number |
| Large packets do not cross | `MTU` of both sides: the hosts need the smaller one |
| An address is `duplicate` in `show evpn multisite mac` | Two hosts with one MAC address, or a loop outside the gateways. It stays where it is, on both sides, as long as `mac duplication limit` says (180 seconds by default). `clear evpn dup-addr` ends that at once |
| A pseudowire is down with `the peer is in the EVPN instance of the bridge domain` | Normal: the two PEs use EVPN between them |

Log lines: `evpn multisite: role of this gateway`, `vni joins its bridge domain`, `vni leaves its
bridge domain`.

## Multicast VPN

`show mvpn detail` on both PEs is the first look ([mvpn.md](mvpn.md)): the receiver's PE must have
the flow `from-core`, the source's PE `to-core` with that PE as receiver.

| Symptom | Look at |
|---|---|
| `idle: ...` | The text names the missing line |
| `Other PEs: none` | `show bgp ipv4 mvpn`: no routes of type 1 from others means that `address-family ipv4 mvpn` is not activated towards the route reflector (and there), or that the route targets do not match |
| The receiver's PE has no flow | `show ip mroute vrf NAME` must have it with members. Is there a VPN route to the source (`show ip route vrf NAME`), and does it carry `MVPN VRF:` (`show bgp vpnv4 unicast all`)? The source's PE adds it only when its multicast VPN runs |
| Works for 232.0.0.0/8, not for other groups | Only source trees cross the core: a PE must be the RP of the group or learn the sources by MSDP ([mvpn.md](mvpn.md#source-trees-only)) |
| `to-core` counts, `from-core` does not | `show mvpn detail` at the sender: a receiver that is `down` has no labelled path (LDP). Then the note about `net.ipv4.conf.all.rp_filter`, then the MTU of the core |
| `packets of other PEs dropped` grows for good | A second PE sends the flow although nobody joined it there: compare `show mvpn detail` of the PEs |
| Flows are refused | The note names the limit: `mdt limit joins` or `sources` |

Log lines have `proto=mvpn`: `flow moved` (another PE sends now), and one warning per limit or
missing rendezvous point.

`bash lab/mvpn/run.sh` (in your private Docker daemon) tests it in a VM with kernel MPLS: four PEs,
a bgprouter as route reflector and FRR as P router, with counted streams. It is `vmkernel:mvpn` of
`lab/test.sh`. `bash lab/mvpnrtr/verify.sh` (`interop:mvpnrtr`) exchanges the BGP routes with freeRtr.

## Inter-AS MPLS lab

[docs/interas.md](interas.md) explains the options and the topology. The lab runs in the
VM image under QEMU (KVM when the private daemon has `/dev/kvm`, about 10 minutes per
scenario; several times that on TCG), in your private Docker daemon:

```sh
docker exec -w /src-N $lab bash lab/interas/run.sh                      # optionA optionB optionC bgponly
docker exec -w /src-N $lab bash lab/interas/run.sh interop              # the same with FRR as ASBR2, P2, PE2
docker exec -w /src-N $lab bash lab/interas/run.sh --src /src-other optionB   # another source tree
docker exec -w /src-N -e WORK=/ia $lab bash lab/interas/run.sh --keep ...       # reuse the VM image
```

It prints PASS/FAIL/SKIP per check under `== [SCENARIO] section` headings, then a result
matrix and `INTERAS VM TEST DONE passed=N failed=M skipped=K`. The routers' logs and
configurations of each scenario are copied to `/tmp/logs/SCENARIO` in the VM; boot it with
`--shell` and `. /mnt/up.sh SCENARIO` to rebuild one scenario by hand.

The MPLS features the inter-AS work builds on have their own labs. Run them after a change
to labels, LDP, BGP labeled unicast or VPN code:

```sh
docker exec -w /src-N $lab bash lab/interas/regress.sh    # all of the following
bash lab/mpls/run.sh                    # single-AS LDP, VPNv4/VPNv6 (6VPE), FRR P and PE routers
go test -count=1 -run 'L2VPN|PW|VPLS' . # pseudowires and VPLS (fake dataplane, eBPF interpreter)
bash lab/wgmesh/verify.sh               # WireGuard mesh, VPN routes over the mesh
bash lab/verify.sh                      # main lab: VRF blue (VPNv4/VPNv6 against FRR)
```

Two mesh sites behind NAT, with their configuration only: `bash lab/test.sh wgmesh:relay`
([what it measures](#wireguard-mesh-lab)). The engines behind it have a bench of their own, about 8
minutes: `bash lab/test.sh wgmesh:punch`, or `bash lab/wgmesh/nat.sh [CASE...]` for some cases
(`eim sym symsym cone cones open double same short blocked switch vrf flood speed`). It ends with
a table: for each pair of NATs what should happen, what did, and the endpoint or the reason. A line
`FAIL NAT of a: want ...` means that the bench's NAT does not behave as named, so the result of
that pair says nothing. See [Sites behind NAT](wg-mesh-internals.md#sites-behind-nat).

[lab/l2vpn](../lab/l2vpn/README.md) (pseudowires and VPLS against a Cisco) is run by hand.

| Symptom in the lab | Meaning |
|---|---|
| `FAIL ... started` at the top of a scenario | the bgprouter of that router did not start: the configuration is rejected (a command the tree under test does not know) or the API socket is taken. The log is printed under the check |
| `want A/B, got ''` in a label stack check | no echo request crossed the captured link: traffic took another path or was dropped; the routes printed above it show which |
| `want A/B, got 'C/D'` | the packet carries a different stack than the kernel FIB of the pushing router says: a label was swapped wrongly or a stale label route was used |
| `stop leaves no MPLS or protocol routes` fails | a stopped bgprouter left kernel state behind: the stale routes are printed |
| `label table back to N entries` fails | a label was not released (orphan) or not allocated again after a withdrawal or restart |

## Multi-WAN and VRRP

Both labs need the lab image (`docker compose build gorouter`) and run in your private
Docker daemon: one privileged container with network namespaces, no compose project.

| Lab | Checks |
|---|---|
| `bash lab/mwan/verify.sh` | Two DHCP uplinks (ISPs are bgprouter DHCP servers), probes bound to each uplink, failover order, a long-lived connection and its mark, 3:1 weighted balancing, per-source hashing, an upstream failure with the link up, flushing, recovery, a link failure, IPv6, DHCPv6-PD from both ISPs (source routing past BCP 38 filters, deprecation of the failed uplink's LAN prefix on the host, recovery), a DHCP gateway change, clean removal. 89 checks, about 5 minutes |
| `bash lab/vrrp/verify.sh` | Two routers and a host, in the global table and again in VRF `blue`: election, master loss with gratuitous ARP, preempt delay, tracked uplink failure, live priority change, sync group fault, virtual MAC, removal |
| `bash lab/hsrp/verify.sh` | HSRP ([hsrp.md](hsrp.md#lab)): two routers and hosts on two LANs, globally and in VRF `blue`; versions 1 and 2, IPv4 and IPv6, virtual MACs, an access list on traffic to them, stop, crash and preemption with the lost packets counted, tracking, MD5, `follow`, live changes, removal |
| `bash lab/vrrp/v2-frr.sh` | VRRP version 2 against FRR's vrrpd: both as master and backup, preemption, planned and unexpected failover |
| `bash lab/ha/verify.sh` | Conntrack synchronisation ([ha.md](ha.md#lab)): two NAT/zone-firewall routers in a VRRP pair, long-lived TCP and UDP flows (lab/ha/flow.go) through a planned and an unexpected failover (`kill -9` and links down), same NAT binding, zones still drop unsolicited traffic, a flow started on the new master, the dead router's return and bulk transfer, split brain; global table and LAN in VRF `red`. Then configuration synchronisation ([ha.md](ha.md#configuration-synchronisation), lab/ha/config.sh): copy, connections undisturbed, confirmed commits, failover, conflict after a split, refused change, older peer, kills during a sync, wrong key; link in the global table and in a VRF. About 10 minutes; `bash lab/test.sh ha`, or `ha:config` for the second part |

Log lines:

| Line | Meaning |
|---|---|
| `multi-wan uplink down` (`uplink`, `reason`) | The uplink stopped carrying new connections: shut down, interface missing or down, no gateway or DHCP lease, or its track down |
| `multi-wan uplink up` | It is healthy again |
| `multi-wan: connections of a failed uplink flushed` | `flush-connections` deleted this many connections |
| `multi-wan: LAN prefixes of a failed uplink deprecated` at WARN (`uplink`, `prefix`) | The uplink delegated a prefix and went down: RAs now carry its LAN subnets with preferred lifetime 0 and a valid lifetime of at most 2 hours ([multi-wan.md](multi-wan.md#ipv6-prefix-delegation-on-several-uplinks)) |
| `multi-wan: LAN prefixes of an uplink preferred again` | The uplink is healthy again and its LAN prefixes are advertised with the delegated lifetimes |
| `multi-wan: kernel update` at WARN | A kernel step failed (nftables, ip rule, route); it is retried every second |
| `VRRP state` (`interface`, `group`, `family`, `vrf`, `state`, `was`, `master`, `priority`, `reason`) | A group changed state |
| `HSRP state` (`interface`, `group`, `family`, `vrf`, `state`, `was`, `active`, `priority`, `reason`) | An HSRP group changed state |
| `VRRP split brain: another master advertises while this router is master` at WARN (`other`) | One-way VRRP failure or a filter: both routers answer for the addresses; `VRRP split brain over` when it ends |
| `conntrack sync: committed the peer's connections` (`entries`, `created`, `updated`, `failed`, `ms`) | A takeover wrote the cache into the kernel; `some connections could not be committed` at WARN names the first errors |
| `conntrack sync: peer up`, `peer restarted`, `peer down` at WARN | The HA peer appeared, restarted (a bulk transfer follows) or went silent for three seconds |
| `conntrack sync: split brain: the peer is VRRP master too` at WARN | Both routers master for two seconds, seen over the sync link |
| `conntrack sync: backup: shortened the timeouts of this router's connections` | Mastership lost: its own connections expire after `purge-timeout` unless traffic refreshes them |
| `config sync: copied to the peer` (`sections`, `peer_revision`, `saved`), `config sync: took over the peer's configuration` (`from`, `user`, `sections`, `revision`) | The shared configuration of an HA pair was copied ([ha.md](ha.md#configuration-synchronisation)) |
| `config sync: needs attention` at WARN (`state`, `detail`) | A conflict, or the peer refused a change: nothing is copied for these sections until it is solved |
| `config sync: a change from the peer was refused` at ERROR | The receiver's side of a refusal; its configuration is unchanged |
| `config sync: a connection from the peer address failed to authenticate` at WARN | The routers have different `config sync key`s (logged once a minute) |

## Troubleshooting

For reachability, the forwarding decision, open ports, packet capture, debugging and the
support archive see [diagnostics.md](diagnostics.md): `ping`/`traceroute`/`mtr`/`test tcp`
run in the daemon and take `vrf NAME`, `show ip cef [vrf V] ADDR detail` shows the
kernel's decision next to the RIB's, `monitor capture` captures to a pcap file, and
`show tech-support archive` collects everything support needs (secrets removed) into one
file. A capture costs CPU on a busy interface (every packet is filtered in the daemon);
debug output goes to the logging buffer (`show logging`), not the console.

| Symptom | Check |
|---|---|
| After a VRF was removed or the VRFs were reordered, the hosts of other VRFs have no internet through NAT, or `set vrf` leads to the wrong VRF, until the router restarts | A fault of versions up to 0.3.0 for VRFs without `table N`: compare `ip rule show pref 990` and `nft list table ip bgprouter_nat` (`ct ... zone`) with the tables of `ip -d link show type vrf`. On such a version restart the daemon, or type `table N` in every VRF. Later versions keep a VRF's number ([vrf-vpn.md](vrf-vpn.md#table-numbers)); there the three must always agree |
| Web logins or SSH CLI sessions refused after `aaa new-model`; `show aaa servers` shows timeouts or `last error` | Servers unreachable (VRF, source interface, the server does not know the router), a wrong key, or a RADIUS server that sends no Message-Authenticator (BlastRADIUS: upgrade it). Lists ending in `local` fall back only when no server answers. See [aaa.md](aaa.md#troubleshooting). |
| Every CLI line prints `% Command authorization failed.`, or everyone is locked out | Log in as root on the console: root is never subject to AAA. Then end the list with `none` or `local`, or `clear aaa local user lockout all`. Log lines: `aaa: command authorization failed`, `aaa: local user locked out`, `aaa: accounting record lost`. |
| A static route of one VRF is missing in another that imports its route target | `show vrf leaks` counts `static routes of A are not leaked to B`. Add `redistribute static` to `address-family ipv4 vrf A`, or `export static` to `vrf definition A`. See [vrf-vpn.md](vrf-vpn.md#local-route-leaking). |
| The log says `no IPv6 address for the next hop of IPv6 routes` | The session exchanges IPv6 routes, but the interface with our end of it has no global IPv6 address, and the neighbor is not on that link, where the link-local address would do. Give that interface (often the loopback of `update-source`) an IPv6 address, or set `neighbor X next-hop-ipv6`. |
| An FRR neighbor between loopbacks shows our IPv6 routes as rejected, with a next hop `fe80::...` | Releases up to 0.12.0 sent the link-local address of the loopback along. Upgrade; until then `set ipv6 next-hop global X` in the outbound route-map. See [routing.md](routing.md#neighbor-options). |
| SSH does not answer on an `ip ssh listen-address` | `show ip ssh` names the ones that no interface has; those are left out. Each is used in the table (VRF) of the interface that has it, and joined as soon as it appears. Releases up to 0.12.0 listened in the global table only unless `ip ssh server vrf` was set, and sshd did not start at all when one of several addresses was missing. |
| SSH stops answering after `ip ssh server vrf V` | sshd listens only on VRF V's interfaces now. Add `ip ssh server vrf default` to keep the global table. |
| A service (SSH, DNS, NTP, web, SNMP, TFTP) does not answer in one VRF | Its show command (`show ip ssh`, `show dns`, `show ntp status`, `show ip http server status`, `show snmp`, `show tftp-server`) lists the VRFs it answers in. `waiting: no such VRF`: the name is misspelled or the VRF is not configured. If the VRF is not listed, add the `... vrf NAME` line; `nft list table inet bgprouter_svcvrf` counts what was dropped for that reason. See [system.md](system.md#services-in-vrfs). |
| Internal names resolve to public answers for clients of a VRF; the log says `a name of a split DNS view was asked from another vrf`, `show dns` counts `view vrf mismatch` | The split-DNS entry serves the clients of its view's own VRF only. Add `restrict source vrf NAME` (or `any`) to the entry, or define the view in the clients' VRF. See [dns.md](dns.md#split-dns-views-ios-xe). |
| `ping` prints `% accepted on the router's local API socket only` | Diagnostics run only from the router's CLI, not over the web listener. |
| After `no vrf forwarding` or a rollback, connected routes stay in the VRF's table, the global table has no route to a next hop, `ip link show IF` says `master NAME` | Releases up to 0.3.0 never took an interface out of a VRF in the kernel. Upgrade; until then `ip link set IF nomaster` and enter the addresses again. Later releases repair it with the next configuration change; `cannot take the interface out of the VRF` in the log gives the kernel's reason if not. |
| An address stopped answering, or a BGP session stays down, after `shutdown` of a loopback or another interface | A shut interface's addresses do not answer ([interfaces.md](interfaces.md#administrative-state)): `no shutdown`, or use another `update-source`. |
| No router advertisements on a port, `show ipv6 interface` shows no link-local address | The link is down or has no carrier, or `disable_ipv6` is set. With `addr_gen_mode` none the router adds an address within 5 s. |
| `ping vrf X` fails while the host answers from the VRF's neighbors | `show ip cef vrf X DEST detail`, then `show firewall explain`; with `source`, the address must be in that VRF. |
| BGP routes from a neighbor with `addpath-tx-all-paths` (or several equal eBGP neighbors) flap between next hops, `show ip bgp PREFIX` shows the best path changing with `(Older Path)` | Fixed in this release: a path re-sent unchanged no longer restarts its age, and equal paths from one neighbor are decided by `(Path ID)`. On an older release, `bgp bestpath compare-routerid` avoids the age rule. If it still flaps, the neighbor really changes the path: compare two `show ip bgp PREFIX` outputs (attributes, `Last update`). See [routing.md](routing.md#add-path). |
| FRR shows the session's last reset as `No AFI/SAFI activated for peer`, and the session keeps coming back | Not the reason: FRR shows it whenever bgprouter opened the connection. Read `session down` in bgprouter's log (`err` names a hold timer, a notification or a closed connection), and for sessions between loopbacks check the route to the peer's address and BFD. See [Replacing an FRR router](#replacing-an-frr-router). |
| A VPN neighbor does not have a route of a VRF, although `show bgp vpnv4 unicast all` lists it here | `show bgp vpnv4 unicast all neighbors X advertised-routes`. Listed: it was sent, with the route targets shown, and the neighbor dropped it. PE routers (IOS XE, FRR with `no bgp retain route-target all`, bgprouter) keep only VPN routes whose route targets one of their VRFs imports, and ask for the routes again (route refresh) when their own import list changes, not when yours does: compare the `RT:` values with the neighbor's `route-target import`. Not listed: the session has no `vpnv4`/`vpnv6` family, an outbound filter denies it, the VRF has no `route-target export`, or the neighbor negotiated `rtfilter` and did not ask for the route target. |
| An FRR VTEP's bgpd restarts again and again after a server on an Ethernet segment gets host routes, or a host that moved to the FRR VTEP is still sent to the old one | Faults of FRR 10.2.1: `no use-es-l3nhg` and `no bgp deterministic-med` on the FRR router, see [evpn-irb.md](evpn-irb.md#with-frr-1021-vteps). |
| VPN routes from a neighbor are missing (`show bgp vpnv4 unicast all` empty) but the session is up | The route-target filter drops VPN routes no VRF imports. On an ASBR or a router without VRFs: `no bgp default route-target filter`. |
| `show mpls forwarding-table` says the kernel forwards no MPLS, or BGP entries are `not installed` | The kernel lacks `mpls_router` (the Docker lab), or the next hop has no path (`no path to next hop`): check the route to it and its transport label. Log line: `VPN routes are not installed: ...` |
| Labelled packets from a BGP neighbor are dropped | `show mpls interfaces`: the BGP column must say Yes on the incoming interface. A multihop neighbor needs `mpls bgp forwarding` on that interface. |
| A traffic engineering tunnel is down | `show mpls traffic-eng tunnels TunnelN`: `Reason`. No topology: `mpls traffic-eng area` or `level` is missing under the IGP, on any router of the path. No path: the bandwidth (`ip rsvp bandwidth` on every link), the affinity (links with flags need one), or the destination is not the tail's TE router ID (`show mpls traffic-eng topology`). |
| A tunnel's path is found but signalling never completes | `show ip rsvp counters` on every hop: Path messages must arrive (IP protocol 46 with the router alert option; some switches and clouds drop packets with IP options) and Resv come back. `debug ip rsvp` shows each message. |
| A traffic engineering tunnel is up and carries no traffic | It needs `autoroute announce` or a static route. A route behind the tail that carries labels needs a targeted LDP session ([mpls-te.md](mpls-te.md#what-takes-a-tunnel)). Interface counters of `TunnelN` are always 0. |
| `... has no effect on a traffic engineering tunnel` (`proto=te`) | An access group, service policy or `tcp adjust-mss` on `TunnelN`: no packet passes that device. Configure it on the physical interfaces. |
| Segment routing is configured and `show segment-routing mpls state` says `WAITING` | Something holds labels of the global or local block; the command and the log (`proto=sr`) name it. Choose another `global-block`, set `mpls label range` outside it, or restart the router: segment routing takes its block first at boot. |
| A prefix has no SID although its router is configured for one | `show isis segment-routing`, `show ip ospf segment-routing` or `show ipv6 ospf segment-routing` on both: `segment-routing mpls` is needed globally and under the IGP, the prefix on an interface of the IGP, wide metrics in IS-IS. `show segment-routing mpls state` lists conflicts and indexes outside the block. |
| A labeled unicast route has a dynamic label although it should have one of the global block | `show ip bgp PREFIX`. No `sr-label index`: the neighbor sent none, or it is outside of the domain (`show ip bgp neighbors X`: `Prefix SIDs of this neighbor are ignored`; eBGP needs `neighbor X prefix-sid`). `Label index not used`: the reason follows. `segment-routing mpls` is needed globally and in BGP's address family ([segment-routing.md](segment-routing.md#bgp-prefix-sids)) |
| `prefix SID not used, the prefix gets a dynamic label` (`proto=bgp`) | `reason` says what: the index is outside of the global block, another BGP prefix has it too, or many have (all of them then have dynamic labels), or an IGP uses it. Traffic goes on. Correct the index at the router that originates the prefix; the label then returns by itself. The same conflict is logged once an hour at most |
| `prefix SIDs from a neighbor outside of the segment routing domain are ignored` | An eBGP neighbor sends label indexes. Expected at the border of the network; inside of it, add `neighbor X prefix-sid` in the address family |
| OSPFv3 neighbors are Full and there are no routes | One side uses `extended-lsa only` (Holo: `extended-lsa-support`) and the other does not: `show ospfv3 database` lists `E-` types from one and the others from the other. All routers must agree ([segment-routing.md](segment-routing.md#ospfv3)). |
| `show isis flex-algo`, `show ip ospf flex-algo` or `show ipv6 ospf flex-algo` says `Disabled: Yes` | The reason is in parentheses. No definition: `advertise-definition` is missing on all reachable routers. Not supported: the definition with the highest priority has a metric or rule this router does not know; change it, or advertise another one with a higher priority. |
| A prefix has no label in a flexible algorithm, but has the ordinary one | `show isis topology flex-algo N`: is its router there? Every router on the path needs `flex-algo N`, and with `metric-type delay` or `te` every link needs a value in both directions. The router needs a SID of the algorithm (`address-family ipv4 algorithm N`). With `prefix-metric` a prefix of another area needs a border router that advertises the algorithm's metric. |
| In OSPFv3 an external prefix has no path in a flexible algorithm, but its router is in `show ipv6 ospf topology flex-algo N` | It has a forwarding address (`show ipv6 ospf database detail`, always so from an NSSA) that is on a LAN. Give the AS boundary router a loopback in the area. With `prefix-metric` and a router in another area, every border router on the way needs `flex-algo N`. See [segment-routing.md](segment-routing.md#flexible-algorithms-in-ospfv3) |
| A route with a colour does not take its policy | `show segment-routing traffic-eng policy`: down with a reason, or no policy with this colour **and** the route's next hop as end point (`show ip bgp PREFIX`: `Color:N` and the next hop; `next-hop-self` on the way changes it). IPv6 without a VPN label does not take a policy with an IPv4 end point |
| A policy is up and its traffic is lost | A label behind the first one is wrong or gone: only the first segment is checked. Compare the list with `show segment-routing mpls connected-prefix-sid-map ipv4`; adjacency SIDs given as labels change with a restart, name the link with `mpls adjacency` |
| A policy from BGP is in `show bgp ipv4 sr-policy` and not in use | `For this router: no`: the controller must send a route target `ROUTER-ID:0`, or `NO_ADVERTISE` and no route target. With `yes`, the policy's candidate path has a reason |
| Routes use LDP's label although a SID exists | Expected: LDP goes first, as on IOS. Set `sr-label-preferred` ([segment-routing.md](segment-routing.md#sr-ldp-and-bgp-labels-for-one-prefix)). |
| With LDP next to segment routing, some VPN flows are lost and others pass | A neighbor announces implicit null by LDP for a router it is not (`show mpls ldp bindings`: `imp-null`), because LDP is missing on its next link. Run LDP on the whole path, or set `sr-label-preferred` ([segment-routing.md](segment-routing.md#configuration)). |
| An option B neighbor's traffic is dropped at the ASBR | `show bgp vpnv4 unicast all labels`: routes passed on with next hop self need an In label, and `show mpls forwarding-table` the matching swap entry. |
| A capture stays at 0 packets | Direction or filter family wrong, or the flow is offloaded (flowtable, XDP), which bypasses packet sockets. |
| Small packets pass over SRv6, large ones or whole TCP transfers do not | The MTU: compare `MTU of the packets inside` in `show segment-routing srv6 manager` with what the customers send. Senders are told, so look for a filter on ICMP in front of them. Toward FRR or another router with the kernel's own encapsulation, the way back needs 64 bytes instead of 40, and that router does not say so. See [srv6.md](srv6.md#mtu) |
| VPN routes over SRv6 are missing in the VRF's table | `show segment-routing srv6 manager` says whether packets can be encapsulated and lists problems; the log line `their SID cannot be reached` has the reason: no route but a default one, or a route that leaves the SR domain (`segment-routing srv6` is missing on a core interface). See [srv6.md](srv6.md#when-a-vpn-route-is-not-installed) |
| A policy over SRv6 is up, but unicast routes with its colour take the ordinary path, or it has no binding SID | `show segment-routing traffic-eng policy` says that the last segment does not decapsulate. Unicast packets and those to a binding SID need a list that ends in an End.DT4, DT6, DT46 or an End with USD; End SIDs of Linux routers have none. VPN routes need nothing of the kind. See [segment-routing.md](segment-routing.md#policies-over-srv6) |
| Traffic in a policy over SRv6 is lost on the way | `Packets` and `dropped` of the policy count what this router sent. Each router of the list must have its SID (`show segment-routing srv6 sid` counts there) and take packets from the domain on the interface they arrive on; a Linux router also needs `rp_filter` 0 on the VRF device. A list with `no topology-check` stays up when a SID behind the first one is gone |
| A locator with `algorithm N` has no route on other routers, or a VRF with it is cut off | `show segment-routing srv6 manager` on its router says whether the locator is announced; `show isis rib flex-algo N` (`show ipv6 ospf rib flex-algo N`) elsewhere shows it and why it has no route, `show isis topology flex-algo N` who is reached. Every router on the way needs `flex-algo N` and `segment-routing srv6`; there is no fallback to the shortest path. See [srv6.md](srv6.md#flexible-algorithms) |
| An EVPN instance over SRv6 is up, but a PE is missing or gets no frames | `show l2vpn evpn evi N detail`: no PE at all means that `encapsulation-type srv6` is missing for the neighbor in `address-family l2vpn evpn`, or the route targets differ; a reason beside the PE is about the way to its SID. If only large frames are lost, the core MTU is below 1554. Spanning tree and CDP frames never cross. See [evpn-mpls.md](evpn-mpls.md#evpn-over-srv6) |
| Traffic to a SID is lost at one router | `nft list table inet bgprouter_srv6` counts what the border drops: `from-outside` rises when the packets arrive on an interface without `segment-routing srv6` |
| MPLS forwarding table empty with only eBGP and LDP (no IGP) | Expected: LDP binds connected, static and IGP routes, never iBGP or eBGP routes (as IOS XE and FRR), so across an AS boundary it has little to bind. `show mpls ldp bindings P/L` gives the reason per prefix (`BGP route: not eligible`). Carry inter-AS labels in BGP instead: labeled unicast (`neighbor X send-label`, Option C) or VPNv4/VPNv6 (Option B); see [interas.md](interas.md). The LDP session itself needs only IP reachability of the neighbor's transport address: `show mpls ldp neighbor` shows the route used (`Transport address route`). |
| `show mpls forwarding-table` shows `No Label` | The prefix has a local label but the next hop gave no binding for it (it runs no LDP on that link, has no route to the prefix, or the session is down). Labelled packets are popped and forwarded as IP, as on IOS. Check `show mpls ldp bindings P/L` and the neighbor's session. |

Monitoring ([monitoring.md](monitoring.md)): the SNMP agent (UDP 161, unit `snmp`), flow
export (unit `flow`: table `inet bgprouter_flow`, conntrack labels, `nf_conntrack_acct`
turned on while it runs) and `/metrics` (`ip http metrics`). The log says `flow export
started` and warns when accounting cannot be enabled or the engine's boot counter cannot be
saved (`/var/lib/bgprouter/snmp-engine`).

| Symptom | Check |
|---|---|
| `snmpwalk` times out | `show snmp`: no packets input means routing, `snmp-server vrf` or the firewall (port 161 is not opened on `ip nat outside` interfaces); `Unknown community name` rising means a wrong community or a source the community's access list refuses (the agent stays silent then). |
| SNMPv3 gets `usmStatsWrongDigests` or `usmStatsUnknownUserNames` | Wrong password or user; the counters in `show snmp` rise with each attempt. `unsupported security levels`: the request asked for privacy from a user without a priv password. `authorizationError`: the user's group needs a higher level. |
| A walk returns nothing, or ends early | The view: `show snmp group` or `show snmp community`, then `show snmp view`. A view named there but not configured shows nothing. In a context, `show snmp context` tells the VRF. |
| `snmpset` fails | `noAccess`: a read-only community, no `write` view, or the object is outside it. `notWritable`: only contact, name, location, `ifAdminStatus` and `ifAlias` can be set. `resourceUnavailable`: the configuration is locked or a confirmed commit is on trial (`show configuration lock`). `inconsistentValue`: the configuration refuses it; the log says why (`snmp: set refused`). |
| A change nobody made | `show archive`: source `snmp`, the user, and the manager's address in the comment. |
| SNMPv3 traps are dropped by the receiver | The router is the authoritative engine: the receiver needs `createUser -e ENGINEID` with `show snmp engineID`. A changed `snmp-server engineID` changes the keys. |
| No traps | `show snmp`: no receivers, or `traps failed` with the last error (routing, `trap-source` without an address of the receiver's family). Is the notification enabled (`snmp-server enable traps ...`)? BGP traps are for IPv4 sessions of the default instance only. |
| `show flow exporter` counts no packets | `show flow monitor`: `connections followed` 0 means no connection crossed a monitored interface since it was attached (older ones are not labelled), or traffic is not conntracked (VPP-forwarded, `notrack`). `send errors` with the last error: the collector's route or VRF. |
| Flow records carry 0 bytes and packets | `show flow monitor` says `conntrack accounting OFF`: the router could not write `net.netfilter.nf_conntrack_acct` (a container with a read-only `/proc/sys`; set it with `--sysctl`). |
| Flow records arrive late | A record goes out when conntrack forgets the connection (TCP TIME_WAIT 120 s, UDP 30-180 s) or at the active timeout (`cache timeout active`). |
| `/metrics` answers 404 or 401 | 404: `ip http metrics` is not configured. 401: the scrape needs `basic_auth` with a web user (privilege 1 is enough). 403: `ip http access-class`. |

| Symptom | Where to look |
|---|---|
| `show policy-map interface` says `% queues not in place` | The reason follows. `Specified qdisc kind is unknown`: the kernel lacks the module (`sch_cake` for `fair-queue cake`, `sch_htb`, `sch_red`). `Cannot find device`: the interface does not exist yet; the keeper retries every 10 s. `the speed of IF is unknown`: percentages at the top of the policy on a virtual device; use `shape average` in bit/s. |
| An input policy says `% all received packets wait in the queue of class-default` | The kernel lacks nftables' `fwd` (`modprobe nft_fwd_netdev`; the VM image has it). The total rate, `police` and `set` work; the classes share one queue ([qos.md](qos.md#shaping-received-traffic)). On a port with access control there are no queues at all then (`% queues not in place`). The router tries again every 10 seconds. |
| An input policy says `% the queues of an input policy cannot tell applications` | `match protocol APPLICATION` has no queue on input: match on DSCP or an access list there, or shape on the output of the LAN interface. |
| Shaping is applied but latency under load stays high | The shaper must be below the real bottleneck (shape to about 90-95% of the line rate), and the class needs `fair-queue` (or a short `queue-limit`); a plain class-default is a long FIFO. Download bufferbloat needs a shaper in an input policy of the uplink, or on the LAN interface's output. |
| An OSPF or OSPFv3 interface stays in `Waiting`, its neighbors in `2-Way` | It listens for a designated router for the dead interval (40 seconds by default) before it holds an election. Normal on a LAN whose routers all started together; on a link with two routers use the network type `point-to-point`, see [routing.md](routing.md). |
| A new BGP or OSPF neighbor does not come up after `control-plane` got a policy | Only sessions that are up are accepted before the policy. `show policy-map control-plane`: a class that drops the connection attempts or hellos counts them as exceeded. Give the routing protocols a class of their own ([qos.md](qos.md#control-plane-policing)). |
| The router's own downloads or DNS are slow with a control plane policy | Their answers are addressed to the router and take `class-default`: raise its rate or give them a class. |
| A QoS class counts no packets | `show policy-map interface IF`: the classified counters come from `nft list table inet bgprouter_qos`. Classes are tried in order, so an earlier class (or `match any`) can take the packets; DSCP set by an input policy is seen by the output policy's classification. |
| A policed class bursts above its CIR after being idle | nftables' byte limiter allows one second at the CIR plus `bc` at once; the long-term rate is the CIR ([qos.md](qos.md#limits-and-differences-from-ios)). |
| A tunnel is `missing` in `show tunnel`, or the router logs `GRE: ip link add ...` | The kernel refused the device. `File exists`: another tunnel of the same kind has the same endpoints (and key), or a device of that name exists without the alias `bgprouter:gre`. `Unknown device type`: the kernel lacks the module (`ip6_gre`, `ipip`, `sit`, `ip6_tunnel`). |
| `show tunnel` says `line protocol down:` for a `nat64 clat`, `ds-lite`, `map-e`, `nat64 map-t` or `ipv6ip 6rd` interface | The reason follows: no NAT64 prefix, delegated prefix, AFTR, mapping rule or DHCP option is known yet. For 6rd see [tunnels.md](tunnels.md#6rd). [ipv4-over-ipv6.md](ipv4-over-ipv6.md#watching-it-work) has what to do for each. |
| A tunnel is up but nothing comes back | Tunnels have no keepalive: `up` only says the device exists. Check that the peer has the endpoints reversed and the same mode and key; with `input-policy drop`, the router opens the mode's protocol (47, 4 or 41) from the destination only. A 6in4 tunnel broker needs the router's public address as `tunnel source`; behind NAT it does not work. |
| Large TCP transfers stall through a tunnel | Path MTU: add `ip tcp adjust-mss` / `ipv6 tcp adjust-mss` on the tunnel (tunnel MTU minus 40 or 60). `show tunnel` shows whether SYNs are being clamped. `no tunnel path-mtu-discovery` lets IPv4 outer packets fragment instead. |
| PTP: the clock is not set, stays in `MEASURING`, or says that the master is too far away | `show ptp clock running` names the reason: `clock protocol ptp` is missing, NTP has another opinion, or the master jumped by more than 128 ms (`ptp clock step` accepts it once). See [ptp.md](ptp.md#troubleshooting) |
| `clock: PTP no longer sets the system clock` (WARN) | There has been no master for the `persist` time, or PTP was removed. NTP sets the clock again. `clock: PTP sets the system clock from now on` is the opposite |
| `show clock` starts with `*` though `ntp server` is configured | No server is usable. `show ntp associations detail` gives each server's last error: no reply (routing, VRF, firewall on the server's side), `authentication failed` (key or `ntp trusted-key`), `kiss code DENY` (the server refuses us; asked again after an hour), `server is not synchronised`. `show ntp status` shows `clock error` when the kernel refused the change (a container without `CAP_SYS_TIME`). |
| The log says `offset ... is over the 1000 s limit: not followed` | The clock is far off after it was synchronised once; NTP will not jump that far on its own. Set it with `clock set`, or restart the router to let NTP step it at the first synchronisation. |
| A syslog server receives nothing | `show logging` lists each host with sent, dropped and error counters and the last error. UDP errors are rare (no route, or no `vrf`); for TCP, `not connected` with a refusal means nothing listens there. Check `logging trap` is not stricter than the messages you expect. |
| SSH or the web UI refuses a client after `access-class` | Denied sources are dropped in nftables before the service sees them: `nft list table inet bgprouter_mgmt` shows the rules and counters. The web UI also answers `403 access from this address is not permitted`. Loopback is always allowed. |
| A web or SSH user cannot change anything | Its privilege is below 15 (`username NAME privilege 1`, `username NAME ssh privilege 1`): changes fail with `403 privilege level 15 is required to change the router`, and the CLI prompt ends in `>`. |
| `reload in` answers `reload needs the VM or installed image` | Scheduled reloads reboot the machine; in a container there is nothing to reboot. |
| `hostname not set in the system` in the log | The kernel refused `sethostname` (a container without `CAP_SYS_ADMIN`). The router's own name is still used in its output and logs. |
| Traffic between two zones is dropped though nothing denies it | Between zones, only a zone-pair's policy allows traffic, and an interface in a zone cannot talk to an interface in no zone. `show firewall explain in IF out IF ...` names the step; `show zone security` lists the members. |
| An outside host cannot reach a routed (non-NAT) server behind an `ip nat inside` zone member, though the zone-pair permits it | With zones, IPv4 from `ip nat outside` to `ip nat inside` passes only when a port forward translated it (`nft list chain inet bgprouter zbf_fwd`, comment `nat outside to inside without destination NAT`). Put routed servers on an interface without `ip nat inside`. See [firewall.md](firewall.md#zone-based-firewall). |
| Traffic to a neighbor or the provider leaves through the wrong port after a second interface got an address in the same subnet | One interface carries a subnet that several have: a port before a loopback, then the lowest name; `show ip route connected` tells which. Name the interface in the static route, or bridge the ports. See [routing.md](routing.md#one-subnet-on-two-interfaces). |
| Hosts in a VRF cannot reach the internet any more (after an upgrade) | A VRF table now ends in `unreachable default` (metric 4278198272): it no longer falls through to the main table. Give the VRF its own default route, for example `ip route vrf NAME 0.0.0.0 0.0.0.0 eth0 GW nexthop-vrf default`. `ip route show vrf NAME` shows both. See [vrf-vpn.md](vrf-vpn.md#what-a-vrf-is-here). |
| An `ip access-group` or `mac access-group` on a switch port does not filter | It applies to frames entering that port only, in `nft list table bridge bgprouter` (chains `paclN`, `maclN`); `show access-lists` counts them. A trunk port or an outbound group is refused. If the ruleset fails with an error about the bridge family, the kernel lacks `nf_tables_bridge`. Port lists are stateless: replies need a permit on the other port's list. ARP is a non-IP frame: with a MAC list bound, permit `0x806 0x0` or IPv4 neighbours stop resolving. |
| Clients behind a `synproxy` entry time out or connections hang after the handshake | `nft list chain inet bgprouter forward` (or `input`) shows the `synproxy` rule and its counter; a zero counter means the SYN never got there (another entry permitted it first, or the list is not bound inbound). `cat /proc/sys/net/netfilter/nf_conntrack_tcp_loose` must be 0 while the proxy is configured. If the server's MSS or window scale is smaller than the `mss`/`wscale` the router offered, lower them on the entry. The log line "firewall: the kernel refused the SYN proxy" and "SYN proxy not active" in `show access-lists` mean the kernel lacks `nft_synproxy`: the entries permit without the proxy. Connections that existed before `nf_conntrack_tcp_loose` became 0 and were not tracked are not picked up again. |
| A client is refused though an entry with `rate-limit` or `connection-limit` permits it | Over its limit the packet falls through to the next entries, usually the implicit deny. `show access-lists` counts only the packets within the limit; `nft list set inet bgprouter cls4_LIST_SEQ` (or `rls4_`) shows each source's state. `show firewall explain ... over-limit` names where an over-limit packet ends. |
| `nat66 prefix ... checksum-neutral` translates nothing | `show ip nat statistics` counts packets per direction for the statement. The log says `nptv6: translator attached` per `nat66 outside` interface, or `interface not present yet`. `tc filter show dev IF ingress` (and `egress`) must list `bgprouter_npt` at pref 20048. Outbound, the inside host's address must be in the inside prefix; inbound, the upstream must route the outside prefix to the router. |
| UDP broadcasts are not forwarded to the helpers | `show ip forward-protocol`: the port must be listed (`ip forward-protocol udp PORT`; nothing but DHCP is forwarded by default) and the interface must have `ip helper-address`. "Not running" names the socket error. `received` stays 0: the datagram was not a broadcast (a unicast to the router is not forwarded) or the client is on another interface. `errors` grow: no route to the helper in its table. `dropped-loop` counts the router's own re-broadcasts, which is normal when two segments name each other. |
| A `sysctl` setting does not take, or is rejected | `show sysctl` shows the kernel's current value and the error (absent parameter, read-only `/proc/sys` in a container). "managed by the router" names the command that owns the parameter: use it instead. A per-interface parameter on a device created after the change (dialer, recreated tunnel) starts from `net.ipv4.conf.default`: configure the `default` one too. After removal, the original comes from `/run/bgprouter/api.sock.sysctl-saved.json` (next to the `api socket`, so each daemon on a host keeps its own); a damaged file is logged and the parameter keeps its value. |
| A TFTP client times out | `show tftp-server`: "not running" names the error (another TFTP server holds port 69). A WAN client is refused by the input policy by design. A client behind NAT, or one that insists on replies from port 69, cannot follow the per-transfer port (RFC 1350). Counts of `failed` growing: the client stops acknowledging; try a smaller `blksize`. `denied` growing: the access list refuses it. `not found`: the name asked for is not published (aliases replace the other names) or the file is unreadable (`tftp: cannot read a published file` in the log). |
| A host is not blocked although an `add-to-group` entry matched it | `show object-group NAME` lists the learned addresses; the group must be `object-group dynamic` and the blocking entry must come before the permit that lets the host through. Learned addresses are lost on a router restart (not on a configuration change). A full set (65535 addresses) takes no more. `nft list set inet bgprouter og4_NAME` shows the kernel's view. |
| Traffic stopped being translated, or the firewall drops replies, after `ip conntrack exclude` | Untracked packets are never translated and are never replies: `show conntrack exclude` shows which entry matched them. Narrow the list or permit both directions explicitly. |
| An `fqdn` member of an object group matches nothing | `show object-group` shows `(not resolved yet)` or `(lookup failed: ...)`: the router cannot resolve the name. With `ip dns server` it asks its own forwarder (check `show ip dns statistics`), otherwise `/etc/resolv.conf`. The log has `fqdn lookup failed; keeping the previous addresses`. `nft list set inet bgprouter og4_NAME` shows what the kernel matches. |
| An address list is `never loaded` | `show address-list NAME` has the last error. `cannot resolve`: the router's own DNS, in the list's `vrf`. A certificate error: the server's CA is not one of the system's, use `trustpoint`. `HTTP 401`/`403`: `authentication`. `... are no entries`: set `format`. Until a list arrives it matches nothing: a deny denies nobody, a permit permits nobody. |
| An address list is `stale` | The last good list stays in use, however old. `refused: only N entries instead of M` (or `the list is empty`): look at the document; if it is right, `address-list refresh NAME force` takes it. The log says `address list: fetch failed` once per kind of failure. |
| A host is blocked and you do not know why | `show address-list lookup ADDRESS` names the list and the range. Leave it out with `exclude PREFIX`, or permit it in an entry before the deny. |
| `the list holds addresses of this router` or `private or special addresses` in the log | The feed would block your own networks if a deny uses it: add `exclude connected` and `exclude private`. |
| A site does not work with DNS blocklists | `show ip dns blocklist lookup NAME` names the list and the entry. If it says `in no blocklist`, the name may be an alias of a listed one: look up the names in the answer to `dig @127.0.0.1 NAME` on the router. Add the name to a list of `allow`; `dns blocklist pause 5` shows whether the lists are the cause. |
| A DNS blocklist blocks nothing | `show ip dns blocklist`: `never loaded` blocks nothing (`show ip dns blocklist NAME` has the reason), and `Used by` must name a filter. `show ip dns filter`: a pause, a filter with a lower `order` that takes these clients, or no queries at all because the clients ask another DNS server. A name in a `hosts` list does not cover the names below it (`match subdomains`). |
| A DNS blocklist is refused with `are no entries` | The document is an error page or in a format the router does not read (dnsmasq, Unbound, RPZ), or `format` does not fit. The first such line is in the message. |
| `address list: cannot save a copy` | `/var/lib/bgprouter/lists` is not writable or the disk is full: the list is in use, but a restart would begin without it. |
| `address list: the nftables sets were not updated` | The kernel refused the change (`err`), usually for lack of memory. The previous members filter on; the router tries again every minute and logs `written after an earlier failure`. |
| `nft list ruleset` hangs or uses much memory | The sets of address lists print every element. Use `nft -t list ruleset`; `show firewall` does. |
| `fqdn addresses changed` in the log | A refresh brought other addresses; the sets were rewritten in place. Frequent changes come from round-robin DNS with short TTLs. |
| Active FTP (or SIP, PPTP) through NAT fails: the control connection works, the data connection does not | Configure the helper: `ip nat service ftp` (off by default). `show conntrack helpers` must count the control connection and, while a transfer starts, list an expectation. A firewall load error naming `ct helper` means the kernel lacks the helper module. If the `NAT` column says `no (nf_nat_ftp not loaded)` (log: `conntrack helper: the kernel cannot rewrite addresses`), load the module (`modprobe nf_nat_ftp`) or use passive FTP. |
| The log says `firewall rule never decides` | An access-list entry or zone class is covered by an earlier one (`kind=shadowed`: other action, probably a misordered list; `redundant`: same action). `show firewall shadowed` lists them; move or delete the rule. The firewall still loads. |
| The console or the persistent log says `log lines lost, the output was blocked` | The serial console was stopped (flow control, Ctrl-S) or the disk took too long. `lines` is how many are missing there; `show logging` and the syslog servers have them. If it comes often: `logging console LEVEL` with fewer lines, or look for errors of the disk in `dmesg`. |
| Access-list log lines stop or come in bursts | `ip access-list logging interval MS` allows one line per entry per interval: the rest are counted but not logged. |
| A guest network with `ip nat inside` reaches the web UI | Without zones, `ip nat inside` makes the interface trusted. Put it in a zone with a zone-pair to `self` ([firewall.md](firewall.md#nat-inside-trust-and-zones)). |
| A running connection stopped after a firewall change | Intended: packets of established connections in the original direction are checked against the new policy. Add a permit for it. |
| `show access-lists` shows no counts | Counters exist only where the list is applied with `ip access-group` or `ipv6 traffic-filter`; a list used by a zone-pair class counts in `show policy-map type inspect zone-pair`. With XDP acceleration, drops XDP made are in `show firewall acceleration statistics`. |
| Spoofed packets get through `ip verify unicast` | With a default route, every source has a route back, so `any` passes everything and `rx` passes everything arriving on the default route's interface. `nft list chain inet bgprouter rpf` shows the counters. |
| The router refuses `ip verify unicast source reachable-via rx` | `allow-default` is required on this router: add it. |
| `firewall: nft: ... No such file or directory` at a reload | A rule names an object-group set the ruleset did not declare. This is a bug; the old ruleset stays in force. Report it with the configuration. |
| A track object stays down; `show track N` names an `ip sla` operation whose return code is `Unknown` | The operation is not scheduled: add `ip sla schedule N life forever start-time now` (the IOS default is `start-time pending`). See [policy-routing.md](policy-routing.md#troubleshooting). |
| `ip sla threshold occurred` (WARN, with `react`, `value` and the thresholds) | A [reaction](policy-routing.md#reactions) of an `ip sla` operation occurred; `ip sla threshold cleared` ends it. `show ip sla reaction-configuration` shows the state, `show ip sla statistics N details` the measurement. |
| `cli: enable failed, wrong password` (WARN, with `user`, `from` and what was asked for) | Somebody gave a wrong password to `enable` or `enable view`. After three failures each further one doubles the wait, up to five minutes ([roles.md](roles.md#security)). `cli: enable` is a success |
| `macro apply` says `needs a value for $X` or `does not use $X` | The keyword is missing or misspelled (case matters); `show parser macro name NAME` shows them. Nothing was entered |
| Lines typed in `configure terminal` do nothing, and the prompt is `(config-macro)#` | They are going into a macro: type `@` ([macros.md](macros.md)) |
| A user in a parser view gets `% Invalid input` for a command that exists | The view does not have it. As root, `show parser view all` prints the lines and those that match no command. `include show ip route` does not cover `show ip route summary`: use `include all`. Configuration needs `commands exec include configure terminal` too |
| A login is refused although the password is right, and the log names a view | The AAA server sent `cli-view-name` with a view that this router does not have |
| Nobody can change the router any more | Views and `privilege` lines never apply to root: use the console, or `bgprouter cli` as root |
| A UDP operation reports `No connection` | The responder did not open the port. `Latest error` names the reason, `show ip sla responder` on the other router counts refusals and authentication failures. See [policy-routing.md](policy-routing.md#troubleshooting). |
| `show ip sla twamp connection requests` says `Disabled` | `Reason` names what is missing: `ip sla server twamp` and `ip sla responder twamp` are both needed. For refused clients and lost test packets see [policy-routing.md](policy-routing.md#troubleshooting). |
| `show ip sla statistics` reports `Error` | The probe's socket could not be opened: its `vrf`, `source-interface` or `source-ip` does not exist on the router. The log line `ip sla return code changed` gives the reason. |
| `show ip policy` shows `routed normally` for an entry, or packets ignore the policy | The state names why (track down, next hop not directly connected, interface down). Otherwise compare `ip rule` and `ip route show table 10000NN` with the marks in `nft list table inet bgprouter_pbr`; the log line `policy routing not fully installed` and the `%` line of `show ip policy` give kernel errors. See [policy-routing.md](policy-routing.md#troubleshooting-pbr). |
| A route is in our BGP table but a neighbor never receives it; the log says `route not advertised: its path attributes do not fit in a BGP message` | Its attributes are longer than a 4096-byte UPDATE allows: usually a very long AS path (prepending gone wrong) or thousands of communities added by policy. `show bgp neighbors` counts such routes. Strip communities in the outbound route-map or fix the prepend. |
| An iBGP session fails with `Bad BGP Identifier` | Both routers have the same router ID, which RFC 6286 allows only between different ASes. Give each its own `router-id`. |
| Neighbors send traffic elsewhere after maintenance; FRR shows `Community: graceful-shutdown` and local preference 0 for our routes | `bgp graceful-shutdown` is still configured (`show running-config \| include graceful-shutdown`); remove it. The log says `graceful shutdown on=false` and the routes are re-advertised without the community. See [routing.md](routing.md#graceful-shutdown). |
| A route leaked from VRF A is in `show ip route vrf B` (`V`, `(vrf A)`) but B's BGP neighbors do not get it | Only routes in A's BGP table go into B's BGP: `show vrf leaks B` says `BGP no` for the others; add `redistribute PROTO` or a `network` statement in `address-family ipv4 vrf A`. A better path of B's own also wins in B's BGP. See [vrf-vpn.md](vrf-vpn.md#local-route-leaking). |
| LAN hosts lose IPv6 from one prefix with two PD uplinks | `show wan uplinks detail` shows each uplink's delegated prefix; `ip -6 rule` must have `from PREFIX lookup 100030N` for it, or the other ISP drops the packets (BCP 38). A prefix still preferred while its uplink is down means the LAN lacks `ipv6 nd ra` |
| A multi-WAN uplink stays `down` | `show wan uplinks` names the reason: `no DHCP lease` (`show dhcp client`), `track N down` (the probe must use `source-interface` of the uplink; `show ip sla statistics`), `link down`. See [multi-wan.md](multi-wan.md#troubleshooting) |
| A multi-WAN uplink goes `down (track N down)` a second or two after its link came back, then `up` again | Its probe was sent between the link coming back and the uplink's routes being written again, so it left on-link and timed out. The routes are rewritten as soon as the link monitor reports the link (`link state changed` in the log); if that line is missing the monitor is not running and they wait for the next one-second check. A track `delay down` longer than one probe interval rides it out |
| Connections through a failed uplink hang for minutes | Add `flush-connections` to the uplink, so that they are deleted when it goes down and start again elsewhere |
| Both HSRP routers are active | `show standby` on both: nothing received (filter, `standby version`, group number) or bad authentication counted ([hsrp.md](hsrp.md#troubleshooting)) |
| Both VRRP routers are master | They do not hear each other's advertisements: `show vrrp` counts them; check firewalls, the group number and family, and that 224.0.0.18 / ff02::12 pass the switch. See [vrrp.md](vrrp.md#troubleshooting). `show redundancy` flags a split brain that VRRP or the conntrack sync link noticed |
| NAT or firewall connections break at a VRRP failover | Without `redundancy` / `conntrack sync` that is expected. With it: `show conntrack sync` on both (peer up, `Synchronised: yes`, `Last commit` without failures), the NAT address must be a VRRP address (`ip nat pool` of it), and both routers need the same NAT, zones and VRF table ids. See [ha.md](ha.md#troubleshooting) |
| `show conntrack sync` says the peer is unknown or down | Key, port or peer address differ, or the clocks are more than five minutes apart: the statistics count authentication failures and stale messages |
| A change on one router of an HA pair does not arrive at the other | `show redundancy config-sync` names the reason: `CONFLICT` (both were changed: `diff`, then `push` or `pull`), `REFUSED` (the peer cannot read, validate or start it), `HELD` (a confirmed commit waits), `PEER-DOWN`, or the section says `no:` and why. See [ha.md](ha.md#troubleshooting) |
| The web UI answers `the web UI needs a password` | The configuration has `ip http server` but no `username NAME secret PASSWORD` (allowed on loopback in older versions). Add the user. |
| The web UI answers `429 too many failed logins` | Five wrong passwords from that address within a minute. Wait a minute; if it was not you, the log names the address. |
| The browser warns about the web UI's certificate | It is self-signed. Compare its SHA-256 fingerprint with the one in the log line `web UI serves HTTPS`, or install a certificate from your CA in `/var/lib/bgprouter/web.crt` and `web.key`. |
| Clients get no answer from a DNS server address on a loopback (`interface LoopbackN`), but do from the LAN interface's own address | Routers before the `dns-loopback` fix bound that listener to the loopback device, where queries never arrive. Upgrade. Check that the address is listed under `Listeners` in `show dns`, that the clients have a route to it (OSPF or a static route on the next router), and that the client ACL (`ip dns server access-group`) permits them: refused queries count as `refused`. |
| LAN clients get SERVFAIL for some names; `show dns` shows `busy` rising | Every upstream slot is waiting on a slow or unreachable upstream, or a client floods queries. Check the upstreams (`ip name-server`, or the WAN's) with `ping` and a direct query; local names and cached answers keep working meanwhile. |
| A client gets REFUSED from the router's DNS; `show dns` counts `refused` | Its address is not on a LAN subnet (a WAN, a routed network behind another router, a VPN), or `ip dns server access-group` does not permit it. Permit it in an access list and set `ip dns server access-group NAME`. See [dns.md](dns.md#where-it-listens-and-who-may-ask). |
| IPv6 clients get no DNS answers | The forwarder listens on the RA/DHCPv6 interfaces' addresses by default; with `ip dns listen` you must list the IPv6 address or use `ip dns listen interface`. `show dns` lists the listeners; the log says `dns listener` with the error when a bind fails (address not yet configured: retried every 5 s). |
| `show dns` shows an upstream `down` with a certificate error | A DoT/DoH forwarder's certificate does not match the `tls NAME` or the URL's host, or is not signed by a CA in the system roots. Fix the name; there is no fallback to plain DNS. |
| A name resolves to fewer addresses than elsewhere; the log says `possible DNS rebinding` | `ip dns rebinding-protection` removed private addresses from a public answer. Allow the domain with `ip dns rebinding-protection allow DOMAIN` if it is yours. |
| Every signed name gets SERVFAIL after `ip dns dnssec validate`; `test ip dns dnssec NAME` says `signature not valid before` or `signature expired` | The router's clock is wrong. Signatures are valid for a window (allowing a skew of a tenth of the window, 1 min to 1 h), so a clock days off breaks every signed name, typically after a boot without a real-time clock. Fix NTP (`show ntp status`), or set a negative trust anchor for `.` while the clock is wrong. |
| Every signed name is bogus with `no DNSKEY ... matches its DS records or trust anchor` or `no RRSIG`; `show ip dns dnssec statistics` counts `bogus` | The upstream server strips DNSSEC records (some ISP and home-router resolvers do), or an `ip dns dnssec trust-anchor .` does not match the real root keys. `test ip dns dnssec . DNSKEY` shows whether RRSIGs arrive; use an upstream that supports DNSSEC (Quad9, Cloudflare, your own resolver) or turn validation off. |
| One domain gets SERVFAIL, the log says `DNSSEC validation failed` with a reason | The domain's DNSSEC is broken (expired signatures, a DS that does not match after a key rollover). `test ip dns dnssec NAME` prints the chain and the reason. If you must reach it, add `ip dns dnssec negative-trust-anchor DOMAIN` and remove it when the domain is fixed. |
| Answers lost the AD bit after adding DNS64 or rebinding protection | Synthesized AAAA records are never marked AD (RFC 6147 5.5), and an answer that rebinding protection changed is downgraded to insecure. Clients that validate themselves set DO and CD and get the original records. |
| `show ip ddns update` says `blocked` | The provider refused permanently (bad password, unknown host, abuse) or the DNS server answered REFUSED/NOTAUTH/NOTZONE. The log line `dynamic DNS update refused` has the answer. Fix the method; changing it retries. |
| `show ip ddns update` says `waiting for an address` | The interface has no IPv4 address (for `<a>`) or no global IPv6 address (for `<a6>`). |
| A DHCP client behind a relay gets no address | The server answers relayed requests only from a network pool (`network A.B.C.D/M`) whose network holds the relay's `giaddr`, in the VRF the request arrives in, and needs a route back to the relay. On the relay router, `show ip dhcp relay` counts what was forwarded and dropped. See [dhcp.md](dhcp.md#troubleshooting). |
| `pool exhausted: no address to offer` in the log | The pool has no free address (`show ip dhcp pool` says `exhausted`). Widen `address range`, shorten `lease`, or `clear ip dhcp binding` stale entries. Logged at most once a minute per pool. |
| A DHCP range change does not move a client | Applied in place (`pools updated in place`); the client gets a NAK at its next renewal (T1, half the lease) and then a new address. |
| `lease file` warning at startup | The DHCP lease database is not valid JSON; the server starts without the saved leases and overwrites the file on the next change. |
| A BGP route is in `show bgp ipv4 unicast` without `*`, or `(inaccessible)` in its detail, and is not in `show ip route` | Its next hop is unreachable: `show ip route A.B.C.D` for the next hop must find a route, other than a BGP default route, `Null0` or the prefix itself ([rules](routing.md#next-hop-resolution)). For iBGP, set `next-hop-self` on the border router or put the border subnet in the IGP. The log has `next hop changed ... reachable=false` when a next hop is lost. |
| `route selection does not settle` (ERROR) | The next hops of some routes lie in each other in a chain longer than the router follows (32 routes). It stopped re-selecting the named prefix. Look at its next hop and the routes that cover it (`show ip route A.B.C.D`), and give the next hop a direct route. |
| A `nexthop-vrf` static route is not in `show ip route vrf NAME` | `show ip static route vrf NAME` gives the reason. `next hop unreachable in vrf default` means the table it names has no usable route to the next hop: check there with `show ip route A.B.C.D`. The route's own VRF is never used for this. |
| A static route is configured but another protocol's route for the prefix is used | The static route's gateway is unreachable, so the route is passed over ([routing](routing.md#rib-and-fib)). `/api/rib` shows it with `"unresolved": true`. It takes over when the gateway's subnet is up. |
| The log says `a route was removed from the kernel by something else; installed again` | Something other than the router deleted a route the router installed: a manual `ip route del` or `flush`, or another routing daemon or DHCP client writing the same table. (Deletions of a removed VRF whose table number another VRF got are not reported.) The router puts the route back each time, so find and stop the other writer; two daemons that both insist will fight. |
| `show interfaces IF` says `Not in effect: link settings ...` | The driver refused `speed`/`duplex`/`no negotiation auto` (virtual NICs often have no settable speed, and some drivers need autonegotiation for 1G and above). The rest of the configuration is applied; remove the setting or pick one the NIC supports. |
| A port-channel with `link-monitor arp` keeps all members down | No `arp-target` answers ARP through the channel: the targets must be on the channel's subnet and reachable. `show etherchannel detail` shows the link failure count per member; switch to `link-monitor mii` to confirm the links themselves are up. |
| A multicast group is not forwarded | From the receiver back: `show ip igmp groups` (the membership; none: the host or a snooping switch), `show ip pim rp-hash GROUP` (an RP; it must be the same on every router), `show ip mroute GROUP`: an incoming interface `Null` means that there is no unicast route to the RP or source, an RPF neighbor `0.0.0.0` on a remote source that the next hop is no PIM neighbor (`show ip pim neighbor`). Flag `P` is normal without receivers. |
| IGMP proxy: the provider sends, the TV shows nothing | `show ip igmp interface`: is the group joined upstream? `show ip mroute GROUP`: incoming interface `Null` or another one means the route to the source does not lead upstream: `ip mroute SOURCE MASK INTERFACE`. Then the firewall: the stream is new inbound UDP. |
| An MSDP peer does not come up | `show ip msdp peer`: the last error. Both sides must name each other's address (`connect-source`), and passwords must match: with a wrong one the connection just times out. The side with the higher address shows `Listen` and waits. |
| An MSDP peer is up but sources are missing | `show ip msdp peer`: `refused` counts what the filter, a limit or the RPF check stopped, and the log says which (`msdp: sources refused`). Not on the way to the RP: set `remote-as`, a mesh group or `ip msdp default-peer`. On the sending side the source must be `local` in `show ip msdp sa-cache`: only the RP it registers with announces it. |
| MSDP lists a source, the receivers get nothing | `show ip mroute GROUP` on the RP: the (S,G) entry needs an incoming interface with an RPF neighbor, so a route to the source and PIM on the link. |
| A host's join is ignored | `show ip igmp interface` (or `show ipv6 mld interface`): the refusals count joins stopped by `ip igmp limit` or `ip igmp access-group`. The limit also counts groups of hosts that left without saying so, until they time out (about 260 s). |
| A source's stream never reaches receivers behind the RP, its Registers are stopped | `ip pim accept-register` on the RP refuses it. |
| IPv6 groups of ff70::/12 have an RP nobody configured | That is the RP in the group's address: `show ipv6 pim group-map GROUP` says `embedded`. `no ipv6 pim rp embedded` ignores it. If the RP is this router, it also needs `ipv6 pim rp-address` with that address. |
| A bidirectional group is not forwarded, or only in one direction | `show ip pim rp-hash GROUP` must say `bidirectional` with the same RP on every router (`ip pim bidir-enable` missing: the RP is ignored). `show ip pim interface df` must show one forwarder per link, the same on all its routers; `none` means that nobody there has a unicast route to the RP address over another PIM interface. The RP's own network needs PIM on the interface of the router next to it. |
| Log: `neighbor without bidirectional PIM` | That neighbor's Hellos lack the capability: enable bidirectional PIM there too, or take the link out of the domain. |
| `show ip pim interface` says an interface is `not running` | The reason is behind it: no address, link down, or not in this VRF. It starts by itself when that is solved. |
| Some groups of a range work and others do not, with several candidate RPs | The routers hash differently (`show ip pim rp-hash GROUP` here, `show ip pim rp-info` on FRR): FRR hashes the range, not the group. Give the candidates different priorities or use hash length 0. |
| Routers have different RPs for a group | A static RP hides a learned one: compare `show ip pim rp mapping`. With a BSR, all must show the same one in `show ip pim bsr-router`: `ip pim bsr-border` or a missing RPF route to its address stops the messages. With Auto-RP, a router between without `ip pim autorp listener` does not pass 224.0.1.39 and 224.0.1.40 on. |
| Log: `multicast table N (kernel without CONFIG_IP_MROUTE_MULTIPLE_TABLES?)` | The kernel cannot have a multicast table per VRF; the VRF's instance stays off. The VM image's kernel can. |
| Receivers get multicast packets twice | Two routers forward onto the link and do not hear each other's Asserts: both must be PIM neighbors there. `show ip pim assert` lists the winner. An FRR loser may keep forwarding: see [Assert](routing.md#multicast-pim-sparse-mode-and-igmp). |
| Multicast receivers behind the switch stop receiving after about 4 minutes | IGMP/MLD snooping is on and no querier refreshes the groups. Configure `ip igmp snooping querier` (or a multicast router on the segment), or `no ip igmp snooping` to flood. `show ip igmp snooping groups` lists what the bridge has learned. |
| `clear mac address-table dynamic` fails with `Operation not supported` or `invalid argument` | The kernel predates the bulk FDB flush (Linux 5.19). Nothing was flushed; the entries age out after `mac address-table aging-time`. |
| An interface keeps flapping; `show interfaces IF` counts link flaps | Carrier changes come from the far end or the cable. The log has one `link state changed` line per change with the running count. `clear counters` does not reset the flap count: it covers the link's history since the daemon started. |
| `show mpls forwarding-table` has segment routing labels `not installed: waiting for the kernel` | The kernel (or VPP) is slow to take them: something else holds its lock, such as containers being created. The protocols go on meanwhile. If it stays, look at the load and at `dmesg`; any other reason is the refusal itself, and the label is tried again every 5 seconds |
| A route is selected (`>`) but not installed (no `*`) in `show ip route` | The kernel refused it, usually because the outgoing interface is down or has no address yet: `fib install failed` in the log gives the kernel's reason. It is tried again when an interface or address changes and every 30 seconds; `routes the kernel had refused are installed` reports success. |
| The log says `kernel events were lost; every installed route was written again` | The monitor's socket overflowed, so it could not know what the kernel dropped and rewrote the whole table to be safe. Harmless once; if it repeats, something is churning routes or interfaces very fast. |
| The CLI says `cannot reach router daemon at /run/bgprouter/api.sock` | The daemon is not running, or it serves another socket: look for `api socket` in its configuration and pass that path with `-a` or `BGPROUTER_API`. In a container or namespace setup, the CLI must see the same `/run` as the daemon. |
| `the router daemon at ... did not answer in time` | The daemon runs, but gave no answer for 20 seconds: the machine is overloaded or swaps (`show processes`, `/proc/loadavg`), or the daemon hangs. Older releases waited 5 seconds and said `cannot reach router daemon` for this too. |
| `cannot reach router daemon` only while another session runs `traceroute`, `ping` or `mtr` | Seen with older releases, where a long probe held the API's state lock; a configuration change then waited for it and blocked every request behind it. Current releases run probes without that lock ([diagnostics.md](diagnostics.md)). On an older release, stop the probe with Ctrl-C. |
| The CLI says `no permission to use /run/bgprouter/api.sock` | The socket answers root and the group `bgprouter` only. Run the CLI as root, or add the account to the group and log in again. |
| The daemon exits with `api socket ...: another daemon is serving it` | Two daemons share one socket path. Give each its own `api socket PATH`. |
| After an upgrade, `curl localhost:8179` is refused | The API moved from TCP to a Unix socket: see [HTTP API](#http-api). The log line `the local API no longer listens on TCP` names the ignored address. |
| No bootable device after installing from the ISO, or the stick does not boot | Secure Boot must be off. Check that the disk is in the firmware's boot order, and on an old BIOS that legacy boot is enabled. A stick must be written as a disk image (`dd`, or Rufus in DD mode), not by copying the file or in ISO mode. |
| Stuck in the emergency shell, `root not found` or `Mounting root: failed` | The kernel cannot find the disk named on its command line. Run `cat /proc/cmdline` and `blkid`: the `root=UUID=` must be listed. If the disk is missing altogether, set the controller to AHCI (not RAID) in the firmware. A live system that says the boot medium was not found: try another USB port, and check that the stick was written completely. |
| `bgprouter system install` refuses my disk, or does not list it | The message gives the reason: it is the boot medium, something on it is mounted or swap or in a RAID or volume group (`swapoff`, `umount`, `mdadm --stop`), it is read-only, it is under 2 GB, or it has 4096-byte sectors (some NVMe drives can be switched to 512-byte sectors with the vendor's tool; the image has none). A disk that is not listed at all was not detected: check `dmesg`, and the controller mode (AHCI). "runs on the installer's live system" means you are not booted from the ISO. |
| NIC ports missing after installing on hardware | `ip link` in the `linux` shell shows what the kernel found. If a card is missing, `lspci -k` shows whether a driver claimed it and `dmesg` whether it wants firmware: the image ships no firmware files (`linux-firmware-none`), which some Realtek, Broadcom and Intel cards need. |
| A protocol or service is missing but the router is up | `show processes`: `retrying` or `failed` with the reason ([failure handling](#failure-handling)). |
| The router restarted by itself | `/var/log/bgprouter.log` has the Go panic trace before the new start. |
| `install` or `install previous` is refused | `is on its first boot and not proven yet`: wait until `show boot` says `[running, default]`. `another live upgrade is on trial`: wait for `show reload live`. `trial boot pending or in progress` comes from 0.12 or older, also after an accepted `reload live`: see [what to type](live-upgrade.md#afterwards-the-next-version-or-back). If the running slot is not the default without a trial, inspect the boot log and `/boot/syslinux.cfg`. |
| `show boot` says `with router version X, taken over live` | Normal after `reload live`: the kernel and the rest of the system are those of the slot's image until the next `reload`. |
| `% Invalid interface` for a VRF name, or a VRF missing from `show interfaces` | A VRF is not an interface. `show vrf` lists its members; put addresses on the member ports or on an `interface LoopbackN` with `vrf forwarding NAME`. |
| A BGP neighbor stays `Active` with `update-source: NAME has no IPv4 address` (or `no interface NAME`) | `show ip interface brief`: the interface named by `update-source` must exist and have an address of the neighbor's family. |
| A BGP neighbor connects from another address than the group's `update-source` | The address is of the other family, so it does not apply to this neighbor (log: `update-source is an address of the other family: ignored`). Name an interface that has both families, or set `update-source` on the neighbor. Before this release such a neighbor could not connect at all (`no suitable address found`): it came up only when the other side connected. |
| `rejecting connection: neighbor not active in any address family` | The neighbor (or its peer group) has no `activate` in any address family, for example after `no neighbor GROUP activate`. `show ip bgp neighbors` says `Idle`, `not active in any address family`. |
| An interface lost its address after `vrf forwarding` | Intended, as on IOS. Enter `ip address` and `ipv6 address` again inside the interface block. |
| A BGP peer behind an interface in a VRF never establishes | `show control-plane host open-ports` must list port 179 with the VRF as its device: BGP listens there once the VRF device exists. An interface neighbor without a key may also need `sysctl net.ipv4.tcp_l3mdev_accept` 1; the router sets it, but cannot in a container with a read-only `/proc/sys`. |
| An interface static route is missing from `show ip route` | The interface must exist and be up, and with `nexthop-vrf` it must be in that VRF (`show vrf`; the log says `static route not installed`). The router looks again every two seconds. |
| An IPsec tunnel is down | `show crypto session`: the state and the last error; [ipsec.md](ipsec.md#checking-and-troubleshooting) says what each means. No answer: UDP 500 and 4500 on the path. `AUTHENTICATION_FAILED`: key or identity, the peer's log says which |
| An IPsec tunnel is up and carries nothing | `show crypto ipsec sa`: packets out but none in means the path drops ESP (try `nat force-encap`) or the peer has no route back; none out means no route leads into the tunnel (`show ip route`) |
| `it cannot be checked whether the certificate ... is revoked` | The CA's list or responder cannot be reached or gives no valid answer: `show crypto pki crls` has the error. Check the route and `vrf` of the trustpoint, DNS and the clock; `revocation-check ... none` accepts in this case ([pki.md](pki.md#revocation)) |
| A VPN user does not get his own address | `aaa authorization user eap cached` in the IKEv2 profile? Then the log: an attribute of the server is malformed or ignored, or the address belongs to somebody else ([who gets it](ipsec.md#a-users-own-address)) |
| A VPN client is thrown out every few seconds | Two devices of one user with a fixed address: "the user connected again" in the log. Give each device a user name |
| VPN sessions stay open in the accounting database, or records are missing | `show crypto session` ends with the records sent, waiting and lost; `show aaa servers` says whether the server answers. A router that lost power sends no stop record |
| Traffic of a crypto map does not pass | `show crypto map`: `DOWN` without traffic is normal; an incomplete entry drops its traffic; no packets counted out means the packet does not match: NAT changed its source first ([exempt it](ipsec.md#nat-firewall-routing-and-vrfs)), or its route leads out of another interface. `NEGOTIATING`: `show crypto session` has the error |
| An interface with a GETVPN group carries nothing | It is closed until the router has registered: `show crypto gkm gm` has the state, the last error and what was dropped why; [getvpn.md](getvpn.md#checking) explains each |
| `getvpn: the group's last key has expired` | No key server answers: reach it (UDP 848), or start a spare; the member registers by itself |
| `getvpn registration refused` (key server) | The message has the member and the reason: not authorized, another group number or algorithms, the limit |
| `ipsec policies of the crypto maps not installed` | The kernel refused them: the message has the reason. The traffic of the maps is dropped by the table `inet bgprouter_cmap` until it works |
| A VPN client cannot connect | The log line `ikev2 client refused` has its address, user and the reason. No line at all: UDP 500 and 4500, or `NO_PROPOSAL_CHOSEN` with `debug crypto ikev2` (Windows needs [other algorithms](ipsec.md#remote-access)). The client itself refuses when the certificate does not name the host it connects to |
| A VPN client is connected and reaches nothing | The network must be in `route set`, and hosts there need a route back to the pool; for the Internet, NAT with `ip nat inside` on the Virtual-Template |
| Large packets stall in an IPsec tunnel | The path's MTU is smaller than the outer interface's: set `tunnel mtu`, and `ip tcp adjust-mss` |
| Destinations behind an IPsec tunnel are `unreachable` after a restart | Guard routes (`ip route show proto 171`) refuse them until the tunnel's routes are back, three minutes at most: see why BGP or the static route is missing |
| `the kernel needs CONFIG_XFRM_INTERFACE` | The kernel cannot do route-based IPsec (WSL2, some containers): use the VM image |
| A protected GRE tunnel or DMVPN carries nothing | It drops until there is an SA: `show crypto session` lists each peer and its last error; `/proc/net/xfrm_stat` counts packets that a policy refused (`XfrmOutPolBlock`, `XfrmInPolBlock`: no SA; `XfrmInTmplMismatch`: clear GRE from the peer, which has no `tunnel protection`) |
| `another peer has this address now` | Several spokes behind one NAT use transport mode: set `mode tunnel` in the transform set of all routers ([ipsec.md](ipsec.md#gre-and-dmvpn)) |
| `no IPsec SA with a spoke, its traffic stays on the way through the hub` | The two spokes cannot reach each other on UDP 500 and 4500, are both behind NATs, or have no key for each other ([dmvpn.md](dmvpn.md#encryption)) |
| WireGuard `latest handshake: never` | Traffic must flow first, or set `persistent-keepalive`. Check the peer has our public key from `show crypto key wireguard`, the preshared keys match, the `endpoint` is right and UDP `listen-port` gets through. Both routers' clocks must not go backwards. |
| WireGuard handshakes but no traffic | The source and destination must be inside the peer's `allowed-ips` on each end, and a subnet behind a peer needs an `ip route` ([wireguard.md](wireguard.md#routes)). |
| WireGuard or the mesh over `wireguard vrf` / mesh `vrf` does not handshake | `show wireguard` (or `show wireguard mesh paths`) must show the underlay's fwmark, not `0x0`. `ip rule show pref 970` and `ip -6 rule show pref 970` must list `lookup TABLE` for the VRF; the log says `wireguard: underlay rule not installed` when the kernel refused it. `ip route get ENDPOINT mark 0x1000XXXX` must leave through the uplink, so the VRF needs a route to the endpoint. `sysctl net.ipv4.udp_l3mdev_accept` must be 1 for the answers to arrive. |
| `WireGuard interface left out` in the log | The named key is missing or unreadable. `show crypto key wireguard`; the key file must be mode 0600. |
| `reload live` says `the version cannot take over from a running one` or `has another form of the handover` | One of the two versions is from before live upgrades, or they hand over differently. Use `reload`. |
| `show reload live` says `returned from a version that failed` | The new version crashed, hung (`it hangs while it starts`), could not start (`it did not start`), or a component that worked before did not work within two minutes; the old one runs again, and the reason follows. |
| `reload live` warns that a BFD neighbor `does not confirm a longer detection time` | It did not answer a Poll Sequence, so it may see the router as down for a moment and drop what depends on BFD. Use longer timers there, or no BFD, during the upgrade ([live-upgrade.md](live-upgrade.md#bfd)). |
| `live upgrade: ipsec does not go on` or `an ike sa ends` in the log | After `reload live` the IPsec tunnels, or that one, are negotiated again; the traffic is held meanwhile. Expected when settings changed or the other version cannot take IPsec over ([ipsec.md](ipsec.md#live-upgrade)). `ipsec is stuck`: the old process did not let go of its SAs within 5 seconds, because it waited for the kernel: look for errors before it |
| `live upgrade: session not handed over` or `the session of the previous process does not go on` in the log | That BGP session started again; the reason follows. `the neighbor did not take its updates in time`: it reads slowly, try again when it is idle. |
| `reload live` cost traffic | The command's warnings name what starts again. Check also that the neighbors of OSPF and IS-IS help a graceful restart (`show ip ospf neighbor`; [live-upgrade.md](live-upgrade.md#routing-protocols-other-than-bgp)). |
| `live upgrade: starting anew` in the log | That RIP, EIGRP or Babel instance could not go on from the handover; the reason follows. Its neighbors saw a restart. |
| `live upgrade: LDP session not handed over` or `LDP session does not go on` in the log | That LDP session started again; the reason follows ([mpls.md](mpls.md#live-upgrade)). |
| `reload live` warns that an LDP neighbor `waits only` some seconds | Its hello or session hold time is below 6 seconds. Raise it there for the upgrade. |
| `install patch` says `the patch is for kernel ...` | A live patch fits one kernel build. Make it from that kernel's `linux-lts-dev` package. |
| A live patch is not loaded after a restart | `show install patch` has the reason: another kernel, a restart during its trial, or three starts that did not last. Install it again to try once more. |
| `system mode maintenance` is set and traffic still arrives | `show system mode` lists what brings it: static routes, protocols without such a signal, or an HSRP group whose other router lacks `standby N preempt`. |
| A router takes no traffic after an upgrade | `system mode maintenance` was saved: `no system mode maintenance`, then `write memory`. |
| `show boot` says the last upgrade failed | The new version did not come up healthy and the router returned to the old one. `/var/log/bgprouter.log` of the failed boot is in that slot: `mount /dev/sda2` or `sda3` from the Linux shell. Often the new version rejects the configuration. |
| `install` says `the image is not signed`, or `signed with key ..., which this router does not trust` | The router has an upgrade key, and the image was not signed (`vm/sign.sh`) or was signed with another key. `show software authenticity` lists the trusted ones. Add the key with `install key add`, or use `install SOURCE unverified` if you know the image. See [upgrades.md](upgrades.md#signed-images). |
| `install` says the image was built before the running one | It is an older image. Use `install SOURCE older` if you mean it; `install previous` goes back to the other slot. |
| `install` says `the signature by key ... does not match` | The image or its manifest was changed after signing. Do not use it; fetch it again from the source. |
| Log says `installing an image without a trusted signature, as told` or `upgrade key changed` | Somebody used an override of `install`, or changed the trusted keys. If it was not you, check the logins. |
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
| Two sites with the same addresses must talk, or an `ip nat outside source` host is unreachable | [nat.md](nat.md#translating-outside-hosts-ip-nat-outside-source): the outside local address needs a route to the outside interface (`show ip nat statistics` warns), and a dynamic translation exists only once the outside host has sent. |
| LAN hosts are not translated, or a port forward does not answer | `show ip nat statistics` (both interface lists, the statement's counters, *Exempt*) and `show ip nat translations`; the full table is in [nat.md](nat.md#troubleshooting). |
| A port forward works from the internet but not from the LAN | Configure `ip nat hairpin`. |
| Programs find no gateway, or UPnP, NAT-PMP or PCP requests are refused | `show ip nat port-mapping statistics` (is the interface *listening*, and if not, why; is the access list there) and the log lines `port mapping refused ... reason=`; the table is in [port-mapping.md](port-mapping.md#troubleshooting) |
| A port that a host opened with UPnP does not answer from the internet | `show ip nat port-mapping`: a line starting with `%` says when the outside address is private, so that another NAT is in front. Then the `ip access-group in` of the outside interface, and the host's own firewall |
| A LISP site does not reach another | `show lisp` (is the map server *registered*?), then `lig EID`, which asks the mapping system; [lisp.md](lisp.md#troubleshooting) goes through the rest |
| New subscribers have no connection with `ip nat settings mode cgn` | `show ip nat cgn`; the pool has no address or port block left ([cgnat.md](cgnat.md#troubleshooting)) |
| New connections fail; the kernel logs `nf_conntrack: table full` | `show conntrack statistics`; raise `ip nat translation max-entries` or shorten the timeouts. |
| The router logs `conntrack: kernel refused setting` | `/proc/sys` is read-only (container) or the setting exists only in the host's namespace (`nf_conntrack_max`); `show conntrack statistics` shows which. |
| NAT logs `cannot answer ARP` or `cannot remove host route` | Check the outside interface, `ip neigh show proxy` and `ip route show table all dev bgprouter-nat`. The next firewall update retries failed route deletions. |
| IPv6-only hosts cannot reach IPv4 through NAT64 | `show nat64 statistics`: *not translating* means a piece of the configuration is missing; growing *access list* drops mean the list does not permit the host. [nat64.md](nat64.md#troubleshooting) has the full table. |
| NAT64 logs `no eBPF fast path, translating every packet in user space` | NAT64 works, but slower. The reason follows: no BPF permission (the container needs `--privileged` or `CAP_BPF`), a prefix that is not /96, or an old kernel. |
| Hosts in one VRF are translated to an uplink in another VRF, but get no answers | `show ip nat statistics`: a `Warning:` line (also in the log, `nat: ... answers cannot reach ...`) says that the uplink's table has no route back to them. Put the hosts' VRF on the statement (`vrf NAME`) or add the return route. See [nat.md](nat.md#an-uplink-in-a-vrf-of-its-own). |
| Hosts in VRF A reach the internet through an uplink in VRF B, but the router itself (`ping ... vrf A`) gets no answers | B needs a route to the router's own address in A through A's device: `show ip route vrf B` must list it with code `L`. It appears when B has a route to the subnet (static `nexthop-vrf A`, or leaked) out of A's port. If it is missing, look for `nftables refused their guard` in the log. For IPv4 the address must also be translated: `ip nat inside source` does not cover the router's own traffic, a `nat source rule` does. See [vrf-vpn.md](vrf-vpn.md#the-routers-own-addresses). |
| VRF B routes to a subnet of VRF A, hosts there answer, but new connections to the router's own address in A are dropped | Intended when a firewall is configured: `nft list table inet bgprouter_own` counts them. Use the router's address in B, or a loopback there. |
| Hosts in a VRF with `vrf NAME` NAT statements send, but get no answers | `ip rule show pref 990` must list the VRF's table; `show conntrack vrf NAME detail` shows the zones of its connections; the VRF needs a route to the outside interface (`nexthop-vrf default`). See [nat.md](nat.md#inside-hosts-in-vrfs). |
| A LAN host cannot reach the internet over IPv4 | NAT is off until configured: you need `ip nat inside` and `ip nat outside` on the interfaces, an access list that permits the host, and `ip nat inside source list ... overload`. `show firewall` should list `table ip bgprouter_nat`. |
| A new drop rule does not stop an existing connection | Established connections are accepted before the rules. They end when the connection closes or its conntrack entry expires. |
| No IPv4 routes from or to a neighbor on an IPv6 session | Without `capability extended-nexthop` on both ends, IPv4 routes need IPv4 next hops: each side needs an IPv4 address on the session's interface. |
| An unnumbered neighbor (`neighbor eth1 interface`) stays `Idle` with `waiting for a router advertisement from the neighbor` | The other end is not heard. It must be a router that sends router advertisements on the link: FRR does as soon as its side has `neighbor X interface`; elsewhere turn them on. Check the cable and the VLAN, and that nothing between filters ICMPv6 multicast (`monitor capture` on the interface should show ICMPv6 type 134). |
| An unnumbered neighbor says `interface eth1 is down`, `does not exist` or `has no IPv6 link-local address` | `show ipv6 interface eth1`. The interface must be up with IPv6 enabled (`net.ipv6.conf.eth1.disable_ipv6` 0). On a tunnel without a link-local address use a numbered neighbor. |
| An unnumbered neighbor says `2 routers on eth1 (...)` | Two routers send router advertisements on the link and the router will not guess. Take the other one off the segment (or its advertisements), or use neighbors with addresses. After a neighbor was replaced, the old address goes by itself within 25 s. |
| An unnumbered neighbor is up but there are no IPv4 routes | `show bgp neighbors eth1`: `Extended next hop` must be negotiated. The other end must offer it (FRR does for interface neighbors). `show bgp neighbors` must also list IPv4 unicast as negotiated. |
| A neighbor with a password or TCP-AO connects but is dropped or logged as `rejecting connection ... reason="it is not signed with the neighbor's key"` | The two ends do not have the same key. Up to 0.3.0 a VRF neighbor or a listen range accepted sessions without one ([upgrades.md](upgrades.md#keys-of-neighbors-in-vrfs-and-listen-ranges)): set the key on the neighbor, or remove `password` here. On Linux `nstat -az TcpExtTCPMD5NotFound TcpExtTCPMD5Unexpected TcpExtTCPMD5Failure` counts unsigned, unexpectedly signed and wrongly signed segments. |
| `show bgp neighbors`: `Incoming connections are refused: REASON` | The router cannot check the neighbor's signature, so it accepts nothing from it; the session comes up only if this router can connect. `option memory is used up`: raise `sysctl net.core.optmem_max`; the router tries again every 10 s. `the VRF device does not exist`: `show vrf`. `address already in use`: another program listens on the port in that VRF (`show control-plane host open-ports`). `protocol not available`: the kernel has no TCP-AO or TCP MD5. `another neighbor with this address has a different key`: two neighbors are configured with one link-local address on different links; use `neighbor IFNAME interface`. |
| BGP session flaps with "UPDATE Message Error" | The peer's log says which attribute it rejected. Check the families both sides activate. |
| `session flapping, holding off` (WARN, with `for` and `flaps`) | A session ended in an error less than 60 s after it came up. The neighbor is held idle, refusing connections both ways, for 1 s, then 2, 4, ... up to 2 minutes at each further flap (RFC 4271 peer oscillation damping). A Cease (shutdown, clear, configuration change) or a session that stayed up 60 s resets the count. Fix the error in the preceding `session down` line; `show ip bgp neighbors` shows it as the last error. |
| `LDP is not running: cannot use transport address` | No interface has the LSR ID (by default the router ID). Configure it, for example on `lo` ([mpls.md](mpls.md)). LDP starts by itself. |
| Traffic avoids an OSPF link after `mpls ldp sync` | `show ip ospf interface`: `LDP-IGP sync not achieved: maximum metric`; `show mpls ldp neighbor` and `discovery` for that link | LDP must hear a hello on the link and have an operational session with every peer there. Fix LDP, or set `mpls ldp igp sync holddown` to bound the wait, or `no mpls ldp igp sync` on a link whose neighbor runs no LDP. The log says `LDP not synchronized: advertising the maximum metric` and, when it clears, `LDP synchronized`. |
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
| Through a GRE tunnel VPP carries, ping works but TCP to servers behind the router does not, or pings fail for a while now and then; or OSPF does not come up over a tunnel without a key whose ends are more than one hop apart | Releases before this was fixed had VPP copy the inner TTL to the outer header, which it does wrongly with a `tunnel key` and which gives OSPF's packets an outer TTL of 1. With a key, `show dataplane vpp errors` counts `ip4 ttl <= 1`. Upgrade; until then only a tunnel source that is not on a VPP port avoids it. See [vpp.md](vpp.md#tunnels-in-vpp). |
| WireGuard to a VPP tunnel never completes a handshake | `show dataplane vpp errors` counting "Peer error" under `wg4-input`: VPP has no crypto engine for ChaCha20-Poly1305. Install `vpp-crypto-engines` (VPP 26.10). Otherwise check the keys and that the endpoint reaches the port's address. |
| OSPF or BGP over a VPP port does not come up | The protocols use the mirror: `ip addr show PORT` must have the address and be up, and `show dataplane vpp errors` shows whether VPP dropped the packets instead of punting them. "Multicast RPF check failed" means the port has no mFIB entry for link-local multicast (the log has a `vpp interface` warning for `multicast punt`). OSPF stuck in ExStart/Exchange is an MTU mismatch: the port's `mtu` (default 1500) must match the neighbour's. |
| Traffic between VPP ports shows up on the mirrors, or a neighbour has the MAC of an `af-packet` device itself for the router | The kernel answered ARP on the device (releases before this was turned off, or somebody ran `ip link set DEVICE arp on`). `ip -d link show DEVICE` must say `NOARP`; the neighbour's entry must be the address `show dataplane vpp hardware` shows. Clear the neighbour's ARP entry to correct it at once. |
| After a VPP restart, hosts reach the router only after a minute or more | Their ARP or ND entries point to an old MAC address. An `af-packet` port keeps its MAC as long as the device keeps its own: compare `show dataplane vpp hardware` before and after. A device recreated with a random MAC changes the port's too. |
| Traffic to a leaked subnet is dropped by VPP, or VPP crashes when the route is removed | Releases before the lookup form wrote it as an attached path. `vppctl -s /run/bgprouter/vpp/cli.sock show ip fib PREFIX` must show `deag` with the VRF's `fib-index`, not `attached`. See [vpp.md](vpp.md) (route leaking). |
| IPv6 hosts on a VPP port in a VRF get no neighbour advertisement from the router | `show dataplane vpp errors` counts "Multicast RPF check failed" for their solicitations: the port's IPv6 was enabled in another table. `show dataplane vpp fib` has the `ip6 enable` error, if any; a restart of VPP (or of the router) rebuilds the port in the right order. |
| `show dataplane` says `EVPN: kernel (...)` | The VTEP source is not an address of a VPP-forwarded port, or an access port is in kernel mode for another feature (the reason names it). EVPN works, in the kernel. Put the VTEP address on a VPP port (not a loopback), and keep the access ports free of kernel-mode features. |
| With `dataplane vpp`, `br<VNI>` or `l2bd<N>` (`interface BDI`) has no address or is not in its VRF | VPP makes the interface after the others are set up; its VRF and addresses follow when it appears. A lasting failure has a `vpp: interfaces after a new mirror` line, or `vpp evpn` when VPP refused it. |
| A VNI is `failed` or stays `pending` in `show dataplane` | The log has `vpp evpn` lines with VPP's error. `VPP lacks message`: the `vxlan` plugin did not load (`vpp.log`). A mirror name (the VNI's bridge name) taken by an existing Linux device fails the BVI mirror step. |
| EVPN hosts in VPP cannot reach a remote VTEP's hosts | `show evpn vni` must list the remote VTEP (its IMET route), `show dataplane vpp interfaces` a `vxlan_tunnelN` whose counters move, and `vppctl ... show bridge-domain VNI detail` the tunnel with split-horizon group 1. `show errors` counting `no such tunnel` under `vxlan4-input`: a VTEP sends VXLAN to the router with no tunnel for it (no IMET or type-2 route from it yet). In a lab over AF_PACKET and veths, frames decapsulated by VPP and dropped by the kernel on the way out mean TX checksum offload is on at the sender: `ethtool -K DEV tx off` ([vpp.md](vpp.md#a-lab-caveat-checksum-offload-over-af_packet)). |
| Type-5 traffic from a VPP port into a VRF's L3VNI is dropped | `show dataplane vpp fib` has `L3VNI N is not in VPP yet` while the VNI is pending. `vppctl ... show ip neighbor` must map the remote VTEP to its router MAC on the BVI (from the type-5 route); `show ip fib table T PREFIX` must point at the VTEP on the BVI. |
| A pseudowire, VPLS or EVPN over MPLS service is slow with `dataplane vpp` | `show dataplane`: its ports are `kernel (L2VPN attachment circuit (...))` with the reason. Remove what VPP cannot do (often `control-word`), or give the core `mpls forwarding backend vpp` ([vpp.md](vpp.md#ethernet-over-mpls)). |
| Such a service is down with `the path to the PE is through ..., which is in kernel mode`, or `is not a port of VPP` | The route to the PE leaves through an interface VPP does not forward for. Put `mpls ip` on every interface that leads to the PEs: the router then sees that the core is not VPP's and lets the kernel forward the service. |
| It is down with `the PE asks for a control word, which VPP cannot add` | The other PE has `control-word`. Configure it here too (the kernel then forwards the service), or remove it there. |
| `show dataplane` prints lines with `%` under `Ethernet over MPLS` | VPP refused a step; the log has the same as `vpp ethernet over mpls`. It is tried again with the next change of that object. |
| Labelled packets arriving on a VPP port are dropped | Labels VPP cannot forward itself (VPN labels, next hops not through a VPP port) go to the kernel through the main table's door: the kernel needs `CONFIG_MPLS_ROUTING` and must have the label (`show mpls forwarding`). `show dataplane vpp mpls` shows VPP's entries. |
| Labels are exchanged but traffic is dropped | `ip -f mpls route`; `/proc/sys/net/mpls/conf/IF/input` must be 1; a kernel without MPLS logs `kernel MPLS routing not available`. |
| Small pings pass across the core, large transfers stall | MTU: each label adds 4 bytes. Set `mtu` on both ends of every core link ([MTU](configuration.md#mtu-and-jumbo-frames)) and check with `ping -M do -s 1472` from a customer host. |
| `cannot set interface MTU` in the log | The driver or a parent device does not allow the size. `ip -d link show IF` lists `maxmtu`; the parent of a VLAN device must be at least as large. |
| An OSPF, OSPFv3 or IS-IS instance in a VRF (`router ospf N vrf NAME`) has no neighbor | `show ip ospf vrf NAME interface` (`show ipv6 ospf vrf NAME interface`, `show isis vrf NAME interface`) must list the interface; `ip -o link show IF` must say `master NAME`; the log line `interface not ready, will retry` with `vrf=NAME` names the interface it waits for | The instance only opens interfaces enslaved to its VRF: the interface needs `vrf forwarding NAME`. If the interface is listed in `show ip ospf interface` instead, its lines went to the default instance (next row). |
| Log at start: `interface of the default instance is in a vrf: its routes go to the default table` | `show running-config`: the interface has `vrf forwarding NAME` and `ip ospf N area A`, and there is no `router ospf N vrf NAME` | A configuration from before VRF instances: the default instance runs on a VRF member, as it always did, and its routes go to the default table. Add `router ospf N vrf NAME` (or `ipv6 router ospf N vrf NAME`, `router isis TAG vrf NAME`) to move the interface into the VRF's instance. |
| A VRF instance's routes are in `show ip route vrf NAME` but the far PE never gets them | `show ip bgp vrf NAME`: they need `redistribute ospf` (or `ospf6`, `isis`) under `address-family ipv4 vrf NAME` | The VRF's BGP only exports what it originates or learns from CEs. |
| OSPF over an `ip unnumbered` link: no neighbor at all, though `monitor capture` shows hellos arriving | `cat /proc/sys/net/ipv4/conf/IF/rp_filter` and `.../all/rp_filter` | Reverse-path filtering drops packets from the neighbor's address, which is on no subnet of the link, until a route back exists: strict mode (1) always, loose mode (2) when no route covers it (no default route). The VM image sets 0 everywhere; on another host set both to 0 before starting bgprouter, and the same on a Linux neighbor. Also check that `ip verify unicast ... rx` is not configured on the interface. |
| OSPF over an `ip unnumbered` link: neighbor Full but no traffic | `ip route show PREFIX` must show `via NEIGHBOR dev IF onlink`; `ip neigh show dev IF` must show the neighbor's address `REACHABLE`, not `FAILED`; `show ip ospf interface` must say `Interface is unnumbered` | Without `onlink` the interface was not seen as unnumbered: it must have no IPv4 address but the borrowed /32. A `FAILED` neighbor entry means the other end does not answer ARP from an address on no shared subnet: turn `rp_filter` off there (see the row above), and on IOS check `ip unnumbered` on its side. Both ends must run point-to-point. |
| An OSPF external route is in `show ip ospf database` but not in the routing table | The LSA may have a forwarding address: on FRR `show ip ospf database external PREFIX` shows it. Run `show ip route ADDRESS` | The forwarding address must be reachable over an OSPF intra-area or inter-area route (RFC 2328 16.4), for a type 7 LSA inside the NSSA. Run OSPF, passively if need be, on the network it is in. |
| Routes redistributed inside an OSPFv3 NSSA do not leave the area | On the ASBR, `show ipv6 interface`: a global address on an interface of the area | Without a global address the type 7 LSA has no forwarding address, and border routers do not translate it. Give a loopback in the area one. |
| An IS-IS adjacency ends some seconds after an MTU was changed | The log line `MTU changed` on each router; `ip link show IF` at both ends | Hellos are padded to the MTU. Give both ends the same one; the adjacency returns by itself. |
| Log line `LSP is larger than the interface can send` | `lsp-mtu` (default 1492) of the router named in `lsp`, and the interface's MTU | Set `lsp-mtu` to at most the smallest link MTU minus 3 on every IS-IS router. Until then the neighbor misses the routes in that LSP. |
| `ospfv3 N ipv4 area A` is configured, and no neighbor appears | `show ospfv3 ipv4 interface IF` must list the interface; `debug ipv6 ospf` names what is dropped | The interface needs IPv6 (a link-local address, `show ipv6 interface IF`), and the neighbor an IPv4 address family with the same instance ID (64 unless set). FRR has none. A router that uses instance 64 for plain OSPFv3 does not set the AF-bit and is ignored. |
| An OSPFv3 virtual link stays down | `show ipv6 ospf virtual-links` gives the reason; `show ipv6 ospf database detail adv-router PEER` must show a /128 with `LA` in the transit area | `not reachable through the transit area`: no path inside that area. `no global address`: give this router one on an interface in the transit area. `announces no address`: the far end has no `virtual-link` with our router ID, or no global address there. Up without a neighbor: the timers or keys differ. |
| Routes from an OSPFv3 NSSA vanish elsewhere after `filter-list` or `prefix-suppression` | `show ipv6 route ADDRESS` for the forwarding address (`show ipv6 ospf database detail`) | The forwarding address must be reachable (RFC 5340 4.8.5). Permit it, or set `area N nssa translate type7 suppress-fa` on the border router. |
| OSPFv3 IPv4 neighbor Full, but the other router does not install our routes | `show ip interface brief`: an IPv4 address on the link | Our link LSA has no next hop for it then. Give the interface an address, or `ip unnumbered`. |
| `show ip route` has a prefix through OSPF, although OSPFv3 has it with a lower metric | `show ip route PREFIX` | OSPFv2 wins at the same distance: set `distance` in the OSPFv3 address family below 110, or under `router ospf` above it. |
| OSPF neighbor stuck with `dbd mtu mismatch` | The two ends of the link have different MTUs (`ours=` is the MTU the router uses now, `theirs=` the neighbor's). Set the same `mtu` on both. On the Cisco side OSPF uses `ip mtu`, which can differ from `mtu`. Where they must differ (a configuration from VyOS or FRR with `mtu-ignore`), set `ip ospf mtu-ignore` / `ipv6 ospf mtu-ignore` on the interface: one end is enough, because the router then advertises MTU 0. After an `mtu` change the log shows `interface MTU changed` within 2 seconds; before this release OSPF kept the MTU it started with until the interface left OSPF and came back. |
| OSPF does not run on an interface a `network` statement covers | The statement matches the interface's IPv4 address, rescanned every 2 s: check `ip -4 addr show IF` and that the prefix and wildcard cover it. Interfaces in a VRF are never matched. The log says `network statements match other interfaces` when the set changes. |
| OSPF does not advertise a secondary address | `show ip ospf database router` on a neighbor; `network` statements in `show running-config` | An interface enabled by a `network` statement advertises only the secondaries that a statement of the same area covers: add one, or use `ip ospf 1 area A` on the interface. A host address inside another subnet of the link (a VRRP address) and addresses of unnumbered links are never advertised. The log says `secondary addresses changed` when a change is picked up. |
| `default-information originate` advertises nothing | Without `always` the RIB needs a default route from another protocol (`show ip route 0.0.0.0`). A route-map that denies the default withdraws it. `show ip ospf` prints `Originating a default route` while it is advertised. NSSAs need `area N nssa default-information-originate`. |
| Neighbours route around the router after a restart | `max-metric router-lsa on-startup N` is in effect for N seconds (`show ip ospf`: `Originating router-LSAs with maximum metric`; the log says `max-metric router-lsa active=false` when it ends). |
| BGP routes from (or to) a neighbor vanish after `neighbor X filter-list NAME in\|out` | The as-path access list denies every path that matches no `permit` entry, as on IOS: end it with `permit .*` to filter only what the `deny` entries name. `show ip bgp filter-list NAME` lists the paths it permits. A change is applied by a soft reset (route refresh or the stored routes), not by resetting the session. |
| IS-IS neighbor up, but its IPv6 routes are missing | `show isis summary` and the neighbor's LSP in `show isis database detail`: IPv6 prefixes in the IPv6 topology on one router only. Both need `multi-topology` (FRR: `topology ipv6-unicast`), or neither; `transition` while you change over. |
| IS-IS with multi-topology: IPv6 does not use a link | The link needs an IPv6 link-local address on both ends (`show ipv6 interface IF`). `isis ipv6 metric` sets its cost, `isis metric` only without it. |
| Traffic avoids an IS-IS link after `mpls ldp sync` | The link has metric 16777214 until LDP is up across it: `show mpls ldp neighbor`, `show isis interface detail`. `mpls ldp igp sync holddown MS` limits the wait. |
| `another router purged this router's LSP` again and again | Two routers with one system ID (`net`), or one that corrupts LSPs. `originator` names it when that router sends the purge originator (`purge-originator`). |
| IS-IS drops during a planned restart although `nsf ietf` is configured | The neighbor must be a helper (bgprouter without `nsf ietf helper disable`, IOS); FRR is none. |
| FRR's `ospfd` crashes (`Received signal 11 ... ospf_spf_calculate_schedule_worker`) at the far end of a virtual link | A bug of FRR (10.2.1), which happens between two FRR routers as well: the router at the near end has an `area N range` that covers networks behind that FRR router, in the area the virtual link crosses. Remove the range, or replace the virtual link. |
| OSPF converges slowly after `timers throttle spf` or `timers throttle lsa` | During churn the back-off holds SPF (or an LSA) for up to MAX ms. `show ip ospf` shows `Current SPF hold time` and `SPF scheduled to run in`; the hold returns to START/HOLD after twice MAX without a run. Lower MAX if that is too long. |
| A neighbour's LSAs are retransmitted over and over | `timers lsa arrival` on this router is larger than the neighbour's LSA hold time: copies arriving sooner are dropped. Keep the arrival time below the neighbours' `timers throttle lsa` HOLD (FRR: `timers throttle lsa all`). |
| OSPF adjacency on a `key-chain` interface does not come up | `show key chain NAME`: a key must be `(sending)` and the neighbour's key id must be `[valid now]` for accepting on both routers; ids, strings and algorithms must match. `show ip ospf interface` says `no key valid for sending` when every send lifetime has ended (the interface then sends nothing). Lifetimes are UTC. The debug log names the reason a packet was dropped (`no key N valid for accepting`, `bad digest`, `authentication length`). |
| A redistributed route is missing from OSPF or BGP | The `redistribute ... route-map` denied it: check `match source-protocol` (the RIB protocol: `connected`, `static`, `ospf`, ...) and `match tag`. A route that matches no entry is denied. |
| A route leaked from another VRF is not advertised to the VRF's BGP neighbours | Only routes in the source VRF's BGP table go to the importing VRF's BGP: the source must learn them by BGP or originate them (`redistribute`, `network` in `address-family ipv4 vrf SOURCE`). The importing VRF needs a BGP address family. |
| The Internet is unreachable, or leaves through the wrong VRF, after a `route-target import` | The other VRF's default route was leaked too: `show ip route vrf NAME` marks the selected default `V>*` with `(vrf SOURCE)`. Deny it with an [import map](vrf-vpn.md#local-route-leaking), or give the VRF a default of its own with a distance below 200. |
| `PPPoE default route not installed` in the log | The kernel has a default route the router did not install (`ip route show default`, add `vrf NAME` for a VRF): from the system's network scripts or DHCP client. Remove it there; the session's default follows within a second. Up to 0.12 the line also came after every `reload live`, for the router's own route: harmless for traffic, but the RIB had no default until the session was dialed again. |
| PPPoE session stays at 1492 with `mtu 1500` | The concentrator does not offer RFC 4638. The source interface must really be 1508 (`show interfaces`), including the parent of a VLAN. |
| IPv6 prefix has a mapped BGP next hop but traffic stalls | Compare `show bgp ipv6 unicast`, `ip -6 route`, `ip neigh` and `ip -6 neigh` on the egress link. Check IPv4 reachability, ARP and IPv6 forwarding at the peer. Allow a five-second scan after ARP resolves. Check logs for `mapped gateway neighbor dump failed` or `mapped gateway neighbor update failed` and check for a conflicting permanent entry. |
| `cannot open session socket, retrying every second` from BFD | The session's source address or device is not there now; the message names both. For a neighbor in a VRF check that the `update-source` interface is in the same VRF (`show vrf`) and has the address. The router keeps trying, repeats the message at most every five minutes, and logs `session socket open again` when it works. |
| A BFD session in a VRF stays `down` while the peer sends | `show bfd peers` must show the session in the VRF of the interface toward the peer. Packets that arrive in another VRF are not counted for it (`show bfd peers counters`). If nothing is counted, check `net.ipv4.udp_l3mdev_accept` is 1 (the router sets it; read-only `/proc/sys` in a container needs it from outside) and `tcpdump -ni IFACE udp port 3784 or udp port 4784`. |
| Which side ended a BFD session | The log line `session state` with `to=Down` says it: `diag` is this router's reason, `remoteDiag` the last reason the neighbor sent. `diag="Control Detection Time Expired"`: nothing arrived from the neighbor for the detection time. `diag="Neighbor Signaled Session Down"` with `remoteDiag="Control Detection Time Expired"`: the neighbor heard nothing from this router. |
| Two BFD sessions for one eBGP peer with TTL security | With one hop, `show bfd peers` can show one Up and one Down. IOS XE typically answers single-hop and FRR multihop. The FRR lab checks the multihop session explicitly. If both stay Down, verify UDP 3784 or 4784 and the local address. A session that never came Up provides no failure detection. |
| Labeled unicast shows NoNeg or no routes | Run `bash lab/bgp-lu/verify.sh` after building the private lab image to check dual-stack exchange with FRR. Check `show bgp summary` on both peers for SAFI 4, then the unicast prefix detail for Label. FRR uses `address-family ipv4 labeled-unicast`. On IOS XE check `show ip bgp labels` and the neighbor's Invalid Labels counter. An outbound route map may need `set mpls-label`. For actual label push check `ip -d route`, `ip -6 route` and kernel MPLS support. Implicit null (3) leaves the packet unlabeled. |
| Route selected (`>`) but not in the kernel (`*` missing) | `-debug` log lines `fib install failed` / `fib install skipped`. MPLS routes are skipped when the kernel has no MPLS. |
| VRF routes missing | `show vrf detail` (route targets), `show bgp ipv4 vpn` / `show bgp l2vpn evpn` (were the routes received?), and the VRF's import map. |
| The server's port-channel does not come up on a new or restarted VTEP | `show evpn es`: `Member links are held down: start-up delay` for `ethernet-segment delay-restore time` (180 s by default) after the daemon starts, or `all uplinks are down` with `evpn multihoming core-tracking`, or `waiting until BGP with EVPN routes and the IGP have been up for the wait time`: look at `show bgp summary`, `show ip ospf neighbor` or `show isis neighbors`, and over MPLS at `show mpls ldp neighbor`. Without a session the links come up a minute after the delay. |
| The server bundles only the links to one VTEP | The LACP system ID differs: `show evpn es detail` on both, `cat /proc/net/bonding/bond0` on a Linux server. It comes from `identifier type 3 system-mac`, or `lacp system-mac`. |
| Broadcasts (ARP) do not reach a multihomed server | `show evpn es-evi` on every VTEP of the segment: exactly one must be the forwarder. None: the algorithms differ (FRR blocks if any VTEP does not use `preference`). |
| Broadcasts reach a multihomed server twice, or come back to it | More than one forwarder: the VTEPs do not see each other's type 4 routes (`show evpn es detail` must list both; check the ESI, and that the route reflector passes `l2vpn evpn` on). An error line in `show evpn es` says that the filter is not in place. FRR on plain Linux has no such filter ([limits](evpn-multihoming.md#limits)). |
| Traffic to a multihomed server uses one VTEP only | Normal with `redundancy single-active`. Else: `show evpn l2-nh` on the sending VTEP: one VTEP listed means that the other's type 1 routes are missing or have other route targets; `per MAC` means that the kernel has no FDB next hop groups. |
| Nothing passes on one of the ports of a single-active segment | Normal on every VTEP that is not the designated forwarder: `show evpn es detail` says `blocked`. If **no** VTEP forwards, it is the first `df-election wait-time` seconds after a start, or the VTEPs disagree about who is in the election: compare the lists of VTEPs. |
| After a start the links of Ethernet segments stay down: `ethernet segments: member links held down`, `waiting until BGP with EVPN routes and the IGP have been up` | Something that the others need is missing: `show bgp l2vpn evpn summary`, a neighbor of the IGP, and over MPLS the LDP session and a labelled path to every PE (`show l2vpn evpn`). After a minute the router serves the segments anyway. See [evpn-multihoming.md](evpn-multihoming.md#how-it-works) |
| Log line `ethernet segments: this router stood still, its ports stopped forwarding for them` | The daemon did not run for longer than a neighbor waits (`expected` names the timer, `late` says by how much): a paused or migrated VM, no CPU, or a deadlock. Another VTEP has taken over meanwhile, and this one joins the election again by itself. If it comes again: look at the host's load, and use a longer BGP hold time or BFD interval ([why](evpn-multihoming.md#when-the-daemon-dies-or-stands-still)). |
| Log line `ethernet segments: the time until which this router may forward cannot be set, so it stops forwarding` | The kernel refused an eBPF map operation (the error says why). The ports stay shut, and another VTEP should forward: give it the role with a higher `df-election preference`, and restart this daemon. |
| Log line `single-active ethernet segment not blocked: frames can loop through the site` | The kernel refused the tc program that blocks the port (the error says why; `CONFIG_NET_CLS_BPF` and `clsact` are needed). Shut the port until it is fixed. |
| Log line `routes of a vtep not used: its address is not of this vtep's address family`, or a VTEP is missing in `show evpn vni` | One of the two VTEPs has an IPv4 address and the other an IPv6 one. All VTEPs of a VNI must have the same family ([evpn.md](evpn.md#ipv6-underlay)). |
| Large packets between hosts are lost with an IPv6 underlay, small ones pass | VXLAN over IPv6 adds 70 bytes, 20 more than over IPv4: the underlay's `mtu` must be 1570 or more for hosts with 1500. |
| Hosts cannot reach their anycast gateway | `show fabric forwarding anycast-gateway`: the VNI must say `Anycast yes`; a line starting with `%` says what is missing. Hosts behind a VTEP without the gateway get no answer, because the other VTEPs keep theirs to themselves: configure it there too, or use `default-gateway advertise` ([evpn-irb.md](evpn-irb.md#a-central-gateway)). |
| Host routes of other VTEPs are missing in a VRF | `show evpn arp-cache` on the VTEP of the host: is the address `local`? Not listed: `IP learning` is `no`, the address is outside the interface's subnets, or the host has never spoken. Listed: `show bgp l2vpn evpn` must show the route with the L3VNI and the VRF's route target; the receiving VRF needs `vni` and an interface in a VNI that learns, or `evpn host-routes`. |
| A device in a VNI stopped receiving a multicast group after `multicast advertise enable` | It does not report the group with IGMP or MLD: `show l2vpn evpn multicast` does not list it on its port. Make it join, or use `multicast router interface` for its port ([evpn-multicast.md](evpn-multicast.md)). |
| `show l2vpn evpn multicast` says `flooding` | The reason is beside it: a kernel before Linux 6.4, no BGP session yet, more groups than the limit, or the daemon stood still. Nothing is lost, groups only go to every VTEP. |
| Every VTEP is `selective`, but the groups of other VTEPs are missing and their receivers get nothing | The route reflector drops EVPN route types 6 to 8 (FRR does). `show bgp l2vpn evpn` on the reflector must list them. |
| Hosts of different VNIs reach each other one way only | Strict `rp_filter` on `br<VNI>`, `net.ipv4.conf.all.rp_filter` not 0 (on the L3VNI's bridge, which has no address, loose mode drops too), or a VTEP without the VRF's `redistribute connected`. |
| Hosts reach their gateway, but no other VNI, perhaps only in IPv6 | Forwarding is off: configure `ip routing` and `ipv6 unicast-routing`. An EVPN gateway does not turn it on. |
| Log line `duplicate ip address` | Two hosts use one IP address, or two machines pass it back and forth. The line names VNI and address; `show evpn duplicate`. After fixing it, `clear evpn dup-addr vni N ip A`, or wait 180 s (with `freeze permanent` only clearing helps). |
| Log line `more addresses than one host can have` | More than 256 addresses answer from one MAC: a router or proxy ARP on an access port, or a scan. The rest is not advertised. |
| Log line `duplicate mac` | Two hosts use one MAC address, or a loop between VTEPs moves it back and forth. The line names VNI and MAC; `show evpn mac` shows where it is. |
| Log line `a mac that is static at another vtep was heard here` or `another vtep has learned a static mac of this one` | A second host has the address of a [static MAC](evpn.md#static-mac-addresses), there is a loop, or the host was moved without its `mac-address static` line. The line names the VTEP. Until it is fixed the frames go to the configured port. |
| Log line `a static mac is configured at two vteps` | Remove `mac-address static` from one of them, unless both ports are the same Ethernet segment. |
| A static MAC is not advertised | Its interface must be a `member interface` of the VNI and up. On a single-active segment only the forwarder advertises it. |
| A border gateway does not send a VRF's route on to the other domain | `show ip bgp vrf NAME PREFIX`: only the best path is sent on, and not when `Domain path` has one of this router's own `domain identifier`s: it has come back. Otherwise check `import ... re-originate` or `peer-type fabric-external`, the VRF's `rd` and route targets, and its export map ([vrf-vpn.md](vrf-vpn.md#border-gateways)). |
| Behind a `fabric-external` neighbor hosts of the same subnet are not reached | Only layer 3 crosses a border gateway: MAC routes are not exchanged with it. |
| A route of the other fabric is in `show bgp l2vpn evpn`, but not in the VRF of a gateway with `vni N fabric-external` | From a `fabric-external` neighbor only the `route-target ... fabric-external` lines count once there is one, and the route's VNI must be one of the VRF's two. `show vrf detail` lists both ([vrf-vpn.md](vrf-vpn.md#another-l3vni-in-the-other-fabric)). For addresses of hosts (type 2) the VRF also needs `evpn host-routes`. |
| `show vrf detail` says `Fabric-external L3VNI N: not used` or `Nothing is announced with it` | The VRF has no plain `vni` line, or no neighbor has `peer-type fabric-external` in address family l2vpn evpn. |
| `vni N fabric-external has the route distinguisher X, and so has vrf Y` | The second VNI's route distinguisher is `ROUTER-ID:N` (N modulo 65536), and a VRF has the same as its `rd` or by its own VNI. Change that `rd`, or one of the VNIs. |
| Log line `the host routes of another fabric need a hard reset` | The neighbor supports no route refresh, so it cannot send its type 2 routes again: `clear ip bgp NEIGHBOR`. |
| A type 5 route with `GW:` in `show bgp l2vpn evpn` is not in the VRF's table | With `enable-resolve-overlay-index` its gateway must be reachable in the VRF: `show ip route vrf NAME GATEWAY`. The host route comes from the type 2 route with the L3VNI of the VTEP the gateway is behind ([vrf-vpn.md](vrf-vpn.md#a-gateway-address-in-type-5-routes)). |
| Type-5 traffic not flowing | `ip neigh show dev l3br<VNI>` (router MAC entries), `bridge fdb show dev l3vx<VNI>`, and `ip route show vrf NAME`. |
| Anything about the WireGuard mesh does not work | `test wireguard mesh`, or `test wireguard mesh site ID` for one other site; on a small anchor `bgprouter anchor test`. It names the first fault and [what to do](wg-mesh.md#troubleshooting). |
| A WireGuard mesh site is missing or marked stale | `show wireguard mesh sites` (is its certificate near expiry, is it stale?), `show wireguard mesh paths` (handshakes, probes), and the log for `discovery route rejected` (the reason says which check failed). A stale site is one no anchor vouches for: it stays only while a direct session to it is established. |
| `show wireguard mesh paths` has `Problem:` lines, or the log says `wireguard mesh: a part does not work, the rest goes on` | The line names the device, site or file and the error. It is tried again every second, and the other tunnels go on. `wg-mesh-state.json`, `wg-site-cache.json` or `wg-paths.json`: the disk is full or read-only; the site keeps its last advertisement, and a change of its address does not reach the others until the file can be written. `advertisement`: `show wireguard mesh` has the reasons. A device name: `ip -d link show DEVICE`; a device of that name without the alias `bgprouter:wg-mesh` is somebody else's and is left alone. |
| A mesh tunnel stays on the second-choice path (IPv4), or changes between paths | The log has `wireguard mesh: path changed` with the reason, `show wireguard mesh paths` the next probe and its backoff (up to an hour after repeated failures). VRF tunnels go back only after `wg-ctl` has. `the probe failed` on a VRF device while `wg-ctl` is on the preferred path: that VRF's UDP port is blocked there. `no answer` again and again: neither path works. |
| `wireguard mesh: a part does not work` names `nftables` | Something else deletes or edits the table `inet bgprouter_wg`, often a firewall script with `flush ruleset`. It is loaded again within a second; let the script replace only its own tables. |
| `the small anchor does not run: ...`, exit status 78 | `bgprouter anchor` got a configuration with lines for a router. More on it: [wg-anchor.md](wg-anchor.md#troubleshooting). |
| The mesh is idle, `show wireguard mesh paths` says why | This site's certificate has expired or is revoked, its identity key is gone, or the configuration is incomplete. |
| `wireguard mesh: a damaged file is put aside` | A state file could not be read, after a disk error for example. The mesh runs without it and learns its contents again, and the file is kept as `FILE.damaged` for you to look at. Nothing else is to be done, but look at the disk. Revocation lists are not in these files. `wg-issuer.json` is never put aside: see `no join token is taken` below. |
| `show wireguard mesh` on a spoke: `Anchor ...: enrolling`, `no answer` | The anchor's enrollment port (UDP 51819, `enrollment port`) must be open from here, `anchor ... key` must be the anchor's current public key, and the anchor must accept the certificate: its `show wireguard mesh` counts requests by result and shows the last refusal. No count at all means that no packet arrives. |
| `show wireguard mesh` on a spoke: `Anchor ...: enrolled, no BGP session` for longer than some seconds | The tunnel works, and the anchor's enrollment was asked: something holds the session. On both ends, `show ip bgp neighbors` for the other's site ID says what: maximum-prefix (`automatic-sessions maximum-prefix`), a session that flapped and waits, a neighbor that is shut down, a firewall on `wg-ctl`. The spoke keeps asking, at most every 5 minutes when the anchor answers, and leaves the tunnel alone. |
| ... `it answered, but the tunnel does not come up` | The anchor's WireGuard port (UDP 51820) is closed, or the `port` of the `anchor` line is wrong. |
| `Warning: neighbor X: "tunnel-encapsulation wireguard" without "transport overlay" is ignored` | A configuration from before discovery moved into WireGuard: remove the neighbor ([upgrades.md](upgrades.md#wireguard-mesh-discovery-inside-the-tunnel)). |
| `Warning: no VPN routes are exchanged: the anchors pass on sites only` | The anchors are `discovery-only`: put `direct-peering` on every spoke. |
| Mesh path `no direct path: both sites are behind NAT` | The rest of the line says why nothing helps: no anchor that this site is enrolled with offers a relay (`relay` on the anchor; its `show wireguard mesh relay` says why it does not run), or `no nat-traversal`. Or give one of the two a public address or a forwarded port (`endpoint advertise ipv4 static ADDRESS`). |
| Two mesh sites behind NAT stay on the relay | `show wireguard mesh paths` and the log line `hole punching failed` have the reason. `another port per destination`: configure a fixed source port for the WireGuard ports on that NAT router, or accept the relay. `a firewall or NAT between the sites drops UDP`: a provider or firewall blocks it. `behind the same NAT`: it needs hairpin NAT, or a route between the two LANs. `off`: a site has `nat-traversal relay-only`. |
| Two mesh sites behind NAT have `No path yet` | `no anchor answers`: UDP 52000 to 52063 of the anchor is not open from here, or its relay is off. `not enrolled there`: both sites need an `anchor` line for that anchor, and it must trust both certificates. `the other site has not registered`: the other site is down, or cannot reach these ports. `limit of pairs`, `no port left`: `relay maximum-pairs`, `relay port ... count`. `does not relay`: it is `rendezvous-only`, and the holes could not be punched. |
| Relayed mesh traffic is slow or loses packets | `show wireguard mesh relay` on the anchor counts what a rate limit dropped for each pair: raise `relay rate-limit`. A control plane policy (`show policy-map control-plane`) limits these packets too. |
| A session of the mesh closes for `maximum-prefix` and returns after 5 minutes | The other side sends more than `automatic-sessions maximum-prefix` routes. |
| Direct sessions between mesh sites do not come up | `direct-peering` must be on at both ends, with a shared route target and a shared family; look for `unsupported capability` (the capability code differs) and check `max-sessions` at the far end. |
| A mesh certificate does not renew itself: `Renewal:` in `show wireguard mesh` | `the root has not approved renewals`: it was issued without `-renew-for`. `no answer yet`: no anchor of the `anchor` lines has an issuer that works, or it refuses; `test wireguard mesh` there has the reason. `last renewal that the root approved`: issue the next certificate by hand ([wg-mesh.md](wg-mesh.md#certificates-that-renew-themselves)). |
| `Issuer:` in `show wireguard mesh` has a problem | `ends soon`: give the issuer a new certificate. `no join token is taken`: `wg-issuer.json` is damaged: put it back from a backup, or delete it and make new tokens (all older ones are refused then, used or not). Renewals go on. |
| `bgprouter mesh join` gets no answer | UDP 51819 of the anchor, the time of the new site, and `test wireguard mesh` on the anchor, which lists the refused tokens. Running it again is harmless. |
| `the key store has only number N` or `is gone from the key store` in `show wireguard mesh paths` | The revocation list on the disk is older than one that was in force. A neighbor sends the newer one by itself; without neighbors import it again. |
| A revoked mesh site is still there | `show wireguard mesh sites` has the number of the list of each router. A router without the new one has no session, or runs a version from before lists. A typed `trust revoke` counts only where it is typed. |
| Mesh certificates are refused | Check the clock and `trust root-key` (or that every site holds the same `shared-secret key`); `show wireguard mesh sites` shows the serial and time left. |
| A new PPPoE client is missing from running configuration | Enter both `source interface eth0` and `ppp chap hostname USER` under the dial interface. Use `show pppoe` to verify the source. |
| A PPPoE session does not come up | `show pppoe` (worker state, kernel session), the log for the PPP negotiation, and that `/dev/ppp` exists (kernel PPP support). |
| `Fatal signal 4` from pppd right after `rcvd [LCP ConfReq ... <mru N> <asyncmap 0x0> ...]` (`debug` output), and the PPPoE client dials again and again | A bug of pppd 2.5.1 and 2.5.2 as Alpine up to 3.23 builds them, and so of VM images from before the move to Alpine 3.25 (upgrade the image): it dies when it refuses an option that is longer than what stands before it. Concentrators and L2TP servers built on pppd that offer an MRU and an asyncmap trigger it. Fixed in pppd 2.5.3 (Alpine 3.24). At the far end, the pppd option `default-mru` (no MRU offered) avoids it. |
| A subscriber fails CHAP or PAP against the PPPoE server | `username NAME password` must match the client's secret; the router's users are in the `# BEGIN bgprouter` block of `/etc/ppp/chap-secrets` and `pap-secrets` (a hand-written line for the same name outside the block may win: pppd uses the first match). `ppp authentication pap` needs the client to accept PAP. The unit `ppp-users` logs `PPP users not removed` when it cannot write the files. |
| `ppp: user refused` (WARN) | With `line`, `user`, `from` and `reason`; `show ppp all` keeps the last 32. The reasons are in [aaa.md](aaa.md#troubleshooting). |
| PPP logins with RADIUS take many seconds although the server answers at once | pppd's plugin looks up the router's host name first. The router keeps a line for it in `/etc/hosts` (`127.0.1.1 NAME`); the log says so if it cannot write the file. |
| `show pppoe server sessions` is empty while `show pppoe` lists kernel sessions | The records come from the ip-up script in the concentrator's temporary directory; sessions that were up before the concentrator restarted are not listed (a restart drops them anyway). A missing MAC (`-`) means pppd's plugin exported none. |
| Subscribers are refused: `PADI ignored - No free session slots` in the log | The pool or the session count is exhausted, or `sessions per-mac limit` is reached for that MAC (`attempted to create more than N session(s)`). |
| `ip http secure-trustpoint` is refused or the web UI is down | The trustpoint has no certificate (`crypto pki enroll` or `import`), the certificate expired or is not yet valid (check the clock), or the key pair is missing or does not match: `show crypto pki trustpoints` names the problem. A live change is rolled back with the reason. |
| TLS syslog with a trustpoint sends nothing | `show logging` shows the connection error: the server's certificate does not chain to the trustpoint's CA certificates or is not valid for the configured host name or address, or the server refused the router's client certificate (expired, or from a CA it does not trust). |
| Log says `certificate expires soon` or `certificate expired` | Renew: `crypto pki enroll NAME` (selfsigned, local CA) or a new CSR and `crypto pki import NAME pem ...`; then `write memory`. The web UI serves the new certificate at once; syslog uses it from the next connection. |
| Log says `no certificate from the CA`, or an ACME certificate is not renewed | `show crypto pki acme NAME`: last error, failures, next attempt. `validation failed` with `http01`: the name does not resolve to the router, or port 80 does not reach it (a port forward of port 80, a deny entry, the provider) | Fix it, then `crypto pki enroll NAME`. No way to open port 80: `authentication dns01`. The certificate in use stays until a new one is there |
| ACME: `the CA asked us to wait until ...` | A rate limit of the CA (`rateLimited` in the last error) | Wait; with `auto-enroll` the router comes back by itself. Try new setups against the CA's staging directory |
| ACME: `the web UI has port 80 ...` or `port 80 is in use on this router` | Something else has port 80 and cannot answer the challenge | Give the web UI another port, or `authentication dns01` |
| ACME: `dns update: ... NOTAUTH` or `REFUSED` | The DNS server does not take the key, or not for `_acme-challenge` names | Compare the key of the `ip ddns update method` with the server's, and its update policy |
| ACME: `the CA's terms of service must be accepted` | The CA has terms and the trustpoint lacks the line | Read them, then `enrollment protocol acme terms-of-service agreed` |
| ACME: `certificate signed by unknown authority` | The ACME server is a private CA's | Import its CA into a trustpoint and name it with `enrollment protocol acme ca-trustpoint` |
| No DHCPv6 leases | `show ipv6 dhcp binding`; the LAN needs an `ipv6 dhcp pool` whose address range lies in the interface's on-link /64, and clients must ask for IA_NA (SLAAC-only hosts never appear). |
| A downstream router gets no delegated prefix | `show ipv6 dhcp statistics`: `pd-no-prefix` means the local pool is exhausted (`show ipv6 local pool`); `no-pool` means a relayed request whose relay link address no `link-address` holds, or the pool's `vrf` is not the one the request arrives in. The pool needs `prefix-delegation pool` or a reservation for the router's DUID. |
| A delegated prefix is bound but unreachable | `show ipv6 dhcp binding`: `Via -` is a relayed request whose agent is not on a connected network, so the agent (`show ipv6 dhcp relay binding` on it) or a static route must route it; `show ipv6 route` shows the `D` route otherwise. The downstream router needs a route back (on bgprouter, `ipv6 address autoconfig` on its WAN). Log lines `delegated prefix routed` and `delegated prefix route removed` name prefix, next hop and VRF. |
| A saved configuration was rolled back | The log line after `configuration saved` gives the start error. The previous file is `<config>.bak`. |
| `STARTUP CONFIGURATION FAILED TO LOAD: running the last known good configuration instead` (ERROR) | The startup file does not load; the log names the error and what runs instead. The broken file is kept as `<config>.failed`. Compare with `show archive config differences startup-config running-config` if it loads at all, then `write memory` to save what runs, or fix the file and `copy FILE startup-config`. |
| `UNCONFIRMED CONFIGURATION ROLLED BACK BY RESTART` (ERROR) | The router restarted while a confirmed change was on trial: it runs the saved configuration. `show archive` has the details; apply the change again if it was wanted. |
| `confirmed commit not confirmed in time: rolling back` (WARN) | Nobody ran `configure confirm` in time; the configuration from before the trial runs again (revision source `revert`). |
| `% ... is on trial until ...` | Someone's confirmed change is waiting. `show configuration lock` names them; `configure confirm` keeps it, `configure revert now` rolls it back. `write memory` is refused until then. |
| `% the configuration is locked by USER` | Another session holds the exclusive lock (`show configuration lock`). It ends with that session; `clear configuration lock` takes it away. |
| `% Commit refused: the running configuration was changed by another session` | Someone else committed first. The CLI enters your lines again on top: check `show configuration` and `commit` again. |
| `% ... the secret is hidden (********)` | A configuration with a hidden secret was posted for a line the running configuration does not have (a new or renamed neighbor). Type the secret. |
| `WATCHDOG: health check failed, keep-alives stopped` (ERROR) | A health check of `watchdog` failed (`show watchdog` names it: the RIB or BGP lock held for half the timeout): the system resets when the timeout runs out unless it recovers (`watchdog: health checks pass again`). If it recurs, collect `show tech-support archive` and the goroutine dump (`kill -QUIT` the daemon) before the reset; raise `watchdog timeout` if the router is merely overloaded. |
| `watchdog: magic close failed; the system may reset` (WARN) | The device could not be disarmed at `no watchdog` or a clean stop (a driver with `nowayout`): the system resets after the timeout unless the daemon starts again and feeds it. |
| `eem: applet failed` (WARN, with the last line of output) | An event manager action failed: a `cli` command printed `% ...`, a `script` exited non-zero, or the run passed `maxrun` (`cancelled after maxrun`). `show event manager history events detail` has the trigger and output. Run the commands or the script by hand to see them. |
| `eem: applet still running, event skipped` | An applet's event came again while it ran: the event is not queued. `show event manager policy registered` counts them (*Skipped*). Shorten the actions or make the pattern more specific. |
| An applet never runs | `show event manager policy registered`: *Runs* 0. A `syslog` pattern is matched against the line without time and level (`msg="..." key=value ...`): test it against `show logging`; lines below info, or of a subsystem whose `logging` level hides them, are not seen. A `track` event needs the track object to change state (`show track`). |
| `sflow: cannot sample interface=IF` (WARN), `show sflow` shows `% ...` next to a data source | The interface does not exist (yet) or the packet socket failed. Nothing to do for an interface that comes later: the agent looks every second and starts sampling when it appears, also after it was deleted and created again. |
| The collector receives no sFlow, `show sflow` counts send errors | No route to the collector in its table (`sflow collector-ip A vrf V`: the VRF), or a firewall drops UDP 6343. `ping vrf V A` from the router. |
| sFlow sample counts look low or high | The rate is 1 in N of the packets the data source *receives*; traffic leaving through it is not sampled. Collectors scale by the sampling rate in each sample. |
| Packets of a WireGuard tunnel are all in `class-default` of the uplink | `show policy-map interface UPLINK`: it must say `Classified before encryption: wgN (N packets)` with a number that grows. No such line: `qos pre-classify` is missing on the tunnel, or the uplink's policy has one queue only. A line `needs a wireguard listen-port`: set one. `the classifiers cannot be loaded`: the reason follows ([qos.md](qos.md#wireguard-classes-from-inside-a-tunnel)) |
| A site matched by `server-name` is in another class | `monitor ip nbar` shows the name its connections really carry. No name: Encrypted Client Hello, or the connection was open before. Another site's name: the browser shares one connection ([qos.md](qos.md#site-names)) |
| `show ip nbar statistics` says *not active* | Nothing uses applications: it needs `ip nbar protocol-discovery` on an interface, an applied service-policy whose class-map has `match protocol APPLICATION` or `match protocol tls server-name`, or an applied policy route-map with it ([nbar.md](nbar.md)) |
| `application recognition: ...` (WARN) names a class-map or route-map | That line can never match: the control plane, `ip local policy` and the queues of an input policy cannot see applications |
| Much traffic is `unknown` | Connections from before recognition was turned on, VPNs, or connections without a server name. `show ip nbar statistics`: *over the limit* means that hosts open more connections than are looked at. `monitor ip nbar host A` shows what one host's new connections are taken for |
| An application is `ssl` | Its server name is not in the table: find it with `monitor ip nbar host A`, add `ip nbar custom NAME composite server-name ...` |
| Policy routing sends the first connection to an application the ordinary way | Nothing was known when its first packet came. Hosts that use the router's DNS server are recognised by its answer ([nbar.md](nbar.md#policy-routing)) |
| `nfnetlink_log: ...` in the log, component `nbar` retrying | The kernel lacks `nfnetlink_log` or `nf_conntrack_netlink`, or another program holds log group 187 |
| Intrusion detection inspects nothing | `show utd engine standard status` says why: a line that is missing, no signatures, not enough memory, an engine that ends. The same reasons are in the log, from `intrusion detection: ...` |
| `intrusion detection: the engine ended: ...` (WARN, with `effect` and `again_in`) | The engine crashed, hung or used more than `memory-limit`; the router starts it again. Repeatedly out of memory: choose fewer signatures or raise `memory-limit` ([intrusion-detection.md](intrusion-detection.md#memory)). `effect` says what the traffic does meanwhile |
| `intrusion detection: new signatures are not used` (WARN, with `err`) | A new set was refused, or checking it needs more memory than is free. Those in use stay. Correct the set or the choice, then `utd signature update` |
| `intrusion detection: the engine does not keep up` (WARN) | More traffic than the threads can read. Inspect fewer interfaces, choose fewer signatures, raise `cpu-threads` if CPUs are idle |
| Connections to one site fail since `threat protection` | `show utd engine standard logging events`: a `drop` with that address. If it is harmless: `signature id SID alert` or `disable` |
| All traffic of an interface stops after a start of the router | `fail close`: nothing passes until the signatures are loaded, or while there are none |
| A signature with `$HOME_NET` or `$EXTERNAL_NET` never matches | `home-network`: public addresses inside are not in the default |
| Downloads are slower with `utd enable` | Inspected interfaces are not offloaded, and each packet is read ([measurements](intrusion-detection.md#measurements)) |
| RESTCONF answers 403 or 404 to everything | `show restconf`: it needs `restconf` and `ip http secure-server`. A user with a parser view, or whose level `privilege` changes, cannot use it. |
| NETCONF clients cannot connect to port 830 | `show netconf-yang status`: it needs `netconf-yang`, `ip ssh server` and an SSH user, and a firewall rule for the port where SSH needs one. More in [netconf.md](netconf.md#when-it-does-not-work). |
| `write memory` or a change is refused: locked by session `netconf-N` | A NETCONF client holds the lock. `show netconf-yang sessions`; `clear netconf-yang session N` ends it. |
| `netconf: session refused` (WARN, with `user` and `reason`) | The user logged in but gets no NETCONF: it is off, the user has a parser view, or 16 sessions are open. The client only sees the connection close. |
| `netconf: a client does not read its notifications, session ended` (WARN) | The client subscribed and stopped reading. It has to connect and subscribe again. |
| gNMI clients cannot connect or log in | `show gnxi state` says what is missing: `gnxi secure-server`, a user with a `secret`. A firewall needs a rule for port 9339. More in [gnmi.md](gnmi.md#when-it-does-not-work). |
| `gnmi: a call failed` (ERROR, with `method`, `panic` and `stack`) | A bug in the router; the call ended, the others go on. Report it with the line. |
| `telemetry: receiver lost` (WARN, with `err`), `show telemetry ietf subscription N receiver` shows *Disconnected* | The collector cannot be reached, ended the call or refused the data. `gRPC status 12`: it does not have the service `gRPCMdtDialout`. `x509: ...`: `profile` must name a trustpoint with the CA, and the certificate must have the receiver's address. Another VRF needs `source-vrf`. The router tries again after at most a minute. |
| A telemetry subscription is *Invalid* | The reason is in `show telemetry ietf subscription N detail`: no filter or update policy, or a path that is not in the models of [restconf.md](restconf.md#models). |
| Telemetry messages are dropped | The receiver reads more slowly than the period sends: a longer period or a narrower filter. |
| `restconf: the native model does not hold the running configuration` (ERROR) | A gap in the model: the change was refused, nothing is lost. Use the CLI, and report it with the configuration. |
| `call-home: delivery failed, trying again` (WARN, once per message, with `err`) | A webhook or mail server cannot be reached or did not accept the message. `call-home test` repeats it now and prints the answer; `show call-home` has the last error and the next attempt. `x509: certificate signed by unknown authority`: a private CA needs `trustpoint`. `no such host`, `unreachable`: is the way out in a VRF (`vrf NAME` under `call-home`)? |
| `call-home: destination reachable again` (INFO) | The waiting alerts were delivered, with their original times |
| `call-home: destination refuses the message, dropped` (WARN) | Five refusals in a row (HTTP 4xx, SMTP 5xx): a deleted webhook, a wrong token, a `body` the service does not understand, wrong mail credentials. Correct it and check with `call-home test` |
| `call-home: a recipient was refused, the others got the message` (WARN) | One e-mail address of the profile is wrong |
| No alert came | `show call-home`: a `%` line names what the profile lacks. `show call-home alerts`: `pending` waits for `hold-time`; an object that was never up is not missed. `show call-home history`: was the alert made and the severity of the subscription too high for it? |
| Too many alerts | `exclude GROUP OBJECT` for ports and neighbors that come and go; a longer `hold-time`; `severity warnings` leaves out changes and starts |
| The History tab or `show history` says nothing is recorded | `history` is not configured; or it started less than 20 seconds ago (a rate needs two readings) |
| A gap in every graph | The router was off, or the clock was in doubt: `show history events` lists the starts and clock changes |
| `history: the clock does not fit what is recorded, waiting for it to be set` (WARN) | The clock is well behind the newest recorded value, or jumped ahead by more than a day. Recording goes on when NTP has set it (`show ntp status`), or after 15 minutes with the clock as it is, which drops what is newer |
| `history: cannot be saved, trying again at the next save-interval` (WARN), `show history` prints *Saving failed* | The disk is full or read only (`show file systems`). The history stays in memory |
| `history: the saved history cannot be used, starting with an empty one` (WARN) | `/var/lib/bgprouter/history.db` is damaged. The next save replaces it |
| `show history`: *N series are not recorded* | `max-series` is reached: raise it (24 KB each), or leave out interfaces with `exclude interface` |
| `spanning tree: bpduguard error-disabled port` (WARN), `*ERR_DISABLED` | A switch, or a host that bridges, is on a port that must have none. Remove it, then `shutdown` / `no shutdown` or replug the cable |
| `spanning tree: loop guard blocked port` (WARN), `*LOOP_INCONSISTENT` / `*LOOP_Inc` | The link is up but the neighbor's BPDUs stopped: a fiber broken in one direction, a hung neighbor, or a neighbor that now filters BPDUs. It recovers with the next BPDU |
| `root guard blocked` (WARN), `*ROOT_INCONSISTENT` / `*ROOT_Inc` | The switch behind a `guard root` port has a better priority. Raise its priority value, or lower this network's root's |
| `spanning tree: inconsistent peer VLAN, port blocked` (WARN), `*PVID_Inc` | The native VLAN differs at the ends of the trunk. `show spanning-tree inconsistentports` lists the VLANs; set the same `switchport trunk native vlan` |
| `spanning tree: inconsistent port type, port blocked` (WARN), `*TYPE_Inc` | One end is a trunk and the other an access port |
| `spanning tree: dispute, the neighbor does not hear this port` (WARN) | An inferior designated port is forwarding on the same link: the link passes frames in one direction only. The port stays blocked meanwhile |
| MST instances follow instance 0 on a trunk (`Bound(...)`), the load is not shared | The two switches are not in one region. Compare name, revision and digest in `show spanning-tree mst configuration digest` (upper and lower case count in the name); one VLAN more on one side is enough |
| `"spanning-tree mode rapid-pvst" without "spanning-tree extend system-id"` (WARN) | An older configuration, in which `rapid-pvst` meant one tree. Add the second line for a tree per VLAN; saving writes `mode rstp` otherwise |
| `rstp: the kernel kept its own spanning tree` (WARN) | bgprouter runs in a container or a network namespace. Modes `rstp`, `mst` and `rapid-pvst` need the VM image or the host; meanwhile the kernel's 802.1D runs, one tree |
| `spanning tree: could not set the state of a port in its VLANs` (WARN) | The kernel is older than 5.6, or something else runs a spanning tree on `sw0`: use mode `rstp` |
| A VLAN does not pass a trunk in mode `rapid-pvst` | The VLAN must exist here (`vlan N`), be allowed on the trunk at both ends, and forward in `show spanning-tree vlan N` |
| `port-security violation, port err-disabled interface=IF address=MAC` (WARN) | A port with `violation shutdown` saw one source address too many and was taken down. `show port-security interface IF` names the address; remove the extra device, then `clear port-security all interface IF`. |
| `port-security violation interface=IF address=MAC frames=N` (WARN) | `violation restrict`: frames from addresses beyond the maximum are dropped and counted. Raise `switchport port-security maximum` if the addresses are legitimate (a phone with a PC behind it needs 2). |
| `bridge keeps its MAC address bridge=sw0 mac=MAC` (INFO) | The address of the switch and its VLAN interfaces from now on, whatever happens to its ports ([layer2.md](layer2.md#mac-address-of-the-switch)) |
| `layer 2 port is in use elsewhere interface=IF master=DEV` (WARN), the port carries no traffic | The port's device was recreated and something else (a script, a network manager, a hypervisor) put it into `DEV`. The router leaves it there until the next configuration change. Take it out (`ip link set IF nomaster`), or make any configuration change, and stop whatever claims it. |
| `layer 2 port came back but cannot be set up, will retry` (WARN) | The kernel refused one of the port's settings; the error names the command. It is tried again every few seconds. |
| `interface is in use elsewhere interface=IF master=DEV` (WARN), the interface has no address | The same for a routed interface: its device was recreated and something else put it into `DEV`. Take it out (`ip link set IF nomaster`) and the router sets it up. |
| `interface came back but cannot be set up, will retry` (WARN) | The kernel refused the VRF or the link state; `err` has the reason. It is tried again every few seconds. |
| Hosts behind a port-channel are unreachable after an unrelated configuration change, `bridge vlan show dev poN` is empty or `poN` has no members | Releases up to 0.3.0 made every LACP port-channel again with each layer 2 or interface change, without its members and VLANs. Upgrade; until then one more change of an interface repairs it, and the one after that breaks it again. |
| `port security not enforced` (WARN), `show port-security` starts with `% Port security is not enforced` | The table `bridge bgprouter_portsec` could not be loaded; usually the kernel has no nftables bridge family (`CONFIG_NF_TABLES_BRIDGE`, missing in Docker Desktop's WSL2 kernel). Frames are not limited. |
| `port err-disabled interface=IF cause=C reason=...` (WARN) | Port security, storm control, UDLD, BPDU guard (`bpduguard`) or port access control (`security-violation`, `coa-disable`) or link OAM (`oam-remote-failure`, `link-monitor-failure`) shut the port down. Remove the reason, then `clear errdisable interface IF`; or let it recover by itself: `errdisable recovery cause C` ([switching.md](switching.md#err-disabled-ports)) |
| `storm detected interface=IF traffic=T` (WARN) | More of that traffic than the `storm-control` level: a loop, a broken NIC, or a level that is too low. `show storm-control` shows the current rate. Neighbor discovery and routing protocols count as multicast |
| `show vpc` says *idle*, or a vPC does not come up | See [Multichassis port-channels](#multichassis-port-channels) |
| `port mirroring not in effect`, `storm control not in effect`, `private VLANs not in effect; their ports carry no traffic`, `cdp/udld err="CDP and UDLD frames are bridged as well ..."`, or `not fully in effect` (WARN) | The kernel refused an eBPF program or a tc filter: the message says which. The kernel needs `CONFIG_NET_CLS_BPF` and `CONFIG_NET_CLS_ACT` |
| `CFM: remote MEP down, its continuity checks stopped` (WARN) | The remote MEP was heard and is not any more: the path from it is broken, or its device restarted. `traceroute ethernet mpid N ...` shows how far the frames get |
| `CFM: a continuity check does not belong here reason=...` (WARN) | Another service name, interval, MEP ID or level at the other end, or two services that are connected by mistake (`Cross-connected`). `show ethernet cfm errors` has the details |
| `CFM: a configured remote MEP is missing` (WARN) | `continuity-check static rmep` is set and a MEP of `mep mpid` was never heard |
| `CFM: fault alarm defect=D` (WARN), `CFM: fault cleared` | See the [table of defects](ethernet-oam.md#defects-and-alarms) |
| An Ethernet SLA operation says `No connection` | The detail names the reason: no such domain or MEP here, or no continuity check from the MEP ID was heard yet (use `mac-address` if the other end sends none). The result comes at the end of the aggregate interval, 15 minutes by default |
| A MEP hears nobody although the path works | `show ethernet cfm maintenance-points local`: is it idle, and why? Domain name (`id`), service name, level and interval must be the same at both ends. IOS names the domain and service in the frames as they are configured; a short service name that is a number is sent as a number |
| `link oam: session down why=...` (WARN), `link oam: remote failure` (WARN) | The other end fell silent, or says what is wrong with it: `show ethernet oam statistics` has the events. `active send local` in `show ethernet oam summary` means that nobody answers: link OAM is off there, or both ends are passive (`passive wait`) |
| `link oam: errors on the link` (WARN) | The port receives damaged frames: cable, plug or transceiver, or a duplex mismatch. `link oam: the other end reports errors` is the same for the frames this router sends |
| `ring protection: state Protection` (WARN) | A link of the ring has failed: `show ethernet ring g8032 status` on the nodes; `F` in `brief` marks the port |
| `ring protection not fully in effect; the ports concerned carry no traffic` (WARN) | The kernel refused a program or a VLAN, `err` has the reason. It is tried again every few seconds |
| A VLAN does not pass a ring, or only on one node | It is in no instance's `inclusion-list` there: `show ethernet ring g8032 status` lists VLANs that do not pass, and why a ring or an instance does not run |
| A ring stays in `Pending` | The owner's wait-to-restore timer runs (5 minutes by default), the ring is `non-revertive`, or no node is `rpl ... owner`. Or its messages get lost: the VLAN of the `aps-channel` must be on every ring port of every node, with the same `level` |
| `another node owns the ring protection link` | Two nodes have `rpl ... owner`. Each blocks its port, so the ring is cut in two: leave one |
| A port carries no traffic, `show ethernet oam discovery` says *this port sends back what it receives* | The other end started a remote loopback. It ends there, or here with `no ethernet oam remote-loopback supported` |
| `ethernet oam: cannot make the device oam0`, `ethernet cfm err=...` (WARN) | The kernel refused the dummy device or an eBPF program; nothing of CFM is in effect |
| `show monitor` says *Operation: down* | The reason is behind it: no such interface, session shut down (ERSPAN sessions need `no shutdown`), an ERSPAN setting missing |
| The analyzer sees ERSPAN fragments, or half the frames | A copy with its headers exceeds the path's MTU: `mtu 1400` or less in the session's `destination`, or a larger MTU on the path |
| The analyzer sees every frame twice | It is received on one source port and sent on another: use `rx` |
| Hosts in a private VLAN do not reach the gateway | `private-vlan mapping LIST` is missing on the VLAN interface, or lacks their secondary VLAN. `show interfaces private-vlan mapping` counts what it dropped |
| A private VLAN port passes nothing | `show vlan private-vlan` names the reason in the port's state: the association with the primary VLAN is missing, a VLAN has the wrong type, or the kernel refused the classifiers |
| Private VLANs do not work across a trunk | The other switch must have the same private VLANs and associations, and the trunk must allow the secondary VLANs too |
| `show cdp neighbors` is empty | CDP is off by default, here and on many devices (Cisco: `no cdp run`). `show cdp traffic` counts what was not understood; `show cdp interface` says if VPP forwards the port |
| `CDP: the ends of the link disagree` (WARN) | Native VLAN or duplex differ between the two ends. With differing native VLANs, untagged frames change their VLAN on the way |
| `UDLD shuts the port down interface=IF state=S` (WARN) | The link carries frames in one direction only, or its fibres lead to different ports: check both fibres and the transceivers. Then `udld reset` |
| UDLD does nothing on a port | `udld enable` covers fibre ports only; use `udld port`. The other end needs UDLD too: `show udld` then stays at *Unknown* |
| A telephone does not get its voice VLAN | It learns it from CDP or LLDP-MED: is `cdp run` or `lldp run` configured, and allowed on the port? `show cdp neighbors IF detail` and `show lldp neighbors detail` show whether the telephone is heard |
| A device behind a secure port stops working after another was plugged in | The learned addresses do not age: the first ones stay until the link drops or `clear port-security dynamic interface IF`. |
| A port with [MACsec](macsec.md) passes nothing, `show macsec` says `Not secured, closed` | The line `Problem` names what is missing. Without one, `show mka sessions`: `Init` means that no peer answers: is MACsec configured there, with a key of the same name (CKN), and does everything between the two pass EAPOL (Ethernet type 0x888e to 01:80:c2:00:00:03; most switches do not)? |
| `show mka statistics` counts `bad integrity check` or `unknown key name` | The key (CAK) differs, or its name (CKN) |
| `dot1x: no key for MACsec why=...` (WARN) | The login was accepted, but the RADIUS server sent no key or did not name it: see [what the server needs](macsec.md#hosts-keys-from-8021x). EAP-MD5 never has a key |
| `macsec: ports that must be secure are kept closed` (ERROR) | The kernel refused, mostly because it has no MACsec (`CONFIG_MACSEC`); `show macsec` has the reason. The ports are closed on purpose and are tried again every second |
| MACsec is secured, small packets pass and large ones do not | The link does not carry frames that are 32 octets larger: see [MTU](macsec.md#mtu) |
| `show macsec` counts many `replayed or late` frames | Something between the ends reorders frames (a provider's network, several queues): raise `macsec replay-protection window-size` |
| No host gets through on an interface, not even to the router (SSH, ping) | It has [`ip subscriber`](subscribers.md): `show subscriber interface` says what is missing. From the console, `no ip subscriber l2-connected` opens it |
| `subscribers: host refused reason=...` (WARN), `show subscriber session` lists it | `refused by the RADIUS server`: its user name is the MAC address as `0200.0000.0011`, its password the one of the `authorize` line, or `cisco`. `no server answers`: `show aaa servers`. Anything else is something the server granted that does not exist here. After the correction `clear subscriber session identifier mac-address` lets the host try at once; otherwise it is left alone for a minute |
| `subscribers: address refused` (WARN) | The host uses an address that another session has, that is not of the interface's network, or that is not the one the server gave it |
| `subscribers: speed problem="policy-map ... is more than one rate"` (WARN) | A session has [one rate per direction](subscribers.md#speed): it got the policy's total |
| `subscribers: too many hosts wait for an answer` in the log or in `show subscriber session` | A [flood](subscribers.md#floods-and-forged-addresses), or servers that answer slowly. Real hosts get in at a later try |
| `subscribers: no queues; what goes to the hosts is policed` (WARN) | tc refused the classes; the text says why. It is tried again |
| `subscribers: the interface cannot be controlled and is kept down` (ERROR) | The kernel refused the programs. The interface is down on purpose: it would be open to everybody |
| `subscribers: an accounting server was not told that the router has booted` (WARN) | It did not answer for a minute. It may show sessions of before the boot as open |
| `dot1x: host authorized` / `dot1x: host no longer authorized cause=N` (INFO) | A session of [port access control](dot1x.md) began or ended. The cause is the RADIUS Acct-Terminate-Cause: 1 logoff, 2 link lost, 4 no traffic, 5 session time over, 6 cleared or ended by the server, 20 login failed, 21 settings changed or the host moved, 22 port disabled |
| `dot1x: authentication failed why="rejected by the server"` (INFO), `show authentication sessions` says `Unauth` | The server's log has the reason. For MAB the user name and the password are the MAC address in lower case without separators |
| `dot1x: authorization failed why=...` (WARN) | The server accepted the host but named something that this router cannot give it: a VLAN or access list that does not exist here, bad entries. The host stays out. Create it, or correct the server |
| `dot1x: the server's VLAN and access list are ignored` (WARN) | `aaa authorization network default group radius` is missing |
| `dot1x: no RADIUS server answered` (WARN) | `show aaa servers`: unreachable, wrong key, or this router is not a client of the server. Hosts stay out unless `authentication event server dead action authorize` is set |
| `port err-disabled cause=security-violation reason="a device too many: MAC"` (WARN) | More MAC addresses than the host mode allows. Remove the extra device, or use `multi-domain`, `multi-auth` or `violation restrict`, then `clear errdisable interface IF` |
| `dot1x: the port cannot be controlled and is kept down` (ERROR) | The kernel refused the programs or a map; the text says which. The port is down on purpose, and is tried again every 10 seconds |
| `dot1x supplicant: login failed reason=...` (WARN), `show dot1x supplicant` says `held` | The router's own login at its switch. *unknown authority*: the trustpoint has another CA than the one that signed the server's certificate. *expired or is not yet valid*: look at the router's clock too. *is not valid for any names* or another name: `server-name`. *unknown user or wrong password*: the credentials. *refused the login* without a reason: the server's log has it |
| `show dot1x supplicant` says `no authenticator` | The switch does not answer: it has no 802.1X on the port, or the port is not up there yet (spanning tree) |
| `dot1x: IF: open, because 802.1X is off` (WARN) | `port-control auto` without `dot1x system-auth-control`: as on IOS, the port passes everything |
| A host without 802.1X takes 90 seconds to get in | Three identity requests come first: shorten `dot1x timeout tx-period`, or use `authentication order mab dot1x` |
| A silent device (a printer that never sends) never gets in | MAB needs a frame from it. `authentication control-direction in` lets requests from the network reach it, so that it answers |
| An authorized host loses its access two minutes after bgprouter stopped | By design: the ports close when nobody watches them. Start it again |
| `radius dynamic-author: request dropped` (WARN) | A CoA or Disconnect request from an unknown address, with a wrong key, or with a clock more than 5 minutes off (`show ntp status`) |
| `lan guard: frame dropped reason="..." interface=IF mac=MAC address=A frames=N` (WARN) | A guard of [lan-guard.md](lan-guard.md) refused frames of that host. An attack, or a legitimate host the guard does not know: see the next rows. Once a minute per host and reason. |
| A host with a fixed address lost its connection after `ip arp inspection` or `ip verify source` was turned on | It has no binding. `show first-hop-security violations` lists it: add `ip source binding`, or trust the port. Use `first-hop-security monitor vlan N` to find such hosts before anything is dropped. |
| No client gets an address after `ip dhcp snooping vlan N` | The port toward the DHCP server (or the switch in front of it) is not trusted: `DHCP server message on an untrusted port` in `show ip dhcp snooping statistics`. Add `ip dhcp snooping trust` there. Clients behind another switch or relay that adds option 82 need `ip dhcp snooping information option allow-untrusted`. |
| A host that moved to another port has no IPv4 | `ip verify source` binds the address to the port: the host needs a DHCP exchange there (reconnect it, or renew), a static binding needs the new interface. |
| IPv6 stopped for a device after its network card was replaced | ND inspection keeps its address for the old MAC address while the old port has a link, up to 24 hours: `clear ipv6 neighbors binding X:X::X`. |
| `lan guard not enforced` (WARN), show commands start with `% Not (fully) enforced` | The kernel refused the eBPF program, a map or its attachment; the text says which. Frames are not checked. |
| `lan guard: the port holds as many IPv6 addresses as it may` (WARN) | A host uses very many addresses (or floods claims). Raise `limit address-count` in an `ipv6 nd inspection policy` if it is legitimate, such as a hypervisor. |
| `lan guard: a host claims an address of this router` (WARN) | A host answers for the router's own IPv6 address: an attack or a duplicate address. The claim is refused under ND inspection. |
| `kron: occurrence failed` (WARN, with the last line of output) | A scheduled command reported an error or ran over 5 minutes. `show kron schedule detail` has the output; run the commands by hand with `bgprouter cli -c "..."` to see them. |
| `CLI session refused: session-limit reached` (WARN) | `line vty` / `session-limit` is reached: `show users`, `clear line vty N`. root (console, API socket) is never refused. |
| `web UI: too many failed logins, source blocked` (WARN) | A source passed `login block-for`'s attempts (or 5 a minute). `show login` lists blocked addresses and how long they wait. |
| `configuration backup failed` (WARN, with `url`, `file`, `trigger`, `err`) | A remote copy (`archive` / `path URL`) did not upload. `show archive` shows the last error. HTTP: the status names it (401/403 password, 404/405 the server does not accept PUT there). scp/sftp: `Host key verification failed` means the server's key changed (remove the old line from root's `~/.ssh/known_hosts` after checking), `Permission denied (publickey)` that root's public key is not on the server, `the OpenSSH client is not installed` that the image has no `scp`/`sftp`. The local revisions are unaffected. |
| `configuration archive: revisions are not being written; changes still apply` (WARN, logged once until writes work again) | The archive directory is not writable (for example a read-only configuration directory) or the disk is full. Changes are made; only their records are missing, so `rollback` cannot reach them. Free space or point `archive path` at a writable directory; `configuration archive: revisions are written again` confirms it. |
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

### BGP address families

Activating or deactivating a family on an established session (`neighbor X activate`,
`no neighbor X activate`, a peer group's activation, `bgp default ipv4-unicast`) resets
that session only, as on IOS: the families are OPEN capabilities. The log says
`address families changed: resetting the session to renegotiate capabilities` with the
families added (`+`) and removed (`-`). Routes of a removed family are withdrawn in both
directions when the session goes down. See
[configuration.md](configuration.md#bgp-address-family-activation).

| Symptom | Check | Action |
|---|---|---|
| A session flapped after a configuration change | The log line above, with the changed families | Expected: family changes renegotiate the session. Make all family changes of a neighbor in one commit to reset it once. |
| Neighbor stays `Idle`, `show ip bgp neighbors` says "not active in any address family" | `Address families configured: none` | Activate a family (`neighbor X activate` in its address family), or `bgp default ipv4-unicast` for IPv4 unicast. |
| A family shows `NoNeg` in `show bgp all summary` | `Address families configured` and `negotiated` in `show ip bgp neighbors X` | The peer did not activate the family: activate it there too. |
| An IPv6 neighbor also negotiates IPv4 unicast | `show running-config` under `address-family ipv4 unicast` | As on IOS, every neighbor is active in IPv4 unicast by default: add `no neighbor X activate` there, or `no bgp default ipv4-unicast`. |
| A hand-written configuration gives a neighbor IPv6 unicast it does not activate | The configuration lacks the `bgp default ipv4-unicast` line, so it is read as written for earlier versions | Add `bgp default ipv4-unicast` (or `no ...`) under `router bgp`. |

### BGP backup paths, filters and slow peers

| Symptom | Check | Action |
|---|---|---|
| No `Backup via` in `show ip route PREFIX` | `show ip bgp PREFIX`: a second usable path (`*`) with another next hop | A route reflector sends only its best path: use ADD-PATH or best external there. A second path with the same next hop is no backup. |
| Traffic stops for the hold time although a backup is installed | Log: `backup paths: forwarding changed` is missing | Nobody noticed the failure. Configure BFD with the neighbor. |
| Packets loop for a moment after a switch | The backup router's route for the prefix | It still points here. It must prefer its own exit, or learn of the failure too. |
| ORF is configured but nothing is filtered | `show ip bgp neighbors X`: `Outbound route filter` negotiated? | One side must `send`, the other `receive`. The sender needs an inbound prefix-list in that family. |
| Routes come 30 seconds late; log `no outbound route filter received` | The neighbor said that it sends a filter and did not | Fix the neighbor, or remove `receive`. |
| Log `outbound route filter ignored` | The error in the line | The neighbor sent a list that is malformed or longer than 50000 entries. |
| Log `slow peer detected` | `show ip bgp summary slow`; load and path of the neighbor | The neighbor or the way to it is too slow. `split-update-group dynamic` keeps the queue short meanwhile. |
| A route is not advertised, `Not advertised: installation in the forwarding table failed` | Log `fib install failed` | The kernel or VPP refuses the route, usually for its next hop. It is advertised when a retry succeeds. |
| An AIGP metric does not arrive | `neighbor X aigp` on **both** sides, in the same family | It is dropped without a message where it is not enabled. |

### BGP link state

| Symptom | Check | Action |
|---|---|---|
| The controller gets nothing | `show bgp link-state summary`: `NoNeg`? `show bgp link-state sources`: any source? | Activate the neighbor in `address-family link-state link-state` on both sides, and configure `distribute link-state` under the IGP. |
| `sources` says `The protocol is not running` | `show ip ospf`, `show ipv6 ospf`, `show isis` | The IGP is configured but does not run: see its log. |
| A router or a link is missing | `show ip ospf database router ADDRESS` or the LSP: do both ends report the link? | One-way links and routers that cannot be reached are left out on purpose. |
| Another area is missing | | A router reports only areas and levels it is in. Distribute in each area, with the same `instance-id`. |
| The session to an FRR neighbor resets again and again with `UPDATE Message Error/Optional Attribute Error`; FRR logs `Link NLRI has no Link Descriptor TLVs` | FRR's log | FRR 10.7 refuses links without descriptors, which IS-IS makes for LANs and which RFC 9552 allows. Do not distribute IS-IS toward it, or use another collector. |
| The controller shows two networks as one, or one as two | `[I0x..]` in `show bgp link-state` | The `instance-id` must be the same within one IGP domain and differ between domains. |
| A prefix has `srv6_locator` and no `metric` | `show isis segment-routing srv6 locators`, `show ipv6 ospf segment-routing srv6 locators` | It is a locator only: the IGP does not announce it as an ordinary prefix, which is right for one of a flexible algorithm. |
| Changes arrive late | `sources`: `A change is waiting for the throttle timer` | Lower `throttle`. |
| `No link-state attribute` in the details | Logs on the way: `malformed attribute discarded`, `link-state attribute not advertised` | A router on the way dropped it: malformed, or too large for a message. |
| Log `link-state nlri cannot be parsed: the address family is ignored until the session is reset` | The neighbor's version | It sent link state that cannot be split into routes. The other families go on. After the neighbor is fixed: `clear ip bgp ADDRESS`. |
| SRv6 SIDs from GoBGP are missing; `malformed link-state nlri ignored` says `its tlvs are not in ascending order` | GoBGP's version | Upgrade GoBGP to 4.12. Up to 4.11 it writes a SID before its topology, which RFC 9552 calls malformed. |
| Log `malformed link-state nlri ignored` | `reason` in the line; `show ip bgp neighbors` counts them | The neighbor violates RFC 9552; the named routes are missing here. |

The lab [lab/bgpls](../lab/bgpls/verify.sh) checks the family against FRR 10.7.1, which reads link state
and makes its own, and GoBGP 4.12: `bash lab/test.sh interop:bgpls`.

### BGP graceful restart

With `bgp graceful-restart` ([configuration.md](configuration.md#bgp-graceful-restart)),
`rc-service bgprouter restart` (or `SIGTERM` to a daemon started by hand, or a change that
needs a full restart) restarts without disturbing forwarding: the kernel keeps the BGP
routes, the neighbors keep ours as stale, and the new process takes over both. The lab
measured no lost ping across a planned restart (`lab/gr/verify.sh` against FRR, IPv4,
IPv6 and a VRF; `lab/scenarios/restart.sh` against a bgprouter peer). `rc-service bgprouter
stop` is a full stop: routes removed, Cease (Hard Reset) sent.

The log tells the story: `graceful stop: BGP routes stay in the kernel` when the old
process stops, `graceful restart: restarting kernel_routes_kept=N planned=true` when the
new one starts, and `graceful restart: converged reason="End-of-RIB from every neighbor"
after=... stale_routes_deleted=N` when it has every neighbor's routes again and deleted the
kernel routes nobody announced. `waiting_for_a_path=N` counts routes that are still announced but
have no way to their next hop yet; they [stay until they do](routing.md#routes-that-wait-for-a-path),
and `no kept route waits for a path any more` ends that. `show ip bgp neighbors` shows the same under
`Graceful restart:`. Things to know:

- The new process must start within the neighbors' `restart-time` (ours, default 120 s);
  after that they flush our routes.
- Until it converges, the router keeps its own End-of-RIB back; a neighbor that stays down
  delays that until `select-defer-time` (default: `restart-time`). Neighbors that are shut
  down, dynamic or do not do graceful restart are not waited for, and an instance without
  neighbors (and without listen ranges or the WireGuard mesh) does not wait at all.
- The other kernel state already survives a restart: nftables rules and conntrack
  (NAT bindings), VRF devices and addresses. OSPF routes survive too when OSPF restarts
  gracefully as well (`nsf ietf`, see [OSPF graceful restart](#ospf-graceful-restart)), and so do IS-IS
  routes with `nsf ietf` under `router isis`; static routes are removed and written again, as before.
- On VPP the dataplane restarts with the daemon, so forwarding is interrupted anyway; the
  router then says so to the neighbors (no forwarding bit) and they flush at once.

| Symptom | Check | Action |
|---|---|---|
| Neighbors flushed our routes during a restart | `show ip bgp neighbors X` on the neighbor: does it list our graceful restart capability? FRR: `show bgp neighbors X graceful-restart` | Configure `bgp graceful-restart` here and helper mode on the neighbor (FRR has it by default). A neighbor that received a NOTIFICATION without the N bit ends graceful restart: check that the stop was a restart, not `rc-service bgprouter stop`. |
| Routes were removed although the stop should have been graceful | `ls /run/bgprouter/` for a leftover `api.sock.full-stop` | The init script writes it for `stop`; `start` removes it. Remove it, or use `restart`. |
| The router took long to converge after a restart | `This router restarted: waiting for End-of-RIB` in `show ip bgp neighbors`, and which neighbor has no `End-of-RIB received` | A neighbor down or slow: it ends with `select-defer-time`. Lower it, or shut the neighbor down. |
| `no kept route waits for a path any more` with `given_up` above 0 | These routes had no label switched path or no route to their next hop until `select-defer-time`: `show mpls ldp neighbor`, `show ip route NEXTHOP`, and in the log `no label switched path to their next hop` | Bring LDP or the IGP back. If a neighbor is only slow, raise `bgp graceful-restart select-defer-time`. |
| A route stays in the kernel although no neighbor announces it | `ip route show proto bgp`; `stale_routes_not_deleted` in the neighbor JSON's `router` | The sweep deletes only `proto bgp` routes in the main and VRF tables after convergence; run with `-debug` to see why the kernel refused one. |

**Lab.** `bash lab/gr/verify.sh` (after `docker compose build gorouter`, in your private
daemon; about 2 minutes) runs FRR 10.2.1 as the helper and bgprouter in a network
namespace with IPv4, IPv6 and VRF sessions, and restarts the router three times while
hosts ping across it every 50 ms: planned (`SIGTERM`), crash (`kill -9`) and a full stop.
It checks that the kernel and FRR keep the routes, no ping is lost, FRR saw the restart
bit, the router converges and sweeps leftover `proto bgp` routes in the main and VRF
tables, and that a full stop makes FRR flush at once. `HOLD=1` keeps the container for
debugging. Measured: 0% loss of 300 pings per family for planned and crash restarts,
about 15% for a full stop.

### BGP long-lived graceful restart

With `bgp long-lived-graceful-restart stale-time N`
([configuration.md](configuration.md#bgp-long-lived-graceful-restart)), a neighbor that sent
the LLGR capability and went away keeps its routes past its restart time: the log says
`graceful restart timer expired, flushing stale routes` only for the families without LLGR,
then `long-lived graceful restart: keeping stale routes peer=X routes=N families=...`, and
`long-lived graceful restart: stale time expired, flushing` if the neighbor stays away. The
routes carry `llgr-stale`, are used only when nothing else is left, and are advertised only to
neighbors with LLGR.

| Symptom | Check | Action |
|---|---|---|
| Routes flushed after the restart time although LLGR is configured | `show ip bgp neighbors X`: `Long-lived graceful restart: ... neighbor stale time` missing | The neighbor did not send the capability: configure it there (FRR: `bgp long-lived-graceful-restart stale-time N`). `neighbor X graceful-restart-disable` also turns LLGR off. |
| A downstream neighbor does not get the long-lived stale route | `show ip bgp neighbors Y`: does Y send LLGR? | By RFC 9494 the routes go only to LLGR neighbors; others get a withdrawal. Routes with `no-llgr` are deleted when the long-lived phase starts. |
| Traffic follows a stale route for hours | `show ip bgp PREFIX` shows `Community: llgr-stale` as the only path | Expected: it is the last resort. Lower `stale-time`, or `clear ip bgp X` to drop the routes now. |

### BGP peer templates

Templates are resolved into each neighbor when the configuration is applied, so a neighbor
behaves exactly as if it had the lines itself. `show ip bgp template peer-session|peer-policy`
shows what each template brings, and `show ip bgp neighbors X` which templates it inherits.
A change to a policy template re-applies routing policy without resetting the sessions; a
change to a session template resets every session whose effective settings it changed (all
its users, for `timers` or `password`), so change session templates in a maintenance window.

| Symptom | Check | Action |
|---|---|---|
| Log: `bgp peer group or template without effect`, `neighbor X names peer-group G, which is not defined in this VRF` | `show bgp vrf NAME peer-group` | Define the group inside the VRF: `neighbor G peer-group` in `address-family ipv4\|ipv6 vrf NAME`. The default instance's group of that name does not count. |
| `neighbor X needs remote-as, its own or that of a peer group of this VRF` | the neighbor's and the group's `remote-as` | The group is missing in the VRF, was just removed, or has no `remote-as`. |
| The configuration is refused: `a peer-group member cannot inherit templates` | the neighbor's lines | Use one or the other, as on IOS. |
| `inheritance loop through T`, or `more than 7 levels of inheritance` | `show ip bgp template ...` | Flatten the chain. |
| `X is not a session setting` / `not a policy setting` | the template kind | Session commands go in `peer-session`, policy commands in `peer-policy`. |
| A neighbor does not use the template's value | `show running-config` for a `neighbor X` line of its own | The neighbor's own line wins over every template. |

### OSPF point-to-multipoint and non-broadcast networks

On `non-broadcast` and `point-to-multipoint non-broadcast` interfaces no packet is
multicast: the router knows its neighbors only from the `neighbor` lines under `router ospf`
([configuration.md](configuration.md#ospf-point-to-multipoint-and-non-broadcast-networks)).

| Symptom | Check | Action |
|---|---|---|
| A neighbor stays `Down` in `show ip ospf neighbor` (router ID 0.0.0.0) | it is listed, but no hello came back | Check the neighbor's network type and its own `neighbor` line for us (FRR: `neighbor A.B.C.D` under `router ospf`), and that unicast OSPF (IP protocol 89) passes. It is polled every `poll-interval` (default 120 s), so the first hello may take that long. |
| Two routers on an NBMA link never become adjacent | both have priority 0 (`neighbor ... priority`, `ip ospf priority`) | Without a DR there is no adjacency on NBMA. Give at least one router a priority above 0. |
| No adjacency with an FRR or IOS router after changing the type | `show ip ospf interface`: `Network Type` on both | Every router on the link needs the same type. |
| Routes over a point-to-multipoint link are missing | `show ip route` for the neighbors' /32 host routes | On point-to-multipoint each router reaches the subnet through the /32 stubs: the subnet route itself is not advertised. |

**Secondary addresses lab.** `bash lab/igpsecondary/verify.sh` (same preparation; about 3
minutes) checks against FRR 10.2.1 that OSPFv2 and IS-IS advertise the secondaries of a
loopback and of a broadcast link, that OSPFv3 and IS-IS follow added addresses, that no
adjacency is touched, and the `network` statement and `redistribute connected` rules.

**Lab.** `bash lab/protocols4/verify.sh` (after `docker compose build gorouter`, in your
private daemon; about 6 minutes) runs bgprouter and two FRR 10.2.1 routers on one segment:
OSPF point-to-multipoint, then non-broadcast (DR election, FRR as DR or BDR), then
point-to-multipoint non-broadcast, all changed live; BGP sessions from peer templates
(timers from an inherited session template, then a policy template change seen by FRR
without a reset, and a session template change); and LLGR in both directions: a paused FRR
router's routes become `llgr-stale` here, stay in the kernel and reach the other FRR router
with the community, and FRR keeps ours as `llgr-stale` when this router is paused.

### OSPF areas, summaries and keys

| Symptom | Check | Action |
|---|---|---|
| `summary-address` is configured but the specific routes are still advertised | `show ip ospf summary-address`: `inactive`? | It covers only externals this router originates or translates. Intra-area routes need `area A range`, on a border router. |
| Traffic for part of a summary is dropped here | `show ip route ADDRESS` shows the `Null0` route of the summary | No component covers the address: that is what the discard route is for. `no discard-route external` turns it off, at the risk of a loop. |
| Nobody translates an NSSA's externals | `show ip ospf database external` on a backbone router; `translate type7 never` on the border router with the highest router ID | The others still leave the translation to it: configure `translate type7 always` on one of them. |
| An NSSA has a default route nobody asked for | `show ip ospf database nssa-external 0.0.0.0` names the border router | bgprouter injects one by default: `area A nssa no-default-information`. |
| Adjacency lost after a key change | `show ip ospf interface` on both ends; `debug ip ospf` names the unknown key ID | Add the new key on every router of the link before removing the old one. |
| No neighbor after `ttl-security` | `debug ip ospf`: `drop packet ... ttl-security ttl=1` | The other end needs it too (it sends with TTL 1 otherwise); FRR cannot. `ip ospf ttl-security disable` on that interface. |
| OSPF has no interfaces and no routes; log `max-lsa: OSPF stops until the ignore time is over` | `show ip ospf`: `Max-lsa exceeded` | Find the router that floods (`show ip ospf database`, by advertising router), or raise `max-lsa`; then `clear ip ospf process`. |
| Some redistributed prefixes are not announced | `show ip ospf`: `Maximum limit of redistributed prefixes N, exceeded` | Raise `redistribute maximum-prefix`, or filter with a route-map. |
| A link's network is missing on other routers | `show ip ospf`, `show ip ospf interface`: `prefix-suppression`, there and on the DR | That is what the command does: use the loopback addresses. |
| A neighbor missing after `dead-interval minimal` | the same command on the neighbor (`hello timer mismatch` in the debug log) | Every router on the link needs the minimal dead interval. |

In a VRF ([PE-CE](vrf-vpn.md#ospf-as-pe-ce-protocol), [sham links](vrf-vpn.md#sham-links)):

| Symptom | Check | Action |
|---|---|---|
| Routes of the other site are external (`E2`) at the CE | `show ip ospf vrf NAME` on both PEs: `Domain ID` | The same `domain-id` on both, or the other's as `secondary`. Without `domain-id` the instance is no PE. |
| A multi-VRF CE lost its routes after `domain-id` or `domain-tag` was added | the LSAs have the DN bit | It is a customer's router: `capability vrf-lite`. |
| Traffic uses the backdoor although the sham link is up | `show ip ospf route` at the CE: costs of both ways | Raise the backdoor's cost at both CEs, or lower the sham link's at both PEs. |
| `Sham Link ... is down: no route to` | `show ip route vrf NAME ADDRESS` | The other PE must announce its endpoint: `network ADDRESS mask 255.255.255.255` in the VRF's BGP. |
| `... is down: the route ... is from ospf, not from the VPN` | the same | The endpoint is in the customer's OSPF. Take it out: remove `ip ospf` or the `network` statement that covers it. |
| `... is down: ... is not the address of an interface` | `show ip interface brief` | The source must be a /32 (/128) of a loopback in the VRF. |
| Up, but `No neighbor` | the same command at the other PE; timers, area and keys at both ends | Configure the same there. With a firewall between, let OSPF (protocol 89) between the endpoints pass. |
| `PREFIX has no VPN route: traffic to it is dropped` | `show bgp vrf NAME PREFIX` | The other PE does not export it: `redistribute ospf` (OSPFv3: `ospf6`) in its VRF address family, route-maps, route targets. |

A neighbor that never gets past `EXSTART` or `EXCHANGE`: the log names the cause (`db exchange
restart ... reason=...`, `dbd mtu mismatch`), at most once per retransmission interval after five
failures.

### LDP session protection

With `mpls ldp session protection` the log says `session protection: targeted hellos to the
neighbor` when it starts protecting a neighbor, `session protection: no link adjacency left,
keeping the session over the targeted adjacency` (warning) when the link adjacency goes, and
`session protection: link adjacency back` when it returns. After `duration` the targeted
adjacency is dropped (`session protection duration expired`) and the session with it.

| Symptom | Check | Action |
|---|---|---|
| `LDP Session Protection: incomplete` in `show mpls ldp neighbor` | the neighbor's configuration | The neighbor must answer targeted hellos: session protection there too, or `mpls ldp discovery targeted-hello accept` (FRR: `discovery targeted-hello accept`). The transport address must be reachable over the IGP. |
| The session went down with the link although protected | the `for ACL` access list, and the IGP route to the neighbor's transport address | The ACL matches the neighbor's LDP router ID. Without another IGP path to the transport address the targeted hellos fail too. |

### OSPF graceful restart

With `nsf ietf` under `router ospf` (or `graceful-restart` under `ipv6 router ospf`; see
[configuration.md](configuration.md#ospf-graceful-restart)), a planned restart keeps the
OSPF routes in the kernel and the neighbors keep this router in their topology: they must
be helpers (bgprouter is by default; FRR needs `graceful-restart helper enable`). The log:

- old process: `graceful restart: grace LSAs sent proto=ospf interfaces=N grace_period=...`,
  then `graceful stop: IGP routes stay in the kernel`;
- new process: `graceful restart: restarting proto=ospf kernel_routes_kept=N grace_left=...`,
  then `graceful restart: done proto=ospf reason="adjacencies re-formed" after=...
  stale_routes_deleted=N`. Other reasons: `grace period expired` (a neighbor did not come
  back in time) and `router LSA of X lacks this router` / `network LSA of X lacks this
  router` (the helper gave up).

`show ip ospf` and `show ipv6 ospf` show `Graceful restart: enabled, grace period N s;
helper enabled`, during a restart `Graceful restart in progress: ... left`, afterwards
`Last graceful restart: <reason> after <time>, N kernel routes kept, N stale routes
deleted`, and `Helping N restarting neighbors` while this router helps. The JSON
(`/api/ospf`, `/api/ospf6`) has the same under `graceful_restart`.

Things to know:

- The new process must start within the grace period (`restart-interval`, default 120 s);
  later it starts normally, and the neighbors have dropped it by then. The routes the old
  process kept are deleted at once then (`graceful restart: too late, starting normally
  proto=... stale_routes_deleted=N`).
- When the protocol or the OSPFv3 address family was removed from the configuration before
  the start, its kept routes are deleted at the end of startup (`graceful restart: no longer
  configured proto=...`).
- The restart (of OSPF, OSPFv3 and IS-IS) is not over while the kernel has not answered yet
  which interfaces there are (log: `interface not ready, will retry ... waiting for the
  kernel`); the kept routes stay meanwhile, at most until the grace period ends.
- While restarting, OSPF routes are not in the RIB (the kernel keeps them): `show ip route
  ospf` is empty for a second or two, and redistribution of OSPF into BGP waits too. BGP's
  own restart sweep waits for the OSPF restart.
- A crash (`kill -9`) or a full stop is not graceful: no grace LSA, no marker. The neighbors
  drop the adjacency after the dead interval, as before.
- Graceful stop waits up to one second for the neighbors to acknowledge the grace LSAs.
- On VPP the dataplane restarts with the daemon, so forwarding stops anyway.
- IS-IS restarts the same way with `nsf ietf` under `router isis` (marker `api.sock.gr-isis`): the log says
  `graceful restart: neighbors told` at the stop, and `show isis summary` shows how the last
  restart ended (`databases synchronized`, or `grace period expired` when a neighbor did not
  help or did not come back). FRR's isisd is no helper.

| Symptom | Check | Action |
|---|---|---|
| Neighbors dropped the router during a planned restart | Did the old process log `grace LSAs sent`? On FRR: `show ip ospf graceful-restart helper detail`, and `debug ospf graceful-restart` | Configure helper mode on the neighbor (FRR: `graceful-restart helper enable`). A FRR helper with `strict-lsa-checking` (its default) gives up when the topology changes during the restart. |
| A helper logs `bfd down, dropping neighbor` during a planned restart | Did `helper mode ended` come with it, and why? | `neighbor down`: the neighbor says that its BFD does not depend on its control plane (C bit), so the loss means that it does not forward. Any other reason: it had not begun again by then. |
| `graceful restart: done reason="grace period expired"` | Which neighbor did not reach Full in `show ip ospf neighbor` | The neighbor was slow or down; raise `nsf ietf restart-interval`, or check its log. |
| The restart was not graceful although `nsf ietf` is configured | `ls /run/bgprouter/` for `api.sock.full-stop`; the start time against the grace period | `rc-service bgprouter stop` is a full stop; a start after the grace period is a normal start. |
| An old OSPF route stays in the kernel after a restart | `ip route show proto ospf`; `stale_routes_not_deleted` in `/api/ospf` | The sweep deletes only routes with protocol `ospf` in the main table; run with `-debug` to see why the kernel refused one. |

**Lab.** `bash lab/gr/igp.sh` (after `docker compose build gorouter`, in your private
daemon; about 2.5 minutes) runs FRR 10.2.1's ospfd and ospf6d and bgprouter on a broadcast
link (hello 1 s, dead 4 s) with a host pinging FRR's loopback every 50 ms over IPv4 and
IPv6. It restarts bgprouter gracefully (down for 5 s, past the dead interval), checks that
the kernel and FRR keep the routes, FRR helps, the restart ends with "adjacencies
re-formed", the DR does not change and a planted stale `proto ospf` route is swept; then a
full stop (routes removed, no grace LSA); then restarts FRR's ospfd and ospf6d gracefully
(`graceful-restart prepare ip ospf`) with bgprouter as the helper. Measured: 0% loss of 300
pings per family in both directions.
If a route was gone for a moment, the lab prints the route changes of both kernels and both
logs. `probe: nothing-ran-for-...ms` there means that the machine stood still: past the
4 s dead interval OSPF rightly drops the neighbor, so run the lab again on a quieter machine.

### BGP waiting for BFD

| Symptom | Check | Action |
|---|---|---|
| Strict peer retries OPEN or reports Cease 6/10 | Compare `show bfd peers` with the BGP source and both peers' modes | Match UDP 3784 for single-hop or 4784 for multi-hop, check TTL and ensure at least one BFD speaker is active. |

### RPKI and eBGP troubleshooting

| Symptom | Check | Action |
|---|---|---|
| All origins are not-found | Look for RPKI cache synchronized, unavailable or data expired in the log | Check the validator, address, RTR version and TCP connectivity. Last good data survives a disconnect until the advertised expiration. |
| Validation follows a backup RPKI cache | `show ip bgp rpki servers`: the preferred cache is `connecting`, `stale` or `expired` and shows the last error | Fix the preferred cache; the router returns to it as soon as it synchronizes. The log says `RPKI caches in use` on every switch. |
| Two caches of the same preference disagree | `show ip bgp rpki servers` lists both in use | Equal preference means the union of their records: a record either one has authorizes the route. Give them different preferences to make one the backup. |
| A cache's records are gone right after an error | `show ip bgp rpki servers`: `last error`; log `RPKI data dropped after a fatal protocol error` | The cache sent something malformed or reported an error, so its data is not trusted. Fix or upgrade the cache; it is asked again after the retry interval, or within a minute after `corrupt data`. A lost connection or a restart alone keeps the data. |
| ASPA records are gone, origin validation works | Log `RPKI cache serves an older RTR version than before` | The cache was replaced by one without RTR version 2, or it now refuses it. Upgrade it, or enable ASPA there. |
| Every path is `unknown` with ASPA validation | `show ip bgp rpki servers`: `ASPA needs version 2`, or 0 ASPA records | The cache speaks only RTR version 1, or has ASPA switched off. Enable it there. Unknown paths are used as before. |
| A neighbor's paths have no ASPA state | `show ip bgp rpki aspa`: `Not validated, no local-role` | Configure `neighbor X local-role`; if it is set and only old routes lack a state, the log says that the neighbor offers no route refresh: `clear ip bgp X`. |
| Good routes are ASPA `invalid` | `show ip bgp rpki aspa route PREFIX` names the two ASes; `show ip bgp rpki aspa customer ASN` | Usually the customer AS forgot a provider in its record, or our `local-role` toward the neighbor is wrong (a provider treated as a peer makes its whole table invalid). Use `validate` without `reject-invalid` until the list of `show ip bgp leaks` looks right. |
| Session does not come up, `Role Mismatch` (OPEN error, subcode 11) | `show ip bgp neighbors X`, log `BGP role mismatch` with both roles | The roles must be a pair: provider and customer, rs-server and rs-client, peer and peer. With `strict-mode` the neighbor must announce one. |
| Routes missing after `local-role` was set | `show ip bgp leaks`; on the other side, whether the route has an Only to Customer attribute | Routes learned from a provider or peer do not go to another provider or peer any more: that is the purpose. If they should, the relation is not what the role says. |
| A neighbor went down with `Cease (subcode 2)` | `show ip bgp neighbors X`: `Last reset` quotes the peer's shutdown communication if it sent one | The peer shut the session down on purpose (`neighbor shutdown`); its text says why. Subcode 4 is an administrative reset, 3 a removed neighbor. |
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

The stock Alpine VM kernel may omit AO. Verify kernel support before rollout. To require signed IPv4 and IPv6 sockets, wrong-key rejection, unsigned rejection and a live BGP route in tests, run `AO_KERNEL=1 go test -count=1 -run 'TCPAO|TestBGPKeys' .` as root on the target kernel (`lab/bgp-keys/ao-vm.sh` does it on Fedora's). Without that variable the socket test can skip unsupported kernels.
