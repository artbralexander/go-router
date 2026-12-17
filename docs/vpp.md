# VPP dataplane (DPDK)

By default the Linux kernel forwards packets, and bgprouter programs it over netlink.
With `dataplane vpp`, [FD.io VPP](https://fd.io) forwards instead, for the ports you
hand to it. VPP takes a NIC away from the kernel with DPDK and forwards in user space,
with poll-mode drivers and vector processing. This is **experimental** and **off by
default**.

The routing protocols do not change. Each port gets a TAP *mirror* in Linux with the
port's name (VPP's `linux-cp` plugin), and bgprouter, OSPF, IS-IS, BGP, LDP, BFD and the
services use that mirror as an ordinary kernel interface. **bgprouter is the only writer
of VPP's state:** it writes every route the RIBs install, the ports' VRF tables,
addresses and MTUs, and the MPLS labels to VPP over VPP's binary API, next to the
kernel.

```
     bgprouter: OSPF, IS-IS, BGP, LDP, BFD ─► RIBs (default and VRFs), label table
        │ kernel sockets                       │ netlink           │ binary API (api.sock)
        │                                      ▼                   ▼
   TAP mirror "eth1" ◄── punt / inject ──►  kernel FIB          VPP FIB, MPLS FIB,
        ▲                                                       port tables, addresses
        │ linux-cp pair                                            │
   NIC ══ DPDK ══► VPP "eth1" ───────── forwards in VPP ───────────┘
```

- **Forwarded traffic** stays in VPP: in on a port, through VPP's FIB, out on a port.
- **Traffic for the router itself** (OSPF and IS-IS hellos, BGP, LDP and BFD sessions,
  ARP and ND, ICMP to the router, DHCP) is punted to the mirror and reaches Linux.
- **Traffic the router sends** leaves through the mirror; VPP sends it out of the port.

## When to use it

Use it to forward more packets per second than the kernel can on the same hardware, on
NICs that DPDK supports. Do not use it for a home router, or where you need the firewall
or NAT on forwarded traffic (see [limits](#limits)). Leave it off when the kernel is fast
enough: it adds a second dataplane to run and debug.

## Design

### Why bgprouter programs VPP itself

An earlier version let VPP's `linux-nl` plugin copy the kernel's routes, addresses and
neighbours into VPP (and `lcp-sync` the link state). That needs no code in the router,
but:

- **Two writers, no feedback.** linux-nl follows the kernel after the fact, with its own
  rules. A route it does not understand, or one it gets wrong, fails silently: the router
  believes the route is forwarded and cannot report otherwise.
- **Only what the kernel holds.** Labelled routes need a kernel with MPLS, VRF routes
  depend on linux-nl's table mapping, and its netlink socket overflows on large tables
  (it needs a large receive buffer and resyncs when it loses messages).
- **Version drift.** Its options change between VPP releases: VPP 26.10 refuses the
  `linux-nl { rx-buffer-size }` setting that earlier releases needed, and VPP did not
  start.

bgprouter already knows every route, its table, its paths and labels, and the label
table. It writes them to VPP directly, counts what VPP has (`show dataplane vpp fib`),
reports failures per route, and reconciles after a restart. `linux_nl_plugin.so` is
disabled in `startup.conf`, and `linux-cp` runs without `lcp-sync` or `lcp-auto-subint`.

### Punt and inject: linux-cp pairs only

Control-plane traffic must reach Linux. There were two ways:

| | (a) keep linux-cp, pairs only (chosen) | (b) own taps and punt redirects |
|---|---|---|
| Mirror | `lcp create`: a TAP in Linux with the port's name and MAC | a VPP `tap` per port, named and addressed by bgprouter |
| Router's own traffic | linux-cp punts what VPP hands to the host (unicast to the router, ARP/ND copies) to the mirror; bgprouter adds mFIB entries so that link-local multicast reaches the host too | `ip punt redirect` per port and protocol, plus the same mFIB entries |
| Traffic the router sends | linux-cp cross-connects the mirror to the port | an L2 cross-connect (or xconnect feature) per tap |
| Code in bgprouter | none for the path itself | taps, punt rules, cross-connects, multicast entries, restored after each VPP restart |
| Risk | depends on linux-cp's punt path (stable across releases) | every protocol needs a punt rule; a missing one breaks a protocol silently |

Two things lcp-sync used to do fall to bgprouter, and the lab found both:

- **Link-local multicast.** VPP drops multicast that its mFIB has no entry for
  ("Multicast RPF check failed" in `show dataplane vpp errors`), and OSPF hellos
  (224.0.0.5) are such packets. For each port bgprouter adds `(*, 224.0.0.0/24)` and
  `(*, ff02::/16)` with the port as an accepting interface, and a forward-to-local
  path, in the port's table (`ip_mroute_add_del`). linux-cp punts what reaches the host
  to the mirror. ND and the all-nodes groups have VPP's own, more specific entries.
- **The mirror's link state and MTU.** linux-cp creates the mirror down, with the MTU VPP
  reports for the port (9000 for an af-packet port). bgprouter brings each mirror up
  after every VPP start, and gives each port, in VPP and on the mirror, its configured
  `mtu`, or 1500. A mirror with a larger MTU than its neighbours leaves OSPF stuck in
  ExStart/Exchange (the DD packets carry the MTU).

linux-cp's pair code is the part of the plugin that does exactly this, and it changes
little between releases; its syncing (linux-nl, lcp-sync) is what we replaced. (b) would
re-implement the same path with more VPP objects to create and restore, for no
forwarding gain. bgprouter creates the pairs in VPP's startup script (`lcp create`), so
a VPP that restarts has its mirrors back before bgprouter reconnects.

### Neighbours

VPP resolves ARP and ND itself on its ports, and answers for the router's addresses.
bgprouter programs no neighbours: the configuration has no static ARP entries, and the
features that need programmed neighbours (EVPN's MAC/IP routes, the L3VNI's router MACs)
are refused with `dataplane vpp` (see [EVPN](#evpn)). The kernel keeps its own neighbour
table on the mirrors for the router's own traffic. The two are independent, as on any
router with a separate forwarding plane.

### Talking to VPP: the binary API

bgprouter speaks VPP's binary API over the socket transport (`api.sock`), with a client
written in Go's standard library ([vppapi.go](../vppapi.go), codec in
[vppapi_msg.go](../vppapi_msg.go)):

- A 16-byte frame header (length at bytes 8-11, big-endian), then the message: message
  ID, client index and context for requests; message ID and context for replies. Every
  integer is big-endian.
- The client registers with `sockclnt_create` (ID 15, the one ID known in advance), and
  VPP answers with its message table. Every other message is looked up by `name_crc`, for
  example `ip_route_add_del_b8ecfe0d`. **A VPP whose layout of a message differs has
  another CRC, and bgprouter refuses to connect** (naming the message), rather than
  misread it. The CRCs are those of VPP 26.10; a VPP release that changes one of the
  messages below needs the codec updated.
- Requests are pipelined, 512 at a time, and VPP answers them in order. A dump is
  followed by a `control_ping`, whose reply ends it.

Messages used: `sockclnt_create`/`delete`, `control_ping`, `sw_interface_set_flags`,
`sw_interface_add_del_address`, `sw_interface_set_table`, `sw_interface_set_mtu`,
`sw_interface_ip6_enable_disable`, `ip_table_add_del`, `ip_route_add_del`,
`ip_route_dump`, `mpls_table_add_del`, `mpls_route_add_del`, `mpls_route_dump`,
`sw_interface_set_mpls_enable`, `ip_mroute_add_del`, `lcp_itf_pair_get`.

`vppctl` would have been simpler, but it starts a process and parses text for every
command. Measured in the lab against VPP 26.10 (`TestVPPAPILive`, 100 000 /32 routes,
AF_PACKET lab under Docker on WSL2): about 1.4 ms per route through `vppctl` (about 720
routes per second), against about 81 000 routes per second added and 90 000 per second
deleted through the API, and a dump of all 100 000 in 0.24 s. One million routes would
take about 23 minutes through `vppctl`, and about 12 seconds through the API. `show dataplane vpp WORD` still uses `vppctl`, for
VPP's own text output.

### The VPP FIB backend

[vpp_fib.go](../vpp_fib.go) has one object, `vppDP`, that holds what VPP should have,
whether VPP runs or not:

- **Routes.** A tee (`vppTeeFIB`) sits in front of every kernel FIB: the main table and
  each VRF's table. For each route the RIB installs it writes the kernel first, then
  records the route for VPP. Removal goes the other way: VPP first, and the tee waits
  until VPP has done it, then the kernel. This is the order `mplsFwd` keeps for labels.
- **What goes to VPP.** Every path through a VPP port, by the port's VPP interface; a
  path with no interface (a BGP next hop the kernel resolves) as a next hop VPP resolves
  itself, in the same table. Equal-cost paths, IPv6, IPv4 routes with IPv6 next hops,
  and labels (VPN routes, already resolved to their transport by the VRF FIB) go with
  the route. A route with no path through a port (through a GRE, WireGuard or other
  kernel interface, or a VXLAN route) is **not** written to VPP: it is counted as
  "through other interfaces", and VPP forwards such traffic by its next less specific
  route, or drops it.
- **Ports.** Per port: up, IPv6 enabled, its VRF's table (IPv4 and IPv6, created in VPP
  as needed), its addresses, its MTU (the interface's `mtu`, or 1500), and the mFIB
  entries that hand link-local multicast to the mirror. They come from the configuration
  and are applied live when the `interfaces` and `mtu` units run. A table change removes the port's
  addresses, rebinds it and adds them back, because VPP refuses to move an interface
  with addresses. IPv6 is enabled on a port only after it is in its table, and turned
  off and on again around a table change: enabling IPv6 registers the port on VPP's own
  IPv6 multicast entries (all-nodes, solicited-node) in the table it is in at that
  moment, and they do not follow the port. A port enabled in the wrong table answers no
  neighbour solicitations in its VRF ("Multicast RPF check failed").
- **Writing.** Changes are queued and coalesced by prefix; one goroutine writes them in
  batches of up to 16384, pipelined. A route whose write fails is kept as failed, with
  VPP's error, and written again when it next changes or at the next reconcile.
- **Reconcile.** When the API connects (VPP has started or restarted), bgprouter maps
  the ports to VPP interfaces (`lcp_itf_pair_get`), sets the ports, dumps the IPv4 and
  IPv6 routes of every table it uses, and writes only the difference: routes missing or
  different are written, and routes of bgprouter's kind (normal paths with a next hop or
  labels) that it no longer wants are deleted. VPP's own entries (attached and local
  prefixes, neighbours' host routes, drops) are left alone. A route VPP already has
  right is not written again.

### Restarts

- **VPP exits:** bgprouter's supervisor starts it again (growing delays). VPP runs its
  startup script, which creates the AF_PACKET ports and the mirrors. bgprouter then
  reconnects and reconciles (a new VPP is empty, so everything is written), puts back
  what the kernel lost with the old mirrors (addresses, VRF membership, MTUs, every
  route), and programs the labels again from the label table.
- **bgprouter starts and a VPP from an earlier run is still there:** VPP runs as a
  child that dies with bgprouter (`PR_SET_PDEATHSIG`), so this happens only if that
  failed. bgprouter keeps VPP's PID in `/run/bgprouter/vpp/vpp.pid`; at start it stops
  a process with that PID if its name is `vpp`, and starts its own. We **clear** rather
  than take over, because the old VPP may have been started from another configuration
  (other ports, workers or buffers) that only a restart can change. Taking over would
  still need the reconcile, which bgprouter does at every start anyway.

## Requirements

- **VPP 26.10 with the `linux_cp` plugin**, installed as `vpp` and `vppctl` on `PATH`
  (Debian/Ubuntu: packages `vpp` and `vpp-plugin-core` from
  packagecloud.io/fdio/release; add `vpp-plugin-dpdk` for DPDK ports). Another release
  works only if the messages above have the same CRCs; bgprouter says which one differs.
  **The Alpine VM image and the installer ISO do not include VPP**: VPP is not packaged
  for Alpine (musl). Run bgprouter on a glibc distribution to use this dataplane.
- **`/dev/vhost-net`** (kernel module `vhost_net`): linux-cp creates each mirror as a
  vhost-backed tap. bgprouter loads the module if the device is missing and refuses to
  start VPP without it. In a container, create the node: `mknod /dev/vhost-net c 10 238`.
- **DPDK ports:** a NIC DPDK supports, the `vfio-pci` module and an IOMMU (or `vfio` in
  no-IOMMU mode), and huge pages (`hugepages`, below).
- **CPU:** VPP polls its NICs, so a forwarding thread uses a whole core all the time.
  Give VPP its own cores (`cpu main-core`, `cpu workers`) and keep them out of the kernel
  scheduler (`isolcpus=`) on a busy router.
- **MPLS:** the kernel still needs `CONFIG_MPLS_ROUTING`, because labels are written to
  the kernel's table first ([mpls-ebpf.md](mpls-ebpf.md#what-the-fast-path-does)).

## Configuration

```
dataplane vpp
 port eth1 dpdk 0000:00:08.0 rx-queues 2  ! NIC at this PCI address; its mirror is eth1
 port eth2 dpdk 0000:00:09.0
 port lab3 af-packet veth3                ! read kernel device veth3 (labs); mirror lab3
 cpu main-core 1                          ! core of VPP's main thread (VPP's default)
 cpu workers 2                            ! worker threads; default none (main forwards)
 buffers 65536                            ! packet buffers per NUMA node (VPP's default)
 hugepages 1024                           ! 2 MiB pages to reserve (vm.nr_hugepages)
!
interface eth1
 ip address 10.1.0.1/24
 ip ospf 1 area 0
 mpls ip
!
interface eth2
 vrf forwarding red
 ip address 10.2.0.1/24
!
mpls forwarding backend vpp
```

| Command | Meaning | Default |
|---|---|---|
| `port NAME dpdk PCI [rx-queues N]` | Hand the NIC at PCI address `PCI` (`0000:00:08.0`, lower case) to VPP through DPDK. The VPP interface and the Linux mirror are both called `NAME`. `rx-queues` (1-64) spreads receive across workers. | - |
| `port NAME af-packet DEVICE` | VPP reads kernel device `DEVICE` through AF_PACKET (VPP interface `host-DEVICE`), and the mirror is called `NAME`, which must differ from `DEVICE`. Much slower than DPDK; for labs and NICs DPDK cannot drive. | - |
| `cpu main-core N` | Core (0-1023) of VPP's main thread. | VPP's (core 1) |
| `cpu workers N` | Worker threads (0-64). With none, the main thread forwards. | 0 |
| `buffers N` | Packet buffers per NUMA node (4096-4194304). | VPP's |
| `hugepages N` | Sets `vm.nr_hugepages` to N before VPP starts (2 MiB pages; DPDK needs them). 0 leaves the system's value. | 0 |

- Use the port's name (`NAME`) everywhere else in the configuration: `interface NAME`,
  OSPF, `mpls ip`, `vrf forwarding`, `mtu`.
- A port must be an Ethernet NIC: not a loopback, GRE or WireGuard interface.
- JSON: `vpp` with `ports` (a list of `{"name", "pci", "rx_queues"}` or
  `{"name", "af_packet"}`), `main_core`, `workers`, `buffers`, `hugepages`.

### What a change does

- **A change to `dataplane vpp` restarts VPP.** The ports go down for the few seconds
  VPP needs to start, and routing sessions over them may drop. The units that configure
  the mirrors follow (interfaces and addresses, MTU, layer 2, the MPLS backend), every
  route is installed again in the kernel, and the reconcile writes VPP.
- **A port's addresses, VRF and MTU change live**, in the kernel and in VPP, without
  restarting VPP.
- **Removing `dataplane vpp`** stops VPP and gives the DPDK NICs back to the kernel
  drivers they had, so the kernel interfaces come back without a reboot.

## MPLS

`mpls forwarding backend vpp` puts the label table into VPP's MPLS FIB, next to the
kernel's ([mpls-ebpf.md](mpls-ebpf.md)). The one writer of the label table, `mplsFwd`,
writes each label to the kernel first and then to VPP, and removes it from VPP first.

- An `mpls ip` interface that is a VPP port **must** use the `vpp` backend, globally or
  per interface: VPP receives its labelled packets and the kernel never sees them. The
  configuration is refused otherwise.
- The global `mpls forwarding backend vpp` applies to VPP ports only; other `mpls ip`
  interfaces stay with the kernel. It cannot be combined with the eBPF backends.
- Each transit label becomes two VPP entries, end of stack and not, with all ECMP
  paths and their outgoing labels. PHP pops: the end-of-stack entry forwards the IP
  packet, the other pops to the label below (implicit null). IPv6 next hops work.
- A change rewrites the entry in one step (`mpls_route_add_del` without multipath
  replaces its paths). If VPP refuses one entry of a label, bgprouter removes the label
  from VPP rather than leave it half written, and reports why.
- A VPN label pops into the VRF's **IPv4** table: VPP's end-of-stack entry has a single
  payload protocol, and bgprouter uses one label per VRF. IPv6 VPN traffic (6VPE)
  arriving on a VPP port is therefore not forwarded.
- **There is no fallback to the kernel.** A label VPP cannot take (a next hop through an
  interface that is not a VPP port, or no next hop) is dropped by VPP if it arrives on a
  port. `show mpls forwarding statistics` lists such labels with the reason.

## EVPN

**Not supported.** EVPN needs VXLAN tunnels, bridge domains, the L2 FIB and, for type-5
routes, an L3VNI with router MACs, all of which would have to be programmed in VPP.
bgprouter does not program them, so the configuration is refused with `dataplane vpp`
when it has `evpn`, a VRF with a `vni` (L3VNI), or the WireGuard mesh, instead of
forwarding nothing. VLAN subinterfaces of ports are refused too: without
`lcp-auto-subint`, bgprouter would have to create them in VPP, which it does not yet.

## Operating it

bgprouter writes VPP's files to `/run/bgprouter/vpp/`:

| File | What it is |
|---|---|
| `startup.conf` | VPP's configuration: `unix` (CLI socket, log, startup script), a private `api-segment` prefix `bgprouter` and sockets, `cpu`, `buffers`, `linux_cp` on and `linux_nl` off, `dpdk` devices. Rewritten at every start: do not edit it. |
| `setup.vpp` | The commands VPP runs at every start (`unix startup-config`): the AF_PACKET ports and `lcp create` for each port. Everything else is set over the API. |
| `api.sock`, `cli.sock` | The binary API bgprouter uses, and the CLI: `vppctl -s /run/bgprouter/vpp/cli.sock show interface`. |
| `vpp.pid` | The running VPP, to stop one an earlier run left. |
| `vpp.log`, `vpp.out` | VPP's log, and what it printed. Read them when VPP does not start. |

- VPP runs as a child of bgprouter, under its supervisor (`show processes`). At start,
  bgprouter waits up to 90 s for VPP to answer and every mirror to appear, then connects
  to the API and reconciles. If any of that fails, the `vpp` component fails and the rest
  of the router runs without the ports. After boot, a change that fails this way is
  rolled back.
- VPP uses its own shared memory prefix and sockets, so it does not conflict with a VPP
  the distribution runs as a service. Do not give the same NIC to both.

`show dataplane` shows VPP's process, version and start count, and per port the driver,
device, VPP interface, mirror and table. `show dataplane vpp fib` compares the routes in
VPP with the RIBs: routes installed, through VPP ports or not, written to VPP, pending,
failed, the last error and the last reconcile. `show dataplane vpp WORD` passes a fixed
VPP command through: `interfaces`, `hardware`, `lcp`, `errors`, `mpls`, `ip`, `ipv6`,
`runtime`, `version` ([cli-reference.md](cli-reference.md)).

## Limits

- **No firewall or NAT on forwarded traffic.** VPP forwards without the kernel's
  netfilter. The configuration is refused if it has `forward-policy drop`, forward
  rules, a WAN zone, NAT, NAT66, NAT64, interface access groups or firewall
  acceleration. The input chain still protects the router itself, because punted
  traffic passes through Linux.
- **Routes through kernel-only interfaces** (GRE, WireGuard, other NICs) are not in VPP:
  traffic from a VPP port to them follows VPP's less specific route or is dropped.
- **tcpdump on a mirror** sees only what is punted to Linux and what the router sends,
  not forwarded traffic. Use VPP's `pcap trace` or capture on a neighbour.
- Kernel features configured on a mirror do not apply to forwarded traffic: tc, XDP,
  `ip rule`, bridges.
- Not supported on VPP ports: EVPN, L3VNIs, the WireGuard mesh, VLAN subinterfaces, PIM
  multicast forwarding, the eBPF fast paths.

## Tests

| Test | What it checks |
|---|---|
| `TestIOSVPPRoundTrip`, `TestVPPValidation` | Grammar, rendering, round trip; refused combinations (firewall, NAT, kernel MPLS on a VPP port, mixed backends, bad PCI addresses, duplicate devices, EVPN, L3VNI, subinterfaces). |
| `TestVPPStartupFiles` | `startup.conf` for DPDK and for AF_PACKET only, linux-nl off and no lcp-sync; `setup.vpp`. |
| `TestVPPAPIFraming`, `TestVPPAPIRouteLayout`, `TestVPPAPIMessages`, `TestVPPAPIClient` | The codec at fixed byte offsets and back; the client against a fake VPP socket: registration, pipelining across windows, dumps, a VPP missing a message. |
| `TestVPPFIBRoutes`, `TestVPPFIBFailures`, `TestVPPFIBReconcile`, `TestVPPFIBInterfaces` | Against a fake VPP that decodes the requests: which routes go to VPP (ports, kernel-only, recursive, IPv6, ECMP, labels, VRF tables), the kernel/VPP order both ways, no rewrite of unchanged routes, failures and retries, reconcile (stale, wrong, right and VPP's own entries), a VPP restart, port addresses, tables and MTU, the multicast entries that follow a port's VRF, IPv6 enabled only in the port's own table (also after a VRF change). |
| `TestVPPLabelRoutes`, `TestMPLSFwdVPP` | Label entries (swap, PHP, VPN, kernel next hop); programming through the label mirror, in-place replacement, no half-written label, refill after a restart. |
| `TestVPPUnits`, `TestVPPProcess*`, `TestVPPVhostCheck`, `TestVPPIfWants` | Unit dependencies; the child process: waiting for the mirrors, bringing them up at MTU 1500 on every start, restarts, failures at start; the `/dev/vhost-net` check; each port's table, addresses and MTU (default 1500). |
| `TestVPPAPILive` | The client against a real VPP (run by the lab): 100000 labelled routes written, dumped and read back, deleted; an MPLS entry; the rate against `vppctl`. |
| `bash lab/vpp/verify.sh` | Real VPP 26.10, AF_PACKET ports, linux-nl not loaded, dual stack: mirrors and pairs, port addresses (IPv4 and IPv6) and a VRF port's table set over the API, OSPF and OSPFv3 with FRR through the punt path, the OSPF and OSPFv3 routes (link-local next hop) and IPv4 and IPv6 VRF static routes written to VPP, IPv4 and IPv6 pings forwarded by VPP (VPP's counters, not the kernel's) in the default table and in the VRF, VRF isolation for both families, two rounds of 2000 IPv4 routes and one of 1000 IPv6 routes of churn, recovery after `kill -9` of VPP (OSPF, OSPFv3, IPv4 and IPv6 forwarding in both tables, the route count matching the RIB), no router errors other than the forced restart, `TestVPPAPILive`. 57 checks, about 10 minutes. |

MPLS forwarding in VPP is checked against real VPP only at the API level (an entry
written and read back): the Docker lab kernel has no MPLS for LDP's kernel table, and the
QEMU MPLS lab image (Alpine) has no VPP. DPDK ports have not been tested on hardware here.
