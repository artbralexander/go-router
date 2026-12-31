# MPLS traffic engineering (RSVP-TE)

A traffic engineering tunnel is a label switched path that this router chooses itself: along
links with enough free bandwidth, over links of a given colour, or hop by hop as configured.
OSPFv2 or IS-IS spreads what the links offer, a constrained shortest path calculation (CSPF)
picks the path, and RSVP-TE reserves the bandwidth and hands out the labels along it.

[Segment routing](segment-routing.md) needs no state in the network and covers most uses.
Use RSVP-TE for bandwidth reservations, or with routers that speak nothing else.

It is off by default.

## Configuration

Every router that tunnels pass:

```
mpls traffic-eng tunnels
!
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.0
 ip ospf 1 area 0
 mpls traffic-eng tunnels
 ip rsvp bandwidth 100000                 ! kb/s that tunnels may reserve
!
router ospf 1
 mpls traffic-eng area 0
 mpls traffic-eng router-id Loopback0
```

With IS-IS, `mpls traffic-eng level-2` (or `level-1`) and the same `router-id` line go under
`router isis`. The head end, where a tunnel starts:

```
interface Tunnel1
 ip unnumbered Loopback0
 tunnel mode mpls traffic-eng
 tunnel destination 192.0.2.4             ! the tail's traffic engineering router ID
 tunnel mpls traffic-eng bandwidth 20000
 tunnel mpls traffic-eng path-option 10 dynamic
 tunnel mpls traffic-eng autoroute announce
```

[configuration.md](configuration.md#mpls-traffic-engineering) has every command. A line that lacks
something (a tunnel without a destination, a path option whose explicit path does not exist) is
kept and does nothing; `show mpls traffic-eng tunnels` says what is missing.

### Links

- `mpls traffic-eng tunnels` lets tunnels use the link and turns RSVP on there.
- `ip rsvp bandwidth [TOTAL [FLOW]]` is what can be reserved, in kb/s; without a number three
  quarters of the link's speed (1 Gb/s is assumed for a link that does not tell its speed, such as a
  virtual one). Without the command nothing can be reserved, and only tunnels without a bandwidth
  use the link. Nothing polices or schedules the traffic: a reservation is
  bookkeeping, as on IOS. Use [QoS](qos.md) to enforce it.
- `administrative-weight` is the metric tunnels use instead of the IGP's; `attribute-flags` are the
  link's colours. [Flexible algorithms](segment-routing.md#flexible-algorithms) do not use
  either: they have their own per interface (`isis|ip ospf|ipv6 ospf affinity
  flex-algo`, `te-metric flex-algo`), as on IOS XE. Set both if both features should see the same link.

IS-IS needs an IPv4 address on both ends of a link, and so does OSPF: tunnels do not use unnumbered
links.

### Paths

Path options are tried in the order of their numbers. `dynamic` calculates the path with
the least metric among the links that have the bandwidth free at the tunnel's setup priority and whose
flags match its `affinity VALUE mask MASK` (default `0x0 mask 0xFFFF`: only links without
flags in the lower 16 bits, as on IOS). `explicit name NAME` follows an
`ip explicit-path`:

```
ip explicit-path name south
 next-address 10.0.2.3                    ! the next router's address on the link
 next-address loose 192.0.2.9             ! some path to it, which is calculated
 exclude-address 10.0.7.1                 ! not over this link or router
```

A list of `exclude-address` lines alone is a dynamic path that avoids them. Every path must end at the
tunnel's destination.

A tunnel that is up is moved only when that is better: every hour (`mpls traffic-eng reoptimize
timers frequency`), on `mpls traffic-eng reoptimize [TunnelN]`, and when its configuration or a link
on its way changes. The new path is set up beside the old one, shares its bandwidth where they
overlap, and the routes move in one step; the old path goes 5 seconds later. `lockdown` on a
path option keeps the path. A path option that is typed while the tunnel is up is tried at once; if it
has no path now, the history in `show mpls traffic-eng tunnels` says why, and the next
reoptimization tries it again.

A link that refused or lost a path (an error message named it) is left out for 10 seconds,
because the IGP's database may still show its old state. `mpls traffic-eng reoptimize` ends that wait.

`priority SETUP [HOLD]` (0 best, 7 default): a tunnel whose setup priority is better than the
holding priority of others takes their bandwidth when there is not enough. Those look for
another path.

### What takes a tunnel

- `autoroute announce`: the routes of the IGP to the tail and to everything behind it. The metric is the
  one of the IGP's own path unless `autoroute metric absolute N` or `relative N` says otherwise; a tunnel
  that is worse than the IGP's path is not used. If the tunnel and another path of the IGP cost
  the same, the tunnel is used alone. Prefixes reached through several areas keep the plain path.
- A static route: `ip route 198.51.100.0 255.255.255.0 Tunnel1`.
- BGP routes and VPN routes whose next hop is reached by one of these. A VPN needs no LDP then. The
  label under the tunnel's must be the tail's: routes whose next hop lies behind the tail use the tunnel
  for labelled packets only with a targeted LDP session to the tail.

When the tunnel goes down, routes fall back to the IGP's path in the same moment.

### Fast reroute

A router in the middle protects a link with a tunnel that goes around it and ends at the router
behind it:

```
ip explicit-path name around
 exclude-address 10.0.3.4                 ! the far end of the protected link
interface Tunnel9
 ip unnumbered Loopback0
 tunnel mode mpls traffic-eng
 tunnel destination 192.0.2.4             ! the router behind the link
 tunnel mpls traffic-eng path-option 1 explicit name around
interface GigabitEthernet0/2
 mpls traffic-eng backup-path Tunnel9
```

Tunnels that ask for it (`tunnel mpls traffic-eng fast-reroute` at their head) switch to the backup
as soon as the router sees the link go down. Their heads are told, and move them to
a path of their own. Nothing protects against the loss of a router, and a failure that
leaves the link up is found by RSVP hellos (`ip rsvp signalling hello`: 4 lost hellos), which end the path
instead of using the backup.

### Limits you may run into

- **No packet passes through the tunnel's device.** `TunnelN` is there for its address and for
  `show`. Access groups, service policies, NAT, `tcp adjust-mss`, `tcpdump` and the interface counters
  see nothing on it: configure them on the physical interfaces. The router warns
  (`proto=te`) when an access group, a service policy or `adjust-mss` is on such a tunnel. The Linux
  kernel does not count packets per route, so `show` has no counters for a tunnel; a transit
  router with an eBPF [forwarding backend](mpls-ebpf.md) has them per label
  (`show mpls forwarding statistics`).
- Policy-based routing, `ip mroute` and multicast's reverse path check do not follow tunnels.
- A restart of the router tears its tunnels down and sets them up again; paths through it are moved by
  their heads. There is no graceful restart of RSVP.
- Not covered: tunnels between areas or autonomous systems, IPv6 tunnels, DiffServ-aware traffic
  engineering, point-to-multipoint, node protection and detour backups (RFC 4090's
  one-to-one), RSVP authentication (RFC 2747), tunnels in VRFs, the PCE protocol.

### Security

RSVP here has no authentication, so any host on a link could ask for bandwidth and labels. Messages are
taken only on interfaces with `mpls traffic-eng tunnels`, only from previous hops on the link, up to
5000 paths from one neighbor and 20000 in all, and no more bandwidth than `ip rsvp bandwidth`
(one neighbor may take all of it; its second number limits a single reservation). Turn
it on only towards routers you run. The input firewall accepts RSVP (IP protocol 46) on
these interfaces, and [control plane policing](qos.md) knows the neighbors. An interface without traffic
engineering forwards RSVP messages like any other packet.

## Checking it

| Question | Command |
|---|---|
| Is the tunnel up, and if not, why? | `show mpls traffic-eng tunnels [TunnelN]`: `Reason`, the path options, the path with its labels, the history |
| All tunnels and the paths through this router | `show mpls traffic-eng tunnels brief` |
| What do the IGPs say about the links? | `show mpls traffic-eng topology` |
| What is reserved here? | `show mpls traffic-eng link-management bandwidth-allocation`, `show ip rsvp interface` |
| Do the neighbors talk RSVP? | `show ip rsvp neighbor`, `show ip rsvp counters`; `debug ip rsvp`, `debug mpls traffic-eng` |
| Which label does a transit path have? | `show mpls forwarding-table`, `show mpls label table` (owner `rsvp-te`) |

## How it works

| Part | File | Rule |
|---|---|---|
| Model, grammar | `te_config.go`, `ios_te.go` | One block, `Config.TE`. A tunnel is a `GREConfig` with mode `mpls-te`, so `tunnel mode`, `tunnel destination` and the interface keep their one meaning. Incomplete lines are inactive and `show` says why. |
| TE database | `te_msg.go`, `te_ospf.go`, `te_isis.go`, `te_db.go` | An IGP publishes its links after every change of its database, under its own lock, to a store that never calls back (as `SR.publish`). |
| CSPF | `te_db.go` | A pure function of database, constraints and links to avoid. |
| RSVP | `rsvp_msg.go`, `rsvp.go` | A pure engine: `Input(now, packet)`, `Tick(now)` and an `rsvpEnv` for everything outside. Tests run whole networks of engines over a lossy network in simulated time. |
| Head end | `te_head.go` | Path options, retries, reoptimization, make-before-break; on top of the engine, under the same lock. |
| Router | `te.go`, `te_rib.go`, `rsvp_linux.go` | Unit `mpls-traffic-eng`, sockets, label table, RIB. |

**The IGPs' link advertisements.** IS-IS has one extended IS reachability entry per neighbor.
Its sub-TLVs come from one function, `adjSubTLVs`: traffic engineering adds its own there next
to segment routing's adjacency SIDs, so the entry is written once. OSPFv2 has two different LSAs:
the TE LSA (opaque type 1, RFC 3630) and the extended link LSA (opaque type 8, RFC 7684), which
stays segment routing's and the flexible algorithms'. The IS-IS entry has the link's addresses once,
although both traffic engineering and the shared risk groups of flexible algorithms need them. These classic TE attributes
belong to RSVP-TE alone: segment routing and flexible algorithms have application-specific ones
(RFC 9479, RFC 9492) with the application bit of flexible algorithms, and do not read these unless
another router's advertisement says so (the L flag). Traffic engineering does not read theirs. So two
different metrics or colours on one link are two settings, not a conflict
(`TestTENextToFlexAlgoISIS`, `TestTENextToFlexAlgoOSPF`).

**Tunnels in the RIB.** A route through a tunnel names the tunnel's interface; its next hop is
the tail. The last step before the FIB replaces that by the LSP's neighbor, interface and
label (`te_rib.go`). So the kernel, VPP, VRFs and EVPN get an ordinary labelled route. When
the LSP moves, the routes are written again, each with one replace that changes label and neighbor
together. When it goes down, the tunnel is not usable in the RIB, and routes fall back to
the IGP's path at once. A labelled packet (VPN, labeled unicast) uses a tunnel only when the
tail owns the next hop, or gave a label for it over a targeted LDP session: otherwise the tail
would not know the label under the tunnel's.

**`autoroute announce`** (`te_auto.go`) leaves SPF alone. When an IGP hands its routes to the RIB,
those whose path passes a tunnel's tail get the tunnel as next hop, with the plain route as backup
(`Route.Backup`), which the RIB uses in the same moment the tunnel goes down. With
[fast reroute](routing.md#fast-reroute) that route has its repair path as a backup of its own, for when both have failed. The tunnel is not
advertised as a link. RSVP follows the TE database and explicit routes, never the RIB, so a
tunnel cannot carry its own signalling. `TestTEAutorouteLoopFree` follows packets through random
networks full of tunnels.

**Labels.** Owner `rsvp-te` in the shared label space, one label per LSP, written through
`mpls_fwd.go` like all others, so the eBPF backends forward transit LSPs. The tail asks for
penultimate hop popping (implicit null). LSP IDs are unique in the router, not only in a tunnel:
freeRtr tells the paths of a head apart by the LSP ID alone.

**Sending Path messages.** They are addressed to the tail with the router alert option, but must
leave towards the explicit route's next hop. They go out on a packet socket with the
neighbor's MAC address. Everything else is unicast to the neighbor. Transit routers get them through
`IP_ROUTER_ALERT` on the raw socket.

**VPP** punts IPv4 packets with options, so Path messages for other destinations reach the
host through the port's mirror. It would do the same with those the host sends, before linux-cp's
cross-connect sees them; so bgprouter gives every mirror a punt redirect that sends such
packets out of the port as they are (`show ip punt redirect` in `vppctl`). A port with `mpls traffic-eng tunnels` is a kernel-mode port only
when the MPLS forwarding backend is not `vpp`; `show dataplane` says so.

**Soft state.** Refresh 30 s, lost after 157 s (RFC 2205 section 3.7). Message IDs,
acknowledgements and summary refresh (RFC 2961) with neighbors that announce them.

**Bandwidth** is checked when a Path arrives and booked when its Resv does; a better setup
priority preempts a worse holding priority. LSPs of one tunnel share a booking (SE style), which
is what lets a tunnel move without needing its bandwidth twice.

**Fast reroute** (RFC 4090, facility backup) is a second LSP that the point of local repair
already has (`te_frr.go`): on link failure it writes the protected labels again with the backup
tunnel's label on top, sends the path's Path messages through the backup under its own address as sender
(section 6.4.3), and tells the head (error 25/3). The merge point finds the path by session, LSP
ID and name. When the backup itself goes, the path ends. That the failed
link's addresses leave the topology does not matter: a tunnel that was found to end at the next hop
stays its backup.

**Interoperability.** Path messages carry an ADSPEC, because freeRtr drops those without one.
A loose hop is expanded with this router's database. Reservations for several paths of a tunnel
go in one Resv (SE style); freeRtr reads only one of them, so a tunnel through it is not moved without
loss.

**Tests.** `te_db_test.go` holds CSPF against brute force in random networks. `rsvp_test.go` runs networks
of managers in simulated time with lost, doubled and late messages: make-before-break is checked after
every single event, random failures end with nothing left over. Labs: `lab/te`
(FRR's TE database, traffic, failures; `run.sh` in the VM, `verify.sh` in a container) and
`lab/tertr` (freeRtr as transit, tail and head); see
[operations.md](operations.md#traffic-engineering-labs).
