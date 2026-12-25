# MPLS traffic engineering (RSVP-TE)

A traffic engineering tunnel is a label switched path that this router chooses itself: along
links with enough free bandwidth, over links of a given colour, or hop by hop as configured.
OSPFv2 or IS-IS spreads what the links offer, a constrained shortest path calculation (CSPF)
picks the path, and RSVP-TE reserves the bandwidth and hands out the labels along it.

[Segment routing](segment-routing.md) needs no state in the network and covers most uses.
Use RSVP-TE for bandwidth reservations, or with routers that speak nothing else.

It is off by default.

## Design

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
stays segment routing's. Neither carries what the other one has. These classic TE attributes
belong to RSVP-TE alone: segment routing and flexible algorithms have application-specific ones
(RFC 9479, RFC 9492) and must not read these.

**Tunnels in the RIB.** A route through a tunnel names the tunnel's interface; its next hop is
the tail. The last step before the FIB replaces that by the LSP's neighbor, interface and
label (`te_rib.go`). So the kernel, VPP, VRFs and EVPN get an ordinary labelled route. When
the LSP moves, the routes are written again, each with one replace that changes label and neighbor
together. When it goes down, the tunnel is not usable in the RIB, and routes fall back to
the IGP's path at once. A labelled packet (VPN, labeled unicast) uses a tunnel only when the
tail owns the next hop, or gave a label for it over a targeted LDP session: otherwise the tail
would not know the label under the tunnel's.

**No packet passes through the tunnel's device.** It is a dummy, for the address and `show`.
tcpdump, access groups, NAT, QoS and interface counters on `TunnelN` see nothing: apply them to the
physical interface. The router warns when one of them is configured on such a tunnel.

**`autoroute announce`** works in SPF, as on IOS: the tail's vertex gets the tunnel as its next
hop, and what lies behind it inherits it. The tunnel is not advertised as a link. RSVP follows
the TE database and explicit routes, never the RIB, so a tunnel cannot carry its own signalling.

**Labels.** Owner `rsvp-te` in the shared label space, one label per LSP, written through
`mpls_fwd.go` like all others, so the eBPF backends forward transit LSPs. The tail asks for
penultimate hop popping (implicit null).

**Sending Path messages.** They are addressed to the tail with the router alert option, but must
leave towards the explicit route's next hop. They go out on a packet socket with the
neighbor's MAC address. Everything else is unicast to the neighbor. Transit routers get them through
`IP_ROUTER_ALERT` on the raw socket.

**VPP** punts IPv4 packets with options, so Path messages for other destinations reach the
host through the port's mirror. A port with `mpls traffic-eng tunnels` is a kernel-mode port only
when the MPLS forwarding backend is not `vpp`; `show dataplane` says so.

**Soft state.** Refresh 30 s, lost after 157 s (RFC 2205 section 3.7). Message IDs,
acknowledgements and summary refresh (RFC 2961) with neighbors that announce them.

**Bandwidth** is checked when a Path arrives and booked when its Resv does; a better setup
priority preempts a worse holding priority. LSPs of one tunnel share a booking (SE style), which
is what lets a tunnel move without needing its bandwidth twice.

**Fast reroute** (RFC 4090, facility backup) is a second LSP that the point of local repair
already has: on link failure it writes the protected labels again with the backup tunnel's label on
top. Only link protection.

**Trust.** RSVP here has no authentication, so any host on a link could ask for bandwidth and
labels. Messages are therefore taken only on interfaces with `mpls traffic-eng tunnels`; the
number of sessions and of state blocks per neighbor is limited, and one neighbor cannot book more than
the interfaces' `ip rsvp bandwidth`. Turn it on only towards routers you run.

## Not covered

Inter-area and inter-AS tunnels, IPv6 tunnels, DiffServ-aware TE, point-to-multipoint, detour
backups, node protection, RSVP authentication, tunnels in VRFs.
