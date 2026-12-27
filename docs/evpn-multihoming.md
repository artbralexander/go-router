# EVPN multihoming: Ethernet segments

A server, switch or hypervisor can have one LACP bond to two or more VTEPs. All of its
links carry traffic (all-active), and losing a link, an uplink or a whole VTEP costs a
fraction of a second. The VTEPs need no link between them and no shared state other than
BGP EVPN routes (RFC 7432 section 8, RFC 8365 section 8). FRR and switches with standard
EVPN multihoming can be the other VTEP.

A site that cannot bundle its links over two VTEPs, such as a switch with one cable to each,
is connected [single-active](#single-active-segments): one VTEP forwards for it, another
takes over.

The port-channels that lead to one server, one per VTEP, are an **Ethernet segment**. It
has a 10-octet identifier (ESI) that is the same on all of them.

Nothing changes on a VTEP without segments, except that it uses both VTEPs of other
VTEPs' segments, and that [MAC moves](evpn.md#mac-moves) carry sequence numbers.

## Configure it

The same on both VTEPs, apart from their addresses and the preference:

```
interface eth0                                ! toward the underlay
 evpn multihoming core-tracking
interface eth1                                ! toward the server
 channel-group 1 mode active
interface po1
 evpn ethernet-segment 1
!
l2vpn evpn
 vtep source 10.0.0.1
 vni 10100
  route-target both 65000:10100               ! the VTEPs have different AS numbers here
  member interface po1
l2vpn evpn ethernet-segment 1
 identifier type 3 system-mac 4438.39ff.ff01
 df-election preference 200                   ! the other VTEP: 100
```

The server runs an ordinary 802.3ad bond over both links. Check the result with
`show evpn es detail`.

| Command | Default | Meaning |
|---|---|---|
| `evpn ethernet-segment N` (on `poN`) | none | Puts the port-channel into segment N. VLAN subinterfaces of it (`po1.200`) can be ports of further VNIs |
| `l2vpn evpn ethernet-segment N` | none | Describes segment N |
| ` identifier type 3 system-mac MAC` | none | ESI from a MAC address and N: `03:MAC:00:00:N`. N and the MAC must be equal on all VTEPs of the segment |
| ` identifier type 0 V.V.V.V.V.V.V.V.V` | none | ESI from 9 octets of your choice, with dots or colons |
| ` lacp system-mac MAC` | the type 3 system MAC | LACP system ID. The server bundles links only if every VTEP has the same one. Needed with a type 0 identifier |
| ` df-election algorithm preference\|lowest-preference\|hrw\|modulo` | `preference` | How the designated forwarder is chosen ([below](#which-algorithm)) |
| ` df-election preference 0-65535` | 32767 | The highest one wins, with `lowest-preference` the lowest; equal preferences: the lowest VTEP address |
| ` df-election non-revertive` | off | A VTEP that returns does not take the role back (RFC 9785 section 4.3). With the two preference algorithms |
| ` df-election access-driven` | off | A VTEP is a candidate for a VNI only while it has a port in it (RFC 8584 section 4). Needed on all VTEPs of the segment |
| ` df-election wait-time 0-300` | 3 | Seconds to wait for other VTEPs' routes when a segment comes up, if none is known. On a single-active segment always, and again for every VTEP that joins, and at least 1 s |
| ` redundancy all-active\|single-active` | `all-active` | Whether all VTEPs forward for the site, or [one per VNI](#single-active-segments) |
| `ethernet-segment delay-restore time 0-3600` (in `l2vpn evpn`) | 180 | Seconds the segments' member links stay down after the daemon starts, or after the last uplink returns |
| `ethernet-segment mac-holdtime 0-86400` (in `l2vpn evpn`) | 1080 | Seconds a MAC of a segment stays after no VTEP hears it any more |
| `evpn multihoming core-tracking` (on an uplink) | off | When every tracked uplink is down, the segments' member links go down too |

A segment without an identifier, or a port-channel in a segment nobody described, is not
an error: it is listed as unused by `show evpn es`, with the reason. So the lines can be
entered in any order.

### The names in FRR, IOS XE and NX-OS

The syntax is Cisco's: bgprouter's `l2vpn evpn` mode already is, and a segment described
apart from the port has a place for its election and LACP settings. FRR's terms:

| bgprouter | FRR | Cisco |
|---|---|---|
| `identifier type 3 system-mac M`, segment N | `evpn mh es-id N`, `evpn mh es-sys-mac M` | the same (IOS XE); `ethernet-segment N`, `system-mac M` (NX-OS) |
| `identifier type 0 ...` | `evpn mh es-id 00:...` | the same |
| `df-election preference N` | `evpn mh es-df-pref N` | differs between releases; many only have `modulo` |
| `redundancy single-active` | none | the same (IOS XE) |
| `ethernet-segment delay-restore time N` | `evpn mh startup-delay N` | `delay restore time N` (NX-OS) |
| `ethernet-segment mac-holdtime N` | `evpn mh mac-holdtime N` | none |
| `evpn multihoming core-tracking` | `evpn mh uplink` | `evpn multihoming core-tracking` (NX-OS) |
| `lacp system-mac M` | `ad_actor_system` of the bond, set outside FRR | set on the port-channel or taken from the segment |

### Which algorithm

All VTEPs of a segment must use the same one. FRR has only `preference`, and if it hears
another algorithm it forwards no broadcasts at all, so keep the default with FRR.

| Algorithm | Number | Chooses |
|---|---|---|
| `preference` | 2 (RFC 9785) | The highest `df-election preference`, one VTEP for all VNIs |
| `lowest-preference` | 3 (RFC 9785) | The lowest one |
| `hrw` | 1 (RFC 8584) | Highest random weight: a hash of VTEP address, VNI and ESI, so each VNI has its own winner, and only the VNIs of a VTEP that is lost move |
| `modulo` | 0 (RFC 7432 section 8.5) | VTEP number `VNI mod count` in the order of their addresses; the default of many switches. A lost VTEP moves most VNIs |

If the VTEPs announce different algorithms, or one says nothing, bgprouter uses `modulo`, as
RFC 8584 demands, and `show evpn es-evi` says so. `access-driven` counts only if every VTEP
announces it.

**Non-revertive.** With `df-election non-revertive`, a VTEP whose link returns announces the
preference of the VTEP in charge, together with the "don't preempt" flag, which loses against
it. The configured preference counts again when no other VTEP is left, or when you change it.
`show evpn es detail` says `configured preference 200 is not announced` meanwhile. It saves the
second interruption of a failure, most useful with single-active segments. Configure it on all
VTEPs of the segment.

For planned work on a VTEP, lower its `df-election preference` below the other's: the role moves
while both are there.

## How it works

**Routes.** While the port-channel is up, the VTEP originates:

| Route | Says | Carries |
|---|---|---|
| Type 4, Ethernet segment | "I take part in this segment" | ES-import route target (from the ESI, so that only VTEPs of the segment read it), DF election algorithm and preference |
| Type 1 per segment (tag `0xffffffff`) | "I forward for this segment" | ESI label community (all-active; the label is 0 with VXLAN), the route targets of all its VNIs |
| Type 1 per segment and VNI (tag 0) | "... in this VNI" | The VNI as label |
| Type 2, with the ESI | "This MAC is behind the segment" | MAC mobility, and the proxy flag described below |

**Load over all VTEPs.** A VTEP that receives a MAC with an ESI does not send to the
VTEP that advertised it, but to a next hop group of every VTEP that has sent both type 1
routes. The kernel picks one per flow. If the kernel has no FDB next hop groups (before
Linux 5.8), or VPP forwards, each MAC uses one of the VTEPs instead.

**Mass withdrawal.** When the port-channel goes down, the VTEP withdraws its type 1 and
type 4 routes. The others take it out of the group: one route and one kernel operation,
whatever the number of MACs. The VTEP itself reaches the server through the others.

The hosts' addresses in the VRFs move just as fast. The type 1 route per segment carries the
route targets of the VRFs too, and a VTEP that sees it withdrawn stops using that VTEP for every host
route of the segment, as long as another VTEP of the segment advertises the host. The type 2 routes
themselves are withdrawn one by one afterwards, with nothing left to change.

**MACs known to one VTEP only.** The server's bond may send all frames of a MAC over one
link, so only one VTEP learns it. The other one puts the MAC on its own port-channel when
it receives the type 2 route, and advertises it too, with the proxy flag
(`ND:Proxy`, as FRR does) that says it has not heard the MAC itself. If the first
VTEP fails, the MAC is still advertised. A MAC that no VTEP hears any more goes after
`mac-holdtime`.

**Designated forwarder.** Every VTEP of the segment receives a copy of a broadcast from
a remote VTEP. Only the designated forwarder, one per segment and VNI, passes it to the
server.

A VTEP that takes the role from one that still runs waits 250 ms, so that the other can give it up
first; broadcasts from the tunnels can be missing at the server for that moment. If the other one is
busy, 250 ms are not enough: the wait goes on, for up to 2 s more, until its type 1 route for the VNI no longer
says that it is the forwarder. The route says it in the flags of the Layer 2 Attributes community
(RFC 8214), after the port is open or shut:

| Segment | The forwarder | The one that would be next | Others |
|---|---|---|---|
| single-active | P | B | none |
| all-active | P and B | P | P |

On an all-active segment RFC 8214 tells receivers to ignore B, so no other VTEP is misled. A VTEP of
another vendor, or an older release, does not say it, and then the 250 ms are all there is.

**Split horizon by local bias.** A broadcast from the server, or from another local port,
goes from VTEP to VTEP too. A VTEP drops flooded frames toward the segment when they come
from a VTEP that shares it: that one has served the segment itself. The forwarder's role
does not matter here. A VTEP whose routes have all disappeared counts as one that shares the
segment until it is heard of again, because its kernel may still flood what the server sends it.

While a VTEP's port-channel is not up, the others serve the segment in its place, also with
what that VTEP's own hosts send. When the port-channel returns, the others learn so from BGP
a moment later. Until 250 ms after its announcement, the VTEP therefore keeps the broadcasts
and multicasts of its own hosts from the segment; without this the server got them twice.
The hold ends by itself after at most 10 s if the daemon dies. Unknown unicast is not held,
and neither is anything in [EVPN over MPLS](evpn-mpls.md), which has a filter of its own.

**The filter.** Both rules are a small eBPF program at the egress of the port-channel (tc,
`bgpr_evpn_mh`, priority 7). It needs to know which VTEP a frame came from, which the
kernel forgets when it removes the VXLAN header, so an nftables rule (table
`ip bgprouter_evpnmh`, `ip6` with an [IPv6 underlay](evpn.md#ipv6-underlay)) sets the packet mark (`0x5e01` to `0x5eff`) from the outer source
address first. The mark of a VXLAN packet from a VTEP that shares a segment is therefore
not available for anything else. An unknown unicast frame was flooded too, but does not
say so: the program treats every unicast address as flooded that the control plane has
not put behind the port. If the filter cannot be installed, the log and
`show evpn es` say so, because broadcasts can then arrive twice.

VXLAN devices learn no MACs from traffic while there is a segment: a frame of the server
also comes back through the tunnel, and learning would move the server there.

**Start and uplink loss.** A VTEP that has just started has an LACP partner long before
it has routes, and the server would send into a hole. So the member links stay down for
`delay-restore time` after the daemon starts, and all are taken down when no tracked uplink is
left. When the daemon stops and another VTEP can serve the segment, it takes the links
down first, before it closes its BGP sessions. This is also so when BGP restarts
gracefully: the devices of EVPN do not outlive the daemon, unlike the kernel's routes. A
short `delay-restore` speeds up the return. If it ends before the VTEPs can know of each other,
the links stay down until that has been so for `df-election wait-time`, but at most a minute more: a
VTEP without any session serves its site in the end. It takes:

- a BGP session with EVPN, and on every such session the End-of-RIB, or at least one message from a
  neighbor without graceful restart. An established session alone is no proof: after a restart it can
  come up over routes that are still in the kernel while the neighbor cannot answer;
- a neighbor of OSPF, OSPFv3 or IS-IS (one is enough), if one of them runs in the default table with
  an interface that is not passive. Without it the others have no route to this VTEP, and do not count it.
  One that is configured and has not opened its interfaces yet counts as running;
- over MPLS, an LDP session if LDP has interfaces, and, if another PE serves the segment, a labelled path to
  every PE that has routes for the segment's instances. LDP can be ready seconds after the IGP, and
  a forwarder without labels is a hole.

This also holds if the start itself takes longer than `delay-restore`, as on an overloaded machine. The port
of a single-active segment that comes up later, while another PE serves the segment and a labelled path is missing,
stays blocked in the same way: until the paths have been there for the wait time, or for a minute and the wait time.

So a VTEP whose IGP has no neighbor at all, because it runs only towards hosts for example, waits the
minute at each start: make such interfaces passive. `delay-restore time 0` turns all of this off.

### When the daemon dies or stands still

The kernel goes on forwarding without the daemon, but the other VTEPs take over. Two forwarders at
once are a loop on a single-active segment and every broadcast twice on an all-active one, so what only
the designated forwarder may do ends by itself, without the daemon. Nothing has to be configured.

| | The other VTEPs notice | This router's ports |
|---|---|---|
| The daemon is killed or crashes | At once: its BGP sessions close, and graceful restart never keeps EVPN's Ethernet segment routes | The kernel shuts them when the process is gone. The new forwarder waits 150 ms before it opens its own |
| The daemon stands still (stopped, starved of CPU, a paused VM, a deadlock) | When the first timer runs out: BGP hold time, BFD, the dead interval or hold time of OSPF and IS-IS, LDP with MPLS | They go on forwarding until shortly before that moment, then they are shut. A pause that no neighbor notices costs nothing |
| The daemon is stopped or upgraded, also with BGP graceful restart | At once | The segments' links go down first, see above |

On an all-active segment the kernel of a dead VTEP still carries what the server sends over that link.
Routers and VTEPs on the way that check source addresses (uRPF, `rp_filter` 1 or 2 on Linux) drop it,
because the VTEP's address has no route any more. The server then loses the flows that its bond
puts on that link, until the daemon runs again or the link goes down.

"Shut" means the whole port on a single-active segment, and the flooded frames from the tunnels on an
all-active one; known unicast and the frames of the server still pass there.

`show evpn es detail` says how long the ports would stay open without the daemon, and which
timer that comes from:

```
If this daemon stood still, its ports would stop forwarding for the segments in 7.9s (BGP hold time of 10.100.1.1)
```

After such a pause the ports are not simply opened again, because another VTEP may have the role by now.
The log says `ethernet segments: this router stood still, its ports stopped forwarding for them`, and
the router takes part in the election again as if it had just come up, once BGP and the IGP have been
up for `df-election wait-time`, as after a start; the IGP's neighbor must have been heard again (after a minute also without one, for VTEPs that all
stood still together). The links of an all-active segment are down until then, as after a start
(`waiting until BGP with EVPN routes and the IGP have been up` in `show evpn es`), because the server would send a part
of its frames to a router that has no routes.

What follows from this:

- **A crash of the forwarder's daemon interrupts a single-active site** until another VTEP
  takes over, usually well below a second. If there is no other VTEP, the site is cut off until the daemon
  runs again, and after a freeze for the wait time more, because it cannot know that it is alone. Hosts on other ports of the same VTEP lose the site too, as the VTEP has nobody left
  who tells it the new way.
- **BFD makes a frozen forwarder fail over faster**, and makes shorter pauses count: with
  300 ms x 3, a pause of a second costs the role.
- **A freeze interrupts the site for up to one keepalive interval more** where the VTEPs have
  several BGP sessions (two route reflectors, or one and direct sessions): the ports shut before the
  first neighbor's timer runs out, and the other VTEP takes over when it has lost the routes from
  all of them. With one session, or with BFD, it is well below a second.
- **Long-lived graceful restart** (`bgp long-lived-graceful-restart` on the sessions that
  carry EVPN) makes the neighbors keep the routes of a dead VTEP, the segment's too. Nobody
  takes over until the stale time ends, and the site is down that long. Do not use it for EVPN
  where there are single-active segments.

## Single-active segments

```
interface eth1                              ! toward the site; the other cable is on the other VTEP
 channel-group 1 mode on
interface po1
 evpn ethernet-segment 1
l2vpn evpn ethernet-segment 1
 identifier type 3 system-mac 4438.39ff.ff01
 redundancy single-active
 df-election preference 200                 ! the other VTEP: 100
```

The site has **separate** links, not one bundle over both VTEPs: use `channel-group N mode on`,
or LACP with a different `lacp system-mac` on each VTEP. The site can be a switch
without spanning tree; its two uplinks are one broadcast domain.

- **One VTEP per VNI forwards**, the designated forwarder. The others block the VNI on
  their port in both directions (tc program `bgpr_evpn_sa`, priority 6), so there is no loop
  through the site. The link stays up. VLAN subinterfaces of the port-channel are blocked each on
  their own; with `hrw` or `modulo` the VNIs are shared out over the VTEPs.
- **Other VTEPs** send to the forwarder only. The ESI label community of the type 1 route has the
  single-active flag; only the forwarder advertises the type 1 route per VNI, because a VTEP
  that does not know the flag, like FRR, spreads flows over all that do. (`access-driven` needs that
  route from everybody, so do not use it here with FRR in the fabric.)
- **When the forwarder is lost** (its link, its uplink with core tracking, its power), the next in the
  election opens its port, 150 ms after it has heard of it. It knows the site's MACs from the routes it had until then,
  puts them on its port and advertises them. To the site it sends one frame (RARP) from every host
  behind the tunnels and from the anycast gateway, so that the site's switch finds the
  new way without waiting for traffic.
- **When a VTEP joins**, it stays blocked for `df-election wait-time`, in which the one in charge hears
  of it and gives the role up; the winner then opens its port 250 ms after its routes say so, or when
  the other's route says that it has stopped, if that is later (by 2 s at most).
  Both are there so that two VTEPs never forward at once. A non-revertive VTEP that finds
  nobody waits twice as long: first to hear of others, then for others to hear of it.
  Configure the same wait time on all VTEPs of the segment: with a shorter one a VTEP opens
  its port before the other has given up.
- The block outlives a crash or restart of the daemon. It goes when the segment is removed from
  the port, or when the daemon is stopped for good and takes the links down. The port that is
  open does not: it [shuts without the daemon](#when-the-daemon-dies-or-stands-still)
  (tc program `bgpr_evpn_open`).

The same works for a `bridge-domain` [over MPLS](evpn-mpls.md).

Things that can go wrong:

- **VTEPs that cannot see each other both forward**: each thinks the other is gone. If the site
  joins its two links, that is a loop. `evpn multihoming core-tracking` on the uplinks
  prevents the common case, a VTEP that is cut off from the fabric. A BGP session that
  fails while the underlay works and both daemons run is not covered: use two route reflectors.
- **All VTEPs must have the same `redundancy`.** If not, `show evpn es` warns; bgprouter keeps doing what
  is configured on it.
- **A server with an active-backup bond** may pick the link whose VTEP is blocked, as the carrier
  is up on both. Let it use ARP monitoring, or bundle with LACP, all-active.
- **FRR cannot share the segment**: it has no single-active mode. It can be any other VTEP.

## With a VPP dataplane

VPP cannot do bonding with a shared LACP system ID and the filter. With a segment
configured, EVPN stays in the kernel, and `show dataplane` gives the reason `Ethernet
segments (EVPN multihoming) need the kernel's bridge and bonding`. A VPP VTEP *without*
segments keeps forwarding in VPP and reaches other VTEPs' segments; it spreads MACs, not
flows, over the VTEPs.

## Inspect it

| Command | Shows |
|---|---|
| `show evpn es` | Segments, their state, whether this router is the designated forwarder, the VTEPs. Also as `show l2vpn evpn ethernet-segment` |
| `show evpn es detail` | Why a segment is down; per VTEP its algorithm, preference and flags; per VNI who is the forwarder and by which rule, and whether the port is blocked; frames the filter dropped; how long the ports stay open if the daemon stands still |
| `show evpn es-evi` | The election per VNI and segment, with the reason |
| `show evpn l2-nh` | Next hop groups, their VTEPs, and whether the kernel balances per flow |
| `show evpn mac` | MACs, with the segment they are behind |
| `show bgp l2vpn evpn` | The routes: `[1]:[tag]:[ESI]`, `[4]:[ESI]:...` |

In the kernel: `ip nexthop`, `bridge fdb show dev vxlan10100` (`nhid`),
`tc -s filter show dev po1 egress` (`ingress` too on a single-active segment: `bgpr_evpn_sa` blocks, `bgpr_evpn_open` is open while the daemon lives), `nft list table ip
bgprouter_evpnmh` (`ip6` with an IPv6 underlay).

Route-maps can match the new types: `match evpn route-type ead` and
`match evpn route-type es`.

## Limits

- **IP addresses of hosts** are synchronised between the VTEPs of a segment where the VNI
  learns them ([evpn-irb.md](evpn-irb.md#servers-on-two-vteps)), otherwise only their MACs.
- **One address family per segment**: all VTEPs of a segment have IPv4 addresses, or all have IPv6
  addresses ([evpn.md](evpn.md#ipv6-underlay)). Segments over MPLS are IPv4.
- **Unknown unicast can arrive twice for a moment** when both VTEPs of a segment know a MAC
  that a remote VTEP does not know yet: both take the flooded frame for a known one. It
  ends when the remote VTEP has the type 2 route.
- **FRR on plain Linux installs no filters.** It elects a forwarder, but leaves dropping to a
  switch chip. A server on a bgprouter and an FRR-on-Linux VTEP gets duplicates from the
  FRR side unless you add tc rules there; [lab/evpnmh/frr-start.sh](../lab/evpnmh/frr-start.sh)
  shows some. FRR on hardware (Cumulus, SONiC) has them.
- `modulo` counts with the VNI where RFC 7432 uses the VLAN ID. It gives the same result
  only on VTEPs that also use the VNI, which is what matters with VXLAN's VLAN-based
  service.
- The link state of a static (non-LACP) bundle is its carrier: a one-way failure is not
  seen. Use LACP.
- 255 VTEPs at most can share segments with this one.
- **When the link of an all-active segment returns**, some of the server's broadcasts can come back to it
  for up to 300 ms: the server uses the link as soon as LACP agrees, and the other VTEPs hear a
  moment later that this one serves the segment again.
- **FRR takes the role of a dead forwarder at once**, without the 150 ms: for a moment
  broadcasts can reach the server from both.
- A daemon that stands still while much is sent to it can be given up before the hold time: a
  bgprouter neighbor closes a session that takes no data for 30 s. With a longer hold time and
  without BFD, both VTEPs can then forward until the hold time ends. Use a hold time of 30 s or
  less, or BFD.

## Lab

`bash lab/evpnmh/verify.sh` (in your private Docker daemon, or
`bash lab/test.sh interop:evpnmh`) runs a server with a bond to two VTEPs, once two
bgprouter VTEPs and once bgprouter and FRR 10.2.1, with a bgprouter and an FRR VTEP
without multihoming as remotes; the same over an IPv6 underlay (with FRR 10.7.1); and a
single-active segment with a switch without spanning tree as the site, where the daemon behind the
blocked port is also killed: the port stays blocked, and the new daemon opens it when it is its turn. Two more parts kill the daemon of the forwarder or make it stand still, on a
single-active and on an all-active segment. It counts every flooded frame at every host, checks that
flows use both VTEPs, and measures what numbered UDP flows lose when a link, an uplink or
a VTEP fails and returns. `--section go`, `frr`, `go6`, `frr6`, `single`, `crash` or `crashall` runs one part.

What one run measured (containers on one busy machine, 50 packets a second per flow, so
nothing below 20 ms is seen). The time is the longest silence of any flow:

| Event at the second VTEP | Two bgprouter VTEPs | That VTEP is FRR 10.2.1 |
|---|---|---|
| Server link fails | 180 ms | 180 ms |
| Server link returns | below 20 ms | 2.5 s: FRR asks for traffic before LACP has agreed |
| Uplink fails | 80 ms | 5.1 s: FRR sets the bond's links to protodown, which a veth pair does not show to its other end, so LACP times out. A real cable goes down |
| Uplink returns | below 20 ms | 4.3 s: FRR gives the server its link back before BGP has converged |
| Power fails | 80 ms | 80 ms |
| VTEP returns | 40 ms | 220 ms |

Over an IPv6 underlay the times are the same. A single-active segment of two bgprouter VTEPs,
measured the same way:

| Event | Longest silence |
|---|---|
| The forwarder's link fails | 160 ms |
| It returns and takes the role back | 200 ms (none with `non-revertive`) |
| The forwarder's uplink fails | 80 ms |
| The forwarder's power fails | 80 ms |
| Anything at the other VTEP | none |
