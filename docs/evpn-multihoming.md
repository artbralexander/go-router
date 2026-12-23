# EVPN multihoming: Ethernet segments

A server, switch or hypervisor can have one LACP bond to two or more VTEPs. All of its
links carry traffic (all-active), and losing a link, an uplink or a whole VTEP costs a
fraction of a second. The VTEPs need no link between them and no shared state other than
BGP EVPN routes (RFC 7432 section 8, RFC 8365 section 8). FRR and switches with standard
EVPN multihoming can be the other VTEP.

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
| ` df-election algorithm preference\|modulo` | `preference` | How the designated forwarder is chosen |
| ` df-election preference 0-65535` | 32767 | The highest one wins; equal preferences: the lowest VTEP address |
| ` df-election wait-time 0-300` | 3 | Seconds to wait for other VTEPs' routes when a segment comes up, if none is known |
| ` redundancy all-active\|single-active` | `all-active` | `single-active` is only for [point-to-point services over MPLS](evpn-mpls.md#point-to-point-services-evpn-vpws) |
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
| `ethernet-segment delay-restore time N` | `evpn mh startup-delay N` | `delay restore time N` (NX-OS) |
| `ethernet-segment mac-holdtime N` | `evpn mh mac-holdtime N` | none |
| `evpn multihoming core-tracking` | `evpn mh uplink` | `evpn multihoming core-tracking` (NX-OS) |
| `lacp system-mac M` | `ad_actor_system` of the bond, set outside FRR | set on the port-channel or taken from the segment |

### Which algorithm

All VTEPs of a segment must use the same one. FRR has only `preference`, and if it hears
another algorithm it forwards no broadcasts at all, so keep the default with FRR.
`modulo` (RFC 7432 section 8.5, the default of many switches) shares the work out per
VNI: VTEP number `VNI mod count` in the order of their addresses. If the VTEPs announce
different algorithms, bgprouter uses `modulo`, as RFC 8584 demands, and
`show evpn es-evi` says so.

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

**MACs known to one VTEP only.** The server's bond may send all frames of a MAC over one
link, so only one VTEP learns it. The other one puts the MAC on its own port-channel when
it receives the type 2 route, and advertises it too, with the proxy flag
(`ND:Proxy`, as FRR does) that says it has not heard the MAC itself. If the first
VTEP fails, the MAC is still advertised. A MAC that no VTEP hears any more goes after
`mac-holdtime`.

**Designated forwarder.** Every VTEP of the segment receives a copy of a broadcast from
a remote VTEP. Only the designated forwarder, one per segment and VNI, passes it to the
server.

**Split horizon by local bias.** A broadcast from the server, or from another local port,
goes from VTEP to VTEP too. A VTEP drops flooded frames toward the segment when they come
from a VTEP that shares it: that one has served the segment itself. The forwarder's role
does not matter here.

**The filter.** Both rules are a small eBPF program at the egress of the port-channel (tc,
`bgpr_evpn_mh`, priority 7). It needs to know which VTEP a frame came from, which the
kernel forgets when it removes the VXLAN header, so an nftables rule (table
`ip bgprouter_evpnmh`) sets the packet mark (`0x5e01` to `0x5eff`) from the outer source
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
down first. A short `delay-restore` speeds up the return, but must be longer than BGP
needs to converge.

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
| `show evpn es detail` | Why a segment is down; per VTEP its algorithm and preference; per VNI who is the forwarder and by which rule; frames the filter dropped |
| `show evpn es-evi` | The election per VNI and segment, with the reason |
| `show evpn l2-nh` | Next hop groups, their VTEPs, and whether the kernel balances per flow |
| `show evpn mac` | MACs, with the segment they are behind |
| `show bgp l2vpn evpn` | The routes: `[1]:[tag]:[ESI]`, `[4]:[ESI]:...` |

In the kernel: `ip nexthop`, `bridge fdb show dev vxlan10100` (`nhid`),
`tc -s filter show dev po1 egress`, `nft list table ip bgprouter_evpnmh`.

Route-maps can match the new types: `match evpn route-type ead` and
`match evpn route-type es`.

## Limits

- **All-active only.** Single-active segments of other VTEPs are understood (traffic goes
  to the VTEP that advertises the MAC); bgprouter's own segments are always all-active.
- **IP addresses of hosts** are synchronised between the VTEPs of a segment where the VNI
  learns them ([evpn-irb.md](evpn-irb.md#servers-on-two-vteps)), otherwise only their MACs.
- **Host routes** of a segment go one by one when a VTEP loses its link, not all at once with
  the withdrawal of its Ethernet A-D route.
- **IPv4 underlay**, as for all of EVPN here.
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

## Lab

`bash lab/evpnmh/verify.sh` (in your private Docker daemon, or
`bash lab/test.sh interop:evpnmh`) runs a server with a bond to two VTEPs, once two
bgprouter VTEPs and once bgprouter and FRR 10.2.1, with a bgprouter and an FRR VTEP
without multihoming as remotes. It counts every flooded frame at every host, checks that
flows use both VTEPs, and measures what numbered UDP flows lose when a link, an uplink or
a VTEP fails and returns. `--section go` or `--section frr` runs one mix.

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
