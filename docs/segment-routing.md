# Segment routing

With segment routing the IGP itself hands out the MPLS labels. Each router gives its
loopback a number that is the same in the whole network (a **SID**), IS-IS or OSPF spreads
it with the prefix, and every router can work out the label its neighbor expects. There is
no label protocol to run next to the IGP and none to keep in step with it.

bgprouter runs segment routing with the MPLS data plane (RFC 8402, RFC 8660) in IS-IS
(RFC 8667) and OSPFv2 (RFC 8665). It is off by default. It needs `mpls` forwarding in the
kernel, like [LDP](mpls.md) and [MPLS with BGP labels](mpls-bgp.md).

Use it instead of LDP in a new network, or next to LDP while you migrate. The VPN services
([VPNv4/VPNv6](vrf-vpn.md), [L2VPN](l2vpn.md) next hops, BGP labeled unicast) use its
labels to reach the other PE without further configuration.

- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Labels and blocks](#labels-and-blocks)
- [SR, LDP and BGP labels for one prefix](#sr-ldp-and-bgp-labels-for-one-prefix)
- [How SIDs are advertised and used](#how-sids-are-advertised-and-used)
- [Conflicts](#conflicts)
- [Forwarding backends](#forwarding-backends)
- [Restarts](#restarts)
- [Commands](#commands)
- [Limits](#limits)
- [Internals](#internals)
- [Lab](#lab)

## Quick start

On every router, with its own address and index:

```
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip router isis
!
segment-routing mpls
 connected-prefix-sid-map
  address-family ipv4
   192.0.2.1/32 index 1 range 1
  exit-address-family
!
router isis
 net 49.0001.0000.0000.0001.00
 segment-routing mpls
```

With OSPF it is `segment-routing mpls` under `router ospf 1`. Then:

```
router# show isis segment-routing
router# show mpls forwarding-table
```

The router with index 2 has label 16002 everywhere (16000, the start of the global block,
plus the index).

## Configuration

| Command | Default | Meaning |
|---|---|---|
| `segment-routing mpls` | off | Opens the block and sets the label blocks aside. Alone it advertises nothing |
| ` global-block FIRST LAST` | 16000 23999 | Labels of prefix SIDs (SRGB). Use the same block on all routers: the label then stays the same along the path |
| ` local-block FIRST LAST` | 15000 15999 | Labels set aside for SIDs that only mean something on this router (SRLB), advertised for controllers. The router takes none of them itself |
| ` connected-prefix-sid-map` / `address-family ipv4\|ipv6` / `P/L index N [range N]` | none | The SID of a prefix on one of this router's interfaces. `range` numbers the prefixes that follow too |
| ` ... P/L absolute LABEL [range N]` | | The same, given as the label in the global block |
| ` set-attributes` / `address-family ipv4\|ipv6` / `sr-label-preferred` | LDP first | Use the SR label where LDP has one too |
| ` ... explicit-null` | off | Neighbors send packets for this router's SIDs with an explicit null label instead of none, so that the traffic class survives the last hop |
| ` mapping-server` / `prefix-sid-map` / `address-family ipv4\|ipv6` / `P/L index N [range N]` | none | SIDs for prefixes of routers without segment routing (RFC 8661) |
| `segment-routing mpls` in `router isis` or `router ospf N` | off | The IGP advertises SIDs and uses the others' |
| `segment-routing prefix-sid-map advertise-local` (same place) | off | Advertise this router's mapping server entries |
| `segment-routing prefix-sid-map receive disable` (same place) | received | Ignore the entries of other mapping servers |
| `isis prefix-attributes n-flag-clear`, `ip ospf prefix-attributes n-flag-clear` (interface) | N flag set for a /32 or /128 | The address does not name this router: use it for an **anycast** address |

A connected-prefix-sid-map line has an effect when the prefix is on an interface the IGP
runs on (a passive one too), or is a connected route the IGP redistributes. IS-IS carries
IPv4 and IPv6 SIDs; OSPFv2 carries IPv4.

IS-IS needs wide metrics (`metric-style wide`, the default, or `transition`): the narrow
ones have no room for SIDs, and `show isis segment-routing` says so.

JSON: `segment_routing.mpls`, `isis.segment_routing`, `ospf.segment_routing` and
`n_flag_clear` on the interfaces.

**An anycast SID.** Give the same address and index to two routers, with
`prefix-attributes n-flag-clear` on both. Packets go to the nearer one, and to the other
when it fails. Both routers need the same global block.

**Migrating from LDP.** Turn on segment routing on all routers next to LDP. Nothing changes
in the paths, as LDP's labels are still used. Check `show isis segment-routing`, then set
`sr-label-preferred` router by router, then remove `mpls ip`.
Keep LDP on every link of the paths until then. A neighbor whose own next hop has no LDP may
announce implicit null for the prefix (FRR does): plain IP still passes, but a VPN packet
reaches that neighbor with only the VPN's label and is lost. `show mpls ldp bindings` shows
`imp-null` from a neighbor that is not the destination; `sr-label-preferred` avoids it.

**Routers without segment routing** (LDP only). Two things join the parts of the network:

- A mapping server, any one router (better two), gives the prefixes of the LDP part SIDs.
- A router that runs both passes packets from SIDs to LDP labels and back by itself: where
  the next router toward a prefix does not run segment routing, the SID's label is swapped
  for LDP's, and where it does not run LDP, LDP's label is swapped for the SID's.

## Labels and blocks

Both blocks belong to segment routing in the router's one label space, next to LDP, BGP,
the VRFs and pseudowires (`show mpls label table`).

- **A label that is in use is never taken away.** If a label of the block is held, for
  example because LDP gave it out before segment routing was configured, segment routing
  waits: `show segment-routing mpls state` shows `WAITING` and who holds what, and the log
  has a warning. Dynamic labels are no longer given out in the range, and the router tries
  again every 5 seconds. LDP keeps a prefix's label as long as the prefix is there, so
  either choose another `global-block`, set an `mpls label range` outside it, or restart the
  router: at boot segment routing gets its block first.
- **Configured labels win.** A VRF with `mpls label` inside the block, or an
  `mpls label range` that lies wholly inside it, keeps segment routing waiting until the
  configuration changes. It is reported, not refused, and the result is the same at boot
  and in a running router.
- The default local block is left out when it overlaps a `global-block` you chose. Two
  configured blocks that overlap are an error.
- **Changing `global-block`** changes the labels at once. The neighbors learn it from the
  IGP; until they have, packets with the old labels are dropped.
- An entry whose index does not fit in the block is not used, and shown as a problem.

## SR, LDP and BGP labels for one prefix

As on IOS XE:

1. For each path of a route to a labelled next hop, **LDP's label is used if there is one,
   else the SID's**. With `sr-label-preferred` it is the other way round, per address family.
2. **BGP labels sit on top.** A labeled unicast or VPN route keeps the label it came with;
   the route to its next hop gets the transport label by rule 1.
3. A prefix without a SID and without an LDP label goes out as plain IP. A VPN route whose
   next hop has neither is not usable, the same as with LDP.

The choice is per path: with two equal-cost neighbors, one may be reached with LDP and the
other with segment routing.

## How SIDs are advertised and used

- **Prefix SIDs** are advertised as an index, for algorithm 0 (shortest path). The label is
  the neighbor's global block plus the index, so routers may have different blocks, also
  ones made of several ranges.
- **The last hop.** The router before the owner removes the label (penultimate hop popping).
  With `explicit-null` on the owner it sends label 0 (IPv4) or 2 (IPv6) instead. The owner
  also accepts packets with its own SID label.
- **Between areas and levels.** An IS-IS level-1-2 router passes SIDs on with the prefix
  (from level 2 to level 1 only with `redistribute isis level-2 into level-1`), an OSPF area
  border router with its summaries, and an NSSA border router with the externals it
  translates. The router before a border router then does not pop, because the packet still
  has to be switched there. A summary (`area N range`, `summary-address`) has no SID; do not
  summarise loopbacks that are SIDs.
- **Adjacency SIDs.** Each adjacency gets a dynamic label, one for IPv4 and in IS-IS one for
  IPv6. A packet with it goes over that adjacency whatever the shortest path is. On a LAN there
  is one for each neighbor. They have no backup. The label stays the same for 30 minutes
  after an adjacency is lost, so a flap does not change it; it changes when the router
  restarts.
- **Equal-cost paths** each get their own label.
- **IS-IS multi-topology.** With `multi-topology` under `address-family ipv6` the SIDs of IPv6
  prefixes and the adjacency SIDs for IPv6 are advertised in the IPv6 topology (TLVs 237 and
  222) and follow its paths; the label blocks are the same for both. `multi-topology
  transition` advertises them in both forms.
- **[Fast reroute](routing.md#fast-reroute)** (LFA): a repair path uses the repair neighbor's
  label for the same SID. The switch covers the packets this router puts the label on and
  those that arrive with a prefix SID's label, in every forwarding backend;
  `show mpls forwarding-table` shows the repair path while it is in use. A neighbor
  without a label for the SID gets the packet without one, as on any path. Adjacency SIDs
  are not repaired: they name the link that failed.
- **LDP-IGP synchronisation** (`mpls ldp sync`) raises the metric of a link with `mpls ip`
  while its LDP session is not up. SIDs follow the metric, so they avoid that link too. A link
  without `mpls ip` keeps its metric.
- **Mapping server entries** are used for a prefix only when no reachable router advertises
  a SID for it. Among servers the one with the highest preference wins (this router
  announces 128), then the one with the lowest ID. OSPF floods them in every area this
  router is in; border routers do not pass on entries of others, so put a server in each area.

## Conflicts

Two prefixes with one SID, or two SIDs for one prefix, are configuration errors somewhere in
the network. Every router must decide them the same way (RFC 8660 section 2.5):

- **One SID, several prefixes:** the prefix from the IGP with the lower administrative
  distance keeps it, then IPv4 before IPv6, the shorter prefix, the lower address. The
  others have no SID; packets to them go by LDP or as IP.
- **One prefix, several SIDs:** each label is accepted and forwarded. Packets sent from here
  use the SID of the nearest advertiser, then the lowest index. In OSPF, several SIDs for one
  prefix in one advertisement of one router are all ignored (RFC 8665 section 5).

Conflicts are logged once and listed by `show segment-routing mpls state` and the
`connected-prefix-sid-map` command.

## Forwarding backends

| Backend | Prefix and adjacency SIDs in transit | The router's own SID, explicit null |
|---|---|---|
| Linux kernel | yes | yes: the label is popped into the loopback |
| [eBPF fast path](mpls-ebpf.md) | yes | handed to the kernel |
| [VPP](vpp.md) | yes, in VPP's label table | with another label under it: VPP pops it and forwards by the next; otherwise handed to the kernel |

The interfaces of the IGP take labelled packets without `mpls ip`. The router answers
traceroute for them as it does with LDP.

A kernel without `CONFIG_MPLS_ROUTING` still advertises and learns SIDs, but installs no
labels; its own packets go out as plain IP and `show mpls forwarding-table` says so. Do not leave such a router in a network that
uses the SIDs: its neighbors send it labels that it drops.

## Restarts

- **A new configuration** is applied in place. No adjacency is reset by turning segment
  routing on or off or by changing SIDs.
- **OSPF graceful restart** (`nsf ietf`, [routing.md](routing.md#igp-graceful-restart)): the
  labels of prefix SIDs stay in the kernel with the routes. The new process writes them again
  and removes, once every IGP has computed its routes, those nobody wants any more.
  Adjacency SIDs get new labels.
- **IS-IS graceful restart** (`nsf ietf`,
  [configuration.md](configuration.md#is-is-graceful-restart)) does the same. Both neighbors of a
  path must be helpers; FRR's isisd is none, so next to it the labels go with the adjacency.

## Commands

| Command | Shows |
|---|---|
| `show segment-routing mpls state` | Enabled or waiting, blocks, who is in the way, conflicts, labels the kernel refused |
| `show segment-routing mpls gb`, `lb` | The global and the local block |
| `show segment-routing mpls connected-prefix-sid-map ipv4\|ipv6` | The configured SIDs, and all SIDs in use with their label and outgoing labels |
| `show segment-routing mpls mapping-server ipv4\|ipv6` | Mapping server entries, configured and received |
| `show isis segment-routing`, `show ip ospf segment-routing` | Nodes with their blocks, adjacency SIDs, prefix SIDs |
| `show mpls forwarding-table` | The label table; a label that ends here has no next hop |
| `show mpls interfaces` | `Yes (SR)`: segment routing takes labels from the interface |

Flags of a prefix SID: `R` passed on from another level or protocol, `N` names a router, `P`
do not pop at the penultimate hop, `E` explicit null, `M` from a mapping server.

`GET /api/segment-routing` has all of it, with each node's links and adjacency SIDs.

## Limits

- OSPFv3 (RFC 8666) and BGP prefix SIDs (RFC 8669) are not implemented yet. OSPFv3 routes
  and IPv6 in OSPF networks have no SIDs.
- The default routing table only, not IGP instances in VRFs (`router ospf 2 vrf red`): a
  configuration with it is refused.
- Algorithm 0 only: no Flex-Algo, SR policies or TI-LFA. Strict SPF SIDs (algorithm 1) and
  SIDs advertised as an absolute label are read and not used.
- Of the IS-IS topologies only the standard one and IPv6 unicast (MT 2) carry SIDs here.

## Internals

| File | Content |
|---|---|
| [sr_config.go](../sr_config.go) | Model, validation, the compiled form (`srParams`) |
| [sr_block.go](../sr_block.go) | Blocks in the shared label space |
| [sr_msg.go](../sr_msg.go) | Codecs of both IGPs |
| [sr_isis.go](../sr_isis.go), [sr_ospf.go](../sr_ospf.go) | What an IGP originates and reads; it publishes an `srView` |
| [sr_compute.go](../sr_compute.go) | `srCompute`: views and configuration to label table and labels to push. Pure |
| [sr.go](../sr.go), [sr_unit.go](../sr_unit.go) | The manager (`SR`), its reconciler unit, the LDP hand-over, status |
| [sr_rib.go](../sr_rib.go) | How the RIB combines LDP's labels and segment routing's |
| [ios_sr.go](../ios_sr.go), [cli_sr.go](../cli_sr.go) | Grammar and show commands |

**Order of events.** After SPF an IGP calls `SR.publish` with its own lock held, then gives
its routes to the RIB. The labels are therefore known when the RIB looks for them. `publish`
only stores and computes; everything that needs another component's lock (label table,
`Relabel`, LDP) happens in `SR.Run`.

**For what builds on it.** `srView` has the topology: every node with its blocks, prefix
SIDs (`nodeSIDs`), links and their adjacency SIDs, LANs as nodes of their own, and this
router's adjacency SIDs with next hop and interface. `SR.view(proto)` returns the last one;
it never changes once published. Another data plane adds its keyword in `srDataplaneNodes`
and its IS-IS sub-TLVs in `capabilityTLVs`, `adjSubTLVs` and `prefixSubTLVs`
([sr_isis.go](../sr_isis.go)).

**Cost for an old configuration:** none. Without `segment-routing mpls` no block is taken and
the IGPs send the same bytes as before.

## Lab

`bash lab/sr/run.sh` (QEMU, in the private daemon) runs bgprouter and FRR 10 routers on a
kernel with MPLS, once with IS-IS and once with OSPF: SIDs in both directions, ping through
SID labels, a VPN over them, explicit null, a changed block, a link failure, LDP next to
segment routing. `bash lab/sr/verify.sh` is the control plane part, which needs no MPLS in the
kernel. `bash lab/sr-forward/verify.sh` and `bash lab/vpp/verify.sh sr` send labelled packets
through every forwarding backend (kernel, eBPF with XDP and with tc, VPP) and measure what a
link failure costs with fast reroute. See [operations.md](operations.md#segment-routing-lab).
