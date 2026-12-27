# Selective multicast in EVPN (RFC 9251)

Without this feature a VNI treats multicast like broadcast: every VTEP gets every group, and so
does every host behind it. With it, each VTEP listens to the IGMP and MLD reports of its hosts,
tells the other VTEPs with BGP routes, and a group goes only to VTEPs and ports that have
receivers. It works for IPv4 and IPv6, for any source and for single sources, and for hosts on
[Ethernet segments](evpn-multihoming.md).

It is off by default and is turned on per VNI. Use it for streams (television, cameras, market
data) in a VNI with many VTEPs. It saves nothing where every VTEP has receivers.

## Configuration

```
l2vpn evpn
 vni 10100
  member interface eth1
  multicast advertise enable
```

Do this on every VTEP of the VNI. A VTEP without it gets every group, as before, so the
VTEPs may be changed one at a time.

| Command (below `vni N`) | Meaning |
|---|---|
| `multicast advertise enable` | Snoop, announce the hosts' groups, and send groups only where they are wanted. `disable`, or no line: flood |
| `multicast router interface IF` | A multicast router is behind this access port: it gets every group. Routers are found by their queries and PIM hellos; the line is needed for a router on an Ethernet segment, on every VTEP of the segment |
| `multicast leave-sync-delay <0-20>` | Seconds that a route may take to the other VTEPs of a segment when a host leaves a group. Default 2 |
| `multicast group-limit <1-65535>` | Groups and sources per access port, default 4096. A port with more gets every group; all other VTEPs together may announce four times as many |

`multicast advertise enable` is the command of Cisco IOS XE. There it stands below
`l2vpn evpn` and `l2vpn evpn instance`; bgprouter has it on the VNI. The other three lines are ours.
In JSON: `multicast` on the VNI, with `advertise`, `router_interfaces`, `leave_sync_delay` and
`group_limit`.

**It turns on IGMP and MLD snooping in the VNI.** The bridge of the VNI asks the hosts
for their groups (as a querier with IGMPv3 and MLDv2), and a group without a report reaches no
access port. A device that receives a group and never reports it, which works while multicast is
flooded, stops receiving. Put such a device behind a `multicast router interface`.
Link-local groups (224.0.0.0/24 and ff02::/16) are always flooded: OSPF, VRRP, mDNS and
neighbor discovery work as before. Only IGMP and MLD messages themselves are handled.

## What happens when

| Event | Effect |
|---|---|
| Turned on, or the daemon starts | The VNI floods for 35 seconds while the hosts are asked for their groups. Then the VTEP announces that it is a proxy and sends selectively |
| Turned off | The routes are withdrawn at once; what this VTEP's hosts receive stays for 5 seconds, until the others flood to it again |
| A host joins | It gets the group as soon as its route has reached the sender's VTEP |
| A host leaves | The port is asked whether somebody else wants the group, twice in two seconds. On a segment, all its VTEPs wait for the same moment, `leave-sync-delay` later |
| Hosts exclude a source (IGMPv3) that was wanted before | It may go on for the membership time of 260 seconds, as with any IGMPv3 router |
| A host disappears without a leave | The group ends after 260 seconds |
| A link of a segment, or a VTEP of it, fails | The VTEPs that remain know the segment's groups already. They ask the hosts again and keep the groups meanwhile |
| The list of receivers of a group changes | This group may be flooded for a moment, others are not. When the first VTEP without support appears, or the last one goes, this holds for every group |
| The daemon is killed | The kernel floods at once: a host that joins now gets its group |
| The daemon stands still | The same after at most 10 seconds |
| No BGP session has delivered EVPN routes yet | The VNI floods |

**On a segment, flooding never causes duplicates.** The filters of multihoming (designated
forwarder and split horizon) are separate, come first and stay in force.

**All VTEPs of a segment need the feature.** One without it keeps to itself what it hears from the
segment's hosts. While there is one, and while one is still learning, the others ask for every
group and give the segment every group, and for 8 seconds after it has gone, until its hosts have
answered the others.

**A receiver that joins at a VTEP whose own daemon stands still** is not known to the other
VTEPs until their BGP session with it ends; they then stop sending it anything selectively. How long
that takes is the hold time, or less with BFD.

## Routes

| Type | Says | Sent by |
|---|---|---|
| 3, with the multicast flags community | This VTEP is an IGMP and MLD proxy: do not send it groups it has not asked for | Every VTEP with the feature |
| 6: selective multicast (SMET) | I have receivers of this group (and source). Of a segment's groups only the designated forwarder says so | Every VTEP |
| 7: multicast join synch | A host of this segment has joined; this VTEP heard it | VTEPs of an all-active or single-active segment, for each other |
| 8: multicast leave synch | A host of this segment has left; we all decide at the same time | The same |

A route for all groups, `(*,*)`, is sent by a VTEP that has a multicast router, in IGMP
and MLD separately. Types 7 and 8 carry the segment's import target and the EVI's, so only
the VTEPs of the segment import them. A route reflector needs none of these commands: it
passes the routes on unchanged.

A VTEP without the community gets every group. That is what today's FRR (10.x) is: it neither
sends nor uses these routes. **An FRR route reflector does not pass types 6 to 8 on**, so
the proxies behind it announce themselves but never learn of each other's receivers. Use bgprouter
or another reflector that passes unknown EVPN route types on.

## Multicast routing on the VNI's interface

PIM on `br<VNI>` ([routing.md](routing.md#multicast-pim-sparse-mode-and-igmp)) works together
with it. The router learns of receivers behind other VTEPs from their routes, as if
their hosts had reported here, and asks the other VTEPs for every group itself, so that it
sees the sources in the VNI. With PIM on several VTEPs of the VNI, the DR election among them
goes on over link-local multicast as always.

## Checking

```
router# show l2vpn evpn multicast
VNI 10100, bridge br10100: selective
  Group        Source      Ports                 VTEPs
  239.1.1.1    *           eth1                  10.0.0.3
  232.1.1.1    192.0.2.12  po1 (synchronised)    -
```

- `synchronised`: another VTEP of the segment heard the report, not this one.
- State `learning`: the first 35 seconds. `flooding`: the reason is beside it. `stopping`: turned
  off, the last five seconds.
- `show l2vpn evpn multicast detail` adds the ports (groups, router, segment, forwarder), the
  VTEPs and what each gets, and counters of the frames toward the tunnels: sent to receivers
  only, dropped because nobody wants them, flooded.
- `clear l2vpn evpn multicast` forgets the hosts' groups and asks again. The VNI floods meanwhile.
- `show bgp l2vpn evpn` lists the routes, `bridge -d mdb` the kernel's tables.

## Limits

- **Not in a bridge domain.** A VNI that is joined to MPLS or VPLS (`member vni`, see
  [evpn-multisite.md](evpn-multisite.md)) floods, and `show l2vpn evpn multicast` says so.
- **Linux 6.4 or newer** is needed for the kernel's multicast lists on VXLAN devices. On an
  older kernel the VNI goes on flooding toward the VTEPs, and `show l2vpn evpn multicast` says so;
  what this VTEP's hosts want is announced all the same.
- **With `dataplane vpp`** the VNIs run in the kernel as soon as one has the feature: VPP has no
  such snooping. `show dataplane` gives the reason ([vpp.md](vpp.md#evpn)).
- Hosts that send IGMPv3 reports (to 224.0.0.22) are heard by the hosts of other VTEPs too as long
  as one VTEP of the VNI has no proxy. This does no harm.
- When it has to flood, the frame crosses the tunnel with the broadcast MAC address. The IP packet is
  unchanged, and hosts take it.
- More than 128 sources for one group on one port: the port gets the group from all sources.
- VNIs only. Instances of [EVPN over MPLS or SRv6](evpn-mpls.md) do not have the command, ignore route types 6 to 8 and do
  not say that they are a proxy, so they flood multicast to every PE, and every PE floods to them.
- The lab tests bgprouter VTEPs with each other and beside an FRR VTEP that does not have the
  feature; Wireshark decodes types 6 and 7 (its reader of type 8 lacks the fields before the flags). It has not been tested against another implementation of RFC 9251:
  neither FRR nor freeRtr has these routes.

## How it works

- **Engine** (`evpn_mcast.go`): per VNI the groups of each port, the routes of the others, and
  from both one wanted state. It has its own lock, taken after EVPN's, and asks the kernel
  nothing: orders go through a queue, so a stuck kernel holds up neither EVPN nor BGP.
  Whatever is uncertain is decided for flooding.
- **Ordinary access ports** are the kernel's own IGMP and MLD snooping.
- **The VXLAN device** has one multicast entry per group with the VTEPs that want it, and one for all
  other groups with the VTEPs that want everything. The kernel cannot hold an empty list, so a tc
  program on the device drops groups that nobody wants, and floods where it must by giving
  the frame the broadcast address, which the kernel sends once to each VTEP.
- **Ports of segments** get every group from the bridge, because their report may have been
  heard elsewhere; the same program lets through what is wanted.
- **The selective decisions are a tail call** through a program array that only the daemon holds,
  and are valid until a time that it keeps moving. When it dies, the kernel empties the array and
  the call falls through to flooding; when it stands still, the time runs out.

## Measured

In the lab, with 200 packets a second (VM, no other load on the links):

| Event | Longest gap at a receiver |
|---|---|
| Feature turned off or on at the sender's or the receiver's VTEP | 10 to 160 ms |
| Link of the designated forwarder down | 0.2 s |
| Designated forwarder killed | 0.2 s (nine runs) |
| Sender's VTEP killed and started | 0.1 s |
| Receiver joins while the sender's VTEP stands still | 8 to 10 s (the 10 seconds above) |
| VTEP restarted in order | 0.6 to 1 s at the receiver's VTEP, 0.8 to 3.7 s at the sender's: EVPN sets up its devices again, with or without this feature |

## Lab

`bash lab/evpnmcast/verify.sh` (suite `interop:evpnmcast`) runs three bgprouter VTEPs, one FRR VTEP and a
route reflector without the feature, with a server bonded to two VTEPs. It counts each
packet at each receiver and each VXLAN frame toward each VTEP, fails links, kills and stops
daemons, and turns the feature off and on under traffic. Sections: `start`, `select`, `versions`,
`segment`, `fail`, `dead`, `change`, `pim`, `wireformat`, `log`.
`TestEVPNMcastKernel` (root, Linux 6.4) checks the kernel side alone.
