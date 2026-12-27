# Multichassis port-channels (vPC)

Two routers present one LACP system to a switch or a server, which bundles its links to both
of them into one ordinary port-channel. Both links carry traffic, and either router can fail
or be upgraded without the device losing its connection. Nothing is needed on the device but
LACP. The commands are those of NX-OS (`vpc domain`).

This is for plain VLANs. For ports in VNIs, use [EVPN multihoming](evpn-multihoming.md), which
does the same over an IP fabric without a link between the two routers. Everything here is off
until `vpc domain` is configured.

- [Setting it up](#setting-it-up)
- [Commands](#commands)
- [Spanning tree](#spanning-tree)
- [Settings that must be alike](#settings-that-must-be-alike)
- [Multicast](#multicast)
- [Gateways](#gateways)
- [Uplinks (`track`)](#uplinks-track)
- [What happens when something fails](#what-happens-when-something-fails)
- [Looking at it](#looking-at-it)
- [Differences from NX-OS](#differences-from-nx-os)
- [What it does not do yet](#what-it-does-not-do-yet)
- [How it works](#how-it-works)

## Setting it up

```
        server or switch (one LACP port-channel)
             |                        |
         eth1, po1                eth1, po1        vpc 1
         router A  == po10 ==   router B           vpc peer-link: a trunk with all VLANs
             \------ eth0 -------/                 peer-keepalive: any other path
```

On router A (router B has the two addresses exchanged):

```
vlan 10
!
interface eth0
 ip address 192.0.2.1 255.255.255.0
!
interface eth1
 channel-group 1 mode active
!
interface eth3
 channel-group 10 mode active
!
interface po1
 switchport access vlan 10
 vpc 1
!
interface po10
 switchport mode trunk
 vpc peer-link
!
vpc domain 7
 peer-keepalive destination 192.0.2.2 source 192.0.2.1
 key a-long-shared-secret
```

- The **peer link** carries traffic for devices that have a link to one router only, and what
  the routers tell each other. It must be a trunk that allows every VLAN of the vPCs. Use a
  port-channel of two or more links on different cards: losing it is the worst single failure.
- The **peer-keepalive** path only tells a dead router from a dead peer link. It must not use
  the peer link, or both fail together: the management network, or a cable of its own.
- `vpc N` goes on a port-channel. The number, not that of the port-channel, says which two
  belong together; the port-channels may have different numbers.
- Configure VLANs, port modes, the spanning tree and MTUs alike on both routers. They compare them:
  see [Settings that must be alike](#settings-that-must-be-alike).
- Keep the vPCs' cables unplugged, or the port-channels shut down, until `show vpc` says
  `State: up` on both routers. A domain that is *idle* leaves its port-channels as they would be
  without it, and two ordinary port-channels to one device are not a bundle.

## Commands

In `vpc domain N` (1 to 1000, the same on both routers):

| Command | Default | Meaning |
|---|---|---|
| `peer-keepalive destination A source B [vrf V] [interval MS] [timeout S]` | required; 1000 ms, 5 s | The second path, IPv4 or IPv6. The two addresses decide where the messages go, so a VRF needs its own |
| `key WORD` | required | 8 to 128 characters, the same on both routers. It authenticates every message. A secret: hidden in `show` output for users without the right to see secrets, and in archives |
| `role priority N` | 32667 | The lower one becomes primary when both start; then the lower MAC address. A router that returns does not take the role back |
| `system-mac H.H.H` | `0276.7063.xxxx`, from the domain number | The LACP system both routers show. Two domains that share a device or a layer 2 network need different ones |
| `system-priority N` | `lacp system-priority` | Likewise its priority |
| `delay restore S` | 30 | After a start and after the peer link returned: the vPCs stay down this long, so that routing converges first |
| `auto-recovery [reload-delay S]`, `no auto-recovery` | on, 240 | Carry on alone when the other router is gone. `reload-delay`: how long a router that starts waits for one it has not met. Without auto-recovery such vPCs stay down until somebody intervenes |
| `peer-switch` | off | Both routers are one bridge for the spanning tree: see [Spanning tree](#spanning-tree). Type it on both |
| `graceful consistency-check`, `no graceful consistency-check` | on | Where settings that must be alike differ, only the secondary closes the vPCs. Without it both do |
| `peer-gateway` | off | Route what devices send to the other router's MAC addresses: see [Gateways](#gateways). Type it on both |
| `track N` | none | Leave the vPCs to the other router while [track object](policy-routing.md) N is down: see [Uplinks](#uplinks-track) |
| `dual-active exclude interface-vlan LIST` | none | VLAN interfaces the secondary keeps up when the peer link is lost |
| `peer-link control-vlan N` | 4094 | The VLAN the routers talk in, on the peer link only |

On interfaces:

| Command | Meaning |
|---|---|
| `vpc N` | This port-channel is vPC N (1 to 1023). It needs LACP (`mode active` or `passive`) |
| `vpc peer-link` | This trunk is the peer link |
| `vpc orphan-port suspend` | For a device with a link to this router only: shut the port when this router is secondary and the peer link is lost, so that the device's own failover notices |

**The control VLAN is reserved.** While a `vpc domain` is configured, using it for `vlan N`, an
access or native VLAN, a voice VLAN or a VLAN interface is refused with a message that names
`peer-link control-vlan`. A trunk that allows it does not carry it. Without a domain, VLAN 4094
is a VLAN like any other, and configurations that use it load as before.

**What is missing never stops the router.** The domain is then *idle* and `show vpc` says why:
no `key`, no `peer-keepalive`, its VRF is not defined, no peer link, the peer link is not a trunk,
the spanning tree is the kernel's (`spanning-tree mode stp`), or MACsec is on the peer link. A vPC is idle on its own when its port-channel is no switch port, is
an EVPN Ethernet segment, or has port security, 802.1X or MACsec; it is then an ordinary port-channel. One
with `mode on` is held down: without LACP the device could not tell that a link is closed.

## Spanning tree

With `spanning-tree mode rstp`, `rapid-pvst` or `mst` on both routers:

- **The peer link never blocks.** Of two paths between the routers it is always the better one, whatever costs and
  priorities say, and another port blocks. `portfast`, guards and BPDU filters on it have no effect.
- **The primary runs the spanning tree of the vPCs**, for both routers. It takes the BPDUs that the secondary receives on
  its half of a vPC, decides, and tells the secondary the state of each vPC in each tree. A port that must
  block does so on both routers before the primary counts on it. All other ports are each router's own.
- When the roles change, the new primary goes on with the states the vPCs have. No port blocks for it.
- While a daemon is dead, the other router repeats the BPDUs on the vPCs. On a cable to a switch that is **no vPC** nobody can:
  after three hello times (6 s) the switch takes the router for gone and may open a port that it blocked, which is a loop, because the
  router's kernel goes on forwarding. That is so on any router with a user-space spanning tree; the daemon is back sooner, unless `hello-time` is 1.
- A daemon that starts again takes part in the spanning tree when it knows its role, a hello or two later. Until then
  every port forwards or blocks as it did. If a vPC is open and the other router is silent for 2 s, this one runs the vPCs itself.
- When the peer link is lost, the trees change only after the secondary has closed its vPCs.

A device behind a vPC sees one bridge: the primary. If the primary fails, the secondary sends BPDUs with its own bridge ID
from then on. Where one of the routers is the root bridge that is a new root, and other switches may
stop forwarding for a moment. **`peer-switch`** avoids that: both routers use the domain's `system-mac` as their bridge
address, and both send BPDUs on the vPCs. Configure it when the pair is to be the root, with the **same
`spanning-tree` priorities on both routers**; it has no effect, and `show vpc` says so, until both have it and
the priorities are equal. A secondary that is suspended uses its own address, so that the network does not see one bridge in two places.

`spanning-tree mode stp` is the kernel's own, which knows nothing of the other router: the domain is idle with it.
The other modes need the bridge in the initial network namespace and `/sbin/bridge-stp`, as they do without vPC
([layer2.md](layer2.md#spanning-tree)). Where the kernel refuses, the vPCs stay closed, and `show vpc` gives the reason.
Without a spanning tree, the network behind the vPCs must have no loops of its own.

## Settings that must be alike

The routers send each other the settings that matter, and `show vpc consistency-parameters global`, `vpc N` and
`interface port-channel N` show both sides.

| Type | Settings | Where they differ |
|---|---|---|
| 1, of the domain | spanning tree mode, VLANs without one, MST region (name, revision, instances), defaults of loop guard, BPDU guard and BPDU filter | The secondary closes all its vPCs |
| 1, of a vPC | access or trunk, access VLAN, native VLAN, MTU, `portfast`, guards, BPDU guard and filter | The secondary closes this vPC, but only while the primary's is up: one link is better than none |
| 2 | `system-mac`, `system-priority`, VLANs, allowed VLANs, VLAN interfaces, MAC aging time, IGMP snooping, `peer-switch`, `peer-gateway` and spanning tree priorities | Only shown |

So change one router after the other: the devices use the primary in between. With `no graceful consistency-check` on
either router, both close the vPCs. A router that is alone compares nothing.

`show vpc` also warns of VLANs that a vPC has and the peer link does not carry.

## Multicast

A device behind a vPC sends each IGMP or MLD report on one of its links, so only one router hears it. Each router therefore
passes on what it hears on its vPCs: reports, leaves, queries and PIM hellos. The other one plays the message back
into its bridge as if it had arrived on its own half. So both know the receivers and the multicast routers, and a vPC gets
only the groups it asked for.

- For four and a half minutes after the routers met, and whenever they have no session, **every vPC gets all multicast**: until every
  receiver has reported once, one may be unknown. `show vpc` says which it is.
- The peer link always carries all multicast, for the receivers behind the other router's own ports.
- Without a querier in a VLAN receivers do not repeat their reports, and snooping forgets them after 260 s, as
  on any switch. Use `ip igmp snooping querier` on both routers, or a multicast router.
- When a host leaves a group, the router that is the querier stops sending to it within seconds. The other one may
  send the group to that vPC until the membership runs out, up to 260 s: its kernel leaves that decision to the querier.
- Of one vPC, 200 messages a second are passed on, after a burst of 2000. If there are more, that vPC gets all multicast for a while.
- A daemon that stays dead for more than four minutes hears no reports. What arrives at that router for receivers
  whose reports went to the other one is then lost, until the daemon is back.

## Gateways

Give both routers an address in each VLAN and let the hosts use a virtual one of [VRRP](vrrp.md) or [HSRP](hsrp.md). A device
sends each flow on one of its links, whatever router the packet is for: without more, half of the packets reach the router that is not
the gateway, and it passes them on over the peer link.

**`peer-gateway`**, typed on both routers, avoids that: each routes packets for the other's MAC addresses as if they were its own. That
covers the virtual address too, so both routers route for the hosts, whichever holds it, and devices that answer to the MAC address a packet
came from instead of asking by ARP. Both routers must then know the routes to everywhere, for example from OSPF
between them in a VLAN that only the peer link carries.

- Packets **to** the other router itself (its addresses in the VLANs, the virtual ones it holds, IPv6 link-local ones) still go to it, as do ARP and
  everything that is not IP. So routing protocols between a device and either router work.
- A VLAN takes part when this router's interface in it is up.
- When the other router fails, its addresses are routed here for as long as this one runs: hosts keep them for a while.
- It works on all switch ports except the peer link, private VLAN ports and ports with 802.1X.

## Uplinks (`track`)

A router that has lost its uplinks is a bad place to send packets to. `track N` in the domain watches a [track object](policy-routing.md): an interface, a route, an
`ip sla` operation, or a list of them.

```
track 1 interface eth5 line-protocol
!
vpc domain 7
 track 1
```

One second after the object went down, the router closes each vPC that the other router has open, whatever its role, and says so
in `show vpc`. When the object is up again they open. The vPCs stay open where closing would help nobody: when the other router's object is down
too, when its half of the vPC is closed, and when there is no session with it. The VLAN interfaces stay up: VRRP and HSRP
have a `track` of their own. An `ip sla` object without a first result counts as up here.

## What happens when something fails

"Gone" means that the other router was silent on both paths for twice the keepalive timeout
**and** that the peer link has no carrier or its kernel does not answer pings either.

| Event | What the routers do |
|---|---|
| A cable to the device fails | The device uses the other one. The other router lets frames from the peer link out to the device: that is how hosts behind the first router still reach it |
| It returns | The link comes up closed; LACP agrees while nothing else passes; the other router stops sending the peer link's frames to the device and confirms it; then the link opens |
| The keepalive path fails | Nothing. `show vpc` warns: if the peer link fails too now, both routers carry on alone |
| The peer link fails, the keepalive path works | The secondary closes its vPCs and shuts its VLAN interfaces and `orphan-port suspend` ports. The primary carries everything. Orphan ports of the secondary lose the VLANs |
| It returns | The vPCs of the secondary open after `delay restore` |
| Both paths fail | Neither can know whether the other lives. Each carries on alone after twice the timeout. Traffic of a device goes to either router, and hosts that the routers do not reach themselves are cut off. No loop: nothing connects the routers. When the peer link returns it stays closed for frames until both agree |
| The other router loses its power | Its links lose their carrier, and the devices use the others at once. This router becomes primary after twice the timeout; that takes no traffic |
| It returns | It waits `delay restore`, then opens one vPC after the other as above |
| A vPC is `shutdown` | Its member links go down, and the device uses the other router. They stay down and closed until `no shutdown`, and the vPC then opens like one whose cable returns |
| A router stops as planned, or is upgraded | It tells the other one and takes its vPCs down first |
| **A daemon crashes or stands still** | Its kernel goes on forwarding as it was, with the filters in place. The other router notices the silence, sees that the kernel answers, and changes nothing |
| It starts again | It takes over every vPC that forwards with a filter on it. One without a filter is closed first, and opened as if its cable had returned |
| **A leg of this router returns while the other daemon is dead or frozen** | It stays closed, because nobody can confirm that the other router stopped sending the peer link's frames there: two copies would reach the device. The device keeps using the other router. `show vpc` says *the other router's daemon does not answer, but its kernel does*. It opens when that daemon is back, or when the other router is gone |

The last row has a price: while one daemon is dead, a leg that fails and returns gives no
redundancy until the daemon runs again. The daemon is supervised and restarts within seconds.

A router whose daemon is dead does not react to failures either. **A daemon that is dead and a cable to a
device that fails in the same time** are therefore a double failure that costs traffic: the dead one's kernel still keeps
frames from the peer link away from that device, so whatever arrives at the living router for it is
lost until the daemon is back. That is the traffic of the living router's orphan ports, and about half
of that from other vPCs. The other direction, from the device, goes on.

What a flow notices, measured in the lab (Linux bonds with fast LACP and `miimon 100`, a timeout of 3 s, veth cables): a cable that
fails, a vPC that is shut down or a planned stop costs up to 0.1 s; one that returns up to 0.3 s, for the flows the device moves back
before the leg is open; a router that loses its power up to 0.9 s; a daemon that is killed or stands still, and starts again, nothing.

## Looking at it

```
r1# show vpc
vPC domain                  : 7
State                       : up
Role                        : primary
Peer-link                   : po10 alive, last heard 0.4 s ago
Peer-keepalive              : alive, last heard 0.6 s ago
Session                     : up
Spanning tree               : rapid-pvst, peer-switch
LACP system MAC             : 02:76:70:63:00:07
MAC addresses               : 12 heard here, 9 from the other router
Multicast                   : to the receivers both routers know (IGMP and MLD snooping)
Peer-gateway                : routes for 3 MAC addresses of the other router
Track                       : 1 up, other router's up

vPC  Port  State  Peer  Members  Reason
---  ----  -----  ----  -------  ------
1    po1   up     up    eth1     -
2    po2   down   up    eth2     no link
```

`show vpc N` shows one vPC, `show vpc role` the roles, `show vpc peer-keepalive` the two paths,
`show vpc consistency-parameters {global | vpc N | interface port-channel N}` the settings of both routers, `show vpc orphan-ports` the ports that lead to one router only, and `show vpc history` the last events with
their time. `show vpc brief` is the same as `show vpc`. API: `/api/vpc`.

The device must show one LACP partner on all links. On Linux: the same `system mac address` in
both `details partner lacp pdu` blocks of `/proc/net/bonding/bond0`, and one aggregator ID.

Troubleshooting is in [operations.md](operations.md#multichassis-port-channels).

## Differences from NX-OS

- **It is not Cisco's protocol.** Both routers must run bgprouter.
- **`key` is required.** NX-OS sends its peer-keepalive in clear and trusts the peer link.
- **The system MAC is another one**: locally administered (`02:76:70:63:`, then the domain number), where NX-OS
  uses a block of Cisco's (`00:23:04:ee:be:xx`). Set `system-mac` to replace a pair of switches without the
  device noticing a new partner.
- `peer-switch` has an effect only once both routers have it, with equal priorities.
- A difference of type 1 in one vPC closes the secondary's half only while the primary's is up.
- More is compared than the `show` output of a given NX-OS release lists, or less; the names are this router's.
- `peer-gateway` covers virtual MAC addresses only while it is configured: NX-OS always routes for those of HSRP and VRRP.
- `track` closes the vPCs of either role, but none that the other router does not carry, and leaves VLAN interfaces alone.
- The primary's daemon may die without the secondary closing its vPCs: the kernel keeps forwarding.
- `auto-recovery` is on by default, and covers a router that lost its peer while running too.
- A leg opens only after the other router has confirmed that it blocks: NX-OS relies on its hardware.
- The control VLAN is visible and can be changed; NX-OS uses internal ones.

## What it does not do yet

- **VPP.** On `dataplane vpp` the kernel forwards the ports of vPCs and of the peer link (`show dataplane`
  gives the reason `port-channel member`, or `vpc` for a peer link that is a single port).

## How it works

[mlag_config.go](../mlag_config.go) has the model and the plan, [mlag.go](../mlag.go) the engine, which does no
I/O, [mlag_bpf.go](../mlag_bpf.go) the classifiers, [mlag_msg.go](../mlag_msg.go) the messages,
[mlag_run.go](../mlag_run.go) the workers, sockets and API, and [mlag_linux.go](../mlag_linux.go) the kernel side.

**Two rules** keep every frame from arriving twice or coming back:

1. *A frame that came in by the peer link leaves by a vPC only while the other router's leg of
   that vPC is closed.* The router it came from has sent it to its own legs already. A leg opens only when the other
   router has acknowledged, and it acknowledges after it has read back from its kernel that the block is in place.
2. *A router that opens a leg without such an answer has first cut the peer link* for everything but the
   control VLAN. It stays cut until both routers have a session, know the state of all legs and block what
   they must. So a wrong guess about the other router costs reachability, never a loop.

The engine is checked against these rules in simulated pairs that fail at random (`TestVPCRandomFailures`).

**Classifiers instead of state.** The filters are eBPF programs without maps, at tc: `bgpr_vpc_block` or
`bgpr_vpc_pass` on the egress of a vPC, `bgpr_vpc_gate` (nothing passes) or `bgpr_vpc_join` (only LACP passes) on the member links,
`bgpr_vpc_link` on a peer link that is cut. Which program is attached *is* the state: it survives the daemon,
and the next one reads it.

**A leg in use is closed by taking its links down**, not by dropping frames: the device goes on sending into a link that
has a carrier until LACP times out. A leg that is closed and waits has its links up with everything dropped, LACP too, so the device
does not select the link and the router still sees the carrier. After a few seconds without an answer both ends send LACP
every 30 s only; a leg that waited longer is therefore taken down for half a second before it opens, which starts LACP anew.

**LACP.** Both bonds get the same system MAC, and the vPC number as the key, so links of two vPCs never form
one bundle. Port numbers must differ within a system: `bgpr_vpc_lacp` changes the high octet of this router's in
messages that leave, and changes it back in the partner's echo. The octet follows from an address of this router, the permanent one of the peer link's
first port. It must not change when the daemon starts again, or the partners would start the bundles anew, so it is noted in the
alias of `vpc-peer`.

**Messages.** The routers talk on UDP and TCP port 3782. Hellos go to `ff02::1` in the control VLAN (the device
`vpc-peer`, link-local addresses only) and to the keepalive address, each with an HMAC-SHA256 and a sequence number that must rise.
The session, on the peer link, is TLS 1.3 with both sides authenticated by a key pair derived from `key`; it carries the
legs' states, acknowledgements and MAC addresses. The firewall and control plane policing let these in by themselves.

**MAC addresses.** The bridge does not learn on the peer link. Each router tells the other what it hears itself; an address behind a vPC
is put on the own leg of it, or on the peer link while that leg is closed, and one behind an orphan port on the peer link.
While the peer link carries nothing, no address is put on it: frames to the other router's hosts are flooded, and take another way
through the network if there is one. Entries are marked `extern_learn` and leave when the other router stops hearing the address.
The bridge spares such entries when the spanning tree flushes a port. So after a topology change behind a leg both routers also
drop what they know of the addresses there, flood until they are heard, and tell each other again what is still there.

**Spanning tree states** carry the mode of the sender. While the two routers have different modes, which happens for a moment when the
mode is changed on one after the other, the secondary ignores the primary's states: its trees are not the same ones.

**Spanning tree** ([mlag_stp.go](../mlag_stp.go)). Each router runs its own engine. The legs are ports of the primary's engine
only, and are there as long as one of the two halves is open; the secondary carries out the states it is told and forwards
BPDUs. Before the engine promises a bridge behind a leg that a port blocks, it waits for the other router's confirmation (`Busy`). The peer link is a port
of both engines with cost 0, and one rule replaces the comparison there: it is the root port of the router with the worse root, so exactly one end has its root port on it. Port
numbers of legs are `1024 + N` on both routers; with `peer-switch` the numbers of the other ports get the bit 2048 on one of them, or two ports of
one bridge would have the same number. After a restart the engine gets no port before the peer link and the legs (`waits`): it would open another way to a switch
behind an open leg. `TestVPCSpanningTreeRandom` runs random networks of two routers and other switches through failures and looks for loops,
and for places that cannot be reached.

**Multicast** ([mlag_mcast.go](../mlag_mcast.go)). A packet socket on each member link hears the messages. To play one back, the router sends it on the leg with
a mark that only the classifier `bgpr_vpc_replay` knows, which turns it around, to the leg's ingress. What was heard within the last 270 s is
kept and played again when a leg opens, because the bridge forgets a port's receivers when it goes down.

**`peer-gateway`** ([mlag_gw.go](../mlag_gw.go)). The routers tell each other the MAC and IP addresses of their VLAN interfaces and the virtual ones they hold.
The classifier `bgpr_vpc_gw`, on the ingress of the ports behind all other classifiers, replaces the destination address by this router's own of the VLAN. After a
restart of the daemon the old one works on until the other router has spoken.

**Nothing that keeps the pair together waits for the kernel**: hellos are sent by a goroutine of their own, which
`TestVPCStuckKernel` checks with a kernel that never answers.

Tests: `bash lab/test.sh interop:mlag` ([lab/mlag](../lab/mlag/verify.sh)) counts every frame at a server, an upstream host and two orphans through all rows of the table above.
