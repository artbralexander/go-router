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
- Configure VLANs, port modes and timers alike on both routers. They do not compare them yet.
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
a spanning tree is configured, or MACsec is on the peer link. A vPC is idle on its own when its port-channel is no switch port, is
an EVPN Ethernet segment, or has port security, 802.1X or MACsec; it is then an ordinary port-channel. One
with `mode on` is held down: without LACP the device could not tell that a link is closed.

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
LACP system MAC             : 02:76:70:63:00:07
MAC addresses               : 12 heard here, 9 from the other router

vPC  Port  State  Peer  Members  Reason
---  ----  -----  ----  -------  ------
1    po1   up     up    eth1     -
2    po2   down   up    eth2     no link
```

`show vpc N` shows one vPC, `show vpc role` the roles, `show vpc peer-keepalive` the two paths,
`show vpc orphan-ports` the ports that lead to one router only, and `show vpc history` the last events with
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
- **No `peer-switch`**, and no spanning tree with vPC at all yet (see below).
- The primary's daemon may die without the secondary closing its vPCs: the kernel keeps forwarding.
- `auto-recovery` is on by default, and covers a router that lost its peer while running too.
- A leg opens only after the other router has confirmed that it blocks: NX-OS relies on its hardware.
- The control VLAN is visible and can be changed; NX-OS uses internal ones.

## What it does not do yet

- **Spanning tree.** With `spanning-tree mode` configured the domain is idle. Without one, the network behind
  the vPCs must have no loops of its own.
- **Comparing the configurations** of the two routers. Only different `system-mac`s are reported.
- **IGMP and MLD snooping state is not exchanged.** Both routers therefore flood multicast on the peer
  link and on the vPCs.
- **One gateway address on both routers with routing through either**: use [VRRP](vrrp.md) or [HSRP](hsrp.md)
  on the VLAN interfaces. The virtual router's packets that arrive at the backup cross the peer link.
  `peer-gateway` and object tracking (`track`) are missing.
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
Entries are marked `extern_learn` and leave when the other router stops hearing the address.

**Nothing that keeps the pair together waits for the kernel**: hellos are sent by a goroutine of their own, which
`TestVPCStuckKernel` checks with a kernel that never answers.

Tests: `bash lab/test.sh interop:mlag` ([lab/mlag](../lab/mlag/verify.sh)) counts every frame at a server, an upstream host and two orphans through all rows of the table above.
