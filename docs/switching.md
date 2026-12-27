# Switching: mirroring, storm control, private VLANs, CDP, UDLD, voice VLAN

Functions of a Catalyst access switch, on the switch ports and bridge groups of
[layer2.md](layer2.md). The commands are those of IOS. Everything here is **off until it is
configured**, CDP too, which IOS runs by default.

| Function | Command | How it works here |
|---|---|---|
| [Port mirroring](#port-mirroring) | `monitor session` | eBPF classifiers copy frames; the kernel's `erspan` devices for ERSPAN |
| [Storm control](#storm-control) | `storm-control` | an eBPF classifier counts and drops |
| [Err-disabled ports](#err-disabled-ports) | `errdisable recovery` | one registry for port security, storm control, UDLD, BPDU guard and [link OAM](ethernet-oam.md#link-oam) |
| [Private VLANs](#private-vlans) | `private-vlan` | two eBPF classifiers around the bridge |
| [CDP](#cdp) | `cdp run` | an agent on packet sockets |
| [UDLD](#udld) | `udld` | RFC 5171, on the same sockets |
| [Voice VLAN](#voice-vlan) | `switchport voice vlan` | a tagged VLAN on an access port, announced through CDP and LLDP-MED |

They need a kernel with eBPF (`CONFIG_BPF_SYSCALL`, `CONFIG_NET_CLS_BPF`,
`CONFIG_NET_CLS_ACT`), which the VM image has. Without it the router runs, the log says
what is not in effect, and the show command of the function too.

Under `dataplane vpp` the ports that use them are forwarded by the kernel
(`show dataplane` names the reason): the classifiers sit on the kernel's interfaces.
[CDP](#cdp) has an exception.

## Port mirroring

A local session copies the frames of ports or VLANs to a port with an analyzer:

```
monitor session 1 source interface eth1
monitor session 1 source interface eth2 rx           ! rx, tx or both (default)
monitor session 1 filter vlan 10,20                  ! only these VLANs of the sources
monitor session 1 destination interface eth8
monitor session 2 source vlan 30 rx                  ! all switch ports that carry VLAN 30
monitor session 2 destination interface eth9 encapsulation replicate
```

- Sources of one session are interfaces or VLANs, not both. An interface can be a routed
  port, a switch port, a port-channel, a subinterface or an SVI.
- The copy leaves without VLAN tag; `encapsulation replicate` keeps the tag it had.
- **A destination port carries nothing else.** It cannot have an address or be a switch
  port, what arrives there is dropped, and the router sends nothing there but the copies.
  IOS can accept traffic from the analyzer (`ingress`); that is not implemented.
- A frame that is received on one source port and sent on another is copied twice, as on
  IOS with `both`. Use `rx` to see each once.
- `description` and `filter vlan` are optional. Session numbers are 1-66, with 64
  destinations in all sessions together and 8 for the frames of one port and direction.

ERSPAN carries the copies to another device in GRE packets. The other end is a bgprouter,
a Cisco device or a host (`tcpdump` and Wireshark decode the packets):

```
monitor session 3 type erspan-source
 source interface eth1
 header-type 3                      ! type III; type II without it
 no shutdown                        ! as on IOS, the session is shut down until then
 destination
  erspan-id 101
  ip address 192.0.2.9              ! where the packets go
  origin ip address 192.0.2.1       ! one of this router's addresses
  vrf mgmt
  ip ttl 64
  ip dscp 8
  mtu 128                           ! copy only the first 128 bytes of each frame
!
monitor session 4 type erspan-destination
 destination interface eth8
 no shutdown
 source
  erspan-id 102
  ip address 192.0.2.1              ! this router's address the packets are sent to
```

- A copy with its ERSPAN and GRE headers is longer than the frame: a full-size frame does
  not fit an MTU of 1500, and the GRE packet is **fragmented**. Set `mtu` lower (headers
  are usually enough) or raise the MTU of the path.
- The ERSPAN packets themselves are never copied again, when the port they leave through
  is a source of the same session.
- Type III has a direction bit. It is set per session: *ingress*, unless all sources are
  `tx`.
- With an input policy that drops, the firewall lets GRE from the configured peers in for
  destination sessions.
- IPv4 only. Two destination sessions cannot take the same ERSPAN ID on the same address.
- The kernel device of session N is `spanN`. The CLI hides it.

`show monitor [session N|all|local|erspan-source|erspan-destination] [detail]` prints the
sessions, why one is down, and with `detail` how many frames were copied or could not be
sent. API: `/api/monitor`.

**What a copy shows.** The frame as it was received, before any other classifier or the
firewall, and as it is sent, after all of them. A frame that the
[XDP firewall](firewall-acceleration.md) drops on arrival is not copied: XDP runs before.
Nor is a received pseudowire or EVPN over MPLS frame on a core interface
([l2vpn.md](l2vpn.md#the-hook-of-the-decapsulation)).
On a port where [private VLANs](#private-vlans) are used, a copy of a sent frame shows the
tag it has on the wire.

**RSPAN** (`remote-span`, copies in a VLAN of their own) is not implemented. ERSPAN does
the same without a VLAN through every switch in between.

## Storm control

```
interface eth1
 storm-control broadcast level 5.00 3.00     ! percent of the link speed: rising, falling
 storm-control multicast level pps 2k 1k     ! frames a second; k, m and g are accepted
 storm-control unicast level bps 50m
 storm-control action shutdown               ! err-disable the port
 storm-control action trap                   ! SNMP notification
```

Each kind of traffic a port **receives** is counted per second. Above the rising threshold
the rest of the second is dropped, and the port keeps blocking that kind until a whole
second stayed below the falling threshold (without one, the rising threshold counts).

- `multicast` leaves out spanning tree, LACP, LLDP and the other link-local control
  protocols (`01:80:c2:00:00:0X`) and CDP and UDLD, so that a storm does not take the
  links down. IPv6 neighbor discovery and routing protocols are multicast and are counted.
- `unicast` counts all unicast frames, known or not, as on IOS.
- Percentages follow the link speed. A device that has none (veth, some virtual NICs)
  counts as 1000 Mb/s: use `bps` or `pps` there.
- The levels belong on physical ports and on port-channels, not on a port-channel's
  members.
- The log says `storm detected` once per storm, and [alerts](monitoring.md#alerts) get a
  note. `action trap` needs `snmp-server enable traps storm-control`
  ([monitoring.md](monitoring.md)); the notification is `cpscEventRev1` of
  CISCO-PORT-STORM-CONTROL-MIB.

`show storm-control [IF] [broadcast|multicast|unicast]` shows state, thresholds, the current
rate and the dropped frames. API: `/api/storm-control`.

## Err-disabled ports

Port security, storm control, UDLD, BPDU guard and [port access control](dot1x.md) shut a
port down when they must. The port comes up again

- by hand: `clear errdisable interface eth1`, or `shutdown` and `no shutdown`;
- by itself, if that is configured for the cause:

```
errdisable recovery cause psecure-violation    ! or one of those below, or all
errdisable recovery interval 300               ! seconds, 30-86400, default 300
```

- when the function is taken off the port.

| Cause | The port was shut down by |
|---|---|
| `psecure-violation` | [port security](layer2.md#port-security) with `violation shutdown` |
| `storm-control` | `storm-control action shutdown` |
| `udld` | [UDLD](#udld) |
| `bpduguard` | [BPDU guard](layer2.md) |
| `security-violation` | [802.1X or MAB](dot1x.md#host-modes): a device more than the port admits |
| `coa-disable` | the RADIUS server's [disable-host-port](dot1x.md#requests-from-the-server-coa-and-disconnect) |
| `oam-remote-failure` | [link OAM](ethernet-oam.md#link-oam): the other end reports a failure, and `ethernet oam remote-failure ... action` is set |
| `link-monitor-failure` | [link OAM](ethernet-oam.md#link-oam): errors above a high threshold |

A port with two causes stays down until both are gone. `show errdisable recovery` lists the
causes and the time left, `show interfaces status err-disabled` the ports. API:
`/api/errdisable`. The state is not kept over a restart of the router: the ports come up,
and go down again if the reason is still there. The two causes of port access control are
kept until the machine is rebooted.

## Private VLANs

Hosts of one IP subnet that must not talk to each other: guest rooms, customers' servers,
printers.

```
vlan 100
 private-vlan primary
 private-vlan association 101-103
vlan 101
 private-vlan isolated
vlan 102
 private-vlan community
!
interface eth1                                          ! a host
 switchport mode private-vlan host
 switchport private-vlan host-association 100 101
interface eth6                                          ! a server everybody may use
 switchport mode private-vlan promiscuous
 switchport private-vlan mapping 100 101-103
interface eth8                                          ! to the next switch
 switchport mode trunk
interface vlan100                                       ! the gateway
 ip address 192.0.2.1/24
 private-vlan mapping 101-103
```

| From \ to | Isolated | Same community | Other community | Promiscuous, router |
|---|---|---|---|---|
| Isolated | no | no | no | yes |
| Community | no | yes | no | yes |
| Promiscuous, router | yes | yes | yes | yes |

- A promiscuous port and the VLAN interface reach only the secondary VLANs in their
  `mapping`. **Without `private-vlan mapping` on the VLAN interface no host reaches the
  router**, as on IOS.
- A primary VLAN has at most one isolated VLAN and any number of community VLANs.
- Between switches, a trunk carries the frames of each secondary VLAN with that VLAN's tag
  and those of promiscuous ports and the router with the primary's, as Cisco switches do.
  Both switches need the same private VLANs. The trunk must allow primary and secondary
  VLANs. Isolated trunk ports (`switchport mode private-vlan trunk`) are not implemented.
- Two hosts that must not talk at layer 2 can still reach each other through the router,
  which routes between hosts of its own subnet if asked. Filter this with an access list on
  the VLAN interface if it matters: `deny ip 192.0.2.0 0.0.0.255 192.0.2.0 0.0.0.255`.
- Private VLAN ports need the `switchport` family; bridge groups and EVPN access ports
  cannot be members.
- **It fails closed.** A port gets its VLAN only when its classifiers are in place; without
  them, or with an association that is not complete, it passes nothing, and
  `show vlan private-vlan` says why.

All ports of the domain are in the primary VLAN of the Linux bridge, so
`show mac address-table` shows hosts there and not in their secondary VLAN. The
[LAN guard](lan-guard.md) and port security apply to private VLAN ports; name the primary
VLAN in `ip dhcp snooping vlan`.

`show vlan private-vlan` lists the VLANs with their ports, and every private port with its
state and dropped frames; `show interfaces private-vlan mapping` the VLAN interfaces. API:
`/api/private-vlan`.

## CDP

```
cdp run                       ! on every Ethernet port
cdp timer 60                  ! seconds between announcements, 5-254
cdp holdtime 180              ! how long neighbors keep them, 10-255
no cdp advertise-v2           ! send version 1
interface eth1
 no cdp enable                ! not on this port
```

The router announces its host name, interface, addresses (of a switch port: those of its
VLAN's interface), software version, capabilities, native VLAN, duplex and voice VLAN, and
lists what it hears:

```
show cdp neighbors [IF] [detail]
show cdp entry NAME|*
show cdp | show cdp interface [IF] | show cdp traffic
clear cdp table | clear cdp counters
```

- CDP runs on the ports [LLDP](layer2.md#lldp) runs on: Ethernet ports, members of a
  port-channel each by itself; not on VLAN interfaces, bridges or tunnels.
- **It tells everybody on the wire what this router is.** Turn it off (`no cdp enable`)
  toward networks that are not yours.
- Where CDP runs, its frames end at the port, as on any switch that speaks it. Where it
  does not, they are bridged like other multicast.
- Differing native VLANs or duplex are logged (`CDP: the ends of the link disagree`) and
  shown as *Mismatch* in the details.
- `no cdp run` tells the neighbors to forget the router. A restart does not.
- Under `dataplane vpp`, VPP does not pass CDP frames on: with `cdp run` alone, a port
  that VPP forwards announces the router and hears nobody (`show cdp interface` says so).
  `cdp enable` on the interface moves the port to the kernel.

- `cdp enable` and `no cdp enable` are both settings of the port and shown in the
  configuration. `default cdp enable` removes either: the port follows `cdp run` again.

API: `/api/cdp`.

## UDLD

UniDirectional Link Detection finds fibre links that carry frames in one direction only,
or whose two fibres lead to different ports. Spanning tree makes a loop of such a link.

```
udld enable                   ! normal mode on every fibre port
udld aggressive               ! or aggressive mode
udld message time 15          ! seconds between messages, 1-90
interface eth1
 udld port                    ! on this port, whatever its medium
interface eth2
 udld port aggressive
interface eth3
 udld port disable            ! not here
```

Both ends must run it. Each tells whom it hears. A port is err-disabled (`udld`) when

- its neighbor says for eight seconds, in at least three messages, that it hears nobody
  (*Unidirectional*) or somebody else (*Neighbor mismatch*);
- it receives its own messages (*Transmit-to-receive loop*);
- in **aggressive** mode only: the neighbor was there, fell silent for three message
  intervals and does not answer eight more tries. Use it on point-to-point links whose
  failure must take the port down; a neighbor that hangs does so too.

A neighbor that never ran UDLD changes nothing. A neighbor that is stopped or restarted
in order says goodbye, which is no failure in either mode; a crash looks like silence.

`udld enable` and `udld aggressive` cover ports whose driver says that they are fibre
(ethtool's port type); virtual NICs never are, so use `udld port` there.
`show udld [IF]`, `show udld neighbors`; `udld reset` brings all ports back that UDLD shut
down, and [`errdisable recovery cause udld`](#err-disabled-ports) does it by itself. API:
`/api/udld`. UDLD works per member of a port-channel. Under `dataplane vpp`, `udld port`
moves the port to the kernel.

## Voice VLAN

A telephone with a PC behind it, on one port: the PC's frames are untagged, in the access
VLAN, the telephone tags its own with the voice VLAN.

```
vlan 20
 name phones
interface eth1
 switchport mode access
 switchport access vlan 10
 switchport voice vlan 20            ! or dot1p, untagged, none
cdp run
lldp run
```

| | The telephone is told to send |
|---|---|
| `switchport voice vlan N` | tagged, VLAN N, priority 5, DSCP 46 |
| `switchport voice vlan dot1p` | priority-tagged (VLAN 0), in the access VLAN |
| `switchport voice vlan untagged` | untagged, in the access VLAN |
| `switchport voice vlan none` | nothing (as without the line) |

The telephone learns this from CDP, or from LLDP-MED (ANSI/TIA-1057), so run at least one
of them. The answer to a telephone comes at once. LLDP-MED is sent on a port once a MED
endpoint was heard there; `show lldp neighbors detail` shows what it announced.

- With VLAN N, the port also accepts frames other devices tag with N: a PC can put itself
  in the voice VLAN. The voice VLAN is a separation for convenience, not for security.
- [Port security](layer2.md#port-security) counts the telephone's addresses: allow 2, or 3
  for telephones that use both VLANs. The [LAN guard](lan-guard.md) covers the voice VLAN if
  it is named (`ip dhcp snooping vlan 10,20`).
- IOS turns on PortFast together with a voice VLAN; here `spanning-tree portfast` is a line
  of its own.
- The router does not mark or trust priorities because of this line: see [qos.md](qos.md).
- It applies to access ports. A trunk carries the voice VLAN as one of its VLANs.
- With [port access control](dot1x.md#host-modes) a telephone authenticates like a PC, and the
  server marks it as a voice device. Before that the port tells it about the voice VLAN, but
  passes nothing.

## How it works

Every function has small eBPF programs, written with the repository's own assembler, on
the tc hooks of the ports that use it ([tcprog.go](../tcprog.go)). They run in this order,
together with the classifiers of other features:

| Ingress | Program | Egress | Program |
|---|---|---|---|
| 0x0500 | mirror | 7 | EVPN multihoming |
| 0x0580 | mirror destination: drop | 0x4e50 | NPTv6 |
| 0x05c0 | [Ethernet CFM](ethernet-oam.md) | 0x8000 | private VLANs |
| 0x0600 | storm control | 0xb800 | Ethernet CFM |
| 0x0700 | CDP and UDLD frames end here | 0xf000 | mirror |
| 0x0800 | private VLANs | 0xf100 | mirror destination |
| 0x0b67 | LAN guard, then the others | | |

A program that lets a frame pass answers `TC_ACT_UNSPEC`, so the next one sees it; a
classifier that answers `OK` ends the chain.

- **Private VLANs.** Linux bridges have no notion of them. The ingress program notes the
  secondary VLAN of a frame in `skb->tc_index` and, on a trunk, changes its tag to the
  primary's; the bridge then works with one VLAN and learns every address there. The egress
  program compares the note with what the port may send, and on a trunk puts the secondary
  tag back.
- **Mirror.** The programs hand copies to the destination with `bpf_clone_redirect`,
  marked in `tc_index`; the destination's program drops everything that has no mark.
- **After a crash** of the daemon the programs stay on the ports and go on working. The
  next start replaces them, or removes those that are not configured any more.
- **CDP and UDLD** read the frames from packet sockets, which see them before tc.

Lab: [lab/switching](../lab/switching/verify.sh). The programs also run against models in
the unit tests, in an eBPF interpreter (`span_test.go`, `storm_test.go`, `pvlan_test.go`,
`snap_test.go`).
