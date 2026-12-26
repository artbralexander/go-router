# Layer 2: switching, bridging and LLDP

bgprouter can act as a switch as well as a router: VLANs with access and trunk ports,
SVIs, classic transparent bridge groups, spanning tree, LACP port-channels, a MAC table
and LLDP. The commands follow IOS. Everything is applied to the Linux bridge, VLAN and
bonding code with `ip` and `bridge` (iproute2), so the dataplane is the kernel's.

| Feature | Command | Linux object |
|---|---|---|
| VLAN database | `vlan 10` / `name users` | names only; VLANs exist when a port carries them |
| Switch ports | `switchport mode access\|trunk` | ports of the VLAN-aware bridge `sw0` |
| SVI | `interface vlan10` + `ip address` | VLAN device `vlan10` on `sw0` |
| Bridge group | `bridge 1 protocol ieee`, `bridge-group 1` | VLAN-unaware bridge `bg1` |
| Port-channel | `channel-group 1 mode active\|passive\|on`, `port-channel 1 mode\|min-links\|link-monitor\|primary`, `lacp system-priority` | bond `po1` (802.3ad, or balance-xor, active-backup, broadcast, balance-rr, balance-tlb, balance-alb) |
| Spanning tree | `spanning-tree mode stp\|rstp\|mst\|rapid-pvst` | kernel 802.1D on `sw0` / `bgN`; RSTP, MSTP and Rapid PVST+ run by bgprouter itself on `sw0` |
| MAC table | `mac address-table aging-time`, `static`; `clear mac address-table dynamic` | bridge FDB |
| IGMP/MLD snooping | on by default; `no ip igmp snooping`, `ip igmp snooping querier` | bridge `mcast_snooping`, `mcast_querier`, MDB |
| LLDP | `lldp run` | built-in agent (AF_PACKET, ethertype 0x88cc) |

## Switch ports and VLANs

```
vlan 10
 name users
vlan 20
 name servers
!
interface eth1
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
!
interface eth2
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30-32     ! default: all VLANs
 switchport trunk native vlan 20               ! default 1; untagged frames use it
!
interface eth3
 switchport mode access
 switchport access vlan 10
 switchport voice vlan 20                      ! an IP phone, with a PC behind it
!
interface vlan10                                ! SVI: the router's address in VLAN 10
 ip address 10.10.0.1 255.255.255.0
```

- `switchport trunk allowed vlan add|remove LIST` edits the current list,
  `switchport trunk allowed vlan except LIST` allows every VLAN but those, and
  `switchport trunk allowed vlan none` allows none (the port stays a trunk and carries
  nothing). As on IOS, the running configuration shows the resulting list as one
  `switchport trunk allowed vlan LIST` line.
- A bare `switchport` is an access port in VLAN 1. `switchport access vlan N` implies
  access mode and `switchport trunk ...` implies trunk mode.
- `switchport voice vlan N` carries a second VLAN, tagged, on an access port, for an IP phone
  with a PC behind it: [Voice VLAN](switching.md#voice-vlan).
- The bridge has no implicit VLAN 1: a port carries exactly the VLANs configured. If a
  trunk's native VLAN is not in its allowed list, untagged frames are dropped.
- A switch port cannot have an IP address; put it on the `vlanN` interface. SVIs route
  between VLANs when `ip routing` is on (the default).
- `switchport protected` isolates a port from other protected ports (kernel `isolated`).
- Only one VLAN-aware bridge exists (`sw0`), like a Cisco switch.

## Bridge groups

```
bridge 1 protocol ieee          ! spanning tree on (omit for none)
bridge 1 priority 100
bridge 1 aging-time 60
!
interface eth3
 bridge-group 1
interface bg1                   ! the routed (BVI-like) side of the group
 ip address 10.50.0.1 255.255.255.0
```

A subinterface can be a port as well (`interface eth3.70`, `encapsulation dot1q 70`,
`bridge-group 1`), as on IOS: that VLAN of the interface is then bridged into the group.

`show bridge` lists groups and members.

## Port-channels

```
port-channel 1 lacp rate fast               ! or: interface po1 / lacp rate fast
port-channel load-balance src-dst-ip        ! src-mac, dst-mac, src-dst-mac, src-dst-ip, src-dst-port
interface eth4
 channel-group 1 mode active                ! active/passive: LACP; on: static
interface po1
 switchport mode trunk                      ! the channel is the switch port, not its members
```

Members of one channel must all use LACP or all be static. `show etherchannel summary`
shows `po1(SU)` and each member as `(P)` bundled, `(I)` stand-alone or `(D)` down.

The other end can bundle its links to *two* routers when both run EVPN: `evpn
ethernet-segment N` gives the port-channel an LACP system ID shared by the routers. The kernel cannot
take that ID away from a bond again, so leaving the segment creates the port-channel
anew (a short interruption). See [evpn-multihoming.md](evpn-multihoming.md).

Changing the mode, the LACP rate or system priority, or the hash (`load-balance`), and
removing `primary`, makes a new bond device: the channel's traffic stops until its members
have joined it, a few seconds with LACP. Members, VLANs and addresses are set again. Any
other change leaves the bond alone.

A bundle whose links go to two routers is a [multichassis port-channel](vpc.md) (`vpc N`).

### Bonding modes, link monitoring and min-links

A channel whose members use LACP (`active`/`passive`) is an 802.3ad bond. A static
channel (`mode on`) is `balance-xor` unless `port-channel N mode` picks another Linux
bonding mode:

```
port-channel 2 mode active-backup           ! or balance-xor, broadcast, balance-rr, balance-tlb, balance-alb
port-channel 2 primary eth5                 ! preferred member (active-backup, balance-tlb, balance-alb)
port-channel 2 link-monitor arp 200         ! ARP probes every 200 ms instead of MII polling
port-channel 2 arp-target 10.0.0.1          ! one line per target, up to 16
port-channel 1 link-monitor mii 50          ! MII polling interval, 10-10000 ms (default 100)
port-channel 1 min-links 2                  ! or: interface po1 / port-channel min-links 2
lacp system-priority 100                    ! LACP actor system priority (default 32768)
interface eth5
 channel-group 2 mode on
interface eth6
 channel-group 2 mode on
```

- `mode` needs static members; LACP channels are always 802.3ad. `primary` must be a
  member and needs `active-backup`, `balance-tlb` or `balance-alb`.
- ARP monitoring is for static channels only (LACP has its own keepalive) and needs at
  least one `arp-target`; it replaces MII polling. The targets must answer ARP on the
  channel's subnet, or every member is declared down.
- `min-links N` keeps the port-channel down (carrier off) until N members are up.
- Changing the link monitor or min-links updates the running bond in place. Changing
  the mode, the LACP rate or system priority, the load-balance hash, or removing
  `primary` recreates the bond: the members leave and rejoin, and traffic over the
  channel stops for a moment.

`show etherchannel detail` prints, per channel, the mode, the link monitor, the LACP
rate and system priority, min-links, the primary and active member, and per member
its link state, whether it is bundled, speed, duplex, link failure count and LACP
partner (all read from `/proc/net/bonding`).

## Spanning tree

```
spanning-tree mode stp                ! 802.1D in the kernel, one tree
spanning-tree mode rstp               ! 802.1w, one tree for all VLANs
spanning-tree mode mst                ! 802.1s: trees for groups of VLANs
spanning-tree mode rapid-pvst         ! Rapid PVST+: a tree per VLAN
spanning-tree extend system-id        ! needed with rapid-pvst, see below
spanning-tree priority 4096           ! multiples of 4096, default 32768
spanning-tree forward-time 15 / hello-time 2 / max-age 20
interface eth1
 spanning-tree portfast | bpduguard enable | guard root | cost N | port-priority N
```

Nothing runs until a mode is configured. Modes `rstp`, `mst` and `rapid-pvst` are run by
bgprouter itself on the switch bridge `sw0`; bridge groups (`bridge N protocol ieee`) and
mode `stp` use the kernel's 802.1D.

| Mode | Use it when | Trees | Talks to |
|---|---|---|---|
| `stp` | the router runs in a container, or a neighbor needs plain 802.1D | 1, slow (30-50 s) | everything |
| `rstp` | one tree is enough | 1 | 802.1D, 802.1w, MSTP (as another region) |
| `mst` | links should share the load by VLAN, with any vendor | 1 + up to 64 instances | the same, and MSTP bridges of its region |
| `rapid-pvst` | the other switches are Catalysts running (Rapid) PVST+ | one per VLAN, up to 512 | PVST+ switches in every VLAN; others in VLAN 1's tree |

### RSTP (`mode rstp`)

bgprouter has its own IEEE 802.1D-2004 rapid spanning tree engine ([rstp.go](../rstp.go),
BPDU codec in [rstp_pkt.go](../rstp_pkt.go), kernel side in [rstp_agent.go](../rstp_agent.go)
and [rstp_linux.go](../rstp_linux.go)). No external program is needed.

- **How it runs.** The bridge is put in user-space STP mode (`stp_state 2`). The kernel then
  passes BPDUs up instead of running its own protocol, and bgprouter sets each port's state
  (`discarding`, `learning`, `forwarding`) over netlink. While one of its engines runs, the
  daemon installs `/sbin/bridge-stp`, the program that the kernel asks for the handover. It
  says yes for `sw0` only, and is removed when no engine runs, so the kernel's own 802.1D
  on `bgN` bridges and in mode `stp` keeps working.
- **Rapid convergence.** On point-to-point links (full duplex) a new link or a failed root
  port reaches forwarding through the proposal/agreement handshake in well under a second,
  without waiting for `forward-time`. Edge ports (`portfast`) forward at once.
- **Roles.** root, designated, alternate and backup, chosen from priority vectors (root id,
  path cost, bridge id, port id). Path cost follows the link speed (802.1D-2004 long values:
  2000 for 10 Gb/s, 20000 for 1 Gb/s, 200000 for 100 Mb/s) unless `spanning-tree cost` is
  set. `spanning-tree pathcost method short` uses the 802.1D-1998 values (2, 4, 19) for
  networks whose switches still do; every switch of the network needs the same method.
  Mode `mst` always uses long costs.
- **Topology changes.** A non-edge port that starts forwarding sets the TC flag for
  `hello-time + 1` seconds and flushes the MAC entries learned on the other ports; received
  TC flags are propagated the same way.
- **Order.** A change is written to the kernel before the BPDUs that announce it are sent:
  first the ports that stop forwarding, then those that start, then the flushes. What a port
  learned is always flushed after it was blocked. The other way round, a frame that arrives
  in between is learned behind the blocked port, and its host is unreachable until it speaks
  through another port or the entry ages out.
- **Hellos.** They go out on time whatever the kernel is doing. Link and port states are
  read beside them, because the kernel can keep that waiting for seconds while one interface
  comes up, and neighbors on the other links would take the bridge for dead.
- **Legacy bridges.** A configuration BPDU (802.1D) from a neighbor puts that port in legacy
  mode for 3 seconds at a time: it sends configuration BPDUs and TCNs and uses the timers
  (`2 x forward-time` to forward), while the other ports stay rapid.
  `clear spanning-tree detected-protocols [interface IF]` tries the rapid protocol again.
- **Changes.** Priorities, costs, guards, VLANs and ports are applied to the running engine.
  Only a change of the mode starts it again: ports then block and converge in about a second
  on point-to-point links.

`show spanning-tree` prints the root and bridge IDs and each port's role and state
(`Root/Desg/Altn/Back`, `FWD/BLK/LRN/LIS`), with a `Type` column (`P2p`, `P2p Edge`, `Shr`,
`P2p Peer(STP)`, `*ERR_DISABLED`).

**It needs a real kernel.** The kernel hands BPDUs to user space only for a bridge in the
initial network namespace, and it runs `/sbin/bridge-stp` in the *host's* namespace. Inside
a container or a network namespace (Docker Desktop, for one) it silently keeps `stp_state 1`
and the daemon logs `the kernel kept its own spanning tree ... running 802.1D in the kernel
instead`. That holds for all three modes. On the VM image or any machine where bgprouter
runs on the host it works.

### MSTP (`mode mst`)

VLANs are mapped to instances, and each instance has its own tree. Two uplinks can so both
carry traffic, each for half of the VLANs, with two trees instead of one per VLAN:

```
spanning-tree mode mst
spanning-tree mst configuration
 name campus
 revision 1
 instance 1 vlan 10-19
 instance 2 vlan 20-29
spanning-tree mst 0-1 priority 4096   ! root of instances 0 and 1
spanning-tree mst 2 priority 8192     ! second choice in instance 2
interface eth2
 spanning-tree mst 2 cost 1000
```

- **Regions.** Switches with the same name, revision and VLAN mapping form a region. They
  compare a digest of the mapping, so a difference in one VLAN splits the region.
  `show spanning-tree mst configuration digest` prints the digest to compare with a
  neighbor's. VLANs that no instance names belong to instance 0. The mapping covers all
  4094 VLANs, whether they exist here or not: write the same lines on every switch.
- **Boundary ports.** Toward another region, or a neighbor that runs RSTP or 802.1D, only
  instance 0 is negotiated; all instances then follow its state on that port (`Bound(MST)`,
  `Bound(RSTP)`, `Bound(STP)` in the show output). The region looks like one bridge from outside.
- **Priorities.** `spanning-tree mst LIST priority N`, or `root primary` (24576) and
  `root secondary` (28672). `spanning-tree priority N` holds for every
  instance without a line of its own. `spanning-tree mst hello-time|forward-time|max-age` and `max-hops`
  (default 20) set the timers of instance 0, which all instances use.
- **Ports.** `spanning-tree mst LIST cost N` and `port-priority N`; without them the port's
  `spanning-tree cost` and `port-priority` hold for all instances.
- **PVST+ neighbors.** The tagged BPDUs of a PVST+ switch are not read (Cisco calls it PVST
  simulation). Such a switch is seen through its VLAN 1 tree only, and may block a port
  because the other VLANs' BPDUs do not come back: run `rapid-pvst` toward it, or MSTP on
  both.

### Rapid PVST+ (`mode rapid-pvst`)

Every VLAN of the switch has its own RSTP tree, as on a Catalyst:

```
spanning-tree mode rapid-pvst
spanning-tree extend system-id
spanning-tree vlan 10,20 root primary
spanning-tree vlan 30 priority 28672
spanning-tree vlan 30 hello-time 1    ! also forward-time, max-age
no spanning-tree vlan 99              ! no tree in this VLAN
interface eth2
 spanning-tree vlan 10-19 cost 1000
 spanning-tree vlan 20 port-priority 64
```

- **`spanning-tree extend system-id` selects it.** Up to 0.3.0 the word `rapid-pvst` was
  another name for `rstp`, and old files that say it must not change what they do: without
  this line it still means `rstp` (logged as a warning at load time). Every Catalyst
  configuration has the line, and `configure terminal` adds it when you type
  `spanning-tree mode rapid-pvst`. In JSON, `"mode": "rapid-pvst"` always means a tree per
  VLAN.
- **Frames.** On a trunk each VLAN's BPDUs go to 0100.0ccc.cccd in Cisco's SNAP format,
  tagged with the VLAN (the native VLAN untagged). VLAN 1 is also sent as an ordinary IEEE
  BPDU, so that RSTP and MSTP neighbors take part in VLAN 1's tree. Access ports send
  ordinary BPDUs for their VLAN.
- **Native VLAN check.** Each tagged BPDU names the VLAN that sent it. If it arrives in
  another one, because the two ends of a trunk disagree about the native VLAN, both VLANs
  are blocked on that port (`*PVID_Inc`). A trunk facing an access port is blocked as
  `*TYPE_Inc`. Both clear by themselves some seconds after the last wrong BPDU. Only the
  designated end of a link sends BPDUs, so the mismatch is seen where such a BPDU comes in
  untagged for the wrong VLAN: possibly at one end only.
- **Limits.** 512 trees; every one sends a frame per port and `hello-time`. A VLAN that is
  allowed on a trunk but not configured with `vlan N` has no tree and is blocked there.
  A VLAN after `no spanning-tree vlan` forwards everywhere: only use it where no loop is
  possible.
- **Other switches' PVST+ BPDUs** are not forwarded in this mode. In the modes `stp`, `rstp`
  and `mst` they are ordinary multicast and pass through the VLAN they came in.

### Port settings and guards

| Line under `interface` | Global default for all ports | Effect |
|---|---|---|
| `spanning-tree portfast` (`edge`, `trunk` mean the same) | `spanning-tree portfast default` (access ports) | Edge port: forwards at once, and does not cause topology changes. It becomes an ordinary port when it hears a BPDU |
| `spanning-tree bpduguard enable` | `spanning-tree portfast bpduguard default` (edge ports) | A BPDU disables the port (`*ERR_DISABLED`) until the link goes down and up. With `enable`, modes `mst` and `rapid-pvst` guard any port, mode `rstp` edge ports only |
| `spanning-tree bpdufilter enable` | `spanning-tree portfast bpdufilter default` (edge ports) | On the interface: no BPDU is sent or read, so the port **always forwards and a loop through it is not noticed**. The global default is milder: an edge port sends a few BPDUs at link up and then none; one that it hears makes it an ordinary port |
| `spanning-tree guard root` | | Refuses a better root behind this port: the port blocks while superior BPDUs arrive (`*ROOT_INCONSISTENT`, `*ROOT_Inc`) |
| `spanning-tree guard loop` | `spanning-tree loopguard default` (ports without another guard) | A root or alternate port that stops hearing BPDUs, while its link stays up, blocks (`*LOOP_INCONSISTENT`, `*LOOP_Inc`) instead of taking over as designated port. It recovers with the next BPDU. For links that can fail in one direction |
| `spanning-tree link-type point-to-point\|shared` | | Overrides what the duplex says. Rapid transitions need point-to-point |

`spanning-tree portfast disable`, `bpduguard disable`, `bpdufilter disable` and `guard none`
take a port out of a global default. `spanning-tree transmit hold-count N` (default 6)
limits the BPDUs a port sends per second. The guards work in modes `rstp`, `mst` and
`rapid-pvst`, not in the kernel's `stp`. In `rapid-pvst` and `mst`, root and loop guard act
per VLAN or instance.

BPDU guard takes the port's link down (`*ERR_DISABLED`). Remove the switch, then bring the port
back with `shutdown` and `no shutdown` or `clear errdisable interface IF`, or let
`errdisable recovery cause bpduguard` do it after a time
([switching.md](switching.md#err-disabled-ports)).

### Looking at it

| Command | Shows |
|---|---|
| `show spanning-tree` | Every tree with its root, this bridge and the ports |
| `show spanning-tree vlan N [detail]` | The tree that carries VLAN N, in any mode |
| `show spanning-tree mst [N] [detail]` | MST instances, regional root, remaining hops |
| `show spanning-tree mst configuration [digest]` | The region |
| `show spanning-tree interface IF [detail]` | One port in every tree |
| `show spanning-tree detail` | Designated bridge and port, timers, topology changes, BPDU counts |
| `show spanning-tree summary` | Defaults, and ports per state in each tree |
| `show spanning-tree inconsistentports` | Ports that a guard or a check holds back, and why |
| `show spanning-tree blockedports`, `root` | What the names say |

`debug spanning-tree` logs role changes, and `debug spanning-tree bpdu` every BPDU sent and
received in readable form (several a second for each port and tree). The API is
`/api/spanning-tree`.

### How it is built

- **Kernel state.** The kernel's port state is one value for all VLANs. With `mst` and
  `rapid-pvst` the port itself forwards and bgprouter sets a state per port and VLAN
  (`bridge -d vlan show`, Linux 5.6 or later). Linux also has a bridge option for MST
  (`mst_enabled`). It is not used: it can only be switched while no port has a VLAN, so
  every change of mode would take the switch down, and it gives software bridges nothing
  that the state per VLAN lacks. States that something else changed (a link that bounced, a
  VLAN added by hand) are corrected within a second.
- **Code.** [mstp.go](../mstp.go) is the 802.1Q clause 13 engine, [pvst.go](../pvst.go) runs an RSTP
  engine per VLAN, [mstp_pkt.go](../mstp_pkt.go) has the frame formats, and
  [stp_agent.go](../stp_agent.go) and [stp_linux.go](../stp_linux.go) connect them to the
  kernel. The engines know no kernel: `stp_sim_test.go` wires them into random networks of
  mixed bridges, breaks links, and checks that every VLAN ends as a tree without loops.
- **Counting to infinity.** As in every RSTP and MSTP, stale information about a root that is
  gone can circle in a network with redundant links until its age runs out. During these
  seconds a short loop is possible. Loops between regions make it likelier than one region.
- **VPP.** Switch ports are always kernel ports (`show dataplane` says `switchport`), so all
  modes work the same with `dataplane vpp`.

[lab/rstp/](../lab/rstp/) boots the VM image under QEMU and checks the engines on a real
kernel (`bash lab/test.sh rstp`, in the worktree's private Docker daemon; about 25 minutes
without `/dev/kvm`): `run.sh` RSTP against the kernel's 802.1D, `run-pair.sh` two VMs with
RSTP, `run-trees.sh` two VMs with MSTP and Rapid PVST+ (load sharing, failover, regions,
guards, every change of mode) and then MSTP against mstpd from Debian. `BGPROUTER=FILE` tests
another Linux binary than the one in the image, `KEEP=DIR` keeps the console output.

Not implemented: PVST simulation in mode `mst`, Bridge Assurance (`portfast network`),
UplinkFast and BackboneFast (RSTP does what they were for), a tree per VLAN on bridge
groups, and the re-root timers of 802.1w in modes `rstp` and `rapid-pvst`.

## MAC table

```
mac address-table aging-time 300              ! seconds, 0 = never age
mac address-table static 0011.2233.4455 vlan 10 interface eth1
```

`show mac address-table [vlan N] [interface X] [dynamic|static]`. Static entries that
are removed from the configuration are removed from the bridge.

`clear mac address-table dynamic [vlan N | interface X]` flushes the learned entries of
the switch and the bridge groups (all, one VLAN, or one port); static entries stay. It
uses the kernel's bulk FDB flush (`bridge fdb flush`, Linux 5.19 or later); on an older
kernel the command fails with the kernel's error and nothing is flushed.

## IGMP and MLD snooping

The switch (`sw0`) and the bridge groups snoop IGMP and MLD membership reports, as the
Linux bridge does by default: multicast goes only to ports with listeners (and to
ports where a multicast router was seen).

```
no ip igmp snooping            ! flood multicast to every port in the VLAN instead
ip igmp snooping querier       ! the bridges send IGMP and MLD queries
```

- The kernel has one switch for both protocols: `no ip igmp snooping` also turns MLD
  snooping off.
- Without a querier on the segment (a multicast router or `ip igmp snooping querier`),
  learned groups age out after about 260 s and receivers stop getting traffic. Enable
  the querier on a switch with no multicast router.
- `show ip igmp snooping` shows the state per bridge, `show ip igmp snooping groups` the
  groups learned per VLAN and port.

## LLDP

```
lldp run
lldp timer 30         ! seconds between advertisements
lldp holdtime 120     ! TTL advertised
interface eth1
 no lldp transmit
 no lldp receive
```

Advertises chassis (MAC), port (interface name), TTL, port description, system name and
description, capabilities (router, plus bridge on switch ports) and the first IPv4
address. Neighbors are shown with `show lldp neighbors [detail|IFACE]`; `show lldp` shows
timers and counters. LLDP runs on Ethernet interfaces except loopback, `sw0`, `bgN`,
`vlanN` and `poN` (a bond's member ports speak LLDP). Interoperability is tested with
`lldpd` in [lab/l2](../lab/l2). On ports with a
[voice VLAN](switching.md#voice-vlan), telephones get their VLAN through LLDP-MED. CDP and
UDLD are in [switching.md](switching.md).

## Port security

`switchport port-security` limits the source MAC addresses a switch port (access or
trunk) or bridge-group port accepts, as on IOS. Nothing is limited until the bare
`switchport port-security` line is present; the other lines only set its options:

```
interface eth1
 switchport mode access
 switchport access vlan 10
 switchport port-security maximum 2
 switchport port-security violation restrict
 switchport port-security mac-address 0200.0000.0109
 switchport port-security
```

| Line | Effect |
|---|---|
| `switchport port-security` | Enforce the limit on the port. |
| `switchport port-security maximum N` | Secure addresses, 1-4096 (default 1), configured ones included. |
| `switchport port-security violation shutdown\|restrict\|protect` | What a frame from one address too many does. All three drop it before the bridge learns its address. `shutdown` (default) also takes the port down (err-disabled) until `clear port-security`; `restrict` counts and logs it; `protect` only drops. |
| `switchport port-security mac-address H.H.H` | A configured secure address, kept when the port loses its link. Several lines allowed. |

Addresses are learned from the first frames, up to the maximum, and never age; a port
that loses its link forgets its learned addresses (the configured ones stay), and so does
`clear port-security all|dynamic [interface IF]`, which also brings an err-disabled port
back up. So do `clear errdisable interface IF`, `shutdown` and `no shutdown`, and
`errdisable recovery cause psecure-violation` after a time
([switching.md](switching.md#err-disabled-ports)). An err-disabled port stays
down when its device is recreated or something else sets it up. A change to the port security lines
reloads the table, so every port learns its addresses again.

How it works: the table `bridge bgprouter_portsec` (hook bridge prerouting, priority -300,
so before the port access lists) has per port a set of secure addresses whose size is the
maximum, a counter of violations and a set of the recent violating addresses (10 minutes).
A frame from a known address passes, a new address is added while the set has room, any
other frame is dropped. The daemon reads the counters every second and acts on
`shutdown` and `restrict`. It needs the kernel's nftables bridge family
(`CONFIG_NF_TABLES_BRIDGE`): without it (Docker Desktop's WSL2 kernel) the router runs,
logs `port security not enforced` and `show port-security` says why. Under
`dataplane vpp` switch ports stay in the kernel (`show dataplane`: *switchport*), so the
same table applies.

`show port-security` lists the enforced ports (maximum, current addresses, violations,
action), `show port-security interface IF` one port (status `Secure-up`, `Secure-down`,
`Secure-shutdown`, the last violating source and the recent ones), `show port-security
address` the secure addresses (`SecureConfigured` or `SecureDynamic`). The API is
`/api/port-security`. Lab: `SCRIPT=portsec.sh bash lab/qos-vm.sh` runs
[lab/portsec.sh](../lab/portsec.sh) in the VM image.

## Rogue DHCP servers, ARP spoofing, rogue RAs

DHCP snooping, dynamic ARP inspection, IP source guard, RA guard, DHCPv6 guard and ND
inspection on switch and bridge-group ports: [lan-guard.md](lan-guard.md).

## Who may use a port

802.1X and MAC authentication against a RADIUS server close a port until its host is known,
and can put the host into a VLAN: [dot1x.md](dot1x.md).

## Show commands

`show vlan [brief|id N]`, `show interfaces switchport [IFACE]`, `show spanning-tree` ([its forms](#looking-at-it)),
`show mac address-table`, `show etherchannel summary`, `show etherchannel detail`, `show bridge`, `show lldp`,
`show lldp neighbors`. The API is `/api/l2` and `/api/lldp`.

## What the daemon owns

Devices named `sw0`, `bgN`, `poN` and `vlanN` that it creates carry the interface alias
`bgprouter-l2`; on a configuration change it removes such devices that are no longer
configured, and releases ports that left the configuration. Devices with those names that
it did not create are never removed. Failed commands are logged as `layer 2 command failed`.

### MAC address of the switch

`sw0` takes the lowest MAC address of the ports it has when they first join it, and keeps
it: ports that are added, removed or replaced later do not change it. The VLAN interfaces
have the same address (hosts know their gateway by it) unless they have a `mac-address` of
their own, and the bridge ID of the spanning tree contains it. Bridge groups (`bgN`) do the
same. The log has `bridge keeps its MAC address`.

- After a reboot, or when the last port and VLAN left the configuration and `sw0` was made
  again, the lowest address of the ports there **at that time** counts: it differs if a port
  with a lower one was added meanwhile. A restart of bgprouter alone changes nothing.
- For an address that never changes, set `mac-address` on the VLAN interfaces, and
  `spanning-tree priority` where the root bridge matters.
- If the port the address came from leaves the switch and is cabled to the same network as a
  routed port, two interfaces there have one address: give one of them a `mac-address`.

## Ports that disappear and come back

A port's device can go away and return under the same name while the router runs: a USB or
hot-plugged adapter, a reloaded driver, the interface of a virtual machine or container, an
Ethernet tunnel. The kernel forgets the port's bridge or bond, VLANs, spanning tree settings
and static MAC addresses with the old device. The router gives the new one all of it back
within about a second, without a configuration change and without touching the other ports.
That holds for switch ports, bridge-group ports, port-channel members, subinterfaces
(`eth1.50`) that are ports, and for a device that did not exist yet when the configuration
was applied. EVPN access ports return to their VNI's bridge the same way, within about two
seconds. Routed interfaces come back too: see
[interfaces.md](interfaces.md#interfaces-that-disappear-and-come-back).
The log has `layer 2 port is back: set up again interface=IF master=sw0`.

Between configuration changes, what somebody does with a device outside the router is
respected, as for [VRF members](vrf-vpn.md#joining-and-leaving-a-vrf):

- A new device that is already a port of a bridge or bond, or a member of a VRF, that the
  layer 2 configuration did not make stays there. The log has `layer 2 port is in use
  elsewhere` (WARN). When it is released, the router takes it.
- A device the router had set up and that was taken out by hand (`ip link set eth1
  nomaster`) stays out.
- The next configuration change, whatever it is, puts both back where the configuration says:
  `configuration change unit=layer2 action=resync reason="eth1 is not in sw0 in the kernel"`.

Limits:

- `sw0`, `bgN` and `poN` themselves are not made again when somebody deletes them, until the
  layer 2 configuration is applied again.
- Spanning tree starts from the beginning on the new port: without `spanning-tree portfast`
  it forwards after the usual delay.
- A port that port security err-disabled stays down when its device is recreated.

## Port access lists

`ip access-group`, `ipv6 traffic-filter` and `mac access-group` on an access or
bridge-group port filter the frames entering the port, bridged or not, in table
`bridge bgprouter`: see [firewall.md](firewall.md#port-access-lists-bridge-firewall).

## Not implemented

VTP, sticky and aging secure addresses, per-VLAN port security limits and QinQ. Port
mirroring, storm control, private VLANs, CDP, UDLD and voice VLANs are in
[switching.md](switching.md).
