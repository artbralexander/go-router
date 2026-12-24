# Ethernet OAM: connectivity fault management

Finds out whether an Ethernet service works from end to end, and where it does not: the
fault that leaves every link up and still loses the frames. Everything here is **off until
it is configured**.

| Function | Command | Standard |
|---|---|---|
| [Connectivity fault management](#connectivity-fault-management) (CFM) | `ethernet cfm` | IEEE 802.1ag (802.1Q clauses 18-22), frames of ITU-T Y.1731 |
| [Delay and loss of a service](#performance-measurement) | `ip sla` with `ethernet y1731` | ITU-T G.8013/Y.1731 (DMM/DMR, SLM/SLR) |
| [State of a link](#link-oam), errors, loopback test | `ethernet oam` | IEEE 802.3 clause 57 (802.3ah) |

They need a kernel with eBPF, as the [switching functions](switching.md) do. Without it the
router runs, and the show commands say what is not in effect.

## Connectivity fault management

- A **domain** is the part of the network one operator looks after. It has a **level** from
  0 to 7: the customer's is the highest, the operators' below it, a single link's 0. Frames
  of a level cannot enter or leave a domain of the same or a higher level, so nobody sees
  the checks of the others inside.
- A **service** of a domain is what is checked: a VLAN, a link, a circuit.
- A **MEP** (maintenance end point) stands on a port at the edge. It sends continuity checks
  to the other MEPs of the service and watches theirs. Its **MEP ID** is its own in the
  service.
- A **MIP** (intermediate point) stands inside. It answers when asked, and tells a
  traceroute where it is.

An **up** MEP (the default) looks into the switch: put it on the customer's port, and the
path through this switch is checked too. A **down** MEP looks out of its port to the wire: put
it on both ends of a link.

```
ethernet cfm global                        ! nothing runs without this line
ethernet cfm domain CUSTOMER level 5
 mip auto-create                           ! MIPs on the ports in between
 service S10 vlan 10
  continuity-check
  continuity-check interval 1s
ethernet cfm domain OPERATOR level 2
 service UPLINK vlan 10 direction down
  continuity-check
interface eth1                             ! the customer's port
 switchport mode access
 switchport access vlan 10
 ethernet cfm mep domain CUSTOMER mpid 1 vlan 10
interface eth2                             ! the trunk to the next switch
 switchport mode trunk
 ethernet cfm mep domain OPERATOR mpid 101 vlan 10
```

A service must have the same domain name, service name, level and interval at every end.

### What a service can be on

| `service NAME ...` | MEPs and MIPs on |
|---|---|
| `vlan N [direction down]` | switch ports that carry the VLAN, access ports, trunks and port-channels. With `direction down` also a routed port: the frames have the VLAN's tag |
| `port` | any Ethernet port, routed or switched: the frames have no tag. Always `down` |
| `bridge-domain N [direction down]` | the interfaces of a [bridge domain](l2vpn.md) (VPLS, [EVPN over MPLS](evpn-mpls.md)) |
| `xconnect [direction down]` | an interface with [`xconnect`](l2vpn.md), whose up MEP looks through the pseudowire |

NAME is a word, a number up to 65535, `vlan-id N`, `vpn-id OUI:INDEX` or `icc CODE ID`
(the MEG ID of Y.1731). IOS binds a service to an `evc`; this router has no EVCs, so the
service names the VLAN or the circuit itself.

A MEP or MIP that does not fit (no such service, a VLAN the port does not carry, two MEPs of
one level) does not run, and `show ethernet cfm maintenance-points local` says why. It is
never an error: the lines may come in any order.

### Commands

| Command | Default | Meaning |
|---|---|---|
| `ethernet cfm global` | off | Run CFM |
| `ethernet cfm ieee` | - | Accepted: the format of the standard is the only one here |
| `ethernet cfm domain NAME level 0-7` | - | A domain, and its mode |
| `id null\|dns NAME\|mac H.H.H N` | the domain's name | The domain name in the frames |
| `mep archive-hold-time MIN` | 100 | How long a lost remote MEP stays listed |
| `mip auto-create [lower-mep-only]` | off | MIPs on every port that carries a service's VLAN and has no MEP at that level or above; with `lower-mep-only` only where a MEP of a lower level is |
| `service NAME ON [direction down]` | - | A service, and its mode |
| `continuity-check` | off | Send continuity checks (CCMs), and judge the others' |
| `continuity-check interval 100ms\|1s\|10s\|1m\|10m` | `10s` | Time between two CCMs |
| `continuity-check loss-threshold N` | 3 | A remote MEP is lost after N and a half intervals without one |
| `continuity-check static rmep` | off | MEPs listed with `mep mpid` that never came are a defect too |
| `mep mpid N` | any | The MEPs of the service; others are then refused |
| `maximum meps N` | 100 | Remote MEPs to remember |
| `mip auto-create [lower-mep-only\|none]` | the domain's | The same for one service |
| `cos 0-7` | 7 | 802.1p priority of the frames (not in IOS on a service) |
| `ethernet cfm mep domain D mpid N vlan V\|port\|service NAME` | - | On an interface: a MEP |
| `ethernet cfm mip level N [vlan LIST]` | - | On an interface: a MIP. Without a list, for the VLANs with a service at that level |
| `ethernet cfm alarm notification all\|mac-remote-error-xcon\|remote-error-xcon\|error-xcon\|xcon\|none` | `mac-remote-error-xcon` | Which defects raise an alarm |
| `ethernet cfm alarm delay\|reset MS` | 2500, 10000 | How long a defect lasts before the alarm, and is gone before the next |
| `ethernet cfm traceroute cache size N\|hold-time MIN` | 100, 100 | What `show ethernet cfm traceroute-cache` keeps |

### Defects and alarms

| Defect | Priority | Cause |
|---|---|---|
| `XconCCM` | 5, highest | CCMs of another service, or of a lower level: two services are connected with each other |
| `ErrorCCM` | 4 | CCMs of the service that are wrong: another interval, this MEP's own ID, an ID that is not listed |
| `RemoteCCM` | 3 | A remote MEP's CCMs stopped |
| `MACstatus` | 2 | A remote MEP says that its port is down or blocked |
| `RDICCM` | 1 | A remote MEP says that it has a defect itself (remote defect indication): the path in the other direction is broken |

A MEP with a defect other than `RDICCM` sets RDI in its own CCMs. When a defect has lasted for
the alarm delay, the router

- writes `CFM: fault alarm` to the log,
- sends [call-home](monitoring.md#alerts) messages of the `interface` group,
- sends the trap `dot1agCfmFaultAlarm` with `snmp-server enable traps ethernet cfm alarm`.

A [track object](policy-routing.md#track-objects) can follow a remote MEP, and with it static
routes, VRRP or a WAN uplink:

```
track 1 ethernet cfm mep domain CUSTOMER service S10 mpid 3
```

It is up while MEP 3 is heard, its port is up and it sends no RDI. Without `mpid` every remote
MEP of the service must be, and there must be at least one.

### Asking

```
router# ping ethernet mpid 3 domain CUSTOMER vlan 10
Type escape sequence to abort.
Sending 5 Ethernet CFM loopback messages to 42:00:00:00:03:09, from MEP 1 on eth1:
!!!!!
Success rate is 100 percent (5/5), round-trip min/avg/max = 0.4/0.5/0.7 ms

router# traceroute ethernet mpid 3 domain CUSTOMER vlan 10
Traceroute to MEP 3, 42:00:00:00:03:09, domain CUSTOMER, level 5, service S10, vlan 10, ttl 64, 0:00:00 ago
Hop  Host  MAC                Ingress  Ingr Action  Egress  Egr Action  Relay   Forwarded
1    r2    42:00:00:00:02:01  eth1     IngOk        eth2    EgrOK       RlyFDB  FWD
2    r3    42:00:00:00:03:09  -        -            eth9    EgrOK       RlyHit  Not FWD
```

Both work from a MEP of this router, chosen with `source N` when there are several. The target
is a remote MEP (`mpid N`, known from its CCMs), the MAC address of any MEP or MIP, or
`multicast` for every MEP of the service. The last hop of a traceroute that does not reach its
target is the last switch that still knew the way.

`show ethernet cfm maintenance-points local|remote [detail]`, `show ethernet cfm domain`,
`errors`, `statistics` and `traceroute-cache`, and the `clear ethernet cfm ...` commands are in
the [CLI reference](cli-reference.md).

### Limits

- Intervals of 3.3 ms and 10 ms are refused: a program that is not in hardware cannot keep
  them. With `100ms` a loss is seen after 350 ms.
- While the daemon restarts it sends no CCMs. Neighbors report a lost MEP if that takes longer
  than their threshold: with `1s`, more than 3.5 seconds.
- **The port of an up MEP is down or blocked by spanning tree:** the MEP goes on sending through
  the other ports and reports the state of its port, but the bridge brings it nothing. It keeps
  what it knew of its neighbors until the port is back. On an `xconnect` it falls silent, since
  the pseudowire's status tells the other end.
- Up MEPs and MIPs use a MAC address made from the port's (`00:...` and `02:...` become
  `42:...`), because a bridge does not forward
  to its own address. An up MEP's frames enter the switch at its port, like those of a host: with
  [port security](layer2.md#port-security) its address counts, and on a port with
  [802.1X](dot1x.md) or [MACsec](macsec.md) they do not pass until the port is open.
- A down MEP must have a lower level than an up MEP on the same port, and a MIP a higher one than
  the MEPs. One MIP for each VLAN of a port.
- Up to 4096 combinations of port and VLAN, and 2000 frames per second for each; what is above is
  dropped before it reaches the daemon and counted under `Limited`.
- Not there: AIS, LCK and test signals of Y.1731, `ethernet cfm mep crosscheck` (use
  `continuity-check static rmep`), CFM on tunnels and in VNIs of EVPN/VXLAN.
- **VPP** ([vpp.md](vpp.md)): VPP has no CFM. A port with a maintenance point runs in kernel mode.

### How it works

Two eBPF classifiers on each port with a maintenance point ([oam_bpf.go](../oam_bpf.go)) look at
frames with the EtherType `0x8902` only. A map says for each port, VLAN and direction which levels
end here, which are refused, and which a MIP reads. They hand frames to the daemon through a dummy
device, `oam0`, which exists while CFM runs; the daemon sends through it as well. So a frame that is
for a MEP never reaches the bridge, and a port that refuses a frame ([port access
control](dot1x.md)) refuses it for CFM too.

| File | What |
|---|---|
| [oam_msg.go](../oam_msg.go) | the codec of all messages |
| [oam_bpf.go](../oam_bpf.go), [oam_dev.go](../oam_dev.go), [oam_linux.go](../oam_linux.go) | the classifiers, and the way between them and the daemon |
| [cfm.go](../cfm.go) | model, validation, and the plan: which point runs where |
| [cfm_engine.go](../cfm_engine.go) | the state machines, without clock, kernel or network of their own |
| [cfm_run.go](../cfm_run.go) | the runtime, status and API |
| [ios_cfm.go](../ios_cfm.go), [cli_cfm.go](../cli_cfm.go) | grammar and show commands |

If the daemon crashes, the classifiers stay: levels go on ending where they should, and nothing
leaks to the customer. The unit tests connect several bridges in memory, whose classifiers run in
an eBPF interpreter (`cfm_test.go`). The lab, [lab/ethernetoam](../lab/ethernetoam/verify.sh), has
three routers and dot1ag-utils as the other implementation.

## Performance measurement

Measures the delay, its variation and the frame loss between two MEPs of a
[CFM service](#connectivity-fault-management), with the frames of ITU-T Y.1731. The operations are
[IP SLA operations](policy-routing.md#ip-sla-operations): schedule, statistics, reactions, history
and track objects work as for the others.

```
ip sla 1
 ethernet y1731 delay DMM domain CUSTOMER vlan 10 mpid 3 cos 5
  frame interval 100
  aggregate interval 60
ip sla 2
 ethernet y1731 loss SLM domain CUSTOMER vlan 10 mpid 3
ip sla schedule 1 life forever start-time now
ip sla schedule 2 life forever start-time now
ip sla reaction-configuration 2 react packetLossSD threshold-value 10 5 threshold-type immediate action-type trapOnly
```

`ethernet y1731 delay DMM|loss SLM domain D vlan V|port|service NAME mpid N|mac-address H.H.H
[cos 0-7] [source mpid N]`. The other end needs nothing but its MEP: every MEP of this router
answers, and so do those of other vendors that know Y.1731. With `mpid`, the remote MEP must send
continuity checks, from which its address is known.

| Command in the operation | Default | Meaning |
|---|---|---|
| `aggregate interval S` | 900 | How long one measurement takes (5-65535). Its result comes at the end, and the next one begins |
| `frame interval MS` | 1000 | Time between two frames (10-60000) |
| `frame size N` | 64 | Octets of a frame, 64-9000 |
| `max-delay MS` | 5000, or half the aggregate interval | A later answer counts as lost. The last `max-delay` of each interval is for the answers: no frames are sent in it |
| `clock sync` | off | (delay) Both ends have the same time: measure each direction. Without it there is the round trip, and the variation of each direction, which needs no common time |
| `tag`, `history ...` | | as in every operation |

- **Delay (DMM):** round trip without the time the other end needed, and the delay variation there
  and back. With `clock sync` also the delay in each direction; if one of them comes out negative,
  the clocks do not agree and none is shown.
- **Loss (SLM):** the other end counts what it receives, which tells the two directions apart:
  `Loss Source to Destination`, `Loss Destination to Source` and the two frame loss ratios. Frames lost
  after the last answer count as `Direction unknown`. These are frames sent for the purpose;
  the loss of the customer's own frames (LMM/LMR) is not measured.

### How exact the times are

They are **software time stamps**. An arriving frame gets its time from the kernel, when it is
handed to the daemon's socket; a leaving one from the daemon, right before it gives the frame to the
kernel. So a result contains what no wire is to blame for: the way of the frame through the kernel and
the driver at both ends, its wait in the queues of the ports, and the moments in which the daemon had
to wait for the processor. That is some tens of microseconds on an idle machine, and can be several
milliseconds for single frames on a busy or a virtual one. Therefore

- trust averages over many frames, and the minimum, more than the maximum;
- use it for paths of milliseconds, not to check a promise in microseconds, which needs network
  cards with time stamps in hardware;
- one-way delays are only as good as the clocks: with NTP over a WAN, a few milliseconds.

The [lab](../lab/ethernetoam/y1731.sh) prints what two routers on one machine measure over a link
without any delay.

Not there: one-way delay messages (1DM), `history interval`, distribution bins and availability
counts, and on-demand `ip sla on-demand ethernet`. **VPP:** as for CFM, the port runs in kernel mode.
The code is [sla_ethernet.go](../sla_ethernet.go).

## Link OAM

For one link, without addresses, between the two devices at its ends: do they hear each other, what
does the other end say about errors, and does it get the frames? Mostly used on access lines
(Ethernet in the first mile). The frames never leave the link: no switch passes them on.

```
interface eth1
 ethernet oam
 ethernet oam link-monitor frame threshold high 100
 ethernet oam link-monitor high-threshold action error-disable-interface
 ethernet oam remote-loopback supported
```

| Command on the interface | Default | Meaning |
|---|---|---|
| `ethernet oam` | off | Run it on this port. Physical Ethernet ports only, as for LLDP; members of a port channel each on their own |
| `ethernet oam mode active\|passive` | active | A passive end does not begin and cannot ask for a loopback. Two passive ends never find each other |
| `ethernet oam min-rate S`, `max-rate N` | 1, 10 | One OAMPDU at least every S seconds (1-10), at most N a second (1-10) |
| `ethernet oam timeout S` | 5 | Silence that ends the session (2-30) |
| `no ethernet oam link-monitor on` | on | Do not look at the port's errors |
| `ethernet oam link-monitor KIND window N`, `threshold low N`, `threshold high N\|none` | see below | When errors are an event |
| `ethernet oam link-monitor high-threshold action error-disable-interface` | off | Shut the port down at the high threshold (`link-monitor-failure`) |
| `ethernet oam remote-failure critical-event\|dying-gasp\|link-fault action error-disable-interface` | off | Shut the port down when the other end reports this (`oam-remote-failure`) |
| `ethernet oam remote-loopback supported` | off | Allow a [remote loopback](#remote-loopback), from here and from there |
| `ethernet oam remote-loopback timeout S` | 2 | How long to wait for the other end to begin (1-10) |

Ports that were shut down come back with [`errdisable recovery`](switching.md), `clear errdisable
interface`, `shutdown` and `no shutdown`, or when the action is taken off.

**Discovery.** The session is up (`operational`) when each end has heard that the other one is
content. The start and the end of a session are logged. A session that ends does not take
the port down.

**Remote failures.** The other end can say `link-fault` (it receives nothing), `dying-gasp` (it is
about to go down) and `critical-event`. They are logged, sent by
[`call-home`](monitoring.md#alerts) and kept in `show ethernet oam statistics`. This router sends a dying gasp
when it reboots with `reload`, and a critical event before it shuts a port down at the high threshold.
It cannot send a dying gasp when the power fails, and sends none for `shutdown` of an interface or
when only the daemon restarts, during which the port forwards on.

**Link monitoring.** The kernel's counters of the port are compared once a second:

| Kind | Window | Default | Low | Counts |
|---|---|---|---|---|
| `frame` | 10-600 x 100 ms | 100 (10 s) | 1 | frames received with an error (`rx_errors`) |
| `frame-period` | 1-65535 x 10000 frames | 1000 | 1 | the same, among a number of frames |
| `frame-seconds` | 100-9000 x 100 ms | 600 (1 minute) | 1 | seconds with such a frame |
| `receive-crc` | 10-1800 x 100 ms | 100 (10 s) | 10 | wrong checksums (`rx_crc_errors`); only for this end, the protocol has no message for it |

At the low threshold the event is logged, sent by call-home and told to the other end (not
`receive-crc`). What counts as an error is up to the network card's driver, and virtual ports count none.
Events of the other end are shown and logged as well, errored symbols included, which this
router cannot count itself.

### Remote loopback

One end asks, and the other sends back everything it receives. Test frames then show whether the
line loses or damages frames.

```
router# ethernet oam remote-loopback start interface eth1
This link carries no traffic while it is in loopback. Do you want to start remote loopback? [confirm]
router# ethernet oam remote-loopback test interface eth1 count 1000 size 1500
1000 frames sent, 1000 came back (100 percent), 0 damaged
router# ethernet oam remote-loopback stop interface eth1
```

**The link carries no traffic during that time**, and protocols on it go down (spanning tree, routing). It is made so
that no frame can circulate, and so that it ends:

- Both ends must have `remote-loopback supported`, and the one that asks must be active.
- Two eBPF programs, on the port only during a loopback, are the first to see a frame. The end that sends back gives
  nothing to its bridge and lets nothing else out; the one that asked lets only its test frames
  out and takes nothing in. If the programs cannot be attached, there is no loopback.
- They hold a time that the daemon moves on five times a second. If the daemon crashes or hangs, the port
  is an ordinary one again after 5 seconds.
- When the session ends, because the other end fell silent or the link went down, so does the loopback.
- If the configuration line is removed, or the daemon stops, it ends as well.

A port that is not in a bridge gets only frames for its own address or for groups from its network card,
so it cannot send back those of an external tester that uses other addresses.
On a port with [MACsec](macsec.md) do not use it: the encrypted frames are not seen.

### Show and clear

| Command | Shows |
|---|---|
| `show ethernet oam summary` | A line per port: the other end, its abilities, the state |
| `show ethernet oam discovery [interface IF]` | Both ends, and whether there is a loopback |
| `show ethernet oam statistics [interface IF]` | OAMPDUs by kind, and the last 50 events with their time |
| `show ethernet oam status [interface IF]` | Settings, and events per kind of error |
| `clear ethernet oam statistics [interface IF]` | Counters and events |

Not there: MIB retrieval (variable requests), unidirectional operation, `ethernet oam template` and SNMP.
**VPP:** the port runs in kernel mode (`link OAM (ethernet oam)` in `show dataplane`), because VPP drops
the frames and has no way to send received ones back under such conditions.

The model and the state machine are in [linkoam.go](../linkoam.go), frames in
[linkoam_msg.go](../linkoam_msg.go), sockets and the loopback programs in [linkoam_run.go](../linkoam_run.go).
The tests join routers by simulated links that lose frames and routers that crash during a
loopback (`linkoam_test.go`); the lab is [oam.sh](../lab/ethernetoam/oam.sh).
