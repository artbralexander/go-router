# Reachability tracking and policy routing

This document covers two related features:

- **Reachability tracking**: `ip sla` probes and `track` objects. A track object is up or
  down. Other features subscribe to it to follow whether a gateway or service is reachable.
- **Policy-based routing (PBR)**: `route-map` entries applied to traffic with
  `ip policy route-map`, choosing a next hop, an interface, a VRF or a table by source,
  destination, protocol, ports (access lists and object groups) or packet length. See
  [Policy-based routing](#policy-based-routing).

The code is in [track.go](../track.go) (model and engine), [sla.go](../sla.go) (the probes),
[ios_track.go](../ios_track.go) (grammar and rendering) and [cli_track.go](../cli_track.go)
(show commands).

## IP SLA operations

An operation measures one target at a fixed interval. The syntax is that of Cisco IOS:

```
ip sla 1
 icmp-echo 192.0.2.1 source-interface eth0
  frequency 10
  timeout 1000
  threshold 500
!
ip sla 2
 tcp-connect 2001:db8::443 443 source-ip 2001:db8::1
  vrf red
!
ip sla 3
 http get http://192.0.2.80/health
!
ip sla schedule 1 life forever start-time now
ip sla schedule 2 life forever start-time after 00:00:30
ip sla schedule 3 life 3600 start-time now
```

| Operation | Command in `ip sla N` | Succeeds when |
|---|---|---|
| ICMP echo | `icmp-echo ADDRESS [source-ip A \| source-interface IF]` | An echo reply from ADDRESS arrives in time (IPv4 or IPv6) |
| TCP connect | `tcp-connect ADDRESS PORT [source-ip A]` | The TCP handshake completes |
| HTTP GET | `http get URL [source-ip A]` | The response status is below 400 (redirects are not followed); `https://` URLs are fetched with certificate verification |
| UDP echo | `udp-echo ADDRESS PORT [source-ip A] [source-port P] [control disable]` | The [responder](#ip-sla-responder), or an echo server, returns the packet |
| UDP jitter | `udp-jitter ADDRESS PORT [source-ip A] [source-port P] [control disable] [num-packets N] [interval MS]`, or `... codec g711alaw\|g711ulaw\|g729a [codec-numpackets N] [codec-size B] [codec-interval MS] [advantage-factor N]` | At least one packet of the stream comes back. See [below](#udp-jitter) |
| ICMP jitter | `icmp-jitter ADDRESS [source-ip A] [num-packets N] [interval MS]` | At least one answer. No responder is needed. See [below](#icmp-jitter-and-path-echo) |
| Path echo | `path-echo ADDRESS [source-ip A]` | ADDRESS answers; the round trip time of every router on the way is measured too |
| TWAMP | `twamp ADDRESS [control-port P] [source-ip A] [source-port P] [num-packets N] [interval MS]` | At least one test packet comes back from a session with the TWAMP server at ADDRESS. See [below](#twamp-and-stamp) |
| TWAMP Light, STAMP | `twamp-light ADDRESS PORT [source-ip A] [source-port P] [reflector-mode stateful\|stateless] [num-packets N] [interval MS]` | At least one test packet comes back from the reflector. See [below](#twamp-and-stamp) |
| DNS | `dns NAME name-server A [source-ip A] [source-port P]` | The server answers with a record: `A` for a name, `PTR` when NAME is an address. An error code or an empty answer is `DNS query error` |
| Ethernet delay and loss | `ethernet y1731 delay DMM\|loss SLM domain D vlan V\|port\|service NAME mpid N\|mac-address H.H.H [cos N] [source mpid N]` | At least one answer in the aggregate interval. No addresses, `frequency` or `timeout`: see [ethernet-oam.md](ethernet-oam.md#performance-measurement) |

Every type but the Ethernet ones works over IPv4 and IPv6, and in a VRF.

Settings inside the operation (all optional):

| Command | Default | Meaning |
|---|---|---|
| `frequency SECONDS` | 60 | Time between probes (1-604800) |
| `timeout MS` | 5000, or the frequency if shorter | Time to wait for an answer. Must not exceed the frequency |
| `threshold MS` | 5000, or the timeout if shorter | A round trip above this is reported as `Over threshold` instead of `OK`. Must not exceed the timeout |
| `vrf NAME` | global table | Run the probe in a VRF: the socket is bound to the VRF device |
| `tos N`, `traffic-class N` | 0 | TOS byte of IPv4, traffic class of IPv6 packets (not HTTP and DNS) |
| `request-data-size BYTES` | 32 | Data in a packet of `icmp-echo`, `path-echo`, `udp-echo`, `udp-jitter`. The UDP types send at least 124 bytes: that is the protocol's own header and what RFC 6812 asks for. For `twamp` and `twamp-light` it is the size of the whole test packet, 44 bytes at least and by default |
| `verify-data` | off | Compare the data of the answer (`icmp-echo`, `udp-echo`, `udp-jitter`): `Verify error` if it differs |
| `tag TEXT` | none | A name for show commands, notifications and applets |
| `history hours-of-statistics-kept N` | 2 | Hours in `show ip sla statistics aggregated` (1-25) |
| `history lives-kept N`, `history buckets-kept N`, `history filter none\|all\|overThreshold\|failures` | 0, 15, `none` | Keep single results for `show ip sla history`: `lives-kept` 1 or 2 turns it on, `filter` says which, and `buckets-kept` how many for each life |

`source-interface` binds the probe to that interface. The kernel then uses the table of the
interface's VRF, so `vrf` is not needed with it. `source-ip` sets the source address. With
neither, the kernel chooses the source and the outgoing interface from the table.

**An operation does nothing until it is scheduled.** `ip sla schedule N` follows IOS:

- `life forever` or `life SECONDS`. The default, when `life` is left out, is 3600 seconds,
  as on IOS. After its life the operation stops and keeps its last result.
- `start-time now`, `start-time after HH:MM:SS` or `start-time pending`. The default is
  `pending`: the operation is configured but never runs.

The running configuration always prints both: `ip sla schedule 3 life 3600 start-time pending`.

**Return codes** (`show ip sla statistics`): `OK`, `Over threshold` (answered, but slower
than the threshold), `Timeout`, `No connection` (refused, unreachable, reset), `HTTP error`
(status 400 or more), `DNS query error`, `Verify error`, `Error` (the socket could not be opened, for example a VRF or interface
that does not exist), and `Unknown` before the first probe.

Changing anything in an operation restarts it: its statistics start again and the track
objects that use it go down until the first result. An operation whose lines did not change
keeps running.

To change an operation's type or target, remove it first (`no ip sla N`); IOS refuses the
change in place too.

### UDP jitter

`udp-jitter` sends a stream of packets (10, one every 20 ms, unless told otherwise) and
measures, for each direction:

- **round trip time**, without the time the responder needed to answer;
- **jitter**: how much the time between two packets changed on the way, minimum, average and
  maximum of the positive (further apart) and the negative (closer together) changes;
- **loss** from source to destination and back. The responder numbers what it receives, which
  tells the two apart. Packets lost after the last answer count as `Direction unknown` (IOS:
  packet MIA), and an answer that comes after the `timeout` as `Late`;
- packets out of order;
- **one-way delay**, only when the clocks of both routers are synchronised (NTP) and both
  say so. An answer that would give a negative time drops the whole measurement: then a
  clock is wrong. The accuracy is that of the clocks.

This needs a [responder](#ip-sla-responder) at the destination. Against a plain UDP echo
server (`control disable`) there are only the round trip, its jitter and the total loss.

With `codec` the stream looks like a call (1000 packets, one every 20 ms) and two estimates
are added: **ICPIF** and **MOS** (1.00 to 5.00). They are calculated with the simplified
E-model of ITU-T G.107 from the one-way delay (half the round trip when it is not known) and
the loss. Cisco uses tables, so its numbers can differ a little.

The packets, their interval and the `timeout` must fit into the `frequency`: 1000 packets of
20 ms take 20 seconds.

```
ip sla 10
 udp-jitter 192.0.2.1 5000 num-packets 50 interval 20
  frequency 30
  tos 184
!
ip sla schedule 10 life forever start-time now
```

### ICMP jitter and path echo

`icmp-jitter` measures against any host. Over IPv4 it uses ICMP timestamp requests, whose
answers show the jitter of each direction in whole milliseconds; many hosts and firewalls
ignore them, and then the result is `Timeout`. ICMPv6 has no such message: there it sends
echo requests and shows the jitter of the round trip. Neither can tell where a packet was
lost, and there is no one-way delay, because nothing says whether the far clock is right.

`path-echo` finds the routers on the way with a rising TTL, up to 30, and measures each one.
A router that does not answer is shown as `no answer` and does not make the operation fail.

### IP SLA responder

The other end of `udp-echo` and `udp-jitter`:

```
ip sla responder                               ! answer control messages (UDP port 1167)
ip sla responder vrf blue                      ! only in this VRF; repeatable, or "default"
ip sla responder udp-echo ipaddress 192.0.2.1 port 5000    ! a port that is always open
ip sla responder tcp-connect port 5001 vrf blue            ! for tcp-connect operations
```

The operation first asks the responder over the control protocol to open the port for as long
as it will send. `control disable` leaves that out: then the port must be open already, by one of the lines with
`udp-echo`. `ipaddress` may be left out: then every address answers.

Without `vrf`, `ip sla responder` answers in the VRFs too only while
`net.ipv4.udp_l3mdev_accept` is 1, like every [service of the router](system.md#services-in-vrfs):
the VM image sets it, a container needs `--sysctl`. `ip sla responder vrf NAME` does not
depend on it. A permanent port without `vrf` is in the global table only.

**The protocol is the one Cisco published as RFC 6812** (Cisco Service-Level Assurance
Protocol, control messages on UDP port 1167). The control protocol of IOS releases that
use UDP port 1967 was never published and is not spoken here. bgprouter was tested only
against bgprouter: do not expect it to work with a Cisco router, in either direction, before
you have tried it. RFC 6812 has no way to say that a clock is not synchronised; bgprouter
sends the most negative clock offset for that, and does not trust an offset of zero.

**Keys.** `ip sla key-chain NAME` signs the control messages with a key of a
[key chain](configuration.md#key-chains-and-ospf-hmac-sha-authentication) (HMAC-SHA-256, whatever algorithm the key names;
key IDs up to 65535), and the responder then takes signed requests only. Both routers need
it. The measurement packets themselves are not signed: the protocol has no place for it.

**What a responder exposes.** Without a key chain anybody who reaches UDP port 1167 can have
a port opened. It answers only the host that asked, never with more bytes than it got,
opens no port under 1024, at most 256 ports for 4096 senders, and none for longer than two
hours. Limit it with `vrf`, a key chain or the firewall. The firewall opens port 1167 and the
permanent ports by itself, but not on a WAN interface. The ports of control messages need
no rule: the responder sends a first packet to the sender, so that the stream is an answer
to it.

### TWAMP and STAMP

TWAMP (Two-Way Active Measurement Protocol, RFC 5357) measures delay, jitter and loss between
devices of different makers. bgprouter has both ends of it:

- a **control server with a session reflector**, which other devices measure against;
- a **reflector without a control protocol**, for TWAMP Light (RFC 5357 appendix I) and STAMP
  (Simple Two-way Active Measurement Protocol, RFC 8762 and RFC 8972);
- the **operations** `twamp` and `twamp-light`, with which it measures itself.

Nothing of it runs unless it is configured.

#### Server and reflector

```
ip sla server twamp                            ! the control protocol
 port 862                                      ! TCP; 862 is the default
 timer inactivity 900                          ! close a connection on which nothing happens; the default
 access-group CLIENTS                          ! who may connect: a standard or an IPv6 access list
 vrf blue                                      ! only in this VRF; repeatable, or "default"
ip sla responder twamp                         ! the reflector for the server's sessions
 timeout 900                                   ! forget a session that gets no packets; the default
```

`port`, `timer inactivity` and `timeout` are IOS XE's; `access-group` and `vrf` are bgprouter's
own. Both blocks are needed. With one of them nothing listens, and `show ip sla twamp connection
requests` says which is missing. An access list that does not exist lets nobody connect.

The server always gives a session **UDP port 862**, whatever port the client asked for: RFC 5357
lets a server do that, and the firewall then needs one port open instead of a range. A client
that cannot follow the server to another port will not work.

Only unauthenticated mode is offered, as on IOS XE. The authenticated and encrypted modes use
pre-shared keys with HMAC-SHA1, and are refused as RFC 5357 says: the greeting does not
offer them, and a client that asks for one is told so.

The server refuses a session whose sender is not the client itself, whose sender port is below
1024, or whose packets have less than 27 octets of padding: the answers would be longer
than the questions. Most senders use at least 27 by default.

#### TWAMP Light and STAMP reflector

```
ip sla responder twamp-light test-session 1 local-ip 192.0.2.1 local-port 862 remote-ip 198.51.100.7
ip sla responder twamp-light test-session 2 local-ip 2001:db8::1 local-port 5000 remote-ip 2001:db8:9::7 remote-port 6000 vrf blue
```

Each line answers one sender: `remote-ip`, and only its `remote-port` when there is one. Up to 100
sessions; several may share a local port, also with the server's port 862. The
address or the VRF may come later.

The reflector is **stateful**: it numbers its answers by itself, per sender port and STAMP session
identifier (SSID), which is what tells a sender the direction in which a packet was lost. A number
sequence starts again when the sender starts again from 0 or has been silent for ten minutes.

Extensions of RFC 8972:

| TLV | Answer |
|---|---|
| Extra Padding | returned as it came |
| Location | addresses and ports as the reflector saw them |
| Timestamp Information | time source and method (software) |
| Class of Service | the DSCP and ECN the packet arrived with, and the answer is sent with the DSCP that was asked for |
| Direct Measurement | the reflector's packet counters |
| Follow-Up Telemetry | number and sending time of the answer before this one |
| Access Report | accepted and returned; nothing is done with it |
| HMAC | there is no key here, so all TLVs of such a packet come back unread with the flag "integrity check failed" |
| Unknown types | returned with the flag "not understood" |

A TLV that is cut off or has a wrong length is returned with the flag "malformed", and the rest of the packet
unread. Without a Class of Service TLV, the answer has the DSCP that the packet arrived with.

#### Measuring

```
ip sla 20
 twamp 192.0.2.10 num-packets 50 interval 20      ! asks the server for a session first
  tos 184
ip sla 21
 twamp-light 2001:db8::10 862                     ! a reflector that is configured for this router
ip sla 22
 twamp-light 192.0.2.10 5000 reflector-mode stateless
!
ip sla schedule 20 life forever start-time now
ip sla schedule 21 life forever start-time now
ip sla schedule 22 life forever start-time now
```

The result has round trip time, jitter and loss of each direction and, when the clocks of both
devices are synchronised, one-way delay: the same values as [UDP jitter](#udp-jitter), with the same
statistics, history, [reactions](#reactions) and [track objects](#track-objects). The defaults are 10
packets, 20 ms apart.

`reflector-mode stateless` is for a TWAMP Light or STAMP reflector that copies the sender's
sequence number instead of counting (RFC 8762 allows both). Such a reflector cannot tell in which
direction a packet was lost. **Without the option every loss would look like one on the way back**, so
that is what to suspect when all loss is in that direction. With it the losses count as `Direction unknown`.

Packets lost after the last answer have no direction either.

#### How exact the results are

- Arrival is stamped by the kernel, so the time the daemon needed to wake up does not count.
  Departure is stamped by the daemon immediately before the packet is sent. The kernel's sending path is
  therefore in the result, usually some tens of microseconds, and more on a busy
  router. Network cards' hardware time stamps are not used.
- The round trip time excludes the time that the reflector held the packet, as far as its own stamps
  show it.
- One-way delay is as exact as the two clocks: with NTP over the internet, milliseconds. Jitter and round trip do not
  need synchronised clocks. Results are kept in microseconds and shown in milliseconds.
- With `dataplane vpp` the stamps are taken when Linux gets the packet from VPP and hands it back, so the
  way through VPP and its TAP device is part of the measured path.

For a link with a delay of a millisecond and more that is exact enough. To verify microseconds, use a
probe with hardware time stamps.

#### What it exposes

An answer has exactly as many octets as the question and goes only to where the question came
from, so the reflector cannot amplify an attack. Test packets are answered only for a session: one a
client negotiated from the same address, or a `twamp-light` line. Answers of another
reflector are recognised and dropped, so two reflectors cannot be made to talk to each other for ever.
There are at most 64 control connections (8 from one address), 32 sessions in a connection and 4096
in all.

A sender's address can still be forged: test packets are not authenticated. With `twamp-light`, somebody who can
forge the `remote-ip` can have packets sent there, one for each of his own. Use `remote-port`, and [`ip
verify unicast`](firewall.md) toward networks you do not trust.

The firewall opens the control port and UDP port 862 by itself, but not on a WAN interface, and
for `twamp-light` the session's two addresses and ports on every interface.
A client on the WAN side needs a rule for TCP 862 and UDP 862.

#### Interoperability

`bash lab/twamp/verify.sh` runs perfSONAR's `twping` against the server and the `twamp` operation
against perfSONAR's `twampd`, both over IPv4 and IPv6, and has Wireshark decode the control
protocol. STAMP was tested only between two bgprouters and against the layouts of the RFCs.

### Reactions

```
ip sla reaction-configuration 10 react packetLossSD threshold-value 2 1 threshold-type immediate action-type trapOnly
ip sla reaction-configuration 10 react jitterAvg threshold-value 30 15 threshold-type consecutive 3 action-type trapAndTrigger
ip sla reaction-configuration 10 react timeout threshold-type immediate action-type trapOnly
ip sla reaction-trigger 10 11                  ! start the pending operation 11
```

A reaction **occurs** when its element goes above the upper threshold, and **clears** when it
comes under the lower one (or is zero). For `mos`, where less is worse, it occurs under the
lower and clears at the upper one. Between the two nothing changes. `threshold-type` says when
that counts:

| Type | Counts |
|---|---|
| `never` (the default) | never: the value is only shown |
| `immediate` | at once |
| `consecutive [N]` | after N results in a row (default 5) |
| `xOfy [X Y]` | after X of the last Y results (default 5 of 5) |
| `average [N]` | when the average of the last N results crosses it (default 5) |

`action-type` is `none` (the default), `trapOnly`, `triggerOnly` or `trapAndTrigger`:

- a **trap** is a log line (`ip sla threshold occurred` / `cleared`), the SNMP notification
  `rttMonNotification` of CISCO-RTTMON-MIB with `snmp-server enable traps ipsla`, and an alert
  of the `ip-sla` group with [`call-home`](monitoring.md#alerts);
- a **trigger** starts the operations of `ip sla reaction-trigger`. They must be `pending`
  or finished; they run for the `life` of their schedule, one hour without one, and can be
  started again.
- [Event manager](system.md#event-manager) applets with `event ipsla` run for every action
  but `none`.

| Element | Unit, default thresholds | Operations |
|---|---|---|
| `rtt` | ms, 5000 3000 | all |
| `timeout`, `connectionLoss` | happens or not; no `threshold-value` | all |
| `verifyError` | happens or not | `icmp-echo`, `udp-echo`, `udp-jitter` |
| `jitterAvg`, `jitterSDAvg`, `jitterDSAvg` | ms, 100 100 | jitter types |
| `maxOfPositiveSD`, `maxOfNegativeSD`, `maxOfPositiveDS`, `maxOfNegativeDS` | ms, 10000 10000 | jitter types |
| `packetLoss`, `packetMIA`, `packetLateArrival` | packets, 10000 10000 | jitter types |
| `successivePacketLoss` | packets, 1000 1000 | jitter types |
| `packetLossSD`, `packetLossDS`, `packetOutOfSequence` | packets, 10000 10000 | `udp-jitter`, `twamp`, `twamp-light` |
| `latencySDAvg`, `latencyDSAvg`, `maxOfLatencySD`, `maxOfLatencyDS` | ms, 5000 3000 | `udp-jitter`, `twamp`, `twamp-light` with synchronised clocks |
| `mos` | times 100, 500 100 | `udp-jitter` with `codec` |
| `icpif` | 93 93 | `udp-jitter` with `codec` |

SD is from this router (source) to the destination, DS the way back. `threshold-value 0 0`
on a loss element reacts to the first lost packet.

A reaction keeps its state while other lines change. `no ip sla N` removes the operation's
schedule, reactions and triggers with it.

## Track objects

A track object is up or down. It starts down.

```
track 1 ip sla 1 reachability
 delay down 10 up 5
!
track 2 ip sla 2 state
track 3 interface eth1 line-protocol
track 4 ip route 10.0.0.0 255.0.0.0 reachability
 ip vrf red
!
track 5 ipv6 route 2001:db8::/32 reachability
track 10 list boolean and
 object 1
 object 3
!
track 11 list boolean or
 object 1
 object 2 not
```

| Object | Up while |
|---|---|
| `track N ip sla M reachability` (the default) | operation M's latest return code is `OK` or `Over threshold` |
| `track N ip sla M state` | operation M's latest return code is `OK` |
| `track N interface IF line-protocol` | the link exists, is administratively up and has carrier (`IFF_RUNNING`) |
| `track N ip route P M reachability`, `track N ipv6 route P/L reachability` | the RIB (of the VRF named with `ip vrf NAME`, default the global table) has a selected route that covers all of the prefix: the prefix itself or a less specific one. Discard routes (`Null0`, `unreachable`, `prohibit`) do not count |
| `track N ethernet cfm mep domain D service S [mpid M]` | remote MEP M is heard, its port is up and it reports no defect; without `mpid`, the service has a remote MEP and no defect ([ethernet-oam.md](ethernet-oam.md)) |
| `track N list boolean and` | every `object M` is up (`object M not`: is down) |
| `track N list boolean or` | at least one object is |

A list with an interface object whose link the kernel has not told about yet, which happens
only while the router starts on a busy machine, stays down until it has, also with `not`,
unless its other objects decide it.

`delay up S` and `delay down S` (0-180 seconds, in either order) hold a change back: the
object reports up only after it has been up for S seconds, and the same for down. A change
that does not last that long is never reported. This dampens a flapping probe. Lists use
the reported (delayed) state of their members.

Objects are evaluated when a probe returns and once a second for interfaces, routes and
delays. A list may contain lists, but not itself, directly or through others; the router
rejects such a configuration, a list that names an object that is not configured, and a
track that names an operation that is not configured.

Changing only the delays of an object keeps its state. Changing what it watches makes it a
new object that starts down; its clients see it go down if it was up.

## Using a track object

| Client | Command | What happens |
|---|---|---|
| Static route | `ip route ... track N` | The line is used only while track N is up; a floating route takes over meanwhile. See [static routes](configuration.md#static-routes) |

| Multi-WAN uplink | `wan uplink NAME` / `track N` | The uplink carries traffic only while track N is up. See [multi-wan.md](multi-wan.md) |
| VRRP group | `vrrp N address-family ...` / `track N decrement D` | While track N is down, the group's priority drops by D. See [vrrp.md](vrrp.md) |

Other features use the same objects through the Go API below.

### Go API

The engine is `*Tracker`, from `r.tracker()` on the Router:

```go
cancel := r.tracker().Subscribe(id, "static route 0.0.0.0/0", func(up bool) {
	// called from the tracker's dispatcher goroutine for every change of id,
	// in order, with no tracker lock held: it may call back into the tracker
})
defer cancel()
up := r.tracker().Up(id) // the current state; false for an object that is not configured
```

- Subscribe does not call back with the state at the time of subscribing; read it with `Up`.
- An object that is removed while up reports down. A client keeps its subscription across
  configuration changes; the object it names may come back.
- `who` is shown under "Tracked by" in `show track`.

## Show commands

```
show ip sla statistics [N] [details]        latest result, jitter, loss, path, counters
show ip sla statistics aggregated [N]       the same by hour
show ip sla summary                         one line per operation
show ip sla history [N]                     kept results (history lives-kept)
show ip sla configuration [N]               settings with their defaults
show ip sla reaction-configuration [N]      reactions, their value and state
show ip sla reaction-trigger [N]            operations started by others
show ip sla responder                       the responder: where it listens, ports, senders
show ip sla twamp connection requests       the TWAMP server and its control connections
show ip sla twamp connection detail         the same with state and number of requests
show ip sla twamp session [source-ip A [source-port P]]   the clients' test sessions
show ip sla twamp-light session             the sessions without a control protocol
show track [N | brief]          state, changes, delays, return code, clients
```

The API is `GET /api/ip-sla`, with `/aggregated`, `/history`, `/reactions`, `/responder` and
`/twamp` under it, and `GET /api/track`.

## Dataplanes

Probes are sent by the router itself through the kernel's sockets, so they work the same with
`dataplane vpp`: the router's own traffic leaves through the kernel mirrors of VPP's ports. The responder and
the TWAMP server and reflectors are reached the same way: the port stays forwarded by VPP.

## Troubleshooting

| Symptom | Check |
|---|---|
| `show ip sla statistics` says `Unknown` and 0 successes and failures | The operation is not scheduled, or `start-time pending`, or its start time has not come: `ip sla schedule N life forever start-time now` |
| `No connection`, `no IP SLA responder at the destination` or `no answer from the responder` | `ip sla responder` is missing there, answers in another VRF (`show ip sla responder`), has no `vrf` line for the operation's VRF while `udp_l3mdev_accept` is 0, or a firewall drops UDP port 1167. Against a Cisco router see [above](#ip-sla-responder) |
| `No connection`, `authentication failure` | The two routers have different `ip sla key-chain` keys, or only one has any: `authentication failures` in `show ip sla responder` counts them |
| `No connection`, `the port is in use on the responder` | Another service has that UDP port there: choose another one |
| A `twamp` operation: `No connection` | `Latest error` has the server's reason. `connection refused`: no server on that port (`control-port`), or, on bgprouter, one of the two blocks is missing or it runs in another VRF. `the TWAMP server closed the connection` at once: its access list refuses this router. `does not offer unauthenticated mode`: it wants keys, which bgprouter does not have |
| A `twamp` operation connects but ends with `Timeout` | The test packets are dropped: UDP to the port that the server chose must pass, not only TCP 862 |
| A `twamp-light` operation: `Timeout` or `No connection` | The reflector has no session for this router's address (set `source-ip`) or port (`source-port`). On bgprouter `Test packets dropped` in `show ip sla twamp-light session` counts such packets, and `Status` says whether its port is open (a VRF may be missing) |
| All loss of a `twamp-light` operation is `Destination to Source` | The reflector copies the sender's numbers: use `reflector-mode stateless` |
| `twping` or another client is refused | Its packets have less than 27 octets of padding, it sends for another host, or from a port below 1024 |
| No one-way delay | `show ntp status` on both routers: both clocks must be synchronised. A negative delay, which means that a clock is off, is not shown |
| A reaction never occurs | `threshold-type` is `never` or `action-type` is `none` by default; `show ip sla reaction-configuration` shows the last value |
| Return code `Error` | The socket could not be opened: the source interface or VRF does not exist, or `source-ip` is not an address of the router. `Latest error` names the reason |
| ICMP probes time out but `ping` works | The probe uses the global table unless `vrf` or `source-interface` puts it in a VRF; check the source address with `source-ip` |
| A track object stays down although its operation is OK | A `delay up` is holding it back (`show track N` shows `up pending`), or the object is `state` and the result is `Over threshold` |
| A track object flaps | Raise `threshold`, or add `delay down` so that one lost probe is not reported |

## Policy-based routing

Policy-based routing (PBR) sends packets somewhere other than where the routing table
would. A `route-map` picks the packets with access lists and their length, and its `set`
clauses say where they go. The route-map takes effect when you apply it:

- `ip policy route-map NAME` / `ipv6 policy route-map NAME` under an interface: the packets
  that arrive on it.
- `ip local policy route-map NAME` / `ipv6 local policy route-map NAME`: the packets the
  router sends itself.

Nothing is policy routed until a route-map is applied. Packets addressed to the router, and
broadcast and multicast packets, are never policy routed. The router recognises its own
addresses with nftables' `fib` expression. A kernel without it (`nft_fib`, missing in
Docker Desktop's WSL2 kernel) gets a script that lists the addresses of the configuration
instead: addresses learned by DHCP or SLAAC are then not excluded. `show ip policy` says
`Note: the kernel has no nft fib expression ...` when that happens.

The code is in [pbr.go](../pbr.go) (model, validation, compiler, runtime),
[pbr_linux.go](../pbr_linux.go) (nft and ip), [ios_pbr.go](../ios_pbr.go) (grammar) and
[cli_pbr.go](../cli_pbr.go) (show commands).

### Example

```
ip sla 1
 icmp-echo 192.0.2.1
ip sla schedule 1 life forever start-time now
track 1 ip sla 1 reachability
track 2 interface eth4 line-protocol
!
ip access-list extended WEB
 deny   tcp host 10.1.0.9 any eq 80          ! this host is routed normally
 permit tcp 10.1.0.0 0.0.0.255 any eq 80
ipv6 access-list WEB6
 permit tcp 2001:db8:1::/64 any eq 443
!
route-map PBR permit 10
 match ip address WEB                       ! one or more access lists: any of them
 match length 0 1500                        ! and the packet length (IP header included)
 set ip next-hop verify-availability 192.0.2.1 10 track 1
 set ip next-hop verify-availability 198.51.100.1 20 track 2
route-map PBR permit 20
 match ipv6 address WEB6
 set ipv6 next-hop 2001:db8:2::1
route-map PBR deny 30                      ! matched: routed normally, no later entry
 match ip address 10
route-map PBR permit 40                    ! no match clause: every other packet
 set ip default next-hop 198.51.100.1
!
interface eth1
 ip policy route-map PBR
 ipv6 policy route-map PBR
!
route-map LOCAL permit 10
 set vrf red
ip local policy route-map LOCAL
```

### Matching

Entries are tried in sequence order. The first entry whose match clauses all match decides:

| Clause | Matches |
|---|---|
| `match ip address NAME [NAME...]` | IPv4 packets an access list permits: standard (`access-list 1-99`), extended (`ip access-list extended`, `access-list 100-199`), with object groups. Several lists: any of them. A `deny` entry of the list means "this entry of the route-map does not match" |
| `match ipv6 address NAME` | IPv6 packets an `ipv6 access-list` permits |
| `match length MIN MAX` | The packet length, 0-65535 |
| `match protocol NAME...` | Connections of any of these applications (`show ip nbar protocol-id`), as expected from the first packet: what the host reached there before, what the router's DNS server answered it, or the port ([nbar.md](nbar.md#policy-routing)). Not in `ip local policy` |
| no match clause | Every packet of the family |

An IPv4 policy skips entries that only match IPv6 (`match ipv6 address`), and an IPv6
policy skips those that only match IPv4. An access list without entries matches
everything, as with `ip access-group`. A `deny` entry of the route-map that matches routes
the packet normally; a packet no entry matches is routed normally.

The access lists match on addresses, protocol, ports, ICMP type and code and TCP
`established`. DSCP is matched through the access list (`permit ip any any dscp ef`, `ipv6 access-list` with
`dscp af41`), as on IOS.

### Actions

One forwarding action per entry and family:

| Clause | Effect | When it cannot be used |
|---|---|---|
| `set ip next-hop A.B.C.D` / `set ipv6 next-hop X:X::X` | Forward to this next hop, whatever the destination | The next hop must be directly connected (a connected route of the interface's table, as on IOS) on a link that is up with carrier (Linux keeps the connected route of a link without carrier; IOS removes it); if it is not, the packet is routed normally, within about 2 s of the change |
| `set ip next-hop verify-availability A.B.C.D SEQ track N` | Several lines: the next hop with the lowest SEQ whose track object is up and that is directly connected | All down: routed normally |
| `set ip default next-hop A.B.C.D` / `set ipv6 default next-hop X:X::X` | Forward to this next hop only when the routing table has no route for the destination except the default route | Not directly connected: routed normally |
| `set interface NAME` | Send out of this interface (point-to-point links, tunnels; on Ethernet the destination must be on the link) | Interface down or missing: routed normally |
| `set vrf NAME` | Route the packet with the VRF's table | - |
| `set table N` | Route the packet with kernel table N (an extension for tables you fill yourself) | Table 255 and 1000001-1000255 are reserved |

A `permit` entry without a `set` clause counts the packets and routes them normally.

A route-map applied with `ip policy` may only contain these clauses (and `set ip
next-hop` with an address); `match community`, `set local-preference`, `call` and the
other BGP clauses are rejected. The other way round, a route-map used by BGP, a VRF import
or export map, or a `network` or `redistribute` statement must not contain policy routing
clauses: the configuration is rejected and names the clause.

### How it works

| Part | What |
|---|---|
| `table inet bgprouter_pbr` | One nftables table, replaced as a whole with one `nft -f` script on every change. A `prerouting` chain (`priority mangle`) jumps per interface and family to the route-map's chain; an `output` chain (`type route`) does the same for `ip local policy`. Each entry that forwards sets a value in bits 16-23 of the packet mark (`meta mark set meta mark and 0xff00ffff or 0xN0000`) and accepts. Other bits of the mark are kept. |
| ip rules | One rule per mark: `priority P fwmark 0xN0000/0xff0000 lookup T`. P starts at `ip policy rule-priority` (default 500) and each action takes two numbers. A default next hop has two rules: the traffic's own table with `suppress_prefixlength 0`, then the policy table. |
| Policy tables | 1000001-1000255 (1000000 + the mark): one default route, through the next hop or out of the interface. `set vrf` and `set table` look up the existing table. |

The script depends on the configuration only. Next hops, tracks and interfaces are checked
every 2 seconds and at once when a track object, an interface or an address changes (the
kernel drops the routes of an interface that goes down, however briefly); only the rules and routes change,
so the counters keep counting.

**VRFs.** A policy on an interface in a VRF matches what arrives there (the interface name
before the VRF device). Next hops are resolved in the interface's VRF, and a default next
hop falls back to the VRF's table. The rules must come before the VRFs' `l3mdev` rule at
priority 1000; the configuration is rejected when `rule-priority` plus two per action
would reach it and an interface with a policy is in a VRF. `set vrf` moves packets from the
global table into a VRF (or between VRFs).

**Flowtable.** Connections that leave through an interface with a policy are not offloaded,
because their replies must meet the policy, nor those that come in there when the policy
matches packet lengths or DSCP ([firewall-acceleration.md](firewall-acceleration.md#flowtable)).

**Limits.** At most 255 forwarding actions (entries times families and VRFs of the
interfaces that use them). `ip local policy` matches before the router's own routing
decision for sockets in the global table; sockets bound to a VRF device are routed by
their VRF first. Policy routing does not change the reverse path filter: with strict
`rp_filter`, replies that come back on an interface the main table does not route to the
source are dropped.

### Show commands

```
show ip policy          interfaces with a policy, then per entry: the action, its state
show ipv6 policy        (active, or why not: track down, next hop not connected) and the
                        packets and bytes it matched
show route-map [NAME]   adds "Policy routing matches: N packets, M bytes" to entries in use
```

The API is `GET /api/pbr`: the bindings, and per entry, family and VRF the action, state,
next hop, interface, table, mark and counters.

### Dataplanes

- **Kernel:** as above.
- **VPP:** an interface with `ip policy route-map` is put into kernel mode (`show dataplane`
  says `policy routing (ip policy route-map)`): VPP has no equivalent of the kernel's
  marks and rules, so the kernel forwards that port's traffic. `ip local policy` works
  unchanged, since the router's own traffic is routed by the kernel.

### Lab

`lab/routing.sh` checks static routes, tracking, local VRF leaking and policy routing
against a real kernel, with hosts and two gateways in network namespaces (39 checks, about
two minutes). Run it in your private Docker daemon after building the lab image:

```sh
docker run --rm --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/routing.sh
```

It covers: a tracked default route that fails over to a floating one and back, weighted
ECMP, `Null0` and `unreachable`, an IPv6 static route, `nexthop-vrf` both ways, leaking
between two VRFs while a third VRF with the same addresses stays isolated, PBR by source
(IPv4 and IPv6) with `verify-availability` following a track object, `ip local policy`,
`set vrf`, the counters, and that removing the policies removes the table, rules and
routes.

### Troubleshooting PBR

| Symptom | Check |
|---|---|
| `show ip policy` says `not directly connected: routed normally` | The next hop must be in a connected subnet of the table the interface is in. Use `set ip next-hop` with the neighbour's address, not a remote one |
| `track N down: routed normally` | `show track N`; every `verify-availability` next hop is down |
| The counters grow but packets still take the normal path | `ip rule` must list `fwmark 0x.../0xff0000` for the action (`ip rule; ip route show table 10000NN`). The `% ...` line of `show ip policy` names a kernel error. For an interface in a VRF, the rule priority must be below 1000 |
| The counters stay at 0 | The packets do not arrive on that interface, or are addressed to the router, or no access list entry permits them (a `deny` entry ends the route-map entry) |
| Replies are dropped | Strict reverse path filtering (`rp_filter=1`) on the return interface |
| `configuration rejected: ... is only supported for policy routing` | A route-map with `match ip address ACL` or a PBR `set` clause is also used by BGP; use separate route-maps |
