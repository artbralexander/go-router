# Precision time (PTP)

PTP (IEEE 1588-2019, version 2.1) carries time over the local network far more exactly than
NTP: the messages are stamped when they pass the network card or the kernel's driver, not when
a program reads them. bgprouter can be

- an **ordinary clock**, with one port that is slave or master, and
- a **boundary clock**, which is the slave of a better clock on one port and the master of
  others on the rest.

It is off by default. PTP can run without touching the router's clock: only
[`clock protocol ptp`](#who-sets-the-system-clock) lets it set the system clock.

- [Configuration](#configuration)
- [Which clock is followed](#which-clock-is-followed)
- [How exact it is](#how-exact-it-is)
- [Who sets the system clock](#who-sets-the-system-clock)
- [A master that is wrong](#a-master-that-is-wrong)
- [What a step of the clock does to the router](#what-a-step-of-the-clock-does-to-the-router)
- [G.8275.1](#g82751)
- [Firewall, VRFs and VPP](#firewall-vrfs-and-vpp)
- [Show commands](#show-commands)
- [Troubleshooting](#troubleshooting)
- [What is left out](#what-is-left-out)
- [Internals](#internals)

## Configuration

A slave that sets the router's clock from a grandmaster on the LAN of `eth1`:

```
clock protocol ptp
ptp clock ordinary domain 0
 clock-port UPLINK slave
  transport ipv4 multicast interface eth1
```

A boundary clock between a grandmaster and two networks:

```
clock protocol ptp
ptp clock boundary domain 0
 priority1 100
 clock-port UPLINK slave
  transport ipv4 unicast interface Loopback0
  clock source 192.0.2.10 1
  clock source 192.0.2.11
 clock-port LAN master
  transport ipv4 multicast interface eth2
 clock-port PLANT
  transport ethernet multicast interface eth3
  delay-mechanism p2p
```

The clock (`ptp clock {ordinary | boundary} domain <0-127>`; there is one):

| Command | Default | Meaning |
|---|---|---|
| `priority1 <0-255>`, `priority2 <0-255>` | 128 | Preference of this clock in the election, before and after its quality. Lower wins |
| `local-priority <1-255>` | 128 | The same for G.8275.1, not told to others |
| `utc-offset <0-255>` | 37 | Seconds that PTP time (TAI) is ahead of UTC while no master tells. It was 37 when this was written, and changes only with a leap second |
| `time-properties persist <1-1000000>` | 300 | Seconds that the time counts as good after the last master is gone |
| `clock-port NAME [master \| slave] [profile g8275.1] [local-priority <1-255>]` | | A port. Without `master` or `slave` the election decides |

The port:

| Command | Default | Meaning |
|---|---|---|
| `transport {ipv4 \| ipv6} {multicast \| unicast} interface IF` | | UDP ports 319 and 320. Multicast goes to 224.0.1.129 or ff0e::181 and stays on the link. Unicast goes to the addresses below; its interface may be a loopback, whose address is the source |
| `transport ethernet multicast interface IF` | | Ethernet frames, type 0x88F7 |
| `clock source ADDRESS [<0-2>]` | priority 0 | A master that this port listens to (unicast). The one with the highest priority is used while it can be heard |
| `clock destination ADDRESS` | | A slave that this port sends to (unicast) |
| `delay-mechanism {e2e \| p2p}` | `e2e` | Measure the delay to the master, or to the neighbor on the cable. Both ends must have the same |
| `delay-asymmetry NS` | 0 | Nanoseconds that the way from the master takes longer than the mean of both ways. PTP cannot measure this |
| `sync interval <-7-1>` | 0 | Seconds between Sync messages as a power of two: -3 is eight a second |
| `announce interval <-3-3>` | 1 | The same for Announce |
| `announce timeout <2-10>` | 3 | Announce intervals without a message until a master is gone |
| `delay-req interval <-7-3>` | 0 | The same for delay requests. A slave follows the master's value when that is slower |
| `time-stamping software` | the card, if it can | Do not use the time stamps of the network card |

A port that cannot run (no `transport`, unicast without addresses, an interface that is a
layer 2 port, a second port of an ordinary clock) stays `Disabled`, and
`show ptp clock running` says why. Nothing else is affected. `no` in front of each line removes
it. A change of priorities, intervals or addresses keeps the ports and the clock as they are;
other changes open the ports anew, and the clock goes on from where it was.

**What is Cisco's and what is ours.** The commands are those of IOS XE. Not there, or
different there: `transport ipv6`, `transport ipv4 multicast` without
`multicast-negotiation`, `delay-mechanism`, `time-stamping`, ranges for intervals that start
below zero, `clock protocol ptp` (NX-OS has it with a `vdc`), `ptp clock step` and
`show ptp port counters`. IOS XE's `clock source` and `clock destination` ask the master for
each kind of message (unicast negotiation); here the addresses are fixed on both sides.

## Which clock is followed

The best master clock algorithm of the standard: every port that may be a master announces the
grandmaster it follows, and everybody compares, in this order, `priority1`, the class,
accuracy and variance of the clock, `priority2` and its identity. The same grandmaster over
several ways is taken over the shortest one; a loop is broken by a `Passive` port.

A clock counts when two of its Announce messages have been heard within four intervals, and it
is gone after `announce timeout` intervals without one. A port keeps at most five masters; a
sixth replaces the worst one that is not in use.

bgprouter itself always announces class 248: *nobody has set this clock from a real source*. It
does not claim more, even when NTP keeps its clock right, because it cannot know what other
clocks would conclude from that. A boundary clock that follows a master announces that
master's grandmaster and quality, once its own clock is aligned.

**One-step and two-step.** Sync messages are received in both forms. They are sent in two steps
(Sync, then Follow_Up with the exact time), which every slave understands.

## How exact it is

What decides is where the packets are stamped:

| Time stamps | Error to expect | Where |
|---|---|---|
| Hardware | below 1 microsecond over a cable or switches with PTP support | The network card has a clock (`/dev/ptpN`) and stamps PTP packets: many server and industrial cards do, few home router ports |
| Software | 10 to 100 microseconds on a quiet LAN, up to a millisecond on a loaded router | Taken in the kernel's driver, both ways |
| Software, sent packets stamped in the queue | somewhat worse, and off by the time in the driver | Drivers that do not stamp what they send |

These are estimates to plan with, not promises: a switch without PTP support adds its queues to
every row, and a way that is slower in one direction adds half of the difference
(`delay-asymmetry`). NTP over the same LAN reaches some 100 microseconds to a few milliseconds.

A clock without its master runs on at the mean frequency of the last minutes (five with software
time stamps, half a minute with hardware). It knows that mean three minutes after the first
synchronisation (hardware: after a little more than half a minute); a clock that loses its master
earlier runs at the frequency of the moment, which with noisy software time stamps can be wrong by
some 50 microseconds per second.

bgprouter uses the card when it can, and falls back by itself: when the card gives no stamps for
sent packets, or for 16 received event messages in a row, to the kernel, and when the kernel gives none
for sent packets, to the queue. The card is tried again when the interface comes back or the port changes. `show ptp clock running` shows under
`Time stamps` which are in use, and why the card's are not.

With hardware time stamps, the card's own clock follows the master (or, on a master, the
system clock), and with `clock protocol ptp` the system clock follows the card's. The card's
clock runs on PTP time, which is 37 seconds ahead of UTC.

## Who sets the system clock

There is one owner at a time:

| Configuration | The system clock |
|---|---|
| `clock protocol ntp`, or nothing | NTP sets it, if it is configured. PTP measures: a slave shows its offset, in state `MEASURING`, and `show ptp clock running` says that the clock is not changed. A master gives out the system clock's time |
| `clock protocol ptp`, and a master is followed | PTP sets it. NTP goes on measuring, but changes nothing |
| `clock protocol ptp`, and there has been no master for the `persist` time | NTP takes over again |

**Taking over.** If the clock is not synchronised, PTP takes it at once and steps it. If NTP
keeps it synchronised, PTP takes it when the master has been within 128 ms of it for 30
seconds, and never steps it: a master with another opinion than NTP is not followed.

**When the master is gone** the clock runs on at the frequency that was found
(`HOLDOVER`). After `time-properties persist` the clock is given back, and NTP goes on
with its next answer.

**Both at once is a good idea.** While PTP sets the clock, `show ntp status` says
`the time of the NTP servers is not that of PTP` when they are further apart than they
should be, and a line is logged: an independent witness against a grandmaster that is wrong.

**The NTP server** (`ntp access-group serve-only`) gives out PTP's time while PTP sets the
clock: with stratum 1 and the reference `PTP` when the grandmaster has a primary source, such as
GPS (class 6 or 7), otherwise only with `ntp master`, at that stratum. In holdover the error it
announces grows.

`clock set` is refused while PTP sets the clock.

## A master that is wrong

PTP has no authentication here (see [below](#what-is-left-out)): whoever is on the link can be a
master. So the time of a router that was right once cannot be taken away by a message:

- The clock is stepped **once**, when it begins to follow. After that it is only ever slewed, by
  at most 500 ppm (0.5 ms a second).
- A master that is suddenly, or from its beginning, **more than 128 ms away** is not followed.
  The clock goes on by itself (`HOLDOVER`), `show ptp clock running` says how far the master
  is off, and a line is logged. This holds in both directions, and for another master that wins
  the election with another time.
- If the master is right and the router is wrong, the operator says so: `ptp clock step`
  (privileged exec) accepts the master's time once, within the next minute.
- A master whose time is before 2026 has not been set, and is not followed. bgprouter as a master
  says nothing on a port until the clock of its network card has the time.
- Single outliers are dropped.

There is one exception. A clock that has only followed grandmasters of class 248 or higher,
which say themselves that nobody has set them, was not right yet: when a network of boundary
clocks starts, everybody is such a master for a moment. Such a clock may be stepped again by
another grandmaster, if that one has a real source (class below 248), or within five minutes of
the first time. This does not apply to a clock that NTP had synchronised.

**Against strangers**, use `clock-port NAME master` toward networks that should only receive
time: such a port ignores all Announce messages. With unicast, only the configured addresses are
heard. An access list on the interface can limit UDP ports 319 and 320. Answers to delay
requests are limited to 2048 a second and port.

## What a step of the clock does to the router

A step (PTP's first one, `ptp clock step`, NTP's, or `clock set`) changes the time of day,
not the passing of time. All protocol timers count the latter:

| Not affected | Why |
|---|---|
| BGP, BFD, OSPF, IS-IS, LDP, PIM and VRRP sessions, IKE and IPsec SAs, NAT and NAT64 bindings, CLI idle timeouts | Their timers use the monotonic clock. IPsec SAs have no lifetime in the kernel; IKE renews them |

| Affected, because it is about the time of day | What to expect |
|---|---|
| **Key chains** ([configuration.md](configuration.md#key-chains-and-ospf-hmac-sha-authentication)) | `accept-lifetime` and `send-lifetime` are times of day. After a step, the key that is valid *at the new time* is used at once. If the neighbor still has the old time and the two keys are not both accepted, the adjacency ends. Let the lifetimes of successive keys overlap by more than the clocks can differ, and give the last key `infinite` |
| Certificates (IPsec, web UI, TLS syslog, ACME) | Validity is checked when a connection is made: running ones stay. With a clock far in the past or future, new ones fail |
| DNSSEC, TSIG | Signatures have validity times: a clock that is hours off makes `SERVFAIL` |
| Connection tracking synchronisation, RADIUS change of authorization | Messages with a time stamp outside their window are refused until both clocks agree |
| Logs, history graphs, `kron`, time ranges, scheduled `reload` | They show, or happen at, the new time. History keeps its order when the clock goes back |
| Graceful restart markers | A step while the router restarts can end the restart early or late |

A router without a battery-backed clock starts in the past: configure a source of time that
does not depend on a certificate or a key chain that needs the time first.

## G.8275.1

`profile g8275.1` on a port is the ITU-T telecom profile for phase and time with support from
every switch: Ethernet only, sent to the address that no bridge passes on, 16 Sync and delay
requests and 8 Announce messages a second, and the profile's own election (no `priority1`;
`local-priority` of the port decides between equally good masters). It needs a domain from 24
to 43, and all ports of a clock have the same profile: the first one decides, and a port with the other profile stays idle with that reason.

```
ptp clock boundary domain 24
 clock-port UP profile g8275.1 local-priority 10
  transport ethernet multicast interface eth1
 clock-port DOWN master profile g8275.1
  transport ethernet multicast interface eth2
```

This speaks the profile. It makes no router a telecom clock: the limits of G.8273.2 need
hardware time stamps, a frequency from the line (SyncE), which is not there, and a measurement
of the device. In holdover it announces class 165.

## Firewall, VRFs and VPP

- With `input-policy drop` or a WAN zone, the ports that the configuration needs are opened:
  UDP 319 and 320 on the interfaces of multicast ports, and from the configured addresses for
  unicast. Ethernet frames do not pass the firewall.
- A port is in the VRF of its interface. There is one clock for all of them.
- With `dataplane vpp`, PTP over UDP runs over the kernel's copy of the port, to which VPP
  hands the messages. They are stamped in software after they passed VPP, so the time is worse
  than the table above says, and depends on the load. A port with `transport ethernet` is
  forwarded by the kernel (`PTP over Ethernet` in `show dataplane`), because VPP does not hand over
  these frames; there the time stamps are the kernel's.
- One interface can be used by one clock port. A bridge has no hardware time stamps: its frames
  are stamped in software.

## Show commands

| Command | Shows |
|---|---|
| `show ptp clock running [domain N]` | State of the clock, who sets the system clock, ports with their role, state and time stamps, peers, and each clock that PTP reads or sets |
| `show ptp clock dataset default` | This clock: identity, priorities, class |
| `show ptp clock dataset current` | Steps to the grandmaster, offset, mean path delay |
| `show ptp clock dataset parent` | The master and the grandmaster |
| `show ptp clock dataset time-properties` | UTC offset, leap seconds, source of the time |
| `show ptp port dataset port` | Each port with its settings |
| `show ptp port dataset foreign-master` | The masters each port hears; `*` is the one that is followed |
| `show ptp port counters` | Messages by type, ignored, malformed, refused and without a time stamp |
| `ptp clock step` | Accepts the time of a master that is refused, once |

States of the clock: `FREERUN` (no master), `MEASURING` (a master, but the clock is not PTP's),
`ACQUIRING` (finding the frequency), `FREQ_LOCKED`, `PHASE_ALIGNED` (it has the master's time),
`HOLDOVER` (it had it, and runs on). The API is `GET /api/ptp` and, on the local socket,
`POST /api/ptp/step`.

## Troubleshooting

| Symptom | Reason and remedy |
|---|---|
| `System clock: ... "clock protocol ptp" is not configured` | PTP only measures. Configure it if PTP should set the clock |
| The port is `Listening` or the clock is its own master | No Announce arrives: compare the domain, the transport and the profile. `show ptp port counters` shows what does arrive; an access list or a switch with IGMP snooping and no querier can drop the multicast |
| A master is in `foreign-master`, but `Qualified` is false | Only one Announce was heard. Its interval is longer than this port's `announce interval`, or messages are lost |
| The port stays `Uncalibrated` | Offsets are measured, but the clock is not aligned. In state `MEASURING` see the first row. Otherwise the delay is missing: the two ends have different `delay-mechanism`, or delay requests are not answered |
| `the master is ... away from this clock` | See [above](#a-master-that-is-wrong). Find out who is right (`show ntp associations` is a second opinion), then `ptp clock step` |
| An offset of exactly 37 s between this router and another device | One of them treats PTP time as UTC. Masters with the flag `PTP timescale` give TAI; `show ptp clock dataset time-properties` shows what is assumed. A router that has followed a master without the flag keeps giving out that time, without the flag, until it follows another master or `no ptp clock` is applied by itself |
| `several neighbors answer` | `delay-mechanism p2p` measures one cable. A switch without peer delay support is in between: use `e2e` |
| `Operation not permitted` under `CLOCKS` | The router may not set the clock: it runs in a container without `CAP_SYS_TIME`. There the clock belongs to the host |
| The clocks differ by a constant that PTP does not show | The two ways take different times: measure it once and set `delay-asymmetry` |

## What is left out

| Left out | Why |
|---|---|
| G.8275.2 and unicast negotiation | It needs the signalling of grants with durations for each slave. Unicast with fixed addresses covers small networks. A master that only talks to slaves that ask (linuxptp in unicast mode, most telecom grandmasters) does not work with `clock source` |
| 802.1AS (gPTP) | It is a protocol of its own for bridges with time-aware ports: every hop must measure its neighbor in hardware and forward corrections. A Linux bridge or VPP cannot do that. `delay-mechanism p2p` over Ethernet is not 802.1AS and does not claim to be |
| Transparent clocks | They change each PTP packet by the time it spent in the device, while it is being sent. That needs hardware; a boundary clock is the answer of a router |
| Authentication (the AUTHENTICATION TLV of 1588-2019) | No common implementation to test against. See [above](#a-master-that-is-wrong) for what limits the damage |
| Management messages (`pmc`) | Use the CLI or the API. They are ignored |
| SyncE, `hybrid` clocks, 1PPS and ToD inputs | They need hardware with these inputs; a clock with a source of its own (class 6) is therefore not possible |
| Several clocks (domains) at once | One router has one time |
| One-step sending | Few cards can do it, and nobody needs it: two-step is understood by everybody |

## Internals

- [ptp_msg.go](../ptp_msg.go): the codec. [ptp.go](../ptp.go): the engine (election, port
  states, delays, time properties) without I/O, driven by `input`, `sent` and `tick`.
  [ptp_servo.go](../ptp_servo.go): what a clock does with the offsets.
- [sysclock.go](../sysclock.go): the owner of the system clock. Everything that sets the clock
  goes through it. Lock order: PTP's engine, NTP's engine, the clock.
- [ptp_run.go](../ptp_run.go): ports, clocks and the fallbacks of time stamps, over `ptpOS`;
  [ptp_linux.go](../ptp_linux.go): sockets with `SO_TIMESTAMPING`, the interface's time stamp
  setting (put back when the port closes), `/dev/ptpN`.
- [ptp_config.go](../ptp_config.go), [ios_ptp.go](../ios_ptp.go), [ptp_unit.go](../ptp_unit.go),
  [cli_ptp.go](../cli_ptp.go): model and plan, grammar, unit and API, show commands.
- **Two time scales.** PTP time is TAI, the system clock has UTC. The offset is added where the
  system clock is read (`ptpTimebase.UTC`). linuxptp's software mode announces UTC without the
  flag for the PTP time scale: for such a master the offset is 0.
- **Tests.** `ptp_sim_test.go` runs networks of clocks with drift, jitter, asymmetry, loss,
  masters that jump, go back or disagree, and rings of boundary clocks, in simulated time.
  `ptp_test.go` has the configuration, the runner with fake sockets and clocks, and the
  ownership rules. Labs: `lab/ptp/verify.sh` (linuxptp, all transports; it cannot set a clock)
  and `lab/ptp/vm.sh` (two virtual machines, whose clocks are set).
