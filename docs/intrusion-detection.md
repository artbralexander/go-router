# Intrusion detection and prevention

The router can look for attacks in the traffic that it forwards, and drop what it finds. The
engine is [Suricata](https://suricata.io), a program of its own that the VM image contains.
bgprouter gives it the traffic and the signatures, writes its configuration, watches over it
and shows what it reports. The commands are those of Cisco's `utd` (Snort on IOS XE).

It is off by default, and **no signatures come with the router**: you name a file or a URL. Without
signatures the engine does not run.

Before you turn it on:

- **It needs memory**, 100 MB and about 7 MB for every 1000 signatures, so 350 to 500 MB with a large
  public rule set, and as much again while new ones are checked: see
  [memory](#memory). On a machine with 1 GB choose few signatures, or leave it.
- **It costs throughput**, because inspected connections are not offloaded and every packet
  is read: see [measurements](#measurements).
- **Most traffic is encrypted.** In TLS and QUIC the engine sees addresses, server names and
  certificates, not contents.
- It is one more protection and does not replace the firewall.

## Configuration

```
utd engine standard
 logging syslog
 threat-inspection
  threat protection
  policy balanced
  whitelist
  signature class policy-violation disable
  signature id 64497 alert
  signature update OPEN
   url https://rules.example.net/suricata-8/rules.tar.gz
   refresh 86400
  signature update LOCAL
   file /etc/bgprouter/local.rules
!
utd threat-inspection whitelist
 generator id 1 signature id 64499 comment our monitoring does this
!
utd
 engine standard
!
interface eth1
 utd enable
```

Three things must be there, and `show utd engine standard status` names the one that is missing:
`threat-inspection` under `utd engine standard`, `engine standard` under `utd`, and an
interface.

| Line | Default | |
|---|---|---|
| **`utd engine standard`** | | The engine |
| `logging syslog` | off | Alerts go to the router's log as warnings, and from there to syslog servers, [call-home](monitoring.md#alerts) and the [event manager](system.md#event-manager). At most 20 in 10 seconds; the number of the others is logged |
| `home-network PREFIX` | 10/8, 172.16/12, 192.168/16, fc00::/7 | `$HOME_NET` of the signatures: the networks to protect, a line for each. **With public IPv6 or IPv4 addresses inside, name them**: signatures against attacks from outside do not match otherwise |
| `memory-limit MB` | half of the machine's, at most 2048 | The engine is killed and started again when it needs more |
| `cpu-threads N` | half of the CPUs, 1 to 4 | Threads that inspect |
| **`threat-inspection`** | | |
| `threat detection\|protection` | `detection` | [What happens](#detection-and-protection) to a packet with a threat |
| `policy connectivity\|balanced\|security` | `balanced` | [Which signatures](#which-signatures-are-used) of the sets are used |
| `whitelist` | off | Leaves out the signatures of `utd threat-inspection whitelist` |
| `signature id SID alert\|drop\|disable` | | Another action for one signature, whatever the policy says. Also turns on one that the set has turned off |
| `signature generator-id GID id SID ...` | | The same for a generator other than 1 |
| `signature class NAME alert\|drop\|disable` | | For the signatures of a class (`classtype`) that the policy takes |
| **`signature update NAME`** | | A signature set: `url URL` or `file PATH`, up to 16 sets |
| **`utd`** | | |
| `engine standard` | | The interfaces use the engine |
| `fail close` (below `engine standard`) | fail open | [When the engine does not run](#when-the-engine-does-not-run) |
| `all-interfaces` | | Every interface is inspected |
| **`interface IF`**: `utd enable` | | The forwarded traffic of this interface, in both directions |

Lines may be changed at any time. New signatures go into the running engine; a change of anything else
starts it again, which takes as long as loading the signatures.

JSON: `utd` (`engine` with `threat_inspection`, `enable`, `fail_close`, `all_interfaces`,
`interfaces`, `whitelist`).

### Differences from IOS XE

- The engine is Suricata. Snort 2 and 3 rule sets do not work: most of their rules have keywords or a
  syntax that Suricata refuses. Use rules made for Suricata, such as ET Open.
- There is no container and no `virtual-service`, `VirtualPortGroup` or `app-hosting`.
- `signature update server cisco` does not exist; `signature update NAME` takes its place. `occur-at` is
  `refresh SECONDS`.
- `home-network`, `memory-limit`, `cpu-threads`, `signature id`, `signature class` are this router's.
- `logging host` is not there: `logging syslog` uses the router's `logging host`.
- Web filtering, TLS decryption and file inspection (`utd tls-decryption`, AMP) do not exist.

## Detection and protection

**Detection** gives the engine a copy of each packet. It can only report. Whatever happens to
the engine, the traffic neither waits nor stops. When the engine does not keep up, copies are lost
and counted.

**Protection** gives it the packet itself, and the packet goes on when the engine has read it. In
protection a signature drops

| Signature | Action |
|---|---|
| with `signature id` or `signature class` and an action | that |
| of the kind `drop` or `reject` in the set | drop (a `reject` is not answered) |
| with Snort's `policy balanced-ips drop` in its metadata | drop in this policy, otherwise alert |
| severity critical or major, unless the confidence is low | drop |
| all others, those that say nothing about their severity included | alert |

Signatures can be wrong. Run `detection` for some days, look at `show utd engine standard logging events`,
turn off what is no threat to you, and only then change to `protection`.

A dropped packet ends the connection only in so far as the rest of the connection is dropped as well.

## Which signatures are used

A set is a file of Suricata rules, or a `.tar.gz` whose `.rules` files are read. Of it the
policy takes:

| Policy | Signatures |
|---|---|
| `connectivity` | severity critical or major with high confidence |
| `balanced` | severity critical or major |
| `security` | all that the publisher has turned on |

The severity is `signature_severity` in the rule's metadata; without it, its `priority` or that of its class
(1 critical, 2 major, 3 minor). A rule that says nothing of the kind is taken by every policy:
your own rules need no metadata.

Some signatures only work together with others that set a mark (`flowbits`). Those are added, without alerts of
their own, and `show utd engine standard signature update status` counts them.

Never used are rules that run scripts (`lua`) or read or write files of the router (`filemd5`,
`dataset` with `load` or `save`, `filestore`, `iprep`).

### How a new set gets into use

1. It is read: at the time of `refresh` from the URL (default every 6 hours), or from the file when that has
   changed. The lines below `signature update` are those of every list that the router fetches: `refresh`,
   `max-size` (64 MB unless you say otherwise), `shrink-limit`, `authentication`, `trustpoint`, `vrf`, `source-interface`; see
   [address lists](firewall.md#address-lists-from-urls).
2. A document that is no rule set, or has much fewer rules than before (`shrink-limit`), is refused.
3. The engine checks all chosen signatures in a second process. Those that it refuses are left
   out. If it refuses more than 10 %, the whole set is refused.
4. The running engine reads them, and goes on inspecting meanwhile. Where the memory does not
   suffice for the old and new signatures at once, it is started again.

Whatever fails, **the signatures in use stay**, and `show utd engine standard status` says why under `Newer ones
are not used`. They are kept on disk (`/var/lib/bgprouter/utd`), and after a restart the engine
starts with them at once, without the network and without another check.

`utd signature update [NAME] [force]` reads the sets now.

## When the engine does not run

It does not run while it loads signatures (at a start of the router, or after a change that needs a
new start), after a crash, and when there is not enough memory. Detection does not affect the
traffic then. For protection you choose:

| | Engine not running, or its queue full |
|---|---|
| **fail open** (default, as on IOS XE) | Traffic passes without inspection |
| **`fail close`** | Traffic of the inspected interfaces is dropped: also after every start of the router until the signatures are loaded, and for as long as there are no signatures |

When you change from detection to protection, the engine starts with the signatures in use, of which none
drops, and takes the new ones when they have been checked. `show utd engine standard status` says
`reporting only` until then, usually for some seconds.

What the router does about a bad engine:

| It | The router |
|---|---|
| ends, crashes | starts it again after 2 seconds, then 4, 8 and so on up to 5 minutes. After 10 minutes of work the wait is short again |
| hangs | kills it: in protection when packets wait and none is taken for 6 seconds, in both modes when it does not answer for 3 minutes. Packets in the queue (4096 for each thread) wait until then, **in protection with fail open too** |
| uses more memory than `memory-limit` | kills it. The kernel does where control groups (version 2) are available, otherwise the router, which looks every second |
| does not end the loading of new signatures (rare) | starts it again with them after 30 seconds and five times what loading took at the start; the old ones are in use until then |
| does not keep up | says so (`overloaded`). What does not fit into its queue passes or is dropped, as in the table above |

The engine runs as a user without rights (965) that may only use the network administration
capability, which the kernel demands for its queues. It has a lower priority than the router for
the CPU, and is the first to go when the machine runs out of memory. It ends with the router.
No routing protocol and no other part of the router waits for it.

## Memory

Measured with Suricata 8.0.8 and the configuration that the router writes (64 bit, 2 threads, almost no
traffic; memory of the process without the program itself):

| Signatures | In use | Highest, while loading or checking | The router's estimate | Loading |
|---|---|---|---|---|
| 4 | 22 MB | | 100 MB | below 5 s |
| 30,000 simple ones (one word in an HTTP header) | 106 MB | | 305 MB | |
| 22,516: a public set of 47 MB, `policy connectivity` | 155 MB | 189 MB | 253 MB | 33 s |
| 35,781: the same, `policy balanced` | 257 MB | 292 MB | 344 MB | 61 s |
| 52,316: the same, `policy security` | 327 MB | 394 MB | 457 MB | 77 s |

Replacing the 35,781 signatures by the 52,316 in the running engine took it to 419 MB, and it then kept 385 MB.
The times are from a busy machine; loading takes one CPU. To this comes the state of the traffic (connections, streams that are
put together), for which the engine gets a quarter of `memory-limit`, 64 to 1024 MB, that it only uses as needed.
So a limit of 512 MB has room for about 40,000 signatures. The automatic limit of a machine with 1 GB
is that, but 1 GB is not enough to check so many beside the running engine: choose some thousand there.
The router itself needs memory for some seconds when it reads a set, more than twice the size of the document.

The router estimates the need of the chosen signatures before it uses them, and
`show utd engine standard status` shows the estimate beside what is used. If they and the quarter for the traffic need more than `memory-limit`, or
they more than is free, they are not used, with a warning that says what to do; the router does not
try it out. A check of new signatures runs beside the engine and needs as much again for its duration. Where
that is not free, the signatures in use stay; `utd signature update force` then stops the engine for the check.

The estimate is for the signatures. When the tables for the traffic are full, the engine inspects less and does not grow.

Ways to need less: `policy connectivity`, `signature class NAME disable`, a smaller set.

## Events

The last 1000 alerts are kept in memory. The same signature between the same hosts within a
minute is one entry with a count.

```
router# show utd engine standard logging events
2026-01-02 10:11:12 drop  [1:64496:2] EXAMPLE request for a known bad page (3 times until 10:11:20)
    priority 1, class A Network Trojan was detected, tcp http 192.0.2.10:50112 -> 198.51.100.80:80
```

An event has addresses, ports and the signature. Packet contents, names of web pages, users and files are not
stored, and the engine writes nothing to disk. Addresses are personal data too: think of that
when you send alerts elsewhere.

## Together with other features

- **Firewall and zones:** only what they let through is inspected. The router's own traffic is not, nor is
  traffic that is bridged within a VLAN.
- **NAT:** the engine sees the inside addresses in both directions, also with `ip nat outside source` the local ones.
- **VRFs:** interfaces in VRFs are inspected. The engine does not know VRFs: connections with the same addresses
  and ports in two VRFs are one to it, and events do not name the VRF.
- **Flowtable** ([firewall-acceleration.md](firewall-acceleration.md)): inspected interfaces are kept out of it, with the reason in
  `show firewall acceleration`. XDP access lists stay, since they only drop.
- **Application recognition, QoS, policy routing, flow export** work as without it.
- **IPsec, WireGuard, GRE:** packets are inspected in clear when they go in or come out of a tunnel
  interface with `utd enable`. On the uplink only the outer packets are seen.
- **VPP** ([vpp.md](vpp.md)): an inspected port is forwarded by the kernel; with `all-interfaces` every port is.
- **HA pairs** ([ha.md](ha.md)): the `firewall` section has the `utd` lines; files of signatures are not copied. Connections that
  another router began are inspected from where they are.
- **`reload live`**: the engine starts again.

## Show commands

| Command | |
|---|---|
| `show utd engine standard status` | Whether traffic is inspected, why not, engine, memory, signatures in use |
| `show utd engine standard config` | The configuration with its defaults |
| `show utd engine standard statistics` | Traffic, what the engine missed, alerts, counters of the engine |
| `show utd engine standard logging events [N]` | The last alerts |
| `show utd engine standard signatures [id SID \| class NAME \| contains WORD]` | Signatures in use with their action; `mark` is one that only helps others |
| `show utd engine standard signature update status` | Each set: last success, errors, signatures chosen |
| `clear utd engine standard logging events`, `clear utd engine standard statistics` | |
| `utd signature update [NAME] [force]` | Read the sets now |

API: `GET /api/utd`, `/api/utd/events`, `/api/utd/signatures`, `POST /api/utd/clear`, `/api/utd/update`. Metrics: `bgprouter_utd_*`
([monitoring.md](monitoring.md)).

"Not read although it ran" is a lower bound: the kernel counts a large segment once, and the engine the packets
it is cut into.

## Measurements

`bash lab/utd/verify.sh bench` with Suricata 8.0.8: `iperf3` and 2000 pings between two network
namespaces through the router, over veth pairs, in a virtual machine with 8 CPUs (Intel Xeon of 2016,
2.3 GHz) that other jobs used as well, `cpu-threads 2`. One run each: take them as orders of magnitude.
Without a network card the figures without inspection are far above what hardware reaches.

| | One TCP connection | Eight, same two hosts | Ping average / longest |
|---|---|---|---|
| Not inspected, flowtable | 15.7 Gbit/s | 59.8 Gbit/s | 0.02 / 0.1 ms |
| Not inspected, no flowtable | 12.7 Gbit/s | 54.6 Gbit/s | 0.03 / 0.2 ms |
| Detection, 4 signatures | 6.2 Gbit/s | 17.9 Gbit/s | 0.04 / 0.1 ms |
| Detection, 30,000 simple HTTP signatures | 11.2 Gbit/s | 15.3 Gbit/s | 0.04 / 0.2 ms |
| **Protection, 4 signatures** | **456 Mbit/s** | **435 Mbit/s** | 0.21 / 1.8 ms |
| **Protection, 30,000 simple HTTP signatures** | 295 Mbit/s | 426 Mbit/s | 0.20 / 13 ms |

- **Protection is good for some hundred Mbit/s for each pair of hosts** on such a CPU: two hosts always share
  one queue and so one thread, which is why eight connections are not faster than one. Different
  hosts are spread over the threads. Measure your own router before you put a fast line behind it.
- **Detection never holds a packet back, but it is not free**: the kernel copies each packet, on the CPU
  that forwards it, and the connection is not offloaded. In this test that halved the throughput of one connection and
  took more from eight, still far above what protection reaches. The engine read 1 to 3 Gbit/s
  of it; the rest was not looked at, which `show utd engine standard statistics` says (`Not read although it ran`).

## How it works

- **`table inet bgprouter_utd`**: one chain in the forward hook at priority `filter + 8`: after the
  firewall (0) and application recognition (+6), before connections are offered to the flowtable (+10).
  There a packet passes once, whichever of its interfaces are inspected, and NAT is undone in both
  directions. Protection is `queue num 4200-...` with one queue for each thread; the kernel
  chooses it by a hash of the two addresses that is the same for both directions, so a
  connection stays with one thread. `bypass` and the engine's `fail-open` are fail open. Detection is `log group 4200`: nfnetlink_log
  copies packets and drops copies that do not fit.
- **The engine is ready** when the kernel lists its queues (`/proc/net/netfilter/nfnetlink_queue`, `nfnetlink_log`): it
  binds them after loading. The same table shows that it hangs: packets wait and the sequence number stands still.
- **`utd.go`** is the runtime: one step a second that never waits, with jobs beside it. `utd_os.go` and `utd_linux.go` start the process (user,
  capability, control group, death with the router); the tests put another system in their place (`utdOS`) and run the
  failures in simulated time. `utd_rules.go` reads and chooses rules, `utd_engine.go` writes the configuration and reads what the
  engine says. Everything that comes from it is outside data: it reads packets of strangers. The parsers are in
  `wireParsers`.
- **The image** gets the program and its libraries from Alpine's package, without the package, which needs Python
  ([vm/suricata.sh](../vm/suricata.sh)).

The lab is `bash lab/utd/verify.sh` (`bash lab/test.sh containers:utd`): the real engine with five harmless signatures, both modes, an
engine that is killed, stopped or out of memory, fail close, broken signatures, offloaded connections, a VRF, a crash of the router.
`bash lab/utd/verify.sh bench` measures.
