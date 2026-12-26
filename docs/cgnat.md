# Carrier-grade NAT

Many subscribers behind few public addresses, shared fairly, with a log that tells later who
used an address and port at a time. It is for access providers, campus and guest networks,
and anyone who must answer such questions. A home router does not need it: `ip nat inside
source list 1 interface eth0 overload` ([nat.md](nat.md)) is simpler and does the same job.

Everything here is off by default. A configuration without these lines is translated as
before.

- [Which kind to use](#which-kind-to-use)
- [Port blocks](#port-blocks), [deterministic NAT](#deterministic-nat)
- [Limits](#limits), [endpoint-independent mapping](#endpoint-independent-mapping), [the log](#the-log)
- [Who had this address and port?](#who-had-this-address-and-port)
- [Planning](#planning), [together with other features](#together-with-other-features)
- [What Linux cannot do](#what-linux-cannot-do), [troubleshooting](#troubleshooting)
- [How it works](#how-it-works), [measurements](#measurements), [lab](#lab)

## Which kind to use

| | Port blocks (`ip nat settings pap ... bpa`) | Deterministic (`ip nat inside source deterministic`) |
|---|---|---|
| A subscriber's ports | blocks given when needed, taken back when idle | computed from its address, always the same |
| Public addresses | shared by the subscribers that are active | enough for every possible subscriber |
| Log | one line when a block is given, one when it is released | none needed |
| First packet of a subscriber | dropped, then sent again by the host | translated |
| A busy subscriber | gets more blocks, up to `max-sets` | has its fixed number of ports |
| Two routers (HA) | each gives out its own blocks | both compute the same: recommended |

A third kind, `ip nat settings pap` without `bpa`, only pairs: each subscriber keeps one
address and may use all its ports. Without blocks the log has a line per connection.

## Port blocks

```
access-list 5 permit 100.64.0.0 0.0.63.255
ip nat pool SUBS 203.0.113.64 203.0.113.127 prefix-length 24
ip nat inside source list 5 pool SUBS overload
!
ip nat settings mode cgn
ip nat settings pap limit 120 bpa set-size 512 max-sets 4
ip nat log translations syslog
!
interface eth1
 ip nat inside
interface eth0
 ip nat outside
```

The statement is the ordinary one. The two `ip nat settings` lines change how **every**
statement of the form `ip nat inside source list|route-map NAME pool POOL [vrf V] overload`
translates. Statements with `interface`, pools without `overload`, static translations and
`nat source rule` stay as they are, and win where both match.

| Command | Meaning | Default |
|---|---|---|
| `ip nat settings mode cgn` | Carrier-grade mode. Without it `pap` waits. | off |
| `ip nat settings pap` | Paired address pooling: all connections of a subscriber leave from one address | off |
| `limit 30\|60\|120\|250\|500\|1000` | Subscribers that share one address | 120 |
| `bpa` | Bulk port allocation: port blocks | off: pairing only |
| `set-size 64\|128\|256\|512\|1024\|2048` | Ports in a block | 512 |
| `step-size 1` | Accepted, and the only step there is ([why](#what-linux-cannot-do)) | 1 |
| `max-sets N` (1-64), `single-set` | Blocks one subscriber may have at a time. `single-set` is `max-sets 1`. bgprouter's own. | 4 |

- A new subscriber gets the address with the fewest subscribers, or the one it had last time.
- When three quarters of a block's ports are in use, the subscriber gets another block **of
  the same address**. Running connections stay on the old one.
- TCP, UDP and ICMP count separately: a block of 512 gives 512 TCP ports, 512 UDP ports and
  512 ICMP identifiers. Two connections to different servers may share a port.
- A block without connections is released after 330 seconds.
- Ports below 1024 are never given out. Neither is a block that has the port of a static
  translation, nor an address that a one-to-one translation uses.
- **The first packet of a subscriber that has no block is dropped**; within 50 ms the block is
  there. TCP sends the packet again after a second, and DNS clients do too. A `ping` loses
  one. It happens again only when the subscriber was silent for 330 seconds.
- A static translation's port range or the pool can be changed at any time: subscribers keep
  what still fits. With another `set-size` all get new blocks, and the ports of running
  connections are kept from other subscribers until they end.

## Deterministic NAT

```
ip nat pool DET 203.0.113.64 203.0.113.127 prefix-length 24
ip nat inside source deterministic 100.64.0.0/20 pool DET
```

4096 hosts on 64 addresses: 64 hosts on each, with 1008 ports for each host. The first 64
hosts share the first address, the next 64 the second (RFC 7422, sequential). So 100.64.1.7,
host 263, has 203.0.113.68 and ports 8080-9087:

```
address = pool[263 / 64] = pool[4]
first   = 1024 + (263 mod 64) * 1008 = 8080
```

- The prefix is /16 to /32. Use several statements, each with its own pool, for more.
- `set-size N` (64 and up) fixes the ports per host. The rest stays unused, for a later change
  of the ratio. Without it each host gets as many as fit.
- The mapping depends on the prefix, the pool's addresses and `set-size` only. **Keep a record
  of when these lines changed**: with it the mapping of any day can be computed, and the
  configuration archive ([config-management.md](config-management.md)) has it.
- A pool belongs to one statement. Static translations may use its addresses for ports below
  1024 only.
- `mode cgn` is not needed. `vrf NAME` goes after the pool.

## Limits

```
ip nat translation max-entries all-host 1000
ip nat translation max-entries host 100.64.0.9 5000
ip nat translation max-entries all-vrf 200000
ip nat translation max-entries vrf red 500000
```

Concurrent translations of each inside host, of one host, of each VRF and of one VRF; the
specific line wins. They apply to all source NAT of the router, also to ordinary `overload`
statements, and in each VRF a host counts for itself. A new connection above the limit is
dropped; running ones are not touched.

- Host limits are exact: the kernel counts. The limits of VRFs are watched by the router,
  and a burst of new connections can pass them by what arrives within a few milliseconds.
- With port blocks a subscriber is limited by its blocks already. `all-host` is still useful
  against floods to many servers, where many connections share a port.
- `ip nat translation max-entries N` without a word is the size of the whole connection table
  ([nat.md](nat.md#connection-tracking-settings)). Set it: at least subscribers times the
  connections you expect of each.

## Endpoint-independent mapping

```
no ip nat settings support mapping outside
```

By default a mapping depends on the outside host: the same inside port may get another outside
port toward another server, and only the server that was contacted can answer. Games, voice
and other peer-to-peer programs work better with endpoint-independent mapping and filtering
(RFC 4787 EIM and EIF, "full cone"):

- a TCP or UDP port of an inside host has **the same outside port toward everyone**, and
- **anyone may send to that port** while the mapping lives: 300 seconds after the last packet
  from the inside.

The firewall still decides about packets from the outside. With a WAN zone or
`forward-policy drop` they are dropped, unless a rule accepts them; that is the safe default,
and mapping without filtering is useful on its own.

With `ip nat hairpin` two subscribers reach each other by their outside addresses.

Limits:

- **No flowtable:** translated connections take the normal path with this option, because the
  packets of a connection keep its mapping alive ([firewall-acceleration.md](firewall-acceleration.md#flowtable)).
- **Endpoint-independent filtering works for the global table only**, not for statements with
  `vrf`. Mapping works in VRFs too.
- The kernel chooses the outside port. When it reuses a port for another inside port of the
  same subscriber (it may, toward another server), the first one keeps the mapping, and the
  other's connections work, but nobody else can reach it. `show ip nat cgn` counts them. It
  is rare as long as blocks are not nearly full: use a `set-size` with room.

## The log

```
ip nat log translations syslog
ip nat log translations flow-export ipfix udp destination 192.0.2.50 4739 vrf MGMT source eth3
```

`syslog` writes log lines, which `logging host` sends on ([system.md](system.md)):

```
cgnat: port block allocated inside=100.64.0.9 global=203.0.113.70 ports=2048-2559 pool=SUBS
cgnat: port block released inside=100.64.0.9 global=203.0.113.70 ports=2048-2559 pool=SUBS
```

- With port blocks these two lines are all that is needed for a block.
- Translations that no block covers (pairing without `bpa`, `interface ... overload`, static
  ones) have one line each when they begin and end: `nat: translation created` and
  `nat: translation deleted`, with protocol, inside, global and outside address and port. That
  is much to store: 10000 subscribers make some hundred million connections a day.
- Deterministic translations are not logged.
- Running out of addresses or ports is a warning in the log, also without this command.

`flow-export v9|ipfix` sends the same events as NetFlow v9 or IPFIX records with the
information elements and event numbers of RFC 8158: port block allocation and
de-allocation (natEvent 16, 17), address binding (14, 15), sessions (4, 5), addresses exhausted
(3), ports exhausted (12) and quota exceeded (13). `ingressVRFID` is the VRF's table number, 0
for the global table; the observation domain is 2. Several collectors may be given.

UDP can lose records. Send them to a collector near the router, or use syslog over TCP or TLS.
The router holds 65536 records when a collector is slow; what it drops is counted in
`show ip nat cgn`.

A log of who used what is personal data. Keep it as long as you must and no longer; with
deterministic NAT there is none.

## Who had this address and port?

Now:

```
show ip nat port-blocks global 203.0.113.70 port 2100
show ip nat port-blocks inside 100.64.0.9
show ip nat port-blocks [vrf NAME]
```

```
Inside local  VRF  Inside global  Ports         Pool  Connections  Ports used  Since
100.64.0.9    -    203.0.113.70   2048-2559 *   SUBS  31           24          2026-01-02 03:04:05
```

Both forms work for deterministic statements as well, where the answer holds for all times. The
list without an address leaves deterministic hosts out. The star marks the block that new
connections use.

Earlier: search the log for the last `port block allocated` line before that time with the
address and a range that has the port. The address and time alone are not enough, which is why
servers must log the source **port** (RFC 6302).

`show ip nat cgn` has the pools, blocks in use, limits, drops and the state of the log.

## Planning

- **Ports.** 64512 ports of an address, divided by `set-size`, are its blocks: 126 of 512.
  With `limit 120` nearly all are given at once, and a second block for a busy subscriber is
  not certain. For `max-sets 4` to be more than a hope, keep `limit` times the average number of
  blocks below the number of blocks: 60 subscribers with 512, or 120 with 256.
- **Subscribers** of a household typically use 50 to 400 ports, with peaks above 1000.
- **Timeouts.** The kernel's UDP timeouts are 30 and 120 seconds and TCP's is 5 days. For many
  subscribers `ip nat translation tcp-timeout 7440` (RFC 5382 asks for at least two hours and
  four minutes) frees ports that dead connections hold. RFC 4787 asks for two minutes or more
  for UDP: `ip nat translation udp-timeout 300`.
- **Connection table.** Set `ip nat translation max-entries`; an entry takes about 320 bytes.
- **Addresses.** Use 100.64.0.0/10 (RFC 6598) inside, so that they do not collide with the
  subscriber's own network.

## Together with other features

- **VRFs.** `vrf NAME` on a statement or on a deterministic line; subscribers of two VRFs may
  have the same address, and each gets its own ports. One pool may serve several VRFs.
- **Several uplinks** ([multi-wan.md](multi-wan.md)). A pool belongs to the uplink that its
  addresses are routed to. Use a route-map with `match interface` per uplink and a pool for
  each. A subscriber then has one address per uplink.
- **Firewall.** Ruleset changes do not touch these translations: the table is a separate one.
  Access lists of the statements may use object groups, but not DNS names, address lists or
  learned members.
- **Restart of the router program.** While it does not run, the kernel goes on translating for
  every subscriber that has a block, as far as packets are forwarded: a planned stop takes the
  static routes away, a crash does not. Connections survive both. Blocks are saved in `/var/lib/bgprouter/cgnat.json`, and after a crash they are
  found again from the running connections. Subscribers without a block wait until the program
  runs.
- **HA pairs** ([ha.md](ha.md)). Conntrack synchronisation takes the connections along. The new
  active router gives each subscriber the block its connections use, and logs that. Use
  deterministic NAT when both routers must agree at all times.
- **Pool addresses** that lie in the subnet of an outside interface are answered with ARP;
  others must be routed to the router. Give the pool a route to `Null0` if it is not on an
  interface, so that packets to unused ports do not loop.
- **Fragments.** The kernel reassembles them before translation, also ICMP and UDP.
- **VPP.** The interfaces are forwarded by the kernel, as with all NAT; `show dataplane` says
  `carrier-grade NAT (port blocks)`. VPP has plugins for it (`det44`, `nat44-ei`), but the
  firewall, connection synchronisation and VRF NAT that go with it are the kernel's.
- **Port mappings requested by hosts** (UPnP, NAT-PMP, PCP) take ports of the subscriber's own blocks
  or computed range, see [port-mapping.md](port-mapping.md#carrier-grade-nat).

## What Linux cannot do

| Feature | Why |
|---|---|
| `step-size 2`, `4`, `8` (scattered ports) | The kernel translates to a contiguous range of ports. Blocks are contiguous; ports within a block are chosen by the kernel. |
| Endpoint-independent filtering in VRFs | The packet from the outside would have to be put in the VRF's connection zone before the mapping is looked up. |
| Endpoint-independent mapping without exception | The kernel chooses the port and may use one again toward another server, see [above](#endpoint-independent-mapping). |
| Protocols without ports (GRE, ESP, SCTP) in port blocks | There is no port to tell subscribers apart. They are dropped and counted. PPTP and IPsec without NAT traversal need a separate statement: an extended list with `permit gre`, and `interface ... overload` or a pool without `overload`. Pairing without `bpa` translates them. |
| Port parity and contiguity for RTP (RFC 4787 REQ-3) | The kernel keeps neither. |

## Troubleshooting

| Symptom | What to look at |
|---|---|
| Nothing is translated | `show ip nat cgn`. "not in use": `mode cgn` or `pap` is missing, or the statement has no `overload` or uses `interface`. Are `ip nat inside` and `ip nat outside` set? |
| New subscribers have no connection, `no address left for a new subscriber` in the log | Every address has `limit` subscribers or no free block. Enlarge the pool, raise `limit`, or make blocks smaller. |
| A subscriber's connections fail at times, `has all its port blocks in use` | Raise `max-sets` or `set-size`, or shorten the timeouts. `show ip nat translations inside A` shows what it does: a scanner uses all it gets. |
| `no free port block left on the subscriber's address` | Too many subscribers per address for their demand: lower `limit` or enlarge the pool. |
| The first `ping` is lost | Expected with port blocks, see [above](#port-blocks). |
| VPN pass-through fails | "protocols without ports" in `show ip nat cgn`, see [above](#what-linux-cannot-do). |
| Nobody can connect to a mapped port | The firewall's `forward-policy`; the statement has `vrf`; the mapping is older than 300 seconds. |
| `nf_conntrack: table full` in the kernel log | `ip nat translation max-entries N`. |
| `Error:` in `show ip nat cgn` | The kernel refused a change; the router writes the maps again every second until it works. |
| `the saved port blocks cannot be used` | The state file is damaged. Blocks are taken from the running connections; idle subscribers get new ones. |

## How it works

[cgnat.go](../cgnat.go) has the model and compiles the nftables table `ip bgprouter_cgn`,
[cgnat_alloc.go](../cgnat_alloc.go) the allocator (no I/O),
[cgnat_run.go](../cgnat_run.go) the engine and the unit `cgnat`,
[cgnat_nft.go](../cgnat_nft.go) and [cgnat_linux.go](../cgnat_linux.go) the kernel side,
[cgnat_log.go](../cgnat_log.go) the log, [ios_cgnat.go](../ios_cgnat.go) the grammar and
[cli_cgnat.go](../cli_cgnat.go) the show commands.

- **One rule for all subscribers.** `snat ip to ip saddr map @m_ID` looks the subscriber up in a
  hash map whose values are an address and a range of ports. The first packet of a connection
  costs one lookup, the others none.
- **Asking for a block.** A subscriber not in the map is put in a request set by the same chain,
  and the packet is dropped. The router reads the set every 50 ms and adds an element to the map.
- **How full a block is** comes from the kernel's events for new and ended connections. Events
  can be lost, so every two minutes the router compares with the whole connection table.
- **Its own table.** The firewall's ruleset is loaded as a whole at each change; this table is
  not part of it. When its own rules change, they are replaced in one transaction and the
  maps stay. The chains run just after those of `bgprouter_nat`.
- **Releasing** waits 330 seconds, longer than a mapping of the old owner can live, so a new
  owner never receives what was meant for the old one.
- **Endpoint-independent mappings** are two maps the kernel fills after it chose a port:
  inside port to outside port, used by later connections, and the reverse, used by a `dnat`
  rule for packets from the outside.
- **Reserved ports.** `cgnPool.reservePort` takes a port of a subscriber's own block out of the
  accounting and keeps the block. [Port mapping](port-mapping.md) uses it
  ([portmap_cgn.go](../portmap_cgn.go)); its rules come before the endpoint-independent mappings.

## Measurements

10000 subscribers on 128 addresses, all in the lab container on a shared machine (kernel 6.6,
16 threads, other jobs running). Each opens a UDP socket at the same time and sends again after
300 ms when there is no answer. Read the numbers as an order of magnitude; the last section of
the lab prints them for your machine.

| | All answered after | Median | CPU time of the router program |
|---|---|---|---|
| ordinary `pool ... overload` | 0.9 s | 11 ms | 0 |
| port blocks, nobody has one yet | 1.5 s | 300 ms: the first packet was dropped | 0.39 s |
| port blocks, all known, 30000 connections | 1.4 s | 23 ms | 0.35 s |
| deterministic | 0.6 s | 8 ms | 0.10 s |

- The router program took 82 MB of memory with 10000 blocks, 71 MB without.
- With the 10000 subscribers in place a firewall change took 0.6 s, a change of `ip nat settings`
  1.0 s, `show ip nat cgn` 0.1 s, `show ip nat port-blocks` 0.3 s, and turning on a
  deterministic /18 (16384 hosts) 0.9 s. These were the good runs: on a machine busy with other
  work the changes took 1 to 3 s, and once 5.5 s.
- Endpoint-independent mappings: 200000 in the map did not slow down changes of rules or
  single elements, which took a few milliseconds.
- The cost while traffic flows is the kernel's events: about 12 microseconds of the
  router program for each new connection.

## Lab

`bash lab/cgnat/verify.sh` (in a private Docker daemon, or `bash lab/test.sh nat`) runs one
router with subscribers in network namespaces: 1000 subscribers are paired and
stay in their blocks, a busy one gets more blocks, the log and the collector have one record
per block, ICMP, fragments and GRE, limits, endpoint-independent mapping, filtering and
hairpin, VRFs with the same addresses, deterministic NAT both ways with 4096 hosts, a TCP
connection that survives firewall changes, a stop, a restart and a crash of the router, removal,
and the measurements above. [lab/cgnat/gen.go](../lab/cgnat/gen.go) makes the traffic.
