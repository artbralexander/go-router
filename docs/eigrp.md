# EIGRP

bgprouter runs EIGRP (RFC 7868) for IPv4 and IPv6, in the default table and in VRFs, with
the commands and defaults of Cisco IOS XE, in classic mode (`router eigrp AS`) and in named
mode (`router eigrp NAME`). Use it to join a network of Cisco routers that runs EIGRP; between
routers you control, OSPF is understood by more implementations.

Nothing runs until it is configured. There is one EIGRP process per address family and
routing table.

```text
! classic mode
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ip authentication mode eigrp 100 md5
 ip authentication key-chain eigrp 100 EIGRPKEY
!
router eigrp 100
 network 10.0.0.0 0.0.0.255
 passive-interface eth1
 redistribute static metric 100000 10 255 1 1500
!
! named mode, IPv4 in VRF red
router eigrp OFFICE
 address-family ipv4 unicast vrf red autonomous-system 200
  af-interface eth2
   authentication mode hmac-sha-256 s3cret
   summary-address 10.8.0.0 255.248.0.0
  exit-af-interface
  topology base
   variance 2
  exit-af-topology
  network 10.0.0.0
 exit-address-family
```

Internal routes enter the routing table with distance 90 and external ones with 170, code
`D`. They redistribute into every other protocol as `eigrp` and `eigrp6`.

## Where it runs

- **IPv4:** on the interfaces whose address a `network` statement covers. `network 10.0.0.0`
  is the whole class A network, `network 10.0.0.0 0.0.0.255` only that range.
- **IPv6, classic:** on the interfaces with `ipv6 eigrp AS`, when `ipv6 router eigrp AS` exists.
- **IPv6, named:** on every interface of the table with IPv6, except those with `shutdown`
  under their `af-interface`. This is what IOS does.

The interfaces' connected prefixes are advertised, those of passive interfaces too.

## Commands

In classic mode everything is directly under `router eigrp AS` or
`address-family ipv4 vrf NAME autonomous-system AS`. In named mode the commands marked T are
in `topology base` (they are accepted in the address family too).

| Command | Default | Meaning |
|---|---|---|
| `network A.B.C.D [WILDCARD]` | none | Interfaces that run EIGRP (IPv4) |
| `eigrp router-id A.B.C.D` | the router's | Must be unique: a router ignores external routes that carry its own ID |
| `passive-interface IF\|default` | off | Advertises the interface and forms no adjacency on it. In named mode under `af-interface` |
| `neighbor ADDRESS IF` | none | Unicast neighbors. The interface then sends and accepts nothing else, so configure both sides |
| `redistribute PROTO [metric BW DELAY REL LOAD MTU] [route-map NAME]` T | none | See [Redistribution](#redistribution) |
| `default-metric BW DELAY REL LOAD MTU` T | none | Metric of redistributed routes without their own |
| `distance eigrp INTERNAL EXTERNAL` T | 90 170 | Administrative distances |
| `distribute-list ACL\|prefix NAME in\|out [IF]` T | none | Filters routes |
| `offset-list ACL\|0 in\|out N [IF]` T | none | Adds to the metric, by lengthening the delay |
| `variance N` T | 1 | Uses feasible successors up to N times the best distance, with weights in proportion to their distances |
| `maximum-paths N` T | 4 | Paths used for one destination |
| `metric maximum-hops N` T | 100 | Farther routes are unreachable |
| `metric weights 0 K1 K2 K3 K4 K5 [K6]` | 1 0 1 0 0 | All routers must agree, else they do not become neighbors |
| `metric rib-scale N` | 128 | Named mode: wide metrics are divided by it for the 32 bits of the routing table |
| `timers active-time MIN\|disabled` T | 3 | See [Stuck in active](#stuck-in-active) |
| `eigrp stub [receive-only\|connected\|static\|summary\|redistributed]` | off; alone: `connected summary` | Neighbors do not send queries here, and only the chosen routes are advertised |
| `auto-summary` T | off | Summaries at the borders of class A, B and C networks |
| `bfd all-interfaces` | off | A BFD session per neighbor. In named mode `bfd` under `af-interface` |
| `shutdown` | off | Named mode: stops the process or the address family |

Interfaces: classic `ip hello-interval eigrp AS N` and so on (`ipv6 ...` for IPv6), named
under `af-interface IF` or `af-interface default`.

| Classic | Named | Default |
|---|---|---|
| `ip hello-interval eigrp AS N` | `hello-interval N` | 5 s |
| `ip hold-time eigrp AS N` | `hold-time N` | 15 s. This is what neighbors wait for this router |
| `no ip split-horizon eigrp AS` | `no split-horizon` | on. Turn it off at the hub of a multipoint tunnel |
| `no ip next-hop-self eigrp AS` | `no next-hop-self` | on. Off for direct spoke to spoke traffic |
| `ip summary-address eigrp AS NET MASK [DIST]` | `summary-address NET MASK [DIST]` | none. A discard route with distance 5 is installed while a route below it exists |
| `ip authentication mode eigrp AS md5` | `authentication mode md5` | none |
| `ip authentication key-chain eigrp AS NAME` | `authentication key-chain NAME` | none |
| not available | `authentication mode hmac-sha-256 PASSWORD` | none |

The interface commands of classic mode have no effect on a named process, as on IOS.
IOS uses 60 and 180 s on slow multipoint links; bgprouter always starts from 5 and 15 s.

### Bandwidth and delay

`bandwidth KBIT` and `delay TENS-OF-MICROSECONDS` on an interface change the metric. They
limit nothing and only EIGRP reads them. Without them the bandwidth is the link's speed and
the delay what IOS uses for that speed (10 us for 1 Gbit/s, 100 us for 100 Mbit/s). A device
without a speed, such as a virtual NIC, counts as 1 Gbit/s, a tunnel or WireGuard interface as
100 kbit/s and 50 ms, a loopback as 8 Gbit/s and 5 ms.

## Metrics

Classic mode uses 32 bit metrics, `256 * (10^7/bandwidth + delay)`. Named mode uses the wide
metrics of RFC 7868, which tell links above 1 Gbit/s apart, and sends them to neighbors that
understand them (TLV version 2.0); classic neighbors on the same link get the classic form.
The topology table shows wide metrics, the routing table their value divided by `rib-scale`.

## Redistribution

As on IOS, only `connected`, `static` and EIGRP's own routes come with a metric of their own:
that of the interface they leave through. Every other protocol needs `metric`,
`default-metric` or `set metric` in the route-map; without one the routes are not advertised, a warning is logged and
`show ip protocols` lists the protocol under `Not advertised, no metric is set`. A route's tag
is carried along.

In a route-map, `set metric BANDWIDTH DELAY RELIABILITY LOAD MTU` gives the routes of that entry
their metric; it wins over the `redistribute` line, which wins over `default-metric`. `set metric N`
with one value is for the other protocols and changes nothing here.

## How routes are computed

DUAL never uses a route that could loop: a neighbor may only take over at once if the
distance it reports is below this router's *feasible distance* (it is then a feasible
successor). Otherwise the route becomes *active*: all neighbors are asked and the route is
only used again when all have replied. Queries travel until they meet a router that has
another way, a stub or a summary. Large networks need stubs and summaries for that reason.

This holds between routers that are neighbors on both sides. When only one of two routers has
ended an adjacency (its hold time expired, it gave up retransmitting) and its goodbye was
lost, the other one still uses the old routes until it hears the new INIT or its own hold time
expires, and packets can loop between them for that time. Every EIGRP router has this window;
BFD on the interface makes it short.

### Live upgrade

[`reload live`](live-upgrade.md#routing-protocols-other-than-bgp) hands over the neighbors with their
sequence numbers and unacknowledged packets, the topology with its feasible distances and open
queries, and what each neighbor was told ([eigrp_live.go](../eigrp_live.go)). The adjacencies stay up. If the
AS, the router ID, the metric weights or the stub setting are no longer the same, the instance
starts anew. This is not nonstop forwarding as IOS has it, where the neighbors take part.

### After a crash

After a crash the next process removes the EIGRP routes that the dead one has left in the kernel
and learns its routes again: nobody would withdraw those whose network has gone meanwhile. That
includes routes of another program with the same kernel protocol number (192) in the table.

### Stuck in active

A neighbor that does not reply within half the active time is asked whether it still works on
the answer (SIA query), three times at most. If it does not say so, the adjacency is reset and
`route stuck in active, resetting the neighbor` is logged. Look for the cause at that neighbor
or behind it: `show ip eigrp topology active` on each router leads to the one that waits.

## Authentication

MD5 takes its keys from a `key chain`, with lifetimes for changing keys. HMAC-SHA-256 takes
one password and only exists in named mode, as on IOS. Type 7 passwords are not accepted;
enter the password in clear text. `show running-config` hides it from users who may not see
secrets.

## VPP, VRFs and the firewall

On VPP the packets reach the kernel's mirror of the port (the group `224.0.0.10` and
`ff02::a` are among those VPP hands over), and the routes are programmed into VPP's table. The
firewall accepts IP protocol 88 on interfaces that may run EIGRP, but not on WAN interfaces
unless a `network` statement covers their address or `ipv6 eigrp` is on them.

## Show and clear commands

| Command | Shows |
|---|---|
| `show ip eigrp [vrf NAME] neighbors [detail]` | Neighbors: hold time, uptime, SRTT, RTO, queue; with `detail` version, stub and retransmissions |
| `show ip eigrp [vrf NAME] topology` | Destinations with successors and feasible successors; `all-links` adds the other paths, `active` limits to active routes |
| `show ip eigrp [vrf NAME] topology PREFIX` | Every path with its metric components and external data |
| `show ip eigrp [vrf NAME] interfaces [detail]` | Interfaces with peers, timers, authentication, summaries and ignored packets with the reason |
| `show ip eigrp [vrf NAME] traffic` | Packet counters |
| `show ip protocols` | Settings and neighbors |
| `clear ip eigrp [vrf NAME] neighbors [ADDRESS\|IF]` | Resets adjacencies |

`ipv6` in place of `ip` shows the IPv6 process. `show eigrp address-family ipv4|ipv6 [vrf NAME]
[AS] neighbors|topology|interfaces|traffic` is the same, as IOS spells it for named mode; another
AS than the one that runs is an error. `debug ip eigrp` and `debug ipv6 eigrp` log
packets that are ignored and changes of neighbors.

## Troubleshooting

| Symptom | Check |
|---|---|
| No neighbors | `show ip eigrp interfaces detail`: is the interface listed, not passive, and what does `ignored` say (`last: ...`)? AS number, K values and a common subnet must match |
| A neighbor stays `pending` | It is heard but does not acknowledge: unicast packets do not arrive, often a firewall or `neighbor` on one side only |
| Neighbors flap | BFD, a hold time below the other side's hello interval, or loss: look at the retransmissions |
| A redistributed route is missing | `show ip protocols`: `Not advertised, no metric is set` |
| An external route is ignored | Two routers with the same router ID |
| A route is missing at one router only | `show ip eigrp topology all-links`; split horizon at a hub; a summary or stub on the way |

## Not implemented

`ip bandwidth-percent eigrp`, distances per source, `autonomous-system N` as a separate line
in a VRF's address family (give it on the `address-family` line), leak maps of summaries and stubs, `traffic-share`,
nonstop forwarding, several EIGRP processes in one table, `distribute-list
gateway` and encrypted passwords (type 7), which no other part of the router reads either.

## Interoperability

The digests of MD5 and HMAC-SHA-256 and the classic metrics are tested against values that
Cisco IOS computed. FRR's eigrpd is incomplete, so little can be compared with it: it has no
IPv6, no named mode, no wide metrics, ignores external routes it receives, does not answer
queries for prefixes it does not know (the adjacency is reset when that lasts longer than
the active time), and its digests of updates differ from those of IOS. bgprouter has not been
tested against a real Cisco router.

[freeRtr](https://github.com/mc36/freeRtr) is the second implementation it is tested with
(`lab/eigrpfreertr`), for IPv4 and IPv6 and from classic and named mode: adjacencies, internal
and external routes in both directions and across freeRtr, withdrawals and queries, and freeRtr
as a stub. What could not be compared, because freeRtr lacks it or does it differently: wide metrics,
authentication, metrics (it writes a bandwidth as it is instead of the scaled inverse, so its
routes look far too good), and the tag and origin of external routes that it sends: it writes
them before the next hop, although RFC 7868 has them after it and freeRtr itself reads them
there, so they arrive as other numbers. It also announces its link-local prefix, which
bgprouter ignores and logs once as `malformed route`.

A freeRtr that lost its neighbors without being stopped (it was frozen, or the link was silent
for longer than the hold time) can leave the thread of an old neighbor running. It repeats the
same INIT every 15 seconds for ever, and each one resets the adjacency: the log says
`neighbor down ... reason="peer restarted"` at that interval. Restart freeRtr.

Three faults of FRR 10.2.1, seen on the wire in the lab, matter where its eigrpd runs next to
bgprouter:

- It does not tell its neighbors when one of its own networks goes down: the route stays
  until the adjacency ends.
- It answers a query for a route that it learned from the querier with that old route
  instead of "unreachable", so a withdrawn prefix can loop between the two routers until
  the adjacency is reset (`clear ip eigrp neighbors`).
- It leaves some queries unanswered, and sends some replies with a sequence number that it
  has used before, which bgprouter must take for a duplicate. The prefix then stays active
  (`show ip eigrp topology active` names the neighbor), without a route even if another
  neighbor has offered one since, until FRR answers the SIA query after 90 s or the
  adjacency is reset after 180 s.
