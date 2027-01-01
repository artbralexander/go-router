# Babel

Babel (RFC 8966) is a distance vector routing protocol for networks whose links come and go
or lose packets: WireGuard and GRE tunnels between sites, wireless links, and small networks
that need a routing protocol with little configuration. It never forms a routing loop, also
while it converges, and carries IPv4 and IPv6 routes together over IPv6 link-local packets.
Use OSPF or IS-IS for larger wired networks, and BGP between organizations.

Cisco has no Babel. The commands follow `router eigrp` and the interface commands of the
other protocols. Nothing runs until an interface has `babel enable`.

## Quick start

```text
interface eth0
 babel enable
!
interface eth1                    ! a LAN without routers: advertise its networks only
 babel enable
!
router babel                      ! optional
 passive-interface eth1
 redistribute static
```

The subnets of every interface with `babel enable`, loopbacks included, are advertised with
metric 0. Check with `show babel neighbors` and `show ip route babel`.

## Router commands

`router babel` holds the settings of the default table, `router babel vrf NAME` those of a
VRF. An instance runs wherever an interface of the table has `babel enable`; the block itself
starts nothing, and `no router babel` also removes the `babel` lines of its interfaces.

| Command | Meaning | Default |
|---|---|---|
| `router-id 02:00:00:00:00:00:00:01` | Eight octets that identify this router as an origin | new at every start, see [Restarts](#restarts) |
| `redistribute PROTO [metric N] [route-map NAME]` | Advertise routes of another protocol: `connected`, `static`, `bgp`, `ospf`, `ospf6`, `isis`, `rip`, `ripng`, `eigrp`, `eigrp6`, `dhcp`. The route-map can match, and set the metric | off |
| `default-metric N` | Metric of redistributed routes without one of their own | 0 |
| `default-information originate [always] [metric N] [route-map NAME]` | Advertise a default route, IPv4 and IPv6 each if the table has one from elsewhere; `always`: in any case | off; metric 1 |
| `distance N` | Administrative distance | 100 |
| `passive-interface IF`, `passive-interface default`, `no passive-interface IF` | Advertise the networks of an interface without running the protocol there | loopbacks only |
| `distribute-list prefix NAME in\|out [IF]` | Filter by a prefix list. A name can be that of an IPv4 list, an IPv6 list or both; a family without a list of that name is not filtered. Lists for all interfaces and for one both have to permit a prefix | none |
| `bfd all-interfaces` | See [BFD](#bfd) | off |

Metrics are 0 to 65534. A metric adds up the costs of the links on the way.

## Interface commands

| Command | Meaning | Default |
|---|---|---|
| `babel enable` | Run Babel here | off |
| `babel link-type wired\|wireless\|tunnel` | How the cost is computed, see below | `wireless` for a wireless device, else `wired` |
| `babel cost N` | Cost of this link for the neighbors that send through this router | 96; wireless 256 |
| `babel hello-interval SECONDS`, `babel hello-interval msec N` | Time between Hellos | 4 seconds |
| `babel update-interval SECONDS` | Time between repetitions of the whole table. Changes are sent at once | 4 times the Hello interval |
| `babel split-horizon`, `no babel split-horizon` | Do not advertise a route on the interface it was learned on | on; off on wireless links |
| `babel rtt-cost PENALTY [min MS] [max MS]` | Add up to PENALTY for a slow link, see below | 0; tunnels 150 from 10 to 120 ms |
| `babel authentication ...` | See [Authentication](#authentication) | none |
| `babel bfd`, `babel bfd disable` | See [BFD](#bfd) | off |

**Link types.** On a *wired* link a neighbor is usable when two of its last three Hellos
arrived, and the cost is constant. A neighbor that falls silent is given up after about two
and a half Hello intervals: 10 seconds by default. On a *wireless* link the cost follows the
share of Hellos lost in both directions (ETX). A *tunnel* is a wired link whose cost also
follows the round-trip time (RFC 9616): nothing is added up to `min`, the whole penalty from
`max` on, and a proportional part between. So of two tunnels to the same place the faster
one is used, and the choice does not swing, because small changes are ignored and a better
route is taken only when it stays better for some seconds.

The round-trip time needs the timestamps of both routers. bgprouter always sends them;
babeld and BIRD send them on interfaces of type tunnel. The time spent waiting in the other
router is taken out, but both are taken in software, so expect errors of well under a
millisecond on an idle router and more on a busy one. The lowest of the first eight samples
counts, because the first packets often wait for a tunnel's handshake; then a moving average
follows changes.

## IPv4 without IPv4 addresses

All packets are IPv6 between link-local addresses, so a link needs no global address. IPv4
routes through a link where this router has no IPv4 address are advertised with an IPv6 next
hop (RFC 9229) and installed as `via inet6 fe80::...`; the neighbor must know RFC 9229
(babeld from 1.12, BIRD from 2.0.9; FRR 10 does not) and simply does not see the route
otherwise. An address borrowed from another interface works too: the route is then installed
`onlink`.

## WireGuard

```
configure terminal
 interface wg0
  ipv6 address fe80::1/64
  babel enable
  babel link-type tunnel
```

- Give the interface a link-local address, `ipv6 address fe80::1/64`, another one on each
  side. The kernel makes none for WireGuard; without it `show babel interface` says
  `no IPv6 link-local address`.
- WireGuard sends a multicast packet to the one peer whose `allowed-ips` contain the group,
  `ff02::1:6`. So use one interface per neighbor, with `allowed-ips 0.0.0.0/0` and
  `allowed-ips ::/0`: Babel then decides about the routes. Several neighbors on one
  WireGuard interface cannot work.

## Authentication

RFC 8967 protects against forged and replayed packets. It does not encrypt.

```text
key chain MESH
 key 1
  key-string a-long-random-string
!
interface eth0
 babel authentication key-chain MESH
 babel authentication mode hmac-sha-256        ! the default; or blake2s-128
```

The first valid key of the chain signs, every valid key is accepted, so keys can be changed
one router at a time by their lifetimes. The bytes of the key are the characters of
`key-string`: in babeld write the same bytes in hexadecimal
(`printf %s KEY | od -An -tx1`), in BIRD the text. BLAKE2s keys of more than 32 characters
are replaced by their hash, which other implementations refuse to do: use at most 32.

When the key chain is missing or has no valid key, nothing is sent and nothing accepted. To
turn authentication on in a running network, set
`babel authentication accept-unauthenticated` with the key chain on all routers first, and
remove it when all of them sign.

## BFD

`babel bfd` finds a dead neighbor faster than Hellos do. The session starts when Babel finds
the neighbor usable; when it goes down, the neighbor is unusable until the session is up
again. RFC 8966 does not define this and other implementations do not do it, so it is for
bgprouter at both ends. A neighbor without BFD is not affected. Short Hello intervals
(`babel hello-interval msec 300`) work with every implementation.

## How it avoids loops, and what that means for you

A router uses a route only if the neighbor is nearer to the origin than this router has
itself ever claimed to be, for the same sequence number of the origin (*feasible*).
`show babel topology` marks feasible routes with `f` and shows the feasibility distance.
When a link fails and only unfeasible routes are left, the router asks the origin for a new
sequence number, along the way of the route. This takes a round trip, not a timeout. The request
follows the retraction of the lost route: babeld would otherwise pass it to a neighbor that
sends it back, and the origin would not get it.

**Lost prefixes.** When a prefix is lost altogether, an `unreachable` route with distance 254
takes its place until the neighbors have acknowledged that, at most three and a half update
intervals (56 seconds by default, when a neighbor does not answer). Without it, packets
could follow a default route to a neighbor that still sends them back. It is shown by
`show ip route babel`, is not redistributed and not leaked, and any other route replaces it.

### Restarts

Neighbors remember a router's sequence numbers for three minutes and refuse older ones. So a
starting router begins with a number taken from the clock, and with a new router-id, unless
one is configured. Without a clock (no RTC and no NTP yet) a configured `router-id` can make
its prefixes unreachable for up to three minutes after a restart: leave it out there.

A router that crashed has forgotten how near to each prefix it has claimed to be, and a
neighbor that has not noticed the crash still sends packets through it. A route learned in
that moment could lead back through that neighbor. RFC 8966 has the neighbors forget a router
whose Hello numbers jump, but does not say what the router does until they have. This one
listens first: for two seconds after its first interface is ready (up to six, when others
follow) it repeats that nothing it said before holds, and it neither uses nor announces a
route. So every start costs two seconds. What remains: a neighbor that receives
none of these messages (ten or more per interface), or an interface that becomes ready later
than that on a link that never went down, can still give a short loop, which ends with the
next Hello that arrives.

The Babel routes that a crashed process left in the kernel are removed when the instance
starts, so there is no forwarding on them during that time either. That includes routes of any other
program with the kernel protocol number 42 (babel) in the same table: do not run babeld beside
`router babel` in one table.

None of this applies to [`reload live`](live-upgrade.md#routing-protocols-other-than-bgp): the new
process gets the router-id, the sequence number, the feasibility distances and the neighbors of the
old one ([babel_live.go](../babel_live.go)), so it starts without a wait and keeps every promise that the
old one made. A neighbor that BFD holds down at that moment is found again instead.

A router that is stopped retracts its routes. Retractions carry a router-id and, on
interfaces with an IPv4 address, a next hop, which RFC 8966 does not ask for: FRR's babeld
ignores one without them and would keep the dead route until it expires. They carry the
router's current sequence number as well: babeld starts its record of a new router-id with the
number of the first update it hears, a retraction included. `show ip protocols` lists the instance, `clear
babel neighbors [IF]` forgets the neighbors and finds them again.

## Dataplanes, firewall and monitoring

- Routes go through the routing table on both dataplanes. On VPP the packets reach the
  router as those of OSPFv3 do (link-local multicast is punted). `babel link-type` is not
  found out for wireless ports there.
- Under `firewall input-policy drop`, UDP 6696 is accepted from `fe80::/10` on the
  interfaces with `babel enable`.
- Metrics `bgprouter_babel_neighbor_up`, `_cost` and `_rtt_seconds`; the history counts
  neighbors, and `call-home` reports lost ones like those of the other protocols. There is
  no standard MIB for Babel in use, so SNMP shows only the routes.
- `/api/babel` (`?vrf=NAME`), `POST /api/babel/clear?interface=IF`; `debug babel` logs why
  packets are ignored.

## Troubleshooting

| Symptom | Look at |
|---|---|
| Interface `down` in `show babel interface` | The reason is next to it: no link-local address (WireGuard, or IPv6 disabled), device missing |
| No neighbor | UDP 6696 blocked at the other end? "ignored" counts refused packets, `debug babel` says why: `wrong key`, `not authenticated` |
| `malformed TLVs` grows in `show babel interface` | A neighbor sends something that breaks RFC 8966; only that TLV is left out. `debug babel` shows the first one of each packet in hex |
| Neighbor `down`, Txcost `-` | The other side does not hear this router: one-way link, or its firewall |
| Neighbor up, IPv4 routes missing | The neighbor or this router has no IPv4 address on the link and the other does not know RFC 9229 |
| A route is known but not used | `show babel topology`: no `f` means not feasible; "sequence number requested" should go in a second. If it stays, the origin is not reached by the requests or its clock went back |
| The faster of two links is not used | Link type `tunnel` on both ends; RTT in `show babel neighbors`; the penalty counts only between `min` and `max` |
| `unreachable` route after a loss | Normal, see [above](#how-it-avoids-loops-and-what-that-means-for-you) |

## Not there

- **Source-specific routing (RFC 9079).** The routing table, on the kernel and on VPP, is
  keyed by destination alone; IPv4 would need a policy rule and a table per source prefix.
  Updates with a source prefix are ignored, as RFC 8966 demands of routers that do not know
  them. For traffic by source, use [policy routing](policy-routing.md).
- Several equal paths: Babel keeps one route per prefix.
- Transport over IPv4, neighbors without multicast, and DTLS (RFC 8968).

## Tests

`TestBabelRandomNetworks` runs networks of 5 to 10 routers in virtual time with random
topologies, costs, loss, crashes and restarts, looks for a loop after every single event,
and compares the tables at rest with a shortest path calculation. `TestBabelQuickRestarts` does so
with routers that crash and are back within two seconds (`LAB_ITER=N` for more networks).
`TestBabelStarvation` has the
example of RFC 8966 section 2.6. `bash lab/babel/verify.sh`
([operations.md](operations.md#babel-lab)) runs against babeld, BIRD 2 and FRR.
