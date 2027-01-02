# RIP and RIPng

bgprouter runs RIP version 1 and 2 (RFC 1058, RFC 2453) for IPv4 and RIPng (RFC 2080) for
IPv6, in the default table and in VRFs, with the commands and defaults of Cisco IOS XE.
Use RIP toward devices that speak nothing else; between routers you control, OSPF
converges in seconds where RIP can take minutes.

Nothing runs until it is configured. RIP for IPv4 runs on the interfaces whose address a
`network` statement covers, RIPng on those with `ipv6 rip NAME enable`.

```text
key chain RIPKEY
 key 1
  key-string s3cret
!
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ip rip authentication mode md5
 ip rip authentication key-chain RIPKEY
 ipv6 rip HOME enable
!
router rip
 version 2
 network 10.0.0.0
 passive-interface eth1
 redistribute static metric 2
 redistribute ospf metric 5 route-map TO-RIP
 !
 address-family ipv4 vrf red
  version 2
  network 192.168.7.0
!
ipv6 router rip HOME
 redistribute connected
!
```

Routes enter the routing table with distance 120 and code `R`. They redistribute into every
other protocol as `rip` and `ripng` (`redistribute rip` under `router ospf`, `router bgp`,
...), and VRF routes into the VRF's BGP and so into VPNv4 and VPNv6.

## Commands of `router rip`

`address-family ipv4 vrf NAME` holds the same commands for a VRF's own instance, which takes
nothing over from the default one.

| Command | Default | Meaning |
|---|---|---|
| `version 1\|2` | sends 1, receives 1 and 2 | Protocol version. Set `version 2`: version 1 has no subnet masks |
| `network A.B.C.D` | none | Runs RIP on interfaces in the class A, B or C network of the address, and advertises their subnets. `A.B.C.D/M` takes exactly that prefix (not on IOS); `0.0.0.0` is every interface |
| `passive-interface IF\|default` | off | Receives but sends nothing. `no passive-interface IF` makes an exception to `default`. Loopbacks are always passive |
| `neighbor A.B.C.D` | none | Also sends updates to this address by unicast, on a passive interface too: for links without multicast, such as WireGuard |
| `redistribute PROTO [metric N] [route-map NAME]` | none | Advertises routes of another protocol. See [Redistribution](#redistribution) |
| `default-metric N` | none | Metric of redistributed routes without their own |
| `default-information originate [route-map NAME]` | off | Advertises a default route, whether this router has one or not |
| `distance N [SOURCE WILDCARD [ACL]]` | 120 | Administrative distance, of everything or of what some neighbors advertise. The first matching line with a source decides; 255 does not use the routes at all |
| `distribute-list ACL\|prefix NAME in\|out [IF]` | none | Filters routes with a standard access list (matched against the network address) or a prefix list. All lists that apply must permit the route |
| `distribute-list [prefix NAME] gateway NAME in [IF]` | none | Takes updates only from neighbors whose address the gateway prefix list permits, and of those, with `prefix`, only the routes it permits. A list that is not defined filters nothing. RIP for IPv4 only |
| `offset-list ACL\|0 in\|out N [IF]` | none | Adds to the metric of matching routes. A list for the interface goes before a general one |
| `timers basic UPDATE INVALID HOLDDOWN FLUSH` | 30 180 180 240 | See [Timers](#timers) |
| `maximum-paths N` | 4 | Equal-cost paths, 1-32; the routing table uses at most 8 |
| `auto-summary` | off (IOS: on) | Advertises the classful network across a network boundary instead of its subnets. Version 1 always does |
| `no validate-update-source` | validates | Accepts updates from an address outside the interface's networks (unnumbered links) |
| `bfd all-interfaces` | off | BFD with every neighbor heard from |

A filter that names a list which does not exist permits everything, as on IOS.

## Interface commands

| Command | Meaning |
|---|---|
| `ip rip send version 1\|2\|1 2`, `ip rip receive version ...` | Version on this interface |
| `ip rip v2-broadcast` | Version 2 updates to 255.255.255.255 instead of 224.0.0.9 |
| `ip rip authentication key-chain NAME`, `ip rip authentication mode text\|md5` | Authentication with a [key chain](routing.md), in plain text unless `mode md5` |
| `no ip split-horizon` | Advertises routes back over the link they came from (hub of a multipoint tunnel) |
| `ip rip split-horizon poisoned-reverse` | Advertises them back with metric 16 (as FRR; not on IOS) |
| `ip summary-address rip A.B.C.D MASK` | Advertises the summary, with the best metric inside it, instead of its subnets |
| `ip rip bfd [disable]` | BFD on this interface, or not in spite of `bfd all-interfaces` |

**Authentication.** With a key chain, unauthenticated, wrongly authenticated and version 1
messages are ignored; without one, authenticated messages are. RIP keys have 16 characters
and longer ones are cut. The digest is always keyed MD5 (RFC 2082), whatever
`cryptographic-algorithm` the key names. Without a key that is valid now, nothing is sent.
A plain text password can be read by anyone on the link.

## RIPng

`ipv6 router rip NAME [vrf VRF]` starts a process; `ipv6 rip NAME enable` on an interface
does too, so the block is only needed for settings. There is one process per routing table
(IOS allows four): an interface that names another one is refused.

| Command | Default | Meaning |
|---|---|---|
| `redistribute`, `default-metric`, `maximum-paths`, `bfd all-interfaces` | | As for RIP; `maximum-paths` is 16 |
| `distance N` | 120 | Administrative distance |
| `distribute-list prefix-list NAME in\|out [IF]` | none | Filters with an IPv6 prefix list |
| `timers UPDATE TIMEOUT HOLDDOWN GARBAGE` | 30 180 0 120 | Garbage counts from the timeout |
| `poison-reverse`, `no split-horizon` | split horizon | For every interface |
| `ipv6 rip NAME metric-offset N` (interface) | 1 | Added to the metric of routes received here |
| `ipv6 rip NAME summary-address PREFIX` (interface) | none | Advertises a summary |
| `ipv6 rip NAME default-information originate\|only [metric N]` (interface) | none | Advertises a default route here, with or instead of the other routes |

## Redistribution

Connected and static routes have metric 1. Routes of other protocols need a `metric`, a
`default-metric` or `set metric` in the route-map, as on IOS: without one they are not
advertised, a warning is logged, and `show ip protocols` names the protocol. FRR uses 1
instead. The route's tag is carried when it fits into 16 bits.

A route whose next hop is on the link where it is advertised keeps that next hop, so that
traffic does not take the detour through this router.

## Metrics

`show` prints metrics as IOS does: for RIP the hop count that the neighbor advertised (its
own network is `[120/1]`), for RIPng that plus the interface's offset (`[120/2]`). FRR
shows one more for RIP. On the wire all agree, and 16 is unreachable.

## Timers

- **Update:** the whole table is sent every 30 seconds, up to a sixth earlier at random.
- **Triggered updates:** a change is sent at once, then at most every 1 to 5 seconds, and
  holds only what changed. What an interface no longer advertises, for any reason (route
  gone, filter, summary, passive interface, `no router rip`), is withdrawn with metric 16.
- **Invalid:** a route not repeated for 180 seconds leaves the routing table and is
  advertised as unreachable.
- **Holddown:** after a neighbor withdraws a route or falls silent, a worse route from
  another neighbor is ignored for 180 seconds. This prevents loops from old information,
  and it means that a backup path with more hops takes over only after that time. Where
  that is too long, set it to 0: `timers basic 30 180 0 240`. Routes that go with their
  interface or with BFD are not held down.
- **Flush:** 240 seconds after it was last heard, the route is forgotten.

Use the same timers on every router of the network.

[`reload live`](live-upgrade.md#routing-protocols-other-than-bgp) hands over every route with the time it
has left, and what each interface advertised ([rip_live.go](../rip_live.go)). Timers go on, and what is
no longer advertised afterwards is still withdrawn.

After a crash the next process removes the RIP and RIPng routes that the dead one has left in the kernel
and learns its routes again: nobody would withdraw those whose network has gone meanwhile. That
includes routes of another program with the same kernel protocol number (189 and 190) in the table.

## Dataplanes

RIP runs over the kernel's interfaces on both dataplanes: on VPP its packets reach the
router the way those of OSPF do (link-local multicast is punted), and the routes are
programmed into VPP's table like any other. The firewall accepts UDP 520 and 521 by itself
where the protocol runs; on an interface of `firewall wan`, RIP for IPv4 only when a
`network` statement covers the interface's configured address.

## Troubleshooting

| Symptom | Look at |
|---|---|
| No neighbor in `show ip rip neighbors` | `show ip rip interface`: is the interface listed (network statement), up, not passive on the other side? "messages ignored" counts refused messages; `debug ip rip` says why |
| Ignored messages | Version (`receive version`), key chain or mode, source outside the subnet |
| `show ip protocols`: "Not advertised, no metric is set" | Add `metric N` or `default-metric` |
| A backup path takes minutes | Holddown, see [Timers](#timers) |
| Subnets missing at a neighbor | Version 1 or `auto-summary` |

## Not there

RFC 2091 triggered extensions for demand circuits (`ip rip triggered`), HMAC-SHA
authentication (RFC 4822), several RIPng processes in a table,
and `metric transparent`.

## Tests

`TestRIPRandomNetworks` runs random networks of RIP and RIPng routers in virtual time, with
link failures, repairs and lost messages, and compares every table with a shortest path
calculation. `bash lab/rip/verify.sh` checks both protocols against FRR 10.2.1 in both
directions, in the default table and in a VRF. FRR 10.2.1 sometimes keeps a route
in its kernel that its ripd has already dropped; the lab then prints a `----` line and
judges by `show ip rip` on FRR.
