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

Settings inside the operation (all optional):

| Command | Default | Meaning |
|---|---|---|
| `frequency SECONDS` | 60 | Time between probes (1-604800) |
| `timeout MS` | 5000, or the frequency if shorter | Time to wait for an answer. Must not exceed the frequency |
| `threshold MS` | 5000, or the timeout if shorter | A round trip above this is reported as `Over threshold` instead of `OK`. Must not exceed the timeout |
| `vrf NAME` | global table | Run the probe in a VRF: the socket is bound to the VRF device |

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
(status 400 or more), `Error` (the socket could not be opened, for example a VRF or interface
that does not exist), and `Unknown` before the first probe.

Changing anything in an operation restarts it: its statistics start again and the track
objects that use it go down until the first result. An operation whose lines did not change
keeps running.

To change an operation's type or target, remove it first (`no ip sla N`); IOS refuses the
change in place too.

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
| `track N list boolean and` | every `object M` is up (`object M not`: is down) |
| `track N list boolean or` | at least one object is |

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
show ip sla statistics [N]      latest result, successes, failures, time to live
show ip sla summary             one line per operation
show track [N | brief]          state, changes, delays, return code, clients
```

The API is `GET /api/ip-sla` and `GET /api/track`.

## Dataplanes

Probes are sent by the router itself through the kernel's sockets, so they work the same with
`dataplane vpp`: the router's own traffic leaves through the kernel mirrors of VPP's ports.

## Troubleshooting

| Symptom | Check |
|---|---|
| `show ip sla statistics` says `Unknown` and 0 successes and failures | The operation is not scheduled, or `start-time pending`, or its start time has not come: `ip sla schedule N life forever start-time now` |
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
every 2 seconds and at once when a track object changes; only the rules and routes change,
so the counters keep counting.

**VRFs.** A policy on an interface in a VRF matches what arrives there (the interface name
before the VRF device). Next hops are resolved in the interface's VRF, and a default next
hop falls back to the VRF's table. The rules must come before the VRFs' `l3mdev` rule at
priority 1000; the configuration is rejected when `rule-priority` plus two per action
would reach it and an interface with a policy is in a VRF. `set vrf` moves packets from the
global table into a VRF (or between VRFs).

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
