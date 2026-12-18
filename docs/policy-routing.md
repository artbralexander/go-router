# Reachability tracking and policy routing

This document covers two related features:

- **Reachability tracking**: `ip sla` probes and `track` objects. A track object is up or
  down. Other features subscribe to it to follow whether a gateway or service is reachable.
- **Policy-based routing (PBR)**: `route-map` entries applied to traffic with
  `ip policy route-map`, choosing a next hop, an interface, a VRF or a table by source,
  destination, protocol, ports, DSCP or packet length. See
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

Other features (multi-WAN, VRRP) use the same objects through the Go API below.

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
