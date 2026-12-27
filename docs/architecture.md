# Architecture

bgprouter is one Go process, built from one package with the standard library only. This
document explains how its parts fit together; the per-file code map is in
[AGENTS.md](../AGENTS.md#code-map).

## Process structure

```
                         ┌────────────────────────── HTTP API (Unix socket) ──── CLI (bgprouter cli); web UI on its own listener
                         │
 config file ─► parseConfig / parseIOS ─► run()
                         │
     ┌───────────┬───────┴─────┬─────────────┬──────────────┐
     ▼           ▼             ▼             ▼              ▼
   BGP        OSPF          IS-IS        services      VRFs (one RIB + one BGP
 (default)   (raw IP 89)   (raw L2)      DHCP/RA/DNS/   instance each) + leaker
     │           │             │         WAN/firewall        │
     └─────┬─────┴──────┬──────┘                             │
           ▼            ▼                                    ▼
      MainRIB (default)  ◄── redistribution            MainRIB per VRF
           │                                                 │
           ▼                                                 ▼
      netlink FIB (table main)                     netlink FIB (VRF table; MPLS next hops
                                                   resolved through the default RIB)
   EVPN ◄─► BGP (l2vpn evpn) ─► bridge / VXLAN / FDB over netlink
```

- **Startup.** `main` loads the configuration and calls `run()`, which builds the router
  through the reconciler and blocks. The router is a list of units in dependency order
  ([units.go](../units.go)): kernel links (Layer 2, loopbacks, VRF devices, tunnels), then
  interface addresses, the RIB and the protocols, then the services. Startup walks the
  list from nothing. The WAN uses its interface's RIB. PPP links appear later, so pppd
  attaches them before address negotiation.
- **Changes.** A new configuration is compared unit by unit, and only the units that
  differ are stopped, started, restarted or updated; a failure reconciles back to the
  previous configuration. `run()` returns to reload only for the API address and
  `install_routes`. See [reconfiguration.md](reconfiguration.md).
- **Concurrency.** Each protocol runs in its own goroutines and reports errors on a shared
  channel. Shutdown cancels one context.

## The RIB is the meeting point

Protocols never talk to each other directly. They offer routes to a `MainRIB`:
- `Set` / `Delete` for a single route;
- `Replace(proto, set)` to swap a protocol's whole route set at once.

The RIB selects routes by distance and programs the FIB. Protocols that redistribute
subscribe to RIB changes (`Subscribe`) and re-read the selected routes of the protocols
they import (`RedistSet`).

## BGP inside

- **Instances.** A `BGP` value holds peers, sessions and the Loc-RIB: a map from
  NLRI to destination, each destination holding its paths and its best path.
- **Sessions.** Each session has a reader goroutine and a writer goroutine fed by a
  queue.
- **Updates.** A received UPDATE runs through the inbound policy into the Loc-RIB.
  `recompute(n)` then picks the best path and:
  - syncs IPv4/IPv6 best paths into the instance's `MainRIB`;
  - calls the hooks: `onEVPN` (EVPN), `onVPN` (VPN families and type-5), `onBest` (VRF
    instances);
  - queues the change to every eligible session through `exportAttrs` and the outbound
    policy.
- **Consumers of the hooks.** EVPN (MAC/flood programming) and the VRF leaker. Hooks run
  under the BGP lock, so the consumers only queue work and process it in their own
  goroutines.

## Configuration pipeline

```
IOS text ─parseCfgTree─► cfgLine tree ─walk grammar (iosGrammar per mode)─► Config ─JSON─► parseConfig (validate, defaults)
JSON ──────────────────────────────────────────────────────────────────────────────────► parseConfig
Config ─renderIOS─► IOS text                        (parseIOS(renderIOS(c)) == c)
```

The same grammar tree drives four things:
- parsing configuration files;
- `configure terminal` (abbreviations, `?` help, Tab completion, `no` forms);
- validation of what the user types;
- help text.

## Kernel interface

All kernel access goes through rtnetlink, written by hand:
[sys_linux.go](../sys_linux.go), [dp_linux.go](../dp_linux.go), and
[netlink_msg.go](../netlink_msg.go) for portable message encoding. It covers:
- routes in any table, onlink, MPLS encapsulation;
- addresses;
- links: bridge, VXLAN, VRF, enslaving;
- neighbors and the FDB;
- the AF_MPLS label table.

The firewall is the one exception: it pipes an nftables script to `nft -f -`.
The large sets of [address lists](firewall.md#address-lists-from-urls) are written over netlink, though.

On non-Linux systems, [sys_other.go](../sys_other.go) stubs out the kernel side, so the
code builds and the unit tests run on Windows and macOS. Only Linux is supported as a
real router.

### Nothing that keeps a neighbor waits for the kernel

The kernel lists links, tells their carrier and changes routes, labels and memberships under
one lock (RTNL), which it shares between all network namespaces. While a container starts or a
driver resets its card, everybody else waits, sometimes for seconds. A loop that sends hellos
must not wait with them: the neighbors would take the router for dead.

[late.go](../late.go) has the two ways around it:

- **Questions** (`late`): the kernel is asked in a goroutine of its own. The caller waits at
  most 20 ms, which is far more than a free kernel needs, and then goes on with the last known
  answer. The new one counts from the next time on.
- **Orders** (`lateWriter`): routes, labels and memberships are written in the order they were
  given, and the caller goes on when one takes long. For routes and labels it also goes on
  after waiting for 32 orders in the same second: a full table is computed while the kernel
  writes it. A refusal that comes late is reported to whoever gave the order, as an early one
  is. `order` marks what is urgent: it goes before orders about other things, though after 16 of
  them one that is not urgent has its turn.

| Protocol | What goes through it |
|---|---|
| All routing protocols | The routes the RIB writes to the kernel ([fib_late.go](../fib_late.go)) |
| OSPF, OSPFv3, IS-IS, PIM, IGMP, MLD | Looking at interfaces, opening and closing sockets, group memberships ([late_iface.go](../late_iface.go)); PIM also the forwarding entries ([pim_late.go](../pim_late.go)) |
| RIP, RIPng, EIGRP | Looking at interfaces, opening and closing sockets, EIGRP also the speed of links ([dv_iface.go](../dv_iface.go)) |
| Babel | Interfaces, opening and closing sockets ([babel_late.go](../babel_late.go)) |
| LDP | Interfaces, addresses, hello sockets, the label table ([ldp_late.go](../ldp_late.go)) |
| Segment routing | The label table, in the kernel, the eBPF maps or VPP, which OSPF, IS-IS and LDP would otherwise wait for ([sr_late.go](../sr_late.go)) |
| VRRP, HSRP | The checks of the interface once a second, and the subnets a message may come from (`fhrpWatch`) |
| Ethernet CFM | Interfaces and their state, the bridge's address table, the classifiers and the device `oam0` |
| Link OAM | Links, sockets, counters, taking a port down or up, the loopback classifiers. A loopback that the kernel does not confirm within half a second does not start |
| Ring protection | Whether a port has a link; programs, VLANs and port states have a goroutine of their own, and blocking a port is a write to a map |
| UDLD, CDP | Links, sockets, classifiers, and taking a port down or up |
| MACsec key agreement | Links, classifiers, counters, the IP MTU ([macsec_late.go](../macsec_late.go)) |
| IKE | The address of a tunnel source; routes, guards and MTUs have a goroutine of their own |
| Tracked objects | The state of links |
| LISP | The addresses of the locator interfaces, and the file with the nonces |
| 802.1X supplicant | The state of the link, opening and closing the socket (`lateSupp`) |
| BFD, spanning tree | The same idea with their own code |

**No answer yet is not an answer.** Before the first one there is no last known answer, and
the state is empty or incomplete without being so. Nothing may be decided from it that cannot
be taken back: a graceful restart does not end while an interface is still being asked about
(`asking`), a VRRP or HSRP group waits for its first look, IKE keeps a tunnel's address
(`errNotYet`), and a track list with an object the kernel has not told about yet stays as it
is, because `not` would make "up" of it.

What it means for an operator: while the kernel is slow, a change of an interface (another
address, another VRF, a link that went down without BFD) is noticed when the kernel answers.
What does wait, because the next step is wrong without it:

- a VRRP or HSRP group that takes its addresses over (the other groups go on,
  see [vrrp.md](vrrp.md#how-it-works));
- a MACsec port that gets a new key;
- spanning tree when a port changes its state: the port must block before another bridge is told
  that it does;
- a change of the configuration, and the end of the router: the routes a unit has given up are
  out of the kernel before the next step removes the device or the VRF they lead to.

**Routes on their way.** The queue of [fib_late.go](../fib_late.go) keeps the order of the writes
for each prefix. A newer route takes the place of one that has not been written yet, so what
waits is bounded by the size of the table, however often it changes: about two orders a prefix.
Another route for a prefix that has one goes before the prefixes that have none yet: when a link
fails while a full table is on its way to the kernel, the traffic that flows does not wait for it.
Discard routes go first too, so that nothing leaks through a wider route that changes after
them. The removal of a route keeps its place, because its packets may have to go to a wider or a
narrower route that was ordered before: withdrawn while a full table is being written, it can stay
until that is done.
The RIB compares the next route with what it has ordered; everybody who needs to know what the
kernel has gets that: the `*` of `show ip route`, `bgp suppress-fib-pending`, the guard routes of
IPsec. The sweep of a graceful restart leaves a prefix alone from the moment its route is
ordered. On VPP the same queue waits for VPP to give a route up before the kernel does.
