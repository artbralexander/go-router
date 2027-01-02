# Changing the configuration of a running router

A change touches only the part of the router it concerns. Sessions, adjacencies, routes,
timers and uptime counters elsewhere are left alone. The CLI, the web UI, the HTTP API
and `SIGHUP` all use the same mechanism.

## How a change is applied

1. The new configuration is validated. An invalid one changes nothing.
2. The router compares it with the running one, unit by unit. A unit is one protocol
   instance, service or resource (`bgp`, `ospf`, `vrf red`, `gre Tunnel0`, `dhcp`, ...).
3. Units that are no longer wanted or must be rebuilt stop first, dependents before what
   they depend on. Then units are updated or started in dependency order.
   The `interfaces` unit is also compared with the kernel: if an interface is not in the
   VRF its configuration says, the unit is resynchronised even though its configuration did
   not change (see [VRFs](vrf-vpn.md#joining-and-leaving-a-vrf)). The `layer2` unit does the
   same for ports that are not in their bridge or bond
   (see [layer 2](layer2.md#ports-that-disappear-and-come-back)).
4. If a step fails, the router goes back to the previous configuration, and the change is
   refused with the reason. A component that starts and fails within 300 ms (a port
   already in use, say) counts as a failed step.

Every change is logged. Anything that interrupts something is logged at `WARN` with the
unit, the reason and the class:

```
level=WARN msg="configuration change disrupts" unit="vrf red" action=restart class=2 reason="the VRF's RD, label, table or VNI, or the route targets that go with a VNI, changed"
```

To see what a change would do before making it, use [commit mode](#commit-mode) and
`commit check`, or `POST /api/config?plan=1` with the configuration as the body.

## Commit mode

By default every configuration line applies as it is typed, as on IOS. With

```
service commit-mode
```

`configure terminal` only builds a candidate. Typed in a session without commit mode, it
applies at once and the rest of that session already collects a candidate. Turn it off
again with `no service commit-mode` followed by `commit`.

| Command | Does |
|---|---|
| `commit` | Applies the whole candidate as one change. If it is refused, the running configuration is unchanged and the candidate is kept for correction. |
| `commit check` | Validates the candidate and lists each unit that would change, and whether that disrupts it |
| `show configuration` | Lines the commit would remove (`-`) and add (`+`) |
| `discard` | Drops the changes and stays in configuration mode |
| `abort` | Drops the changes and leaves |
| `end`, `exit` | Ask `commit them? [yes/no/cancel]` if anything is uncommitted |

`commit confirmed [SECONDS | minutes N]` applies the candidate on trial: it is rolled back
by the router unless `commit` or `configure confirm` follows in time. `commit comment TEXT`
describes the change in the archive. See [config-management.md](config-management.md).

`commit` is refused if another session changed the running configuration meanwhile: the
CLI sends the hash of the configuration the candidate was built on, the router compares it,
and the CLI then enters your lines again on top of the new configuration for you to check
and commit. Without commit mode the same happens line by line, and the lines are applied on
top at once.
Commit mode applies to the CLI only; the web UI and API always apply what they post.
`write memory` is still needed to keep a committed change across a restart.

Rollbacks (`rollback configuration`, `configure replace`, a confirmed change that runs out)
are changes like any other: they go through the same comparison, unit by unit, so they
interrupt only what differs.

## What each change does

Classes:

1. **Update**: applied to the running instance, nothing is reset.
2. **Resource restart**: one neighbor, interface, VRF or service is rebuilt.
3. **Instance restart**: one protocol instance is rebuilt; others keep running.
4. **Full restart**: the whole router.

| Configuration | Class | Notes |
|---|---|---|
| `hostname`, interface `description`, `service commit-mode`, `service interface-naming`, secrets | 1 | No protocol is involved |
| Static routes (`ip route`, `ipv6 route`), also in a VRF | 1 | Only the changed prefixes |
| Interface addresses and `vrf forwarding` | 1 | Only the changed addresses; a changed subnet resets the adjacencies on that interface. A VRF change takes the link down and up once. |
| `mtu` | 1 | |
| Layer 2: VLANs, switchports, port-channels and LACP | 1 | The kernel is given only the differences |
| Firewall, NAT, NAT64, access lists | 1 | The ruleset is replaced in one kernel transaction. Existing connections are tracked through it. |
| SSH server and users | 1 | |
| Route-maps, prefix, community and AS-path lists | 1 | Every BGP session is soft-reset (route refresh). A peer that supports neither route refresh nor stored routes is reset. |
| Neighbor route-map, prefix-list, weight, `send-community`, soft reconfiguration, advertise map, description | 1 | Only that neighbor is evaluated again |
| Neighbor `next-hop-self [all]`, `next-hop-unchanged`, `as-override`, `remove-private-as` | 1 | Only that neighbor: its routes are sent again (soft out), no route refresh is asked for and the session stays up |
| BGP `network`, `redistribute`, `aggregate-address`, `maximum-paths`, best-path options | 1 | |
| BGP timers | 1 | Used by sessions established afterwards |
| BGP neighbor added or removed | 2 | Only that neighbor |
| Neighbor `bfd` with its mode, `strict-mode` and profile, on the neighbor or its peer group, also in VRFs and for neighbors of a listen range | 1 | Nothing: BGP sessions stay up, see [below](#bfd-of-a-running-neighbor) |
| Neighbor remote AS, password, families, addresses, TTL and other session settings | 2 | Only that session |
| Peer group, also of a VRF | 2 | Neighbors that inherit a changed session setting |
| Listen ranges and limit of a VRF | 3 | BGP and the routes of that VRF |
| BGP router ID, local AS, listen address, confederation, cluster ID, dampening, listen ranges, graceful restart, default local preference, `neighbor all activate` (mDNS) | 3 | The default instance; VRF BGP, EVPN, the mesh and mDNS follow it |
| OSPF, OSPFv3 cost, priority, timers, BFD, redistribution, `maximum-paths`; OSPFv2 authentication and keys, area ranges, NSSA options, area authentication, virtual links, `summary-address` | 1 | LSAs are re-originated and SPF runs; adjacencies stay. A hello or dead interval or a key that no longer matches the neighbor drops it when the dead interval ends, as anywhere. |
| OSPF, OSPFv3 interface added or removed | 1 | Other adjacencies stay |
| OSPF, OSPFv3 interface area, network type, passive; OSPFv3 authentication and instance ID | 2 | Adjacencies on that interface |
| `router ospfv3`: one address family added, removed or changed | as the lines above, for that family | The other family's adjacencies and routes stay |
| OSPF area type (normal, stub, NSSA), OSPFv3 areas, default area, router ID | 3 | |
| IS-IS metric, priority, hello and CSNP timers, BFD, redistribution, default originate, overload, maximum paths | 1 | LSPs are re-originated and SPF runs; adjacencies stay |
| IS-IS interface added or removed | 1 | Other adjacencies stay |
| IS-IS circuit type, network type, passive, authentication | 2 | That circuit |
| IS-IS NET, is-type, metric style, dynamic hostname, area or domain authentication | 3 | |
| BFD profiles and configured peers | 1 | Up sessions renegotiate timers with a poll sequence and stay up |
| VRF added or removed | 2 | Only that VRF and what is in it |
| VRF static routes, neighbors, networks, redistribution, import and export maps | 1 | |
| Route targets of a VRF without `vni`, `wireguard-overlay` and multicast VPN | 1 | The routes are exported and imported again; sessions, interfaces and PPPoE clients of the VRF stay |
| VRF RD, route targets (other VRFs), label, table, VNI | 2 | That VRF is rebuilt, sessions included |
| GRE tunnel | 2 | That tunnel |
| `interface LoopbackN` added or removed | 1 | Only that device; other loopbacks stay |
| `interface pw-etherN` added or removed | 1 | Only that device pair; an `xconnect` on it is (re)signalled by the L2VPN unit |
| `l2vpn xdp-mode` | 1 | The decapsulation programs move to the other hook; many drivers take the link down for a moment |
| `tunnel source <interface>`, `update-source <interface>` | 2 | The tunnel or session that uses it |
| WireGuard interface and peers | 1 | Devices are updated in place; unchanged peers keep their handshakes |
| WireGuard mesh, VRF `wireguard-overlay` | 1 | Only tunnels and peers that differ. The site ID or metrics listener: 3. |
| DHCP server | 2 | Leases are carried over for addresses the pools still serve. Routing is not touched. |
| DHCPv6 server | 2 | Bindings not in the lease file are lost; clients renew. RA restarts with it. |
| DNS, router advertisements, mDNS, web UI, LLDP | 2 | DNS loses its cache |
| PPPoE | 2 | Only the changed session, and those in a VRF that is rebuilt (the dial interface's or the source port's) |
| WAN uplink | 2 | DHCP and prefix delegation start over |
| PIM | 3 | |
| Spanning tree settings (`rstp`, `mst`, `rapid-pvst`): priorities, costs, guards, MST mapping, VLANs, ports | 1 | Only ports whose role changes are affected |
| Spanning tree mode | 3 | Ports block and converge again |
| MPLS and LDP | 3 | LDP sessions re-establish. Adding or removing a VRF does not restart it. |
| EVPN VTEP or VNIs | 3 | EVPN routes are withdrawn and learned again. VXLAN devices of kept VNIs stay; removed ones are deleted, their bridge is left. |
| `ip routing` / `ipv6 unicast-routing` | 1 | Sets the kernel switch |
| Local API address, `install_routes` (JSON only) | 4 | The daemon restarts: the API socket is how the change arrives, and route installation is fixed when the kernel table is opened |

## Measured disruption

[lab/reconfig.sh](../lab/reconfig.sh) changes a converged router that is forwarding to FRR
and reads the session and adjacency counters on the FRR side. Four flows send a ping every
0.1 s, so one lost packet is about 0.1 s of outage.

| Change | What was reset | Packets lost |
|---|---|---|
| About 40 changes: hostname, description, static route, neighbor add and remove, redistribution, route-map, OSPF cost, IS-IS metric, BFD timers, DHCP, DNS, firewall, web UI, SSH, GRE, WireGuard interface, VRF add and remove | Nothing. No route left a kernel table, no BGP TCP connection opened or closed. | 0 |
| BFD with strict mode added to the EVPN neighbor, removed, added again; up with FRR, its profile changed | Nothing. No BGP TCP connection opened or closed. | 0 |
| Password on the EVPN neighbor, then removed | That BGP session | About 50 (5 s) on the two EVPN flows, 0 on the others |
| OSPF interface in area 1 made passive and back | That adjacency | 0 |
| IS-IS LAN circuit made point-to-point and back | The adjacencies on that circuit | 0 |
| VNI added and removed (EVPN instance restart) | No session or adjacency | 0 or 1 on the EVPN L2 flow |
| A refused change, a listener that cannot start, commit mode | Nothing | 0 |
| 200 changes in a row | Nothing. Goroutines, file descriptors and kernel links did not grow. | 0 |

The WireGuard mesh, MPLS and LDP, PIM, rapid spanning tree, LACP, PPPoE, WAN and NAT64 are
not part of this lab: their behaviour in the table above is by design and unit test, not
measured under traffic.

## BFD of a running neighbor

- **Added:** the BFD session starts beside the BGP session. As long as it has never been up
  it changes nothing, so the neighbor may get its `bfd` line later. From the first Up on, a
  Down resets the BGP session as usual.
- **`strict-mode`:** holds back only a session that is not established yet. One that is up
  stays up while BFD comes up. Capability 74 is sent with the next OPEN.
- **Profile:** the BFD session takes the new timers with a poll sequence and stays up. Other
  clients of the same BFD session (OSPF, static routes) get them too; a `peer` entry under
  `bfd` keeps its own.
- **Mode** (`single-hop`, `multi-hop`): another BFD session starts and the old one ends.
- **Removed:** the router says AdminDown before it drops the BFD session, unless another
  client still uses it. For BGP on the other side this is no failure (RFC 5882 section 4.2),
  and bgprouter treats a neighbor's AdminDown that way. FRR (seen with 10.2.1) does not:
  it sends a Cease (BFD Down). When FRR removes its own `bfd` line, it says plain Down, which
  looks like a failure to this router. So once BFD was up with FRR, the session is reset once
  when either side removes it, and comes back after some seconds.

## Limitations

- An interface restart class of 2 for IGPs means the neighbor on that link learns of it
  by its dead or hold timer; no goodbye is sent.
- Class 3 restarts withdraw the protocol's routes until it converges again. Graceful
  restart is not used to hide it.
- A newly added LDP-facing VRF label can collide with a label LDP already advertised for
  a prefix. Give the VRF an explicit label if so.
- Rollback restores the configuration, not protocol state: what was restarted to reach
  the new configuration restarts again. A unit whose start failed is stopped first, so
  whatever it had set up before the failure (a listener, a goroutine, a kernel device)
  is taken back before it starts again, and at startup a failed start leaves nothing
  running.
- Failures that appear later than 300 ms after a change (an interface that never comes
  up) do not roll it back; `show processes` reports them and they are retried.
