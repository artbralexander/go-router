# Multi-WAN: several uplinks, failover and load balancing

A router with more than one Internet uplink (two DHCP cable or fibre links, a PPPoE line
and a static one, an LTE backup) can use them together: each uplink has its own default
route and its own health check; the healthy uplinks with the best metric carry new
connections, shared by weight; and every connection stays on the uplink it started on, so
that NAT and the far end see one address for its whole life. When an uplink fails, new
connections go to the others at once; when it comes back, new connections use it again.

IOS has no command for this (it uses tracked static routes and PBR); `wan uplink` is an
extension in the IOS style. Nothing is balanced until an uplink is configured.

The code is in [mwan.go](../mwan.go) (model, validation, the nftables script, the rules),
[mwan_run.go](../mwan_run.go) (health, failover, routes), [mwan_linux.go](../mwan_linux.go)
(kernel), [ios_mwan.go](../ios_mwan.go) (grammar), [ha.go](../ha.go) (further DHCP
clients, the unit, the API) and [cli_ha.go](../cli_ha.go) (`show wan uplinks`).

## Example

Two DHCP uplinks, the first preferred three to one, both NATed to their own address, each
watched by a ping through it to a server on the Internet:

```
interface eth0
 ip address 192.168.1.1 255.255.255.0
 ip nat inside
!
interface eth1
 ip address dhcp
 ip nat outside
!
interface eth2
 ip address dhcp
 ipv6 address autoconfig
 ip nat outside
!
access-list 1 permit 192.168.1.0 0.0.0.255
ip nat inside source list 1 interface eth1 overload    ! per uplink: NAT to its own address
ip nat inside source list 1 interface eth2 overload
!
ip sla 1
 icmp-echo 9.9.9.9 source-interface eth1               ! the probe leaves through eth1
  frequency 5
ip sla schedule 1 life forever start-time now
ip sla 2
 icmp-echo 9.9.9.9 source-interface eth2
  frequency 5
ip sla schedule 2 life forever start-time now
track 1 ip sla 1 reachability
 delay down 15 up 30                                   ! hold-down against flapping
track 2 ip sla 2 reachability
 delay down 15 up 30
!
wan uplink ISP1
 interface eth1
 ip next-hop dhcp
 track 1
 weight 3
!
wan uplink ISP2
 interface eth2
 ip next-hop dhcp
 ipv6 next-hop autoconfig
 track 2
 flush-connections
```

For active/standby instead of sharing, give the backup a higher metric (`metric 2`): it
carries traffic only while no uplink of metric 1 is healthy.

## Commands

Global configuration:

| Command | Meaning | Default |
|---|---|---|
| `wan uplink WORD` | Configure an uplink (mode `config-wan-uplink`); `no wan uplink WORD` removes it. At most 7 | - |
| `wan load-balance hash source-address` | Choose the uplink of a new connection by a hash of its source address, so that each client keeps one uplink (sites that check the client address across connections, such as banks). Without it, each new connection draws an uplink by weight | per connection |
| `wan load-balance distance <1-255>` | Administrative distance of the uplinks' default route in the routing table, to rank it against static or BGP defaults | 1 |

In `wan uplink` mode:

| Command | Meaning | Default |
|---|---|---|
| `interface IFNAME` | The uplink's interface: Ethernet, VLAN, `pppoeN`, a tunnel. One uplink per interface | required |
| `ip next-hop A.B.C.D` | The IPv4 gateway, directly connected | - |
| `ip next-hop dhcp` | The gateway the interface's DHCP client learned (`ip address dhcp` on the interface); follows renewals and changes | - |
| `ip next-hop interface` | Out of the interface without a gateway (PPPoE, point-to-point tunnels) | - |
| `ipv6 next-hop X:X::X` | The IPv6 gateway (global, or link-local of the interface) | - |
| `ipv6 next-hop autoconfig` | The default router from the interface's router advertisements | - |
| `ipv6 next-hop interface` | Out of the interface without a gateway | - |
| `track <1-1000>` | The uplink is healthy only while the track object is up | healthy while its link is up and it has a gateway |
| `weight <1-255>` | Its share of the new connections among the active uplinks | 1 |
| `metric <1-255>` | Preference: only the healthy uplinks with the lowest metric (per family) carry traffic | 1 |
| `flush-connections` | When the uplink goes down, delete its connections from the connection table, so that they start again through another uplink instead of waiting for timeouts | keep them |
| `shutdown` | Take the uplink out of service | in service |
| `description LINE` | Free text | - |

An uplink needs an `ip next-hop`, an `ipv6 next-hop`, or both; it carries only the
families it has a gateway for. Every line has a `no` form.

Several DHCP clients: with uplinks, every interface may have `ip address dhcp`, as long as
an uplink uses it with `ip next-hop dhcp`. The first WAN interface (the one with prefix
delegation, classless routes or a default-router distance, otherwise the lowest name)
keeps all DHCP client options; the others take plain `ip address dhcp`. The DHCP clients
install no default route of their own then: the uplink does. The DNS servers of every
lease are used by the DNS forwarder.

JSON: `multi_wan` (`uplinks[]` with `name`, `description`, `interface`, `next_hop`,
`next_hop6`, `track`, `weight`, `metric`, `flush_connections`, `shutdown`; `hash`
(`source`), `distance`), and `wan_extra[]` for the further DHCP clients (same fields as
`wan`).

## Health

An uplink is **down** while it is shut down, its interface is missing or down, it has no
gateway (no DHCP lease yet, no router advertisement), or its track object is down. Among
the uplinks that are up, those with the lowest metric are **active**, the others
**standby**; IPv4 and IPv6 are decided separately.

Health checks are `ip sla` operations ([policy-routing.md](policy-routing.md)) with
`source-interface` set to the uplink's interface: ICMP echo, TCP connect, HTTP or DNS to a
server beyond the provider, so that an upstream failure is found even when the Ethernet
link stays up. Such a probe always leaves through its uplink, also while the uplink is
down (each uplink keeps its own routing table). `delay down` and `delay up` on the track
object are the hold-down timers, and a track `list` (boolean or threshold) can combine
several probes, for example "down only when two of three targets fail". The uplinks
follow a track change and a link change at once, and check links and gateways every
second as well. The kernel drops the routes through a link that goes down; they are
written again as soon as the link monitor reports the link back, or that an interface or
address changed at all (a short flap), because until then
the uplink's own probe, bound to the link, finds no route in the uplink's table, is
sent on-link, fails, and would take the uplink down again just after it came back.

Transitions are logged: `multi-wan uplink down` (with the reason) and `multi-wan uplink
up`.

## How traffic is steered

- **New connections from the inside** (any interface that is not an uplink and not in
  another VRF) get an uplink by weight, or by the hash of their source address, among the
  active uplinks of their family. The choice is stored in the connection's conntrack mark.
- **Every packet of a marked connection** gets the mark back and is routed by the uplink's
  table, but only where the main table has nothing more specific than its default route:
  traffic to the LAN, VPNs and other routes stays as it is.
- **Connections opened from outside** (a port forward through an uplink) are marked with
  that uplink, so their replies leave through it.
- **The router's own traffic** uses the default route in the main table: protocol `wan`,
  multipath over the active uplinks with their weights. A socket bound to the uplink's
  interface or sending from its address uses the uplink's table.
- **NAT**: give each uplink interface its own `ip nat inside source ... interface IFNAME
  overload` (or a pool): the NAT statement whose interface the packet leaves on applies.
- **Policy routing to one uplink**: a route-map with `set ip next-hop verify-availability
  GATEWAY SEQ track N` (see [policy-routing.md](policy-routing.md#policy-based-routing))
  sends chosen traffic to one uplink with a fallback; policy routing runs before the
  balancing.
- **When an uplink fails**, its connections keep their mark: they cannot reach the far end
  through the failed uplink, and they die by timeout or retransmission. With
  `flush-connections` they are deleted at once, and the next packet starts a new
  connection on a healthy uplink (TCP needs the application to reconnect; UDP and ICMP
  flows continue).

Kernel objects, for troubleshooting:

| Object | Value |
|---|---|
| Packet and connection marks | uplink number N (1-7, by name) in bits 24-26: `N << 24`, mask `0x07000000` |
| Routing tables | `1000300 + N`: the uplink's default route(s), kept while it is down |
| ip rules | `600+N` from the uplink's address (IPv4) or delegated prefix (IPv6) → main without its default, `610+N` from the address or prefix → its table, `620+N` the mark → main without default, `630+N` the mark → its table, `640+N` output interface → its table |
| nftables | `table inet bgprouter_mwan` |
| Default route | protocol `wan` in the main table (or the VRF's) |

## IPv6 prefix delegation on several uplinks

Each uplink with a DHCP client can ask its ISP for a prefix of its own. Put
`ipv6 dhcp client pd [hint ::/N]` on every uplink interface that should get one; LAN
interfaces with `ipv6 address dhcp-pd subnet-id N` then take subnet N of **every**
delegated prefix, so LAN hosts autoconfigure one address per uplink:

```
interface eth1
 ip address dhcp
 ipv6 dhcp client pd hint ::/56
!
interface eth2
 ip address dhcp
 ipv6 dhcp client pd hint ::/56
!
interface eth4
 ipv6 address dhcp-pd subnet-id 1
 ipv6 nd ra
!
wan uplink ISP1
 interface eth1
 ip next-hop dhcp
 ipv6 next-hop autoconfig
!
wan uplink ISP2
 interface eth2
 ip next-hop dhcp
 ipv6 next-hop autoconfig
```

What the router does with the prefixes:

- **Source routing.** A packet from an uplink's delegated prefix leaves through that
  uplink (rules `600+N` and `610+N` in `ip -6 rule`, the IPv6 twins of the rules for the
  uplink's IPv4 address). Without this the other ISP would drop it (BCP 38). The
  balancer's choice applies only to IPv6 sources outside the delegated prefixes.
- **Deprecation on failure.** While an uplink is down (link, probe or shutdown), router
  advertisements carry its LAN prefixes with preferred lifetime 0 and a valid lifetime of
  at most two hours (hosts ignore a shorter one, RFC 4862). Hosts keep the address but
  open new connections from another uplink's prefix. `show wan uplinks detail` says
  `deprecated on the LANs`, and the log says `multi-wan: LAN prefixes of a failed uplink
  deprecated`.
- **Recovery.** When the uplink is healthy again, the next advertisement carries the
  delegated lifetimes and hosts prefer the address again (`multi-wan: LAN prefixes of an
  uplink preferred again`).

Rules and limits:

- The first WAN interface must request a prefix when any other one does: it is the
  lowest interface with `ipv6 dhcp client pd` unless one interface has a static or PPPoE
  address, classless routes or a default-router distance. A further interface takes
  `ip address dhcp` and `ipv6 dhcp client pd` only.
- Every prefix numbers the same LAN interfaces with the same subnet IDs.
- The DHCPv6 server's address pools (`ipv6 dhcp pool` with `address prefix` from the
  delegated prefix) follow the first interface's prefix only: a pool takes one delegated
  prefix. SLAAC hosts get an address from every uplink.
- Connections already open from a failed uplink's address cannot move: they end when the
  application gives up. Only new connections use the other prefix.
- A prefix delegated through an uplink that is down still routes to its table, which has
  no default route then, so such packets fall through to the main table's default route
  and the other ISP drops them. That is what the deprecation avoids for new connections.

## Show commands

| Command | Shows |
|---|---|
| `show wan uplinks` | One line per uplink: state (active, standby, down, shutdown), gateways, track, weight, metric, share of new IPv4 and IPv6 connections, since when, and why it is down |
| `show wan uplinks detail` | Also the interface and DHCP client state, the address, gateways per family, the prefix delegated through the uplink and whether its LAN prefixes are preferred or deprecated, the mark and table, changes, flushed connections, and the new connections the balancer gave it |

`GET /api/multi-wan` returns the same as JSON, and `GET /api/wan/uplinks` the status of
the further DHCP clients.

## Dataplanes and limits

- **VPP**: rejected (`multi-wan: needs the kernel dataplane`): VPP forwards without the
  connection marks and the rules. The further DHCP clients' interfaces stay in the kernel
  (`show dataplane` reason `WAN`).
- **VRF**: the uplinks may be in a VRF (all in the same one); the default route and the
  rules then use the VRF's table.
- At most 7 uplinks (three mark bits).
- **DHCPv6 prefix delegation** works on every DHCP uplink (see
  [above](#ipv6-prefix-delegation-on-several-uplinks)), but the DHCPv6 server's address
  pools follow the first uplink's prefix only. An IPv6-only uplink (prefix delegation
  without `ip address dhcp`) can only be the first WAN interface.
- The static WAN mode (`wan` with a static address in JSON) cannot be combined; give the
  interface an address and the uplink `ip next-hop`.
- Connections are not moved back when a better uplink recovers: only new connections use
  it.
- A balanced connection needs the conntrack entry: connections that the firewall does
  not track (`notrack`) are routed by the main table's multipath route.
- Two routers in a VRRP pair do not share their connection tables (see
  [vrrp.md](vrrp.md)).

## Lab

`bash lab/mwan/verify.sh` (in your private Docker daemon) builds a LAN host, two ISPs
with DHCP servers and an Internet server in network namespaces and checks: both leases
and per-uplink tables, failover order, a long-lived connection and its mark, weighted
balancing (3:1), per-source hashing, an upstream failure with the link up (probe), flushing,
recovery, a link failure, IPv6 balancing, DHCPv6 prefix delegation from both ISPs (a
SLAAC address per prefix on the LAN host, source routing through each ISP with BCP 38
filters upstream, deprecation of the failed uplink's prefix on the host and its return to
preferred), a DHCP gateway change, and that removing the
uplinks removes every rule, table and the nftables table. Then `lab/mwan/vrf.sh` repeats
the core in a VRF (`cust`: both uplinks with static next hops and the LAN): probes bound
to the uplinks, the VRF's multipath default and an empty global default, rules that look
up the VRF's table and never the main one, the global table still in use for management,
balancing of 40 flows, failover by probe and by link, recovery, and removal.

## Troubleshooting

| Symptom | Check |
|---|---|
| Uplink `down (no DHCP lease)` | `show wan uplinks detail`, `show dhcp client`; the interface needs `ip address dhcp` |
| Uplink down by its track although the link works | The probe must use `source-interface` of the uplink; `show ip sla statistics` shows its return code |
| All traffic leaves through one uplink | Weights and metrics: only the lowest metric carries traffic; `show wan uplinks` shows the share |
| Connections break when an uplink recovers | They should not: check that each uplink has its own NAT statement (otherwise NAT may pick the wrong address) |
| Traffic to an uplink's own subnet leaves through the other uplink | Not possible: connected routes are more specific than the default and win |
| A LAN host's IPv6 connections fail from one prefix | `ip -6 rule` must show `from PREFIX lookup 100030N` for that uplink's delegated prefix; `show wan uplinks detail` shows the prefix. An ISP drops packets from the other ISP's prefix, so a missing rule breaks them |
| Hosts keep using a failed uplink's prefix | `show wan uplinks detail` must say `deprecated on the LANs`; the LAN needs `ipv6 nd ra`. Hosts only stop choosing the address for new connections; open ones end on their own |
| Something else marks packets in bits 24-26 | Marks in those bits belong to multi-WAN; other features must use other bits |
