# VRRP: a redundant default gateway

[HSRP](hsrp.md) does the same with Cisco's protocol, to work beside a Cisco router.

VRRP (version 3, RFC 9568) lets two or more routers share a gateway address on a LAN.
One router, the master, owns the address and forwards for the hosts; the others listen
to its advertisements and take over when they stop. IPv4 and IPv6 are separate groups,
elected independently, and every group works in the interface's VRF.

The code is in [vrrp.go](../vrrp.go) (model, validation, packets, election),
[vrrp_run.go](../vrrp_run.go) (the groups and sync groups),
[vrrp_linux.go](../vrrp_linux.go) (sockets and addresses), [ios_vrrp.go](../ios_vrrp.go)
(grammar) and [cli_ha.go](../cli_ha.go) (show commands). The first version came from the
`vrrp` branch.

## Example

Two routers, `r1` preferred, on the LAN 192.0.2.0/24; hosts use 192.0.2.254 and
2001:db8:1::fe as their gateway.

```
track 1 interface eth1 line-protocol          ! r1's uplink
!
interface eth0
 ip address 192.0.2.1 255.255.255.0           ! r2: 192.0.2.2
 ipv6 address 2001:db8:1::1/64                ! r2: 2001:db8:1::2
 vrrp 1 address-family ipv4
  description LAN gateway
  address 192.0.2.254 primary
  priority 150                                ! r2: leave out (100)
  preempt delay minimum 30
  track 1 decrement 60                        ! uplink down: 150 - 60 = 90 < 100
  sync-group LAN
 vrrp 1 address-family ipv6
  address 2001:db8:1::fe/64
  priority 150
  sync-group LAN
```

Both routers need the same groups with the same addresses; only the priorities differ.

## Commands

Under `interface NAME`, `vrrp <1-255> address-family ipv4|ipv6` enters the group's mode
(`config-if-vrrp`). A group number may be used once per family and interface.

| Command | Meaning | Default |
|---|---|---|
| `address A.B.C.D [primary\|secondary]` | Virtual IPv4 address. The first (`primary`, or the first without a keyword) must be a host address of the interface's IPv4 subnet; `secondary` adds more (at most 16) | - |
| `address X:X::X[/M]` | Virtual IPv6 address, global; the prefix length is ignored | - |
| `address FE80::N primary` | The virtual link-local address (needs `virtual-mac`) | derived from the virtual MAC: `fe80::200:5eff:fe00:2NN` |
| `priority <1-254>` | Higher wins; equal priorities: the higher interface address wins | 100 |
| `preempt delay minimum <0-3600>` | Take over from a master of lower priority only after hearing it for this long | preempt at once |
| `no preempt` | Never take over from a working master | preempt |
| `timers advertise <10-40950>` | Advertisement interval in milliseconds (a multiple of 10). The master's interval is the one the backups use | 1000 |
| `track <1-1000> decrement <1-255>` | While the track object is down, take the amount off the priority (never below 1). Several may be given; their decrements add up | - |
| `description LINE` | Free text, shown by `show vrrp` | - |
| `shutdown` | The group is configured but does not run | running |
| `virtual-mac` | Answer for the addresses with the virtual MAC `00:00:5e:00:01:NN` (IPv4) or `00:00:5e:00:02:NN` (IPv6) on a macvlan device (extension, see below) | the interface's own MAC |
| `sync-group WORD` | Groups with the same name fail over together (extension, see below) | - |

Each line has a `no` form. `no vrrp N address-family ipv4` under the interface removes
the group.

The IOS VRRPv2 one-line forms are accepted too and mean the IPv4 family:
`vrrp N ip A.B.C.D [secondary]`, `vrrp N priority P`, `vrrp N preempt [delay minimum S]`,
`vrrp N timers advertise <1-40>` (seconds), `vrrp N track T decrement D`,
`vrrp N description TEXT`, `vrrp N shutdown`. The running configuration shows them in the
address-family form.

### Version 2

`fhrp version vrrp v2` in global configuration makes every IPv4 group of the router speak
VRRP version 2 (RFC 3768), for a neighbor that has no version 3. IPv6 groups stay at version
3, the only one for them; `fhrp version vrrp v3` (or `no fhrp version vrrp v2`) goes back to
the default, version 3.

```
fhrp version vrrp v2
interface eth0
 vrrp 10 address-family ipv4
  address 192.0.2.254 primary
  timers advertise 1000
```

- All routers of a group must speak the same version, and in version 2 also have the same
  advertisement interval: others' advertisements are dropped, with a warning in the log that
  names the difference. So the interval must be whole seconds (1000-40000), or the
  configuration is refused.
- No authentication: RFC 3768 removed it. An advertisement with the password of RFC 2338
  is dropped with a warning; remove the password on the other router.
- `show vrrp` says `VRRP version 2`. Changing the version restarts the IPv4 groups.

Track objects come from [policy-routing.md](policy-routing.md#track-objects): an
interface's line protocol, an `ip sla` probe (an upstream gateway or a server behind it),
a route, or a list of these.

## How it works

- **Election (RFC 9568).** Every router starts as backup. A backup that hears nothing for
  three advertisement intervals plus a skew time (shorter for higher priorities) becomes
  master. A master that hears a higher priority, or an equal one from a higher address,
  becomes backup. A backup with preemption takes over from a master of lower priority (after
  the preempt delay); without preemption it waits until the master fails. A master that
  stops (the router shuts down, the group is removed or shut down) sends priority 0 so that
  a backup takes over after its skew time instead of three intervals.
- **Addresses.** The master adds the virtual addresses to the interface (`/32` and
  `/128`); a backup removes them. The host sees the interface's own MAC, and the master
  sends three gratuitous ARPs (IPv4) or unsolicited neighbour advertisements (IPv6, router
  and override flags set) when it takes over, so that hosts and switches move at once.
  Packets from the hosts arrive on the interface itself: access lists, zones, NAT inside
  and policy routing on that interface apply unchanged.
- **`virtual-mac` (extension).** The addresses go on a macvlan device named
  `vrN.IFINDEX.GROUP` with the virtual MAC and the alias `bgprouter:vrrp`, in the
  interface's VRF. Hosts then never need to learn a new MAC. The interface gets
  `arp_ignore=1` and `arp_announce=2` while such a group runs (the old values come back
  when the last one stops), so that it does not answer ARP for the virtual address with its
  own MAC. **Cost:** packets the hosts send to the gateway arrive on the macvlan device,
  not on the interface: firewall zones, access groups, `ip nat inside` and `ip policy`
  configured on the interface do not see them. Use it only where nothing is configured on
  the interface for the traffic that crosses it, or where a host's ARP cache cannot be
  trusted to follow a gratuitous ARP.
- **Advertisements** go to 224.0.0.18 or ff02::12 from the interface's address in the
  group's subnet (IPv4) or its link-local address (IPv6), TTL/hop limit 255. The checksum
  includes the pseudo-header, for IPv4 too, as FRR and keepalived do for VRRPv3. A raw
  `AF_PACKET` socket per group receives them before a macvlan device could.
- **Faults.** A group is in fault while its interface is missing, down, out of its VRF,
  or without the address advertisements come from. It releases the addresses and tries
  again every second.
- **Sync groups (extension).** Groups with the same `sync-group` name (for example the
  LAN and the WAN side of a router, or the IPv4 and IPv6 groups of a LAN) fail over
  together: each member runs with the lowest priority of the members (after their track
  decrements), and while any member is in fault (or shut down) the others go to backup
  and stay there. IOS has no such command for VRRP; it is what keepalived's
  `vrrp_sync_group` does. All members must be in the same VRF.
- **Changes.** Priority, preemption, the interval, tracking, description and sync group
  change in place: the group keeps its state. Addresses, `virtual-mac` and `shutdown`
  restart the group (a master resigns first).
- **Taking over waits for the addresses.** A new master puts its addresses on the interface
  before it sends its first advertisement: a router that says it is master and does not answer
  is worse than one that says nothing. That takes the connections of
  [conntrack synchronisation](ha.md), if there is any, and two short runs of `ip` for each
  address, milliseconds in all. There is no upper limit of its own: while something else holds
  the kernel's network lock (a container that starts, a driver that resets its card), the
  group waits for as long as that lasts. It sends nothing meanwhile, so a further backup takes
  over after three intervals and its skew time, as it would from a dead master, and the
  election settles between the two when the first one is done. Every group has a goroutine of
  its own: the other groups of the router, VRRP and HSRP, go on advertising. HSRP does the
  same.
- **Restart.** At start, and when it becomes backup, a group removes a copy of its
  addresses that an earlier run left on the interface; leftover macvlan devices with the
  `bgprouter:vrrp` alias are deleted when the VRRP unit starts.

## Show commands

| Command | Shows |
|---|---|
| `show vrrp` (`detail`) | Each group: state and why, how long, addresses, the MAC it answers with, interval, preemption, priority (effective and configured), tracked objects and their state, sync group, master address and interval, counters |
| `show vrrp brief` | One line per group: interface, group, family, priority, interval, preemption, state, master address, group address |
| `show vrrp interface NAME [brief]` | The groups of one interface |
| `show vrrp vrf NAME [brief\|detail]` | The groups of a VRF |

`GET /api/vrrp` (`?vrf=NAME`) returns the same as JSON. State changes are logged as
`VRRP state` with the interface, group, family, VRF, new and old state, master, priority and reason.

## Dataplanes and limits

- Kernel: complete. VPP: the interface of a group stays in the kernel (`show dataplane`
  names the reason `VRRP`), because the advertisements and the addresses need the
  kernel's interface.
- The router never owns a virtual address as its interface address (priority 255,
  "address owner", is not offered): the configuration rejects a virtual address that an
  interface already has.
- Authentication is not part of VRRPv3. The version is for the whole router
  ([version 2](#version-2)); a group that speaks both (`vrrpv2` in IOS XE's group mode) is
  not offered.
- Connection tracking state is synchronised only with `redundancy` / `conntrack sync`
  ([ha.md](ha.md)); without it NAT and stateful firewall connections through the master
  break at a failover and must be opened again. Plain routing is not affected.
- `vrrp delay minimum|reload` under an interface, split-brain detection and `show
  redundancy` are described in [ha.md](ha.md).
- IPv6 hosts that learn their default router from router advertisements use both
  routers' own link-local addresses and do not need VRRP; VRRP for IPv6 serves hosts with
  a configured gateway.

## Lab

`bash lab/vrrp/verify.sh` (in your private Docker daemon) starts two routers and a host in
network namespaces and checks, in the global table and in a VRF: the election, the
addresses on the master only, the host's traffic through the virtual gateway (IPv4 and
IPv6), master loss with gratuitous ARP, preemption after the delay, a tracked uplink
failure, a live priority change, a sync group following a fault, the virtual MAC mode and
cleanup.

`bash lab/vrrp/v2-frr.sh` runs version 2 against FRR's vrrpd: each side as master and as
backup, preemption, a planned stop and a killed master.

## Troubleshooting

| Symptom | Check |
|---|---|
| Both routers are master | They do not hear each other: `show vrrp` counts advertisements received; a firewall between them, different group numbers, families or address lists (advertisements whose addresses differ are ignored), or a switch that drops 224.0.0.18 / ff02::12 |
| `FAULT (... lost its address ...)` | The interface has no IPv4 address in the group's subnet, or no link-local address (IPv6) |
| Hosts keep the old router after a failover | Their ARP cache ignored the gratuitous ARP: use `virtual-mac` |
| Firewall rules or NAT do not apply to LAN traffic with `virtual-mac` | Expected: the packets arrive on the `vr4...` macvlan device (see above) |
| Priority does not drop when the uplink fails | `show track`: the object must be down; `show vrrp` lists each tracked object with its state |
| `SPLIT BRAIN: another master keeps advertising` | This router is master and hears another master that does not give way: the other does not hear this router (one-way loss, a filter). See [ha.md](ha.md#split-brain-delays-tracking) |
| A group stays in `INIT (vrrp delay reload: ...)` | `vrrp delay` on its interface holds it back; it starts when the time is up |
