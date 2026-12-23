# HSRP: a redundant default gateway, as on Cisco

HSRP does what [VRRP](vrrp.md) does with Cisco's protocol: two or more routers on a LAN
share a gateway address; one is active and answers for it, one is standby, and the others
listen. Use it to run a bgprouter next to a Cisco router that already speaks HSRP, or to
keep a configuration written with `standby`. Between bgprouters both protocols work;
VRRP is an open standard, fails over in about three seconds instead of ten with its
defaults, and has sync groups.

Both versions, IPv4 and IPv6, are spoken. Nothing runs until an interface has a group with
an address.

## Example

```
track 1 interface wan line-protocol
!
interface eth0
 ip address 192.0.2.2 255.255.255.0
 ipv6 address 2001:db8:1::2/64
 standby version 2
 standby 1 ip 192.0.2.1
 standby 1 priority 110
 standby 1 preempt delay minimum 30 reload 60
 standby 1 authentication md5 key-string EXAMPLE-KEY
 standby 1 track 1 decrement 20
 standby 1 name LAN
 standby 6 ipv6 autoconfig
 standby 6 ipv6 2001:db8:1::1/64
 standby 6 priority 110
 standby 6 preempt
```

The other router has the same lines with its own addresses and the default priority of 100.
Check with `show standby brief`: one router `Active`, the other `Standby`.

## Commands

Under `interface NAME`. The group number may be left out, which means group 0; the running
configuration then shows `standby 0 ...`. Groups are 0-255 in version 1 and 0-4095 in
version 2. A group number is for IPv4 or for IPv6, not both, on one interface.

| Command | Meaning | Default |
|---|---|---|
| `standby [N] ip [A.B.C.D]` | Creates the group. Without an address the router learns it from the active router | - |
| `standby [N] ip A.B.C.D secondary` | A further virtual address | - |
| `standby [N] ipv6 autoconfig` | IPv6 group (version 2); its link-local address is made from the virtual MAC: `fe80::5:73ff:fea0:N` | - |
| `standby [N] ipv6 FE80::X` | The same with a link-local address of your choice | - |
| `standby [N] ipv6 X:X::X/M` | A global virtual address beside the link-local one | - |
| `standby [N] priority <0-255>` | Higher wins; equal: the higher interface address | 100 |
| `standby [N] preempt [delay [minimum S] [reload S] [sync S]]` | Take over from an active router of lower priority. `minimum`: after hearing it for this long; `reload`: the same after the router has started; `sync`: until [conntrack sync](ha.md) has the peer's table, at most this long | no preemption |
| `standby [N] timers H HOLD`, with `msec` before either | Hello interval and hold time: 1-254 s or 15-999 ms, 2-255 s or 50-3000 ms. The hold time must be longer than the hello. Without the command the timers of the active router are used | 3 and 10 |
| `standby [N] track T [decrement D]` | While the [track object](policy-routing.md#track-objects) is down, take D off the priority; several add up | 10 |
| `standby [N] track T shutdown` | While it is down, the group is in `Init` and gives everything up | - |
| `standby [N] authentication [text] WORD` | A password of up to 8 characters, readable on the wire: against mistakes, not attackers | `cisco` |
| `standby [N] authentication md5 key-string KEY [timeout S]` | MD5 digest. With `timeout` the previous key is still accepted for S seconds after a change | - |
| `standby [N] authentication md5 key-chain NAME` | MD5 with the keys of a `key chain` and their lifetimes | - |
| `standby [N] name WORD` | Name of the group, for `follow` and for [synchronisation](ha.md) | `hsrp-INTERFACE-N` |
| `standby [N] follow WORD` | Have the state of the named group; the group sends no messages of its own, only its gratuitous ARP. For many VLANs with one election | - |
| `standby [N] mac-address H.H.H` | This virtual MAC instead of the well-known one. Set it on all routers | see below |
| `standby version 1\|2` | For all groups of the interface. The versions do not understand each other | 1 |
| `standby delay [minimum S] [reload S]` | The interface's groups wait after the interface came back, and after the router started | 1 and 5 |
| `standby use-bia` | Answer with the interface's own MAC instead of the virtual one | virtual MAC |

Each line has a `no` form; `no standby N` removes a group, `no standby` group 0.

Priority, preemption, timers, tracking, authentication and secondary addresses change while the
group runs. Another first address, `mac-address`, `use-bia`, `version` or `follow` restarts the
group: an active router resigns first, so the standby takes over.

JSON: `hsrp[]` with `interface`, `id`, `family`, `address`, `secondary`, `priority`,
`preempt`, `preempt_delay_minimum`, `preempt_delay_reload`, `preempt_delay_sync`,
`hello_ms`, `hold_ms`, `tracks`, `name`, `follow` and the authentication; and
`hsrp_interfaces[]` with `interface`, `version`, `use_bia` and `delay`.

## Show commands

| Command | Shows |
|---|---|
| `show standby` (`all`) | Each group as IOS prints it: state and reason, state changes, addresses, virtual MAC, timers, authentication (never the key), preemption, active and standby router, priority with tracked objects, name, message counters |
| `show standby brief` | One line per group; `P` means that it preempts |
| `show standby INTERFACE [N] [brief]` | The groups of an interface, or one |
| `show standby vrf NAME [brief]` | The groups in a VRF |

`GET /api/hsrp` (`?vrf=NAME`) has the same as JSON, and `show redundancy` includes the
groups. State changes are logged as `HSRP state`.

## How it works

- **States.** `Init`, `Learn` (no address known), `Listen`, `Speak` (candidate),
  `Standby`, `Active`, as in RFC 2281. A router that stops, or loses a tracked object with
  `shutdown`, resigns, and the standby takes over at once. A router that dies is replaced
  after the hold time.
- **Messages.** UDP port 1985, to 224.0.0.2 (version 1) or 224.0.0.102 (version 2), and
  UDP port 2029 to ff02::66 for IPv6, always with a hop limit of 1. `input-policy drop` and
  the zone firewall let them in on the interfaces with a group.
- **Virtual MAC.** `0000.0c07.acXX` in version 1, `0000.0c9f.fXXX` in version 2,
  `0005.73a0.0XXX` for IPv6, with the group in the last digits. A host keeps its ARP entry
  through a failover; only the switch learns a new port, from the gratuitous ARP the new
  active router sends.
- **On the interface itself.** The interface accepts the virtual MAC beside its own. A small
  eBPF classifier (`bgprouter_vmac` in `tc filter show dev IF ingress`) gives the
  frames for it to the router as if they were for the interface's MAC, and the router
  answers ARP and neighbor solicitations for the virtual addresses itself. So access
  lists, zones, NAT, QoS and policy routing of the interface apply to traffic for the
  virtual gateway, which is not so with VRRP's `virtual-mac`.
- **Without eBPF** or on a port that refuses a second MAC, the group answers with the
  interface's own MAC, as with `use-bia`, and says so in the log.
- **Addresses.** While active, the virtual addresses are on the interface as `/32` and
  `/128`; what a crash leaves is removed at the next start. The virtual IPv6 link-local
  address is only answered for in neighbor discovery and is not on the interface: it works
  as a gateway but does not answer a ping.

## With HA pairs

[Conntrack and configuration synchronisation](ha.md) follow HSRP as they follow VRRP. The
group's `name` takes the place of VRRP's `sync-group`:

```
interface eth0
 standby 1 name LAN
redundancy
 conntrack sync group LAN
 config sync source vrrp-master group LAN
```

HSRP has no sync groups. Where the LAN and the outside must move together, give both groups
the same priority and the same `track` lines, or let one `follow` the other.

## Dataplanes and limits

- Kernel: complete. VPP: the interface of a group stays in the kernel (`show dataplane`
  names the reason `HSRP`), as for VRRP.
- **Not tested against a Cisco router**: no other open implementation was available either.
  The messages are checked against packet captures and MD5 vectors from real routers.
- Version 1 cannot carry timers in milliseconds: configure them on every router.
- For IPv6 with MD5 the address field of the digest is sent as zero; what IOS puts there is not
  documented.
- Not there: router advertisements from the virtual link-local address, `standby redirects`
  (ICMP redirects to virtual addresses), `standby mac-refresh`, the HSRP MIB and its
  notification, interface state advertisements (ignored on receipt).
- GLBP is not implemented: Cisco never published its packet format, and what is public is
  guesswork by its own account (see the [feature tracker](feature-tracker.md#gateway-redundancy)).

Sources: RFC 2281; for version 2, IPv6 and MD5, which no RFC describes, the HSRP dissector of
Wireshark (`packet-hsrp.c`), the vectors of John the Ripper (`hsrp_fmt_plug.c`), and the
captures in tcpdump's test suite.

## Lab

`bash lab/hsrp/verify.sh` (in your private Docker daemon, or `bash lab/test.sh
network:hsrp`) runs two routers with hosts on two LANs, in the global table and in a VRF:
version 2 with fast timers, MD5, IPv6, a secondary address and a following group, and
version 1 with the defaults. It checks the virtual MACs hosts see, an access list on
traffic to the virtual MAC, a planned stop, a crash and a preemption with the lost packets
counted, tracking, a wrong key, live changes and that nothing is left after removal.
`bash lab/ha/verify.sh` runs the HA pair with HSRP groups too.

## Troubleshooting

| Symptom | Check |
|---|---|
| Both routers are active | They do not hear or do not believe each other. `show standby`: received messages stay at 0 (a filter, a switch, another `standby version` or group number), or `with bad authentication` counts (another key or password) |
| `Init` with a reason | The reason says it: `standby delay`, a tracked object with `shutdown`, interface down, no IPv4 address in the virtual address's subnet |
| Stays in `Learn` | The group has no address and no active router told it one: configure `standby N ip A.B.C.D` on at least one router |
| The better router does not take over | HSRP does not preempt by default: `standby N preempt` |
| Hosts lose the gateway for a while after a failover, though the new router is active | The switch did not learn the virtual MAC on its new port: port security, or a static MAC entry. `standby use-bia` avoids the moving MAC |
| A warning that the group uses the interface's own MAC | The kernel or the port does not support the classifier or a second MAC. The group works; hosts learn the new MAC from gratuitous ARP |
