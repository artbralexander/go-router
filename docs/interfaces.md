# Interfaces: link settings, addressing, neighbors and statistics

This is the operator guide for the layer 3 side of interfaces: what you can set on a port,
a subinterface or a loopback, and how to watch it. Switching (VLAN-aware bridge, trunks,
port-channels, spanning tree, MAC table, LLDP) is in [layer2.md](layer2.md); MTU, loopbacks
and subinterfaces are summarised here and detailed in [configuration.md](configuration.md).
The commands follow Cisco IOS / IOS XE. Nothing in this guide is on until it is configured.

| Feature | Command | Kernel object |
|---|---|---|
| Description | `description TEXT` | shown by `show interfaces`, `show interfaces description` |
| Administrative state | `shutdown` / `no shutdown` | link flag `IFF_UP` (and the VPP port's admin flag) |
| MAC address | `mac-address H.H.H` | the device's address; the original is restored on `no` |
| Speed, duplex | `speed N`, `duplex full\|half`, `negotiation auto` | ethtool link settings (`SIOCETHTOOL`) |
| Addresses | `ip address A M [secondary]`, `ipv6 address P/L` | interface addresses |
| Unnumbered | `ip unnumbered IF` | the other interface's IPv4 addresses as /32 |
| Subinterfaces | `interface eth1.100`, `encapsulation dot1q N [second-dot1q M]`, `encapsulation dot1ad N [dot1q M]` | 802.1Q / 802.1ad VLAN devices |
| Proxy ARP | `ip proxy-arp` | `net.ipv4.conf.IF.proxy_arp` |
| Proxy ND | `ipv6 nd proxy X:X::X` | `net.ipv6.conf.IF.proxy_ndp` and a proxy neighbor entry |
| Static ARP / ND | `arp [vrf V] A H.H.H arpa [IF]`, `ipv6 neighbor X IF H.H.H` | permanent neighbor entries |

## Administrative state

```
interface eth2
 shutdown
```

`shutdown` takes the link down: the kernel withdraws the connected routes and every route
through the interface, the routing protocols see the interface go down (OSPF and IS-IS
adjacencies drop, BGP sessions over it time out or go down with BFD), and the port stops
forwarding. The interface keeps its addresses and the rest of its configuration.

**A shut interface's addresses do not answer**, as on IOS. Linux by itself goes on
accepting traffic for the IPv4 address of a link that is down when it arrives on another
interface, so while the interface is shut the router removes the `local` routes behind its
addresses (`ip route show table local`; `table 1001` and so on in a VRF). `ip addr` and
`show ip interface` still list the addresses. The kernel puts the routes back when the
link comes up. The same goes for the subinterfaces of a shut port. In consequence:

- a BGP session with `update-source` on a shut interface, a loopback for example, ends by
  its hold timer and stays down until `no shutdown`; a service told to listen on that
  address cannot be reached, and cannot start there until the interface is up;
- an `ip unnumbered` interface has its own copy of the borrowed address and goes on
  answering for it when the interface it borrows from is shut;
- a VRRP virtual address is taken over by the other router, as for any link that is down;
- a link that is down by itself (no cable) still answers for its addresses.

The same holds when the link goes down by itself (a cable pulled, the peer gone): Linux
would flush the interface's IPv6 addresses and not restore them, so the router sets
`net.ipv6.conf.IF.keep_addr_on_down` to 1 on every interface it gives an IPv6 address (and
puts the old value back when the last one is removed).

Removing an IPv6 address within two seconds after it was set, for example with `configure
revert`, can take that long: while Linux still checks the address for duplicates, removing it
would also remove the anycast address of its subnet, which the other addresses there need.

`no shutdown` brings it back up. An interface that is not configured `shutdown` is brought
up by the router only when it changes it: removing `shutdown` sets the link up again, and
devices the router creates (subinterfaces, bridges, port-channels, loopbacks, tunnels) are
created up.

`shutdown` works on every interface the router manages except the system loopback `lo` and
PPPoE dialers (pppd owns those). On a switch port it stops the port; on a port-channel it
stops the whole channel. With `dataplane vpp` the VPP port is set administratively down as
well as its Linux mirror.

`show interfaces` says `administratively down` for such an interface;
`show interfaces status` says `disabled`.

## Interfaces that disappear and come back

An interface's device can go away and return under the same name while the router runs (a
USB or hot-plugged adapter, a reloaded driver, the interface of a virtual machine or
container), or appear only after the router has started. The kernel forgets the addresses,
the VRF and the subinterfaces with the device. The router gives the new one all of them back
within about a second, sets its MTU and link settings again, and brings it up unless it is
configured `shutdown`. The other interfaces are not touched. The log has `interface is back:
set up again interface=IF` and, for subinterfaces, `subinterface made again: the interface
under it is back`.

- A new device that is already in a bridge, bond or VRF that the router did not make is left
  there (`interface is in use elsewhere`, WARN). It is set up when it is released, and an
  interface with `vrf forwarding` moves to its VRF with the next configuration change.
- Only a new *device* counts: an address that somebody deletes by hand stays deleted until
  the next configuration change that touches the interfaces.
- A subinterface somebody deletes by hand is made again within a few seconds.
- An interface without a static address or VRF in its configuration (a DHCP client's port,
  an IPv6 link-local only port) is not brought up by this. With `dataplane vpp`, VPP makes
  the interfaces, and this does not apply.

Layer 2 ports have the same: [layer2.md](layer2.md#ports-that-disappear-and-come-back).

## MAC address

```
interface eth1
 mac-address 0200.5e10.0001
```

Sets the interface's MAC address (any form: `0200.5e10.0001`, `02:00:5e:10:00:01`). It
must be a unicast address. The router remembers the address the device had and puts it
back on `no mac-address`; if the device was recreated in between, it keeps its new
default. Typical use: an ISP that binds the service to the MAC of the previous router.

The IPv6 link-local address follows, unless it was set by hand: `0200.5e10.0001` gives
`fe80::5eff:fe10:1`. Neighbors that name the old one (a BGP session, a static route) must be
changed with it. Subinterfaces of the port take the new address too, except one with a
`mac-address` of its own.

Not on loopbacks, tunnels or PPPoE dialers (they have no Ethernet address), not on a
port-channel member (set it on `interface poN`; the bond gives its members its own
address), and not on a VPP port (VPP owns the NIC): those are refused when the
configuration is checked.

## Speed, duplex and autonegotiation

```
interface eth3
 speed 100
 duplex full
!
interface eth4
 no negotiation auto          ! keep the current speed, stop negotiating
```

- `speed 10|100|1000|2500|5000|10000|25000|40000|50000|100000` forces the speed (Mb/s)
  and turns autonegotiation off; `speed auto` (or `no speed`) is the default.
- `duplex full|half` forces the duplex (half needs speed 10 or 100); `duplex auto` is the
  default.
- `no negotiation auto` turns autonegotiation off without forcing anything else.

The router reads and writes the link settings with the ethtool ioctl (`SIOCETHTOOL`), so
no `ethtool` program is needed. It records what the port had before the first change and
restores it when the commands are removed. A driver that does not support the change
(many virtual NICs ignore or refuse it) produces the warning `cannot set link settings`
with the driver's error, and `show interfaces` keeps showing what the port really runs.
These commands apply to Ethernet ports only, not to subinterfaces, bridges, port-channels
(set the members), loopbacks or tunnels, and not to VPP ports.

## Addresses, secondary addresses and unnumbered interfaces

```
interface eth1
 ip address 192.168.1.1 255.255.255.0
 ip address 192.168.2.1 255.255.255.0 secondary
 ipv6 address 2001:db8:1::1/64
 ipv6 address 2001:db8:2::1/64
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
interface eth2
 ip unnumbered Loopback0
```

- The first `ip address` is the primary; a second `ip address` without `secondary`
  replaces it, as on IOS, and leaves the secondaries alone. Any number of secondaries and
  IPv6 addresses can be added.
- Entering a secondary's address without `secondary` makes it the primary; the old primary
  is removed. `no ip address A M secondary` removes one secondary, `no ip address` every
  IPv4 address.
- Removing the primary alone keeps the secondaries, and they stay secondaries in the
  configuration: Linux uses the first one as the source address meanwhile, and the next
  `ip address` without `secondary` is the primary again. (IOS refuses to remove a primary
  before its secondaries.) JSON: `no_primary` of the interface.
- The kernel's order follows the configuration, so that the primary is the source address
  Linux prefers. When the primary changes, the secondaries are taken off and set again right
  behind the new one: a moment without them, during which open connections stay up.
- OSPF, OSPFv3 and IS-IS advertise the networks of all addresses of an interface they run
  on, and form adjacencies over the primary only ([routing](routing.md#ospfv2)).
- `ip unnumbered IF` gives a point-to-point interface the IPv4 addresses of another
  interface (usually a loopback) as /32 host addresses, so it needs no subnet of its own.
  Reach the far end with an interface route (`ip route 10.255.0.2 255.255.255.255 eth2`)
  or a routing protocol that runs on unnumbered links: OSPF does (see
  [routing](routing.md#ospfv2): add `ip ospf N area A` to the interface, and to the
  loopback so the borrowed address is advertised), and OSPFv3 needs no IPv4 address at
  all. IS-IS IPv4 routes over an unnumbered link are not supported yet. The source interface must have an
  IPv4 address, be in the same VRF and not be unnumbered itself, and the unnumbered
  interface cannot also have its own IPv4 address. Changing the loopback's address
  changes the borrowed address too.

### IPv6 interface status

```
show ipv6 interface [IF | vrf NAME]
show ipv6 interface brief [vrf NAME]
```

`show ipv6 interface` prints, in the IOS layout, every interface that has an IPv6
address (or one interface, by its Linux or Cisco name): line and protocol state, the VRF,
the link-local address and each global address with its subnet, the multicast groups the
kernel has joined, and the IPv6 MTU. The ND lines are the kernel's own values for the
interface (DAD attempts, `base_reachable_time_ms`, `retrans_time_ms`); the router
advertisement lines come from the RA daemon (`ipv6 nd ra` on the interface, see
[dhcp.md](dhcp.md#router-advertisements)): interval, lifetime, default router preference, the M and O flags and
the advertised prefixes and DNS servers. An interface where the router sends no RAs says
`ND router advertisements are not sent`. `IPv6 is disabled` means the kernel has
`net.ipv6.conf.IF.disable_ipv6` set; `IPv6 is not enabled` means the interface has no
IPv6 address, not even a link-local one (a device that is down, or `addr_gen_mode`
none). An interface configured with an IPv6 address needs a link-local one (neighbor
discovery and router advertisements use it). Where `addr_gen_mode` is none, as some network
managers set it, the kernel makes none and loses one set by hand each time the link goes down;
the router then adds the address derived from the MAC address itself. `brief` lists every interface as `NAME [status/protocol]` with its IPv6 addresses
below, `unassigned` when it has none. The view is read from the kernel, which on the VPP
dataplane holds the linux-cp mirrors of the VPP ports with the same addresses.

## Subinterfaces and QinQ

```
interface eth1.100                       ! 802.1Q tag 100 on eth1
 ip address 10.1.0.1 255.255.255.252
!
interface eth1.200
 encapsulation dot1q 20 second-dot1q 30  ! outer tag 20 (0x8100), inner tag 30
 ip address 10.2.0.1 255.255.255.252
!
interface eth1.300
 encapsulation dot1ad 300 dot1q 7        ! outer S-tag 300 (0x88a8), inner C-tag 7
!
interface eth1.400
 encapsulation dot1ad 400                ! a single 802.1ad tag
```

A subinterface is named after its parent and a number; without `encapsulation` the number
is the 802.1Q tag. `encapsulation dot1q N` sets a different tag. For a double-tagged
(QinQ) subinterface the router creates the device for the outer tag as well, named
`PARENT.qN` for an 802.1Q outer tag and `PARENT.adN` for 802.1ad (`eth1.q20`,
`eth1.ad300`), and the subinterface on top of it carries the inner tag. Several QinQ
subinterfaces with the same outer tag share the outer device. Removing the last of them
removes it. The outer tag of a QinQ subinterface cannot also be the tag of a single-tagged
subinterface of the same parent, and the outer device's name must fit in 15 characters.

`encapsulation dot1ad` is the IOS XR spelling; IOS XE has no command for an 802.1ad
outer tag on a subinterface.

## Proxy ARP and proxy ND

```
interface eth1
 ip proxy-arp
 ipv6 nd proxy 2001:db8:9::5
```

`ip proxy-arp` answers ARP requests on the interface for addresses the router has a route
to through another interface. It is off by default (unlike IOS, where it is on); the NAT
code also answers for its global addresses on its own.

`ipv6 nd proxy X:X::X` answers neighbor solicitations for one address on this interface,
for a host that sits behind another interface of the router (the kernel proxies single
addresses, not prefixes). It sets `proxy_ndp` on the interface and adds a proxy entry;
the router also needs a route to the address.

With `dataplane vpp` both put the port in kernel mode (`show dataplane` names the reason).

## Static ARP and IPv6 neighbor entries

```
arp 192.168.1.50 0011.2233.4455 arpa
arp vrf red 10.9.0.7 0011.2233.4466 arpa eth5
ipv6 neighbor 2001:db8:1::50 eth1 0011.2233.4477
```

These are permanent kernel neighbor entries; the router never lets them age out. An `arp`
line without an interface goes on the interface whose subnet (in the given VRF) contains
the address; when no interface has such a subnet, the configuration is refused. An IPv6
entry always names its interface and takes the VRF from it. A later line for the same
address replaces the earlier one. With `dataplane vpp` the port is put in kernel mode.

`show ip arp` and `show ipv6 neighbors` list them with the dynamic entries
(see [Neighbor tables](#neighbor-tables)).

## Neighbor tables

```
show ip arp                      ! default VRF
show ip arp vrf red
show ip arp eth1
show ipv6 neighbors [vrf NAME] [IF]
clear arp-cache [interface IF] [vrf NAME]
clear ipv6 neighbors [interface IF] [vrf NAME]
```

The tables come from the kernel (`/api/neighbors`). An entry belongs to the VRF of its
interface; a bridge port counts as the bridge's. The state column is the kernel's:
`PERMANENT` for static entries, `REACHABLE`, `STALE`, `DELAY`, `PROBE`, `FAILED` or
`INCOMPLETE` for learned ones. `clear arp-cache` and `clear ipv6 neighbors` flush the
learned entries and leave the static ones.

## Statistics and link monitoring

```
show interfaces eth1
show interfaces counters
show interfaces counters errors
clear counters [IF]
```

`show interfaces IF` prints the state, addresses, MTU and, for ports whose driver reports
them, the speed, duplex and autonegotiation the link runs with. It also prints:

- **Rates.** Five-minute averages of bits and packets per second in each direction. The
  router samples every interface's counters every 10 seconds and averages over the last
  five minutes (less right after it starts).
- **Counters**, errors and drops, and `show interfaces counters errors` for FCS (CRC),
  frame and overrun errors and collisions, all from the kernel's statistics.
- **`clear counters`** sets the counters `show interfaces` prints to zero. The kernel
  cannot reset its counters, so the router keeps the values at the time of the clear and
  subtracts them; `ip -s link` still shows the kernel's totals. The offsets last until the
  router restarts, and are dropped for a device that was recreated.
- **Link history.** The router follows the kernel's link notifications. Every change of
  the link state is logged (`link state changed interface=eth1 state=down flaps=3`, and
  `interface state changed: administratively down`), and `show interfaces` prints when
  the link last changed and how often it went down since the router started.
- **Settings not in effect**: `Not in effect: link settings: ...` when the driver
  refused a speed or duplex, or `mac-address: ...` when the address could not be set.

With `dataplane vpp` the counters of a VPP port are those of its Linux mirror: they count
the router's own traffic, not what VPP forwards (`show dataplane` has VPP's view).
