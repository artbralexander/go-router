# IP tunnels

`interface TunnelN` is a point-to-point IP tunnel: a Linux tunnel device of the same name
that the router creates, addresses and routes through like any other interface. The
encapsulation is chosen with `tunnel mode`, using the IOS keywords. WireGuard has its
own interfaces ([wireguard.md](wireguard.md)). Layer 2 tunnels (Ethernet over GRE,
`interface vxlanN`, `interface geneveN`) are described [below](#layer-2-tunnels);
VXLAN with BGP signalling comes with EVPN ([vrf-vpn.md](vrf-vpn.md)). Multipoint GRE
with NHRP (DMVPN) has its own document: [dmvpn.md](dmvpn.md), and so have the encrypted
tunnels, `tunnel mode ipsec ipv4|ipv6`: [ipsec.md](ipsec.md). GRE itself is not encrypted;
[`tunnel protection`](ipsec.md#gre-and-dmvpn) encrypts `gre ip`, `gre ipv6` and
`gre multipoint`. IPv4 through a provider that has only IPv6 (464XLAT, DS-Lite, MAP-E, MAP-T) is in
[ipv4-over-ipv6.md](ipv4-over-ipv6.md).

## Modes

| `tunnel mode` | Use it for | Carries | Transport | Linux device |
|---|---|---|---|---|
| `gre ip` (default) | Site-to-site links, routing protocols across a tunnel, multicast (OSPF) | IPv4, IPv6 | IPv4, protocol 47 | `gre` |
| `gre ipv6` | The same over an IPv6-only underlay | IPv4, IPv6 | IPv6, next header 47 | `ip6gre` |
| `ipip` | The lightest IPv4-in-IPv4 link, interoperable with Linux `ipip` and IOS `ipip` | IPv4 | IPv4, protocol 4 | `ipip`, mode ipip |
| `ipv6ip` | 6in4: IPv6 over an IPv4-only uplink, as tunnel brokers provide | IPv6 | IPv4, protocol 41 | `sit`, mode ip6ip |
| `ipv6` | IPv4 and IPv6 over an IPv6 underlay (IOS "generic packet tunnelling in IPv6", RFC 2473), interoperable with Linux `ip6tnl mode any` | IPv4, IPv6 | IPv6, next header 4 or 41 | `ip6tnl`, mode any |
| `ethernet gre ipv4` | Bridging two sites: the tunnel is an Ethernet port (`switchport`, `bridge-group`) | Ethernet frames | IPv4, protocol 47 (0x6558) | `gretap` |
| `ethernet gre ipv6` | The same over IPv6 | Ethernet frames | IPv6, next header 47 | `ip6gretap` |
| `nat64 clat` | 464XLAT customer side ([ipv4-over-ipv6.md](ipv4-over-ipv6.md#464xlat-customer-side-clat)) | IPv4 | translated to IPv6 | `tun` |
| `ds-lite` | DS-Lite customer side ([ipv4-over-ipv6.md](ipv4-over-ipv6.md#ds-lite-b4)) | IPv4 | IPv6, next header 4 | `ip6tnl`, mode ipip6 |
| `map-e`, `nat64 map-t` | MAP customer edge or border relay ([ipv4-over-ipv6.md](ipv4-over-ipv6.md#map-e-and-map-t)) | IPv4 | IPv6, next header 4, or translated | `ip6tnl` or `tun` |
| `ipv6ip 6rd` | IPv6 through an IPv4-only provider ([below](#6rd)) | IPv6 | IPv4, protocol 41 | `sit` |
| `gre multipoint` | DMVPN hubs and spokes ([dmvpn.md](dmvpn.md)) | IPv4, IPv6 | IPv4, protocol 47, no fixed destination | `gre` without `remote` |

```
interface Tunnel4
 description 6in4 tunnel broker
 tunnel mode ipv6ip
 tunnel source eth0
 tunnel destination 203.0.113.9
 ipv6 address 2001:db8:1f0a::2/64
 ipv6 tcp adjust-mss 1420
!
ipv6 route ::/0 Tunnel4
```

The peer configures the same mode with the endpoints reversed. Without `keepalive`
a tunnel has no handshake: the interface is up when the device exists, whether or not
the peer answers. Configure [`keepalive`](#keepalives) on a GRE over IPv4 tunnel, or run
a routing protocol or BFD across it, or `ip sla`, to notice a dead peer.

`ethernet gre ipv4|ipv6` are IOS XE's words for Ethernet over GRE. Linux's `gretap` and
`ip6gretap`, and other routers' Ethernet over GRE (MikroTik EoIP is different), are the
peers.

`ipip` and `sit` are created with an explicit mode: Linux's default (`any`) would make a
6in4 tunnel also accept IPv4 in IPv4 and an `ipip` tunnel MPLS in IPv4, so that two
tunnels with the same endpoints would take each other's packets.

## Settings

The lines of a tunnel interface can be typed in any order and at different times: `ip
address` or `ip nat outside` on a tunnel without any `tunnel` line is accepted, as on IOS, and
the interface appears when the tunnel is described. A block with a part of the tunnel only
(`tunnel source` without `tunnel destination`) is refused when it is left.

| Command | Default | Notes |
|---|---|---|
| `tunnel source A.B.C.D \| X:X::X \| INTERFACE` | required | An interface name uses the first address of the transport family in that interface's configuration (global unicast for IPv6). An address learnt by DHCP or SLAAC does not count: the tunnel is created before it exists |
| `tunnel destination A.B.C.D \| X:X::X \| HOSTNAME` | required (none with `gre multipoint`) | Unicast, of the transport family, different from the source. A host name is resolved through the system resolver (the router's name servers, `/etc/hosts`) when the tunnel is created and again every minute (sooner until the first answer); see [below](#host-name-destinations) |
| `tunnel vrf NAME` | global table | The underlay VRF: the outer destination is looked up there (the device is bound to the VRF device). `vrf forwarding` on the tunnel sets the overlay VRF independently |
| `tunnel key <0-4294967295>` | none | GRE modes only. Identifies the tunnel in both directions; no security |
| `tunnel ttl <1-255>` | inherit (IPv4 transport), 64 (IPv6 transport) | The outer TTL or hop limit |
| `tunnel tos <0-254>` | 0 | The outer TOS byte (IPv4) or traffic class (IPv6). It is DSCP times 4, so it must be even: Linux reads the lowest bit as "inherit". EF is 184, AF41 136 |
| `no tunnel path-mtu-discovery` | path MTU discovery on | IPv4 transport: clear DF on the outer header, so that outer packets may be fragmented on the path. Needs the inherited TTL (no `tunnel ttl`). IPv6 transports always do path MTU discovery and refuse it |
| `tunnel mtu N` | Linux's | The device MTU. Linux's default is 1500 minus the outer headers: 1476 for GRE (1472 with a key), 1480 for ipip and 6in4, 1452 for `ipv6` and 1448 for `gre ipv6`, whose outer headers include the 8-byte encapsulation limit option Linux adds |
| `ip tcp adjust-mss <500-1460>` | off | Any routed interface: see below |
| `ipv6 tcp adjust-mss <1220-1440>` | off | The same for IPv6 |
| `keepalive [PERIOD [RETRIES]]` | off; 10 3 when given alone | `gre ip` only: see [keepalives](#keepalives) |
| `shutdown` | up | Any tunnel, VXLAN or GENEVE interface: the device is set down and kept down ([interfaces.md](interfaces.md)) |

Path MTU discovery is the Linux default; IOS defaults to off. `tunnel path-mtu-discovery`
is accepted and is that default (it is not shown in the running configuration).

Validation refuses: a mode's wrong transport family, an `ip address` on `ipv6ip` or an
`ipv6 address` on `ipip`, `tunnel key` outside GRE, an odd TOS, and two tunnels of the
same mode with the same endpoints and key (the kernel could not tell them apart). The
kernel's fallback devices (`gre0`, `tunl0`, `sit0`, `ip6tnl0`, `ip6gre0` and their
relatives) cannot be configured.

## TCP MSS clamping

`ip tcp adjust-mss N` lowers the MSS option of every IPv4 TCP SYN forwarded through the
interface, in either direction, to N, when it asks for more. `ipv6 tcp adjust-mss N`
does the same for IPv6. Use it on a tunnel whose MTU is below the hosts' (tunnel MTU
minus 40 for IPv4, minus 60 for IPv6) when ICMP "packet too big" does not reach the
hosts. It is per interface, like IOS; `mss-clamp` under `firewall` clamps every
forwarded SYN to the route's path MTU instead.

The rules are in their own nftables table, `inet bgprouter_mss` (chain `forward`, mangle
priority), replaced as a whole on every change and removed with the last rule and when
the router stops. Each rule counts the SYNs it clamped; `show tunnel` prints them. The
router's own connections are not clamped: Linux already takes their MSS from the
route's MTU.

## Operation

- `show tunnel` lists every tunnel interface with its resolved source, transport VRF,
  key, TTL, TOS, path MTU discovery, the device's MTU and state (`missing` when the
  kernel has no such device), and which dataplane carries it. JSON: `GET /api/tunnels`.
- Each tunnel, VXLAN and GENEVE interface is a reconciler unit (`gre NAME`). A change to
  its mode, endpoints or options deletes and creates that tunnel only (and puts it back
  into its bridge: the `layer2` unit follows the units of layer 2 tunnels); its addresses and routes are put back
  by the interfaces unit. MSS clamping is the `tcp-mss` unit, which replaces its table
  without touching the tunnels.
- The devices carry the alias `bgprouter:gre`. At startup and shutdown the router
  removes every tunnel device of these kinds with that alias, and nothing else.
- With `input-policy drop`, the router accepts the mode's protocol (47, 4 or 41, or both
  of the last two for `ipv6`) from the tunnel destination only; GRE to the source
  address of a multipoint tunnel or one whose destination is a host name; UDP 4789 (or
  the configured port) from each VXLAN flood peer, from anywhere with a multicast
  group; UDP 6081 from a GENEVE destination.
- Kernel modules: `ip_gre`, `ip6_gre`, `ipip`, `sit`, `ip6_tunnel`, `vxlan`, `geneve`
  (loaded on demand by `ip link add` on most distributions), and nftables with the `exthdr` (TCP option)
  expression for MSS clamping.

## VPP dataplane

VPP carries GRE over IPv4 ([vpp.md](vpp.md#tunnels-in-vpp)). The other modes
(Ethernet over GRE, multipoint GRE, VXLAN and GENEVE interfaces included), a GRE tunnel
with `keepalive`, `ip nhrp` or a host name destination, and a tunnel with
`tcp adjust-mss`, stay in the kernel: the port that owns the tunnel's source
address is put in kernel mode (`show dataplane` names the reason), so that VPP hands
the outer packets to Linux instead of consuming them. A GENEVE interface has no source
address: the ports on its destination's subnet are put in kernel mode instead. A VPP port with `tcp adjust-mss`
is also in kernel mode, because the clamping is a netfilter rule. `tunnel tos` is
refused on a GRE tunnel VPP carries (VPP sets no TOS), as is `tunnel ttl` (VPP sends
with its own outer TTL, 254, and does not inherit the inner one).

## Testing

Unit tests: `go test -run 'Tunnel|TCPMSS|GRE|NHRP' .` (grammar and round trips, validation,
the `ip link` commands per mode, cleanup of foreign devices, firewall accept rules, the
nft script and its counters, VPP port modes, `show tunnel`).

`lab/tunnels.sh` runs the router in one container with two network namespaces, the
peer and a LAN host, and checks every mode's device and dual-stack traffic, an `ipip`
tunnel over a VRF underlay, the traffic class on the wire, MSS clamping of forwarded
IPv4 and IPv6 SYNs (counted at the peer), `show tunnel`, a live mode change and the
cleanup at shutdown ([operations.md](operations.md#gre-tunnels) has the command).

`lab/tunnels2/l2.sh` runs two routers (one in a network namespace) with hosts behind
them: VLANs 10 and 20 over an Ethernet over GRE trunk, gretap over IPv6 and VXLAN
(static peers and multicast) in bridge groups, GENEVE routed, keepalives going down and
up when the far end stops reflecting, a host name destination from `/etc/hosts`,
`shutdown`, live changes and the show commands. `lab/tunnels2/dmvpn.sh` and
`lab/tunnels2/frr-interop.sh` test DMVPN ([dmvpn.md](dmvpn.md#testing)).

## Layer 2 tunnels

### Ethernet over GRE

`tunnel mode ethernet gre ipv4` (or `ipv6`) makes the tunnel an Ethernet device that
joins the switch or a bridge group with the layer 2 commands of [layer2.md](layer2.md).
A trunk carries VLANs between two sites:

```
vlan 10
vlan 20
!
interface Tunnel1
 tunnel mode ethernet gre ipv4
 tunnel source wan
 tunnel destination 192.0.2.2
 tunnel key 11
 mtu 1450
 switchport mode trunk
 switchport trunk allowed vlan 10,20
```

`bridge-group N` instead puts it into a classic bridge, and an `ip address` makes it a
routed Ethernet link. Each frame gains 38 bytes (IPv4 transport; 42 with a key) or 58
over IPv6, so either give the hosts a smaller MTU or set `mtu` on the tunnel and accept
fragmentation of the outer packets (`no tunnel path-mtu-discovery` on IPv4). The layer 2
unit runs after the tunnels it bridges and again when one is rebuilt, so a changed
tunnel is back in its bridge with its VLANs.

### VXLAN interfaces

`interface vxlanN` is a VXLAN device outside EVPN, configured with `vxlan` lines. The
words come from IOS NVE (`member vni`, `ingress-replication`, `mcast-group`, `source`);
the one-interface-per-VNI layout is Linux's and VyOS's:

```
interface vxlan100
 vxlan vni 100
 vxlan source Loopback0
 vxlan ingress-replication 192.0.2.2
 vxlan ingress-replication 192.0.2.3
 mtu 1450
 bridge-group 1
```

| Command | Default | Notes |
|---|---|---|
| `vxlan vni <1-16777215>` | required | Not an EVPN VNI or L3VNI on the same port, and unique per source and port |
| `vxlan source A.B.C.D \| X:X::X \| INTERFACE` | required | The local VTEP address (an interface's configured address) |
| `vxlan ingress-replication A.B.C.D \| X:X::X` | none | A static flood list: broadcast, unknown unicast and multicast frames are copied to every peer (an all-zero FDB entry each); remote MACs are learned from received frames. Several lines allowed |
| `vxlan mcast-group A.B.C.D \| X:X::X` | none | Flood to a multicast group instead, joined on the interface that owns the source address. Excludes `ingress-replication` and `vxlan vrf` |
| `vxlan udp-port <1-65535>` | 4789 | |
| `vxlan vrf NAME` | global table | Underlay VRF (the device is bound to the VRF device) |
| `vxlan ttl <1-255>`, `vxlan tos <0-254>` | Linux's | Outer TTL and TOS |

A VXLAN interface without a flood list or group still forwards to MACs it has learned
and to static entries; it never floods. Name collisions with EVPN are refused: EVPN
creates `vxlan<VNI>` and `l3vx<VNI>` devices without the daemon's alias. A change to
the flood list rebuilds the device (and puts it back into its bridge).

### GENEVE interfaces

```
interface geneve7
 geneve vni 7
 geneve destination 192.0.2.9
 ip address 10.70.0.1 255.255.255.0
```

`geneve vni`, `geneve destination` (IPv4 or IPv6, required), `geneve udp-port`
(6081), `geneve ttl` and `geneve tos`. Linux's GENEVE device has no source address and
no underlay VRF binding, so neither is accepted. It is an Ethernet device: give it an
address, or make it a bridge port.

## Keepalives

`keepalive [PERIOD [RETRIES]]` on a `tunnel mode gre ip` interface sends IOS GRE
keepalives every PERIOD seconds (default 10): a GRE packet to the far end whose payload
is a GRE packet addressed back to us. The far end decapsulates it and routes the inner
packet back. After RETRIES (default 3) periods without a reply the router sets the
tunnel down ("line protocol down"), so its connected routes and the routes through it
are withdrawn and the routing protocols react; the first reply brings it back up.

- Any IOS router reflects keepalives without configuration. A Linux far end drops the
  inner packet (its source is one of its own addresses) unless `accept_local` is set on
  its tunnel; bgprouter sets it on tunnels with `keepalive`, so configure `keepalive`
  on both ends between two bgprouters.
- IPv6 addresses stay on the tunnel while it is down (`keep_addr_on_down`).
- `show tunnel` and `show interfaces TunnelN` show the keepalive state, the number
  sent and answered, and the misses in a row.
- Keepalives need the kernel's tunnel: under `dataplane vpp`, such a tunnel stays in
  the kernel (named in `show dataplane`).

## Host name destinations

`tunnel destination HOSTNAME` (point-to-point modes) is resolved when the tunnel is
created and every minute after, for the transport family of the mode. Until the first
answer the device exists with a placeholder destination (`0.0.0.1` or `100::1`) and
is kept down, and the router asks again after 1, 2, 4 ... seconds, up to a minute (after a
boot, its own DNS forwarder or uplink may come up later than the tunnel). When the
address changes, the device's destination is changed in place (addresses, bridge
membership and routes stay). If resolution fails later, the last
address stays in use and `show tunnel` reports the error. The name is looked up in the
default VRF, through the system resolver.

## 6rd

`tunnel mode ipv6ip 6rd` (RFC 5969) gets IPv6 from a provider whose network has only IPv4. The
customer's IPv6 prefix is the provider's 6rd prefix followed by the customer's IPv4 address, so
nothing is delegated. The commands are those of IOS; `tunnel 6rd dhcp` is bgprouter's own.

```
ipv6 general-prefix ISP 6rd Tunnel1
!
interface eth0
 ip address dhcp
!
interface Tunnel1
 ipv6 address ISP ::1/128
 tunnel mode ipv6ip 6rd
 tunnel source eth0
 tunnel 6rd dhcp
!
interface eth1
 ipv6 address ISP ::1:0:0:0:1/64
 ipv6 nd ra
!
ipv6 route ::/0 Tunnel1
```

| Command | Notes |
|---|---|
| `tunnel source INTERFACE \| A.B.C.D` | Its IPv4 address becomes a part of the prefix. A new address is a new prefix |
| `tunnel 6rd dhcp` | Take the rest from DHCP option 212. Instead of: |
| `tunnel 6rd prefix X:X::X/M` | The provider's 6rd prefix |
| `tunnel 6rd ipv4 prefix-len N` | Leading bits that all customers' IPv4 addresses share, and that are left out (default 0). `suffix-len` can only be 0 |
| `tunnel 6rd br A.B.C.D` | The border relay. Without one only other customers are reached |
| `tunnel mtu N` | Default: MTU of the source - 20, at least 1280 |
| `tunnel vrf`, `tunnel ttl`, `tunnel tos` | As for the other modes |
| `ipv6 general-prefix NAME 6rd TunnelN` | Gives the customer's prefix a name |
| `ipv6 address NAME X:X::X/M` | On any interface: the bits after the prefix. With 6rd prefix 2001:db8::/32, `prefix-len 8` and address 10.100.100.2 the prefix is 2001:db8:6464:200::/56, and `::1:0:0:0:1/64` gives 2001:db8:6464:201::1/64. A /64 is announced to hosts where `ipv6 nd ra` is on |

The 6rd prefix and the IPv4 bits together must not be longer than 64 bits. Routes into the
interface go to the border relay, and traffic for another customer goes straight to that
customer. The rest of the own prefix, which no LAN has, is `unreachable`, so it cannot go round
in circles.

**Spoofing.** A packet from another customer must carry an IPv6 source that belongs to the IPv4
address it came from; one from outside the 6rd prefix must come from the border relay. The
kernel checks the first, the nftables table `ip bgprouter_6rd_TunnelN` the second and counts
what it drops. With `input-policy drop` or a WAN zone, protocol 41 is accepted on the tunnel
source by itself.

When the address, the relay or the option changes, the interface follows within two seconds and
the LANs are renumbered; hosts get the new prefix at once and the old one with lifetime 0. While
something is missing the interface is down and `show tunnel` says why.

```
router# show tunnel 6rd
Interface Tunnel1:
  Tunnel Source: 10.100.100.2
  6RD: Operational, V6 Prefix: 2001:db8::/32
       V4 Common Prefix Length: 8, Value: 10.0.0.0
       V4 Common Suffix Length: 0, Value: 0.0.0.0
       Border Relay address: 10.0.0.1
       General Prefix: 2001:db8:6464:200::/56
```

`show tunnel 6rd destination X:X::X/M` tells where packets for an IPv6 address go, and `show
tunnel 6rd prefix A.B.C.D` which prefix a customer has. The router can be a customer or, with its
own address as `tunnel 6rd br`, the border relay. Lab: `lab/v4overv6/sixrd.sh`, against Linux
`sit` devices.

## Statistics

`show interfaces TunnelN` adds IOS's tunnel lines (source, destination, protocol and
transport, key, TTL, keepalive) to the interface counters (packets and bytes in and
out, errors and drops, read from the kernel device).

## Not implemented

- ERSPAN; automatic 6to4 and ISATAP tunnels. (L2TPv3 is a pseudowire:
  [l2vpn.md](l2vpn.md#l2tpv3-pseudowires).)
- `tunnel tos` or TTL inherited per packet beyond Linux's defaults, and the IPv6
  encapsulation limit option, which stays at Linux's default (4).
- GRE keepalives over IPv6 transport (IOS has them only for `gre ip` too).
- VPP forwarding for the modes other than GRE over IPv4.
