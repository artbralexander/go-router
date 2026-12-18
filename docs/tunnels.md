# IP tunnels

`interface TunnelN` is a point-to-point IP tunnel: a Linux tunnel device of the same name
that the router creates, addresses and routes through like any other interface. The
encapsulation is chosen with `tunnel mode`, using the IOS keywords. WireGuard has its
own interfaces ([wireguard.md](wireguard.md)); VXLAN comes with EVPN
([vrf-vpn.md](vrf-vpn.md)).

## Modes

| `tunnel mode` | Use it for | Carries | Transport | Linux device |
|---|---|---|---|---|
| `gre ip` (default) | Site-to-site links, routing protocols across a tunnel, multicast (OSPF) | IPv4, IPv6 | IPv4, protocol 47 | `gre` |
| `gre ipv6` | The same over an IPv6-only underlay | IPv4, IPv6 | IPv6, next header 47 | `ip6gre` |
| `ipip` | The lightest IPv4-in-IPv4 link, interoperable with Linux `ipip` and IOS `ipip` | IPv4 | IPv4, protocol 4 | `ipip`, mode ipip |
| `ipv6ip` | 6in4: IPv6 over an IPv4-only uplink, as tunnel brokers provide | IPv6 | IPv4, protocol 41 | `sit`, mode ip6ip |
| `ipv6` | IPv4 and IPv6 over an IPv6 underlay (IOS "generic packet tunnelling in IPv6", RFC 2473), interoperable with Linux `ip6tnl mode any` | IPv4, IPv6 | IPv6, next header 4 or 41 | `ip6tnl`, mode any |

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

The peer configures the same mode with the endpoints reversed. A tunnel has no
keepalive and no handshake: the interface is up when the device exists, whether or not
the peer answers. Run a routing protocol or BFD across it, or `ip sla`, to notice a dead
peer.

`ipip` and `sit` are created with an explicit mode: Linux's default (`any`) would make a
6in4 tunnel also accept IPv4 in IPv4 and an `ipip` tunnel MPLS in IPv4, so that two
tunnels with the same endpoints would take each other's packets.

## Settings

| Command | Default | Notes |
|---|---|---|
| `tunnel source A.B.C.D \| X:X::X \| INTERFACE` | required | An interface name uses the first address of the transport family in that interface's configuration (global unicast for IPv6). An address learnt by DHCP or SLAAC does not count: the tunnel is created before it exists |
| `tunnel destination A.B.C.D \| X:X::X` | required | Unicast, of the transport family, different from the source |
| `tunnel vrf NAME` | global table | The underlay VRF: the outer destination is looked up there (the device is bound to the VRF device). `vrf forwarding` on the tunnel sets the overlay VRF independently |
| `tunnel key <0-4294967295>` | none | GRE modes only. Identifies the tunnel in both directions; no security |
| `tunnel ttl <1-255>` | inherit (IPv4 transport), 64 (IPv6 transport) | The outer TTL or hop limit |
| `tunnel tos <0-254>` | 0 | The outer TOS byte (IPv4) or traffic class (IPv6). It is DSCP times 4, so it must be even: Linux reads the lowest bit as "inherit". EF is 184, AF41 136 |
| `no tunnel path-mtu-discovery` | path MTU discovery on | IPv4 transport: clear DF on the outer header, so that outer packets may be fragmented on the path. Needs the inherited TTL (no `tunnel ttl`). IPv6 transports always do path MTU discovery and refuse it |
| `tunnel mtu N` | Linux's | The device MTU. Linux's default is 1500 minus the outer headers: 1476 for GRE (1472 with a key), 1480 for ipip and 6in4, 1452 for `ipv6` and 1448 for `gre ipv6`, whose outer headers include the 8-byte encapsulation limit option Linux adds |
| `ip tcp adjust-mss <500-1460>` | off | Any routed interface: see below |
| `ipv6 tcp adjust-mss <1220-1440>` | off | The same for IPv6 |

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
- Each tunnel is a reconciler unit (`gre TunnelN`). A change to its mode, endpoints or
  options deletes and creates that tunnel only; its addresses and routes are put back
  by the interfaces unit. MSS clamping is the `tcp-mss` unit, which replaces its table
  without touching the tunnels.
- The devices carry the alias `bgprouter:gre`. At startup and shutdown the router
  removes every tunnel device of these kinds with that alias, and nothing else.
- With `input-policy drop`, the router accepts the mode's protocol (47, 4 or 41, or both
  of the last two for `ipv6`) from the tunnel destination only.
- Kernel modules: `ip_gre`, `ip6_gre`, `ipip`, `sit`, `ip6_tunnel` (loaded on demand by
  `ip link add` on most distributions), and nftables with the `exthdr` (TCP option)
  expression for MSS clamping.

## VPP dataplane

VPP carries GRE over IPv4 ([vpp.md](vpp.md#tunnels-in-vpp)). The other modes, and a
tunnel with `tcp adjust-mss`, stay in the kernel: the port that owns the tunnel's source
address is put in kernel mode (`show dataplane` names the reason), so that VPP hands
the outer packets to Linux instead of consuming them. A VPP port with `tcp adjust-mss`
is also in kernel mode, because the clamping is a netfilter rule. `tunnel tos` is
refused on a GRE tunnel VPP carries (VPP sets no TOS), as `tunnel ttl` already was.

## Testing

Unit tests: `go test -run 'Tunnel|TCPMSS|GRE' .` (grammar and round trips, validation,
the `ip link` commands per mode, cleanup of foreign devices, firewall accept rules, the
nft script and its counters, VPP port modes, `show tunnel`).

`lab/tunnels.sh` runs the router in one container with two network namespaces, the
peer and a LAN host, and checks every mode's device and dual-stack traffic, an `ipip`
tunnel over a VRF underlay, the traffic class on the wire, MSS clamping of forwarded
IPv4 and IPv6 SYNs (counted at the peer), `show tunnel`, a live mode change and the
cleanup at shutdown ([operations.md](operations.md#gre-tunnels) has the command).

## Not implemented

- Ethernet over GRE (`gretap`, IOS XE `tunnel mode ethernet gre`), ERSPAN.
- Multipoint GRE with NHRP (DMVPN, `tunnel mode gre multipoint`).
- Automatic 6to4, 6rd and ISATAP tunnels.
- L2TPv3, GENEVE, and VXLAN with static peers outside EVPN.
- `tunnel tos` or TTL inherited per packet beyond Linux's defaults, and the IPv6
  encapsulation limit option, which stays at Linux's default (4).
- VPP forwarding for the modes other than GRE over IPv4.
