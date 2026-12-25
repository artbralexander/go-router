# IPv4 through an IPv6-only provider

Some providers give only IPv6. The hosts on the LAN still need IPv4, and the provider
offers one of a few ways to carry it. Each is a mode of `interface TunnelN`. (The other way
round, IPv6 through an IPv4-only provider, is [6rd](tunnels.md#6rd).)

| The provider has | Configure | Who does the NAT |
|---|---|---|
| NAT64 (464XLAT, RFC 6877) | [`tunnel mode nat64 clat`](#464xlat-customer-side-clat) | the provider; with `autoconfig` this router too |
| DS-Lite (RFC 6333) | [`tunnel mode ds-lite`](#ds-lite-b4) | the provider only |
| MAP-E (RFC 7597) | [`tunnel mode map-e`](#map-e-and-map-t) | this router, limited to the ports the provider gives it |
| MAP-T (RFC 7599) | [`tunnel mode nat64 map-t`](#map-e-and-map-t) | the same |

Because it is an ordinary interface, everything else works as on any uplink: a static route
sends IPv4 into it, `ip nat outside`, firewall zones and access groups apply to the IPv4
packets, `ip sla` and `track` can watch it, and it can be a [multi-WAN](multi-wan.md) uplink.

The two ends are not known in advance. The router follows the uplink: its address, the
prefix delegated by DHCPv6, its MTU, and what the provider announces. While something is
missing the interface is **down**, its routes are withdrawn, and `show tunnel` says what is
missing. A change is applied within two seconds, without making the interface anew.

Nothing here is on by default. IOS XE has only the provider's side of MAP-T; where it has a
command, bgprouter uses it, and the rest are bgprouter's own.

## 464XLAT, customer side (CLAT)

The router translates each IPv4 packet to IPv6, statelessly (RFC 7915), and sends it to
the provider's NAT64, which translates it back. The other end sees an ordinary IPv4 client.

```
interface wan0
 ipv6 address autoconfig
 ipv6 dhcp client pd hint ::/56
!
interface lan0
 ip address 192.168.1.1 255.255.255.0
 ipv6 address dhcp-pd subnet-id 1
!
interface Tunnel1
 ip address 192.0.0.1 255.255.255.255
 tunnel mode nat64 clat
 tunnel source wan0
 tunnel clat source dhcp-pd subnet-id 15
!
ip route 0.0.0.0 0.0.0.0 Tunnel1
```

| Command | Default | Notes |
|---|---|---|
| `tunnel source INTERFACE` | required | The uplink. A LAN interface numbered from its delegated prefix also works. Must be in the same VRF as the tunnel |
| `tunnel nat64 prefix X:X::X/M` | discovered | The provider's NAT64 prefix, of length 32, 40, 48, 56, 64 or 96 |
| `tunnel clat source dhcp-pd [subnet-id N]` | - | Use /64 number N of the delegated prefix. Do not give the same number to a LAN. Hosts appear as `PREFIX:64:464:A.B.C.D` |
| `tunnel clat source X:X::X/M` | - | A prefix that the provider routes to this router (lengths as above), or one address (`/128`) |
| `tunnel clat source autoconfig` | - | For uplinks without prefix delegation: one address in the uplink's own /64. The router answers neighbor discovery for it |
| `ip address` | none | `192.0.0.1/32` is meant for this (RFC 7335). Required with one address, which stands for it |
| `tunnel mtu N` | uplink MTU - 20 | The longest IPv4 packet |

One of the `tunnel clat source` lines is needed. The mode has no `tunnel destination`,
`vrf`, `ttl` or `tos`, and `mtu` is written `tunnel mtu`.

**One address needs NAT.** With `autoconfig` or a `/128`, only the interface's own IPv4
address can be translated, so the LAN goes through NAT first:

```
interface Tunnel1
 ip address 192.0.0.1 255.255.255.255
 ip nat outside
 tunnel mode nat64 clat
 tunnel source wan0
 tunnel clat source autoconfig
!
interface lan0
 ip nat inside
!
access-list 1 permit 192.168.1.0 0.0.0.255
ip nat inside source list 1 interface Tunnel1 overload
```

### How the NAT64 prefix is found

Without `tunnel nat64 prefix`, the first of these that answers is used:

1. **Router advertisements** on the uplink with the PREF64 option (RFC 8781), for the
   lifetime they give.
2. **DNS** (RFC 7050): the AAAA records of `ipv4only.arpa`, asked every 30 minutes, and
   after a failure again with growing pauses up to 5 minutes. The router asks its own
   [DNS forwarder](dns.md) if it runs, else the servers DHCP named, else the system's
   resolver. They must be the **provider's** servers: others do not know its prefix. The
   router's own DNS64 is left out of it.

A lookup that fails keeps the last prefix. Neither source is authenticated (RFC 7050 allows
that on a trusted link only), so a prefix must have a legal length and be global unicast; an
attacker on the uplink could still redirect the IPv4 traffic, as with any unauthenticated
router advertisement. Configure the prefix where that matters.

### Packets

- TCP, UDP and ICMP echo go through an eBPF program on the interface; the rest (SYNs,
  fragments, ICMP errors, UDP without a checksum) through the same translator in user
  space. The program needs a /96 NAT64 prefix and a /96 or /128 source. Without it
  everything still works, more slowly; `show tunnel` gives the reason.
- The MSS of TCP connections is lowered to what fits, in both directions. A packet that is
  too long gets "fragmentation needed" when it has DF, and is fragmented otherwise.
- Fragmented ICMP, such as a `ping` larger than the MTU, is not translated: RFC 7915 cannot
  recompute its checksum. Fragmented UDP is.
- Routers inside the IPv6 network have no IPv4 address. In a `traceroute` they appear as
  192.0.0.8 (RFC 7600). With `net.ipv4.conf.*.rp_filter` on (2 is Debian's default) the
  kernel drops what they say unless the router has a route to 192.0.0.8, such as a default
  route; with 1 that route must go through the tunnel.
- The router's own "fragmentation needed" has the destination of the packet as its source,
  so that no reverse path filter drops it.
- Only packets between the router's own and the NAT64 prefix are translated. Under the
  well-known prefix `64:ff9b::/96`, private IPv4 destinations are refused (RFC 6052).

## DS-Lite (B4)

IPv4 packets travel unchanged inside IPv6 to the provider's AFTR, which does the NAT for all
its customers. Do **not** configure NAT for this interface: LAN addresses go to the AFTR as
they are. Port forwards are not possible, except by what the provider offers; requests of hosts
for ports (UPnP, NAT-PMP, PCP) are [refused with that reason](port-mapping.md#uplinks-without-an-ipv4-address-of-their-own).

```
interface Tunnel1
 ip address 192.0.0.2 255.255.255.248
 ip tcp adjust-mss 1420
 tunnel mode ds-lite
 tunnel source wan0
 tunnel destination dhcp
!
ip route 0.0.0.0 0.0.0.0 Tunnel1
```

| Command | Default | Notes |
|---|---|---|
| `tunnel source INTERFACE \| X:X::X` | required | An interface's address is read at run time, so autoconfigured ones work, and a LAN numbered from the delegated prefix |
| `tunnel destination X:X::X` | - | The AFTR's address |
| `tunnel destination HOSTNAME` | - | Its name, looked up every minute as described [above](#how-the-nat64-prefix-is-found). The address in use is kept while the name still has it |
| `tunnel destination dhcp` | - | The name the provider's DHCPv6 server gives (option 64, RFC 6334). The prefix delegation client on the uplink asks for it; without one, the router sends an Information-request |
| `ip address` | none | `192.0.0.2/29` is meant for the B4 (RFC 6333) |
| `tunnel mtu N` | uplink MTU - 40 | 1460 on Ethernet |
| `ip tcp adjust-mss N` | off | 1420 for an MTU of 1460. Recommended |
| `tunnel vrf NAME` | global table | The VRF of the uplink |
| `tunnel ttl N`, `tunnel tos N` | 64, 0 | Of the IPv6 header |

RFC 6333 recommends fragmenting the IPv6 packet instead of the IPv4 packet. Linux fragments
IPv4 before the encapsulation when DF is clear, and answers "fragmentation needed" when it
is set. An uplink MTU of 1540 avoids both, if the provider supports it.

## MAP-E and MAP-T

The customer's IPv6 prefix **contains** its IPv4 address and, where several customers share
one address, the ports it may use. The provider keeps no state; this router does the NAT, to
those ports only. MAP-E (RFC 7597) puts the IPv4 packets into IPv6, MAP-T (RFC 7599)
translates them. The provider says which one it has.

```
interface wan0
 ipv6 address autoconfig
 ipv6 dhcp client pd hint ::/56
!
interface Tunnel1
 tunnel mode map-e                 ! or: tunnel mode nat64 map-t
 tunnel source wan0
 tunnel map domain dhcp
!
ip route 0.0.0.0 0.0.0.0 Tunnel1
```

That is all when the provider sends its rules by DHCPv6 (RFC 7598: option 94 for MAP-E, 95
for MAP-T). The router asks for them together with the delegated prefix, or with an
Information-request when the uplink has no prefix delegation.

Otherwise write the rules down as a **domain**. The commands are those of IOS XE's
`nat64 map-t`; those marked (*) are bgprouter's own.

```
nat64 map-e domain 1
 border-relay 2001:db8:cc::1
 basic-mapping-rule
  ipv6-prefix 2001:db8:100::/48
  ipv4-prefix 192.0.2.16/28
  port-parameters share-ratio 16 start-port 1024
!
interface Tunnel1
 tunnel mode map-e
 tunnel source wan0
 tunnel map domain 1
```

With this rule the customer who has `2001:db8:100:3400::/56` gets 192.0.2.19 (the four bits
`3`) and port set 4 (the four bits `4`): ports 1280-1343, 2304-2367 and so on, 4032 in all.

| In a domain | Notes |
|---|---|
| `default-mapping-rule X:X::X/M` | MAP-T: the prefix the border relay stands for the IPv4 Internet with, of length 32, 40, 48, 56, 64 or 96 |
| `border-relay X:X::X` (*) | MAP-E: the border relay's address |
| `basic-mapping-rule` | The rule of this customer and its neighbours |
| `forwarding-mapping-rule N` (*) | Customers to send to directly instead of through the border relay. Repeat the basic rule here to reach the neighbours under it. At most 256 |

| In a rule | Default | Notes |
|---|---|---|
| `ipv6-prefix`, `ipv4-prefix` | required | What all customers of the rule have in common |
| `port-parameters share-ratio R [start-port S]` | 1, 1024 | Customers per address, a power of two, and the first port given out: 0 or a power of two |
| `ea-bits N` (*) | computed | How many bits after the `ipv6-prefix` say the customer's address and port set: the rest of the IPv4 address and log2 of the share ratio |
| `psid N` (*) | none | The port set, for a rule without such bits (`ea-bits 0`, an `ipv4-prefix` of length 32). Until it is typed, the domain is not used, and `show tunnel` names what is missing |

The lines of a rule can be typed in any order. A rule that still lacks one is saved and
**inactive**: `show nat64 map-e` says `Inactive:` and why, for example `ea-bits 0 and share-ratio 16 need a
psid`. An inactive forwarding rule changes nothing else: traffic for its customers goes to the border relay
(on a border relay they are not served). Without a complete basic rule the interface stays down with
the same reason. Lines that contradict each other are refused.

| On the interface | Notes |
|---|---|
| `tunnel map domain N \| dhcp` | Where the rules come from |
| `tunnel map end-user-prefix X:X::X/M` | This customer's prefix, when it is neither delegated by DHCPv6 nor the /64 of the uplink |
| `tunnel map hub-and-spoke` | Send everything through the border relay, forwarding rules or not. Customers of one domain must agree: one that expects its neighbours' packets from the relay drops those sent directly |
| `tunnel map border-relay` | Be the [border relay](#border-relay) of the domain |
| `tunnel mtu N` | The longest IPv4 packet: uplink MTU - 40 for MAP-E, - 20 for MAP-T |

The interface takes its IPv4 address from the rule: give it none. It needs no `ip nat` line
either: all that leaves is translated to the address and its ports. A customer who has an
address of its own keeps all ports, and one with a whole IPv4 prefix has no NAT; number the
LAN from that prefix.

**Port forwards** work for ports of the set, which `show tunnel` lists:

```
interface lan0
 ip nat inside
interface Tunnel1
 ip nat outside
!
ip nat inside source static tcp 192.168.1.10 443 interface Tunnel1 1280
```

### What to know

- With a shared address only TCP, UDP and ICMP get through, for the others have no ports
  (GRE, ESP, 6in4). IPsec with NAT traversal and WireGuard use UDP and work.
- Customers who share this router's own IPv4 address cannot be reached: the address is local.
- A small port set runs out: 1008 ports (share ratio 64) are 1008 connections **to the same
  server and port**; more to different ones. The kernel picks a range at random for each
  connection and drops the first packet of one that finds its range full; the retry gets
  another.
- When the prefix or the rules change, the address and ports change with them within two
  seconds, and connections of the old address are cut. That cannot be avoided.
- Fragments pass, also those without ports of their own: the router remembers where the
  first one of a packet went, for at most 1024 packets. UDP without a checksum is dropped by
  MAP-T unless the packet is whole.
- MAP-T lowers the MSS of TCP connections to what fits, MAP-E does not: set
  `ip tcp adjust-mss 1420` on the interface (for an MTU of 1460) as with DS-Lite, or TCP
  depends on ICMP errors that some networks drop.
- Rules from DHCPv6 are checked like typed ones, and bounded: at most 64 per server, no
  special addresses, and the customer's prefix must lie under one of them.

### Border relay

`tunnel map border-relay` makes the router the provider's side for a configured domain:

```
interface Tunnel1
 tunnel mode nat64 map-t
 tunnel source eth0
 tunnel map domain 1
 tunnel map border-relay
```

It routes the rules' IPv4 prefixes into the interface, checks that each customer uses only
its own address and ports, and drops the rest (counted in `show tunnel`). The
`border-relay` address must be an address of its own, routed to this router, not one of the
interface's. Every packet goes through user space, so this fits a lab or a small network,
not a large provider.

### How packets move

| Interface | Moved by |
|---|---|
| MAP-E, all traffic to the border relay (`hub-and-spoke`, or a configured domain without forwarding rules) | a Linux `ip6tnl` device |
| MAP-E with forwarding rules or `domain dhcp` | user space |
| MAP-T with one address | the eBPF program of 464XLAT; fragments, ICMP errors and direct traffic to neighbours in user space |
| MAP-T with an IPv4 prefix; border relays | user space |

## Firewall

- Zones, access groups and `forward-policy` see the **IPv4** packets, as traffic of
  `TunnelN`. Put `TunnelN` into the outside zone.
- 464XLAT: the IPv6 packets between the interface and the uplink are accepted in the forward
  chain by rules with the comment `464xlat`. An access group on the uplink also sees them.
- DS-Lite: with `input-policy drop` or a WAN zone, protocol 4 is accepted from the AFTR
  configured as an address, or on the uplink when its address is learned. The kernel
  drops what does not come from the AFTR in use. For `tunnel destination dhcp`, UDP port
  546 is accepted on the uplink.
- MAP-E and MAP-T: the IPv6 packets between the interface and the uplink are accepted in the
  forward chain (comments `map-e` and `map-t`), and with Linux's own device protocol 4 from the border
  relay in the input chain. With `forward-policy drop`, let the LAN into the interface:
  `rule forward accept in lan0 out Tunnel1`.

## An uplink without prefix delegation

A mobile network often gives nothing but a /64 in router advertisements. `ipv6 address
autoconfig` on the tunnel source is then enough, without `ipv6 dhcp client pd`: the router
takes its address and default route from the advertisements. This works for the source of
a tunnel in one of these modes, when no other interface has a DHCP client. On any other
interface `ipv6 address autoconfig` needs a DHCP client next to it.

## Several uplinks and VRFs

- With [multi-WAN](multi-wan.md), use the tunnel as the IPv4 uplink. The IPv6 packets leave by the
  IPv6 routing table; the source rules that multi-WAN adds for each delegated prefix send
  them out by the uplink that delegated it.
- CLAT and MAP: `vrf forwarding` on both the tunnel and the uplink puts everything into that VRF.
- DS-Lite: `tunnel vrf` is the uplink's VRF and `vrf forwarding` the LAN's; they may differ.

## VPP

Under `dataplane vpp` all of them run in the kernel, and so does the uplink port they use;
`show dataplane` names the reason. VPP's `map` and `dslite` plugins are not used.

## Watching it work

```
router# show tunnel
Interface  Mode        Source  Destination         ...  MTU   State  Dataplane
Tunnel1    nat64 clat  wan0    2001:db8:64::/96    ...  1500  up     kernel
Tunnel1: uplink wan0, IPv6 source 2001:db8:100:f:64:464::/96, far end 2001:db8:64::/96 from router advertisement, IPv4 MTU 1480
Tunnel1: translated in user space: 12 to IPv6, 9 to IPv4, 0 dropped, 0 fragmented, 0 too big
Tunnel1: translated by eBPF: 5210 to IPv6, 9144 to IPv4
```

JSON: `GET /api/tunnels`, field `access`. `show ip route` and `show ipv6 route` mark the route
that brings the translated packets back with `N`.

| `line protocol down:` | What to do |
|---|---|
| `no NAT64 prefix: none is configured or was discovered yet` | The provider announces none, or the DNS servers in use are not the provider's. See `last lookup`. Configure `tunnel nat64 prefix` |
| `no prefix is delegated to IF yet` | `show ip interface wan` or the log of the DHCPv6 client; `ipv6 dhcp client pd` must be on the uplink |
| `subnet id N does not fit in P` | The provider delegated a longer prefix than expected: use a lower number |
| `the DHCPv6 server on IF has not named an AFTR` | The provider has no DS-Lite, or uses a fixed name: configure it |
| `the AFTR's name N is not resolved yet` | The name often exists only in the provider's DNS |
| `the DHCPv6 server on IF has not sent the mapping rules (option N)` | The provider sends none, or sends those of the other mode: configure a domain |
| `no basic mapping rule fits the prefix P` | The delegated prefix is not under the rule's `ipv6-prefix`: a wrong rule, or a prefix from another provider |
| `the prefix P is longer than the mapping rule's customer prefixes, ...` | Ask for the whole prefix (`ipv6 dhcp client pd hint`), or correct `ea-bits` |
| `the tunnel source IF has no global IPv6 address yet` | The uplink has only a delegated prefix: use a LAN interface numbered from it as `tunnel source` |

`show nat64 map-e` and `show nat64 map-t [domain N]` show the domains and what each interface
made of them; `GET /api/nat64/map` is the same as JSON, with
the inactive rules and their reasons in `inactive` (`rule` 0 is the basic rule).

If the interface is up and nothing comes back: for 464XLAT with `dhcp-pd`, check that the
`subnet-id` is used nowhere else; for DS-Lite, that no NAT changes the packets; for MAP, that `ea-bits`, `share-ratio` and
`start-port` are exactly the provider's: one wrong bit is another customer's address.

## How it works

[v6access.go](../v6access.go) has one runner per interface. It compares the uplink's state
with what it applied last, sets the device up or down, and does the lookups. The CLAT
device is a TUN device: [clat.go](../clat.go) maps the addresses, and the header translation
and the eBPF generator are NAT64's ([nat64_xlat.go](../nat64_xlat.go),
[nat64_bpf.go](../nat64_bpf.go)), without bindings. DS-Lite ([dslite.go](../dslite.go)) is a
Linux `ip6tnl` device in mode `ipip6`, without the encapsulation limit option, which AFTRs do
not expect. MAP is in four files: [map_rule.go](../map_rule.go) has the arithmetic, tested with
the examples of the RFCs, and the DHCPv6 options; [mapxlat.go](../mapxlat.go) the packets;
[map_config.go](../map_config.go) the domains; [map_run.go](../map_run.go) the interface. The
NAT is a table of its own (`ip bgprouter_map_TunnelN`), before the router's own NAT
statements, because the ports are not theirs to choose. Everything learned from the network goes through bounded parsers that the fuzz
tests cover.

Lab: `bash lab/test.sh network:v4overv6` (Kea as the DHCPv6 server, dnsmasq as the provider's
DNS, a Linux `ip6tnl` device as the AFTR, and as the NAT64 a second bgprouter and TAYGA;
also with the uplink and the LAN in VRFs; for MAP a second bgprouter as the border relay and a
third as another customer; for 6rd Linux `sit` devices).
