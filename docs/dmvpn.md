# DMVPN: multipoint GRE with NHRP

A DMVPN joins many sites over one GRE interface per router. The hub has a fixed
outer (NBMA) address; spokes register theirs with the hub through NHRP (RFC 2332, as
Cisco uses it), and then reach each other directly, without the hub in the data path.
bgprouter implements the three DMVPN phases with IOS commands:

| Phase | What happens | Configuration |
|---|---|---|
| 1 | Spokes register with the hub; all traffic goes through the hub | hub: `tunnel mode gre multipoint`; spokes: `ip nhrp nhs` (multipoint or point-to-point tunnel) |
| 2 | A spoke whose route points at another spoke's tunnel address asks the hub for that spoke's NBMA address and sends to it directly | spokes: `tunnel mode gre multipoint` |
| 3 | The hub, forwarding a packet back into the tunnel, tells the sending spoke (traffic indication); the spoke resolves the destination and installs a shortcut route to the other spoke | hub: `ip nhrp redirect`; spokes: `ip nhrp shortcut` |

**Without `tunnel protection` a DMVPN runs unencrypted**, and anybody who can send GRE to
the hub can register: NHRP authentication is a cleartext key that guards against
configuration mistakes, not against an attacker. Add [IPsec](#encryption), or run the NBMA
network over WireGuard ([wireguard.md](wireguard.md)).

## Configuration

Hub:

```
interface eth0
 ip address 192.0.2.1 255.255.255.0
!
interface Tunnel0
 tunnel mode gre multipoint
 tunnel source eth0
 tunnel key 42
 ip address 10.255.0.1 255.255.255.0
 ip nhrp network-id 1
 ip nhrp authentication dmvpn
 ip nhrp holdtime 300
 ip nhrp redirect
!
ip route 10.0.0.0 255.0.0.0 Null0
router bgp 65000
 neighbor 10.255.0.2 remote-as 65000
 neighbor 10.255.0.3 remote-as 65000
 address-family ipv4 unicast
  network 10.0.0.0/8
```

Spoke:

```
interface Tunnel0
 tunnel mode gre multipoint
 tunnel source eth0
 tunnel key 42
 ip address 10.255.0.2 255.255.255.0
 ip nhrp network-id 1
 ip nhrp authentication dmvpn
 ip nhrp holdtime 300
 ip nhrp nhs 10.255.0.1 nbma 192.0.2.1
 ip nhrp shortcut
!
router bgp 65000
 neighbor 10.255.0.1 remote-as 65000
 address-family ipv4 unicast
  network 10.1.0.0/24
```

| Command | Default | Notes |
|---|---|---|
| `tunnel mode gre multipoint` | - | A GRE device without a destination. Needs `ip nhrp network-id` and an IPv4 address; refuses `tunnel destination` |
| `ip nhrp network-id <1-4294967295>` | - | Turns NHRP on for the tunnel. Local only, as on IOS: it is not sent |
| `ip nhrp authentication WORD` | none | At most 8 characters, carried in cleartext in every NHRP packet; a packet without the same key is dropped (counted as an authentication failure). It is a secret of the configuration (redacted in `show running-config`) |
| `ip nhrp holdtime <1-65535>` | 7200 | How long the hub keeps our registration and other spokes our answers |
| `ip nhrp registration timeout <1-65535>` | holdtime / 3 | Interval between registrations |
| `ip nhrp nhs A.B.C.D [nbma A.B.C.D]` | - | A hub (next hop server), by tunnel address; its NBMA address with `nbma` or `ip nhrp map`. On a point-to-point `tunnel mode gre ip` spoke the NBMA is the tunnel destination. Several hubs may be given; resolutions go to the first one that is up |
| `ip nhrp map A.B.C.D A.B.C.D` | - | A static mapping, tunnel address to NBMA address (multipoint only) |
| `ip nhrp redirect` | off | Hub: send traffic indications (phase 3) |
| `ip nhrp shortcut` | off | Spoke: install shortcut routes from traffic indications (phase 3) |

NHRP runs on `tunnel mode gre ip` (a phase 1 spoke) or `tunnel mode gre multipoint`.
Protocol addresses are IPv4 and the NBMA network is IPv4; IPv6 over DMVPN (`ipv6 nhrp`)
is not implemented.

## Encryption

`tunnel protection ipsec profile NAME` on the tunnel of every router encrypts all of it,
NHRP included. [ipsec.md](ipsec.md) has the commands, what is and is not protected, and the
notice that this code **has had no external security review**.

The same on the hub and the spokes, except for `identity local`:

```
crypto ikev2 keyring DMVPN
 peer all
  address 0.0.0.0 0.0.0.0
  pre-shared-key TEXT
!
crypto ikev2 profile DMVPN
 match identity remote fqdn domain dmvpn.example.com
 identity local fqdn s1.dmvpn.example.com
 authentication local pre-share
 authentication remote pre-share
 keyring local DMVPN
!
crypto ipsec transform-set DMVPN esp-gcm 256
 mode transport
!
crypto ipsec profile DMVPN
 set transform-set DMVPN
 set ikev2-profile DMVPN
!
interface Tunnel0
 tunnel mode gre multipoint
 tunnel source eth0
 tunnel key 42
 ip address 10.255.0.2 255.255.255.0
 ip nhrp network-id 1
 ip nhrp nhs 10.255.0.1 nbma 192.0.2.1
 ip nhrp shortcut
 tunnel protection ipsec profile DMVPN
```

- **One key for all is a weak spot.** Whoever has it, a stolen spoke say, can pose as any
  router of the DMVPN, the hub included. Certificates ([pki.md](pki.md)) give every router
  a key of its own; `match identity remote fqdn domain ...` then admits those of the DMVPN
  only. With pre-shared keys the hub can have a keyring peer per spoke (`identity fqdn
  s1.dmvpn.example.com`); then the spokes have no key for each other and all traffic stays
  on the way through the hub.
- **Every router needs an identity of its own.** Two with one name replace each other's SAs.
- IPsec proves who the peer is, not which tunnel address or networks are its own: every
  admitted router can register any free tunnel address. Filter in the routing protocol
  what a spoke may announce.

What happens with the peers:

- A spoke begins IKE with its hubs, and registers once the SA is up. While there is none,
  the hub is reported down.
- When a spoke resolves another, both wait for an SA between them. Until then, packets
  take the way through the hub, encrypted there too, so none is lost and none goes in clear.
  If no SA comes up within 30 seconds, the traffic stays with the hub, and the next
  attempt follows after two minutes. A warning says so.
- When the mapping between two spokes ends, its SAs are closed a minute later. When the SA is
  lost (`dpd`), mapping and shortcut go at once.
- `show dmvpn` shows `IPSEC` as the state of a peer that waits for its SA, and
  `show crypto session` each peer's session.

Spokes behind a NAT: transport mode or tunnel mode both work, but several spokes behind one
public address need tunnel mode, and two spokes that are both behind NATs do not get a
direct path. [ipsec.md](ipsec.md#gre-and-dmvpn) has the table. The hub tells a spoke its
translated address in NHRP's NAT address extension, as Cisco and FRR do.

## How it works

- Each tunnel with `ip nhrp` runs an engine ([nhrp.go](../nhrp.go)) started by the
  tunnel's unit after the device exists. NHRP packets are GRE protocol type 0x2001;
  they are read and sent on a packet socket bound to the tunnel, so the kernel writes
  the outer header to the NBMA address given and reports where a packet came from.
- A registration request carries one CIE (prefix length 255, our tunnel and NBMA
  addresses, the holding time). The hub maps the tunnel address to the **address the
  packet came from** (right behind NAT too), installs it as a permanent kernel
  neighbour entry on the multipoint device, answers, and removes the entry when the
  holding time ends without a new registration. A spoke re-registers every
  registration interval; an unanswered request is repeated after 1, 2, 4... seconds up
  to the interval, and the hub is reported down after three unanswered requests.
- On a multipoint tunnel bgprouter turns ARP on and sets the neighbour table's
  multicast and unicast probes to 0 and application probes to 1, as FRR's nhrpd does:
  a packet to an unmapped tunnel address leaves an unresolved neighbour entry instead
  of being sent to our own address. A spoke reads those entries every second and
  sends a resolution request for them to the hub (phase 2).
- A hub receiving a resolution request for an address behind another spoke forwards it
  (hop count decremented) to that spoke's NBMA address, found from its routing table
  and its mappings. The router that owns the address (its own tunnel address, or a
  route that does not leave through the tunnel) answers the requester directly with
  the prefix of that route, its tunnel address and NBMA address, and maps the
  requester in turn.
- With `ip nhrp redirect`, the hub reads the first 96 bytes of every IPv4 packet that
  arrives through the tunnel (a packet socket with a one-instruction BPF filter). One
  whose route leaves through the same tunnel, towards another spoke, earns the sender
  a traffic indication (Cisco type 8) carrying the packet's header, at most once per
  sender and destination in 10 seconds. The spoke (`ip nhrp shortcut`) resolves the
  destination; the reply installs a route to the answering spoke's prefix through its
  tunnel address, protocol `nhrp` ("H" in `show ip route`), distance 250, for the
  holding time.
- The hub sets `send_redirects` off on the tunnel, so that spokes do not also get ICMP
  redirects.

The shortcut has distance 250, like IOS's NHRP routes, so it is used where it is more
specific than what the routing protocol gives the spoke. Design the routing for it:
the hub advertises a summary (here 10.0.0.0/8) to the spokes, not the other spokes'
prefixes. IOS's next-hop override of an equal routing-protocol prefix is not
implemented.

## Routing protocols over DMVPN

- **BGP** works as in the example: iBGP or eBGP between the hub and each spoke over
  the tunnel addresses. The hub learns the registrations before its sessions to the
  spokes come up (it cannot reach an unregistered spoke).
- **OSPF** needs multicast hellos replicated to every spoke (`ip nhrp map multicast` on
  IOS). bgprouter does not replicate multicast over a multipoint tunnel, so OSPF over
  DMVPN is not supported; IOS designs use `ip ospf network point-to-multipoint` on the
  hub and spokes for that reason. Use BGP, or OSPF on point-to-point GRE tunnels.

## When a spoke stops

A spoke that stops in order, or whose tunnel is removed or loses its NHRP configuration, sends
an NHRP purge request to its hubs and to the spokes that it knows: they drop the mapping of its
tunnel address and the shortcuts through it at once, instead of keeping them for the holding
time. A tunnel that is only made again, after a change of its settings, sends none, and neither
does a planned [graceful restart](routing.md#graceful-restart). With `tunnel protection` the end of
the IPsec SAs does the same, so no purge is sent.

[`reload live`](live-upgrade.md) ends nothing: the next version goes on with the mappings, shortcuts
and registrations, and with the [IPsec SAs](ipsec.md#live-upgrade).

## Interoperability

- **Cisco IOS / IOS XE**: the packet formats (fixed header, CIEs, cleartext
  authentication extension, traffic indication) follow IOS. Not implemented: purge on
  route withdrawal (only a router that [stops](#when-a-spoke-stops) sends one), the NAT extension without `tunnel protection` (the hub maps the outer
  source address anyway), `ip nhrp map multicast`, `ip nhrp registration no-unique`
  (registrations replace each other), the IPv6 address family.
- **FRR nhrpd**: `lab/tunnels2/frr-interop.sh` runs an FRR 10.2.1 spoke against a
  bgprouter hub and spoke: FRR registers with our hub, and both spokes resolve each
  other through it (7 checks, all pass). nhrpd needs IPsec only if `tunnel protection`
  is configured. On an FRR spoke, route the tunnel subnet **through the hub's tunnel
  address** (`ip route 10.255.0.0/24 10.255.0.1`), not out of the interface
  (`ip route 10.255.0.0/24 gre1`): nhrpd answers a resolution request only when its
  route back to the requester ends at an NHRP cache entry, and an interface route
  without a gateway never does, so FRR silently drops the requests the hub forwards.
- **FRR nhrpd with strongSwan** (`tunnel protection vici profile NAME` in FRR, a connection
  of that name in `swanctl.conf` with a `mode = transport` child whose selectors are
  `dynamic[gre]`): tested with FRR 10.2.1 and strongSwan 5.9.14 as a spoke, including SAs
  and shortcuts between it and a bgprouter spoke (section `frr` of `lab/ipsec/vpn.sh`,
  without `ip nhrp authentication`). FRR's `tunnel source IF`, which it needs for this,
  configures the GRE device again **without its key** and leaves it down. With a `tunnel
  key` on the bgprouter side, set it again after nhrpd has started:
  `ip link set gre1 type gre key 42 ttl 64 local ADDRESS; ip link set gre1 up`, then the
  routes over it.

## Operation

- `show dmvpn`: per tunnel, the role and one line per peer (NBMA address, tunnel
  address, state, up time, `S` static or `D` dynamic, `T1` when a shortcut route
  uses it).
- `show ip nhrp [brief]`: every mapping and shortcut with its type (`static`, `nhs`,
  `dynamic` = registered with us, `resolved`, `shortcut`), NBMA address and expiry.
- `clear ip nhrp [INTERFACE]`: drops learned mappings and shortcuts and registers with
  the hubs again at once. Configured mappings stay.
- JSON: `GET /api/nhrp` (with packet counters per type, authentication failures and
  unresolvable requests), `POST /api/nhrp/clear?interface=NAME`.
- A change to a tunnel's NHRP settings rebuilds that tunnel (its unit restarts): the
  spoke registers again within a second and other routers keep their entries.

## Testing

Unit tests: `go test -run 'NHRP|DMVPN' .` (codec round trip and malformed input, an
engine network of a hub and three spokes through phases 1-3, authentication, expiry).
`lab/tunnels2/dmvpn.sh` runs a hub and two spokes in network namespaces with BGP over
the tunnel ([operations.md](operations.md#gre-tunnels) has the command).
