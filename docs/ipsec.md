# IPsec with IKEv2

Route-based IPsec tunnels to other vendors' routers, other companies and cloud VPNs:
`interface TunnelN` with `tunnel mode ipsec ipv4|ipv6` and `tunnel protection ipsec
profile NAME`. Such a tunnel is an interface like any other: static routes, BGP, OSPF,
the firewall, NAT, QoS and VRFs work on it. The same `tunnel protection` line encrypts
[GRE tunnels and DMVPNs](#gre-and-dmvpn), and laptops and phones can
[connect to the router](#remote-access). For peers that want policy-based IPsec there are
[crypto maps](#crypto-maps). The commands are those of Cisco IOS.
Nothing is on by default.

> **This implementation has had no external security review.** IKEv2 (RFC 7296) is
> written from scratch in Go; the ciphers are those of Go's standard library, and ESP runs
> in the Linux kernel. It is tested against strongSwan and against known-answer vectors
> (NIST ACVP), but nobody outside the project has audited it. Weigh that before you
> protect something with it that WireGuard ([wireguard.md](wireguard.md)) or a reviewed
> implementation could protect.

- [A tunnel in ten lines](#a-tunnel-in-ten-lines)
- [What is and is not protected](#what-is-and-is-not-protected)
- [Commands](#commands)
- [GRE and DMVPN](#gre-and-dmvpn)
- [Crypto maps](#crypto-maps)
- [Remote access](#remote-access)
- [Certificates](#certificates)
- [NAT, MTU and fragments](#nat-mtu-and-fragments)
- [VRFs](#vrfs)
- [When it is not up](#when-it-is-not-up)
- [Checking and troubleshooting](#checking-and-troubleshooting)
- [Peers of other vendors](#peers-of-other-vendors)
- [Design](#design)
- [What is missing](#what-is-missing)

## A tunnel in ten lines

```
crypto ikev2 keyring KEYS
 peer partner
  address 198.51.100.1
  pre-shared-key 7hU2...long-random-text
!
crypto ikev2 profile PARTNER
 match identity remote address 198.51.100.1
 authentication local pre-share
 authentication remote pre-share
 keyring local KEYS
!
crypto ipsec profile PARTNER
 set ikev2-profile PARTNER
!
interface Tunnel1
 ip address 10.0.0.1 255.255.255.252
 tunnel source 192.0.2.1
 tunnel destination 198.51.100.1
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile PARTNER
!
ip route 10.2.0.0 255.255.0.0 Tunnel1
ip route 10.2.0.0 255.255.0.0 Null0 250
```

The router negotiates at once and keeps the tunnel up; it does not wait for traffic. The
last line matters: see [when it is not up](#when-it-is-not-up). Make the key with, for
example, `openssl rand -base64 32`.

`ip ospf network point-to-point` is the right OSPF network type for the tunnel.

## What is and is not protected

**Protected:** every packet routed into the tunnel interface, whole: inner addresses,
ports and contents are encrypted and authenticated, and replayed packets are dropped.
Nothing is taken from the tunnel interface that did not arrive through its own SAs.

**Visible to anyone on the path:** the two outer addresses, when and how much is sent
(there is no traffic flow padding), the DSCP and ECN bits (copied from the inner packet)
and that it is IPsec. Someone who can actively pose as the peer sees the identity that
the initiator sends in IKE_AUTH.

**Not protected:**

- What you do not route into the tunnel. A tunnel interface is a matter of routing, not a
  policy on addresses (a [crypto map](#crypto-maps) is): a packet for the far network that another route wins is sent in clear.
- Traffic between the router and its LANs, and at the far end behind the peer.
- Earlier recordings, if a session's keys leak while it runs. A finished IKE SA's keys
  are gone (every IKE SA has a fresh Diffie-Hellman exchange), and `set pfs` gives each
  rekeyed ESP SA an exchange of its own as well.
- Against a future quantum computer: there is no post-quantum key exchange (RFC 9370).
- Availability: whoever can drop or flood packets on the path can stop the tunnel.
  Cookies and limits on half-open negotiations keep a flood of forged IKE packets from
  using up the router's memory, not its bandwidth.

**A weak pre-shared key is the weakest part.** Someone who gets the peer to negotiate with
him, by redirecting its packets, can afterwards try keys offline. Use a random key of 32
characters or a certificate. The router logs a warning for keys below 20 characters.

**Refused, always:** DES, 3DES, NULL encryption, MD5, SHA-1 (also in certificates'
signatures over AUTH), MODP groups below 2048 bits, IKEv1, AH, and a peer that answers
with something that was not offered. There is no option to allow them.

**Known limits of the cryptography:**

- MODP groups (14, 15, 16) use Go's `math/big`, whose arithmetic is **not constant time**.
  Every exchange uses a new exponent, used once, which leaves an attacker who measures
  time a single noisy sample; the elliptic groups (19, 20, 21, 31) are constant time and
  faster. The router neither offers nor accepts MODP unless a `crypto ikev2 proposal`
  or `set pfs` names such a group. Do that only for a peer that has nothing better.
- Keys are overwritten in the router's memory when an SA ends, as far as Go allows: the
  runtime and the standard library may have made copies. Someone who can read the memory
  of the daemon or be root on the router has the keys (`ip xfrm state` prints them).
- SHA-1 appears in two places where the protocol fixes it and nothing depends on its
  strength: the hashes that detect a NAT, and the names of CAs in certificate requests.

## Commands

### IKE proposals and policies

Without them the router offers, in this order, AES-GCM-256, AES-GCM-128, AES-CBC-256 and
AES-CBC-128 with SHA-512, SHA-384 or SHA-256, and the groups 20, 31, 19 and 21.
The MODP groups 14, 15 and 16, which some older devices and cloud VPNs still ask for, are
not among them: such a peer is refused (`NO_PROPOSAL_CHOSEN`) until a proposal names the
group, as `OLDER` does here:

```
crypto ikev2 proposal STRONG
 encryption aes-gcm-256
 prf sha384
 group 20
crypto ikev2 proposal OLDER
 encryption aes-cbc-256
 integrity sha256
 group 14
crypto ikev2 policy WAN
 match fvrf any
 match address local 192.0.2.1
 proposal STRONG
 proposal OLDER
```

| Command | Values | Notes |
|---|---|---|
| `encryption` | `aes-gcm-256`, `aes-gcm-128`, `aes-cbc-256`, `aes-cbc-128` | several, the preferred first |
| `integrity` | `sha512`, `sha384`, `sha256` | needed with aes-cbc |
| `prf` | `sha512`, `sha384`, `sha256` | needed with aes-gcm alone; else as `integrity` |
| `group` | `14`, `15`, `16` (MODP 2048, 3072, 4096), `19`, `20`, `21` (P-256, P-384, P-521), `31` (Curve25519) | several |

A policy says which proposals to use for which tunnels: `match fvrf NAME|any` by transport
VRF (without the line, tunnels over the global table), `match address local A` by source
address. A policy with a matching address goes before one without; of several the first
counts. A tunnel that no policy matches uses the built-in proposals.

### Keyring

```
crypto ikev2 keyring KEYS
 peer partner
  address 198.51.100.1
  pre-shared-key TEXT
 peer sites
  address 203.0.113.0 255.255.255.0
  pre-shared-key local TEXT
  pre-shared-key remote hex 00112233...
```

A tunnel uses the peer whose `address` (or prefix) contains its destination most closely.
If none does, a peer without `address` whose `identity` line (`address`, `fqdn`, `email`,
`key-id`) is one of the profile's `match identity remote` lines. `local` and `remote`
give each direction its own key; `hex` takes binary keys. Keys are hidden in
`show running-config`, archives and the web UI, like every secret
([config-management.md](config-management.md)); the saved file holds them.

### IKE profile

| Command | Default | Meaning |
|---|---|---|
| `match identity remote address A [MASK]` \| `fqdn [domain] NAME` \| `email E` \| `key-id T` \| `any` | the tunnel destination | which identity the peer must prove; repeat for more. `fqdn domain example.com` accepts any name below it |
| `identity local address A` \| `fqdn NAME` \| `email E` \| `key-id T` \| `dn` | the source address; the certificate's subject with certificates | what the router calls itself |
| `authentication local\|remote pre-share\|rsa-sig\|ecdsa-sig` | none: both are needed | how each end proves its identity; they may differ |
| `keyring local NAME` | | needed for `pre-share` |
| `pki trustpoint NAME` | | needed for certificates |
| `lifetime SECONDS` | 86400 | of the IKE SA (120-86400) |
| `dpd SECONDS RETRY periodic\|on-demand` | `dpd 30 5 periodic` | after that much silence ask the peer, five times at the retry interval, then give up and negotiate anew. `on-demand` asks only when packets went out and nothing came back. `no dpd` turns it off |
| `nat force-encap` | off | ESP in UDP even without a NAT, for a path that drops ESP |
| `mobike` | off | remote access clients keep their session when they [change networks](#clients-that-change-networks) |

Several identities behind one address, or `any`: with a pre-shared key, `any` accepts
whoever has the key, and with certificates **whoever has a certificate of the CA**. Name
the identity unless the CA serves only this purpose.

### Transform sets and the IPsec profile

```
crypto ipsec transform-set GCM esp-gcm 256
crypto ipsec transform-set CBC esp-aes 256 esp-sha256-hmac
crypto ipsec profile PARTNER
 set transform-set GCM CBC
 set ikev2-profile PARTNER
 set pfs group20
 set security-association lifetime seconds 3600
```

| Command | Default | Meaning |
|---|---|---|
| `crypto ipsec transform-set NAME esp-gcm [128\|256]` | | AES-GCM with a 16-byte tag |
| `crypto ipsec transform-set NAME esp-aes [128\|256] esp-sha256-hmac\|esp-sha384-hmac\|esp-sha512-hmac` | | AES-CBC with HMAC. Without a number the key has 128 bits, as on IOS |
| ` esn` (in the transform set) | off | offer 64-bit sequence numbers |
| ` mode tunnel` \| ` mode transport [require]` | tunnel | only for [GRE tunnels](#gre-and-dmvpn); `tunnel mode ipsec` always uses tunnel mode. `transport` asks for transport mode and takes tunnel mode from a peer that declines; with `require` it does not |
| `set transform-set NAME...` | AES-GCM-256, then AES-CBC-256 with SHA-256 | the preferred first |
| `set ikev2-profile NAME` | | needed |
| `set pfs groupN` (14, 15, 16, 19, 20, 21, 31: `group14`, `group15`, `group16`, `group19`, `group20`, `group21`, `group31`) | none | a key exchange for every rekeyed SA. Both ends must agree |
| `set security-association lifetime seconds N` | 3600 | 120-2592000 |
| `set security-association lifetime kilobytes N` | no limit | |
| `set security-association replay window-size N` | 1024 | 32-4096 packets |
| `set security-association replay disable` | | accept replayed packets: only for a path that reorders wildly |
| `responder-only` | off | never start a negotiation |

Rekeying starts early enough to survive lost packets: at least two minutes, or half the
lifetime if that is shorter, before the end. Each end applies its own lifetimes. A
changed lifetime or `dpd` applies to the running SAs; any other change to a tunnel's
crypto settings ends its SAs and negotiates again. Changes elsewhere in the configuration
do not touch them.

### Tunnel interface

| Command | Meaning |
|---|---|
| `tunnel mode ipsec ipv4\|ipv6` | the IP version outside. IPv4 and IPv6 are carried inside either |
| `tunnel source ADDRESS\|INTERFACE` | an interface may have its address from DHCP or PPPoE; when it changes, the tunnel is negotiated again |
| `tunnel destination ADDRESS` | an address, no host name |
| `tunnel vrf NAME` | the front-door VRF: the table of the outside |
| `vrf forwarding NAME` | the inside VRF |
| `tunnel protection ipsec profile NAME [shared]` | needed. `shared` is for [GRE tunnels](#gre-and-dmvpn) |
| `tunnel mtu N`, `mtu N` | instead of the computed MTU |
| `no tunnel path-mtu-discovery` | clear the outer DF bit instead of copying it (IPv4) |
| `shutdown` | ends the SAs, at the peer as well |

What the tunnel carries follows from its addresses: only IPv4 with an `ip address`, both
with an `ipv6 address` as well, and both without any. The traffic selectors are always
"everything" (0.0.0.0/0, ::/0).

### Global settings

| Command | Default | Meaning |
|---|---|---|
| `crypto ikev2 nat keepalive N` | 20 | seconds between the packets that keep a NAT's mapping alive |
| `crypto ikev2 fragmentation mtu N` | 1280 | split larger IKE messages (RFC 7383) if the peer can too; `no crypto ikev2 fragmentation` turns it off |
| `crypto ikev2 cookie-challenge N` | 6 | from this many half-open negotiations on, ask for a cookie first |

## GRE and DMVPN

`tunnel protection ipsec profile NAME` also encrypts tunnels of the modes `gre ip`
(the default), `gre ipv6` and `gre multipoint`. The tunnel stays GRE, with keys,
multicast and routing protocols; IPsec encrypts what it sends.

```
crypto ipsec transform-set T esp-gcm 256
 mode transport
crypto ipsec profile PARTNER
 set transform-set T
 set ikev2-profile PARTNER
!
interface Tunnel1
 ip address 10.0.0.1 255.255.255.252
 tunnel source 192.0.2.1
 tunnel destination 198.51.100.1
 tunnel protection ipsec profile PARTNER
```

On `tunnel mode gre multipoint` NHRP names the peers, and each gets its own IKE SA and
ESP SAs, which come and go with the NHRP mapping: see
[dmvpn.md](dmvpn.md#encryption).

**What is protected.** The GRE packets between the two outer addresses, whole. From before
the tunnel's device exists until after it is gone, a block policy in the kernel (the
*shield*) refuses every GRE packet of the tunnel, out and in, that IPsec does not cover:
without SAs the tunnel drops, and GRE that arrives in clear is not taken. The shield
stays if the daemon dies. Everything under [what is not
protected](#what-is-and-is-not-protected) applies here too, and:

- Transport mode shows the same to an observer as tunnel mode: the outer addresses.
- Over IPv6 the shield closes *all* GRE from the tunnel's destination to its source,
  whatever its key, because the kernel cannot be relied on to see the key there. So a
  second, unprotected `gre ipv6` tunnel between the same two addresses is refused.
- Over IPv4 the shield covers the tunnel's own key. Another tunnel from the same source
  with another key may be unprotected.

A GRE tunnel whose `tunnel protection` line is not there yet, or was removed, is an ordinary
tunnel in clear. When you type one in, begin with `shutdown`, or use a configuration session
([config-management.md](config-management.md)).

**Transport or tunnel mode.** Transport mode saves 20 bytes a packet (40 over IPv6) and is
the usual choice, as on IOS. It is what works behind a NAT, with one exception below. Both
ends should be set alike; if one wants tunnel mode, both use it, unless `require` refuses.

| Behind a NAT | Transport mode | Tunnel mode |
|---|---|---|
| Point-to-point: one end | works; the other end's `tunnel destination` is the NAT's address | refused |
| DMVPN: one spoke | works | works |
| DMVPN: several spokes behind **one** address | only the last one works: their GRE packets look alike after decryption, and the router logs a warning | works: each is known by its own private address, which must differ between spokes |
| DMVPN: direct path between two spokes, one behind a NAT | works | works |
| DMVPN: direct path between two spokes, both behind NATs | no: their traffic stays on the way through the hub | no, the same |

**`shared`.** Two tunnels between the same addresses with different `tunnel key`s (two
DMVPNs over one uplink, say) can use one IKE SA: give both the same profile and the word
`shared`. Without it they are refused.

**Refused:** `keepalive` on a protected tunnel (the profile's `dpd` does that), a host name
as destination, other tunnel modes, and a tunnel with the same source and key as a
protected one that is unprotected or in another transport VRF.

**The MTU** is computed like that of other IPsec tunnels, less 24 bytes for GRE (28 with
a key, 52 to 56 over IPv6): 1414 for `esp-gcm` over IPv4. Set `tunnel mtu` alike on
all routers of a DMVPN.

A Linux peer needs no XFRM interface for this: strongSwan with `mode = transport` and
`local_ts = dynamic[gre]`, `remote_ts = dynamic[gre]`, and an ordinary `ip tunnel add ...
mode gre` device.

The same machinery protects L2TP: `l2tp security crypto-profile` in a `vpdn-group`, which
covers UDP port 1701 instead of GRE ([l2tp.md](l2tp.md#with-ipsec)).

## Crypto maps

A crypto map is the older way to use IPsec: an access list on the outside interface says
which packets are encrypted, and there is no tunnel interface. Use one when the peer wants
it, a "policy-based" VPN with single networks as traffic selectors: many firewalls, older
routers and partner companies do. Between two routers of your own prefer a
[tunnel interface](#a-tunnel-in-ten-lines): routing, the firewall and monitoring see it.

```
ip access-list extended TO-PARTNER
 permit ip 10.1.0.0 0.0.255.255 10.2.0.0 0.0.255.255
!
crypto ipsec transform-set GCM esp-gcm 256
!
crypto map VPN 10 ipsec-isakmp
 match address TO-PARTNER
 set peer 198.51.100.1
 set transform-set GCM
 set ikev2-profile PARTNER
 reverse-route static
!
interface eth0
 ip address 192.0.2.1 255.255.255.0
 crypto map VPN
```

The keyring and `crypto ikev2 profile PARTNER` are those of the example at the top. The
peer needs the mirrored list: its source is your destination.

**Only IKEv2 exists.** `ipsec-isakmp` is the IOS keyword for "with a key exchange"; every
entry needs `set ikev2-profile`. `crypto isakmp` (IKEv1) is refused with a message that
says so, and a peer that has only IKEv1 cannot be connected.

### Commands of an entry

| Command | Default | Meaning |
|---|---|---|
| `match address LIST` | | An `ip access-list extended`, or `ipv6 access-list` for a `crypto map ipv6`. Permit: encrypt. Deny: not by this entry, look at the next ones |
| `set peer ADDRESS [default]` | | Repeat it for more peers. They are tried in order, the default one first |
| `set ikev2-profile NAME` | | Who the peer is, and the key or certificate |
| `set transform-set NAME...` | `esp-gcm 256`, then `esp-aes 256 esp-sha256-hmac` | As in an [IPsec profile](#transform-sets-and-the-ipsec-profile) |
| `set pfs groupN` | off | A Diffie-Hellman exchange for each rekeyed SA |
| `set security-association lifetime seconds N`, `kilobytes N` | 3600, no limit | |
| `set security-association idle-time N` | never | Delete SAs that carried nothing for so long |
| `set security-association replay window-size N`, `replay disable` | 1024 | |
| `reverse-route [remote-peer NEXTHOP] [static]` | off | A route to the far network through the peer, while there is an SA, or always (`static`). `set reverse-route distance N` and `tag N` |
| `responder-only` | off | Never begin. An extension: IOS has it in the IPsec profile only |
| `description TEXT` | | |

`crypto map [ipv6] NAME SEQ ipsec-isakmp` makes an entry; on the interface,
`crypto map NAME` is for IPv4 and `ipv6 crypto map NAME` for IPv6 traffic. An interface has at
most one of each. IPv6 traffic is carried over IPv6, IPv4 over IPv4.
`crypto map NAME local-address Loopback0` uses that interface's address for IKE and ESP;
the interfaces that have the map then share the SAs, so either can carry the traffic.

An entry works as soon as it is complete. While it lacks a peer or a profile, `show crypto
map` and the log say so, and **what its list permits is dropped**. Without `match address`
an entry does nothing. A list, a transform set or a profile that is named must exist.

### Which packets

The entries are tried by sequence number, the lines of a list in order, and the first
permit decides. As on IOS, a `deny` line exempts traffic from its entry only; the later
entries are still tried, and what no entry permits is sent as it is.

- Each permit line is a pair of ESP SAs of its own. The entries for one peer share one IKE
  SA, and therefore need the same IKEv2 profile.
- Lines may name networks, hosts, object groups with fixed addresses, a protocol, and for
  TCP and UDP `eq PORT`. IPsec cannot select port ranges, ICMP types, `established`,
  rate limits, time ranges or names, so a list with such a line is refused.
- **A peer may narrow.** If its list is smaller, the SA is for the common part, and a
  packet outside it asks for another SA. If the peer has none for it, it is dropped.
  The line then waits before it asks again, 5 seconds at first and up to 30, so that such
  packets do not fill the router with SAs. A new host behind that line may wait as long
  for its SA, while the SAs that exist go on. Make the two lists equal to avoid it.
- Neighbor discovery (IPv6) and the router's own IKE and ESP are never encrypted by a map.
- `permit ip any any` works, but puts everything that leaves by the interface into the
  tunnel, the router's own DNS, NTP and BGP too. Use a tunnel interface for that.

**The SAs are made on demand**: the first packet starts the negotiation and is dropped
(TCP and ping send again; expect to lose the first one or two packets). Nothing is
negotiated while there is no traffic.

### Nothing leaves in clear

What a list permits leaves encrypted by that interface or not at all: before the first SA,
while the peer is down, when negotiation fails, while the configuration changes, and while
the daemon restarts, was killed or is being upgraded. Two things see to it independently:

- the kernel's IPsec policies, which drop a packet they have no SA for;
- the nftables table `inet bgprouter_cmap`, which drops on the interface whatever the
  policies should have taken and did not. It is loaded before the interfaces come up.

In the other direction, packets that should have been encrypted and arrive in clear by that
interface are dropped as well.

**What this does not cover:**

- **Another way out.** A map protects its interface. If the route to the far network leads
  out of another interface without a map, the packets leave there in clear, as on IOS.
  Put the map on every way out (with `local-address`), use `reverse-route static`, or add a
  discard route: `ip route 10.2.0.0 255.255.0.0 Null0 250`. While the daemon restarts, guards
  ([below](#when-it-is-not-up)) stand behind the routes of `reverse-route static`.
- Removing the map, the entry or the line, or `no match address`: that is your decision
  not to protect the traffic.
- A full stop (`rc-service bgprouter stop`) removes everything.

### NAT, firewall, routing and VRFs

- **NAT comes first, then the map**, as on IOS: the list sees the addresses after NAT.
  With `ip nat inside source list ... overload` on the same interface, exempt the VPN's
  traffic, or its translated source matches no list and leaves for the Internet:

  ```
  ip access-list extended NAT
   deny ip 10.1.0.0 0.0.255.255 10.2.0.0 0.0.255.255
   permit ip 10.1.0.0 0.0.255.255 any
  !
  ip nat inside source list NAT interface eth0 overload
  ```

  To hide your network from the partner, translate on purpose and permit the
  translated addresses in the map's list.
- **Firewall.** Decrypted packets arrive by the outside interface: its inbound access group
  or zone sees them with their inner addresses. The filters see packets to the peer
  before encryption. IKE and ESP from the peers are let in by themselves under
  `input-policy drop`; for a dynamic map from anywhere.
- **Routing and [PBR](policy-routing.md)** choose the interface before the map looks at the
  packet. The far network needs a route that leads out there; the default route will do.
- **VRFs.** The interface, its `local-address` and the inside must be in the same VRF. For
  an outside in a VRF of its own use a tunnel interface.
- **Tunnel interfaces** with `tunnel protection`, GRE and DMVPN keep their SAs, on the same
  outside interface too. A map and a tunnel cannot have the same peer from the
  same local address: the router could not tell whose IKE message it is, and refuses that.
- **MTU.** There is no interface with an MTU of its own. Packets that do not fit after
  encryption are answered with "fragmentation needed" if DF is set. Use `ip tcp
  adjust-mss 1360` on the *inside* interface if connections stall.
- Hardware offload of flows and the NAT64 fast path are off on such an interface, since
  both would go around IPsec.
- With `dataplane vpp` the port is in kernel mode: "crypto map (IPsec runs in the
  kernel)" in `show dataplane`.

### Several peers

`set peer` more than once is for one far network behind two routers. One is used at a
time. If it does not answer three times (about 15 seconds), or dead peer detection
(`dpd` in the profile) finds it gone, the next one is tried, in a circle. A peer
that connects by itself becomes the one in use. Once the entry's SAs are gone and nothing
is waiting, it returns to the default peer, or the first.

### Dynamic crypto maps

For peers whose address is not known, a template without `set peer`:

```
crypto dynamic-map ROAMING 10
 match address BRANCHES
 set ikev2-profile BRANCHES
 reverse-route
!
crypto map VPN 65000 ipsec-isakmp dynamic ROAMING
```

The router only answers. Every peer that the profile accepts gets SAs for the networks it
asks for, as far as the list permits them, and `reverse-route` makes routes to them. What
the list permits and no peer has is dropped. Give it the highest sequence number.

- **Any accepted peer can ask for any network the list permits** that nobody has. The first
  peer keeps it until it is gone; the same identity from a new address takes it over. If
  the peers do not trust each other, write one entry with a narrow list and a profile for
  each, as far as their addresses are known, or use [tunnels](#gre-and-dmvpn).
- All entries of the dynamic maps of an interface need the same IKEv2 profile, and only one
  thing per local address can accept unknown peers: a dynamic map, a multipoint GRE tunnel,
  a Virtual-Template, or a `vpdn-group` with `l2tp security`.

### Transport mode

`mode transport` in the transform set applies where the SA's two ends are the traffic's:
two single hosts, being the router's and the peer's own addresses, without NAT between
them. Everything else uses tunnel mode. `mode transport require` drops what cannot.

### Seeing what happens

`show crypto map [interface IF | tag NAME]` has each entry with its list, the peer in use
and the state of every pair of networks:

```
Crypto Map IPv4 "VPN" 10 ipsec-isakmp
        Peer = 198.51.100.1
        IKEv2 Profile: PARTNER
        Extended IP access list TO-PARTNER
            permit ip 10.1.0.0 0.0.255.255 10.2.0.0 0.0.255.255
        Current peer: 198.51.100.1
        Security association lifetime: 3600 seconds
        PFS (Y/N): N
        Transform sets={ GCM: { esp-gcm 256 } }
        Reverse Route Injection Enabled (static)
        Traffic 10.1.0.0/16 to 10.2.0.0/16: UP, 1 SAs, peer 198.51.100.1, packets in 41 out 44
        Interfaces using crypto map VPN:
                eth0
        Local address: 192.0.2.1 (eth0)
```

`DOWN` is normal without traffic. `NEGOTIATING` that stays: `show crypto session` has the
last error. `clear crypto sa map NAME` and `clear crypto sa peer ADDRESS` delete SAs.
Packets dropped by the nftables shield are counted in `nft list table inet
bgprouter_cmap`; those without an SA in `/proc/net/xfrm_stat` (`XfrmOutPolBlock`).

## Remote access

Laptops and phones connect with the IKEv2 client of their operating system, or with
strongSwan, and get an address from a pool. This is what Cisco calls FlexVPN remote access:
an `interface Virtual-TemplateN` takes connections from any address.

```
aaa new-model
aaa authentication login VPN local
username alice password SECRET
!
ip local pool CLIENTS 10.9.0.10 10.9.0.200
ipv6 local pool CLIENTS6 2001:db8:9::/112 128
!
crypto ikev2 authorization policy CLIENTS
 pool CLIENTS
 ipv6 pool CLIENTS6
 dns 10.1.0.53
 route set remote ipv4 10.1.0.0 255.255.0.0
 route set remote ipv6 2001:db8:1::/48
!
crypto ikev2 profile CLIENTS
 match identity remote any
 identity local fqdn vpn.example.com
 authentication local rsa-sig
 authentication remote eap query-identity
 pki trustpoint VPN
 aaa authentication eap VPN
 aaa authorization group eap list default CLIENTS
 virtual-template 1
!
crypto ipsec profile CLIENTS
 set ikev2-profile CLIENTS
!
interface Virtual-Template1
 ip unnumbered Loopback0
 tunnel source 192.0.2.1
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile CLIENTS
```

The certificate in trustpoint `VPN` must name the router as the clients do: a DNS
alternative name `vpn.example.com`, equal to `identity local`. Clients that use another CA
than the public ones need that CA's certificate installed.

**Who may connect.** Three ways, one for each Virtual-Template:

| `authentication remote` | The client shows | `aaa authorization group` |
|---|---|---|
| `eap [query-identity]` | user name and password (EAP-MSCHAPv2), or whatever a RADIUS server asks for (EAP-TLS, PEAP, ...). The router itself must use a certificate (`authentication local rsa-sig` or `ecdsa-sig`): the client has to know whom it gives its password | `eap` |
| `rsa-sig`, `ecdsa-sig` | a certificate of the trustpoint's CA, for the identity it claims; `match identity remote` narrows it | `cert` |
| `pre-share` | the key that the keyring holds for its identity | `psk` |

- `aaa authentication eap LIST` names an `aaa authentication login` list. `local` checks
  `username NAME password TEXT` with EAP-MSCHAPv2; `group radius` or a RADIUS group passes
  EAP through to the server, which must return the session keys (MS-MPPE-Send-Key and
  -Recv-Key; servers do so for every method that makes keys). As at a login, the next
  method is used only when no server answers, not when one refuses. TACACS+ has no EAP.
- `query-identity` asks the client for its user name. Most clients (Windows, Apple,
  Android) need it: without it the IKE identity is the user name, often a private address.
- `match identity remote` is a filter, not a proof, for EAP clients: the IKE identity is
  only what the client says. The user name is what counts.
- `username NAME password` is the list that the [PPPoE server](configuration.md#pppoe-server-users-pools-and-limits)
  uses too: a subscriber there can connect here. Use RADIUS to keep them apart.

**What a client gets** is in `crypto ikev2 authorization policy NAME`:

| Command | Meaning |
|---|---|
| `pool NAME`, `ipv6 pool NAME` | an `ip local pool`, and an `ipv6 local pool NAME PREFIX/LEN 128` (/64 to /120). At least one. Use addresses of their own, not part of a LAN: the pool is routed to the Virtual-Template |
| `dns A [B]`, `ipv6 dns A [B]` | DNS servers |
| `def-domain NAME` | default domain (Cisco's attribute; few other clients know it) |
| `split-dns NAME` | ask those servers only for names below it (RFC 8598); repeat |
| `route set remote ipv4 NET MASK`, `route set remote ipv6 PREFIX` | networks that clients may reach; repeat. Without one: everything, the Internet included, which then needs [NAT](nat.md) with the Virtual-Template as `ip nat inside` |

`route set` is enforced by the router's IPsec policies, not only told to the client. Most
clients ignore the list and send either everything or a route of their own (Windows: turn
off "use default gateway on remote network" and add the route); what is outside of it is
dropped. Further restrictions belong in an `ip access-group` or a zone on the interface.

A client keeps its address when it comes back, as long as nobody else needed it. When all
are in use a client is refused (`INTERNAL_ADDRESS_FAILURE`). An address that the client asks
for is not honoured.

**Every template needs its own** tunnel source address (two that take peers from any
address, a protected `gre multipoint` tunnel included, could not be told apart), its own
pool and its own IKEv2 profile. A client whose public address is the `tunnel destination` of
a point-to-point tunnel at the same source is taken for that tunnel's peer: put clients on
another address if a site and its users share a NAT.

**Protection between clients.** Each client has policies for its own address only: it
cannot send with the address of another one, nor read what goes there. Traffic from client
to client goes through the router, if `route set` allows it, and through its firewall.
Packets for a pool address that nobody has are dropped on the interface; they do not follow
the default route. While the interface is shut or being made, guard routes do the same.

#### Clients that change networks

A phone that goes from Wi-Fi to the mobile network gets another address, and its session
normally ends there: it has to connect anew. With `mobike` in the IKEv2 profile (RFC 4555)
the session goes on, with the same address inside and the same keys:

```
crypto ikev2 profile CLIENTS
 mobike
```

It is off by default, needs a client that offers it (strongSwan does unless told otherwise;
the clients of Apple, Android and Windows are said to, untested here), and works for
clients of a Virtual-Template only. Turning it on or off disconnects the clients once.
`show crypto ikev2 sa detailed` has a line `MOBIKE: in use, changes of address: N`, and the
log says `ipsec client moved` with both addresses.

- **A new address is not believed at once.** The client's message is authenticated, but
  the address in the IP header is not. The router first sends a random number to the new
  address, and moves the traffic only when the client has sent it back. So nobody on the
  path can turn a client's traffic toward somebody else.
- Until then, and while the client has no network at all, packets for it go to the old
  address or are lost; never in clear. A client that comes back only after dead peer
  detection has given up (with `dpd 30 5` after about a minute) has to connect anew.
- **The client** may send in clear while it moves. strongSwan takes its routes into the
  tunnel away for a moment, and what a program sends then follows the default route (seen
  in the lab: one packet per move at 20 a second). The router cannot prevent that; on the
  client, an `unreachable` route for the networks behind the tunnel does.
- NAT is detected again on every path, so ESP changes between UDP and plain by itself.
- The router does not follow a changed NAT port by itself any more, as it does without
  MOBIKE: the client has to notice and say so. Clients do that when they send keepalives
  or their own dead peer detection.
- Somebody on the path who copies a client's message and sends it on from a false address,
  before the client's own arrives, can end that session (not read or redirect it). Who can
  do that can also drop its packets.
- Not supported: a change between IPv4 and IPv6 outside, another address of the router, and
  moves of the router itself. The router then answers `UNACCEPTABLE_ADDRESSES` or not at
  all, and the client connects anew.

**Guessing passwords.** A refusal takes two seconds, an address may have 16 unfinished
negotiations, a client two minutes for its login. With `aaa local authentication attempts
max-fail N` a local user is locked out after N wrong passwords, until `clear aaa local user
lockout username vpn/NAME`; the count is apart from that of logins to the router. Anyone who knows a
user name can lock it that way, so long passwords or certificates are the better answer.
A RADIUS server has limits of its own. The log has every refusal with address and user name.

**EAP-MSCHAPv2 is old.** It uses MD4 and DES. Within IKEv2 it runs inside the encrypted
session, after the client has checked the router's certificate, and that alone protects it:
a client that is told to ignore the certificate gives an impostor an answer from which the
password can be computed. Certificates for clients, or EAP-TLS over RADIUS, do not have
this weakness. To check the answer the router must know the password itself, which is
therefore in the saved configuration in clear.

`show crypto session` lists every client with user and address. `clear crypto session
username NAME` disconnects a user; removing the `username` line or changing the password
does not, it only stops the next login. A change of the DNS lines applies to the next
connection; a change of pool, networks or profile disconnects the clients. RADIUS
`Session-Timeout` ends a session after that time. A user can have an
[address of his own](#a-users-own-address), and sessions can be
[accounted](#accounting).

Clients on strongSwan (`swanctl.conf`):

```
connections {
  office {
    remote_addrs = vpn.example.com
    vips = 0.0.0.0, ::
    local {
      auth = eap-mschapv2
      eap_id = alice
    }
    remote {
      auth = pubkey
      id = vpn.example.com
    }
    children { office { remote_ts = 10.1.0.0/16, 2001:db8:1::/48 } }
  }
}
secrets {
  eap-alice {
    id = alice
    secret = "SECRET"
  }
}
```

For EAP-TLS through a RADIUS server: `auth = eap-tls`, `certs = own.pem`, and `aaa_id =
radius.example.com`, the name in the **RADIUS server's** certificate. Without `aaa_id`
strongSwan expects the VPN router's name there and ends the TLS handshake (FreeRADIUS logs
`fatal access_denied`).

Windows offers only weak algorithms unless told otherwise, and they are refused here:
`Set-VpnConnectionIPsecConfiguration -EncryptionMethod GCMAES256 -IntegrityCheckMethod
SHA256 -DHGroup ECP256 -CipherTransformConstants GCMAES256 -AuthenticationTransformConstants
GCMAES256 -PfsGroup None` on the client. Only strongSwan is tested as a client; Windows,
Apple and Android are not.

### A user's own address

Without more, all clients of a Virtual-Template get the same: what the authorization policy
says. One line in the profile lets a single user have something else instead:

```
crypto ikev2 profile CLIENTS
 aaa authorization user eap cached
```

It is `aaa authorization user cert list default` or `aaa authorization user psk list default`
for clients with a certificate or a pre-shared key. What a user has of his own comes

- **from the RADIUS server**, in the answer that accepts the login (EAP only), or
- **from an attribute list**, for a user that this router authenticates:

```
aaa attribute list ALICE
 attribute type addr 10.9.0.50
 attribute type addrv6 2001:db8:9::50
!
username alice password SECRET
username alice aaa attribute list ALICE
username phone.example.com aaa attribute list PHONE
```

For certificates and pre-shared keys the user name is the client's IKE identity (a DNS name,
an e-mail address or a key ID), as `phone.example.com` here. Such a `username` needs no
password, and without one it cannot log in anywhere. A user whom the RADIUS server has
accepted gets only what the server says; a local attribute list does not count for him.

| `attribute type` | RADIUS attribute | Meaning |
|---|---|---|
| `addr A.B.C.D` | `Framed-IP-Address`; `ipsec:addr` | the IPv4 address. 255.255.255.254 and 255.255.255.255 mean "from the pool" |
| `addrv6 X:X::X` | `Framed-IPv6-Address`, or `Framed-IPv6-Prefix`; `ipsec:addrv6` | the IPv6 address. A client gets one address, so of a prefix it is the one that `Framed-Interface-Id` says, otherwise the first |
| `addr-pool NAME`, `ipv6-addr-pool NAME` | `Framed-Pool`, `Framed-IPv6-Pool`; `ipsec:addr-pool`, `ipsec:ipv6-addr-pool` | another `ip local pool` or `ipv6 local pool` |
| `dns-servers A [B]` | `MS-Primary-DNS-Server`, `MS-Secondary-DNS-Server`; `ipsec:dns-servers` | instead of the policy's IPv4 DNS servers |
| `ipv6-dns-servers-addr A [B]` | `DNS-Server-IPv6-Address`; `ipsec:ipv6-dns-servers-addr` | instead of its IPv6 DNS servers |
| `timeout SECONDS` | `Session-Timeout` | the session ends after it. From RADIUS this counts without the profile's line too |
| `idletime SECONDS` | `Idle-Timeout` | the session ends after so long without a packet in either direction |

The names with `ipsec:` are Cisco AV pairs (`Cisco-AVPair = "ipsec:addr=10.9.0.50"`). Others
of the kind (`ipsec:route-set`) and `Filter-Id` are not followed: the log says so, and the
client gets in. An attribute that is followed but broken is different: the client is
refused, because it would get something else than meant.

The policy still needs its pool, for everybody else and because it says which IP versions
clients get: an own IPv6 address does nothing (with a warning in the log) while the policy
has no `ipv6 pool`.

**When the address is taken, or strange:**

| Case | What happens |
|---|---|
| The address is in the pool of the policy | Best. Nobody else gets it: for local users from the start, for RADIUS users from their first login on, for as long as the router runs. The router cannot know it earlier |
| Somebody got it from the pool before that | That client is disconnected ("its address belongs to another user") and gets another address when it dials again |
| The user is already connected with it, from another device or before a crash | The new session wins, the older one ends ("the user connected again"). Two devices that both dial by themselves throw each other out for ever: give each a user name |
| Another user who has the same address of his own is connected | The newcomer is refused. For local users the router warns about it when it reads the configuration |
| The address is outside of the pool | It works. While the session lasts the router has a host route to it (`U` in `show ip route`), also for addresses of a pool that only some users have. Without a session its traffic follows the other routes, a default route perhaps, and there in clear. Inside of the policy's pool it would be dropped: prefer that. Other routers need a route here in both cases. An address of a LAN does not work well: the hosts there look for it on the LAN |
| It is the router's own address, or in the pool of another Virtual-Template of the same VRF or of a PPPoE server | Refused |
| The named pool is missing or full | Refused; the policy's pool is no substitute |

A user without an address of his own may be connected as often as there are addresses.
Refused clients get `INTERNAL_ADDRESS_FAILURE`; the log and `show crypto session` have the
reason. A change of an attribute list applies to the user's next session.

### Accounting

```
radius server RAD
 address ipv4 10.1.0.2 auth-port 1812 acct-port 1813
 key SECRET
!
aaa accounting network VPN start-stop group radius
aaa accounting update periodic 15
!
crypto ikev2 profile CLIENTS
 aaa accounting eap VPN
```

The router then tells the RADIUS server when a session starts, every 15 minutes, and when
it ends, with what it carried. `stop-only` sends just the last. `aaa accounting cert LIST`,
`aaa accounting psk LIST` and `aaa accounting LIST`, which fits all, are the other forms.
The interval is that of `aaa accounting update periodic` (it is the same line as for
[802.1X](dot1x.md#accounting)), else the server's `Acct-Interim-Interval` (at least 60
seconds), else there are no interim records.

| Attribute | Value |
|---|---|
| `Acct-Session-Id` | the same in all records of a session; `show crypto session` has it |
| `User-Name` | the EAP user, or the IKE identity |
| `Class` | every one that the server sent when it accepted the login |
| `Framed-IP-Address`, `Framed-IPv6-Address` | the client's addresses |
| `Calling-Station-Id`, `Called-Station-Id` | the public addresses of client and router |
| `NAS-Port-Id`, `NAS-Port-Type` | the session's interface, `Virtual` |
| `Acct-Input-*`, `Acct-Output-*` | octets (64 bits, with the `Gigawords` attributes) and packets from and to the client, without the overhead of IPsec, over all rekeyings |
| `Acct-Session-Time`, `Event-Timestamp`, `Acct-Delay-Time` | duration, when it happened, and how long the record had to wait |
| `Acct-Terminate-Cause` | below |

| Cause | The session ended because |
|---|---|
| `User-Request` | the client hung up |
| `Lost-Carrier` | the client does not answer any more, or it began anew |
| `Idle-Timeout`, `Session-Timeout` | of these limits |
| `Admin-Reset` | of `clear crypto session`, a change of the configuration, `shutdown`, or a request of the RADIUS server |
| `Admin-Reboot` | the router stops |
| `Port-Preempted` | another session needed the address |
| `Port-Unneeded` | the client had no IPsec SA for two minutes |
| `User-Error` | the client broke the protocol |
| `NAS-Request` | of anything else |

**A server that does not answer** neither delays nor ends a session, nor a login. Records
wait in memory, in order, are tried again every 10 seconds, and each is given up after 10
minutes with a line in the log; of interim records only the newest waits. When the router
stops, the last ones get three seconds. After a crash or power failure there is no stop
record: the server has to close such sessions by itself, from the missing interim records.
`show crypto session` ends with `Accounting records: 12 sent, 0 waiting, 0 lost`.

### The RADIUS server ends or limits a session

With [`aaa server radius dynamic-author`](dot1x.md#requests-from-the-server-coa-and-disconnect) the RADIUS
server may send requests (RFC 5176) about VPN sessions too. It names the session by
`Acct-Session-Id`, or by `User-Name`, `Framed-IP-Address`, `Framed-IPv6-Address`, or the
client's public address in `Calling-Station-Id`; all that it names must fit.

- `Disconnect-Request` ends it. A client that dials by itself comes back: refuse the user at
  the server too.
- `CoA-Request` with `Session-Timeout` or `Idle-Timeout` sets the time that is left, or the
  idle time; 0 takes the limit away. It needs the profile's `aaa authorization user`.
  Anything else in it is refused (`Unsupported-Attribute`): address and networks are part of
  the IPsec SAs, for new ones the client has to connect again.

A request that fits several sessions is refused (`Multiple-Session-Selection-Unsupported`).
One that fits no VPN session is tried on the [ports](dot1x.md).

## Certificates

`authentication local rsa-sig` or `ecdsa-sig` signs with the key of a
[trustpoint](pki.md); the word must fit the kind of the key. A peer's certificate must
chain to a CA certificate in the same trustpoint, be valid now, not be limited to another
use, and be issued to the identity the peer claims: an alternative name (DNS name, e-mail
address, IP address), or the subject for a DN.

```
crypto pki trustpoint CORP
!
crypto ikev2 profile PARTNER
 match identity remote fqdn vpn.example.com
 identity local fqdn r1.example.net
 authentication local ecdsa-sig
 authentication remote rsa-sig
 pki trustpoint CORP
```

Signatures are those of RFC 7427 with SHA-256, SHA-384 or SHA-512 (RSA PKCS#1 v1.5 is
sent, PSS accepted too), or the ECDSA methods of RFC 4754. **Revocation is not checked
unless the trustpoint says so**: `revocation-check crl ocsp` ([pki.md](pki.md#revocation)). Then
a peer waits until the CA's answer is there, and a session whose certificate is revoked ends. A
certificate that merely expires does not end a session. A renewed certificate is used from the next negotiation.

## NAT, MTU and fragments

A NAT between the ends is detected, and both IKE and ESP then use UDP port 4500. The end
behind the NAT must initiate; give the other `responder-only`. The tunnel destination on
the outer side is the NAT's address, and the identity usually a name, since the peer's
own address is a private one.

The tunnel's MTU is computed from that of the outer interface (at most 1500) and the
largest overhead of the offered ciphers, NAT encapsulation included: 1422 with the default
transform set, 1438 with `esp-gcm` alone. Larger packets with DF set are answered with
"fragmentation needed", others are fragmented before encryption. Use `ip tcp adjust-mss`
and `ipv6 tcp adjust-mss` on the tunnel (1382 and 1362 for an MTU of 1422) when hosts
do not get those answers. If the path itself has a smaller MTU than the outer interface,
set `tunnel mtu`.

## VRFs

`tunnel vrf OUT` puts the outside in a VRF, `vrf forwarding IN` the inside; either, both
or none. IKE listens on UDP 500 and 4500 only in the transport VRFs of the tunnels. This
is the arrangement to prefer: with a front-door VRF the Internet's default route is in a
table of its own, and traffic of the inside cannot take it, whatever happens to the
tunnel's routes.

In an [HA pair](ha.md#configuration-synchronisation), nothing under `crypto` is copied to the
other router, keys least of all: configure IPsec on both.

## When it is not up

Without SAs the tunnel interface **stays up and drops** what is routed into it; the sender
gets "destination unreachable". Nothing is ever sent through it in clear.

What can still go wrong is routing. A route that is *withdrawn* while the tunnel is down
no longer leads into it, and the packets follow the next best route, perhaps the default
route to the Internet, **unencrypted**. That happens with routes from BGP or OSPF over the
tunnel. Two remedies:

- a discard route behind the real one: `ip route 10.2.0.0 255.255.0.0 Null0 250`
- a front-door VRF (above), so that the inside has no other way out.

**Stopping the router.** Whenever IPsec ends (a full stop, a restart, an upgrade, or the last
tunnel removed), the peers are told: each IKE SA is deleted in an exchange with the peer,
and the message is sent once more after 2 seconds if no answer came. The stop waits for the
answers, 2.5 seconds at most; with peers that answer it takes a fraction of a second. The
router says this at a restart too, because a peer that was not told keeps sending into SAs
that nobody has any more. Measured with strongSwan (liveness check every 30 seconds, its
own retransmission times), the router away for 3 or 45 seconds, and the peer's side sending:

| | Traffic is back after the router's start |
|---|---|
| peer told | 1 to 3 seconds |
| peer not told | not within 2 minutes |

What the peer does next is its own configuration. A peer that connects again at once finds
nobody until the router is back, and must keep trying: in strongSwan `start_action = trap`
does with the next packet, `start` needs `keyingtries = 0` for a longer absence. A phone or
laptop shows the connection as ended and connects again only if it is set to (strongSwan:
`close_action = start`; "connect on demand" elsewhere).

When the daemon stops for a restart or upgrade, or a tunnel's
device has to be made again, the tunnel interfaces (and the VRFs they are in) stay, without
SAs, and `unreachable` routes ("guards", `ip route show proto 171`) stand behind every
route through a tunnel until three minutes after the start. A guard goes earlier when a
wider route already leads into a protected tunnel: the wider route then gets the guard, so
the traffic is not blocked meanwhile and still cannot leave in clear. If the daemon dies, its routes
and interfaces stay in the kernel, and the SAs expire by themselves at the end of their
lifetime. A full stop (`rc-service bgprouter stop`) removes everything, guards included:
the machine is no longer a router then, but if something else gives it a default route
and forwarding stays on, traffic would follow that.

**`reload live`** is not such a stop: see [below](#live-upgrade).

**Shutting the tunnel.** While a tunnel is configured and `shutdown`, guards refuse its own
networks and the destinations of static routes through it (unlike on IOS, where they would
follow the default route). Another route for the same prefix, over a second tunnel say, is
used as usual. Routes from BGP or OSPF are not covered: use one of the two remedies.

Removing the tunnel or its routes is your decision to stop using it: no guards are made,
and those left from a shutdown or a restart go at once, so mind where the traffic goes
then.

## Live upgrade

With [`reload live`](live-upgrade.md) the next version of the router software goes on with the
SAs of the previous one. There is nothing to configure, and the peers notice nothing: no SA is
negotiated, the kernel's SAs and policies are not touched, and packets keep flowing through them
while the software is replaced. This covers tunnel interfaces, GRE and DMVPN with what NHRP has
learned, crypto maps, and VPN clients with their addresses and their accounting.

```
router# reload live
router# show logging | include live upgrade
... live upgrade: nhrp goes on proto=nhrp if=Tunnel0 mappings=3 shortcuts=0
... live upgrade: ipsec goes on ike_sas=4 ended=0
```

`ended` counts the IKE SAs that the new version did not take; the lines before it say why.

What begins again:

- a negotiation that has only just begun, and a VPN client that is typing its password or whose
  certificate is being checked: it must try again;
- a tunnel whose settings the new version reads differently, and every tunnel when the other
  version cannot take IPsec over (0.11 and older): `reload live` warns about that before it begins;
- all of it, when the new version hangs at its start and the previous one comes back without its help,
  or when the process is killed in between;
- [GETVPN](getvpn.md) and [L2TP over IPsec](l2tp.md#with-ipsec).

Beginning again is what every restart does: the traffic waits behind the policies, shields and
guards described above, and none of it leaves in clear. A RADIUS server may get an accounting
record twice, if its answer was on the way; session ID and time are the same.

The keys go from one process to the other in a file that only root can read, in the directory of
the API socket, a file system in memory on the VM image. The new process deletes it as soon as it
has read it, and so does any later start that finds one.

## Checking and troubleshooting

`show crypto session` has the state of each tunnel and the last error; `show crypto ikev2
sa [detailed]` the IKE SAs; `show crypto ipsec sa [interface IF]` the ESP SAs with
their counters. `clear crypto session`, `clear crypto ikev2 sa` and `clear crypto sa`
(each with `interface IF`) negotiate again. `debug crypto ikev2` logs every message with
its payload types, `debug crypto ipsec` the SAs given to the kernel; neither prints keys
or contents.

| State | Meaning |
|---|---|
| `UP` | authenticated, with ESP SAs |
| `UP-NO-IKE` | the ESP SAs work, the IKE SA is being replaced |
| `UP-IDLE` | authenticated, but no ESP SA: the transform sets or PFS groups differ |
| `DOWN-NEGOTIATING` | trying |
| `DOWN` | waiting: for the next attempt, for the peer (`responder-only`) or for a source address |
| `LISTENING` | a multipoint tunnel itself: it waits for peers, which are listed on their own |
| `ADMIN-DOWN` | `shutdown` |

| Last error | Look at |
|---|---|
| "unknown, or wrong password" | remote access: the user name in the log, `username NAME password` or the RADIUS server |
| "does not authenticate with EAP" | the client is set to certificates or a pre-shared key, the profile to `eap` |
| "no free IPv4 address in the pool" | `ip local pool`: more addresses, or `clear crypto session username` |
| "the address ... is in use by user ...", "belongs to ...", "is the router's own" | [who gets an address](#a-users-own-address) that several want |
| "what the RADIUS server grants cannot be used" | an attribute in the server's answer is malformed; the message names it |
| "no ip local pool ... for user" | `Framed-Pool` or `attribute type addr-pool` names a pool that is not configured |
| the client asks for the password again after a change of network | `mobike` in the profile; `show crypto ikev2 sa detailed` says whether the client agreed to it |
| no answer | UDP 500 and 4500 on the path and at the peer; the peer's address |
| `NO_PROPOSAL_CHOSEN` in IKE_SA_INIT | the IKE proposals: encryption, hash and group must have one combination in common |
| `NO_PROPOSAL_CHOSEN` for the IPsec SA | the transform sets; PFS (a peer may accept the first SA and refuse the rekeying) |
| `AUTHENTICATION_FAILED` from the peer | the key, and which identity the peer expects (`identity local`). The peer's log says which |
| "the pre-shared key of the peer is wrong" | the key here |
| "the peer's identity ... does not match the profile" | `match identity remote` |
| `TS_UNACCEPTABLE` | the peer is policy-based: it wants single networks as traffic selectors. Use a [crypto map](#crypto-maps). With one: the lists of the two ends have nothing in common for this packet |
| "no access list of the crypto map permits any of the traffic" | the peer asks for networks that no list here permits; the message has them |
| "the peer narrowed ... to several networks" | the peer has more than one network inside one line here: write a line for each |

The firewall lets UDP 500, UDP 4500 and ESP in from the tunnel destinations by itself when
`input-policy drop` is set, and from anywhere to the source of a Virtual-Template. Traffic inside the tunnel is subject to the firewall like that
of any interface: with `ip access-group` or zones on the tunnel.

On `dataplane vpp` the tunnels run in the kernel: the port that holds the tunnel source is
put in kernel mode, and `show dataplane` says "IPsec runs in the kernel".

For `tunnel mode ipsec` the kernel needs `CONFIG_XFRM_INTERFACE`, `INET_ESP` and `INET6_ESP`, which the VM image
and most distributions have. The WSL2 kernel (Docker Desktop) does not: there the tunnel
unit fails with "the kernel needs CONFIG_XFRM_INTERFACE". Protected GRE tunnels do not
need XFRM interfaces and work on WSL2.

## Peers of other vendors

The peer must do route-based IKEv2 with traffic selectors 0.0.0.0/0. On Cisco IOS that is
the same configuration as here with addresses exchanged. strongSwan, with an XFRM
interface `ip link add ipsec0 type xfrm if_id 7` and routes into it:

```
connections { r1 {
  version = 2
  local_addrs = 198.51.100.1
  remote_addrs = 192.0.2.1
  proposals = aes256gcm16-prfsha384-ecp384
  local { auth = psk
    id = 198.51.100.1 }
  remote { auth = psk
    id = 192.0.2.1 }
  children { net {
    local_ts = 0.0.0.0/0,::/0
    remote_ts = 0.0.0.0/0,::/0
    if_id_in = 7
    if_id_out = 7
    esp_proposals = aes256gcm16 } } } }
```

with `charon.install_routes = no`. Tested: strongSwan of Alpine 3.25 (6.1), and bgprouter
itself. Other vendors are untested.

## Design

- **Before the peer has authenticated** an IKE SA serves no request but the authentication itself
  (`serves` in [ike_sa.go](../ike_sa.go)): until then anybody on the way can be its other end. A new
  exchange is refused there without an entry; `ike_preauth_test.go` tries all of them.
- **IKE** ([ike_sa.go](../ike_sa.go), [ike_child.go](../ike_child.go)) is an engine that
  knows neither sockets nor clock nor kernel; the tests run two of them over a simulated
  network that loses, repeats and reorders packets. **ESP** is the kernel's (XFRM).
- Each tunnel is an XFRM interface with an ID in 0x42000000-0x42ffffff made from its name,
  which its SAs and policies carry. That is how the daemon recognises its own after a
  crash; SAs and policies of others are never touched. Kernel devices carry the alias
  `bgprouter:ipsec`.
- **Protected GRE** ([xfrm_gre.go](../xfrm_gre.go), [ike_gre.go](../ike_gre.go)) has no
  interface ID. Per peer, an outbound and an inbound policy select GRE by address and key
  and name the peer's SAs by reqid; per tunnel, the shield is a block policy of the lowest
  precedence. Reqids and priorities start with 0x42, by which the daemon finds its own.
  The kernel takes policies with equal selectors for one, whatever their priorities, so
  the shield also sets the selector's user field, which nothing matches against.
- **Crypto maps** ([cmap_box.go](../cmap_box.go), [ike_cmap.go](../ike_cmap.go),
  [xfrm_cmap.go](../xfrm_cmap.go), [cmap_shield.go](../cmap_shield.go)): the lists of all
  entries become one ordered list of boxes (two prefixes, protocol, ports). A deny line
  repeats the later entries' boxes inside itself, since a policy cannot say "go on". That
  list makes the outbound policies, which are bound to the interface by the selector's
  `ifindex` and find their SAs by reqid, and the nftables shield. Inbound, the kernel does
  not know the interface when it looks for a policy, so there is one that accepts anything
  with or without ESP, per IP version; each SA's own selector limits what comes out of
  it, and the shield refuses what should have come encrypted. The kernel's acquire
  messages start the negotiation. The kernel remembers a request for 30 s and sends no
  second one for the same reqid and peer meanwhile, so the reqids start at a random number
  with each start of the daemon: what the previous one left does not delay the first
  traffic after a restart. The kernel does not look at policies bound to an interface for
  IPv6 packets of the router itself, so an nftables route hook flips a bit in their mark
  (0x80000000), which makes it route them again, and then it does. IKE's sockets bypass all
  policies. Priorities start with 0x43. A list with ports has fragments reassembled by
  connection tracking, since only the first has the ports.
- **IPv6 GRE keys are not used inbound.** When an extension header precedes GRE (Linux adds
  one, the encapsulation limit), Linux 6.6 reads the key of the policy lookup from the
  wrong place. A shield for one key let clear GRE with such a header in; the kernel test
  `TestIPsecGREKernel` holds that shut.
- **Remote access** ([ike_access.go](../ike_access.go)): the template holds no SA; each client
  is a connection made from it, with a reqid of its own and policies for its address and
  the permitted networks, on the template's one XFRM interface. So the kernel tells clients
  behind one NAT apart. EAP ([eap.go](../eap.go)) runs beside the engine, which never waits
  for a RADIUS server.
- **Single users** ([vpn_user.go](../vpn_user.go)): what RADIUS or an attribute list gives
  becomes one grant of the session, settled before the address is assigned. The routes to
  addresses outside of the pool are set before the client is told its address.
- **Accounting** ([vpn_acct.go](../vpn_acct.go)): a session's totals are the counters of its
  ESP SAs in the kernel plus those of the SAs that are gone, which are read when an SA is
  deleted. The engine puts records into a queue; a goroutine per list sends them.
- **MOBIKE** ([ike_mobike.go](../ike_mobike.go)): while a new address is tested, only IKE
  uses it (`ikeSA.trying`). The kernel cannot change the addresses of an SA, so each is
  read, removed and made again with its replay window, counters and age; the outbound
  sequence number skips 4096, for packets that another CPU sent after the reading, since
  a number that is used twice would repeat a nonce of AES-GCM. The order is inbound SAs,
  policies, outbound SAs; a packet that finds no SA in between is dropped.
- **Rekeying loses nothing.** The new inbound SA is installed before the peer can use it.
  The end that answers a rekey goes on sending on the old SA until it has evidence that
  the other end has the new one (a delete of the old, or traffic). If both ends rekey at
  once, the lowest nonce decides (RFC 7296 2.8), and a loser whose delete is lost is
  cleaned up after ten seconds. The end that answers the rekey of an IKE SA keeps the old
  one until the other end deletes it, or for two minutes: the other repeats a request whose
  answer got lost for up to 86 seconds, and would lose everything with a deleted SA. Until
  the other end is known to have the answer, requests on the new SA wait (`unknown`).
  If both ends asked, and the other end is done and its delete of the old SA got lost, our
  own request has no answer any more: the SA of the other end's rekey takes over as soon as
  that end uses it, or when our tries end (`adopt`).
- **A replaced outbound SA stays for a second.** The kernel sends with the newest SA, but a
  CPU that began to look for one just before the swap still sees only the old one. If that
  is gone by the time it takes it, the packet is dropped (`XfrmOutNoStates`, and the sender
  gets "unreachable", or `XfrmOutStateInvalid`). Measured on Linux 6.12 under full load
  with both virtual CPUs on one core, which makes the window as wide as it gets: deleting
  the old SA right after adding the new one lost 1940 packets in 8000 swaps; deleting it
  50 ms later lost none in 8000 swaps and 7 million packets.
  The second starts again if a still newer SA comes, from the next IKE SA for example.
- **The outer packet has mark 0**, so rules for policy routing or multi-WAN that mark the
  inner packet do not route the outer one.
- **Live upgrade** ([ike_live.go](../ike_live.go), [ipsec_live.go](../ipsec_live.go)). The old
  process takes the locks of NHRP, the engine and the accounting for good, in the order in which
  they call each other, and only then writes down what they hold: nothing it has written can
  become untrue, and no message leaves afterwards. That matters most for two numbers, the next
  message ID and the nonce counter of AES-GCM, which must not be used twice with a key. A request
  without an answer goes along as the bytes that were sent, and is repeated as such; so does the
  last answer, for a peer that did not get it. The ESP SAs stay in the kernel, which counts their
  sequence numbers itself.
  The new process must not remove what goes on when it cleans up after its predecessor, so it does
  that with the handover in hand (`cleanXFRMBut`): named SAs and policies stay. A device of a
  protected GRE tunnel stays only if its shield is known and stays too; else it goes first, as
  after a crash. The sockets are inherited, with what the peers have sent meanwhile, and the
  engine is locked until it has the SAs, so that no packet meets an engine that does not know them.
  Each SA is compared with the kernel at the end: one whose ESP SA has expired is renewed. The
  settings of a connection go along as a hash, and a connection with another hash begins again.
  Times are handed over relative to the moment, so a step of the clock ages nothing.
  A version says by name what it takes over (`liveTakes`, `ipsec-1`). Another form of the handover
  needs another name, and a version without the name gets nothing of IPsec. `ike_live_test.go`
  replaces routers at random moments of exchanges over a network that loses and repeats packets,
  and looks for a nonce or message ID that is used twice; a new field of the engine fails
  `TestIKELiveEveryField` until somebody has decided what becomes of it.
- An SA in the kernel expires five minutes after its lifetime even without a daemon.
- Messages are parsed only after the cheap checks (known peer address, except with MOBIKE, SPI, message ID in
  the window), and nothing unauthenticated changes a running SA. Authentication data is
  compared in constant time.

## What is missing

- IKEv1: the L2TP/IPsec clients built into phones and Windows need it. L2TP with an IKEv2
  client is possible ([l2tp.md](l2tp.md#with-ipsec)).
- Protection of the other tunnel modes (`ipip`, `ipv6ip`, `ethernet gre`, VXLAN), and of
  GRE over IPv6 as a multipoint tunnel.
- For crypto maps: IKEv1, an inside in another VRF than the outside, IPv4 traffic over IPv6
  peers and the reverse, port ranges, a host name as the peer, several networks in one SA
  (`set security-policy limit`, `level per-host`). Groups with common keys are in
  [getvpn.md](getvpn.md), with G-IKEv2 and without GDOI.
- For remote access: MOBIKE for a client that changes between IPv4 and IPv6 outside
  or comes to another address of the router, the router as a client,
  `route set access-list`. Of a single user's own attributes: networks
  (`ipsec:route-set`), access lists (`Filter-Id`), a prefix for the network behind a client
  (`Delegated-IPv6-Prefix`, `Framed-Route`), and `aaa authorization user ... list` that asks
  a RADIUS server about clients with a certificate or a pre-shared key.
- A host name as `tunnel destination`; several peers for one point-to-point tunnel.
- IPsec in VPP. Hardware offload.
