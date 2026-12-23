# IPsec with IKEv2

Route-based IPsec tunnels to other vendors' routers, other companies and cloud VPNs:
`interface TunnelN` with `tunnel mode ipsec ipv4|ipv6` and `tunnel protection ipsec
profile NAME`. Such a tunnel is an interface like any other: static routes, BGP, OSPF,
the firewall, NAT, QoS and VRFs work on it. The same `tunnel protection` line encrypts
[GRE tunnels and DMVPNs](#gre-and-dmvpn). The commands are those of Cisco IOS.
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

- What you do not route into the tunnel. IPsec here is a matter of routing, not a policy
  on addresses: a packet for the far network that another route wins is sent in clear.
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

**Stopping the router.** When the daemon stops for a restart or upgrade, or a tunnel's
device has to be made again, the tunnel interfaces (and the VRFs they are in) stay, without
SAs, and `unreachable` routes ("guards", `ip route show proto 171`) stand behind every
route through a tunnel until three minutes after the start. If the daemon dies, its routes
and interfaces stay in the kernel, and the SAs expire by themselves at the end of their
lifetime. A full stop (`rc-service bgprouter stop`) removes everything, guards included:
the machine is no longer a router then, but if something else gives it a default route
and forwarding stays on, traffic would follow that.

**Shutting the tunnel.** While a tunnel is configured and `shutdown`, guards refuse its own
networks and the destinations of static routes through it (unlike on IOS, where they would
follow the default route). Another route for the same prefix, over a second tunnel say, is
used as usual. Routes from BGP or OSPF are not covered: use one of the two remedies.

Removing the tunnel or its routes is your decision to stop using it: no guards are made,
and those left from a shutdown or a restart go at once, so mind where the traffic goes
then.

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
| no answer | UDP 500 and 4500 on the path and at the peer; the peer's address |
| `NO_PROPOSAL_CHOSEN` in IKE_SA_INIT | the IKE proposals: encryption, hash and group must have one combination in common |
| `NO_PROPOSAL_CHOSEN` for the IPsec SA | the transform sets; PFS (a peer may accept the first SA and refuse the rekeying) |
| `AUTHENTICATION_FAILED` from the peer | the key, and which identity the peer expects (`identity local`). The peer's log says which |
| "the pre-shared key of the peer is wrong" | the key here |
| "the peer's identity ... does not match the profile" | `match identity remote` |
| `TS_UNACCEPTABLE` | the peer is policy-based: it wants single networks as traffic selectors, which is [missing](#what-is-missing) |

The firewall lets UDP 500, UDP 4500 and ESP in from the tunnel destinations by itself when
`input-policy drop` is set. Traffic inside the tunnel is subject to the firewall like that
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

with `charon.install_routes = no`. Tested: strongSwan of Alpine 3.21, and bgprouter
itself. Other vendors are untested.

## Design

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
- **IPv6 GRE keys are not used inbound.** When an extension header precedes GRE (Linux adds
  one, the encapsulation limit), Linux 6.6 reads the key of the policy lookup from the
  wrong place. A shield for one key let clear GRE with such a header in; the kernel test
  `TestIPsecGREKernel` holds that shut.
- **Rekeying loses nothing.** The new inbound SA is installed before the peer can use it.
  The end that answers a rekey goes on sending on the old SA until it has evidence that
  the other end has the new one (a delete of the old, or traffic). If both ends rekey at
  once, the lowest nonce decides (RFC 7296 2.8), and a loser whose delete is lost is
  cleaned up after ten seconds.
- **A replaced outbound SA stays for a second.** The kernel sends with the newest SA, but a
  CPU that began to look for one just before the swap still sees only the old one. If that
  is gone by the time it takes it, the packet is dropped (`XfrmOutNoStates`, and the sender
  gets "unreachable", or `XfrmOutStateInvalid`). Measured on Linux 6.12 under full load
  with both virtual CPUs on one core, which makes the window as wide as it gets: deleting
  the old SA right after adding the new one lost 1940 packets in 8000 swaps; deleting it
  50 ms later lost none in 8000 swaps and 7 million packets.
- **The outer packet has mark 0**, so rules for policy routing or multi-WAN that mark the
  inner packet do not route the outer one.
- An SA in the kernel expires five minutes after its lifetime even without a daemon.
- Messages are parsed only after the cheap checks (known peer address, SPI, message ID in
  the window), and nothing unauthenticated changes a running SA. Authentication data is
  compared in constant time.

## What is missing

- Protection of the other tunnel modes (`ipip`, `ipv6ip`, `ethernet gre`, VXLAN), and of
  GRE over IPv6 as a multipoint tunnel.
- Policy-based tunnels (single networks as traffic selectors).
- EAP, address assignment and other parts of remote access; MOBIKE.
- A host name as `tunnel destination`; several peers for one point-to-point tunnel.
- IPsec in VPP. Hardware offload.
