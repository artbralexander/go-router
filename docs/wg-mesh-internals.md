# WireGuard mesh: how it works

This is the technical reference for the WireGuard mesh. [wg-mesh.md](wg-mesh.md) is the
operator guide (provision, configure, verify). [wg-mesh-design.md](wg-mesh-design.md) is the
design history, including proposals that were dropped; where the two disagree, this document
and the code win.

## 1. What it is

Sites connect over the public Internet with WireGuard instead of an MPLS core. Customer
traffic uses VPNv4/VPNv6 routes, as in any L3VPN, but the "label" is a WireGuard device:

- Each site has **one ASN**, one **site ID** (an IP address on a loopback) and one **WireGuard
  key**. Sites speak **eBGP** to each other.
- **Anchors** are well-known sites. They are static discovery points and RFC 7947 route
  servers. They never carry customer packets unless they are also a spoke.
- **Spokes** learn each other's endpoints through the anchors, then send customer packets
  directly to each other.
- Every site holds a **certificate** signed by one offline root key. A spoke trusts nothing but
  that root, so a compromised anchor cannot inject a WireGuard peer.

Out of scope in this version: relaying and hole punching for two sites behind NAT (built, but not
connected yet: [Sites behind NAT](#sites-behind-nat)), TCP-AO, coordinated
next-key cutover, and MPLS Option B (the wire format reserves the NAT, observed and next-key
fields). Everything is standard library only; the WireGuard netlink client is written by hand.

## 2. Components

```
              BGP (unicast, discovery)           BGP (VPNv4/v6, over wg-ctl)
 spoke  <---------------------------> anchor <---------------------------> spoke
   |            site adverts                  route server, re-advertises      |
   |                                                                           |
   +------------- wg-red (per VRF, direct, customer packets) ------------------+
   +------------- wg-ctl (control only: BGP, BFD between site IDs) ------------+
```

| Part | File | Job |
|---|---|---|
| Attribute codec | [tunnelencap.go](../tunnelencap.go) | RFC 9012 Tunnel Encapsulation (attribute 23): framing, malformed handling. |
| Advertisement | [wgmesh_msg.go](../wgmesh_msg.go) | The site advertisement inside the attribute; signing. |
| Certificates | [wgmesh_cert.go](../wgmesh_cert.go) | Issue, parse, verify, accept a site, ASN binding. |
| Key store | [keystore.go](../keystore.go) | Named keys on disk, mode 0600, never printed. |
| Config | [wgmesh_config.go](../wgmesh_config.go), [ios.go](../ios.go) | `wireguard mesh`, `wireguard-overlay`, neighbor options; round-trips JSON and IOS. |
| Local advert | [wgmesh_local.go](../wgmesh_local.go) | Builds and checks our own advertisement; `show wireguard mesh`. |
| BGP side | [wgmesh_bgp.go](../wgmesh_bgp.go) | Discovery receive and export, VPN route admission. |
| Worker | [wgmesh_runtime.go](../wgmesh_runtime.go) | The only code that changes the OS: devices, peers, routes, nft, BFD watches. |
| Planner | [wgmesh_plan.go](../wgmesh_plan.go) | Pure: desired peers and AllowedIPs, path choice, diff against the kernel. |
| Netlink | [wg_msg.go](../wg_msg.go), [wg_linux.go](../wg_linux.go) | WireGuard generic netlink and link management. |
| Tools | [wgmesh_tool.go](../wgmesh_tool.go) | `bgprouter mesh key ...`, `mesh cert ...`. |
| Status | [cli_wgmesh.go](../cli_wgmesh.go) | `show wireguard mesh paths`. |

## 3. Identities and keys

Three independent key pairs exist; none is derived from another.

| Key | Type | Where | Used for |
|---|---|---|---|
| Root | Ed25519 | offline issuer only | Signs certificates. Its public half is `trust root-key` on every site. |
| Site signing key | Ed25519 | key store (`signing key`) | Signs the site's advertisement. |
| WireGuard identity | X25519 | key store (`local-identity key`) | The site's WireGuard private key. |

The key store is `<config dir>/keys/NAME`. Files are mode 0600, the directory 0700, and files
are created with `O_EXCL` so a key is never overwritten. A key with group or other permissions
is refused. The type `secretKey` redacts itself in logs and refuses JSON/text marshalling. No
API returns a private key. The daemon never holds the root private key.

### Certificate

Encoded as TLVs (type 1 octet, length 2 octets). The signature TLV (type 127) comes last and
covers the exact preceding bytes under the context `bgprouter-wgmesh-cert-v1\0`.

| Field | Type | Meaning |
|---|---|---|
| serial | 1 | Unique per certificate; the revocation handle. |
| site ID | 2 | The IP address of the site. |
| WireGuard key | 3 | Must equal the advertised WireGuard public key. |
| signing key | 4 | Ed25519 public key that signs the site's advertisement. |
| role | 5 | 1 spoke, 2 anchor. |
| route target | 6 | One per allowed VRF (repeated). |
| not before / after | 7, 8 | Validity window. |
| root ID | 9 | First 8 bytes of SHA-256 of the root public key. |
| ASN | 10 | Optional; binds the site to its ASN. |

Unknown field types below 128 are skipped. From 128 they are **critical**: a certificate with
one is rejected. This lets fields be added later without silently weakening checks.

A certificate is rejected for: unknown root, bad signature, not yet valid, expired, revoked
serial (`trust revoke serial N`), unknown role, or a missing field.

## 4. The site advertisement

### Carrier

A site announces its own site ID as a /32 (or /128) in the **unicast** IPv4/IPv6 family, always
in MP_REACH_NLRI, with
the BGP Tunnel Encapsulation attribute (type 23, optional transitive). The attribute holds
one Tunnel TLV:

- **Tunnel type 0xFF57**, configurable (`tunnelType`). WireGuard has no IANA tunnel type and the
  registry has no experimental range, so this value is unassigned and local.
- Inside, one **container sub-TLV**, code 253 (default) or 254, with a 2-octet length.

Framing follows RFC 9012: TLV type and length are 2 octets; a sub-TLV length is 1 octet below
128 and 2 octets from 128. A malformed attribute is discarded, and a bad Tunnel TLV is
disregarded. The codec is fuzzed (`FuzzTunnelEncap`, `FuzzWGContainer`).

The attribute is optional transitive, but what a third-party router does with it is not what
RFC 4271 suggests. Section 14 records what FRR does and the encoding rules that follow from it.

### Container

Inner TLVs are type (1 octet), length (2 octets), value. Unknown inner TLVs are skipped.

| TLV | Type | Contents |
|---|---|---|
| public key | 1 | 32-byte WireGuard key. |
| epoch | 2 | uint32, increments when the key changes. |
| VRF entry | 3 | 8-byte route target, 2-byte port, optional tunnel prefix (length, address). |
| next key | 4 | 32-byte key and 4-byte epoch. Reserved; not emitted yet. |
| signature | 5 | Ed25519, 64 bytes. |
| site ID | 6 | 4 or 16 bytes. |
| endpoint | 7 | See below. Repeated. |
| control port | 8 | UDP listen port of `wg-ctl`. |
| certificate | 9 | The site's certificate. |
| next certificate | 10 | Reserved with next key. |

An **endpoint record**: flags (static 0x01, dynamic 0x02, NAT 0x04, observed 0x08), local port
(2), address length (0, 4 or 16), address, port (2), and a sequence (8 bytes, Unix
milliseconds, newer wins). Observed records add an observer site ID and that anchor's
signature. Static means configured; dynamic means "the current address of my WAN interface".

### Signature

`signature = Ed25519(signKey, "bgprouter-wgmesh-v1\0" || tunnelType || container without the
signature and without observed records)`. The tunnel type is covered so a signature for one
type cannot be replayed under another.

## 5. What a receiver checks

`wgMesh.receive` runs for every route on a discovery session. Any failure rejects the route
silently (it only increments the *rejected advertisements* counter) and removes any earlier
copy from that session, so a bad replacement cannot leave a stale good one behind.

1. The prefix is a single host address that equals the site ID inside the advertisement; the
   address is global unicast, is not ours, and is not an IPv4-mapped IPv6 address.
2. The session's family is enabled for discovery (`tunnel-encapsulation wireguard send
   receive`).
3. The AS path is valid: no loop through our ASN, a non-empty origin AS, and the first AS equals
   the neighbor's AS (waived for a `route-server` neighbor, whose path starts with the
   originator).
4. `maximum-prefix` for the session is respected.
5. The attribute decodes, the container parses, and the site has a control port and at least one
   endpoint.
6. The certificate verifies against a trusted root (section 3); its site ID, WireGuard key and
   signing key match; the signature over the container is valid; every advertised VRF's route
   target is allowed by the certificate.
7. The **origin AS equals the ASN in the certificate**, when the certificate has one.
8. If the sender is a configured anchor (matching address and AS), the site must be an anchor
   certificate whose WireGuard key equals the configured `anchor ... key`.
9. Every endpoint is static or dynamic (observed and NAT records are rejected in this version),
   a global unicast address, with a nonzero port, and name the control port as the local port.
10. **Version order**: per site the receiver remembers the highest `(epoch, key, sequence)`. It
    rejects a lower epoch, the same epoch with a different key, or the same epoch with a lower
    sequence. This is what stops a replayed old advertisement from steering traffic to a key
    that was rotated out.

Accepted sites are kept per session. Between sessions the one from the lowest neighbor address
wins. A site is dropped when its certificate expires, without waiting for a BGP update.

Discovery routes are **never installed** in the unicast RIB or FIB, and are never exported by
ordinary BGP export. They live in per-session tables (`wgIn`, `wgOut`) and are sent by
`wgMesh.exchange`, which builds its own updates. An unrelated `network` statement cannot replace a
signed host route.

## 6. Anchors as route servers

An anchor re-advertises the sites it learned, as a transparent RFC 7947 route server. To each
`route-server-client`, it:

- keeps the AS path and the next hop unchanged (it does not prepend its own AS),
- never sends a site back to the session it came from,
- skips a client whose AS is already in the path (loop prevention),
- honours NO_ADVERTISE and NO_EXPORT.

A neighbor that is not a route-server client gets the usual eBGP treatment: the anchor's AS is
prepended and the next hop is the anchor's site ID. Spokes mark their anchor `route-server` so
the first-AS check passes (section 5, step 3).

VPN routes follow the same rule (section 8): an anchor relays VPN routes only to
`route-server-client` sessions, and only routes it has itself validated.

## 7. The WireGuard devices

| Device | Created when | Peers | AllowedIPs |
|---|---|---|---|
| `wg-ctl` | The mesh is running | Every site with a verified advertisement and a unique key, same IP family as ours | Only that site's host prefix (/32 or /128). |
| `wg-<vrf>` | A VRF has `wireguard-overlay`, a `listen-port`, an RD, an export route target and VPN enabled | Sites whose advertised VRF route target is one of this VRF's import targets, on one agreed port | The tunnel address of the peer, plus the customer prefixes of selected VPN routes owned by that peer. |

- Devices are enslaved to the VRF (`master`) and tagged with the alias `bgprouter:wg-mesh`.
  The daemon creates, changes and deletes **only** devices carrying that alias. A same-named
  device without it is never adopted, and every change is pinned to the interface index that
  was checked, so a device swapped in under the same name cannot be modified.
- Device names are `wg-` plus the VRF name, so a VRF name is at most 12 bytes and `ctl` is
  reserved.
- MTU is 1420, or 1400 when the site advertises IPv6 (the outer header is larger), unless set.
- A site whose WireGuard key is shared with another site is not given a peer at all.
- Keepalive defaults to 25 seconds.

### The control tunnel and the default VRF

`wg-ctl` carries **only** BGP and BFD between site IDs. The daemon installs an nftables table
`inet bgprouter_wg`:

- `forward`: anything entering or leaving `wg-ctl` is dropped, so the default VRF can never
  forward customer traffic over the mesh.
- `input` and `output` on `wg-ctl`: accept only the site ID with TCP 179 or UDP 3784, 3785, 4784,
  drop everything else.
- `mss` (priority -140): clamp TCP MSS on `wg-<vrf>`, either to the route MTU or to the
  configured value, unless `no tcp adjust-mss`.

The lab checks that a ping between default-VRF site IDs over the mesh fails.

## 8. VPN routes

VPN sessions are eBGP between **site-ID loopbacks**, inside `wg-ctl` (`transport overlay`,
`update-source Loopback0`). They are dialled out of `wg-ctl` with the site ID as the source,
and an inbound session is accepted only if it arrived on our site ID and the neighbor is a
site with an up control tunnel (`canDial`). So a session cannot start until discovery has
produced a verified peer and its handshake is up.

An incoming VPN route is admitted (`vpnSource`) only if:

- the next hop is the site ID of a verified site;
- the first AS is that site's ASN;
- the sender is either that site, or an **anchor** (anchor certificate) that is a configured
  `route-server`;
- a route target on the route is one of the VRF entries the site's certificate allows.

When the route is selected, the VRF import (`importRoute`) additionally requires that the VRF
has `wireguard-overlay`, that the route target matches the VRF's *import* targets, and that
the control or VRF tunnel to that site is currently up. The route is then installed in the VRF
as encapsulation `wireguard`, owned by that site, with no gateway and the device as the output
interface. An MPLS VPN neighbor that has no `next-hop wireguard-overlay` is unaffected.

Export (`allowExport`): a spoke sends its own VRF routes to the anchor. Next hop is its site ID.
An anchor relays learned VPN routes only to `route-server-client` sessions.

The VPN routes come from the VRF's RD, which is per site (`rd 10.255.0.2:100`, a type-1 RD from
the site ID), so two sites can use overlapping customer address space.

## 9. The worker

One goroutine (`wgWorker`) owns every OS change. BGP and the VRF leaker read an immutable
snapshot (`wgView`, published atomically) and never wait for the worker or call into it while
holding a lock. This keeps the BGP lock discipline in [AGENTS.md](../AGENTS.md) intact.

One pass (`tick`, every second and whenever something changes):

1. Build and check our advertisement (`prepareMesh`); persist state (section 10).
2. Open the WireGuard kernel client; install the nft table.
3. `exchange`: accept advertisements, send ours and the anchor's relays.
4. `plans`: compute desired devices and peers from the verified sites.
5. For each device: create it, set link state, MTU and master, assign the tunnel address, choose
   an endpoint for each peer, install host routes, watch BFD, and configure the kernel with the
   **difference** only.
6. Publish the new view. Sessions to sites that are no longer reachable are closed, and VPN
   routes are re-evaluated.

If a pass fails, the mesh goes **idle**: the reason is shown in `show wireguard mesh paths`, our
devices and the nft table are removed, and no site is reachable until the next successful
pass. A failure never leaves a half-configured data plane.

### Keeping routes and AllowedIPs consistent

A VPN route is only given to the FIB once WireGuard has accepted the prefix for the correct
peer. `MainRIB.wgReady` records, per VRF, which prefix belongs to which peer on which device
generation; `syncFIB` programs a `wireguard` route only if the route's peer matches and the
device index is current. If the device is recreated, the index changes and routes are held back
until the kernel has accepted the AllowedIPs again. If a prefix would belong to two peers the
plan is rejected.

### Reconfiguration is a diff

`wgPlan.diff` compares the plan with the kernel and sends only changes: a changed private key,
listen port, endpoint, keepalive or AllowedIPs, and removed peers. A pass with nothing to change
sends nothing, so a handshake is not restarted and counters are not reset. Large peer lists are
split across several netlink messages.

## 10. Persistent state

`wg-mesh-state.json` beside the key directory holds **only public values**: our own
`(epoch, sequence, key)` and the highest version seen for every site. It is written atomically
(temp file, fsync, rename) before an advertisement is published.

- If our public key changes, the epoch increases.
- If the advertisement changes, the sequence becomes `max(previous + 1, now in ms)`, so a
  clock that has gone backwards after a restart cannot produce a lower number.
- On restart the highest versions are reloaded, so a replayed old advertisement is still
  rejected.

### The site cache

`wg-site-cache.json` (same directory) holds the raw attribute, the sender and the last time a
discovery session vouched for each verified site. Everything in it is public, and none of it is
trusted: on load every entry goes through `verifyAdvert`, the same function a live
advertisement passes (certificate chain, validity, revocation list, signature, origin ASN,
configured anchor key, endpoints, and the newest-version rule against the stored highest
versions). A modified or expired entry is dropped. The file is rewritten atomically when the set
of sites changes, and at most every five minutes to refresh last-seen times.

`wgMesh.mergeCache` runs at the end of every `exchange`, under the BGP lock:

- While a discovery session has been up for 20 seconds (`wgCacheSettle`, the time an anchor needs to
  send its table), the sessions are the truth. A site no session advertises is dropped at once, so
  a withdrawal still works.
- When no such session exists, each cached site is served as `stale` until its certificate
  expires, it is revoked, a newer version than the cached one has been seen, or `site-cache hold`
  (default 24 h) has passed since a session last vouched for it.
- A fresh advertisement replaces the stale entry. Anchors do not relay stale sites.

A route never outlives its BGP session: `sessionDown` withdraws every VPN route the session taught,
overlay sessions included (there is no stale retention for them). `publish` also removes any path whose
sender's site has left the view, so an expired or revoked certificate still ends the route. What the
cache buys is the sites, so that direct sessions can be dialed and kept without an anchor. `keepSites`
(run each tick after the merge) drops a stale site that has no established direct session once
`stale-sites drop-after` seconds (default 60) have passed since an anchor last vouched for it or since the
process started, whichever is later.

After a restart with every anchor down the cache rebuilds the sites, and with them the
`wg-ctl` and per-VRF peers. VPN routes are not persisted: they need a BGP session, so traffic
resumes when an anchor (or, later, a direct session) is back.

## Direct peering

Off unless `direct-peering` is configured. A site that turns it on adds inner TLV 11 to its signed
advertisement (two bytes: the VPN families it offers, a hint of its session limit). Unknown inner
TLVs are not interpreted but are kept raw in `wgSiteAdvert.Extra` and re-encoded before the
signature, so a later version can add fields without breaking this build's signature check. (A
build from before TLV 11 existed cannot verify an advertisement that carries it, so turn it on
only once every site runs a version that has it.) Senders keep unknown TLVs sorted by type.

`wgMesh.directWanted` runs every tick on the sites in the view. A site qualifies when it offers a
family we also exchange, shares a route target with one of our VRFs, is a spoke, and its certificate
names an AS other than ours. The first `max-sessions` by site ID win. Each gets a neighbor with
no configuration (`BGP.syncDirect`, `NeighborConfig.WGDirect`): the **remote AS is the
certificate's**, the session runs between the two site IDs inside `wg-ctl` with the VPN families
(the same `transport overlay` as an anchor session), and the lower site ID dials while the
higher is passive. The neighbor exists exactly as long as the site is in the view: expiry,
revocation, withdrawal, the end of the cache hold, or (for a stale site with no established
session) the stale grace period stops it and aborts its session with Cease/de-configured. A site
served from the cache is still in the view, so an established direct session survives the loss of
every anchor, and a restarted site re-forms them from the cache.

Both ends must say they are mesh members. A direct session sends a private OPEN capability
(default code 249, `capability-code`) that carries a version and the families we exchange,
and closes with NOTIFICATION 2/7 (unsupported capability) if the other side's OPEN has none or
lists none we share. The session then carries only the intersection. Other capabilities are
not touched, and an ordinary session ignores a mesh capability.

Routes: a spoke exports only what its own VRFs originate (`allowExport`), and a direct session
only accepts a route whose next hop is the sender. When the same route also arrives through an
anchor, best-path selection prefers the copy from a direct session, ahead of the age and
router-ID tie-breaks but after local preference, AS-path length, origin and MED.

**Survivability.** The direct session, not the anchor, keeps a site reachable. When every anchor is gone
the sites are stale (served from the cache), but an established direct session stays up. A stale site whose
session is not established is dropped after `stale-sites drop-after` seconds (default 60), and no session
is started to it from the cache. Expiry, revocation and the end of the cache hold remove the site, and
`syncDirect` then removes its session.

## Sites behind NAT

> **Not connected to the mesh yet.** The engines, the sockets and the lab below exist and are
> tested ([wgmesh_nat_msg.go](../wgmesh_nat_msg.go), [wgmesh_relay.go](../wgmesh_relay.go),
> [wgmesh_punch.go](../wgmesh_punch.go), [wgmesh_nat_run.go](../wgmesh_nat_run.go),
> [wgmesh_nat_linux.go](../wgmesh_nat_linux.go)), but no configuration turns them on, and the
> mesh worker does not use them. "What the integration needs" at the end lists what is missing.

Two sites that are both behind NAT cannot call each other: neither has an address that the other
could send to first. An **anchor**, which has a public address, helps them twice. Its **relay**
passes their WireGuard packets on, still encrypted. Then it tells each the public address and
port of the other, and they **punch holes**: both send to each other at the same time, so each
NAT takes what arrives for an answer. When that works, the relay is no longer used.

A path that needs no help is always better, and is used without any of this: IPv6 at both sites,
or a public address at one of them. An IPv6 firewall that only lets answers in is punched in the
same way as a NAT.

### Which side punches

Both, at the same time, and neither decides when. A site that wants a direct path says so in its
registration at the anchor (`want`). The anchor starts one attempt for the pair: a random number,
sent to both sites together with the addresses of the other. Later attempts start in the same way,
so the sites never try at different moments. A site confirms the number in its next
registration; until then the anchor repeats the message every 300 ms, for 2.5 seconds. An attempt
lasts 5 seconds, and up to 12 while probes still arrive.

### Probes from WireGuard's own ports

A mapping belongs to the port that sent, and each WireGuard device has its own socket in the
kernel, which the daemon cannot write to. It does not have to: a raw UDP socket can send with any
source port. The daemon sends its messages **with the listen port of the WireGuard device as
source port**. For the NAT, and for the site's own conntrack and firewall, they are the same flow
as WireGuard's packets. A second use of the raw socket is receiving: it gets a copy of what
arrives for the host, and a filter in the kernel leaves only our messages. They have passed the
input chain. WireGuard drops them, because their first 32 bits are none of its message types
(1 to 4).

So everything about a direct path is found out **beside** the running traffic. The endpoint of
the kernel's peer stays at the relay until the direct path is proven, and a failed attempt costs
the traffic nothing. The alternative, to set the endpoint and see whether a handshake comes,
stops the traffic for seconds in each attempt that fails, and WireGuard sends a handshake only
every 5 seconds: too rarely to hit the other side's.

### The relay

A WireGuard packet does not say for whom it is. On the relay, **the port that it is sent to**
does: each device of a site has one port of the relay for each of its peers.

- The table's key is the relay's port and the packet's source address and port. So different
  devices use the same ports, and the number of ports limits only **the relayed peers of one
  device**, not sites or pairs. The default is 64 ports, UDP 52000 to 52063. The first is also the
  **rendezvous**, where a site registers before it knows its port; it is given to a peer last.
- A device that has more peers than there are ports gets the refusal "no port" for the others.
  They can still be punched, because the rendezvous knows their mappings; without success they
  have no path through this anchor, `no path to a site behind NAT` is logged with the reason, and
  another anchor may have room. More ports are only a matter of configuration.
- The port of a peer is chosen by a hash of the peer, so a restarted anchor gives nearly always
  the same ports.
- A packet from A leaves from the port that means A at B. For B's NAT it is an answer to B's own
  packets, whatever kind of NAT it is, and B's WireGuard answers to the right port.
- Packets are forwarded unchanged: the relay adds no octets, so the MTU stays the same.
- When both sites say that they use the direct path, the relay stops forwarding for the pair after
  250 ms, but keeps the registration. One message from either site opens it again.

One port for everything would be possible only by looking into the handshakes: the receiver index
of each packet, and `mac1`, which depends on the receiver's key. The relay would then lose every
session at a restart, and a pair that returns from a direct path, where the relay has not seen the
handshake, would have to wait for a new one, 15 seconds. That is why there are ports.

### Messages

All start with `62 77 6e` ("bwn") and an octet with the version (1, high half) and the type:

```
0       3  4        12       24                                      n-16      n
| b w n |vt| key ID | nonce  |  AES-256-GCM (plaintext, zero-padded)  |   tag   |
```

The keys come from the X25519 secret of the two ends' WireGuard keys: `HKDF-SHA256(secret, info =
"bgprouter-wgmesh-nat-v1" 00 | sender's public key | receiver's public key)` gives 32 octets of key
and the 8 octets of the key ID, one set for each direction. Both ends have certified WireGuard keys
of each other already, so nothing is negotiated. The first 12 octets are authenticated too. The
nonce is random.

| Type | From, to | Size | Plaintext |
|---|---|---|---|
| 1 Bind | site, anchor | 224 | txn(8) flags(1) port(2) peer(17) peer port(2) cookie(16) attempt(8) n(1) n x own address(19) |
| 2 Challenge | anchor, site | 224 | txn(8) cookie(16) |
| 3 Status | anchor, site | 224 | txn(8) flags(1) refused(1) port(2) peer(17) peer port(2) relay port(2) seen(19) attempt(8) age ms(4) n(1) n x candidate(19) |
| 4 Ping | site, site | 104 | attempt(8) txn(8) flags(1) port(2) peer port(2) |
| 5 Pong | site, site | 104 | the same, with the Ping's txn |

An address is its length (0, 4 or 16) and 16 octets; with a port 2 more. `port` and `peer port` are
the listen ports of the two devices and name them, as in the VRF entries of the advertisement.
What follows the known fields is padding and is ignored, so fields can be added. Flags: 1 want,
2 my NAT gives another mapping per destination, 4 the relay forwards for the pair, 8 I use the direct
path, 16 the direct path works for me in both directions. Refused: 1 not allowed, 2 a limit of pairs,
3 no port, 4 the anchor does not relay (3 and 4 still punch).

**Registration.** A Bind without a valid cookie is answered with a Challenge, and changes nothing.
The cookie is an HMAC over the source address, the port and the key ID, with a secret that the anchor
changes every minute; the last two are good. A Bind with a cookie registers the address it came from.
The first Bind goes to the rendezvous and brings the relay port; the next goes to that port. The two
Statuses show the site its mapping toward two destinations, by which it knows its kind of NAT. A site
repeats its Bind every 16 to 20 seconds, every 10 while the other site is absent, and after 1, 2, 4,
8 seconds when there is no answer. The relay forgets it after 65 seconds.

**Punching.** Candidates are the other site's mappings toward its relay port and toward the
rendezvous and, only when both sites have the same public address, the addresses of its interfaces.
Each gets a Ping every 100 ms, later every 400 ms. A Pong with a txn that was sent to that very
address proves the path there and back; from then on the site's messages carry flag 16. A site
changes when it has proof **and** the other site says that it has. A Ping from an unknown port is
answered only if the IP address is a candidate's: that finds sites with changing ports when the
other NAT lets their packets in.

### Changing the path

WireGuard has one endpoint per peer, and moves it to wherever the last authentic packet came
from. If one site used the direct path and the other the relay, or if packets of both paths
overtook each other, both endpoints could go back and forth for as long as there is traffic. What
prevents it:

- Both sites change within half a round trip, because both wait for the same exchange.
- The relay stops forwarding 250 ms after both have said so. Then no packet can come from it.
- For 3 seconds after a change the engine sets the endpoint again whenever it has moved, and
  draws no conclusions from it.
- Later a moved endpoint means something. The relay's address: the other site has gone back, which
  the anchor says too, and this site follows. Another port of the other site: its NAT has given it
  a new one, and WireGuard already uses it; it is kept if it answers.
- With a new endpoint, the persistent keepalive is turned off and on, which makes the kernel send
  at once.
- Without a WireGuard session (none yet, or older than 150 seconds) that sends a handshake, and two
  handshakes that cross cancel each other. So the site with the lower site ID starts it, and the
  other one gets its endpoint from that handshake, or sets it itself after 2 seconds.

The direct path is probed every 10 seconds, which also keeps the mapping in NATs that forget UDP
after 15 seconds or more. Four probes a second apart without an answer end it: 14 seconds at most,
about 7 when there is traffic (nothing received for 3 seconds starts the probes), and at once when
BFD reports it. Then the endpoint goes to the relay, the anchor opens the pair again and tells the
other site. The next attempt is a minute later, then two, up to an hour, with 10% jitter; after a
direct path that lived for 10 minutes it is 5 seconds. A new public address starts from the
beginning. If no anchor answers either, both sites go on probing the last direct address every
2 seconds.

With several anchors a site registers at all of them. Attempts are coordinated by the usable anchor
with the lowest site ID, the same for both sites. Traffic uses one relay for as long as it works.

### Which NATs can be punched

| | Same port for every destination | Another port per destination |
|---|---|---|
| **Same port for every destination** | punched | relay; punched if the first NAT lets everybody in (full cone, or filters by address only) |
| **Another port per destination** | as above | relay |

Two sites in one LAN use their private addresses. Two behind the same NAT that do not reach each other
inside need a NAT that passes packets between its own hosts (hairpin); otherwise they stay on the
relay. Guessing the next port of a NAT that changes it is not tried. The configuration of a NAT router
can turn the second kind into the first: a fixed source port for the WireGuard ports.

A Linux NAT whose input chain does not drop unknown packets makes a conntrack entry for a probe that
arrives before its own site has sent. The site's packets then get another port, and the attempt
fails. It works in the next one in most cases, as the two first probes cross on the way.

### What is logged

One line for each change of a site's device, at level info, or warning for a loss:

```
wireguard mesh: site connected through a relay site=10.255.0.2 device=wg-RED relay=192.0.2.1:52017 anchor=10.255.0.101
wireguard mesh: hole punching worked site=10.255.0.2 device=wg-RED endpoint=203.0.113.1:34567 took=48ms attempt=1 nat="same port for every destination"
wireguard mesh: hole punching failed, staying on the relay site=... device=... reason="our NAT gives another port per destination" attempt=1 next_try=1m2s
wireguard mesh: direct path lost, back on the relay site=... device=... endpoint=... reason="no answer on the direct path" lasted=2h0m0s relay=... next_try=5s
wireguard mesh: no path to a site behind NAT site=... device=... reason="the other site has not registered at the anchor"
```

A failure for the same reason as the last is logged at level debug only. The reasons are guesses from
what was seen: which side's mapping changes with the destination, whether probes arrived in one
direction, whether both sites have the same public address, or nothing at all. `punchStatus` holds
path, endpoint, our public address, the kind of NAT, attempts, successes, the last result and the next
try for show commands and metrics; `relayStatus` the pairs of an anchor with octets, packets and drops.

### Security

The relay's ports face the Internet. It answers nobody but enrolled sites, and it sends traffic only
to addresses that a site has proven to be its own.

| Who | What he can do | What he cannot do |
|---|---|---|
| Anybody | Fill the line. His packets cost a table lookup. | Get an answer, or have anything forwarded: no source address of his is registered. Every message must be sealed with a key of an enrolled site. |
| On the path of a site | Drop and delay packets, and see who speaks with whom and how much, as with WireGuard alone. Send packets with a site's address through the relay to the other site, where WireGuard drops them; they count for that site's limit. | Read or forge anything. Redirect a site with a recorded Bind: the cookie belongs to another address, and the Challenge can only be answered with the site's key. Use recorded probes later: they carry the number of an attempt, and are answered only at addresses that the anchor has seen. While he passes messages on in both directions he is a part of the path, and can cut it. |
| A certified site that is hostile | Use the relay up to its limits, but only toward devices with a common route target. Make a peer probe its public address. Learn the public addresses of peers; private ones only from behind the same NAT. | Name a victim's address as its own (it must answer from there). Reach sites without a common route target. Take another site's registration. Get more octets out than it sends in. |
| A hostile anchor | Refuse, delay, count and drop, as any router on the way; so use two. Tell a site false addresses: it sends each a few probes of 104 octets, at most 7 addresses and one attempt in 2 seconds, never to loopback, link-local or multicast addresses, and to private ones only if it claims the same NAT. Hold the traffic on its relay. | Read or change traffic, or pretend to be the other site: probes are sealed between the sites, with keys from their certificates. |

- **Amplification:** every answer has the size of its question. A Challenge is the only message to an
  unproven address, one for each Bind sealed by an enrolled site.
- **Limits:** octets and packets a second for each pair, each site and in total; pairs per site and in
  total; 100 Binds a second for each site; ports by configuration. A site that is silent for 65
  seconds is forgotten. Defaults: 100 Mbit/s and 20000 packets for a pair, twice that for a site, 400
  Mbit/s and 80000 packets in total, 256 pairs per site, 4096 in all.
- **Expiry and revocation:** the relay's table of sites is made from the certificates that are valid
  now. A site that is not in it any more is cut off in the same moment.
- **Off:** an anchor can be a rendezvous only (its Status says so), or neither.
- **On a site** the raw socket's filter checks in the kernel the first 28 bits, the length and half of
  the key ID, which only the two ends and the path between them know. A flood from a stranger never
  reaches the socket's buffer, where it would push out the answers on the direct path. Somebody on the
  path can send known key IDs: after 200 bad messages within 100 ms the daemon stops reading for 50 ms,
  and the kernel drops what does not fit the buffer. The site can then lose its direct path and use
  the relay. (With more than 1000 key IDs, or a kernel that refuses a filter of that size, the filter
  leaves the key ID out.)
- WireGuard's static keys are used for a second purpose. The labels in the key derivation keep the two
  apart, and the enrollment does the same.

### What the relay can carry

The forwarder is a goroutine per port with one system call to receive and one to send for each packet,
and one lock for the table.
Measured by the lab with everything (sender, relay, both sites) on one virtual machine with 8 CPUs,
two runs, no limits set: 57000 to 61000 packets a second of 96 octets, 56000 to 67000 of 1452 octets
(650 to 780 Mbit/s), and 250 to 260 Mbit/s for one TCP connection through WireGuard and the relay.
A small server with one CPU was not measured; expect less, and note that the traffic crosses its line
twice.

A forwarder in the kernel would not need another design: the table maps (relay port, source address,
source port) to (new source port, new destination), which is a stateless rewrite. In nftables that is
two maps with concatenated keys, `dnat` and `snat`, plus conntrack's cost and its flowtable; the
counters and limits would be sets with `limit`. In tc eBPF, with the assembler of
[bpf_asm.go](../bpf_asm.go), it is one hash lookup, a rewrite with checksum update and
`bpf_redirect_neigh`; the messages above would go on to the daemon. The daemon fills the map in both
cases, and the token buckets need a map with a spin lock or per-CPU shares.

### What the integration needs

- The worker gives the relay the enrolled sites with valid certificates (`mnRelayConf`) and the devices
  of their advertisements, each with its route targets as far as the certificate allows them; `wg-ctl`
  has the group 0, `mnControl`.
- The worker gives the engine of a site its anchors and those peers that have no path without help
  (`mnSiteConf`), calls `mnApply` for its devices, and `lost` when BFD goes down.
- An anchor announces its relay in its advertisement: inner TLV 12, `flags(1) rendezvous port(2) first
  port(2) number of ports(2)`.
- Configuration, show commands, API, metrics, firewall rules for the ports, and the check that the
  ports of relay, enrollment, `wg-ctl`, VRF devices and other services do not collide on an anchor that
  is a spoke too.
- After a rotation of WireGuard keys the pairs start again with the new key.

### NAT lab

`bash lab/wgmesh/nat.sh [CASE...]` builds sites, NATs, an anchor and an Internet out of network
namespaces, with nftables and the kernel's WireGuard, two devices per site. A probe first checks that
each NAT maps and filters as its name says (RFC 4787). Every site is a NAT router itself, with
conntrack, masquerading and an input chain that drops. The engines run in a test program until they
are part of the mesh.

Results on kernel 6.12. Each pair ended with traffic in both directions on both devices:

| Site a | Site b | Path | Time to punch, or reason logged |
|---|---|---|---|
| port-restricted | port-restricted | punched | 25 ms |
| port-restricted | symmetric | relay | the other site's NAT gives another port per destination |
| symmetric | symmetric | relay | both NATs give another port per destination |
| full cone | symmetric | punched | 157 to 210 ms |
| full cone | port-restricted | punched | 25 ms |
| no firewall on the NAT | the same | punched | 25 ms |
| home router behind a port-restricted carrier NAT | port-restricted | punched | 25 ms |
| home router behind a symmetric carrier NAT | port-restricted | relay | our NAT gives another port per destination |
| same NAT, one LAN to the other open | | punched, private addresses | 1 ms |
| same NAT, LANs apart, hairpin | | punched, public address | 157 ms |
| same NAT, LANs apart, no hairpin | | relay | both sites are behind the same NAT, which does not connect its own hosts |
| NAT forgets UDP after 12 s | port-restricted | punched, still after 45 s without traffic | 25 ms |
| UDP between the sites blocked | | relay; punched by the second attempt after the block ended | no answer: a firewall or NAT between the sites drops UDP |
| port-restricted, underlay in a VRF | port-restricted | punched | 25 ms |

- Change from the relay to the direct path: 1 of 5084 pings lost, at 100 a second.
- Direct path cut with traffic running: about 6.5 seconds without traffic, then the relay.
- A flood of 120000 packets a second that look like the messages, sent to a site by a stranger: the
  direct path stays, the daemon uses 0.4% of a CPU, 5 of 400 pings are lost.

The same pairs run in `wgmesh_punch_test.go` in simulated time, with loss, reordering, restarts and
failures (`LAB_FULL=1` for more seeds).

## Key rotation

An operator generates a second WireGuard key and a certificate for it (same site ID, same
roles, new serial) and adds `next-identity key`, `next-certificate` and optionally
`rotation-delay` (default 300 s). `wgWorker.effective` runs the state machine, persisted in
`wg-mesh-state.json` as `Rotation`:

1. **Announce.** The advertisement keeps the current key at epoch n and adds the next key
   (inner TLV 4, marked epoch n+1) with its certificate (TLV 10). `acceptSite` already requires
   that certificate to verify for the same site and key, and `verifyAdvert` refuses a next key
   that is the current key or does not carry epoch n+1.
2. **Overlap.** Every other site keeps a second WireGuard peer for the next key, with no
   AllowedIPs (`wgPlan.spare`). It accepts handshakes with either key. A next key claimed by two
   sites gets no spare peer.
3. **Switch** after the delay, counted from the first announcement and surviving restarts. The
   site's devices take the next key, the epoch becomes n+1 (the existing rule: the epoch rises
   when the public key changes) and the sequence rises. The state keeps the site on the new key
   until the operator replaces `local-identity key` and removes the `next-` lines, which then
   changes nothing on the wire.
4. **Follow.** A receiver does not wait for the new advertisement: when the spare peer
   completes a handshake more recently than the current peer (`wgPlan.switched`), it records
   the site in `wgMesh.cut`, and the next plan moves the AllowedIPs to the new key and removes
   the old peer. Only the site can complete that handshake, because the key is named in the
   root-signed next certificate. This works from the site cache with every anchor gone, and
   direct BGP sessions inside `wg-ctl` ride through it. When the advertisement for the new key
   arrives, the record is dropped. A restart before then repeats the detection, since the
   cached advertisement still carries the next key.

Removing the next key before the switch cancels the rotation. A next key that cannot be loaded is
never announced and does not stop the site advertising its current key. Anchors rotate the same
way, but the `anchor ... key` line at every spoke must then be updated, because a configured
anchor must present the configured key.

## Observability

`show wireguard mesh sites` lists every site in the view (`wgMesh.sites`): role, AS, epoch, key
fingerprint, whether it is stale, the certificate's serial and time left, the age of the
advertisement it came from, whether a direct session runs, and a pending next key. Our own
certificate is shown first.

`metrics listen ADDRESS:PORT` (off by default) serves Prometheus text at `/metrics`, rendered
by `wgMesh.metrics` from the published view. It has no authentication, so bind it to a loopback or
management address.

| Metric | Meaning |
|---|---|
| `bgprouter_wg_up` | 1 when the mesh is running, 0 when idle |
| `bgprouter_wg_handshake_age_seconds{device,site}` | age of the last handshake; absent if never |
| `bgprouter_wg_path_probe{device,site,result}`, `..._backoff_seconds` | the last probe of the preferred path |
| `bgprouter_wg_rejected_adverts_total{reason}` | refused advertisements by category (`rejectCategory`: a fixed set of labels, never a site or address) |
| `bgprouter_wg_sites{state}`, `bgprouter_wg_stale_sites` | known sites, fresh or served from the cache |
| `bgprouter_wg_direct_sessions{state}` | automatic sessions configured and established |
| `bgprouter_wg_cert_expiry_seconds{site,self}` | seconds until each certificate, ours included, expires |

The worker also logs `certificate expires soon` at WARN when our own or a known site's
certificate has under seven days left, repeated once a day for each.

## Shared-secret mode

`shared-secret key NAME` (`wgmesh_shared.go`) is the less secure alternative to an offline root. The key
store key NAME is an ed25519 key whose seed is the secret, imported identically on every site and anchor.
`sharedRoot` derives the mesh root key as an ed25519 key from SHA-256 of a domain string and that seed, so
every holder derives the same root and `trustFor` trusts it (alongside any configured roots).
`sharedMesh` runs at the top of `prepareMesh`: it creates this site's signing key `mesh-auto-sign` once,
issues `mesh-auto-cert` for the identity key (and `mesh-auto-next-cert` for the next one) with the site ID,
role, `bgp.asn` and the VRFs' export route targets, and returns a copy of the configuration pointing at
those names with the derived root in `TrustRoots`. Certificates last 30 days and are reissued when fewer
than 10 remain or when any field changes. Because the rest of the mesh only sees ordinary certificates
signed by a root, nothing downstream (verification, the cache, direct peering, rotation) is aware of the
mode. The serial is a hash of the site ID so it can be revoked by name. The security cost: any holder of the
secret can issue a certificate for any site, role, ASN or route target.

## 11. Choosing a path

For each peer the planner lists endpoints both sides can use, in the configured preference
(`path preference`, default IPv6 direct, then IPv4 direct). A device other than `wg-ctl` uses
the port from the VRF entry. The state machine in `wgChoice.selectPath`:

1. Start on the preferred path.
2. A path is healthy when the peer's endpoint is the chosen one and its last handshake is under
   180 seconds old. After ten seconds without a healthy path, switch to the next path.
3. While on the fallback, probe the preferred path when the timer is due: every `probe-interval`
   (default 60 s) with 20% jitter, doubling up to `max` (default 3600 s) after each failed
   probe, or fixed with `fixed`. A probe lasts two seconds and succeeds on a fresh handshake or
   received bytes. Success resets the backoff.
4. During a probe the old path keeps carrying traffic.

`show wireguard mesh paths` shows the current endpoint, state, next probe, backoff and result.

### Failure detection

Besides the WireGuard handshake age, **BFD** (on by default; `no bfd` under `wireguard-overlay`
disables it) runs between
the two tunnel addresses of each VRF. When BFD goes down the VRF peer is marked down and the
routes it owns are withdrawn from that VRF; other VRFs between the same two sites keep working,
because each VRF has its own device and BFD session. BFD needs
`net.ipv4.udp_l3mdev_accept=1`.

## 12. Restart behaviour

On a clean shutdown the worker deletes its devices and nft table. After a crash, devices
tagged `bgprouter:wg-mesh` may remain. For the first 120 seconds after start the worker
inherits an existing peer's handshake **without** its AllowedIPs: the peer exists, but no
traffic is authorised until the signed advertisement for that site is seen again. After that, any
peer without a verified advertisement is removed.

BGP starts before the mesh, and a neighbor may send its advertisements in between. They are
dropped, so the mesh asks every discovery neighbor for them again when it starts
(`BGP.attachMesh`), and also when the trusted roots, the revoked serials or the shared secret
change. It uses route refresh; a neighbor without it gets a new session.

## 13. Security properties

| Threat | Defence |
|---|---|
| A compromised anchor injects a peer | Advertisements must carry a root-signed certificate and a signature by the certified key; anchors only relay. |
| A site claims another site's address or ASN | The certificate binds site ID, ASN, WireGuard key and signing key. |
| A site claims a VRF it may not serve | Route targets are checked against the certificate. |
| Replay of an old advertisement | Per-site `(epoch, sequence)` ordering, persisted across restarts. |
| Stolen WireGuard key | Revoke the certificate serial; certificates expire. |
| Customer traffic escapes through the default VRF | nft drops forwarding on `wg-ctl`; the device is not in any VRF routing table. |
| Hostile traffic to the control plane | `wg-ctl` allows only BGP and BFD to the local site ID. |
| Overlapping customer space between VRFs or sites | Per-VRF devices and RDs; AllowedIPs owned per VRF and peer. |
| Daemon deletes or edits someone else's interface | Only the owner alias is touched, pinned by interface index. |
| Resource exhaustion by discovery | `maximum-prefix` on the discovery session; only host routes with a valid certificate are kept. |

Not covered: a compromised root key, a compromised site's own keys (revoke it), denial of
service on the UDP ports, and traffic analysis. TCP-AO on the BGP sessions is not implemented;
the BGP sessions already run inside WireGuard.

## 14. Compatibility with other BGP implementations

The mesh uses ordinary BGP: unicast host routes for discovery and standard VPNv4/VPNv6 for
customer routes. The only non-standard part is the tunnel type code 0xFF57 and the container
inside the attribute. A router outside the mesh sees ordinary eBGP routes.

### FRR 10.2.1

Tested with `lab/wgmesh/verify-frr.sh` (IPv4 site IDs) and `V6=1 lab/wgmesh/verify-frr.sh`
(IPv6 site IDs): an FRR router is an ordinary eBGP neighbor of the anchor and receives the
site routes. **FRR accepts them and keeps the session stable, but it does not pass the
attribute on**: it parses it and then drops it from unicast updates, so a site route that has
crossed FRR arrives with no Tunnel Encapsulation attribute and every receiver rejects it ("no
tunnel encapsulation attribute"). FRR therefore cannot be a discovery relay or route server
between sites; anchors must be bgprouter (or something that forwards attribute 23 on unicast).
Customer VPN routes are not affected: they do not use the attribute.

Getting FRR to accept the routes at all needed three encoding rules, now fixed in the code:

| FRR behaviour | What we do |
|---|---|
| FRR's parser keeps reading sub-TLVs to the end of the *packet*, not the attribute. Anything after attribute 23 (such as the legacy NLRI field) is read as more sub-TLVs, the route is treated as malformed and withdrawn. | The attribute is always the last thing in the UPDATE, after MP_REACH_NLRI, and discovery routes always use MP_REACH_NLRI, even for IPv4. |
| FRR refuses an IPv4 unicast update with no NEXT_HOP attribute, even inside MP_REACH_NLRI, and resets the session ("missing well-known attribute"). | An IPv4 unicast MP update also carries NEXT_HOP, which RFC 4760 section 3 says a receiver ignores. |
| FRR gives a route no best path when its next hop is its own prefix ("prefix loops through itself"). | The next hop of a discovery route is our underlay address on that session (IPv4-mapped for an IPv6 site ID on an IPv4 session), never the site ID. Receivers do not use it. A route-server relay leaves the originator's next hop alone. |

Operating notes from the lab: FRR only carries IPv6 unicast over a session when the interface
has a global IPv6 address, which matters for IPv6 site IDs over an IPv4 underlay. Debug a
rejected advertisement with `-debug`: each rejection is logged with its reason.

## 15. Where the tests are

| Area | Tests |
|---|---|
| Attribute framing | `TestTunnelEncap*`, `FuzzTunnelEncap` |
| Advertisement wire format and signatures | `TestWGAdvert*`, `FuzzWGContainer` |
| Certificates | `TestMeshCert*`, `TestMeshAcceptSite`, `TestMeshAnchorCannotForge`, `FuzzMeshCert` |
| Key store | `TestKeyStore*` |
| Config, grammar, round trips | `TestWGMeshConfig*`, `TestWGMeshInactive`, `TestWGMeshGrammarErrors` |
| Receive rules, version ordering, restart | `TestWGDiscovery*`, `TestWGSequenceRestart`, `TestWGVPNResolution` |
| Planning, probing, fence, grace | `TestWGPlanPeerDiff`, `TestWGPathProbe`, `TestWGPathSelection`, `TestWGControlFence`, `TestWGStartupGrace`, `TestWGAllowedBeforeFIB` |
| Netlink codec | `TestWGMsg*` |
| Site cache, routes dying with their session | `TestWGSiteCache*`, `TestWGVPNRoutesDieWithSession` |
| Direct peering (TLV, capability, ASN from the certificate, stale rule, teardown, best path) | `TestWGDirect*`, `TestWGAdvert*` |
| Key rotation | `TestWGRotation*` |
| Metrics, sites listing, expiry warning | `TestWGMetrics*`, `TestShowWGSites`, `TestWGCertificateExpiryWarning`, `TestRejectCategory` |
| Shared-secret certificates, `mesh key import` | `TestWGSharedSecret*`, `TestWGMeshToolKeyImport` |
| Real kernel (needs root) | `TestWGKernel`, `TestWGKernelHandshake` |
| Whole mesh, three or four routers | `lab/wgmesh/verify.sh` (generated by `TestWGMeshLabConfigs`); `CACHE=1`, `DIRECT=1`, `DIRECT=1 DROP=1`, `ROTATE=1`, `SHARED=1`, `V6=1` select the scenarios |
| Sites behind NAT: messages, relay, punching through simulated NATs | `TestWGRelay*`, `TestWGPunch*`, `BenchmarkWGRelay`; with real NATs `lab/wgmesh/nat.sh` |
| VM image | `lab/wgmesh/vm-boot.sh` |

The root-only kernel tests run in `docker run --privileged golang:1.24 go test -run 'WGKernel'
.`. They skip without root or without WireGuard.
