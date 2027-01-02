# WireGuard mesh: how it works

This is the technical reference for the WireGuard mesh. [wg-mesh.md](wg-mesh.md) is the
operator guide (provision, configure, verify). [wg-mesh-design.md](wg-mesh-design.md) is the
design history, including proposals that were dropped; where the two disagree, this document
and the code win.

## 1. What it is

Sites connect over the public Internet with WireGuard instead of an MPLS core. Customer
traffic uses VPNv4/VPNv6 routes, as in any L3VPN, but the "label" is a WireGuard device:

- Each site has **one ASN**, one **site ID** (an IP address) and one **WireGuard
  key**. Sites speak **eBGP** to each other, only inside WireGuard.
- **Anchors** are sites with a well-known address and key. Sites enroll with them, and they are
  RFC 7947 route servers for the site advertisements and, unless `discovery-only`, VPN routes. They never carry customer packets unless they are also a spoke.
- **Spokes** learn each other's endpoints through the anchors, then send customer packets
  directly to each other.
- Every site holds a **certificate** signed by one offline root key. A spoke trusts nothing but
  that root, so a compromised anchor cannot inject a WireGuard peer.

Out of scope in this version: TCP-AO and MPLS option B. Everything is standard library only; the
WireGuard netlink client is written by hand.

## 2. Components

```
         1. enrollment: one encrypted UDP datagram each way
         2. wg-ctl: one BGP session (site adverts, VPNv4/v6)
 spoke  <---------------------------> anchor <---------------------------> spoke
   |                                  route server, re-advertises              |
   |                                                                           |
   +------------- wg-red (per VRF, direct, customer packets) ------------------+
   +------------- wg-ctl (control only: BGP, BFD between site IDs) ------------+
```

| Part | File | Job |
|---|---|---|
| Attribute codec | [tunnelencap.go](../tunnelencap.go) | RFC 9012 Tunnel Encapsulation (attribute 23): framing, malformed handling. |
| Advertisement | [wgmesh_msg.go](../wgmesh_msg.go) | The site advertisement inside the attribute; signing. |
| Certificates | [wgmesh_cert.go](../wgmesh_cert.go) | Issue, parse, verify, accept a site, ASN binding. |
| Issuers | [wgmesh_issuer.go](../wgmesh_issuer.go) | Issuer certificates, renewed certificates, grants of join tokens, the record of used tokens. No I/O, no clock. |
| Renewal and joining | [wgmesh_renew.go](../wgmesh_renew.go) | When a certificate is due, the site's requests, the issuer's answers, which certificate of the key store is used. |
| Join tokens, offline tools | [wgmesh_join.go](../wgmesh_join.go) | `bgprouter mesh issuer`, `token`, `crl` and `join`. |
| Revocation lists | [wgmesh_crl.go](../wgmesh_crl.go) | The list, its way through the mesh, its place on the disk. |
| Key store | [keystore.go](../keystore.go) | Named keys on disk, mode 0600, never printed. |
| Config | [wgmesh_config.go](../wgmesh_config.go), [ios.go](../ios.go) | `wireguard mesh`, `wireguard-overlay`, neighbor options; round-trips JSON and IOS. |
| Local advert | [wgmesh_local.go](../wgmesh_local.go) | Builds and checks our own advertisement; `show wireguard mesh`. |
| Enrollment | [wgmesh_enroll.go](../wgmesh_enroll.go) | Messages, both engines (anchor and site), limits. No I/O, no clock. |
| Enrollment I/O | [wgmesh_enroll_run.go](../wgmesh_enroll_run.go) | Sockets in the underlay VRF, the state file. |
| Enrollment in the mesh | [wgmesh_enroll_mesh.go](../wgmesh_enroll_mesh.go) | What the engine gets from the configuration and the advertisements, what the worker takes from it, status. |
| BGP side | [wgmesh_bgp.go](../wgmesh_bgp.go) | Discovery receive and export, VPN route admission. |
| Automatic sessions | [wgmesh_direct.go](../wgmesh_direct.go) | Neighbors for enrolled sites, anchors and direct peers. |
| Worker | [wgmesh_runtime.go](../wgmesh_runtime.go) | The only code that changes the OS: devices, peers, routes, nft, BFD watches. |
| Planner | [wgmesh_plan.go](../wgmesh_plan.go) | Pure: desired peers and AllowedIPs, diff against the kernel. |
| Path choice | [wgmesh_path.go](../wgmesh_path.go) | Pure: which endpoint a tunnel uses, probes, failover. |
| Relay and punching | [wgmesh_relay.go](../wgmesh_relay.go), [wgmesh_punch.go](../wgmesh_punch.go), [wgmesh_nat_mesh.go](../wgmesh_nat_mesh.go), [wgmesh_relay_conf.go](../wgmesh_relay_conf.go) | [Sites behind NAT](#sites-behind-nat): two pure engines, what the worker gives them, the anchor's unit. |
| Failures | [wgmesh_fail.go](../wgmesh_fail.go) | What a failure concerns, what is kept, how a refused change is taken apart. |
| System calls | [wgmesh_os.go](../wgmesh_os.go) | The seam to `ip`, `nft`, addresses and files; the tests have a kernel of their own behind it. |
| Netlink | [wg_msg.go](../wg_msg.go), [wg_linux.go](../wg_linux.go) | WireGuard generic netlink and link management. |
| Tools | [wgmesh_tool.go](../wgmesh_tool.go) | `bgprouter mesh key ...`, `mesh cert ...`. |
| Status | [cli_wgmesh.go](../cli_wgmesh.go) | `show wireguard mesh paths`. |

## 3. Identities and keys

Three independent key pairs exist, and with [issuers](#issuers) a fourth; none is derived from another.

| Key | Type | Where | Used for |
|---|---|---|---|
| Root | Ed25519 | offline issuer only | Signs certificates. Its public half is `trust root-key` on every site. |
| Site signing key | Ed25519 | key store (`signing key`) | Signs the site's advertisement. |
| WireGuard identity | X25519 | key store (`local-identity key`) | The site's WireGuard private key. |
| Issuer | Ed25519 | key store of an anchor (`issuer key`) | Signs until when a certificate lasts, within what the root approved. |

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
| renew until | 11 | Optional; until when an [issuer](#issuers) may prolong the certificate. Without it none may. |

Unknown field types below 128 are skipped. From 128 they are **critical**: a certificate with
one is rejected. This lets fields be added later without silently weakening checks.

A certificate is rejected for: unknown root, bad signature, not yet valid, expired, revoked
serial (`trust revoke serial N`, or a [revocation list](#revocation-lists) of its root), unknown role, or a missing field.

### Issuers

The root key is offline, so a certificate could only be renewed by hand. An issuer is an online key that may do one
thing: move the end of a certificate. The design rule is that **every certificate contains, signed by the root,
everything that the root approved**, and every receiver checks it. An issuer is not trusted with any statement
about a site, so a stolen one cannot make a site, or give one another role, AS, key or route target.

The issuer's certificate (`bgprouter-wgmesh-issuer-v1\0`, signed by the root) has serial 1, key 3, validity 7
and 8, root ID 9 and the longest lifetime that it may give, 15 (seconds). Its serial is from the same numbers as
the sites'.

A renewed certificate begins with another field than one of the root, which is how the two are told apart. All
these fields are critical, so a router from before refuses it instead of misreading it:

| Field | Type | |
|---|---|---|
| root's part | 128 | the whole certificate that the root signed, or the grant of a [join token](#join-tokens) |
| WireGuard key, signing key, binding | 3, 4, 132 | only with a grant |
| issuer | 129 | the issuer's certificate |
| issued, joined | 130, 131 | when; `joined` only with a grant |
| not after | 8 | the new end |
| signature | 127 | the issuer's, context `bgprouter-wgmesh-issued-v1\0` |

`wgChain.check` verifies all signatures, that issuer and certificate have the same root, and that the new end is not after the
root's `renew until`, the issuer's own end, or `issued` plus its lifetime. Issuer certificate, serial and issue time are then
checked against revocations and the clock like the rest. A renewal of a renewed certificate wraps the root's part again,
never the renewed one, so a certificate does not grow. Renewed, a certificate has about 340 octets more, and it must still
fit an enrollment: with `-renew-for` the tool counts that in, and allows fewer route targets.

The serial stays over renewals: it names the site's approval, and revoking it ends all of them. Revoking the
issuer's serial ends every certificate that it has signed.

*Why not a shared issuer that signs whole certificates, as an intermediate CA?* Its theft would be the theft of the
mesh. *Why not short-lived proofs beside the certificate?* The site would have to carry two things through
enrollment, advertisement and cache that are only good together.

### Renewal

`certPass` runs at the top of each pass of the worker, before anything needs the certificate, and also while the mesh is idle
for want of one. A certificate is due in its last third, at most ten days before its end, less a part that depends on the site ID,
so that sites made together do not ask together. The engine (`certTick`) asks the anchors in turn. It waits 2
seconds after the first request and doubles that after each round, up to an hour or an eighth of the time left;
once the certificate has ended, at most a minute.

The messages are those of [enrollment](#messages) with types 3 and 4 in the header: same pattern, sizes, port and
limits. The request has the certificate to prolong. The anchor checks, in this order, the code, the rate limits, whether it has an
issuer, and only then decrypts. Then: the certificate is authentic and for the key that sent it, its AS is right, the request is newer
than the last one of the site, neither the site nor the issuer of its last certificate is revoked, and there is
something to gain. An expired certificate is good enough here, since the root's approval is what counts. **Nothing that is
refused is answered.** The request's time is kept like that of an enrollment, so a recorded request changes nothing and
gets no answer.

The site takes an answer only to a request it has open, when it verifies, has the same root's part, and ends later. It is
stored as `NAME.renewed`, beside the original and never over it. `siteCertificate` chooses between the two at
each pass: a renewed one counts only if its root's part is that of the original, so an operator who imports another
certificate under the name gets that one. An anchor with an issuer prolongs its own certificate without asking anybody.

To the other sites a renewal is a new advertisement with the next sequence. The path choices are kept (`pathPart`), and no
tunnel, session or route is touched.

### Join tokens

A token is a one-time Ed25519 key and a **grant**: what the root signed about the future site under
`bgprouter-wgmesh-grant-v1\0`. The grant has the fields of a certificate without the two keys, and the token's public key (12),
the ID of the issuer that may take it (13) and the number of uses (14). Its validity is that of the token. `renew until` is how long
the site is approved for.

The new site makes its keys and signs them with the token's key: the *binding*, over `bgprouter-wgmesh-join-v1\0`, SHA-256 of the
grant and both public keys. It sends grant, keys and binding in a request of type 3 with bit 3 of the flags. The token's
private key is not sent. The anchor checks the root's signature, the binding, that the sender has the
WireGuard key of the binding, the issuer, the time, and that neither its own site ID nor AS is asked for. The
answer is the first certificate, made from grant and binding, and all receivers verify these like the anchor did. So even the
issuer cannot make a site up from a grant that nobody has redeemed. It can replay the binding it has seen, which
gives the same keys.

`wg-issuer.json` records each use before the answer leaves (written atomically): SHA-256 of the token's public key and of
the bound keys, site, time. The same token with the same keys gets its answer again, because the
first may have been lost; a recorded join request therefore costs an answer that only the site can read, and changes nothing.
With other keys it is refused once the uses are spent. An entry is dropped 30 days after the token's end, and there are at
most 4096. The file also has the time when it began: without the file nobody knows what was used, and tokens older
than its replacement are refused. A file that cannot be read stops the joining, not the renewals. It is not put aside as the
[other files](#10-persistent-state) are: a new record would begin by itself, and an operator who puts the old one back has lost nothing.

The time of joining is the first epoch of the site's advertisements, so a site that is installed again with new keys is above
what the others remember of the old ones.

The text of a token is `bgpmesh1.` and base64url of TLVs: seed 1, grant 2, root key 3, anchors 4 (repeated), flags 5, and a checksum
6 against incomplete copies. It is never part of the configuration, so there is nothing to redact there; it is read from
standard input only, never logged, and `wgToken` prints as `[redacted]`.

### Revocation lists

A list is TLVs again: number 1, issue time 2, root ID 3, serials 4 (ascending, as differences in variable length) and the root's
signature 127 under `bgprouter-wgmesh-crl-v1\0`.

- **Only the root signs.** An issuer that could revoke could take the mesh apart, and the thief of an issuer is who a
  list must be able to stop.
- **A list governs the serials of its own root.** With two roots trusted during a change of root, neither can revoke for the other.
- **Order** (`wgCRL.newer`): the higher number. Two lists with one number are a mistake at the root; then the later, then the larger one
  wins, so that all routers choose the same, and the log asks for a new one.
- **It never ends.** A list that expired would have to mean either "trust everybody again" or "trust nobody", and the second would
  let anybody who holds back BGP messages stop the mesh. So the last one stays in force, its issue time is shown, and what
  limits a router that is cut off is the end of certificates.
- **Size:** 3500 octets, so that it always fits one BGP message. `crl issue` refuses more.

It travels in the discovery family for the prefix `0.0.0.0/0` or `::/0`, which is no site, in the container with the single inner
TLV 13. `takeList` compares the number before it verifies, and only notes a newer list. `listPass` in the worker puts
it in force, writes it to the key store (`mesh-crl-ROOT`), and `exchange` gives it to every neighbor that has not had it. A
neighbor that sends an older one is sent ours. Since any router passes it on, it reaches sites over direct sessions without an
anchor. An operator's import is the same: `listPass` reads the file at every pass.

Against going back, a router keeps the newest list in memory over configuration changes, on the disk over restarts, and
its number in `wg-mesh-state.json`, which shows when the file was deleted or replaced: then `show wireguard mesh paths` has a problem line, and the first neighbor repairs it.
A list in the key store that cannot be read is written again from memory. When the state file is damaged and put aside, only the number is
lost, and it comes back from the list; when both files are lost at once while the router is down, nothing tells that there was a
list, until the first neighbor sends it.
The list that is there stays in force meanwhile: a missing list must not stop the mesh. Somebody who can change these files
has the site's private keys anyway.

Each site says in its signed advertisement (inner TLV 14) which numbers it has in force, for `show wireguard mesh sites`.

## Enrollment

A site knows an anchor's address and WireGuard key from its `anchor` line, and nothing else. The
anchor knows nothing about the site. Enrollment gives each side the certificate of the other, and so
its site ID, AS, role and key; `wg-ctl` and the BGP session follow from it. It authorizes only the
tunnel to one site ID: routes and sites still pass every check of sections 5 and 8.

### Messages

One UDP datagram each way, to port 51819 (`enrollment port`) of the anchor. The exchange is
`Noise_IK_25519_AESGCM_SHA256` (Noise protocol framework, revision 34), with the WireGuard keys as
static keys and the site as the initiator. The prologue is `bgprouter-wgmesh-enroll-v1\0` followed by
the 4 octets of the request's header; the header of the answer is mixed into the hash before its first
token. So the version, both keys and the direction are part of every key.

| Request | Octets | |
|---|---|---|
| header | 4 | `b` `w` `e`, then version (1) in the high and type (1, or 3 for a [certificate](#renewal)) in the low half of an octet |
| ephemeral key | 32 | in clear |
| static key | 32 + 16 | the site's WireGuard key, encrypted |
| payload | 1068 + 16 | encrypted |
| code | 16 | HMAC-SHA256, truncated, over all before it; the key is SHA-256 of `bgprouter-wgmesh-enroll-mac1\0` and the anchor's public key |

| Answer | Octets | |
|---|---|---|
| header | 4 | the same with type 2, or 4 |
| ephemeral key | 32 | in clear |
| payload | 1068 + 16 | encrypted |

A request always has 1184 octets and an answer 1120, so an anchor never sends more than it got and
sizes tell nothing. The payload holds TLVs (type 1 octet, length 2):

| TLV | Type | |
|---|---|---|
| time | 1 | 8 octets, Unix milliseconds. 0 in an answer. |
| AS | 2 | 4 octets |
| flags | 3 | bit 0: `discovery-only`; bit 1, only in an answer: the key asked is the anchor's next one; bit 2: in a request "my tunnel to you works, keep it", in the answer "I still have it"; bit 3: a request with a [join token](#join-tokens) instead of a certificate |
| certificate | 4 | [as above](#certificate) |
| padding | 0 | from here to the end, zeros |

An unknown type below 128 is skipped, one from 128 on is refused. A certificate may have 1043 octets,
about 75 route targets: `mesh cert issue` refuses a larger one, and a router that has one says so in
`show wireguard mesh` instead of asking.

The messages cannot be mistaken for WireGuard's (which begin with 1 to 4), and use another port.

### What the anchor checks

In this order, the cheap checks first:

1. Size, header and code: one hash. Only somebody who knows the anchor's public key gets further.
2. Rate: 2 a second and 20 at once for each address or IPv6 /64, 100 a second and 200 at once for all.
   Addresses of enrolled sites have a total of their own, so a flood does not crowd them out, also
   after a restart. The table of addresses is bounded (4096); beyond it all share one limit.
3. Decryption (two X25519 operations). It proves that the sender has the private key of the static key.
4. The certificate: root, validity, revocation; its key is the static key; a site ID of our family,
   not ours; the AS is the certificate's (if it names one) and not ours.
5. The time is **strictly newer** than that of the site's last request. Its size does not matter, so a site
   whose clock is wrong can enroll. Only a time more than a day past the end of the certificate is refused, or a clock
   far ahead would lock the site out for good. (The day is for restarts: each puts the time of the requests up to ten
   minutes ahead of the clock.)
6. No other site has the same key, and there is room (`enrollment maximum-sites`). When it is full, the
   site gives way that has been gone for longest, if that is over a day.

**Nothing invalid is answered.** The result is only counted (`bgprouter_wg_enroll_requests_total`) and
the last refusal is kept for `show wireguard mesh`. A valid request makes the site a peer of
`wg-ctl`, with its site ID as the only AllowedIP and no endpoint: the site calls, and WireGuard learns
where it is. The answer is sent only after the kernel has the peer and the host route, so the site's first
handshake meets an anchor that knows it. A second request removes the peer first and makes it anew:
the anchor's old WireGuard session is of no use when the site has lost its own. Only when the site says that
its tunnel works (bit 2 of the flags) the peer stays as it is, and the answer says whether the kernel had
one with a handshake younger than 180 seconds. If it had none, the site starts a new handshake at once.

An anchor also has peers in `wg-ctl` for sites that are not enrolled with it: those it knows from other anchors
or from its cache. They are needed. An anchor with overlay VRFs takes its tunnels to a site from them, and after a restart they keep the
tunnels up until the sessions are back. They give no BGP session.

The anchor keeps its sites in `wg-enroll.json` and has them again after a restart. A site is dropped
when its certificate expires or is revoked or the roots change. The time of its last request stays, so that
no recording brings it back.

### What the site does

It asks each anchor until it has an answer and a WireGuard handshake, and again when

- the BGP session with the anchor ends, or none has come up 10 seconds after the tunnel,
- nothing was received through the tunnel for 90 seconds, or
- the last handshake is more than 180 seconds old

and, in the last two cases, no handshake has happened since. **A handshake alone does not prove that the anchor knows
the site**: an anchor that has lost `wg-enroll.json` makes a peer of every site in its site cache, but no BGP
neighbor. So a missing session is a reason to ask although the tunnel is up. Such a request asks to keep the tunnel. When
the answer says that the anchor still had it, something else stops the session (maximum-prefix, damping, a neighbor that is
shut down), and the site asks again only after 10 seconds, then 20, and so on up to 5 minutes, without a new
handshake. A session that lasted 15 seconds starts this over; one that flaps does not. So an anchor that loses its state
while the session has been held down for long is asked after up to 6 minutes. After an answer the site
dials at once.

It also asks while its knowledge of the anchor is hearsay. The time between requests grows from 1 to 30 seconds with 25%
jitter, and a new reason starts the short intervals over at most every 5 seconds. Every request is made
anew. An anchor line with the same key and another address is the same anchor: the addresses are asked in
turn, and the tunnel goes to the one that answered. The answer is accepted only from the address
asked, for one of the last four requests, with an anchor's certificate for the key asked or for its
[successor](#when-an-anchor-rotates-its-key).

A site writes the time of its requests to `wg-enroll.json` ten minutes ahead of their use, so its times rise
over restarts and also when its clock goes back. A file that cannot be written stops enrollment, and
the reason is shown.

### When an anchor rotates its key

The key of the `anchor` line is the first proof. A successor that the root has certified for the same
site ID and the anchor role continues it:

- **The anchor** takes requests sealed with its key in use, with its next key from the announcement on,
  and for 30 days with the key before, while that one is still in the key store. The answer always has the
  certificate of the key **in use**.
- **The site** learns the next key from the anchor's signed advertisement, or the key in use from an
  answer. It uses a key only with a certificate of the root. If the answer names another key than the one
  asked, the certificate must be for the site ID that the anchor had before.
- After a handshake with the new key the site never asks with the old one again (`Left` in
  `wg-enroll.json`, so also after a restart). A thief of the old key can then no longer answer. Before that
  he can only name a key that he does not have.
- An answer sealed with another key than the one it names is hearsay (`Heard`): the AS and the
  `discovery-only` flag in it are used, but the site goes on asking until the holder of the named key answers
  himself. After that, no answer sealed with the old key changes them. The old key is kept until a handshake
  with the new one, so a false answer costs time, not the anchor.
- Revoking the old certificate changes nothing for the new one.
- An operator who writes the new key into the `anchor` line, before or after the switch, keeps the tunnel if
  the site knew the key already. Otherwise the site enrolls again with it.

`show wireguard mesh` says when the line has another key than the one in use. When the keys that an
anchor may have change, the site asks its neighbors for their advertisements again, since one may have been
refused for its key.

### What an attacker can and cannot do

| Attacker | Result |
|---|---|
| Reads everything on the way | Sees that two addresses enroll. The site's key and certificate are encrypted. |
| Does not know the anchor's key | Cannot find out that something listens: no answer, whatever is sent. |
| Knows the anchor's public key | Can make the anchor compute, within the rate limits. No answer without a certificate of the root. |
| Sends a recorded request again | `replayed`; no peer, endpoint or answer changes. |
| Holds a request back and sends it later | It works once if no newer one has arrived: it is the site's own request. The tunnel starts with a new handshake. An endpoint is never taken from enrollment. |
| Sends with a victim's source address | Can use up that address's rate, so that the victim's own requests wait. An existing tunnel does not depend on it. |
| Has a recording from a site that lost its place long ago | An anchor remembers the last request of four times `maximum-sites` sites without a place. When more have gone, the oldest is forgotten, and its recording is accepted once. That gives a peer without an endpoint that cannot complete a handshake and holds a place for up to a day. |
| Has the **old key of an anchor**, before a site has the new one | Can keep the site waiting with false answers while it answers in the anchor's place, and name a wrong AS (if the certificate has none) or `discovery-only` until the anchor answers. At a site's first contact it can name another certified anchor; the site finds the right one when that answers. |
| Has a site's WireGuard key **and** certificate | Is that site, until its serial is revoked. |
| Gets the **anchor's private key** later | Can decrypt recorded requests: which sites enrolled, with which certificates. Not the answers, and not the tunnels, which have keys of their own (forward secrecy). |
| Has the anchor's private key now | Can pretend to be the anchor to its sites, and any site *to that anchor*, as with every protocol in which one key answers (key compromise impersonation). It can still sign neither certificates nor advertisements. |

### Automatic sessions

The anchor makes a passive neighbor for each enrolled site, and the site a dialing one for each
anchor (`anchorWanted`, `BGP.syncDirect`): eBGP between the site IDs, in the unicast family of the site
IDs and in both VPN families, unless one side is `discovery-only`. They accept only what this document
describes, and at most `automatic-sessions maximum-prefix`. The AS is that of the certificate. A configured
neighbor of that address, or a listen range with a `transport overlay` group, takes precedence.

A session is dialed out of `wg-ctl` and only once the tunnel is up. An accepted one is bound to `wg-ctl`,
must have come to our site ID, and be from a member: a site with a peer in `wg-ctl`. When a site loses
that place, its session is closed.

`discovery-only` is in the encrypted answer, so a site knows that its anchors pass on no VPN routes. Without
`direct-peering` it then has none at all, and says so.

### Control plane policing

The enrollment port is in the firewall's accept rules when the router is an anchor. It is not among the
known neighbors that [control plane policing](qos.md#control-plane-policing) accepts first: requests come
from unknown addresses, so a policy may limit them. A site asks again, so a lost request costs seconds.

The same is true of the ports of a [relay](#sites-behind-nat), and there it matters: relayed packets are traffic
to the router itself, so a control plane policy limits them as well. Give UDP 52000 to 52063 a class of its
own, at the rate of `relay rate-limit total` or above.

## What an anchor changes on its host

An anchor needs neither VRFs nor other protocols. With `role anchor` and no overlay VRF it makes only:

| What | When |
|---|---|
| Interface `wg-ctl` (alias `bgprouter:wg-mesh`) | always |
| The site ID as a /32 or /128 on `wg-ctl` | only if no other interface has it |
| A host route per enrolled site: `SITE-ID dev wg-ctl proto 196 metric 196`, table main | always |
| Table `inet bgprouter_wg` | always |
| UDP ports 51819 (enrollment) and 51820 (WireGuard) | always, or as configured |
| UDP ports 52000 to 52063 | only with `relay`, or as configured with `relay port` |
| TCP port 179 | on every address, as with every BGP speaker; a [small anchor](wg-anchor.md#what-it-changes-on-the-server) listens on the site ID only |
| An ip rule at preference 970 and `net.ipv4.udp_l3mdev_accept` | only with `vrf NAME` |
| `keys/`, `wg-mesh-state.json`, `wg-site-cache.json`, `wg-enroll.json`, `wg-paths.json` | beside its configuration |

It installs no default or customer routes and turns no forwarding on for the mesh. A clean stop takes back
all but the files.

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
| next key | 4 | 32-byte key and 4-byte epoch ([rotation](#key-rotation)). |
| signature | 5 | Ed25519, 64 bytes. |
| site ID | 6 | 4 or 16 bytes. |
| endpoint | 7 | See below. Repeated. |
| control port | 8 | UDP listen port of `wg-ctl`. |
| certificate | 9 | The site's certificate. |
| next certificate | 10 | The certificate for the next key. |
| direct peering | 11 | [See below](#direct-peering). |
| relay offer | 12 | An anchor's: flags (1: forwards), rendezvous port (2), first port (2), number of ports (2). [See below](#sites-behind-nat). Another length is kept and ignored. |
| revocation list | 13 | Alone in its container, for the prefix of length 0 ([see above](#revocation-lists)). |
| lists in force | 14 | Root ID and number (8 octets each), repeated. |

An **endpoint record**: flags (static 0x01, dynamic 0x02, NAT 0x04, observed 0x08), local port
(2), address length (0, 4 or 16), address, port (2), and a sequence (8 bytes, Unix
milliseconds, newer wins). Observed records add an observer site ID and that anchor's
signature. Static means configured; dynamic means "the current address of my WAN interface".

A site **behind NAT** (`endpoint advertise ipv4 nat`) sends a record with the NAT flag, address length 0
and port 0, one for each such family. It means "I can call you over this family, and you cannot call me".
Receivers give the site a peer without an endpoint, and WireGuard learns the address from the site's
packets. Two sites that both have only such records need [an anchor's help](#sites-behind-nat).

### Signature

`signature = Ed25519(signKey, "bgprouter-wgmesh-v1\0" || tunnelType || container without the
signature and without observed records)`. The tunnel type is covered so a signature for one
type cannot be replayed under another.

## 5. What a receiver checks

`wgMesh.receive` runs for every unicast route on a mesh session. Any failure rejects the route
silently (it only increments the *rejected advertisements* counter) and removes any earlier
copy from that session, so a bad replacement cannot leave a stale good one behind.

1. The prefix is a single host address that equals the site ID inside the advertisement; the
   address is global unicast, is not ours, and is not an IPv4-mapped IPv6 address.
2. The session runs inside `wg-ctl` and its family is enabled for discovery. A session with a spoke
   may bring only that spoke's own site ID.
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
8. A site ID that belongs to one of our anchors must come with an anchor's certificate and the key of
   the `anchor` line, or one that the anchor has rotated to.
9. Every endpoint is static or dynamic, a global unicast address with a nonzero port, and names the
   control port as the local port; or it is a NAT record without an address. Observed records are refused.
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

**Between anchors** only what came from the site itself is relayed, sites and VPN routes alike, as with
iBGP. Anchors that share sites must therefore all list each other. Otherwise a withdrawn site could run in
circles among them.

## 7. The WireGuard devices

| Device | Created when | Peers | AllowedIPs |
|---|---|---|---|
| `wg-ctl` | The mesh is running | Enrolled sites, the anchors that we enrolled with, and every site with a verified advertisement and a unique key, same IP family as ours | Only that site's host prefix (/32 or /128). |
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

The table follows the configuration: a VRF added later, a changed or removed `tcp adjust-mss`.
In each pass `keepFence` compares the wanted script with the loaded one, and the rules in the
kernel with those it loaded (a netlink dump of this table, no `nft` process), so a table that
somebody deleted or edited comes back within a second. It is replaced in one transaction
(`add`, `delete` and the new table in one script): there is no moment without the rules, and a
script that `nft` refuses leaves the old ones. While a deleted table cannot be loaded, the
tunnels go on and the failure is shown.

The lab checks that a ping between default-VRF site IDs over the mesh fails.

## 8. VPN routes

VPN routes use the same sessions as the sites ([automatic sessions](#automatic-sessions)), between
site IDs and inside `wg-ctl`.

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
2. Open the WireGuard kernel client; load the nft table if it is not as it should be.
3. `exchange`: accept advertisements, send ours and the anchor's relays. Take the enrolled sites
   and anchors from the enrollment engine, and set up their sessions.
4. `plans`: compute desired devices and peers from the verified and the enrolled sites.
5. For each device, `wg-ctl` last: create it, set link state, MTU and master, assign the tunnel address, choose
   an endpoint for each peer, install host routes, watch BFD, and configure the kernel with the
   **difference** only.
6. Publish the new view. Sessions to sites that are no longer reachable are closed, and VPN
   routes are re-evaluated.

### When something fails

A failure concerns the device, the peer or the file it happens to. The others keep forwarding,
and the next pass tries again. It is shown in `show wireguard mesh paths` and
`/api/wgmesh/paths` (`Problems`, and `Problem` at the peer), and logged once, not in each pass:
`wireguard mesh: a part does not work, the rest goes on`. After a minute without the failure
the log says `a part works again`, and only then is the same failure news again.

| What fails | What happens |
|---|---|
| Our certificate has expired or is revoked, its root is gone, the identity key is gone, the mesh is no longer configured | The mesh goes **idle**: its devices, routes and the nft table are removed. The reason is `Problem`. What the kernel does not remove is tried again in each pass; the nft table goes last. |
| The devices or the nft table cannot be opened, at the start | Idle until it works. There is nothing to keep yet. |
| A state file cannot be read at the start | It is put aside as `FILE.damaged`, with a warning, and the mesh starts [without it](#10-persistent-state). Not so `wg-issuer.json`: it stays, and no join token is taken. |
| A new advertisement cannot be made (WAN address gone, signing key or certificate file unreadable, a route target that the certificate does not allow) | The last one stays in force, and with it the tunnels, as long as its certificate is valid. |
| `wg-mesh-state.json` cannot be written | The same: a sequence number that is not on the disk is not sent to anybody. |
| `wg-site-cache.json` or `wg-paths.json` cannot be written | Only the file is old. |
| The next key of a [rotation](#key-rotation) is refused | The current key goes on alone, and the site does not switch. The delay counts from the announcement that could be made. |
| A device cannot be read | What worked at the last look goes on while BFD, or a handshake under 180 seconds old, vouches for it. Peers that are no longer in the plan are removed unseen. |
| A device cannot be made, or somebody else has one of that name | Only its VRF (or, for `wg-ctl`, the control sessions) is without a tunnel. |
| A device cannot be put into its VRF | Its peers lose their AllowedIPs: customer packets would otherwise be looked up in another table. |
| The kernel refuses a change | The settings and each peer are sent alone; only those refused are affected. |
| The kernel refuses to take a peer away | After three passes the device is made again without that peer. A site that has lost its right may not stay because a kernel call fails. |
| Two sites claim one prefix | The one the kernel has it for keeps it, else the lowest site ID. |
| The nft table cannot be loaded again | The tunnels go on, with the old rules if they are still there. |
| A host route | On `wg-ctl` that site has no control session; in a VRF BFD decides. |

Two rules hold in each case. A site whose certificate has expired or is revoked loses its
AllowedIPs: removals are sent first and by themselves (`wgWorker.configure`), so nothing else
holds them up. And a route is in the FIB only while the kernel has its AllowedIP: before a
change takes AllowedIPs away, `MainRIB.wgKeep` takes back their routes, and afterwards
`MainRIB.wgReady` gets only what the kernel says it has.

### Keeping routes and AllowedIPs consistent

A VPN route is only given to the FIB once WireGuard has accepted the prefix for the correct
peer. `MainRIB.wgReady` records, per VRF, which prefix belongs to which peer on which device
generation; `syncFIB` programs a `wireguard` route only if the route's peer matches and the
device index is current. If the device is recreated, the index changes and routes are held back
until the kernel has accepted the AllowedIPs again. A prefix never
belongs to two peers (see [above](#when-something-fails)).

### Reconfiguration is a diff

`wgPlan.diff` compares the plan with the kernel and sends only changes: a changed private key,
listen port, endpoint, keepalive or AllowedIPs, and removed peers. A pass with nothing to change
sends nothing, so a handshake is not restarted and counters are not reset. Large peer lists are
split across several netlink messages.

## 10. Persistent state

`wg-mesh-state.json` beside the key directory holds **only public values**: our own
`(epoch, sequence, key)` and the highest version seen for every site. It is written atomically
(temp file, fsync, rename) before an advertisement is published. If that fails, the last
advertisement stays in force.

- If our public key changes, the epoch increases.
- If the advertisement changes, the sequence becomes `max(previous + 1, now in ms)`, so a
  clock that has gone backwards after a restart cannot produce a lower number.
- It has the number of the newest [revocation list](#revocation-lists) of each root, too. The lists are in the key store.
- On restart the highest versions are reloaded, so a replayed old advertisement is still
  rejected. At most 16384 are kept; those of sites that are not here and were silent longest go first.
- Without the file (a new site, a damaged file) the first epoch is the time in seconds. So a site that was
  installed again, with the same site ID and a new key, is newer than what the others remember of it. The highest
  versions of the others come back from the site cache.

All files of the mesh are written atomically, readable for root only, and hold nothing secret. What is read is
checked as if it came from the network, a file larger than 64 MB is not read, and a damaged one is renamed to
`FILE.damaged` and logged.

| File | Holds | Written | Lost |
|---|---|---|---|
| `wg-mesh-state.json` | Our version, the highest of every site, a key rotation in progress, the identity before | before an advertisement is published | A rotation begins again with its delay. |
| `wg-site-cache.json` | [The sites](#the-site-cache) | when a site changes, else every 5 minutes | Sites are unknown until an anchor sends them. |
| `wg-enroll.json` | The anchors' identities and our last request; on an anchor the enrolled sites | [with the enrollment](#enrollment) | Everybody enrolls again, which takes a second or two. |
| `wg-paths.json` | Where each tunnel worked last | 10 seconds after a change, at most once a minute, else every 5 minutes, and at a clean stop | Sites are not called, they have to call. |

### Where the tunnels worked

`wg-paths.json` ([wgmesh_resume.go](../wgmesh_resume.go)) has for each device and site the site's public key, the endpoint that the
kernel had while the tunnel worked, and when that was. An entry is used only for a peer that is in the plan
anyway, with the same key, and for an hour. So it can bring nobody back: who is revoked, expired or not enrolled has no peer.

- A peer whose address nobody tells us (an enrolled site at its anchor, a site behind NAT at one with a public address) gets
  the endpoint when the kernel has none. With it, WireGuard calls at once.
- [The choice of a path](#11-choosing-a-path) begins with the endpoint that worked, if the site still advertises it, instead of the
  preferred one. If nothing answers there, the preferred one follows after 10 seconds.

Paths over a relay and punched holes are not stored: the port belongs to a registration at the anchor that is made again in any
case, and a hole is punched again beside the traffic over the relay.

Beside it, on an anchor with an issuer, is `wg-issuer.json`, the [record of used tokens](#join-tokens). The key store has the
renewed certificate (`NAME.renewed`) and the revocation lists (`mesh-crl-ROOT`).

### The site cache

`wg-site-cache.json` (same directory) holds the raw attribute, the sender and the last time a
session with an anchor vouched for each verified site. Everything in it is public, and none of it is
trusted: on load every entry goes through `verifyAdvert`, the same function a live
advertisement passes (certificate chain, validity, revocation list, signature, origin ASN,
configured anchor key, endpoints, and the newest-version rule against the stored highest
versions). A modified or expired entry is dropped. The file is rewritten atomically when the set
of sites changes, and at most every five minutes to refresh last-seen times.

`wgMesh.mergeCache` runs at the end of every `exchange`, under the BGP lock:

- While a session with an anchor has been up for 20 seconds (`wgCacheSettle`, the time an anchor needs to
  send its table), the sessions are the truth. A site no session advertises is dropped at once, so
  a withdrawal still works.
- When no such session exists, each cached site is served as `stale` until its certificate
  expires, it is revoked, a newer version than the cached one has been seen, or `site-cache hold`
  (default 24 h) has passed since a session last vouched for it.
- A stale site is one change of the view, not one at every pass: the entry stays the same object until something in
  it changes. `publish` compares by that, and each change makes every overlay session send its VPN routes and ask for a refresh.
- A fresh advertisement replaces the stale entry. Anchors do not relay stale sites.

A route never outlives its BGP session: `sessionDown` withdraws every VPN route the session taught,
overlay sessions included (there is no stale retention for them). `publish` also removes any path whose
sender's site has left the view, so an expired or revoked certificate still ends the route. What the
cache buys is the sites, so that direct sessions can be dialed and kept without an anchor. `keepSites`
(run each tick after the merge) drops a stale site that has no established direct session once
`stale-sites drop-after` seconds (default 60) have passed since an anchor last vouched for it, since the
process started, or since its last direct session ended (`wgMesh.direct`), whichever is latest. So a
session that breaks for a moment has that time to come back, however long the anchors have been away.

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
names an AS other than ours. A site that is enrolled here, or an anchor of ours, has a session already. The first `max-sessions` by site ID win. Each gets a neighbor with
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
session is not established is dropped `stale-sites drop-after` seconds (default 60) after the session ended, and then no session
is started to it from the cache. Expiry, revocation and the end of the cache hold remove the site, and
`syncDirect` then removes its session.

## Sites behind NAT

How to use it is in [the operator guide](wg-mesh.md#two-sites-behind-nat). The messages are in
[wgmesh_nat_msg.go](../wgmesh_nat_msg.go), the anchor's engine in [wgmesh_relay.go](../wgmesh_relay.go), a
site's in [wgmesh_punch.go](../wgmesh_punch.go), the sockets in [wgmesh_nat_run.go](../wgmesh_nat_run.go) and
[wgmesh_nat_linux.go](../wgmesh_nat_linux.go). [In the mesh](#in-the-mesh) says how the worker uses them.

Two sites that are both behind NAT cannot call each other: neither has an address that the other
could send to first. An **anchor**, which has a public address, helps them twice. Its **relay**
passes their WireGuard packets on, still encrypted. Then it tells each the public address and
port of the other, and they **punch holes**: both send to each other at the same time, so each
NAT takes what arrives for an answer. When that works, the relay is no longer used.

A path that needs no help is always better, and is used without any of this: IPv6 at both sites,
or a public address at one of them. Two sites that advertise IPv6 addresses behind firewalls that let only
answers in are such a case: the advertisements say where to send, the firewalls change no port, and both
kernels repeat their handshakes every 5 seconds, so they open the firewalls for each other. `natPass` does not touch
a pair that has any endpoint (`choices`), so a pair whose IPv6 path is blocked gets no relay, unless both sites
say `endpoint advertise ipv6 nat`. Then its firewalls are punched like NATs.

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
path, 16 the direct path works for me in both directions, 32 I never punch: tell nobody my address. Refused: 1 not allowed, 2 a limit of pairs,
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
after 15 seconds or more. Four probes 0.4 seconds apart without an answer end it: 12 seconds at most
without traffic, about 3.5 with it (sending without hearing anything for 1.5 seconds starts the probes),
and at once when BFD reports it. BFD on one device also starts the probes of the other devices toward
that site. WireGuard packets that arrive on the path count as answers. Then the endpoint goes to the
relay, the anchor opens the pair again and tells the other site. The next attempt is a minute later, then
two, up to an hour, with 10% jitter; after a direct path that lived for 10 minutes it is 5 seconds. A new
public address starts from the beginning. If no anchor answers either, both sites go on probing the last
direct address every 2 seconds.

**The path or the site?** When a direct path ends, nobody knows yet whether the other site is there. The
site asks for no attempt until it has heard the other one over the relay, which its WireGuard counters
show. So a dead site costs one log line and no attempts. The relay forgets it after 65 seconds, and the
path is then `down`, `the other site has not registered at the anchor`.

**Several anchors.** A site registers at all of them. Sorted by site ID, the first anchor that is usable
coordinates the attempts and carries the traffic, and both sites come to the same one because an anchor is
usable for both or for none (a Status says whether both ends are registered). The one in use stays in use
while it works, also when it was only the first to have both sites and one with a lower ID comes later. When its answers stop, 3 seconds of silence under traffic (or BFD) make the site ask it
every 0.4 seconds, and after four unanswered questions it takes the next. If the two sites do not notice at the
same time, WireGuard's own roaming shows the first one's new relay to the other, which follows. On a direct
path the registrations go on in the background, and the loss of an anchor changes nothing.

**Keys.** A new WireGuard key of either site or of the anchor changes the keys of the messages, not the
mappings of the NATs. The pair keeps its state and its path. For 30 seconds after the change unanswered
probes and registrations do not count, because the other end may not have learned the key yet.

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
wireguard mesh: hole punching failed, staying on the relay site=... device=... reason="our NAT gives another port per destination" attempt=1 next-try=1m2s
wireguard mesh: direct path lost, back on the relay site=... device=... endpoint=... reason="no answer on the direct path" lasted=2h0m0s relay=... next-try=5s
wireguard mesh: relay does not answer, using another one site=... device=... relay=... anchor=... before=10.255.0.101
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
| A certified site that is hostile | Use the relay up to its limits, but only toward devices whose site has asked for the pair too. Make a peer probe its public address. Learn the public addresses of peers; private ones only from behind the same NAT. | Name a victim's address as its own (it must answer from there). Reach a site that has not asked for it: which VRFs have a route target in common only the sites know, and WireGuard decides in the end. Take another site's registration. Get more octets out than it sends in. |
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
three runs, no limits set: 57000 to 63000 packets a second of 96 octets, 43000 to 67000 of 1452 octets
(500 to 780 Mbit/s), and 230 to 260 Mbit/s for one TCP connection through WireGuard and the relay.
A small server with one CPU was not measured; expect less, and note that the traffic crosses its line
twice.

A forwarder in the kernel would not need another design: the table maps (relay port, source address,
source port) to (new source port, new destination), which is a stateless rewrite. In nftables that is
two maps with concatenated keys, `dnat` and `snat`, plus conntrack's cost and its flowtable; the
counters and limits would be sets with `limit`. In tc eBPF, with the assembler of
[bpf_asm.go](../bpf_asm.go), it is one hash lookup, a rewrite with checksum update and
`bpf_redirect_neigh`; the messages above would go on to the daemon. The daemon fills the map in both
cases, and the token buckets need a map with a spin lock or per-CPU shares.

### In the mesh

[wgmesh_nat_mesh.go](../wgmesh_nat_mesh.go) connects the engines with the worker, and
[wgmesh_relay_conf.go](../wgmesh_relay_conf.go) has the anchor's configuration and unit.

- **Which peers.** `natPass` gives the engine each planned peer for which path selection finds no pair of
  endpoints and that did not enroll with us: exactly those that both advertise NAT. `wg-ctl` between two sites
  is one only if both offer direct peering, because nothing else uses it. An anchor that is also a site has a
  public address and never needs help.
- **Which anchors.** Those that this site is enrolled with and whose signed advertisement has the relay
  offer (TLV 12). It is left out when a port of the range is used by something else in the anchor's
  configuration, by the enrollment or by a VRF device; the anchor says so in its log and in `show wireguard mesh`.
  When the anchor's BGP session ends, its last offer counts on: a relay works without the session, and whether it
  does is for the registrations to tell. The offer ends when the anchor advertises none, or is no longer enrolled
  with. A relayed pair then takes another anchor's relay in the same moment.
- **Endpoints.** For these peers the engine is asked instead of [path selection](#11-choosing-a-path). While a
  path is changing the worker runs every 200 ms, because WireGuard can move an endpoint by itself then.
- **BFD.** A session that was up over the path and goes down is reported to the engine once.
- **The socket** is opened by a goroutine of its own, in the underlay VRF, and only while there is such a pair.
  When it cannot be opened, `show wireguard mesh paths` has a `Problem:` line.
- **The anchor's list.** `relayPass` hands the relay the enrolled sites whose certificates are valid now, on
  every pass, with the devices they advertise. A site keeps its devices while its session is down, as the tunnels
  go on, too. `wg-ctl` devices can be paired with each other, and those of VRFs with each other. The relay does
  not check route targets: an advertisement says what a site exports, not what it imports.
- **The unit** `wireguard-relay` comes after the mesh. It needs no VRF and no service of a router. Its sockets are
  opened again only when the ports, the VRF or the addresses change; limits and sites are changed in place.
- **VPP.** The mesh's devices, the raw socket and the relay are the kernel's with `dataplane vpp`, too. VPP
  hands the UDP packets for the router's own addresses to it.

### NAT lab

`bash lab/wgmesh/nat.sh [CASE...]` builds sites, NATs, an anchor and an Internet out of network
namespaces, with nftables and the kernel's WireGuard, two devices per site. A probe first checks that
each NAT maps and filters as its name says (RFC 4787). Every site is a NAT router itself, with
conntrack, masquerading and an input chain that drops. The engines run in a test program here, which makes
all kinds of NATs cheap to try. `bash lab/wgmesh/relay.sh` runs bgprouter itself with nothing but its
configuration, and measures how long traffic stands still at each change
([results](operations.md#wireguard-mesh-lab)).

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

- Change from the relay to the direct path: 1 of about 5000 pings lost in each of two runs, at 100 a second.
- A flood of 120000 packets a second that look like the messages, sent to a site by a stranger: the
  direct path stays, the daemon uses less than 1% of a CPU, and 5 and 31 of 400 pings were lost in two runs.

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
   changes nothing on the wire. The kernel keeps quiet after a change of its key until it has a packet to
   send, and what the others send to the old key is lost. So the site sends a keepalive to every peer
   of every device at once, and every 5 seconds for 30 seconds to those that do not answer (`callAll`).
4. **Follow.** A receiver does not wait for the new advertisement: when the spare peer
   completes a handshake more recently than the current peer (`wgPlan.switched`), it records
   that in `wgMesh.cut`, and the next plan moves the AllowedIPs to the new key. Each device goes by its
   own handshakes (`tunnelKeys`): the devices of a site change one after the other, and one that
   took the new key because another works with it would have no tunnel until its own handshake. In `wg-ctl` that
   would end the BGP session. Only the site can complete that handshake, because the key is named in the
   root-signed next certificate. This works from the site cache with every anchor gone, and
   direct BGP sessions inside `wg-ctl` ride through it. When the advertisement for the new key
   arrives, the record is dropped. It can arrive before `wg-ctl` has a handshake with the new key: then the
   control tunnel counts as up for 30 seconds more (`wgRekey`), so its session stays. One that is dead is
   noticed after that, and without a new advertisement when the last handshake is 180 seconds old. A restart before then repeats the detection, since the
   cached advertisement still carries the next key.

Until the new advertisement arrives, the old key stays as the spare peer, without AllowedIPs. A site that
has switched and is then restored from an older backup comes back with it, and the others follow its
handshake in the same way. A tunnel changes the key at most every 10 seconds (`wgFlip`), so two
that hold the two keys cannot keep the others busy. Once an advertisement for the new key was seen, the old one is refused as older. So
while no anchor can be reached, the old key can still take the tunnels back: against a stolen key only the
revocation of its certificate helps.

Removing the next key before the switch cancels the rotation. A next key that cannot be loaded, or whose certificate is refused, is
never announced; the site goes on with its current key and does not switch. Anchors rotate the same
way, and [sites follow it](#when-an-anchor-rotates-its-key).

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
| `bgprouter_wg_enroll_requests_total{result}` | requests that reached this anchor ([results](operations.md#wireguard-mesh)) |
| `bgprouter_wg_enrolled_sites` | sites enrolled with this anchor |
| `bgprouter_wg_anchor_enrolled{anchor}` | 1 while this router is enrolled with the anchor and has a tunnel |
| `bgprouter_wg_nat_path{device,site,path}` | 1 for the path in use to a site that is behind NAT as this one is: `relay`, `punched` or `down` |
| `bgprouter_wg_punch_total{result}` | hole punching: `attempts`, `successes`, `failures`, and direct paths `lost` again |
| `bgprouter_wg_relay_pairs{state}` | an anchor's relay: pairs `waiting` for one site, `relaying`, or `direct` |
| `bgprouter_wg_relay_packets_total`, `bgprouter_wg_relay_bytes_total` | what the relay has forwarded |
| `bgprouter_wg_relay_messages_total{result}` | messages to the relay and packets that it did not forward, such as `rate limit` or `unknown source` |
| `bgprouter_wg_cert_expiry_seconds{site,self}` | seconds until each certificate, ours included, expires |
| `bgprouter_wg_revocation_list{root}` | number of the revocation list in force |
| `bgprouter_wg_issuer_expiry_seconds` | on an anchor with an issuer: seconds until its certificate expires |

The worker also logs `certificate expires soon` at WARN when our own or a known site's
certificate has under seven days left, repeated once a day for each. One that an issuer can still prolong gets the warning when a
sixth of its time is left, at most five days: it should have been renewed long before.

## Shared-secret mode

`shared-secret key NAME` (`wgmesh_shared.go`) is the less secure alternative to an offline root. The key
store key NAME is an ed25519 key whose seed is the secret, imported identically on every site and anchor.
`sharedRoot` derives the mesh root key as an ed25519 key from SHA-256 of a domain string and that seed, so
every holder derives the same root and `trustFor` trusts it (alongside any configured roots).
`sharedMesh` runs at the top of `prepareMesh`: it creates this site's signing key `mesh-auto-sign` once,
issues `mesh-auto-cert` for the identity key (and `mesh-auto-next-cert` for the next one) with the site ID,
role, `bgp.asn` and the VRFs' export route targets, and returns a copy of the configuration pointing at
those names with the derived root in `TrustRoots`. Certificates last 30 days and are reissued when fewer
than 10 remain or when any field changes. The new one replaces the file in one step; if it cannot be
written, the old one is used until it expires. Because the rest of the mesh only sees ordinary certificates
signed by a root, nothing downstream (verification, the cache, direct peering, rotation) is aware of the
mode. The serial is a hash of the site ID so it can be revoked by name. The security cost: any holder of the
secret can issue a certificate for any site, role, ASN or route target.

## 11. Choosing a path

For each peer the planner lists endpoints both sides can use, in the configured preference
(`path preference`, default IPv6 direct, then IPv4 direct). A device other than `wg-ctl` uses
the port from the VRF entry. `wgChoice.selectPath` ([wgmesh_path.go](../wgmesh_path.go)) is the
state machine, one per peer and device. It has no I/O and gets the time as an argument.

WireGuard has one endpoint per peer and replaces it by the source of each packet it can decrypt.
So the two ends must agree in the end, and each follows the other.

**What a working path is.** With BFD in the tunnel: BFD is up. Without BFD: the last handshake
is under 180 seconds old and the peer uses the chosen endpoint. A path is *stable* after it has
worked for ten seconds.

**Leaving a path.**

- BFD goes down on a stable path: change to the other endpoint in the same pass.
- A path that never worked, or not for ten seconds yet, is left after ten seconds. When the
  other one does not work either, the stay doubles up to one minute, so the choice does not flap
  while the site is unreachable. The first stable path resets it.
- The other end sends over the other path, and ours does not work: follow it.

**Tunnels without BFD** (`wg-ctl` always, a VRF with `no bfd`) would notice a dead path only when
the handshake expires. They use what BFD learned in the other tunnels of the same site
(`wgVouched`): when the set of addresses over which BFD is up *changes* and the current address is
not in it, they change too. Only the change counts, because `wg-ctl` is the first to go back. BFD
inside `wg-ctl` would be a second session per site for the same underlay path, and would make its
probes visible as outages.

**Going back to the preferred path.** A probe is due every `probe-interval` (default 60 s) with
20% jitter, doubling up to `max` (default 3600 s) after each failed probe that left a working path,
or fixed with `fixed`.

1. `wg-ctl` probes first, because it carries no customer packets. It sends a keepalive over the
   preferred path in each pass (the worker sets the interval to 0 and back, which makes the kernel
   send one). The other end sees it, moves, and answers the same way. Within three seconds that
   must bring a handshake or received bytes over that path.
2. A VRF tunnel does not probe while `wg-ctl` is not on the preferred path: an attempt that is
   known to fail would only cost packets.
3. Then the VRF tunnel probes. With BFD, the probe succeeds only when BFD is still up at its end,
   after at least four seconds (detection time plus three seconds). When BFD goes down before that,
   the tunnel is back on the old path at once, and its routes stay while BFD comes up again there.
   Without BFD it takes two seconds, and a handshake or received bytes.

`show wireguard mesh paths` shows the current endpoint, state, next probe, backoff and result.
The log has `wireguard mesh: path changed` with the reason.

### Failure detection

Besides the WireGuard handshake age, **BFD** (on by default; `no bfd` under `wireguard-overlay`
disables it) runs between
the two tunnel addresses of each VRF. When BFD goes down the peer changes to its other endpoint, if
the sites have one, and the routes it owns are withdrawn from that VRF until BFD is up again; other
VRFs between the same two sites keep working, because each VRF has its own device and BFD session.
With the default timers that takes about a second to notice and one to three seconds to come up on
the other path. BFD needs `net.ipv4.udp_l3mdev_accept=1`.

What is not detected faster than by the handshake: a mesh where every VRF has `no bfd`, and a
firewall that blocks only the port of `wg-ctl`.

## 12. Restart behaviour

On a clean shutdown the worker deletes its devices and nft table. After a crash, devices
tagged `bgprouter:wg-mesh` may remain. For the first 120 seconds after start the worker
inherits an existing peer's handshake **without** its AllowedIPs: the peer exists, but no
traffic is authorised until the signed advertisement for that site is seen again. After that, any
peer without a verified advertisement is removed.

BGP starts before the mesh, and a neighbor may send its advertisements in between. They are
dropped, so the mesh asks every mesh neighbor for them again when it starts
(`BGP.attachMesh`), and also when the trusted roots, the revoked serials or the shared secret
change. It uses route refresh; a neighbor without it gets a new session.

What a restarted router knows is in [the files of the mesh](#10-persistent-state). The rest it learns again: BGP
sessions and VPN routes, registrations at relays, punched holes, handshakes. Two things would make that slow, and are
avoided:

- **Nobody calls.** A site whose address an anchor does not know has to call it, and the site's kernel notices only after 15 seconds
  of silence that the anchor lost the tunnel. So a router calls by itself
  [where the tunnel worked last](#where-the-tunnels-worked).
- **The survivor holds a dead BGP session.** After a power loss nobody has closed it, and it is in the way of the new one until the hold time
  ends. A new handshake in `wg-ctl` is the sign: the worker then sends a keepalive on the old session, which the
  restarted router answers with a reset, or, when there is no session, connects at once and not at its next retry
  (`heardAgain`). The same sign ends a connection that has not become a session: a site calls again as soon as the anchor
  says that it stops, the anchor's kernel may still take the call, and then nobody answers it and nobody ends it (TCP
  noticed after 15 seconds; seen in some restarts in the lab). It also asks the anchor's relay whether the registration still holds.

Seconds from the start of the router's process until traffic passes in both directions and every session is up again
(`TestWGMeshRestartOutage*`: whole routers and real BGP sessions over a simulated WireGuard that keeps the kernel's
timers; the time a real router takes to boot comes on top):

| Restarted | How it ended | Before | Now |
|---|---|---|---|
| Anchor | clean stop | 12 to 16 | below 1 |
| Anchor | process crash | below 1 | below 1 |
| Anchor | power loss | 5 to 25 | 2 |
| Site | clean stop | 1 to 2 | 1 to 2 |
| Site | process crash | 0 to 1 | 0 to 1 |
| Site | power loss | 6 to 27 | 1 to 3 |
| Anchor with the relay of two sites behind NAT | clean stop | 5 to 14 | below 1 |
| Site behind NAT | clean stop | 0 to 3 | 0 to 3, over the relay; a hole is punched again within 20 |

- While the only anchor is down, the VPN routes learned from it are gone with its session. A second anchor or
  `direct-peering` keeps them ([Losing every anchor](wg-mesh.md#losing-every-anchor)).
- A router that loses its power in the first 10 seconds after a tunnel has come up does not remember it yet, and takes as long as
  before.
- After a crash the tunnels are there, but the customers' AllowedIPs only return with the routes: BGP of the mesh
  has no graceful restart.
- [`reload live`](live-upgrade.md) does not hand over the mesh's sessions: its neighbors exist only after the worker's first pass,
  and its routes are admitted only with the advertisements that this pass has checked. The mesh starts as after a crash.

## 13. Security properties

| Threat | Defence |
|---|---|
| A compromised anchor injects a peer | Advertisements must carry a root-signed certificate and a signature by the certified key; anchors only relay. |
| A site claims another site's address or ASN | The certificate binds site ID, ASN, WireGuard key and signing key. |
| A site claims a VRF it may not serve | Route targets are checked against the certificate. |
| Replay of an old advertisement | Per-site `(epoch, sequence)` ordering, persisted across restarts. |
| Stolen WireGuard key | Revoke the certificate serial; certificates expire. |
| Stolen issuer key, or an anchor with one | It prolongs what the root approved, until `renew until`, and nothing else ([issuers](#issuers)). Revoking its serial ends that. |
| Stolen join token | One use, a day, one site ID with fixed rights. If the thief was first, the site's own `join` fails: revoke the serial. |
| An old revocation list, or one held back | Older numbers are never taken. One that is held back is not noticed by that router; the number in `show wireguard mesh sites` shows it to the others. |
| Reading or changing BGP on the way | No BGP of the mesh leaves WireGuard. A neighbor that would is never dialed nor accepted. |
| Forged, recorded or flooding enrollments | [See above](#what-an-attacker-can-and-cannot-do): no answer, no change, bounded work. |
| A spoke speaks for other sites | From a spoke only its own site ID and its own VPN routes are taken. |
| Customer traffic escapes through the default VRF | nft drops forwarding on `wg-ctl`; the device is not in any VRF routing table. |
| Hostile traffic to the control plane | `wg-ctl` allows only BGP and BFD to the local site ID. |
| Overlapping customer space between VRFs or sites | Per-VRF devices and RDs; AllowedIPs owned per VRF and peer. |
| Daemon deletes or edits someone else's interface | Only the owner alias is touched, pinned by interface index. |
| Resource exhaustion by discovery | `maximum-prefix` on the sessions, `enrollment maximum-sites`; only host routes with a valid certificate are kept. |

Not covered: a compromised root key, a compromised site's own keys (revoke it), denial of
service on the UDP ports, and traffic analysis. TCP-AO on the BGP sessions is not implemented;
the BGP sessions already run inside WireGuard.

## 14. Compatibility with other BGP implementations

Discovery runs inside `wg-ctl` and starts with an enrollment, so every router of the mesh, anchor or
site, must be bgprouter. Outside of the mesh nothing of it is visible: site routes go only to mesh
sessions, never to ordinary neighbors, and customer routes leave a VRF like any others.

The attribute is standard (RFC 9012); not standard are the tunnel type code 0xFF57 and the container.
Another router that gets it anyway, because an operator passes such routes on, should still not reset its
session. FRR 10.2.1 needed these rules, which the encoder keeps:

| FRR behaviour | What we do |
|---|---|
| FRR's parser keeps reading sub-TLVs to the end of the *packet*, not the attribute. Anything after attribute 23 (such as the legacy NLRI field) is read as more sub-TLVs, and the route is withdrawn as malformed. | The attribute is always the last thing in the UPDATE, after MP_REACH_NLRI, and discovery routes always use MP_REACH_NLRI, even for IPv4. |
| FRR refuses an IPv4 unicast update with no NEXT_HOP attribute, even inside MP_REACH_NLRI, and resets the session ("missing well-known attribute"). | An IPv4 unicast MP update also carries NEXT_HOP, which RFC 4760 section 3 says a receiver ignores. |

FRR drops the attribute when it passes a unicast route on. The next hop of a discovery route is the
sender's address on the session, its site ID; receivers do not use it, and a route server leaves the
originator's.

## 15. Where the tests are

| Area | Tests |
|---|---|
| Attribute framing | `TestTunnelEncap*`, `FuzzTunnelEncap` |
| Advertisement wire format and signatures | `TestWGAdvert*`, `FuzzWGContainer` |
| Certificates | `TestMeshCert*`, `TestMeshAcceptSite`, `TestMeshAnchorCannotForge`, `FuzzMeshCert` |
| Issuers: renewal to the end of the approval, everything beyond the root's approval refused, each octet protected | `TestIssuer*` |
| Renewal and joining: lossy network, replays, silence, floods, full disk | `TestCertRenewalOverTheNetwork`, `TestCertRequestsRefusedInSilence`, `TestJoinOverTheNetwork`, `TestSiteCertificateChoice`, `TestTokenBook`, `TestJoinRequestChecks` |
| Tokens and commands | `TestJoinToken*`, `TestMeshJoinCommand`, `TestAnchorInitIssuer` |
| Revocation lists | `TestMeshCRL*` |
| The same in whole routers: no session or tunnel notices a renewal, a list reaches all and never goes back, a site joins | `TestWGMeshRenews*`, `TestWGMeshRevocationList`, `TestWGMeshJoin`, `TestWGMeshSharedSecretReissues`; with kernels `CERTS=1 bash lab/wgmesh/verify.sh` |
| Key store | `TestKeyStore*` |
| Config, grammar, round trips | `TestWGMeshConfig*`, `TestWGMeshInactive`, `TestWGMeshGrammarErrors` |
| Receive rules, version ordering, restart | `TestWGDiscovery*`, `TestWGSequenceRestart`, `TestWGVPNResolution` |
| Path choice: the worker's reaction to BFD; two ends in simulated time with a model of WireGuard and BFD | `TestWGFailover*`, `TestWGPathSim*` |
| nftables table follows, its mark | `TestWGFenceFollows`, `TestWGRulesMark`, `TestWGKernelFence` (root, nft) |
| Planning, probing, fence, grace | `TestWGPlanPeerDiff`, `TestWGPathProbe`, `TestWGPathSelection`, `TestWGControlFence`, `TestWGStartupGrace`, `TestWGAllowedBeforeFIB` |
| Failures: each operation that can fail, with and without a revocation at the same time | `TestWGFailure*`, `TestWGIdleForSecurity`, `TestWGOwnerConflict`, `TestWGRevokeRefused`, `TestWGNextKeyRefused`, `TestWGSequenceNotStored`, `TestWGRemovedOverlay` |
| Netlink codec | `TestWGMsg*` |
| Enrollment: Noise test vector, replays, lost packets, restarts, clocks, floods, rotation | `TestEnroll*`, in simulated time |
| Whole routers that enroll, over real BGP sessions and a simulated WireGuard | `TestWGMesh*` in `wgmesh_world_test.go` |
| Configurations from before enrollment | `TestWGOld*`, `testdata/config-compat/v0.5.0-wg-mesh-*` |
| The command `test wireguard mesh`: each fault that it must name, in whole routers; what it asks the kernel is made up. Certificates, issuers, tokens and lists are in `wgmesh_doctor_cert_test.go` | `TestWGMeshDoctor*`, `TestWGMeshRefusalsBounded` |
| Revocation lists and damaged files; an idle site shows no session | `TestWGMeshListSurvivesDamage`, `TestWGMeshIdleShowsNoSession` |
| Two sites with a session of their own lose no route when the anchor stops | `TestWGMeshAnchorStopsNoGap` |
| What a restart costs and keeps: stop, crash and power loss of anchor and site, with limits (`LAB_FULL=1`: every combination); damaged files | `TestWGMeshRestart*`, `TestWGPathsLoad`, `TestWGPathsWrites`, `TestWGPathResumes`, `TestWGHeardAgain`, `TestWGMeshDamagedFiles` |
| Site cache, routes dying with their session | `TestWGSiteCache*`, `TestWGVPNRoutesDieWithSession` |
| Direct peering (TLV, capability, ASN from the certificate, stale rule, teardown, best path) | `TestWGDirect*`, `TestWGAdvert*` |
| Key rotation | `TestWGRotation*`; switches that one device sees before the others, several sites at once, a site that goes back, a dead control tunnel, tunnels without traffic: `TestWGMeshSiteSwitchesKey`, `TestWGMeshSiteReturnsToOldKey`, `TestWGSwitch*` |
| Metrics, sites listing, expiry warning | `TestWGMetrics*`, `TestShowWGSites`, `TestWGCertificateExpiryWarning`, `TestRejectCategory` |
| Shared-secret certificates, `mesh key import` | `TestWGSharedSecret*`, `TestWGMeshToolKeyImport` |
| Real kernel (needs root) | `TestWGKernel`, `TestWGKernelHandshake` |
| Whole mesh, three or four routers | `lab/wgmesh/verify.sh` (generated by `TestWGMeshLabConfigs`; hostile host and capture: `TestWGLabTool`, whose judgement `TestWGLabCapture` checks); the scenarios and switches are in [wg-mesh.md](wg-mesh.md#try-the-lab-first) |
| Sites behind NAT: messages, relay, punching through simulated NATs | `TestWGRelay*`, `TestWGPunch*`, `BenchmarkWGRelay`; with real NATs `lab/wgmesh/nat.sh` |
| The same in whole routers behind simulated NATs; configuration, offer, firewall, metrics | `TestWGMeshNAT*`, `TestWGMeshRelay*`; with kernels `lab/wgmesh/relay.sh` |
| VM image | `lab/wgmesh/vm-boot.sh` |

The root-only kernel tests run in `docker run --privileged golang:1.24 go test -run 'WGKernel'
.`. They skip without root or without WireGuard.
