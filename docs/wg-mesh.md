# Running a WireGuard mesh

This is the operator guide. For how the mesh works inside (advertisement format, certificate
checks, route admission, the worker, path selection, security properties) see
[wg-mesh-internals.md](wg-mesh-internals.md).

Use one ASN and one loopback site ID per site. An anchor distributes signed
site advertisements over unicast eBGP. Each spoke opens a separate VPN BGP
session to the anchor inside `wg-ctl`. Customer packets travel directly between
spokes on one WireGuard device per participating VRF. The anchor can have
no VRFs.

## Try the lab first

From the repository root with Docker Desktop and Git Bash, run

```sh
docker compose build gorouter
bash lab/wgmesh/verify.sh
```

The script uses the standard lab runtime image and compiles the current
source with Go 1.24. It creates a temporary internal network on
`172.29.231.0/24`, a volume with disposable keys and three containers.
It cleans them up on exit. The kernel needs WireGuard, VRF and nftables.
No external peers, QEMU image or host network access are required.

The anchor uses dynamic peer groups. Two spokes advertise identical customer
address spaces in red and blue, each with different RDs, route targets and
ports. The test checks VPNv4 and VPNv6 routes and pings, default-table
separation, blocked control-tunnel ping, BFD withdrawal and recovery in red
while blue stays up, a WAN address change and a site shutdown. See
[the configuration generator](../wgmesh_lab_test.go) and
[the checks](../lab/wgmesh/verify.sh).

One run is one scenario. Pick it with an environment variable, or run the tests above without:

| Variable | Scenario |
|---|---|
| none | The checks above, plus: an overlay VRF and `tcp adjust-mss` changed on the running router must reach the nftables table `bgprouter_wg`; a foreign interface in the place of `wg-red` must not disturb blue. |
| `DUAL=1` | An underlay with IPv4 and IPv6. A packet filter blocks the preferred IPv6 path between two sites, then all IPv6 of one site, then one direction only: traffic must be back over IPv4 within 15 seconds, and return to IPv6 afterwards. |
| `CACHE=1` | Every anchor is lost without direct peering, and returns. `SHORT=N` sets the lifetime of site 3's certificate (420 s). |
| `DIRECT=1` | A third spoke and [direct sessions](#direct-sessions-between-sites): no anchor, a restart without one, a revoked site. With `DROP=1` it checks `stale-sites drop-after` instead. |
| `ROTATE=1` | Site 3 [rotates its key](#rotating-a-sites-wireguard-key) with the anchor stopped, with direct sessions. |
| `ANCHOR=1`, `ANCHOR=before` | The anchor rotates its key. The `anchor ... key` lines of the spokes are changed after the switch, or before it. Both work with `DIRECT=1`. |
| `FRR=1` or `bash lab/wgmesh/verify-frr.sh` | An FRR 10.2.1 router as an ordinary eBGP neighbor of the anchor must accept the site routes and keep the session. The other checks follow. |

These change the mesh of any scenario:

| Variable | Effect |
|---|---|
| `V6=1` | IPv6 site IDs (`fd00:255::N`), discovered over IPv6 unicast across the IPv4 underlay. |
| `SHARED=1` | [Shared-secret mode](#less-secure-a-shared-secret-instead-of-an-offline-root) in place of root, signing keys and certificates. |
| `UNDERLAY=1` | Every router's underlay is in a [VRF](#underlay-in-a-vrf), the anchor's too. It fails at its first check in this version, because of the known limit named there. |
| `DEBUG=1` | Runs the routers with `-debug`; the output after a failure then says why each discovery route was rejected. |
| `KEEP=1` | Leaves the containers up after the run for inspection. Remove them with `docker rm -f $(docker ps -aq -f name=bgp-wg-)`. |

The script prints `PASS` or `FAIL` per check and `passed: N  failed: M` at the end. Scenarios with
interrupted traffic also print the lost pings and the longest silence. Through the test runner:
`bash lab/test.sh wgmesh:SHARED+DIRECT`; `wgmesh:all` runs every scenario.

## Provision each site

Keep the issuer on an offline machine. Run the following command there once
and distribute its printed public key to all sites.

```sh
bgprouter mesh key generate -dir ./issuer ed25519 ROOT
```

On each router, generate two independent keys. These commands print only
public keys. Send both public values and the site's identity to the issuer.

```sh
bgprouter mesh key generate wireguard WG
bgprouter mesh key generate ed25519 SIGN
bgprouter mesh key show WG
```

The default key directory is `/etc/bgprouter/keys`. For a custom configuration
path use `-dir` before the positional arguments and specify the `keys`
directory beside that file. Generation and import refuse to overwrite names.

On the issuer, set `WG_PUBLIC` and `SIGN_PUBLIC` to the site's public values.
Assign a unique serial for every certificate. The ASN and role must match the
site, and the RT list must cover all of its overlay export targets.

```sh
bgprouter mesh cert issue -dir ./issuer -root ROOT -serial 102 \
  -site 10.255.0.2 -role spoke -asn 4200000002 \
  -wg "$WG_PUBLIC" -sign "$SIGN_PUBLIC" -rt 65000:100 -valid 720h > site.b64
```

For an anchor with no VRFs, use its own keys, serial, site ID, ASN and
`-role anchor`, and omit `-rt`. Transfer the corresponding public certificate
to each router and import it locally.

```sh
bgprouter mesh cert import SITE < site.b64
```

The daemon verifies the signature, validity interval, revocation list, role,
site ID, keys, ASN binding and allowed targets. Keep clocks synchronized.
Renew under a new certificate name before expiry, update the configuration,
and distribute `trust revoke serial N` when a certificate must be withdrawn.

### Less secure: a shared secret instead of an offline root

When running an offline issuer is too much, give every site and every anchor the same secret and
let each issue its own certificate. Nothing else is distributed. **This is weaker**: anyone who has the
secret, or who takes one site's disk, can mint a certificate for any site ID, role (anchor included), ASN
or route target and join or impersonate the mesh, and the only remedy is to change the secret on every
site. Use it for a lab or a small trusted mesh, not across organisations.

The secret is the seed of an ed25519 key in the key store, so import the same 32 random bytes everywhere:

```sh
openssl rand -base64 32                       # once; keep it private
bgprouter mesh key import ed25519 SECRET        # on every site and anchor; the value is read from stdin
```

```
wireguard mesh
 shared-secret key SECRET
```

`shared-secret` replaces `trust root-key`, `signing key`, `certificate` and `next-certificate` (they are refused
alongside it). The router derives the mesh root from the secret, generates its own signing key on first use
(`mesh-auto-sign`), and issues a 30-day certificate for its identity key (`mesh-auto-cert`) carrying its
site ID, role, the BGP ASN of this router and the route targets of its overlay VRFs. The certificate is
renewed when less than 10 days remain, and reissued when the key, role, ASN or route targets change.
For a [key rotation](#rotating-a-sites-wireguard-key) give only `next-identity key`: the certificate
of the next key is issued automatically. The serial is
derived from the site ID, so `trust revoke serial N` can still name one site (it comes back with the same
serial if the secret is still held, so revoking a site only helps once the secret is rotated). Anchors still
need the spokes' `anchor ... key` to bootstrap.

## Configure the routers

Use reachable underlay addresses and put each site ID on a local loopback
before starting the daemon. Use distinct UDP ports for the control and VRF
devices. Allow BGP and the chosen WireGuard UDP ports between the participating
hosts. The example assumes TCP 179, IPv4 site IDs and directly reachable
endpoints. Substitute your addresses and base64 public keys.

Spoke B uses this local configuration together with the
[BGP session example](configuration.md#bgp-sessions-for-the-mesh).

```
router-id 10.255.0.2
wireguard mesh
 local-identity key WG
 signing key SIGN
 certificate SITE
 site-id 10.255.0.2
 role spoke
 source-interface GigabitEthernet0/0/0
 endpoint advertise ipv4 dynamic
 trust root-key ROOT_PUBLIC
 anchor 192.0.2.1 port 51820 key ANCHOR_WG_PUBLIC
!
vrf definition red
 rd 10.255.0.2:100
 route-target both 65000:100
 wireguard-overlay
  listen-port 51901
  tunnel-address 100.64.1.2/24
!
router bgp 4200000002
 address-family ipv4 vrf red
  network 10.44.2.0/24
 exit-address-family
```

Interface names follow `service interface-naming`: the VM image uses the Cisco spelling
(`GigabitEthernet0/0/0`), a plain Linux install uses `eth0`. Both are accepted as input either
way, and `source-interface` looks the address up on the kernel device.

Put the customer network in the named VRF and use the usual VRF BGP
network or redistribution commands. For another spoke change the site ID,
ASN, RD, tunnel address and local customer network. Keep the shared RT.
An overlay VRF name must fit after the `wg-` prefix in 15 bytes. The name
`ctl` is reserved.

The corresponding anchor uses the following configuration. Narrow the
discovery listen range to your underlay. The VPN range must cover spoke
loopbacks. For overlapping ranges the longest prefix wins.

```
router-id 10.255.0.1
wireguard mesh
 local-identity key WG
 signing key SIGN
 certificate SITE
 site-id 10.255.0.1
 role anchor
 endpoint advertise ipv4 static 192.0.2.1
 trust root-key ROOT_PUBLIC
!
router bgp 4200000001
 bgp listen range 192.0.2.0/24 peer-group DISC
 bgp listen range 10.255.0.0/24 peer-group VPN
 neighbor DISC peer-group
 neighbor DISC remote-as external
 neighbor DISC route-server-client
 neighbor DISC ebgp-multihop 255
 neighbor VPN peer-group
 neighbor VPN remote-as external
 neighbor VPN route-server-client
 neighbor VPN transport overlay
 neighbor VPN update-source Loopback0
 neighbor VPN ebgp-multihop 2
 address-family ipv4 unicast
  neighbor DISC activate
  neighbor DISC tunnel-encapsulation wireguard send receive
 exit-address-family
 address-family vpnv4
  neighbor VPN activate
  neighbor VPN next-hop wireguard-overlay
 exit-address-family
 address-family vpnv6
  neighbor VPN activate
  neighbor VPN next-hop wireguard-overlay
 exit-address-family
```

### Underlay in a VRF

When the Internet uplink is in a VRF (a PPPoE session or WAN port with `vrf
forwarding internet`), name that VRF in the mesh block:

```
wireguard mesh
 source-interface pppoe0
 vrf internet
 ...
```

The mesh's devices (`wg-ctl` and each `wg-VRF`) then send and receive their encrypted
packets in that VRF's table, the same way as a plain WireGuard interface with `wireguard
vrf` ([wireguard.md](wireguard.md#underlay-in-a-vrf)): each device carries the mark
`0x10000000 | TABLE`, an ip rule at preference 970 sends the mark to the VRF's table,
and `net.ipv4.udp_l3mdev_accept` is set. The overlay VRFs (`wireguard-overlay`) are
unaffected: they are the inside of the tunnels.

- If `source-interface` is in a VRF, `vrf` must name that VRF: the configuration is
  refused otherwise (`source-interface pppoe0 is in vrf internet: add "vrf internet"`),
  because the mesh would advertise an address its packets cannot leave from.
- The VRF needs a route to the anchors and the other sites' endpoints, usually a
  default route out of the uplink. Its table id must be at most 65535.
- `show wireguard mesh paths` prints `Underlay vrf internet (fwmark 0x100003e9)`.
- The discovery sessions to the anchors (the `neighbor ... wireguard-discovery` lines)
  run over the underlay from the global BGP instance. Give the global table a host route
  to each anchor through the uplink, for example `ip route 192.0.2.1 255.255.255.255
  pppoe0 nexthop-vrf internet`; an anchor gives the global table a route to the sites'
  underlay range the same way. Such a route also turns on `tcp_l3mdev_accept`, so the
  answers arriving in the VRF reach the BGP socket. The tunnels themselves need no global
  route: only these sessions do. The VPN sessions run inside `wg-ctl`.
- **Known limit: an anchor whose own underlay is in a VRF gets no discovery sessions.** The
  sites' connections reach the VRF's BGP listener, which does not know the global
  instance's neighbors and logs `rejecting connection` with `unconfigured peer`. Keep the
  underlay of anchors in the global table.
- Lab: `UNDERLAY=1 bash lab/wgmesh/verify.sh` runs the whole mesh scenario with every
  router's underlay in a VRF, where sites reach each other only through it. The anchor's is too, so
  the mesh does not form in this version (the limit above).

## Verify operation

1. Run `show wireguard mesh` to check the local certificate, keys and endpoints.
2. Run `show bgp summary` for the discovery session, then the VPN families.
3. Run `show wireguard mesh paths` for peer health and AllowedIPs. Each
   control peer should have just its site host prefix. Check the device,
   endpoint and last handshake for each VRF peer.
4. Run `show ip route vrf red` and `ip route show vrf red`. Remote customer
   prefixes must point to `wg-red`. Inspect the IPv6 table with
   `ip -6 route show vrf red`.

The daemon needs a writable configuration directory for `wg-mesh-state.json`.
It stores public key epochs and sequence numbers there. Preserve this file
across restarts. A changed local public key advances the epoch. A changed
advertisement advances the sequence even if the clock goes backwards.
A receiver discards older versions and expires certificates without waiting
for another BGP update.

## Forwarding and failure handling

- The daemon owns interfaces tagged `bgprouter:wg-mesh`, the nftables table
  `inet bgprouter_wg` and tunnel host routes using protocol and metric 196.
  It blocks forwarding on `wg-ctl` and limits local traffic there to BGP and
  BFD. It applies per-VRF MSS rules unless `no tcp adjust-mss` is set.
- Only VRFs with matching route targets and a usable tunnel import mesh
  routes. The selected route determines the AllowedIP owner. Linux receives
  an interface-only route after WireGuard accepts that prefix. An ordinary
  MPLS VPN neighbor keeps the existing label-based path.
- Direct IPv6 is preferred over IPv4 when both sites advertise both families.
  When BFD of a VRF tunnel goes down, the tunnel changes to the other endpoint at
  once; the control tunnel and tunnels with `no bfd` follow when BFD is up there.
  A path that never worked is left after ten seconds. Probes of the preferred path
  run with jitter and either fixed or exponential backoff, first in the control
  tunnel; a VRF tunnel follows, and stays only if BFD stays up. See
  [choosing a path](wg-mesh-internals.md#11-choosing-a-path). The default MTU
  is 1420 for IPv4-only sites and 1400 when advertising IPv6.
- Keep BFD on in at least one VRF per pair of sites. Without it a dead path is noticed
  only when the handshake expires after 180 seconds. With compatible tunnel addresses,
  BFD monitors each VRF unless disabled. Use distinct tunnel addresses per
  VRF and site, especially when customer prefixes overlap. Linux needs
  `net.ipv4.udp_l3mdev_accept=1` for the shared BFD listener.
- A failure affects only the device, site or file it happens to. The other tunnels
  keep forwarding, and the worker tries again every second. `show wireguard mesh paths`
  has a `Problem:` line for each, and the log says it once. The whole mesh stops only when
  it must: this site's certificate has expired or is revoked, its identity key is gone, or
  the mesh is no longer configured. See
  [when something fails](wg-mesh-internals.md#when-something-fails).
- A clean shutdown removes the devices.
  If devices survive a process crash, peers with the same local identity
  may retain handshake state for 120 seconds. Their AllowedIPs are cleared
  until the corresponding signed advertisements return.

## Direct sessions between sites

Add `direct-peering` and sites that offer it and share a route target with you open eBGP sessions
to each other, with no neighbor configuration. The anchor stays the way to *find* sites, but a
site pair no longer depends on it for routes.

```
wireguard mesh
 direct-peering
 direct-peering max-sessions 8
 direct-peering family ipv4-vpn ipv6-vpn
```

Direct sessions are what keep the mesh alive without anchors: an established direct session to a site
lives as long as the session does, even when every anchor is gone and the site is only known from the cache.
A stale site whose session is not established (or never came up) is dropped, with its tunnels, after
`direct-peering stale-sites drop-after` seconds (default 60), and no session is started to it. `stale-sites
keep` never drops one for staleness. Expiry, revocation and the end of the cache hold still end a session.

Both ends must announce a private BGP OPEN capability (default code 249, `direct-peering
capability-code N` to change it, 132-254) carrying the families they exchange; a direct session
without it, or with no shared family, is refused with a NOTIFICATION. Choose a code no other
capability in your network uses.

The AS comes from the peer's certificate. Sessions run between the site IDs inside the control
tunnel, the lower site ID dials, and they last as long as the site is in the view and, once no anchor vouches for it,
as long as the session itself is established: a revoked or expired certificate ends the session. With every anchor gone they stay up, and a restarted site brings them
back from its cache. The `max-sessions` limit counts the sessions this site starts, so give every
site a limit at least as large as the number of peers it should have. Roll `direct-peering` out to
sites that all run a version that understands it.

## Watching the mesh

`show wireguard mesh sites` lists every known site with its certificate expiry and the age of its
advertisement; `show wireguard mesh paths` shows handshakes, probes and stale or rotating sites.
For monitoring, add `metrics listen 127.0.0.1:9179` under `wireguard mesh` and scrape
`/metrics` (handshake age, probe results, rejected advertisements by reason, stale sites, direct
sessions, certificate expiry). The endpoint is not authenticated. The log warns once a day about any
certificate with less than seven days left, ours included.

## Rotating a site's WireGuard key

Generate the new key and a certificate for it (same site ID and route targets, a new serial), then
announce it and let the daemon switch:

```
wireguard mesh
 next-identity key MESH-B2
 next-certificate CERT-B2
 rotation-delay 300        ! seconds from the announcement, default 300
```

Every site learns the new key and accepts handshakes with both keys. After the delay the
site switches and advertises the new key as the current one; the others move their AllowedIPs
as soon as the new key handshakes, so traffic is interrupted for about a handshake (the lab
loses 2 to 7 of about 420 pings, at most one second in a row). This works when the anchors are down, if the announcement reached the sites
first. Afterwards set `local-identity key MESH-B2` and `certificate CERT-B2` and delete the `next-`
lines.

**Rotating an anchor** also means a new key in its `anchor ... key` line at every spoke, because a
spoke refuses an anchor that does not present the configured key. Change these lines *after* the
anchor has announced its next key and *before* it switches, so give it a `rotation-delay` that is
long enough for that. In the lab that costs 9 of about 320 pings, an interruption of 2 seconds.
A spoke whose line is changed only after the switch has no contact to that anchor until then; it
asks for the advertisement again as soon as the line is changed.

## Losing every anchor

Anchors are only needed to learn about *changes*, and only direct sessions keep the mesh alive without
them. **A route never outlives its BGP session**: when a session drops, the VPN routes it taught are
withdrawn at once.

Each site keeps the verified advertisements it has seen (`wg-site-cache.json`, public data,
re-verified on every load). When the last discovery session drops, those sites become **stale**. A
stale site is kept only while a direct eBGP session to it is established (see Direct peering). With no
direct session it is dropped, with its tunnels, after `direct-peering stale-sites drop-after` seconds
(default 60; a restart gets the same time from its start, so it can dial from the cache). It is also
dropped when:

- the certificate of a site expires, or it is added to `trust revoke serial`;
- `site-cache hold` hours (default 24) pass without any anchor;
- an anchor comes back and says otherwise: fresh advertisements replace stale ones, withdrawals
  and newer versions win.

```
wireguard mesh
 site-cache hold 48        ! hours; or: site-cache disable
```

`show wireguard mesh paths` marks stale sites. After a restart with every anchor down the peers of
the cached sites are rebuilt and the direct sessions are dialed from the cache; without direct peering
the sites are dropped after the grace period and nothing is routed until an anchor returns.
A site whose key changed while you were away cannot be learned until an anchor returns.

## Scope

This version uses explicit discovery and VPN neighbors or listen ranges,
public direct paths and transparent route servers. Each anchor line supplies
a bootstrap address and public key. Configure the matching BGP sessions
separately. Pick a common site-ID family. The tested topology uses IPv4
site IDs for both VPN families. Anchors must be bgprouter: FRR accepts the site routes but drops the
Tunnel Encapsulation attribute when it passes them on, so it cannot relay
discovery ([details](wg-mesh-internals.md#14-compatibility-with-other-bgp-implementations)).
NAT traversal, anchor packet relaying,
RTT-based probe timing, coordinated next-key cutover, TCP-AO and MPLS
Option B are outside this deployment. The [design history](wg-mesh-design.md)
includes future and superseded proposals.
