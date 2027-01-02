# Running a WireGuard mesh

This is the operator guide. For how the mesh works inside (advertisement format, certificate
checks, route admission, the worker, path selection, security properties) see
[wg-mesh-internals.md](wg-mesh-internals.md).

Use one ASN and one site ID (an address) per site. A site enrolls with an anchor in one
encrypted datagram, and then has one BGP session with it inside the WireGuard tunnel `wg-ctl`.
That session carries the signed advertisements of the sites and the VPN routes. Customer packets
travel directly between spokes on one WireGuard device per participating VRF. The anchor can have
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

No router has a BGP neighbor in its configuration: the spokes enroll with the
anchor. Two spokes advertise identical customer address spaces in red and blue, each with different RDs, route targets and
ports. The test checks VPNv4 and VPNv6 routes and pings, default-table
separation, blocked control-tunnel ping, BFD withdrawal and recovery in red
while blue stays up, a WAN address change and a site shutdown. Everything that crosses the
underlay is recorded, from before the first router starts until the end. The run
fails if there is any BGP or other port in clear, or a site ID, key or route target
that can be read. See
[the configuration generator](../wgmesh_lab_test.go) and
[the checks](../lab/wgmesh/verify.sh).

One run is one scenario. Pick it with an environment variable, or run the tests above without:

| Variable | Scenario |
|---|---|
| none | The checks above, plus: an overlay VRF and `tcp adjust-mss` changed on the running router must reach the nftables table `bgprouter_wg`; a foreign interface in the place of `wg-red` must not disturb blue. |
| `DUAL=1` | An underlay with IPv4 and IPv6. A packet filter blocks the preferred IPv6 path between two sites, then all IPv6 of one site, then one direction only: traffic must be back over IPv4 within 15 seconds, and return to IPv6 afterwards. |
| `CACHE=1` | Every anchor is lost without direct peering, and returns. `SHORT=N` sets the lifetime of site 3's certificate (420 s). |
| `DIRECT=1` | A third spoke and [direct sessions](#direct-sessions-between-sites): no anchor, a restart without one, a revoked site. With `DROP=1` it checks `stale-sites drop-after` instead. With `ONLY=1` the anchor is [for discovery only](#an-anchor-for-discovery-only), and one site is without `direct-peering` for a while. |
| `ROTATE=1` | Site 3 [rotates its key](#rotating-a-sites-wireguard-key) with the anchor stopped, with direct sessions. The others see the new key in a VRF tunnel first, and must keep the session in `wg-ctl`. In blue, without BFD, only site 2 sends: its pings must arrive again within 6 seconds. |
| `ANCHOR=1`, `ANCHOR=before` | The anchor rotates its key. The spokes must follow without a change; their `anchor ... key` lines are changed at the end, or before the switch. Both work with `DIRECT=1`. |
| `RESTART=1` | The anchor restarts, is killed, has the enrollment of a live site cleared, and restarts without `wg-enroll.json`. It measures the time until every session and route is back. With `DIRECT=1` the traffic must not stop. |
| `NAT=1` | Site 3 is [behind NAT](#a-site-behind-nat). The public address of the NAT router changes, and the BGP sessions must survive it. |
| `lab/wgmesh/relay.sh` in place of `verify.sh` | [Two sites behind NAT](#two-sites-behind-nat) and two anchors with `relay`: from the relay to the direct path and back, a key rotation, a dead anchor, a dead site, symmetric NATs, a revoked site, `qos pre-classify` on both paths, and IPv6 behind firewalls, with the time that traffic stands still. |
| `CERTS=1` | Certificates that last two minutes: [renewed by the anchor](#certificates-that-renew-themselves) under traffic, and after they have ended; a new site [with a token](#add-a-site-with-a-token); a [revocation list](#revoke-a-certificate) given to one router; another host that asks for certificates with bad, recorded and used requests. |
| `HOSTILE=1` | Another host sends random datagrams, certificates of an unknown root, revoked and expired ones, recorded requests of real sites, and a flood. It must get no answer, and nothing may change; a site that restarts in the flood must get in. |

These change the mesh of any scenario:

| Variable | Effect |
|---|---|
| `V6=1` | IPv6 site IDs (`fd00:255::N`) over the IPv4 underlay. |
| `SHARED=1` | [Shared-secret mode](#less-secure-a-shared-secret-instead-of-an-offline-root) in place of root, signing keys and certificates. |
| `UNDERLAY=1` | Every router's underlay is in a [VRF](#underlay-in-a-vrf). |
| `DEBUG=1` | Runs the routers with `-debug`; the output after a failure then says why enrollments and site routes were refused. |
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

A certificate that was made like this ends after `-valid` (720 h), and has to be renewed by hand before:
issue one with a new serial, import it under a new name and change `certificate NAME`. The next sections
say how certificates renew themselves, how a site joins without this exchange of keys, and how a
certificate is withdrawn everywhere.

### Certificates that renew themselves

An anchor can be an **issuer**. It prolongs the certificates of sites, and can do nothing else with them:
the root has signed what each site may do and until when it may be prolonged. The root key stays offline.
Without an issuer everything works as before.

1. On the anchor make a key for the issuer. The root key must never be on an anchor.

   ```sh
   bgprouter mesh key generate ed25519 ISSUER
   ```

2. On the offline machine let the root approve it, with a serial that no certificate has:

   ```sh
   bgprouter mesh issuer issue -dir ./issuer -root ROOT -serial 9001 \
     -key "$ISSUER_PUBLIC" -valid 8760h -lifetime 720h > issuer.b64
   ```

   `-lifetime` (default 720h, from 1m) is how long a renewed certificate lasts. `-valid` (default
   8760h) is how long the issuer may work.
   A site asks at most ten days before its certificate ends, and the issuer answers only when it can
   give more time than is left. With a lifetime below ten days, the first renewal of a long
   certificate therefore comes that lifetime before its end, and until then the test command of the
   site warns that no anchor has answered.

3. On the anchor import that and turn it on:

   ```sh
   bgprouter mesh issuer import ISSUER-CERT < issuer.b64
   ```

   ```
   wireguard mesh
    role anchor
    issuer key ISSUER certificate ISSUER-CERT
   ```

4. Issue the sites' certificates with `-renew-for`: until when, from now, the root approves renewals.

   ```sh
   bgprouter mesh cert issue -dir ./issuer -root ROOT -serial 102 \
     -site 10.255.0.2 -role spoke -asn 4200000002 -wg "$WG_PUBLIC" -sign "$SIGN_PUBLIC" \
     -rt 65000:100 -valid 720h -renew-for 43800h > site.b64
   ```

A site asks the anchors of its `anchor` lines when the last third of its certificate begins, at most ten days
before the end, and repeats that until one answers. The new certificate has the same serial, keys and rights,
and no tunnel or session notices the change. A site that was away until its certificate had ended renews it
when it is back, as long as the approval lasts. The anchor renews its own certificate the same way, and
one issuer is enough for several anchors; two are better, each with its own key and serial.

`show wireguard mesh` says when the certificate ends, when it renews itself, and why it does not:

```
  Certificate 102 ends 2027-03-02T09:00:00Z, renewed 2027-01-31T09:00:00Z by issuer 9001
    Renews itself in 491h12m0s, until 2031-12-30T09:00:00Z
```

Without `-renew-for` a certificate is never prolonged. The renewed one is in the key store as
`SITE.renewed`; the file that you imported stays as it is. When you import another certificate under the
name, that one is used.

**What you have to remember:** the issuer's own certificate ends, too, and nothing that it signs lasts longer.
`show wireguard mesh` on the anchor and the metric `bgprouter_wg_issuer_expiry_seconds` say when. Make a new one
for the same key with a new serial, import it under a new name, and change the `issuer` line.

**A stolen issuer key** can prolong certificates that the root has approved, until `-renew-for`, and nothing
more: it makes no site, and changes no right of one. Revoke the issuer's serial. All certificates that it has signed
are refused from then on. Sites with a certificate of the root that is still valid go on with that one. The others
renew with another issuer if they have such a certificate, or need a new token or certificate.

### Add a site with a token

With an issuer, a new site needs no exchange of keys. The offline machine makes a **token**, and the
site turns it into its keys, certificate and configuration. The token names the site ID, role, AS and route
targets; the site cannot change them.

```sh
# on the offline machine
bgprouter mesh token create -dir ./issuer -root ROOT -issuer "$ISSUER_PUBLIC" \
  -site 10.255.0.9 -asn 4200000009 -rt 65000:100 \
  -anchor "203.0.113.115,$ANCHOR_PUBLIC" > token.txt
```

```sh
# on the new site, which has an address, a route to the anchor and the right time
bgprouter mesh join -apply < token.txt
```

That makes the keys `WG` and `SIGN`, asks the anchor, stores the certificate as `SITE`, adds the block `wireguard
mesh` and `router bgp` to the running configuration and saves it. Without `-apply` it prints the lines. What is left
to do are the VRFs. No private key leaves the site, and the token itself is not sent either: the site signs its keys with it.

| Option of `token create` | |
|---|---|
| `-anchor ADDRESS,KEY[,PORT[,ENROLLMENT-PORT]]` | An anchor of the new site, up to 8 times. Only one that has the issuer can take the token. |
| `-valid 24h` | How long the token can be used, 1m to 720h. |
| `-uses 1` | How often, up to 16. Each use makes new keys for **the same** site, for one that is installed again. |
| `-renew-for 8760h` | Until when, from now, the site's certificates are renewed. |
| `-role spoke`, `-serial N` | The serial is made from the time unless given. |
| `-direct-peering` | Puts `direct-peering` into the site's configuration: for anchors that are `discovery-only`. |

| Option of `join` | |
|---|---|
| `-source-interface IF`, `-vrf VRF` | The uplink. Without them it is the way to the anchor. |
| `-nat`, `-address A[,A6]` | The site is behind NAT, or has a fixed public address. Without them a private address on the uplink means NAT. |
| `-keys PREFIX`, `-dir DIR` | Other names, another key store. |

**A token is a secret.** Who has it first is the site. Send it as you would a password, and delete it afterwards.
It is read from standard input only, so that it is not in the list of processes. `mesh token show < token.txt`
says what it is good for, without showing it. A token that got lost is stopped by revoking its serial.

If `join` got no answer, run it again: it uses the same keys, and the anchor knows them. An anchor never tells
a stranger why it refuses. On the anchor, [`test wireguard mesh`](#troubleshooting) lists the tokens it refused in the last
hour, with the reason and what to do.

The anchor remembers used tokens in `wg-issuer.json` beside its configuration, as hashes. When that file is
lost, tokens from before are refused, and so are those made in the first five minutes after. When it is damaged, all are, used or not:
put it back from a backup, or delete it and make new tokens. Unlike the [other files of the mesh](#verify-operation) it is never put
aside by itself, because an empty one would make old tokens good again. With several issuers each
token is good at one of them only, the one of `-issuer`.

To **replace a router** whose disk is gone or was stolen, revoke its serial and make a token for the same site ID with a new one.

### Revoke a certificate

The root signs a numbered list of all revoked serials. Import it at **any one** router: it goes from
neighbor to neighbor and is in force in the whole mesh within seconds.

```sh
bgprouter mesh crl issue -dir ./issuer -root ROOT -revoke 102,117 > list.b64   # offline
bgprouter mesh crl import < list.b64                                           # on any router
```

Each list replaces the one before. `crl issue` starts with the last one, which it keeps beside the root key, adds `-revoke`,
takes out `-remove`, and counts the number up. `show wireguard mesh` has the list in force, and `show
wireguard mesh sites` the number that each site has. That a site is listed there with an older number means
that the new list has not reached it.

- **Who signs:** only the root. No anchor, issuer or site can revoke another.
- **An older list** is never taken again, neither from a neighbor nor after a restart.
- **A list does not end.** When no newer one comes, the last one stays in force. A router that has none works with its
  `trust revoke` lines. So a mesh that cannot get a list goes on; it also means that a router that is cut off from
  all others does not hear of a revocation until it is back. Short certificate lifetimes limit that time.
- **Size:** about 700 serials when they are made from the time, as those of tokens are, and up to 3000 small ones in a row. Take out serials whose certificates could not be renewed any more anyway.
- **To take a revocation back**, issue a list with `-remove N`, and import it at the revoked site, too: it has no session
  over which the list could reach it.
- If the offline machine has lost its last list, give `-number` above the one that `show wireguard mesh` has,
  and all serials with `-revoke`.

`trust revoke serial N` still works, on the router where it is typed, in addition to the list. It is the quick way without the root key,
and the only one with a shared secret.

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

No BGP of the mesh crosses the Internet in clear. A spoke knows an anchor's address and
WireGuard key from its `anchor` line. It sends the anchor its certificate in one encrypted UDP
datagram (the **enrollment**); the anchor checks it, lets the spoke's key into its control
tunnel `wg-ctl` and answers with its own certificate. Everything else runs inside that tunnel,
over one BGP session per spoke and anchor.

**There are no BGP neighbors to configure.** The anchor makes the session to each enrolled site,
and the spoke the one to each of its anchors, with the site ID and the AS of the certificates.
`router bgp ASN` is all that both ends need for the mesh.

The certificate names the site ID and the AS, so both must match the configuration. Use distinct
UDP ports for the control tunnel, the enrollment and each VRF. Substitute your addresses and
base64 public keys.

An anchor needs an address that does not change, and these open ports: UDP 51819 for enrollment
and UDP 51820 for `wg-ctl`. Its whole configuration is:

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
```

A spoke with one VRF:

```
router-id 10.255.0.2
wireguard mesh
 local-identity key WG
 signing key SIGN
 certificate SITE
 site-id 10.255.0.2
 source-interface GigabitEthernet0/0/0
 endpoint advertise ipv4 dynamic
 anchor 192.0.2.1 port 51820 key ANCHOR_WG_PUBLIC
 trust root-key ROOT_PUBLIC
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

Put the customer network in the named VRF and use the usual VRF BGP network or redistribution
commands. For another spoke change the site ID, ASN, RD, tunnel address and customer network, and
keep the shared route target. An overlay VRF name must fit after the `wg-` prefix in 15 bytes. The
name `ctl` is reserved.

Interface names follow `service interface-naming`: the VM image uses the Cisco spelling
(`GigabitEthernet0/0/0`), a plain Linux install uses `eth0`. Both are accepted as input either
way, and `source-interface` looks the address up on the kernel device.

The site ID needs no interface: when no interface has it, the mesh puts it on `wg-ctl` and takes it
back when it stops, or when another interface gets it. An address that you configured on a loopback
stays as it is. Prefer a loopback on a full router, whose site ID also serves other purposes: the
address then stays while the mesh is off.

| Command | Meaning |
|---|---|
| `enrollment port N` | The UDP port an anchor takes enrollments on (default 51819). |
| `anchor ADDR port P key K enrollment-port N` | The same port, as the spoke sees it. |
| `endpoint advertise ipv4 nat` (or `ipv6`) | The site is behind NAT: see below. |
| `discovery-only` | The sessions between this router and its anchors, or its sites, carry only sites, no VPN routes. |
| `enrollment maximum-sites N` | How many sites an anchor accepts (default 1000). |
| `automatic-sessions maximum-prefix N` | Routes accepted on each automatic session (default 20000). Beyond that the session is closed for five minutes. |

An anchor accepts each site whose certificate is valid: the root key decides who takes part. Keep a
certificate below about 70 route targets, or it does not fit the enrollment datagram;
`mesh cert issue` refuses a larger one.

An anchor that restarts knows its enrolled sites from `wg-enroll.json`. If that file is lost, the
sites notice that their session is gone and enroll again within seconds of its return, also when the anchor still has its
site cache and so their tunnels. (After a long absence it can take up to half a minute: sites ask at a slower pace then.)
`clear wireguard mesh enrollment` on a site that works does the same: its session ends and is back within seconds.

**Clocks.** The anchor takes only requests that are newer than the last one of the same site. A site
remembers the last time it used in its own `wg-enroll.json`, so a clock that goes back does no harm.
A site that lost that file *and* has a clock behind its earlier one is refused as `replayed`. Correct the
clock, or run `clear wireguard mesh enrollment SITE-ID` on the anchor.

### An anchor for discovery only

By default an anchor also passes the VPN routes on, as a route server. With `discovery-only` on the
anchor (or on both ends) its sessions carry only the signed site advertisements, and the sites
exchange their VPN routes over [direct sessions](#direct-sessions-between-sites). Every spoke then
needs `direct-peering`:

```
! anchor
wireguard mesh
 role anchor
 discovery-only
! every spoke
wireguard mesh
 direct-peering
```

A spoke whose anchor passes no routes on and that has no `direct-peering` gets no routes at all. It
says so once in the log and in `show wireguard mesh`.

An anchor needs no VRF, no interface configuration and no other protocol. On a small server that is no router, run it as
[`bgprouter anchor`](wg-anchor.md), with systemd or Docker: it is ready in a few commands and leaves the rest of the server alone.
[What it changes on its host](wg-mesh-internals.md#what-an-anchor-changes-on-its-host) is listed in
the reference.

### Several anchors

Give a spoke one `anchor` line per anchor. It enrolls with all of them and keeps a session to each.
Anchors that should tell each other about their sites list each other with `anchor` lines too. An
anchor with two addresses (IPv4 and IPv6) gets two lines with the same key: the spoke tries them in
turn and keeps one tunnel.

### A site behind NAT

A site without a public address of its own says so:

```
wireguard mesh
 endpoint advertise ipv4 nat
```

It enrolls, keeps its session to the anchors and calls the sites that have a public endpoint; those
learn its address from its packets, also after it changes. An anchor cannot be behind NAT.

### Two sites behind NAT

Two sites that are both behind NAT cannot call each other. An anchor with `relay` connects them:

```
! on the anchor; off without this line
wireguard mesh
 role anchor
 relay
```

Open its UDP ports 52000 to 52063 in every firewall in front of the anchor (the router's own firewall
opens them by itself). The sites need nothing but `endpoint advertise ipv4 nat`. Then:

1. **Relay first.** Both sites register at the anchor, and it passes their encrypted WireGuard packets
   on. The tunnel works within a second or two, with any NAT.
2. **Both sites punch, at the same moment.** The anchor tells each the public address and port of the
   other and gives the start. Each sends small probes from the port of its WireGuard device, so each
   NAT takes the other's for an answer.
3. **Traffic changes to the direct path** only when the probes have passed in both directions. Until
   then it stays on the relay, so an attempt that fails costs nothing.
4. **Back to the relay** when the direct path dies, and a new attempt later: after a minute, then two,
   up to an hour.

Hole punching works when at least one side's NAT lets it: most home routers do. Two NATs that both
give another port for each destination ("symmetric", common with mobile and carrier NAT) cannot be
punched, and the pair stays on the relay ([which NATs work](wg-mesh-internals.md#which-nats-can-be-punched)).
Pairs with a path that needs no help, such as IPv6 at both ends or one public address, never use the relay.

**IPv6 behind firewalls.** Two sites with public IPv6 addresses connect directly over IPv6 with
`endpoint advertise ipv6 dynamic`, also when a firewall in front of each lets only answers in. No anchor helps
and none is needed: a firewall does not change addresses or ports, so each site knows from the other's
advertisement where to send, and both do. The first packet of each opens its own firewall for the
other's. This needs firewalls that let WireGuard's UDP out and keep the port.

There is no relay behind this path. If it does not work, for example because a provider
blocks UDP over IPv6, the tunnel stays down although an anchor offers a relay: the sites advertise an address, so they do not
count as sites behind NAT. With `endpoint advertise ipv6 nat` at both sites in its place they get the relay
first and then punch the firewalls, as with IPv4. For a direct path over IPv6 both must then reach an anchor
with `relay` over IPv6, because the anchor tells a site only addresses of the family in which it is asked.

**Is it working?** The log has one line for each change:

```
wireguard mesh: site connected through a relay site=10.255.0.4 device=wg-red relay=192.0.2.1:52017 anchor=10.255.0.1
wireguard mesh: hole punching worked site=10.255.0.4 device=wg-red endpoint=203.0.113.1:51901 took=48ms ...
wireguard mesh: hole punching failed, staying on the relay site=10.255.0.4 device=wg-red reason="both NATs give another port per destination" ... next-try=1m2s
wireguard mesh: direct path lost, back on the relay site=10.255.0.4 device=wg-red reason="BFD is down" ... next-try=58s
```

`show wireguard mesh paths` has the same for each tunnel, with our public address, the kind of NAT and the
time of the next attempt:

```
  wg-red site 10.255.0.4 via 192.0.2.1:52017 up, epoch 1, key ...
    Relayed by anchor 10.255.0.1 since 12m4s: its operator sees how much is sent and when, not what
    Hole punching: both NATs give another port per destination, 4 attempts, 0 worked, next try in 7m31s
    Our public address 198.51.100.1:40112, our NAT: another port per destination; the other site's gives another port per destination
```

**Who sees what.** The anchor cannot read or change what it relays: only the two sites have the keys of
the tunnel. But while a pair is relayed, the operator of the anchor named in `show`, and of the network it
is in, sees **how much the two sites send each other and when**. On a direct path he sees only that the pair exists. Every
anchor also learns the public address of each site, as with the enrollment, and tells it to the other
site of the pair, which needs it.

| Command | Where | Meaning |
|---|---|---|
| `relay` | anchor | Relay, and help to punch. Default off: it costs the anchor bandwidth, each packet comes in and goes out. This line is the only switch: the lines below are settings, which do nothing without it. |
| `relay rendezvous-only` | anchor | With `relay`: help to punch only. Pairs that cannot be punched have no path. |
| `relay port 52000 count 64` | anchor | The UDP ports. A device of a site can have as many relayed peers as there are ports. |
| `relay rate-limit total KBPS`, `site`, `pair` | anchor | Limits of the relayed traffic, by default 400000, 200000 and 100000 kbit/s. What is above is dropped. The limit of packets follows: KBPS / 5 a second. |
| `relay maximum-pairs total N`, `site N` | anchor | Registered pairs of devices, by default 4096 and 256. |
| `nat-traversal` | site | The default: relay and punch. It does nothing at a site that is not behind NAT. |
| `nat-traversal relay-only` | site | Never punch. The other sites are not told this one's public address. |
| `no nat-traversal` | site | Neither: no path to other sites behind NAT. |

Punching is on by default because a site behind NAT has nothing else to choose from, and because it asks
only an anchor whose operator has turned the relay on. The relay is off by default because it spends the operator's bandwidth.

An anchor relays only for **sites that are enrolled with it and whose certificates are valid now**. An
expired or revoked certificate ends the relaying at once. `show wireguard mesh relay` on the anchor lists
the pairs with their octets and drops.

**Several anchors with a relay.** Each site registers with all of them. Both use the first one
that has both of them, the one with the **lowest site ID** when there are several, and the one site follows the
other should they differ. So both use the same one, and they stay with it as long as it works. Each tunnel (VRF) chooses for itself: two
VRFs of the same two sites can use different anchors. When it dies while the pair is relayed, both move to the next one: they notice within
[a few seconds](operations.md#wireguard-mesh-lab). When it dies while the path is direct, nothing happens to
the traffic. When the first one returns, a relayed pair stays where it is. A pair needs one anchor that
**both** sites have an `anchor` line for.

**When every anchor is gone** a direct path stays, and so does the traffic if the sites have
[direct sessions](#direct-sessions-between-sites). Without those the VPN routes go with the anchor's session. With
`direct-peering` at both sites `wg-ctl` between them is relayed and punched as well; otherwise nothing uses
that tunnel, and `show` says so.

**When the other site is down** the pair goes back to the relay with one log line, and no attempt is made
until the site is heard again.

Direct-path failures are noticed soonest with [BFD](#forwarding-and-failure-handling), which is on unless a VRF
has `no bfd`: the relay is used after one to two seconds. Without it, 1.5 seconds of silence under traffic start a
check, and the relay is used after three to four seconds; sooner when BFD in another VRF notices. In the 30
seconds after a key rotation a silent path gets more time, and it can take five seconds.

### Explicit neighbors

A `neighbor` line for the site ID of an anchor or a site, or a `bgp listen range` with a peer group
that has `transport overlay`, takes the place of the automatic session. Use it for a timer, a
description or a policy; it must then say everything itself. On a spoke:

```
router bgp 4200000002
 neighbor 10.255.0.1 remote-as external
 neighbor 10.255.0.1 route-server
 neighbor 10.255.0.1 transport overlay
 address-family ipv4 unicast
  neighbor 10.255.0.1 activate
  neighbor 10.255.0.1 tunnel-encapsulation wireguard send receive
 exit-address-family
 address-family vpnv4
  neighbor 10.255.0.1 activate
  neighbor 10.255.0.1 next-hop wireguard-overlay
 exit-address-family
 address-family vpnv6
  neighbor 10.255.0.1 activate
  neighbor 10.255.0.1 next-hop wireguard-overlay
 exit-address-family
```

On an anchor use `route-server-client` instead of `route-server`. With IPv6 site IDs, discovery is in
`address-family ipv6 unicast`.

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
- Enrollment uses the same VRF: the anchor listens in it, and a site asks from it. The BGP
  sessions run inside `wg-ctl`. So the global table needs no route to anchors or sites.
- Lab: `UNDERLAY=1 bash lab/wgmesh/verify.sh` runs the whole mesh scenario with every
  router's underlay in a VRF, where sites reach each other only through it.

## Verify operation

1. Run `show wireguard mesh` to check the local certificate, keys and endpoints. A spoke must
   show each anchor as `enrolled`, an anchor each of its sites. If not, see
   [the reasons](operations.md#wireguard-mesh).
2. Run `show bgp summary`: one session with each anchor, at its site ID. Then check the VPN
   families.
3. Run `show wireguard mesh paths` for peer health and AllowedIPs. Each
   control peer should have just its site host prefix. Check the device,
   endpoint and last handshake for each VRF peer.
4. Run `show ip route vrf red` and `ip route show vrf red`. Remote customer
   prefixes must point to `wg-red`. Inspect the IPv6 table with
   `ip -6 route show vrf red`.

The daemon needs a writable configuration directory for its
[state files](wg-mesh-internals.md#10-persistent-state). Preserve them across restarts: with them a
restarted router goes on where it was. None is needed to start. A damaged one is put aside as
`FILE.damaged` with a warning in the log, and the router learns its contents again. That loses no revocation: the list is in the key
store. Only the [record of used tokens](#add-a-site-with-a-token) is left where it is. A changed local public key advances the epoch. A changed
advertisement advances the sequence even if the clock goes backwards.
A receiver discards older versions and expires certificates without waiting
for another BGP update.

## Troubleshooting

Ask the router first:

```text
test wireguard mesh                       this site, its anchors, and a look at every other site
test wireguard mesh site 10.255.0.3       the same, and then everything up to that site
bgprouter anchor test [-site ID]          the same on a small anchor
```

It goes through the chain in order and says at the first thing that is wrong what it is, how it knows, and what to do:

```text
WireGuard mesh test of site 10.255.0.2 (spoke), toward site 10.255.0.3
  ok       configuration: site 10.255.0.2, spoke, control port 51820, 1 anchor line
  ok       clock: the clock says 2026-05-04T10:00:00Z, and NTP agrees
  ok       own certificate: valid until 2027-05-01T00:00:00Z
  ...
  ok       anchor 192.0.2.1:51819: enrolled with 10.255.0.1, the control tunnel and the BGP session are up
  ok       advertisement: received from 10.255.0.1 12s ago
  FAILED   tunnel wg-red: the host 192.0.2.3 answers that its UDP port 51901 is closed
  -        MTU: not looked at: no tunnel to the site works
Sent: 1 datagram of 1 octet to 192.0.2.3:51901 (UDP)

The first thing that is wrong is "tunnel wg-red":
  the host 192.0.2.3 answers that its UDP port 51901 is closed
  How it knows: last handshake never
                ICMP port unreachable, in answer to one datagram
  What to do:   is the site's mesh running, and is it still behind this address? ...
```

| Step | What it looks at |
|---|---|
| configuration | What is missing under `wireguard mesh` and in each VRF's `wireguard-overlay` |
| clock | NTP, the time this router used before, and the times at which the other sites signed |
| own certificate, root | Keys and certificate in the key store, site ID, role, AS, route targets, dates, revocation, and whether the root is trusted here |
| mesh | Whether the worker runs, and what the kernel or the disk refuses |
| renewal | Whether the certificate [renews itself](#certificates-that-renew-themselves), from when and until when, and why it did not although it is due |
| revocation list | Which number is in force here, and which sites have another |
| issuer | On an anchor with one: until when it works, whether it is revoked or not trusted, whether it can take tokens, and whom it refused |
| own firewall | This router's own rules, evaluated for the mesh's UDP ports |
| underlay | The address of the source interface, its VRF, and the kernel's route to each anchor |
| enrollment port | On an anchor: the socket, the requests since the start, and whom it refused and why |
| anchor ... | Whether UDP gets there, enrollment, the handshake on the WireGuard port, the BGP session |
| renewal, join token, enrollment | On an anchor, for one site: enrolled, or what it asked for, why that was refused, or never heard of. Also a site that used its token and did not come |
| advertisement, certificate, VRFs | Whether the site is known here, why its advertisement was refused, whether a VRF is shared |
| NAT, tunnel ... | Endpoint, hole or relay, handshake, BFD |
| MTU | Whether a full packet fits the way out, and whether one reaches the site without being fragmented |
| VPN routes, firewall | Routes received, refused and why, selected and in the kernel; this router's rules for customers' packets |

- **It names a cause only when something shows it:** an error of the kernel, an ICMP answer, a refusal that this router
  recorded, a rule of its own. Otherwise the line says `UNKNOWN`, with what was measured and what it can be. That happens
  by design: an anchor does not answer a request that it refuses, and WireGuard is silent toward a wrong key. Then run the
  command **on the other side**, which knows what it refused.
- **Certificates end for different reasons, and the advice differs.** Before the time of `-renew-for` is over, a site
  needs an anchor with an issuer that answers, not the root key. A revoked one needs another serial. An issuer that ends
  needs a new certificate of its own, and the sites nothing.
- On a router with the keys of `mesh join` but without `wireguard mesh` in the configuration it says what of the join is missing.
- `warning` is something that works, or that concerns only a part, such as one of two anchors.
- **It changes nothing.** What it sends is listed after `Sent:`, at most one octet to the UDP ports of an anchor or site
  that does not answer, and some pings: one to such a host, up to three inside a tunnel. To other sites it sends only
  when you name one. One test runs at a time, for at most 30 seconds.
- It needs the local API socket, so it runs on the router, not from the web UI. The output has public addresses, site IDs
  and fingerprints, never a key or secret.
- On the small anchor the exit status is 0 when nothing is wrong and 1 otherwise.
- `POST /api/wgmesh/test` with `{"site": "ID"}` or `{}` gives the same as JSON ([cli-reference.md](cli-reference.md)).

Refusals are kept in memory, the last 64 (16 for requests without a valid certificate), and are forgotten when the site is accepted or
this router restarts. More symptoms are in [operations.md](operations.md#troubleshooting), the debug log has every refusal.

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

## Quality of service

With `qos pre-classify` under `wireguard mesh`, the QoS policy of the uplink sorts the packets
of all mesh tunnels by what is inside them. The class stays in the router: neither the
provider nor anybody on the way sees it. See [qos.md](qos.md#wireguard-classes-from-inside-a-tunnel).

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
`direct-peering stale-sites drop-after` seconds (default 60) without a session, and then no session is started to it. `stale-sites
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
sessions, certificate expiry, number of the revocation list, expiry of the issuer). The endpoint is not authenticated. The log warns once a day about any
certificate with less than seven days left, ours included; about one that [renews itself](#certificates-that-renew-themselves) only when
that is long overdue.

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
loses 1 to 7 of 440 to 520 pings, at most 1.2 seconds in a row). A BGP hold time of about 9 seconds is
too short for this: if the first handshake in `wg-ctl` is lost, WireGuard repeats it after 5 seconds, and in the
lab the direct session then ended and was back within a second. The default of 90 seconds leaves enough time. This works when the anchors are down, if the announcement reached the sites
first. Afterwards set `local-identity key MESH-B2` and `certificate CERT-B2` and delete the `next-`
lines.

An anchor rotates in the same way, and its sites follow by themselves: the root has certified the new
key for the same anchor. Leave the old key in the anchor's key store. For 30 days the anchor answers sites that
know only the old key and tells them the new one.

`show wireguard mesh` on a spoke names the new key when its `anchor` line still has the old one. Write it
into the line within those 30 days. You can do so before or after the switch. A spoke that was away for
longer, or a new one with the old line, gets no answer and needs the new line.

Rotate because of a **stolen** key by revoking its certificate as well ([a revocation list](#revoke-a-certificate)), and delete the key from the anchor's key store.

## Losing every anchor

Anchors are only needed to learn about *changes*, and only direct sessions keep the mesh alive without
them. **A route never outlives its BGP session**: when a session drops, the VPN routes it taught are
withdrawn at once.

Each site keeps the verified advertisements it has seen (`wg-site-cache.json`, public data,
re-verified on every load). When the last session with an anchor drops, those sites become **stale**. A
stale site is kept only while a direct eBGP session to it is established (see Direct peering). With no
direct session it is dropped, with its tunnels, after `direct-peering stale-sites drop-after` seconds
(default 60). The time counts from the end of its last direct session, so a session that breaks for a moment
can come back; a restart gets the same time from its start, so it can dial from the cache. It is also
dropped when:

- the certificate of a site expires, or it is [revoked](#revoke-a-certificate);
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

- All anchors must be bgprouter. Another BGP router cannot take part in discovery, which runs
  inside WireGuard ([details](wg-mesh-internals.md#14-compatibility-with-other-bgp-implementations)).
- All site IDs of a mesh are of one family. Both families of VPN routes run over either.
- Every anchor needs a public address. Two sites behind NAT need an anchor with `relay`; two NATs that
  both give another port per destination cannot be punched, and stay on it.
- RTT-based probe timing, TCP-AO on the mesh's sessions and MPLS option B are not supported.

The [design history](wg-mesh-design.md) includes future and superseded proposals.
