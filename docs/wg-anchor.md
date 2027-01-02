# A small anchor for the WireGuard mesh

The sites of a [WireGuard mesh](wg-mesh.md) find each other through an anchor: a machine with an address
that does not change. It can be a full bgprouter. When it is only a small rented server, run
`bgprouter anchor` there: the same program with the same configuration language, which runs only the
mesh, its BGP sessions and the enrollment of sites, and leaves the rest of the server alone.

| | Full router | Small anchor |
|---|---|---|
| Runs | everything that is configured | the mesh as an anchor, BGP inside of it, BFD, logging |
| Changes on its host | interfaces, routes, system files | [its own objects](#what-it-changes-on-the-server) only |
| VPN routes | passes them on, or not (`discovery-only`) | the same; `bgprouter anchor init` writes `discovery-only` |
| Relay for sites that are both behind NAT | yes, with `relay` | the same |
| Customer networks, VRFs | yes | no |
| Web UI, SSH server, DHCP, DNS, firewall, NAT | yes | no |

A mesh may have several anchors, small ones and full ones in any mixture. They need not know each other:
each site has one `anchor` line per anchor and joins all of them.

With `discovery-only` the sites learn of each other from the anchor and exchange their routes
over [direct sessions](wg-mesh.md#direct-sessions-between-sites), so each site needs `direct-peering`.
Customer packets go straight from site to site, with one exception that you turn on yourself: with
[`relay`](#relay-for-sites-behind-nat) the anchor passes on the packets of two sites that cannot reach each other. They stay
encrypted, and the anchor cannot read them. Without `relay` no customer packet passes through a `discovery-only` anchor.

## Before you start

- A Linux server, x86-64 or ARM64, with kernel 5.6 or newer (WireGuard) and nftables. Containers that share the
  host's kernel without WireGuard (some OpenVZ offers) do not work.
- A public address that does not change. IPv4, IPv6 or both.
- UDP ports 51819 (enrollment) and 51820 (WireGuard) open, at the provider's firewall too. When the server has a
  packet filter of its own, it must also accept TCP port 179 **on the interface `wg-ctl`**: the sites' BGP
  sessions arrive there, inside the tunnel. Never open port 179 to the Internet.
- For a [relay](#relay-for-sites-behind-nat) also the UDP ports 52000 to 52063, and the bandwidth: what is relayed comes in and
  goes out again.
- The right time (NTP): certificates have a beginning and an end.
- The mesh's **root key**. It belongs on a machine that is not on the Internet, never on the anchor. If you have none yet, make
  it there; the command prints the public key, which every site and anchor gets:

```sh
bgprouter mesh key generate -dir ./issuer ed25519 ROOT
```

The examples use the address 192.0.2.1, the site ID 10.255.0.1 and the AS 4200000001 for the anchor. The site ID is
an address of your choice that nothing else uses; each site and anchor has its own, and its own AS.

## With systemd

On the server, as root. Use `arm64` in place of `amd64` where it applies, and the address of this repository:

```sh
# 1. the programs it needs, and bgprouter
apt install iproute2 nftables        # or the like
url=https://github.com/OWNER/REPO/releases/latest/download
curl -fLO $url/bgprouter-linux-amd64 -fLO $url/bgprouter-linux-amd64.sha256 -fLO $url/bgprouter-anchor.service
sha256sum -c bgprouter-linux-amd64.sha256
install -m 755 bgprouter-linux-amd64 /usr/local/bin/bgprouter
install -m 644 bgprouter-anchor.service /etc/systemd/system/

# 2. its keys and configuration
bgprouter anchor init -address 192.0.2.1 -site-id 10.255.0.1 -asn 4200000001 -root-key ROOT_PUBLIC
```

`init` prints the command for the next step, with the anchor's public keys filled in:

```sh
# 3. on the machine with the root key: the anchor's certificate
bgprouter mesh cert issue -dir ./issuer -root ROOT -serial 1767225600 -site 10.255.0.1 -role anchor \
  -asn 4200000001 -wg WG_PUBLIC -sign SIGN_PUBLIC -valid 8760h > anchor.b64

# 4. on the server again, with anchor.b64
bgprouter mesh cert import SITE < anchor.b64
systemctl daemon-reload
systemctl enable --now bgprouter-anchor
bgprouter anchor health              # "sites can enroll"
```

The last lines that `init` prints are what each site needs; go on with [a site](#a-site).

`journalctl -u bgprouter-anchor` shows its log. The unit gives the program two rights only: `CAP_NET_ADMIN` for the
tunnel and `CAP_NET_BIND_SERVICE` for port 179 on the tunnel's address. It can write only to
`/etc/bgprouter` and `/run/bgprouter`.

## With Docker

The image `ghcr.io/OWNER/bgprouter-anchor` is for x86-64 and ARM64, with the tags `X.Y.Z` and `latest`. It holds the
program, `ip` and `nft`, no shell, and keeps everything in the volume `/etc/bgprouter`.

```sh
image=ghcr.io/OWNER/bgprouter-anchor:latest

# 1. its keys and configuration
docker run --rm -v bgprouter-anchor:/etc/bgprouter $image \
  anchor init -address 192.0.2.1 -site-id 10.255.0.1 -asn 4200000001 -root-key ROOT_PUBLIC

# 2. on the machine with the root key: the command that init has printed, which writes anchor.b64

# 3. import it, and start
docker run --rm -i -v bgprouter-anchor:/etc/bgprouter $image mesh cert import SITE < anchor.b64
docker run -d --name bgprouter-anchor --restart unless-stopped \
  --cap-drop ALL --cap-add NET_ADMIN \
  -v bgprouter-anchor:/etc/bgprouter -p 51819:51819/udp -p 51820:51820/udp $image
docker exec bgprouter-anchor bgprouter anchor health
```

`-address` is the server's public address, not the container's. `NET_ADMIN` is all that it needs: no `--privileged` and
no `/dev/net/tun`. It has `NET_ADMIN` only over the container's own network. The kernel module `wireguard` must be there;
where it is not loaded by itself, run `modprobe wireguard` on the server once.

The same for Docker Compose:

```yaml
services:
  anchor:
    image: ghcr.io/OWNER/bgprouter-anchor:latest
    restart: unless-stopped
    cap_drop: [ALL]
    cap_add: [NET_ADMIN]
    ports: ["51819:51819/udp", "51820:51820/udp"]
    volumes: ["bgprouter-anchor:/etc/bgprouter"]
volumes:
  bgprouter-anchor:
    name: bgprouter-anchor
```

A directory of the server in place of the volume works when root owns it: the container has no right to pass over
file permissions.

### The sites' real addresses

The anchor must see from which address and port a site comes: its limits against floods count by source.
Docker's published ports keep them, with two exceptions, in which every site seems to come from
Docker's own address:

- **IPv6 on a network without IPv6.** Docker's default network is such a one: IPv6 packets to a published port go through
  a proxy there. For sites that come over IPv6 give the container a network with IPv6:
  `docker network create --ipv6 anchor-net` and `--network anchor-net` (Compose: `enable_ipv6: true`).
- **Docker without its packet filter rules** (`"iptables": false`, some rootless setups).

`docker logs bgprouter-anchor` shows `from=` with each `site enrolled`. If that is not the site's address, use the
server's own network:

```sh
docker run -d --name bgprouter-anchor --restart unless-stopped --network host \
  --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE \
  -v bgprouter-anchor:/etc/bgprouter $image
```

Then `wg-ctl`, the routes and the packet filter table of [the list below](#what-it-changes-on-the-server) are on the server
itself, as with systemd, and `NET_ADMIN` is over the server's network. Port 179 needs `NET_BIND_SERVICE` there.

## Relay for sites behind NAT

Two sites that are both behind NAT cannot call each other. An anchor with a relay connects them: it passes their encrypted
packets on, and helps them to find a direct path, which works through most NATs. Then the relay is not used
any more. [How that goes](wg-mesh.md#two-sites-behind-nat) and all settings are the same as on a full router.

The relay is **off**. To turn it on:

1. Open the UDP ports 52000 to 52063, at the provider's firewall and in the server's own packet filter. With Docker they
   must be published too, which needs a new container: add `-p 52000-52063:52000-52063/udp` to `docker run`, or
   `"52000-52063:52000-52063/udp"` to `ports:` of Docker Compose. Or use `--network host`, see below.
2. Add the line to the anchor's configuration, in the running anchor with `bgprouter cli`
   (`docker exec -it bgprouter-anchor bgprouter cli`):

```
configure terminal
wireguard mesh
 relay
end
write memory
```

3. `show wireguard mesh relay` says that it is running, and lists the sites that use it.

The sites have `endpoint advertise ipv4 nat`, and need nothing else. The settings, all optional:

```
wireguard mesh
 relay                          ! the only switch
 relay port 52000 count 64      ! the ports; as many as one device of a site can have relayed peers
 relay rate-limit total 400000  ! kbit/s; also "site" and "pair"
 relay rendezvous-only          ! helps to find direct paths, and forwards nothing
```

**What the operator of this server sees.** For a pair that is relayed: which two sites, their public addresses, how much
they send each other and when. Not what: only the two sites have the keys, and a changed packet is refused by them.
For a pair with a direct path only that it exists. The anchor relays only for sites that are enrolled
with it and whose certificates are valid.

**What it costs.** No memory worth counting and little CPU, but each relayed octet twice: once in, once out. On a server
with a monthly traffic limit set `rate-limit total` to what you can spare, or use `rendezvous-only`.

**Published ports or the server's own network?** Both work, and with both the relay sees the sites' real addresses and ports, which it
needs to help them (with the [exceptions above](#the-sites-real-addresses)). But Docker starts a helper program for
each published port and IP version: 128 for the relay's 64 ports, which took 529 MB of memory in the lab although no packet went through
them. On a small server do one of these:

- `--network host`, as [above](#the-sites-real-addresses), with nothing published. **The best choice for a relay.**
- `"userland-proxy": false` in the server's `/etc/docker/daemon.json`, for all of its containers.
- Fewer ports: `relay port 52000 count 8` and `-p 52000-52007:52000-52007/udp`. A device of a site can then have 8 relayed peers.

## A site

Each site is a full bgprouter. Its complete setup is in [Provision each site](wg-mesh.md#provision-each-site) and
[Configure the routers](wg-mesh.md#configure-the-routers). In short, on the router:

```sh
bgprouter mesh key generate wireguard WG
bgprouter mesh key generate ed25519 SIGN
```

on the machine with the root key, with the two public keys that this printed:

```sh
bgprouter mesh cert issue -dir ./issuer -root ROOT -serial 102 -site 10.255.0.2 -role spoke -asn 4200000002 \
  -wg "$WG_PUBLIC" -sign "$SIGN_PUBLIC" -rt 65000:100 -valid 8760h > site.b64
```

and on the router again `bgprouter mesh cert import SITE < site.b64`, then in `configure terminal`:

```
wireguard mesh
 local-identity key WG
 signing key SIGN
 certificate SITE
 site-id 10.255.0.2
 source-interface GigabitEthernet0/0/0
 endpoint advertise ipv4 dynamic
 direct-peering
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
```

The `anchor` line is the one that `init` has printed. `show wireguard mesh` on the site shows the anchor as enrolled within
seconds, `show bgp summary` on the anchor has one session per site.

## Commands

| Command | Does |
|---|---|
| `bgprouter anchor [-config FILE] [-debug]` | Runs the anchor. The configuration is `/etc/bgprouter/config.json` unless given (the name is historical: it holds the usual configuration text). |
| `bgprouter anchor init -address A[,A6] -site-id ID -asn N -root-key KEY` | Makes the keys `WG` and `SIGN` and the configuration, and prints the next steps. Existing keys are used, an existing configuration is never replaced. |
| `... -shared-secret` in place of `-root-key KEY` | [Shared-secret mode](wg-mesh.md#less-secure-a-shared-secret-instead-of-an-offline-root), less secure and without certificates to issue: the secret is read from standard input. |
| `... -issuer` | The anchor also [renews the sites' certificates and takes join tokens](wg-mesh.md#certificates-that-renew-themselves). Makes the key `ISSUER` and prints one more step for the machine with the root key. |
| `... -relay-vpn-routes` | Leaves out `discovery-only`: the anchor passes VPN routes on, and sites need no `direct-peering`. |
| `... -router-id A` | Needed when the site ID is an IPv6 address. |
| `... -config FILE` | Another place; the keys are in `keys` beside it. |
| `bgprouter anchor check [-config FILE]` | Whether the anchor would run this configuration. Status 78 if not. |
| `bgprouter anchor health [-api SOCKET]` | Whether sites can enroll with the running anchor. Status 1 and the reason if not. |
| `bgprouter anchor test [-site ID] [-api SOCKET]` | [Checks the whole chain](wg-mesh.md#troubleshooting), or what concerns one site, and says what is wrong first and what to do. It changes nothing. Status 1 if something is wrong. `test wireguard mesh` in the CLI is the same. |
| `bgprouter cli` | The usual CLI: `show wireguard mesh`, `show bgp summary`, `configure terminal`, `write memory`. In a container: `docker exec -it bgprouter-anchor bgprouter cli`. |

**Health** is what the image's health check asks. It fails when no site can enroll: the certificate is missing, not valid
yet or expired, a key is gone, the enrollment or WireGuard port is taken, the tunnel cannot be made, or BGP does not listen. It does not fail because no site is connected,
or because of trouble with one site.

## What the configuration may contain

`bgprouter anchor` is strict: a configuration with a line that it does not run is **refused**, with the names of the lines. It
does not start (exit status 78, and systemd does not try again), and `configure terminal` does not take such a line. A router ignores nothing silently either, but an anchor
that dropped `interface`, `firewall` or `ip route` lines would leave you with a server that does not do what its configuration says.

| Accepted | Not accepted, for example |
|---|---|
| `router-id`, `api socket`, `service ...`, `configuration mode exclusive`, `archive` with `maximum` | `hostname`, `clock`, `ntp`, `username`, `ip http`, `ip ssh`, `event manager` |
| `logging` to console, buffer and servers | `logging persistent`, servers in a VRF |
| `wireguard mesh` with `role anchor` and everything that belongs to an anchor, `relay` with its settings included | `role spoke`, `direct-peering`, `vrf`, `endpoint advertise ... nat` |
| `router bgp` with timers, `neighbor`, `bgp listen range` and address families; each neighbor and range needs `transport overlay` (the sites' sessions need none of this: they are made by themselves) | `network`, `redistribute`, `bgp listen ADDRESS`, `bgp graceful-restart`, neighbors outside the mesh |
| `bfd` with profiles, prefix lists, community and AS path lists, `route-map` | `interface`, `vrf`, `ip route`, `ip routing`, `firewall`, every other protocol and service |

A configuration that one release of the small anchor accepts is accepted by later ones, too. It also runs on a full
router with the same meaning, so an anchor can move from one to the other with its configuration and `keys`.
Not everything of a router's configuration fits the other way; `anchor check` names what does not.

Orders that would act on the server are refused through the CLI and the API as well: `reload`, `install`, setting the clock.
Restart it with systemd or Docker.

## What it changes on the server

| What | When |
|---|---|
| Interface `wg-ctl` (WireGuard) with the site ID as a /32 or /128 | while it runs |
| A host route per enrolled site: `SITE-ID dev wg-ctl proto 196 metric 196` | while it runs |
| nftables table `inet bgprouter_wg`, which lets only the mesh's BGP and BFD through `wg-ctl` | while it runs |
| UDP ports 51819 and 51820 on all addresses, TCP port 179 on the site ID only | while it runs |
| UDP ports 52000 to 52063, on the addresses that it advertises, or on all when the server does not have them itself (NAT, Docker) | while it runs with `relay`; without that line none of them is open |
| `/run/bgprouter`: the CLI's socket | while it runs |
| `/etc/bgprouter`: configuration, its archive, `keys/`, `wg-mesh-state.json`, `wg-site-cache.json`, `wg-enroll.json`, `wg-paths.json`, `wg-issuer.json` with an issuer | stays |

Nothing else: it sets no kernel parameter (forwarding stays as it is), no other interface, address, route or rule, no
default route, no host name, DNS server, time, user or SSH setting, no other nftables table. It removes nothing that it finds, not at the start and not at the end.

One kernel parameter changes without it: Linux itself sets `net.ipv4.conf.all.send_redirects` to 0 when the first
WireGuard interface of a server comes up, whichever program made it, and leaves it so. The parameter of each interface
(`net.ipv4.conf.eth0.send_redirects`) still decides as before, so nothing changes unless you have turned that off.

After a crash its tunnel stays; the next start takes it over. To remove everything by hand:

```sh
systemctl disable --now bgprouter-anchor
ip link del wg-ctl; nft delete table inet bgprouter_wg      # only after a crash
rm -r /etc/bgprouter /usr/local/bin/bgprouter /etc/systemd/system/bgprouter-anchor.service
```

## Update, move, renew

- **Update with systemd:** put the new program in place (`install`, as above) and `systemctl restart bgprouter-anchor`.
- **Update with Docker:** `docker pull`, `docker rm -f bgprouter-anchor`, and the same `docker run` again. The volume holds its identity.
- Either way the sites notice and are back by themselves, in the lab within 15 seconds. Traffic between sites goes on meanwhile.
- **Move to another server:** stop the anchor, copy `/etc/bgprouter` (it holds private keys) and start it there. With another public address change its
  `endpoint advertise` line and the `anchor` line of each site.
- **Renew the certificate** before it ends: `init` proposes one year, and health fails when it has expired. Issue
  a new one with another serial, import it under a new name and change it in the running anchor:
  `configure terminal`, `wireguard mesh`, `certificate SITE2`, `end`, `write memory`.
  An anchor made with `init -issuer` renews its own certificate and those of its sites. What is left is the issuer's certificate,
  once a year: `mesh issuer issue` with a new serial, `mesh issuer import ISSUER-CERT2`, and the line `issuer key ISSUER certificate ISSUER-CERT2`.
- **Revoke a site:** `bgprouter mesh crl import < list.b64` on the anchor ([revocation lists](wg-mesh.md#revoke-a-certificate)).
- **Change its key:** as [on any router of the mesh](wg-mesh.md#rotating-a-sites-wireguard-key).

Back up `/etc/bgprouter`. Without its key `WG` every site needs a new `anchor` line.

## Troubleshooting

Start with `bgprouter anchor test`, in a container `docker exec bgprouter-anchor bgprouter anchor test`. When one site does not get
in, add `-site ID`: the anchor says nothing over the network about a request that it refuses, but here it tells which
one and why: an enrollment, a renewal or a join token. It also warns when the issuer's own certificate ends soon. [More about the command](wg-mesh.md#troubleshooting).

| Symptom | Cause and remedy |
|---|---|
| It ends at once with status 78, `the small anchor does not run: ...` | The configuration has lines for a router. Remove the lines it names, or run the full router. |
| `unhealthy`, or `bgprouter anchor health` fails | The message is the reason. `certificate`: import it, or renew it, and look at the server's time. `enrollment port`, `address already in use`: another program has the port. `operation not permitted`: `NET_ADMIN` is missing. `not supported`: the kernel has no WireGuard; `modprobe wireguard`. |
| Healthy with `--network host`, except that `bgp` does not run | Port 179 needs `--cap-add NET_BIND_SERVICE` there. |
| Healthy, but no site enrolls | `show wireguard mesh` on the anchor counts requests and names the last one refused. None at all: UDP 51819 does not get through, at the provider or at the server's packet filter. |
| Sites enroll, but BGP stays down | UDP 51820 does not get through, or the server's packet filter (`ufw`, `firewalld`) drops TCP port 179 on `wg-ctl`: `ufw allow in on wg-ctl to any port 179 proto tcp`. |
| Every site comes from the same address, such as 172.17.0.1 | [Docker's proxy](#the-sites-real-addresses). |
| A site's `mesh join` gets no answer | `bgprouter anchor test` on the anchor names the reason at `join token`, and what to do: the token may be used, expired or revoked, or made for another issuer. `no issuer` means that the line `issuer` is missing or does not work. |
| Sites behind NAT say `no direct path: both sites are behind NAT, and no anchor offers a relay` | The line `relay` is missing. `show wireguard mesh relay` on the anchor says so, or why it does not run. |
| `show wireguard mesh relay` says running, but the sites are `not registered` or stay at `No path yet` | UDP 52000 to 52063 do not get through: the provider's firewall, the server's, or ports that Docker does not publish. |
| `site enrolled` for all, but sites have no routes | The anchor is `discovery-only` and the sites have no `direct-peering`. |
| `permission denied` for a file in the container | The directory given as the volume does not belong to root. |

## How it works

[wg_anchor.go](../wg_anchor.go) selects; there is no second start path. The daemon starts as the router does, with these differences:

- The reconciler gets only the units of `anchorUnits`. A new service of an anchor is one more name there and its lines
  in `anchorLines`.
- The routing table has no kernel behind it: BGP cannot put a route into the host, whatever its configuration
  says. Only the mesh writes its own host routes.
- What a router does at its start to take over from an earlier process (removing tunnels, tables and routes that look like its own) is left out,
  as are the watchers of interfaces and routes, live upgrades and kernel patches.
- `admitConfig` is asked wherever a configuration is started, applied, merged or saved. It judges the rendered text, so
  that a new command is refused until somebody adds it to `anchorLines`. Lines may be added there, never taken away:
  `testdata/config-compat/*-small-anchor*.cfg` must keep loading in this mode (`TestAnchorConfigurationsStillRun`).
- BGP listens on the site ID instead of every address. The address comes to `wg-ctl` later than the socket, which is therefore opened with `IP_FREEBIND`.
- The API takes only the orders in `anchorOrders`; reading is always possible.

[anchor/build.sh](../anchor/build.sh) builds the programs and [anchor/Dockerfile](../anchor/Dockerfile) the image, both for ARM64 without emulation. The lab is
`bash lab/test.sh anchor` ([lab/anchor/verify.sh](../lab/anchor/verify.sh)).
