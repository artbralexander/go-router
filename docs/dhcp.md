# DHCP, relays and router advertisements

This guide covers the address services of the router: the DHCPv4 server, DHCP relay
agents for IPv4 and IPv6, the WAN's DHCPv4 client and its DHCPv6 prefix delegation
client, and IPv6 router advertisements. The DHCPv6 address server has its own section in
[home-router.md](home-router.md#dhcpv6-address-server). Command syntax and the JSON keys
are in [configuration.md](configuration.md#dhcpv4-server); show commands and endpoints in
[cli-reference.md](cli-reference.md).

Nothing here runs until it is configured: no pool, no relay, no client, no RA.

## DHCPv4 server

### Pools

A pool is one of two kinds:

- **Interface pool:** named after a LAN interface (`ip dhcp pool lan0`). It serves that
  interface's primary (first) subnet, and the router's address there is the server
  identifier and, unless `default-router` says otherwise, the default router.
- **Network pool:** any name, with `network A.B.C.D/M` and optionally `vrf NAME`. It
  serves every interface of that VRF with an address in the network (a secondary
  subnet, for example), and clients behind relay agents whose `giaddr` (or RFC 3527
  link selection address) is in the network.

```text
ip dhcp excluded-address 192.168.1.1 192.168.1.9
ip dhcp pool lan0
 address range 192.168.1.100 192.168.1.199
 dns-server 192.168.1.1
 domain-name home.example
 lease 0 12 0
 address 192.168.1.10 hardware-address 0011.2233.4455
!
ip dhcp pool branch
 network 10.20.0.0 255.255.255.0
 address range 10.20.0.100 10.20.0.199
 default-router 10.20.0.1
```

Address selection, in order: the client's reservation; its current lease; its expired
lease; the address it asks for, if free; an address never leased; the address whose
lease expired longest ago. A pool with no free address offers nothing, counts it in
`show ip dhcp server statistics`, shows `exhausted` in `show ip dhcp pool`, and logs
`pool exhausted` at most once a minute.

Never handed out dynamically: the network and broadcast addresses, the router's own
address, the pool's default routers, excluded ranges, and addresses outside the ranges.

Reservations (`address IP hardware-address MAC` or `address IP client-id HEX`) are
matched by client identifier when both the request and the reservation have one, else
by MAC address. A reserved address may lie outside the ranges.

### Options

| Command | Option |
|---|---|
| `default-router` | 3, up to 8 addresses |
| `dns-server` | 6, up to 8; default: the router's address when `ip dns server` runs |
| `domain-name` | 15 |
| `domain-search` | 119 (RFC 3397) |
| `classless-static-route P G` | 121 (RFC 3442), up to 32 routes |
| `lease D H M` / `lease infinite` | 51, with T1 = 1/2 and T2 = 7/8 of it |
| `next-server`, `bootfile`, `bootfile-arch N FILE` | siaddr, file field and option 67 by client architecture (option 93) |
| `option N ip|hex|ascii ...` | any other option; it replaces a built-in one with the same code |

Codes the server manages itself (0, 1, 50-55, 57-59, 61, 82, 255) are refused. Replies
are kept within the size the client accepts (option 57, else 576 bytes): options the
client did not ask for are dropped from the end first.

Hosts that ignore option 121 when option 3 is present follow RFC 3442: if you send
classless routes, include the default route among them (`classless-static-route
0.0.0.0/0 GW`).

### Leases, persistence and clearing

`ip dhcp database FILE` saves the leases after each change and at shutdown (written to a
temporary file, synced and renamed; mode 0600, since it holds MAC addresses and host
names) and reads them at start. A pool whose range changes keeps the leases inside its
subnet; a client whose address is no longer in a range gets a NAK when it renews and a
new address on its next DISCOVER.

Changes to ranges, options, reservations and lease times are applied to the running
server: no socket is reopened and other pools are not touched (the log says `pools
updated in place`). Adding or removing pools, moving them to other interfaces, networks
or VRFs, changing the lease file, or starting or stopping the DNS server restarts the
DHCP server; the leases are carried over.

```text
show ip dhcp binding [A.B.C.D]          ! leases: address, client, expiry, type, state, pool, host name
show ip dhcp pool [NAME]                ! ranges, total, leased, offered, reserved, declined, exhausted
show ip dhcp conflict                   ! addresses quarantined after a DECLINE
show ip dhcp server statistics          ! messages by type, relayed, dropped, malformed, exhausted
clear ip dhcp binding * | A.B.C.D       ! forget leases (the client asks again when it renews)
clear ip dhcp pool NAME binding * | A.B.C.D
clear ip dhcp conflict * | A.B.C.D
clear ip dhcp server statistics
```

A DECLINE quarantines the address for ten minutes, but only from the client the address
was offered or leased to, and only when it names this server or none.

### Lease API for other services

The DNS service and scripts read the leases from `GET /api/dhcp/leases` (or, in the
daemon, `DHCPServer.Leases()` and `DHCPServer.Hosts()`): each entry has `interface`,
`pool`, `vrf`, `ip`, `mac`, `client_id`, `hostname`, `domain`, `expires` (time left),
`expires_at` (RFC 3339), `state` (`active`, `offered`, `expired`) and `type`
(`automatic` or `manual`).

## DHCP relay

```text
ip dhcp relay information option
ip dhcp relay information policy replace
interface lan5
 ip address 10.5.0.1 255.255.255.0
 ip helper-address 10.0.0.53
 ip helper-address vrf red 172.16.0.53
 ipv6 dhcp relay destination 2001:db8::547
```

- **IPv4:** requests from clients on the interface are sent to every helper address with
  `giaddr` set to the interface's primary address and the hop count raised (requests
  that already passed 16 relays are dropped). Replies from a server, to port 67, are matched to
  the interface by `giaddr` and broadcast or unicast to the client as the request asked.
- **Option 82:** with `ip dhcp relay information option` the relay adds the circuit ID
  (the interface name) and the remote ID (the host name, else the router ID).
  `policy` decides what happens to requests that already carry option 82: `replace`
  (the default), `keep`, or `drop`. Replies must carry our option back and it is
  removed before the client sees it; `no ip dhcp relay information check` accepts
  replies without it.
- **Servers in other VRFs:** `ip helper-address vrf NAME` and `global` send the request
  in that VRF; replies come back on the same VRF socket.
- **DHCPv6:** see [DHCPv6 relay agent](#dhcpv6-relay-agent) below.
- An interface either relays or serves: a relay on an interface with a DHCP pool, on
  the DHCP WAN, or (for IPv6) on an interface with a DHCPv6 pool is refused.

`show ip dhcp relay` (and `GET /api/dhcp/relay`) lists each relay interface, its address and servers,
the option 82 settings, and counters of forwarded, returned and dropped messages.

The DHCPv4 server answers relayed requests itself through network pools, so one router
can relay for its access interfaces and another serve them.

### UDP broadcast forwarding

```
ip forward-protocol udp 9                ! Wake-on-LAN
ip forward-protocol udp netbios-ns       ! names: time, tacacs, domain, tftp, netbios-ns, netbios-dgm
interface lan5
 ip helper-address 10.6.0.255            ! another subnet's broadcast: the router broadcasts there
 ip helper-address 192.0.2.10            ! or a server
```

As on IOS, `ip forward-protocol udp PORT` makes the interfaces with `ip helper-address`
forward the UDP broadcasts they receive for that port (to 255.255.255.255 or to the
interface's subnet broadcast) to each helper address. The datagram keeps the client's
source address and port; its TTL is one less; the server's answer goes straight to the
client. A helper that is the broadcast address of a connected subnet makes the router
broadcast the datagram on that subnet, which is what VyOS's `broadcast-relay` does
between segments.

- Unlike IOS, no port is forwarded by default (IOS forwards TFTP, DNS, time, NetBIOS and
  TACACS as soon as a helper is set): only the listed ports are. DHCP (67, 68) cannot be
  listed: the relay agent above handles it, with `giaddr`.
- The helpers are the interface's `ip helper-address` entries, in the same routing table:
  the interface's VRF, `vrf NAME`, or `global`.
- A broadcast the router sends on a segment reaches its own sockets on that interface
  too; the forwarder recognises its own datagrams for two seconds and does not forward
  them again, so two segments that name each other's broadcast address do not loop.
  Datagrams with TTL 1 are dropped.
- Under `input-policy drop`, the router opens the listed ports on the helper interfaces.
- `show ip forward-protocol` lists the ports, each interface's helpers and the counters
  (received, forwarded, dropped for TTL and as the router's own, send errors);
  `GET /api/ip/forward-protocol`. On VPP the helper interfaces run in kernel mode,
  as for the DHCP relay. IPv4 only.

### DHCPv6 relay agent

```text
ipv6 dhcp-relay option remote-id                  ! optional: insert option 37
interface acc
 ipv6 address 2001:db8:5::1/64
 ipv6 dhcp relay destination 2001:db8:9::1        ! one or more servers or relays
 ipv6 dhcp relay destination vrf red 2001:db8:1::547
 ipv6 dhcp relay destination ff05::1:3 upl        ! multicast: name the interface
```

- Client messages (and Relay-forward messages from agents further down) are wrapped in
  a Relay-forward (RFC 8415 section 19) and sent to every destination, in the
  interface's VRF unless `vrf NAME` or `global` says otherwise. The link address is the
  interface's first global address (zero when relaying another agent's message), the
  peer address the sender's, and the Interface-Id option the interface name. A message
  whose hop count has reached 8 is dropped (counter `hop-limit6`).
- The Relay-forward leaves with a global address of the interface the route to the
  server uses (the destination's `interface` if it names one). While that address is
  still tentative (duplicate address detection, about a second after it was added or
  the link came up), the agent waits up to 3 s for it (counter `source-wait6`) instead of
  letting the kernel pick another interface's address, which the server might answer
  where the reply cannot come back; after 3 s the kernel chooses.
- `ipv6 dhcp-relay option remote-id` adds the Remote-Id option (RFC 4649) with enterprise
  number 0 and the host name (or the router ID). The command is our own, in the IOS style.
- Relay-reply messages are matched to the interface by the Interface-Id (or the link
  address) and their contents sent to the peer, port 546 (547 for an agent).
- **Prefix delegation through the agent (as IOS):** when a Reply carries an IA_PD, the
  agent routes each prefix through the peer (the requesting router's link-local address,
  or the next agent down) on that interface, protocol `dhcp6-pd` in the interface's VRF,
  for the prefix's valid lifetime; Renew replies extend it. The route goes when the
  server sends the prefix with lifetime 0, when the client's Release or Decline passes
  through the agent, when the lifetime ends, and when the relay is removed or restarted
  (a router behind it gets its route back at its next renewal). `show ipv6 dhcp relay
  binding` lists these prefixes. Any server works: the lab runs it against Kea.

## WAN DHCPv4 client

`ip address dhcp [hostname NAME]` on the WAN interface runs the RFC 2131 client. It
sends its broadcasts from 0.0.0.0 and reads the server's replies through a packet socket
bound to the WAN interface (with a kernel filter for UDP port 68), so other interfaces'
addresses and reverse-path filtering do not matter. Renewals and the release are unicast
through an ordinary UDP socket once the client has its address.

```text
interface eth0
 ip address dhcp hostname gw
 ip dhcp client client-id ascii gw-wan
 ip dhcp client vendor-class ascii bgprouter
 ip dhcp client default-router distance 10
 ip dhcp client classless-static-route
```

- **Routes:** the default route from option 3, at distance 254 unless
  `default-router distance` says otherwise. With `classless-static-route`, the routes in
  option 121 replace it (RFC 3442) at the same distance; a gateway 0.0.0.0 makes an
  on-link route.
- **Timers:** T1 and T2 from the server are used if 0 < T1 < T2 < lease; otherwise the
  defaults of half and seven eighths of the lease apply. Failed attempts are retried
  with a backoff from 4 to 30 seconds.
- **Restart:** the client asks for its previous address first (INIT-REBOOT).
- **Release:** removing `ip address dhcp` (or changing the client) while the router runs
  sends a DHCPRELEASE and removes the address and routes. When the router itself stops,
  the lease is kept so that a restart gets the same address.
- `show wan` (`GET /api/wan`) shows the state, address, server, lease, renewal and
  rebinding times, distance and installed routes.

## DHCPv6 server additions

The DHCPv6 address server (IA_NA) is described in
[home-router.md](home-router.md#dhcpv6-address-server). Two additions:

- **Reservations by DUID:** `address 2001:db8:1::50 client-id DUID` in an `ipv6 dhcp
  pool`; in a delegated pool the address is a host ID (`::50`) that follows the prefix.
- **Clearing:** `clear ipv6 dhcp binding *|X:X::X` (`POST /api/dhcp6/clear`).

The server also delegates prefixes and answers relayed messages; see the next section.

## DHCPv6 prefix delegation server

The router delegates prefixes to downstream routers (RFC 8415 IA_PD), with the IOS
commands: prefixes come from an `ipv6 local pool`, a DHCPv6 pool hands them out with
`prefix-delegation pool`, and `prefix-delegation PREFIX DUID` reserves one for a client.

```text
ipv6 local pool CUST 2001:db8:100::/48 56
ipv6 local pool FAR 2001:db8:300::/48 56
ipv6 dhcp database /var/lib/bgprouter/dhcp6.json
!
ipv6 dhcp pool eth2                          ! downstream routers on eth2
 prefix-delegation pool CUST lifetime 86400 43200
 prefix-delegation 2001:db8:200::/48 0003000102aabbccddee
!
ipv6 dhcp pool far                           ! downstream routers behind a relay agent
 link-address 2001:db8:5::/64
 prefix-delegation pool FAR
```

**When to use it:** an upstream router or small ISP edge that numbers customer or branch
routers: each asks with its WAN PD client (on bgprouter `ipv6 dhcp client pd`) and gets a
prefix; the delegating router routes it to them.

**How it works:**

- **Pools.** A pool named after an interface serves the routers on that link, from
  link-local addresses, over the interface's multicast socket. Its address range is
  optional when it delegates. A pool with `link-address` serves only relayed requests
  (Relay-forward, port 547 unicast to any of the router's addresses) whose relay agent
  nearest the client has a link address in that prefix; the longest such prefix wins.
  `vrf NAME` says the relayed requests arrive in that VRF (the server listens on port 547
  in each VRF that has such a pool). Requests relayed by an agent on the pool's own link
  (a Relay-forward from port 547) are handled the same way.
- **Allocation.** A client's reservation first (if no one else holds it), then a free
  prefix it asked for (an IA Prefix hint of the assigned length inside the local pool),
  then the first free prefix of the local pool. Prefixes overlapping a binding or another
  client's reservation are never handed out. Several DHCPv6 pools may share one local pool.
- **Messages.** Solicit holds the prefix for 60 seconds without a route (or binds it at
  once with Rapid Commit); Request binds it; Renew and Rebind extend it (Renew for an
  unknown IA gets NoBinding, Rebind may bind a free prefix the client still names);
  Release frees it; Decline frees its route and holds the prefix back for 10 minutes.
  A prefix the configuration no longer allows is returned with lifetime 0, next to the
  new one. Lifetimes default to IOS's 30 days valid and 7 days preferred; T1 and T2 are
  half and four fifths of the preferred lifetime. IA_NA and IA_PD can be in one message;
  a pool without delegation answers IA_PD with NoPrefixAvail.
- **Routes.** A bound prefix is routed through the requesting router: its link-local
  address on the pool's interface, or, for a relayed request, the relay agent's address
  when that agent is on one of the router's connected networks (otherwise the agent
  nearest the client routes it, as below). The route is protocol `dhcp6-pd`, distance 1,
  in the RIB of the pool's VRF (an interface pool: the interface's VRF), so it shows in
  `show ipv6 route` (code `D`) and goes to the kernel or VPP like any route; it is not
  picked up by `redistribute static`. It is removed on Release, Decline, expiry,
  `clear ipv6 dhcp binding`, when a configuration change takes the prefix out of its pool
  or removes the pool, and when the server stops.
- **Persistence.** With `ipv6 dhcp database FILE`, bindings are written atomically after
  every change; at start the server takes back the unexpired ones the configuration
  still allows and installs their routes at once, before any client renews. Without a
  database they still survive a restart of the DHCPv6 service (a configuration change)
  but not of the router. Lifetime and reservation changes are applied in place; adding
  or removing interface pools, relayed-pool VRFs or address ranges restarts the service
  (bindings kept).
- **Server DUID.** An interface pool uses the interface's DUID-LL; a relayed pool a
  DUID-UUID derived from its name, so clients renewing through the relay keep talking to
  the same server identity across restarts.

`show ipv6 dhcp binding` lists the delegated prefixes after the address leases, with the
pool, the next hop (`-` when the server does not route it) and the VRF; `show ipv6 local
pool` shows free and delegated prefixes per local pool; `show ipv6 dhcp statistics`
counts messages and delegation events; `clear ipv6 dhcp binding X:X::X/M` removes one
delegation and its route (the router holding it gets NoBinding at its next Renew and
solicits again).

**Limits:** prefixes are delegated from configured local pools only (no sub-delegation of
a prefix the WAN received); one prefix per IA_PD; no `iaid` or per-reservation lifetimes
on `prefix-delegation PREFIX DUID`; no DHCPv6 failover; the delegated route is not
withdrawn when the requesting router's link goes down (it expires or is released).

## DHCPv6 prefix delegation client

`ipv6 dhcp client pd [hint ::/56]` on the WAN asks for a prefix, and every LAN with
`ipv6 address dhcp-pd subnet-id N` gets the N-th /64 of it as `<prefix>::1/64`, which the
RA daemon advertises. When the delegated prefix changes, the old LAN addresses are
removed and the old prefix is advertised with lifetime 0, so hosts deprecate the
addresses they formed from it. When the PD client is removed while the router runs
(also on an Ethernet WAN, not only PPPoE), the LAN addresses are removed and the prefix
withdrawn from the RAs. Removing the client while the router runs also sends a Release, so the
delegating server frees the prefix and its route at once (not at router shutdown).

With [multi-WAN](multi-wan.md#ipv6-prefix-delegation-on-several-uplinks), every DHCP
uplink may carry `ipv6 dhcp client pd`: each LAN with `dhcp-pd subnet-id N` then gets
subnet N of each delegated prefix, the RAs advertise all of them, and a prefix whose
uplink is down is advertised deprecated (preferred lifetime 0). The DHCPv6 server's
`address delegated` pools follow the first WAN interface's prefix only.

## Router advertisements

```text
interface lan0
 ipv6 nd ra
 ipv6 nd ra interval 60 20
 ipv6 nd prefix 2001:db8:1::/64 3600 1800
 ipv6 nd prefix 2001:db8:2::/64 off-link
 ipv6 nd router-preference high
 ipv6 nd ra dns server 2001:db8:1::53
 ipv6 nd ra dns search-list home.example
 ipv6 nd ra route 2001:db8:100::/48 preference low lifetime 900
 ipv6 nd ra suppress
```

- **Prefixes:** without `ipv6 nd prefix` the interface's /64s are advertised for SLAAC
  (valid 30 days, preferred 7 days). `ipv6 nd prefix P` lists prefixes instead; with
  `VALID PREFERRED` (seconds or `infinite`), `off-link` (clears the L flag) and
  `no-autoconfig` (clears the A flag) it sets them per prefix. A prefix with autoconf
  must be a /64. Delegated prefixes are added by the PD client.
- **Timing:** `interval MAX [MIN]`: unsolicited RAs at a random time between MIN (default
  MAX/3, at most 0.75 MAX) and MAX (default 200 s). The first three come at most 16 s
  apart. `lifetime` sets the router lifetime (default 3 x MAX, at most 9000 s);
  `no-default-route` sends 0.
- **Router preference** (RFC 4191): high, medium or low; sent only with a non-zero
  router lifetime.
- **Route information** (RFC 4191): `ipv6 nd ra route P [preference ...] [lifetime
  S|infinite]`, up to 16; the lifetime defaults to 3 x MAX.
- **DNS:** RDNSS (`dns server`, or the router's own address on each prefix when `ip dns
  server` runs and no server is given) and DNSSL (`dns search-list`), both with a
  lifetime of 3 x MAX. The router's own addresses it advertises are what
  `RADaemon.DNSAddrs()` returns, so the DNS forwarder can listen exactly there.
- **Other options:** MTU, the M and O flags, PREF64 (`nat64-prefix`).
- **Suppression:** `ipv6 nd ra suppress` stops periodic RAs but answers router
  solicitations; `suppress all` sends none. Hosts keep the router until the lifetime
  of the last RA they saw runs out.

`show ipv6 ra` (`GET /api/ra`) lists each interface's prefixes (with lifetimes and flags),
DNS servers, search list, routes, preference and suppression.

## VRFs, firewall and VPP

- **VRFs:** interface pools follow the interface's VRF; network pools name theirs.
  Excluded addresses are per VRF (`ip dhcp excluded-address vrf NAME ...`). Relay
  servers may be in any VRF. RAs follow the interface.
- **Firewall:** with `input-policy drop` the router opens UDP 67 on pool interfaces, UDP
  67 from port 67 (relayed requests) when a network pool exists, UDP 67 on relay
  interfaces and server replies to them, the DHCPv6 equivalents on port 547, and UDP 68
  on the DHCP WAN.
- **VPP dataplane:** interface pools and relay interfaces need the client broadcasts,
  which VPP does not hand to the kernel, so those ports run in kernel mode
  (`show dataplane` names "DHCP server", "DHCP relay" or "DHCPv6 relay"). Network pools
  answer relayed requests sent to the router's address and need no kernel port. A
  DHCPv6 pool that delegates prefixes on an interface puts that port in kernel mode too
  ("DHCPv6 prefix delegation"): the requests are multicast, and the delegated routes
  through link-local next hops are then forwarded by the kernel. A relayed pool needs no
  kernel port: its requests are unicast UDP, which VPP punts, and its routes through the
  relay agent are programmed in VPP like any other.
- **Firewall (DHCPv6):** with `input-policy drop`, an interface pool also accepts
  Relay-forward from port 547 on its interface, and relayed pools accept UDP 547 from
  port 547 from anywhere.

## Troubleshooting

| Symptom | Check |
|---|---|
| A client gets no address | `show ip dhcp pool`: `exhausted`? `show ip dhcp server statistics`: are DISCOVERs counted? The firewall rules above with `input-policy drop`. |
| A client behind a relay gets no address | A network pool whose network holds the relay's `giaddr`, in the VRF the request arrives in; a route back to the relay; `show ip dhcp relay` on the relay router. |
| A client keeps its old address after a range change | It is moved when it next renews (a NAK at T1, half the lease) or restarts its DHCP client. |
| WAN gets no lease | `show wan` state and the log line `no lease`; the server must answer on the WAN's link. |
| Hosts do not use the router for IPv6 | `show ipv6 ra`: suppressed? Router lifetime 0 (`no-default-route`)? |
| A downstream router gets no prefix | `show ipv6 dhcp statistics`: `pd-no-prefix` (local pool exhausted, `show ipv6 local pool`), `no-pool` (relayed: no `link-address` holds the relay's link address, or wrong `vrf`); the pool needs `prefix-delegation pool` or a reservation for its DUID; under `input-policy drop` the rules above. |
| A delegated prefix is bound but unreachable | `show ipv6 dhcp binding`: `Via` `-` means a relayed request whose agent is not on a connected network; that agent (or a static route) must route it. `show ipv6 route` for the `dhcp6-pd` route; the downstream router needs a default route back (`ipv6 address autoconfig` on its WAN). |
| A relay agent does not route a delegated prefix | `show ipv6 dhcp relay binding`; the server's Reply must pass through the agent (Relay-reply), not go to the client directly. |


## Labs

- `lab/dhcp/verify.sh`: real busybox clients against the server (options, exclusions,
  exhaustion, reservations, clear, restart persistence), a relay router with option 82,
  an in-place range change, and a CPE whose WAN client must send from 0.0.0.0 with a LAN
  address present and strict rp_filter. Run it in a privileged container without
  networking that has bgprouter, iproute2, busybox udhcpc and tcpdump:
  `docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/dhcp/verify.sh`.
- `lab/dhcp/pd-renumber.sh`: the WAN's PD client against Kea, which then renumbers
  (restarts with another pool and no memory of the delegation): the LAN moves to the new
  prefix, hosts deprecate the old addresses, the RA's DNS address follows; then RA
  options (preference, search list, route information, off-link prefix) as `rdisc6` and
  the host's kernel see them, and `suppress all`. Runs in the QA image:
  `docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" bgplab-qa bash /lab/dhcp/pd-renumber.sh`.
- `lab/dhcp/pd.sh`: the prefix delegation server and the DHCPv6 relay agent with real
  clients: two downstream bgprouters (WAN PD clients), one directly and one behind a
  bgprouter relay; routes on server and relay, hosts behind both reaching the server
  through their delegated prefixes, restart persistence (routes back before any renewal),
  Release through the relay, the relay in front of Kea (Interface-Id and Remote-Id seen by
  Kea, the agent routing Kea's delegation), clear, an in-place lifetime change and pool
  removal. QA image: `docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" bgplab-qa bash /lab/dhcp/pd.sh`.
- `lab/dhcp-dns.sh` (DHCP names in DNS), `lab/verify-dhcp6.sh` (DHCPv6), and the QA
  scenarios `bash lab/scenarios/run.sh home` (WAN client against Kea and dnsmasq).
