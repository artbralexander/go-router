# Home-router services

Besides routing protocols, bgprouter can act as a home or branch gateway: it takes an
address from the ISP, numbers the LAN, hands out addresses, answers DNS, and runs a
stateful firewall with NAT. The syntax is in [configuration.md](configuration.md#home-router-services);
[ios_test.go](../ios_test.go) (`homeRouterIOS`) is a complete example.

## Services in VRFs

Apply `vrf forwarding NAME` to each WAN or LAN interface. DHCPv4 and
DHCPv6 pools follow their named LAN. The single WAN client installs its
IPv4 gateway in its own VRF. Its DHCPv6 client requests a delegated prefix
(IA_PD). The Ethernet DHCPv6 server leases individual addresses (IA_NA).
Keep delegated LANs in the WAN or PPP session VRF unless you provide
routing between tables. DNS, SSH, NTP and the other services of the router
itself can each be limited to the VRFs you name
([system.md](system.md#services-in-vrfs)).

## PPPoE

The [PPPoE commands](configuration.md#pppoe) use the Linux PPPoE and PPP
drivers for data traffic. The router starts `pppd` with `pppoe.so` for each
client and `pppoe-server -k` for each access concentrator. The Docker and VM
images include Alpine's `ppp-pppoe` and `rp-pppoe` packages. On other hosts
install compatible helpers and enable the `pppoe` kernel module. Containers
need `/dev/ppp`, NET_ADMIN and NET_RAW. Bring up the Ethernet interface or
configure the VLAN before dialing.

On the dial interface, `source interface eth0` selects the physical port
directly. Set `ppp chap hostname` to the client name in the CHAP file.
Use `ppp ipv6` for IPv6CP, `ppp default-route` for defaults and
`ppp reject-dns` to ignore ISP DNS. Each option is independent.

The simplest way to give credentials is in the configuration: `username NAME password
SECRET` on the server, `ppp chap password SECRET` on the client's dial interface (see
[PPPoE server: users, pools and limits](configuration.md#pppoe-server-users-pools-and-limits)).
The server can ask RADIUS instead ([aaa.md](aaa.md#ppp-users)).
The router writes its users into a marked block of `/etc/ppp/chap-secrets` and
`pap-secrets` and keeps the rest of those files. Entries may also be written by hand:

Create `/etc/ppp/chap-secrets` on each endpoint, owned by root with mode 0600.
For a client called `alice@example.net` connecting to a bgprouter server,
put the same entry on both machines, replacing the example secret.

```text
alice@example.net bgprouter "replace-with-a-unique-secret" *
```

The columns are subscriber name, authenticator name, shared secret and allowed
IP addresses. Use the ISP's authenticator name for an ISP connection. All
server interfaces share the bgprouter account list. CHAP authenticates the
subscriber only. PPPoE traffic is unencrypted.

Sessions use IPv4 IPCP with MTU/MRU 1492 unless
[`mtu` says otherwise](configuration.md#pppoe). When IPv6 is configured, IPv6CP
negotiates link-local addresses. The server assigns one /64 per IPv4 pool
slot, uses address ::1 within that subnet and sends router advertisements
every ten seconds. The client uses SLAAC on the PPP link. A subscriber may get
a different prefix after redial. To number subscriber LANs, add a separate
[DHCPv6-PD pool](configuration.md#dhcpv6-prefix-delegation-over-pppoe).

Enable IPv6 on the host and allow ICMPv6. On a forwarding client, bgprouter
sets `accept_ra=2` and `accept_ra_defrtr=0` on the dial interface so the
router controls the default route, and removes one that the kernel learned from an
advertisement before that. In containers with read-only sysctls, set
`net.ipv6.conf.default.accept_ra=2` and
`net.ipv6.conf.default.accept_ra_defrtr=0` at startup so new PPP links
inherit them. Check `ip -6 addr show dev dial0` and `ip -6 route`.

`ppp default-route` gives the routing table of the session (the global one, or the VRF of
the dial interface) an IPv4 default route while IPCP is up, and with `ppp ipv6` an IPv6
one while IPv6CP is up:

- It is a candidate in the RIB like any other: protocol `pppoe`, distance 19, code `P` in
  `show ip route [vrf NAME]` and `show ipv6 route`. It beats defaults from eBGP, OSPF,
  IS-IS, DHCP and iBGP and those [leaked from another VRF](vrf-vpn.md#local-route-leaking).
  A static default with a distance below 19 (1 unless given) wins; one above 19 is a
  backup for when the session is down.
- It is installed as soon as the kernel reports the session's address, goes when the session
  ends, and comes back after the redial.
- For an interface that is a [multi-WAN](multi-wan.md) uplink with a next hop for the
  family, multi-WAN installs the default instead.
- After `reload live` the session goes on, and so does its route: a default that a router process
  before this one left is recognised by its route protocol (`static`), the session's own device and the
  absence of a gateway, and is taken over. pppd and `ip route add` mark their routes differently (`boot`).
- A kernel default route the router did not install (by the system's DHCP client, say) is
  left in place: the log says `PPPoE default route not installed`, and the session's
  default follows once the other is gone.
- It only forwards. `redistribute` has no keyword for it, it is not leaked to other VRFs,
  `default-information originate` does not take it as a reason (use `always`), and alone it
  does not make a BGP or static next hop, or a `track ... ip route` other than the default
  itself, reachable. For those, use a static default out of the session:
  `ip route 0.0.0.0 0.0.0.0 pppoe0`, with `no ppp default-route`.
- With `no fib-install` the router writes no routes, so pppd installs the default itself.

For a named session VRF, pppd runs a generated net-pre-up script
before address negotiation on every connection. The script
replaces the corresponding system hook and needs an executable temporary
directory. Subscriber PD routes and the client's discard route also use
the session VRF. Discovery stays on the specified Ethernet or VLAN port.
Apart from the default, PPP routes are managed outside the router RIB. Configure forwarding, firewall
and NAT separately as needed. Use the client's PPP device for egress rules.
A full configuration reload stops the helpers and drops their sessions.
Exited helpers restart after five seconds.

Use `show pppoe` or `GET /api/pppoe` to see helper state and kernel session
IDs and peer MACs by Ethernet interface. A running helper may still be
negotiating. Check `ip addr` for assigned addresses. To run the isolated
two-subscriber dual-stack test, build with `docker build -t pppoe-codex-lab .` and run
`bash lab/verify-pppoe.sh`.

### DHCPv6-PD over PPPoE

The server listens on UDP 547 on each active PPP link with PD enabled. Allow
DHCPv6 on the PPP interfaces (client UDP 546, server UDP 547), ICMPv6 and
IPv6 forwarding between the PPP link and LAN. The configured delegation
pool supplies one prefix per session slot. One client identity and IA_PD
can hold that slot at a time. The server installs the route through the PPP
device before confirming the lease. It removes the route on release, expiry
or disconnect. Leases have a 30-minute preferred lifetime and one-hour valid
lifetime. Renewal starts after 15 minutes and rebinding after 24 minutes.
A client that asks for a single address (IA_NA, IA_TA) beside the prefix is told that there is
none; its address comes from the router advertisement.

The single WAN client waits for IPv6CP, uses the underlying Ethernet MAC
for its DHCPv6 identity and requests the prefix on the dial device. On
disconnect it withdraws the delegated LAN prefixes, then requests a new
delegation when the PPP link returns. Prefixes follow session slots and
can change across reconnects. On the subscriber an unreachable aggregate
route prevents unused subnets from following the default route back to the
concentrator. The more specific LAN routes take precedence.

Check `show wan` or `GET /api/wan` on the subscriber for the PD state,
prefix, expiry and numbered LANs. On the concentrator, verify
the route through the subscriber device with `ip -6 route show vrf blue`
for VRF `blue` or `ip -6 route` for the global table. The PPPoE lab tests two
subscribers and hosts on their LANs before and after a server reload.

### Sessions for an L2TP server

`pppoe server eth1 vpdn-group ISP` forwards the port's PPPoE sessions to an L2TP network
server instead of ending them here, and the router can be such a server: [l2tp.md](l2tp.md).

## WAN uplink ([wan.go](../wan.go))

- **DHCPv4 client** (`ip address dhcp [hostname NAME]`): the full RFC 2131 state machine
  (INIT, SELECTING, REQUESTING, BOUND, RENEWING, REBINDING). It installs the address,
  the default route (distance 254) and the DNS servers it learns.
- **Static mode** (JSON `wan.mode: "static"`): a fixed address and gateway.
- **IPv6 only:** `ipv6 dhcp client pd` without `ip address dhcp` requests a prefix and
  does nothing for IPv4: no DHCPv4 client and no default route (JSON `wan.mode: "none"`,
  which needs `dhcpv6_pd` or `accept_ra`). `show wan` reports the state `ipv6-only` next to the
  delegation state. Add `ipv6 address autoconfig` for the IPv6 default route.
- **IPv6:**
  - `ipv6 address autoconfig` accepts the ISP's router advertisements for the default
    route.
  - `ipv6 dhcp client pd [hint ::/56]` requests a delegated prefix (RFC 8415 IA_PD).
  - Each LAN with `ipv6 address dhcp-pd subnet-id N` gets the N-th /64 of that prefix.
    The RA daemon then advertises it.

## DHCPv6 address server

[Configure a LAN pool](configuration.md#dhcpv6-lan-server) to assign addresses
to directly connected IPv6 hosts using IA_NA. A static range works on its
own. A delegated range takes its network bits from the WAN PD client. Both
serve ordinary Ethernet or VLAN hosts. The server does not answer relayed DHCPv6
messages; the router can relay them to another server ([dhcp.md](dhcp.md#dhcp-relay)).

Enable `ipv6 nd ra` on the LAN to advertise a default gateway. When a pool
is present the router sets the managed-address flag in those advertisements.
SLAAC remains available, so a host may have both a DHCPv6 and a SLAAC address.
Clients obtain DNS servers and the search domain through DHCPv6 when configured.

The server identifies each lease by the client DUID and IAID. It reserves
offers for up to a minute and quarantines declined addresses for ten minutes.
It supports Rapid Commit, renew, rebind, confirm, release and information
requests. Configure `ipv6 dhcp database FILE` to retain unexpired bindings
across restarts. Without a database the server keeps leases in memory.

Check `show ipv6 dhcp binding` or `GET /api/dhcp6/leases` for the interface,
address, client identifiers, state and expiration. With the built-in input
drop policy, the firewall allows link-local client traffic from UDP 546 to
547 on configured pool interfaces. Run `bash lab/verify-dhcp6.sh` after
building the image with `docker build -t pppoe-codex-lab .` to test untagged
Ethernet and VLAN clients without PPPoE.

## DHCPv4 server ([dhcp.go](../dhcp.go))

- Pools per LAN interface (`ip dhcp pool IF`) or per network (`network`), with ranges,
  exclusions, reservations, options and lease times; the full guide is [dhcp.md](dhcp.md).
- Static bindings: `address IP hardware-address MAC`.
- Handles DISCOVER/OFFER/REQUEST/ACK/NAK, RELEASE, DECLINE and INFORM.
- **DECLINE** (the client found its address in use) quarantines the address for ten
  minutes, but only from the client the address was offered or leased to, and only when
  it names this server or none. A host cannot take another client's lease away or fill
  the pool with quarantined addresses. Static bindings are never quarantined.
- **Relayed requests** are answered by network pools (`network A.B.C.D/M`); see
  [dhcp.md](dhcp.md). Replies to a directly connected client go to its own address
  (`ciaddr`) only when it is on the interface's subnet, and are broadcast otherwise, so a
  forged packet cannot aim them elsewhere.
- `ip dhcp database FILE` keeps leases across restarts. `show ip dhcp binding` lists them.

## IPv6 router advertisements ([ra.go](../ra.go))

- `ipv6 nd ra` on an interface sends RAs: unsolicited ones to `ff02::1` (at most every
  200 s by default), and replies to router solicitations.
- The RAs advertise the interface's /64s for SLAAC, or the prefixes given with
  `ipv6 nd prefix`.
- Options: RDNSS (RFC 8106), MTU, router lifetime, the M/O flags, and the NAT64 prefix
  (PREF64, RFC 8781) with `ipv6 nd ra nat64-prefix X:X::X/M`. PREF64 tells hosts the
  prefix to synthesize IPv6 addresses for IPv4 literals without DNS64 (iOS, macOS and
  Android use it). It is sent with a lifetime of three times the RA interval. The
  prefix must have an RFC 6052 length, and it is not checked against `nat64 prefix
  stateful`.
  `no-default-route` advertises the router without making it a default router.

## DNS forwarder ([dns.go](../dns.go))

[dns.md](dns.md) describes the forwarder in full. In short:

- `ip dns server` answers on 127.0.0.1, ::1 and the addresses of the interfaces that run
  DHCP, DHCPv6 or router advertisements, unless `ip dns listen` says otherwise. Only
  clients on LAN subnets (or those an `ip dns server access-group` permits) get answers;
  the WAN is refused.
- **Local names:** names of DHCP clients and `ip host` entries (A, AAAA, CNAME, MX, SRV,
  TXT, NS, PTR, wildcards) are answered under the local domain (`ip domain name`,
  default `lan`), with their reverse PTR records, plus hosts files.
- **Everything else** is forwarded to `ip name-server` upstreams (per VRF too, or over
  DoT/DoH from a view), or to the servers learned on the WAN, over UDP and TCP, with
  failover and health tracking.
- Answers are cached for their TTL (`ip dns cache-size`, default 2000 entries), negative
  answers per RFC 2308.
- **Spoofing:** each upstream query has a random transaction ID of its own and leaves
  from a random port; the client's ID is put back in the answer. An answer is taken
  only from the server asked, with that ID and the same question.
- **Load:** at most 256 UDP queries per listening address wait for upstreams at once,
  and 64 TCP connections. When all are taken (upstreams slow or down, or a flood), the
  forwarder keeps reading: local names and cached answers are still served, and
  anything that needs an upstream gets SERVFAIL at once, so clients try their other
  server. `show dns` counts these under `busy`.
- Dynamic DNS (`ip ddns update method`) publishes the WAN address: see
  [dns.md](dns.md#dynamic-dns).

## TFTP server ([tftp.go](../tftp.go))

A read-only TFTP server for phones, access points and PXE clients, as on IOS. Each
`tftp-server` line publishes one file; nothing listens until one is configured:

```
access-list 20 permit 192.168.1.0 0.0.0.255
tftp-server /var/lib/bgprouter/tftp/pxelinux.0
tftp-server /var/lib/bgprouter/tftp/spa525.cfg alias spa525g2.cfg 20
```

- **Names:** a client asks for the alias, or without one for the full path, the path
  without its leading `/`, or the base name. Two lines may not publish the same name.
  A request for anything else, `..` included, gets "file not found": the server never
  maps a requested name onto the file system.
- **Access list:** the optional last word names a standard (or extended) IPv4 or IPv6
  access list; a client it does not permit gets "access violation". Without one, every
  client that reaches port 69 may read the file.
- **Protocol:** read requests in `octet` and `netascii` mode (RFC 1350), with the
  `blksize` (RFC 2348, capped at 1428 bytes so that a block fits an Ethernet frame),
  `timeout` and `tsize` (RFC 2349) options, and block number roll-over for large files.
  Each transfer gets its own port; a block is sent up to 5 times before the transfer is
  given up. At most 64 transfers run at once. Write requests are refused.
- **Where:** UDP port 69 on every address, IPv4 and IPv6, in the global table and every
  VRF; `tftp-server vrf NAME|default` (repeatable) limits it to the tables named. Files
  are sent from the address that was asked. The firewall
  opens it on every interface but the WAN ([What the router opens for
  itself](#what-the-router-opens-for-itself)). On `dataplane vpp` the listener is a
  router-local socket, reached through the kernel mirror like SSH or DNS.
- The file is read when it is requested, so replacing it needs no reload. Changes of the
  lines, the access lists or the VRFs apply in place; transfers in progress go on.
- `show tftp-server` lists the files and counts requests, transfers served, denied
  clients, missing files, failed transfers and bytes sent.

VyOS: `service tftp-server` (there a directory is published; here each file is named,
as on IOS).

## Firewall and NAT ([firewall.go](../firewall.go), [nat.go](../nat.go))

The configuration is compiled into an nftables ruleset (table `inet bgprouter`, plus
`ip bgprouter_nat` and `ip6 bgprouter_nat` when something is translated) and loaded
atomically with `nft -f`. Filtering and translation are done by the kernel.

- **Zones:** `ip nat inside` marks an interface as LAN and `ip nat outside` as WAN.
  - LAN traffic is trusted: it may reach the router (the web UI and SSH included) and be
    forwarded anywhere. An interface that is also a `zone-member security` is not: there
    `ip nat inside` means NAT only, and the zone firewall decides. Use that for a guest
    network that needs NAT but must not reach the router; see
    [firewall.md](firewall.md#nat-inside-trust-and-zones).
  - Traffic arriving on the WAN is dropped, unless it is a reply, a port forward, a DHCP
    client reply or ICMP. This is where the router differs from IOS, which filters nothing
    because of these two commands.
  - **Marking an interface translates nothing.** Add the NAT statements below.
- **Policies:** `input-policy` and `forward-policy` (default `accept`).
- **Rules:** `rule input|forward|output accept|drop|reject [in IF] [out IF] [src P] [dst P] [proto ...] [dport N[-M]] [log] [comment ...]`.
  Rules are evaluated in the order written, before the automatic allowances and the zone
  defaults. `log` writes each match to the kernel log with the prefix `fw ACTION: `.
  Neighbor and router discovery and MLD are accepted before the `input` rules, so `rule
  input drop in IF` does not cut IPv6 on the link. An `input` rule without `dst` matches
  every address of the router: `rule input accept in guest proto udp dport 53` opens DNS
  on all the router's addresses, the other LANs' gateways included. Add `dst` with the
  guest gateway's address.
- **`mss-clamp`:** clamps the TCP MSS to the path MTU, for PPPoE and tunnels.

`show firewall` prints the ruleset as the kernel currently holds it (`nft list table ...`).
Every filter rule has a packet and byte counter, so it shows which rules are matching.
Counters start again at zero whenever the ruleset is loaded.

### NAT

NAT is configured as on Cisco IOS and is off until you write a statement. The usual home
setup, sharing the uplink's address with the LAN:

```
interface eth0
 ip nat outside
interface lan0
 ip nat inside
!
access-list 1 permit 192.168.1.0 0.0.0.255
ip nat inside source list 1 interface eth0 overload
```

| Command | What it does |
|---|---|
| `access-list <1-99> permit\|deny SOURCE` | A standard access list. `SOURCE` is `any`, `host A.B.C.D`, or an address with an optional wildcard mask. First match wins; anything unmatched is denied. |
| `ip access-list standard NAME`, then `permit`/`deny` lines | The same, with a name. |
| `ip nat inside source list L interface IF overload` | Translates permitted inside sources to `IF`'s address when they leave through it. |
| `ip nat pool NAME START END netmask M` (or `prefix-length N`) | Up to 256 addresses in one subnet. |
| `ip nat inside source list L pool NAME overload` | Translates to the pool's addresses, leaving through any outside interface. |
| `ip nat inside source static LOCAL GLOBAL` | One-to-one, in both directions. |
| `ip nat inside source static tcp\|udp LOCAL PORT GLOBAL PORT` | Forwards one port of a global address. `extendable` is accepted and ignored. |
| `ip nat inside source static tcp\|udp LOCAL PORT interface IF PORT` | The same on the outside interface's own address. |

- Translation happens only between an `ip nat inside` interface and an `ip nat outside`
  one. A statement does nothing while its interface is not marked, or while the access
  list or pool it names does not exist. The router's own traffic is not translated.
- The router answers ARP on outside interfaces for pool and static global addresses, so
  they can be in the uplink's subnet. For this it adds a host route per address on a dummy
  device, `bgprouter-nat`. A rejected ruleset leaves the existing proxy entries and
  routes unchanged. If adding a proxy fails, the router removes the new route
  unless another outside interface in that VRF needs it. Addresses outside the subnet must be routed to the router.
- A static translation also lets the matching inbound connections through the firewall.
- Extended access lists and object groups, port ranges, hairpin NAT, several uplinks,
  connection tracking timeouts, `show ip nat translations`, `show ip nat statistics`,
  `show conntrack` and the clear commands are in the NAT guide, [nat.md](nat.md).
- Not supported: route-maps in NAT statements, pools without `overload`, and
  `ip nat outside source`.

### Extended access lists and acceleration

`ip access-list extended`, numbered lists 100-199 and 2000-2699, `ipv6 access-list` and
their use on interfaces (`ip access-group NAME in|out`, `ipv6 traffic-filter NAME in|out`)
work as on IOS: stateless, first match, implicit deny. Unlike the firewall's `rule` lines,
a changed list applies at once to established connections too. Optionally, an nftables
flowtable offloads established connections, and XDP drops what inbound lists deny before
the kernel's stack sees it. See [firewall-acceleration.md](firewall-acceleration.md).

### NAT64

IPv6-only hosts can reach IPv4 hosts through stateful NAT64 (`nat64 enable`,
`nat64 prefix stateful`, `nat64 v6v4 list ... overload`), in the default instance and in
VRFs. See [nat64.md](nat64.md).

### NAT for IPv6 (NAT66)

IPv6 is not translated unless you ask: hosts keep their own addresses, so to publish a
LAN server add a rule, `rule forward accept in eth0 dst 2001:db8:10::5/128 proto tcp dport 443`.

For a LAN on a prefix the provider does not route back to you (for example `fd00::/8`),
translate it to one it does, as on IOS XE:

```
interface eth0
 nat66 outside
interface lan0
 nat66 inside
!
nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64
```

The two prefixes must have the same length, and the outside prefix must be routed to the
router (it does not answer neighbor discovery for it). NAT66 lets nothing in by itself:
allow inbound traffic with a `rule forward accept ... dst` line naming the **inside**
address. There is no IPv6 port forwarding or translation to the interface's address.

### IPv6 filtering

One ruleset filters both families: policies, zones, rules, counters and the automatic
allowances below apply to IPv6 as they do to IPv4. The differences:

- **ICMPv6 is accepted** from the WAN, including echo to LAN hosts: neighbor discovery and
  path MTU discovery depend on it. A `rule forward drop ... proto icmpv6` line comes first
  if you need to narrow it.
- A rule's `src`, `dst` and `proto icmp`/`icmpv6` must be of one family; a mix is rejected.
  `proto icmp` is IPv4 only.

### Interfaces in a VRF

Zones and `rule ... in IF` work for interfaces in a VRF. After routing, the kernel names
the VRF device as the input interface, so the router matches the member interface as well;
`show firewall` shows both lines.

### What the router opens for itself

Under `input-policy drop`, and on `ip nat outside` interfaces under either policy, the
router accepts what its own configuration needs. Nothing is opened for a feature that is
not configured, and your `rule input` lines come first, so you can still block any of it.
ICMP, ICMPv6, loopback and replies are always accepted.

| Configured | Accepted |
|---|---|
| BGP neighbor or listen range (default instance and VRFs) | TCP to the BGP port from that address or prefix only |
| BGP interface neighbor (`neighbor eth1 interface`) | TCP to the BGP port, and UDP 3784 and 3785 with `bfd`, between link-local addresses on that interface only (in a VRF: on the VRF) |
| OSPF, OSPFv3 | IP protocol 89 on their interfaces, also those selected by a `network ... area` statement through a configured address. An address from DHCP does not open the interface: use `ip ospf N area` there |
| PIM | IGMP and PIM on its interfaces |
| LDP (`mpls ip`) | TCP and UDP 646 on those interfaces |
| BFD | UDP 3784, 3785 and 4784 from configured peers; for BFD under an IGP, from any interface except the WAN. With `echo-mode` in a profile or peer, also UDP 3785 with TTL 254 or 255 from anywhere: returned echo packets have the router's own source address |
| DHCP server, DHCPv6 server | UDP 67, or link-local DHCPv6, on the served interfaces |
| PPPoE server or LNS that delegates prefixes | link-local DHCPv6 on the sessions' devices (`ppp*`, `vtN-*`) |
| DHCP network pools (relayed requests) | UDP 67 from source port 67, any interface |
| DHCP relay, DHCPv6 relay | UDP 67, or link-local DHCPv6, on the relay interfaces; server replies to UDP 67 or 547 from the same port |
| DHCP client, prefix delegation | UDP 68, 546 on the WAN |
| EVPN or an L3VNI | VXLAN (UDP 4789) from any interface except the WAN |
| `tftp-server` | UDP 69 from any interface except the WAN |
| `ptp clock` | UDP 319 and 320: on the interface (or its VRF) of a multicast port, from the configured addresses for a unicast port |
| `ip sla responder` | UDP 1167 and the ports of its `udp-echo` and `tcp-connect` lines, from any interface except the WAN |
| `ip sla server twamp` with `ip sla responder twamp` | its TCP port (862) and UDP 862, from any interface except the WAN |
| `ip sla responder twamp-light` | the session's UDP port, from its `remote-ip` (and `remote-port`) to its `local-ip`, on every interface |
| GRE tunnel | IP protocol 47 from the tunnel destination |
| WireGuard mesh | its UDP listen ports, and BGP from inside the tunnels |

The DNS forwarder's port 53 is opened on the interfaces it listens on (never the WAN unless
named in `ip dns listen interface`). For a service limited to some VRFs (`ip dns server vrf`,
`ntp vrf`, `snmp-server vrf`, `tftp-server vrf`, `ip sla responder vrf`) only those are opened. SSH, the web UI and the API are not opened
automatically. LAN interfaces are trusted;
to reach them from anywhere else, add a rule, for example
`rule input accept src 192.0.2.0/24 proto tcp dport 22`. For VXLAN across the WAN, add
`rule input accept in eth0 proto udp dport 4789`.

### Changing or removing the firewall

A change to the firewall, the NAT lines or port forwards is loaded atomically into the
running router: routing sessions stay up. Connections already established keep being
accepted even if a new rule would now refuse them; access lists are the exception, being
stateless. A ruleset the kernel rejects is reported and not applied or saved. See
[reconfiguration.md](reconfiguration.md).
Removing the firewall configuration removes its tables from the kernel. A `firewall`
line with nothing under it keeps the firewall on, with the default policies, and is kept
in `show running-config`. Stopping the daemon
leaves them loaded, so the router is not left open.
