# Port mapping: UPnP, NAT-PMP and PCP

Games, calls and peer to peer programs need connections from the internet to a host behind
NAT. With port mapping the host asks the router for an outside port itself, and the
router forwards it: no static translation for every program. The router speaks the three
protocols that programs use:

- **UPnP IGD** (Internet Gateway Device), version 2 and, for old clients, version 1;
- **NAT-PMP** (RFC 6886), Apple's older protocol;
- **PCP** (RFC 6887), its successor.

With `ipv6-pinhole`, hosts may also open ports of their own IPv6 address in the firewall,
with PCP or UPnP's `WANIPv6FirewallControl`. IPv6 is not translated: the port is only let
through.

**It is off by default, and the hosts that use it are not authenticated.** Any program
on a permitted host can open a port to that host, malware too. Turn it on for the networks
that need it, not for servers, cameras or guests, and prefer a
[static translation](nat.md#publishing-servers-static-translations) for something permanent.

## Turning it on

```
interface eth0
 ip address dhcp
 ip nat outside
interface lan0
 ip address 192.168.1.1/24
 ip nat inside
 ip nat port-mapping
!
access-list 1 permit 192.168.1.0 0.0.0.255
ip nat inside source list 1 interface eth0 overload
```

`ip nat port-mapping` on an inside interface is all that is needed. Nothing listens on any
other interface. IOS has no such feature; the commands are bgprouter's own. The policy has
these defaults, and a line for each:

| Command | Default | Meaning |
|---|---|---|
| `ip nat port-mapping access-list NAME` | every host of the interface | Who may open ports, and with an extended list which ones |
| `ip nat port-mapping ports FIRST LAST` | 1024 65535 | Outside ports that may be opened |
| `ip nat port-mapping lease SECONDS` | 86400 | Longest lease, 60 to 604800. A request for a longer or a permanent one gets this |
| `ip nat port-mapping limit host N` | 32 | Mappings of one host address (at most 4096) |
| `ip nat port-mapping limit total N` | 512 | Mappings of all hosts, counted separately for IPv4 and IPv6 (at most 4096) |
| `ip nat port-mapping outside IF` | every `ip nat outside` interface of the same table | Which outside interfaces may be used; repeat for more |
| `ip nat port-mapping protocol upnp`, `nat-pmp`, `pcp` | all three | Which protocols are answered; repeat for more |
| `ip nat port-mapping ipv6-pinhole` | off | IPv6 too |
| `ip nat port-mapping upnp version 1` | 2 | For old clients that refuse version 2 |
| `ip nat port-mapping upnp port N` | 2869 | TCP port of the UPnP pages |

An access list decides like this: a standard list names the hosts. In an extended list the
source is the host, the destination the outside address (with IPv6 the host itself), and the
destination port the outside port:

```
ip access-list extended CONSOLES
 permit udp host 192.168.1.30 any range 3000 4000
 permit ip host 192.168.1.31 any
ip nat port-mapping access-list CONSOLES
```

A list with this name for IPv4 and one for IPv6 (`ipv6 access-list CONSOLES`) apply to
their own family. A list that does not exist permits nobody; the log and
`show ip nat port-mapping statistics` say so.

## What a host can and cannot do

- It opens ports **to its own address only**: the address the request came from. A request
  for another address is refused, in PCP also with the option THIRD_PARTY.
- It gets no port that something else uses: a static translation, another host's mapping, a
  port that the router's configuration opens for its own services, or any port on which a
  program on the router listens. When the outside address belongs to a pool without
  `overload`, nothing can be mapped.
- It sees and closes its own mappings only.
- Every mapping ends. UPnP clients that ask for a permanent one are told the real lease
  when they look it up; most ask again regularly. One that does not loses its port after a day.
- NAT-PMP and PCP clients that ask for a port that is taken or not permitted get another
  one, as their protocols intend. UPnP's `AddPortMapping` is refused, and `AddAnyPortMapping`
  gets another one.
- A mapping goes when the host's address is no longer in one of the interface's subnets, when
  the configuration no longer permits it, and when the interface or the feature is removed.

Connections that the host opens itself from a mapped inside port leave with the mapped
outside port, so that STUN and similar methods see the port that works.

## Who is answered

- The sockets are bound to the inside interface: nothing from another interface or VRF
  reaches them. `input-policy drop` in the firewall needs no rule of yours; the accept rules
  are made for these interfaces only.
- The source must be a host on one of the interface's own subnets. Hosts behind another
  router on the LAN are not answered: with the sender's address as the only proof of
  identity, the router could not tell them apart from forged packets.
- Discovery (SSDP) answers go only to such hosts, and each host has a limit of 20 requests a
  second after a burst of 60, for all protocols together. So the router cannot be used to
  flood somebody else.
- UPnP's HTTP server takes requests only under the router's literal address (header
  `Host`), and refuses those with `Origin`, `Referer` or `Sec-Fetch-` headers, which browsers
  send and UPnP programs do not. A web page therefore cannot open a port, not even with DNS
  rebinding.
- Events (GENA) are sent only to the address that subscribed, given as a number.
- NAT-PMP and PCP use UDP without authentication. Another host on the same LAN can forge the
  sender's address and open or close ports of its neighbor. If hosts on one LAN do not
  trust each other, use [IP source guard](lan-guard.md), or do not turn this on there.

## VRFs, several uplinks and HA pairs

- The inside and the outside interface must be in the same table: hosts of a VRF can use the
  feature when the VRF has its own `ip nat outside` interface. An interface without one is
  idle, and `show ip nat port-mapping statistics` gives the reason.
- With several outside interfaces, the one the table's IPv4 default route uses is taken, and
  kept as long as that is so. Mappings follow when the uplink changes; the protocols have
  one outside address, so ports are open on one uplink at a time.
- **HA pairs:** where the inside interface has VRRP or HSRP groups, only the active router
  answers. When the outside interface has an active virtual address, that is the
  outside address. Mappings are not copied to the other router. After a takeover the clients
  see a new epoch and ask again: NAT-PMP and PCP clients at their next request, UPnP programs
  at their next renewal. Running connections go
  on with [conntrack synchronisation](ha.md).
- `ip nat hairpin` also applies to mapped ports, for the inside interfaces of the global
  table.
- **VPP:** NAT puts the ports in kernel mode ([vpp.md](vpp.md)), so requests and mapped
  traffic go through the kernel, as for static translations.
- **Zones:** mapped traffic is accepted before the zone pairs, like the traffic of static
  translations with a WAN zone, and after your own `firewall` rules and access groups, which
  can still drop it. `ip access-group ... in` on the outside interface must permit
  the ports: such lists are stateless and come first.

## Carrier-grade NAT

Where [carrier-grade NAT](cgnat.md) translates a host, the outside address is shared, and only
its ports tell the subscribers apart. A mapping then takes a port of the host's own:

| The host goes through | A mapping gets |
|---|---|
| a pool with port blocks (`pap ... bpa`) | a free port of the host's blocks, on the address of its blocks. A host without a block gets one, as if it had sent something. The block stays the host's as long as the mapping exists |
| `ip nat inside source deterministic` | a free port of the computed range |
| a pool with pairing but without `bpa`, or a statement with `vrf` | nothing: no port belongs to the host there |
| an ordinary statement (`interface IF overload`, a static translation, ...) | a port of the router's own address, as described above |

The log and the arithmetic of carrier-grade NAT therefore still tell who had a port. Someone
else's port is refused (UPnP error 718, PCP CANNOT_PROVIDE with PREFER_FAILURE); clients that
accept another port get one of the host's own. When no address or block is left the answer is
"no resources". `limit host` counts here as well: keep it well below the block size, because a
mapped port is not available to the host's other connections.

Each host is told its own outside address, so no NAT-PMP address announcement is sent in such a
table; PCP's is. After a restart or a change of the pools the mappings take their ports again.
One whose port is no longer the host's is removed, and its clients see a new epoch.

An opened port wins over an endpoint-independent mapping of the same port.

## Uplinks without an IPv4 address of their own

Behind [464XLAT or DS-Lite](ipv4-over-ipv6.md) the provider does the translation, and there is
no address on which this router could open a port. When the IPv4 default route leads into
such a tunnel (or the outside address is in 192.0.0.0/29), requests for IPv4 ports are refused:
NAT-PMP and PCP answer "network failure", UPnP error 501 with the reason as text. The
reason is also in the log and in `show ip nat port-mapping statistics`. `ipv6-pinhole` works there,
and is the way to be reachable on such a line. The PCP server of a DS-Lite provider is not
asked on the hosts' behalf.

## Watching it work

```
router# show ip nat port-mapping
Pro  Outside                Inside                      By       Expires   Description
udp  203.0.113.2:3074       192.168.1.30:3074           upnp     01:58:12  console
tcp  203.0.113.2:51413      192.168.1.31:51413          nat-pmp  00:41:03
tcp  any                    [2001:db8:1::31]:51413      pcp      00:59:40

Total number of port mappings: 3
```

`show ip nat port-mapping statistics` lists the policy, each interface with the reason when
it does not listen, the outside address and the epoch, and counters of requests and
refusals. The same is in `/api/nat/port-mapping`.

`clear ip nat port-mapping *`, `clear ip nat port-mapping host ADDRESS`,
`clear ip nat port-mapping tcp PORT` (or `udp`) and `clear ip nat port-mapping vrf NAME` close
mappings and their connections. A program may ask again at once: deny the host in
the access list to keep it out.

The log has a line for each mapping that is opened, closed, expired or removed, and for
refusals (one in ten seconds for each host) with the reason:

```
INFO port mapping opened host=192.168.1.30 port=3074 protocol=udp by=upnp interface=lan0 outside_port=3074 outside=203.0.113.2 description=console seconds=7200
WARN port mapping refused host=192.168.1.40 port=80 outside_port=80 protocol=tcp by=upnp interface=lan0 reason="the port is outside the permitted range"
```

## Restarts and address changes

- A reload of the firewall or NAT configuration does not touch the mappings.
- When the daemon restarts, the kernel goes on forwarding, and the daemon takes the mappings
  over from `/var/lib/bgprouter/port-mappings.json` with their remaining leases. Leases
  also end while it is not running: the rules carry the time themselves.
- When the outside address changes, the mappings move to the new one. The clients are
  told: NAT-PMP and PCP by announcements to 224.0.0.1 (and `ff02::1`) port 5350 with a new
  epoch, UPnP subscribers by an event.

## Troubleshooting

| Symptom | Check |
|---|---|
| A program finds no gateway | `show ip nat port-mapping statistics`: is the interface *listening*? Otherwise the reason is there. Discovery is multicast: a host in another subnet, or a switch that filters 239.255.255.250, does not reach the router. `Dropped: ... not from a host of the interface's subnets` counts foreign sources |
| The interface is idle: *not an inside interface*, *no outside interface* | `ip nat inside` must be on the same interface, and an `ip nat outside` interface in the same VRF |
| Requests are refused | The log gives the reason: port range, access list, limits, a port in use |
| The mapping is there, but nothing arrives | `show ip nat port-mapping statistics` warns when the outside address is private: another NAT is in front of the router. Look at an `ip access-group in` on the outside interface, and at the host's own firewall. `show conntrack destination ADDRESS port N` shows arriving connections |
| `Dropped: ... UPnP with a wrong Host or an Origin` grows | A program behaves like a browser, or a web page tries to open ports. The debug log of the browser on that host tells which |
| Requests are refused: *the uplink has no IPv4 address of its own* | 464XLAT or DS-Lite, see [above](#uplinks-without-an-ipv4-address-of-their-own): use `ipv6-pinhole` |
| Requests are refused: *the port is not one of the host's own*, *no ports of its own there*, *no address or port block left* | [Carrier-grade NAT](#carrier-grade-nat): `show ip nat port-blocks inside ADDRESS` shows the host's ports |
| A program worked for a day and then not | It asked for a permanent mapping and does not renew it: raise `lease` (up to 604800), or configure a static translation |
| `cannot listen ... address already in use` in the log | Another program on the router uses UDP 5351 or TCP 2869: `show control-plane host open-ports`, or `ip nat port-mapping upnp port N` |

## Not supported

PCP's PEER opcode, the options THIRD_PARTY and FILTER, protocols other than TCP and UDP and
mappings of all ports; UPnP mappings for one remote host in IPv4 (error 726) and IPv6
pinholes with a remote port; UPnP's DeviceProtection service; copying mappings to the other router
of an HA pair; asking a PCP server of the provider; hosts behind another router; IPv6 hosts with a unique local address (`fd00::/8`).

## How it works

The code is in `portmap*.go`; the file headers explain each part.

- **One engine below all protocols** (`pmEngine`). A request consists of the sender's
  address and what it wants; there is no parameter for another inside address, so a mistake in a
  protocol's code cannot open a port to somebody else. Policy, limits, collisions and leases
  are checked there once.
- **Rules.** The translations are in a table of their own, `ip bgprouter_portmap`, with one
  map per table and protocol for each direction. Its chains run after those of the static
  translations, which therefore win, and before the dynamic ones. The accept rules in
  `inet bgprouter` ask the sets `pm4`, `pm6` and `pm6r` and `ct status dnat`; a new
  ruleset is loaded together with their elements. A change is one nft transaction; when the
  kernel refuses it, the request fails and nothing changes. Only numbers and addresses that
  were parsed reach a script. A description is cut to 64 printable characters, and is only
  shown and logged.
- **Leases** are timeouts of the elements, three seconds longer than the daemon's own.
- **The epoch** goes on over a restart (it is in the state file) and starts again when the
  outside address changes, as RFC 6887 section 8.5 wants.
- **Parsers** have size limits (SSDP 2 KB, NAT-PMP and PCP 1100 bytes, HTTP headers 8 KB,
  SOAP 16 KB) and are in the fuzz tests; XML with a document type is refused. HTTP
  connections are limited to 8 per host and 64 per interface, with timeouts of 5 to 20
  seconds.

## Lab

`bash lab/portmap/verify.sh` (in your private Docker daemon) runs the router with two inside
hosts, one outside and one in another VRF. `upnpc` of miniupnpc, libnatpmp (called
directly: its command `natpmpc` refuses an outside address of a documentation range, which
the lab has) and a small PCP client open ports, traffic goes through them, and everything in
[What a host can and cannot do](#what-a-host-can-and-cannot-do) and
[Who is answered](#who-is-answered) is tried and must fail. It also covers events and announcements at
an address change, reloads, restarts, a crash, leases that end while the daemon is stopped,
the access list, IPv6 pinholes, port blocks and deterministic NAT with two hosts on one
address, a DS-Lite uplink, and removal.
