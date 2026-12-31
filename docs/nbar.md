# Application recognition

The router can tell which application a forwarded connection belongs to: `netflix`,
`ms-teams`, `ssh`, `dns`, or an application of your own. Three things use it:

- **Statistics:** `ip nbar protocol-discovery` on an interface counts its traffic per
  application.
- **QoS:** `match protocol NAME` in a class-map ([qos.md](qos.md)).
- **Policy routing:** `match protocol NAME ...` in a route-map
  ([policy-routing.md](policy-routing.md)).

The commands are those of Cisco's NBAR, the recognition is not: it is the router's own, small
and with [limits](#what-it-cannot-do) that you should know before you build on it. It is a
tool for priorities and statistics, **not a security control**: a program that wants to look
like something else can.

It is off until one of the three uses it. Then the first packets of new connections are
looked at, and no others.

## Configuration

```
ip nbar custom backup composite server-name *.backup.example.com
ip nbar custom backup tcp 9102
ip nbar custom voice udp range 16384 16483
!
class-map match-any streaming
 match protocol netflix
 match protocol youtube
class-map match-any calls
 match protocol ms-teams
 match protocol zoom-meetings
policy-map uplink
 class calls
  priority percent 20
 class streaming
  bandwidth percent 30
!
route-map second-line permit 10
 match protocol backup
 set ip next-hop 198.51.100.1
!
interface eth0
 service-policy output uplink
interface eth1
 ip nbar protocol-discovery
 ip policy route-map second-line
```

| Command | Mode | Effect |
|---|---|---|
| `ip nbar protocol-discovery` | interface | Counts the forwarded traffic of the interface, in both directions, per application |
| `ip nbar custom NAME composite server-name PATTERN` | global | An application by the name of its servers. `host.example.com` is that name; `*.example.com` the domain and every name below it; `*example.com` every name with that ending. Repeat the line for more names (64) |
| `ip nbar custom NAME tcp\|udp PORT`, `... range A B` | global | An application by the port of its server. 16 lines per application, 1024 ports per range |
| `match [not] protocol NAME` | class-map | Connections of an application. `ip` and `ipv6` mean the IP version, as before |
| `match [not] protocol tls server-name PATTERN` | class-map | Connections to servers with this name, without an application of its own to configure ([qos.md](qos.md#site-names)). Shown as `site:PATTERN` |
| `match protocol NAME ...` | route-map | Connections of any of these applications, for `ip policy route-map` and `ipv6 policy route-map`. IOS XE has this only in class-maps |

Up to 64 applications of your own. They win over the built-in table: for a server name in
both, and for a port. `show ip nbar protocol-id` lists everything that can be matched.
`unknown` is an application too: what was not recognised, or not looked at.

JSON: `nbar` (`custom`: `name`, `server_names`, `ports` with `proto`, `first`, `last`;
`discovery`: interfaces); `protocol` in the match of a route-map entry (a list) and of a
class-map.

## How a connection is recognised

In this order, and the first that gives an answer counts:

1. **The name of the server.** It is in the first message of TLS, also inside QUIC (versions
   1 and 2, whose first packets anyone on the way can read), and in the `Host` line of HTTP.
   The table has the domains of about 45 services.
2. **The opening of a protocol**, on whatever port: SSH, BitTorrent, SIP, STUN, DTLS,
   WireGuard, Remote Desktop, SMB, VNC, HTTP.
3. **The port of the server**, for protocols that say nothing else, such as `ntp`.

A name that is not in the table gives `ssl`, `quic` or `http`. After five packets with data
(four for UDP), or ten seconds, a connection is `unknown`. Something that is neither TLS nor
HTTP on port 443 or 80 is `unknown` too, not `ssl`.

The result is written to the connection in the kernel and stays there: also when the daemon
restarts or crashes, and in both directions. The daemon sees no more packets of it.

**The first packets have no application yet.** A class-map puts them into the class that
matches `unknown`, or into `class-default`. This is a handful of packets.
The traffic counts have them under `unknown` too, and with them a connection that is over within
a few milliseconds, before the daemon has read its opening.

### Policy routing

A connection cannot change its path half way: behind NAT it would break. So policy routing
decides with the first packet, before anything has been said, by what is known then:

1. what the same host reached at the same address and port before;
2. what the router's own [DNS server](dns.md) answered the host: the client asks for
   `api.netflix.com` and then connects to the address it got;
3. the port.

What was expected for the first packet counts for the whole connection. So the first connection
to a server that was not looked up at the router keeps the ordinary path and only the next one
takes the path of its application. Let the hosts use the router's DNS server: then most
first connections are right. (An answer reaches the kernel within about a millisecond, but nothing waits for
that.) The router remembers addresses and application numbers for an hour, never names.

## What it cannot do

- **Encrypted Client Hello** (RFC 9849) hides the name. Only the outer one, usually the
  provider's, can be seen.
- **VPNs, tunnels and proxies** are one connection of that VPN; what is inside is unknown.
- **Shared addresses.** Without a name in the packets there is only the port. In policy
  routing two applications at one address and port (a large CDN) can be mistaken for each
  other until the next connection.
- **DNS over HTTPS or TLS** to somewhere else, and hosts with another DNS server: the
  router does not see their lookups, so policy routing starts with the second connection.
- **Parts of an application.** There is `ms-teams`, not its audio or its file transfers. Media of calls
  often goes to addresses without a name: it is `stun`, `dtls` or `unknown`. Use the DSCP
  the application sets, or its ports, for voice.
- **No detection by behaviour** (packet sizes, timing). Encrypted BitTorrent is `unknown`.
- **False names.** A client can send any name.
- **The table is built in.** Services change their domains; add missing ones with
  `ip nbar custom`.
- **Forwarded TCP and UDP only.** The router's own traffic is not recognised: `match
  protocol` with an application matches nothing in `control-plane` and `ip local policy`. The
  queues of an *input* policy come before connection tracking and cannot tell
  applications either; policing and marking in an input policy can. `show ip nbar statistics` and the log
  name such lines.
- **Running connections.** A connection that exists when recognition is turned on is not looked
  at (unless it has had fewer than 12 packets) and counts as `unknown`. The same goes for
  connections taken over by the other router of an [HA pair](ha.md).
- **VRFs with the same addresses** share what policy routing remembers.

## Limits

The packets come from anyone, so the work they can cause is bounded. What is over a limit is
not looked at and counts as `unknown`; it is forwarded as always.

| Limit | Value |
|---|---|
| Packets looked at per connection | the first 12, both directions together |
| Packets per inside host | 200 per second (IPv6: per /64) |
| Packets of all hosts | 3000 per second |
| Connections with an unfinished opening | 4096, 64 per host (IPv6: per /64), 10 seconds |
| Opening of one connection | 8 KB |
| Servers remembered for policy routing | 16384, 256 per host, 1 hour |

`show ip nbar statistics` counts what was over them.

## Privacy

Server names say what people do. So:

- The statistics are per interface and application. There is no list of hosts and no name in
  `show`, the API, the log or the metrics.
- Names are compared and forgotten. Policy routing remembers host, server address and
  application number in memory and the kernel, for an hour. The support archive leaves these
  tables out.
- `monitor ip nbar [host ADDRESS] [seconds N]` shows client, server and name of each
  connection as it is recognised, until Ctrl-C (an hour at most). It needs privilege 15 on
  the router itself, stores nothing, and the log says that somebody looked. Check that you
  are allowed to use it.

## Together with other features

- **Flowtable** ([firewall-acceleration.md](firewall-acceleration.md)): a connection is offloaded only
  when its application is known or its first 12 packets have passed. Offloaded packets pass by the counters and the
  classification, so an interface with `ip nbar protocol-discovery`, or with a service-policy that matches an
  application, is kept out of the flowtable; `show firewall acceleration` gives the reason. Policy routing alone keeps no
  interface out.
- **VPP** ([vpp.md](vpp.md)): an interface with protocol discovery, a service-policy or a policy
  route-map is forwarded by the kernel. `show dataplane` gives the reason.
- **Flow export** ([monitoring.md](monitoring.md)): both use the labels of connections. With
  recognition at most 56 interfaces can have flow monitors.
- **Connection accounting** (`nf_conntrack_acct`) is turned on while recognition runs, and
  afterwards set to what it was.

## Show and clear

```
router# show ip nbar protocol-discovery interface eth1 top-n 3

 eth1

 Protocol                   In packets        In bytes   In bit/s  Out packets       Out bytes  Out bit/s
 netflix                         18211         1312004      21040       140112       201884310    3380211
 ssl                              9120         1100317       9911        12001        11230911     120311
 unknown                          2011          200117        811         2200          410022       2101
 Total                           31877         2734121      33120       156202       214011877    3510098
```

"In" is what the interface received. Rates are averages over five minutes. The counts
survive configuration changes, not a restart of the daemon.

| Command | |
|---|---|
| `show ip nbar protocol-discovery [interface IF] [top-n N]` | Traffic per application |
| `show ip nbar protocol-id [NAME]` | Applications and their numbers |
| `show ip nbar statistics` | Whether it runs, who uses it, lines that cannot match, counters, limits hit |
| `clear ip nbar protocol-discovery [interface IF]` | Start the counts again |
| `monitor ip nbar [host ADDRESS] [seconds N]` | Connections with server names, as they are recognised |

API: `GET /api/nbar`, `GET /api/nbar/applications`, `POST /api/nbar/clear`.
Prometheus (`ip http metrics`): `bgprouter_application_bytes_total` and `_packets_total` with `interface`,
`application` and `direction`, read every 30 seconds.

## Internals

- **Labels.** Connection tracking gives each connection 128 label bits. Bits 120-127 hold the
  application (0: not looked at, 255: unknown), bits 112-119 the application that was expected with the first packet, which
  policy routing uses and nothing changes afterwards. Flow export counts from bit 0. Applications of
  your own have numbers 180-254, a function of their names only; when one is removed or
  changes its number, connections that carry it become `unknown`.
- **`table inet bgprouter_nbar`** copies the packets: chain `look` runs in the forward hook after the firewall,
  so refused traffic is never looked at, and before connections are put into the flowtable. The
  rate limits are in the kernel, so a flood costs the daemon nothing. Copies come through nfnetlink_log group
  187 together with their connection, and a lost copy never holds up the packet.
  `chain first` writes the expected application before policy routing (priority -160), from the maps `seen4`,
  `seen6`, `asked4`, `asked6` and the ports. The counting chains look up a counter by label.
- **The engine** (`nbar.go`) puts the opening together, decides, and writes the label with ctnetlink.
  For the first packet of a connection the kernel may not have the connection in its table yet; the write is then repeated.
- **Parsers** (`nbar_msg.go`) read outside data; they are in `wireParsers` and `FuzzWire`.

The lab is `bash lab/nbar/verify.sh` (`bash lab/test.sh containers:nbar`): curl, OpenSSL's
QUIC client, split and encrypted hellos, QoS marks, policy routing with NAT, a flood, the flowtable, a crash.
