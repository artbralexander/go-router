# Diagnostics

The operational commands for finding out why traffic does not flow: reachability
(`ping`, `traceroute`, `mtr`, `test tcp`), the forwarding decision (`show ip cef`), the
router's own sockets, packet capture, debugging and the support archive. They are exec
commands; none of them is configuration.

Ping, traceroute, mtr and the TCP test run **in the daemon**, not in the CLI process: the
CLI asks the daemon over the local API socket and prints the answers as they stream back.
So they behave the same from SSH, the console and scripts, and they respect VRFs: every
probe socket is bound to the VRF device before it binds its source address, exactly as the
routing protocols' sockets are. Ctrl-C stops a running command and prints what arrived so
far; a CLI that goes away (a closed SSH session, a killed script) stops it too, since the
daemon ends a probe as soon as its client disconnects.

A running probe never holds up the rest of the router. Ping, traceroute, mtr, `test tcp`
and the support archive run outside the lock that keeps API readers away from a
configuration change, so a 30-hop traceroute toward a silent target (up to 30 x 3 probes
x 3 seconds) does not delay `configure terminal`, a commit or other sessions' show
commands. Up to 16 probes run at once; a 17th is refused with `% too many diagnostics
running`.

Everything that sends packets, captures them, changes debugging or writes the archive is
accepted on the local API socket only (the CLI on the router), never on the web listener,
and needs privilege 15 ([system.md](system.md#users-and-privilege-levels)); a read-only
user may still use the show commands, except the captured packets themselves.

## Ping

```
ping [vrf NAME] [ip|ipv6] DEST [repeat N] [size N] [timeout S] [interval MS] [source ADDR|IF]
     [df-bit] [ttl N] [tos N] [data HEX]
ping [vrf NAME]                      the extended (interactive) ping of IOS
```

```
r1# ping vrf red 10.200.2.10 repeat 3 source Loopback1
Type escape sequence to abort.
Sending 3, 100-byte ICMP Echos to 10.200.2.10, timeout is 2 seconds:
Packet sent with a source address of 10.255.1.1
!!!
Success rate is 100 percent (3/3), round-trip min/avg/max = 0.4/0.5/0.7 ms
```

- `DEST` is an address or a name. A name is resolved by the router's resolver; with
  `vrf`, the DNS query leaves through the VRF. `ip`/`ipv6` choose the address family of a
  name, and are checked against an address. A link-local IPv6 destination needs its
  interface: `ping fe80::1%eth1`.
- `size` is the IP datagram size, header included, as on IOS (default 100; 36-18024 for
  IPv4, 48-18024 for IPv6). `repeat` defaults to 5, `timeout` (seconds per echo) to 2;
  `timeout 0` does not wait. Echos go one at a time: the next leaves when the previous is
  answered or timed out, and `interval` (milliseconds) is the least time between two.
- `source` takes an address of the router or an interface: the interface's first address
  of the family (a global one; for a link-local destination, its link-local one), as IOS
  does. It sets the source only; the route still decides the way out. A source address
  that is not on the router (in that VRF) is refused.
- `df-bit` sets DF and never fragments: an echo larger than the outgoing interface's MTU
  shows `M` straight away; a router on the path that cannot forward it answers
  "fragmentation needed" (also `M`). Without `df-bit` large echos are fragmented.
- `ttl` (hop limit) and `tos` (traffic class) set those header fields; `data` is the
  16-bit pattern that fills the payload (default `ABCD`).
- Characters: `!` reply, `.` no answer in time, `U` destination unreachable (or the
  router has no route: then the error is immediate), `M` could not fragment, `Q` source
  quench, `&` TTL exceeded, `?` anything else.
- Just `ping` (or `ping vrf NAME`) asks for protocol, target, repeat count, datagram size,
  timeout and, with extended commands, source, type of service, DF, data pattern and
  interval.

## Traceroute

```
traceroute [vrf NAME] [ip|ipv6] DEST [source ADDR|IF] [probe N] [ttl MIN MAX] [port N]
           [timeout S] [numeric] [protocol udp|icmp]
```

```
r1# traceroute 10.0.9.9 probe 2
Type escape sequence to abort.
Tracing the route to 10.0.9.9
  1 gw.lab (10.0.0.1) 0.4 msec 0.3 msec
  2 * *
  3 10.0.9.9 1.2 msec 1.1 msec
```

UDP probes to port 33434 and up by default (IOS), 3 per hop, TTL 1 to 30, 3 seconds per
probe. `protocol icmp` sends echo requests instead, for paths whose firewalls drop UDP.
Hop names come from reverse lookups in the VRF (1 second each); `numeric` skips them. The
trace stops at the destination, or after a hop that answers "unreachable": `!N` network,
`!H` host, `!P` protocol, `!A` administratively prohibited, `!F` fragmentation needed.
`*` is a probe without answer.

## mtr

```
mtr [vrf NAME] [ip|ipv6] DEST [source ADDR|IF] [count N] [interval MS] [max-ttl N]
    [timeout S] [size N] [numeric]
```

IOS has no equivalent; this is an extension that does what VyOS's `mtr` does. Every round
(default 10, one per second) sends an ICMP echo to every hop at once (TTL 1 up to the
destination, once its distance is known), and the report shows loss and latency per hop:

```
r1# mtr 10.0.9.9 count 20
Type escape sequence to abort.
Tracing the route to 10.0.9.9, 20 rounds of ICMP echo:
....................
Hop  Address                                   Loss%  Sent    Last     Avg    Best   Worst   StDev
  1. gw.lab (10.0.0.1)                           0.0    20     0.4     0.4     0.3     0.9     0.1
  2. ???                                       100.0    20       -       -       -       -       -
  3. 10.0.9.9                                    5.0    20     1.2     1.3     1.0     2.4     0.3
```

Loss at an intermediate hop alone usually means that router rate-limits its ICMP; loss that
starts at a hop and continues to the destination is real. Further addresses that answered
for a hop (load balancing) are listed under it.

## TCP connection test

```
test tcp [vrf NAME] [ip|ipv6] DEST PORT [source ADDR|IF] [timeout S]
```

Opens a TCP connection from the router (an extension; IOS uses `telnet HOST PORT`), reports
the connect time and the first line the server sends within a second (SSH, SMTP, FTP greet
first), then closes it. Results: `Open`, `refused by remote host` (a RST: the host is up,
nothing listens), `timed out` (dropped by a firewall, or the host is down), `failed: no
route to host`. Default timeout 5 seconds.

```
r1# test tcp vrf mgmt 192.0.2.10 22
Trying 192.0.2.10, port 22 in VRF mgmt ...
Open: connected from 192.0.2.1:41022 in 0.6 ms
Banner: SSH-2.0-OpenSSH_9.6
[Connection closed]
```

## Where does a packet go: show ip cef

`show ip route A.B.C.D` is the RIB's answer. `show ip cef` is the kernel's: it asks the
kernel the question it asks for every packet (`RTM_GETROUTE`, what `ip route get` does),
so it accounts for routes that the RIB has but the kernel refused, for the kernel's local
and broadcast routes, and for `ip rule`s.

```
show ip cef [vrf NAME] A.B.C.D [input-interface IF] [detail]
show ip cef [vrf NAME] exact-route SRC DST [input-interface IF] [detail]
show ipv6 cef [vrf NAME] X:X::X ...                 (the same for IPv6)
```

```
r1# show ip cef 10.200.2.10 detail
10.200.0.0/16, table main
  nexthop 10.91.0.3 eth2, source 10.91.0.1
  kernel route protocol bgp, metric 20
  RIB: 10.200.0.0/16, bgp, distance 20, metric 0, via 10.91.0.3
  Policy routing (ip policy route-map) can override this for forwarded packets: show ip policy
```

- `exact-route SRC DST` looks up a packet from `SRC`; with `input-interface` the lookup is
  made as if the packet had arrived on that interface (the interface's VRF decides the
  table, source-based rules apply). Without `input-interface` the source must be an address
  of the router.
- The answer is the matched prefix and table, then `nexthop GW IF` or `attached IF`,
  `receive` for an address of the router, or the drop type (`unreachable`, `blackhole`,
  `prohibit`). A lookup that fails says why (`network is unreachable`).
- `detail` adds the kernel route's protocol and metric and the RIB's longest match, and
  points out when the two differ.
- Policy-based routing marks packets in nftables before the lookup, so a plain lookup
  does not show its effect: `show ip policy` does.

JSON: `GET /api/diag/route?dest=A[&src=S][&iif=IF][&vrf=V]`.

## The router's sockets

`show control-plane host open-ports [vrf NAME]` lists the router's TCP and UDP sockets
from the kernel (sock_diag): listening and established, the device or VRF each is bound to,
and the process. Use it to check that a service listens where it should, in the right VRF.
JSON: `GET /api/diag/sockets[?vrf=V]`.

```
Prot  Local Address        Foreign Address      State        VRF/Device  Process
tcp   *:22                 *:*                  LISTEN       -           sshd(712)
tcp   10.91.0.1:179        10.91.0.2:40211      ESTABLISHED  -           bgprouter(1)
udp   *:53                 *:*                  OPEN         vrf red     bgprouter(1)
```

## MAC address lookup

`show mac address-table address H.H.H` shows the VLAN and port where a MAC address was
learned, in the switch and the bridge groups (any MAC notation is accepted).

## Packet capture

Embedded packet capture after IOS XE. A capture point is defined by commands, started,
stopped, and its buffer shown or exported:

```
monitor capture NAME interface IF {both|in|out}     (repeat for more interfaces, up to 16)
monitor capture NAME match FILTER
monitor capture NAME limit {packets N | duration S | packet-len N}
monitor capture NAME start | stop | clear | delete
monitor capture NAME export /absolute/path.pcap
show monitor capture [NAME [buffer [brief|dump]]]
```

```
r1# monitor capture c1 interface eth1 both
r1# monitor capture c1 match host 10.0.0.9 and port 53
r1# monitor capture c1 start
Started capture point : c1
r1# show monitor capture c1 buffer
    1   0.000000 eth1 in  10.0.0.9:51000 > 10.0.0.1:53 UDP, length 60
    2   0.000412 eth1 out 10.0.0.1:53 > 10.0.0.9:51000 UDP, length 76
r1# monitor capture c1 export /var/lib/bgprouter/c1.pcap
Exported 2 packets to /var/lib/bgprouter/c1.pcap
```

- The interface is named in either form, IOS or kernel (`Gi0/0/1.201` or `eth1.201`),
  whatever `service interface-naming` is set to.
- The filter is `any` (the default) or words that must all hold (`and` is optional):
  `ip`, `ip6`, `arp`; `host ADDR`, `net PREFIX`, `port N`, each optionally after `src` or
  `dst`; `proto tcp|udp|icmp|icmp6|gre|esp|ospf|pim|vrrp|igmp|N` (also just `tcp`, `udp`,
  ...). It is not tcpdump's language: there is no `or` or `not`, and IPv6 extension
  headers are not followed for ports.
- Defaults: 1000 packets, no duration limit, 1514 bytes kept of each packet. The capture
  stops itself at the packet or duration limit, or when 64 MB of packets are kept.
  At most 8 capture points; a point cannot be changed while it runs.
- Each interface gets a packet socket that sees every packet of the interface in both
  directions; the filter runs in the daemon. On a busy interface that costs CPU:
  capture with a filter and a limit, and stop it when done. Packets the kernel drops
  before the socket reads them are not counted.
- The pcap file uses the Linux cooked header (`LINKTYPE_LINUX_SLL`), so packets of tunnels
  and PPP have the same layout as Ethernet ones; Wireshark and tcpdump read it. The file
  must not exist yet and is written readable by root only. Download over the API:
  `bgprouter api '/api/diag/capture/pcap?name=c1' > c1.pcap`.
- Capture points live in memory: a daemon restart removes them.

## Debugging

```
debug {ip bgp | ip ospf | ipv6 ospf | isis | mpls ldp | mpls traffic-eng | ip rsvp | crypto ikev2 | crypto ipsec | crypto gkm | ip pim | ip dhcp server | domain |
       spanning-tree [bpdu] | lldp | cdp | udld | ethernet cfm | ethernet oam | ethernet ring | all}
undebug {... | all}
show debugging
```

A debug makes that part of the router log its debug-level messages, which go where the
logging configuration sends debug severity: by default the buffer `show logging` reads
(not the console). It does not change the configuration, and is lost when the daemon
restarts; `undebug all` ends every debug. To keep a level across restarts use `logging
level SUBSYSTEM debugging` ([system.md](system.md#logging)).

| Topic | Logs |
|---|---|
| `ip bgp` | Neighbor state changes, every UPDATE received (prefix counts), connections closed |
| `ip ospf`, `ipv6 ospf` | Packets dropped and why, sends that failed, hello timer/mask/area mismatches |
| `isis` | LSPs dropped (including authentication failures), sends that failed |
| `mpls ldp` | Hellos that failed or were malformed, connection attempts, notifications |
| `mpls traffic-eng` | Tunnels: paths found, signalled, up and down, and why |
| `ip rsvp` | Every RSVP message sent and received: type, session, sender, neighbor; messages dropped and why |
| `crypto ikev2` | IKEv2 messages sent and received: exchange, message ID, payload types and notifications; never contents or keys |
| `crypto ipsec` | SAs given to and removed from the kernel: SPI, addresses, algorithms; never keys |
| `crypto gkm` | G-IKEv2 messages of [GETVPN](getvpn.md) groups, as `crypto ikev2`; never contents or keys |
| `ip pim` | PIM packets that could not be parsed |
| `ip dhcp server` | Every request (type, MAC, relay), and packets the relay did not forward |
| `domain` | DNS upstream failures (forwarder and dynamic DNS) |
| `spanning-tree` | Port role changes in every spanning tree, BPDU send failures |
| `spanning-tree bpdu` | Every spanning tree BPDU sent and received, decoded (several a second for each port and tree) |
| `lldp` | LLDP socket problems |
| `cdp` | CDP and UDLD socket problems |
| `udld` | UDLD neighbors and decisions |
| `ethernet cfm` | CFM frames that could not be sent, classifiers that could not be attached |
| `ethernet oam` | Link OAM frames that could not be sent, loopback programs |
| `ethernet ring` | Ring protection (G.8032): messages that could not be sent, failed flushes |
| `all` | Every debug message of every component (verbose) |

JSON: `GET /api/diag/debug`; `POST /api/diag/debug?topic=ip+bgp&on=true|false`.

## Support archive

`show tech-support` prints the running configuration and the usual show commands.
`show tech-support archive [FILE]` writes one tar.gz with:

- `config/`: the running configuration, as IOS text and JSON, with every secret replaced
  by `<removed>` (the same redaction as the configuration archive,
  [config-management.md](config-management.md));
- `show/`: version, processes, interfaces, VRFs, routes, protocols, BFD, policy routing,
  tracks, firewall, NAT translations, open ports, debugging, captures, the log buffer;
- `kernel/`: `uname`, memory, disks, processes, links with statistics, addresses, every
  IPv4/IPv6 routing table and rule, neighbors, VRFs, bridge ports, FDB and VLANs, the
  nftables ruleset (without the elements of application recognition's tables, which say
  which host uses what), sysctls, `/proc/net/dev`, `dmesg`;
- `logs/`: the log buffer.

Without `FILE` it goes to `/var/lib/bgprouter/tech-support/`, which keeps the newest five.
Collection takes a few seconds. The archive holds addresses, routes and traffic counters;
treat it as confidential even without secrets. JSON: `POST /api/diag/tech-support` with
`{"file": "/path"}` or `{}`.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `% VRF X does not exist` | The name is not a configured VRF (`show vrf`). |
| `% the source address is not an address of this router (in this VRF)` | `source` names an address of another VRF, or none; give `vrf` too, or the interface. |
| `% no permission to open a raw socket` | The daemon runs without `CAP_NET_RAW` (a container without it). |
| Every echo is `.` but the host answers others | The firewall's input policy drops the replies, or replies leave through another VRF; `show firewall explain` and `show ip cef vrf X` the source. |
| `U` straight away | No route: `show ip cef [vrf X] DEST`. |
| traceroute shows only `*` after the first hop | The path drops UDP high ports: `protocol icmp`. |
| `% accepted on the router's local API socket only` | A diagnostic was asked for over the web listener; run it from the router's CLI. |
| Capture shows nothing | Wrong direction (`in` versus `out`), a filter for the wrong family, or traffic offloaded to the flowtable or XDP fast path, which bypasses packet sockets for forwarded flows (`show firewall acceleration`). |
| Capture on an `mpls ip` interface misses pseudowire or EVPN frames that arrive | XDP takes them before the capture. Capture on the attachment circuit, or see [the hook of the decapsulation](l2vpn.md#the-hook-of-the-decapsulation) |
| `% too many diagnostics running` | 16 pings, traces or TCP tests already run; wait for one to end. |
| Other sessions fail with `cannot reach router daemon` while a traceroute runs | Fixed: releases before this one held the API's state lock for the whole probe, so a configuration change waited for it and every request behind that change timed out. Upgrade; until then, Ctrl-C the probe or give `timeout 1` and fewer `probe`s. |

On the VPP dataplane the probes work unchanged (the router's own traffic goes through the
kernel), but a capture on a VPP port sees only traffic to and from the router, not
forwarded traffic ([vpp.md](vpp.md#limits)).
