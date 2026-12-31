# Quality of service

bgprouter configures QoS the way IOS does, with the Modular QoS CLI (MQC):

- a **class-map** classifies packets (DSCP, precedence, an access list, the IP version,
  the packet length);
- a **policy-map** says what happens to each class: a guaranteed or priority share of the
  link, a shaper, a policer, a DSCP marking, the queue discipline;
- **`service-policy output|input NAME`** attaches a policy-map to an interface, and under
  `control-plane` to the [traffic for the router itself](#control-plane-policing).

Nothing happens until a policy is attached to an interface. Removing the last
`service-policy` removes everything the router installed for QoS.

## The home-router case: a WAN shaper with flow queuing

Bufferbloat on an Internet uplink is fixed by shaping slightly below the line rate and
queuing per flow. Two lines of policy do it:

```
policy-map WAN
 class class-default
  shape average 95000000
  fair-queue
!
interface eth0
 service-policy output WAN
```

`fair-queue` is fq_codel. `fair-queue cake` uses cake instead (an extension; IOS has no
cake), and a policy that is only a shaped `class class-default` with `fair-queue cake`
becomes a single cake qdisc that shapes by itself, which is the most accurate shaper the
kernel has. Upload is what an output policy controls. For download, shape what the port
receives, to slightly below the downlink rate:

```
policy-map DOWNLINK
 class class-default
  shape average 450000000
  fair-queue
!
interface eth0
 service-policy input DOWNLINK
```

or shape on the LAN interface's output, which costs less but does not see the traffic
that ends in the router or leaves by another LAN port. See
[Shaping received traffic](#shaping-received-traffic).

## A business policy: hierarchical shaping with priority

```
ip access-list extended VOIP
 permit udp 10.0.0.0 0.0.0.255 any range 16384 32767
class-map match-any VOICE
 match dscp ef
 match access-group name VOIP
class-map match-any CRITICAL
 match dscp af31 af32 cs3
class-map match-all SCAVENGER
 match dscp cs1
!
policy-map CHILD
 class VOICE
  priority 2000
  set dscp ef
 class CRITICAL
  bandwidth remaining percent 50
 class SCAVENGER
  bandwidth remaining percent 5
  police cir 2000000 conform-action transmit exceed-action drop
 class class-default
  fair-queue
policy-map WAN
 class class-default
  shape average 50000000
  service-policy CHILD
!
interface eth0
 service-policy output WAN
```

The parent shapes the whole interface to 50 Mbit/s (a provider's committed rate on a
faster port); inside it, VOICE is served first and capped at 2 Mbit/s, CRITICAL and
SCAVENGER share what VOICE leaves 50:5, and everything else shares the rest per flow.

## An uplink that must not be guessed at

A home or branch uplink with a media server, backups and tunnels to other sites, on PPPoE:

```
class-map match-any MEDIA
 match protocol tls server-name media.example.com
class-map match-any BACKUP
 match access-group name BACKUP
policy-map LINE
 class MEDIA
  bandwidth 6000
  excess-priority 1
  fair-queue
 class BACKUP
  excess-priority 7
  fair-queue
 class class-default
  fair-queue cake nat dual-srchost
policy-map WAN
 class class-default
  shape average 19000000 account user-defined 26
  service-policy LINE
!
interface pppoe0
 service-policy output WAN
interface wg10
 qos pre-classify
```

### Who gets spare bandwidth first

`bandwidth` is what a class can count on. What other classes leave unused is shared in
proportion to the guarantees, unless classes have an order:

- `excess-priority 1` takes spare bandwidth first, `excess-priority 7` last. A class without
  the command is at 4. Equal levels share.
- The order is about spare bandwidth only. Every class gets its `bandwidth`, however busy the
  classes with a better level are. A class at level 7 that must not stop entirely needs a
  `bandwidth` of its own.
- As soon as one class of a policy has a level, a class **without** `bandwidth` (also
  `class-default`) is promised only 1 % of the rate. Without levels, such classes split all that
  is not promised to others, and that promise would come before any order.
- It is not `priority`: that is a low-latency queue which never gets more than its rate.
- In a class with a child policy, the level counts for the child's classes that have none.

IOS has no such command. It is HTB's `prio`.

### What a packet costs on the line

The shaper counts what the interface sees. The line adds headers to each packet, which weigh
most on small ones: 26 bytes are 2 % of a full packet and 40 % of a TCP acknowledgement. With
`account user-defined BYTES` every packet counts for that much more, and the rate can be set
close to the real one.

| Interface with the policy | Line | `BYTES` |
|---|---|---|
| PPPoE interface | Ethernet, fibre with an ONT | 26 (PPPoE and PPP 8, Ethernet 14, checksum 4) |
| PPPoE interface | the same with a VLAN tag | 30 |
| PPPoE interface | VDSL2 (PTM) with a VLAN tag | 34 or less |
| PPPoE interface | ADSL (ATM) | 40 `atm` |
| Ethernet interface | Ethernet | 4 (its 14 bytes header counts already) |

`atm` rounds up to the 53-byte cells of an ADSL line. The setting holds for the class and
everything below it. When the provider's rate already excludes the headers, leave it out.

The kernel can hold several packets of one TCP connection as one large packet, whose headers
the shaper then counts once. That is less than 2 % of the rate, in packets that are full anyway.
`fair-queue cake` splits them and counts each.

### cake's options

`fair-queue cake [nat] [ISOLATION] [overhead BYTES]`, in any order:

| Option | Meaning |
|---|---|
| `nat` | Look behind this router's own NAT to tell inside hosts apart. Without it all of them are one host on an uplink with NAT |
| `triple-isolate` | Fair between hosts on both sides, then between flows; cake's default |
| `dual-srchost` | Fair between the hosts that send, then between their flows: for upload |
| `dual-dsthost` | Fair between the hosts that receive, then between their flows: for download |
| `srchost`, `dsthost`, `hosts`, `flows` | Only between senders, receivers, pairs of hosts, or flows |
| `overhead BYTES` | Bytes the line adds, counted from the IP packet, as in cake's own manual. With `shape average` in the same class. Use this or `account`, not both |

So one device with a hundred connections gets as much as one with a single connection.
Packets of a tunnel are all from this router, one host: to be fair between the hosts inside a
tunnel, put a policy on the tunnel's interface.

### Site names

`match protocol tls server-name NAME` matches connections to a server by its name, whatever
its address: `media.example.com`, `*.example.com` (the domain and everything below) or
`*example.com` (every name that ends so). It uses [application recognition](nbar.md): the name is
read once, when the connection starts, and kept for its whole life, in both directions.
`match not protocol tls server-name NAME` works too.

- The name is read from TLS, QUIC and plain HTTP. With Encrypted Client Hello nobody on the way can
  read it, and the connection is in another class.
- A browser may use one connection for several sites that share an address and a certificate, for
  example behind one reverse proxy with a wildcard certificate. The connection has the name it
  was opened with. Give such sites certificates of their own to keep them apart.
- Only the first packets, until the name has been seen, take the next class that matches.
- A connection has one application: a name matched here no longer counts as `ssl` or `netflix`. A
  name that belongs to an `ip nbar custom` application is matched with `match protocol
  APPLICATION`. Up to 75 names and applications of your own together.
- As for all applications: forwarded connections only, not in the queues of an input policy, and
  not for connections that were open before.

## WireGuard: classes from inside a tunnel

Seen from the uplink, a WireGuard tunnel is one UDP flow: its policy cannot tell a call from a
backup inside. With `qos pre-classify` it can, as with the command of that name on IOS:

```
interface wg10
 qos pre-classify
!
wireguard mesh
 qos pre-classify
```

On `interface wgN` it is for that tunnel, under `wireguard mesh` for all tunnels of the
[mesh](wg-mesh.md) (`wg-ctl` and one per VRF). The policy itself stays on the interface below,
the PPPoE or Ethernet port. Each packet is classified before it is encrypted, by all matches a
class-map has: DSCP, access lists with the inside addresses, applications and site names. Its
encrypted form then waits in the queue of that class, next to the traffic outside of tunnels.

- **The class is not visible outside.** It never leaves the router. The outer packet has no
  DSCP that tells what is in it (WireGuard gives its handshakes AF41, always, and copies only the ECN bits), and `set dscp` of the uplink's policy is not applied to
  packets of the tunnel, neither inside nor outside. To mark the inner packets, for the
  other site, use a policy on the tunnel.
- `police` of a class counts the packets in tunnels together with the others.
- fq_codel and cake keep the flows inside the tunnel apart.
- Several uplinks may have different policies: the class is chosen in each, and the one of the
  uplink that the packet really leaves through counts. All policies together have room for about
  15 classes each on 4 uplinks, or 255 on 2; an interface that has no room says so.
- The tunnel may have a `service-policy output` of its own as well. Both work: the tunnel's
  shapes first, the uplink's after it.
- WireGuard's handshakes take the classes of the uplink's policy like any other packet, by their
  outer addresses. Keepalives go to `class-default`.
- `wireguard listen-port` must be set: the encrypted packets are recognised by it.
- The tunnel stays out of the [flowtable](#next-to-a-flowtable).
- **Received traffic:** an input policy on the uplink sees encrypted packets only. Shape what comes
  out of a tunnel with an input policy on the tunnel.
- **Mesh sites behind NAT:** the classes are the same whether a tunnel goes over an anchor's
  [relay or a punched path](wg-mesh.md#two-sites-behind-nat). They are given at the site. The anchor that relays the
  packets sees no class and no DSCP of what is inside: in the policy of its own uplink they are plain
  UDP packets from its ports 52000 to 52063, also with `qos pre-classify` there.
- WireGuard inside WireGuard: only the outermost tunnel's packets get classes.

`show policy-map interface` on the uplink says `Classified before encryption: wg10 (N packets)`.
When it says that the classifiers cannot be loaded, the encrypted packets are classified by
their outside, as without the command.

## Commands

### class-map

`class-map [match-any | match-all] NAME` enters the class-map. As on IOS, the default is
`match-all`: every `match` line must hold; with `match-any`, one is enough.

| Command | Matches |
|---|---|
| `match any` | every packet |
| `match dscp V...` | up to 8 DSCP values, by number (0-63) or name (`ef`, `af11`...`af43`, `cs1`...`cs7`, `default`), IPv4 and IPv6 |
| `match precedence V...` | up to 8 IP precedence values (0-7, or `routine`, `priority`, `immediate`, `flash`, `flash-override`, `critical`, `internet`, `network`): the top 3 bits of the DSCP |
| `match access-group name NAME`, `match access-group N` | packets an access list permits: the IPv4 standard or extended list and the IPv6 list of that name (both, when both exist). Entries are evaluated in order; a `deny` entry means "not this class" |
| `match protocol ip`, `match protocol ipv6` | the IP version |
| `match protocol APPLICATION` | connections of an application: `netflix`, `ssh`, one of your own (`ip nbar custom`), or `unknown` ([nbar.md](nbar.md)). The first packets of a connection are `unknown`. Not in the queues of an input policy, and not in `control-plane` |
| `match protocol tls server-name NAME` | connections to a server by its [name](#site-names) |
| `match packet length [min N] [max N]` | the IP packet length in bytes |
| `match input-interface IF` | the interface the packet arrived on, also for a member of a VRF and in an output policy (which class of the uplink a LAN gets) |
| `match vlan V...` | the VLANs of a trunk: numbers and ranges (`10 20-29`) |
| `match cos V...` | the 802.1p priority (0-7) of a received frame; input policies only |
| `match not ...` | the opposite of any of the above, except `access-group` (put the `deny` entries in the access list instead) and `any` |

A match-all class-map takes one `access-group`. Access lists used for QoS cannot use
address object groups, MAC addresses or time ranges (service object groups work). An
access list only exists inside the firewall configuration, so defining one turns the
firewall section on, with its usual defaults ([firewall.md](firewall.md)).

### policy-map

`policy-map NAME` enters the policy-map; `class NAME` (a class-map) or `class
class-default` enters a class. Classes are evaluated in their order; `class-default`
takes everything else and is always last. A class's commands:

| Command | Meaning | Notes |
|---|---|---|
| `bandwidth KBPS` / `bandwidth percent N` | guaranteed rate; the class may borrow up to its ceiling when the link is idle | |
| `bandwidth remaining percent N` | a share of what the priority classes leave | not with absolute `bandwidth` in the same policy |
| `priority KBPS [BURST]` / `priority percent N [BURST]` | low-latency queue, served before the others, capped at its rate (as IOS polices it under congestion) | `BURST` in bytes |
| `shape average BPS` / `shape average percent N` | the class's ceiling, in bit/s | in a lone `class-default` it shapes the whole interface |
| `shape average ... account user-defined BYTES [atm]` | the bytes the line adds to every packet ([below](#what-a-packet-costs-on-the-line)) | 1-63 |
| `excess-priority N` | who gets spare bandwidth first ([above](#who-gets-spare-bandwidth-first)), extension | 1 first, 7 last, 4 without the command; not with `priority` |
| `police cir BPS [bc BYTES] [conform-action A] [exceed-action A]` | a policer; `A` is `transmit`, `drop`, `set-dscp-transmit DSCP` or `set-prec-transmit P`. `police BPS` is accepted too | defaults: `conform-action transmit`, `exceed-action drop`, `bc` a quarter second at the CIR (at least 1500 bytes) |
| `police cir BPS [bc BYTES] [be BYTES] ... violate-action A` | single-rate, three colours ([below](#three-colour-policers)) | `be` defaults to `bc` |
| `police cir BPS [bc BYTES] pir BPS [be BYTES] ... [violate-action A]` | two rates, three colours | `be` is the peak burst, a quarter second at the PIR; `violate-action` defaults to the exceed action |
| `police rate N pps [burst N packets] [peak-rate N pps] [peak-burst N packets] ...` | the same three policers in packets per second | for the control plane, where a packet costs the same whatever its size |
| `set cos V` | the 802.1p priority of the tag on sent frames | output policies, on a dot1q subinterface or its port |
| `set dscp V` / `set precedence V` | rewrite the DSCP (IPv4 and IPv6); `set precedence P` writes the class selector `csP` | |
| `fair-queue` | fq_codel in the class | |
| `fair-queue cake [nat] [ISOLATION] [overhead BYTES]` | cake in the class (extension), with [options](#cakes-options) | needs the kernel's `sch_cake` |
| `random-detect` | RED (adaptive, hard drop) | not with `fair-queue` |
| `queue-limit N [packets]` | the queue length; with no queue discipline a FIFO of N packets | not with `fair-queue cake` |
| `service-policy NAME` | a child policy for the packets of this class | three levels at most; a child with queuing needs `shape average` or `bandwidth` in the parent class |

Rules the validation enforces, with a message naming the policy and the class: one of
`bandwidth` and `priority` per class; kbit/s and percent are not mixed in one policy;
`bandwidth` plus `priority` percentages add up to 100 at most, and so do `bandwidth
remaining` ones; a policy cannot contain itself.

### Attaching

`service-policy output NAME` and `service-policy input NAME` on an interface (any
interface the kernel has: Ethernet, VLAN subinterfaces, PPP, tunnels, WireGuard). A
policy without queuing commands (only `police` and `set`) installs no queues; an input
policy with them [shapes received traffic](#shaping-received-traffic).

A policy sees the packets of the interface it is on. One that uses `match vlan`, `match
cos` or `set cos` on a trunk's port also takes the port's configured dot1q subinterfaces,
except those that have a policy of their own in that direction. (IOS covers the
subinterfaces with every policy on the main interface. Here a policy without these
keywords keeps to the port itself.) `show policy-map interface` says `% no effect` when
neither the interface nor a subinterface has a tag.

## Three-colour policers

A policer with a `violate-action`, a `be` or a `pir` tells three kinds of packets apart
(colour-blind, as IOS does by default):

```
policy-map CUSTOMER
 class class-default
  police cir 10000000 bc 200000 pir 20000000 be 400000 conform-action transmit exceed-action set-dscp-transmit af12 violate-action drop
```

- **Two rates (`pir`, RFC 2698)**: above the peak rate a packet violates; between the
  committed and the peak rate it exceeds; below, it conforms. The example guarantees 10
  Mbit/s, marks what is above it for early drops further on, and never lets more than 20
  Mbit/s through.
- **One rate (`be`, RFC 2697)**: what a customer saves by sending below the CIR beyond
  `bc` fills the excess burst; packets out of that exceed, the others violate.

`show policy-map interface` counts conformed, exceeded and violated packets. The policers
are two nftables limits in a row. The two-rate one gives every packet the colour that the
RFC gives it, with the [larger buckets](#limits-and-differences-from-ios) of the kernel. In
the single-rate one the excess bucket is not separate, so now and then a packet gets
another colour than in the RFC; the bytes per colour stay within a few packets.

## 802.1p

`match cos` and `set cos` work on dot1q subinterfaces and on their port:

```
class-map match-any PHONES
 match cos 5
policy-map FROM-SWITCH
 class PHONES
  set dscp ef
policy-map TO-SWITCH
 class VOICE
  set cos 5
interface eth1
 service-policy input FROM-SWITCH
 service-policy output TO-SWITCH
```

The kernel's VLAN devices translate between the tag and the packet's priority with two
maps (`ingress-qos-map`, `egress-qos-map`), and the router fills in the entries it needs,
with priority values of its own (`4242:` to `4245:` in hexadecimal). Entries someone else
made for other priorities stay. An untagged port has no priority to read or write.
`match cos` in an output policy is refused, because the tag is gone by then: set a DSCP
in the input policy and match that. Frames that the bridge switches without routing them
keep their tag and do not pass these policies.

## Shaping received traffic

An input policy with `shape`, `bandwidth`, `priority`, `fair-queue`, `random-detect` or
`queue-limit` gets the same queues as an output one. Linux has no queue on the receiving
side, so the port's packets take a detour through an `ifb` device:

```
eth0 receives -> nftables chooses the class -> ifb-eth0 (the HTB or cake tree) -> bridge, routing as usual
```

- The queue is chosen before routing and connection tracking: access lists of a class see the
  addresses on the wire, before NAT turns them back, and `match dscp` sees the value that
  arrived. Policing and marking of the same policy happen after the queues.
- **All matches work except applications** (`match protocol netflix`, [nbar.md](nbar.md)):
  an application is known to connection tracking, which comes later. In the queues of an input
  policy such a class gets no packets; they go to the next class that matches. `police` and
  `set` in the same class do work. `show policy-map interface` says so for the policy.
- The class is chosen on the port's own ingress hook, as the last step there: the
  [LAN guard](lan-guard.md), MACsec, private VLANs, NAT64, NPTv6 and the access lists of
  [port access control](dot1x.md) and [subscribers](subscribers.md) have seen the packet before
  it is queued. What waits in the queues has passed them.
- The kernel needs nftables' `fwd` (module `nft_fwd_netdev`), which the VM image has. On a
  kernel without it all received packets wait in the queue of `class-default`: the rate of a
  `shape` around the classes, `police` and `set` still work, and `show policy-map interface`
  gives the reason. A port with [port access control](dot1x.md) or
  [subscriber sessions](subscribers.md) gets no queues there: its packets would pass by the
  access lists of its hosts.
- In `show policy-map interface` and `tc` the classes have the handle `4246:` (output: `4242:`).
- Shaping what has already crossed the line works because senders slow down: set the
  rate a little below the line's, so that the queue builds here and not at the provider. It does
  not help against a flood that ignores losses.
- The device is called `ifb-IF` (or `ifb-` and a number when the name is too long), is
  hidden from `show interfaces`, and is removed with the policy. The rule that sends packets
  there is written last and removed first: when the queues cannot be built, traffic passes
  unshaped and `show policy-map interface` gives the reason. Packets that wait in a queue
  when the policy is removed or changed are lost, others are not: while the queues are made again,
  which takes milliseconds, traffic passes unshaped.
- `ifb0` and `ifb1` in `show interfaces` are not the router's: the kernel module makes them
  when it is loaded. The VM image turns that off; elsewhere, set `options ifb numifbs=0` in
  `/etc/modprobe.d`.
- Every packet the port receives goes through, also tagged frames and frames for a
  bridge. What an eBPF or XDP fast path takes at the port (MPLS, NAT64 and XDP firewall
  acceleration) does not. The [flowtable](#next-to-a-flowtable) never takes them.

## Next to a flowtable

Connections in a [flowtable](firewall-acceleration.md) skip the rules that classify, police
and mark. So an interface with a service policy stays out of the flowtable, and
`show firewall acceleration` gives the reason (`service-policy output NAME: offloaded packets
would not be classified, policed or marked`). Its connections take the normal path and cost
more CPU time. Interfaces without a policy keep the flowtable between each other.

Two kinds of policy need none of these rules, and their interface stays a member:

- **Output, one queue for everything:** only `class class-default` with `shape`, with or
  without `fair-queue`, as in the [home-router case](#the-home-router-case-a-wan-shaper-with-flow-queuing).
  Offloaded packets pass the queue like all others. They are missing in the packet counter of
  the class in `show policy-map interface`; the counters of the queue have them.
- **Input, queues only** (`shape`, `bandwidth`, `priority`): the packets go to the queues before
  the flowtable would take them, and come back behind it. What the port receives is therefore
  never offloaded.

A policy that is attached, changed or removed loads the flowtable again, so it applies to
connections that are already running.

## Speed of single users

RADIUS, or an `aaa attribute list`, can give a [PPP user](aaa.md#speed) a policy-map or a plain
rate for the device of the session. Such a policy uses the same commands; a `service-policy` line
is not needed.

How it works ([qos_session.go](../qos_session.go)): the queues are the same HTB tree under the handle `4242:`,
on the session's device. Classification, policing and marking are nftables. For what the user sends
there is a table per session, `netdev bgprouter_sq_DEVICE`, on the ingress hook of its device. For
what he gets, all sessions share the table `inet bgprouter_sqout` on `postrouting`, after NAT: a map
finds the chain `s_DEVICE` by the output device. The device's egress hook would be the obvious
place, but the kernel skips it for packets that waited in the [queues for received
traffic](#shaping-received-traffic) of a port. No packet to a session passes by `postrouting`,
because its device is never in the flowtable. So
a packet meets the rules of its own session only, however many there are. Policies are compiled
once, and one worker applies the changes of many sessions in one `nft` and one `tc` call.

## Control plane policing

```
control-plane
 service-policy input COPP
```

polices the packets addressed to the router itself, in every VRF and on every interface,
before the firewall sees them. It protects the CPU and the routing daemon from a flood.
It does not open anything: a packet that the policy lets through still needs the
firewall's permission. Forwarded packets never meet it.

**Sessions that are up cannot be locked out.** Before the policy, whatever its classes
and their order, the router accepts:

| What | Matched by | Limit |
|---|---|---|
| established BGP, LDP and MSDP connections | both addresses and both ports | none |
| neighbors of OSPF, OSPFv3, RIP, RIPng, EIGRP, PIM, VRRP, HSRP, BFD, Babel and LDP hellos | the protocol or port, and the neighbor's address | 2000 packets/s per neighbor |
| IPv6 neighbor solicitations and advertisements from the link | hop limit 255 | 1000 packets/s |

What is above a limit takes the policy. The router reads the sessions and neighbors once
a second. `show policy-map control-plane` counts them as "always accepted".

The policy does decide about **new** sessions: a neighbor that restarts comes back with a
connection attempt or a hello from an unknown source. So give the routing protocols a
class. The recommended policy:

```
ip access-list extended CP-ROUTING
 permit tcp any any eq 179
 permit tcp any eq 179 any
 permit ospf any any
 permit udp any any range 3784 3785
ipv6 access-list CP-ROUTING
 permit tcp any any eq 179
 permit tcp any eq 179 any
 permit ospf any any
 permit udp any any range 3784 3785
ip access-list extended CP-MANAGEMENT
 permit tcp 192.0.2.0 0.0.0.255 any eq 22
 permit udp 192.0.2.0 0.0.0.255 any eq 161
class-map match-any CP-ROUTING
 match access-group name CP-ROUTING
class-map match-any CP-MANAGEMENT
 match access-group name CP-MANAGEMENT
!
policy-map COPP
 class CP-ROUTING
  police rate 1000 pps burst 500 packets conform-action transmit exceed-action drop
 class CP-MANAGEMENT
  police rate 1000 pps conform-action transmit exceed-action drop
 class class-default
  police rate 500 pps conform-action transmit exceed-action drop
!
control-plane
 service-policy input COPP
```

Start with `exceed-action transmit`, read `show policy-map control-plane` for a few
days, and change to `drop` once the exceeded counters stay at zero in normal operation.
`class-default` also carries DNS, DHCP relay, NTP answers, pings and the router's own
downloads: do not make it too small on a home router.

- `police` (bit/s or `pps`), `set dscp`, `set precedence`, child policies and every match
  except `vlan` and `cos` work. Queuing commands are refused. `match input-interface`
  gives one port or VRF member its own class.
- ARP, IS-IS, LLDP, spanning tree and the DHCP client and server's packet sockets are not
  delivered through the IP input path, so the policy does not see them.
- **Tunnels that end in this router** (IPsec, GRE, VXLAN, WireGuard) carry forwarded
  traffic in packets addressed to the router, so `class-default` would limit all of it to
  its rate. Give them a class without a `police` (`class-default` stays last however it is typed); add the UDP ports of
  VXLAN and WireGuard where they are used. Inner packets for the router itself meet the
  policy again.

  ```
  ip access-list extended CP-TUNNELS
   permit esp any any
   permit gre any any
   permit udp any any eq 500
   permit udp any any eq 4500
  class-map match-any CP-TUNNELS
   match access-group name CP-TUNNELS
  policy-map COPP
   class CP-TUNNELS
  ```

- **VPP:** VPP hands packets for the router to Linux, where this policy meets them, so it
  works for ports that VPP forwards and needs no kernel port. VPP's own punt policer is
  not used: it has one rate for all punted packets, and would drop routing sessions with
  the flood. `show dataplane` says so. A flood does cost VPP's hand-over to Linux.

## How it works

Classification is done once, by nftables, in the table `inet bgprouter_qos`:

- **output** in a chain on `postrouting` at the `mangle` priority (before source NAT,
  so access lists see the private addresses), matched by `oifname`;
- **the control plane** in a chain on `input` at `mangle`, before the firewall's;
- **input** in a chain on `prerouting` at `mangle`, matched by `iifname`;
- **the queue of received packets** in a table `netdev bgprouter_ifb_N` on the port's ingress
  hook at priority -5, with the same class rules; `fwd` then hands the packet to the ifb. Not on
  the ifb's egress hook: the kernel runs no netfilter hook of a device for a packet that `tc`
  redirected there. The packets come back with tc and the ingress hook behind them, so all
  that filters on that hook has a lower priority (subscribers -160, sessions -150, port access
  control -10), and the flowtable, at 0, comes after.

`match input-interface` in an output policy is `iifname`, except for members of a VRF:
after a VRF's routing the packet's input device is the VRF, so a chain on `forward` notes
the member in the packet's priority.

Each class is a chain: it counts the packets (the "classified" counter), polices them
(`limit rate over ... bytes/second`, with counters for conformed and exceeded packets),
marks them (`ip dscp set`, `ip6 dscp set`) and, on output, selects the queue by setting
the packet's priority (`meta priority set 4242:N`). Access lists become chains whose
`permit` entries lead into the class and whose `deny` entries return.

Queues are an **HTB** tree built with `tc` (iproute2), with the root handle `4242:`:

```
4242:   htb, default = the leaf of class-default
 4242:1  root class: the shaper of a lone class-default, or the link speed
  4242:10 ... one class per policy class, in order; a child policy's classes under their parent
   10: ... the class's queue discipline (fq_codel, cake, red, pfifo), when configured
```

HTB puts a packet whose priority names one of its leaf classes straight into it, so no tc
filter is needed and the classification stays in one place. Rates: a priority class gets
its rate as both guarantee and ceiling (HTB priority 0; the others have 1, or their `excess-priority`); `bandwidth` is a guarantee with
the parent's rate (or the class's shaper) as ceiling; `bandwidth remaining` shares what
the priority classes leave; classes with neither share what is left equally. Children's
guarantees never exceed their parent's.

The minor numbers are hexadecimal values that read like decimal numbers (`10`...`19`,
`20`...), so that the classid reads the same in tc and nftables.

**Percentages** at the top of a policy are of the link speed (`/sys/class/net/IF/speed`).
Virtual devices (VLAN on some drivers, PPP, WireGuard, veth) have none; there, use
absolute rates or `shape average` in bit/s, or the queues are not installed and `show
policy-map interface` says why. Inside a shaped class, percentages are of the shaper.

**Ownership.** The router only removes a root qdisc whose handle is `4242:`. A qdisc
someone installed by hand is replaced when a `service-policy output` is attached to that
interface (the policy needs the root), but never removed. At startup, every `4242:` root
that no policy wants is removed. A keeper checks every 10 seconds that each policy's
queues are still in place and rebuilds those that are missing: a PPP session that came
back, a WireGuard or VLAN device recreated, or a device that did not exist yet.

**Changes.** The `qos` unit replaces the nftables table atomically on every change, and writes
the counters of the old one into the new one. On an interface whose queues change, it changes
what differs and nothing else ([qos_inplace.go](../qos_inplace.go)): a class keeps its number (`4242:12`), its
queue with the packets in it, and its counters, when rates change or other classes come and go.
A class whose queue discipline changes loses what waits in it. The whole tree is built anew,
with counters from zero and a few milliseconds without queues, when

- another policy-map with other queues is attached to the interface,
- `class-default` gets a child policy or loses it,
- cake that shapes the whole interface gets or loses an option,
- or the kernel refuses the change.

Classes keep their numbers until the router restarts; then they are numbered in order.

**Pre-classification** ([qos_preclass.go](../qos_preclass.go)). WireGuard clears a packet's mark and priority
when it encrypts, but keeps its flow hash, a field of the kernel's that is never sent. The
chain `pre_N` (on `postrouting`, just before `output`) runs the packets for a tunnel through the
uplink's policy, whose classes write their number into the low 16 bits of the packet's mark. The
eBPF program `qos_pre_in` on the tunnel's egress puts them into the low half of the hash. When the
encrypted packet reaches the uplink, `output` recognises it by source port and message type and
gives it the priority `4247:1`, and `qos_pre_out` on the uplink's egress turns that and the hash
into the priority of the class. Each policy has its own bits, because the way a packet will take is
not known when it enters the tunnel. The upper half of the hash still tells flows apart.

## Inspecting

```
router# show policy-map interface eth0
 eth0

  Service-policy output: WAN
    Queueing: htb, rate 20 Mbit/s

    Class-map: class-default (match-any)
      812345 packets, 1093822114 bytes
      Match: any
      shape average 20000000
      service-policy CHILD
      Queueing (class 4242:10): rate 20 Mbit/s, ceiling 20 Mbit/s
      (queue depth/total drops/overlimits) 0/0/1022
      (pkts output/bytes output) 812345/1093822114

        Class-map: VOICE (match-any)
          1500 packets, 252000 bytes
          Match: dscp ef
          priority 1000
          Queueing (class 4242:11): rate 1 Mbit/s, ceiling 1 Mbit/s
          (queue depth/total drops/overlimits) 0/0/0
          (pkts output/bytes output) 1500/252000
          (current rate/queue delay/ECN marks) 87.3 kbit/s/0.0 ms/0
        ...
        Class-map: SMALL (match-all)
          10 packets, 1500 bytes
          Match: packet length min 64 max 200
          police:
              cir 1000000 bps, bc 20000 bytes
            conformed 7 packets, 1050 bytes; actions:
              set-dscp-transmit af21
            exceeded 3 packets, 450 bytes; actions:
              drop
```

- `show policy-map interface [IF]`: per interface and direction, each class with the
  packets the classification sent to it, the policer's verdicts, and the queue's rate,
  ceiling, depth, drops (the class's and its queue discipline's), overlimits and the
  packets sent. A `random-detect` class adds `(random drops/tail drops) N/M`: the packets
  RED dropped early (before the queue was full) and at its hard limit (`random_drops`,
  `tail_drops` in JSON). `% queues not in place: ...` says why the queues are missing (the
  tc error, an unknown link speed).
- The last line is for tuning. The current rate is that of the last seconds: since the command
  was given last, or over one second, for which it then waits. The queue delay is measured by cake;
  for the other disciplines it is estimated, as the time the waiting packets need at the
  current rate. ECN marks count the packets that fq_codel, cake or RED marked instead of
  dropping them.
- `show policy-map [NAME]`, `show class-map [NAME]`: the configuration.
- `GET /api/qos`: all of it as JSON. `?rate=1` takes a second to measure the current rate when nobody
  has asked for ten seconds; without it, rates are those since the last request.
- On the router: `nft list table inet bgprouter_qos`, `tc -s class show dev IF`,
  `tc -s qdisc show dev IF`.

## VPP dataplane

Under `dataplane vpp`, a port with a `service-policy` is a kernel port, for output queues, ifb
and 802.1p maps alike: `show dataplane`
gives the reason `service-policy (QoS)`. A tunnel with `qos pre-classify` stays with the kernel for the same reason. VPP's policer and QoS plugins are not
programmed; the kernel's queues and nftables do the work for that port. The control
plane's policy needs no kernel port ([above](#control-plane-policing)).

## Compared with IOS MQC

| IOS | Here |
|---|---|
| `class-map match-all`, `match-any` | yes |
| `match any`, `dscp`, `precedence`, `access-group`, `protocol ip\|ipv6`, `packet length`, `not` | yes |
| `match input-interface`, `match vlan`, `match cos` | yes; `cos` on input only |
| `match protocol` with applications | yes, with the router's own recognition: fewer applications than NBAR2 and no attributes (`match protocol attribute`) ([nbar.md](nbar.md)) |
| `match qos-group`, `match class-map`, `match mpls experimental`, `match discard-class`, `match cos inner` | no; write the matches of a nested class-map in the class itself |
| `bandwidth KBPS`, `percent`, `remaining percent` | yes |
| `bandwidth remaining ratio` | no; `remaining percent` divides the same capacity |
| `priority KBPS`, `percent`, `BURST` | yes |
| `priority level 1\|2` | no, one priority level |
| `shape average BPS`, `percent` | yes, without the `bc` and `be` arguments: HTB chooses its burst |
| `shape average ... account user-defined N [atm]` | yes, 1 to 63 bytes; not the other forms of `account` and no negative numbers |
| `qos pre-classify` | on WireGuard interfaces and the mesh; not on GRE and IPsec tunnels |
| `shape peak` | no |
| `police cir ... bc ... be`, `pir`, `conform-`, `exceed-`, `violate-action` | yes, on one line (IOS's sub-mode with an action per line is not read) |
| `police cir percent`, `police rate N bps` | no; `police rate N pps` works everywhere, on IOS only on the control plane |
| actions `transmit`, `drop`, `set-dscp-transmit`, `set-prec-transmit` | yes, one per colour |
| `set-cos-transmit`, `set-qos-transmit`, `set-mpls-exp-*-transmit`, `conform-color` | no |
| `set dscp`, `set precedence`, `set cos` | yes |
| `set qos-group`, `set mpls experimental`, `set dscp cos table` | no |
| `fair-queue`, `queue-limit N packets` | yes; `fair-queue` is fq_codel, `cake` an extension |
| `queue-limit` in bytes or milliseconds, `random-detect dscp-based`, thresholds | no; RED adapts by itself |
| hierarchical policies | three levels, as on IOS XE; queuing in children under `shape average` or `bandwidth` |
| `service-policy input` with queuing | an extension: IOS refuses it on most platforms |
| `control-plane`, `service-policy input` | yes; no `output`, no `host`, `transit` and `cef-exception` subinterfaces |

## Limits and differences from IOS

- **Policer bucket.** nftables' byte limiter keeps one second at the CIR in its bucket on
  top of `bc`, so after an idle period a policed class can send up to `CIR x 1 s + bc` at
  once. The long-term rate is the CIR. IOS's bucket is `bc` alone.
- `set precedence` writes the whole DSCP (`csP`), not only the three precedence bits.
- `fair-queue cake` needs `sch_cake`, which the VM image's kernel has and the Docker
  lab's WSL2 kernel does not; there the queues are not installed and `show policy-map
  interface` reports the tc error. `lab/qos-vm.sh` runs the QoS lab in the VM image, where
  the cake checks run.
- Locally generated packets are classified too (output), unlike IOS, which sends its own
  control traffic outside the policy. Put routing protocol traffic in a class of its own
  (`match dscp cs6`) if the link is shaped hard.
- QoS counters go on when the configuration changes, except for an interface that gets another
  policy-map. The few packets that pass while the table is replaced are not counted.

## Testing

Unit tests (`go test -run QoS .`): the grammar and its round trip, validation, the
nftables script, the rates and the tc commands, the unit against a fake tc (only `4242:`
roots removed, unchanged interfaces untouched, a missing device reported and rebuilt by
the keeper), the show output and `configure terminal`, the VPP port mode.

`TestQoSTCChange` changes a policy 400 times at random and checks each change against a model of
tc; `TestQoSPrePrograms` runs the classifiers of `qos pre-classify` in the interpreter, and
`TestQoSPreKernel` (root; the command is in [qos_preclass_linux_test.go](../qos_preclass_linux_test.go)) sends calls,
fragments, TCP and UDP through a real WireGuard tunnel and counts each class.

The policers' colours are compared with RFC 2697 and RFC 2698 on random traffic, with
the limits taken from the generated rules.

`lab/qos.sh` runs the router in a container against a real kernel with two network
namespaces and real TCP flows: the shaped rate (4 Mbit/s), EF pings staying fast in a
priority class while a bulk flow fills the default queue (and the best-effort pings
queuing behind it), fq_codel keeping a sparse flow fast, a 1 Mbit/s input policer holding
TCP near its CIR with drops counted, DSCP marking checked at the far end, removal, a
recreated device rebuilt by the keeper, and a foreign qdisc left alone. Live changes
then check a 1 Mbit/s **output** policer (TCP held near its CIR, drops counted, other
traffic on the interface unpoliced), `match packet length max 200` and `match protocol
ipv6` (small IPv4 pings marked AF41, large ones not, IPv6 pings AF21, IPv4 not, counted
at the far end), and **random early detection** under the shaper (TCP keeps the shaped
rate, tc counts early drops, `show policy-map interface` shows them as random drops).
Rates are the IP bytes the far end counts (nft counters), so nothing is stored.

```sh
MSYS_NO_PATHCONV=1 docker run -i --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.all.forwarding=1 \
  --entrypoint sh bgplab-gorouter -s < lab/qos.sh
```

`lab/qos-ingress.sh` counts received packets per class queue, IPv4 and IPv6: every kind of
match, nested policies, a routed port, a trunk, a subinterface and a bridge port; the policy
coming and going under traffic without loss; a port made again; and, with `FWD=no`, a kernel
without nftables' `fwd`. In the VM image, with cake: `SCRIPT=qos-ingress.sh bash lab/qos-vm.sh`.
The labs of port access control, subscribers, MACsec, private VLANs, NAT64, NPTv6 and EVPN over
MPLS each have a section with input queues on their ports.

`lab/qos-more.sh` has the rest: three-colour policers with a burst and a flood, the
colours counted at the far end; `match cos`, `match vlan`, `set cos` with tagged frames
(read back with tcpdump) and `match input-interface`; a download shaped on receipt, on a
port and on a trunk, and the removal of an ifb that a killed router left; a policy of
three levels under congestion; and [control plane policing](#control-plane-policing): the
recommended policy and one that drops everything, under a flood from the LAN, from a neighbor
and in a VRF, with BGP (hold time 3 seconds), BGP in a VRF and OSPF (dead interval 4
seconds) up all the time, and a session that restarts during the flood. It needs a
privileged container:

```sh
MSYS_NO_PATHCONV=1 docker run --rm --network none --privileged \
  -v "$(pwd -W 2>/dev/null || pwd)/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/qos-more.sh
```

The WSL2 kernel has no `sch_cake`, so there the cake section only checks that the failure
is reported. `bash lab/qos-vm.sh` (in a private Docker daemon; `/dev/kvm` makes it fast)
builds the VM image, boots it under QEMU and runs the same script inside, where cake is
checked with traffic: a 3 Mbit/s cake root holds TCP at the rate, two TCP flows share it
evenly (each 35-65 %), and a sparse flow stays fast (< 60 ms) beside a bulk flow.
`SCRIPT=qos-more.sh bash lab/qos-vm.sh` runs the second lab there.
