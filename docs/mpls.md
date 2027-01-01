# MPLS and LDP

bgprouter can be a label switching router: a provider edge (PE) that pushes and pops
labels, or a core (P) router that swaps them. Labels are distributed with LDP (RFC 5036), or by BGP alone
(labeled unicast and VPN routes, without LDP or an IGP: see [mpls-bgp.md](mpls-bgp.md)).
The code is in [ldp.go](../ldp.go), [ldp_pkt.go](../ldp_pkt.go), [mpls.go](../mpls.go) and
[label.go](../label.go). MPLS VPNs are described in [vrf-vpn.md](vrf-vpn.md).

## Requirements

- A kernel with `CONFIG_MPLS_ROUTING` and `CONFIG_MPLS_IPTUNNEL`. The
  [VM image](operations.md) has both. The daemon loads `mpls_router` and `mpls_iptunnel`
  when they are modules. **Docker Desktop / WSL2 kernels have neither**, so a container
  there distributes labels but forwards nothing, and logs a warning.
- A writable `/proc/sys/net/mpls`. The daemon sets `platform_labels` (whenever LDP or BGP
  uses labels), and `conf/IF/input` on every `mpls ip` or `mpls bgp forwarding` interface
  and toward directly connected labelled BGP neighbors.
- Reachability of each neighbor's transport address (by default its LSR ID, a /32 on a
  loopback), and the LSR ID configured on a local interface (normally a loopback). Inside
  an AS that is an IGP route; across an AS boundary a static or BGP route does just as
  well: LDP knows nothing of autonomous systems and never refuses a neighbor for being in
  another one. `show mpls ldp neighbor` shows the route used ("Transport address route").
  Until some interface has the LSR ID, LDP does not start: it retries twice a second, the log and `show mpls ldp discovery` give the reason,
  and the rest of the router runs normally. A new router has no address at all, so on the
  VM image add one on a [loopback](configuration.md#loopback-interfaces):

  ```
  interface Loopback0
   ip address 10.255.255.1 255.255.255.255
  ```
- MTU: each label adds 4 bytes, and a VPN packet carries at least two. Set
  [`mtu 1508`](configuration.md#mtu-and-jumbo-frames) or more on every core link, on
  both ends, to carry 1500-byte customer packets (1512 with a third label). Otherwise
  large packets are fragmented or rely on path MTU discovery. Customer-facing interfaces
  stay at 1500:

  ```
  interface eth1                   ! toward the core
   mtu 9000
   mpls ip
  ```

## Configuration

```
mpls ldp router-id 10.255.0.1            ! default: router-id
!
interface Loopback0
 ip address 10.255.0.1/32
 ip ospf 1 area 0.0.0.0
!
interface eth1
 ip address 10.1.1.1/24
 ip ospf 1 area 0.0.0.0
 mpls ip                                  ! run LDP and accept labelled packets
!
mpls ldp neighbor 10.255.0.2 targeted     ! multihop session
mpls ldp neighbor 10.255.0.3 password s3cret
```

All commands are listed in [configuration.md](configuration.md#mpls-and-ldp). There is no
global `mpls ip` switch: LDP runs when any `mpls` command is present, and on the
interfaces that have `mpls ip`. MPLS interfaces must be in the default table.

## What gets a label

| Route in the default table | Local label |
|---|---|
| Connected network | implicit null (3), or explicit null (0) with `mpls ldp explicit-null` |
| OSPF, IS-IS, RIP, EIGRP, Babel or static route | one from the label range |
| iBGP or eBGP route, DHCP, default route, IPv6 | none |

This is what IOS XE and FRR do. **LDP never binds a BGP-learned prefix**, whatever the
configuration: a BGP route is carried on the LSP of the route its next hop resolves
through (see [Forwarding](#forwarding)). Labels for prefixes that are only known by BGP,
across an AS boundary for example, come from BGP itself: labeled unicast (RFC 8277,
`neighbor X send-label`) or VPNv4/VPNv6. See [interas.md](interas.md). So with eBGP and LDP
on an inter-AS link and no IGP, LDP binds only the connected networks (and static
routes), and the label forwarding table holds little or nothing: that is expected.

The `mpls ldp label` sub-mode (IOS XE) narrows what gets a label; it never adds to it:

```
ip prefix-list LOOPBACKS seq 5 permit 10.255.0.0/16 ge 32
mpls ldp label
 allocate global prefix-list LOOPBACKS   ! only eligible prefixes the list permits
 allocate global host-routes             ! only /32 prefixes
```

Both can be set; a prefix then needs both. The prefix-list must exist. A change applies
at once, without a session reset: labels for prefixes now denied are withdrawn, new ones
advertised. The one-line form `mpls ldp label allocate global ...` is accepted as well.
`show mpls ldp bindings P/L` says why a prefix has no local label ("BGP route: not
eligible", "denied by prefix-list ...", "not a host route", "no route ...").

Labels come from the router's one label space ([label_alloc.go](../label_alloc.go)),
shared with BGP, the VRFs and L2VPN, so a label is never given to two owners. LDP's
labels are owner `ldp`; VPLS label blocks are owner `l2vpn`. LDP gives every label back
when it stops. The labels of VRFs (`mpls label N`, default 1000 and up, see
[Table numbers](vrf-vpn.md#table-numbers)) are never given out by LDP.

## Protocol behaviour

- **Discovery.** Link hellos to 224.0.0.2 port 646 on each `mpls ip` interface (every
  5 s, hold 15 s). Targeted hellos, unicast, to `targeted` neighbors (hold 45 s). With
  `mpls ldp discovery targeted-hello accept`, targeted hellos from anyone who asks are
  answered; otherwise only from configured targeted neighbors.
- **Sessions.** TCP port 646 between transport addresses; the router with the higher
  address connects. Keepalive hold time 180 s by default (the lower of both ends wins).
  Failed connections back off from 2 s to 30 s. A neighbor can connect before its first Hello has
  arrived here: the connection then waits for the Hello for up to 6 s, because a neighbor that is
  refused may stay away for 15 s or longer (RFC 5036). At most 16 connections wait, one for each address, and
  none whose TCP MD5 key could not be checked (a `password` for an LSR ID that is not the
  address of the connection). What has no Hello by then is refused: `rejecting session: no hello adjacency`.
- **Labels.** Downstream unsolicited advertisement, independent control, and liberal
  retention: every label a neighbor sends is kept, and used when the routing table's next
  hop belongs to that neighbor. The neighbor's addresses are those of its Address
  messages, plus the source address of its link hellos, which is its address on the
  shared link even when its address list leaves it out. A route's next hop, resolved
  recursively if needed, is matched against them. Every change of the routing table (a
  next hop change, a withdrawal, a different best path) recomputes the bindings and the
  label table at once; nothing waits for a timer.
- **Withdrawal.** When a route leaves the table the label is withdrawn. A label is not
  reused until the allocator has gone round the whole range.
- **TCP MD5.** `mpls ldp neighbor LSR password X` signs the session (RFC 2385). Both ends
  need the same password.
- **Session protection.** `mpls ldp session protection [for ACL] [duration N|infinite]`
  ([ldp_protect.go](../ldp_protect.go)) adds a targeted adjacency to every neighbor with a
  link adjacency, so the session and its labels survive a link failure while the IGP
  reroutes; the targeted adjacency is dropped `duration` seconds after the last link
  adjacency went. See [configuration.md](configuration.md#ldp-session-protection).

Not implemented: LDP over IPv6 (RFC 7552), downstream on demand, ordered control, loop
detection by path vector, LDP graceful restart, LDP-IGP
synchronisation for IS-IS and OSPFv3. [RSVP-TE](mpls-te.md) signals tunnels with reserved bandwidth. [Segment routing](segment-routing.md) is separate from LDP and can run next to it. FRR's LDP capability TLVs are ignored.

- **LDP-IGP synchronization (RFC 5443).** With `mpls ldp sync` under `router ospf`, an
  `mpls ip` link carries the maximum OSPF metric until LDP is up across it (a link
  adjacency, and an operational session with every peer on the link). LDP publishes that
  state every 500 ms and OSPF reads it on its one-second tick, so the metric follows
  within about 1.5 s. The two never call each other. See
  [configuration.md](configuration.md#ldp-igp-synchronization-ospfv2).

## Forwarding

- **Ingress (push).** IGP and static routes are programmed with `encap mpls L`, where `L`
  is the next hop's label for that prefix. ECMP routes get one label per path. A label of
  implicit null means no encapsulation.
- **BGP over MPLS (BGP-free core).** A BGP route whose next hop resolves through the IGP
  pushes the label of the IGP route it resolved through. Core routers need no BGP. If the
  next hop is reached through further BGP routes, the label is that of the IGP route to the
  last BGP next hop ([routing](routing.md#next-hop-resolution)).
- **Transit (swap / pop).** For every labelled prefix, the kernel label table maps our
  label to the next hop's label (swap), or removes it when the next hop sent implicit null
  (penultimate hop popping).
- **VPNs.** A VPNv4/VPNv6 route pushes two labels: the transport label toward the PE, then
  the VPN label. To a neighboring PE only the VPN label is pushed. If there is no label
  switched path to the PE (no neighbor on the way has a label), the VPN route stays in the
  VRF's RIB and is **not** installed, rather than blackholing traffic in the core.
  VPNv6 over an IPv4 core (6VPE) works when the PE advertises the IPv4-mapped next hop
  `::ffff:a.b.c.d` (RFC 4659).

A prefix with a local label whose next hop has no binding for it (the neighbor runs no
LDP, has no route to it, or the session is down) is routed as plain IP by the ingress
router. Transit labelled packets for it are not dropped: as on IOS, the label table pops
the label and forwards the packet unlabelled to the next hop. `show mpls
forwarding-table` shows such an entry as `No Label` (`Pop Label` is a neighbor's implicit
null). A packet that still carries a label below (a VPN label) reaches a router that
does not expect it, as on IOS.

### Forwarding backend

The kernel forwards labelled packets unless `mpls forwarding backend` selects the
experimental eBPF fast path (`ebpf-tc`, `ebpf-xdp` or `hybrid`). It forwards swaps,
pushes, PHP and VPN pops in front of the kernel from the same label table, and hands the
rest to the kernel unchanged. See [mpls-ebpf.md](mpls-ebpf.md) and the measurements in
[mpls-ebpf-bench.md](mpls-ebpf-bench.md).

### TTL

By default the IP TTL is copied into the label (`mpls ip propagate-ttl`), so core routers
count against it. `no mpls ip propagate-ttl` sends labels with TTL 255 and hides them. The
setting applies to the whole router, including locally originated packets.

### Traceroute

Linux drops a labelled packet whose TTL runs out without sending ICMP "time exceeded".
bgprouter answers instead, on the `mpls ip` interfaces:

- A packet socket, with a kernel filter that passes only labelled packets with TTL 1 or 0,
  sees the packet the kernel is about to drop.
- The reply comes from the incoming interface's address and carries the label stack
  (RFC 4950), which `traceroute -e` prints.
- It is sent **the way the probe was going** (RFC 3032 section 2.3): under the swapped
  labels, unlabelled to the next hop after a pop, or routed in the VRF when the top label
  is one of this router's VPN labels. So it works on a router with no route back to the
  sender, such as a core router carrying VPN traffic.
- At most 50 replies a second, so low-TTL floods are not amplified. ICMP errors and later
  fragments are never answered. `/api/mpls` counts the replies in `ttl_expired_replies`.

It needs no configuration. What a trace still does not show:

- core routers running plain Linux appear as `*`;
- popping a label does not copy its TTL into the label underneath, so in a VPN trace the
  far-end routers can be missing or appear at a later hop than they should;
- only IPv4 is answered, not IPv6 over MPLS (6VPE);
- a reply that follows the label path takes the long way round, so its round-trip time is
  higher than the distance to the hop.

### Explicit null

The kernel handles label 0 by passing the packet through `lo`. With `mpls ldp
explicit-null` the router therefore enables MPLS input on `lo` and turns off reverse path
filtering there. `net.ipv4.conf.all.rp_filter` must be 0, or the packets are dropped
(`TcpExtIPReversePathFilter` in `nstat` counts them).

## Live upgrade

[`reload live`](live-upgrade.md#new-router-software-reload-live) replaces the router software
without ending LDP. Nothing has to be configured. What goes on ([ldp_live.go](../ldp_live.go),
[label_live.go](../label_live.go)):

- **Sessions**, with their TCP connections, MD5 keys and uptime, link and targeted, also those that
  session protection keeps. The neighbor sees neither a reset nor a label withdrawn. A message that
  was half read or half sent is completed by the new version.
- **Hellos.** The last hello of the old version asks the neighbor to wait 60 seconds. It waits for the
  smaller of this and its own hold time, so with the default of 15 seconds there is room. With a
  neighbor that waits less than 6 seconds the session may start again; `reload live` names it.
- **Labels.** Every prefix keeps the label it had, and so do the other owners of the
  [shared label space](mpls-bgp.md): VRFs, BGP, segment routing. For about three minutes nobody
  gets a label that the old version used for something else, unless no other is left.
- **The kernel's label table and labelled routes** stay. A binding is held until a route of
  the same protocol confirms or corrects it. If none comes, it goes: for static, connected and IGP
  routes 10 seconds after the start, and not before 3 seconds after the last IGP has ended its
  graceful restart; for RIP, EIGRP and Babel after a minute; at the latest after about three minutes.
  A label that is withdrawn then is withdrawn from the neighbors as usual.
- **LDP-IGP synchronization.** The links count as synchronised as soon as the sessions are taken over, so
  OSPF does not announce the maximum metric.
- **Pseudowires:** signalling sessions and labels stay. Their devices and eBPF programs are made again, so
  their traffic stops for a moment.

A session starts again as after a restart when it was not operational yet, when the interface or
targeted neighbor is no longer configured, when this router's ID or transport address is another one, or when
the other version of the software does not know this part of the handover (any before it was added). The
log says `live upgrade: LDP session not handed over` or `live upgrade: LDP session does not go on`, with the
reason. Going back to the old version during the trial hands the sessions over in the same way,
except after a hang, which loses them.

The IGP needs `nsf ietf` and neighbors that help, or its routes leave the kernel, and the labels with them.

## Verifying

```
show mpls interfaces            show mpls ldp discovery     show mpls ldp neighbor
show mpls ldp bindings [P/L]    show mpls forwarding-table  show mpls label range
show ip route                   (", label N" on labelled paths)
```

Kernel state: `ip -f mpls route`, `ip route show` (`encap mpls`). The API is
`GET /api/mpls`. See [troubleshooting](operations.md#troubleshooting).

## Testing

- Unit tests run whole LDP networks in-process over loopback TCP (`ldp_test.go`).
  `ldp_label_test.go` runs routers in separate ASes with eBGP and no IGP: sessions over
  BGP-reachable transport addresses, no binding for BGP routes, static routes bound,
  `No Label` entries, next hop changes and withdrawals, the hello-source address
  association and the `mpls ldp label` filter.
- `bash lab/mpls/run.sh` tests against FRR 10.2.1 on a kernel with MPLS. It boots the VM
  image (plus FRR) under QEMU inside Docker; FRR routers run in network namespaces:

```
h1 --- PE1 (bgprouter) --- P1 (FRR) --- PE2 (FRR) --- h2
        |      \---------- P2 (FRR) ----/
       PE3 (FRR) --- h3
```

  It covers link and targeted sessions, MD5, bindings and retention, swap, pop and
  penultimate hop popping (checked on the wire), ECMP, BGP across a BGP-free core,
  VPNv4 and VPNv6 including our router as a P between two FRR PEs, TTL propagation, link
  failure, label withdrawal, session reset, explicit null in both directions, label range,
  host routes only and cleanup on shutdown. It needs about 10 minutes (QEMU without KVM).
  `run.sh --shell` boots the same image for debugging over SSH.

- `ldp_live_test.go` replaces the middle one of three speakers again and again at random moments, also
  inside messages. `bash lab/ldplive/verify.sh` (`bash lab/test.sh interop:ldplive`) does `reload live` between
  FRR routers and counts lost packets. SKIP without MPLS in the kernel.

Two FRR limitations are worked around in the lab, and matter if you build a mixed network:

- FRR 10.2.1 cannot install a 6VPE route into Linux when the transport is IPv4 (zebra logs
  `IPv6 routes can not use an IPv4 nexthop`). IPv6 VPN traffic *from* an FRR PE to
  bgprouter therefore needs a hand-made kernel route on the FRR box.
- An FRR PE with an IPv6 address on its update-source advertises that address as the
  VPNv6 next hop, which an IPv4-only core cannot reach. Set it with a route-map:
  `set ipv6 next-hop global ::ffff:<its IPv4 loopback>`. FRR also needs a different
  `label vpn export` value for IPv4 and IPv6.
