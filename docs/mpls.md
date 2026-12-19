# MPLS and LDP

bgprouter can be a label switching router: a provider edge (PE) that pushes and pops
labels, or a core (P) router that swaps them. Labels are distributed with LDP (RFC 5036).
The code is in [ldp.go](../ldp.go), [ldp_pkt.go](../ldp_pkt.go), [mpls.go](../mpls.go) and
[label.go](../label.go). MPLS VPNs are described in [vrf-vpn.md](vrf-vpn.md).

## Requirements

- A kernel with `CONFIG_MPLS_ROUTING` and `CONFIG_MPLS_IPTUNNEL`. The
  [VM image](operations.md) has both. The daemon loads `mpls_router` and `mpls_iptunnel`
  when they are modules. **Docker Desktop / WSL2 kernels have neither**, so a container
  there distributes labels but forwards nothing, and logs a warning.
- A writable `/proc/sys/net/mpls`. The daemon sets `platform_labels`, and `conf/IF/input`
  on every `mpls ip` interface.
- An IGP that carries a /32 for each router's LSR ID, and the LSR ID configured on a local
  interface (normally a loopback). Until some interface has that address, LDP does not
  start: it retries twice a second, the log and `show mpls ldp discovery` give the reason,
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
| OSPF, IS-IS or static route | one from the label range |
| BGP, DHCP, default route, IPv6 | none |

`mpls ldp label allocate global host-routes` limits labels to /32 prefixes. The labels of
VRFs (`mpls label N`, default 1000 + position) are never given out by LDP.

## Protocol behaviour

- **Discovery.** Link hellos to 224.0.0.2 port 646 on each `mpls ip` interface (every
  5 s, hold 15 s). Targeted hellos, unicast, to `targeted` neighbors (hold 45 s). With
  `mpls ldp discovery targeted-hello accept`, targeted hellos from anyone who asks are
  answered; otherwise only from configured targeted neighbors.
- **Sessions.** TCP port 646 between transport addresses; the router with the higher
  address connects. Keepalive hold time 180 s by default (the lower of both ends wins).
  Failed connections back off from 2 s to 30 s.
- **Labels.** Downstream unsolicited advertisement, independent control, and liberal
  retention: every label a neighbor sends is kept, and used when the routing table's next
  hop belongs to that neighbor (learned from its Address messages).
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
synchronisation for IS-IS and OSPFv3, RSVP-TE and segment routing. FRR's LDP capability TLVs are ignored.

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
  pushes the label of the IGP route it resolved through. Core routers need no BGP.
- **Transit (swap / pop).** For every labelled prefix, the kernel label table maps our
  label to the next hop's label (swap), or removes it when the next hop sent implicit null
  (penultimate hop popping).
- **VPNs.** A VPNv4/VPNv6 route pushes two labels: the transport label toward the PE, then
  the VPN label. To a neighboring PE only the VPN label is pushed. If there is no label
  switched path to the PE (no neighbor on the way has a label), the VPN route stays in the
  VRF's RIB and is **not** installed, rather than blackholing traffic in the core.
  VPNv6 over an IPv4 core (6VPE) works when the PE advertises the IPv4-mapped next hop
  `::ffff:a.b.c.d` (RFC 4659).

A labelled prefix whose next hop has no binding for it (the neighbor runs no LDP, or the
session is down) is routed as plain IP by the ingress router and has no entry in the label
table, so transit labelled packets for it are dropped.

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

Two FRR limitations are worked around in the lab, and matter if you build a mixed network:

- FRR 10.2.1 cannot install a 6VPE route into Linux when the transport is IPv4 (zebra logs
  `IPv6 routes can not use an IPv4 nexthop`). IPv6 VPN traffic *from* an FRR PE to
  bgprouter therefore needs a hand-made kernel route on the FRR box.
- An FRR PE with an IPv6 address on its update-source advertises that address as the
  VPNv6 next hop, which an IPv4-only core cannot reach. Set it with a route-map:
  `set ipv6 next-hop global ::ffff:<its IPv4 loopback>`. FRR also needs a different
  `label vpn export` value for IPv4 and IPv6.
