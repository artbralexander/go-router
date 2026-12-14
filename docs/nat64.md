# NAT64

NAT64 lets hosts that have only IPv6 reach IPv4 hosts. Combined with DNS64, which
answers an IPv4-only name with an address under the NAT64 prefix (for example
`64:ff9b::c000:250` for 192.0.2.80), a network can run IPv6-only on the inside and still
reach the whole IPv4 internet through the router's one IPv4 address.

The router does **stateful NAT64** (RFC 6146) as Cisco IOS XE does, in the default
instance and in VRFs. The router has no DNS64. Use a resolver that has it (BIND, Unbound,
or a public one such as Google's `2001:4860:4860::6464`), or have hosts use
`64:ff9b::/96` literally.

- [Configuration](#configuration)
- [Telling hosts the prefix](#telling-hosts-the-prefix)
- [What gets translated](#what-gets-translated)
- [VRFs](#vrfs)
- [Watching it work](#watching-it-work)
- [How it works](#how-it-works)
- [Troubleshooting](#troubleshooting)

## Configuration

```
interface eth0                               ! IPv4 uplink
 ip address 203.0.113.2 255.255.255.0
 nat64 enable
!
interface lan0                               ! IPv6-only LAN
 ipv6 address 2001:db8:1::1/64
 nat64 enable
!
ipv6 access-list LAN6
 deny ipv6 host 2001:db8:1::66 any
 permit ipv6 2001:db8:1::/64 any
!
nat64 prefix stateful 64:ff9b::/96
nat64 v6v4 list LAN6 interface eth0 overload
```

| Command | What it does |
|---|---|
| `nat64 enable` (interface) | The interface takes part in NAT64: IPv6 hosts behind it may use the prefix, and translated IPv4 traffic may leave through it. Enable it on both the IPv6 inside and the IPv4 outside interfaces. |
| `nat64 prefix stateful X:X::X/M [vrf NAME]` | The NAT64 prefix. The length must be 32, 40, 48, 56, 64 or 96 (RFC 6052). One prefix per VRF. A prefix without `vrf` is also used by every VRF that has none of its own. |
| `ipv6 access-list NAME`, then `permit\|deny ipv6 SRC DST` | Which IPv6 hosts are translated. `SRC` and `DST` are `any`, `host X:X::X` or `X:X::X/M`. First match wins; anything unmatched is denied. |
| `nat64 v6v4 list NAME interface IF [vrf V] overload` | Translates the hosts the list permits to `IF`'s IPv4 address, sharing it by port. |
| `nat64 v4 pool NAME START END` | A range of IPv4 addresses. |
| `nat64 v6v4 list NAME pool POOL [vrf V] overload` | The same, sharing the pool's addresses. The translated packets may leave through any `nat64 enable` interface in the VRF. |
| `nat64 v6v4 static X:X::X A.B.C.D [vrf V]` | A one-to-one mapping in both directions: the IPv6 host is seen as `A.B.C.D`, and IPv4 hosts can reach it at that address. It needs no access list. |

Defaults and rules:

- **Nothing is translated until the configuration is complete**, as on IOS. A VRF
  translates once it has a prefix, at least one `nat64 enable` interface, and either a
  static mapping or an overload statement whose access list exists and whose pool exists,
  or whose interface has `nat64 enable`. Until then the statements are accepted and do
  nothing. `show nat64 statistics` says *NAT64 is not translating* when no VRF is
  complete.
- **One overload statement per VRF.** A second `nat64 v6v4 list` line for the same VRF
  replaces the first, as does a second prefix or a pool with the same name.
- **The well-known prefix `64:ff9b::/96` never reaches private IPv4 addresses.** RFC 6052
  forbids it: 10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16 and the other
  non-global ranges are dropped in both directions. To reach private IPv4 hosts, use a
  network-specific prefix such as `64:ff9b:1::/96` (RFC 8215) or one from your own space.
  ICMP errors are the exception: an error from a router with a private address (such
  as the NAT64 router itself reporting *fragmentation needed* for a narrow uplink) is
  translated with that address embedded in the prefix (RFC 6791 leaves the choice to
  the operator). Without that, path MTU discovery would break, and `traceroute` would
  show `*` for private hops. Loopback, multicast and internal-range sources are still
  dropped.
- **Addresses the router answers ARP for:** pool addresses and static IPv4 addresses that
  fall in the subnet of a `nat64 enable` interface. It does this as for `ip nat`, with a
  host route on the `bgprouter-nat` device. Other pool and static addresses must be
  routed to the router.
- **The internal range `198.18.0.0/16`** is used inside the router (see [How it
  works](#how-it-works)). No interface in a translating VRF may have an address in it, and
  pools and static addresses may not overlap it. It never appears on the wire.
- **Changes apply to the running router.** Like the rest of the firewall section, NAT64
  statements are loaded without a restart. Bindings survive a change, including a change
  of prefix.

## Telling hosts the prefix

Hosts learn the NAT64 prefix in two ways. They can use DNS64, which needs a resolver that
has it. They can also read the PREF64 option of router advertisements (RFC 8781), which
iOS, macOS and Android use to synthesize addresses for IPv4 literals and for 464XLAT
(CLAT). To send it:

```
interface lan0
 ipv6 nd ra
 ipv6 nd ra nat64-prefix 64:ff9b::/96
```

The option carries the prefix and a lifetime of three times the RA interval, at most
65,528 seconds. The prefix must have an RFC 6052 length (32, 40, 48, 56, 64 or 96). The
router does not check it against `nat64 prefix stateful`, so a router that only
advertises a NAT64 that runs elsewhere works too. Keep the two equal when both are here.
`show ipv6 ra` lists it as `nat64 prefix`.

## What gets translated

| | |
|---|---|
| TCP, UDP | Yes, both directions. An IPv4 UDP datagram without a checksum gets one, unless it is fragmented, in which case it is dropped (IPv6 requires the checksum). |
| ICMP echo | Yes: echo request and reply, both ways. |
| ICMP errors | Destination unreachable, packet too big / fragmentation needed, time exceeded, and parameter problem "next header" become their counterpart, with the quoted packet translated too (RFC 7915). `traceroute` and path MTU discovery work through the router. Other ICMP types (neighbor discovery, MLD, timestamps, redirects) are not translated. |
| Fragments | Yes. IPv4 fragments become IPv6 fragments and back; the identification is carried over. Fragmented ICMP is dropped. |
| Other protocols | Their headers are translated and the payload is passed as is; GRE works, protocols that checksum the IP addresses do not. |
| IPv6 extension headers | Hop-by-hop, destination options and a routing header with no segments left are skipped. AH, and a routing header with segments left, are dropped. |
| IPv4 options | Removed. |
| Hairpinning | An IPv6 host cannot reach a static address through the prefix (`64:ff9b::<static>`); use its IPv6 address. |

**Inbound connections.** NAT64 lets in replies only. IPv4 hosts can start a connection
only to a static address, as with `ip nat inside source static`. Under a firewall
`forward-policy drop` the router accepts that traffic itself: the `nat64 enable`
interfaces into the NAT64 device, the static addresses into it, and anything out of it.

**MTU.** IPv6 headers are 20 bytes longer than IPv4 headers. The router sets the MSS of
TCP connections from IPv6 hosts to 1432, so full-sized IPv4 segments still fit 1500-byte
IPv6 links. Anything else that does not fit is handled by path MTU discovery, whose ICMP
messages the router translates in both directions.

## VRFs

Each VRF translates on its own: its own device, prefix (or the global one), access-list
statement, bindings and outside interface. The `nat64 enable` interfaces of a VRF are the
ones that `vrf forwarding` puts in it.

```
vrf definition cust-a
!
interface eth1
 vrf forwarding cust-a
 ip address 198.51.100.2 255.255.255.0
 nat64 enable
!
interface lan1
 vrf forwarding cust-a
 ipv6 address 2001:db8:a::1/64
 nat64 enable
!
nat64 prefix stateful 2001:db8:64::/96 vrf cust-a
nat64 v6v4 list LAN6 interface eth1 vrf cust-a overload
nat64 v6v4 static 2001:db8:a::80 198.51.100.80 vrf cust-a
```

The interface named in `interface IF` must be in the statement's VRF, or the
configuration is rejected. A statement for a VRF that is not defined does nothing.

## Watching it work

```
router# show nat64 statistics
VRF default, device nat64
  Prefix 64:ff9b::/96, internal range 198.18.0.0/16
  Access list LAN6, overload to interface eth0
  Kernel fast path: ebpf
  Bindings: 12 dynamic, 1 static
  User space: IPv6->IPv4 4120 of 4133, IPv4->IPv6 2210 of 2210
  Kernel:     IPv6->IPv4 1823400, IPv4->IPv6 2950112
  Dropped 13: access list 13, no binding 0, range exhausted 0

router# show nat64 translations
VRF      IPv6 host       IPv4 address  Type     Age     Idle
default  2001:db8:1::80  203.0.113.80  static   -       -
default  2001:db8:1::5   198.18.0.2    dynamic  1h2m5s  3s
```

- **Translations** are bindings: one per IPv6 host, to its address in the internal range
  (or its static address). They are not per-connection sessions. The kernel tracks those
  in its connection table (`conntrack -L` on a VM, or `cat /proc/net/nf_conntrack`). There
  you see the internal address translated to the outside one.
- A binding that carries no packet for 2 hours 4 minutes is removed (RFC 6146's
  established-TCP lifetime, its longest timer). The idle time counts packets in both
  paths.
- **User space** counts what the translator in the router process read from the device
  and how many of those it translated. **Kernel** counts what the eBPF fast path
  translated without involving the process. On a healthy router nearly all traffic is in
  the kernel line; the user-space line grows with new hosts, TCP handshakes, ICMP errors
  and fragments.
- **Dropped** is every packet the translator refused: denied by the access list, sent to
  an internal address no host holds, no free internal address, and the untranslatable
  rest (a type with no counterpart, a private address under the well-known prefix,
  malformed packets).

`/api/nat64` returns the same data as JSON.

## How it works

The kernel has no NAT64, so the translation is built from three parts:

1. **A TUN device per VRF** (`nat64`, or `nat64-NAME` in a VRF; a VRF name too long for
   that gets a hash). The router routes the NAT64 prefix (IPv6) and the internal range
   and static addresses (IPv4) into it, in the VRF's table. The device is created when a
   VRF starts translating and deleted when it stops, or when the router exits.
2. **A translator** in the router process ([nat64_xlat.go](../nat64_xlat.go)) reads
   packets from the device and writes back their translation (RFC 7915). The kernel then
   routes the result as if it had arrived on the device. The translator gives each IPv6
   source host an address from the internal range `198.18.0.0/16` (65,533 hosts per VRF):
   the *binding*. It looks up the access list only when it creates a binding.
3. **The kernel's NAT** translates the internal range to the outside address
   (`masquerade` for `interface IF`, `snat to POOL` for a pool) in table
   `ip bgprouter_nat`, as `ip nat inside source ... overload` does. Connection
   tracking, port allocation and timeouts are the kernel's.

**The eBPF fast path.** Moving every packet through the router process would cost two
copies and a context switch per packet. So a tc program on the egress of the NAT64 device
([nat64_bpf.go](../nat64_bpf.go)) sees each packet first. It translates the common
case itself, with `bpf_skb_change_proto`, and redirects the result to the device's own
ingress, so the packet never leaves the kernel. The common case is an unfragmented TCP
segment that is not a SYN, a UDP datagram or an ICMP echo, of a host that already has a
binding, under a /96 prefix. Everything else goes on to the TUN device and the
translator:

- new hosts, whose binding the translator creates and writes into the program's maps;
- TCP SYNs, whose MSS the translator lowers;
- ICMP errors with their quoted packet, fragments, extension headers, IPv4 options, and
  IPv4 UDP without a checksum;
- anything under a prefix that is not /96, which the program does not handle.

The project uses no third-party modules, so the program is generated by Go code through
a small assembler ([bpf_asm.go](../bpf_asm.go)). It is loaded with the `bpf(2)` system
call and attached as a direct-action classifier over rtnetlink ([bpf_linux.go](../bpf_linux.go)).
It is regenerated when the prefix changes. Its maps:

| Map | Key | Value |
|---|---|---|
| `map6` (hash) | IPv6 host | IPv4 address, last use (ns since boot) |
| `map4` (hash) | IPv4 internal or static address | IPv6 host, last use |
| `stats` (array) | 0 or 1 | packets translated IPv6->IPv4, IPv4->IPv6 |

`map4` also holds the static addresses, so a packet from the inside to one of them is
left to the translator, which drops it as a hairpin.

**If the program cannot be loaded** (a kernel without BPF, no `CAP_BPF`/`CAP_SYS_ADMIN`,
a big-endian CPU, a prefix that is not /96), the router logs `nat64: no eBPF fast path,
translating every packet in user space` once, with the reason. It then translates
everything in the process. It still works, only more slowly. `show nat64 statistics`
shows `Kernel fast path: none: REASON`.

**Equivalence.** Both paths must produce the same bytes. The tests in
[nat64_bpf_linux_test.go](../nat64_bpf_linux_test.go) load the real program,
run thousands of random and mutated packets through it with `BPF_PROG_TEST_RUN` and
through the translator, and require each one to be either untouched (left for the
translator) or identical to the translator's output, apart from the IPv4
identification, which the program draws at random. They need root:

```sh
docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 go test -count=1 -run 'BPF|NAT64' .
```

**Path MTU.** IPv4 routes into the device have MTU 1472, so a translated packet, 20
bytes larger and 8 more with a fragment header, still fits the device's 1500. The kernel
sends *fragmentation needed* for larger IPv4 packets with DF set, and fragments the
others. The translator turns the IPv6 side's *packet too big* into *fragmentation
needed* and back. It sets DF on IPv4 packets larger than 1260 bytes that were not
fragments (RFC 7915). A large `ping` is a poor test of this: the host learns the
smaller MTU, then fragments its echo requests, and fragmented ICMP is not translated.
Check `ip -6 route get` on the host for the learned MTU, or use TCP.

**Firewall.** In table `inet bgprouter` the forward chain accepts IPv6 from the `nat64
enable` interfaces into the device, IPv4 to the static addresses into the device, and
everything out of it. It drops any other new connection into the device, so the internal
range cannot be reached from outside even by a neighbor that routes it to the router.
These rules come after your `rule forward` lines, so a rule can still block NAT64
traffic. In a VRF they match `meta sdifname`, because past routing the input interface is
the VRF device.

## Troubleshooting

| Symptom | Check |
|---|---|
| `show nat64 statistics` says *not translating* | A piece is missing: the prefix, `nat64 enable` on an interface of that VRF, the access list, the pool, or `nat64 enable` on the interface an `interface IF overload` statement names. |
| `ping 64:ff9b::...` gets nothing, *User space* counters stay at 0 | The packets do not reach the device: check `ip -6 route show table all dev nat64` (in a VRF, `nat64-NAME`), and that the host routes the prefix to the router. |
| *access list* drops grow | The host's address is not permitted by the list, or is denied before a permit. |
| *no binding* drops grow | IPv4 packets arrive for internal addresses nobody holds: bindings that expired after 2 hours idle, or a router that was restarted. The host's next packet creates a new binding. |
| *range exhausted* drops | More than 65,533 IPv6 hosts in one VRF were active in the last 2 hours. |
| Private IPv4 destinations unreachable, others work | The well-known prefix `64:ff9b::/96` cannot reach them (RFC 6052). Use a network-specific prefix. |
| Small packets work, large transfers stall | Path MTU discovery is blocked somewhere: an IPv6 host or firewall that drops *packet too big*, or an IPv4 path that drops *fragmentation needed*. The router translates both. |
| `Kernel fast path: none: ...` | The reason says why. Everything still works, only slower. In a container, the eBPF program needs `--privileged` or `CAP_BPF`/`CAP_SYS_ADMIN`; the TUN device needs `/dev/net/tun`. |
| `nat64 vrf "X": open /dev/net/tun: ...` at reload | The kernel has no TUN driver, or the container lacks the device. When the device is missing, the router first loads the `tun` module (`modprobe tun`) and creates `/dev/net/tun` if needed; the VM image also loads it at boot. If it is still missing, NAT64 cannot run and the configuration is rejected. |
| The kernel counters stay at 0 while user space counts | All traffic is in the slow path: a prefix that is not /96, or only new hosts, SYNs, ICMP errors or fragments. `tc filter show dev nat64 egress` should list a `bpf` filter named `nat64` with `direct-action`. |
| An IPv4 host cannot reach a static mapping | Its address must be routed to the router, or be in the subnet of a `nat64 enable` interface (the router answers ARP for it then). Under the well-known prefix the IPv4 host's own address must be a global one. |
