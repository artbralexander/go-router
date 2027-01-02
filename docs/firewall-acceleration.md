# Firewall acceleration

The firewall is an nftables ruleset ([home-router.md](home-router.md#firewall-and-nat)).
Two optional backends make parts of it cheaper without changing what it decides:

- **Flowtable:** an nftables flowtable forwards established TCP and UDP connections
  between member interfaces from the ingress hook. Packets skip routing, conntrack lookup,
  NAT and the filter chains. This includes connections that are SNAT, DNAT or PAT
  translated. If the NICs support it, the work can move to hardware.
- **XDP:** the inbound extended access lists of an interface are compiled into an eBPF
  program in the driver's XDP hook. A packet the list denies is dropped before the kernel
  allocates a socket buffer for it.

nftables stays the authority. Every packet that one of the backends does not drop still
goes through the full ruleset: zones, rules, conntrack, NAT and the access lists
themselves. Both backends are off by default, and nothing turns them on implicitly. A
backend runs only on an interface that has its `firewall acceleration` line *and* when the
matching global `acceleration` switch is set under `firewall`. Access lists, zones, NAT,
the web UI's setup page and the VM image's default configuration all leave acceleration
off. `TestAccelOffByDefault` checks this.

- [Configuration](#configuration)
- [Extended access lists](#extended-access-lists)
- [What is accelerated, and what is not](#what-is-accelerated-and-what-is-not)
- [How it works](#how-it-works)
- [Security properties](#security-properties)
- [Watching it work](#watching-it-work)
- [Troubleshooting](#troubleshooting)
- [Tests](#tests)
- [Choosing a backend](#choosing-a-backend)
- [Measured performance](#measured-performance)

## Configuration

```
ip access-list extended WAN-IN
 permit tcp any host 10.1.0.2 eq 80
 permit udp any any eq 53
 permit icmp any any echo
 deny   tcp any any range 8000 8010 log
!
ipv6 access-list WAN6-IN
 permit tcp any 2001:db8:1::/64 eq 443
 permit icmp any any
!
interface eth0
 ip access-group WAN-IN in
 ipv6 traffic-filter WAN6-IN in
 firewall acceleration flowtable
 firewall acceleration xdp            ! or: xdp native | xdp generic
interface lan0
 firewall acceleration flowtable
!
firewall
 acceleration flowtable [hardware-offload]
 acceleration xdp
```

Each backend needs both the global line under `firewall` and the interface line. The
global line is the switch for the whole router; the interface lines say where the
backend runs.

| Command | Mode | What it does |
|---|---|---|
| `acceleration flowtable` | firewall | Creates the flowtable and offloads established TCP and UDP connections between member interfaces. |
| `acceleration flowtable hardware-offload` | firewall | Also asks the NICs to forward offloaded connections. If they refuse, the router falls back to the software flowtable and says so in `show firewall acceleration`. |
| `acceleration xdp` | firewall | Compiles the inbound access lists of each interface with `firewall acceleration xdp` into XDP. |
| `firewall acceleration flowtable` | interface | Makes the interface a member of the flowtable. A connection is offloaded only when both its interfaces are members. |
| `firewall acceleration xdp` | interface | Attaches the XDP program in the driver (native mode), or in the kernel's generic hook if the driver has no XDP support. |
| `firewall acceleration xdp native` | interface | Native mode only. If the driver refuses, the interface is left to nftables and the error is reported. |
| `firewall acceleration xdp generic` | interface | Generic mode only (`xdpgeneric`). This works on every device, but it runs after the socket buffer is allocated, so it saves less. |
| `ip access-group NAME in\|out` | interface | Applies an IPv4 access list to the interface's traffic, as on IOS. |
| `ipv6 traffic-filter NAME in\|out` | interface | The same for IPv6. |

A `no` form removes each line. With no acceleration configured, the ruleset is byte for
byte the one the router loaded before acceleration existed; `TestAccelFallsBackToNftables`
checks this.

In JSON, these settings are the keys `extended_access_lists`, `access_groups`,
`acceleration` (`flowtable`, `hardware_offload`, `xdp`) and `acceleration_interfaces`
(`name`, `flowtable`, `xdp`: `auto`, `native` or `generic`) of the `firewall` section.
The Setup page of the web UI has a checkbox that turns the flowtable on for the LAN and
WAN interfaces. It leaves the acceleration settings of other interfaces as they are.

## Extended access lists

Extended access lists work as on Cisco IOS: entries are evaluated in order, the first
match decides, and an implicit `deny` ends every list. They are stateless. Each packet is
checked on its own, so a list on the WAN that permits nothing inbound also drops the
replies to connections opened from the LAN, as on IOS. Permit the replies explicitly,
for example with `permit tcp any any established` and `permit udp any eq 53 any`.

```
ip access-list extended NAME
 [SEQ] permit|deny PROTOCOL SOURCE [PORT] DESTINATION [PORT] [ICMP-TYPE [CODE]] [established] [log]
access-list <100-199>|<2000-2699> permit|deny ...      ! numbered form
ipv6 access-list NAME
 permit|deny PROTOCOL SOURCE [PORT] DESTINATION [PORT] [...]
```

- **PROTOCOL:** `ip` (`ipv6` in IPv6 lists), `tcp`, `udp`, `icmp`, `gre`, `esp`, `ahp`,
  `ospf`, `pim`, `igmp` (IPv4 only), or a number from 0 to 255. In an IPv6 list, `icmp`
  means ICMPv6.
- **SOURCE, DESTINATION:** `any`, `host A.B.C.D`, or an address with wildcard bits
  (`10.0.0.0 0.0.0.255`). The wildcard must be contiguous. IPv6 uses `any`,
  `host X:X::X` or `X:X::X/M`.
- **PORT** (TCP and UDP only): `eq N`, `neq N`, `lt N`, `gt N` or `range LOW HIGH`, after
  the source, the destination or both.
- **ICMP-TYPE:** a number or a name.
  - IPv4 names: `echo-reply`, `unreachable`, `source-quench`, `redirect`, `echo`,
    `router-advertisement`, `router-solicitation`, `time-exceeded`, `parameter-problem`, `timestamp-request`,
    `timestamp-reply`.
  - IPv6 names: `unreachable`, `packet-too-big`, `time-exceeded`, `parameter-problem`,
    `echo-request`, `echo-reply`, `router-solicitation`, `router-advertisement`,
    `nd-ns`, `nd-na`.
- **`established`:** TCP segments with ACK or RST set.
- **`log`:** writes each match to the kernel log with the prefix `acl NAME permit: ` or
  `acl NAME deny: `.

Placement in the kernel:

- **Inbound lists** run in the `prerouting` hook at priority `raw`. This is after
  fragment reassembly and before conntrack, so a denied packet creates no connection
  state.
- **Outbound lists** run in `postrouting` after source NAT. As on IOS, they do not filter
  packets the router itself sends.
- **IPv6 lists** permit neighbor solicitations and advertisements before their implicit
  deny, as IOS does. Without that, the interface would lose neighbor discovery.

Edge cases:

- **Missing or empty list:** an `access-group` that names a list that does not exist, or
  has no entries, permits everything. IOS does the same. `show firewall acceleration`
  marks such interfaces `MISSING`.
- **Order:** the lists apply before the firewall's own rules. A packet must pass both.
- **NAT64:** an IPv6 list used by `nat64 v6v4 list` may match addresses only.

## What is accelerated, and what is not

The router decides per interface and per entry, and it reports every exclusion with its
reason (`show firewall acceleration interfaces`).

### Flowtable

The flowtable offloads a TCP or UDP connection after conntrack has seen traffic in both
directions (`ct state established`). Both its input and output interfaces must be
members. Everything else stays on the normal path. That includes the first packets of
every connection, ICMP, other protocols, fragments, the router's own traffic and anything
the ruleset drops.

An interface is excluded from the flowtable, with the reason, when:

| Reason | Why |
|---|---|
| It is in a VRF | Routed packets carry the VRF device as their interface, and a flowtable cannot hold a VRF device. VRF traffic is never offloaded. The other backends work in VRFs. |
| It has an outbound access list (`ip access-group ... out`, `ipv6 traffic-filter ... out`) | Outbound lists run in `postrouting`, after source NAT and after the forward hook where connections are offloaded. After a change flushes the flowtable, the next packet of a connection would be offloaded first and denied by the new list only afterwards, and its later packets would skip the list. Use inbound lists on members. |
| One of its access lists has a `log` entry | Offloaded packets would not be logged. |
| One of its access lists has an `established` entry | Offloaded packets would not have their TCP flags checked. |
| It has a `service-policy` that classifies, polices or marks | The rules of a service policy run in `prerouting` and `postrouting`, which offloaded packets skip: they would be forwarded without the class's queue, `police` or `set`. A policy that needs none of this does not exclude the interface: see [Next to a flowtable](qos.md#next-to-a-flowtable). |
| It has `ip nbar protocol-discovery`, or a service-policy with `match protocol APPLICATION` | Offloaded packets would not be counted or classified ([nbar.md](nbar.md)). Policy routing by application does not exclude an interface: a connection is then offloaded once its application is known. |
| It has `utd enable`, or `utd` has `all-interfaces` | The [intrusion detection](intrusion-detection.md) engine must see every packet of a connection. |
| The device does not exist | A flowtable can only name existing devices. The router adds the interface as soon as it appears. |

Some connections stay on the normal path although both their interfaces are members, because
a feature decides about every packet of theirs. `show firewall acceleration` lists them under
`Not offloaded between members of the flowtable`:

| Connections | Why |
|---|---|
| That leave through an interface with `ip policy route-map` (IPv4) or `ipv6 policy route-map` (IPv6) | Their replies arrive on that interface and must meet the policy. |
| That come in on such an interface, when the route-map has `match length` or an access list that matches DSCP, flags or something else that differs between packets | The policy decides for each packet. Without such a match an offloaded connection keeps the way that the policy chose, until the policy, a next hop or a route changes. |
| From the source to the destination zone of a zone-pair whose policy has `police`, `log` with `inspect` or `pass`, or a class with such an access list | The policy must see every packet. |
| From `ip nat inside` to `ip nat outside`, translated, with [endpoint-independent mapping](cgnat.md#endpoint-independent-mapping) | Their packets keep the mapping alive. |

What offloaded packets are missing in:

- the hit counters of access lists, zone policies and forward rules: they count a connection's
  packets until it is offloaded. The packets of a connection are complete in
  `show conntrack` and in flow exports, because the flowtable counts for them;
- the packet counter of the class in `show policy-map interface`, where a service policy
  allows the flowtable ([qos.md](qos.md#next-to-a-flowtable)).

NAT counters count connections, not packets, and are not affected. sFlow samples packets as
they arrive, before the flowtable. The reverse path check (`ip verify unicast`) of a running
connection still follows the routes: when a route changes, the connection leaves the flowtable.

Why the remaining access-list entries are safe to offload:

- An entry matches on addresses, protocol, ports and ICMP type. These are the same for
  every packet of a TCP or UDP connection.
- Inbound lists run in the `raw` hook, before the forward hook that offloads. A packet
  that reaches `flow add` has passed the inbound list of its interface, under the policy
  in force at that moment.
- A connection is offloaded only after packets in both directions have passed the lists
  on their way, and only by a packet of the original direction that has just passed the
  current policy (see [Policy changes](#policy-changes)). Where the reply's input
  interface has an inbound list, the reply tuple is checked against that list too before
  `flow add`.
- Without `log` and `established`, the later packets of that connection would get the
  same verdict. The flowtable skips checks whose answer is already known.

### XDP

The XDP program enforces an interface's **inbound** lists only. Outbound lists are
enforced by nftables.

The program has two verdicts:

A port with [MACsec](macsec.md) is left to nftables: XDP would see encrypted frames.

- `XDP_DROP` when the list denies the packet, including by the implicit deny.
- `XDP_PASS` in every other case. A passed packet continues into the normal stack,
  where nftables, conntrack and the same list in the `raw` chain see it.

A permit in XDP is never a decision. It only means "not dropped early".

The program leaves a packet to nftables (it passes it, and counts why) when it cannot be
sure:

| Left to nftables | Why |
|---|---|
| IPv4 and IPv6 fragments | Only the first fragment has ports, and nftables reassembles before its lists run. |
| IPv6 with an extension header (hop-by-hop, routing, fragment, destination options, AH, ESP, mobility, HIP, shim6, experimental, no next header) | The program does not walk extension header chains. nftables does. |
| VLAN and QinQ tagged frames | Tagged packets belong to the VLAN device, whose policy the program does not know. |
| Malformed or truncated headers | IP header shorter than its minimum, bad IHL, total length beyond the frame, or a TCP, UDP or ICMP header that does not fit. |
| UDP from port 67 to port 68 (IPv4) | The DHCP client receives these on a raw socket, which sees them before nftables. |
| An entry with `log`, if it denies | The drop must be logged, and XDP cannot write to the kernel log. |
| An entry with `established` | TCP flags in combination with a first match are left to nftables. |
| An entry with an object group | Its members change without a reload ([address lists from URLs](firewall.md#address-lists-from-urls), DNS names); nftables looks them up in a set. |
| A family with no inbound list | Nothing for XDP to enforce. |
| Lists longer than 16384 entries per family | The interface is left to nftables. |

XDP is not used on an interface when:

- It is not an Ethernet device.
- It is a bridge, bond, team or VRF device.
- It is a port of a bridge or bond.
- It has an upper device other than a VRF, such as a VLAN or macvlan on top of it.
  Packets for the upper device pass through the same hook, but they are bound by that
  device's policy.

The router re-checks this every few seconds. It detaches the program when, for example,
a VLAN is added on the interface, and attaches it again when the VLAN goes.

## How it works

### One policy, three targets

`buildFWPolicy` ([acl.go](../acl.go)) turns the configured lists and `access-group`
lines into one intermediate form. Each list becomes an `aclProg`, an ordered list of
`aclRule` with the implicit deny made explicit, bound to its interfaces. Every target is
generated from that form:

- **nftables:** one chain per list (`acl0`, `acl1`, ...), jumped to per interface and
  family from the `raw` prerouting chain and the postrouting chain. `log` entries become
  `log prefix "acl NAME deny: "`. This target alone decides.
- **nftables with flowtable:** the same ruleset plus a `flowtable ft` and a base chain
  `ft_offload` on the forward hook at priority `filter + 10`, after the filter chain. It
  sees only packets the forward chain accepted, matches only member-to-member TCP and UDP
  in the original direction, and runs `flow add @ft` (through a per-interface `ftchk_IF`
  chain that checks the reply tuple, `ct reply ip saddr` and so on, against the inbound
  list of the reply's interface).
- **XDP:** `buildXDPTables` and `xdpACLProgram` ([xdp_acl.go](../xdp_acl.go)) compile the
  inbound lists of each interface into maps and an eBPF program.

The eligibility analysis (`planAccel` and `ftIneligible` in [fwaccel.go](../fwaccel.go),
and `XDPDefer` per rule) runs on the intermediate form. Unit tests check that every
target agrees with the reference evaluator `aclProg.eval` on random lists and packets.

### The XDP classifier

A list of N entries is not evaluated entry by entry. The program uses bit-vector packet
classification, which costs the same for 10 entries and for 10000:

1. **Prefix dimensions.** For each family, two longest-prefix-match tries (source and
   destination) map an address to a bitmap of the entries it satisfies. The tries are
   one `BPF_MAP_TYPE_LPM_TRIE` keyed by dimension and address.
2. **Other dimensions.** The protocol, the source and destination ports, and the ICMP
   type and code are split into intervals. An array maps each value to its interval, and
   a second array maps each interval to a bitmap. The largest interval is stored as
   interval 0, so most of the array stays zero.
3. **First match.** The program ANDs the bitmaps 64 bits at a time and takes the lowest
   set bit. That is the first matching entry. Two more bitmaps say whether that entry
   permits and whether it is left to nftables. The implicit deny is the last entry, so
   the AND is never empty.
4. **Counters.** It counts the match in a per-CPU array (packets and bytes per entry),
   plus counters for every verdict and every reason to leave a packet to nftables.

The program is generated by the hand-written assembler ([bpf_asm.go](../bpf_asm.go))
that NAT64 also uses. No Clang, LLVM or libbpf is involved. Before loading, `validate`
([bpf_disasm.go](../bpf_disasm.go)) rejects anything the router's own generator should
never produce:

- registers out of range, or writes to `r10`
- unknown opcodes
- jumps out of the program or into the middle of an `ld_imm64`
- unreachable code
- a final instruction that is not `exit` or `ja`

The kernel verifier then checks the program again. Its log is kept with the error, and
`show firewall acceleration programs detail` prints the disassembly.

`TestXDPClassifierMatchesReference` runs the generated program in a Go interpreter of
eBPF against random lists and packets. `TestXDPKernelVerdicts` runs it in the kernel with
`BPF_PROG_TEST_RUN`. Both compare it with the reference evaluator.

### Attachment and replacement

Programs are attached with rtnetlink (`IFLA_XDP`). Native mode is tried first unless
`generic` is configured.

- **Replacing a program:** a new program replaces the old one in a single netlink
  request. There is no moment when the interface runs no program, or runs one half built.
  The exception is a change between native and generic mode: the kernel holds only one,
  so the old program is detached first. During that moment nftables alone enforces the
  list.
- **Incremental changes:** an interface whose list, mode and ifindex did not change keeps
  its program and counters.
- **Foreign programs:** the router owns only programs named `bgpr_acl`. If another
  program is attached to the interface, the router leaves it in place and reports the
  interface.
- **After a crash:** at its first load, the router removes `bgpr_acl` programs it no
  longer configures.

The flowtable is part of the `inet bgprouter` table. It is loaded and replaced
atomically with the rest of the ruleset by `nft -f`.

### Capability detection and fallback

The loader asks the kernel for what it supports, and falls back in this order:

1. **Flowtable with hardware offload.**
2. **Software flowtable.** Used when the devices refuse hardware offload.
3. **Flowtable without counters.**
4. **No flowtable.** Used when the kernel has no `nf_flow_table`.

Each refusal is recorded with the kernel's message. The ruleset that is finally loaded
always has every list and rule.

XDP failures are handled per interface:

- the verifier rejects the program
- the driver has no native XDP
- the device is not suitable
- the kernel has no LPM trie

In each case the interface is left to nftables, and the error is recorded.
Acceleration failures never stop the control plane. Routing, BGP and the rest of the
router keep running, and the configuration is accepted.

## Security properties

- **nftables stays authoritative.** Neither backend accepts a packet that nftables would
  drop. XDP can only drop packets earlier, and only those its list denies. The flowtable
  handles only connections whose packets already passed the full ruleset in both
  directions, and whose later packets would get the same verdict.
- **No fail open.** XDP failures and their fallbacks are handled as follows:

  | Situation | What happens |
  |---|---|
  | The new program cannot be built or attached | The old one is detached. A stale list is never enforced, and nftables still has the new list. |
  | The router stops or crashes | Programs and the ruleset stay in the kernel, so the policy stays in force. The next start takes the programs over, or removes them. |
  | The router cannot accelerate something | It does not; nftables handles it. |

- **Revocation.** Access lists are stateless, so a change applies to every packet,
  including those of established connections.
  - Every firewall change replaces the `inet bgprouter` table, and with it the flowtable.
    That removes all offloaded connections, so their next packets go through the new
    ruleset.
  - XDP programs and maps are replaced in the same change.
  - The labs check that a running connection stops when its permit is removed, with each
    backend.

  The firewall's `rule` lines and the zone firewall are stateful, but only replies skip
  them (see below), so a change applies to the next packet of a running connection too.

### Policy changes

The input and forward chains begin with

```
ct state established ct direction reply accept
ct state related accept
ct status expected accept
```

and not with `ct state established,related accept`. A packet in the original direction
of an established connection goes through the rules, the zone firewall and the default
policy again. Together with the offload chain after the filter chain, that gives:

- A policy change that drops a running connection drops its next packet, offloaded or
  not: the reload empties the flowtable, the next packet takes the normal path, the new
  policy drops it, and a dropped packet never reaches `ft_offload`.
- A connection is offloaded again only by a packet that the new policy accepts.
- When an [address list](firewall.md#address-lists-from-urls) in use changes while the
  flowtable is on, the router loads the ruleset again for the same reason.
- A reply never offloads a connection, so a policy that now denies the original
  direction cannot be bypassed by traffic in the other one.

Before this design, the forward chain started with `flow add` and `ct state
established,related accept`; an established connection kept running after its permit was
removed, until it ended. `TestFlowtableCannotBypassNewPolicy`
([fw_offload_test.go](../fw_offload_test.go)) checks the structure of the ruleset, and
the firewall lab checks that a running TCP connection stops when its permit is removed.
- **Bypass attempts.** Fragments, IPv6 extension headers, tagged frames, truncated
  headers and spoofed sources are either decided as nftables would decide them, or left
  to nftables. The lab sends each kind and checks that nftables still decides.
- **NAT and NAT64.**
  - XDP runs before NAT, so lists see the addresses on the wire, as nftables' `raw`
    chain does.
  - NAT64 has its own tc programs. These run after XDP on the same interface.
- **VRFs.** Lists bind to the member interface, which XDP and the `raw` chain both see
  as the input interface. VRF traffic is never offloaded to the flowtable (see above).
- **Interface removal and recreation.** Every few seconds the router checks the
  interfaces it accelerates.
  - It notices a new ifindex, a missing device or a new upper device.
  - It reattaches or detaches XDP, and reloads the ruleset when flowtable members
    changed.
  - Until then, the new device's traffic is handled by nftables, which matches interface
    names.
- **What the program reads.** The program reads packet bytes only after bounds checks
  that the verifier proves. It writes nothing but its own counters.

## Watching it work

```
router# show firewall acceleration
Active backends: nftables, flowtable (software), xdp (1 interface(s))
Flowtable: enabled, hardware offload requested; devices eth0 lan0
  hardware offload refused by the devices; software flowtable in use
XDP: enabled
Kernel: bpf_lpm_trie yes, kernel 6.12.120-0-lts, nf_flow_table_module yes, xdp_program yes

Interface  Flowtable  XDP     In IPv4  In IPv6  Reason
eth0       member     native  WAN-IN   WAN6-IN
lan0       member     -       -        -        xdp: no inbound access list with entries: nothing for XDP to drop

Entries XDP leaves to nftables:
  ip WAN-IN #4 deny tcp any any range 8000 8010 log: logs every packet it denies
```

| Command | Shows |
|---|---|
| `show firewall acceleration` | Backends in use, kernel capabilities, per-interface state with reasons, entries left to nftables, the last error |
| `show firewall acceleration interfaces` | The per-interface table only |
| `show firewall acceleration statistics` | Per XDP interface: drops, passes, fallbacks to nftables by reason, packets and bytes per entry; offloaded connection totals |
| `show firewall acceleration flows` | Connections in the flowtable (software or hardware), with original and reply tuples and counters |
| `show firewall acceleration programs [detail]` | Loaded XDP programs: id, mode, size, maps and load time; `detail` adds the disassembly |
| `show firewall acceleration errors` | The last 64 errors: kernel refusals and verifier messages |
| `show firewall` | The full ruleset, including the `acl` chains and the flowtable |

`GET /api/firewall/acceleration` returns the same data as JSON (`?disasm=1` adds the
disassembly), and `GET /api/firewall/acceleration/flows` returns the offloaded
connections from conntrack.

XDP counters are kept in per-CPU maps and summed when read. They restart from zero when
the program of an interface is replaced. The flowtable counters come from conntrack
accounting; the router turns on `net.netfilter.nf_conntrack_acct` when the flowtable is
in use.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `the kernel refused the flowtable; connections take the normal path` | The kernel lacks `CONFIG_NF_FLOW_TABLE` (Docker Desktop's WSL2 kernel is one). The router runs on plain nftables. |
| `hardware offload refused by the devices` | The NICs or their drivers do not support `NETIF_F_HW_TC` flow offload. The software flowtable is in use. |
| An interface shows `excluded` with `logs packets` or `matches TCP flags` | Remove `log` or `established` from the lists on that interface, or accept that it is not offloaded. |
| `excluded ... in vrf` | Expected: VRF traffic is never offloaded. |
| XDP shows `fallback` and `xdp: ... native: ...` | The driver has no native XDP and `xdp native` was configured. Use `firewall acceleration xdp`, which falls back to generic, or `xdp generic`. |
| `another XDP program (id N, "NAME") is attached; not replacing it` | Something else owns the interface's XDP hook. The router does not replace it. Detach it with `ip link set dev IF xdp off` if it is not needed. |
| `has the upper device ...` | A VLAN, macvlan or similar sits on the interface. XDP stays off while it exists. |
| `verifier: ...` in `show firewall acceleration errors` | The kernel rejected the program. The message includes the verifier log. This is a bug: report it with `show firewall acceleration programs detail`. The interface is enforced by nftables in the meantime. |
| Log line `firewall acceleration: falling back to nftables` | Each fallback is logged at WARN with its area and interface. Nothing is open; the reason is in `show firewall acceleration errors`. |
| Replies to LAN connections are dropped on the WAN | Extended lists are stateless, as on IOS. Permit the replies (`permit tcp any any established`, `permit udp any eq 53 any`). |

## Tests

| Test | Where | What it checks |
|---|---|---|
| `go test -run 'ACL\|XDP\|BPFValidate\|Accel\|CTFlow' .` | any OS | grammar round trips, nftables output, eligibility, the XDP compiler against the reference evaluator (Go interpreter), fallbacks, incremental updates |
| `TestXDPKernel*` | `docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 go test -run XDPKernel .` | the generated program in the kernel verifier and `BPF_PROG_TEST_RUN`: verdicts, deferrals, 10 to 16382 entries |
| `bash lab/fwaccel/verify.sh` | Docker, in the private daemon | the full scenario on real veths with all three backends; no flowtable (WSL2 kernel) |
| `bash lab/fwaccel/vm.sh` | QEMU, the VM image | the same scenario on the VM image's kernel, with the flowtable |
| `bash lab/fwaccel/vm.sh --hooks`, `bash lab/fwaccel/verify.sh --hooks` | QEMU, or Docker on a kernel with `nf_flow_table` | [lab/fwaccel/hooks.sh](../lab/fwaccel/hooks.sh): each feature that works on packets one by one, measured under plain nftables and with the flowtable; the numbers must be the same |
| `bash lab/fwaccel/vm.sh --bench`, `lab/fwaccel/bench.sh` | QEMU or Docker | the benchmarks below |

The scenario in [lab/fwaccel/accel.sh](../lab/fwaccel/accel.sh) runs the same probes under
each backend:

- TCP and UDP to permitted and denied ports, ICMP, spoofed sources
- fragments, truncated headers, IPv6 extension headers
- traffic to the router itself, and outbound traffic

It checks the following:

- **Decisions.** The three result vectors must be identical, and equal to what the lists
  say.
- **Live changes.** It changes the policy while a stream runs, both unrelated changes
  and revocations.
- **Interfaces.** It adds a VLAN on the interface, and deletes and recreates it.
- **Restarts.** It kills and restarts the router, then restarts it without XDP.
- **Combinations.** It runs NAT overload and NAT64 next to XDP, and moves the interfaces
  into a VRF.

## Choosing a backend

The measurements in [firewall-acceleration-bench.md](firewall-acceleration-bench.md)
support the following. They come from veth pairs in Docker and in an emulated VM, not
from physical NICs; test on your own hardware before relying on a number.

- **The flowtable** speeds up established TCP and UDP connections once the inbound list
  is long, because offloaded packets skip the list.
  - With 10000 entries in the VM, TCP throughput rose from 0.95 to 8.5 Gbit/s, and the
    UDP round trip fell from 1.7 ms to 0.46 ms.
  - With short lists it makes little difference.
  - It does nothing for new connections, for denied traffic, or for one-way UDP floods
    (they never become established).
- **XDP** makes dropping denied traffic cheap, and the cost does not grow with the list.
  - With 10000 entries the router absorbed a denied flood about 37 times faster than
    nftables alone in Docker, and about 42 times faster in the VM.
  - It does not make permitted traffic faster: permitted packets still go through the
    nftables list, which stays the authority.
  - Use it on an interface that receives unwanted traffic, typically the WAN.
- **Native XDP on a veth or other virtual device can cost a lot of throughput.** The
  kernel's native XDP for veth handles packets one page at a time and gives up GSO and
  GRO. In the measurements, TCP through native XDP on veth dropped to a fraction of the
  nftables rate.
  - On virtual devices, use `firewall acceleration xdp generic`: it dropped as fast,
    and permitted traffic was at most about 25 % below the nftables rate.
  - On a physical NIC with driver XDP, native mode runs before the kernel allocates
    anything. These measurements say nothing about that case.
- **Both together:** XDP on the WAN interface and the flowtable between WAN and LAN do
  not conflict. XDP drops first, and the flowtable carries what nftables accepted. On an
  interface with an outbound list, logging, or `established`, the flowtable is not used
  (see above).

## Measured performance

See [the results](firewall-acceleration-bench.md), with the hardware, kernel and method
of each run.
