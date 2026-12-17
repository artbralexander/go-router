# MPLS forwarding backends and the eBPF fast path

The kernel's MPLS code (`mpls_router`) forwards labelled packets by default. bgprouter can
also put an eBPF program in front of it, on XDP or on tc ingress, that forwards the common
cases itself and hands everything else to the kernel unchanged. This is **experimental**
and **off by default**. The measured results are in [mpls-ebpf-bench.md](mpls-ebpf-bench.md).
In short, only **native XDP** forwards faster than the kernel (about 1.7 times for a swap
in our VM). The tc and generic XDP programs are *slower* than the kernel's own MPLS
forwarding: use them to test, not to accelerate.

| Backend | What forwards labelled packets |
|---|---|
| `linux` (default) | The kernel, as without this feature. |
| `ebpf-tc` | A tc ingress program (clsact, `bgpr_mpls`) swaps labels and pushes up to three. It cannot pop labels, so PHP and VPN labels go to the kernel. |
| `ebpf-xdp` | An XDP program does swap, push, PHP and VPN pop. It attaches in native mode when the driver supports it and in generic mode otherwise (`mpls forwarding xdp-mode`). |
| `hybrid` | Native XDP where the driver supports it, tc everywhere else. Generic XDP is never used. |
| `vpp` | VPP's MPLS FIB, for labelled packets arriving on `dataplane vpp` ports ([vpp.md](vpp.md#mpls)). Required on those ports; other interfaces stay with the kernel. There is no fallback to the kernel. |

On **veth** devices, `auto` and `hybrid` do not use native XDP (they take generic XDP and
tc). A veth peer can hand over packets whose checksum is still to be computed by offload.
Native XDP drops that state on a redirect, so forwarded TCP would arrive corrupt.
`xdp-mode native` forces it anyway and logs a warning; then turn off tx checksumming on
the peers (`ethtool -K PEER tx off`). Physical NICs do not have this problem.

In every mode the kernel remains the fallback: the program forwards only what it is
sure it forwards the way the kernel would, and returns everything else untouched.

## Configuration

```
mpls forwarding backend hybrid             ! linux | ebpf-tc | ebpf-xdp | hybrid | vpp; default linux
mpls forwarding xdp-mode native            ! for ebpf-xdp: auto (default) | native | generic
mpls forwarding entries 65536              ! fast path table size, 1024-1048576; default 16384
!
interface eth3
 mpls ip
 mpls forwarding backend linux             ! this interface stays with the kernel
```

- The backend applies to every `mpls ip` interface, the one receiving the packet. Set it
  per interface to override the global setting, for example to keep one link on the
  kernel.
- Changing the backend, the XDP mode or the table size **restarts nothing**. The
  `mpls-forwarding` unit attaches or detaches programs and refills the maps; LDP, BGP
  and the IGPs keep their sessions (`lab/mpls/test.sh` checks this).
- JSON: `mpls.forwarding_backend`, `mpls.forwarding_xdp_mode`, `mpls.forwarding_entries`
  and `mpls.interface_backends` (a list of `{"name", "backend"}`).

## What the fast path does

It reads the same label table as the kernel. LDP and the VRF code program labels through
one object, `mplsFwd` ([mpls_fwd.go](../mpls_fwd.go)), which writes the kernel route first
and then the map entry. On removal it deletes the map entry first. So the fast path never
holds a label the kernel does not have. Labels, LDP and BGP do not know which backend
runs.

For a labelled frame on an accelerated interface, the program:

1. Reads the top label. It does not look past the Ethernet header and the label stack:
   it never needs the payload, except for the ECMP hash and the IP header it rewrites on a
   pop.
2. Looks the label up in `bgpr_mpls_lfib`, a hash map.
3. Checks everything it needs before changing a byte. If any check fails, it hands the
   frame to the kernel unchanged (XDP_PASS, or TC_ACT_UNSPEC) and counts why.
4. Picks a path by hash: up to 8 ECMP paths, hashed over up to 4 labels and the IP
   addresses and protocol.
5. Resolves the next hop with `bpf_fib_lookup` (route and neighbour), checks the MTU,
   rewrites the labels, TTL and Ethernet header, and redirects the frame to the outgoing
   interface.

| Operation | XDP | tc |
|---|---|---|
| Swap (1 label out, any stack depth below) | yes | yes |
| Swap and push (2 or 3 labels out) | yes | yes (`bpf_skb_change_head`) |
| Pop with labels below (PHP on a stack) | yes | to the kernel |
| Pop of the last label (PHP to IPv4/IPv6) | yes | to the kernel |
| VPN label: pop and route in the VRF | yes, unless a firewall is configured | to the kernel |

### TTL

The TTL is decremented as the kernel does it, including `net.mpls.ip_ttl_propagate`
(`mpls ip propagate-ttl`). When it pops the last label, it copies the label TTL minus one
into the IPv4 TTL or IPv6 hop limit, or decrements the IP TTL when propagation is off.
The IPv4 checksum is updated incrementally, with the same arithmetic the kernel uses.

A frame whose label TTL is 1 or 0 goes to the kernel, which drops it. bgprouter's
packet socket then sends the ICMP time exceeded reply ([mpls.md](mpls.md#traceroute)),
so traceroute works the same with every backend.

### Traffic class

**This is the one deliberate difference from the kernel.** On a swap, Linux writes the new
labels with traffic class 0. The fast path keeps the incoming label's traffic class
(RFC 3270 uniform model), which is what other routers do. Every other bit of the frame
leaves the fast path exactly as it would leave the kernel; the equivalence test checks
this.

### What is always handed to the kernel

| Counter | Why |
|---|---|
| `punt_reserved_label` | Labels 0 to 15: explicit null, Router Alert, entropy and others. |
| `punt_ttl_expiring` | TTL 1 or 0. The kernel drops it and bgprouter replies. |
| `punt_no_entry` | The label is not in the fast path: unknown, or not eligible (see `show mpls forwarding statistics`). |
| `punt_malformed` | Truncated stack, or a payload after the last label that is neither IPv4 nor IPv6 when it is needed. |
| `punt_no_neighbor` | `bpf_fib_lookup` found no neighbour entry. The kernel resolves it, and later packets take the fast path. |
| `punt_fib_mismatch` | The FIB has a different route to the next hop, or another interface than the label table says. |
| `punt_mtu` | The frame would be larger than the outgoing MTU. The kernel drops it, or fragments it if it can. |
| `punt_egress_unavailable` | The outgoing interface is down, not Ethernet, a VRF device, or cannot take a native XDP redirect. |
| `punt_unsupported` | An entry the program cannot execute (should not happen). |
| `punt_tc_cannot_pop` | tc ingress cannot shrink a packet (`bpf_skb_adjust_room` takes IP packets only), so pops go to the kernel. |
| `punt_gso` | tc: GSO/GRO super-packets. |
| `punt_vlan` | VLAN-tagged frames. |
| `punt_multicast` | Multicast MPLS (ethertype 0x8848). |
| `punt_head_adjust_failed` | No room to push labels. |
| `errors` | A frame was dropped after it had been changed: a bounds check the verifier requires failed. It should stay 0. |

Labels that never go into the map (see `show mpls acceleration errors`):

- more than 3 outgoing labels or more than 8 paths;
- IPv6 next hops (LDP here is IPv4);
- outgoing label 3 on a swap, or above 2^20;
- VPN labels when a firewall is configured: in the kernel, VPN traffic passes the VRF
  device, so nftables sees it in the VRF. The fast path would bypass that, so it leaves
  those labels to the kernel. Transit labels do not pass netfilter in the kernel either,
  so accelerating them bypasses nothing;
- labels beyond `mpls forwarding entries`.

### XDP and tc next to other programs

- XDP bypasses tc ingress filters, qdiscs on the incoming device and AF_PACKET taps
  (tcpdump on the incoming and outgoing interface does not see redirected frames). A
  tc program runs after tc filters (priority 0xC000), so other tc classifiers decide
  first.
- Firewall acceleration (`firewall acceleration xdp`) and the MPLS fast path cannot share
  an XDP hook. `hybrid` then uses tc on that interface; `ebpf-xdp` leaves it to the kernel
  and says so in `show mpls acceleration errors`.
- A foreign XDP program on an interface is never replaced.
- Native XDP redirect needs the outgoing driver to support `ndo_xdp_xmit`. bgprouter asks
  the kernel (netdev netlink `xdp-features`, Linux 6.3 and later) and otherwise assumes it
  only for its own native-XDP interfaces that are not veth. Without it, frames go to the
  kernel (`punt_egress_unavailable`). veth needs GRO or an XDP program on its peer.

## Lifecycle and failure handling

- The runtime ([mpls_bpf_linux.go](../mpls_bpf_linux.go)) checks interfaces every 250 ms:
  it attaches to interfaces that appear, retries failed attachments every 5 seconds, and
  updates the egress table (`bgpr_mpls_egr`) when a device goes down, loses carrier or
  changes index. The program punts to an egress device that is not in the table.
- The maps are created once, so a routing update is a map write and the program is never
  regenerated for it. Programs are generated per hook and TTL mode, verified when loaded
  (XDP about 1300 instructions, tc about 830), and cached.
- When the backend becomes `linux`, or MPLS is removed, every program is detached and the
  maps are closed. If the daemon dies without detaching, the next start removes every XDP
  program named `bgpr_mpls` and every tc filter of that name before it does anything else.
  Until then the stale program keeps forwarding with the last table. It can never forward
  a label the kernel did not have when the process died.
- The fast path needs the kernel's MPLS forwarding as its fallback. Without
  `CONFIG_MPLS_ROUTING` it does not start, and `show mpls forwarding backend` says why.

## Known limitations

- Only native XDP is faster than the kernel; tc and generic XDP are slower
  ([mpls-ebpf-bench.md](mpls-ebpf-bench.md)).
- tc cannot pop labels; PHP and VPN egress stay in the kernel under `ebpf-tc`.
- IPv4 next hops only; at most 8 ECMP paths and 3 outgoing labels per entry.
- The traffic class is kept on a swap, where Linux clears it.
- No VLAN-tagged, multicast MPLS or GSO frames; no XDP multi-buffer (jumbo frames
  larger than a page go to the kernel or are refused by the driver for XDP).
- ECMP picks a path with its own hash, not the kernel's, so a flow may take a different
  (equally valid) path than under the kernel.
- Expiring TTLs, ICMP errors, fragmentation and everything unusual stay with the kernel.
- Tested on veth only: no physical NIC was available.

## Commands

```
show mpls forwarding backend        configured and active backend per interface
show mpls forwarding-table          the label table (the same for every backend)
show mpls forwarding statistics     per label: in the fast path or not, packets, bytes, punts
show mpls acceleration              programs, counters, map memory, egress devices
show mpls acceleration errors       why labels or interfaces are not accelerated
```

`GET /api/mpls/forwarding` returns the same data as JSON (`?labels=1` adds the per-label
statistics).

## Testing

| Test | What it checks | Where |
|---|---|---|
| `TestMPLSBPF*` | The program in the eBPF interpreter: swap, push, pop, VPN, ECMP, 18 punt cases unchanged, 3000 random entries and frames against a reference model of the kernel's code, 15000 random frames per hook. | `go test` |
| `TestMPLSFwd*`, `TestMPLSForwarding*`, `TestIOSMPLSForwarding*` | Ordering of kernel and map writes, failures, backend switches, the plan, grammar and rendering, show commands. | `go test` |
| `TestMPLSKernel*` | The kernel's verifier accepts every variant; real XDP and tc forwarding on veth. | root: `docker run --privileged golang:1.24-alpine` |
| `TestMPLSDataplane*` | Byte-for-byte equivalence with the kernel's MPLS forwarding for 28 cases (swap, push, PHP, VPN v4/v6, TTL 0/1/2, MTU edges, malformed, explicit null, Router Alert, no neighbour), both TTL modes, every backend; 2000 updates under traffic and a withdrawal; link down, crash cleanup. | VM: `bash lab/mpls/run.sh --equiv` (with the benchmark: `--bench`) |
| `lab/mpls/test.sh` with `run.sh --backend B` (also `ebpf-xdp-native`) | The FRR interop lab with each backend: counters show the fast path forwards swaps, PHP and VPN pops; backend switches on the running router reset no session. | `bash lab/mpls/run.sh --backend ebpf-xdp` |
| `TestMPLSBench` | The benchmark in [mpls-ebpf-bench.md](mpls-ebpf-bench.md). | `MPLS_BENCH=1`, see that page |
