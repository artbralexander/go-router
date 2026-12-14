# MPLS forwarding backends: measured results

This page reports what we measured for the MPLS forwarding backends ([mpls-ebpf.md](mpls-ebpf.md))
and what we recommend from it. Every number here comes from a run of `TestMPLSBench`
([mpls_bench_linux_test.go](../mpls_bench_linux_test.go)) or of the lab tests. Nothing is
extrapolated. **No physical NIC was available.** All runs use veth pairs on virtual
machines, so they say nothing direct about native XDP on hardware drivers. They compare
the code paths with each other on the same machine.

There are three environments. **C is the reference**: the router's own VM image on
Hyper-V, with kernel MPLS and a CPU that is virtualised by the hardware, not emulated.
A has no kernel MPLS, and B emulates the CPU, so their numbers are kept as a check: B
agreed with C on which backend is faster in every case.

## Method

```
generator --g0==d0--> device under test (one backend) --d1==s1--> sink
```

- **Generator:** an XDP program run by `BPF_PROG_TEST_RUN` in live-frame mode
  (`BPF_F_TEST_XDP_LIVE_FRAMES`, batches of 64). It writes the headers, a label from a
  table (all labels evenly, or a single one) and a timestamp into each frame, and
  transmits it on g0. One long call per core, pinned with `sched_setaffinity`.
- **Device under test:** the real code. `mplsFwd` programs the label table through
  netlink (when the kernel has MPLS) and the fast path map, and the runtime attaches the
  program as in production.
- **Sink:** an XDP program on s1 (s3 for VPN) that counts, records latency in 128 ns
  buckets, and drops.
- **What one run measures:** generator, device under test and sink all run in the
  softirq of the same CPU, as veth delivers to the local CPU. So **CPU ns/pkt** is the
  cost of all three. The `drop` row (an XDP drop on d0) is the cost of the generator and
  the veth hop. Subtracting it gives an estimate of the forwarding cost.
  **prog ns** is the fast path program's own run time (`run_time_ns / run_cnt`, from
  `kernel.bpf_stats_enabled`).
- **References:** `drop` (XDP drop on d0), `redirect` (an XDP program that only redirects
  d0 to d1: the least any XDP forwarder costs), and `ip` (the kernel forwarding plain IPv4
  between the same devices: the kernel's own forwarding path, where MPLS is missing).
- **Rates** come from counter samples taken while every generator call is running. Each
  row is the median of 3 runs of 2 s. **Loss** is generated minus received frames.
- **Latency** is measured with one frame in flight (batches of 1), from the generator's
  timestamp to the sink. It is the forwarding path's latency, not a loaded queue.

## Environment A: Hyper-V VM (WSL2), no kernel MPLS

- Linux 6.6.87.2-microsoft-standard-WSL2, x86_64, Docker Desktop.
- AMD Ryzen 7 5800X, 8 cores and 16 threads, given to the VM as 16 vCPUs. Hardware
  virtualisation, so CPU-bound code runs close to native speed.
- veth pairs with GRO on the receiving side; MTU 1500; BPF JIT always on.
- The kernel has **no `CONFIG_MPLS_ROUTING`**. The `linux` backend therefore cannot be
  measured here. Labels the fast path hands over are dropped (the `php` and `vpn` rows
  under tc). The equivalence tests do not run here.
- Run: `MPLS_DATAPLANE=1 MPLS_BENCH=1 go test -run TestMPLSBench` as root in
  `docker run --privileged golang:1.24-alpine`, with iproute2 and ethtool.

### Frame size (swap of one label, 1000 labels used evenly, one core)

| Frame | XDP native | XDP generic | tc | kernel IPv4 (ref.) | XDP redirect only (ref.) | XDP drop (ref.) |
|---|---|---|---|---|---|---|
| 64 B | 1.205 Mpps | 0.754 | 0.625 | 0.487 | 1.625 | 2.314 |
| 128 B | 1.206 | 0.770 | 0.624 | 0.476 | 1.623 | 2.284 |
| 256 B | 1.204 | 0.758 | 0.621 | 0.478 | 1.625 | 2.295 |
| 512 B | 1.202 | 0.765 | 0.621 | 0.473 | 1.631 | 2.307 |
| 1024 B | 1.205 (9.9 Gbit/s) | 0.761 | 0.620 | 0.478 | 1.628 | 2.286 |
| 1500 B | 1.211 (14.5 Gbit/s) | 0.775 | 0.630 | 0.472 | 1.632 | 2.286 |

Frame size makes no difference: veth moves pages without copying, so the cost is per
packet. Estimated forwarding cost per packet (CPU ns/pkt minus the drop row, 64 B):

| Path | CPU ns/pkt | minus drop (≈ forwarding cost) | prog ns |
|---|---|---|---|
| XDP drop (reference) | 432 | 0 | 112 |
| XDP redirect only (reference) | 615 | 183 | 63 |
| **XDP native, MPLS swap** | 829 | **≈ 400** | 271 |
| XDP generic, MPLS swap | 1325 | ≈ 890 | 305 |
| tc, MPLS swap | 1606 | ≈ 1170 | 336 |
| kernel IPv4 forwarding (reference) | 2050 | ≈ 1620 | — |

The MPLS logic itself (lookup, checks, `bpf_fib_lookup`, rewrite) costs about 210 ns
more than a bare redirect (271 against 63 ns of program time). On generic XDP and tc
the program costs about the same; the rest is building and queueing a socket buffer.

### Label table size and spread (swap, 64 B, one core)

| Labels in table | Labels used | XDP native | XDP generic | tc | prog ns (native) |
|---|---|---|---|---|---|
| 100 | all | 1.204 Mpps | 0.780 | 0.635 | 272 |
| 1 000 | all | 1.198 | 0.775 | 0.631 | 273 |
| 10 000 | all | 1.171 | 0.751 | 0.618 | 289 |
| 100 000 | all | 1.017 | 0.669 | 0.576 | 409 |
| 100 000 | one | 1.190 | 0.766 | 0.626 | 274 |

A table of 100 000 labels used evenly costs about 135 ns more per packet: the hash map
lookup misses the CPU caches. With one hot label the size does not matter. (The
generator's label table is a power of two, so with 100 000 labels about 31 000 of them
are used twice as often as the rest.)

### Operations and stack depth (128 B, 1000 labels, one core)

| Operation | XDP native | XDP generic | tc |
|---|---|---|---|
| swap, 1 label | 1.206 Mpps | 0.770 | 0.624 |
| swap, 2 labels (swap the top) | 1.196 | 0.774 | 0.626 |
| swap, 3 labels | 1.200 | 0.776 | 0.636 |
| swap to 2 labels (push) | 1.186 | 0.635 | 0.532 |
| PHP, last label | 1.184 | 0.752 | handed to the kernel |
| PHP, label below | 1.185 | 0.772 | handed to the kernel |
| VPN label: pop into a VRF | 1.165 | 0.812 | handed to the kernel |

Stack depth does not matter: the program reads only the top label, plus the IP header on
a pop. A push on the socket-buffer paths needs `bpf_skb_change_head`, which costs about
15% there and almost nothing on native XDP.

### Cores (swap, 64 B, 1000 labels)

| Cores | XDP native | XDP generic | tc | kernel IPv4 (ref.) | XDP drop (ref.) |
|---|---|---|---|---|---|
| 1 | 1.193 Mpps | 0.764 | 0.622 | 0.465 | 2.280 |
| 2 | 2.366 | 1.402 | 1.163 | 0.907 | 4.480 |
| 4 | 4.549 | 2.504 (6.8% lost) | 2.174 (1.6% lost) | 1.717 | 8.704 |
| 8 | 8.351 | 2.404 (51.7% lost) | 2.443 (41.4% lost) | 2.608 (16% lost) | 15.972 |

Native XDP scales almost linearly (7.0 times on 8 cores) with no loss. The three
socket-buffer paths stop scaling at 4 to 8 cores and lose packets between the device
under test and the sink. We did not find out where; the multi-queue veth's per-queue
rings and backlog are likely, which makes this a veth result as much as a forwarding one.

### Latency (one frame in flight)

| Path | p50 | p99 |
|---|---|---|
| XDP drop at d0 (reference) | 0.6 µs | 0.8 µs |
| XDP native, swap | 1.3 µs | 1.6–2.0 µs |
| XDP generic, swap | 1.9 µs | 2.4–3.1 µs |
| tc, swap | 2.1 µs | 2.9–3.6 µs |
| kernel IPv4 forwarding (ref.) | 2.9 µs | 4.2–5.6 µs |

### Label table updates

10 000 labels written one at a time through `mplsFwd` (the path LDP uses). Here the
kernel part is a stub (no MPLS), so these are fast path map updates only:

| Backend | Total | p50 | p99 | map memory (capacity 131 072) |
|---|---|---|---|---|
| tc | 45.9 ms | 3.7 µs | 22.4 µs | 57 MB |
| XDP generic | 48.3 ms | 3.7 µs | 21.5 µs | 57 MB |
| XDP native | 56.4 ms | 3.7 µs | 21.3 µs | 57 MB |

An update takes effect for the next packet: the map write is the switch-over, so the
fast path's convergence time is the update time. The memory is the kernel's memlock
charge for the maps; a label entry is 272 bytes (8 paths of 3 labels). With the default
16 384 entries the maps take about 7 MB.

## Environment B: QEMU VM with kernel MPLS (emulated CPU)

- Linux 6.12.120-0-lts (the VM image's Alpine kernel) with `mpls_router`, under QEMU
  **without KVM** (the test host offers no nested virtualisation). The CPU is emulated by
  TCG: everything runs several times slower than on hardware, and the emulation does not
  slow every instruction mix equally. **Use these numbers only to compare backends with
  each other, inside this table.**
- 4 vCPUs, so at most 2 generator cores; one run of 1.5 s per row
  (`MPLS_BENCH_QUICK`); BPF JIT on.
- Run: `bash lab/mpls/run.sh --bench`.

| Case | linux (kernel MPLS) | XDP native | XDP generic | tc | kernel IPv4 (ref.) | XDP drop (ref.) |
|---|---|---|---|---|---|---|
| swap, 64 B | 0.215 Mpps | **0.359** | 0.181 | 0.149 | 0.121 | 0.799 |
| swap, 512 B | 0.196 | **0.360** | 0.188 | 0.154 | 0.117 | 0.859 |
| swap, 1500 B | 0.202 | **0.348** | 0.191 | 0.158 | 0.120 | 0.898 |
| swap, 100 000 labels used evenly | 0.207 | **0.320** | 0.167 | 0.146 | | |
| swap, 3-label stack, 128 B | 0.205 | **0.356** | 0.183 | 0.154 | | |
| swap to 2 labels (push), 128 B | 0.168 | **0.361** | 0.159 | 0.125 | | |
| PHP, last label, 128 B | 0.198 | **0.352** | 0.180 | 0.169 (kernel) | | |
| VPN pop into a VRF, 128 B | 0.137 | **0.365** | 0.208 | 0.116 (kernel) | | |
| swap, 64 B, 2 cores | 0.363 | **0.701** | 0.326 | 0.277 | 0.218 | 1.699 |

Estimated forwarding cost per packet in this VM (CPU ns/pkt minus the drop row, swap,
64 B): **linux ≈ 3 360 ns, XDP native ≈ 1 510, XDP generic ≈ 4 290, tc ≈ 5 480**, kernel
IPv4 ≈ 6 990. Latency with one frame in flight (p50): native 4.2 µs, linux 7.0, generic
7.5, tc 9.8, IPv4 13.5.

What this shows, in the only environment where the kernel's MPLS forwarding runs:

- **The kernel's MPLS forwarding is faster than tc and generic XDP** for swap, push and
  PHP. Those two pay for the socket buffer like the kernel, and then run the program on
  top. They are not useful as accelerators.
- **Native XDP is about 1.7 times the kernel's rate** for a swap and PHP, 2.1 times for a
  push, and 2.7 times for a VPN pop, where the kernel's path through the VRF device is
  the slowest case.
- Generic XDP beats the kernel only on VPN pops (0.208 against 0.137 Mpps).
- When tc hands PHP and VPN packets to the kernel, they forward at nearly the kernel's
  own rate: the program costs about 500 ns (emulated) before handing over.
- MPLS label switching in the kernel is cheaper than its IPv4 forwarding (0.215 against
  0.121 Mpps). The WSL2 kernel, which lacks MPLS, is therefore no stand-in for it there.

Label table updates in this VM, 10 000 labels one at a time (netlink to the kernel, then
the map):

| Backend | Total | p50 | p99 |
|---|---|---|---|
| linux (kernel only) | 908 ms | 50 µs | 527 µs |
| tc | 1 273 ms | 78 µs | 662 µs |
| XDP generic | 1 122 ms | 74 µs | 586 µs |
| XDP native | 1 257 ms | 77 µs | 703 µs |

The fast path adds about 25 µs (emulated) per update to the kernel's netlink write. The
kernel slab change we tried to measure for the kernel's label routes was lost in noise,
so we report no figure for it. The fast path maps took 19 MB of memlock here, for the same
131 072-entry capacity that took 57 MB on 6.6: newer kernels charge the hash map only for
the entries in use.

## Environment C: the router VM on Hyper-V, with kernel MPLS (reference)

- The router's VM image (`bgprouter.vhdx`, Linux 6.12.120-0-lts with `mpls_router`) in a
  Hyper-V generation 1 VM on the same host as environment A: AMD Ryzen 7 5800X, 10 vCPUs,
  2 GiB. Hardware virtualisation, so the rates are real for this host.
- Full benchmark: 3 runs of 2 s per row, up to 8 generator cores.
- Run: `.\lab\mpls\hyperv-bench.ps1` (it asks for elevation). It also ran the
  equivalence tests in this VM, which passed.

| Case | linux (kernel MPLS) | XDP native | XDP generic | tc | kernel IPv4 (ref.) | XDP drop (ref.) |
|---|---|---|---|---|---|---|
| swap, 64 B | 1.128 Mpps | **1.879** | 1.041 | 0.876 | 0.675 | 3.930 |
| swap, 512 B | 1.086 | **1.933** | 1.035 | 0.872 | 0.643 | 3.950 |
| swap, 1500 B | 1.126 (13.5 Gbit/s) | **1.893** (22.7 Gbit/s) | 1.019 | 0.889 | 0.661 | 3.990 |
| swap, 1 000 labels used evenly, 64 B | 1.109 | **1.894** | 1.030 | 0.889 | | |
| swap, 10 000 labels used evenly | 0.986 | **1.529** | 0.871 | 0.470 | | |
| swap, 100 000 labels used evenly | 1.060 | **1.513** | 0.890 | 0.777 | | |
| swap, 3-label stack, 128 B | 1.092 | **1.896** | 0.849 | 0.884 | | |
| swap to 2 labels (push), 128 B | 0.890 | **1.858** | 0.815 | 0.716 | | |
| PHP, last label, 128 B | 1.063 | **1.787** | 0.955 | 0.939 (kernel) | | |
| VPN pop into a VRF, 128 B | 0.509 | **1.791** | 1.110 | 0.604 (kernel) | | |

Frame size makes no difference to any backend: the cost is per packet. Estimated
forwarding cost per packet (CPU ns/pkt minus the drop row, swap, 64 B): **linux ≈ 630 ns,
XDP native ≈ 280, XDP generic ≈ 710, tc ≈ 900**, kernel IPv4 ≈ 1 240. The fast path
program itself runs for about 175 ns (`prog ns`), about 145 ns more than a bare redirect.
Latency with one frame in flight (p50 / p99): native 0.8 / 1.3 µs, linux 1.2 / 2.0, generic
1.3 / 2.0, tc 1.6 / 2.4, IPv4 2.0 / 3.1.

Cores (swap, 64 B, 1 000 labels; loss is generated minus forwarded):

| Cores | linux | XDP native | XDP generic | tc | kernel IPv4 |
|---|---|---|---|---|---|
| 1 | 0.898 Mpps | **1.827** | 0.994 | 0.717 | 0.634 |
| 2 | 1.848 (0.7 % loss) | **3.718** | 1.877 | 1.625 | 1.114 |
| 4 | 2.968 (24 %) | **7.095** | 2.940 (17 %) | 2.827 (6 %) | 2.249 |
| 8 | 2.714 (61 %) | **12.473** (0 %) | 2.595 (59 %) | 2.581 (54 %) | 3.082 (23 %) |

What this adds to environments A and B:

- **The ranking is the same as in the emulated VM, and the ratios are close.** Native XDP
  forwards 1.67 times the kernel's rate for a swap (B: 1.67), 1.68 times for PHP, 2.1
  times for a push (B: 2.1) and 3.5 times for a VPN pop (B: 2.7). tc reaches 0.78 of the
  kernel's rate for a swap, and generic XDP 0.92.
- **Generic XDP beats the kernel only on VPN pops** (2.2 times): the kernel's path through
  the VRF device is its slowest case, as in B.
- **Only native XDP scales here.** Every path that builds a socket buffer stops at about
  3 Mpps from 4 cores on and drops most of what it is offered at 8, while native XDP grows
  almost linearly to 12.5 Mpps with no loss. In this rig the generator, the device under
  test and the sink share each core, so the saturation point is the rig's as much as the
  kernel's. The comparison between backends is the result, not the absolute ceiling.
- **The kernel's label table does not care about its size**; it is a flat array indexed
  by label. The fast path's hash map loses about 20 % when 10 000 or more labels are used
  evenly (cache misses), and native XDP is then still 1.4 to 1.6 times the kernel. tc
  measured 0.470 Mpps with a p99 latency of 30 µs at 10 000 labels, below its 100 000-label
  rate; we did not find the cause, and report the number as measured.
- **Run to run variation is about 20 %.** The one-core rows of the cores table were
  measured later than the frame size table and came out lower for linux (0.898 against
  1.128 Mpps) and tc. Compare backends inside one table.
- Under tc, VPN pops handed to the kernel measured 0.604 Mpps against 0.509 for `linux`
  alone. The handover cannot make the kernel faster; we take this as variation as well.

Label table updates, 10 000 labels one at a time:

| Backend | Total | p50 | p99 |
|---|---|---|---|
| linux (kernel only) | 106 ms | 5.9 µs | 48 µs |
| tc | 138 ms | 8.9 µs | 62 µs |
| XDP generic | 136 ms | 8.9 µs | 61 µs |
| XDP native | 139 ms | 8.8 µs | 55 µs |

The fast path adds about 3 µs per update to the kernel's netlink write. Its maps took
38 MB of memlock here with 10 CPUs, against 19 MB in B with 4: the per-CPU counter maps
grow with the number of CPUs.

**A benchmark bug this run found.** The first run in this VM delivered nothing on every
path through the kernel stack and still passed. The rig enabled GRO on the receiving veths
with the `ethtool` binary, which the router image does not have; without GRO, a veth with
no XDP program drops what is redirected to it. The rig now sets GRO through the ethtool
ioctl and fails if it does not stick, and a run that delivers no packets now fails the
benchmark with the devices' counters, instead of reporting a rate of zero. Only the test
rig was affected: the router checks every 250 ms whether a veth's peer can receive
redirected frames (netdev `xdp-features`) and otherwise hands the packet to the kernel.

## Correctness

| Check | Result |
|---|---|
| eBPF interpreter, `go test` (`TestMPLSBPF*`) | 3000 random label entries and frames against a model of `af_mpls.c` (swap, push, PHP, TTL modes, checksums); 18 punt cases leave the frame unchanged; 15 000 random frames per hook never crash or forward garbage. Pass. |
| Kernel verifier and forwarding (`TestMPLSKernel*`, WSL2 6.6 and the VM's 6.12) | All six program variants load; swap/push/pop/VPN forward on real veths. Pass. |
| Byte equivalence with the kernel (`TestMPLSDataplaneEquivalence`, VM 6.12) | 28 cases (swap with TC, under labels, push to 2 and 3; PHP to IPv4/IPv6, above a label, to non-IP and truncated payloads; VPN IPv4/IPv6, to the router, without a route; TTL 0/1/2; no neighbour; unknown label; explicit null; Router Alert; truncated label; MTU 1500/1501 out, with and without push), each with both TTL modes, for tc, XDP generic, XDP native and hybrid against the kernel: 224 comparisons. All identical byte for byte, except 24 that differ only in the traffic class of a swapped label (by design, see [mpls-ebpf.md](mpls-ebpf.md#traffic-class)). Pass. |
| Updates under traffic (`TestMPLSDataplaneUpdates`) | 2000 changes of a label's outgoing label while it carries traffic, then a withdrawal, per backend: no frame with a label never configured, none forwarded after the withdrawal (beyond what the veth ring held). Pass. In the VM an update took about 100 µs through netlink and the map. |
| Link down, device return, crash cleanup (`TestMPLSDataplaneFailures`) | Outgoing link down: nothing accelerated to it; link back: forwarding resumes; programs left by a killed process are removed at the next start. Pass. |
| FRR interop lab, `lab/mpls/run.sh --backend B` | Against FRR 10.2.1 (LDP, MD5, ECMP, BGP-free core, VPNv4/VPNv6 6VPE, traceroute, TTL modes, link failure, label withdrawal, explicit null, label range), plus per backend: fast path counters prove it forwarded swaps, PHP and VPN pops; switching the backend on the running router and per interface resets no LDP or BGP session; nothing left after stop. `linux` 83/83, `ebpf-tc` 99/99, `hybrid` 99/99 (tc on veth), `ebpf-xdp` 100/100 (generic on veth), `ebpf-xdp-native` 100/100. |

Problems these found and fixed during the work:

- **TCP broken through native XDP on veth.** A veth peer hands over packets whose
  checksum is left to offload (`CHECKSUM_PARTIAL`). Native XDP turns them into bare
  frames, and the redirect loses that state, so TCP (BGP between the FRR PEs) arrived with
  bad checksums while ping worked. Physical NICs never receive such packets. `auto` and
  `hybrid` now avoid native XDP on veth; `xdp-mode native` still allows it and logs a
  warning. The lab runs it with the peers' tx checksumming off (`--backend ebpf-xdp-native`).
- tcpdump on the router does not see XDP-redirected frames, so lab captures moved to the
  neighbour's end of the link.
- The interpreter found a register clobbered in the bounds-check helper, and a slot leak
  for the first table entry, before any kernel run.

## Findings

1. **Native XDP is the only backend that is faster than the kernel.** Against kernel
   MPLS on a hardware-virtualised CPU (environment C) it forwards 1.67 times the packets
   per core for a swap (1.88 against 1.13 Mpps), 2.1 times for a push and 3.5 times for a
   VPN pop. It costs about 280 ns per swap against about 630 ns for the kernel, and it
   scales to 8 cores (12.5 Mpps) without loss, where the kernel paths stop at about
   3 Mpps.
2. **tc and generic XDP are slower than the kernel's own MPLS forwarding** for swap, push
   and PHP: tc reaches 0.78 of the kernel's rate for a swap, generic XDP 0.92. Both pay
   for the socket buffer like the kernel and run the program on top. Generic XDP is
   faster only for VPN pops (2.2 times), because the kernel's path through the VRF device
   is slow. The emulated VM (B) showed the same ranking; the WSL2 VM (A) could only
   compare them with kernel IPv4, which is much slower than kernel MPLS.
3. **tc cannot pop.** `bpf_skb_adjust_room` takes only IP packets, so PHP and VPN egress
   go to the kernel under tc. On a P router most traffic is swapped, so tc still covers
   it; on a PE it covers only transit.
4. **Hardware XDP is untested.** veth's native XDP is not a NIC driver: no DMA, no
   descriptor rings, no `ndo_xdp_xmit` batching to hardware. The difference between XDP
   and the socket-buffer paths is usually larger on real NICs, but we did not measure it.
5. **Correctness costs little.** The "decide before write" structure (every check before
   the first byte changes) and the punt path keep the program at about 175 ns per swap
   (environment C), about 145 ns above a bare redirect.
6. **Large label tables cost the fast path some of its lead.** With 10 000 or more labels
   used evenly, the hash map loses about 20 %; the kernel's flat label array does not.
   Native XDP stays 1.4 to 1.6 times the kernel.
7. **Label updates stay cheap.** The fast path adds about 3 µs to each update's 6 µs
   netlink write (p50), and a change applies to the next packet.

## Recommendations

- Keep `linux` the default. The kernel handles every case, and the fast path's gain
  shows only under load.
- Use the fast path only with **native XDP**: `ebpf-xdp` with `xdp-mode native`, on NICs
  whose drivers support XDP, where the CPU limits the forwarding rate. P routers and
  PEs with much VPN traffic gain the most.
- **Do not use `ebpf-tc`, or generic XDP, for performance.** They are slower than the
  kernel for label switching. Generic XDP is faster only for VPN pops, which is not
  enough to recommend it: on a mixed PE it slows the transit traffic. Both remain useful
  to test the fast path on a machine without native XDP.
- `hybrid` falls back to tc where native XDP is missing, so on such interfaces it is
  slower than `linux`. Prefer per-interface settings: `ebpf-xdp` with `xdp-mode native`
  on the interfaces that support it, `linux` on the others.
- Do not use native XDP on veth unless the peers have tx checksum offload off.
- Before relying on it, run the equivalence tests and the benchmark on the target
  hardware: the numbers here come from veth pairs in VMs.

## Reproducing

```sh
# environment A (needs root and Docker; no MPLS needed)
docker run --rm --privileged -v "$PWD:/src" -w /src -e MPLS_DATAPLANE=1 -e MPLS_BENCH=1 \
  -e MPLS_BENCH_OUT=/src/bench.md golang:1.24-alpine \
  sh -c 'apk add -q iproute2 && go test -count=1 -v -timeout 90m -run TestMPLSBench .'
# environment B: the VM image with MPLS under QEMU; equivalence tests and a shorter benchmark
bash lab/mpls/run.sh --bench          # report: vm/stage/mpls/bench.md
```

```powershell
# environment C: the VM image under Hyper-V; equivalence tests and the full benchmark
.\lab\mpls\hyperv-bench.ps1 -Image vm\out\bgprouter.vhdx -Memory 2GB   # asks for elevation
# report: vm/stage/mpls/bench-hyperv.md, console log: vm/stage/mpls-hyperv/console.log
```

The Hyper-V script builds the test binary and a data disk with Docker, then, elevated,
creates the VM `bgprouter-mpls-bench` with no network adapter, drives its serial console
through a named pipe, and deletes the VM when the run ends. `-Quick` runs the shorter
benchmark; `-Cpus` sets the vCPUs (the benchmark uses up to 8 cores and one more for
itself).

`MPLS_BENCH_QUICK=1` runs fewer cases, and `MPLS_BENCH_REPS=N` changes the number of
repetitions.
