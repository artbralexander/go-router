# MPLS forwarding backends: measured results

This page reports what we measured for the MPLS forwarding backends ([mpls-ebpf.md](mpls-ebpf.md))
and what we recommend from it. Every number here comes from a run of `TestMPLSBench`
([mpls_bench_linux_test.go](../mpls_bench_linux_test.go)) or of the lab tests. Nothing is
extrapolated. **No physical NIC was available.** All runs use veth pairs on virtual
machines, so they say nothing direct about native XDP on hardware drivers. They compare
the code paths with each other on the same machine.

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

VM_RESULTS

## Correctness

| Check | Result |
|---|---|
| eBPF interpreter, `go test` (`TestMPLSBPF*`) | 3000 random label entries and frames against a model of `af_mpls.c` (swap, push, PHP, TTL modes, checksums); 18 punt cases leave the frame unchanged; 15 000 random frames per hook never crash or forward garbage. Pass. |
| Kernel verifier and forwarding (`TestMPLSKernel*`, WSL2 6.6 and the VM's 6.12) | All six program variants load; swap/push/pop/VPN forward on real veths. Pass. |
| Byte equivalence with the kernel (`TestMPLSDataplaneEquivalence`, VM 6.12) | EQUIV_RESULT |
| Updates under traffic (`TestMPLSDataplaneUpdates`) | UPDATES_RESULT |
| Link down, device return, crash cleanup (`TestMPLSDataplaneFailures`) | FAILURES_RESULT |
| FRR interop lab, `lab/mpls/run.sh --backend B` | LAB_RESULT |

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

1. **Native XDP is the only backend that is clearly faster.** On the same virtual
   machine it forwards a label swap in about 400 ns of CPU against about 1 170 ns for tc,
   and scales to 8 cores without loss. Generic XDP and tc save less, because most of
   their cost is the socket buffer, which they still build.
2. **The kernel's own MPLS forwarding could not be measured at full speed.** The VM with
   MPLS emulates its CPU (no KVM on the test host), so its numbers are only relative; see
   environment B. On the Hyper-V VM, plain IPv4 forwarding by the kernel (≈ 1 620 ns) is
   the closest reference. MPLS forwarding in the kernel is a simpler path than IPv4
   (no netfilter, no route cache), so expect it to sit between tc and IPv4, not below
   native XDP.
3. **tc cannot pop.** `bpf_skb_adjust_room` takes only IP packets, so PHP and VPN egress
   go to the kernel under tc. On a P router most traffic is swapped, so tc still covers
   it; on a PE it covers only transit.
4. **Hardware XDP is untested.** veth's native XDP is not a NIC driver: no DMA, no
   descriptor rings, no `ndo_xdp_xmit` batching to hardware. The difference between XDP
   and the socket-buffer paths is usually larger on real NICs, but we did not measure it.
5. **Correctness costs nothing measurable.** The "decide before write" structure (every
   check before the first byte changes) and the punt path keep the program at about 270
   ns, about 210 ns above a bare redirect.

## Recommendations

- Keep `linux` the default. The kernel handles every case, and the fast path's gain
  shows only under load.
- For a P router or the core-facing side of a PE with NICs that support native XDP, and
  where the CPU limits the forwarding rate, use `hybrid`. It gives native XDP where it is
  available and never generic XDP, which gains little.
- Do not use `ebpf-xdp` with generic mode for performance: it is slower than native and
  no more capable than tc.
- Do not use native XDP on veth unless the peers have tx checksum offload off.
- Before relying on it, run `lab/mpls/run.sh --bench` and the benchmark on the target
  hardware: the numbers here are virtual.

## Reproducing

```sh
# environment A (needs root and Docker; no MPLS needed)
docker run --rm --privileged -v "$PWD:/src" -w /src -e MPLS_DATAPLANE=1 -e MPLS_BENCH=1 \
  -e MPLS_BENCH_OUT=/src/bench.md golang:1.24-alpine \
  sh -c 'apk add -q iproute2 ethtool && go test -count=1 -v -timeout 90m -run TestMPLSBench .'
# environment B: the VM image with MPLS under QEMU; equivalence tests and a shorter benchmark
bash lab/mpls/run.sh --bench          # report: vm/stage/mpls/bench.md
```

`MPLS_BENCH_QUICK=1` runs fewer cases, and `MPLS_BENCH_REPS=N` changes the number of
repetitions.
