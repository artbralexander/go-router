# Firewall acceleration: measured results

These are measurements of the backends described in
[firewall-acceleration.md](firewall-acceleration.md), taken with
[lab/fwaccel/bench.sh](../lab/fwaccel/bench.sh) on 2026-12-14. They are numbers from the
two environments below and nothing more. They come from veth pairs, not physical NICs,
and do not predict other hardware. [What the numbers say](#what-the-numbers-say) lists
what they show and what they do not.

- [Method](#method)
- [What the numbers say](#what-the-numbers-say)
- [VM with the flowtable (emulated)](#vm-with-the-flowtable-emulated)
- [Docker Desktop (no flowtable)](#docker-desktop-no-flowtable)

## Method

- **Topology:**
  - Two network namespaces, `wan` and `lan`, connected to the router (the root namespace)
    by veth pairs with 4 queues each, as in the functional lab.
  - bgprouter routes between them.
  - The inbound access list `WAN-IN` is on `wan0`, with identical configuration for every
    backend. Only the acceleration lines change between backends, and they are switched
    on the running router.
- **Backend confirmation:** before each measurement, the script waits until `show firewall
  acceleration` reports exactly the intended backend. The XDP measurements are also
  checked for the intended mode (native or generic). A backend that does not come up is
  recorded as an error, not measured.
- **The list:** N entries. N-3 of them match nothing the benchmark sends (`deny tcp host
  198.18.x.y any eq P`). The three permits for the benchmark's traffic come last, so
  nftables walks the whole list for every permitted packet. Everything else falls to the
  implicit deny.
- **Traffic** comes from the standard-library tool in
  [lab/fwaccel/probe](../lab/fwaccel/probe/main.go), run in the namespaces:

  | Metric | What it measures |
  |---|---|
  | TCP throughput | 4 connections for 5 s, wan to lan, through the list |
  | Permitted UDP | 4 senders for 5 s; packets per second counted by the receiver, at 64, 512 and 1500-byte frames |
  | Denied UDP | 4 senders for 5 s to an address only the implicit deny matches; the rate the senders reach (nothing arrives) |
  | CPU | `/proc/stat` busy share of all CPUs during the drop flood: senders, router and kernel together |
  | Connections per second | 4 clients opening and closing TCP connections for 5 s |
  | Latency | 2000 UDP round trips, p50 and p99 |

- **Sizes:** 10, 100, 1000 and 10000 entries. The XDP program holds at most 16384
  entries per family. With 10000 entries it uses 256-word bitmaps and 8157 instructions.
- **Repeatability:**
  - Each number in the tables is a single 5 s run.
  - In Docker the benchmark ran four times. Between runs, the nftables figures varied by
    up to 17 %, and the generic XDP figures by up to 22 %.
  - Native XDP on veth varied far more. Its TCP throughput at 10 entries was 5.0, 9.8 and
    7.7 Gbit/s in three runs with 4 queues.
  - Differences smaller than these spreads mean nothing.
- **Shared host:** the host was shared with other work. Read the tables as a comparison
  between backends in one environment, not as absolute figures.
- **The emulated VM:** it ran under QEMU without hardware acceleration (TCG), so it is
  10 to 100 times slower than the hardware. Only its comparisons between backends carry
  meaning.

Reproduce in your private Docker daemon with `bash lab/fwaccel/verify.sh --bench`, or in
the VM image with `bash lab/fwaccel/vm.sh --bench`. The variables `BENCH_SIZES`,
`BENCH_SECS` and `BENCH_QUEUES` change a run.

## What the numbers say

**The flowtable helps established connections when lists are long.** Offloaded packets
skip the access list and the rest of the ruleset. In the VM with 10000 entries:

- TCP throughput rose from 0.95 to 8.47 Gbit/s.
- The UDP round-trip p50 fell from 1724 to 462 µs.
- With 10 entries the gain was small: 7.3 against 8.5 Gbit/s.

The flowtable did not help these, as expected:

- New connections: per second, 635 against 637 at 10000 entries.
- One-way UDP: a flood never becomes established.
- Denied traffic.

**XDP makes denied traffic cheap, and its cost does not grow with the list.** The
nftables drop rate fell with each tenfold increase in entries. The XDP drop rate stayed
flat:

| Environment | Entries | nftables | XDP native | XDP generic |
|---|---:|---:|---:|---:|
| Docker, packets/s | 10000 | 25,907 | 969,318 (37 times) | 934,298 (36 times) |
| VM, packets/s | 10000 | 3,174 | 134,400 (42 times) | 116,173 (37 times) |

With 10 entries, the backends drop at about the same rate, which is the rate of the
senders.

The CPU column does not separate the router's work from the senders'. The senders
dominate it, so it shows no difference between backends.

**XDP does not make permitted traffic faster.** Permitted packets go on to the nftables
list, which stays the authority. In generic mode, permitted traffic was between equal to
and about 25 % below plain nftables. For example, TCP throughput at 1000 entries was 33.3
against 41.3 Gbit/s in Docker, and 3.7 against 4.5 Gbit/s in the VM.

**Native XDP on veth costs throughput.** Measured TCP throughput:

| Entries | nftables | Native XDP on veth |
|---:|---:|---:|
| 10 | 73.5 Gbit/s | 7.7 Gbit/s |
| 10000 | 7.5 Gbit/s | 0.3 Gbit/s |

The veth driver's native XDP handles each packet in a page of its own and loses GSO and
GRO aggregation. With one queue per veth it also put all received packets on one CPU
(see [the table below](#with-one-queue-per-veth)). This is a property of veth. On a
physical NIC with driver XDP, native mode runs before the kernel allocates anything.
These benchmarks did not measure that, so they say nothing about it. On virtual
interfaces, use generic mode.

**Not measured:**

- physical NICs
- hardware flowtable offload: veth refuses it, and the router fell back to the software
  flowtable, as designed
- more than one router CPU at full load
- IPv6 traffic

## VM with the flowtable (emulated)

- **Machine:** QEMU, TCG (software emulation), 4 vCPUs ("QEMU Virtual CPU version 2.5+"),
  2 GB of memory. The host is the Docker machine below.
- **Kernel:** Alpine 6.12.120-0-lts, the VM image's kernel. It has `nf_flow_table`.
- **Backends:** nftables; nftables with the software flowtable (both veths are members);
  XDP native; XDP generic.

**TCP throughput, Gbit/s**

| Entries | nftables | flowtable | XDP native | XDP generic |
|---:|---:|---:|---:|---:|
| 10 | 7.301 | 8.490 | 1.495 | 5.615 |
| 100 | 7.279 | 8.468 | 0.779 | 5.290 |
| 1,000 | 4.509 | 8.611 | 0.249 | 3.676 |
| 10,000 | 0.951 | 8.472 | 0.035 | 0.838 |

**Permitted UDP, 64-byte frames, packets/s received**

| Entries | nftables | flowtable | XDP native | XDP generic |
|---:|---:|---:|---:|---:|
| 10 | 35,954 | 34,296 | 29,290 | 29,268 |
| 100 | 31,824 | 27,703 | 24,366 | 24,908 |
| 1,000 | 12,172 | 12,237 | 10,460 | 11,648 |
| 10,000 | 2,308 | 2,357 | 925 | 2,176 |

**Permitted UDP, 512-byte frames, packets/s received**

| Entries | nftables | flowtable | XDP native | XDP generic |
|---:|---:|---:|---:|---:|
| 10 | 34,567 | 30,705 | 26,831 | 25,500 |
| 100 | 27,828 | 25,998 | 24,858 | 22,395 |
| 1,000 | 11,054 | 11,258 | 9,565 | 9,865 |
| 10,000 | 2,188 | 2,186 | 1,703 | 2,131 |

**Permitted UDP, 1500-byte frames, packets/s received**

| Entries | nftables | flowtable | XDP native | XDP generic |
|---:|---:|---:|---:|---:|
| 10 | 29,361 | 28,927 | 24,003 | 23,863 |
| 100 | 22,860 | 19,112 | 19,091 | 18,773 |
| 1,000 | 9,191 | 8,678 | 9,562 | 7,981 |
| 10,000 | 2,043 | 1,914 | 1,739 | 1,737 |

**Denied UDP (implicit deny), packets/s sent into the drop**

| Entries | nftables | flowtable | XDP native | XDP generic |
|---:|---:|---:|---:|---:|
| 10 | 142,541 | 136,960 | 142,182 | 149,811 |
| 100 | 98,202 | 95,642 | 143,155 | 138,138 |
| 1,000 | 23,706 | 23,398 | 138,650 | 145,971 |
| 10,000 | 3,174 | 3,123 | 134,400 | 116,173 |

**CPU busy during the drop flood, % of all CPUs**

| Entries | nftables | flowtable | XDP native | XDP generic |
|---:|---:|---:|---:|---:|
| 10 | 87.3 | 88.1 | 87.7 | 87.7 |
| 100 | 89.6 | 88.4 | 88.0 | 87.3 |
| 1,000 | 93.4 | 92.1 | 88.3 | 87.2 |
| 10,000 | 96.7 | 94.3 | 89.4 | 89.4 |

**New TCP connections per second**

| Entries | nftables | flowtable | XDP native | XDP generic |
|---:|---:|---:|---:|---:|
| 10 | 3,619 | 3,323 | 3,066 | 3,494 |
| 100 | 3,455 | 3,186 | 2,950 | 3,313 |
| 1,000 | 2,392 | 2,257 | 1,998 | 2,219 |
| 10,000 | 635 | 637 | 560 | 618 |

**UDP round trip p50, microseconds**

| Entries | nftables | flowtable | XDP native | XDP generic |
|---:|---:|---:|---:|---:|
| 10 | 493 | 471 | 501 | 503 |
| 100 | 508 | 466 | 518 | 490 |
| 1,000 | 592 | 463 | 614 | 615 |
| 10,000 | 1,724 | 462 | 1,764 | 1,736 |

**UDP round trip p99, microseconds**

| Entries | nftables | flowtable | XDP native | XDP generic |
|---:|---:|---:|---:|---:|
| 10 | 770 | 754 | 822 | 842 |
| 100 | 793 | 745 | 965 | 801 |
| 1,000 | 928 | 749 | 964 | 1,076 |
| 10,000 | 2,300 | 756 | 2,698 | 2,333 |

## Docker Desktop (no flowtable)

- **Hardware:** AMD Ryzen 7 5800X, 8 cores and 16 threads; 16 GB of memory given to
  Docker.
- **Kernel:** 6.6.87.2-microsoft-standard-WSL2. It has XDP and LPM tries but no
  `nf_flow_table`, so the flowtable backend could not be measured here.

**TCP throughput, Gbit/s**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 73.540 | 7.725 | 66.004 |
| 100 | 58.193 | 4.283 | 62.010 |
| 1,000 | 41.317 | 1.936 | 33.327 |
| 10,000 | 7.501 | 0.305 | 7.176 |

**Permitted UDP, 64-byte frames, packets/s received**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 499,115 | 312,430 | 438,816 |
| 100 | 409,803 | 337,779 | 365,887 |
| 1,000 | 124,672 | 99,005 | 122,539 |
| 10,000 | 19,883 | 9,313 | 19,755 |

**Permitted UDP, 512-byte frames, packets/s received**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 494,841 | 314,259 | 444,292 |
| 100 | 403,126 | 238,749 | 363,350 |
| 1,000 | 126,805 | 94,912 | 122,667 |
| 10,000 | 19,968 | 19,712 | 19,499 |

**Permitted UDP, 1500-byte frames, packets/s received**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 491,263 | 423,399 | 429,680 |
| 100 | 398,786 | 303,616 | 359,791 |
| 1,000 | 128,341 | 62,911 | 123,604 |
| 10,000 | 19,925 | 14,167 | 19,712 |

**Denied UDP (implicit deny), packets/s sent into the drop**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 991,642 | 1,028,915 | 1,003,981 |
| 100 | 739,072 | 1,029,427 | 977,254 |
| 1,000 | 212,838 | 1,541,274 | 975,053 |
| 10,000 | 25,907 | 969,318 | 934,298 |

**CPU busy during the drop flood, % of all CPUs**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 26.0 | 26.1 | 25.4 |
| 100 | 25.4 | 25.3 | 26.1 |
| 1,000 | 26.2 | 31.6 | 26.0 |
| 10,000 | 26.4 | 25.4 | 25.4 |

**New TCP connections per second**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 26,692 | 25,395 | 25,778 |
| 100 | 25,212 | 24,422 | 25,464 |
| 1,000 | 19,697 | 17,634 | 19,069 |
| 10,000 | 6,430 | 4,796 | 6,359 |

**UDP round trip p50, microseconds**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 106 | 99 | 97 |
| 100 | 101 | 104 | 101 |
| 1,000 | 150 | 154 | 156 |
| 10,000 | 268 | 275 | 269 |

**UDP round trip p99, microseconds**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 180 | 171 | 171 |
| 100 | 177 | 186 | 178 |
| 1,000 | 191 | 201 | 215 |
| 10,000 | 342 | 346 | 345 |

### With one queue per veth

An earlier run used veths with one queue each. With native XDP, every received packet was
processed in the NAPI poll of that one queue, so on one CPU, and permitted traffic lost
more. That run checked backends less strictly, but each XDP program's mode was confirmed
from its statistics:

**TCP throughput, Gbit/s**

| Entries | nftables | XDP native |
|---:|---:|---:|
| 10 | 64.567 | 2.793 |
| 100 | 62.560 | 2.006 |
| 1,000 | 40.941 | 0.670 |
| 10,000 | 7.270 | 0.091 |

**Permitted UDP, 64-byte frames, packets/s received**

| Entries | nftables | XDP native |
|---:|---:|---:|
| 10 | 474,325 | 189,762 |
| 100 | 360,607 | 149,420 |
| 1,000 | 124,750 | 41,668 |
| 10,000 | 19,200 | 4,725 |
