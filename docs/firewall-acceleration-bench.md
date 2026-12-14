# Firewall acceleration: measured results

These are measurements of the backends described in
[firewall-acceleration.md](firewall-acceleration.md), taken with
[lab/fwaccel/bench.sh](../lab/fwaccel/bench.sh). They are only numbers from the two
environments below. They are not a prediction for other hardware, and the
[conclusions](#what-the-numbers-say) say what they do and do not show.

## Method

- **Topology:**
  - Two network namespaces, `wan` and `lan`, connected to the router (the root namespace)
    by veth pairs, as in the functional lab.
  - bgprouter routes between them.
  - The inbound access list `WAN-IN` is on `wan0`, with identical configuration for every
    backend. Only the `acceleration` lines change between backends, and they are switched
    on the running router.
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
  | Denied UDP | 4 senders for 5 s to an address only the implicit deny matches; the rate the senders reach (the receiver sees nothing) |
  | CPU | `/proc/stat` busy share of all CPUs during the drop flood (senders, router and kernel together) |
  | Connections per second | 4 clients opening and closing TCP connections for 5 s |
  | Latency | 2000 UDP round trips, p50 and p99 |

- **Sizes:** 10, 100, 1000 and 10000 entries. The XDP program holds at most 16384
  entries per family. The 10000-entry list fills it, with 256-word bitmaps and 8157
  instructions.
- **Runs:** each number is a single 5 s run. Repeated runs in Docker varied by about 10 %
  for the throughput metrics, so differences smaller than that mean nothing.
- **Shared machine:** the host was shared with other work. Treat the numbers as a
  comparison between backends on the same machine, not as absolute figures.

Reproduce in your private Docker daemon with `bash lab/fwaccel/verify.sh --bench`, or in
the VM image with `bash lab/fwaccel/vm.sh --bench`. `BENCH_SIZES`, `BENCH_SECS` and
`BENCH_QUEUES` shorten or change a run.

## Docker Desktop (no flowtable)

- **Hardware:** AMD Ryzen 7 5800X, 16 threads, 16 GB of memory given to Docker.
- **Kernel:** 6.6.87.2-microsoft-standard-WSL2. It has XDP and LPM tries but no
  `nf_flow_table`, so the flowtable backend could not be measured here.
- **veths:** 4 queues each (`BENCH_QUEUES=4`).
- **Backends:** nftables alone; XDP in native mode (the veth driver's XDP); and XDP in
  generic mode (`firewall acceleration xdp generic`).

**TCP throughput, Gbit/s**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 69.840 | 4.971 | 53.898 |
| 100 | 63.745 | 5.480 | 58.963 |
| 1,000 | 39.185 | 1.307 | 31.090 |
| 10,000 | 6.761 | 0.243 | 6.714 |

**Permitted UDP, 64-byte frames, packets/s received**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 476,091 | 186,902 | 399,429 |
| 100 | 362,544 | 292,399 | 338,574 |
| 1,000 | 119,211 | 61,467 | 104,725 |
| 10,000 | 17,920 | 13,855 | 19,072 |

**Permitted UDP, 512-byte frames, packets/s received**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 449,946 | 389,655 | 389,009 |
| 100 | 370,536 | 298,212 | 334,256 |
| 1,000 | 120,194 | 81,480 | 102,517 |
| 10,000 | 18,219 | 9,886 | 18,859 |

**Permitted UDP, 1500-byte frames, packets/s received**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 466,760 | 384,634 | 375,737 |
| 100 | 365,989 | 229,248 | 325,476 |
| 1,000 | 121,600 | 76,667 | 104,920 |
| 10,000 | 18,347 | 10,446 | 19,200 |

**Denied UDP (implicit deny), packets/s sent into the drop**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 981,299 | 1,041,971 | 950,579 |
| 100 | 701,235 | 1,106,688 | 992,819 |
| 1,000 | 207,565 | 1,017,907 | 935,117 |
| 10,000 | 25,498 | 957,901 | 905,984 |

**CPU busy during the drop flood, % of all CPUs**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 26.2 | 29.8 | 33.9 |
| 100 | 29.1 | 26.6 | 27.2 |
| 1,000 | 27.5 | 33.4 | 33.7 |
| 10,000 | 30.7 | 26.3 | 28.1 |

**New TCP connections per second**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 25,387 | 21,205 | 22,923 |
| 100 | 24,285 | 23,011 | 23,891 |
| 1,000 | 18,676 | 16,249 | 16,644 |
| 10,000 | 5,910 | 4,638 | 6,139 |

**UDP round trip p50, microseconds**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 104 | 115 | 112 |
| 100 | 105 | 112 | 113 |
| 1,000 | 159 | 161 | 164 |
| 10,000 | 286 | 282 | 285 |

**UDP round trip p99, microseconds**

| Entries | nftables | XDP native | XDP generic |
|---:|---:|---:|---:|
| 10 | 214 | 203 | 214 |
| 100 | 185 | 201 | 200 |
| 1,000 | 223 | 233 | 229 |
| 10,000 | 420 | 393 | 454 |

### With one queue per veth

The first run used veths with one queue. With native XDP, a veth handles every received
packet in the NAPI poll of its queues. With one queue, all four senders' packets were
processed on one CPU, and permitted traffic suffered far more:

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

**Denied UDP (implicit deny), packets/s sent into the drop**

| Entries | nftables | XDP native |
|---:|---:|---:|
| 10 | 939,469 | 1,566,003 |
| 100 | 715,878 | 1,548,646 |
| 1,000 | 214,989 | 1,550,694 |
| 10,000 | 25,702 | 1,472,051 |

DOCKER_VM_PLACEHOLDER
