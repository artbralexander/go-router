# Quality of service

bgprouter configures QoS the way IOS does, with the Modular QoS CLI (MQC):

- a **class-map** classifies packets (DSCP, precedence, an access list, the IP version,
  the packet length);
- a **policy-map** says what happens to each class: a guaranteed or priority share of the
  link, a shaper, a policer, a DSCP marking, the queue discipline;
- **`service-policy output|input NAME`** attaches a policy-map to an interface.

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
kernel has. Upload is what an output policy controls; for download, shape on the LAN
interface (its output) to slightly below the downlink rate.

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
| `match protocol ip`, `match protocol ipv6` | the IP version (NBAR application names are not supported) |
| `match packet length [min N] [max N]` | the IP packet length in bytes |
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
| `police cir BPS [bc BYTES] [conform-action A] [exceed-action A]` | a policer; `A` is `transmit`, `drop` or `set-dscp-transmit DSCP`. `police BPS` is accepted too | defaults: `conform-action transmit`, `exceed-action drop`, `bc` a quarter second at the CIR (at least 1500 bytes) |
| `set dscp V` / `set precedence V` | rewrite the DSCP (IPv4 and IPv6); `set precedence P` writes the class selector `csP` | |
| `fair-queue` | fq_codel in the class | |
| `fair-queue cake` | cake in the class (extension) | needs the kernel's `sch_cake` |
| `random-detect` | RED (adaptive, hard drop) | not with `fair-queue` |
| `queue-limit N [packets]` | the queue length; with no queue discipline a FIFO of N packets | not with `fair-queue cake` |
| `service-policy NAME` | a child policy for the packets of this class | two levels at most; a child with queuing needs `shape average` in the parent class |

Rules the validation enforces, with a message naming the policy and the class: one of
`bandwidth` and `priority` per class; kbit/s and percent are not mixed in one policy;
`bandwidth` plus `priority` percentages add up to 100 at most, and so do `bandwidth
remaining` ones; a policy cannot contain itself.

### Attaching

`service-policy output NAME` and `service-policy input NAME` on an interface (any
interface the kernel has: Ethernet, VLAN subinterfaces, PPP, tunnels, WireGuard). An
input policy can only police and mark: Linux, like IOS, has no queue on input, and the
validation says so. An output policy without queuing commands (only `police` and `set`)
installs no queues either.

## How it works

Classification is done once, by nftables, in the table `inet bgprouter_qos`:

- **output** in a chain on `postrouting` at the `mangle` priority (before source NAT,
  so access lists see the private addresses), matched by `oifname`;
- **input** in a chain on `prerouting` at `mangle`, matched by `iifname`.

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
its rate as both guarantee and ceiling (HTB priority 0); `bandwidth` is a guarantee with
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

**Changes.** The `qos` unit replaces the nftables table atomically on every change. On
an interface whose queue plan changed, it removes its own tree and builds the new one
(a few milliseconds without queuing on that interface); the other interfaces are not
touched.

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
- `show policy-map [NAME]`, `show class-map [NAME]`: the configuration.
- `GET /api/qos`: all of it as JSON.
- On the router: `nft list table inet bgprouter_qos`, `tc -s class show dev IF`,
  `tc -s qdisc show dev IF`.

## VPP dataplane

Under `dataplane vpp`, a port with a `service-policy` is a kernel port: `show dataplane`
gives the reason `service-policy (QoS)`. VPP's policer and QoS plugins are not
programmed; the kernel's queues and nftables do the work for that port.

## Limits and differences from IOS

- **Policer bucket.** nftables' byte limiter keeps one second at the CIR in its bucket on
  top of `bc`, so after an idle period a policed class can send up to `CIR x 1 s + bc` at
  once. The long-term rate is the CIR. IOS's bucket is `bc` alone.
- `set precedence` writes the whole DSCP (`csP`), not only the three precedence bits.
- No `match cos`, `match vlan`, `match input-interface`, `match qos-group`, `match
  protocol` with NBAR applications, `match class-map`; no `set cos`, `set qos-group`;
  no `priority level`, `bandwidth remaining ratio`, `shape peak`, two-rate policers
  (`pir`, `violate-action`), `police` percentages, `random-detect dscp-based`; no
  three-level hierarchies. Ingress shaping (an IFB device) is not offered: shape the
  download on the LAN side's output instead.
- `fair-queue cake` needs `sch_cake`, which the VM image's kernel has and the Docker
  lab's WSL2 kernel does not; there the queues are not installed and `show policy-map
  interface` reports the tc error. `lab/qos-vm.sh` runs the QoS lab in the VM image, where
  the cake checks run.
- Locally generated packets are classified too (output), unlike IOS, which sends its own
  control traffic outside the policy. Put routing protocol traffic in a class of its own
  (`match dscp cs6`) if the link is shaped hard.
- QoS counters reset when the QoS configuration, or an access list it uses, changes (the
  table is replaced).

## Testing

Unit tests (`go test -run QoS .`): the grammar and its round trip, validation, the
nftables script, the rates and the tc commands, the unit against a fake tc (only `4242:`
roots removed, unchanged interfaces untouched, a missing device reported and rebuilt by
the keeper), the show output and `configure terminal`, the VPP port mode.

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

The WSL2 kernel has no `sch_cake`, so there the cake section only checks that the failure
is reported. `bash lab/qos-vm.sh` (in a private Docker daemon; `/dev/kvm` makes it fast)
builds the VM image, boots it under QEMU and runs the same script inside, where cake is
checked with traffic: a 3 Mbit/s cake root holds TCP at the rate, two TCP flows share it
evenly (each 35-65 %), and a sparse flow stays fast (< 60 ms) beside a bulk flow.
