# Experimental plan: routing offload on the Agilio CX

Status: a plan, not implemented. Written 2026-12-25 from the mainline kernel sources.
Nothing has been run on a card.

Plain IPv4 and IPv6 forwarding between eight 10G ports can probably run entirely on the
card, for a routing table of modest size. Linux keeps the control plane and every packet
the card has no rule for.

## What decides how much

- **No automatic route offload.** go-router must write and maintain TC flower rules itself.
- **No longest-prefix match to rely on.** The driver drops rule priority, so rules must
  never overlap.
- **No "TTL minus one".** Each rule must match one incoming TTL and write the next value.
- **No features on the side.** A packet forwarded by the card skips the kernel's firewall,
  NAT, QoS and counters.

## Setup and packet path

One Agilio CX 2x40GbE, both cages split into four 10G ports, running the flower firmware.
Each port appears in Linux as a representor interface, which go-router configures like any
other.

1. A frame arrives on one of the eight ports.
2. **A rule matches:** the card rewrites the MAC addresses and TTL, fixes the checksum and
   sends it out of another port. It never reaches the host.
3. **No rule matches:** the frame arrives on the representor and Linux routes it.

A missing rule costs speed and not reachability. A wrong or stale rule does cost
reachability.

## Feature by feature

| Function | Where | Notes |
| --- | --- | --- |
| IPv4 and IPv6 unicast forwarding | Card | MAC rewrite, TTL or hop limit, checksum |
| Tagged subinterfaces | Card | Match the tag, then pop or push |
| Static, connected and IGP routes | Card | As non-overlapping rules |
| Full BGP table | Mostly Linux | Only active destinations could be cached on the card |
| VRFs | Card | Each port's rules come from its own VRF |
| Equal-cost paths | Card, with work | No multipath action found; split by masked source address |
| Bonded output ports | Card | The driver supports bond outputs |
| VXLAN, GENEVE, GRE, MPLS | Card, later | The driver has the actions |
| Policing | Card, later | Meters, drop on exceed only |
| Stateful NAT and connection tracking | Card, later | Needs TC conntrack rules written by go-router |
| nftables flowtable `hardware-offload` | Linux | The card's driver refuses this binding |
| Access lists, zone firewall, QoS shaping | Linux | The first version leaves such ports without offload |
| IPsec, WireGuard, PPPoE | Linux | No matching actions in the driver |
| Routing protocols, ARP, ND, ICMP, TTL expiry | Linux | No rule matches them |
| Fragments, packets over the MTU | Untested | Firmware behaviour |

The flowtable row follows from the source: nftables binds a flowtable with `TC_SETUP_FT`,
and `nfp_flower_setup_tc` handles only `TC_SETUP_BLOCK`. It was not tried, and the step in
between (`nfp_app_setup_tc`) was not read.

## Turning routes into rules

One route, one input port and one incoming TTL (untested):

```sh
tc qdisc add dev <in> clsact
tc filter add dev <in> ingress protocol ip flower skip_sw \
  dst_mac <in-mac> dst_ip 10.2.0.0/24 ip_ttl 64 \
  action pedit ex munge eth src set <out-mac> munge eth dst set <nexthop-mac> \
    munge ip ttl set 63 pipe \
  action csum ip4h pipe \
  action mirred egress redirect dev <out>
```

- **TTL:** `ttl add` becomes `FLOW_ACTION_ADD`, which the driver rejects, so only `set`
  works. Rules exist for the TTL values actually seen. TTL 0 and 1 get none, so Linux
  sends the ICMP error.
- **Overlaps:** split the table into disjoint prefixes. A /24 inside a /16 turns the rest
  of the /16 into eight separate prefixes.
- **Large tables:** install a /32 or /128 on demand for each active destination, and expire
  it when idle.
- **Count:** prefixes x input ports x TTL values. 100 prefixes, 8 ports and 4 TTLs give
  3,200 rules.
- **Updates:** remove the hardware rule before the route or neighbour changes in Linux.
  Flush all rules at start, because rules outlive a crashed daemon.

The backend follows the pattern of the VPP dataplane ([vpp_fib.go](../../vpp_fib.go)): a
second receiver of every change through the `FIB` interface ([rib.go](../../rib.go)), plus
neighbour and link events. Ports with a feature the card would bypass are excluded, with
the reason shown, as `show firewall acceleration` does ([fwaccel.go](../../fwaccel.go)).
The existing eBPF classifiers on a port ([tcprog.go](../../tcprog.go)) never see packets
the card forwards, so they count as such a feature.

## Stages

1. **Bring up the card.** Flower firmware, `devlink port split` on both cages, eight
   representors, a tester on two ports.
2. **Hand-written rules.** One routed flow each way. Check `in_hw`, captures, TTL,
   checksum, that TTL 1 reaches Linux, and both IP versions. Go or no-go.
3. **Limits.** Add rules until one is refused. Record rule count, distinct mask count,
   insert rate, and line rate at 64 and 1518 bytes. Try overlapping prefixes.
4. **go-router backend.** IPv4 connected and static routes, disjoint prefixes, neighbour
   changes, `show` output with exclusions.
5. **Widen.** IPv6, tagged subinterfaces, IGP routes, VRFs, counters.
6. **Only if needed.** On-demand cache for large tables, then connection tracking and NAT,
   then tunnels.

Each code stage gets unit tests with a fake rule writer and a traffic check on the card.
Route-withdraw and next-hop-change tests must show no traffic sent to the old next hop.

## Risks and open questions

- **Capacity is unknown.** The driver limits distinct masks to about 256, and IPv6 prefix
  lengths could use many of them. The total rule count is set by the firmware.
- **Overlap behaviour is unknown.** The design assumes the worst.
- **The firmware was not reviewed.** Checksums, fragments and MTU need testing.
- **VPP.** The repository requires each feature on both dataplanes. This offload only makes
  sense on the kernel one, which needs an agreed exception.
- **Hardware.** It needs a host with the card; a VM without it cannot test any of this.

## Sources

- [nfp action.c](https://github.com/torvalds/linux/blob/master/drivers/net/ethernet/netronome/nfp/flower/action.c)
- [nfp offload.c](https://github.com/torvalds/linux/blob/master/drivers/net/ethernet/netronome/nfp/flower/offload.c)
- [nfp metadata.c](https://github.com/torvalds/linux/blob/master/drivers/net/ethernet/netronome/nfp/flower/metadata.c)
- [nfp conntrack.c](https://github.com/torvalds/linux/blob/master/drivers/net/ethernet/netronome/nfp/flower/conntrack.c)
- [act_pedit.c](https://github.com/torvalds/linux/blob/master/net/sched/act_pedit.c)
- [nf_flow_table_offload.c](https://github.com/torvalds/linux/blob/master/net/netfilter/nf_flow_table_offload.c)
- [Netronome OVS-TC guide](https://help.netronome.com/support/solutions/articles/36000081172-agilio-open-vswitch-tc-user-guide)
