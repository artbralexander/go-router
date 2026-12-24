# L2VPN: Ethernet pseudowires and VPLS

bgprouter carries Ethernet between sites over its MPLS core in two ways:

- **Point-to-point pseudowires** (`xconnect`, EoMPLS, RFC 4447 and RFC 4448). One port,
  or one VLAN subinterface, is joined to a pseudowire to one remote PE.
- **A pseudowire that ends in the router** (`interface pw-etherN`). The circuit is an
  interface of the router itself, with its own addresses, instead of a port to a CE.
- **VPLS** (RFC 4761, RFC 4762, RFC 6074). A VFI is a full mesh of pseudowires to the
  other PEs of a VPN. With local ports it forms a bridge domain, a learning bridge that
  spans the sites.

The [configuration](configuration.md#l2vpn-pseudowires-and-vpls) section lists the
commands. [cli-reference.md](cli-reference.md#l2vpn) lists the `show` commands, and
[operations.md](operations.md#l2vpn-pseudowires-and-vpls) covers log lines and
troubleshooting. This document explains how the feature works and where its limits are.

## Signalling

Each kind of pseudowire is signalled differently:

| Configured as | Discovery | Signalling | Pseudowire identity |
|---|---|---|---|
| `xconnect PEER VCID` | manual | LDP, FEC 128 (PWid), RFC 4447 | peer + VC ID |
| VFI `member PEER` | manual | LDP, FEC 128, RFC 4762 | peer + `vpn id` as VC ID |
| VFI `autodiscovery bgp signaling ldp` | BGP auto-discovery, RFC 6074 | LDP, FEC 129 (generalized PWid) | AGI + SAII + TAII |
| VFI `autodiscovery bgp signaling bgp` | BGP, RFC 4761 | BGP label blocks | VE IDs |

LDP pseudowires need a targeted LDP session to the peer. The router sets up that session
by itself for every peer that a pseudowire names; no `mpls ldp neighbor ... targeted` is
needed. Both auto-discovery modes use the BGP family `l2vpn vpls` (AFI 25, SAFI 65), so the
BGP sessions to the other PEs need `address-family l2vpn vpls` / `activate`.

### BGP auto-discovery with LDP (RFC 6074)

Each PE advertises one route per VFI: RD and its own PE address (`l2vpn router-id`, by
default the LDP router ID), with the VFI's export route targets and the VPLS ID (the
`vpls-id`, in the L2VPN Identifier extended community). The route of a remote PE that carries an imported
route target makes that PE a member. The router then signals a FEC 129 pseudowire to it:

- **AGI** (attachment group identifier): the VPLS ID, type 1, 8 octets: the L2VPN
  Identifier extended community as it is sent in BGP, type octets included
  (`000a fdef 0000 012c` for `65007:300`). This is what Cisco IOS XE sends; the AGIs of
  the two ends must be equal for the pseudowire to come up.
- **SAII**: our router ID; **TAII**: the remote PE's router ID (AII type 1, an IPv4
  address).

Both PEs know both ends this way, so no VC ID has to be agreed on.

On the wire, RFC 6074 gives the auto-discovery NLRI a two-octet length in bytes (12).
Cisco IOS XE sends a one-octet length in bits (96, shown as `/96`), and we send the same
form, which the Cisco accepts. Received routes are decoded in any of these forms, and
RFC 4761 label blocks with a length of 17 bytes or 136 bits.

### BGP signalling (RFC 4761)

Every site of a VFI has a VE ID (`ve id`), unique in the VPN. A PE advertises label
blocks: a route with RD, its VE ID, a VE block offset (VBO), a block size (VBS, the
`ve range`) and a label base. A block covers the VE IDs VBO to VBO+VBS-1, and assigns one
label to each.

- The label we **receive on** from remote VE *r* comes from our block that covers *r*:
  `local label = our base + r - our VBO`.
- The label we **send** to remote VE *r* comes from *r*'s block that covers our VE ID
  *v*: `label = remote base + v - remote VBO`.

Blocks are `ve range` labels long and start at the offsets 1, 1+range, 1+2·range, and so
on. The router allocates the block that holds its own VE ID, plus one block for each
other offset that a remote VE ID needs. With the default range of 10 and VE IDs 1 to 10,
one block is enough. If a site has VE ID 25, every PE also allocates the block for 21-30,
so VE IDs that are far apart cost extra labels and routes. The pseudowire to a remote VE
stays down, with the reason `waiting for a label block covering VE N`, until that PE
advertises a block covering our VE ID.

The Layer2 Info extended community carries the encapsulation (VPLS), the control-word
flag and the MTU. A remote site whose MTU or control word differs from ours stays down
with a mismatch reason. Two PEs with the same VE ID are a collision: the pseudowires to
both stay down (`VE ID collision`).

Defaults: RD, route targets and VPLS ID are `ASN:VPN-ID`, from the `router bgp` AS number.

## Ending a pseudowire in the router: pw-ether

`interface pw-etherN` (N is 1 to 9999) is an Ethernet interface whose other side is a
pseudowire. Put an `xconnect` on it, as on a port, and give it addresses: the router
itself is then the CE at this end, with no port, cable, namespace or extra device to
manage.

```
interface pw-ether1
 ip address 192.168.100.2 255.255.255.0
 xconnect 10.255.0.7 100 encapsulation mpls
```

It works like any other interface: addresses (IPv4 and IPv6), `vrf forwarding`, `mtu`,
routing protocols, firewall zones and static routes all apply. The remote end sees a
port-mode (type 5) pseudowire and needs nothing special; a Cisco xconnect on a
subinterface, or a BDI in a bridge domain, works as the peer.

- **What it is**: a veth pair with the alias `bgprouter:pw-ether`. `pw-etherN` is the
  interface you configure; its peer `pw-etherNo` is the pseudowire end, hidden from
  `show interfaces` and the running configuration. The encapsulation program sits on
  the hidden end exactly as on `l2pwNo`, and decapsulated frames are redirected into it,
  so they arrive on `pw-etherN`. There is no cross-connect program.
- **Lifetime**: the pair is made when the interface is configured and deleted when it is
  removed, by the `pw-ether` unit. Removing only the `xconnect`, or a pseudowire going
  down, keeps the interface and its addresses; the hidden end is set down, so
  `pw-etherN` loses its carrier (LOWERLAYERDOWN) with the pseudowire. As for a port
  whose cable is pulled, its connected routes stay in the RIB, which follows only the
  admin state; a routing protocol or BFD on the interface notices the loss of carrier
  or of its neighbors.
- **MTU**: the interface MTU (default 1500) is the MTU signalled to the peer, unless the
  `xconnect` gives its own `mtu`. The core must carry it plus the headers, as for any
  pseudowire.
- **Not allowed**: `vc type vlan` (there is no tag to carry), `pw-etherN` as a
  bridge-domain member, tunnel and layer 2 commands, and subinterfaces of it.
- A device named `pw-etherN` that the router did not make (no alias) is never touched:
  the unit fails with an error that names it.

## Pseudowire options

**Control word.** Without `control-word` or `no control-word`, the control word is
negotiated (RFC 4447 section 6.1): we offer it whenever the dataplane supports it, and
use it only if the peer offers it too. If the peer signals without the control word, we
withdraw our label and signal again without it (RFC 6723). `control-word` requires it,
so a peer without one stays down (`control word mismatch`); `no control-word` never
uses it. With BGP signalling there is no negotiation: the flag in Layer2 Info must match.

**Fault signalling.** By default, faults go in the PW Status TLV (RFC 4447 section
5.4.3), so the label stays advertised. A peer that does not send the TLV, or a class with
`no status`, gets label withdrawal instead: the label is withdrawn on a local fault and
advertised again when the fault clears.

**PW type.** `vc type ethernet` (type 5, the default) carries the frame as it arrives.
`vc type vlan` (type 4) is for VLAN attachment circuits: on a subinterface, the VLAN tag
is carried on the pseudowire. Both ends must use the same type
(`PW type mismatch` otherwise).

**MTU.** It is signalled, and it must be equal at both ends (RFC 4447), or the
pseudowire stays down with `MTU mismatch`.

## MAC withdrawal (RFC 4762 section 6.1)

When an attachment circuit of a bridge domain goes down, the router sends an LDP MAC
withdrawal on every LDP pseudowire of the VFI that is up, listing the MAC addresses that
had been learned on that circuit (up to 500 per message). The kernel forgets them as the
link goes down, so the router keeps the list from its previous pass (every 3 seconds or
on a change): a MAC learned less than a pass before the failure may be missing, and then
ages out normally. Nothing is sent when no MAC was learned on the circuit.

On receipt, a list flushes those addresses from the bridge domain; an empty list
flushes every MAC address of that VPLS except those learned from the sender (RFC 4762
section 6.1.1). The router never sends an empty list: for a failed circuit it would tell
the peers to keep exactly the addresses that became unreachable. The message is an
Address Withdraw with the FEC TLV and then the MAC List TLV (type 0x0404, U bit set).

Tested between bgprouter PEs (the receiver flushes the listed MACs at once). A Cisco
C1111 with IOS XE 17.15 accepted the message silently but did not flush anything, with
an empty list or with a list, and sent none itself when its bridge domain's BDI went
down: towards such a peer the MACs age out (300 s by default).

`no mac withdrawal` on a bridge domain stops sending. MAC withdrawal is not used with
BGP signalling.

## Split horizon

VPLS does not use spanning tree in the core. A frame received from one pseudowire must
never go out on another pseudowire of the same VFI. The router enforces this with the
Linux bridge: the inner end of every pseudowire is an *isolated* bridge port, and an
isolated port forwards only to ports that are not isolated (the attachment circuits).

## Dataplane

Linux MPLS forwarding carries only IP, so two small eBPF programs put Ethernet frames
under labels and take them out again. The kernel does everything else: bridging, MAC
learning, flooding, ageing and VLANs.

- **One veth pair per pseudowire**, `l2pwNo` (outer) and `l2pwNi` (inner). The inner end
  is a port of the bridge domain, or is cross-connected to the attachment circuit.
- **Encapsulation**: `bgpr_pw_enc` on tc ingress of the outer end. A frame the bridge
  sends into the pseudowire gets an Ethernet header, the transport labels, the
  pseudowire label and the control word, and is redirected out of the core interface
  toward the next hop.
- **Decapsulation**: `bgpr_pw_dec`, XDP in generic mode on every `mpls ip` interface.
  A frame whose bottom label is one of our pseudowire labels (possibly under an
  explicit null) loses its headers and is redirected into the pseudowire's outer end.
  Every other frame passes to the kernel unchanged.
- **Decapsulation on a VLAN parent**: an `mpls ip` interface that has VLAN
  subinterfaces (any of them, core or not) gets `bgpr_pw_dtc` on tc ingress (filter
  priority 0xbf00, MPLS unicast only) instead of the XDP program. Most NICs move the
  802.1Q tag into packet metadata before generic XDP runs, so XDP on the parent would
  see a tagged frame as untagged: it would take labelled frames meant for a
  subinterface, and the leftover tag would reach the CE. The tc program leaves every
  frame that carries a tag to the VLAN device, whose own program handles it after
  VLAN demultiplexing. It moves the frame in 256-byte copies, so it costs more per
  frame than XDP, and it drops (and counts) frames over 9472 bytes. The choice is
  checked on every pass, so adding or removing a subinterface later moves the
  decapsulation.
- **Cross-connect**: `bgpr_pw_xc` on tc ingress of a port-mode xconnect's attachment
  circuit and of the pseudowire's inner end redirects every frame to the other side.
  The pseudowire therefore carries all frames, including the link-local ones (LACP,
  LLDP, STP) that a bridge would keep.
- **pw-ether interfaces** use the same encapsulation and decapsulation on their hidden
  end `pw-etherNo`; see [above](#ending-a-pseudowire-in-the-router-pw-ether).
- **Bridge domains** are Linux bridges named `l2bdID`.
- **GRO and LRO are turned off** on attachment circuits, because an aggregated frame
  larger than the MTU cannot be encapsulated and would be dropped.
- Every device the router creates has the alias `bgprouter:l2vpn`. At startup, devices
  and decapsulation programs left by an earlier run are found by that alias and
  removed. Devices without the alias are never touched.

The transport labels come from the RIB: the labelled path to the peer's router ID. Without such a path the pseudowire stays down (`no labelled path to the
peer`). Per-pseudowire counters (packets, bytes, drops, frames dropped for lack of a
neighbor entry for the next hop) are kept in the eBPF maps and shown by
`show l2vpn atom vc detail`.

### With the VPP dataplane

With `dataplane vpp` ([vpp.md](vpp.md)) and `mpls forwarding backend vpp`, VPP forwards
pseudowires and VPLS ([how](vpp.md#ethernet-over-mpls)). `show dataplane` says `VPP, point-to-point service` or `VPP,
bridge-domain N` for their ports. Every `mpls ip` interface must be a VPP port that no other feature
puts in kernel mode; otherwise, or with another backend, everything here is
done by the kernel, and the core and the attachment circuits are in kernel mode.

These services stay in the kernel, with the reason in `show dataplane`. Only their attachment circuits are
in kernel mode; VPP hands the kernel the packets with their labels:

- A `pseudowire-class` or VFI with `control-word`: VPP can remove a control word but not add one.
  Without a setting (`auto`), a pseudowire in VPP does not offer the control word, and
  the peer agrees to go without. A peer that insists on one needs `control-word` here too.
- An attachment circuit that is a VLAN subinterface, a `pw-ether` interface or a port outside
  `dataplane vpp`, or that has a feature of the kernel.

VPP does not count what it sends into a pseudowire: `show l2vpn atom vc detail` says so
instead of giving a number.

## Interoperability

Tested against a Cisco IOS XE router in all three VPLS modes and with an EoMPLS
pseudowire: [l2vpn-interop.md](l2vpn-interop.md) has the results, and
[lab/l2vpn](../lab/l2vpn/README.md) the setup and configurations.

## Limitations

- At most two transport labels under the pseudowire label.
- PEs are IPv4 only (router IDs, peers and next hops).
- No VCCV and no BFD over pseudowires. A peer's VCCV capabilities are shown, but not
  used.
- No pseudowire redundancy (backup peers).
- PW type 4 on a port (not a subinterface) carries the CE's tags unchanged. The router
  adds or removes no tag.
- The decapsulation program is an XDP program. It cannot share an interface with
  another XDP program, such as the MPLS XDP fast path
  (`mpls forwarding backend ebpf-xdp`/`hybrid`). The router reports an error for that
  interface (`show l2vpn`, and a log line), and pseudowire packets arriving there are
  not received.
- Route targets and VPLS IDs take the `ASN:NN` form only.
- `tcpdump` on a core interface does not show received pseudowire frames that the XDP
  program takes: generic XDP runs before the capture point. Capture on the
  pseudowire's outer end (`l2pwNo`, decapsulated frames) or on the remote side.
- The core MTU must carry the customer frame plus 22 bytes (Ethernet, pseudowire label,
  control word) and 4 more per transport label or core VLAN tag: 1522 or more for
  1500-byte customer frames. Over a 1500-byte core the largest customer frame is 1492
  bytes (IP MTU 1478 on the CEs). Larger frames are dropped at the core interface, and
  TCP between the CEs stalls unless their MTU or MSS is lowered.
- Kernel requirements: generic XDP, the tc `clsact` qdisc and the
  `bpf_skb_change_head` helper.
