# L2VPN: Ethernet pseudowires and VPLS

bgprouter carries Ethernet between sites over its MPLS core, or over plain IP with
[L2TPv3](#l2tpv3-pseudowires), in these ways:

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
| either of them with `encapsulation l2tpv3` | manual | L2TPv3, RFC 3931, or none (`manual`) | the same, or the session IDs |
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

## Attachment circuits that disappear and come back

A port or subinterface of an `xconnect` or a bridge domain can be deleted and made again, by
its driver, a hypervisor or a container runtime. Within three seconds the router attaches the
pseudowire or the bridge domain to the new device; the log says `the attachment circuit is a
new device`.

## L2TPv3 pseudowires

With `encapsulation l2tpv3` a pseudowire runs over plain IPv4 instead of MPLS (RFC 3931,
RFC 4719): Ethernet frames in IP protocol 115, between any two addresses that reach each
other. It needs no `mpls ip`, no LDP and no labels in the core, only a route. Use it to
join sites over a network that carries only IP. It is one more kind of pseudowire: `xconnect`,
VFI members, `pw-etherN`, bridge domains, counters and the `show l2vpn` commands work as
with MPLS.

```
l2tp-class CORE
 digest secret S3cret hash sha
 cookie size 8
!
pseudowire-class SITES
 encapsulation l2tpv3
 protocol l2tpv3 CORE
 ip local interface Loopback0
!
interface eth1
 xconnect 192.0.2.2 100 encapsulation l2tpv3 pw-class SITES
```

The peer has the same with the addresses exchanged. `ip local interface` is required: its
primary IPv4 address is the source, and the address the peer must name in its `xconnect`.
When the interface is in a VRF, the pseudowire runs in that VRF.

### Signalled sessions

A router that stops closes its control connections (StopCCN) and waits up to 2.5 s for the
peers to confirm it, long enough to send a lost message again; a peer that does not get it
notices with its keepalive.

Between two addresses there is one control connection, which carries one session per
pseudowire. Either side opens it; when both do at once, the tie breakers decide. The two
ends must agree on:

- the VC ID, sent as the Remote End ID in decimal digits, as IOS does (four octets are
  understood too);
- the pseudowire type: `vc type ethernet` (the default) or `vc type vlan`;
- the MTU, when both send it (RFC 4667);
- the digests and the password of the `l2tp-class`.

Everything else is told to the other side: session IDs (random), the cookie each side
wants to receive, sequence numbers, and whether the attachment circuit is up. A circuit
that fails takes the pseudowire down at the other end too, and the session stays.

All pseudowires between the same two addresses share the connection, and so must use the
same `l2tp-class`. One with another class stays down and says so. For different settings
use another `ip local interface`.

A change of timers applies in place. A change of the secrets, the host name or `hidden`
opens the connection again; a change of the MTU, the type, the cookie size or the sequencing
opens only the session again. `hello` (60 seconds) finds a dead peer after the
retransmissions, with the defaults up to 3 minutes; lower `hello` and `retransmit retries`
to be faster.

### Manual sessions

`xconnect ... encapsulation l2tpv3 manual` uses session IDs and cookies from the
configuration and no signalling, for a peer without the control protocol, such as Linux:

```
pseudowire-class STATIC
 encapsulation l2tpv3
 protocol none
 ip local interface Loopback0
!
interface eth2
 xconnect 192.0.2.3 101 encapsulation l2tpv3 manual pw-class STATIC
  l2tp id 101 201                        ! ours, the peer's
  l2tp cookie local 8 1 2                ! expected: low half, high half
  l2tp cookie remote 8 3 4               ! sent
```

The other end with `ip l2tp`, whose cookies are written as the octets on the wire (the
high half first), and whose default sublayer must be turned off:

```
ip l2tp add tunnel tunnel_id 1 peer_tunnel_id 1 encap ip local 192.0.2.3 remote 192.0.2.1
ip l2tp add session name l2 tunnel_id 1 session_id 201 peer_session_id 101 \
  cookie 0000000200000001 peer_cookie 0000000400000003 l2spec_type none
ip link set l2 mtu 1500 up
```

The MTU matters: Linux gives `l2` one that fits the path without fragments (below 1500)
and drops received frames that are larger, so small pings pass and full-size ones do not.

With `sequencing` in the class the L2-specific sublayer is used, and Linux needs
`l2spec_type default` and `seq`. A manual pseudowire is up while its circuit is; `l2tp
hello CLASS` keeps a control connection to the peer as a keepalive, when the peer has
one too.
It stays up when the route to the peer goes, but needs that route to come up: until there is
one, the router tries again every few seconds.

### Security

L2TPv3 does not encrypt. Over a network that others can read or write, run it inside
IPsec ([ipsec.md](ipsec.md)) or WireGuard.

- **`digest secret`** authenticates every control message (HMAC-MD5 or, with `hash sha`,
  HMAC-SHA1) with nonces of both ends. Without a secret anybody who can send from the
  peer's address can delay or prevent the setup. Two `digest` lines change the secret without
  an interruption: add the new one on both ends, then remove the old one.
- **The cookie** is what protects the data: the kernel takes a packet with a known
  session ID. Use `cookie size 8`: it is random for each session, so an outsider would
  have to guess 64 bits. Without a cookie, somebody who can forge the peer's
  address has to guess the session ID only.
- **`hidden`** obscures session IDs, cookies and VC IDs in the control messages with the `password`
  (or the first digest secret), against somebody who reads them on the way. It uses MD5 as the RFC demands:
  a help, not encryption.
- **Packets from other addresses are dropped**: the table `ip bgprouter_l2tp` lets protocol
  115 to a local interface's address in from configured peers only.
- **Floods**: at most 5 connection requests a second are answered per peer (10 in a burst), at
  most 8 may be half open, for 30 seconds. An established connection is replaced only by
  one that completed its handshake, never by a request alone. Requests refused and
  failed digests are counted in `show l2tp tunnel all`.
- Secrets and cookies are hidden like every secret in `show running-config` for users
  without privilege, in archives and in the API; `show l2tp` tells the length of a cookie only.

### Outer header and MTU

`ip tos value` and `ip ttl` set the outer header (default 0 and the system's TTL). The
overhead over the customer's IP packet is 14 (Ethernet) + 20 (IP) + 4 (session ID) + the
cookie (0, 4 or 8) + 4 with sequencing, and 4 more for a VLAN pseudowire: 46 with an
8-byte cookie. Packets that are too large for the core are fragmented by this router and put together
by the peer, which costs performance: a core MTU of 1550 avoids it.

`ip pmtu` or `ip dfbit set` puts the DF bit in the outer header, and the router learns the
path's MTU from the ICMP messages that come back. It then fragments to that size
itself, so that no router on the path has to. It sends no ICMP to the customer: a pseudowire carries
frames, not only IP. The kernel's L2TP cannot set the bit itself: a small tc program on the
devices that lead to the peer does it (`tc filter show dev IFNAME egress` lists `bgpr_l2tp_df`; it
follows the route within 3 seconds), and up to Linux 7.2 a rule of the table `ip bgprouter_l2tp` as well.
Linux 7.3 no longer lets nftables write that field. On such a kernel, packets that
leave the router with an MPLS label or through a crypto map carry no DF bit, as without
`ip pmtu`. (On IOS `ip pmtu` also makes the router drop and answer large customer
packets with their DF bit.)

### Dataplane

The kernel's own L2TP carries the data (modules `l2tp_ip` and `l2tp_eth`, loaded on
demand; the VM image has them). Each pseudowire has a kernel tunnel with one session,
whose device `l2pwNt` is cross-connected to the outer end `l2pwNo` by the same eBPF program as
an xconnect. The socket of the tunnel belongs to the router process, so the kernel removes the
session when the process ends, however it ends.

With VPP, L2TPv3 stays in the kernel: the ports of the attachment circuits run in kernel mode
(`show dataplane`: `L2VPN attachment circuit (L2TPv3, which VPP has over IPv6 only)`; a `vfi` with one L2TPv3 member runs in the kernel with all its members), and the core ports stay in VPP, which hands packets for the router's
own addresses (IP protocol 115, fragments put together) to Linux. `lab/vpp/services.sh` checks this with traffic, over a
core port that VPP forwards and over one in kernel mode. The VPP `l2tp` plugin does L2TPv3 over IPv6 only, so it is not used.

## Pseudowire options

The control word, `no status` and MAC withdrawal belong to MPLS; an L2TPv3 pseudowire
ignores them.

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

A bridge domain with pseudowires can also have an EVPN instance or a VNI:
[evpn-multisite.md](evpn-multisite.md) moves a VPLS to EVPN, or joins it to a VXLAN fabric.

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
- **Decapsulation**: `bgpr_pw_dec`, an XDP program on every `mpls ip` interface, in the
  network card's driver or in the kernel's generic hook ([which](#the-hook-of-the-decapsulation)).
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
peer`). One that is up and loses its path goes down after a second: the routing protocol may
have another path by then, and a pseudowire that goes down makes the bridge domain forget the
MAC addresses behind it and takes the carrier from a `pw-ether` interface. Per-pseudowire counters (packets, bytes, drops, frames dropped for lack of a
neighbor entry for the next hop) are kept in the eBPF maps and shown by
`show l2vpn atom vc detail`.

### The hook of the decapsulation

The program that takes received pseudowire and EVPN frames off a core interface runs in one
of three places. `show l2vpn core` says where, per interface, and why.

| Hook | Where | Used for |
|---|---|---|
| `native` | in the network card's driver, before the kernel makes a packet of the frame | network cards whose driver has XDP, virtio included |
| `generic` | in the kernel, after it made one, which then needs room in front and is often copied | software devices (veth, tap, bond), drivers without XDP, kernels before Linux 6.3 |
| `tc` | behind the VLAN and MACsec processing | interfaces with VLAN subinterfaces or MACsec, whatever is configured |

```
l2vpn xdp-mode auto|native|generic        ! default auto
```

- `auto` chooses as in the table. `native` asks for the driver on software devices and older
  kernels too. `generic` never uses the driver. A driver that refuses (it has no XDP, or the
  MTU is too large for it) gets the generic hook, with the reason in `show l2vpn core`.
- The choice is made once per interface. It changes only with the command, when the device is
  another one, or when VLAN subinterfaces or MACsec come or go.
- **Changing the hook can take the link down for a moment**: many drivers set up their queues
  again when a program is attached to them or removed. With `auto` this happens when the
  first pseudowire or EVPN instance starts and when the last one goes.
- While a driver decapsulates, the inner ends of the veth pairs (of pseudowires, EVPN over
  MPLS and [multicast VPNs](mvpn.md)) have GRO on and a
  receive queue per CPU: without GRO they take no frames from a driver. If a pair cannot do
  it, all interfaces go to the generic hook and the log says
  `l2vpn: decapsulation moves to the generic hook`.
- **Mirrors, samples and captures** on a core interface (`monitor session`, sFlow, packet
  capture) do not see the frames that XDP takes, in the driver or in the generic hook. With
  `tc` a capture and sFlow see them.
- An interface can have one XDP program. One of somebody else, or the MPLS fast path
  (`mpls forwarding backend ebpf-xdp`), keeps pseudowires from receiving there; `show l2vpn`
  has the error.

**What it brings**, measured with `lab/l2vpn-xdp/run.sh`: a pseudowire between two virtual
machines on one host (virtio, 4 queues and CPUs), on a shared machine, so the numbers vary by
tens of percent from run to run. **No physical card was measured.** If a
card does worse with its driver's hook, or its driver misbehaves, turn the choice off with
`l2vpn xdp-mode generic`: that is what every release before had. Medians of three rounds at
the receiver, from one run:

| Traffic | `generic` | `native` |
|---|---|---|
| TCP through the pseudowire, 1 flow | 728 Mbit/s | 1434 Mbit/s |
| TCP through the pseudowire, 8 flows | 921 Mbit/s | 2224 Mbit/s |
| Plain IP on the same port, TCP, 1 flow (3992 Mbit/s without a program) | 1554 Mbit/s | 4307 Mbit/s |

Small frames (64 bytes) gave no steady result there: `native` was faster in two runs (364 to
235 and 250 to 193 thousand frames per second) and slower in one (160 to 220). Between veth
devices it was 7 to 33 % faster at every frame size. The generic hook also costs the port's
ordinary traffic, as the last row shows.

virtio leaves checksums between machines of one host unfinished. XDP in its driver turns that
off, so the host finishes them: all frames arrived with good checksums, those with an
unfinished inner checksum too. A virtio device that cannot turn it off refuses the program,
and the generic hook is used.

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

L2TPv3 is tested against the Linux kernel (`ip l2tp`, static sessions with cookies and
sequencing) and against freeRtr (signalled sessions, opened from either side), and
Wireshark checks the messages and digests. freeRtr has no digests and no cookies, so
these are tested in signalling only between bgprouters. Its client (`vpdn`) cannot give way
when both routers connect at the same moment: such a session needs up to a minute to come up, or
use its `server l2tp3`, which is up at once. It has not been tested against Cisco IOS.

## Limitations

- At most two transport labels under the pseudowire label.
- PEs are IPv4 only (router IDs, peers and next hops).
- No VCCV and no BFD over pseudowires. A peer's VCCV capabilities are shown, but not
  used.
- No pseudowire redundancy (backup peers).
- L2TPv3: IPv4 peers and Ethernet pseudowires only; directly over IP, not over UDP; no
  `ip tos reflect`; no RFC 2661 style `authentication` (use `digest`); no BGP or LDP
  auto-discovery. In a VRF the kernel chooses the source address of the data by the route,
  so the local interface must be the one toward the peer; a loopback in a VRF is refused with a
  reason.
- PW type 4 on a port (not a subinterface) carries the CE's tags unchanged. The router
  adds or removes no tag.
- The decapsulation program is an XDP program. It cannot share an interface with
  another XDP program, such as the MPLS XDP fast path
  (`mpls forwarding backend ebpf-xdp`/`hybrid`). The router reports an error for that
  interface (`show l2vpn`, and a log line), and pseudowire packets arriving there are
  not received.
- Route targets and VPLS IDs take the `ASN:NN` form only.
- `tcpdump` on a core interface does not show received pseudowire frames that the XDP
  program takes: XDP, in the driver or generic, runs before the capture point. Capture on the
  pseudowire's outer end (`l2pwNo`, decapsulated frames) or on the remote side.
- The core MTU must carry the customer frame plus 22 bytes (Ethernet, pseudowire label,
  control word) and 4 more per transport label or core VLAN tag: 1522 or more for
  1500-byte customer frames. Over a 1500-byte core the largest customer frame is 1492
  bytes (IP MTU 1478 on the CEs). Larger frames are dropped at the core interface, and
  TCP between the CEs stalls unless their MTU or MSS is lowered.
- Kernel requirements: XDP (`auto` uses the driver only from Linux 6.3 on), the tc `clsact` qdisc and the
  `bpf_skb_change_head` helper.
