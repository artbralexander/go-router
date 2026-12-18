# L2VPN interoperability results

What was run against a Cisco router, what between bgprouter PEs only, and what is covered
only by unit tests. The setup is in [lab/l2vpn](../lab/l2vpn/README.md): two bgprouter
PEs (Alpine VMs under Hyper-V, Linux 6.12) and a Cisco C1111-8P with IOS XE 17.15.5,
one 1 Gbit/s core link, 1500-byte core MTU. How the features work is in
[l2vpn.md](l2vpn.md).

Levels used below:

- **Cisco**: run with real traffic between bgprouter and the Cisco.
- **bgprouter**: run with real traffic between two bgprouter PEs (kernel dataplane).
- **unit**: only in `go test` (codec, signalling state machines, eBPF programs in the
  interpreter and in a kernel with `BPF_PROG_TEST_RUN`).

## Point-to-point pseudowire (EoMPLS)

bgprouter port AC, Cisco dot1Q subinterface AC, LDP FEC 128, PW type 5.

| Test | Level | Result |
|---|---|---|
| Signalling: labels, MTU 1500/1500, control word negotiated on, PW Status TLV both ways, the Cisco's interface description received | Cisco | up |
| ARP, ICMPv4, ICMPv6 and neighbour discovery | Cisco | pass |
| Non-IP EtherType 0x88b5, unicast | Cisco | 100/100 frames |
| Broadcast, IPv4 multicast, IPv6 multicast, unknown unicast | Cisco | 50/50 each |
| 1514-byte frames | Cisco | 0/20: core MTU 1500 (largest frame 1492 bytes) |
| QinQ (two tags) | Cisco | 0/10: the Cisco subinterface matches exactly one tag |
| LLDP (01:80:c2:00:00:0e) | Cisco | 0/10, not delivered; not established which side drops it |
| TCP, single stream | Cisco | 910 Mbit/s towards bgprouter, 820 Mbit/s towards the Cisco |
| UDP, 750 Mbit/s offered | Cisco | 49,925 of 50,000 datagrams |
| CPU on the bgprouter PE during TCP | Cisco | router process about 1.3 %, softirq about 4 % of one core |
| On the wire | Cisco | pseudowire label with S=1 and TTL 255, zero control word (pcap) |
| Restart of the router process on the bgprouter PE | Cisco | 1 ping of 300 lost (0.2 s); LDP was down 9 to 12 s, the kernel state the process leaves kept forwarding |
| PW type 4 (`vc type vlan`), control word off, status TLV off | unit | not run against the Cisco |

### Ending the pseudowire in the router (`interface pw-ether1`)

The same VC to the Cisco, moved from a port to `interface pw-ether1` with an IPv4 and an
IPv6 address on the bgprouter PE; the CE behind the Cisco is unchanged.

| Test | Level | Result |
|---|---|---|
| Signalling with interface MTU 1500, then `mtu 1478` with `xconnect ... mtu 1500` | Cisco | up |
| Ping from the router itself, IPv4 and IPv6 | Cisco | 20/20 and 10/10 |
| Largest IPv4 packet with DF set | Cisco | 1478 bytes pass, 1479 do not (core MTU 1500) |
| TCP, single stream, from the router itself | Cisco | 820 Mbit/s |
| `no xconnect`, then the `xconnect` again | Cisco | interface and addresses kept, LOWERLAYERDOWN; 5/5 pings once back |
| Frames and a ping answered by the router's own stack, two pw-ether interfaces over a core link | bgprouter (kernel test) | pass |

## VPLS, manual LDP (RFC 4762)

Three PEs, full mesh of FEC 128 pseudowires: two bgprouter, one Cisco (BDI as its CE).

| Test | Level | Result |
|---|---|---|
| Six pseudowires up | Cisco | up |
| IPv4 and IPv6 ping between every pair of CEs | Cisco | pass |
| Unicast non-IP, broadcast, IPv4 and IPv6 multicast, unknown unicast, PE1 to PE3 | bgprouter | 100/100, 50/50 each |
| Largest frame over a 1500-byte core with a VLAN-tagged core link | bgprouter | 1492 bytes |
| TCP PE1 to PE3 (CE MTU 1478) | bgprouter | 3.0 Gbit/s |
| UDP, 1,780 Mbit/s offered | bgprouter | 18,884 of 20,000 datagrams |
| Split horizon (pseudowire ports isolated in the bridge) | unit | pass (configuration of the bridge ports; forwarding between pseudowires not measured) |
| MAC withdrawal sent when an AC goes down | bgprouter | the other PE flushed the listed MAC at once |
| MAC withdrawal to the Cisco | Cisco | ignored: the Cisco kept the MAC until it aged out, for both an empty and a listed withdrawal; it sent none itself |

## VPLS, BGP auto-discovery + LDP signalling (RFC 6074, FEC 129)

| Test | Level | Result |
|---|---|---|
| Auto-discovery routes exchanged, each PE found the two others | Cisco | pass |
| FEC 129 pseudowires (AGI, SAII, TAII) | Cisco | up, control word on, MTU 1500 |
| IPv4 and IPv6 ping, all three PEs | Cisco | pass |

Interop needed two changes, both now in the code: the Cisco encodes the NLRI length as
one octet in bits (`/96`) rather than the two octets in bytes of RFC 6074, and uses the
L2VPN Identifier community, type octets included, as the AGI. Before these, the
sessions reset on every UPDATE ("UPDATE Message Error, subcode 9"), and the
pseudowires never matched.

## VPLS, BGP signalling (RFC 4761)

| Test | Level | Result |
|---|---|---|
| Label blocks exchanged, VE IDs 1, 3 and 7, labels consistent at all three PEs | Cisco | pass |
| IPv4 and IPv6 ping, all three PEs | Cisco | pass |
| Several label blocks (VE IDs beyond the first block), VE ID collision, block not covering us, control word and MTU mismatch | unit | pass |
| Route reflection of VPLS routes | - | not tested |

On the Cisco, `neighbor X suppress-signaling-protocol ldp` is needed for BGP
signalling, and it turns off LDP signalling for BGP auto-discovery towards that
neighbor. The two modes could not run with the Cisco at the same time.

## Problems found and fixed during these tests

| Problem | Fix |
|---|---|
| Decapsulation by generic XDP on a core interface with VLAN subinterfaces took frames meant for a subinterface, and the leftover VLAN tag reached the CE | tc decapsulation on such interfaces |
| TCP over a pseudowire from a local veth CE failed (partial checksums) | checksum and TSO offload off on the pseudowire's veth pair |
| Hundreds of BGP UPDATEs a second for unchanged VPLS routes | only changed routes are given to BGP |
| Thousands of session resets a minute against a peer whose UPDATEs were rejected | BGP peer oscillation damping |
| MAC withdrawal sent an empty list (meaning "keep the MACs learned from me") | the list of MACs learned on the failed circuit, RFC 4762 encoding |
| A VFI could not be typed in `configure terminal` one line at a time; `exit-address-family` was refused | incomplete VFIs accepted and shown as not active; the command accepted |
| The pseudowires' veths were saved in the configuration as interfaces | hidden from the interface list |
