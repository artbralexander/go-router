# Inter-AS MPLS VPNs

An MPLS VPN that spans two autonomous systems needs the VPN routes, and a labelled path
for the traffic, to cross the boundary between them. RFC 4364 section 10 describes three
ways; this page explains each, shows how to configure it on bgprouter next to the Cisco
IOS XE configuration that does the same, and lists what is implemented and verified.
It is also the status page of the inter-AS work: the [status table](#status) is kept up
to date as features land.

The general VRF and VPN machinery is in [vrf-vpn.md](vrf-vpn.md), LDP and label
forwarding in [mpls.md](mpls.md), BGP labeled unicast in
[configuration.md](configuration.md#bgp-labeled-unicast).

| Option | Between the ASBRs | Labels across the boundary | ASBRs hold VPN routes | Scales to |
|---|---|---|---|---|
| A: back-to-back VRFs | one subinterface and one eBGP session per VRF and family | none: plain IP | yes, in VRFs | few VRFs |
| B: labelled VPN routes | one eBGP VPNv4/VPNv6 session | one: the VPN label, swapped by each ASBR | yes, without VRFs | many VRFs, ASBR memory bound |
| C: labelled PE loopbacks | eBGP labeled unicast (RFC 8277) | two: transport (BGP-LU) and VPN | no | many VRFs and PEs |
| BGP-only | eBGP labeled unicast on every link, no IGP, no LDP | every hop swaps a BGP label | no (only the PEs) | data-centre style fabrics |

LDP itself does not care about AS numbers: an LDP session across an AS boundary forms
like any other when both ends run `mpls ip` on the link. But LDP gives labels only to
connected, static and IGP routes, as on Cisco and FRR; routes learned by BGP get their
labels from BGP (`send-label`). None of the options below relies on LDP binding BGP
routes.

## The lab topology

All examples use the topology of the lab in [lab/interas](../lab/interas/run.sh): two
ASes, each with its own IGP and LDP domain, two links between the ASBRs, and two VRFs
whose customer prefixes overlap.

```
        AS 64500 (OSPF + LDP)                           AS 64501 (IS-IS + LDP)

 a1 --Gi5                                                               Gi5-- a2
        PE1 Gi1 --- Gi1 P1 Gi2 --- Gi1 ASBR1 Gi3 === Gi3 ASBR2 Gi1 --- Gi2 P2 Gi1 --- Gi1 PE2
 b1 --Gi6  Gi2 -------(cost 100)------ Gi2   Gi4 === Gi4   Gi2 ------(cost 100)------ Gi2   Gi6-- b2

 loopbacks  PE1 10.64.0.1  P1 10.64.0.2  ASBR1 10.64.0.3 | ASBR2 10.65.0.3  P2 10.65.0.2  PE2 10.65.0.1
 inter-AS   Gi3 10.66.0.0/24, Gi4 10.66.1.0/24 (options B and C, BGP-only)
            Gi3.100/Gi4.100 VRF red  10.66.100.0/24 10.66.101.0/24 2001:db8:66:100::/64 2001:db8:66:101::/64
            Gi3.200/Gi4.200 VRF blue 10.66.200.0/24 10.66.201.0/24 2001:db8:66:200::/64 2001:db8:66:201::/64
 CEs        a1 and b1: 192.168.10.10/24 fd00:10::10/64 (red and blue on PE1: the same addresses)
            a2 and b2: 192.168.20.10/24 fd00:20::10/64 (red and blue on PE2)
```

`GigabitEthernet0/0/N` (`GiN` above) is `ethN` on Linux. VRF `red` exports two route
targets (`64500:1` and `64500:91`); the other AS imports red by the second one only, so
the lab also checks that every route target survives the trip.

The PE configuration is the same in every option, apart from its BGP neighbors:

```
vrf definition red
 rd 64500:1
 route-target export 64500:1
 route-target export 64500:91
 route-target import 64500:1
 route-target import 64501:91          ! options B and C: the other AS's red
!
interface GigabitEthernet0/0/5
 vrf forwarding red
 ip address 192.168.10.1 255.255.255.0
 ipv6 address fd00:10::1/64
!
router bgp 64500
 address-family ipv4 vrf red
  redistribute connected
 exit-address-family
 address-family ipv6 vrf red
  redistribute connected
 exit-address-family
```

The core links run `mpls ip` and the IGP as in [mpls.md](mpls.md). IOS XE needs
`address-family ipv4` / `ipv6` under the `vrf definition`; bgprouter enables both
families on every VRF and accepts the lines.

## Option A: back-to-back VRFs

Each ASBR is a PE for the other: it has the VRFs, one subinterface per VRF on the link,
and one eBGP session per VRF and address family. Routes the ASBR learns from the other
AS by eBGP go into its VRF, are exported as VPNv4/VPNv6 to its PEs with the ASBR's RD
and route targets, and the reverse. Between the ASBRs the traffic is plain IP, tagged
with the VLAN of its VRF; each AS is its own MPLS domain.

| bgprouter (ASBR1) | Cisco IOS XE |
|---|---|
| <pre>vrf definition red<br> rd 64500:11<br> route-target export 64500:1<br> route-target import 64500:1<br> route-target import 64500:91<br>!<br>interface GigabitEthernet0/0/3.100<br> encapsulation dot1Q 100<br> vrf forwarding red<br> ip address 10.66.100.1 255.255.255.0<br> ipv6 address 2001:db8:66:100::1/64<br>!<br>router bgp 64500<br> neighbor 10.64.0.1 remote-as 64500<br> neighbor 10.64.0.1 update-source Loopback0<br> address-family vpnv4 unicast<br>  neighbor 10.64.0.1 activate<br> address-family vpnv6 unicast<br>  neighbor 10.64.0.1 activate<br> address-family ipv4 vrf red<br>  neighbor 10.66.100.2 remote-as 64501<br>  neighbor 10.66.100.2 activate<br> address-family ipv6 vrf red<br>  neighbor 2001:db8:66:100::2 remote-as 64501<br>  neighbor 2001:db8:66:100::2 activate</pre> | <pre>vrf definition red<br> rd 64500:11<br> address-family ipv4<br>  route-target export 64500:1<br>  route-target import 64500:1<br>  route-target import 64500:91<br> address-family ipv6<br>  route-target export 64500:1<br>  route-target import 64500:1<br>  route-target import 64500:91<br>!<br>interface GigabitEthernet0/0/3.100<br> encapsulation dot1Q 100<br> vrf forwarding red<br> ip address 10.66.100.1 255.255.255.0<br> ipv6 address 2001:db8:66:100::1/64<br>!<br>router bgp 64500<br> neighbor 10.64.0.1 remote-as 64500<br> neighbor 10.64.0.1 update-source Loopback0<br> address-family vpnv4<br>  neighbor 10.64.0.1 activate<br>  neighbor 10.64.0.1 send-community extended<br> address-family vpnv6<br>  neighbor 10.64.0.1 activate<br>  neighbor 10.64.0.1 send-community extended<br> address-family ipv4 vrf red<br>  neighbor 10.66.100.2 remote-as 64501<br>  neighbor 10.66.100.2 activate<br> address-family ipv6 vrf red<br>  neighbor 2001:db8:66:100::2 remote-as 64501<br>  neighbor 2001:db8:66:100::2 activate</pre> |

bgprouter always sends extended communities on VPN sessions, so it needs no
`send-community extended`.

What to expect:

- `show bgp vrf red summary` on the ASBR lists the per-VRF eBGP sessions (IPv4 and IPv6
  separately).
- On the PE, the other AS's prefixes arrive as VPN routes from the ASBR's loopback, with
  AS path `64501` and the ASBR's RD and route targets (`show bgp ipv4 vpn`). The PE
  pushes two labels: the LDP label toward its ASBR and the ASBR's VPN label.
- On the ASBR, `ip route show vrf red` has the remote prefixes as plain routes over the
  subinterface; `ip -f mpls route` pops the ASBR's VPN label into the VRF.
- Overlapping prefixes stay apart: each VRF has its own subinterface, session and table.

## Option B: labelled VPN routes between the ASBRs

The ASBRs exchange VPNv4/VPNv6 routes by eBGP and carry no VRFs. An ASBR keeps VPN routes
that no local VRF imports (`no bgp default route-target filter`), allocates a local label
for each route it advertises with itself as next hop, and installs a swap from its label to
the label it received. Across the boundary the packet carries one label, the receiving
ASBR's; no LDP and no IGP run between the ASes. `mpls bgp forwarding` on the inter-AS
interface lets it accept labelled packets.

| bgprouter (ASBR1) | Cisco IOS XE |
|---|---|
| <pre>interface GigabitEthernet0/0/3<br> ip address 10.66.0.1 255.255.255.0<br> mpls bgp forwarding<br>!<br>router bgp 64500<br> no bgp default route-target filter<br> neighbor 10.64.0.1 remote-as 64500<br> neighbor 10.64.0.1 update-source Loopback0<br> neighbor 10.66.0.2 remote-as 64501<br> address-family vpnv4 unicast<br>  neighbor 10.64.0.1 activate<br>  neighbor 10.64.0.1 next-hop-self<br>  neighbor 10.66.0.2 activate<br> address-family vpnv6 unicast<br>  neighbor 10.64.0.1 activate<br>  neighbor 10.64.0.1 next-hop-self<br>  neighbor 10.66.0.2 activate</pre> | <pre>interface GigabitEthernet0/0/3<br> ip address 10.66.0.1 255.255.255.0<br> mpls bgp forwarding<br>!<br>router bgp 64500<br> no bgp default route-target filter<br> neighbor 10.64.0.1 remote-as 64500<br> neighbor 10.64.0.1 update-source Loopback0<br> neighbor 10.66.0.2 remote-as 64501<br> address-family vpnv4<br>  neighbor 10.64.0.1 activate<br>  neighbor 10.64.0.1 send-community extended<br>  neighbor 10.64.0.1 next-hop-self<br>  neighbor 10.66.0.2 activate<br>  neighbor 10.66.0.2 send-community extended<br> address-family vpnv6<br>  (the same)</pre> |

VPNv6 runs over the IPv4 session; its next hop is the ASBR's IPv4 address, IPv4-mapped
(RFC 4659). The PE configuration is unchanged from option A.

## Option C: labelled PE loopbacks (BGP labeled unicast)

The ASBRs exchange only the PE loopbacks, as BGP labeled unicast (RFC 8277), and pass them
on to their PEs by iBGP labeled unicast with themselves as next hop. The PEs peer directly
by multihop eBGP for VPNv4/VPNv6. A PE pushes three labels: the LDP label toward its
ASBR, the ASBR's BGP label for the remote PE, and the remote PE's VPN label. The ASBR
stitches BGP to LDP: its label for its own PE's loopback is swapped to the LDP label
toward that PE. Only the prefixes named by `network` (or a route-map) are labelled and
advertised: the rest of the routing table gets no BGP label.

The label of a route this router originates depends on the route the RIB has for the
prefix, as on IOS. A connected prefix (the router's own loopback) gets implicit null. A
prefix the RIB forwards to another router, an IGP or static route such as the PE loopback
the ASBR names in `network`, gets a label of this router that swaps to the LDP label
toward it (or pops, when the next hop is the PE). The network statement is usually read
before the IGP has the route, so BGP asks the RIB again whenever it changes and
advertises the route again when the answer changes. Each PE also advertises its own
loopback (`network` under `ipv4 unicast`, implicit null); the ASBR passes that on with
next-hop-self and a label of its own when it has no `network` of its own for it.

ASBR1:

| bgprouter | Cisco IOS XE |
|---|---|
| <pre>interface GigabitEthernet0/0/3<br> ip address 10.66.0.1 255.255.255.0<br> mpls bgp forwarding<br>!<br>router bgp 64500<br> neighbor 10.64.0.1 remote-as 64500<br> neighbor 10.64.0.1 update-source Loopback0<br> neighbor 10.66.0.2 remote-as 64501<br> address-family ipv4 unicast<br>  network 10.64.0.1 mask 255.255.255.255<br>  neighbor 10.64.0.1 activate<br>  neighbor 10.64.0.1 send-label<br>  neighbor 10.64.0.1 next-hop-self<br>  neighbor 10.66.0.2 activate<br>  neighbor 10.66.0.2 send-label<br> address-family ipv6 unicast<br>  neighbor 10.64.0.1 activate<br>  neighbor 10.64.0.1 send-label<br>  neighbor 10.64.0.1 next-hop-self<br>  neighbor 10.66.0.2 activate<br>  neighbor 10.66.0.2 send-label</pre> | <pre>interface GigabitEthernet0/0/3<br> ip address 10.66.0.1 255.255.255.0<br> mpls bgp forwarding<br>!<br>router bgp 64500<br> neighbor 10.64.0.1 remote-as 64500<br> neighbor 10.64.0.1 update-source Loopback0<br> neighbor 10.66.0.2 remote-as 64501<br> address-family ipv4<br>  network 10.64.0.1 mask 255.255.255.255<br>  neighbor 10.64.0.1 activate<br>  neighbor 10.64.0.1 send-label<br>  neighbor 10.64.0.1 next-hop-self<br>  neighbor 10.66.0.2 activate<br>  neighbor 10.66.0.2 send-label<br> address-family ipv6<br>  neighbor 10.64.0.1 activate<br>  neighbor 10.64.0.1 send-label<br>  neighbor 10.64.0.1 next-hop-self<br>  neighbor 10.66.0.2 activate<br>  neighbor 10.66.0.2 send-label</pre> |

PE1:

| bgprouter | Cisco IOS XE |
|---|---|
| <pre>router bgp 64500<br> neighbor 10.64.0.3 remote-as 64500<br> neighbor 10.64.0.3 update-source Loopback0<br> neighbor 10.65.0.1 remote-as 64501<br> neighbor 10.65.0.1 ebgp-multihop 255<br> neighbor 10.65.0.1 update-source Loopback0<br> address-family ipv4 unicast<br>  network 10.64.0.1 mask 255.255.255.255<br>  neighbor 10.64.0.3 activate<br>  neighbor 10.64.0.3 send-label<br> address-family ipv6 unicast<br>  network 2001:db8:64::1/128<br>  neighbor 10.64.0.3 activate<br>  neighbor 10.64.0.3 send-label<br> address-family vpnv4 unicast<br>  neighbor 10.65.0.1 activate<br>  neighbor 10.65.0.1 next-hop-unchanged<br> address-family vpnv6 unicast<br>  neighbor 10.65.0.1 activate<br>  neighbor 10.65.0.1 next-hop-unchanged</pre> | <pre>router bgp 64500<br> neighbor 10.64.0.3 remote-as 64500<br> neighbor 10.64.0.3 update-source Loopback0<br> neighbor 10.65.0.1 remote-as 64501<br> neighbor 10.65.0.1 ebgp-multihop 255<br> neighbor 10.65.0.1 update-source Loopback0<br> address-family ipv4<br>  network 10.64.0.1 mask 255.255.255.255<br>  neighbor 10.64.0.3 activate<br>  neighbor 10.64.0.3 send-label<br> address-family ipv6<br>  network 2001:db8:64::1/128<br>  neighbor 10.64.0.3 activate<br>  neighbor 10.64.0.3 send-label<br> address-family vpnv4<br>  neighbor 10.65.0.1 activate<br>  neighbor 10.65.0.1 send-community extended<br>  neighbor 10.65.0.1 next-hop-unchanged<br> address-family vpnv6<br>  (the same)</pre> |

`next-hop-unchanged` matters between route reflectors of the two ASes, which must not
put themselves in the forwarding path; between PEs it changes nothing. VPNv6 between
the PEs uses the IPv4-mapped PE loopback as next hop and resolves it over the IPv4 BGP-LU
path (6VPE). The IPv6 labeled-unicast family carries the PEs' IPv6 loopbacks (6PE style,
IPv4 sessions).

## BGP-only MPLS

No IGP and no LDP: every router is an AS of its own and runs eBGP labeled unicast (IPv4
and IPv6) with each neighbor on its links. The loopbacks are advertised with labels, every
hop advertises itself as next hop with a label of its own and installs a swap, and the
PEs run multihop eBGP VPNv4/VPNv6 between their loopbacks over those paths. Interfaces
carry `mpls bgp forwarding` instead of `mpls ip`.

```
interface GigabitEthernet0/0/1
 ip address 10.64.12.1 255.255.255.0
 mpls bgp forwarding
!
router bgp 64500
 neighbor 10.64.12.2 remote-as 64502
 address-family ipv4 unicast
  network 10.64.0.1 mask 255.255.255.255
  neighbor 10.64.12.2 activate
  neighbor 10.64.12.2 send-label
 address-family ipv6 unicast
  network 2001:db8:64::1/128
  neighbor 10.64.12.2 activate
  neighbor 10.64.12.2 send-label
```

## Cisco platforms

- **Catalyst 3850** (IOS XE): accepts IPv4 `neighbor X send-label`, so it can be a PE or
  ASBR in option C for IPv4, but it does not support option B (no labelled VPNv4 between
  ASBRs). No Catalyst 3850 was available for testing.
- **ISR 1100 series** (IOS XE 17): an ISR C1111 is used for Cisco interoperability
  checks outside this lab; results are recorded in the [status table](#status) only when
  they have been run.

## Status

What is implemented in bgprouter and what the lab has verified. "Lab" means
[lab/interas](../lab/interas/run.sh) with real packets in the VM kernel (KVM); "FRR"
means the same scenario with FRR 10.2.1 in some AS 64501 roles. Results are
passed/failed/skipped checks.

| Scenario | bgprouter only | FRR P2+PE2 | FRR ASBR2 | FRR ASBR2+P2+PE2 | Cisco IOS XE (ISR C1111, 17.15) |
|---|---|---|---|---|---|
| Option A, IPv4 and IPv6 | 141/0/0 | n/a | 121/0/0 | 104/0/1 | not tested |
| Option B, VPNv4 and VPNv6 | 127/0/0 | 110/0/1 | fails: FRR limitation 1 | not run | labelled VPNv4 and VPNv6 over one eBGP hop (see below) |
| Option C, IPv4 and IPv6 LU | 119/0/0 | 100/1/1: FRR limitation 3 | fails: FRR limitation 2 | not run | IPv4 `send-label` over one eBGP hop (see below) |
| BGP-only MPLS | 120/0/0 | n/a | n/a | n/a | not tested |

The skipped checks with FRR are the route withdrawal, which the lab drives on a bgprouter
PE2.

FRR limitations found (FRR 10.2.1; each was checked by hand in the VM):

1. **Option B ASBR toward its own PE.** With `mpls bgp l3vpn-multi-domain-switching` FRR
   swaps the label of VPN routes it passes on, but for routes from its iBGP PE behind a P
   router it swaps to the PE's VPN label alone (`84 -> 1000 via P2`), without the LDP
   label toward the PE, so P2 drops the packets. Without the command FRR passes the label
   on unchanged. bgprouter's ASBR swaps to both (`19 -> 16/1000`).
2. **Option C ASBR.** FRR marks a PE loopback received by iBGP labeled unicast whose next
   hop is the prefix itself (a PE advertising its own loopback, which IOS accepts)
   "inaccessible, import-check enabled"; its own `network` for the PE loopback gets
   implicit null; and re-adding that `network` after `mpls label bind` crashed bgpd.
3. **6VPE and 6PE kernel routes.** FRR computes IPv6 routes with an IPv4-mapped next hop
   and labels, but zebra does not install them in Linux. For 6VPE (VRF routes) the lab
   installs the label stack FRR computed by hand, as lab/mpls does, so those checks test
   FRR's labels but not its kernel programming. The 6PE loopback route in the default
   table is not installed by hand, so the IPv6 PE loopback ping toward an FRR PE fails.

Cisco: bgprouter in a VM, directly connected to an ISR C1111 (IOS XE 17.15) by eBGP,
exchanged VPNv4 and VPNv6 routes with labels in both directions (the ISR labels per
prefix; VPNv6 uses the IPv4-mapped next hop) and IPv4 labeled unicast with `send-label`
(loopbacks with implicit null); pings passed both ways in the VRF, for IPv4 and IPv6, and
between the loopbacks. The ISR also labels its eBGP neighbor's /32 under
`mpls bgp forwarding`. bgprouter as a transit option B ASBR between two Cisco routers was
not tested (it needs a third router); the lab tests that role against bgprouter and FRR.

Problems the lab found in bgprouter, all fixed:

- No `fast-external-fallover`: the session to a directly connected eBGP neighbor stayed
  up until the hold timer expired when the link went down. It is now on by default, as on
  IOS.
- An option C ASBR advertised its `network` for the PE loopback (an IGP route) with
  implicit null, so the far ASBR popped the transport label and the VPN label reached an
  ASBR that does not know it. Such a route now gets a label of its own, also when the IGP
  route arrives after the network statement.
- VRF routes imported from an eBGP VPN neighbor had the iBGP distance (200); IOS uses 20.

Not implemented: `label mode per-prefix` for VRFs (one VPN label per VRF only), and
labeled unicast over labeled unicast inside an AS.

## The lab

[lab/interas](../lab/interas/run.sh) boots the VM image under QEMU (with KVM when
`/dev/kvm` exists) and builds, per scenario, the topology above from network namespaces
inside the VM, with one bgprouter process per router (each with its own `api socket`)
and FRR where a scenario asks for it. Run it in your private Docker daemon
([AGENTS.md](../AGENTS.md)) from a copy of the repository:

```sh
docker exec -w /src-N $lab bash lab/interas/run.sh                     # the four scenarios, bgprouter only
docker exec -w /src-N $lab bash lab/interas/run.sh optionA optionB@asbr2=frr
docker exec -w /src-N $lab bash lab/interas/run.sh --src /src-branch full   # test another tree
docker exec -w /src-N -e WORK=/ia $lab bash lab/interas/run.sh --keep optionC   # reuse the image
```

`SCENARIO@ROUTER=frr,...` replaces routers by FRR; `interop` runs the FRR variants and
`full` everything. `--src DIR` builds the bgprouter under test from another source tree,
while the checks come from this repository, so a branch can be measured against the same
lab. `--shell` boots the VM with SSH for debugging; `. /mnt/up.sh optionB` in it builds
one scenario and starts its routers without checks, and leaves the helpers (`gcli ROUTER
"show ..."`, `vty ROUTER ...`, `ns ROUTER cmd`) defined.

Every scenario checks, with IPv4 and IPv6 customer traffic in both directions:

- the control plane: IGP and LDP inside each AS, the BGP sessions of the option, the
  routes with their next hop, AS path, RD, route targets and labels;
- forwarding between the CEs, and that each of two CEs with the same address is reached
  only from its own VRF (a TCP echo returns the CE's name);
- the label stacks in `tcpdump` captures on the inter-AS link and on links inside each AS,
  compared with the labels in the kernel's FIB and label table and in BGP;
- that three echo requests cross the inter-AS link exactly three times (no loop) and that
  traceroute ends;
- failures: inter-AS link down (the next hop moves to the second link), a core link down
  (the PE reroutes and its label stack changes), a VPN route added and withdrawn (no label
  left behind), `clear ip bgp`, and a daemon restart (a clean stop leaves no labelled or
  protocol route; the label table returns to its size);
- at the end, that each stopped bgprouter left no MPLS route, labelled route or protocol
  route in its namespace, and no unexpected warning in its log.

## Troubleshooting

| Symptom | Likely cause | What to check |
|---|---|---|
| Option C: PE loopbacks ping, but VPN traffic is lost at the far ASBR; the capture on the inter-AS link shows only the VPN label | the ASBR advertised the PE loopback with implicit null, or with a label it has no swap for | `show bgp ipv4 unicast labels` on both ASBRs (an IGP-learned PE loopback must have a label, not `imp-null`), `show mpls forwarding-table` for the swap to the LDP label |
| Option A: a per-VRF eBGP session stays `Active` | subinterface without its VLAN or address on one side; IPv6 neighbor not activated under `address-family ipv6 vrf` | `show bgp vrf NAME summary`, `ip -d link show ethN.VLAN` |
| Option A: remote prefixes in the ASBR's VRF but not on the PE | the ASBR's VRF has no `rd` or no export route target | `show bgp ipv4 vpn` on the ASBR |
| Option B: the ASBR receives nothing from the other ASBR | `bgp default route-target filter` is on (the default) and the ASBR has no VRF importing the routes | `show bgp ipv4 vpn` on the ASBR; add `no bgp default route-target filter` |
| Option B/C: routes fine, labelled packets dropped at the ASBR | no `mpls bgp forwarding` on the inter-AS interface | `sysctl net.mpls.conf.ethN.input` must be 1 |
| Option B with FRR 10.7 or newer on the other side: it has the VPN routes, but its VRF shows them as invalid and installs none | FRR takes VPN routes of a directly connected eBGP neighbor only with `mpls bgp forwarding` on that interface; FRR 10.2 did without | on FRR: `interface IF`, `mpls bgp forwarding` |
| Option C: the VPN session between PEs stays down | no labelled route to the remote loopback (LU not received, or the ASBR does not set next hop self) | `ip route show REMOTE-LOOPBACK` must show `encap mpls` |
| Option C: VPN routes present, traffic dropped in the other AS | the ASBR's BGP label for its PE is not swapped to the LDP label | `ip -f mpls route show LABEL` on the ASBR |
| VPNv6 routes not installed | the next hop is not an IPv4-mapped address of a labelled IPv4 path | `ip -6 route show vrf NAME` |
| Large packets lost, small ones pass | core MTU too small for two or three labels | core links need 1512 bytes or more |
