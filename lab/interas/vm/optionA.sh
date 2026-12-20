#!/bin/sh
# Inter-AS option A (RFC 4364 section 10a): back-to-back VRFs. Each ASBR is a PE for the
# other: one dot1Q subinterface and one eBGP session per VRF and family on each of the
# two inter-AS links, plain IP between the ASBRs, two independent MPLS domains.

echo "== [$SCEN] control plane"
igp_ldp_up
check "the ASes stay independent: PE1 has no route to PE2's loopback" "! ns pe1 ip route get 10.65.0.1"
for r in pe1 asbr1 asbr2 pe2; do
  [ "$(impl $r)" = go ] || continue
  case $r in pe1) p=10.64.0.3 ;; asbr1) p=10.64.0.1 ;; asbr2) p=10.65.0.1 ;; pe2) p=10.65.0.3 ;; esac
  wait_for 60 "$r: iBGP VPNv4/VPNv6 session with $p" "[ \"\$(gpeer $r $p)\" = Established ]"
done
for r in asbr1 asbr2; do
  o=$((3 - $(side $r)))
  if [ "$(impl $r)" = go ]; then
    for v in "red 100" "blue 200"; do
      set -- $v
      for n in 0 1; do
        wait_for 60 "$r vrf $1: eBGP with 10.66.$(($2 + n)).$o" "[ \"\$(gpeer $r 10.66.$(($2 + n)).$o $1)\" = Established ]"
        wait_for 30 "$r vrf $1: eBGP with 2001:db8:66:$(($2 + n))::$o" "[ \"\$(gpeer $r 2001:db8:66:$(($2 + n))::$o $1)\" = Established ]"
      done
    done
  else
    wait_for 90 "$r (FRR): 8 per-VRF eBGP sessions" "[ \$(vtysh -N $r -c 'show bgp vrf all summary' | grep -cE '^(10\.66|2001:db8:66).* 6450[01] .*[0-9]+ +[0-9]+ +N/A|^(10\.66|2001:db8:66).*[0-9]+:[0-9]+:[0-9]+ +[0-9]+') -ge 8 ]"
  fi
done

echo "== [$SCEN] routes"
for v in red blue; do
  wait_for 90 "PE1 vrf $v: PE2's CE prefix with transport + VPN label" "[ -n \"\$(pe_stack pe1 $v 192.168.20.0/24)\" ]"
  wait_for 60 "PE1 vrf $v: PE2's IPv6 CE prefix with labels (6VPE)" "[ -n \"\$(pe_stack pe1 $v fd00:20::/64 -6)\" ]"
  [ "$(impl pe2)" = go ] && wait_for 60 "PE2 vrf $v: PE1's CE prefix with labels" "[ -n \"\$(pe_stack pe2 $v 192.168.10.0/24)\" ]"
done
if [ "$(impl asbr1)" = go ]; then
  wait_for 30 "ASBR1 vrf red: remote prefix is plain IP over the red subinterface" "vrfroute asbr1 red 192.168.20.0/24 | grep -qE 'via 10\.66\.10[01]\.2 dev eth[34]\.100' && ! vrfroute asbr1 red 192.168.20.0/24 | grep -q encap"
  wait_for 30 "ASBR1 vrf blue: over the blue subinterface" "vrfroute asbr1 blue 192.168.20.0/24 | grep -qE 'via 10\.66\.20[01]\.2 dev eth[34]\.200'"
  wait_for 30 "ASBR1 vrf red: IPv6 remote prefix over the red subinterface" "vrfroute asbr1 red fd00:20::/64 -6 | grep -qE 'via 2001:db8:66:10[01]::2 dev eth[34]\.100|via fe80::.* dev eth[34]\.100'"
fi
if [ "$(impl pe1)" = go ]; then
  # the VPN route PE1 received: from ASBR1 (next hop), AS path 64501, ASBR1's route target
  wait_for 30 "PE1: VPNv4 route for 192.168.20.0/24 has AS path 64501, next hop ASBR1, RT 64500:1" \
    "grib pe1 ipv4-vpn | grep '^192.168.20.0/24|64500:11|' | grep -q '|10.64.0.3|64501|.*64500:1'"
  wait_for 30 "PE1: VPNv6 route for fd00:20::/64 has AS path 64501" "grib pe1 ipv6-vpn | grep '^fd00:20::/64|64500:11|' | grep -q '|64501|'"
  check "PE1: red and blue keep their own RDs for the same prefix" "[ \$(grib pe1 ipv4-vpn | grep -c '^192.168.20.0/24|64500:1[12]|') = 2 ]"
fi
if [ "$(impl asbr2)" = go ]; then
  # option A redistribution: the route ASBR2 learned by eBGP in vrf red goes into VPNv4
  # toward PE2 with ASBR2's RD and RT and the AS path 64500
  wait_for 30 "ASBR2: vrf red eBGP route exported to VPNv4 with RD 64501:11, RT 64501:1" \
    "grib asbr2 ipv4-vpn | grep '^192.168.10.0/24|64501:11|' | grep -q '64500|.*64501:1'"
fi

echo "== [$SCEN] forwarding"
for r in $ROUTERS; do frr6 $r; done
ces_listen
traffic_matrix
no_leak

echo "== [$SCEN] label stacks and packets"
# AS 64500: PE1 -> P1 carries [LDP label for ASBR1, ASBR1's VPN label]; P1 pops the
# transport label (PHP), so P1 -> ASBR1 carries the VPN label alone
S=$(pe_stack pe1 red 192.168.20.0/24)
V=${S##*/}
note "PE1 pushes $S for vrf red 192.168.20.0/24"
case $S in */*)
  stack_check "PE1->P1 carries PE1's stack (transport + VPN)" "p1/eth1" a1 192.168.20.10 "$S"
  stack_check "P1->ASBR1 carries only the VPN label (PHP)" "asbr1/eth1" a1 192.168.20.10 "$V" ;;
*) bad "PE1 pushes two labels toward ASBR1 (got '$S')" ;;
esac
[ "$(impl asbr1)" = go ] && check "ASBR1's label table pops VPN label $V into a VRF" "ns asbr1 ip -f mpls route show $V | grep -qE 'dev (red|blue)|vrf'"
SB=$(pe_stack pe1 blue 192.168.20.0/24)
check "red and blue use different VPN labels at ASBR1" "[ \"${SB##*/}\" != \"$V\" ]"
S6=$(pe_stack pe1 red fd00:20::/64 -6)
stack_check "IPv6 PE1->P1 carries $S6" "p1/eth1" a1 fd00:20::10 "$S6"
# between the ASBRs: no label, the VLAN of the VRF
capture "asbr2/eth3 asbr2/eth4" "" "ns a1 ping -c3 -i0.3 -W2 192.168.20.10" > /tmp/ia.txt
check "inter-AS: red's packets are unlabelled IP" "[ \"\$(stacks /tmp/ia.txt 192.168.20.10:)\" = - ]"
check "inter-AS: red's packets carry VLAN 100" "[ \"\$(vlans /tmp/ia.txt 192.168.20.10:)\" = '100 ' ]"
capture "asbr2/eth3 asbr2/eth4" "" "ns b1 ping -c3 -i0.3 -W2 192.168.20.10" > /tmp/ia.txt
check "inter-AS: blue's packets carry VLAN 200" "[ \"\$(stacks /tmp/ia.txt 192.168.20.10:)\" = - ] && [ \"\$(vlans /tmp/ia.txt 192.168.20.10:)\" = '200 ' ]"
capture "asbr2/eth3 asbr2/eth4" "" "ns a1 ping -6 -c3 -i0.3 -W2 fd00:20::10" > /tmp/ia.txt
check "inter-AS: red's IPv6 packets are unlabelled, VLAN 100" "[ \"\$(stacks /tmp/ia.txt fd00:20::10:)\" = - ] && [ \"\$(vlans /tmp/ia.txt fd00:20::10:)\" = '100 ' ]"
# AS 64501: ASBR2 -> P2 carries ASBR2's stack toward PE2
if [ "$(impl asbr2)" = go ]; then
  S2=$(labels_of "$(vrfroute asbr2 red 192.168.20.0/24)")
  note "ASBR2 pushes $S2 for vrf red 192.168.20.0/24"
  stack_check "ASBR2->P2 carries ASBR2's stack (transport + PE2's VPN label)" "p2/eth2" a1 192.168.20.10 "$S2"
fi
reverse_check pe1/eth1
no_loop "asbr2/eth3 asbr2/eth4" a1 192.168.20.10
wait_for 20 "TTL: traceroute from a1 reaches a2 in a bounded number of hops" "ns a1 traceroute -n -w1 -q1 -m 12 192.168.20.10 | tail -1 | grep -q '192.168.20.10'"

echo "== [$SCEN] route withdrawal"
vpn_withdraw

echo "== [$SCEN] inter-AS link failure and next-hop change"
L0=$(label_count asbr1)
ns asbr1 ip link set eth3 down
wait_for 60 "red moves to the second link (next hop 10.66.101.2)" "vrfroute asbr1 red 192.168.20.0/24 | grep -q 'via 10.66.101.2'"
reach a1 192.168.20.10 a2; reach b1 fd00:20::10 b2 6
capture "asbr2/eth4" "" "ns a1 ping -c3 -i0.3 -W2 192.168.20.10" > /tmp/ia.txt
check "the traffic crosses eth4 in VLAN 100" "[ \"\$(vlans /tmp/ia.txt 192.168.20.10:)\" = '100 ' ]"
ns asbr1 ip link set eth3 up
for r in asbr1 asbr2; do
  [ "$(impl $r)" = go ] || continue
  o=$((3 - $(side $r)))
  wait_for 90 "$r: the eth3 sessions come back (IPv4 and IPv6, both VRFs)" "[ \"\$(gpeer $r 10.66.100.$o red)\" = Established ] && [ \"\$(gpeer $r 2001:db8:66:100::$o red)\" = Established ] && [ \"\$(gpeer $r 10.66.200.$o blue)\" = Established ] && [ \"\$(gpeer $r 2001:db8:66:200::$o blue)\" = Established ]"
done
traffic_matrix

echo "== [$SCEN] core link failure inside AS 64500"
ns p1 ip link set eth2 down
wait_for 60 "PE1 reroutes over the direct link to ASBR1" "pe_stack pe1 red 192.168.20.0/24 | grep -qv / && vrfroute pe1 red 192.168.20.0/24 | grep -q 'dev eth2'"
reach a1 192.168.20.10 a2
stack_check "PE1->ASBR1 direct: VPN label only (ASBR1 is the penultimate hop's target)" "asbr1/eth2" a1 192.168.20.10 "$V"
ns p1 ip link set eth2 up
wait_for 90 "PE1 goes back through P1 with two labels" "pe_stack pe1 red 192.168.20.0/24 | grep -q / && vrfroute pe1 red 192.168.20.0/24 | grep -q 'dev eth1'"
reach a1 192.168.20.10 a2

echo "== [$SCEN] BGP session resets"
if [ "$(impl asbr1)" = go ]; then
  gcli asbr1 "clear ip bgp 10.64.0.1" >/dev/null
  wait_for 60 "iBGP session ASBR1-PE1 recovers after clear" "[ \"\$(gpeer asbr1 10.64.0.1)\" = Established ]"
  ns asbr1 bgprouter api -a /run/ia-asbr1.sock -X POST '/api/bgp/clear?neighbor=*&vrf=red' >/dev/null
  wait_for 60 "vrf red eBGP sessions recover after clear" "[ \"\$(gpeer asbr1 10.66.100.2 red)\" = Established ] && [ \"\$(gpeer asbr1 2001:db8:66:100::2 red)\" = Established ]"
  traffic_matrix
fi

echo "== [$SCEN] daemon restart"
restart_check asbr1 asbr2 pe1
no_dup_labels
check "ASBR1 label count unchanged across the failures ($L0)" "[ \$(label_count asbr1) = $L0 ]"
