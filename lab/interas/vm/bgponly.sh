#!/bin/sh
# BGP-only MPLS: no IGP and no LDP anywhere. Every router is an AS of its own and runs
# eBGP labeled unicast (IPv4 and IPv6) with each neighbor on its links; the loopbacks
# are advertised with labels, and each hop swaps the label (next hop self). The PEs
# exchange VPNv4/VPNv6 by multihop eBGP over the labelled loopback paths.
#
# The shortest AS path from PE1 to PE2 is PE1 - ASBR1 - ASBR2 - PE2 (the direct links);
# the P routers carry traffic when a direct link fails.

echo "== [$SCEN] control plane"
for r in $ROUTERS; do
  check "$r runs no IGP and no LDP" "! ns $r ip route show | grep -qE 'proto (ospf|isis)' && ! gcli $r 'show running-config' | grep -qE '^(router (ospf|isis)| mpls ip\$)'"
done
for r in $ROUTERS; do
  bo_peers $r | while read a n; do echo "$r $a"; done
done > /tmp/bo_sessions
while read r a; do
  wait_for 60 "$r: eBGP labeled unicast with $a" "[ \"\$(gpeer $r $a)\" = Established ]"
done < /tmp/bo_sessions
wait_for 60 "PE1 has PE2's loopback with a BGP label" "ns pe1 ip route show 10.65.0.1 | grep -q 'encap mpls'"
wait_for 60 "PE2 has PE1's loopback with a BGP label" "ns pe2 ip route show 10.64.0.1 | grep -q 'encap mpls'"
wait_for 30 "PE1 -> PE2 loopback ping over BGP labels only" "ns pe1 ping -c2 -W2 -I 10.64.0.1 10.65.0.1"
wait_for 60 "IPv6 labeled unicast: PE1 has PE2's IPv6 loopback with a label" "ns pe1 ip -6 route show 2001:db8:65::1 | grep -q 'encap mpls'"
wait_for 30 "IPv6 loopback ping" "ns pe1 ping -6 -c2 -W2 -I 2001:db8:64::1 2001:db8:65::1"
for r in pe1 pe2; do
  wait_for 90 "$r: multihop VPN session with the other PE" "[ \"\$(gpeer $r $(lo $(remote_pe $r)))\" = Established ]"
done
check "PE1 has a labelled path for every other router's loopback" "for l in 10.64.0.2 10.64.0.3 10.65.0.3 10.65.0.2 10.65.0.1; do ns pe1 ip route show \$l | grep -qE 'encap mpls|dev eth[12] ' || exit 1; done"

echo "== [$SCEN] forwarding"
for v in red blue; do
  wait_for 60 "PE1 vrf $v: PE2's prefix with BGP transport + VPN label" "pe_stack pe1 $v 192.168.20.0/24 | grep -q /"
done
ces_listen
traffic_matrix
no_leak

echo "== [$SCEN] label stacks and packets"
S=$(pe_stack pe1 red 192.168.20.0/24); V=${S##*/}
note "PE1 pushes $S"
stack_check "PE1->ASBR1: ASBR1's LU label for PE2 + VPN label" "asbr1/eth2" a1 192.168.20.10 "$S"
L2=$(swap asbr1 $(first $S))
note "ASBR1 swaps $(first $S) -> $L2"
stack_check "inter-AS: ASBR2's LU label + VPN label" "asbr2/eth3 asbr2/eth4" a1 192.168.20.10 "$(join $L2 $V)"
W=$(swap asbr2 $L2)
note "ASBR2: $L2 -> $W"
# PE2 advertises implicit null for its own loopback, so ASBR2 pops the transport label
stack_check "ASBR2->PE2: the VPN label alone (PHP)" "pe2/eth2" a1 192.168.20.10 "$V"
check "PE2 pops the VPN label into a VRF" "[ \"\$(swap pe2 $V)\" = vrf ]"
S6=$(pe_stack pe1 red fd00:20::/64 -6)
stack_check "IPv6 VPN PE1->ASBR1: $S6" "asbr1/eth2" a1 fd00:20::10 "$S6"
reverse_check pe1/eth2
no_loop "asbr2/eth3 asbr2/eth4" a1 192.168.20.10

echo "== [$SCEN] route withdrawal"
vpn_withdraw

echo "== [$SCEN] link failure: PE1-ASBR1 down, traffic through P1"
ns pe1 ip link set eth2 down
wait_for 60 "PE1 reaches PE2 through P1 (label from P1)" "ns pe1 ip route show 10.65.0.1 | grep -q 'dev eth1'"
reach a1 192.168.20.10 a2; reach b2 fd00:10::10 b1 6
S1=$(pe_stack pe1 red 192.168.20.0/24)
stack_check "PE1->P1: P1's LU label + VPN label" "p1/eth1" a1 192.168.20.10 "$S1"
stack_check "P1->ASBR1: P1 swapped to ASBR1's label" "asbr1/eth1" a1 192.168.20.10 "$(join $(swap p1 $(first $S1)) $V)"
ns pe1 ip link set eth2 up
wait_for 90 "PE1 goes back to the direct link" "ns pe1 ip route show 10.65.0.1 | grep -q 'dev eth2'"
reach a1 192.168.20.10 a2

echo "== [$SCEN] inter-AS link failure"
ns asbr1 ip link set eth3 down
wait_for 60 "ASBR1's swap moves to eth4" "out_dev asbr1 \$(first \$(pe_stack pe1 red 192.168.20.0/24)) | grep -q eth4"
reach a1 192.168.20.10 a2
ns asbr1 ip link set eth3 up
wait_for 90 "the eth3 session comes back" "[ \"\$(gpeer asbr1 10.66.0.2)\" = Established ]"
traffic_matrix

echo "== [$SCEN] session reset and daemon restart"
gcli asbr1 "clear ip bgp *" >/dev/null
wait_for 60 "ASBR1's sessions recover after clear ip bgp *" "[ \"\$(gpeer asbr1 10.66.0.2)\" = Established ] && [ \"\$(gpeer asbr1 10.64.13.1)\" = Established ]"
traffic_matrix
restart_check asbr1 pe1
no_dup_labels
