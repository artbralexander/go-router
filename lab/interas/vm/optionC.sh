#!/bin/sh
# Inter-AS option C (RFC 4364 section 10c): the ASBRs exchange the PE loopbacks as BGP
# labeled unicast (RFC 8277, "send-label"), and pass them to their PE by iBGP labeled
# unicast with next hop self. The PEs peer by multihop eBGP for VPNv4/VPNv6, so a PE
# pushes three labels: LDP to its ASBR, the ASBR's BGP-LU label for the remote PE, and
# the remote PE's VPN label. The ASBRs carry no VPN routes.

echo "== [$SCEN] control plane"
igp_ldp_up
for r in asbr1 asbr2; do
  [ "$(impl $r)" = go ] || continue
  for p in $(ebgp_peers $r); do wait_for 60 "$r: eBGP labeled unicast with $p" "[ \"\$(gpeer $r $p)\" = Established ]"; done
  wait_for 30 "$r: iBGP labeled unicast with its PE" "[ \"\$(gpeer $r $(lo $(local_pe $r)))\" = Established ]"
done
for r in pe1 pe2; do
  [ "$(impl $r)" = go ] || continue
  wait_for 90 "$r: multihop eBGP VPNv4/VPNv6 with $(lo $(remote_pe $r))" "[ \"\$(gpeer $r $(lo $(remote_pe $r)))\" = Established ]"
done

echo "== [$SCEN] labelled transport"
wait_for 60 "PE1 reaches PE2's loopback by BGP-LU: LDP label + ASBR1's LU label" "ns pe1 ip route show 10.65.0.1 | grep -q 'encap mpls *[0-9]*/[0-9]'"
[ "$(impl pe2)" = go ] && wait_for 60 "PE2 reaches PE1's loopback the same way" "ns pe2 ip route show 10.64.0.1 | grep -q 'encap mpls *[0-9]*/[0-9]'"
wait_for 30 "PE1 -> PE2 loopback ping" "ns pe1 ping -c2 -W2 -I 10.64.0.1 10.65.0.1"
if [ "$(impl asbr1)" = go ]; then
  # PE1's IPv6 loopback goes too when ASBR2 takes IPv6 labeled unicast (6PE)
  check "ASBR1 advertises only PE1's loopbacks to AS 64501 (explicit prefix control)" "a=\$(gapi asbr1 '/api/bgp/advertised?neighbor=10.66.0.2' | jq -r '.[].prefix' | sort -u | tr '\n' ' '); echo \"advertised: \$a\"; [ \"\$a\" = '10.64.0.1/32 ' ] || [ \"\$a\" = '10.64.0.1/32 2001:db8:64::1/128 ' ]"
  check "ASBR1 carries no VPN routes" "[ -z \"\$(grib asbr1 ipv4-vpn)\" ] && [ -z \"\$(grib asbr1 ipv6-vpn)\" ]"
  wait_for 30 "ASBR1 stitches its LU label for PE1 to LDP (label route toward P1 or PE1)" "l=\$(grib asbr1 ipv4-unicast | grep '^10.64.0.1/32' | head -1); ns asbr1 ip -f mpls route | grep -qE 'dev eth[12]'"
fi
wait_for 60 "IPv6 labeled unicast: PE1 has PE2's IPv6 loopback with labels" "ns pe1 ip -6 route show 2001:db8:65::1 | grep -q 'encap mpls'"
wait_for 30 "IPv6 PE loopback ping (6PE over the LU path)" "ns pe1 ping -6 -c2 -W2 -I 2001:db8:64::1 2001:db8:65::1"
if [ "$(impl pe1)" = go ]; then
  wait_for 60 "PE1: VPN route from PE2 keeps next hop PE2 (10.65.0.1) and both RTs" "grib pe1 ipv4-vpn | grep '^192.168.20.0/24|64501:1|' | grep '|10.65.0.1|64501|' | cut -d'|' -f6 | grep -w 64501:1 | grep -qw 64501:91"
fi

echo "== [$SCEN] forwarding"
for v in red blue; do
  wait_for 60 "PE1 vrf $v: three-label stack toward PE2's CE prefix" "pe_stack pe1 $v 192.168.20.0/24 | grep -qE '^[0-9]+/[0-9]+/[0-9]+\$'"
done
for r in $ROUTERS; do frr6 $r; done
ces_listen
traffic_matrix
no_leak

echo "== [$SCEN] label stacks and packets"
S=$(pe_stack pe1 red 192.168.20.0/24); LU=$(rest $S); V=${S##*/}
note "PE1 pushes $S (LDP / LU / VPN)"
stack_check "PE1->P1: LDP + LU + VPN" "p1/eth1" a1 192.168.20.10 "$S"
stack_check "P1->ASBR1: LU + VPN (PHP)" "asbr1/eth1" a1 192.168.20.10 "$LU"
if [ "$(impl asbr1)" = go ]; then
  L2=$(swap asbr1 $(first $LU))
  note "ASBR1 swaps $(first $LU) -> $L2"
  stack_check "inter-AS: ASBR2's LU label + PE2's VPN label" "asbr2/eth3 asbr2/eth4" a1 192.168.20.10 "$(join $L2 $V)"
  if [ "$(impl asbr2)" = go ]; then
    W=$(swap asbr2 $L2)
    stack_check "ASBR2->P2: LDP label toward PE2 + VPN label" "p2/eth2" a1 192.168.20.10 "$(join $W $V)"
  fi
  [ "$(impl pe2)" = go ] && check "PE2 pops its VPN label $V into a VRF" "[ \"\$(swap pe2 $V)\" = vrf ]"
fi
S6=$(pe_stack pe1 red fd00:20::/64 -6)
stack_check "IPv6 VPN PE1->P1: $S6" "p1/eth1" a1 fd00:20::10 "$S6"
reverse_check pe1/eth1
no_loop "asbr2/eth3 asbr2/eth4" a1 192.168.20.10
wait_for 20 "TTL: traceroute from a1 reaches a2 in a bounded number of hops" "ns a1 traceroute -n -w1 -q1 -m 12 192.168.20.10 | tail -1 | grep -q '192.168.20.10'"

echo "== [$SCEN] route withdrawal"
vpn_withdraw

echo "== [$SCEN] inter-AS link failure and next-hop change"
ns asbr1 ip link set eth3 down
wait_for 60 "ASBR1's LU swap moves to the second link" "out_dev asbr1 \$(first \$(rest \$(pe_stack pe1 red 192.168.20.0/24))) | grep -q eth4"
reach a1 192.168.20.10 a2; reach b1 fd00:20::10 b2 6
ns asbr1 ip link set eth3 up
[ "$(impl asbr1)" = go ] && wait_for 90 "ASBR1: the eth3 session comes back" "[ \"\$(gpeer asbr1 10.66.0.2)\" = Established ]"
traffic_matrix

echo "== [$SCEN] core link failure inside AS 64500"
ns p1 ip link set eth2 down
wait_for 60 "PE1 reroutes over the direct link to ASBR1 (LU + VPN)" "pe_stack pe1 red 192.168.20.0/24 | grep -qE '^[0-9]+/[0-9]+\$' && vrfroute pe1 red 192.168.20.0/24 | grep -q 'dev eth2'"
reach a1 192.168.20.10 a2
ns p1 ip link set eth2 up
wait_for 90 "PE1 goes back through P1 (three labels)" "pe_stack pe1 red 192.168.20.0/24 | grep -qE '^[0-9]+/[0-9]+/[0-9]+\$'"
reach a1 192.168.20.10 a2

echo "== [$SCEN] BGP session resets"
if [ "$(impl asbr1)" = go ]; then
  gcli asbr1 "clear ip bgp *" >/dev/null
  wait_for 60 "ASBR1's sessions recover after clear ip bgp *" "[ \"\$(gpeer asbr1 10.64.0.1)\" = Established ] && [ \"\$(gpeer asbr1 10.66.0.2)\" = Established ]"
  traffic_matrix
fi
if [ "$(impl pe1)" = go ]; then
  gcli pe1 "clear ip bgp 10.65.0.1" >/dev/null
  wait_for 60 "PE1-PE2 multihop session recovers" "[ \"\$(gpeer pe1 10.65.0.1)\" = Established ]"
  reach a1 192.168.20.10 a2
fi

echo "== [$SCEN] daemon restart"
restart_check asbr1 asbr2 pe1
no_dup_labels
