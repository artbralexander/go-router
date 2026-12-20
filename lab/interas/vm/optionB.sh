#!/bin/sh
# Inter-AS option B (RFC 4364 section 10b): the ASBRs exchange labelled VPNv4/VPNv6
# routes by eBGP. They keep VPN routes without any VRF ("no bgp default route-target
# filter"), set next hop self toward their PE, allocate a label per route and swap it.
# No LDP and no IGP between the ASes; "mpls bgp forwarding" on the inter-AS links.

echo "== [$SCEN] control plane"
igp_ldp_up
check "the ASes stay independent: PE1 has no route to PE2's loopback" "! ns pe1 ip route get 10.65.0.1"
for r in pe1 asbr1 asbr2 pe2; do
  [ "$(impl $r)" = go ] || continue
  case $r in pe1) p=10.64.0.3 ;; asbr1) p=10.64.0.1 ;; asbr2) p=10.65.0.1 ;; pe2) p=10.65.0.3 ;; esac
  wait_for 60 "$r: iBGP VPN session with $p" "[ \"\$(gpeer $r $p)\" = Established ]"
done
for r in asbr1 asbr2; do
  [ "$(impl $r)" = go ] || continue
  for p in $(ebgp_peers $r); do wait_for 60 "$r: eBGP VPNv4/VPNv6 with $p" "[ \"\$(gpeer $r $p)\" = Established ]"; done
  check "$r: labelled packets accepted on the inter-AS links (mpls bgp forwarding)" "[ \$(ns $r cat /proc/sys/net/mpls/conf/eth3/input) = 1 ] && [ \$(ns $r cat /proc/sys/net/mpls/conf/eth4/input) = 1 ]"
done

echo "== [$SCEN] VPN routes at the ASBRs (no VRFs there)"
if [ "$(impl asbr1)" = go ]; then
  check "ASBR1 has no VRF" "! ns asbr1 ip -d link show type vrf | grep -q vrf"
  wait_for 60 "ASBR1 keeps PE2's VPNv4 routes of both VRFs (RD 64501:1 and 64501:2)" "grib asbr1 ipv4-vpn | grep -q '^192.168.20.0/24|64501:1|' && grib asbr1 ipv4-vpn | grep -q '^192.168.20.0/24|64501:2|'"
  wait_for 30 "and the VPNv6 routes" "grib asbr1 ipv6-vpn | grep -q '^fd00:20::/64|64501:1|'"
  check "ASBR1 has a label for each received route" "grib asbr1 ipv4-vpn | grep '^192.168.20.0/24|64501:1|' | cut -d'|' -f3 | grep -q '[0-9]'"
fi
if [ "$(impl pe1)" = go ]; then
  wait_for 60 "PE1: PE2's red route arrives with next hop ASBR1 (next-hop-self), AS path 64501" "grib pe1 ipv4-vpn | grep '^192.168.20.0/24|64501:1|' | grep -q '|10.64.0.3|64501|'"
  check "PE1: both route targets preserved across the ASBRs (64501:1 and 64501:91)" "grib pe1 ipv4-vpn | grep '^192.168.20.0/24|64501:1|' | cut -d'|' -f6 | grep -w '64501:1' | grep -qw '64501:91'"
  check "PE1: blue's route target 64501:2" "grib pe1 ipv4-vpn | grep '^192.168.20.0/24|64501:2|' | cut -d'|' -f6 | grep -qw '64501:2'"
fi
for v in red blue; do
  wait_for 60 "PE1 vrf $v: PE2's prefix with transport + VPN label" "pe_stack pe1 $v 192.168.20.0/24 | grep -q /"
  wait_for 60 "PE1 vrf $v: IPv6 prefix with labels" "[ -n \"\$(pe_stack pe1 $v fd00:20::/64 -6)\" ]"
done

echo "== [$SCEN] forwarding"
for r in $ROUTERS; do frr6 $r; done
ces_listen
traffic_matrix
no_leak

echo "== [$SCEN] label stacks and packets"
S=$(pe_stack pe1 red 192.168.20.0/24); Y=$(rest $S)
note "PE1 pushes $S for vrf red 192.168.20.0/24 (ASBR1's label $Y)"
stack_check "PE1->P1: LDP label + ASBR1's VPN label" "p1/eth1" a1 192.168.20.10 "$S"
stack_check "P1->ASBR1: ASBR1's VPN label only (PHP)" "asbr1/eth1" a1 192.168.20.10 "$Y"
if [ "$(impl asbr1)" = go ]; then
  Z=$(swap asbr1 $Y)
  note "ASBR1 swaps $Y -> $Z out of $(out_dev asbr1 $Y)"
  check "ASBR1 swaps label $Y to one label toward ASBR2" "echo '$Z' | grep -qE '^[0-9]+\$' && out_dev asbr1 $Y | grep -qE 'eth[34]'"
  check "the label ASBR1 swaps to is ASBR2's label in BGP" "grib asbr1 ipv4-vpn | grep '^192.168.20.0/24|64501:1|' | grep best | cut -d'|' -f3 | grep -qw '$Z'"
  stack_check "inter-AS: ASBR2's VPN label alone, $Z" "asbr2/eth3 asbr2/eth4" a1 192.168.20.10 "$Z"
  if [ "$(impl asbr2)" = go ]; then
    W=$(swap asbr2 $Z)
    note "ASBR2 swaps $Z -> $W"
    stack_check "ASBR2->P2: ASBR2 swaps to LDP + PE2's VPN label ($W)" "p2/eth2" a1 192.168.20.10 "$W"
    [ "$(impl pe2)" = go ] && check "PE2 pops the last label into a VRF" "[ \"\$(swap pe2 $(echo $W | sed 's#.*/##'))\" = vrf ]"
  fi
  S6=$(pe_stack pe1 red fd00:20::/64 -6); Z6=$(swap asbr1 $(rest $S6))
  stack_check "IPv6 inter-AS: one label, $Z6" "asbr2/eth3 asbr2/eth4" a1 fd00:20::10 "$Z6"
fi
reverse_check pe1/eth1
no_loop "asbr2/eth3 asbr2/eth4" a1 192.168.20.10
wait_for 20 "TTL: traceroute from a1 reaches a2 in a bounded number of hops" "ns a1 traceroute -n -w1 -q1 -m 12 192.168.20.10 | tail -1 | grep -q '192.168.20.10'"

echo "== [$SCEN] route-target filter"
if [ "$(impl asbr1)" = go ]; then
  gconf asbr1 "router bgp 64500" "bgp default route-target filter" >/dev/null
  wait_for 60 "with the filter on, ASBR1 (no VRFs) drops the VPN routes" "! grib asbr1 ipv4-vpn | grep -q '^192.168.20.0/24|64501'"
  wait_for 30 "and PE1 loses them" "[ -z \"\$(vrfroute pe1 red 192.168.20.0/24)\" ]"
  gconf asbr1 "router bgp 64500" "no bgp default route-target filter" >/dev/null
  wait_for 60 "with it off again they return (route refresh)" "pe_stack pe1 red 192.168.20.0/24 | grep -q /"
  reach a1 192.168.20.10 a2
fi

echo "== [$SCEN] route withdrawal"
vpn_withdraw

echo "== [$SCEN] inter-AS link failure and next-hop change"
ns asbr1 ip link set eth3 down
wait_for 60 "ASBR1's swap moves to the second link" "out_dev asbr1 \$(rest \$(pe_stack pe1 red 192.168.20.0/24)) | grep -q eth4"
reach a1 192.168.20.10 a2; reach b1 fd00:20::10 b2 6
ns asbr1 ip link set eth3 up
for r in asbr1 asbr2; do
  [ "$(impl $r)" = go ] || continue
  wait_for 90 "$r: the eth3 session comes back" "[ \"\$(gpeer $r $(ebgp_peers $r | cut -d' ' -f1))\" = Established ]"
done
traffic_matrix

echo "== [$SCEN] core link failure inside AS 64500"
ns p1 ip link set eth2 down
wait_for 60 "PE1 reroutes over the direct link to ASBR1 (VPN label only)" "pe_stack pe1 red 192.168.20.0/24 | grep -qv / && vrfroute pe1 red 192.168.20.0/24 | grep -q 'dev eth2'"
reach a1 192.168.20.10 a2
ns p1 ip link set eth2 up
wait_for 90 "PE1 goes back through P1" "pe_stack pe1 red 192.168.20.0/24 | grep -q / && vrfroute pe1 red 192.168.20.0/24 | grep -q 'dev eth1'"
reach a1 192.168.20.10 a2

echo "== [$SCEN] BGP session resets"
if [ "$(impl asbr1)" = go ]; then
  gcli asbr1 "clear ip bgp *" >/dev/null
  wait_for 60 "ASBR1's sessions recover after clear ip bgp *" "[ \"\$(gpeer asbr1 10.64.0.1)\" = Established ] && [ \"\$(gpeer asbr1 10.66.0.2)\" = Established ]"
  traffic_matrix
fi

echo "== [$SCEN] daemon restart"
restart_check asbr1 asbr2 pe1
no_dup_labels
