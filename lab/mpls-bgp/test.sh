#!/bin/sh
# Runs inside the VM: MPLS with BGP labels only, against FRR. See setup.sh for the
# topology. Prints PASS/FAIL lines and "MPLS BGP VM TEST DONE".
here=$(dirname "$0")
exec 2>&1
# counted in files: a check that runs in a subshell still counts
: >/tmp/passes; : >/tmp/fails
ok() { echo "PASS $1"; echo >>/tmp/passes; }
bad() { echo "FAIL $1"; echo >>/tmp/fails; }
wait_for() {
  t=$1 name=$2 cmd=$3; end=$(($(date +%s) + t))
  while :; do
    if eval "$cmd" >/dev/null 2>&1; then ok "$name"; return; fi
    [ $(date +%s) -ge $end ] && break; sleep 1
  done
  bad "$name"; echo "    command: $cmd"; eval "$cmd" 2>&1 | head -15 | sed 's/^/    /'
}
cli() { bgprouter cli -c "$1"; }
v() { n=$1; shift; vtysh -N $n -c "$*"; }
ns() { n=$1; shift; ip netns exec $n "$@"; }
configure() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli; }
# capture NS/IF FILTER COMMAND: the packets seen on IF in NS while COMMAND runs, one per line
capture() {
  # -p: no promiscuous mode. Its link change makes FRR 10.2 drop the VPN routes it
  # imported into its VRFs, for good.
  ip netns exec ${1%/*} tcpdump -p -lnv -i ${1#*/} "$2" >/tmp/cap 2>/dev/null & pid=$!
  sleep 2; eval "$3" >/dev/null 2>&1; sleep 2
  kill -INT $pid 2>/dev/null; wait $pid 2>/dev/null
  awk '/^[0-9]/ {if (l) print l; l=$0; next} {l=l " " $0} END {print l}' /tmp/cap
}
# FRR 10.2 cannot program a 6VPE route into Linux itself (zebra: "IPv6 routes can not
# use an IPv4 nexthop"), so the FRR PEs' IPv6 VPN routes are added by hand, with the
# labels FRR learned over BGP.
# frr6 NS VRF PREFIX LABELS GW DEV
frr6() { ns $1 ip -6 route replace $3 vrf $2 encap mpls $4 via ::ffff:$5 dev $6 onlink; }
# rlabel NS FAMILY PREFIX: the label FRR in NS received for PREFIX
# FRR 10.7 writes "Remote labels:", older ones "Remote label:"
rlabel() { v $1 show bgp $2 $3 | sed -n 's/.*Remote labels*: \([0-9]*\).*/\1/p' | head -1; }
# in_label PREFIX: GW's own label for PREFIX (show bgp ... labels, column In)
in_label() { cli "$1" | awk -v p="$2" '$1 == p {split($3, a, "/"); print a[1]; exit}'; }

echo "=== MPLS BGP VM TEST START $(uname -r)"
sh $here/setup.sh

echo "== no IGP, no LDP"
wait_for 30 "no LDP: show mpls ldp neighbor has none" "cli 'show mpls ldp neighbor' 2>&1 | grep -qiE 'not configured|No LDP neighbors'"
wait_for 30 "kernel MPLS table is open without LDP" "[ \$(cat /proc/sys/net/mpls/platform_labels) -gt 0 ]"
for i in paa pba c1a c2a; do
  wait_for 30 "labelled input on $i (automatic mpls bgp forwarding)" "[ \$(cat /proc/sys/net/mpls/conf/$i/input) = 1 ]"
done
wait_for 5 "show mpls interfaces lists the BGP interfaces" "[ \$(cli 'show mpls interfaces' | grep -cE '^(paa|pba|c1a|c2a) ') = 4 ]"
wait_for 5 "no input on the VRF interfaces" "[ \$(cat /proc/sys/net/mpls/conf/h3a/input) = 0 ]"

echo "== sessions"
for n in 10.2.1.2 10.2.2.2 10.3.1.2 10.3.2.2 10.255.1.3; do
  wait_for 120 "BGP session with $n" "cli 'show bgp summary' | grep '^$n ' | awk '{print \$7}' | grep -qE '^[0-9]+\$'"
done
wait_for 120 "FRR pc1 - pc2 multihop VPN session over GW's labels" "v pc1 show bgp neighbors 10.255.1.4 | grep -q 'BGP state = Established'"

echo "== option B: GW passes VPN routes on with its own labels"
wait_for 60 "GW has PA's VPN route with label 1100" "cli 'show bgp vpnv4 unicast all labels' | grep -E '^ *192.168.1.0/24' | grep -q 1100"
LB=$(in_label 'show bgp vpnv4 unicast all labels' 192.168.1.0/24)
echo "    GW's label for 64500:1:192.168.1.0/24: $LB"
wait_for 5 "GW allocated a label of its own" "[ -n \"$LB\" ] && [ \"$LB\" != 1100 ] && [ \"$LB\" != nolabel ]"
wait_for 30 "PB learned 192.168.1.0/24 with GW's label" "v pb show bgp ipv4 vpn 192.168.1.0/24 | grep -q 'Remote labels*: $LB'"
wait_for 10 "kernel swaps $LB for 1100 toward PA" "ip -f mpls route show $LB | grep -q 'as to 1100 via inet 10.2.1.2'"
wait_for 5 "show mpls forwarding-table lists the swap with its RD" "cli 'show mpls forwarding-table' | grep -E '^$LB ' | grep -q '64500:1:192.168.1.0/24'"
wait_for 5 "show mpls label table: $LB belongs to bgp-vpn" "cli 'show mpls label table' | grep -E '^ *$LB ' | grep -q bgp-vpn"
wait_for 60 "PB's VPN route installed with GW's label" "ns pb ip route show vrf red 192.168.1.0/24 | grep -q 'encap mpls  $LB '"
wait_for 60 "h2 -> h1 across the option B ASBR" "ns h2 ping -c2 -W2 192.168.1.10"
wait_for 30 "h1 -> h2" "ns h1 ping -c2 -W2 192.168.2.10"
capture pb/to-gw mpls "ns h2 ping -c2 192.168.1.10" > /tmp/b-in.txt
wait_for 1 "on the wire from PB: GW's label $LB" "grep -q 'MPLS (label $LB,.*ICMP echo request' /tmp/b-in.txt"
capture pa/to-gw mpls "ns h2 ping -c2 192.168.1.10" > /tmp/b-out.txt
wait_for 1 "on the wire to PA: PA's label 1100" "grep -q 'MPLS (label 1100,.*ICMP echo request' /tmp/b-out.txt"
echo "== option B, VPNv6 over IPv6 eBGP sessions"
for n in fd00:21::2 fd00:22::2; do
  wait_for 60 "BGP session with $n" "cli 'show bgp summary' | grep '^$n ' | awk '{print \$7}' | grep -qE '^[0-9]+\$'"
done
wait_for 60 "GW has PA's VPNv6 route with label 1101" "cli 'show bgp vpnv6 unicast all labels' | grep -E '^ *fd00:1::/64' | grep -q 1101"
LB6=$(in_label 'show bgp vpnv6 unicast all labels' fd00:1::/64)
echo "    GW's label for 64500:1:fd00:1::/64: $LB6"
wait_for 30 "PB learned fd00:1::/64 with GW's label, next hop GW's IPv6 address" "v pb show bgp ipv6 vpn fd00:1::/64 | grep -q 'Remote labels*: $LB6' && v pb show bgp ipv6 vpn fd00:1::/64 | grep -q 'fd00:22::1'"
wait_for 10 "kernel swaps $LB6 for 1101 toward PA over IPv6" "ip -f mpls route show $LB6 | grep -q 'as to 1101 via inet6 fd00:21::2'"
wait_for 30 "GW's vrf red: IPv6 routes from PA and PB with their VPN labels" "ip -6 route show vrf red fd00:1::/64 | grep -q 'encap mpls  1101' && ip -6 route show vrf red fd00:2::/64 | grep -q 'encap mpls  1201'"
wait_for 60 "PB installed fd00:1::/64 with GW's label" "ns pb ip -6 route show vrf red fd00:1::/64 | grep -q 'encap mpls  $LB6 '"
wait_for 30 "h2 -> h1 IPv6 across the option B ASBR" "ns h2 ping -6 -c2 -W2 fd00:1::10"
wait_for 30 "h1 -> h2 IPv6" "ns h1 ping -6 -c2 -W2 fd00:2::10"
capture pb/to-gw mpls "ns h2 ping -6 -c2 fd00:1::10" > /tmp/b6-in.txt
wait_for 1 "on the wire from PB: GW's label $LB6 over IPv6" "grep -q 'MPLS (label $LB6,.*ICMP6, echo request' /tmp/b6-in.txt"
capture pa/to-gw mpls "ns h2 ping -6 -c2 fd00:1::10" > /tmp/b6-out.txt
wait_for 1 "on the wire to PA: PA's label 1101" "grep -q 'MPLS (label 1101,.*ICMP6, echo request' /tmp/b6-out.txt"
wait_for 30 "h3 (GW vrf red) -> h1 IPv6 (VPNv6 label popped into the VRF on the way back)" "ns h3 ping -6 -c2 -W2 fd00:1::10"
wait_for 30 "h2 -> h3 IPv6" "ns h2 ping -6 -c2 -W2 fd00:3::10"

echo "== GW's own VRF (pop and look up)"
wait_for 60 "h3 (GW vrf red) -> h1" "ns h3 ping -c2 -W2 192.168.1.10"
wait_for 30 "h1 -> h3" "ns h1 ping -c2 -W2 192.168.3.10"
wait_for 30 "h2 -> h3" "ns h2 ping -c2 -W2 192.168.3.10"
echo "== route-target filter"
wait_for 30 "with the filter off, PB gets PA's green route (RT nobody here imports)" "v pb show bgp ipv4 vpn | grep -q 192.168.9.0/24"
configure "router bgp 64501" "bgp default route-target filter" >/dev/null
wait_for 60 "with the filter on, GW drops it and PB loses it" "! cli 'show bgp vpnv4 unicast all' | grep -q 192.168.9.0/24 && ! v pb show bgp ipv4 vpn | grep -q 192.168.9.0/24"
wait_for 5 "red routes stay (VRF red imports them)" "v pb show bgp ipv4 vpn | grep -q 192.168.1.0/24"
configure "router bgp 64501" "no bgp default route-target filter" >/dev/null
wait_for 60 "filter off again: GW asks PA again (route refresh) and passes it on" "v pb show bgp ipv4 vpn | grep -q 192.168.9.0/24"
echo "== withdrawal frees the label"
vtysh -N pa -c "configure terminal" -c "router bgp 64500 vrf red" -c "address-family ipv4 unicast" -c "no redistribute connected" >/dev/null
wait_for 60 "PB loses the route" "! v pb show bgp ipv4 vpn | grep -q 192.168.1.0/24"
wait_for 10 "GW's label $LB is gone from the kernel and the label table" "[ -z \"\$(ip -f mpls route show $LB)\" ] && ! cli 'show mpls label table' | grep -qE '^ *$LB '"
vtysh -N pa -c "configure terminal" -c "router bgp 64500 vrf red" -c "address-family ipv4 unicast" -c "redistribute connected" >/dev/null
wait_for 60 "re-advertised: h2 -> h1 again" "ns h2 ping -c2 -W2 192.168.1.10"

echo "== BGP-only MPLS: labeled unicast hop by hop"
wait_for 60 "GW learned PC1's and PC2's loopbacks with implicit null" "cli 'show bgp ipv4 unicast labels' | grep -E '^ *10.255.1.3/32' | grep -q imp-null && cli 'show bgp ipv4 unicast labels' | grep -E '^ *10.255.1.4/32' | grep -q imp-null"
L4=$(in_label 'show bgp ipv4 unicast labels' 10.255.1.4/32)
L3=$(in_label 'show bgp ipv4 unicast labels' 10.255.1.3/32)
echo "    GW's LU labels: 10.255.1.4/32 $L4, 10.255.1.3/32 $L3"
wait_for 30 "PC1 learned PC2's loopback with GW's label $L4" "v pc1 show bgp ipv4 labeled-unicast 10.255.1.4/32 | grep -q 'Remote labels*: $L4'"
wait_for 10 "GW pops $L4 toward PC2 (its implicit null)" "ip -f mpls route show $L4 | grep -q 'via inet 10.3.2.2' && ! ip -f mpls route show $L4 | grep -q ' as '"
wait_for 5 "label $L4 belongs to bgp-lu" "cli 'show mpls label table' | grep -E '^ *$L4 ' | grep -q bgp-lu"
wait_for 30 "PC1 reaches PC2's loopback through GW's label" "ns pc1 ping -c2 -W2 -I 10.255.1.3 10.255.1.4"
capture pc1/to-gw mpls "ns pc1 ping -c2 -I 10.255.1.3 10.255.1.4" > /tmp/lu.txt
wait_for 1 "on the wire from PC1: GW's LU label $L4" "grep -q 'MPLS (label $L4,.*ICMP echo request' /tmp/lu.txt"

echo "== option C: VPN next hops through labeled unicast"
wait_for 60 "GW's vrf blue has PC1's route via its loopback, VPN label 1300" "ip route show vrf blue 192.168.5.0/24 | grep -q 'encap mpls  1300 via 10.3.1.2'"
wait_for 60 "h4 (GW vrf blue) -> h5 (PC1)" "ns h4 ping -c2 -W2 192.168.5.10"
wait_for 60 "h5 -> h4" "ns h5 ping -c2 -W2 192.168.4.10"
wait_for 90 "PC1's VRF route to h6 resolves through GW's LU label" "v pc1 show ip route vrf blue 192.168.6.0/24 | grep -q 'label $L4/1400'"
wait_for 60 "h5 -> h6 (PC1 -> PC2 through GW's LU swap)" "ns h5 ping -c2 -W2 192.168.6.10"
capture pc1/to-gw mpls "ns h5 ping -c2 192.168.6.10" > /tmp/c-in.txt
wait_for 1 "on the wire from PC1: LU label $L4 over VPN label 1400" "grep -qE 'MPLS \(label $L4, [^)]*\)[[:space:]]*\(label 1400,' /tmp/c-in.txt"
capture pc2/to-gw mpls "ns h5 ping -c2 192.168.6.10" > /tmp/c-out.txt
wait_for 1 "on the wire to PC2: only the VPN label 1400" "grep -q 'MPLS (label 1400,.*ICMP echo request' /tmp/c-out.txt"
wait_for 5 "show mpls forwarding-table lists the LU pop" "cli 'show mpls forwarding-table' | grep -E '^$L4 ' | grep -q 'Pop Label.*10.255.1.4/32'"

echo "== option C, VPNv6 (6VPE through labeled unicast)"
wait_for 60 "GW's vrf blue: PC1's IPv6 route via the LU path, VPN label 1301" "ip -6 route show vrf blue fd00:5::/64 | grep -q 'encap mpls  1301' && ip -6 route show vrf blue fd00:5::/64 | grep -q '10.3.1.2'"
wait_for 30 "PC1 learned GW's IPv6 route (IPv4-mapped next hop of GW's loopback; FRR 10.2 prints it in hex)" "v pc1 show bgp ipv6 vpn fd00:4::/64 | grep -qE '::ffff:(aff:101|10\.255\.1\.1)' && [ -n \"\$(rlabel pc1 ipv6\ vpn fd00:4::/64)\" ]"
frr6 pc1 blue fd00:4::/64 $(rlabel pc1 "ipv6 vpn" fd00:4::/64) 10.3.1.1 to-gw
wait_for 30 "h4 (GW vrf blue) -> h5 IPv6" "ns h4 ping -6 -c2 -W2 fd00:5::10"
wait_for 30 "h5 -> h4 IPv6" "ns h5 ping -6 -c2 -W2 fd00:4::10"
frr6 pc1 blue fd00:6::/64 $L4/1401 10.3.1.1 to-gw
frr6 pc2 blue fd00:5::/64 $L3/1301 10.3.2.1 to-gw
wait_for 30 "h5 -> h6 IPv6 through GW's LU labels" "ns h5 ping -6 -c2 -W2 fd00:6::10"
capture pc1/to-gw mpls "ns h5 ping -6 -c2 fd00:6::10" > /tmp/c6.txt
wait_for 1 "on the wire from PC1: LU label $L4 over VPN label 1401, IPv6 inside" "grep -qE 'MPLS \(label $L4, [^)]*\)[[:space:]]*\(label 1401,.*ICMP6, echo request' /tmp/c6.txt"

echo "== no errors"
wait_for 1 "no ERROR lines in the router log" "! grep -q 'level=ERROR' /var/log/gw.log"
echo "--- show mpls forwarding-table"; cli 'show mpls forwarding-table'
echo "--- show bgp vpnv4 unicast all labels"; cli 'show bgp vpnv4 unicast all labels'
echo "--- show bgp vpnv6 unicast all labels"; cli 'show bgp vpnv6 unicast all labels'
echo "--- show bgp ipv4 unicast labels"; cli 'show bgp ipv4 unicast labels'
pass=$(wc -l </tmp/passes); fail=$(wc -l </tmp/fails)
if [ $fail -gt 0 ]; then
  echo "--- gw.log (WARN/ERROR)"; grep -E 'WARN|ERROR' /var/log/gw.log | tail -30
  echo "--- ip -f mpls route"; ip -f mpls route
fi
echo "MPLS BGP VM TEST DONE passed=$pass failed=$fail"
