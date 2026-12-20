#!/bin/sh
# Runs inside the VM: MPLS and LDP between bgprouter and FRR. See setup.sh for the
# topology. Prints PASS/FAIL lines and "MPLS VM TEST DONE".
here=$(dirname "$0")
exec 2>&1
pass=0; fail=0
ok() { echo "PASS $1"; pass=$((pass+1)); }
bad() { echo "FAIL $1"; fail=$((fail+1)); }
# wait SECONDS NAME COMMAND: retry until the command succeeds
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
# capture "IF..." FILTER COMMAND: run COMMAND while capturing on each interface, then
# print each packet on one line. NS/IF captures in a namespace: on the far end of
# our link it sees what we send and receive whatever the backend, while a capture on
# our side misses frames that XDP redirects (they bypass the kernel's taps).
capture() {
  pids=
  for i in $1; do
    case $i in
    */*) ip netns exec ${i%/*} tcpdump -lnv -i ${i#*/} "$2" >/tmp/cap.${i##*/} 2>/dev/null & pids="$pids $!" ;;
    *) tcpdump -lnv -i $i "$2" >/tmp/cap.$i 2>/dev/null & pids="$pids $!" ;;
    esac
  done
  sleep 2; eval "$3" >/dev/null 2>&1; sleep 2
  kill -INT $pids 2>/dev/null; wait $pids 2>/dev/null
  for i in $1; do cat /tmp/cap.${i##*/}; done | awk '/^[0-9]/ {if (l) print l; l=$0; next} {l=l " " $0} END {print l}'
}
# configure LINE...: enter configuration mode on the router
configure() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli; }
# local_label PREFIX: the router's label for PREFIX
local_label() { cli "show mpls ldp bindings $1" | awk '/local binding: *label/ {print $NF; exit}'; }
# the forwarding backend under test (run.sh --backend), and its fast path counters
B=$(cat $here/backend 2>/dev/null || echo linux)
# on veth, which the lab uses, auto and hybrid stay away from native XDP
case $B in ebpf-xdp) mode=xdp-generic ;; ebpf-xdp-native) mode=xdp-native ;; *) mode=tc ;; esac
# the backend's name in the configuration
CB=$B; [ "$B" = ebpf-xdp-native ] && CB=ebpf-xdp
ctr() { bgprouter api /api/mpls/forwarding | sed -n "s/.*\"$1\": *\([0-9]*\).*/\1/p" | head -1; }
# sessions: how many LDP and BGP sessions came up so far
sessions() { grep -cE 'session up|session established' /var/log/pe1.log; }

echo "=== MPLS VM TEST START $(uname -r) backend $B"
sh $here/setup.sh
PE2=10.255.0.2/32

echo "== sessions"
wait_for 90 "LDP session with P1 (link, MD5)" "cli 'show mpls ldp neighbor' | grep -A3 'Ident: 10.255.0.11:0' | grep -q 'State: Oper'"
wait_for 30 "LDP session with P2 (link)" "cli 'show mpls ldp neighbor' | grep -A3 'Ident: 10.255.0.12:0' | grep -q 'State: Oper'"
wait_for 30 "LDP session with PE3 (link)" "cli 'show mpls ldp neighbor' | grep -A3 'Ident: 10.255.0.3:0' | grep -q 'State: Oper'"
wait_for 45 "targeted LDP session with PE2" "cli 'show mpls ldp neighbor' | grep -A3 'Ident: 10.255.0.2:0' | grep -q 'State: Oper'"
wait_for 5 "P1's session uses MD5" "cli 'show mpls ldp neighbor' | grep -A1 'Ident: 10.255.0.11:0' | grep -q 'MD5 on'"
wait_for 5 "PE2 is discovered by targeted hellos only" "cli 'show mpls ldp discovery' | grep '10.255.0.2:0' | grep -q targeted"
wait_for 5 "link adjacencies on all three core interfaces" "[ \$(cli 'show mpls ldp discovery' | grep -cE '^ +(p1a|p2a|pe3a) ') = 3 ]"
for n in p1 p2 pe3; do
  wait_for 30 "FRR $n sees us operational" "v $n show mpls ldp neighbor | grep '10.255.0.1 ' | grep -q OPERATIONAL"
done
wait_for 30 "FRR pe2 sees the targeted session" "v pe2 show mpls ldp neighbor | grep '10.255.0.1 ' | grep -q OPERATIONAL"
wait_for 5 "show mpls interfaces" "[ \$(cli 'show mpls interfaces' | grep -c 'Yes (ldp) .* Yes\$') = 3 ]"

echo "== bindings and forwarding table"
wait_for 60 "PE2's loopback has two equal paths with labels" "[ \$(ip route show $PE2 | grep -c 'encap mpls') = 2 ]"
wait_for 10 "both P labels are in use, others retained (liberal retention)" "[ \$(cli 'show mpls ldp bindings $PE2' | grep -c 'in use') = 2 ] && [ \$(cli 'show mpls ldp bindings $PE2' | grep -c 'remote binding') -ge 4 ]"
L=$(local_label $PE2)
wait_for 10 "our label $L for PE2 is swapped toward both P routers" "[ \$(ip -f mpls route show $L | grep -c 'as ') = 2 ]"
wait_for 10 "PE3 learned our label for PE2" "v pe3 show mpls ldp binding $PE2 | grep '10.255.0.1' | grep -qw $L"
L3=$(local_label 10.255.0.3/32)
wait_for 10 "PHP: our label $L3 for PE3 is popped toward it" "ip -f mpls route show $L3 | grep -q 'via inet 10.1.3.2' && ! ip -f mpls route show $L3 | grep -q ' as '"
wait_for 5 "show mpls forwarding-table lists swap, pop and the VRF label" "cli 'show mpls forwarding-table' | grep -q 'Pop Label .*10.255.0.3/32' && cli 'show mpls forwarding-table' | grep -q '$PE2' && cli 'show mpls forwarding-table' | grep -q 'vrf red'"
wait_for 5 "no label for a neighbor's own loopback (implicit null)" "cli 'show mpls ldp bindings 10.255.0.3/32' | grep -q 'lsr: 10.255.0.3:0, label: imp-null'"
wait_for 5 "show ip route shows the pushed labels" "cli 'show ip route' | grep -A1 '$PE2' | grep -q 'label '"

echo "== data plane"
wait_for 30 "ping PE1 -> PE2 loopback over the LSP" "ping -c2 -W2 -I 10.255.0.1 10.255.0.2"
wait_for 30 "ping PE2 -> PE1 loopback over the LSP" "ns pe2 ping -c2 -W2 -I 10.255.0.2 10.255.0.1"
# either P may take the flow, so capture on both core links
capture "p1a p2a" mpls "ping -c2 -I 10.255.0.1 10.255.0.2" > /tmp/own.txt
wait_for 1 "our own packets leave labelled" "grep -q 'MPLS (label .*ICMP echo request' /tmp/own.txt"
capture pe3/to-pe1 mpls "ns pe3 ping -c2 -I 10.255.0.3 10.255.0.2" > /tmp/transit-in.txt
wait_for 1 "transit: PE3 sends us packets with our label $L" "grep -q 'label $L,' /tmp/transit-in.txt"
wait_for 10 "transit: PE3 -> PE2 through our swap" "ns pe3 ping -c2 -W2 -I 10.255.0.3 10.255.0.2"
capture pe3/to-pe1 'icmp or mpls' "ns pe2 ping -c2 -I 10.255.0.2 10.255.0.3" > /tmp/php.txt
wait_for 1 "PHP: we send PE3's traffic unlabelled" "grep -q 'ICMP echo request' /tmp/php.txt && ! grep 'ICMP echo request' /tmp/php.txt | grep -q 'MPLS'"

echo "== BGP over the LSPs (the P routers have no BGP)"
wait_for 60 "BGP route to PE2's network is installed with PE2's labels" "ip route show 203.0.113.0/24 | grep -q 'encap mpls'"
wait_for 1 "P1 has no route to it" "! ns p1 ip route get 203.0.113.1"
wait_for 30 "ping across the BGP-free core" "ping -c2 -W2 -I 198.51.100.1 203.0.113.1"

echo "== VPNv4 and VPNv6 over LDP"
for p in "10.255.0.2 2000" "10.255.0.3 3000"; do
  set -- $p
  wait_for 90 "VPN routes from $1 in vrf red" "cli 'show ip route vrf red' | grep -q 'via $1'"
done
wait_for 30 "kernel pushes transport + VPN label toward PE2 on two paths" "[ \$(ip route show vrf red 192.168.2.0/24 | grep -c 'encap mpls  [0-9]*/2000') = 2 ]"
wait_for 10 "only the VPN label toward the neighbor PE3" "ip route show vrf red 192.168.3.0/24 | grep -q 'encap mpls  3000 '"
wait_for 10 "IPv6 VPN route (6VPE) with labels" "ip -6 route show vrf red fd00:2::/64 | grep -q 'encap mpls'"
wait_for 30 "h1 -> h2 (VPNv4 over LDP)" "ns h1 ping -c2 -W2 192.168.2.10"
wait_for 30 "h2 -> h1" "ns h2 ping -c2 -W2 192.168.1.10"
# FRR 10.2 cannot program a 6VPE route into Linux itself (zebra: "IPv6 routes can not
# use an IPv4 nexthop"), so the FRR PEs' return routes are added by hand, with the
# next hop and label stack that FRR computed from our LDP and BGP labels.
frr6() { # PE PREFIX
  set -- $1 $2 $(v $1 show ipv6 route vrf red $2 | grep -m1 'via to-' | sed -E 's/.* ([0-9.]+), via (to-[a-z0-9]+).*label ([^,]+),.*/\1 \2 \3/')
  [ $# = 5 ] || { echo "no labelled path for $2 on $1"; return; }
  ns $1 ip -6 route replace $2 vrf red encap mpls ${5#implicit-null/} via ::ffff:$3 dev $4 onlink
}
wait_for 30 "FRR pe2 and pe3 computed label stacks for our IPv6 VPN route" "v pe2 show ipv6 route vrf red fd00:1::/64 | grep -q 'via to-p.*label .*1000' && v pe3 show ipv6 route vrf red fd00:1::/64 | grep -q 'label .*1000'"
frr6 pe2 fd00:1::/64; frr6 pe2 fd00:3::/64; frr6 pe3 fd00:1::/64; frr6 pe3 fd00:2::/64
wait_for 30 "h1 -> h2 (VPNv6 over LDP)" "ns h1 ping -6 -c2 -W2 fd00:2::10"
wait_for 30 "h2 -> h1 IPv6" "ns h2 ping -6 -c2 -W2 fd00:1::10"
wait_for 30 "h1 -> h3 (VPN label only)" "ns h1 ping -c2 -W2 192.168.3.10"
wait_for 30 "h1 -> h3 IPv6" "ns h1 ping -6 -c2 -W2 fd00:3::10"
wait_for 30 "h3 -> h2 (label stack swapped by us in transit)" "ns h3 ping -c2 -W2 192.168.2.10"
wait_for 30 "h3 -> h2 IPv6" "ns h3 ping -6 -c2 -W2 fd00:2::10"
capture "p1a p2a" mpls "ns h1 ping -c2 192.168.2.10" > /tmp/vpn.txt
wait_for 1 "VPN packets carry two labels" "grep -qE 'MPLS \(label [0-9]+, [^)]*\)[[:space:]]*\(label 2000,' /tmp/vpn.txt"
wait_for 10 "core links have the configured mtu 1508" "[ \$(cat /sys/class/net/p1a/mtu) = 1508 ] && cli 'show running-config' | grep -q 'mtu 1508'"
wait_for 10 "1500-byte packets cross the VPN unfragmented (two labels, DF set)" "ns h1 ping -M do -c2 -W3 -s 1472 192.168.2.10"
wait_for 10 "TCP across the VPN" "(ns h2 sh -c 'echo hello | timeout 20 nc -l -p 5000' &) ; sleep 1; ns h1 sh -c 'echo | timeout 10 nc 192.168.2.10 5000' | grep -q hello"

if [ "$B" != linux ]; then
  echo "== forwarding backend $B"
  wait_for 30 "fast path attached to the three core interfaces ($mode)" "[ \$(cli 'show mpls forwarding backend' | grep -cE '^(p1a|p2a|pe3a) .* $mode ') = 3 ]"
  s0=$(ctr forwarded_swap)
  ns pe3 ping -c20 -i0.05 -W2 -I 10.255.0.3 10.255.0.2 >/dev/null
  wait_for 5 "transit swaps are forwarded by the fast path" "[ \$(ctr forwarded_swap) -ge $((s0+20)) ]"
  p0=$(ctr forwarded_pop); t0=$(ctr punt_tc_cannot_pop)
  ns pe2 ping -c20 -i0.05 -W2 -I 10.255.0.2 10.255.0.3 >/dev/null
  if [ "$mode" = tc ]; then
    wait_for 5 "tc hands penultimate hop pops to the kernel" "[ \$(ctr punt_tc_cannot_pop) -ge $((t0+20)) ]"
  else
    wait_for 5 "penultimate hop pops are forwarded by the fast path" "[ \$(ctr forwarded_pop) -ge $((p0+20)) ]"
  fi
  v0=$(ctr forwarded_vrf)
  ns h2 ping -c20 -i0.05 -W2 192.168.1.10 >/dev/null; ns h3 ping -6 -c5 -i0.1 -W2 fd00:1::10 >/dev/null
  if [ "$mode" != tc ]; then
    wait_for 5 "VPN labels (IPv4 and IPv6) are popped into the VRF by the fast path" "[ \$(ctr forwarded_vrf) -ge $((v0+25)) ]"
  fi
  wait_for 5 "no forwarding errors" "[ \$(ctr errors) = 0 ]"
  wait_for 5 "show mpls acceleration" "cli 'show mpls acceleration' | grep -q 'fast path running'"
  wait_for 5 "show mpls forwarding statistics counts our label for PE2" "cli 'show mpls forwarding statistics' | grep -E '^$(local_label $PE2) ' | grep -q yes"
fi

if [ "$B" != linux ]; then
  echo "== switching the backend on the running router"
  n0=$(sessions)
  configure "mpls forwarding backend linux"
  wait_for 20 "linux: no fast path left on the interfaces" "cli 'show mpls forwarding backend' | grep -q 'Forwarding backend: linux' && ! ip link show p1a | grep -q xdp && ! tc filter show dev p1a ingress 2>/dev/null | grep -q bgpr_mpls"
  wait_for 10 "traffic flows through the kernel" "ns h1 ping -c2 -W2 192.168.2.10 && ns pe3 ping -c2 -W2 -I 10.255.0.3 10.255.0.2"
  configure "mpls forwarding backend $CB"
  wait_for 20 "back to $CB" "[ \$(cli 'show mpls forwarding backend' | grep -cE '^(p1a|p2a|pe3a) .* $mode ') = 3 ]"
  s0=$(ctr forwarded_swap)
  wait_for 10 "traffic takes the fast path again" "ns pe3 ping -c5 -i0.1 -W2 -I 10.255.0.3 10.255.0.2 >/dev/null && [ \$(ctr forwarded_swap) -ge $((s0+5)) ]"
  configure "interface pe3a" "mpls forwarding backend linux"
  wait_for 20 "per interface: pe3a back to the kernel, the others stay" "! cli 'show mpls forwarding backend' | grep -qE '^pe3a ' && ! ip link show pe3a | grep -q xdp && [ \$(cli 'show mpls forwarding backend' | grep -cE '^(p1a|p2a) .* $mode ') = 2 ]"
  wait_for 10 "and forwards in the kernel" "ns pe3 ping -c2 -W2 -I 10.255.0.3 10.255.0.2"
  configure "interface pe3a" "no mpls forwarding backend linux"
  wait_for 20 "pe3a back on the fast path" "cli 'show mpls forwarding backend' | grep -qE '^pe3a .* $mode '"
  wait_for 1 "no LDP or BGP session was reset by the switches" "[ \$(sessions) = $n0 ] || { grep -E 'session up|session established' /var/log/pe1.log | tail -n +$((n0+1)); false; }"
fi

echo "== traceroute through labelled paths"
# only bgprouter answers for labelled packets; the Linux P routers stay silent
# hop N HOST ARGS...: the address that answered for hop N
hop() { n=$1 h=$2; shift 2; ns $h traceroute -n -q 1 -w 2 -m 6 "$@" | awk -v n=$n '$1 == n {print $2}'; }
wait_for 10 "transit: we answer for an expired label (swap)" "[ \"\$(hop 1 pe3 -s 10.255.0.3 10.255.0.2)\" = 10.1.3.1 ]"
wait_for 10 "penultimate hop: we answer before popping" "hop 2 pe2 -s 10.255.0.2 10.255.0.3 | grep -qE '^10\.1\.[12]\.1\$'"
wait_for 20 "VPN transit: the reply follows the label stack" "[ \"\$(hop 2 h3 192.168.2.10)\" = 10.1.3.1 ]"
wait_for 20 "VPN egress: the reply is routed in the VRF" "[ \"\$(hop 2 h3 192.168.1.10)\" = 10.1.3.1 ]"
wait_for 5 "the replies are counted" "bgprouter api /api/mpls | grep -qE '\"ttl_expired_replies\": *[1-9]'"

if [ "$B" != linux ]; then
  wait_for 5 "expiring labels are handed to the kernel and its responder" "[ \$(ctr punt_ttl_expiring) -gt 0 ]"
fi

echo "== TTL propagation"
# The P routers send no "time exceeded" for labelled packets and Linux does not copy a
# popped label's TTL into the label under it, so this uses a single-label path: PE1 -> P -> PE2.
hops() { traceroute -n -w 2 -q 1 -m 5 -s 10.255.0.1 10.255.0.2 | tail -n +2 | wc -l; }
wait_for 20 "the core hop counts against the TTL (propagated)" "[ \$(hops) = 2 ]"
configure "no mpls ip propagate-ttl"
wait_for 90 "no mpls ip propagate-ttl: routes come back" "ns h1 ping -c1 -W2 192.168.2.10 && [ \$(ip route show $PE2 | grep -c 'encap mpls') = 2 ]"
wait_for 20 "no mpls ip propagate-ttl: the core is hidden from traceroute" "[ \$(hops) = 1 ]"
wait_for 5 "the setting is in the running configuration" "cli 'show running-config' | grep -q 'no mpls ip propagate-ttl'"
configure "mpls ip propagate-ttl"
wait_for 90 "propagate-ttl restored" "[ \$(cat /proc/sys/net/mpls/ip_ttl_propagate) = 1 ] && ns h1 ping -c1 -W2 192.168.2.10"

echo "== link failure"
wait_for 90 "both paths back" "[ \$(ip route show $PE2 | grep -c 'encap mpls') = 2 ]"
ip link set p1a down
wait_for 30 "traffic moves to P2 when the P1 link fails" "ns h1 ping -c2 -W1 192.168.2.10"
wait_for 30 "one labelled path remains" "[ \$(ip route show $PE2 | grep -c 'encap mpls') = 1 ] && ip route show $PE2 | grep -q 'via 10.1.2.2'"
wait_for 45 "the P1 session is torn down" "! cli 'show mpls ldp neighbor' | grep -A3 'Ident: 10.255.0.11:0' | grep -q 'State: Oper'"
# the return path depends on the FRR routers converging too
began=$(date +%s)
wait_for 30 "transit still works" "ns pe3 ping -c2 -W2 -I 10.255.0.3 10.255.0.2"
echo "    transit answered after $(($(date +%s) - began))s"
ip link set p1a up; ip addr replace 10.1.1.1/24 dev p1a
wait_for 120 "both paths again after the link returns" "[ \$(ip route show $PE2 | grep -c 'encap mpls') = 2 ]"
wait_for 30 "VPN on two paths again" "[ \$(ip route show vrf red 192.168.2.0/24 | grep -c 'encap mpls') = 2 ]"

echo "== label withdraw and session reset"
ns pe2 ip link add lb1 type dummy; ns pe2 ip link set lb1 up; ns pe2 ip addr add 10.255.0.22/32 dev lb1
# the route can take a neighbor's label a moment before our own is allocated
wait_for 60 "a new loopback on PE2 gets labels" "ip route show 10.255.0.22 | grep -q 'encap mpls' && [ -n \"\$(local_label 10.255.0.22/32)\" ]"
NEW=$(local_label 10.255.0.22/32)
ns pe2 ip link del lb1
# FRR keeps advertising the deleted loopback, so neighbors' bindings may remain
wait_for 60 "removing it withdraws our label and its forwarding entry" "[ -z \"\$(ip -f mpls route show $NEW)\" ] && ! cli 'show mpls ldp bindings 10.255.0.22/32' | grep -q 'local binding: *label' && ! ip route show 10.255.0.22 | grep -q ."
if [ "$B" != linux ]; then
  wait_for 10 "the withdrawn label $NEW left the fast path" "! cli 'show mpls forwarding statistics' | grep -q '^$NEW '"
fi
v p2 clear mpls ldp neighbor >/dev/null
wait_for 45 "session with P2 recovers after clear" "cli 'show mpls ldp neighbor' | grep -A3 'Ident: 10.255.0.12:0' | grep -q 'State: Oper' && [ \$(ip route show $PE2 | grep -c 'encap mpls') = 2 ]"
wait_for 10 "ping after the reset" "ns h1 ping -c2 -W2 192.168.2.10"

echo "== explicit null"
configure "mpls ldp explicit-null"
wait_for 90 "P1 gets explicit null for our loopback" "v p1 show mpls ldp binding 10.255.0.1/32 | grep '10.255.0.1 ' | grep -qw exp-null"
wait_for 60 "traffic with explicit null arrives" "ns pe2 ping -c2 -W2 -I 10.255.0.2 10.255.0.1"
capture "p1a p2a" mpls "ns pe2 ping -c2 -I 10.255.0.2 10.255.0.1" > /tmp/null.txt
wait_for 1 "the packets arrive with label 0" "grep -q '(label 0 (IPv4 explicit NULL).*ICMP echo request' /tmp/null.txt"
wait_for 60 "VPN traffic with explicit null above the VPN label" "ns h2 ping -c2 -W2 192.168.1.10"
configure "no mpls ldp explicit-null"
wait_for 90 "implicit null restored" "v p1 show mpls ldp binding 10.255.0.1/32 | grep '10.255.0.1 ' | grep -qw imp-null"

echo "== label range and host routes"
configure "mpls label range 500 600" "mpls ldp label allocate global host-routes"
wait_for 120 "labels come from the configured range" "cli 'show mpls label range' | grep -q '500/600' && l=\$(local_label $PE2) && [ \$l -ge 500 ] && [ \$l -le 600 ]"
wait_for 30 "only host routes get labels" "b=\$(cli 'show mpls ldp bindings 10.1.11.0/24'); ! echo \"\$b\" | grep -q 'local binding: *label' && echo \"\$b\" | grep -q 'no local binding: not a host route'"
wait_for 90 "VPN still works" "ns h1 ping -c2 -W2 192.168.2.10"
configure "no mpls label range 500 600" "no mpls ldp label allocate global host-routes"
wait_for 120 "defaults restored" "cli 'show mpls label range' | grep -q '16/1048575' && ns h1 ping -c1 -W2 192.168.2.10"

echo "== FRR advertising explicit null"
vtysh -N pe3 -c 'configure terminal' -c 'mpls ldp' -c 'address-family ipv4' -c 'label local advertise explicit-null' >/dev/null
wait_for 45 "we push explicit null toward PE3" "ip route show 10.255.0.3 | grep -q 'encap mpls  0 '"
wait_for 30 "and it delivers" "ping -c2 -W2 -I 10.255.0.1 10.255.0.3"

echo "== stop"
# expected: BGP sessions drop when a configuration change restarts the router, and
# installs fail for a moment after a link goes down
logbad=$(grep -E 'level=(WARN|ERROR)|WARN|ERROR' /var/log/pe1.log | grep -v -e 'fib delete failed' -e 'use of closed network connection' -e 'network is unreachable' \
  -e 'proto=bgp .*connection reset by peer' -e 'configuration change disrupts' -e 'native XDP on veth' | head -20)
if [ -z "$logbad" ]; then ok "no warnings or errors in the router log"; else bad "warnings or errors in the router log"; echo "$logbad" | sed 's/^/    /'; fi
pkill -x bgprouter
wait_for 30 "FRR drops our labels when the router stops" "! v p1 show mpls ldp neighbor | grep '10.255.0.1 ' | grep -q OPERATIONAL"
wait_for 10 "the router removed its label routes and labelled routes" "[ -z \"\$(ip -f mpls route show)\" ] && ! ip route show | grep -q 'encap mpls'"
wait_for 5 "and its fast path" "! ip link | grep -q xdp && ! tc filter show dev p1a ingress 2>/dev/null | grep -q bgpr_mpls"

echo "=== MPLS VM TEST DONE passed=$pass failed=$fail"
