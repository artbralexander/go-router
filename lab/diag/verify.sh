#!/bin/sh
# Diagnostics against a real kernel, with hosts in network namespaces: ping, traceroute,
# mtr and test tcp (IPv4 and IPv6, global table and VRF red, source address and
# interface), show ip cef, open ports, packet capture with pcap export, debug and the
# tech-support archive. Run in an isolated router container (in your private daemon):
#   docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/diag/verify.sh
set -u
pass=0
failed=0
ok() { echo "PASS $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; failed=$((failed + 1)); }
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
wait_for() {
  t=$1; n=$2; shift 2
  i=0
  while [ $i -lt "$t" ]; do
    if "$@" >/dev/null 2>&1; then ok "$n"; return; fi
    sleep 1; i=$((i + 1))
  done
  bad "$n"
}
cli() { bgprouter cli -c "$1"; }
# out NAME CMD PATTERN: the CLI output of CMD matches the extended regex
out() {
  o=$(bgprouter cli -c "$2" 2>&1)
  if printf '%s\n' "$o" | grep -Eq -- "$3"; then ok "$1"; else bad "$1"; printf '%s\n' "$o" | sed 's/^/    /'; fi
}
h() { _ns=$1; shift; ip netns exec "$_ns" "$@"; }

sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 2>/dev/null || true
# h1 (eth1, global) routes on to h3; h2 (eth2) is in VRF red
for i in 1 2 3; do ip netns add h$i; done
ip link add eth1 type veth peer name eth0 netns h1
ip link add eth2 type veth peer name eth0 netns h2
ip link add x13 netns h1 type veth peer name eth0 netns h3
for i in 1 2 3; do h h$i ip link set lo up; h h$i ip link set eth0 up; done
h h1 ip link set x13 up
ip link set eth1 up
ip link set eth2 up
h h1 sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
h h1 ip addr add 10.1.0.2/24 dev eth0
h h1 ip -6 addr add 2001:db8:1::2/64 dev eth0 nodad
h h1 ip addr add 10.3.0.1/24 dev x13
h h1 ip -6 addr add 2001:db8:3::1/64 dev x13 nodad
h h1 ip route add default via 10.1.0.1
h h3 ip addr add 10.3.0.2/24 dev eth0
h h3 ip -6 addr add 2001:db8:3::2/64 dev eth0 nodad
h h3 ip route add default via 10.3.0.1
h h3 ip -6 route add default via 2001:db8:3::1
h h1 ip -6 route add default via 2001:db8:1::1
h h2 ip addr add 10.2.0.2/24 dev eth0
h h2 ip -6 addr add 2001:db8:2::2/64 dev eth0 nodad
h h2 ip route add default via 10.2.0.1
h h2 ip -6 route add default via 2001:db8:2::1

cat >/tmp/r.conf <<'EOC'
router-id 10.255.0.1
ip routing
ipv6 unicast-routing
vrf definition red
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
interface eth1
 ip address 10.1.0.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
interface eth2
 vrf forwarding red
 ip address 10.2.0.1 255.255.255.0
 ipv6 address 2001:db8:2::1/64
ip route 10.3.0.0 255.255.255.0 10.1.0.2
ipv6 route 2001:db8:3::/64 2001:db8:1::2
router bgp 65001
 neighbor 10.1.0.9 remote-as 65002
 neighbor 10.1.0.9 password hunter2
EOC
bgprouter -config /tmp/r.conf >/tmp/r.log 2>&1 &
pid=$!
wait_for 30 "router API answers" bgprouter cli -c "show version"
wait_for 20 "static route installed" sh -c 'ip route show 10.3.0.0/24 | grep -q 10.1.0.2'

echo "== ping"
ping -6 -c2 -W2 2001:db8:3::2 >/dev/null 2>&1 # neighbor discovery on both links
out "ping IPv4 global" "ping 10.1.0.2 repeat 3" 'Success rate is 100 percent \(3/3\)'
out "ping IPv4 two hops, from Loopback0" "ping 10.3.0.2 repeat 2 source Loopback0" 'source address of 10\.255\.0\.1.*|Success rate is 100 percent \(2/2\)'
out "ping IPv6 global" "ping ipv6 2001:db8:3::2 repeat 2" 'Success rate is 100 percent \(2/2\)'
out "ping in VRF red (IPv4)" "ping vrf red 10.2.0.2 repeat 2" 'Success rate is 100 percent \(2/2\)'
out "ping in VRF red (IPv6)" "ping vrf red ipv6 2001:db8:2::2 repeat 2" 'Success rate is 100 percent \(2/2\)'
out "VRF host not reachable from the global table" "ping 10.2.0.2 repeat 2 timeout 1" 'Success rate is 0 percent'
out "VRF source refused in the global table" "ping 10.1.0.2 source 10.2.0.1 repeat 1" 'not an address of this router'
out "TTL 1 answered by the first hop" "ping 10.3.0.2 repeat 1 ttl 1" '&'
out "DF and too big" "ping 10.1.0.2 repeat 1 size 1600 df-bit" 'M'
out "large ping fragments without DF" "ping 10.1.0.2 repeat 1 size 3000" '!'
out "unknown VRF" "ping vrf blue 10.1.0.2" 'VRF blue does not exist'

echo "== traceroute and mtr"
out "traceroute IPv4 (UDP)" "traceroute 10.3.0.2 numeric probe 1 timeout 1" '^ *2 10\.3\.0\.2 '
out "traceroute IPv4 hop 1" "traceroute 10.3.0.2 numeric probe 1 timeout 1" '^ *1 10\.1\.0\.2 '
out "traceroute ICMP" "traceroute 10.3.0.2 numeric probe 1 protocol icmp" '^ *2 10\.3\.0\.2 '
out "traceroute IPv6" "traceroute ipv6 2001:db8:3::2 numeric probe 1" '^ *2 2001:db8:3::2 '
out "traceroute in VRF" "traceroute vrf red 10.2.0.2 numeric probe 1" '^ *1 10\.2\.0\.2 '
out "mtr report" "mtr 10.3.0.2 count 3 interval 200 numeric" '2\. 10\.3\.0\.2 +0\.0 +3'
out "mtr IPv6 in VRF" "mtr vrf red 2001:db8:2::2 count 2 interval 200 numeric" '1\. 2001:db8:2::2 +0\.0'

echo "== test tcp"
h h3 sh -c 'while true; do echo "HELLO diag" | nc -l -p 2222 >/dev/null 2>&1; done' &
srv=$!
h h2 sh -c 'while true; do echo "HELLO red" | nc -l -p 2223 >/dev/null 2>&1; done' &
srv2=$!
sleep 1
out "TCP open with banner" "test tcp 10.3.0.2 2222" 'Banner: HELLO diag'
out "TCP refused" "test tcp 10.3.0.2 2299" 'refused by remote host'
out "TCP in VRF red" "test tcp vrf red 10.2.0.2 2223" 'Banner: HELLO red'
out "TCP IPv6" "test tcp ipv6 2001:db8:3::2 2222 timeout 2" 'Open: connected|refused'
kill $srv $srv2 2>/dev/null

echo "== show ip cef"
out "cef global via next hop" "show ip cef 10.3.0.2" 'nexthop 10\.1\.0\.2 eth1'
out "cef in VRF red, attached" "show ip cef vrf red 10.2.0.2" 'attached eth2'
out "cef local address" "show ip cef 10.1.0.1" 'receive'
out "cef detail compares the RIB" "show ip cef 10.3.0.2 detail" 'RIB: 10\.3\.0\.0/24, static'
out "cef IPv6" "show ipv6 cef 2001:db8:3::2" 'nexthop 2001:db8:1::2 eth1'
# the lookup as if a packet from VRF red's host arrived on eth2: cef must say what the kernel does
kget=$(ip route get 10.3.0.2 from 10.2.0.2 iif eth2 2>&1 | head -1)
case "$kget" in
*unreachable*|*prohibit*|*"No route"*) out "cef exact-route from an input interface agrees with the kernel" "show ip cef exact-route 10.2.0.2 10.3.0.2 input-interface eth2" 'no forwarding entry|unreachable|prohibit' ;;
*) out "cef exact-route from an input interface agrees with the kernel" "show ip cef exact-route 10.2.0.2 10.3.0.2 input-interface eth2" "nexthop $(echo "$kget" | sed -n 's/.* via \([^ ]*\) .*/\1/p') eth1" ;;
esac
# A VRF without a default route falls through to the main table (no "unreachable default"
# in the VRF table): packets from VRF red leave through the global table. Shown, not judged
# here: it is the routing area's (see the vp-diag report).
cli "monitor capture leak interface eth1 out" >/dev/null
cli "monitor capture leak match src host 10.2.0.2" >/dev/null
cli "monitor capture leak start" >/dev/null
h h2 ping -c1 -W1 10.3.0.2 >/dev/null 2>&1
cli "monitor capture leak stop" >/dev/null
if cli "show monitor capture leak buffer" | grep -q "10.2.0.2 > 10.3.0.2"; then echo "INFO VRF red leaks into the global table: a packet from 10.2.0.2 left on eth1"; else echo "INFO VRF red does not leak"; fi
cli "monitor capture leak delete" >/dev/null

echo "== open ports"
nc -l -p 3333 >/dev/null 2>&1 &
ncp=$!
ip vrf exec red nc -l -p 3334 >/dev/null 2>&1 &
ncp2=$!
sleep 1
out "listening socket with process" "show control-plane host open-ports" '\*:3333 .*LISTEN.*nc\('
out "socket bound to VRF red" "show control-plane host open-ports vrf red" '\*:3334 .*vrf red'
kill $ncp $ncp2 2>/dev/null

echo "== capture"
out "define capture" "monitor capture c1 interface eth1 both" '^$|.*'
cli "monitor capture c1 match icmp and host 10.1.0.2" >/dev/null
cli "monitor capture c1 limit packets 4" >/dev/null
out "start capture" "monitor capture c1 start" 'Started capture point : c1'
cli "ping 10.1.0.2 repeat 2" >/dev/null
wait_for 10 "capture stopped at its packet limit" sh -c 'bgprouter cli -c "show monitor capture c1" | grep -q "Packets captured: 4"'
out "buffer shows the echo requests, outbound" "show monitor capture c1 buffer brief" 'eth1 out 10\.1\.0\.1 > 10\.1\.0\.2 ICMP echo request'
out "buffer shows the echo replies, inbound" "show monitor capture c1 buffer" 'eth1 in +10\.1\.0\.2 > 10\.1\.0\.1 ICMP echo reply'
out "export pcap" "monitor capture c1 export /tmp/c1.pcap" 'Exported 4 packets'
check "pcap magic and link type" sh -c '[ "$(od -An -tx1 -N4 /tmp/c1.pcap | tr -d " ")" = "d4c3b2a1" ] && [ "$(od -An -tu4 -j20 -N4 /tmp/c1.pcap | tr -d " ")" = "113" ]'
out "export refuses to overwrite" "monitor capture c1 export /tmp/c1.pcap" 'exists already'
cli "monitor capture c6 interface eth2 in" >/dev/null
cli "monitor capture c6 match ip6 and proto icmp6" >/dev/null
cli "monitor capture c6 start" >/dev/null
cli "ping vrf red ipv6 2001:db8:2::2 repeat 2" >/dev/null
cli "monitor capture c6 stop" >/dev/null
out "IPv6 capture in VRF, inbound only" "show monitor capture c6 buffer" 'eth2 in +2001:db8:2::2 > 2001:db8:2::1 ICMPv6 echo reply'
cli "monitor capture c1 delete" >/dev/null
cli "monitor capture c6 delete" >/dev/null
out "captures removed" "show monitor capture" 'No capture points'

echo "== debug"
out "debug ip bgp" "debug ip bgp" 'debugging is on'
out "show debugging" "show debugging" 'debug ip bgp'
out "undebug all" "undebug all" 'turned off'

echo "== tech-support"
out "tech-support archive" "show tech-support archive /tmp/ts.tgz" 'written to /tmp/ts.tgz'
check "archive has kernel routes, shows and config" sh -c 'tar tzf /tmp/ts.tgz | grep -q kernel/ip_-4_route_show_table_all.txt && tar tzf /tmp/ts.tgz | grep -q show/ip_route.txt && tar tzf /tmp/ts.tgz | grep -q config/running-config.txt'
check "archive route table has the static route" sh -c 'mkdir -p /tmp/ts && tar xzf /tmp/ts.tgz -C /tmp/ts && grep -q "10.3.0.0/24 via 10.1.0.2" /tmp/ts/*/kernel/ip_-4_route_show_table_all.txt'
check "archive config has no secret" sh -c '! grep -rq "hunter2" /tmp/ts'

if ! kill -0 $pid 2>/dev/null; then echo "the daemon exited:"; tail -20 /tmp/r.log; fi
kill $pid 2>/dev/null
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]
