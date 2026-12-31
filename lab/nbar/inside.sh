#!/bin/bash
# Runs inside the container of lab/nbar/verify.sh.
#
#   h1 (10.1.0.10, .11, 2001:db8:1::10) --eth1-- router --eth2-- srv (203.0.113.80 and .81,
#                                                       \--eth3-- 2001:db8:80::80)
#   h2 (10.4.0.10) --eth4, vrf red-- router --eth5, vrf red-- srv2 (203.0.113.80)
#
# eth2 is the way to the servers, eth3 the second one, which policy routing uses. Both have
# NAT for IPv4, so a connection that changed its way would break.
set -u
pass=0
failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then ok "$name"; else bad "$name"; head -5 /tmp/check.out | cut -c1-300; fi; }
wait_for() {
	local secs=$1 name=$2 i=0; shift 2
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/dev/null 2>&1; then ok "$name"; return 0; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"
}
cli() { bgprouter cli -c "$1"; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli >/tmp/conf.out 2>&1; grep '^%' /tmp/conf.out; true; }
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

leg() { # leg NS PORT DEV ADDR...
	local ns=$1 port=$2 dev=$3 a; shift 3
	ip link add "$port" type veth peer name "$dev" netns "$ns"
	ip link set dev "$port" up
	ip -n "$ns" link set dev "$dev" up
	for a in "$@"; do case $a in *:*) ip -n "$ns" addr add "$a" dev "$dev" nodad ;; *) ip -n "$ns" addr add "$a" dev "$dev" ;; esac; done
}
for n in h1 srv h2 srv2; do ip netns add $n; ip -n $n link set lo up; ip netns exec $n sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0; done
leg h1 eth1 eth0 10.1.0.10/24 10.1.0.11/24 2001:db8:1::10/64
leg srv eth2 wan1 10.2.0.2/24 2001:db8:2::2/64
leg srv eth3 wan2 10.3.0.2/24 2001:db8:3::2/64
leg h2 eth4 eth0 10.4.0.10/24
leg srv2 eth5 eth0 10.5.0.2/24
ip -n h1 route add default via 10.1.0.1
ip -n h1 -6 route add default via 2001:db8:1::1
ip -n srv addr add 203.0.113.80/32 dev lo
ip -n srv addr add 203.0.113.81/32 dev lo
ip -n srv addr add 2001:db8:80::80/128 dev lo nodad
ip -n srv -6 route add default via 2001:db8:2::1
ip -n h2 route add default via 10.4.0.1
ip -n srv2 addr add 203.0.113.80/32 dev lo
ip -n srv2 route add default via 10.5.0.1
# The servers are 10 ms away. An application is known a moment after the first packets; without
# a delay a whole download can be over by then, and counts as unknown.
for d in "srv wan1" "srv wan2" "srv2 eth0"; do tc -n ${d% *} qdisc add dev ${d#* } root netem delay 10ms limit 200000 || exit 2; done
ip netns exec srv tool serve >/tmp/srv.log 2>&1 &
ip netns exec srv2 tool serve >/tmp/srv2.log 2>&1 &
trap 'kill $(jobs -p) 2>/dev/null' EXIT

cat >/tmp/r.conf <<'EOC'
router-id 10.1.0.1
vrf definition red
!
access-list 1 permit 10.1.0.0 0.0.0.255
ip nat inside source list 1 interface eth2 overload
access-list 2 permit 10.1.0.0 0.0.0.255
ip nat inside source list 2 interface eth3 overload
ip nbar custom backup composite server-name *.backup.example.com
ip nbar custom backup udp 9102
!
class-map match-any streaming
 match protocol netflix
class-map match-any backups
 match protocol backup
class-map match-any site
 match protocol tls server-name media.example.net
class-map match-any lost
 match protocol unknown
policy-map mark
 class streaming
  set dscp af41
 class backups
  set dscp cs1
 class site
  set dscp af31
 class lost
  set dscp cs2
!
interface eth1
 ip address 10.1.0.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
 ip nat inside
 ip nbar protocol-discovery
interface eth2
 ip address 10.2.0.1 255.255.255.0
 ipv6 address 2001:db8:2::1/64
 ip nat outside
 service-policy output mark
interface eth3
 ip address 10.3.0.1 255.255.255.0
 ipv6 address 2001:db8:3::1/64
 ip nat outside
interface eth4
 vrf forwarding red
 ip address 10.4.0.1 255.255.255.0
 ip nbar protocol-discovery
interface eth5
 vrf forwarding red
 ip address 10.5.0.1 255.255.255.0
!
ip route 203.0.113.0 255.255.255.0 10.2.0.2
ip route vrf red 203.0.113.0 255.255.255.0 10.5.0.2
ipv6 route 2001:db8:80::/64 2001:db8:2::2
ip dns server
ip dns listen interface eth1
ip host api.netflix.com 203.0.113.81
EOC
start() { bgprouter -config /tmp/r.conf >>/tmp/router.log 2>&1 & pid=$!; local i=0; until cli "show version" >/dev/null 2>&1 || [ $i -gt 30 ]; do sleep 1; i=$((i + 1)); done; }
start
wait_for 20 "recognition is active" sh -c 'bgprouter cli -c "show ip nbar statistics" | grep -q "recognition: active"'

# rx APP [IFACE]: bytes that came in from an application; tx the other way
count() { bgprouter api /api/nbar | tr -d ' \n' | sed 's/{"interface":/\n&/g' | grep "^{\"interface\":\"$2\"" | sed 's/{"application":/\n&/g' | grep "^{\"application\":\"$1\"" | sed "s/.*\"$3\":\([0-9]*\).*/\1/" | grep . || echo 0; }
rx() { count "$1" "${2:-eth1}" in_bytes; }
tx() { count "$1" "${2:-eth1}" out_bytes; }
more() { # more NAME BYTES BEFORE AFTER
	if [ $(($4 - $3)) -ge "$2" ]; then ok "$1"; else bad "$1 ($3 -> $4)"; fi
}
get() { ip netns exec h1 curl -sk -m 10 -o /dev/null "$@"; }
to() { echo "--connect-to $1::203.0.113.$2:"; }

check "the servers answer (precondition)" ip netns exec h1 curl -sk -m 10 --retry 5 --retry-all-errors -o /dev/null http://203.0.113.80/1
check "the servers answer over IPv6 (precondition)" ip netns exec h1 curl -sk -m 10 --retry 5 --retry-all-errors -o /dev/null 'http://[2001:db8:80::80]/1'
if [ "$failed" -gt 0 ]; then
	echo "  the lab has no traffic: nothing here is a result about recognition"
	nft list table inet bgprouter 2>/dev/null | grep -A12 postrouting; ip route; tail -5 /tmp/router.log; conntrack -L 2>/dev/null | head
	exit 2
fi
echo "== recognition on eth1 =="
b=$(tx netflix); get $(to api.netflix.com 80) https://api.netflix.com/200000
more "TLS: 200 kB from *.netflix.com are netflix" 190000 "$b" "$(tx netflix)"
b=$(tx ssl); get $(to www.example.org 80) https://www.example.org/100000
more "TLS to another name is ssl" 95000 "$b" "$(tx ssl)"
b=$(tx netflix); get $(to www.netflix.com 80) http://www.netflix.com/100000
more "HTTP by its Host header" 95000 "$b" "$(tx netflix)"
b=$(tx backup); get $(to a.backup.example.com 80) https://a.backup.example.com:8443/100000
more "an application of the operator's own, by server name on another port" 95000 "$b" "$(tx backup)"
b=$(tx netflix); ip netns exec h1 tool split 10.1.0.10 203.0.113.80:443 www.netflix.com 100000 >/tmp/split.out
more "a ClientHello in three segments" 95000 "$b" "$(tx netflix)"
# the server refuses this handshake, so there is next to no traffic to count: ask what was read
bgprouter cli -c "monitor ip nbar seconds 4" >/tmp/ech.txt 2>&1 &
mon=$!
sleep 1
ip netns exec h1 tool ech 10.1.0.10 203.0.113.80:443 www.netflix.com hidden.example.org >/tmp/ech.out 2>&1
wait $mon
check "with Encrypted Client Hello the outer name counts" grep -q "10.1.0.10 > 203.0.113.80:443 tcp netflix www.netflix.com" /tmp/ech.txt
check "and the inner one is not seen" sh -c 'grep -q netflix /tmp/ech.txt && ! grep -q hidden /tmp/ech.txt'
b=$(tx netflix); get --connect-to 'www.netflix.com::[2001:db8:80::80]:' https://www.netflix.com/100000
more "IPv6" 95000 "$b" "$(tx netflix)"
b=$(rx netflix)
ip netns exec h1 timeout 3 openssl s_client -quic -alpn h3 -servername www.netflix.com -connect 203.0.113.80:443 </dev/null >/tmp/quic.out 2>&1
more "QUIC: OpenSSL's client" 1000 "$b" "$(rx netflix)"
b=$(rx ssh); (sleep 1; echo SSH-2.0-client; sleep 1) | ip netns exec h1 timeout 3 nc 203.0.113.80 2022 >/dev/null 2>&1
more "SSH on another port, by the server's banner" 40 "$b" "$(rx ssh)"
b=$(rx unknown); ip netns exec h1 tool say 10.1.0.10 203.0.113.80:4000
more "an unknown protocol is unknown" 500 "$b" "$(rx unknown)"
b=$(tx ssl eth4); ip netns exec h2 curl -sk -m 10 -o /dev/null --connect-to www.example.org::203.0.113.80: https://www.example.org/100000
more "in a VRF, with the same addresses" 95000 "$b" "$(tx ssl eth4)"
check "show ip nbar protocol-discovery lists them" sh -c 'bgprouter cli -c "show ip nbar protocol-discovery interface eth1 top-n 3" | grep -E "^ (netflix|ssl|backup) +[0-9]"'

echo "== QoS =="
ip netns exec srv timeout 6 tcpdump -nv -i wan1 'ip and tcp and src host 10.2.0.1' >/tmp/dscp.txt 2>/dev/null &
sleep 1
get $(to www.netflix.com 80) https://www.netflix.com/300000
wait $!
# the ClientHello itself goes out before its application is known
check "packets of netflix leave with DSCP af41 (tos 0x88)" sh -c '[ "$(grep -c "tos 0x88" /tmp/dscp.txt)" -ge 3 ]'
check "the first ones, not yet recognised, are in the class of unknown (0x40)" grep -q "tos 0x40" /tmp/dscp.txt
check "show policy-map counts the class" sh -c 'bgprouter cli -c "show policy-map interface eth2" | grep -A1 "Class-map: streaming" | grep -qE "[1-9][0-9]* packets"'

ip netns exec srv timeout 6 tcpdump -nv -i wan1 'ip and tcp and src host 10.2.0.1' >/tmp/site.txt 2>/dev/null &
sleep 1
get $(to media.example.net 80) https://media.example.net/300000
get $(to other.example.net 80) https://other.example.net/300000
wait $!
check "a class by server name alone: media.example.net leaves with af31 (tos 0x68)" sh -c '[ "$(grep -c "tos 0x68" /tmp/site.txt)" -ge 3 ]'
check "another name at the same address is not in it" sh -c '[ "$(grep -c "tos 0x0" /tmp/site.txt)" -ge 3 ]'

echo "== names stay private =="
bgprouter cli -c "monitor ip nbar seconds 4" >/tmp/names.txt 2>&1 &
mon=$!
sleep 1
get $(to very-private.example.org 80) https://very-private.example.org/10
wait $mon
check "monitor ip nbar shows the server's name" grep -q "10.1.0.10 > 203.0.113.80:443 tcp ssl very-private.example.org" /tmp/names.txt
bgprouter cli -c "show tech-support archive /tmp/tech.tar.gz" >/tmp/tech.out 2>&1
check "the support archive exists" sh -c 'mkdir -p /tmp/tech && tar xzf /tmp/tech.tar.gz -C /tmp/tech'
check "no name in the archive, the log and the status" sh -c 'bgprouter api /api/nbar >/tmp/status.json && [ -s /tmp/status.json ] && [ -s /tmp/router.log ] && ! grep -rqs very-private /tmp/tech /tmp/router.log /tmp/status.json'

echo "== limits =="
b=$(bgprouter api /api/nbar | tr -d ' \n' | sed 's/.*"packets":\([0-9]*\),"unreadable.*/\1/')
ip netns exec h1 tool flood 10.1.0.10 203.0.113.80:4000 5 >/tmp/flood.out &
sleep 1
n=$(tx netflix); get --interface 10.1.0.11 $(to www.netflix.com 80) https://www.netflix.com/100000
wait $!
a=$(bgprouter api /api/nbar | tr -d ' \n' | sed 's/.*"packets":\([0-9]*\),"unreadable.*/\1/')
echo "     $(cat /tmp/flood.out) connections in 5 s, $((a - b)) packets looked at"
check "a flood from one host is looked at, but 200 times a second, no more" [ $((a - b)) -ge 200 -a $((a - b)) -le 1500 ]
check "the rest is counted" sh -c 'bgprouter cli -c "show ip nbar statistics" | grep -qE "[1-9][0-9]* over the limit of a host"'
more "meanwhile another host's connections are recognised" 95000 "$n" "$(tx netflix)"
looked() { bgprouter api /api/nbar | tr -d ' \n' | sed 's/.*"packets":\([0-9]*\),"unreadable.*/\1/'; }
srcs=
for i in $(seq 100 163); do ip -n h1 addr add 2001:db8:1::$i/64 dev eth0 nodad; srcs="$srcs,2001:db8:1::$i"; done
b=$(looked)
ip netns exec h1 tool flood "${srcs#,}" '[2001:db8:80::80]:4000' 5 >/tmp/flood.out
sleep 1
a=$(looked)
echo "     $(cat /tmp/flood.out) connections in 5 s from 64 addresses of one IPv6 network, $((a - b)) packets looked at"
check "an IPv6 host that changes its address is one host" [ $((a - b)) -ge 200 -a $((a - b)) -le 1500 ]
for i in $(seq 100 163); do ip -n h1 addr del 2001:db8:1::$i/64 dev eth0; done
conntrack -F >/dev/null 2>&1

echo "== policy routing =="
conf "route-map apps permit 10" "match protocol netflix backup" "set ip next-hop 10.3.0.2" "exit" "interface eth1" "ip policy route-map apps"
via() { cat /sys/class/net/$1/statistics/rx_bytes; } # what the servers sent over a link
# the answers come back over the link the request took, whose address NAT gave it
way() { # way NAME LINK CMD...
	local name=$1 link=$2 x y; shift 2
	x=$(via "$link"); "$@"; y=$(via "$link")
	if [ $((y - x)) -ge 95000 ]; then ok "$name"; else bad "$name (eth2/eth3 wrong: $((y - x)) bytes over $link)"; fi
}
sleep 1
way "the first connection to a server keeps the ordinary way" eth2 get $(to www.netflix.com 80) https://www.netflix.com/100000
way "the second one takes the way of its application" eth3 get $(to www.netflix.com 80) https://www.netflix.com/100000
way "another application at the same address does not, once it is known" eth2 sh -c 'for i in 1 2; do ip netns exec h1 curl -sk -m 10 -o /dev/null --connect-to www.example.org::203.0.113.80: https://www.example.org/100000; done'
check "the router's DNS server answers" sh -c 'ip netns exec h1 nslookup api.netflix.com 10.1.0.1 | grep -q 203.0.113.81'
sleep 1
way "after its DNS answer the first connection already takes it" eth3 get $(to api.netflix.com 81) https://api.netflix.com/100000
x=$(cat /sys/class/net/eth3/statistics/tx_packets)
echo hello | ip netns exec h1 timeout 1 nc -u 203.0.113.80 9102 >/tmp/udp.out 2>&1
echo "     $(cat /tmp/udp.out | head -c 100), $(($(cat /sys/class/net/eth3/statistics/tx_packets) - x)) packets over eth3"
check "an application by port, from the first packet" sh -c "[ \$(cat /sys/class/net/eth3/statistics/tx_packets) -gt $x ] && grep -q hello /tmp/udp.out"

echo "== flowtable =="
conf "interface eth1" "no ip nbar protocol-discovery" "firewall acceleration flowtable" "interface eth3" "firewall acceleration flowtable" "exit" "firewall" "acceleration flowtable"
if nft list flowtables 2>/dev/null | grep -q eth1; then
	ip netns exec h1 curl -sk -m 20 --limit-rate 100k -o /tmp/slow --connect-to api.netflix.com::203.0.113.81: https://api.netflix.com/600000 &
	slow=$!
	wait_for 5 "a recognised connection is offloaded" sh -c 'conntrack -L 2>/dev/null | grep 203.0.113.81 | grep -q OFFLOAD'
	# conntrack prints only labels that have a name: bits 120-127 are the application
	mkdir -p /etc/xtables; for i in 0 1 2 3 4 5 6 7; do echo "$((120 + i)) app$i"; done >/etc/xtables/connlabel.conf
	check "with its application on it" sh -c 'conntrack -L -o labels >/tmp/labels.txt 2>&1; cat /tmp/labels.txt; grep 203.0.113.81 /tmp/labels.txt | grep OFFLOAD | grep -q "labels=.*app"'
	wait $slow
	check "and arrives complete" [ "$(stat -c %s /tmp/slow)" = 600000 ]
	conf "interface eth1" "ip nbar protocol-discovery"
	check "an interface with protocol discovery is kept out, and says why" sh -c 'bgprouter cli -c "show firewall acceleration" | grep -q "protocol-discovery"'
else
	echo "  SKIP this kernel has no flowtable"
	conf "interface eth1" "ip nbar protocol-discovery"
fi
conf "firewall" "no acceleration flowtable" "exit" "interface eth1" "no ip policy route-map apps"

echo "== restart and removal =="
ip netns exec h1 curl -sk -m 30 --limit-rate 40k -o /tmp/long --connect-to www.netflix.com::203.0.113.80: https://www.netflix.com/600000 &
long=$!
sleep 2
cli "write memory" >/dev/null 2>&1
kill -9 $pid; sleep 1; start
wait_for 20 "recognition is active after a crash" sh -c 'bgprouter cli -c "show ip nbar statistics" | grep -q "recognition: active"'
sleep 3
more "a connection from before keeps its application" 20000 0 "$(tx netflix)"
wait $long
check "and is not disturbed" [ "$(stat -c %s /tmp/long)" = 600000 ]
conf "interface eth1" "no ip nbar protocol-discovery" "interface eth4" "no ip nbar protocol-discovery" "interface eth2" "no service-policy output mark"
check "without a user there is no table and nothing is copied" sh -c '! nft list tables | grep -q bgprouter_nbar && bgprouter cli -c "show ip nbar statistics" | grep -q "not active"'
check "no error in the router's log" sh -c '! grep -E "ERROR|recovered from a panic" /tmp/router.log'

grep -E 'WARN|ERROR' /tmp/router.log | sort | uniq -c | head -10
echo
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]
