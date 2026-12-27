#!/bin/sh
# HSRP between two routers with hosts on two LANs, in the global table or in a VRF
# (VRF=blue): version 2 with fast timers, MD5, IPv4, IPv6, a secondary address and a
# following group on eth0; version 1 with the defaults of IOS on eth1. Virtual MACs, an
# access list on traffic to the virtual MAC, failover with the packet loss measured,
# preemption with delay, tracking, a wrong key, live changes, removal.
# Runs in a privileged lab container (see verify.sh).
#
#   h1 (192.0.2.10, 2001:db8:1::10) --lan1-- eth0 r1 ul --- inet (198.51.100.1, .2, 2001:db8:99::1)
#   h2 (203.0.113.10)               --lan2-- eth1    \
#                     both LANs also on eth0, eth1 r2 ul --/
set -u
vrf=${VRF:-}
pass=0
failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
wait_for() {
	secs=$1 name=$2; shift 2
	i=0
	while [ "$i" -lt "$((secs * 5))" ]; do
		if "$@" >/dev/null 2>&1; then ok "$name"; return 0; fi
		sleep 0.2; i=$((i + 1))
	done
	bad "$name"
	return 1
}
not() { ! "$@"; }
ns() { n=$1; shift; ip netns exec "$n" "$@"; }
hold() { [ "${HOLD:-}" = "$1" ] && sleep 100000; }
rcli() { n=$1; shift; ns "$n" bgprouter cli -a "/run/$n.sock" -c "$1"; }
rconf() { n=$1; shift; { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | ns "$n" bgprouter cli -a "/run/$n.sock"; }
state() { rcli "$1" "show standby brief" | awk -v g="$2" '$2 == g {print $5}'; }
is() { [ "$(state "$1" "$2")" = "$3" ]; }
says() { rcli "$1" "show standby" | grep -q -- "$2"; }

mkdir -p /run/bgprouter
for b in lan1 lan2; do ip link add $b type bridge; ip link set $b up; done
for n in h1 h2 r1 r2 inet; do ip netns add $n; ip -n $n link set lo up; done
ns inet sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.ignore_routes_with_linkdown=1 net.ipv6.conf.all.ignore_routes_with_linkdown=1
port() { # NS IF BRIDGE
	ip link add p-$1-$2 type veth peer name $2 netns $1
	ip link set p-$1-$2 master $3 up
	ip -n $1 link set $2 up
}
port h1 eth0 lan1; port h2 eth0 lan2
for r in r1 r2; do port $r eth0 lan1; port $r eth1 lan2; done
ip -n h1 addr add 192.0.2.10/24 dev eth0
ip -n h1 addr add 2001:db8:1::10/64 dev eth0 nodad
ip -n h1 route add default via 192.0.2.254
ip -n h2 addr add 203.0.113.10/24 dev eth0
ip -n h2 route add default via 203.0.113.254
for i in 1 2; do
	ip link add ul netns r$i type veth peer name up$i netns inet
	ip -n r$i link set ul up
	ip -n inet link set up$i up
	ip -n inet addr add 10.0.$i.2/30 dev up$i
	ip -n inet addr add 2001:db8:9$i::2/64 dev up$i nodad
	ns r$i sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
done
for a in 198.51.100.1/32 198.51.100.2/32 2001:db8:99::1/128; do ip -n inet addr add $a dev lo; done
# The way back of the packets. "inet" stands for the routers upstream, which send nothing to a
# router that left or whose link is down. The kernel would: it chooses the way by a hash with a
# random seed per boot, and a router that has stopped keeps its addresses.
way_back() { # both|r2
	v4="nexthop via 10.0.1.1 nexthop via 10.0.2.1" v6="nexthop via 2001:db8:91::1 nexthop via 2001:db8:92::1"
	[ "$1" = both ] || v4="via 10.0.2.1" v6="via 2001:db8:92::1"
	for net in 192.0.2.0/24 203.0.113.0/24; do ip -n inet route replace $net $v4; done
	ip -n inet -6 route del 2001:db8:1::/64 2>/dev/null
	ip -n inet -6 route add 2001:db8:1::/64 $v6
}
ns inet sh -c 'for d in all up1 up2; do for v in 4 6; do echo 1 >/proc/sys/net/ipv$v/conf/$d/ignore_routes_with_linkdown; done; done'
way_back both

vrfdef= member= inv=
if [ -n "$vrf" ]; then
	vrfdef="vrf definition $vrf
 table 1001
!"
	member=" vrf forwarding $vrf"
	inv=" vrf $vrf"
fi
for i in 1 2; do
	prio=$((200 - i * 50)) # r1 150, r2 100
	learn=" 203.0.113.254" # only r1 has the address of the version 1 group: r2 learns it
	[ $i = 2 ] && learn=
	cat >/tmp/r$i.conf <<EOF
router-id 192.0.2.$i
api socket /run/r$i.sock
ip routing
ipv6 unicast-routing
$vrfdef
track 1 interface ul line-protocol
firewall
 input-policy drop
!
ip access-list extended NOTWO
 deny ip any host 198.51.100.2
 permit ip any any
!
interface ul
$member
 ip address 10.0.$i.1 255.255.255.252
 ipv6 address 2001:db8:9$i::1/64
!
interface eth0
$member
 ip address 192.0.2.$i 255.255.255.0
 ipv6 address 2001:db8:1::$i/64
 ip access-group NOTWO in
 standby version 2
 standby delay minimum 0 reload 0
 standby 1 ip 192.0.2.254
 standby 1 ip 192.0.2.253 secondary
 standby 1 timers msec 300 msec 1000
 standby 1 priority $prio
 standby 1 preempt delay minimum 4
 standby 1 authentication md5 key-string lab-standby-key
 standby 1 name LAN
 standby 1 track 1 decrement 60
 standby 2 ipv6 autoconfig
 standby 2 ipv6 2001:db8:1::fe/64
 standby 2 timers msec 300 msec 1000
 standby 2 priority $prio
 standby 2 preempt delay minimum 4
 standby 2 track 1 decrement 60
 standby 300 ip 192.0.2.252
 standby 300 follow LAN
!
interface eth1
$member
 ip address 203.0.113.$i 255.255.255.0
 standby delay minimum 0 reload 0
 standby ip$learn
 standby priority $prio
 standby preempt
!
ip route$inv 0.0.0.0 0.0.0.0 10.0.$i.2
ipv6 route$inv ::/0 2001:db8:9$i::2
EOF
done
start() { ip netns exec $1 bgprouter -config /tmp/$1.conf >>/tmp/$1.log 2>&1 & eval "pid_$1=\$!"; }
mac() { cat_mac=$(ip -n $1 link show $2 | awk '/link\/ether/ {print $2}'); echo "$cat_mac"; }
ping1() { ns $1 ping -c 1 -W 1 "$2"; }
neigh_is() { ping1 $1 $2; ip -n $1 neigh show "$2" | grep -q "lladdr $3"; }
has() { ip -n $1 addr show dev $2 | grep -q " $3/"; }
vmac() { ns $1 tc filter show dev $2 ingress 2>/dev/null | grep -q bgprouter_vmac; }
# a ping every 50 ms while something happens: how many answers were lost
# (ip netns exec itself, not ns: a function in the background would be a subshell)
flow() { ip netns exec $1 ping -i 0.05 -W 1 "$2" >/tmp/flow.$1 2>&1 & eval "flow_$1=\$!"; sleep 1; }
lost() { # NS: ends the ping, prints what was lost
	eval "kill -INT \$flow_$1; wait \$flow_$1" 2>/dev/null
	# wait can return before ping has written its summary
	for n in $(seq 30); do grep -q 'packets transmitted' /tmp/flow.$1 && break; sleep 0.1; done
	awk '/packets transmitted/ {print $1 - $4}' /tmp/flow.$1
}
loss_below() { # NAME NS LIMIT
	l=$(lost $2)
	[ -n "$l" ] || { echo "    ping of $2 ended without a summary:"; tail -n 5 /tmp/flow.$2 | cut -c1-200 | sed 's/^/      /'; }
	echo "    $1: $l packets lost at one every 50 ms, about $((${l:-9999} * 50)) ms"
	check "$1: below $(($3 * 50)) ms" [ "${l:-9999}" -lt "$3" ]
}

echo "== election (${vrf:-default}) =="
ip netns exec r1 tcpdump -i eth1 -c 4 -vnl udp port 1985 >/tmp/dump1 2>&1 &
start r1
start r2
wait_for 20 "r1 active, IPv4, version 2" is r1 1 Active || { cat /tmp/r1.log | tail -20; exit 1; }
wait_for 10 "r1 active, IPv6" is r1 2 Active
wait_for 15 "r2 standby, IPv4" is r2 1 Standby
wait_for 15 "r2 standby, IPv6" is r2 2 Standby
wait_for 30 "r1 active, version 1 with default timers" is r1 0 Active
wait_for 30 "r2 standby, version 1" is r2 0 Standby
rcli r1 "show standby brief" | sed 's/^/    /'
check "r2 learned the virtual address of the version 1 group" says r2 '203.0.113.254 (learnt)'
check "tcpdump reads our version 1 messages" grep -Eq 'HSRPv(0|1).*group=0.*203.0.113.254' /tmp/dump1
check "following group is active with its leader" is r1 300 Active
for a in 192.0.2.254 192.0.2.253 192.0.2.252 2001:db8:1::fe; do
	check "$a on r1 only" sh -c "ip -n r1 addr show eth0 | grep -q ' $a/' && ! ip -n r2 addr show eth0 | grep -q ' $a/'"
done
wait_for 10 "h1 reaches the internet through the virtual gateway" ping1 h1 198.51.100.1
check "192.0.2.254 has the MAC 0000.0c9f.f001" neigh_is h1 192.0.2.254 00:00:0c:9f:f0:01
check "secondary address has the same MAC" neigh_is h1 192.0.2.253 00:00:0c:9f:f0:01
check "following group has its own MAC 0000.0c9f.f12c" neigh_is h1 192.0.2.252 00:00:0c:9f:f1:2c
check "version 1 group has the MAC 0000.0c07.ac00" neigh_is h2 203.0.113.254 00:00:0c:07:ac:00
ip -n h1 -6 route add default via 2001:db8:1::fe
wait_for 10 "IPv6 through the virtual gateway" ping1 h1 2001:db8:99::1
check "2001:db8:1::fe has the MAC 0005.73a0.0002" neigh_is h1 2001:db8:1::fe 00:05:73:a0:00:02
ip -n h1 -6 route replace default via fe80::5:73ff:fea0:2 dev eth0
wait_for 10 "IPv6 through the virtual link-local address" ping1 h1 2001:db8:99::1
check "it has the virtual MAC too" sh -c 'ip -n h1 neigh show fe80::5:73ff:fea0:2 | grep -q 00:05:73:a0:00:02'
check "the interface's access list filters traffic to the virtual MAC" not ping1 h1 198.51.100.2
check "the filter answers for the virtual MAC on the active router" vmac r1 eth0
check "and not on the standby router" not vmac r2 eth0
arps() { ns h1 arping -c 2 -w 2 -I eth0 192.0.2.254 2>/dev/null | grep -ci 'reply from\|bytes from'; }
check "one ARP answer for each request" [ "$(arps)" = 2 ]
hold election

echo "== planned stop: r1 resigns =="
way_back r2
flow h1 198.51.100.1
flow h2 198.51.100.1
kill -TERM $pid_r1; wait $pid_r1 2>/dev/null
wait_for 5 "r2 active, IPv4" is r2 1 Active
wait_for 5 "r2 active, IPv6" is r2 2 Active
wait_for 5 "r2 active, version 1 (not after its 10 s hold time)" is r2 0 Active
sleep 1
loss_below "planned stop, version 2" h1 10
loss_below "planned stop, version 1" h2 10
check "the host kept the gateway's MAC" sh -c 'ip -n h1 neigh show 192.0.2.254 | grep -q 00:00:0c:9f:f0:01'
check "r1 left no virtual address" sh -c '! ip -n r1 addr | grep -Eq " (192.0.2.25[1234]|203.0.113.254|2001:db8:1::fe)/"'
check "r1 left no filter" sh -c '! ip netns exec r1 tc filter show dev eth0 ingress | grep -q vmac && ! ip netns exec r1 tc filter show dev eth1 ingress | grep -q vmac'

echo "== preemption with delay =="
start r1
wait_for 10 "r1 hears r2" is r2 1 Active
sleep 2
check "r1 waits for its preempt delay" is r2 1 Active
way_back both
flow h1 198.51.100.1
wait_for 15 "r1 preempts after the delay" is r1 1 Active
wait_for 10 "r2 is standby again" is r2 1 Standby
wait_for 15 "IPv6 too" is r1 2 Active
wait_for 40 "version 1 too" is r1 0 Active
loss_below "preemption" h1 10

echo "== crash: r1 killed and its links down =="
wait_for 40 "r2 standby, version 1" is r2 0 Standby
flow h1 198.51.100.1
flow h2 198.51.100.1
kill -KILL $pid_r1
for l in eth0 eth1 ul; do ip -n r1 link set $l down; done
wait $pid_r1 2>/dev/null
wait_for 5 "r2 active after the hold time of 1 s" is r2 1 Active
wait_for 15 "r2 active, version 1, after 10 s" is r2 0 Active
sleep 1
loss_below "crash, hold time 1 s" h1 40
loss_below "crash, hold time 10 s" h2 240
wait_for 5 "IPv6 through r2" ping1 h1 2001:db8:99::1
for l in ul eth0 eth1; do ip -n r1 link set $l up; done
ns r1 sh -c "ip -6 addr add 2001:db8:1::1/64 dev eth0 nodad; ip -6 addr add 2001:db8:91::1/64 dev ul nodad" 2>/dev/null
start r1
wait_for 25 "r1 comes back over what the crash left, and preempts" is r1 1 Active
wait_for 25 "IPv6 too" is r1 2 Active
wait_for 10 "h1 reaches the internet" ping1 h1 198.51.100.1

echo "== tracked uplink =="
ip -n r1 link set ul down
wait_for 10 "r1 at priority 90: r2 takes over after its delay" is r2 1 Active
check "show standby shows the decrement" says r1 'Priority 90 (configured 150)'
wait_for 10 "the following group goes along" is r2 300 Active
wait_for 5 "h1 reaches the internet through r2" ping1 h1 198.51.100.1
ip -n r1 link set ul up
wait_for 20 "uplink back: r1 active" is r1 1 Active
rconf r1 "interface eth0" "standby 1 track 1 shutdown" >/dev/null
ip -n r1 link set ul down
wait_for 5 "track shutdown: r1's group in Init" is r1 1 Init
wait_for 5 "r2 active" is r2 1 Active
rconf r1 "interface eth0" "standby 1 track 1 decrement 60" >/dev/null
ip -n r1 link set ul up
wait_for 20 "r1 active again" is r1 1 Active

echo "== authentication =="
rconf r2 "interface eth0" "standby 1 authentication md5 key-string other-key" >/dev/null
wait_for 10 "another key: both routers are active" is r2 1 Active
check "bad messages counted" sh -c "ip netns exec r2 bgprouter cli -a /run/r2.sock -c 'show standby eth0 1' | grep -Eq '[1-9][0-9]* with bad authentication'"
rconf r2 "interface eth0" "standby 1 authentication md5 key-string lab-standby-key" >/dev/null
wait_for 10 "same key: r2 standby" is r2 1 Standby
check "r1 stayed active" is r1 1 Active

echo "== live changes =="
rconf r1 "interface eth1" "standby use-bia" >/dev/null
wait_for 10 "use-bia: the gateway has r1's own MAC" neigh_is h2 203.0.113.254 "$(mac r1 eth1)"
check "no filter with use-bia" not vmac r1 eth1
rconf r1 "interface eth1" "no standby use-bia" >/dev/null
wait_for 10 "without: the virtual MAC again" neigh_is h2 203.0.113.254 00:00:0c:07:ac:00
rconf r1 "interface eth0" "standby 1 mac-address 0200.0000.0a01" >/dev/null
wait_for 10 "standby mac-address" neigh_is h1 192.0.2.254 02:00:00:00:0a:01
rconf r1 "interface eth0" "no standby 1 mac-address" >/dev/null
wait_for 10 "and back" neigh_is h1 192.0.2.254 00:00:0c:9f:f0:01
wait_for 20 "r2 standby" is r2 1 Standby
changes() { rcli $1 "show standby eth0 1" | awk '/state changes/ {print $1}'; }
before=$(changes r1)
rconf r1 "interface eth0" "standby 1 ip 192.0.2.251 secondary" >/dev/null
wait_for 5 "another secondary address, live" neigh_is h1 192.0.2.251 00:00:0c:9f:f0:01
rconf r1 "interface eth0" "no standby 1 ip 192.0.2.251 secondary" "no standby 1 ip 192.0.2.253 secondary" >/dev/null
wait_for 5 "secondary address removed" not has r1 eth0 192.0.2.253
check "the group stayed active" is r1 1 Active
check "without a change of state" [ "$(changes r1)" = "$before" ]

# only a standby router takes over at once: r2 needs a hold time to become it again
for g in 0 1 2; do wait_for 40 "r2 standby again, group $g" is r2 $g Standby; done
echo "== removal =="
rconf r1 "interface eth0" "no standby 300" "no standby 2" "no standby 1" "no standby delay" "no standby version" "interface eth1" "no standby" "no standby delay" >/dev/null
wait_for 5 "no group left" sh -c "ip netns exec r1 bgprouter cli -a /run/r1.sock -c 'show standby' | grep -q 'No HSRP groups'"
check "no line left in the configuration" sh -c "! ip netns exec r1 bgprouter cli -a /run/r1.sock -c 'show running-config' | grep -q standby"
all4() { [ "$(rcli r2 "show standby brief" | awk '$5 == "Active"' | wc -l)" = 4 ]; }
wait_for 5 "r2 took everything over" all4
check "r1 has no filter" sh -c '! ip netns exec r1 tc filter show dev eth0 ingress | grep -q vmac && ! ip netns exec r1 tc filter show dev eth1 ingress | grep -q vmac'
check "r1 has no virtual address" sh -c '! ip -n r1 addr | grep -Eq " (192.0.2.25[1234]|203.0.113.254|2001:db8:1::fe)/"'
kill -TERM $pid_r1 $pid_r2 2>/dev/null
wait 2>/dev/null
check "r2 has none either after its stop" sh -c '! ip -n r2 addr | grep -Eq " (192.0.2.25[1234]|203.0.113.254|2001:db8:1::fe)/"'
grep -q 'HSRPv' /tmp/dump1 || sed 's/^/    tcpdump: /' /tmp/dump1
check "no panic, no error" sh -c '! grep -E "panic|level=ERROR" /tmp/r1.log /tmp/r2.log'
hold end
[ "$failed" = 0 ] || grep -hE 'WARN|ERROR|HSRP' /tmp/r1.log /tmp/r2.log | grep -v 'level=INFO.*state=' | sort | uniq -c | head -20 | cut -c1-300
echo
echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ]
