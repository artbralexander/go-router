#!/bin/bash
# Runs in the bgplab-gr container (lab/fastreroute/verify.sh), or with "vpp" as argument in
# bgplab-vpp, where s forwards with VPP (lab/vpp/verify.sh lfa). bgprouter is s, the rest FRR:
#
#   h1 -- s ==br1== e --10-- d (203.0.113.1, 2001:db8:d::1)
#         |  10              |
#         +--10-- a --20-----+
#
# s forwards to d through e and has a as loop-free alternate. d answers through a, so only
# s's part of the path fails. br1 stands for a switch: taking its port to s down is a loss
# of carrier on s; when it stops forwarding between its ports, both sides keep their
# carrier and only BFD (or the dead interval) notices. h1 pings d every 10 ms meanwhile. At the
# end an FRR router takes the place of s (kernel only), for comparison.
. /lib.sh
DP=${1:-kernel} I=eth
S="ip netns exec s"
if [ "$DP" = vpp ]; then
	I=vpp
	[ -e /dev/vhost-net ] || mknod /dev/vhost-net c 10 238 # for linux-cp's taps
	command -v vtysh >/dev/null && mkdir -p /run/bgprouter
fi
V() { vppctl -s /run/bgprouter/vpp/cli.sock "$@"; }
for n in s e a d h1; do
	ip netns add $n; nsx $n ip link set lo up
	nsx $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
nsx h1 sysctl -qw net.ipv6.conf.all.forwarding=0
link() { ip link add $2 netns $1 type veth peer name $4 netns $3; nsx $1 ip link set $2 up; nsx $3 ip link set $4 up; }
port() { ip link add br1-$1 type veth peer name $2 netns $1; ip link set br1-$1 master br1 up; nsx $1 ip link set $2 up; }
ip link add br1 type bridge mcast_snooping 0; ip link set br1 up
port s p1; port e eth0
link s p0 h1 eth0; link s p2 a eth0; link e eth1 d eth0; link a eth1 d eth1
if [ "$DP" = vpp ]; then
	# AF_PACKET hands VPP frames whose checksum the veth would have filled in
	for x in "s p0" "s p1" "s p2" "h1 eth0" "e eth0" "e eth1" "a eth0" "a eth1" "d eth0" "d eth1"; do nsx ${x% *} ethtool -K ${x#* } tx off >/dev/null 2>&1; done
else
	for x in 0 1 2; do nsx s ip link set p$x down; nsx s ip link set p$x name eth$x; nsx s ip link set eth$x up; done
fi
nsx h1 ip addr add 198.51.100.10/24 dev eth0; nsx h1 ip route add default via 198.51.100.1
nsx h1 ip -6 addr add 2001:db8:1::10/64 dev eth0 nodad; nsx h1 ip -6 route add default via 2001:db8:1::1

frr_router() { # NAME ROUTER-ID SYSTEM-ID, then per interface: NAME IPV4 IPV6 COST
	local n=$1 rid=$2 sys=$3 f=/etc/frr/$1/frr.conf d; shift 3
	mkdir -p /etc/frr/$n /var/run/frr/$n /var/lib/frr/$n
	{
		echo "hostname $n"
		while [ $# -gt 0 ]; do
			# FRR 10 sets addresses through mgmtd, which does not run here
			nsx $n ip addr add $2 dev $1; nsx $n ip -6 addr add $3 dev $1 nodad
			echo "interface $1
 ip ospf area 0
 ip ospf cost $4
 ip ospf hello-interval 2
 ip ospf dead-interval 8
 ip ospf bfd
 ipv6 ospf6 area 0
 ipv6 ospf6 cost $4
 ipv6 ospf6 hello-interval 2
 ipv6 ospf6 dead-interval 8
 ipv6 ospf6 bfd
 ip router isis 1
 ipv6 router isis 1
 isis metric $4
 isis hello-interval 2
 isis hello-multiplier 4"
			case $1 in
			lo) echo " isis passive" ;;
			*) echo " ip ospf network point-to-point
 ipv6 ospf6 network point-to-point
 isis network point-to-point
 isis bfd" ;;
			esac
			echo "exit"
			shift 4
		done
		echo "router ospf
 ospf router-id $rid
router ospf6
 ospf6 router-id $rid
router isis 1
 net 49.0001.0000.0000.$sys.00
 is-type level-2-only
 metric-style wide"
	} > $f
	echo "service integrated-vtysh-config" > /etc/frr/$n/vtysh.conf
	chown -R frr:frr /etc/frr /var/run/frr /var/lib/frr
	for d in zebra ospfd ospf6d isisd bfdd; do
		nsx $n /usr/lib/frr/$d -d -N $n --log file:/tmp/frr-$n-$d.log </dev/null >/dev/null 2>&1 || echo "FAILED to start $d in $n"
	done
	sleep 1
	vtysh -N $n -f $f >/tmp/vtysh-$n.log 2>&1 || { echo "vtysh $n failed"; tail -n 5 /tmp/vtysh-$n.log; }
}
frr_router e 10.0.0.2 0002 eth0 192.0.2.2/28 2001:db8:12::2/64 10 eth1 192.0.2.33/28 2001:db8:24::1/64 10
frr_router a 10.0.0.3 0003 eth0 192.0.2.18/28 2001:db8:13::2/64 10 eth1 192.0.2.49/28 2001:db8:34::1/64 20
# d prefers a for its answers
frr_router d 10.0.0.4 0004 eth0 192.0.2.34/28 2001:db8:24::2/64 50 eth1 192.0.2.50/28 2001:db8:34::2/64 10 lo 203.0.113.1/32 2001:db8:d::1/128 1

base="hostname s
router-id 10.0.0.1
ip routing
ipv6 unicast-routing
$([ "$DP" = vpp ] && printf 'dataplane vpp\n port vpp0 af-packet p0\n port vpp1 af-packet p1\n port vpp2 af-packet p2\n')
interface ${I}0
 ip address 198.51.100.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64"
ospf_cfg() {
	echo "$base
 ip ospf 1 area 0.0.0.0
 ipv6 ospf 1 area 0.0.0.0"
	for x in "1 192.0.2.1 12" "2 192.0.2.17 13"; do
		set -- $x
		echo "interface $I$1
 ip address $2 255.255.255.240
 ipv6 address 2001:db8:$3::1/64
 ip ospf 1 area 0.0.0.0
 ip ospf network point-to-point
 ip ospf cost 10
 ipv6 ospf 1 area 0.0.0.0
 ipv6 ospf network point-to-point
 ipv6 ospf cost 10"
	done
	echo "router ospf 1
 hello-interval 2
 dead-interval 8
 passive-interface ${I}0
ipv6 router ospf 1
 hello-interval 2
 dead-interval 8
 passive-interface ${I}0"
}
isis_cfg() {
	echo "$base
 ip router isis"
	for x in "1 192.0.2.1 12" "2 192.0.2.17 13"; do
		set -- $x
		echo "interface $I$1
 ip address $2 255.255.255.240
 ipv6 address 2001:db8:$3::1/64
 ip router isis
 isis network point-to-point
 isis metric 10
 isis hello-interval 2
 isis hello-multiplier 4"
	done
	echo "router isis
 net 49.0001.0000.0000.0001.00
 passive-interface ${I}0"
}
pid=
start() {
	[ -z "$pid" ] || { kill $pid; wait $pid 2>/dev/null; }
	rm -rf /tmp/s; mkdir -p /tmp/s; "$1" > /tmp/s/s.cfg
	$S bgprouter -config /tmp/s/s.cfg >>/tmp/router.log 2>&1 & pid=$!
	wait_router
}
fib() { # DEV: the route to d is through DEV, in the kernel's table, and in VPP's
	dev4 $1 && dev6 $1 || return 1
	[ "$DP" = kernel ] || { V show ip fib 203.0.113.1/32 | grep -q "host-p${1#$I}" && V show ip6 fib 2001:db8:d::1/128 | grep -q "host-p${1#$I}"; }
}
dev4() { $S ip route get 203.0.113.1 | grep -q "dev $1 "; }
dev6() { $S ip -6 route get 2001:db8:d::1 | grep -q "dev $1 "; }
# replies must come back through a, or the failure cuts both directions: after a start d may
# answer through e until FRR's 5 s between two LSAs of a are over
answers() { nsx d ip route get 198.51.100.10 | grep -q "dev eth1 " && nsx d ip -6 route get 2001:db8:1::10 | grep -q "dev eth1 "; }
ready() { fib ${I}1 && answers && nsx h1 ping -c1 -W1 203.0.113.1 && nsx h1 ping -c1 -W1 2001:db8:d::1; }
# s must know the link between a and d before the first failure: after a start each LSA of FRR
# comes 5 s after the one before, and one that a router discards (less than MinLSArrival after
# the last) comes again after 5 s more
linked() { # router LSA of $1 in s's database names $2 as neighbor, in OSPFv2 and OSPFv3
	local v
	for v in "ip ospf database router" "ipv6 ospf database detail"; do
		cli -c "show $v" | awk -v r="$1" -v n="$2" \
			'/Advertising Router:/ { on = $NF == r } on && /Neighbor(ing)? Router ID:/ && $NF == n { ok = 1 } END { exit !ok }' || return 1
	done
}
converged() { [ "$1" != ospf_cfg ] || { linked 10.0.0.3 10.0.0.4 && linked 10.0.0.4 10.0.0.3; }; }
repaired() { cli -c "show ip route repair-paths" | grep -q "Backup via 192.0.2.18, ${I}2" && cli -c "show ipv6 route repair-paths" | grep -q "Backup via .*, ${I}2"; }

ms() { awk '{ printf "%d\n", $1 * 1000 }' /proc/uptime; } # BusyBox date has no milliseconds
silent() { for x in s e; do ip link set br1-$x type bridge_slave isolated $1; done; }

# measure NAME carrier|silent|shut: h1 pings while br1 fails that way, or s shuts its port; sets l4 and l6, the pings lost.
# 1600 pings 10 ms apart: the dead interval of 8 s fits in
measure() {
	nsx h1 ping -i 0.01 -c 1600 -W 1 203.0.113.1 >/tmp/p4 2>&1 & local p4=$!
	nsx h1 ping -i 0.01 -c 1600 -W 1 2001:db8:d::1 >/tmp/p6 2>&1 & local p6=$!
	local via; via="$(nsx a ip route get 203.0.113.1 | head -n 1); $(nsx a ip -6 route get 2001:db8:d::1 | head -n 1)"
	switched=$(switches); local log=$(wc -l </tmp/router.log) at
	sleep 2; at=$(date +%T)
	case $2 in
	silent) silent on ;;
	shut) cfg "interface ${I}1" "shutdown" >/dev/null ;;
	*) ip link set br1-s down ;;
	esac
	wait $p4 $p6
	l4=$(lost /tmp/p4); l6=$(lost /tmp/p6)
	echo "    $1: $l4 IPv4 and $l6 IPv6 pings of 1600 lost, about $((l4 * 10)) and $((l6 * 10)) ms"
	[ "$2" = silent ] || [ -z "$pid" ] || less 50 || { echo "    failed at $at; a had: $via; the router's log since:"; tail -n +$((log + 1)) /tmp/router.log | cut -c1-240 | head -n 40 | sed 's/^/    | /'; }
}
switches() { grep -c 'backup paths: forwarding changed.* up=false' /tmp/router.log; }
lost() { sed -nE 's/^([0-9]+) packets transmitted, ([0-9]+) .*received.*/\1 \2/p' "$1" | { read -r t r; echo $((t - r)); }; }
heal() {
	ip link set br1-s up; silent off
	wait_for 60 "$1: the link is used again" ready || state
}
state() { # what is wrong when the link is not used again
	{
		cli -c "show ip route 203.0.113.1" -c "show ipv6 route 2001:db8:d::1" -c "show isis neighbors" -c "show isis interface" -c "show ip ospf neighbor"
		$S ip route get 203.0.113.1; $S ip -6 route get 2001:db8:d::1; $S ip neigh; $S ip -6 neigh
		if [ "$DP" = vpp ]; then
			V show ip fib 203.0.113.1/32; V show ip6 fib 2001:db8:d::1/128; V show ip neighbors; V show interface
		fi
		nsx h1 ping -c2 -W1 203.0.113.1; nsx h1 ping -c2 -W1 2001:db8:d::1
	} 2>&1 | sed 's/^/    | /'
}
less() { [ "$l4" -le "$1" ] && [ "$l6" -le "$1" ]; }

shows_down() { # CONFIG
	if [ "$1" = isis_cfg ]; then
		cli -c "show isis interface" | grep -qE "^${I}1 .*Down"
	else
		cli -c "show ip ospf interface" | grep -q "^${I}1 is down" && cli -c "show ipv6 ospf interface" | grep -q "^${I}1 is down"
	fi
}
spf_runs() { # CONFIG: runs so far, of all levels and both versions
	if [ "$1" = isis_cfg ]; then
		cli -c "show isis summary" | sed -nE 's/.* ([0-9]+) SPF runs.*/\1/p'
	else
		cli -c "api get /api/ospf" | grep -oE '"spf_runs": ?[0-9]+' | grep -oE '[0-9]+$'
	fi | awk '{ n += $1 } END { print n + 0 }'
}
# The link flaps for 10 s: SPF runs are spaced by the back-off and the protocol's own tick
# (once a second, IS-IS twice), whatever the number of flaps
flap() {
	sleep 11 # the back-off starts over
	local a=$(spf_runs "$1") n=0 end=$(($(date +%s) + 10)) b
	while [ $(date +%s) -lt $end ]; do
		ip link set br1-s down; sleep 0.05; ip link set br1-s up; sleep 0.05; n=$((n + 1))
	done
	b=$(($(spf_runs "$1") - a))
	echo "    $n flaps in 10 s: $b SPF runs"
	check "a flapping link: SPF ran, and at most 30 times" sh -c "[ $n -gt 40 ] && [ $b -ge 1 ] && [ $b -le 30 ]"
}

run() { # NAME CONFIG, then the lines that enable BFD and fast-reroute
	local name=$1; eval "local bfd=($3) on=($4) off=($5)"
	section "$name without fast-reroute"
	start "$2"
	wait_for 90 "routes to d through e, h1 reaches d" ready
	wait_for 30 "s knows the link between a and d, which it needs after the failure" converged "$2"
	check "no repair path" sh -c '! bgprouter cli -c "show ip route repair-paths" -c "show ipv6 route repair-paths" | grep -q Backup'
	measure "carrier lost" carrier
	# the protocol hears of the lost link itself; the dead interval is 8 s
	check "at most 1 s of traffic lost: nothing waits for the dead interval" less 100
	check "the protocol shows the interface down" shows_down "$2"
	local t0=$(ms)
	heal "$name"
	echo "    the link is used again $(($(ms) - t0)) ms after it returned"
	measure "shutdown" shut
	check "shutdown: at most 1 s of traffic lost" less 100
	cfg "interface ${I}1" "no shutdown" >/dev/null
	heal "$name after no shutdown"
	flap "$2"
	heal "$name after the flaps"
	cfg "${bfd[@]}" >/dev/null
	sleep 5
	measure "failure behind a switch, BFD" silent
	b4=$l4; b6=$l6
	heal "$name"

	section "$name with fast-reroute"
	cfg "${on[@]}" >/dev/null
	wait_for 20 "the repair path through a, for IPv4 and IPv6" repaired
	sleep 5
	measure "carrier lost" carrier
	check "at most 0.2 s of traffic lost" less 20
	check "the repair paths were switched to" sh -c "[ $(switches) -gt $switched ]"
	wait_for 20 "the protocol converged to the same path" sh -c '! bgprouter cli -c "show ip route 203.0.113.1" | grep -q Backup'
	check "forwarded through a" fib ${I}2
	heal "$name"
	wait_for 20 "the repair path is back" repaired
	sleep 5
	measure "failure behind a switch, BFD" silent
	check "at most the detection time of BFD (0.9 s) and 0.4 s lost" less 130
	echo "    (without fast-reroute it was $b4 and $b6)"
	heal "$name"
	wait_for 20 "the repair path is back" repaired
	cfg "${off[@]}" >/dev/null
	wait_for 20 "no fast-reroute: no repair path" sh -c '! bgprouter cli -c "show ip route repair-paths" -c "show ipv6 route repair-paths" | grep -q Backup'
}

run "OSPFv2 and OSPFv3" ospf_cfg \
	'"interface ${I}1" "ip ospf bfd" "ipv6 ospf bfd" "interface ${I}2" "ip ospf bfd" "ipv6 ospf bfd"' \
	'"router ospf 1" "fast-reroute per-prefix enable prefix-priority low" "ipv6 router ospf 1" "fast-reroute per-prefix enable prefix-priority low"' \
	'"router ospf 1" "no fast-reroute per-prefix enable prefix-priority low" "ipv6 router ospf 1" "no fast-reroute per-prefix enable prefix-priority low"'
cfg "router ospf 1" "fast-reroute per-prefix enable prefix-priority low" >/dev/null
wait_for 20 "show ip ospf fast-reroute: d through a, node-protecting" sh -c "bgprouter cli -c 'show ip ospf fast-reroute 203.0.113.1' | tr '\n' ' ' | grep -q 'via 192.0.2.2, ${I}1 .*repair path via 192.0.2.18, ${I}2, router 10.0.0.3, metric 3[01] .*node-protecting'"
cli -c "show ip ospf fast-reroute" -c "show ip ospf fast-reroute prefix-summary" | sed 's/^/    /'
check "show ip ospf fast-reroute prefix-summary" sh -c 'bgprouter cli -c "show ip ospf fast-reroute prefix-summary" | grep -qE "^0.0.0.0 +[0-9]+ +[0-9]+ +[0-9]+%"'
cfg "interface ${I}2" "ip ospf fast-reroute per-prefix candidate disable" >/dev/null
wait_for 10 "candidate disable: a is no repair path any more" sh -c 'bgprouter cli -c "show ip ospf fast-reroute 203.0.113.1" | grep -q "no repair path: no loop-free alternate"'
check "no adjacency was lost by it" sh -c '[ "$(bgprouter cli -c "show ip ospf neighbor" | grep -c FULL)" = 2 ]'

run "IS-IS" isis_cfg \
	'"interface ${I}1" "isis bfd" "interface ${I}2" "isis bfd"' \
	'"router isis" "fast-reroute per-prefix level-2 all"' \
	'"router isis" "no fast-reroute per-prefix level-2 all"'

if [ "$DP" = kernel ]; then
	section "FRR in the place of bgprouter, for comparison"
	kill $pid; wait $pid 2>/dev/null; pid=
	frr_router s 10.0.0.1 0001 eth0 198.51.100.1/24 2001:db8:1::1/64 10 eth1 192.0.2.1/28 2001:db8:12::1/64 10 \
		eth2 192.0.2.17/28 2001:db8:13::1/64 10 2>/dev/null
	wait_for 90 "FRR: routes to d through e, h1 reaches d" ready
	measure "FRR, OSPFv2 and OSPFv3, carrier lost" carrier
	heal "FRR, OSPF"
	vtysh -N s -c "configure terminal" -c "no router ospf" -c "no router ospf6" >/dev/null 2>&1
	wait_for 60 "FRR: IS-IS routes" sh -c 'ip -n s route show 203.0.113.1 | grep -q "proto isis" && ip -n s -6 route show 2001:db8:d::1 | grep -q "proto isis"'
	wait_for 60 "FRR: through e" ready
	measure "FRR, IS-IS, carrier lost" carrier
	heal "FRR, IS-IS"
fi

[ "$fail" = 0 ] || { echo "-- router log"; tail -n 60 /tmp/router.log; }
summary
