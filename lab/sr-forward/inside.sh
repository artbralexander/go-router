#!/bin/bash
# Runs in the bgplab-sr container (lab/sr-forward/verify.sh), or with "vpp" as argument in
# bgplab-vpp, where s forwards with VPP (lab/vpp/verify.sh sr). bgprouter is s, the rest FRR:
#
#   h1 -- s ==br1== e --10-- d
#         |  10              |
#         +--10-- a --20-----+
#
#   loopbacks 203.0.113.N and 2001:db8:d::N, SID index N and 100+N: s 1, e 2, a 3, d 4
#
# s forwards to d through e, and has a as loop-free alternate; d answers through a, so only
# s's part of the path fails. h1 sends from two addresses: from .10 (::10) plain packets,
# which s labels, and from .11 (::11) packets that h1 has labelled, for which s is a transit
# router: it swaps, pops or takes the label off as its own.
# At the end a's link to d costs 100, so that a would send packets for d back to s: only TI-LFA
# repairs then, with the label of a's adjacency to d. For e it needs a second one, of d's
# adjacency to e, because d would send packets for e back through a.
. /lib.sh
mount -t tmpfs tmpfs /tmp # captures and logs: a busy disk would look like lost packets
B=${1:-linux} I=eth
S="ip netns exec s"
[ -d /proc/sys/net/mpls ] || { echo "SKIP: this kernel has no MPLS"; exit 0; }
if [ "$B" = vpp ]; then
	I=vpp
	[ -e /dev/vhost-net ] || mknod /dev/vhost-net c 10 238 # for linux-cp's taps
	mkdir -p /run/bgprouter
fi
V() { vppctl -s /run/bgprouter/vpp/cli.sock "$@"; }
for n in s e a d h1; do
	ip netns add $n; nsx $n ip link set lo up
	nsx $n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
nsx h1 sysctl -qw net.ipv6.conf.all.forwarding=0
link() { ip link add $2 mtu 1600 netns $1 type veth peer name $4 mtu 1600 netns $3; nsx $1 ip link set $2 up; nsx $3 ip link set $4 up; }
port() { ip link add br1-$1 mtu 1600 type veth peer name $2 mtu 1600 netns $1; ip link set br1-$1 master br1 up; nsx $1 ip link set $2 up; }
ip link add br1 type bridge mcast_snooping 0; ip link set br1 mtu 1600 up
port s p1; port e eth0
link s p0 h1 eth0; link s p2 a eth0; link e eth1 d eth0; link a eth1 d eth1
# neither AF_PACKET nor XDP completes checksums that a veth left to its peer
for x in "s p0" "s p1" "s p2" "h1 eth0" "e eth0" "e eth1" "a eth0" "a eth1" "d eth0" "d eth1"; do nsx ${x% *} ethtool -K ${x#* } tx off gro on >/dev/null 2>&1; done
[ "$B" = vpp ] || for x in 0 1 2; do nsx s ip link set p$x down; nsx s ip link set p$x name eth$x; nsx s ip link set eth$x up; done
nsx h1 ip addr add 198.51.100.10/24 dev eth0; nsx h1 ip addr add 198.51.100.11/24 dev eth0; nsx h1 ip route add default via 198.51.100.1
for x in 10 11; do nsx h1 ip -6 addr add 2001:db8:1::$x/64 dev eth0 nodad; done; nsx h1 ip -6 route add default via 2001:db8:1::1
nsx h1 ip rule add from 198.51.100.11 lookup 99; nsx h1 ip -6 rule add from 2001:db8:1::11 lookup 99
# lsend DESTINATION LABELS: h1 sends to it with these labels from .11
lsend() { case $1 in *:*) nsx h1 ip -6 route replace table 99 $1/128 encap mpls $2 via 2001:db8:1::1 dev eth0 ;; *) nsx h1 ip route replace table 99 $1/32 encap mpls $2 via 198.51.100.1 dev eth0 ;; esac; }

frr_router() { # IGP-DAEMON NAME N, then per interface: NAME IPV4 IPV6 COST
	local igp=$1 n=$2 i=$3 f=/etc/frr/$2/frr.conf d; shift 3
	rm -rf /etc/frr/$n /var/run/frr/$n; mkdir -p /etc/frr/$n /var/run/frr/$n /var/lib/frr/$n
	nsx $n sysctl -qw net.mpls.platform_labels=100000
	for d in lo eth0 eth1; do nsx $n sysctl -qw net.mpls.conf.$d.input=1 2>/dev/null; done
	{
		echo "hostname $n"
		set -- "$@" lo 203.0.113.$i/32 2001:db8:d::$i/128 1
		while [ $# -gt 0 ]; do
			# FRR 10 sets addresses through mgmtd, which does not run here
			nsx $n ip addr replace $2 dev $1; nsx $n ip -6 addr replace $3 dev $1 nodad
			echo "interface $1"
			if [ $igp = isisd ]; then echo " ip router isis 1
 ipv6 router isis 1
 isis metric $4
 isis hello-interval 2
 isis hello-multiplier 4"
				[ $1 = lo ] && echo " isis passive" || echo " isis network point-to-point
 isis bfd"
			else echo " ip ospf area 0
 ip ospf cost $4
 ip ospf hello-interval 2
 ip ospf dead-interval 8"
				[ $1 = lo ] || echo " ip ospf network point-to-point
 ip ospf bfd"
			fi
			echo "exit"
			shift 4
		done
		if [ $igp = isisd ]; then echo "router isis 1
 net 49.0001.0000.0000.000$i.00
 is-type level-2-only
 metric-style wide"
		else echo "router ospf
 ospf router-id 203.0.113.$i
 capability opaque
 router-info area"
		fi
		echo " segment-routing on
 segment-routing global-block 16000 23999 local-block 5000 5999
 segment-routing node-msd 8
 segment-routing prefix 203.0.113.$i/32 index $i"
		[ $igp = isisd ] && echo " segment-routing prefix 2001:db8:d::$i/128 index 10$i"
	} > $f
	echo "service integrated-vtysh-config" > /etc/frr/$n/vtysh.conf
	chown -R frr:frr /etc/frr /var/run/frr /var/lib/frr
	for d in zebra $igp bfdd; do
		nsx $n /usr/lib/frr/$d -d -N $n --log file:/tmp/frr-$n-$d.log </dev/null >/dev/null 2>&1 || echo "FAILED to start $d in $n"
	done
	sleep 1
	vtysh -N $n -f $f >/tmp/vtysh-$n.log 2>&1 || { echo "vtysh $n failed"; tail -n 5 /tmp/vtysh-$n.log; }
}
frr_start() { # IGP-DAEMON
	frr_router $1 e 2 eth0 192.0.2.2/28 2001:db8:12::2/64 10 eth1 192.0.2.33/28 2001:db8:24::1/64 10
	frr_router $1 a 3 eth0 192.0.2.18/28 2001:db8:13::2/64 10 eth1 192.0.2.49/28 2001:db8:34::1/64 20
	# d prefers a for its answers
	frr_router $1 d 4 eth0 192.0.2.34/28 2001:db8:24::2/64 50 eth1 192.0.2.50/28 2001:db8:34::2/64 10
}
frr_stop() { for n in e a d; do for f in /var/run/frr/$n/*.pid; do kill $(cat $f) 2>/dev/null; done; done; sleep 3; }

s_cfg() { # isis or ospf
	echo "hostname s
router-id 203.0.113.1
ip routing
ipv6 unicast-routing"
	[ "$B" = vpp ] && printf 'dataplane vpp\n port vpp0 af-packet p0\n port vpp1 af-packet p1\n port vpp2 af-packet p2\n'
	[ "$B" = linux ] || echo "mpls forwarding backend $B"
	local r=" ip router isis" bfd=" isis bfd" x
	[ $1 = ospf ] && { r=" ip ospf 1 area 0.0.0.0"; bfd=" ip ospf bfd"; }
	echo "interface Loopback0
 ip address 203.0.113.1 255.255.255.255
 ipv6 address 2001:db8:d::1/128
$r
interface ${I}0
 ip address 198.51.100.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
 mpls bgp forwarding
$r"
	for x in "1 192.0.2.1 12" "2 192.0.2.17 13"; do
		set -- $1 $x
		echo "interface $I$2
 ip address $3 255.255.255.240
 ipv6 address 2001:db8:$4::1/64
 mtu 1600
$r
$bfd"
		if [ $1 = isis ]; then echo " isis network point-to-point
 isis metric 10
 isis hello-interval 2
 isis hello-multiplier 4"
		else echo " ip ospf network point-to-point
 ip ospf cost 10"; fi
	done
	echo "segment-routing mpls
 connected-prefix-sid-map
  address-family ipv4
   203.0.113.1/32 index 1 range 1"
	[ $1 = isis ] && echo "  address-family ipv6
   2001:db8:d::1/128 index 101 range 1"
	if [ $1 = isis ]; then echo "router isis
 net 49.0001.0000.0000.0001.00"
	else echo "router ospf 1
 hello-interval 2
 dead-interval 8"; fi
	echo " passive-interface ${I}0
 segment-routing mpls"
}
start() {
	rm -rf /tmp/s; mkdir -p /tmp/s; s_cfg "$1" > /tmp/s/s.cfg
	$S bgprouter -config /tmp/s/s.cfg >/tmp/router.log 2>&1 & pid=$!
	wait_router || { echo "  FAIL  s starts"; tail -5 /tmp/router.log; }
}
ctr() { bgprouter api /api/mpls/forwarding | sed -n "s/.*\"$1\": *\([0-9]*\).*/\1/p" | head -1; }
rx() { $S cat /sys/class/net/$1/statistics/rx_packets; }
p4() { nsx h1 ping -c "${3:-3}" -i 0.05 -W 1 -I 198.51.100.$1 $2; }
p6() { nsx h1 ping -c "${3:-3}" -i 0.05 -W 1 -I 2001:db8:1::$1 $2; }
mine() { [ "$IGP" = isis ]; } # with IPv6
# seen NS IF COMMAND...: what arrives there while the command runs, a line per packet
seen() {
	local n=$1 i=$2 c; shift 2
	: >/tmp/cap.err # or the loop finds the line of the capture before
	nsx $n timeout 30 tcpdump --immediate-mode -p -l -n -i $i 'icmp or icmp6 or mpls' >/tmp/cap 2>/tmp/cap.err & c=$!
	for _ in $(seq 100); do grep -q "listening on" /tmp/cap.err && break; sleep 0.1; done
	"$@" >/dev/null 2>&1; sleep 0.7; pkill -P $c 2>/dev/null; kill $c 2>/dev/null; wait $c 2>/dev/null
}
has() { [ "$(grep -cE "$1" /tmp/cap)" -ge "${2:-3}" ] || { cp /tmp/cap /tmp/cap.bad; false; }; }
hasnot() { ! grep -qE "$1" /tmp/cap; }
label_out() { cli -c "show mpls forwarding-table" | awk -v l=$1 '$1 == l'; }
export -f label_out cli p4 p6 nsx; export I

forwarding() {
	section "$IGP, $B: labels put on, swapped and taken off"
	# (the filter names mpls last: it moves the offsets of everything after it)
	# 100 packets of each kind; what a backend forwards itself it counts, or the kernel does not see
	lsend 203.0.113.4 16004; lsend 203.0.113.2 16002; lsend 203.0.113.1 16001
	seen e eth0 p4 10 203.0.113.4
	check "s puts d's label on" has "MPLS \(label 16004.*198.51.100.10 > 203.0.113.4: ICMP echo request"
	seen e eth0 p4 11 203.0.113.4
	check "transit: the label is swapped (16004 for 16004)" has "MPLS \(label 16004.*198.51.100.11 > 203.0.113.4: ICMP echo request"
	check "and the TTL is one less" has "MPLS \(label 16004[^)]*ttl 63\)"
	seen e eth0 p4 11 203.0.113.2
	check "penultimate hop: e gets the packet without its label" has "IP 198.51.100.11 > 203.0.113.2: ICMP echo request"
	check "and none with it" hasnot "label 16002"
	check "s's own SID: a labelled ping to s is answered" p4 11 203.0.113.1
	adj() { bgprouter api /api/segment-routing | tr -d ' \n' | grep -oE '\{"label":[0-9]+,"neighbor":"[^"]*","next_hop":"[^"]*"' | grep "\"$1\"" | grep -oE '[0-9]+' | head -1; }
	local ea=$(adj 192.0.2.2) aa=$(adj 192.0.2.18)
	lsend 203.0.113.4 $aa
	seen a eth0 p4 11 203.0.113.4
	check "adjacency SID ($aa) of the link to a: out there, although e is nearer" has "IP 198.51.100.11 > 203.0.113.4: ICMP echo request"
	# a segment list: the adjacency to a, then d's prefix SID
	lsend 203.0.113.4 $aa/16004
	seen a eth0 p4 11 203.0.113.4
	check "adjacency SID over d's SID: a gets d's label" has "MPLS \(label 16004.*198.51.100.11 > 203.0.113.4: ICMP echo request"
	lsend 203.0.113.4 16001/16004
	seen e eth0 p4 11 203.0.113.4
	check "s's own SID over d's: s takes its own off and forwards by the next" has "MPLS \(label 16004.*198.51.100.11 > 203.0.113.4: ICMP echo request"
	lsend 203.0.113.4 16003/16004
	seen a eth0 p4 11 203.0.113.4
	check "a's SID over d's: a gets the packet with d's label only" has "MPLS \(label 16004.*198.51.100.11 > 203.0.113.4: ICMP echo request"
	check "and not a's" hasnot "label 16003"
	lsend 203.0.113.4 16004
	if mine; then
		lsend 2001:db8:d::4 16104; lsend 2001:db8:d::2 16102; lsend 2001:db8:d::1 16101
		seen e eth0 p6 10 2001:db8:d::4
		check "IPv6: s puts d's label on" has "MPLS \(label 16104.*2001:db8:1::10 > 2001:db8:d::4: ICMP6, echo request"
		seen e eth0 p6 11 2001:db8:d::4
		check "IPv6 transit: swapped" has "MPLS \(label 16104.*2001:db8:1::11 > 2001:db8:d::4: ICMP6, echo request"
		seen e eth0 p6 11 2001:db8:d::2
		check "IPv6 penultimate hop: popped" has "IP6 2001:db8:1::11 > 2001:db8:d::2: ICMP6, echo request"
		check "IPv6: s's own SID" p6 11 2001:db8:d::1
	fi
	lsend 203.0.113.4 $aa/16004
	check "full size packets under two labels" nsx h1 ping -c 2 -i 0.2 -W 1 -M do -s 1472 -I 198.51.100.11 203.0.113.4
	lsend 203.0.113.4 16004

	local s0 p0 t0 r0 r1
	case $B in
	ebpf-*)
		check "the backend is attached to all three interfaces" sh -c "[ \$(bgprouter cli -c 'show mpls forwarding backend' | grep -cE '^${I}[012] .* $([ $B = ebpf-tc ] && echo tc || echo xdp)') = 3 ]"
		s0=$(ctr forwarded_swap) p0=$(ctr forwarded_pop) t0=$(ctr punt_tc_cannot_pop)
		check "100 transit pings (swap), none lost" sh -c "ip netns exec h1 ping -q -c 100 -i 0.02 -W 1 -I 198.51.100.11 203.0.113.4 | grep ' 100 received'"
		check "100 pings to e (pop), none lost" sh -c "ip netns exec h1 ping -q -c 100 -i 0.02 -W 1 -I 198.51.100.11 203.0.113.2 | grep ' 100 received'"
		s0=$(($(ctr forwarded_swap) - s0)) p0=$(($(ctr forwarded_pop) - p0)) t0=$(($(ctr punt_tc_cannot_pop) - t0))
		check "the fast path swapped $s0 of them" [ $s0 -ge 100 ]
		if [ $B = ebpf-tc ]; then check "tc left the $t0 to pop to the kernel, as it must" [ $t0 -ge 100 ]
		else check "the fast path popped $p0" [ $p0 -ge 100 ]; fi
		check "no forwarding errors" [ "$(ctr errors)" = 0 ]
		;;
	vpp)
		r0=$(rx vpp0)
		check "100 transit pings (swap), none lost" sh -c "ip netns exec h1 ping -q -c 100 -i 0.02 -W 1 -I 198.51.100.11 203.0.113.4 | grep ' 100 received'"
		check "100 pings to e (pop), none lost" sh -c "ip netns exec h1 ping -q -c 100 -i 0.02 -W 1 -I 198.51.100.11 203.0.113.2 | grep ' 100 received'"
		check "100 pings s labels itself, none lost" sh -c "ip netns exec h1 ping -q -c 100 -i 0.02 -W 1 -I 198.51.100.10 203.0.113.4 | grep ' 100 received'"
		lsend 203.0.113.4 16001/16004
		check "100 pings under s's own SID and d's, none lost" sh -c "ip netns exec h1 ping -q -c 100 -i 0.02 -W 1 -I 198.51.100.11 203.0.113.4 | grep ' 100 received'"
		lsend 203.0.113.4 16004
		r1=$(($(rx vpp0) - r0))
		check "VPP forwarded them: the kernel saw $r1 of 400" [ $r1 -lt 30 ]
		check "no port is given to the kernel for segment routing" sh -c '! bgprouter cli -c "show dataplane" | grep -E "^vpp[012] .*kernel"'
		;;
	esac
}

# Policies (docs/segment-routing.md#policies): d is a BGP neighbor of s and gives colour 10
# to 198.18.1.0/24 and, in VRF red, to 10.50.4.1; 198.18.2.0/24 has none. The policy goes
# through a, where nothing else goes.
policy() { cli -c "show segment-routing traffic-eng policy name P"; }
says() { local w=$1; shift; "$@" 2>&1 | grep -qE -- "$w"; }
lacks() { local w=$1; shift; ! "$@" 2>&1 | grep -qE -- "$w"; }
srte() { cfg "segment-routing traffic-eng" "$@" >/dev/null; }
bgp_d() {
	# not on the loopback: the IGP announces that, and its route would win over BGP's
	nsx d ip link add net0 type dummy; nsx d ip link set net0 up; nsx d ip addr add 198.18.1.1/24 dev net0; nsx d ip addr add 198.18.2.1/24 dev net0
	nsx d ip link add red type vrf table 10; nsx d ip link set red up
	nsx d sysctl -qw net.ipv4.raw_l3mdev_accept=1 net.ipv4.tcp_l3mdev_accept=1 net.mpls.conf.red.input=1
	nsx d ip link add red0 type dummy; nsx d ip link set red0 master red up; nsx d ip addr add 10.50.4.1/32 dev red0
	nsx d /usr/lib/frr/bgpd -d -N d --log file:/tmp/frr-d-bgpd.log </dev/null >/dev/null 2>&1
	sleep 1
	cat >/tmp/bgpd.conf <<X
route-map COLOUR permit 10
 match ip address prefix-list NONE
exit
ip prefix-list NONE seq 5 permit 198.18.2.0/24
route-map COLOUR permit 20
 set extcommunity color 10
exit
router bgp 65000
 bgp router-id 203.0.113.4
 no bgp default ipv4-unicast
 timers bgp 3 9
 neighbor 203.0.113.1 remote-as 65000
 neighbor 203.0.113.1 update-source lo
 address-family ipv4 unicast
  network 198.18.1.0/24
  network 198.18.2.0/24
  neighbor 203.0.113.1 activate
  neighbor 203.0.113.1 route-map COLOUR out
 exit-address-family
 address-family ipv4 vpn
  neighbor 203.0.113.1 activate
  neighbor 203.0.113.1 route-map COLOUR out
 exit-address-family
exit
router bgp 65000 vrf red
 bgp router-id 203.0.113.4
 address-family ipv4 unicast
  redistribute connected
  label vpn export auto
  rd vpn export 65000:2
  rt vpn both 65000:1
  export vpn
  import vpn
 exit-address-family
exit
X
	local own=
	vtysh -N d -f /tmp/bgpd.conf >/tmp/vtysh-d-bgp.log 2>&1 || {
		if grep -q "Unknown command.*set extcommunity color" /tmp/vtysh-d-bgp.log; then
			own=1; echo "  (this FRR sets no colours: s does, with a route-map for what it receives)"
		else
			echo "vtysh d (bgp) failed"; tail -n 5 /tmp/vtysh-d-bgp.log
		fi
	}
	cfg "vrf definition red" "rd 65000:1" "route-target both 65000:1" "interface Loopback5" "vrf forwarding red" "ip address 10.50.1.1 255.255.255.255" \
		"router bgp 65000" "no bgp default ipv4-unicast" "timers bgp 3 9" "neighbor 203.0.113.4 remote-as 65000" "neighbor 203.0.113.4 update-source Loopback0" \
		"address-family ipv4 unicast" "neighbor 203.0.113.4 activate" "exit-address-family" \
		"address-family vpnv4 unicast" "neighbor 203.0.113.4 activate" "exit-address-family" \
		"address-family ipv4 vrf red" "redistribute connected" "exit-address-family" >/dev/null
	[ -z "$own" ] || cfg "ip prefix-list COLOURED seq 5 permit 198.18.1.0/24" "route-map COLOUR permit 10" "match ip address prefix-list COLOURED" "set extcommunity color 10" \
		"route-map COLOUR permit 20" "router bgp 65000" "address-family ipv4 unicast" "neighbor 203.0.113.4 route-map COLOUR in" >/dev/null
}
bgp_d_off() {
	cfg "no segment-routing traffic-eng" "no router bgp 65000" "no interface Loopback5" "no vrf definition red" >/dev/null
	cfg "no route-map COLOUR" "no ip prefix-list COLOURED" >/dev/null 2>&1
	kill $(cat /var/run/frr/d/bgpd.pid) 2>/dev/null; rm -f /var/run/frr/d/bgpd.pid
	nsx d ip link del red0; nsx d ip link del red; nsx d ip link del net0
}
policies() {
	local f0=$fail bsid n
	section "$IGP, $B: segment routing policies"
	bgp_d
	wait_for 60 "BGP: d's routes, two of them with a colour" sh -c 'bgprouter cli -c "show ip bgp 198.18.1.0/24" | grep -q "Color:10" && ping_ok() { ip netns exec h1 ping -c1 -W1 -I 198.51.100.10 $1; }; ping_ok 198.18.1.1 && ping_ok 198.18.2.1'
	seen e eth0 p4 10 198.18.1.1
	check "without a policy a colour changes nothing: d's label, through e" has "MPLS \(label 16004.*198.51.100.10 > 198.18.1.1: ICMP echo request"
	srte "segment-list name VIA-A" "index 10 mpls label 16003" "index 20 mpls label 16004" \
		"policy P" "color 10 end-point ipv4 203.0.113.4" "binding-sid mpls 15001" "candidate-paths" "preference 100" "explicit segment-list VIA-A"
	wait_for 10 "the policy is up" says "Status: up" policy
	seen a eth0 p4 10 198.18.1.1
	check "the coloured route goes through a, under d's label" has "MPLS \(label 16004.*198.51.100.10 > 198.18.1.1: ICMP echo request"
	seen e eth0 p4 10 198.18.2.1
	check "the other one through e as before" has "MPLS \(label 16004.*198.51.100.10 > 198.18.2.1: ICMP echo request"
	lsend 203.0.113.4 15001
	seen a eth0 p4 11 203.0.113.4
	check "a packet with the binding SID takes the policy" has "MPLS \(label 16004.*198.51.100.11 > 203.0.113.4: ICMP echo request"
	check "show mpls has it" says "^15001 " cli -c "show mpls forwarding-table"
	if [ "$B" = vpp ]; then
		n=$(rx vpp0)
		check "100 pings into the policy, none lost" sh -c "ip netns exec h1 ping -q -c 100 -i 0.02 -W 1 -I 198.51.100.10 198.18.1.1 | grep ' 100 received'"
		check "100 pings with the binding SID, none lost" sh -c "ip netns exec h1 ping -q -c 100 -i 0.02 -W 1 -I 198.51.100.11 203.0.113.4 | grep ' 100 received'"
		n=$(($(rx vpp0) - n))
		check "VPP forwarded them: the kernel saw $n of 200" [ $n -lt 30 ]
	else
		wait_for 30 "the VPN works" $S ip vrf exec red ping -c1 -W1 -I 10.50.1.1 10.50.4.1
		seen a eth0 $S ip vrf exec red ping -c 3 -i 0.05 -W 1 -I 10.50.1.1 10.50.4.1
		check "its coloured route goes through a, d's label over the VPN's" has "MPLS \(label 16004.*\(label [0-9]+.*10.50.1.1 > 10.50.4.1: ICMP echo request"
	fi

	# e - a - e - a - d: four labels are left when s has taken its neighbor's off
	srte "segment-list name LONG" "index 1 mpls label 16003" "index 2 mpls label 16002" "index 3 mpls label 16003" "index 4 mpls label 16002" "index 5 mpls label 16004" \
		"policy P" "candidate-paths" "preference 200" "explicit segment-list LONG"
	wait_for 10 "five segments: s pushes four labels" says "labels 16002 16003 16002 16004" policy
	seen a eth0 p4 11 203.0.113.4 5
	check "they are on the wire, in order" has "MPLS \(label 16002.*\(label 16003.*\(label 16002.*\(label 16004.*198.51.100.11 > 203.0.113.4" 1
	check "and lead to d" p4 11 203.0.113.4
	case $B in ebpf-*) check "more than the fast path pushes: the kernel's work, and shown as that" says "4 labels pushed \(the fast path takes 3\)" cli -c "show mpls acceleration errors" ;; esac
	srte "policy P" "candidate-paths" "no preference 200"

	srte "segment-list name VIA-E" "index 10 mpls label 16002" "index 20 mpls label 16004" "policy P" "candidate-paths" "preference 100" "explicit segment-list VIA-E weight 3"
	wait_for 10 "two weighted lists: both neighbors" says "via 192.0.2.18, .*weight 1" policy
	check "with their weights" says "via 192.0.2.2, .*weight 3" policy
	seen a eth0 sh -c 'for i in $(seq 40); do ip netns exec h1 ping -c1 -W1 -I 198.51.100.10 198.18.1.$i & done; wait'
	check "some of 40 flows go through a" has "> 198.18.1.[0-9]+: ICMP echo request" 1
	check "but not all" [ "$(grep -c "> 198.18.1.*echo request" /tmp/cap)" -lt 40 ]
	srte "policy P" "candidate-paths" "preference 100" "no explicit segment-list VIA-E weight 3"

	# over the link to a and no other way: the link fails, and with it the policy
	srte "segment-list name LINK-A" "index 10 mpls adjacency 192.0.2.18" "index 20 mpls label 16004" "policy P" "candidate-paths" "preference 300" "explicit segment-list LINK-A" "exit" "no preference 100"
	wait_for 10 "a path over an adjacency" says "Explicit: segment-list LINK-A" policy
	seen a eth0 p4 10 198.18.1.1
	check "goes through a" has "198.51.100.10 > 198.18.1.1: ICMP echo request"
	nsx h1 ping -i 0.01 -c 800 -W 1 -I 198.51.100.10 198.18.1.1 >/tmp/p4.pol 2>&1 & n=$!
	sleep 2; nsx a ip link set eth0 down; wait $n
	check "the link to a fails: the policy is down" says "Status: down" policy
	check "and says where its traffic goes" says "takes the IGP's path" policy
	check "of 800 pings 10 ms apart $(lost /tmp/p4.pol) were lost, at most 150" [ "$(lost /tmp/p4.pol)" -le 150 ]
	seen e eth0 p4 10 198.18.1.1
	check "traffic through e" has "MPLS \(label 16004.*198.51.100.10 > 198.18.1.1: ICMP echo request"
	check "its binding SID forwards nothing" lacks "^15001 " cli -c "show mpls forwarding-table"
	check "one line in the log" [ "$(grep -c 'msg="policy down' /tmp/router.log)" = 1 ]
	nsx a ip link set eth0 up; nsx a ip -6 addr replace 2001:db8:13::2/64 dev eth0 nodad
	wait_for 60 "the link is back, and the policy" says "Status: up" policy
	seen a eth0 p4 10 198.18.1.1
	check "through a again" has "198.51.100.10 > 198.18.1.1: ICMP echo request"
	[ $fail = $f0 ] || { head -6 /tmp/cap.bad; cli -c "show segment-routing traffic-eng policy" -c "show ip route" -c "show mpls forwarding-table" -c "show ip bgp summary" -c "show running-config"; nbrlog; } 2>&1 | cut -c1-180 | sed 's/^/    | /'
	bgp_d_off
	wait_for 10 "without policies their label is gone" lacks "^15001 " cli -c "show mpls forwarding-table"
	lsend 203.0.113.4 16004
	wait_for 60 "everything is as before" ready
}

fib_via() { # LABEL PORT-NUMBER, with 1 the shortest path
	label_out $1 | grep -q "$I$2" && ! label_out $1 | grep -q "$I$((3 - $2))"
}
ready() {
	fib_via 16004 1 && p4 10 203.0.113.4 1 && p4 11 203.0.113.4 1 || return 1
	! mine || { fib_via 16104 1 && p6 10 2001:db8:d::4 1 && p6 11 2001:db8:d::4 1; }
}
silent() { for x in s e; do ip link set br1-$x type bridge_slave isolated $1; done; }
# nbrlog: what happened to the neighbors, for a check that lost packets
nbrlog() { echo "neighbors, in the logs of s and e:"; grep -iE "msg=.*(bfd|adjacency|neighbor|session|circuit)" /tmp/router.log | tail -25; tail -n 15 /tmp/frr-e-isisd.log /tmp/frr-e-ospfd.log 2>/dev/null; }
lost() { sed -nE 's/^([0-9]+) packets transmitted, ([0-9]+) .*received.*/\1 \2/p' "$1" | { read -r t r; echo $((t - r)); }; }
# measure NAME carrier|silent: h1 pings d every 10 ms while br1 fails that way. l10: packets
# s labels, l11: labelled packets; with IS-IS the worse of IPv4 and IPv6
measure() {
	local ps= x n
	for x in 10 11; do
		nsx h1 ping -i 0.01 -c 1600 -W 1 -I 198.51.100.$x 203.0.113.4 >/tmp/p4.$x 2>&1 & ps="$ps $!"
		mine && { nsx h1 ping -i 0.01 -c 1600 -W 1 -I 2001:db8:1::$x 2001:db8:d::4 >/tmp/p6.$x 2>&1 & ps="$ps $!"; }
	done
	sleep 2
	if [ "$2" = silent ]; then silent on; sleep 1.2; else ip link set br1-s down; sleep 0.3; fi
	cli -c "show ip route 203.0.113.4" >/tmp/route.after; label_out 16004 >/tmp/label.after
	wait $ps
	l10=$(lost /tmp/p4.10) l11=$(lost /tmp/p4.11) n="$l10 and $l11"
	if mine; then
		n="$n (IPv4), $(lost /tmp/p6.10) and $(lost /tmp/p6.11) (IPv6)"
		x=$(lost /tmp/p6.10); [ $x -le $l10 ] || l10=$x; x=$(lost /tmp/p6.11); [ $x -le $l11 ] || l11=$x
	fi
	echo "    $1: of 1600 pings 10 ms apart, lost with s's label and with h1's: $n"
}
heal() { ip link set br1-s up; silent off; wait_for 60 "$1: the link is used again" ready; sleep 5; }
under() { [ "$l10" -le "$1" ] && [ "$l11" -le "$1" ]; }
repaired() {
	cli -c "show ip route repair-paths" | grep -q "Backup via 192.0.2.18, ${I}2" || return 1
	! mine || cli -c "show ipv6 route repair-paths" | grep -q "Backup via .*, ${I}2"
}
norepair() { # why there is none
	{
		date; if mine; then cli -c "show isis neighbors" -c "show isis fast-reroute" -c "show isis topology" -c "show isis database detail"
		else cli -c "show ip ospf neighbor" -c "show ip ospf fast-reroute"; fi
		cli -c "show ip route repair-paths" -c "show ipv6 route repair-paths" -c "show running-config" ; tail -40 /tmp/router.log; ps aux --sort=-%cpu | head -5
	} 2>&1 | cut -c1-200 | sed 's/^/    | /'
}
reroute() {
	section "$IGP, $B: the link to e fails"
	measure "carrier lost, without fast-reroute" carrier
	heal "without fast-reroute"
	if mine; then cfg "router isis" "fast-reroute per-prefix level-2 all" >/dev/null
	else cfg "router ospf 1" "fast-reroute per-prefix enable prefix-priority low" >/dev/null; fi
	wait_for 20 "the repair path through a" repaired || norepair
	sleep 3
	measure "carrier lost, with it" carrier
	check "at most 0.2 s of both kinds lost" under 20
	check "the IP route was on its backup, or had converged" grep -qE "in use|192.0.2.18" /tmp/route.after
	check "the label too, 0.3 s after the failure" grep -q "16004.*${I}2" /tmp/label.after
	heal "with fast-reroute"
	wait_for 20 "the repair path is back" repaired || norepair
	measure "failure behind a switch, BFD" silent
	check "at most BFD's 0.9 s and 0.4 s lost" under 130
	heal "after BFD"
	check "no errors in s's log" sh -c '! grep -E "level=ERROR|panic" /tmp/router.log'
}

segs() { cli -c "show $FRRSHOW fast-reroute $1" | tr -s '\n ' ' '; }
tilfa_ready() { segs 203.0.113.4 | grep -q "TI-LFA segments:" && segs 203.0.113.2 | grep -qE "via 192.0.2.18, ${I}2, label [0-9]+/[0-9]+," && repaired; }
norep() { segs 203.0.113.4 | grep -q "no repair path"; }
tilfa() {
	section "$IGP, $B: TI-LFA, where a is no alternate"
	local r cost="ip ospf cost 100" x l1 l2
	if mine; then r="router isis" cost="isis metric 100" x="fast-reroute ti-lfa level-2" FRRSHOW=isis
	else r="router ospf 1" x="fast-reroute per-prefix ti-lfa" FRRSHOW="ip ospf"; fi
	vtysh -N a -c "configure terminal" -c "interface eth1" -c "$cost" >/dev/null 2>&1
	wait_for 30 "a's link to d costs 100: no plain repair path" norep
	cfg "$r" "$x" "microloop avoidance protected" "microloop avoidance rib-update-delay 8000" >/dev/null
	wait_for 30 "TI-LFA has one, with segments" tilfa_ready || norepair
	read -r l1 l2 < <(segs 203.0.113.2 | sed -nE 's/.*label ([0-9]+)\/([0-9]+),.*/\1 \2/p')
	echo "    a's adjacency to d has label $l1, d's to e $l2"
	sleep 3
	measure "carrier lost, TI-LFA and microloop avoidance" carrier
	check "at most 0.2 s of both kinds lost" under 20
	check "0.3 s after the failure labelled packets take the repair" sh -c "grep -q '16004.*$l1.*${I}2' /tmp/label.after"
	x=$fail; heal "with TI-LFA"; [ $fail = $x ] || norepair
	wait_for 30 "the TI-LFA repair is back" tilfa_ready
	# while the routes wait on the repair path: what a gets, and who forwards it
	lsend 203.0.113.2 16002
	ip link set br1-s down; sleep 0.5
	seen a eth0 p4 10 203.0.113.2
	check "a packet for e gets both labels" has "MPLS \(label $l1,.*\(label $l2,.*198.51.100.10 > 203.0.113.2: ICMP echo request"
	seen a eth0 p4 11 203.0.113.2
	check "a labelled one too, in place of its own" has "MPLS \(label $l1,.*\(label $l2,.*198.51.100.11 > 203.0.113.2: ICMP echo request"
	if [ "$B" = vpp ]; then
		x=$(rx vpp0)
		p4 10 203.0.113.2 100 >/dev/null 2>&1; p4 11 203.0.113.4 60 >/dev/null 2>&1
		x=$(($(rx vpp0) - x))
		check "VPP forwarded them: the kernel saw $x of 160" [ $x -lt 30 ]
		V show ip fib 203.0.113.2/32 | grep -E 'label|via' | head -6 | sed 's/^/    | /'
	fi
	heal "after the wait"
	check "no errors in s's log after TI-LFA" sh -c '! grep -E "level=ERROR|panic" /tmp/router.log'
}

for IGP in ${IGPS:-isis ospf}; do
	export IGP
	frr_start ${IGP}d
	start $IGP
	wait_for 90 "$IGP: routes and labels, h1 reaches d with both" sh -c 'label_out() { bgprouter cli -c "show mpls forwarding-table" | awk -v l=$1 "\$1 == l"; }; label_out 16004 | grep -q "${I}1" && [ -n "$(label_out 16002)" ] && [ -n "$(label_out 16003)" ]'
	lsend 203.0.113.4 16004; mine && lsend 2001:db8:d::4 16104
	wait_for 60 "$IGP: h1 reaches d with s's label and its own" ready || {
		cli -c "show mpls forwarding-table" -c "show ip route" -c "show segment-routing mpls state"; vtysh -N e -c "show mpls table"; nbrlog; tail -5 /tmp/router.log; } 2>&1 | sed 's/^/    | /'
	f0=$fail
	forwarding
	[ $fail = $f0 ] || { echo "the last capture that lacked something:"; nbrlog; head -8 /tmp/cap.bad; cli -c "show mpls forwarding-table" -c "show mpls forwarding backend" -c "show dataplane"; [ "$B" = vpp ] && { V show mpls fib | head -150; V show errors; V show mpls interface; }; } 2>&1 | cut -c1-180 | sed 's/^/    | /'
	policies
	reroute
	tilfa
	kill $pid; wait $pid 2>/dev/null
	check "$IGP: no labels left after the stop" sh -c '! ip netns exec s ip -f mpls route show | grep .'
	frr_stop
done
summary
