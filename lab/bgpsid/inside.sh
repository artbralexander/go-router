#!/bin/bash
# Runs in the bgplab-sr container (lab/bgpsid/verify.sh), or with "vpp" as argument in
# bgplab-vpp, where r forwards with VPP (lab/vpp/verify.sh bgpsid). bgprouter is r, the others
# are FRR. The only routing protocol is eBGP with labeled unicast:
#
#   a (AS 65002) ---- r (AS 65001) ---- b (AS 65004) ---- c (AS 65005)
#
#   loopbacks 203.0.113.N and 2001:db8:d::N, label index N and 100+N: r 1, a 2, b 4, c 5
#   global blocks: 16000-23999, but b 20000-27999, so that r must swap one label for another
. /lib.sh
mount -t tmpfs tmpfs /tmp
B=${1:-linux} I=eth
S="ip netns exec r"
[ -d /proc/sys/net/mpls ] || { echo "SKIP: this kernel has no MPLS"; exit 0; }
if [ "$B" = vpp ]; then
	I=vpp
	[ -e /dev/vhost-net ] || mknod /dev/vhost-net c 10 238 # for linux-cp's taps
	mkdir -p /run/bgprouter
fi
for n in r a b c; do
	ip netns add $n; nsx $n ip link set lo up
	nsx $n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
link() { ip link add $2 mtu 1600 netns $1 type veth peer name $4 mtu 1600 netns $3; nsx $1 ip link set $2 up; nsx $3 ip link set $4 up; }
link r p0 a eth0; link r p1 b eth0; link b eth1 c eth0
# neither AF_PACKET nor XDP completes checksums that a veth left to its peer
for x in "r p0" "r p1" "a eth0" "b eth0" "b eth1" "c eth0"; do nsx ${x% *} ethtool -K ${x#* } tx off gro on >/dev/null 2>&1; done
[ "$B" = vpp ] || for x in 0 1; do nsx r ip link set p$x down; nsx r ip link set p$x name eth$x; nsx r ip link set eth$x up; done

frr_router() { # NAME N AS BLOCK, then per link: INTERFACE IPV4 IPV6 NEIGHBOR4 NEIGHBOR6 ITS-AS
	local n=$1 i=$2 as=$3 block=$4 f=/etc/frr/$1/frr.conf d all= l4= l6=; shift 4
	rm -rf /etc/frr/$n /var/run/frr/$n; mkdir -p /etc/frr/$n /var/run/frr/$n /var/lib/frr/$n
	nsx $n sysctl -qw net.mpls.platform_labels=100000
	# FRR 10 sets addresses through mgmtd, which does not run here
	nsx $n ip addr add 203.0.113.$i/32 dev lo; nsx $n ip -6 addr add 2001:db8:d::$i/128 dev lo nodad
	while [ $# -gt 0 ]; do
		nsx $n sysctl -qw net.mpls.conf.$1.input=1
		nsx $n ip addr add $2 dev $1; nsx $n ip -6 addr add $3 dev $1 nodad
		for d in $4 $5; do all="$all
 neighbor $d remote-as $6
 neighbor $d timers connect 2"; done
		l4="$l4
  neighbor $4 activate" l6="$l6
  neighbor $5 activate"
		shift 6
	done
	cat >$f <<X
hostname $n
mpls label global-block $block
router bgp $as
 bgp router-id 203.0.113.$i
 no bgp ebgp-requires-policy
 no bgp default ipv4-unicast
 timers bgp 3 9
 bgp graceful-restart$all
 address-family ipv4 labeled-unicast$l4
 exit-address-family
 address-family ipv6 labeled-unicast$l6
 exit-address-family
 address-family ipv4 unicast
  network 203.0.113.$i/32 label-index $i
 exit-address-family
 address-family ipv6 unicast
  network 2001:db8:d::$i/128 label-index 10$i
 exit-address-family
exit
X
	echo "service integrated-vtysh-config" >/etc/frr/$n/vtysh.conf
	chown -R frr:frr /etc/frr /var/run/frr /var/lib/frr
	for d in zebra bgpd; do
		nsx $n /usr/lib/frr/$d -d -N $n --log file:/tmp/frr-$n-$d.log </dev/null >/dev/null 2>&1 || echo "FAILED to start $d in $n"
	done
	sleep 1
	vtysh -N $n -f $f >/tmp/vtysh-$n.log 2>&1 || { echo "vtysh $n failed"; tail -n 5 /tmp/vtysh-$n.log; }
}
frr_router a 2 65002 "16000 23999" eth0 192.0.2.2/28 2001:db8:12::2/64 192.0.2.1 2001:db8:12::1 65001
frr_router b 4 65004 "20000 27999" eth0 192.0.2.18/28 2001:db8:14::2/64 192.0.2.17 2001:db8:14::1 65001 eth1 192.0.2.33/28 2001:db8:45::1/64 192.0.2.34 2001:db8:45::2 65005
frr_router c 5 65005 "16000 23999" eth0 192.0.2.34/28 2001:db8:45::2/64 192.0.2.33 2001:db8:45::1 65004

mkdir -p /tmp/r
{
	echo "hostname r
router-id 203.0.113.1
ip routing
ipv6 unicast-routing"
	[ "$B" = vpp ] && printf 'dataplane vpp\n port vpp0 af-packet p0\n port vpp1 af-packet p1\n'
	[ "$B" = linux ] || echo "mpls forwarding backend $B"
	echo "interface Loopback0
 ip address 203.0.113.1 255.255.255.255
 ipv6 address 2001:db8:d::1/128
interface ${I}0
 mtu 1600
 ip address 192.0.2.1 255.255.255.240
 ipv6 address 2001:db8:12::1/64
interface ${I}1
 mtu 1600
 ip address 192.0.2.17 255.255.255.240
 ipv6 address 2001:db8:14::1/64
segment-routing mpls
 connected-prefix-sid-map
  address-family ipv4
   203.0.113.1/32 index 1 range 1
route-map SID permit 10
 set label-index 101
router bgp 65001
 bgp graceful-restart
 no bgp default ipv4-unicast
 timers bgp 3 9"
	for x in "192.0.2.2 65002" "192.0.2.18 65004" "2001:db8:12::2 65002" "2001:db8:14::2 65004"; do
		echo " neighbor ${x% *} remote-as ${x#* }"
	done
	echo " address-family ipv4 unicast
  network 203.0.113.1 mask 255.255.255.255"
	for x in 192.0.2.2 192.0.2.18; do printf '  neighbor %s activate\n  neighbor %s send-label\n' $x $x; done
	echo " exit-address-family
 address-family ipv6 unicast
  network 2001:db8:d::1/128 route-map SID"
	for x in 2001:db8:12::2 2001:db8:14::2; do printf '  neighbor %s activate\n  neighbor %s send-label\n' $x $x; done
	echo " exit-address-family"
} >/tmp/r/r.cfg
start() {
	$S bgprouter -config /tmp/r/r.cfg >>/tmp/router.log 2>&1 & pid=$!
	wait_router || { echo "  FAIL  r starts"; tail -5 /tmp/router.log; }
}
bgp4() { cfg "router bgp 65001" "address-family ipv4 unicast" "$@" >/dev/null; }
bgp6() { cfg "router bgp 65001" "address-family ipv6 unicast" "$@" >/dev/null; }
says() { local w=$1; shift; "$@" 2>&1 | grep -qE -- "$w"; }
lacks() { local w=$1; shift; ! "$@" 2>&1 | grep -qE -- "$w"; }
lfib() { cli -c "show mpls forwarding-table" | awk -v l=$1 '$1 == l'; } # LABEL
frr() { vtysh -N $1 -c "show bgp $2 labeled-unicast $3"; }              # ROUTER FAMILY PREFIX
# got ROUTER PREFIX LABEL INDEX: FRR has the route with these (INDEX - for none)
got() {
	local f=ipv4 o; case $2 in *:*) f=ipv6 ;; esac
	o=$(frr $1 $f $2)
	echo "$o" | grep -q "Remote label: $3\$" || return 1
	if [ $4 = - ]; then ! echo "$o" | grep -qi "label index"; else echo "$o" | grep -qiE "label index: $4\$"; fi
}
p4() { nsx a ping -c "${1:-3}" -i 0.05 -W 1 -I 203.0.113.2 203.0.113.5; }
p6() { nsx a ping -c "${1:-3}" -i 0.05 -W 1 -I 2001:db8:d::2 2001:db8:d::5; }
seen() { # NS COMMAND...: what arrives on eth0 there while the command runs, a line per packet
	local n=$1 c; shift
	: >/tmp/cap.err
	nsx $n timeout 30 tcpdump --immediate-mode -p -l -n -i eth0 'icmp or icmp6 or mpls' >/tmp/cap 2>/tmp/cap.err & c=$!
	for _ in $(seq 100); do grep -q "listening on" /tmp/cap.err && break; sleep 0.1; done
	"$@" >/dev/null 2>&1; sleep 0.7; pkill -P $c 2>/dev/null; kill $c 2>/dev/null; wait $c 2>/dev/null
}
has() { [ "$(grep -cE "$1" /tmp/cap)" -ge "${2:-3}" ] || { cp /tmp/cap /tmp/cap.bad; false; }; }
lost() { sed -nE 's/^([0-9]+) packets transmitted, ([0-9]+) .*received.*/\1 \2/p' "$1" | { read -r t r; echo $((t - r)); }; }
rx() { $S cat /sys/class/net/$1/statistics/rx_packets; }
ctr() { bgprouter api /api/mpls/forwarding | sed -n "s/.*\"$1\": *\([0-9]*\).*/\1/p" | head -1; }
state() {
	{
		cli -c "show ip bgp" -c "show ip bgp 203.0.113.5/32" -c "show bgp ipv4 unicast labels" -c "show segment-routing mpls state" -c "show segment-routing mpls connected-prefix-sid-map ipv4" -c "show mpls forwarding-table" -c "show ip bgp summary"
		frr a ipv4 203.0.113.5/32; vtysh -N a -c 'show bgp neighbors 192.0.2.1 graceful-restart'; nsx a ip route; nsx a ip -f mpls route; nsx b ip -f mpls route
		tail -25 /tmp/router.log
	} 2>&1 | cut -c1-200 | sed 's/^/    | /'
}
f0=0
trouble() { [ $fail = $f0 ] || { f0=$fail; [ -s /tmp/cap.bad ] && head -6 /tmp/cap.bad; state; }; }

start
section "$B: without segment routing in BGP"
wait_for 60 "labeled unicast both ways, a reaches c" sh -c 'ip netns exec a ping -c1 -W1 -I 203.0.113.2 203.0.113.5 && ip netns exec a ping -c1 -W1 -I 2001:db8:d::2 2001:db8:d::5'
check "c's prefix has a dynamic label" lacks "." lfib 16005
check "and a gets no index: b is not in the domain" lacks "[Ll]abel [Ii]ndex" frr a ipv4 203.0.113.5/32
check "the neighbor's page says that its SIDs are ignored" says "prefix-sid" cli -c "show ip bgp neighbors 192.0.2.18"
trouble

section "$B: segment routing, neighbors outside of the domain"
bgp4 "segment-routing mpls"; bgp6 "segment-routing mpls"
sleep 3
check "still a dynamic label" lacks "." lfib 16005
check "a gets no index of r's either" got a 203.0.113.1/32 3 -
trouble

section "$B: prefix SIDs in the whole network"
bgp4 "neighbor 192.0.2.2 prefix-sid" "neighbor 192.0.2.18 prefix-sid"
bgp6 "neighbor 2001:db8:12::2 prefix-sid" "neighbor 2001:db8:14::2 prefix-sid"
wait_for 60 "origination: a has r's prefix with index 1" got a 203.0.113.1/32 3 1
wait_for 30 "IPv6, from the route-map: index 101" got a 2001:db8:d::1/128 3 101
wait_for 30 "transit: a has c's prefix with r's label 16005 and index 5" got a 203.0.113.5/32 16005 5
wait_for 30 "and b's with 16004" got a 203.0.113.4/32 16004 4
wait_for 30 "b has a's with 16002, r's label and not one of b's block" got b 203.0.113.2/32 16002 2
wait_for 30 "IPv6: 16105" got a 2001:db8:d::5/128 16105 105
wait_for 30 "IPv6: 16102" got b 2001:db8:d::2/128 16102 102
check "r swaps 16005 for b's 20005" says "20005 .*203.0.113.5/32" lfib 16005
check "and takes the label off for b itself" says "Pop Label .*203.0.113.4/32" lfib 16004
wait_for 30 "both directions, both families" sh -c 'ip netns exec a ping -c1 -W1 -I 203.0.113.2 203.0.113.5 && ip netns exec a ping -c1 -W1 -I 2001:db8:d::2 2001:db8:d::5'
seen b p4
check "b receives r's packets with b's label 20005" has "MPLS \(label 20005.*203.0.113.2 > 203.0.113.5: ICMP echo request"
check "and answers with r's 16002" has "MPLS \(label 16002.*203.0.113.5 > 203.0.113.2: ICMP echo reply"
seen a p4
check "a sends 16005" has "MPLS \(label 16005.*203.0.113.2 > 203.0.113.5: ICMP echo request"
check "and gets the answers without a label, as the last hop" has "IP 203.0.113.5 > 203.0.113.2: ICMP echo reply"
seen b p6
check "IPv6 too: 20105" has "MPLS \(label 20105.*2001:db8:d::2 > 2001:db8:d::5: ICMP6, echo request"
check "and 16102" has "MPLS \(label 16102.*2001:db8:d::5 > 2001:db8:d::2: ICMP6, echo reply"
nsx a ip route add 203.0.113.1/32 table 99 encap mpls 16001 via 192.0.2.1 dev eth0; nsx a ip rule add to 203.0.113.1 lookup 99
check "a packet with r's own SID (16001) is answered" nsx a ping -c 3 -i 0.05 -W 1 -I 203.0.113.2 203.0.113.1
check "show ip bgp: index and label" says "sr-label index 0x5 \(5\), local label 16005" cli -c "show ip bgp 203.0.113.5/32"
check "show segment-routing mpls: from BGP" says "203.0.113.5/32 .*BGP" cli -c "show segment-routing mpls connected-prefix-sid-map ipv4"
check "100 pings, none lost" sh -c "ip netns exec a ping -q -c 100 -i 0.02 -W 1 -I 203.0.113.2 203.0.113.5 | grep ' 100 received'"
case $B in
ebpf-*)
	x=$(ctr forwarded_swap); p4 100 >/dev/null; x=$(($(ctr forwarded_swap) - x))
	check "the fast path swapped them ($x of 100 packets to c)" [ $x -ge 95 ]
	;;
vpp)
	x=$(rx vpp0); p4 100 >/dev/null; p6 100 >/dev/null; x=$(($(rx vpp0) - x))
	check "VPP forwarded them: the kernel saw $x of 200" [ $x -lt 30 ]
	;;
esac
trouble

section "$B: two prefixes with one index"
nsx b ip addr add 203.0.113.44/32 dev lo
vtysh -N b -c "configure terminal" -c "router bgp 65004" -c "address-family ipv4 unicast" -c "network 203.0.113.44/32 label-index 2" >/dev/null
wait_for 30 "neither has 16002" lacks "." lfib 16002
check "the log says why" says "prefix SID not used.*203.0.113.*has it too" cat /tmp/router.log
check "and show" says "unused: 203.0.113.[0-9]+/32 has it too" cli -c "show segment-routing mpls connected-prefix-sid-map ipv4"
wait_for 30 "b still reaches a, and a the new prefix, with dynamic labels" sh -c 'ip netns exec b ping -c1 -W1 -I 203.0.113.4 203.0.113.2 && ip netns exec a ping -c1 -W1 -I 203.0.113.2 203.0.113.44'
check "the index goes on unchanged" says "[Ll]abel [Ii]ndex: 2" frr b ipv4 203.0.113.2/32
check "c's prefix keeps its label" says "20005" lfib 16005
vtysh -N b -c "configure terminal" -c "router bgp 65004" -c "address-family ipv4 unicast" -c "no network 203.0.113.44/32" >/dev/null
wait_for 30 "the conflict is gone: 16002 again" got b 203.0.113.2/32 16002 2
wait_for 30 "with traffic" p4
trouble

if [ "$B" != vpp ]; then # VPP starts again with the router, and loses what it had
	section "$B: a restart"
	cli -c "write memory" >/dev/null
	# with fixed labels, in one direction: what r's label table does, whatever FRR does with its routes
	nsx a ip route add 203.0.113.5/32 table 99 encap mpls 16005 via 192.0.2.1 dev eth0; nsx a ip rule add to 203.0.113.5 tos 0x10 lookup 99
	nsx c timeout 60 tcpdump --immediate-mode -p -l -n -i eth0 'icmp[icmptype] == 8 and ip[1] == 0x10' >/tmp/c.gr 2>/dev/null & x=$!
	sleep 1
	nsx a ping -Q 0x10 -i 0.01 -c 1500 -W 1 -I 203.0.113.2 203.0.113.5 >/tmp/p4.fix 2>&1 & y=$!
	nsx a ping -i 0.01 -c 1500 -W 1 -I 203.0.113.2 203.0.113.5 >/tmp/p4.gr 2>&1 & z=$!
	sleep 2
	kill $pid; wait $pid 2>/dev/null
	check "r has stopped, the entry of 16005 stays" says "^16005 " $S ip -f mpls route show
	nsx a ip route show 203.0.113.5 | grep -q . && echo "    a kept its route" || echo "    a (FRR) dropped its route"
	start
	wait_for 60 "a has c's prefix with the same label" got a 203.0.113.5/32 16005 5
	wait $y $z; sleep 1; pkill -P $x 2>/dev/null; kill $x 2>/dev/null; wait $x 2>/dev/null
	check "r forwarded all the time: $(grep -c . /tmp/c.gr) of 1500 packets with label 16005 arrived at c" [ "$(grep -c . /tmp/c.gr)" = 1500 ]
	echo "    of 1500 pings along FRR's routes, 10 ms apart, $(lost /tmp/p4.gr) were lost"
	nsx a ip rule del to 203.0.113.5 tos 0x10 lookup 99
	wait_for 30 "both families" sh -c 'ip netns exec a ping -c1 -W1 -I 203.0.113.2 203.0.113.5 && ip netns exec a ping -c1 -W1 -I 2001:db8:d::2 2001:db8:d::5'
	trouble

	section "$B: reload live"
	nsx a ping -i 0.01 -c 1500 -W 1 -I 203.0.113.2 203.0.113.5 >/tmp/p4.live 2>&1 & x=$!
	sleep 2
	cli -c "reload live" >/tmp/live.out 2>&1
	sleep 3; wait_router
	wait $x
	echo "    of 1500 pings 10 ms apart over reload live $(lost /tmp/p4.live) were lost"
	check "none lost" [ "$(lost /tmp/p4.live)" = 0 ]
	check "it was a live reload" grep -q "live upgrade: handing over" /tmp/router.log
	wait_for 30 "the same labels" says "20005 .*203.0.113.5/32" lfib 16005
	check "a has it with 16005 as before" got a 203.0.113.5/32 16005 5
	trouble
fi

section "$B: turned off"
bgp4 "no segment-routing mpls"; bgp6 "no segment-routing mpls"
wait_for 30 "no label of the global block" lacks "^16[0-9]+ " cli -c "show mpls forwarding-table"
wait_for 30 "traffic with dynamic labels" sh -c 'ip netns exec a ping -c1 -W1 -I 203.0.113.2 203.0.113.5 && ip netns exec a ping -c1 -W1 -I 2001:db8:d::2 2001:db8:d::5'
check "r's own prefix has no index any more" got a 203.0.113.1/32 3 -
check "no errors in r's log" sh -c '! grep -E "level=ERROR|panic" /tmp/router.log'
cfg "no router bgp 65001" >/dev/null
kill $pid; wait $pid 2>/dev/null
check "no labels left after the stop" sh -c '! ip netns exec r ip -f mpls route show | grep .'
trouble
summary
