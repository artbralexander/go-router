#!/bin/sh
# QoS (docs/qos.md) against a real kernel: shaping rate, priority under congestion,
# fq_codel, policing drops, DSCP marking, removal. Run in an isolated router container:
#   docker run -i --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
#     --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.all.forwarding=1 \
#     --entrypoint sh bgplab-gorouter -s < lab/qos.sh
# The WSL2 kernel has no sch_cake; lab/qos-vm.sh runs this script in the VM image,
# whose kernel has it, so that the cake checks run too.
# The router runs in the container's namespace; "lan" is a host behind it, "isp" the
# far end of its uplink "wan". Traffic is TCP from busybox nc, latency from ping -Q.
set -u
pass=0 fail=0
check() { # name cmd...
	name=$1; shift
	if "$@" >/dev/null 2>&1; then pass=$((pass + 1)); echo "  PASS $name"; else fail=$((fail + 1)); echo "  FAIL $name"; fi
}
wait_for() { # seconds name cmd...
	t=$1 name=$2; shift 2
	i=0
	while [ $i -lt "$t" ]; do
		if "$@" >/dev/null 2>&1; then pass=$((pass + 1)); echo "  PASS $name"; return; fi
		sleep 1; i=$((i + 1))
	done
	fail=$((fail + 1)); echo "  FAIL $name"
}
I="ip netns exec isp"
L="ip netns exec lan"

# rxb PORT: the IP bytes isp has received for TCP port PORT (a counter rate adds, so
# that nothing is stored: the VM's /tmp is small)
rxb() {
	$I nft list chain inet tally in | sed -n "s/.*counter packets [0-9]* bytes \([0-9]*\) comment \"rx$1\".*/\1/p"
}
# rate PORT SECONDS: send TCP from lan to isp:PORT for SECONDS (at least 6), print the
# bit/s received in the steady state (from second 2 to 2 seconds before the end)
rate() {
	$I nft add rule inet tally in tcp dport $1 counter comment "\"rx$1\""
	$I sh -c "nc -l -p $1 >/dev/null 2>&1" &
	l=$!
	sleep 0.5
	$L timeout $2 nc 192.0.2.2 $1 </dev/zero 2>/dev/null &
	s=$!
	sleep 2
	b1=$(rxb $1)
	sleep $(($2 - 4))
	b2=$(rxb $1)
	wait $s 2>/dev/null
	sleep 1
	kill $l 2>/dev/null; wait $l 2>/dev/null
	echo $(( (b2 - b1) * 8 / ($2 - 4) ))
}
# rate2 PORT1 PORT2 SECONDS: two TCP flows at once, prints both rates as "r1 r2"
rate2() {
	$I nft add rule inet tally in tcp dport $1 counter comment "\"rx$1\""
	$I nft add rule inet tally in tcp dport $2 counter comment "\"rx$2\""
	$I sh -c "nc -l -p $1 >/dev/null 2>&1" &
	l1=$!
	$I sh -c "nc -l -p $2 >/dev/null 2>&1" &
	l2=$!
	sleep 0.5
	$L timeout $3 nc 192.0.2.2 $1 </dev/zero 2>/dev/null &
	s1=$!
	$L timeout $3 nc 192.0.2.2 $2 </dev/zero 2>/dev/null &
	s2=$!
	sleep 2
	a1=$(rxb $1) b1=$(rxb $2)
	sleep $(($3 - 4))
	a2=$(rxb $1) b2=$(rxb $2)
	wait $s1 $s2 2>/dev/null
	sleep 1
	kill $l1 $l2 2>/dev/null; wait $l1 $l2 2>/dev/null
	echo $(( (a2 - a1) * 8 / ($3 - 4) )) $(( (b2 - b1) * 8 / ($3 - 4) ))
}
# nftcount NAME: the packets of the far end's counter with that comment
nftcount() {
	$I nft list table inet tally | sed -n "s/.*counter packets \([0-9]*\) bytes.*comment \"$1\".*/\1/p"
}
# avg ARGS...: the average RTT in ms (integer) of a ping from lan to isp
avg() {
	$L ping -c 15 -i 0.2 -W 5 "$@" 192.0.2.2 | sed -n 's|.*= [0-9.]*/\([0-9]*\)[.0-9]*/.*|\1|p'
}
between() { [ "$1" -ge "$2" ] && [ "$1" -le "$3" ]; }

echo "== setup"
ip netns add isp
ip netns add lan
ip link add wan type veth peer name up0 netns isp
ip link add lan0 type veth peer name host netns lan
ip link set wan up
ip link set lan0 up
ip -n isp link set lo up
ip -n isp link set up0 up
ip -n isp addr add 192.0.2.2/30 dev up0
ip -n isp route add 10.10.0.0/24 via 192.0.2.1
ip -n lan link set lo up
ip -n lan link set host up
ip -n lan addr add 10.10.0.2/24 dev host
# packets as a network card sends them: the veth would pass segments of 64 KB, a policer
# drops each as a whole, and TCP then waits for its timer instead of recovering
ip -n lan link set host gso_max_segs 1
ip -n lan route add default via 10.10.0.1
ip -n isp addr add 2001:db8:2::2/64 dev up0 nodad
ip -n isp route add 2001:db8:1::/64 via 2001:db8:2::1
ip -n lan addr add 2001:db8:1::2/64 dev host nodad
ip -n lan route add default via 2001:db8:1::1
# the far end counts what arrives marked AF41
$I nft -f - <<'EOF'
table inet tally {
	chain in {
		type filter hook input priority 0; policy accept;
		tcp dport 5003 ip dscp af41 counter comment "marked"
		tcp dport 5001 ip dscp af41 counter comment "unmarked"
		ip protocol icmp ip length < 200 ip dscp af41 counter comment "small"
		ip protocol icmp ip length > 500 ip dscp af41 counter comment "large"
		ip protocol icmp ip dscp af21 counter comment "v4af21"
		meta l4proto ipv6-icmp icmpv6 type echo-request ip6 dscp af21 counter comment "v6"
	}
}
EOF
# a qdisc someone else installed: never touched
tc qdisc add dev lan0 root handle 1: pfifo limit 500

cat >/tmp/qos.conf <<'EOF'
hostname qos
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
!
ip access-list extended TO-5002
 permit tcp any any eq 5002
ip access-list extended TO-5003
 permit tcp any any eq 5003
class-map match-any VOICE
 match dscp ef
class-map match-all POLICED
 match access-group name TO-5002
class-map match-all MARK
 match access-group name TO-5003
policy-map CHILD
 class VOICE
  priority 1000
 class class-default
  queue-limit 1000 packets
policy-map WAN
 class class-default
  shape average 4000000
  service-policy CHILD
policy-map LAN-IN
 class POLICED
  police cir 1000000 bc 15000 conform-action transmit exceed-action drop
 class MARK
  set dscp af41
!
interface wan
 ip address 192.0.2.1 255.255.255.252
 ipv6 address 2001:db8:2::1/64
 service-policy output WAN
!
interface lan0
 ip address 10.10.0.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
 service-policy input LAN-IN
EOF
bgprouter -config /tmp/qos.conf >/tmp/router.log 2>&1 &
pid=$!

echo "== queues"
wait_for 20 "wan has the HTB tree (handle 4242:)" sh -c 'tc qdisc show dev wan | grep -q "qdisc htb 4242: root"'
check "the shaper is 4 Mbit/s" sh -c 'tc class show dev wan | grep "class htb 4242:1 root" | grep -q "rate 4Mbit ceil 4Mbit"'
check "VOICE is a priority class capped at 1 Mbit/s" sh -c 'tc class show dev wan | grep "4242:11 " | grep -q "prio 0 rate 1Mbit ceil 1Mbit"'
check "class-default has a 1000 packet FIFO" sh -c 'tc qdisc show dev wan | grep -q "pfifo 12: parent 4242:12 limit 1000p"'
check "the foreign qdisc on lan0 stays" sh -c 'tc qdisc show dev lan0 | grep -q "pfifo 1: root"'
check "table inet bgprouter_qos is loaded" nft list table inet bgprouter_qos
wait_for 20 "lan reaches isp" $L ping -c1 -W1 192.0.2.2

echo "== shaping"
r=$(rate 5001 8)
echo "     bulk TCP through the shaper: $r bit/s"
check "TCP gets the shaped rate (3.4-4.1 Mbit/s of IP bytes)" between "$r" 3400000 4100000

echo "== priority under congestion"
$I sh -c 'nc -l -p 5001 >/dev/null 2>&1' &
sleep 0.5
$L timeout 14 nc 192.0.2.2 5001 </dev/zero 2>/dev/null &
bulk=$!
sleep 3
ef=$(avg -Q 0xb8)
be=$(avg)
wait $bulk
echo "     RTT under load: EF ${ef:-?} ms, best effort ${be:-?} ms"
check "EF pings stay fast (< 60 ms)" between "${ef:-9999}" 0 59
check "best-effort pings queue behind the bulk flow (> 150 ms)" between "${be:-0}" 150 100000
check "VOICE counted EF packets" sh -c 'bgprouter cli -c "show policy-map interface wan" | grep -A1 "Class-map: VOICE" | grep -Eq " [1-9][0-9]* packets"'

echo "== policing and marking (input on lan0)"
sleep 4 # the bulk flow's queue drains
r=$(rate 5002 12)
echo "     TCP through the 1 Mbit/s policer: $r bit/s"
# nftables' bucket holds one second at the CIR plus bc (docs/qos.md), so a window of a
# few seconds can see up to bucket/window above the CIR
check "the policer holds TCP near its CIR (0.3-1.2 Mbit/s over 8 s)" between "$r" 300000 1200000
check "the policer dropped packets" sh -c 'bgprouter cli -c "show policy-map interface lan0" | grep -Eq "exceeded [1-9][0-9]* packets"'
rate 5003 6 >/dev/null
check "packets to 5003 arrive marked AF41" sh -c "$I nft list table inet tally | grep 'comment \"marked\"' | grep -qv 'packets 0 '"
check "other packets are not marked" sh -c "$I nft list table inet tally | grep 'comment \"unmarked\"' | grep -q 'packets 0 '"
check "show policy-map interface lists both directions" sh -c 'out=$(bgprouter cli -c "show policy-map interface"); echo "$out";
	echo "$out" | grep -q "Service-policy output: WAN" && echo "$out" | grep -q "Service-policy input: LAN-IN" && echo "$out" | grep -q "Class-map: MARK"'

echo "== fq_codel (live change)"
{ echo "configure terminal"; echo "policy-map CHILD"; echo "class class-default"; echo "no queue-limit 1000 packets"; echo "fair-queue"; echo end; } | bgprouter cli >/dev/null
wait_for 20 "class-default now has fq_codel" sh -c 'tc qdisc show dev wan | grep -q "fq_codel 12: parent 4242:12"'
$I sh -c 'nc -l -p 5001 >/dev/null 2>&1' &
sleep 0.5
$L timeout 12 nc 192.0.2.2 5001 </dev/zero 2>/dev/null &
bulk=$!
sleep 3
be=$(avg)
wait $bulk
echo "     best-effort RTT under load with fq_codel: ${be:-?} ms"
check "fq_codel keeps a sparse flow fast (< 60 ms)" between "${be:-9999}" 0 59

echo "== output policing, packet length and IP version (live)"
{ echo "configure terminal"; echo "ip access-list extended TO-5004"; echo "permit tcp any any eq 5004";
  echo "class-map match-all OUT-POLICED"; echo "match access-group name TO-5004";
  echo "class-map match-all V6"; echo "match protocol ipv6";
  echo "class-map match-all SMALL"; echo "match packet length max 200";
  echo "policy-map WAN-POLICE"; echo "class OUT-POLICED"; echo "police cir 1000000 bc 15000 conform-action transmit exceed-action drop";
  echo "class V6"; echo "set dscp af21"; echo "class SMALL"; echo "set dscp af41";
  echo "interface wan"; echo "service-policy output WAN-POLICE"; echo end; } | bgprouter cli >/dev/null
wait_for 20 "the output policy runs in postrouting" sh -c 'nft list chain inet bgprouter_qos output | grep -q "hook postrouting"'
wait_for 20 "lan reaches isp over IPv6" $L ping -c1 -W1 2001:db8:2::2
r=$(rate 5004 12)
echo "     TCP through the 1 Mbit/s output policer: $r bit/s"
check "the output policer holds TCP near its CIR (0.3-1.2 Mbit/s over 8 s)" between "$r" 300000 1200000
check "the output policer dropped packets" sh -c 'bgprouter cli -c "show policy-map interface wan" | sed -n "/Class-map: OUT-POLICED/,/Class-map: V6/p" | grep -Eq "exceeded [1-9][0-9]* packets"'
# each measurement from here on uses a port of its own: busybox nc listeners can outlive their test
r=$(rate 5007 6)
echo "     TCP to another port on the same interface: $r bit/s"
check "other traffic is not policed (> 5 Mbit/s)" between "$r" 5000000 100000000000
$L ping -c 5 -i 0.2 -s 56 192.0.2.2 >/dev/null
$L ping -c 5 -i 0.2 -s 1000 192.0.2.2 >/dev/null
$L ping -c 5 -i 0.2 -s 56 2001:db8:2::2 >/dev/null
echo "     far end: small af41 $(nftcount small), large af41 $(nftcount large), IPv4 af21 $(nftcount v4af21), IPv6 af21 $(nftcount v6)"
check "packets up to 200 bytes are marked AF41 (packet length max 200)" between "$(nftcount small)" 5 1000
check "larger packets are not (packet length)" between "$(nftcount large)" 0 0
check "IPv6 packets are marked AF21 (match protocol ipv6)" between "$(nftcount v6)" 5 1000
check "IPv4 packets are not (match protocol ipv6)" between "$(nftcount v4af21)" 0 0
check "show lists the length and protocol matches" sh -c 'out=$(bgprouter cli -c "show policy-map interface wan");
	echo "$out" | grep -q "Match: packet length max 200" && echo "$out" | grep -q "Match: protocol ipv6"'

echo "== random early detection (live)"
{ echo "configure terminal"; echo "policy-map CHILD"; echo "class class-default"; echo "no fair-queue"; echo "random-detect";
  echo "interface wan"; echo "service-policy output WAN"; echo end; } | bgprouter cli >/dev/null
wait_for 20 "class-default now has red under the shaper" sh -c 'tc qdisc show dev wan | grep -q "red 12: parent 4242:12" && tc qdisc show dev wan | grep -q "qdisc htb 4242: root"'
r=$(rate 5008 12)
echo "     TCP through the shaper with RED: $r bit/s"
tc -s qdisc show dev wan | grep -A4 "red 12:" | sed 's/^/     /'
check "TCP still gets the shaped rate with RED (3.0-4.1 Mbit/s)" between "$r" 3000000 4100000
check "RED dropped packets early (tc early > 0)" sh -c 'tc -s qdisc show dev wan | grep -A4 "red 12:" | grep -Eq "early [1-9]"'
check "show policy-map counts the random drops" sh -c 'bgprouter cli -c "show policy-map interface wan" | grep -Eq "\(random drops/tail drops\) [1-9][0-9]*/"'

echo "== cake"
if tc qdisc add dev lo root handle 9: cake bandwidth 1mbit 2>/dev/null; then
	tc qdisc del dev lo root
	{ echo "configure terminal"; echo "policy-map HOME"; echo "class class-default"; echo "shape average 3000000"; echo "fair-queue cake";
	  echo "interface wan"; echo "service-policy output HOME"; echo end; } | bgprouter cli >/dev/null
	wait_for 20 "wan is one cake qdisc at 3 Mbit/s" sh -c 'tc qdisc show dev wan | grep -q "cake 4242: root .*bandwidth 3Mbit"'
	r=$(rate 5009 6)
	echo "     TCP through cake: $r bit/s"
	check "cake shapes TCP (2.2-3.2 Mbit/s)" between "$r" 2200000 3200000
	set -- $(rate2 5010 5011 12)
	echo "     two TCP flows through cake: $1 and $2 bit/s"
	check "cake holds the rate with two flows (2.2-3.2 Mbit/s in total)" between "$(($1 + $2))" 2200000 3200000
	check "cake shares it between the flows (each 35-65 %)" sh -c "[ $(($1 * 100 / ($1 + $2 + 1))) -ge 35 ] && [ $(($1 * 100 / ($1 + $2 + 1))) -le 65 ]"
	$I sh -c 'nc -l -p 5012 >/dev/null 2>&1' &
	sleep 0.5
	$L timeout 12 nc 192.0.2.2 5012 </dev/zero 2>/dev/null &
	bulk=$!
	sleep 3
	be=$(avg)
	wait $bulk
	echo "     sparse flow RTT under load with cake: ${be:-?} ms"
	check "cake isolates a sparse flow from the bulk flow (< 60 ms)" between "${be:-9999}" 0 59
	check "show policy-map reports the cake queue" sh -c 'bgprouter cli -c "show policy-map interface wan" | grep -q "Queueing (class 4242:, cake)"'
	{ echo "configure terminal"; echo "policy-map HOME"; echo "class class-default"; echo "fair-queue cake nat dual-srchost overhead 26"; echo end; } | bgprouter cli >/dev/null
	wait_for 20 "cake's options: nat, fairness and overhead" sh -c 'tc qdisc show dev wan | grep "cake 4242: root" | grep dual-srchost | grep " nat " | grep -q "overhead 26"'
	ip -n lan addr add 10.10.0.3/24 dev host
	$I nft add rule inet tally in tcp dport 5014 counter comment '"rx5014"'
	$I nft add rule inet tally in tcp dport 5015-5019 counter comment '"rx5015"'
	for p in 5014 5015 5016 5017 5018 5019; do $I sh -c "nc -l -p $p >/dev/null 2>&1" & done
	sleep 0.5
	$L timeout 14 nc -s 10.10.0.3 192.0.2.2 5014 </dev/zero 2>/dev/null &
	for p in 5015 5016 5017 5018 5019; do $L timeout 14 nc -s 10.10.0.2 192.0.2.2 $p </dev/zero 2>/dev/null & done
	sleep 4; one=$(rxb 5014) five=$(rxb 5015)
	sleep 8; one=$(($(rxb 5014) - one)) five=$(($(rxb 5015) - five)) # bytes in 8 s are bits in 1 s
	echo "     a host with one connection: $one bit/s, a host with five: $five bit/s"
	check "both hosts get about half (40-60 %)" between $((one * 100 / (one + five + 1))) 40 60
	sleep 3
	{ echo "configure terminal"; echo "interface wan"; echo "service-policy output WAN"; echo end; } | bgprouter cli >/dev/null
else
	echo "     (this kernel has no sch_cake: checking that the failure is reported)"
	{ echo "configure terminal"; echo "policy-map HOME"; echo "class class-default"; echo "shape average 3000000"; echo "fair-queue cake";
	  echo "interface wan"; echo "service-policy output HOME"; echo end; } | bgprouter cli >/dev/null
	wait_for 20 "show reports that cake is missing" sh -c 'bgprouter cli -c "show policy-map interface wan" | grep -q "queues not in place"'
	check "the WARN names the interface" grep -q 'qos: queues not applied.*interface=wan' /tmp/router.log
	{ echo "configure terminal"; echo "interface wan"; echo "service-policy output WAN"; echo end; } | bgprouter cli >/dev/null
	wait_for 20 "back to the HTB tree" sh -c 'tc qdisc show dev wan | grep -q "qdisc htb 4242: root"'
fi

echo "== removal"
{ echo "configure terminal"; echo "interface wan"; echo "no service-policy output WAN"; echo end; } | bgprouter cli >/dev/null
wait_for 20 "wan's queues are removed" sh -c '! tc qdisc show dev wan | grep -q 4242:'
check "the input policy still polices" nft list chain inet bgprouter_qos input
{ echo "configure terminal"; echo "interface lan0"; echo "no service-policy input LAN-IN"; echo end; } | bgprouter cli >/dev/null
wait_for 20 "the table goes with the last policy" sh -c '! nft list table inet bgprouter_qos'
{ echo "configure terminal"; echo "interface wan"; echo "service-policy output WAN"; echo end; } | bgprouter cli >/dev/null
wait_for 20 "queues are back after reattaching" sh -c 'tc qdisc show dev wan | grep -q "qdisc htb 4242: root"'
ip link del wan
ip link add wan type veth peer name up0 netns isp
ip link set wan up
wait_for 30 "the keeper rebuilds the queues on a recreated device" sh -c 'tc qdisc show dev wan | grep -q "qdisc htb 4242: root"'

echo "== cleanup"
kill -TERM "$pid"
wait "$pid"
check "our queues are removed at shutdown" sh -c '! tc qdisc show | grep -q "4242: root"'
check "the table is removed at shutdown" sh -c '! nft list table inet bgprouter_qos'
check "the foreign qdisc on lan0 is still there" sh -c 'tc qdisc show dev lan0 | grep -q "pfifo 1: root"'
grep -E 'WARN|ERROR' /tmp/router.log | head -20
echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]
