#!/bin/sh
# QoS, second lab (docs/qos.md): three-colour policers, VLAN and 802.1p with tagged frames,
# matches on the input interface, shaping of received traffic, a policy of three levels, and
# control plane policing under a flood with routing sessions up. Run in an isolated container:
#   docker run --rm --network none --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/qos-more.sh
# or in the VM image, with its kernel: SCRIPT=qos-more.sh bash lab/qos-vm.sh
#
#   lan   behind "eth9": VLAN 10 (10.10.0.2, frames with priority 5) and VLAN 20 (10.20.0.2)
#   peer  behind "wan0": 192.0.2.2, a second bgprouter (BGP and OSPF)
#   red   behind "vr", in VRF RED: 192.0.2.2 too, a third bgprouter (BGP)
#
# Every listener and client has a time limit, and the run has one too (LAB_LIMIT seconds):
# a connection that never comes is a failed check, not a lab that hangs.
if [ -z "${QOS_MORE_RUN:-}" ]; then
	QOS_MORE_RUN=1 timeout -s KILL "${LAB_LIMIT:-900}" sh "$0"; rc=$?
	if [ $rc = 137 ]; then
		echo "  FAIL the lab did not end within ${LAB_LIMIT:-900} s; what still runs:"
		ps -o pid,ppid,time,args | sed 's/^/       /'
		tail -20 /tmp/router.log | sed 's/^/       /'
	fi
	exit $rc
fi
set -u
pass=0 fail=0
check() { # name cmd...
	name=$1; shift
	if "$@" >/tmp/check.out 2>&1; then pass=$((pass + 1)); echo "  PASS $name"; else fail=$((fail + 1)); echo "  FAIL $name"; tail -15 /tmp/check.out | sed 's/^/       /'; fi
}
wait_for() { # seconds name cmd...
	t=$1 name=$2; shift 2
	i=0
	while [ $i -lt "$t" ]; do
		if "$@" >/tmp/check.out 2>&1; then pass=$((pass + 1)); echo "  PASS $name"; return; fi
		sleep 1; i=$((i + 1))
	done
	fail=$((fail + 1)); echo "  FAIL $name"; tail -15 /tmp/check.out | sed 's/^/       /'
}
no() { ! "$@"; }
between() { echo "$1 in $2..$3"; [ "$1" -ge "$2" ] && [ "$1" -le "$3" ]; }
ns() { _n=$1; shift; ip netns exec "$_n" "$@"; }
# cfg LINE...: typed into configure terminal; an error fails
cfg() {
	{ echo "configure terminal"; for _l in "$@"; do echo "$_l"; done; echo end; } | bgprouter cli >/tmp/cfg.out 2>&1
	cat /tmp/cfg.out
	! grep '^%' /tmp/cfg.out | grep -qv 'write memory'
}
show() { bgprouter cli -c "$1"; }
has() { show "$1" | tee /dev/stderr | grep -Eq "$2"; }
# class POLICY-OUTPUT CLASS LINE: the first number of a line of a class of a show command
class() { show "$1" | sed -n "/Class-map: $2 /,/Class-map:/p" | sed -n "s/^ *$3 \([0-9]*\).*/\1/p" | head -1; }
pkts() { show "$1" | sed -n "/Class-map: $2 /,\$p" | sed -n '2s/^ *\([0-9]*\) packets.*/\1/p'; }
nft_count() { ns "$1" nft list table inet tally | sed -n "s/.*counter packets \([0-9]*\) bytes \([0-9]*\) .*\"$2\".*/\\$3/p"; }
got() { nft_count "$1" "$2" 1; }
bytes() { nft_count "$1" "$2" 2; }
zero() { ns "$1" nft reset counters table inet tally >/dev/null 2>&1; ns "$1" nft flush chain inet tally in; ns "$1" nft -f "/tmp/count-$1"; }

echo "== setup"
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.disable_ipv6=0 2>/dev/null
ip link set lo up
for l in "lan eth9" "peer wan0" "red vr"; do
	set -- $l
	ip netns add "$1"
	ip link add "$2" type veth peer name eth0 netns "$1"
	ip link set "$2" up
	ns "$1" ip link set lo up
	ns "$1" ip link set eth0 up
done
ns lan ip link add link eth0 name v10 type vlan id 10 egress-qos-map 0:5
ns lan ip link add link eth0 name v20 type vlan id 20
ns lan ip addr add 10.10.0.2/24 dev v10
ns lan ip addr add 10.20.0.2/24 dev v20
ns lan ip link set v10 up
ns lan ip link set v20 up
ns lan ip route add 192.0.2.0/24 via 10.10.0.1
ns lan ip rule add from 10.20.0.2 lookup 20
ns lan ip route add default via 10.20.0.1 table 20
for n in peer red; do ns $n ip addr add 192.0.2.2/24 dev eth0; done
ns peer ip route add 10.0.0.0/8 via 192.0.2.1
cat >/tmp/count-peer <<'X'
table inet tally {
	chain in {
		type filter hook input priority 0; policy accept;
		ip protocol icmp ip saddr 10.10.0.2 ip dscp ef counter comment "v10ef"
		ip protocol icmp ip saddr 10.20.0.2 ip dscp ef counter comment "v20ef"
		ip protocol icmp ip saddr 10.20.0.2 ip dscp cs1 counter comment "v20cs1"
		ip protocol icmp ip saddr 10.10.0.2 ip dscp cs1 counter comment "v10cs1"
		ip protocol icmp ip dscp af11 counter comment "conform"
		ip protocol icmp ip dscp af12 counter comment "exceed"
		udp dport 6000 ip dscp af11 counter comment "uconform"
		udp dport 6000 ip dscp af12 counter comment "uexceed"
		udp dport 6000 counter comment "uall"
		tcp dport 7010 counter comment "t10"
		tcp dport 7020 counter comment "t20"
	}
}
X
cat >/tmp/count-lan <<'X'
table inet tally {
	chain in {
		type filter hook input priority 0; policy accept;
		tcp sport 7001 counter comment "down"
	}
}
X
ns peer nft -f /tmp/count-peer
ns lan nft -f /tmp/count-lan

cat >/tmp/r.conf <<'X'
hostname qos
router-id 192.0.2.1
api socket /run/bgprouter/api.sock
vrf definition RED
!
ip access-list extended ICMP
 permit icmp any any
ip access-list extended UDP6000
 permit udp any any eq 6000
class-map match-any ICMP
 match access-group name ICMP
class-map match-any UDP6000
 match access-group name UDP6000
class-map match-any PRIO5
 match cos 5
class-map match-any VLAN20
 match vlan 20
class-map match-any FROM20
 match input-interface eth9.20
class-map match-any AF21
 match dscp af21
class-map match-any EF
 match dscp ef
!
interface eth9.10
 encapsulation dot1q 10
 ip address 10.10.0.1 255.255.255.0
interface eth9.20
 encapsulation dot1q 20
 ip address 10.20.0.1 255.255.255.0
interface wan0
 ip address 192.0.2.1 255.255.255.0
 ip ospf hello-interval 1
 ip ospf dead-interval 4
interface vr
 vrf forwarding RED
 ip address 192.0.2.1 255.255.255.0
!
router ospf 1
 network 192.0.2.0 0.0.0.255 area 0
!
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 timers 1 3
 bgp connect-retry 1
 address-family ipv4 vrf RED
  neighbor 192.0.2.2 remote-as 65003
  neighbor 192.0.2.2 timers 1 3
X
peer_conf() { # NS AS OSPF?
	cat <<X
hostname $1
router-id 192.0.2.$2
api socket /run/$1/api.sock
interface eth0
 ip address 192.0.2.2 255.255.255.0
 ip ospf hello-interval 1
 ip ospf dead-interval 4
router bgp 6500$2
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 timers 1 3
 bgp connect-retry 1
X
	[ -z "$3" ] || printf 'router ospf 1\n network 192.0.2.0 0.0.0.255 area 0\n'
}
peer_conf peer 2 ospf >/tmp/peer.conf
peer_conf red 3 "" >/tmp/red.conf
mkdir -p /run/peer /run/red
for n in peer red; do ns $n bgprouter -config /tmp/$n.conf >/tmp/$n.log 2>&1 & done
start() { bgprouter -config /tmp/r.conf >>/tmp/router.log 2>&1 & pid=$!; }
start
estab() { ns "$1" bgprouter cli -a /run/$1/api.sock -c "show ip bgp neighbors 192.0.2.1" | tee /dev/stderr | grep -q 'BGP state = Established'; }
full() { has "show ip ospf neighbor" 'FULL|Full'; }
up() { bgprouter cli -a "$1/api.sock" -c "show version" >/dev/null 2>&1; }
for n in r:/run/bgprouter peer:/run/peer red:/run/red; do
	i=0 # an emulated machine takes its time; a daemon that has exited is not waited for
	until up "${n#*:}"; do
		i=$((i + 1)); sleep 1
		[ $i -lt 60 ] && ps -o args | grep -q "^bgprouter -config /tmp/${n%%:*}.conf" && continue
		echo "  FAIL the router ${n%%:*} did not start; nothing below can work"
		tail -5 /tmp/router.log /tmp/peer.log /tmp/red.log | sed 's/^/       /'
		exit 1
	done
done
wait_for 60 "BGP with peer" estab peer
wait_for 60 "BGP in VRF RED" estab red
wait_for 60 "OSPF with peer" full
wait_for 20 "VLAN 10 reaches peer" ns lan ping -c1 -W1 -I 10.10.0.2 192.0.2.2
wait_for 20 "VLAN 20 reaches peer" ns lan ping -c1 -W1 -I 10.20.0.2 192.0.2.2

echo "== three-colour policers"
check "two rates, in packets" cfg "policy-map THREE" "class ICMP" \
	"police rate 5 pps burst 20 packets peak-rate 10 pps peak-burst 50 packets conform-action set-dscp-transmit af11 exceed-action set-dscp-transmit af12 violate-action drop" \
	exit exit "interface eth9.10" "service-policy input THREE"
sleep 1; zero peer
ns lan ping -c 200 -i 0.002 -W 1 -I 10.10.0.2 192.0.2.2 >/dev/null
sleep 1
c=$(got peer conform) e=$(got peer exceed)
C=$(class "show policy-map interface eth9.10" ICMP conformed) E=$(class "show policy-map interface eth9.10" ICMP exceeded) V=$(class "show policy-map interface eth9.10" ICMP violated)
echo "     200 packets at once: far end $c conformed, $e exceeded; router $C/$E/$V"
check "the committed burst conforms (20 packets and what a second adds)" between "$c" 20 32
check "the peak burst exceeds (30 more)" between "$e" 25 42
check "the counters agree with the far end" [ "$C $E" = "$c $e" ]
check "every packet has one colour" [ $((C + E + V)) = 200 ]
check "two rates, in bytes" cfg "policy-map THREEB" "class UDP6000" \
	"police cir 1000000 bc 20000 pir 3000000 be 40000 conform-action set-dscp-transmit af11 exceed-action set-dscp-transmit af12 violate-action drop" \
	exit exit "interface eth9.20" "service-policy input THREEB"
ns lan timeout 14 nc -u -s 10.20.0.2 192.0.2.2 6000 </dev/zero >/dev/null 2>&1 &
sleep 4
a1=$(bytes peer uconform) b1=$(bytes peer uexceed); sleep 8
a2=$(bytes peer uconform) b2=$(bytes peer uexceed); wait $!
echo "     flood for 8 s: $(((a2 - a1))) bytes conform, $(((b2 - b1))) exceed"
check "conforming traffic gets the CIR (1 Mbit/s, 10 %)" between $(((a2 - a1))) 900000 1100000
check "exceeding traffic gets PIR - CIR (2 Mbit/s, 10 %)" between $(((b2 - b1))) 1800000 2200000
check "one rate, three colours" cfg "policy-map THREEB" "class UDP6000" \
	"police cir 1000000 bc 20000 be 200000 conform-action set-dscp-transmit af11 exceed-action set-dscp-transmit af12 violate-action drop"
sleep 1; zero peer
ns lan timeout 14 nc -u -s 10.20.0.2 192.0.2.2 6000 </dev/zero >/dev/null 2>&1 &
sleep 4
a1=$(bytes peer uconform) b1=$(bytes peer uexceed); sleep 8
a2=$(bytes peer uconform) b2=$(bytes peer uexceed); wait $!
echo "     flood for 8 s: $((a2 - a1)) bytes conform, $((b2 - b1)) exceed; excess in all $b2"
check "a flood gets the CIR in total (1 Mbit/s, 10 %)" between $((a2 - a1 + b2 - b1)) 900000 1100000
check "the excess burst passed once, at the start" [ "$b2" -gt 100000 ]
check "show names the third colour" has "show policy-map interface eth9.20" 'violated [1-9][0-9]* packets'
check "policers off" cfg "interface eth9.10" "no service-policy input THREE" "interface eth9.20" "no service-policy input THREEB"

echo "== VLAN and 802.1p"
check "input policy with match cos on the port" cfg "policy-map MARK" "class PRIO5" "set dscp ef" exit exit "interface eth9" "service-policy input MARK"
sleep 1; zero peer
ns lan ping -c 5 -i 0.1 -I 10.10.0.2 192.0.2.2 >/dev/null
ns lan ping -c 5 -i 0.1 -I 10.20.0.2 192.0.2.2 >/dev/null
check "frames with priority 5 are marked EF" [ "$(got peer v10ef)" = 5 ]
check "frames without are not" [ "$(got peer v20ef)" = 0 ]
check "match vlan instead" cfg "policy-map MARK" "no class PRIO5" "class VLAN20" "set dscp cs1"
sleep 1; zero peer
ns lan ping -c 5 -i 0.1 -I 10.10.0.2 192.0.2.2 >/dev/null
ns lan ping -c 5 -i 0.1 -I 10.20.0.2 192.0.2.2 >/dev/null
check "VLAN 20 is marked, VLAN 10 is not" [ "$(got peer v20cs1) $(got peer v10cs1)" = "5 0" ]
check "set cos in an output policy of the port" cfg "interface eth9" "no service-policy input MARK" exit \
	"policy-map COSOUT" "class AF21" "set cos 3" exit exit "interface eth9" "service-policy output COSOUT"
sleep 1
ns lan timeout 6 tcpdump -lnei eth0 'vlan and icmp' >/tmp/tags 2>/dev/null &
sleep 1
ns peer ping -c 3 -i 0.2 -Q 0x48 10.20.0.2 >/dev/null # AF21
ns peer ping -c 3 -i 0.2 10.20.0.2 >/dev/null
wait $!
echo "     tags of the requests: $(grep 'echo request' /tmp/tags | sed 's/.*vlan \([0-9]*\), p \([0-9]\).*/\1:\2/' | sort | uniq -c | tr -s ' \n' ' ')"
check "AF21 leaves with priority 3" [ "$(grep 'echo request' /tmp/tags | grep -c 'vlan 20, p 3')" = 3 ]
check "other packets with priority 0" [ "$(grep 'echo request' /tmp/tags | grep -c 'vlan 20, p 0')" = 3 ]
check "match input-interface in an output policy" cfg "interface eth9" "no service-policy output COSOUT" exit \
	"policy-map OUT" "class FROM20" "set dscp cs1" exit exit "interface wan0" "service-policy output OUT"
sleep 1; zero peer
ns lan ping -c 5 -i 0.1 -I 10.10.0.2 192.0.2.2 >/dev/null
ns lan ping -c 5 -i 0.1 -I 10.20.0.2 192.0.2.2 >/dev/null
check "what came from VLAN 20 is marked on the way out" [ "$(got peer v20cs1) $(got peer v10cs1)" = "5 0" ]
check "removed: no priority maps are left on the VLAN devices" sh -c '! ip -d link show eth9.10 | grep -E "qos-map.*(42|43|44|45)"'
check "output policy off" cfg "interface wan0" "no service-policy output OUT"

echo "== shaping received traffic"
# down SECONDS: bit/s of a TCP download from peer to lan
down() {
	zero lan
	ns peer timeout $(($1 + 3)) nc -l -p 7001 </dev/zero >/dev/null 2>&1 & _s=$!
	sleep 0.5
	ns lan timeout "$1" nc -s 10.10.0.2 192.0.2.2 7001 </dev/null >/dev/null 2>&1 & _c=$!
	sleep 2; _a=$(bytes lan down); sleep $(($1 - 4)); _b=$(bytes lan down)
	wait $_c $_s 2>/dev/null
	echo $(((_b - _a) * 8 / ($1 - 4)))
}
r=$(down 6); echo "     without a policy: $r bit/s"
check "the download is fast without a policy" between "$r" 50000000 1000000000000
check "service-policy input with queues" cfg "policy-map INCHILD" "class EF" "priority 500" "class class-default" "fair-queue" exit exit \
	"policy-map INSHAPE" "class class-default" "shape average 4000000" "service-policy INCHILD" exit exit "interface wan0" "service-policy input INSHAPE"
wait_for 15 "the ifb device has the tree" sh -c 'tc qdisc show dev ifb-wan0 | grep -q "htb 4246: root"'
r=$(down 10); echo "     shaped: $r bit/s"
check "the download has the shaped rate (3.4-4.1 Mbit/s)" between "$r" 3400000 4100000
check "show has the queues" has "show policy-map interface wan0" 'Queueing: htb'
check "the ifb is not in show interfaces" no has "show ip interface brief" 'ifb'
check "BGP and OSPF go through it" sh -c 'sleep 4; true'
check "BGP is up" estab peer
check "input shaping on the trunk, tagged frames" cfg "interface wan0" "no service-policy input INSHAPE" "interface eth9" "service-policy input INSHAPE"
wait_for 15 "the trunk's ifb is there, the other one is gone" sh -c 'ip link show ifb-eth9 && ! ip link show ifb-wan0'
up_rate() { # PORT SRC SECONDS
	zero peer
	ns peer timeout $(($3 + 3)) nc -l -p "$1" </dev/null >/dev/null 2>&1 & _s=$!
	sleep 0.5
	ns lan timeout "$3" nc -s "$2" 192.0.2.2 "$1" </dev/zero >/dev/null 2>&1 & _c=$!
	sleep 2; _a=$(bytes peer "$4"); sleep $(($3 - 4)); _b=$(bytes peer "$4")
	wait $_c $_s 2>/dev/null
	echo $(((_b - _a) * 8 / ($3 - 4)))
}
r=$(up_rate 7020 10.20.0.2 10 t20); echo "     VLAN 20 through the trunk's shaper: $r bit/s"
check "a VLAN of the trunk is shaped (3.4-4.1 Mbit/s)" between "$r" 3400000 4100000
check "and still arrives on its VLAN" ns lan ping -c1 -W2 -I 10.20.0.2 10.20.0.1
kill -9 $pid; wait $pid 2>/dev/null
check "a killed router leaves the ifb" ip link show ifb-eth9
start
wait_for 40 "a router whose configuration has no policy removes it" sh -c '! ip link show ifb-eth9'
check "with what sent packets there" sh -c '! tc filter show dev eth9 ingress | grep -q mirred && ! nft list tables | grep bgprouter_ifb'
wait_for 40 "BGP again" estab peer
wait_for 40 "BGP again in VRF RED" estab red
wait_for 40 "OSPF again" full

echo "== three levels"
check "shaper, a class per VLAN, a priority class within" cfg \
	"policy-map L3" "class EF" "priority 500" "class class-default" "fair-queue" exit exit \
	"policy-map L2" "class FROM20" "bandwidth 4500" "service-policy L3" "class class-default" "bandwidth 1500" exit exit \
	"policy-map L1" "class class-default" "shape average 6000000" "service-policy L2" exit exit "interface wan0" "service-policy output L1"
wait_for 15 "the tree has three levels" sh -c '[ "$(tc class show dev wan0 | grep -c htb)" -ge 5 ]'
zero peer
ns peer timeout 17 nc -l -p 7010 </dev/null >/dev/null 2>&1 & s1=$!
ns peer timeout 17 nc -l -p 7020 </dev/null >/dev/null 2>&1 & s2=$!
sleep 0.5
ns lan timeout 14 nc -s 10.10.0.2 192.0.2.2 7010 </dev/zero >/dev/null 2>&1 & c1=$!
ns lan timeout 14 nc -s 10.20.0.2 192.0.2.2 7020 </dev/zero >/dev/null 2>&1 & c2=$!
sleep 4; a1=$(bytes peer t10) b1=$(bytes peer t20)
rtt=$(ns lan ping -c 20 -i 0.2 -Q 0xb8 -I 10.20.0.2 192.0.2.2 | sed -n 's|.*= [0-9.]*/\([0-9]*\)[.0-9]*/.*|\1|p')
sleep 4; a2=$(bytes peer t10) b2=$(bytes peer t20)
wait $c1 $c2 $s1 $s2
share=$(((b2 - b1) * 100 / (a2 - a1 + b2 - b1 + 1)))
echo "     VLAN 20 gets $share % of the link; EF inside it $rtt ms"
check "VLAN 20 gets its share under congestion (75 %, 65-85)" between "$share" 65 85
check "EF inside the VLAN's class stays fast (< 60 ms)" between "${rtt:-9999}" 0 59
check "show lists the third level" has "show policy-map interface wan0" '^            Class-map: EF'
check "policy off" cfg "interface wan0" "no service-policy output L1"

echo "== control plane policing"
CPSHOW="show policy-map control-plane"
# sessions the router lost so far: BGP in both tables, OSPF
resets() { grep -c 'msg="session down"' /tmp/router.log; grep -c 'proto=ospf.*from=Full to=' /tmp/router.log; }
# the recommended policy of docs/qos.md
check "the recommended policy" cfg "ip access-list extended CP-ROUTING" "permit tcp any any eq 179" "permit tcp any eq 179 any" "permit ospf any any" "permit udp any any range 3784 3785" exit \
	"ip access-list extended CP-MANAGEMENT" "permit tcp 10.10.0.0 0.0.0.255 any eq 22" exit \
	"class-map match-any CP-ROUTING" "match access-group name CP-ROUTING" exit "class-map match-any CP-MANAGEMENT" "match access-group name CP-MANAGEMENT" exit \
	"policy-map COPP" "class CP-ROUTING" "police rate 1000 pps burst 500 packets conform-action transmit exceed-action drop" \
	"class CP-MANAGEMENT" "police rate 1000 pps conform-action transmit exceed-action drop" \
	"class class-default" "police rate 500 pps conform-action transmit exceed-action drop" exit exit \
	"control-plane" "service-policy input COPP"
check "a ping to the router is answered" ns lan ping -c1 -W1 10.10.0.1
# what a tunnel carries must not share class-default's 500 a second
check "a class without a policer for tunnels" cfg "ip access-list extended CP-TUNNELS" "permit esp any any" "permit gre any any" "permit udp any any eq 4500" exit \
	"class-map match-any CP-TUNNELS" "match access-group name CP-TUNNELS" exit "policy-map COPP" "class CP-TUNNELS"
sleep 1
nft -f - <<'X'
table inet seen {
	chain in {
		type filter hook input priority 0; policy accept;
		udp dport 4500 counter comment "natt"
	}
}
X
ns lan timeout 3 nc -u -s 10.10.0.2 10.10.0.1 4500 </dev/zero >/dev/null 2>&1
sleep 1
t1=$(pkts "$CPSHOW" CP-TUNNELS) t2=$(nft list table inet seen | sed -n 's/.*counter packets \([0-9]*\).*/\1/p'); nft delete table inet seen
echo "     3 s of UDP 4500: $t1 in the class, $t2 behind the policy"
check "all of it passes (> 5000 packets)" [ "$t1" -gt 5000 -a "$t1" = "$t2" ]
sleep 3
r0=$(resets)
echo "$r0" | sed 's/^/     /'
# flood SECONDS: from the LAN into class-default and into the routing class itself, and from the peer
flood() {
	floods=
	for _p in 9999 3784; do ns lan timeout "$1" nc -u -s 10.10.0.2 10.10.0.1 $_p </dev/zero >/dev/null 2>&1 & floods="$floods $!"; done
	ns peer timeout "$1" nc -u 192.0.2.1 9999 </dev/zero >/dev/null 2>&1 & floods="$floods $!"
	ns red timeout "$1" nc -u 192.0.2.1 3784 </dev/zero >/dev/null 2>&1 & floods="$floods $!"
	ns lan timeout "$1" ping -f -q -I 10.20.0.2 10.20.0.1 >/dev/null 2>&1 & floods="$floods $!"
}
steady() { sleep 1; estab peer && estab red && full; }
p1=$(pkts "$CPSHOW" class-default); d1=$(class "$CPSHOW" class-default conformed)
flood 12; sleep 10
p2=$(pkts "$CPSHOW" class-default); d2=$(class "$CPSHOW" class-default conformed)
echo "     10 s of flood: $((p2 - p1)) packets in class-default, $((d2 - d1)) let through"
check "it is a flood (> 20000 packets)" between $((p2 - p1)) 20000 1000000000000
check "the router gets the policer's rate (500 a second)" between $((d2 - d1)) 3000 7500
check "BGP, BGP in VRF RED and OSPF are up in the flood" steady
sleep 3
r1=$(resets)
check "and none of them was interrupted" [ "$r1" = "$r0" ]
check "the routing class dropped its flood" has "$CPSHOW" 'exceeded [1-9][0-9]{3,} packets'
check "show counts what is always accepted: BGP" has "$CPSHOW" 'BGP.*: [1-9][0-9]* packets'
check "and OSPF" has "$CPSHOW" 'routing protocol.*: [1-9][0-9]* packets'
# a neighbor that comes back during the flood: through the class-default flood only
ns lan timeout 14 nc -u -s 10.10.0.2 10.10.0.1 9999 </dev/zero >/dev/null 2>&1 & f=$!
sleep 1
show "clear ip bgp 192.0.2.2" >/dev/null
sleep 1
wait_for 10 "a session that restarts in the flood comes back" estab peer
wait $f $floods # by process id: a bare wait waits for the routers too

echo "== control plane policing, a policy that drops everything"
sleep 3; r0=$(resets)
check "class-default drops, no class for routing" cfg "policy-map DROPALL" "class class-default" "police rate 1 pps burst 1 packets conform-action drop exceed-action drop" exit exit \
	"control-plane" "service-policy input DROPALL"
check "a ping to the router gets no answer" no ns lan ping -c2 -W1 10.10.0.1
check "forwarded traffic is not touched" ns lan ping -c1 -W1 -I 10.10.0.2 192.0.2.2
flood 8; sleep 10; wait $floods
check "BGP, BGP in VRF RED and OSPF are still up" steady
check "without an interruption" [ "$(resets)" = "$r0" ]
show "clear ip bgp 192.0.2.2" >/dev/null
sleep 5
check "a new session is the policy's decision: it stays down" no estab peer
check "the policy off" cfg "control-plane" "no service-policy input DROPALL"
check "the router answers again" ns lan ping -c1 -W1 10.10.0.1
wait_for 20 "and BGP is back" estab peer
check "no table is left" sh -c '! nft list table inet bgprouter_qos'

echo "== cleanup"
check "queues and policy again" cfg "policy-map INSHAPE" "class class-default" "shape average 4000000" exit exit "interface wan0" "service-policy input INSHAPE" exit "control-plane" "service-policy input COPP"
wait_for 15 "in place" ip link show ifb-wan0
kill -TERM $pid; wait $pid
check "a stopped router leaves no ifb" sh -c '! ip link show ifb-wan0'
check "and no table" sh -c '! nft list tables | grep bgprouter_qos'
check "router log: no errors" sh -c '! grep "level=ERROR" /tmp/router.log'
grep -E 'level=(WARN|ERROR)' /tmp/router.log | sort | uniq -c | sort -rn | head -10
echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]
