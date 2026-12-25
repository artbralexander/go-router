#!/bin/sh
# Ring protection (G.8032) with four switches, and a sub-ring over a fifth:
#
#	h1 -- [r1] p1 --- p0 [r2] -- h2
#	       p0             p1 \ s0
#	       |              |   [r5] -- h5     sub-ring r2 - r5 - r3
#	       p1             p0 / s1
#	h4 -- [r4] p0 --- p1 [r3] -- h3
#
# Protected VLAN 10, R-APS in VLAN 99 (sub-ring: 98), protection link r1 p1 - r2 p0.
# A watcher counts what reaches h4 all the time: with a loop it would be a flood.
set -u
. "${LAB:-/lab}/lib.sh"
for i in 1 2 3 4 5; do ns r$i; ns h$i; cable r$i c1 h$i eth0; ip -n h$i addr add 10.10.0.$i/24 dev eth0; done
cable r1 p1 r2 p0; cable r2 p1 r3 p0; cable r3 p1 r4 p0; cable r4 p1 r1 p0
cable r2 s0 r5 s0; cable r5 s1 r3 s0

ring() { # NODE ROLE-LINE
	cat <<X
hostname r$1
router-id 10.255.0.$1
api socket /run/r$1/api.sock
vlan 10
vlan 98
vlan 99
interface c1
 switchport mode access
 switchport access vlan 10
ethernet ring g8032 profile lab
 timer wtr 1
 timer guard 200
X
	for p in p0 p1 s0 s1; do
		ip -n r$1 link show $p >/dev/null 2>&1 && printf 'interface %s\n switchport mode trunk\n switchport trunk allowed vlan 10,%s\n' $p "$(case $p in p*) echo 99 ;; *) echo 98 ;; esac)"
	done
	[ $1 = 5 ] || printf 'ethernet ring g8032 major\n port0 interface p0\n port1 interface p1\n instance 1\n  profile lab\n%s  inclusion-list vlan-ids 10\n  aps-channel\n   vlan 99\n' "$2"
	case $1 in
	2 | 3) printf 'ethernet ring g8032 sub\n open-ring\n tcn-propagation\n port0 interface s0\n port1 none\n instance 1\n  profile lab\n'
		[ $1 = 3 ] || echo '  rpl port0 owner'
		printf '  inclusion-list vlan-ids 10\n  aps-channel\n   vlan 98\n' ;;
	5) printf 'ethernet ring g8032 sub\n open-ring\n port0 interface s0\n port1 interface s1\n instance 1\n  profile lab\n  rpl port0 neighbor\n  inclusion-list vlan-ids 10\n  aps-channel\n   vlan 98\n' ;;
	esac
}
nl='
'
ring 1 "  rpl port1 owner$nl" >/tmp/r1.conf
ring 2 "  rpl port0 neighbor$nl" >/tmp/r2.conf
for i in 3 4 5; do ring $i "" >/tmp/r$i.conf; done

ip netns exec h4 sh -c 'f=/sys/class/net/eth0/statistics/rx_packets; a=$(cat $f); m=0; while [ ! -e /tmp/enough ]; do sleep 0.2; b=$(cat $f); d=$((b - a)); a=$b; [ $d -gt $m ] && m=$d && echo $m >/tmp/most; done' &
for i in 1 2 3 4 5; do start r$i; done

state() { sh_ r$1 "show ethernet ring g8032 brief $2" | tr -s ' ' | grep -Eq "^$2 1 [A-Za-z]+ $3"; }
states() { ring_=$1 want=$2; shift 2; for i in "$@"; do state $i $ring_ "$want" || { sh_ r$i "show ethernet ring g8032 status"; return 1; }; done; }
ping_() { ip netns exec "$1" ping -c 3 -i 0.2 -W 1 "$2"; }
all() { for a in 1 2 3 4 5; do ping_ h1 10.10.0.$a >/dev/null && ping_ h5 10.10.0.$a >/dev/null || { echo "h1 or h5 does not reach h$a"; for r in 1 2 3 5; do echo "r$r:"; sh_ r$r "show ethernet ring g8032 brief" | tail -n +8; ip netns exec r$r bridge fdb show br sw0 | grep "vlan 10" | grep -v permanent; done; return 1; }; done; }
single() { # a broadcast of h1 arrives once at every other host; the kernel asks again after a second
	for i in 2 3 4 5; do ip netns exec h$i timeout 3 tcpdump -lnni eth0 -tt arp and dst 10.10.0.99 >/tmp/bc$i 2>/dev/null & done
	sleep 1
	ip netns exec h1 timeout 0.7 ping -c1 10.10.0.99 >/dev/null 2>&1
	sleep 2.5
	for i in 2 3 4 5; do awk '/who-has 10.10.0.99/ { if (n++ && $1 - t < 0.5) bad = 1; t = $1 } END { exit bad || !n }' /tmp/bc$i || { echo "h$i: $(cat /tmp/bc$i)"; return 1; }; done
}
# lost packets, 1 ms apart, while something is done
during() { # NAME LIMIT CMD...
	name=$1 limit=$2; shift 2
	ip netns exec h2 ping -i 0.001 -c 4000 -W 1 10.10.0.4 >/tmp/loss 2>&1 &
	p=$!; sleep 1; "$@"; wait $p
	n=$(sed -n 's/^\([0-9]*\) packets transmitted, \([0-9]*\) .*/\1 \2/p' /tmp/loss | awk '{print $1 - $2}')
	[ -n "$n" ] || n=4000
	if [ "$n" -le "$limit" ]; then ok "$name: $n of 4000 frames lost, one per ms"; else bad "$name: $n of 4000 frames lost, one per ms"; tail -3 /tmp/loss; fi
}

echo "== start =="
wait_for 20 "every host reaches every other while the ring waits" all
check "one copy of a broadcast" single
wait_for 100 "the ring is idle" states major Idle 1 2 3 4
wait_for 30 "the sub-ring too" states sub Idle 2 3 5
check "the owner blocks the protection link" has r1 "show ethernet ring g8032 brief major" "^major 1 Owner Idle - R,B"
check "and its neighbor" has r2 "show ethernet ring g8032 brief major" "^major 1 Neighbor Idle R,B -"
check "traffic" all
check "one copy of a broadcast" single
ip netns exec r3 timeout 14 tshark -i p0 -f 'vlan 99 and ether proto 0x8902' -V >/tmp/raps.txt 2>/dev/null
check "tshark reads R-APS" sh -c "grep -Eqi 'R-APS|Automatic Protection Switching|G.8032' /tmp/raps.txt || { head -60 /tmp/raps.txt; false; }"
check "and finds nothing wrong" sh -c '! grep -i malformed /tmp/raps.txt'

echo "== a link fails =="
during "r3 - r4 fails" 300 ip -n r3 link set p1 down
check "protection" states major Protection 1 2 3 4
check "traffic" all
check "one copy of a broadcast" single
during "and is back" 300 ip -n r3 link set p1 up
check "one copy of a broadcast" single
wait_for 90 "the ring is idle again" states major Idle 1 2 3 4
check "traffic" all
during "the protection link itself fails" 50 ip -n r1 link set p1 down
ip -n r1 link set p1 up
wait_for 90 "the ring is idle again" states major Idle 1 2 3 4

echo "== the sub-ring =="
during "a link of the sub-ring fails" 300 ip -n r5 link set s1 down
check "traffic" all
ip -n r5 link set s1 up
wait_for 90 "the sub-ring is idle again" states sub Idle 2 3 5

echo "== operator =="
during "manual switch" 300 sh_ r3 "ethernet ring g8032 manual-switch major instance 1 port0"
check "every node knows" states major "Manual Switch" 1 2 3 4
check "one copy of a broadcast" single
sh_ r3 "ethernet ring g8032 clear major instance 1"
wait_for 15 "cleared" states major Idle 1 2 3 4

echo "== daemons that stop =="
stop r3 KILL
check "a node without its daemon forwards on" all
sleep 6
check "one copy of a broadcast" single
ip -n r4 link set p1 down
wait_for 5 "a link fails meanwhile" ping_ h1 10.10.0.4
ip -n r4 link set p1 up
start r3
wait_for 15 "it is back" all
check "one copy of a broadcast" single
stop r1
check "the owner stopped: traffic" all
check "one copy of a broadcast" single
start r1
wait_for 100 "idle" states major Idle 1 2 3 4
check "traffic" all

echo "== configuration =="
conf r4 "interface p0" "no switchport trunk allowed vlan" "switchport mode access"
wait_for 10 "a ring port that is no trunk: the ring does not run there" has r4 "show ethernet ring g8032 brief" "p0 is no trunk"
wait_for 10 "and passes nothing" sh -c '! ip netns exec r4 bridge vlan show dev p1 | grep -q 10'
check "the others go round it" sh -c '. /lab/lib.sh; ip netns exec h1 ping -c3 -i0.2 10.10.0.3'
conf r4 "interface p0" "switchport mode trunk" "switchport trunk allowed vlan 10,99"
wait_for 20 "right again" ping_ h1 10.10.0.4
check "one copy of a broadcast" single
ip -n r4 link set p0 down # so that there is no loop when the protection goes
conf r4 "no ethernet ring g8032 major"
wait_for 10 "without the ring its ports are ordinary ones" ping_ h1 10.10.0.4
check "no program is left" sh -c '! ip netns exec r4 tc filter show dev p1 ingress | grep erps'
touch /tmp/enough
sleep 0.5
check "never more than 400 frames in 200 ms at h4 ($(cat /tmp/most))" test "$(cat /tmp/most)" -lt 400
finish
