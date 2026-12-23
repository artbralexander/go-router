#!/bin/sh
# HA lab: two stateful firewall/NAT routers in a VRRP pair with conntrack
# synchronisation, a client behind them and a server outside. Long-lived TCP and
# UDP flows (flow.go, a counter every 100 ms, echoed) run through NAT while the
# master changes: (a) planned (the backup's priority is raised), (b) unexpected
# (the master's process is killed with SIGKILL and its links go down), then the
# dead router comes back and receives the table. VRF=red puts the LAN side in a
# VRF (VRF-aware NAT: conntrack zone 1001). Runs in a privileged lab container
# with /lab holding flow (see verify.sh).
#
#   h 10.1.0.10 --lan-- r1 10.1.0.1 / r2 10.1.0.2 (VIP 10.1.0.254) --wan-- srv 203.0.113.100
#                       r1 203.0.113.2 / r2 203.0.113.3 (VIP 203.0.113.1, the NAT address)
#                       r1 sync 10.255.0.1 <-> r2 sync 10.255.0.2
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
}
ns() { n=$1; shift; ip netns exec "$n" "$@"; }
hold() { [ "${HOLD:-}" = "$1" ] && sleep 100000; }
rcli() { n=$1; shift; ns "$n" bgprouter cli -a "/run/$n.sock" -c "$1"; }
rconf() { n=$1; shift; { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | ns "$n" bgprouter cli -a "/run/$n.sock"; }
# FHRP=hsrp: the same routers with HSRP groups in place of VRRP's. HSRP has no sync
# groups: the group on the LAN is named LAN, which is what the synchronisation refers to
fhrp=${FHRP:-vrrp}
to_fhrp() { # FILE...
	[ "$fhrp" = hsrp ] || return 0
	for f in "$@"; do
		awk '$1 == "vrrp" && $2 == "delay" { print " standby delay minimum 0 reload " $4; next }
			$1 == "vrrp" { g = $2; print " standby version 2"; print " standby " g " preempt"; next }
			g && $1 == "address" { print " standby " g " ip " $2; next }
			g && $1 == "priority" { print " standby " g " priority " $2; next }
			g && $1 == "timers" { print " standby " g " timers msec 300 msec 1000"; next }
			g && $1 == "sync-group" { if (g == 1) print " standby " g " name " $2; next }
			g && $1 == "!" { g = 0 }
			{ print }' "$f" >"$f.new" && mv "$f.new" "$f"
	done
}
prio() { # ROUTER PRIORITY, both groups
	if [ "$fhrp" = hsrp ]; then
		rconf $1 "interface eth0" " standby 1 priority $2" "interface wan" " standby 2 priority $2" >/dev/null
	else
		rconf $1 "interface eth0" " vrrp 1 address-family ipv4" "  priority $2" " exit" "interface wan" " vrrp 2 address-family ipv4" "  priority $2" " exit" >/dev/null
	fi
}
state() { # MASTER and BACKUP, for HSRP's Active and Standby too
	if [ "$fhrp" = hsrp ]; then
		rcli "$1" "show standby brief" | awk -v g="$2" '$2 == g {print $5 == "Active" ? "MASTER" : $5 == "Standby" ? "BACKUP" : $5}'
	else
		rcli "$1" "show vrrp brief" | awk -v g="$2" '$2 == g && $3 == "IPv4" {print $8}'
	fi
}
is() { [ "$(state "$1" "$2")" = "$3" ]; }
FLOW=/lab/flow

mkdir -p /run/bgprouter
for b in lanbr wanbr; do ip link add $b type bridge; ip link set $b up; done
for n in h srv r1 r2; do
	ip netns add $n
	ip -n $n link set lo up
done
for n in h r1 r2; do
	ip link add l-$n type veth peer name eth0 netns $n
	ip link set l-$n master lanbr up
	ip -n $n link set eth0 up
done
for n in srv r1 r2; do
	ip link add w-$n type veth peer name wan netns $n
	ip link set w-$n master wanbr up
	ip -n $n link set wan up
done
ip link add sync netns r1 type veth peer name sync netns r2
ip -n r1 link set sync up
ip -n r2 link set sync up
ip -n h addr add 10.1.0.10/24 dev eth0
ip -n h route add default via 10.1.0.254
ip -n srv addr add 203.0.113.100/24 dev wan
# the server could reach the client's subnet through the outside address: the zone
# firewall must stop such connections
ip -n srv route add 10.1.0.0/24 via 203.0.113.1
for i in 1 2; do ns r$i sysctl -qw net.ipv4.ip_forward=1; done

vrfdef= member= natvrf= group=" sync-group LAN"
if [ -n "$vrf" ]; then
	vrfdef="vrf definition $vrf
 table 1001
!"
	member=" vrf forwarding $vrf"
	natvrf=" vrf $vrf"
	group= # sync group members must share a VRF: the sync follows any group
fi
for i in 1 2; do
	prio=$((200 - i * 50)) # r1 150, r2 100
	other=$((3 - i))
	cat >/tmp/r$i.conf <<EOF
router-id 10.1.0.$i
api socket /run/r$i.sock
ip routing
$vrfdef
zone security INSIDE
zone security OUTSIDE
class-map type inspect match-any ANY
 match protocol tcp
 match protocol udp
 match protocol icmp
policy-map type inspect ALLOW
 class type inspect ANY
  inspect
zone-pair security IN-OUT source INSIDE destination OUTSIDE
 service-policy type inspect ALLOW
!
interface eth0
$member
 ip address 10.1.0.$i 255.255.255.0
 vrrp delay reload 4
 ip nat inside
 zone-member security INSIDE
 vrrp 1 address-family ipv4
  address 10.1.0.254 primary
  priority $prio
  timers advertise 300
 $group
!
interface wan
 ip address 203.0.113.$((i + 1)) 255.255.255.0
 ip nat outside
 zone-member security OUTSIDE
 vrrp 2 address-family ipv4
  address 203.0.113.1 primary
  priority $prio
  timers advertise 300
 $group
!
interface sync
 ip address 10.255.0.$i 255.255.255.252
!
access-list 1 permit 10.1.0.0 0.0.0.255
ip nat pool PUB 203.0.113.1 203.0.113.1 netmask 255.255.255.0
ip nat inside source list 1 pool PUB$natvrf overload
redundancy
 conntrack sync interface sync peer 10.255.0.$other
 conntrack sync key lab-sync-secret-1
EOF
	[ -z "$vrf" ] && echo " conntrack sync group LAN" >>/tmp/r$i.conf
	[ -n "$vrf" ] && echo "ip route vrf $vrf 0.0.0.0 0.0.0.0 wan 203.0.113.100 nexthop-vrf default" >>/tmp/r$i.conf
done
to_fhrp /tmp/r1.conf /tmp/r2.conf
start() { ip netns exec $1 bgprouter -config /tmp/$1.conf >>/tmp/$1.log 2>&1 & eval "pid_$1=\$!"; }
st() { cat "/tmp/$1" 2>/dev/null; }
alive() { st "$1" | grep -q '"tcp_alive":true'; }
field() { st "$1" | sed -n "s/.*\"$2\":\([0-9]*\).*/\1/p"; }
grows() { # the flow's TCP and UDP echoes keep coming
	a=$(field "$1" tcp_echoes) b=$(field "$1" udp_echoes)
	sleep 1
	[ "$(field "$1" tcp_echoes)" -gt "$a" ] && [ "$(field "$1" udp_echoes)" -gt "$b" ]
}
peers() { st srv | sed -n "s/.*\"$1_peers\":\[\([^]]*\)\].*/\1/p" | tr -d '"'; }
sync_cache() { rcli "$1" "show conntrack sync" | sed -n 's/.*cache \([0-9]*\) connections.*/\1/p'; }
synced_has() { rcli "$1" "show conntrack sync cache" | grep -q -- "$2"; }
ct_has() { rcli "$1" "show conntrack" | grep -q -- "$2"; }
not() { ! "$@"; }
vip_peer() { peers tcp | grep -q '203.0.113.1:'; }
probe_blocked() { ! ns srv $FLOW probe -tcp 10.1.0.10:7000; }
same() { [ "$(peers "$1")" = "$2" ]; }
cache_has_flow1() { synced_has "$1" '10.1.0.10:.* -> 203.0.113.100:5000' && synced_has "$1" '-> 203.0.113.100:6000'; }
cache_zone() { rcli "$1" 'show conntrack sync cache' | grep '203.0.113.100:5000' | grep -q '1001 (red)'; }
committed() { rcli "$1" 'show conntrack sync' | grep -q "Last commit.* [1-9][0-9]* created"; }
commit_any() { rcli "$1" 'show conntrack sync' | grep -q 'Last commit'; }
kernel_binding() { rcli "$1" 'show conntrack' | grep '203.0.113.100:5000' | grep -q -- "$2"; }
two_flows() { [ "$(rcli "$1" 'show conntrack sync cache' | grep -c '203.0.113.100:5000')" -ge 2 ]; }
peer_is() { rcli "$1" 'show conntrack sync' | grep -q "Peer $2"; }
full_table() { [ "$(sync_cache "$1")" -ge 4 ] && rcli "$1" 'show conntrack sync' | grep -q 'Synchronised: yes'; }
restarts() { rcli "$1" 'show conntrack sync statistics' | grep -Eq 'Peer restarts +[1-9]'; }
authok() { rcli "$1" 'show conntrack sync statistics' | grep -Eq 'Authentication failures +0'; }
split() { rcli "$1" 'show conntrack sync' | grep -q 'SPLIT BRAIN'; }
vrrp_split() { rcli "$1" 'show vrrp' | grep -q 'SPLIT BRAIN'; }
history() { rcli "$1" 'show redundancy' | grep -Eq 'Backup -> Master|(Standby|Speak|Listen) -> Active'; }
vrf_ct() { rcli "$1" "show conntrack vrf $vrf" | grep -q '203.0.113.100:5000'; }
no_panic() { ! grep -q 'panic' /tmp/r1.log /tmp/r2.log; }

echo "== start (${vrf:-default}) =="
start r1
start r2
wait_for 20 "r1 master LAN" is r1 1 MASTER
wait_for 10 "r1 master WAN" is r1 2 MASTER
wait_for 10 "r2 backup" is r2 1 BACKUP
wait_for 15 "sync peers up" peer_is r2 up
check "sync messages are authenticated (no failures)" authok r2
ns srv $FLOW server -tcp :5000 -udp :6000 -status /tmp/srv >/tmp/srv.out 2>&1 &
ns h $FLOW listen -tcp :7000 >/dev/null 2>&1 &
sleep 0.5
ns h $FLOW client -tcp 203.0.113.100:5000 -udp 203.0.113.100:6000 -status /tmp/c1 >/tmp/c1.out 2>&1 &
wait_for 10 "flow 1 runs through NAT" grows c1
check "server sees flow 1 from the virtual address" vip_peer
tcp1=$(peers tcp) udp1=$(peers udp)
echo "    flow 1: tcp $tcp1, udp $udp1"
check "unsolicited connection from outside is dropped (zones)" probe_blocked
wait_for 10 "r2's cache holds flow 1 (TCP and UDP)" cache_has_flow1 r2
check "r2's kernel does not have flow 1 yet" not ct_has r2 '203.0.113.100:5000'
if [ -n "$vrf" ]; then
	check "cache keeps the VRF's conntrack zone" cache_zone r2
fi
hold start

echo "== (a) planned failover: r2's priority raised =="
prio r2 200
wait_for 10 "r2 master LAN" is r2 1 MASTER
wait_for 10 "r2 master WAN" is r2 2 MASTER
check "r2 committed the cache" committed r2
check "r2's kernel has flow 1, with the same NAT binding" kernel_binding r2 "203.0.113.1:${tcp1##*:}"
wait_for 10 "flow 1 TCP and UDP continue through r2" grows c1
check "flow 1 TCP was not reset" alive c1
check "server sees the same TCP peer (address and port)" same tcp "$tcp1"
check "server sees the same UDP peer (address and port)" same udp "$udp1"
echo "    flow 1 longest echo gap so far: tcp $(field c1 tcp_max_gap_ms) ms, udp $(field c1 udp_max_gap_ms) ms"
check "unsolicited connection still dropped on the new master" probe_blocked
if [ -n "$vrf" ]; then
	check "committed entry has the VRF's zone" vrf_ct r2
fi
# a flow that starts on r2: r1 learns it from r2
ns h $FLOW client -tcp 203.0.113.100:5000 -udp 203.0.113.100:6000 -status /tmp/c2 >/tmp/c2.out 2>&1 &
wait_for 10 "flow 2 runs through r2" grows c2
wait_for 10 "r1's cache holds flow 2" two_flows r1
tcp2=$(peers tcp) udp2=$(peers udp)
hold planned

echo "== (b) unexpected failover: r2 killed (SIGKILL) and its links down =="
kill -KILL $pid_r2
for l in eth0 wan sync; do ip -n r2 link set $l down; done
wait_for 10 "r1 master LAN" is r1 1 MASTER
wait_for 10 "r1 master WAN" is r1 2 MASTER
check "r1 committed the cache" commit_any r1
wait_for 10 "flow 1 continues through r1" grows c1
wait_for 10 "flow 2 (started on r2) continues through r1" grows c2
check "flow 1 TCP was not reset" alive c1
check "flow 2 TCP was not reset" alive c2
check "server sees the same TCP peers" same tcp "$tcp2"
check "server sees the same UDP peers" same udp "$udp2"
echo "    longest echo gaps: flow 1 tcp $(field c1 tcp_max_gap_ms) ms udp $(field c1 udp_max_gap_ms) ms, flow 2 tcp $(field c2 tcp_max_gap_ms) ms udp $(field c2 udp_max_gap_ms) ms"
wait_for 5 "r1 notices the peer down" peer_is r1 down
check "unsolicited connection still dropped" probe_blocked
check "show redundancy lists the transitions" history r1
hold unexpected

echo "== r2 comes back =="
for l in eth0 wan sync; do ip -n r2 link set $l up; done
start r2
if [ "$fhrp" = hsrp ]; then
	wait_for 3 "r2's LAN group held back by standby delay reload" sh -c "ip netns exec r2 bgprouter cli -a /run/r2.sock -c 'show standby' | grep -q 'State is Init (standby delay'"
else
	wait_for 3 "r2's LAN group held back by vrrp delay reload" sh -c "ip netns exec r2 bgprouter cli -a /run/r2.sock -c 'show vrrp' | grep -q 'INIT (vrrp delay reload'"
fi
wait_for 20 "r2 backup (priority 100 from its saved configuration)" is r2 1 BACKUP
wait_for 15 "r2 received the whole table" full_table r2
check "r1 counted the peer's restart" restarts r1
check "flows still run" grows c1

echo "== split brain: r2 stops hearing r1's VRRP advertisements =="
# drop VRRP (protocol 112), or HSRP (UDP port 1985), from the bridges to r2: a one-way
# failure, the links stay up
match="match ip protocol 112 0xff"
[ "$fhrp" = hsrp ] && match="match ip protocol 17 0xff match ip dport 1985 0xffff"
vrrp_cut() {
	for d in l-r2 w-r2; do
		tc qdisc $1 dev $d clsact
		[ "$1" = add ] || continue
		tc filter add dev $d egress protocol ip u32 $match action drop
	done
}
vrrp_cut add
wait_for 10 "r2 master LAN as well" is r2 1 MASTER
wait_for 10 "the sync link reports the split brain" split r1
if [ "$fhrp" = vrrp ]; then
check "show vrrp flags it (sync peer)" vrrp_split r1
wait_for 5 "r1's VRRP sees r2's advertisements while master" sh -c "ip netns exec r1 bgprouter cli -a /run/r1.sock -c 'show vrrp' | grep -q 'another master keeps advertising'"
fi
check "split brain logged" grep -q 'split brain' /tmp/r1.log
vrrp_cut del
wait_for 10 "split brain over" not split r1

kill $pid_r1 $pid_r2 2>/dev/null
wait $pid_r1 $pid_r2 2>/dev/null
check "no Go panic" no_panic
grep -h 'conntrack sync' /tmp/r1.log /tmp/r2.log | grep -v 'level=INFO.*peer up' | head -20 | sed 's/^/    log: /'
hold end
echo
echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ]
