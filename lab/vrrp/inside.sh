#!/bin/sh
# VRRP between two routers with a host on their LAN: election, master loss,
# preemption with delay, a tracked uplink failure, a live priority change, a sync
# group following a fault, the virtual MAC mode, IPv4 and IPv6, and an interface
# VRF (VRF=blue). Runs in a privileged lab container (see verify.sh).
#
#   h (192.0.2.10, 2001:db8:1::10) --lanbr-- r1 (192.0.2.1) --ul-- inet (198.51.100.1, 2001:db8:99::1)
#                                       \--- r2 (192.0.2.2) --ul--/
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
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/dev/null 2>&1; then ok "$name"; return 0; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"
}
ns() { n=$1; shift; ip netns exec "$n" "$@"; }
hold() { [ "${HOLD:-}" = "$1" ] && sleep 100000; } # HOLD=election|end keeps the lab there
rcli() { n=$1; shift; ns "$n" bgprouter cli -a "/run/$n.sock" -c "$1"; }
rconf() { n=$1; shift; { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | ns "$n" bgprouter cli -a "/run/$n.sock"; }
state() { rcli "$1" "show vrrp brief" | awk -v f="$2" -v g="$3" '$2 == g && $3 == f {print $8}'; }
is() { [ "$(state "$1" "$2" "$3")" = "$4" ]; }

mkdir -p /run/bgprouter
ip link add lanbr type bridge
ip link set lanbr up
for n in h r1 r2 inet; do
	ip netns add $n
	ip -n $n link set lo up
done
ns inet sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.ignore_routes_with_linkdown=1 net.ipv6.conf.all.ignore_routes_with_linkdown=1
for n in h r1 r2; do
	ip link add p-$n type veth peer name eth0 netns $n
	ip link set p-$n master lanbr up
	ip -n $n link set eth0 up
done
ip -n h addr add 192.0.2.10/24 dev eth0
ip -n h addr add 2001:db8:1::10/64 dev eth0 nodad
ip -n h route add default via 192.0.2.254
ip -n h -6 route add default via 2001:db8:1::fe
for i in 1 2; do
	ip link add ul netns r$i type veth peer name up$i netns inet
	ip -n r$i link set ul up
	ip -n inet link set up$i up
	ip -n inet addr add 10.0.$i.2/30 dev up$i
	ip -n inet addr add 2001:db8:9$i::2/64 dev up$i nodad
	ns r$i sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
done
ip -n inet addr add 198.51.100.1/32 dev lo
ip -n inet addr add 2001:db8:99::1/128 dev lo
# The way back of the packets. "inet" stands for the routers upstream, which send nothing to a
# router that left or whose link is down. The kernel would: it chooses the way by a hash with a
# random seed per boot, and a router that has stopped keeps its addresses.
way_back() { # both|r2
	v4="nexthop via 10.0.1.1 nexthop via 10.0.2.1" v6="nexthop via 2001:db8:91::1 nexthop via 2001:db8:92::1"
	[ "$1" = both ] || v4="via 10.0.2.1" v6="via 2001:db8:92::1"
	for net in 192.0.2.0/24; do ip -n inet route replace $net $v4; done
	ip -n inet -6 route del 2001:db8:1::/64 2>/dev/null
	ip -n inet -6 route add 2001:db8:1::/64 $v6
}
ns inet sh -c 'for d in all up1 up2; do for v in 4 6; do echo 1 >/proc/sys/net/ipv$v/conf/$d/ignore_routes_with_linkdown; done; done'
way_back both

vrfdef= member=
if [ -n "$vrf" ]; then
	vrfdef="vrf definition $vrf
 table 1001
!"
	member=" vrf forwarding $vrf"
fi
for i in 1 2; do
	prio=$((200 - i * 50)) # r1 150, r2 100
	cat >/tmp/r$i.conf <<EOF
router-id 192.0.2.$i
api socket /run/r$i.sock
ip routing
ipv6 unicast-routing
$vrfdef
track 1 interface ul line-protocol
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
 vrrp 1 address-family ipv4
  address 192.0.2.254 primary
  priority $prio
  preempt delay minimum 3
  track 1 decrement 60
  timers advertise 500
  sync-group LAN
 vrrp 1 address-family ipv6
  address 2001:db8:1::fe/64
  priority $prio
  timers advertise 500
  sync-group LAN
 vrrp 2 address-family ipv4
  address 192.0.2.253
  priority $prio
  virtual-mac
!
ip route 0.0.0.0 0.0.0.0 10.0.$i.2
ipv6 route ::/0 2001:db8:9$i::2
EOF
	if [ -n "$vrf" ]; then
		sed -i "s/^ip route 0.0.0.0 0.0.0.0/ip route vrf $vrf 0.0.0.0 0.0.0.0/; s/^ipv6 route ::\/0/ipv6 route vrf $vrf ::\/0/" /tmp/r$i.conf
	fi
done
# ip netns exec runs the daemon in its own process, so that $! is the daemon (a shell
# function in the background would be a subshell, and the signal would miss it)
start() { ip netns exec $1 bgprouter -config /tmp/$1.conf >>/tmp/$1.log 2>&1 & eval "pid_$1=\$!"; }
mac() { ip -n $1 link show eth0 | awk '/link\/ether/ {print $2}'; }
neigh_is() { ip -n h neigh show "$1" | grep -q "lladdr $2"; }
host_ok() { ns h ping -c 1 -W 1 "$1" >/dev/null 2>&1; }

echo "== election (${vrf:-default}) =="
start r1
start r2
wait_for 20 "r1 master ipv4" is r1 IPv4 1 MASTER
wait_for 10 "r1 master ipv6" is r1 IPv6 1 MASTER
wait_for 10 "r2 backup ipv4" is r2 IPv4 1 BACKUP
check "r2 backup ipv6" is r2 IPv6 1 BACKUP
check "virtual address on r1 only" sh -c 'ip -n r1 addr show eth0 | grep -q "192.0.2.254/32" && ! ip -n r2 addr show eth0 | grep -q "192.0.2.254/32"'
check "IPv6 virtual address on r1 only" sh -c 'ip -n r1 addr show eth0 | grep -q "2001:db8:1::fe/128" && ! ip -n r2 addr show eth0 | grep -q "2001:db8:1::fe/128"'
if [ -n "$vrf" ]; then
	check "virtual address in the VRF's table" sh -c "ip -n r1 route show table local | grep -q 'local 192.0.2.254' || ip -n r1 route show table 1001 | grep -q 'local 192.0.2.254'"
fi
wait_for 10 "host reaches the internet through the virtual gateway" host_ok 198.51.100.1
check "host's ARP entry for the gateway is r1's MAC" neigh_is 192.0.2.254 "$(mac r1)"
wait_for 10 "IPv6 through the virtual gateway" host_ok 2001:db8:99::1
wait_for 10 "virtual-mac group answers with 00:00:5e:00:01:02" sh -c 'ip netns exec h ping -c 1 -W 1 192.0.2.253 && ip -n h neigh show 192.0.2.253 | grep -q "00:00:5e:00:01:02"'
check "show vrrp detail" sh -c "ip netns exec r1 bgprouter cli -a /run/r1.sock -c 'show vrrp' | grep -q 'Master Router is 192.0.2.1 (local)'"

hold election
# event manager (docs/system.md#event-manager): a transition script when r2 becomes master
rm -f /tmp/eem.out
printf '#!/bin/sh\necho "$EEM_APPLET $EEM_EVENT_TYPE $EEM_TRACK_STATE" >>/tmp/eem.out\n' >/tmp/eem.sh
chmod +x /tmp/eem.sh
rconf r2 "event manager applet TAKEOVER" ' event syslog pattern "VRRP state.* interface=eth0 group=1 family=ipv4 .*state=Master"' \
	" action 1.0 script /tmp/eem.sh" ' action 2.0 cli command "show vrrp brief"' >/dev/null
check "event manager: the applet is registered" sh -c "ip netns exec r2 bgprouter cli -a /run/r2.sock -c 'show event manager policy registered' | grep -q 'TAKEOVER .*syslog pattern'"
echo "== master loss =="
way_back r2
kill -TERM $pid_r1
wait $pid_r1 2>/dev/null
wait_for 5 "r2 takes over ipv4" is r2 IPv4 1 MASTER
check "r2 takes over ipv6" is r2 IPv6 1 MASTER
check "r1 removed its virtual address when it stopped" sh -c '! ip -n r1 addr show eth0 | grep -q "192.0.2.254/32"'
wait_for 5 "host still reaches the internet" host_ok 198.51.100.1
check "gratuitous ARP moved the host to r2" neigh_is 192.0.2.254 "$(mac r2)"
wait_for 5 "IPv6 still works (unsolicited NA)" host_ok 2001:db8:99::1
wait_for 5 "event manager: r2's transition script ran on becoming master" grep -q "^TAKEOVER syslog" /tmp/eem.out
wait_for 5 "event manager: the run is in the history, ok" sh -c "ip netns exec r2 bgprouter cli -a /run/r2.sock -c 'show event manager history events' | grep -q 'TAKEOVER .* ok'"
check "event manager: the transition script ran once" [ "$(grep -c '^TAKEOVER' /tmp/eem.out)" = 1 ]

echo "== preemption with delay =="
start r1
sleep 2
check "r1 waits for its preempt delay" is r2 IPv4 1 MASTER
way_back both
wait_for 10 "r1 preempts after the delay" is r1 IPv4 1 MASTER
wait_for 5 "r2 back to backup" is r2 IPv4 1 BACKUP
wait_for 5 "host back on r1" sh -c "ip netns exec h ping -c1 -W1 198.51.100.1 && ip -n h neigh show 192.0.2.254 | grep -q $(mac r1)"

echo "== tracked uplink failure =="
rconf r1 "event manager applet UPLINK" " event track 1 state down" " action 1 script /tmp/eem.sh" >/dev/null
ip -n r1 link set ul down
wait_for 10 "event manager: track 1 down ran r1's script" grep -q "^UPLINK track down" /tmp/eem.out
wait_for 10 "r1's priority drops to 90 and r2 takes over" is r2 IPv4 1 MASTER
check "show vrrp shows the decrement" sh -c "ip netns exec r1 bgprouter cli -a /run/r1.sock -c 'show vrrp' | grep -q 'Priority is 90 (configured 150)'"
check "sync group: IPv6 follows the lower priority" sh -c "ip netns exec r2 bgprouter cli -a /run/r2.sock -c 'show vrrp brief' | awk '\$3==\"IPv6\" && \$2==1' | grep -q MASTER"
wait_for 5 "host reaches the internet through r2" host_ok 198.51.100.1
ip -n r1 link set ul up
wait_for 15 "uplink back: r1 preempts again" is r1 IPv4 1 MASTER

echo "== live priority change =="
# both members of the sync group: a group runs with the lowest priority of its sync group
rconf r2 "interface eth0" " vrrp 1 address-family ipv4" "  priority 200" " exit" " vrrp 1 address-family ipv6" "  priority 200" " exit"
wait_for 10 "r2 preempts with priority 200" is r2 IPv4 1 MASTER
wait_for 5 "r2's IPv6 group follows" is r2 IPv6 1 MASTER
check "r2 did not restart its group (no fault in between)" sh -c "! grep -q 'state=Fault' /tmp/r2.log"
rconf r2 "interface eth0" " vrrp 1 address-family ipv4" "  priority 100" " exit" " vrrp 1 address-family ipv6" "  priority 100" " exit"
wait_for 15 "r1 master again" is r1 IPv4 1 MASTER

echo "== sync group follows a fault =="
ip -n r1 -6 addr flush dev eth0 scope link
wait_for 10 "r1 ipv6 group in fault" is r1 IPv6 1 FAULT
wait_for 10 "its sync group partner hands over too" is r2 IPv4 1 MASTER
check "show vrrp names the sync group" sh -c "ip netns exec r1 bgprouter cli -a /run/r1.sock -c 'show vrrp' | grep -q 'Sync group LAN'"
ip -n r1 link set eth0 down
ip -n r1 link set eth0 up
wait_for 20 "fault cleared: r1 master again" is r1 IPv4 1 MASTER

echo "== removal =="
rconf r1 "interface eth0" " no vrrp 2 address-family ipv4"
sleep 2
wait_for 5 "removed group's macvlan is gone" sh -c '! ip -n r1 -d link show type macvlan | grep -q bgprouter:vrrp'
kill -TERM $pid_r1 $pid_r2 2>/dev/null
wait 2>/dev/null
check "no virtual address left behind" sh -c '! ip -n r1 addr | grep -q "192.0.2.254" && ! ip -n r2 addr | grep -q "192.0.2.254"'
check "no macvlan left behind" sh -c '! ip -n r1 -d link show type macvlan | grep -q vrrp && ! ip -n r2 -d link show type macvlan | grep -q vrrp'
check "state changes logged" grep -q "VRRP state.*state=Master" /tmp/r1.log
hold end
echo
echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ]
