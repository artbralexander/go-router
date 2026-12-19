#!/bin/sh
# Wave B tunnels against a real kernel: Ethernet over GRE (IPv4 and IPv6) as a VLAN
# trunk and as a bridge group member, VXLAN with a static flood list and with a
# multicast group, GENEVE, GRE keepalives, a host name destination, shutdown and
# show commands. Two routers: "a" in the container's namespace, "b" in netns b; the
# hosts behind them in their own namespaces. Run in an isolated container:
#   docker run -i --rm --privileged --network none --entrypoint sh bgplab-gorouter -s < lab/tunnels2/l2.sh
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
B="ip netns exec b"
cliA() { bgprouter cli -c "$@"; }
cliB() { $B bgprouter cli -a /run/bgprouter-b/api.sock -c "$@"; }

echo "== setup"
ip netns add b
ip link add wan type veth peer name wan netns b
ip link add wan2 type veth peer name wan2 netns b
ip link set wan up; ip link set wan2 up
$B ip link set lo up; $B ip link set wan up; $B ip link set wan2 up
# a host pair per overlay: hNa behind a, hNb behind b
host() { # ns router-ns port addr [vlan-unaware]
	ip netns add "$1"
	if [ "$2" = a ]; then ip link add "$3" type veth peer name eth0 netns "$1"; ip link set "$3" up
	else ip link add "t$1" type veth peer name eth0 netns "$1"; ip link set "t$1" netns b; $B ip link set "t$1" name "$3"; $B ip link set "$3" up; fi
	ip -n "$1" link set lo up
	ip -n "$1" link set eth0 mtu 1400 up
	ip -n "$1" addr add "$4" dev eth0
}
host h10a a p10 10.10.0.1/24; host h10b b p10 10.10.0.2/24   # VLAN 10 over the gretap trunk
host h20a a p20 10.20.0.1/24; host h20b b p20 10.20.0.2/24   # VLAN 20 over the gretap trunk
host hxa a px 10.30.0.1/24;   host hxb b px 10.30.0.2/24     # bridge group 1: VXLAN, static peers
host hya a py 10.50.0.1/24;   host hyb b py 10.50.0.2/24     # bridge group 2: gretap over IPv6
host hza a pz 10.60.0.1/24;   host hzb b pz 10.60.0.2/24     # bridge group 3: VXLAN, multicast

conf() { # router peer-underlay peer-underlay2 me me6 peer6 ka-peer
	cat <<EOF
hostname site$1
router-id $4
ip routing
ipv6 unicast-routing
vlan 10
vlan 20
bridge 1 protocol ieee
bridge 2 protocol ieee
bridge 3 protocol ieee
!
interface wan
 ip address $4 255.255.255.0
 ipv6 address $5/64
!
interface wan2
 ip address $7 255.255.255.0
!
interface p10
 switchport mode access
 switchport access vlan 10
interface p20
 switchport mode access
 switchport access vlan 20
interface px
 bridge-group 1
interface py
 bridge-group 2
interface pz
 bridge-group 3
!
interface Tunnel1
 tunnel mode ethernet gre ipv4
 tunnel source wan
 tunnel destination $2
 tunnel key 11
 mtu 1450
 switchport mode trunk
 switchport trunk allowed vlan 10,20
!
interface Tunnel2
 tunnel mode ethernet gre ipv6
 tunnel source wan
 tunnel destination $6
 mtu 1400
 bridge-group 2
!
interface vxlan100
 vxlan vni 100
 vxlan source wan
 vxlan ingress-replication $2
 mtu 1450
 bridge-group 1
!
interface vxlan200
 vxlan vni 200
 vxlan source wan
 vxlan mcast-group 239.1.1.1
 mtu 1450
 bridge-group 3
!
interface geneve7
 geneve vni 7
 geneve destination $2
 ip address 10.70.0.$8 255.255.255.0
!
interface Tunnel3
 tunnel source wan
 tunnel destination $2
 keepalive 1 3
 ip address 10.80.0.$8 255.255.255.0
!
interface Tunnel4
 tunnel source wan2
 tunnel destination $3
 ip address 10.90.0.$8 255.255.255.0
EOF
}
conf a 192.0.2.2 peerb.lab 192.0.2.1 2001:db8:f::1 2001:db8:f::2 198.51.100.1 1 >/tmp/a.conf
conf b 192.0.2.1 198.51.100.1 192.0.2.2 2001:db8:f::2 2001:db8:f::1 198.51.100.2 2 >/tmp/b.conf
sed -i 's/^router-id .*/&\napi socket \/run\/bgprouter-b\/api.sock/' /tmp/b.conf
echo "198.51.100.2 peerb.lab" >>/etc/hosts
bgprouter -config /tmp/a.conf >/tmp/a.log 2>&1 &
pa=$!
$B bgprouter -config /tmp/b.conf >/tmp/b.log 2>&1 &
pb=$!

echo "== devices"
wait_for 30 "Tunnel1 is gretap with key 11" sh -c 'ip -d link show Tunnel1 | grep -q "gretap remote 192.0.2.2 local 192.0.2.1" && ip -d link show Tunnel1 | grep -q "key 0.0.0.11"'
check "Tunnel2 is ip6gretap" sh -c 'ip -d link show Tunnel2 | grep -q "ip6gretap remote 2001:db8:f::2 local 2001:db8:f::1"'
check "vxlan100 has its static flood entry" sh -c 'ip -d link show vxlan100 | grep -q "vxlan id 100 local 192.0.2.1" && bridge fdb show dev vxlan100 | grep -q "00:00:00:00:00:00 dst 192.0.2.2"'
check "vxlan200 joined its group on wan" sh -c 'ip -d link show vxlan200 | grep -q "group 239.1.1.1 " && ip -d link show vxlan200 | grep -q " dev wan "'
check "geneve7 points at b" sh -c 'ip -d link show geneve7 | grep -q "geneve id 7 remote 192.0.2.2"'
check "the overlays are bridge ports" sh -c 'ip -d link show Tunnel1 | grep -q "master sw0" && ip -d link show vxlan100 | grep -q "master bg1" && ip -d link show Tunnel2 | grep -q "master bg2" && ip -d link show vxlan200 | grep -q "master bg3"'
check "the trunk carries VLANs 10 and 20" sh -c 'bridge vlan show dev Tunnel1 | grep -q 10 && bridge vlan show dev Tunnel1 | grep -q 20'
check "every device carries the daemon's alias" sh -c '[ "$(ip -d link show | grep -c "alias bgprouter:gre")" = 7 ]'

echo "== traffic"
wait_for 30 "VLAN 10 across the gretap trunk" ip netns exec h10a ping -c1 -W1 10.10.0.2
wait_for 10 "VLAN 20 across the gretap trunk" ip netns exec h20a ping -c1 -W1 10.20.0.2
check "VLAN 10 does not reach VLAN 20" sh -c '! ip netns exec h10a ping -c1 -W1 10.20.0.2'
wait_for 20 "VXLAN with a static flood list" ip netns exec hxa ping -c1 -W1 10.30.0.2
wait_for 20 "gretap over IPv6 in a bridge group" ip netns exec hya ping -c1 -W1 10.50.0.2
wait_for 20 "VXLAN with a multicast group" ip netns exec hza ping -c1 -W1 10.60.0.2
wait_for 20 "GENEVE, routed" ping -c1 -W1 10.70.0.2
check "a learned remote MAC points at b" sh -c 'bridge fdb show dev vxlan100 | grep -v 00:00:00:00:00:00 | grep -q "dst 192.0.2.2"'
check "VXLAN frames on the wire use port 4789" sh -c '
	timeout 4 tcpdump -c1 -ni wan "udp port 4789" >/tmp/vx.out 2>&1 & sleep 1
	ip netns exec hxa ping -c2 -W1 10.30.0.2; wait; grep -q "VXLAN" /tmp/vx.out || grep -q "4789" /tmp/vx.out'

echo "== keepalive"
wait_for 10 "Tunnel3 line protocol up" sh -c 'bgprouter cli -c "show tunnel" | grep -q "keepalive 1 seconds, 3 retries: up"'
wait_for 10 "Tunnel3 passes traffic" ping -c1 -W1 10.80.0.2
$B ip link set Tunnel3 down
wait_for 10 "Tunnel3 goes down when b stops reflecting" sh -c 'ip link show Tunnel3 | grep -q "state DOWN" && ! ip route show 10.80.0.0/24 | grep -q Tunnel3'
check "show interfaces Tunnel3 reports the keepalive" sh -c 'bgprouter cli -c "show interfaces Tunnel3" | grep -q "Keepalive 1 seconds, 3 retries: down"'
$B ip link set Tunnel3 up
wait_for 15 "Tunnel3 comes back with the first reply" sh -c 'ip link show Tunnel3 | grep -q "UP" && ping -c1 -W1 10.80.0.2'
check "IPv4 address kept across keepalive down" sh -c 'ip addr show Tunnel3 | grep -q 10.80.0.1/24'

echo "== host name destination"
wait_for 10 "Tunnel4 resolved peerb.lab" sh -c 'ip -d link show Tunnel4 | grep -q "remote 198.51.100.2"'
wait_for 10 "Tunnel4 passes traffic" ping -c1 -W1 10.90.0.2
check "show tunnel shows the resolved address" sh -c 'bgprouter cli -c "show tunnel" | grep -q "peerb.lab=198.51.100.2"'

echo "== shutdown"
cliA "configure terminal" -c "interface geneve7" -c "shutdown" -c "end" >/dev/null
wait_for 10 "shutdown takes geneve7 down" sh -c 'ip link show geneve7 | grep -q "state DOWN" && ! ping -c1 -W1 10.70.0.2'
cliA "configure terminal" -c "interface geneve7" -c "no shutdown" -c "end" >/dev/null
wait_for 10 "no shutdown brings it back" ping -c1 -W1 10.70.0.2
cliA "configure terminal" -c "interface Tunnel1" -c "shutdown" -c "end" >/dev/null
wait_for 10 "shutdown on the gretap trunk cuts VLAN 10" sh -c '! ip netns exec h10a ping -c1 -W1 10.10.0.2'
cliA "configure terminal" -c "interface Tunnel1" -c "no shutdown" -c "end" >/dev/null
wait_for 20 "and no shutdown restores it" ip netns exec h10a ping -c1 -W1 10.10.0.2

echo "== live changes"
cliA "configure terminal" -c "interface vxlan100" -c "vxlan ingress-replication 192.0.2.99" -c "end" >/dev/null
wait_for 20 "a new flood peer is added" sh -c 'bridge fdb show dev vxlan100 | grep -q "dst 192.0.2.99"'
wait_for 20 "vxlan100 is a bridge port again after the rebuild" sh -c 'ip -d link show vxlan100 | grep -q "master bg1" && ip netns exec hxa ping -c1 -W1 10.30.0.2'
check "the other tunnels were left alone" ip netns exec h10a ping -c1 -W1 10.10.0.2
cliA "configure terminal" -c "no interface vxlan200" -c "end" >/dev/null
wait_for 10 "removing an interface deletes its device" sh -c '! ip link show vxlan200'

echo "== show"
check "show tunnel lists the overlays" sh -c 'out=$(bgprouter cli -c "show tunnel"); echo "$out";
	echo "$out" | grep -q "^vxlan100 .*vxlan" && echo "$out" | grep -q "^geneve7 .*geneve" && echo "$out" | grep -q "^Tunnel1 .*ethernet gre ipv4" && echo "$out" | grep -q "vni 100, udp port 4789"'
check "show interfaces Tunnel1 has tunnel lines and counters" sh -c 'bgprouter cli -c "show interfaces Tunnel1" | grep -q "Tunnel protocol/transport ETHERNET GRE IPV4" && bgprouter cli -c "show interfaces Tunnel1" | grep -Eq "[1-9][0-9]* packets input"'
check "show running-config round-trips" sh -c 'bgprouter cli -c "show running-config" | grep -q "vxlan ingress-replication 192.0.2.99"'

echo "== cleanup"
kill -TERM "$pa"; wait "$pa"
check "every tunnel removed at shutdown" sh -c '! ip -d link show | grep -q "alias bgprouter:gre"'
kill -TERM "$pb"; wait "$pb"
grep -E 'WARN|ERROR' /tmp/a.log /tmp/b.log | head -20
echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]
