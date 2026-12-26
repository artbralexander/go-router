#!/bin/sh
# DMVPN against a real kernel: a hub and two spokes, each a bgprouter in its own network
# namespace, on one NBMA segment (bridge "nbma"). Multipoint GRE with NHRP registration
# (phase 1), resolution of a spoke's tunnel address (phase 2), redirect and shortcut
# (phase 3), BGP over the tunnel, NHRP authentication and show commands. Run in an
# isolated container:
#   docker run -i --rm --privileged --network none --entrypoint sh bgplab-gorouter -s < lab/tunnels2/dmvpn.sh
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
H="ip netns exec hub"; S1="ip netns exec s1"; S2="ip netns exec s2"
printf '#!/bin/sh\nns=$1; shift\nexec ip netns exec "$ns" bgprouter cli -a "/run/bgprouter-$ns/api.sock" "$@"\n' >/usr/local/bin/cli
chmod +x /usr/local/bin/cli

echo "== setup"
ip link add nbma type bridge
ip link set nbma up
n=1
for ns in hub s1 s2; do
	ip netns add $ns
	ip link add "u$ns" type veth peer name wan netns $ns
	ip link set "u$ns" master nbma up
	ip -n $ns link set lo up
	ip -n $ns link set wan up
	n=$((n + 1))
done

spoke() { # ns nbma tunnel-addr lan
	cat <<EOF
hostname $1
router-id $3
api socket /run/bgprouter-$1/api.sock
ip routing
!
interface wan
 ip address $2 255.255.255.0
!
interface Loopback1
 ip address $4 255.255.255.0
!
interface Tunnel0
 tunnel mode gre multipoint
 tunnel source wan
 tunnel key 42
 ip address $3 255.255.255.0
 ip nhrp network-id 1
 ip nhrp authentication dmvpn
 ip nhrp holdtime 300
 ip nhrp nhs 10.255.0.1 nbma 192.0.2.1
 ip nhrp shortcut
!
router bgp 65000
 neighbor 10.255.0.1 remote-as 65000
 address-family ipv4 unicast
  network ${4%.*}.0/24
EOF
}
cat >/tmp/hub.conf <<'EOF'
hostname hub
router-id 10.255.0.1
api socket /run/bgprouter-hub/api.sock
ip routing
!
interface wan
 ip address 192.0.2.1 255.255.255.0
!
interface Tunnel0
 tunnel mode gre multipoint
 tunnel source wan
 tunnel key 42
 ip address 10.255.0.1 255.255.255.0
 ip nhrp network-id 1
 ip nhrp authentication dmvpn
 ip nhrp holdtime 300
 ip nhrp redirect
!
ip route 10.0.0.0 255.0.0.0 Null0
!
router bgp 65000
 neighbor 10.255.0.2 remote-as 65000
 neighbor 10.255.0.3 remote-as 65000
 address-family ipv4 unicast
  network 10.0.0.0/8
EOF
spoke s1 192.0.2.2 10.255.0.2 10.1.0.1 >/tmp/s1.conf
spoke s2 192.0.2.3 10.255.0.3 10.2.0.1 >/tmp/s2.conf
for ns in hub s1 s2; do
	ip netns exec $ns bgprouter -config /tmp/$ns.conf >/tmp/$ns.log 2>&1 &
done

echo "== phase 1: registration"
wait_for 30 "hub learns both spokes" sh -c "$H ip neigh show dev Tunnel0 | grep -q '10.255.0.2 lladdr 192.0.2.2' && $H ip neigh show dev Tunnel0 | grep -q '10.255.0.3 lladdr 192.0.2.3'"
check "spoke maps the hub" sh -c "$S1 ip neigh show dev Tunnel0 | grep -q '10.255.0.1 lladdr 192.0.2.1 PERMANENT'"
check "show dmvpn on a spoke: hub up, static" sh -c 'cli s1 -c "show dmvpn" | grep -Eq "192.0.2.1 +10.255.0.1 +UP .* S"'
check "show dmvpn on the hub: two dynamic peers" sh -c 'cli hub -c "show dmvpn" | grep -q "Type:Hub, NHRP Peers:2"'
check "spoke reaches the hub through the tunnel" $S1 ping -c1 -W1 10.255.0.1
check "NHRP is GRE protocol 0x2001 with the key" sh -c "
	timeout 6 ip netns exec hub tcpdump -c1 -ni wan 'ip proto 47' >/tmp/nhrp.out 2>&1 & sleep 1
	cli s1 -c 'clear ip nhrp'; wait; grep -q 'key=0x2a' /tmp/nhrp.out"

echo "== BGP over DMVPN"
wait_for 60 "hub has both spoke LANs" sh -c 'cli hub -c "show ip route" | grep -q "10.1.0.0/24" && cli hub -c "show ip route" | grep -q "10.2.0.0/24"'
wait_for 30 "spokes have the summary through the hub" sh -c "$S1 ip route show 10.0.0.0/8 | grep -q 'via 10.255.0.1'"

echo "== phase 2: a spoke's tunnel address"
wait_for 15 "s1 reaches s2's tunnel address" $S1 ping -c1 -W1 10.255.0.3
check "s1 resolved s2 through the hub" sh -c "$S1 ip neigh show dev Tunnel0 | grep -q '10.255.0.3 lladdr 192.0.2.3'"
check "s2 learned s1 from the request" sh -c "$S2 ip neigh show dev Tunnel0 | grep -q '10.255.0.2 lladdr 192.0.2.2'"

echo "== phase 3: redirect and shortcut"
wait_for 20 "s1 LAN reaches s2 LAN" $S1 ping -c1 -W1 -I 10.1.0.1 10.2.0.1
wait_for 15 "s1 installed a shortcut route to s2's LAN" sh -c "$S1 ip route show 10.2.0.0/24 | grep -q 'via 10.255.0.3 dev Tunnel0'"
check "show ip route marks it H (NHRP)" sh -c 'cli s1 -c "show ip route" | grep -Eq "^H.* 10.2.0.0/24"'
check "show ip nhrp lists the shortcut" sh -c 'cli s1 -c "show ip nhrp" | grep -A3 "^10.2.0.0/24 via 10.255.0.3" | grep -q "Type: shortcut"'
wait_for 15 "s2 installed one back to s1's LAN" sh -c "$S2 ip route show 10.1.0.0/24 | grep -q 'via 10.255.0.2 dev Tunnel0'"
check "spoke-to-spoke traffic no longer crosses the hub" sh -c "
	before=\$($H cat /sys/class/net/Tunnel0/statistics/rx_packets)
	$S1 ping -c5 -i0.2 -W1 -I 10.1.0.1 10.2.0.1 >/dev/null
	after=\$($H cat /sys/class/net/Tunnel0/statistics/rx_packets)
	[ \$((after - before)) -lt 3 ]"
check "the hub counted its traffic indications" sh -c 'ip netns exec hub bgprouter api -a /run/bgprouter-hub/api.sock /api/nhrp | grep -q "sent traffic indication"'

echo "== authentication"
cat >/tmp/rogue.conf <<'EOF'
router-id 10.255.0.9
api socket /run/bgprouter-rogue/api.sock
interface wan
 ip address 192.0.2.9 255.255.255.0
interface Tunnel0
 tunnel mode gre multipoint
 tunnel source wan
 tunnel key 42
 ip address 10.255.0.9 255.255.255.0
 ip nhrp network-id 1
 ip nhrp authentication wrong
 ip nhrp nhs 10.255.0.1 nbma 192.0.2.1
EOF
ip netns add rogue
ip link add urogue type veth peer name wan netns rogue
ip link set urogue master nbma up
ip -n rogue link set lo up; ip -n rogue link set wan up
ip netns exec rogue bgprouter -config /tmp/rogue.conf >/tmp/rogue.log 2>&1 &
sleep 6
check "a spoke with the wrong key is not registered" sh -c "! $H ip neigh show dev Tunnel0 | grep -q 10.255.0.9"

if [ "$fail" != 0 ]; then
	echo "== diagnostics"
	for ns in hub s1 s2; do
		echo "-- $ns"; cli $ns -c "show dmvpn" -c "show ip nhrp" -c "show ip route" -c "show bgp summary" 2>&1 | head -60
		ip netns exec $ns ip route; ip netns exec $ns ip neigh show dev Tunnel0
		ip netns exec $ns bgprouter api -a /run/bgprouter-$ns/api.sock /api/nhrp
		grep -iE 'nhrp|WARN|ERROR' /tmp/$ns.log | tail -15
	done
fi

echo "== live change and cleanup"
cli s2 -c "configure terminal" -c "interface Tunnel0" -c "no ip nhrp shortcut" -c "end" >/dev/null
wait_for 20 "s2 registers again after its tunnel is rebuilt" sh -c "cli s2 -c 'show dmvpn' | grep -Eq '192.0.2.1 +10.255.0.1 +UP'"
check "s1's shortcut is untouched" sh -c "$S1 ip route show 10.2.0.0/24 | grep -q 'via 10.255.0.3'"
cli s1 -c "clear ip nhrp" >/dev/null # s2 has forgotten s1 with its old tunnel: resolve again
wait_for 30 "s1 has the shortcut again, and s2 knows s1" sh -c "$S1 ping -c1 -W1 -I 10.1.0.1 10.2.0.1; $S1 ip route show 10.2.0.0/24 | grep -q 'via 10.255.0.3' && $S2 ip neigh show dev Tunnel0 | grep -q '10.255.0.2 lladdr'"
ip netns exec s2 kill -TERM $(ip netns pids s2) 2>/dev/null
wait_for 5 "s2 stops: the hub drops its mapping at once" sh -c "! $H ip neigh show dev Tunnel0 | grep -q '10.255.0.3 .*lladdr'"
wait_for 5 "and s1 its mapping and the shortcut" sh -c "! $S1 ip neigh show dev Tunnel0 | grep -q '10.255.0.3 .*lladdr' && ! $S1 ip route show 10.2.0.0/24 | grep -q 'via 10.255.0.3'"
for ns in hub s1 rogue; do
	ip netns exec $ns kill -TERM $(ip netns pids $ns) 2>/dev/null
done
sleep 3
check "tunnels removed at shutdown" sh -c "! $S1 ip link show Tunnel0 && ! $H ip link show Tunnel0"
grep -E 'WARN|ERROR' /tmp/hub.log /tmp/s1.log /tmp/s2.log | head -20
echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]
