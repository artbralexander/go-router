#!/bin/sh
# Tunnel modes, tunnel options and TCP MSS clamping against a real kernel.
# Run in an isolated router container with NET_ADMIN and SYS_ADMIN (see docs/tunnels.md):
#   docker run -i --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
#     --sysctl net.ipv6.conf.all.forwarding=1 --entrypoint sh bgplab-gorouter -s < lab/tunnels.sh
# The router runs in the container's namespace; "peer" ends every tunnel, "lan" is a
# host behind the router whose TCP SYNs cross the tunnels.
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
P="ip netns exec peer"
L="ip netns exec lan"

echo "== setup"
ip netns add peer
ip netns add lan
ip link add wan type veth peer name underlay netns peer
ip link add wan2 type veth peer name underlay2 netns peer
ip link add lan0 type veth peer name host netns lan
ip link set wan up
ip link set wan2 up
ip link set lan0 up
ip -n peer link set lo up
ip -n peer link set underlay up
ip -n peer link set underlay2 up
ip -n peer addr add 192.0.2.2/30 dev underlay
ip -n peer addr add 2001:db8:f::2/64 dev underlay nodad
ip -n peer addr add 198.51.100.2/30 dev underlay2
ip -n lan link set lo up
ip -n lan link set host up
ip -n lan addr add 10.10.0.2/24 dev host
ip -n lan addr add 2001:db8:10::2/64 dev host nodad
ip -n lan route add default via 10.10.0.1
ip -n lan -6 route add default via 2001:db8:10::1

# the peer's ends
ip -n peer link add t2 type ip6gre local 2001:db8:f::2 remote 2001:db8:f::1 key 7
ip -n peer link add t3 type ipip local 192.0.2.2 remote 192.0.2.1
ip -n peer link add t4 type sit local 192.0.2.2 remote 192.0.2.1
ip -n peer link add t5 type ip6tnl mode any local 2001:db8:f::2 remote 2001:db8:f::1
ip -n peer link add t6 type ipip local 198.51.100.2 remote 198.51.100.1
for t in t2 t3 t4 t5 t6; do ip -n peer link set $t up; done
ip -n peer addr add 10.0.2.2/30 dev t2
ip -n peer addr add 2001:db8:2::2/64 dev t2 nodad
ip -n peer addr add 10.0.3.2/30 dev t3
ip -n peer addr add 2001:db8:4::2/64 dev t4 nodad
ip -n peer addr add 10.0.5.2/30 dev t5
ip -n peer addr add 2001:db8:5::2/64 dev t5 nodad
ip -n peer addr add 10.0.6.2/30 dev t6
# the LAN is reached through the clamping tunnels
ip -n peer route add 10.10.0.0/24 via 10.0.3.1
ip -n peer -6 route add 2001:db8:10::/64 via 2001:db8:4::1
# count the SYNs that arrive with the clamped MSS (nobody listens: the peer resets them)
$P nft -f - <<'EOF'
table inet tally {
	chain in {
		type filter hook input priority 0; policy accept;
		tcp dport 8080 tcp flags & (syn | ack) == syn tcp option maxseg size 1360 counter comment "v4"
		tcp dport 8080 tcp flags & (syn | ack) == syn tcp option maxseg size 1340 counter comment "v6"
	}
}
EOF

cat >/tmp/tunnels.conf <<'EOF'
hostname tunnels
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
vrf definition transit
!
interface wan
 ip address 192.0.2.1 255.255.255.252
 ipv6 address 2001:db8:f::1/64
!
interface wan2
 vrf forwarding transit
 ip address 198.51.100.1 255.255.255.252
!
interface lan0
 ip address 10.10.0.1 255.255.255.0
 ipv6 address 2001:db8:10::1/64
!
interface Tunnel2
 tunnel mode gre ipv6
 tunnel source wan
 tunnel destination 2001:db8:f::2
 tunnel key 7
 tunnel tos 184
 ip address 10.0.2.1 255.255.255.252
 ipv6 address 2001:db8:2::1/64
!
interface Tunnel3
 tunnel mode ipip
 tunnel source 192.0.2.1
 tunnel destination 192.0.2.2
 no tunnel path-mtu-discovery
 ip address 10.0.3.1 255.255.255.252
 ip tcp adjust-mss 1360
!
interface Tunnel4
 tunnel mode ipv6ip
 tunnel source wan
 tunnel destination 192.0.2.2
 tunnel ttl 64
 ipv6 address 2001:db8:4::1/64
 ipv6 tcp adjust-mss 1340
!
interface Tunnel5
 tunnel mode ipv6
 tunnel source 2001:db8:f::1
 tunnel destination 2001:db8:f::2
 ip address 10.0.5.1 255.255.255.252
 ipv6 address 2001:db8:5::1/64
!
interface Tunnel6
 tunnel mode ipip
 tunnel vrf transit
 tunnel source 198.51.100.1
 tunnel destination 198.51.100.2
 ip address 10.0.6.1 255.255.255.252
EOF
bgprouter -config /tmp/tunnels.conf >/tmp/router.log 2>&1 &
pid=$!

echo "== devices"
wait_for 20 "Tunnel2 is ip6gre with key and traffic class" sh -c 'ip -d link show Tunnel2 | grep -q "ip6gre remote 2001:db8:f::2 local 2001:db8:f::1" && ip -d link show Tunnel2 | grep -q "key 0.0.0.7" && ip -d link show Tunnel2 | grep -q "tclass 0xb8"'
check "Tunnel3 is ipip without path MTU discovery" sh -c 'ip -d link show Tunnel3 | grep -q "ipip ipip remote 192.0.2.2 local 192.0.2.1 ttl inherit nopmtudisc" && ip -d link show Tunnel3 | grep -q nopmtudisc'
check "Tunnel4 is sit with ttl 64" sh -c 'ip -d link show Tunnel4 | grep -q "sit ip6ip remote 192.0.2.2 local 192.0.2.1 ttl 64"'
check "Tunnel5 is ip6tnl mode any" sh -c 'ip -d link show Tunnel5 | grep -q "ip6tnl any remote 2001:db8:f::2 local 2001:db8:f::1"'
check "Tunnel6 uses the transit VRF underlay" sh -c 'ip -d link show Tunnel6 | grep -q "ipip ipip remote 198.51.100.2 local 198.51.100.1 dev transit"'
check "devices carry the daemon's alias" sh -c '[ "$(ip -d link show | grep -c "alias bgprouter:gre")" = 5 ]'

echo "== traffic"
wait_for 20 "gre ipv6: IPv4 inside" ping -c1 -W1 10.0.2.2
wait_for 20 "gre ipv6: IPv6 inside" ping -6 -c1 -W1 2001:db8:2::2
wait_for 20 "ipip: IPv4 inside" ping -c1 -W1 10.0.3.2
wait_for 20 "ipv6ip: IPv6 inside" ping -6 -c1 -W1 2001:db8:4::2
wait_for 20 "ipv6: IPv4 inside" ping -c1 -W1 10.0.5.2
wait_for 20 "ipv6: IPv6 inside" ping -6 -c1 -W1 2001:db8:5::2
wait_for 20 "ipip over the transit VRF" ping -c1 -W1 10.0.6.2
check "gre ipv6 frames carry DSCP 46 (tclass 0xb8)" sh -c '
	timeout 20 ip netns exec peer tcpdump -c2 -nvi underlay "ip6 and not icmp6 and ip6[0:2] & 0x0ff0 = 0x0b80" >/tmp/tc.out 2>&1 &
	for i in $(seq 50); do grep -q "listening on" /tmp/tc.out && break; sleep .2; done
	ping -c2 -W1 10.0.2.2; wait; grep "2 packets captured" /tmp/tc.out || { cat /tmp/tc.out >&2; exit 1; }'

echo "== tcp adjust-mss"
wait_for 20 "forwarded LAN traffic crosses ipip" $L ping -c1 -W1 10.0.3.2
wait_for 20 "forwarded LAN traffic crosses ipv6ip" $L ping -6 -c1 -W1 2001:db8:4::2
$L wget -q -T 2 -O /dev/null http://10.0.3.2:8080/ 2>/dev/null
$L wget -q -T 2 -O /dev/null "http://[2001:db8:4::2]:8080/" 2>/dev/null
check "IPv4 SYN clamped to 1360" sh -c "$P nft list table inet tally | grep 'comment \"v4\"' | grep -qv 'packets 0 '"
check "IPv6 SYN clamped to 1340" sh -c "$P nft list table inet tally | grep 'comment \"v6\"' | grep -qv 'packets 0 '"
check "show tunnel lists every tunnel and the clamping counters" sh -c 'out=$(bgprouter cli -c "show tunnel"); echo "$out";
	for t in Tunnel2 Tunnel3 Tunnel4 Tunnel5 Tunnel6; do echo "$out" | grep -q "^$t "; done
	echo "$out" | grep -Eq "^Tunnel3 +ipv4 +out +1360 +[1-9]"'

echo "== live change"
{ echo "configure terminal"; echo "interface Tunnel3"; echo "no ip tcp adjust-mss 1360"; echo "interface Tunnel4"; echo "no ipv6 tcp adjust-mss 1340"; echo "interface Tunnel5"; echo "tunnel mode gre ipv6"; echo end; } | bgprouter cli >/dev/null
$P ip link del t5
$P ip link add t5 type ip6gre local 2001:db8:f::2 remote 2001:db8:f::1
$P ip link set t5 up
$P ip addr add 10.0.5.2/30 dev t5
$P ip addr add 2001:db8:5::2/64 dev t5 nodad
wait_for 20 "removing the last clamp removes the table" sh -c '! nft list table inet bgprouter_mss'
wait_for 20 "Tunnel5 recreated as ip6gre" sh -c 'ip -d link show Tunnel5 | grep -q ip6gre'
wait_for 20 "Tunnel5 carries IPv6 again" ping -6 -c1 -W1 2001:db8:5::2
check "the other tunnels were left alone" ping -c1 -W1 10.0.3.2

echo "== cleanup"
kill -TERM "$pid"
wait "$pid"
check "every tunnel removed at shutdown" sh -c '! ip -d link show | grep -q "alias bgprouter:gre"'
check "peer devices untouched" $P ip link show t3
grep -E 'WARN|ERROR' /tmp/router.log | head -20
echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]
