#!/bin/sh
# Static routes, tracking, local VRF leaking and policy routing on a real kernel.
# Run in an isolated router container (in your private Docker daemon):
#   docker run --rm --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/routing.sh
#
#   h1 (10.1.0.10, .9; 2001:db8:1::10) --lan1-- router --wan1-- gw1 (192.0.2.2, 2001:db8:2::2)
#                                                    \--wan2-- gw2 (198.51.100.2, 2001:db8:3::2)
#   h2 --lan2 (vrf red)   h3 --lan3 (vrf blue)   h4 --lan4 (vrf green)   h5 --lan5 (vrf orange)
# Both gateways own 203.0.113.1 and 2001:db8:99::1: counters in each show which one a
# packet reached.
set -u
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
cli() { bgprouter cli -c "$1"; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli; }

sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0

host() { # host NAME ROUTERSIDE ADDR4/LEN GW4 [ADDR6/LEN GW6]
	ip netns add "$1"
	ip link add "$2" type veth peer name eth0 netns "$1"
	ip link set "$2" up
	ip -n "$1" link set lo up
	ip -n "$1" link set eth0 up
	ip -n "$1" addr add "$3" dev eth0
	ip -n "$1" route add default via "$4"
	if [ $# -ge 6 ]; then
		ip -n "$1" addr add "$5" dev eth0 nodad
		ip -n "$1" -6 route add default via "$6"
	fi
}
host h1 lan1 10.1.0.10/24 10.1.0.1 2001:db8:1::10/64 2001:db8:1::1
ip -n h1 addr add 10.1.0.9/24 dev eth0
host gw1 wan1 192.0.2.2/24 192.0.2.1 2001:db8:2::2/64 2001:db8:2::1
host gw2 wan2 198.51.100.2/24 198.51.100.1 2001:db8:3::2/64 2001:db8:3::1
host h2 lan2 10.3.0.10/24 10.3.0.1
host h3 lan3 10.4.0.10/24 10.4.0.1
host h4 lan4 10.5.0.10/24 10.5.0.1
host h5 lan5 10.4.0.10/24 10.4.0.1
for g in gw1 gw2; do
	ip -n $g addr add 203.0.113.1/32 dev lo
	ip -n $g addr add 2001:db8:99::1/128 dev lo
	ip netns exec $g nft -f - <<'EOF'
table inet count {
  chain in {
    type filter hook input priority 0;
    ip daddr 203.0.113.1 counter
    ip6 daddr 2001:db8:99::1 counter
  }
}
EOF
	# the networks behind the router
	ip -n $g route add 10.0.0.0/8 via "$(ip -n $g route show default | awk '{print $3}')"
	ip -n $g -6 route add 2001:db8:1::/64 via "$(ip -n $g -6 route show default | awk '{print $3}')"
done
hits() { # hits GW 4|6: packets that reached the target address
	n=1
	[ "$2" = 6 ] && n=2
	ip netns exec "$1" nft list table inet count | grep -o 'packets [0-9]*' | sed -n "${n}p" | awk '{print $2}'
}
reached() { # reached GW FAMILY CMD...: CMD's packets arrived at GW and not at the other
	g=$1 fam=$2; shift 2
	o=gw2; [ "$g" = gw2 ] && o=gw1
	a=$(hits "$g" "$fam") b=$(hits "$o" "$fam")
	"$@" >/dev/null 2>&1 || return 1
	[ "$(hits "$g" "$fam")" -ge $((a + 2)) ] && [ "$(hits "$o" "$fam")" -eq "$b" ]
}

cat >/tmp/r.conf <<'EOF'
router-id 10.1.0.1
vrf definition red
vrf definition blue
 route-target both 65000:7
vrf definition green
 route-target both 65000:7
vrf definition orange
interface lan1
 ip address 10.1.0.1/24
 ipv6 address 2001:db8:1::1/64
interface wan1
 ip address 192.0.2.1/24
 ipv6 address 2001:db8:2::1/64
interface wan2
 ip address 198.51.100.1/24
 ipv6 address 2001:db8:3::1/64
interface lan2
 vrf forwarding red
 ip address 10.3.0.1/24
interface lan3
 vrf forwarding blue
 ip address 10.4.0.1/24
interface lan4
 vrf forwarding green
 ip address 10.5.0.1/24
interface lan5
 vrf forwarding orange
 ip address 10.4.0.1/24
ip sla 1
 icmp-echo 192.0.2.2
  frequency 1
  timeout 500
  threshold 500
ip sla schedule 1 life forever start-time now
track 1 ip sla 1 reachability
ip route 0.0.0.0 0.0.0.0 192.0.2.2 track 1
ip route 0.0.0.0 0.0.0.0 198.51.100.2 10
ip route 10.50.0.0 255.255.0.0 192.0.2.2 weight 3
ip route 10.50.0.0 255.255.0.0 198.51.100.2 weight 1
ip route 10.60.0.0 255.255.0.0 Null0
ip route 10.61.0.0 255.255.0.0 unreachable
ip route 10.3.0.0 255.255.255.0 10.3.0.10 nexthop-vrf red
ip route vrf red 0.0.0.0 0.0.0.0 10.1.0.10 nexthop-vrf default
ipv6 route ::/0 2001:db8:2::2
ipv6 route 2001:db8:50::/48 2001:db8:3::2 tag 5 name lab
EOF
bgprouter -config /tmp/r.conf >/tmp/router.log 2>&1 &
pid=$!
trap 'kill -TERM $pid 2>/dev/null' EXIT
i=0
until cli "show version" >/dev/null 2>&1 || [ $i -gt 30 ]; do sleep 1; i=$((i + 1)); done

echo "== static routes and tracking =="
wait_for 20 "track 1 up, default via gw1" sh -c 'ip route show default | grep -q "via 192.0.2.2"'
wait_for 10 "ping through the default route reaches gw1" reached gw1 4 ip netns exec h1 ping -c3 -i0.2 -W1 203.0.113.1
check "weighted ECMP in the kernel" sh -c 'ip route show 10.50.0.0/16 | grep -q "via 192.0.2.2 dev wan1 weight 3" && ip route show 10.50.0.0/16 | grep -q "via 198.51.100.2 dev wan2 weight 1"'
check "Null0 is a blackhole route" sh -c 'ip route show type blackhole | grep -q 10.60.0.0/16'
check "unreachable route" sh -c 'ip route show type unreachable | grep -q 10.61.0.0/16'
check "unreachable answers with ICMP" sh -c 'ip netns exec h1 ping -c1 -W2 10.61.0.1 | grep -qi unreachable'
check "IPv6 static route" sh -c 'ip -6 route show 2001:db8:50::/48 | grep -q "via 2001:db8:3::2"'
check "show ip static route" sh -c 'bgprouter cli -c "show ip static route" | grep -q "B ip route 0.0.0.0 0.0.0.0 198.51.100.2 10"'
ip -n gw1 addr del 192.0.2.2/24 dev eth0
wait_for 15 "track down: the floating default via gw2 takes over" sh -c 'ip route show default | grep -q "via 198.51.100.2"'
check "show track says down" sh -c 'bgprouter cli -c "show track 1" | grep -qi "is down"'
ip -n gw1 addr add 192.0.2.2/24 dev eth0
ip -n gw1 route add default via 192.0.2.1 2>/dev/null
ip -n gw1 route add 10.0.0.0/8 via 192.0.2.1 2>/dev/null
wait_for 20 "track up again: back via gw1" sh -c 'ip route show default | grep -q "via 192.0.2.2"'
check "nexthop-vrf: h1 reaches h2 in vrf red" ip netns exec h1 ping -c2 -W2 10.3.0.10
check "vrf red's table has the leaked default" sh -c 'ip route show vrf red default | grep -q "via 10.1.0.10 dev lan1"'

echo "== local route leaking between VRFs =="
wait_for 10 "blue imports green's connected route" sh -c 'ip route show vrf blue 10.5.0.0/24 | grep -q "dev lan4"'
check "green imports blue's" sh -c 'ip route show vrf green 10.4.0.0/24 | grep -q "dev lan3"'
check "h3 (blue) reaches h4 (green)" ip netns exec h3 ping -c2 -W2 10.5.0.10
check "orange (same addresses as blue) imports nothing" sh -c '! ip route show vrf orange | grep -q 10.5.0.0'
check "h5 (orange) cannot reach h4" sh -c '! ip netns exec h5 ping -c1 -W1 10.5.0.10'
check "show ip route vrf blue marks the leak" sh -c 'bgprouter cli -c "show ip route vrf blue" | grep -q "^V>\* 10.5.0.0/24"'
check "/api/vrf-leak" sh -c 'bgprouter api /api/vrf-leak | grep -Eq "\"from\": *\"blue\""'
check "show ip route vrf blue names the source VRF" sh -c 'bgprouter cli -c "show ip route vrf blue" | grep "10.5.0.0/24" | grep -q "(vrf green)"'
check "show vrf leaks lists green's route in blue" sh -c 'bgprouter cli -c "show vrf leaks blue" | grep -Eq "^blue +10.5.0.0/24 +green +connected"'
check "/api/vrf-leak/routes" sh -c 'bgprouter api "/api/vrf-leak/routes?vrf=green" | grep -q "10.4.0.0/24"'
conf "vrf definition green" "no route-target both 65000:7"
wait_for 10 "removing the route target takes the leaked routes away" sh -c '! ip route show vrf blue | grep -q 10.5.0.0'

echo "== policy routing =="
conf "ip sla 2" "icmp-echo 198.51.100.2" "frequency 1" "timeout 500" "threshold 500" "exit" \
	"ip sla schedule 2 life forever start-time now" "track 2 ip sla 2 reachability" \
	"ip access-list extended FROM10" "permit icmp host 10.1.0.10 any" "exit" \
	"ipv6 access-list FROM10V6" "permit icmp host 2001:db8:1::10 any" "exit" \
	"route-map PBR permit 10" "match ip address FROM10" "set ip next-hop verify-availability 198.51.100.2 10 track 2" "exit" \
	"route-map PBR permit 20" "match ipv6 address FROM10V6" "set ipv6 next-hop 2001:db8:3::2" "exit" \
	"interface lan1" "ip policy route-map PBR" "ipv6 policy route-map PBR" "exit" \
	"ip access-list extended LOCAL" "permit icmp any host 203.0.113.1" "exit" \
	"route-map LOC permit 10" "match ip address LOCAL" "set ip next-hop 198.51.100.2" "exit" \
	"ip local policy route-map LOC"
check "nft table inet bgprouter_pbr" nft list table inet bgprouter_pbr
wait_for 15 "PBR: 10.1.0.10 goes via gw2" reached gw2 4 ip netns exec h1 ping -c3 -i0.2 -W1 203.0.113.1
check "PBR: 10.1.0.9 still goes via gw1" reached gw1 4 ip netns exec h1 ping -c3 -i0.2 -W1 -I 10.1.0.9 203.0.113.1
check "PBR IPv6: via gw2" reached gw2 6 ip netns exec h1 ping -6 -c3 -i0.2 -W1 2001:db8:99::1
check "ip local policy: the router's own ping via gw2" reached gw2 4 ping -c3 -i0.2 -W1 203.0.113.1
check "ip rule with the policy mark" sh -c 'ip rule | grep -q "fwmark 0x10000/0xff0000 lookup 1000001"'
check "show ip policy: active, counted" sh -c 'out=$(bgprouter cli -c "show ip policy"); echo "$out" | grep -q "State: active (via 198.51.100.2, wan2" && echo "$out" | grep -Eq "matches: [1-9][0-9]* packets"'
check "show route-map counts" sh -c 'bgprouter cli -c "show route-map PBR" | grep -Eq "Policy routing matches: [1-9]"'
ip -n gw2 addr del 198.51.100.2/24 dev eth0
wait_for 15 "track 2 down: policy entry falls back to normal routing" sh -c 'bgprouter cli -c "show ip policy" | grep -q "track 2 down"'
check "and 10.1.0.10 goes via gw1 again" reached gw1 4 ip netns exec h1 ping -c3 -i0.2 -W1 203.0.113.1
ip -n gw2 addr add 198.51.100.2/24 dev eth0
ip -n gw2 route add default via 198.51.100.1 2>/dev/null
ip -n gw2 route add 10.0.0.0/8 via 198.51.100.1 2>/dev/null
wait_for 15 "track 2 up: via gw2 again" reached gw2 4 ip netns exec h1 ping -c3 -i0.2 -W1 203.0.113.1
# PBR into a VRF: h1's packets to 10.3.0.10 looked up in vrf red
conf "ip access-list extended TORED" "permit ip any 10.3.0.0 0.0.0.255" "exit" \
	"route-map PBR permit 5" "match ip address TORED" "set vrf red" "exit" \
	"no ip route 10.3.0.0 255.255.255.0 10.3.0.10 nexthop-vrf red"
wait_for 10 "set vrf: h1 reaches h2 through vrf red without the static route" ip netns exec h1 ping -c2 -W1 10.3.0.10
conf "interface lan1" "no ip policy route-map PBR" "no ipv6 policy route-map PBR" "exit" "no ip local policy route-map LOC"
wait_for 10 "removing every policy removes the table" sh -c '! nft list table inet bgprouter_pbr'
check "and the rules" sh -c '! ip rule | grep -q 0xff0000 && ! ip -6 rule | grep -q 0xff0000'
check "and the policy tables" sh -c '[ -z "$(ip route show table 1000001 2>/dev/null)" ]'
check "10.1.0.10 via gw1 without a policy" reached gw1 4 ip netns exec h1 ping -c3 -i0.2 -W1 203.0.113.1

echo "== BFD on a static route in a VRF =="
# h2 (vrf red) runs a second bgprouter as the BFD peer, with 10.70.0.1 behind it
ip -n h2 addr add 10.70.0.1/32 dev lo
cat >/tmp/h2.conf <<'EOF'
router-id 10.3.0.10
api socket /run/h2.sock
bfd
 peer 10.3.0.1
EOF
h2bfd() { ip netns exec h2 bgprouter -config /tmp/h2.conf >/tmp/h2.log 2>&1 & h2pid=$!; }
h2bfd
conf "ip route vrf red 10.70.0.0 255.255.0.0 10.3.0.10 bfd"
wait_for 20 "the BFD session in vrf red comes up" sh -c 'bgprouter cli -c "show bfd peers brief" | grep -F 10.3.0.10 | grep -q up'
check "the session's socket is bound to the VRF device" sh -c 'bgprouter cli -c "show bfd peers" | grep -A3 "peer 10.3.0.10" | grep -q "interface red"'
wait_for 10 "the route is in vrf red's table while BFD is up" sh -c 'ip route show vrf red 10.70.0.0/16 | grep -q "via 10.3.0.10"'
check "traffic in vrf red follows it" ping -c2 -W1 -I red 10.70.0.1
check "the default table has no such route" sh -c '! ip route show 10.70.0.0/16 | grep -q via'
kill -TERM "$h2pid"; wait "$h2pid" 2>/dev/null
wait_for 10 "BFD down: the route is withdrawn" sh -c '! ip route show vrf red 10.70.0.0/16 | grep -q via'
check "show ip static route vrf red says why" sh -c 'bgprouter cli -c "show ip static route vrf red" | grep "10.70.0.0" | grep -qi bfd'
h2bfd
wait_for 20 "BFD up again: the route returns" sh -c 'ip route show vrf red 10.70.0.0/16 | grep -q "via 10.3.0.10"'
conf "no ip route vrf red 10.70.0.0 255.255.0.0 10.3.0.10 bfd"
wait_for 10 "removing the line removes the route" sh -c '! ip route show vrf red 10.70.0.0/16 | grep -q via'
wait_for 10 "and the router's BFD session" sh -c '! bgprouter cli -c "show bfd peers brief" | grep -qF 10.3.0.10'
kill -TERM "$h2pid"; wait "$h2pid" 2>/dev/null

echo "== shutdown =="
kill -TERM "$pid"
wait "$pid"
trap - EXIT
check "no static routes left" sh -c '! ip route show 10.50.0.0/16 | grep -q via'
check "no error in the log" sh -c '! grep -E "level=ERROR" /tmp/router.log'
grep -E 'WARN|ERROR' /tmp/router.log | head -20
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]
