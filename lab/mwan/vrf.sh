#!/bin/sh
# Multi-WAN with every uplink and the LAN in a VRF: the uplinks' default route, rules
# and tables use the VRF's table, the global table is untouched; balancing, probes
# bound to each uplink in the VRF, failover on an upstream and on a link failure,
# recovery and removal. Runs in a privileged lab container (see verify.sh).
#
#   lan (10.1.0.10) --lan-- router [vrf cust] --wan1-- isp1 (192.0.2.1) --up-- inet
#                                              \--wan2-- isp2 (198.51.100.1) --up-- inet
#   router [global] --mgmt-- mgmt (10.50.0.2)
#   inet: 203.0.113.10 (probe target), 203.0.113.11 (server)
set -u
pass=0
failed=0
ok() { echo "  PASS vrf: $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL vrf: $1"; failed=$((failed + 1)); }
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
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli; }
ns() { n=$1; shift; ip netns exec "$n" "$@"; }

sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
mkdir -p /run/bgprouter
link() { # link NS LOCALNAME PEERNAME (PEERNAME in the root namespace, or "NS2:NAME")
	ip link add "$2" netns "$1" type veth peer name tmp$$
	case $3 in
	*:*) ip link set tmp$$ netns "${3%%:*}" name "${3#*:}"; ip -n "${3%%:*}" link set "${3#*:}" up ;;
	*) ip link set tmp$$ name "$3"; ip link set "$3" up ;;
	esac
	ip -n "$1" link set "$2" up
}
for n in lan isp1 isp2 inet mgmt; do
	ip netns add $n
	ip -n $n link set lo up
	ns $n sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0
done
link lan eth0 lan
link isp1 eth0 wan1
link isp2 eth0 wan2
link mgmt eth0 mgmt
link isp1 ul inet:up1
link isp2 ul inet:up2
ip -n lan addr add 10.1.0.10/24 dev eth0
ip -n lan route add default via 10.1.0.1
ip -n mgmt addr add 10.50.0.2/24 dev eth0
ip -n isp1 addr add 192.0.2.1/24 dev eth0
ip -n isp1 addr add 10.91.1.1/30 dev ul
ip -n isp1 route add default via 10.91.1.2
ip -n isp1 route add 10.1.0.0/24 via 192.0.2.2
ip -n isp2 addr add 198.51.100.1/24 dev eth0
ip -n isp2 addr add 10.91.2.1/30 dev ul
ip -n isp2 route add default via 10.91.2.2
ip -n isp2 route add 10.1.0.0/24 via 198.51.100.2
ip -n inet addr add 10.91.1.2/30 dev up1
ip -n inet addr add 10.91.2.2/30 dev up2
ip -n inet addr add 203.0.113.10/32 dev lo
ip -n inet addr add 203.0.113.11/32 dev lo
ip -n inet route add 192.0.2.0/24 via 10.91.1.1
ip -n inet route add 198.51.100.0/24 via 10.91.2.1
ip -n inet route add 10.1.0.0/24 via 10.91.1.1
# what each ISP forwards towards the server
reset_counts() {
	for n in isp1 isp2; do
		ns $n nft delete table inet count 2>/dev/null
		ns $n nft add table inet count
		ns $n nft add chain inet count c '{ type filter hook forward priority 0; }'
		ns $n nft add rule inet count c ip daddr 203.0.113.11 icmp type echo-request counter
	done
}
count() { ns "$1" nft list chain inet count c | sed -n 's/.*counter packets \([0-9]*\).*/\1/p'; }
burst() { j=0; while [ "$j" -lt "$1" ]; do ns lan ping -c 1 -W 1 203.0.113.11 >/dev/null 2>&1; j=$((j + 1)); done; }
reset_counts

cat >/tmp/r.conf <<'EOF'
router-id 10.1.0.1
ip routing
vrf definition cust
interface lan
 vrf forwarding cust
 ip address 10.1.0.1 255.255.255.0
!
interface wan1
 vrf forwarding cust
 ip address 192.0.2.2 255.255.255.0
!
interface wan2
 vrf forwarding cust
 ip address 198.51.100.2 255.255.255.0
!
interface mgmt
 ip address 10.50.0.1 255.255.255.0
!
ip sla 1
 icmp-echo 203.0.113.10 source-interface wan1
  frequency 1
  timeout 500
  threshold 500
ip sla schedule 1 life forever start-time now
ip sla 2
 icmp-echo 203.0.113.10 source-interface wan2
  frequency 1
  timeout 500
  threshold 500
ip sla schedule 2 life forever start-time now
track 1 ip sla 1 reachability
 delay down 2 up 2
track 2 ip sla 2 reachability
 delay down 2 up 2
!
wan uplink ISP1
 interface wan1
 ip next-hop 192.0.2.1
 track 1
!
wan uplink ISP2
 interface wan2
 ip next-hop 198.51.100.1
 track 2
EOF
bgprouter -config /tmp/r.conf >/tmp/router.log 2>&1 &
rpid=$!

echo "== multi-WAN in VRF cust =="
wait_for 30 "both uplinks active" sh -c '[ $(bgprouter cli -c "show wan uplinks" | grep -c " active ") = 2 ]'
if [ "$failed" != 0 ]; then bgprouter cli -c "show wan uplinks detail"; tail -20 /tmp/router.log; fi
check "probes bound to the uplinks in the VRF: both tracks up" sh -c 'bgprouter cli -c "show track 1" | grep -q "is Up" && bgprouter cli -c "show track 2" | grep -q "is Up"'
check "the VRF's default route is multipath over both uplinks" sh -c 'r=$(ip route show vrf cust default); echo "$r" | grep -q "nexthop via 192.0.2.1 dev wan1" && echo "$r" | grep -q "nexthop via 198.51.100.1 dev wan2"'
check "show ip route vrf cust lists it" sh -c 'bgprouter cli -c "show ip route vrf cust" | grep -q "0.0.0.0/0"'
check "the global table has no default route" sh -c '[ -z "$(ip route show default)" ]'
check "each uplink's table" sh -c 'ip route show table 1000301 | grep -q "default via 192.0.2.1 dev wan1" && ip route show table 1000302 | grep -q "default via 198.51.100.1 dev wan2"'
t=$(ip -d link show cust | sed -n 's/.* table \([0-9]*\).*/\1/p')
echo "    VRF cust is table $t"
check "no multi-WAN rule looks up the global table" sh -c '! ip rule | grep -E "^6[0-4][0-9]:" | grep -q "lookup main"'
check "the rules use the VRF's table" sh -c "ip rule | grep -E '^6[0-4][0-9]:' | grep -q 'lookup $t'"
check "the global table still works (mgmt reachable)" ns mgmt ping -c1 -W2 10.50.0.1

reset_counts
burst 40
a=$(count isp1); b=$(count isp2)
echo "    ISP1 $a flows, ISP2 $b flows"
check "new flows balanced over both uplinks" sh -c "[ $a -gt 0 ] && [ $b -gt 0 ] && [ $((a + b)) -ge 38 ]"

echo "== failover in the VRF =="
ip -n isp1 link set ul down
wait_for 15 "ISP1 down by its probe (track 1)" sh -c 'bgprouter cli -c "show wan uplinks" | grep "^ISP1 " | grep -q "track 1 down"'
check "the VRF's default route through ISP2 only" sh -c 'r=$(ip route show vrf cust default); echo "$r" | grep -q "via 198.51.100.1 dev wan2" && ! echo "$r" | grep -q wan1'
reset_counts
burst 20
check "new flows through ISP2 only" sh -c "[ $(count isp2) -ge 19 ] && [ $(count isp1) = 0 ]"
ip -n isp1 link set ul up
ip -n isp1 route replace default via 10.91.1.2
wait_for 20 "ISP1 active again" sh -c 'bgprouter cli -c "show wan uplinks" | grep "^ISP1 " | grep -q " active "'
ip link set wan2 down
wait_for 10 "ISP2 down (link down)" sh -c 'bgprouter cli -c "show wan uplinks" | grep "^ISP2 " | grep -q "link down"'
reset_counts
burst 20
check "new flows through ISP1 only" sh -c "[ $(count isp1) -ge 19 ] && [ $(count isp2) = 0 ]"
ip link set wan2 up
wait_for 20 "ISP2 back" sh -c 'bgprouter cli -c "show wan uplinks" | grep "^ISP2 " | grep -q " active "'
wait_for 10 "multipath again" sh -c 'ip route show vrf cust default | grep -q "nexthop via 198.51.100.1 dev wan2"'

echo "== removal =="
conf "no wan uplink ISP1" "no wan uplink ISP2" >/dev/null
sleep 3
check "nftables table removed" sh -c '! nft list table inet bgprouter_mwan'
check "rules removed" sh -c '! ip rule | grep -qE "^6[0-4][0-9]:"'
# what stays is the VRF's own "unreachable default" at the lowest priority
check "the VRF's default route removed" sh -c '! ip route show vrf cust default | grep -q via'
check "no errors in the log" sh -c '! grep -q "level=ERROR" /tmp/router.log'
grep -E 'level=(WARN|ERROR)' /tmp/router.log | head -5
kill $rpid 2>/dev/null
wait $rpid 2>/dev/null
echo
echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ]
