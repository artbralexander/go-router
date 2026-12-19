#!/bin/sh
# Multi-WAN with real endpoints: two DHCP uplinks, health probes bound to each
# uplink, weighted balancing, connection persistence, failover on an upstream
# failure (the Ethernet link stays up) and on a link failure, recovery, flushing
# a failed uplink's connections, per-uplink NAT, IPv6, DHCPv6 prefix delegation on
# both uplinks (source routing, deprecation of a failed uplink's LAN prefix,
# recovery), and clean removal.
# Runs in a privileged lab container (see verify.sh).
#
#   lan (10.1.0.10, 2001:db8:10::10) --lan-- router --wan1-- isp1 (192.0.2.1, DHCP) --up-- inet
#                                                  \--wan2-- isp2 (198.51.100.1, DHCP) --up-- inet
#   inet: 203.0.113.10, 2001:db8:99::10 (servers, probe target)
#   ISP1 delegates from 2001:db8:100::/48, ISP2 from 2001:db8:200::/48; each drops
#   packets from the other's prefix (BCP 38)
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
ns() { n=$1; shift; ip netns exec "$n" "$@"; }

sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
mkdir -p /run/bgprouter

link() { # link NS LOCALNAME PEERNAME (PEERNAME in the root namespace, or "NS2:NAME")
	ip link add "$2" netns "$1" type veth peer name tmp$$
	case $3 in
	*:*) ip link set tmp$$ netns "${3%%:*}" name "${3#*:}"; ip -n "${3%%:*}" link set "${3#*:}" up ;;
	*) ip link set tmp$$ name "$3"; ip link set "$3" up ;;
	esac
	ip -n "$1" link set "$2" up
}
for n in lan isp1 isp2 inet; do
	ip netns add $n
	ip -n $n link set lo up
	ns $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0
done
link lan eth0 lan
link isp1 eth0 wan1
link isp2 eth0 wan2
link isp1 ul inet:up1
link isp2 ul inet:up2
ip addr add 10.1.0.1/24 dev lan
ip addr add 2001:db8:10::1/64 dev lan nodad
ip -n lan addr add 10.1.0.10/24 dev eth0
ip -n lan addr add 10.1.0.11/24 dev eth0
ip -n lan addr add 2001:db8:10::10/64 dev eth0 nodad
ip -n lan route add default via 10.1.0.1
ip -n lan -6 route add default via 2001:db8:10::1
ip addr add 2001:db8:1::2/64 dev wan1 nodad
ip addr add 2001:db8:2::2/64 dev wan2 nodad
ip -n isp1 addr add 192.0.2.1/24 dev eth0
ip -n isp1 addr add 2001:db8:1::1/64 dev eth0 nodad
ip -n isp1 addr add 10.91.1.1/30 dev ul
ip -n isp1 route add default via 10.91.1.2
ip -n isp1 -6 addr add 2001:db8:91:1::1/64 dev ul nodad
ip -n isp1 -6 route add default via 2001:db8:91:1::2
ip -n isp1 -6 route add 2001:db8:10::/64 via 2001:db8:1::2
ip -n isp2 addr add 198.51.100.1/24 dev eth0
ip -n isp2 addr add 2001:db8:2::1/64 dev eth0 nodad
ip -n isp2 addr add 10.91.2.1/30 dev ul
ip -n isp2 route add default via 10.91.2.2
ip -n isp2 -6 addr add 2001:db8:91:2::1/64 dev ul nodad
ip -n isp2 -6 route add default via 2001:db8:91:2::2
ip -n isp2 -6 route add 2001:db8:10::/64 via 2001:db8:2::2
ip -n inet addr add 10.91.1.2/30 dev up1
ip -n inet addr add 10.91.2.2/30 dev up2
ip -n inet addr add 203.0.113.10/32 dev lo
ip -n inet addr add 2001:db8:99::10/128 dev lo
ip -n inet addr add 203.0.113.11/32 dev lo
ip -n inet addr add 2001:db8:99::11/128 dev lo
ip -n inet -6 addr add 2001:db8:91:1::2/64 dev up1 nodad
ip -n inet -6 addr add 2001:db8:91:2::2/64 dev up2 nodad
ip -n inet route add 192.0.2.0/24 via 10.91.1.1
ip -n inet route add 198.51.100.0/24 via 10.91.2.1
ip -n inet -6 route add 2001:db8:10::/64 via 2001:db8:91:1::1
ip -n inet -6 route add 2001:db8:100::/48 via 2001:db8:91:1::1
ip -n inet -6 route add 2001:db8:200::/48 via 2001:db8:91:2::1
ns isp1 nft add table inet bcp38 \; add chain inet bcp38 f '{ type filter hook forward priority -10; }' \; add rule inet bcp38 f ip6 saddr 2001:db8:200::/48 counter drop
ns isp2 nft add table inet bcp38 \; add chain inet bcp38 f '{ type filter hook forward priority -10; }' \; add rule inet bcp38 f ip6 saddr 2001:db8:100::/48 counter drop
ns lan sysctl -qw net.ipv6.conf.eth0.accept_ra=2 # SLAAC from the router's RAs (forwarding is on here)
# what reaches the internet through each ISP (the source shows the NAT too).
# Inline counters survive "nft reset counters", so a reset loads the table again.
reset_counts() {
	for n in isp1 isp2; do
		ns $n nft delete table inet count 2>/dev/null
		ns $n nft -f - <<'EOF'
table inet count {
  chain c {
    type filter hook forward priority 0;
    ip daddr 203.0.113.11 icmp type echo-request counter
    tcp dport 7000 counter
    ip6 daddr 2001:db8:99::11 icmpv6 type echo-request counter
    ip saddr 10.1.0.0/16 counter
    ip6 saddr 2001:db8:100::/48 counter
    ip6 saddr 2001:db8:200::/48 counter
  }
}
EOF
	done
}
reset_counts
count() { # count NS RULE-INDEX (1 ping, 2 tcp 7000, 3 ping6, 4 un-NATed, 5/6 from ISP1's/ISP2's prefix)
	ns "$1" nft list chain inet count c | grep counter | sed -n "${2}p" | sed 's/.*packets \([0-9]*\).*/\1/'
}
hold() { [ "${HOLD:-}" = "$1" ] && sleep 100000; } # HOLD=start|ipv6|pd|end keeps the lab there
# servers in "inet": a TCP sink on 7000 and UDP sinks
ns inet sh -c 'while true; do nc -l -p 7000 >/dev/null; done' &
sinks=$!

# the ISPs' DHCP servers (bgprouter instances with their own API sockets)
for i in 1 2; do
	if [ $i = 1 ]; then net=192.0.2; else net=198.51.100; fi
	cat >/tmp/isp$i.conf <<EOF
router-id $net.1
api socket /run/isp$i.sock
ipv6 local pool CUST 2001:db8:${i}00::/48 56
ipv6 dhcp pool eth0
 prefix-delegation pool CUST lifetime 600 300
!
interface eth0
 ip address $net.1 255.255.255.0
!
ip dhcp pool eth0
 address range $net.2 $net.2
 default-router $net.1
 lease 0 0 2
EOF
	ns isp$i bgprouter -config /tmp/isp$i.conf >/tmp/isp$i.log 2>&1 &
done

cat >/tmp/r.conf <<'EOF'
router-id 10.1.0.1
ip routing
ipv6 unicast-routing
interface lan
 ip address 10.1.0.1 255.255.255.0
 ipv6 address 2001:db8:10::1/64
 ip nat inside
!
interface wan1
 ip address dhcp
 ipv6 address 2001:db8:1::2/64
 ip nat outside
!
interface wan2
 ip address dhcp
 ipv6 address 2001:db8:2::2/64
 ip nat outside
!
access-list 1 permit 10.1.0.0 0.0.0.255
access-list 2 permit 10.1.0.0 0.0.0.255
ip nat inside source list 1 interface wan1 overload
ip nat inside source list 2 interface wan2 overload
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
 ip next-hop dhcp
 ipv6 next-hop 2001:db8:1::1
 track 1
 flush-connections
!
wan uplink ISP2
 interface wan2
 ip next-hop dhcp
 ipv6 next-hop 2001:db8:2::1
 track 2
 metric 2
EOF
bgprouter -config /tmp/r.conf >/tmp/router.log 2>&1 &
rpid=$!

burst() { # burst N [SRC]: N new connections (pings, each with its own ID) to the server
	src=${2:-10.1.0.10}
	j=0
	while [ "$j" -lt "$1" ]; do
		ns lan ping -c 1 -W 1 -I "$src" 203.0.113.11 >/dev/null 2>&1
		j=$((j + 1))
	done
}
state() { cli "show wan uplinks" | grep "^$1 " | awk '{print $3}'; }

echo "== start =="
wait_for 30 "both DHCP leases" sh -c 'ip -4 addr show wan1 | grep -q 192.0.2.2 && ip -4 addr show wan2 | grep -q 198.51.100.2'
if [ "$failed" != 0 ]; then
	tail -20 /tmp/router.log /tmp/isp1.log
	echo; echo "passed: $pass  failed: $failed"; exit 1
fi
wait_for 20 "ISP1 active" sh -c '[ "$(bgprouter cli -c "show wan uplinks" | grep "^ISP1 " | awk "{print \$3}")" = active ]'
check "ISP2 stands by for IPv4 (metric 2)" sh -c 'bgprouter cli -c "show wan uplinks" | grep "^ISP2 " | grep -q -- " - "'
check "table of ISP1 follows the DHCP gateway" sh -c 'ip route show table 1000301 | grep -q "default via 192.0.2.1 dev wan1"'
check "table of ISP2 follows the DHCP gateway" sh -c 'ip route show table 1000302 | grep -q "default via 198.51.100.1 dev wan2"'
check "the DHCP clients install no default route of their own" sh -c '! ip route show default | grep -q "proto dhcp\|metric 254"'
check "main table default route through ISP1" sh -c 'ip route show default | grep -q "via 192.0.2.1 dev wan1"'
check "ip rules 621/631/641" sh -c 'ip rule | grep -q "^621:.*fwmark 0x1000000/0x7000000 lookup main suppress_prefixlength 0" && ip rule | grep -q "^631:.*lookup 1000301" && ip rule | grep -q "^641:.*oif wan1 lookup 1000301"'
check "nftables table" nft list table inet bgprouter_mwan
wait_for 20 "probes bound to each uplink: both tracks up" sh -c 'bgprouter cli -c "show track 1" | grep -q "is Up" && bgprouter cli -c "show track 2" | grep -q "is Up"'
check "show wan uplinks detail" sh -c 'bgprouter cli -c "show wan uplinks detail" | grep -q "DHCP client bound"'

hold start
echo "== failover order: all new connections on ISP1 =="
reset_counts
burst 20
check "20 flows through ISP1, none through ISP2" sh -c "[ $(count isp1 1) -ge 20 ] && [ $(count isp2 1) = 0 ]"
check "NAT to ISP1's address (nothing un-NATed upstream)" sh -c "[ $(count isp1 4) = 0 ]"

echo "== long-lived connection =="
reset_counts
(i=0; while [ $i -lt 400 ]; do echo ping; sleep 0.5; i=$((i + 1)); done) | ns lan nc 203.0.113.10 7000 &
longpid=$!
sleep 3
check "long-lived TCP connection through ISP1" sh -c "[ $(count isp1 2) -gt 2 ] && [ $(count isp2 2) = 0 ]"
check "its connection mark is ISP1's" sh -c 'bgprouter api "/api/conntrack?dport=7000" | grep -q "mark.: 16777216"'

echo "== weighted balancing (both metric 1, weights 3:1) =="
conf "wan uplink ISP2" " no metric" "wan uplink ISP1" " weight 3"
wait_for 10 "both active" sh -c 'bgprouter cli -c "show wan uplinks" | grep "^ISP2 " | grep -q " active "'
reset_counts
# 300 flows: at a true 3:1 split ISP1 gets 225 +- 7.5, so "at least twice ISP2" (200)
# fails by chance about once in 2000 runs; with 80 flows it was about once in 25.
burst 300
a=$(count isp1 1); b=$(count isp2 1)
echo "    ISP1 $a flows, ISP2 $b flows"
check "both uplinks carry new flows" sh -c "[ $a -gt 0 ] && [ $b -gt 0 ]"
check "about 3:1 (ISP1 at least twice ISP2)" sh -c "[ $a -ge $((2 * b)) ]"
check "main table: weighted multipath" sh -c 'ip route show default | grep -q "nexthop via 192.0.2.1 dev wan1 weight 3" && ip route show default | grep -q "nexthop via 198.51.100.1 dev wan2 weight 1"'
sleep 2
check "persistence: the long-lived connection stays on ISP1" sh -c "[ $(count isp2 2) = 0 ] && [ $(count isp1 2) -gt 0 ]"
check "show wan uplinks shows the weights" sh -c 'bgprouter cli -c "show wan uplinks" | grep "^ISP1 " | grep -q "75%"'

echo "== per-source hashing =="
conf "wan load-balance hash source-address"
sleep 2
reset_counts
burst 30 10.1.0.10
a=$(count isp1 1); b=$(count isp2 1)
check "one client keeps one uplink" sh -c "[ $a = 0 ] || [ $b = 0 ]"
conf "no wan load-balance hash source-address"

echo "== upstream failure: ISP1's Ethernet stays up =="
ip -n isp1 link set ul down
wait_for 15 "ISP1 down by its probe (track 1)" sh -c 'bgprouter cli -c "show wan uplinks" | grep "^ISP1 " | grep -q "down.*track 1 down"'
check "link of wan1 still up" sh -c 'ip link show wan1 | grep -q "state UP"'
check "ISP1's connections flushed" sh -c '! bgprouter api "/api/conntrack?dport=7000" | grep -q "mark.: 16777216"'
check "default route through ISP2 only" sh -c 'ip route show default | grep -q "via 198.51.100.1 dev wan2" && ! ip route show default | grep -q wan1'
reset_counts
burst 20
check "new flows through ISP2 only" sh -c "[ $(count isp2 1) -ge 20 ] && [ $(count isp1 1) = 0 ]"
check "ISP1's probe still leaves through wan1 (its table)" sh -c 'ip route show table 1000301 | grep -q "default via 192.0.2.1"'
check "log names the failed uplink" grep -q "multi-wan uplink down.*ISP1" /tmp/router.log

echo "== recovery =="
ip -n isp1 link set ul up
ip -n isp1 -6 addr add 2001:db8:91:1::1/64 dev ul nodad 2>/dev/null # link down flushed it
ip -n isp1 route replace default via 10.91.1.2
ip -n isp1 -6 route replace default via 2001:db8:91:1::2
wait_for 20 "ISP1 active again" sh -c 'bgprouter cli -c "show wan uplinks" | grep "^ISP1 " | grep -q " active "'
reset_counts
burst 40
check "new flows use ISP1 again" sh -c "[ $(count isp1 1) -gt 0 ]"
(i=0; while [ $i -lt 400 ]; do echo ping; sleep 0.5; i=$((i + 1)); done) | ns lan nc -s 10.1.0.11 203.0.113.10 7000 &
long2=$!
sleep 2

echo "== link failure of ISP2 =="
before1=$(count isp1 2); before2=$(count isp2 2)
ip link set wan2 down
wait_for 10 "ISP2 down (link down)" sh -c 'bgprouter cli -c "show wan uplinks" | grep "^ISP2 " | grep -q "link down"'
reset_counts
burst 20
check "new flows through ISP1 only" sh -c "[ $(count isp1 1) -ge 20 ] && [ $(count isp2 1) = 0 ]"
ip link set wan2 up
ip addr add 2001:db8:2::2/64 dev wan2 nodad 2>/dev/null
wait_for 20 "ISP2 back" sh -c 'bgprouter cli -c "show wan uplinks" | grep "^ISP2 " | grep -q " active "'

echo "== IPv6 =="
reset_counts
j=0; while [ $j -lt 20 ]; do ns lan ping -6 -c 1 -W 1 2001:db8:99::11 >/dev/null 2>&1; j=$((j + 1)); done
a=$(count isp1 3); b=$(count isp2 3)
echo "    ISP1 $a, ISP2 $b IPv6 flows"
check "IPv6 flows balanced over both uplinks" sh -c "[ $a -gt 0 ] && [ $b -gt 0 ]"
check "IPv6 default route multipath" sh -c 'ip -6 route show default | grep -q "2001:db8:1::1" && ip -6 route show default | grep -q "2001:db8:2::1"'

echo "== repeated link flaps, IPv4 and IPv6 =="
mp4='ip route show default | grep -q "nexthop via 192.0.2.1 dev wan1" && ip route show default | grep -q "nexthop via 198.51.100.1 dev wan2"'
mp6='ip -6 route show default | grep -q "2001:db8:1::1" && ip -6 route show default | grep -q "2001:db8:2::1"'
for n in 1 2 3; do
  for dev in wan2 wan1; do
    isp=ISP${dev#wan}
    ip link set $dev down
    wait_for 10 "flap $n: $isp down" sh -c "bgprouter cli -c 'show wan uplinks' | grep '^$isp ' | grep -q 'link down'"
    check "flap $n: $isp gone from the IPv4 and IPv6 defaults" sh -c "! ip route show default | grep -q 'dev $dev' && ! ip -6 route show default | grep -q 'dev $dev'"
    ip link set $dev up
    ip addr add 2001:db8:${dev#wan}::2/64 dev $dev nodad 2>/dev/null # the lab's address, not the router's
    wait_for 20 "flap $n: $isp back" sh -c "bgprouter cli -c 'show wan uplinks' | grep '^$isp ' | grep -q ' active '"
    wait_for 10 "flap $n: IPv4 and IPv6 multipath after $dev came back" sh -c "$mp4 && $mp6"
    sleep 5 # a track that fails after the link returns would take the uplink out again here
    check "flap $n: still multipath 5 s later ($dev)" sh -c "$mp4 && $mp6"
  done
done

hold ipv6
echo "== DHCPv6 prefix delegation on both uplinks =="
conf "interface wan1" " ipv6 dhcp client pd hint ::/56" "interface wan2" " ipv6 dhcp client pd hint ::/56" \
	"interface lan" " ipv6 address dhcp-pd subnet-id 1" " ipv6 nd ra" " ipv6 nd ra interval 4"
wait_for 60 "a prefix from each ISP (show wan uplinks detail)" sh -c 'o=$(bgprouter cli -c "show wan uplinks detail"); echo "$o" | grep -q "Delegated prefix 2001:db8:100::/56, preferred" && echo "$o" | grep -q "Delegated prefix 2001:db8:200::/56, preferred"'
wait_for 20 "both uplinks active" sh -c '[ $(bgprouter cli -c "show wan uplinks" | grep -c " active ") = 2 ]'
check "source rules for both prefixes (602/612 and 601/611)" sh -c 'r=$(ip -6 rule); echo "$r" | grep -q "^611:.*from 2001:db8:100::/56 lookup 1000301" && echo "$r" | grep -q "^612:.*from 2001:db8:200::/56 lookup 1000302" && echo "$r" | grep -q "^601:.*from 2001:db8:100::/56 lookup main suppress_prefixlength 0"'
wait_for 30 "the LAN host has an address from each prefix (SLAAC, after DAD)" sh -c 'a=$(ip -n lan -6 addr show dev eth0 | grep -v tentative); echo "$a" | grep -q "inet6 2001:db8:100:1:" && echo "$a" | grep -q "inet6 2001:db8:200:1:"'
a1=$(ip -n lan -6 addr show dev eth0 | sed -n 's/.*inet6 \(2001:db8:100:1:[^/]*\).*/\1/p' | head -1)
a2=$(ip -n lan -6 addr show dev eth0 | sed -n 's/.*inet6 \(2001:db8:200:1:[^/]*\).*/\1/p' | head -1)
echo "    host addresses $a1 $a2"
reset_counts
check "source routing: from ISP1's prefix out through ISP1" sh -c "ip netns exec lan ping -6 -c 5 -i 0.2 -W 1 -I $a1 2001:db8:99::11"
check "source routing: from ISP2's prefix out through ISP2" sh -c "ip netns exec lan ping -6 -c 5 -i 0.2 -W 1 -I $a2 2001:db8:99::11"
p1=$(count isp1 5); p2=$(count isp2 6); x1=$(count isp1 6); x2=$(count isp2 5)
echo "    ISP1 saw $p1 from its prefix and $x1 from ISP2's; ISP2 $p2 and $x2"
check "each prefix only through its own ISP" sh -c "[ $p1 -ge 5 ] && [ $p2 -ge 5 ] && [ $x1 = 0 ] && [ $x2 = 0 ]"
check "address selection: ISP2's address towards 2001:db8:2ff::1" sh -c "ip -n lan -6 route get 2001:db8:2ff::1 | grep -q 'src $a2'"
hold pd
ip link set wan2 down
wait_for 10 "ISP2 down (link down)" sh -c 'bgprouter cli -c "show wan uplinks" | grep "^ISP2 " | grep -q "link down"'
wait_for 15 "ISP2's LAN prefix deprecated on the host" sh -c "ip -n lan -6 addr show dev eth0 | grep -A1 'inet6 $a2/' | grep -q deprecated"
check "ISP1's LAN prefix still preferred" sh -c "! ip -n lan -6 addr show dev eth0 | grep -A1 'inet6 $a1/' | grep -q deprecated"
check "show wan uplinks detail: deprecated" sh -c 'bgprouter cli -c "show wan uplinks detail" | grep -q "2001:db8:200::/56, deprecated on the LANs"'
check "log: LAN prefixes deprecated" grep -q "LAN prefixes of a failed uplink deprecated.*ISP2" /tmp/router.log
check "address selection avoids the deprecated address" sh -c "! ip -n lan -6 route get 2001:db8:2ff::1 | grep -q 'src $a2'"
check "new connections from ISP1's prefix still work" ip netns exec lan ping -6 -c 2 -W 1 -I "$a1" 2001:db8:99::11
ip link set wan2 up
ip addr add 2001:db8:2::2/64 dev wan2 nodad 2>/dev/null
wait_for 20 "ISP2 back" sh -c 'bgprouter cli -c "show wan uplinks" | grep "^ISP2 " | grep -q " active "'
wait_for 15 "ISP2's LAN prefix preferred again" sh -c "ip -n lan -6 addr show dev eth0 | grep -A1 'inet6 $a2/' | grep -q 'preferred_lft [1-9]'"
check "address selection uses ISP2's address again" sh -c "ip -n lan -6 route get 2001:db8:2ff::1 | grep -q 'src $a2'"
wait_for 15 "from ISP2's prefix through ISP2 again" ip netns exec lan ping -6 -c 2 -W 1 -I "$a2" 2001:db8:99::11

echo "== DHCP gateway change =="
sed -i 's/default-router 192.0.2.1/default-router 192.0.2.254/' /tmp/isp1.conf
ip -n isp1 addr add 192.0.2.254/24 dev eth0
ns isp1 bgprouter api -a /run/isp1.sock -X POST -d @/tmp/isp1.conf /api/config >/dev/null 2>&1
wait_for 90 "ISP1's table follows the new DHCP gateway" sh -c 'ip route show table 1000301 | grep -q "default via 192.0.2.254"'

echo "== removal =="
kill $longpid $long2 2>/dev/null
conf "interface wan1" " no ipv6 dhcp client pd" "interface wan2" " no ip address dhcp" " no ipv6 dhcp client pd" "interface lan" " no ipv6 address dhcp-pd subnet-id 1" "exit" "no wan uplink ISP1" "no wan uplink ISP2"
sleep 3
check "nftables table removed" sh -c '! nft list table inet bgprouter_mwan'
check "rules removed" sh -c '! ip rule | grep -qE "^6[0-4][0-9]:" && ! ip -6 rule | grep -qE "^6[0-4][0-9]:"'
check "tables flushed" sh -c '[ -z "$(ip route show table 1000301)" ] && [ -z "$(ip route show table 1000302)" ]'
hold end
kill $rpid $sinks 2>/dev/null
wait $rpid 2>/dev/null
echo
echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ]
