# Runs inside a router container: stateful NAT64 between an IPv6-only LAN and an
# IPv4 WAN, first in the default VRF and then with both interfaces in a VRF.
# Used by verify.sh. $1 is "plain" or "vrf".
mode=$1
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $mode: $n"; else echo "  FAIL  $mode: $n"; fi; }
for side in lan wan; do
  ip netns add $side
  ip link add ${side}0 type veth peer name eth0 netns $side
  ip link set ${side}0 up
  ip netns exec $side ip link set lo up
  ip netns exec $side ip link set eth0 up
done
vrfdef= vrfif= vrf= dev=nat64 route="ip route 192.0.2.0 255.255.255.0 10.2.0.2"
if [ "$mode" = vrf ]; then
  vrfdef='vrf definition isp'; vrfif=' vrf forwarding isp'; vrf=' vrf isp'; dev=nat64-isp
  route="ip route vrf isp 192.0.2.0 255.255.255.0 10.2.0.2"
fi
cat >/tmp/r.cfg <<CFG
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
!
$vrfdef
!
interface lan0
$vrfif
 ipv6 address 2001:db8:1::1/64
 nat64 enable
!
interface wan0
$vrfif
 ip address 10.2.0.1/24
 nat64 enable
!
$route
!
ipv6 access-list LAN6
 deny ipv6 host 2001:db8:1::66 any
 permit ipv6 2001:db8:1::/64 any
!
nat64 prefix stateful 64:ff9b::/96
nat64 v6v4 list LAN6 interface wan0$vrf overload
nat64 v6v4 static 2001:db8:1::80 10.2.0.80$vrf
end
CFG
bgprouter -config /tmp/r.cfg >/tmp/router.log 2>&1 &
sleep 4
ip netns exec lan ip -6 addr add 2001:db8:1::2/64 dev eth0 nodad
# the others only when asked for (-I): deprecated addresses are not chosen as a source
for a in 66 80; do ip netns exec lan ip -6 addr add 2001:db8:1::$a/64 dev eth0 nodad preferred_lft 0; done
ip netns exec lan ip -6 route add default via 2001:db8:1::1
ip netns exec wan ip addr add 10.2.0.2/24 dev eth0
ip netns exec wan ip addr add 192.0.2.80/32 dev lo
# the IPv4 side has no route to the internal range: only translated packets come back
S=64:ff9b::c000:250 # 192.0.2.80
cli() { bgprouter cli "$@" 2>&1; }
cfg() { { bgprouter cli -c "configure terminal" "$@" -c end; } >/tmp/cli.log 2>&1; }
seen() { # seen PROTO-MATCH SOURCE CMD...: the source address the IPv4 host sees
  m=$1 src=$2; shift 2
  ip netns exec wan sh -c 'nft flush ruleset; nft add table ip seen; nft add chain ip seen in "{ type filter hook input priority -10; }"'
  ip netns exec wan nft add rule ip seen in ip saddr "$src" $m counter
  "$@"
  ip netns exec wan nft list table ip seen | grep -q "counter packets [1-9]"
}
no() { ! "$@"; }
counter() { cli -c "show nat64 statistics" | sed -n "s/.*$1 \([0-9]*\).*/\1/p" | head -1; }
more_than() { [ "${1:-0}" -gt "$2" ]; }

head -c 3000000 /dev/urandom >/tmp/blob
sum=$(md5sum </tmp/blob)
download() { [ "$(timeout 30 ip netns exec lan nc -w 5 $S 81 </dev/null | md5sum)" = "$sum" ]; }
upload() { # the server renames what it received once the connection ends
  rm -f /tmp/up
  timeout 30 ip netns exec lan nc -w 3 $S 82 </tmp/blob
  for i in 1 2 3 4 5; do [ -f /tmp/up ] && break; sleep 1; done
  [ "$(md5sum </tmp/up)" = "$sum" ]
}
ip netns exec wan sh -c 'while true; do echo hello | nc -l -p 80; done' >/dev/null 2>&1 &
ip netns exec wan sh -c 'while true; do nc -l -p 81 </tmp/blob; done' >/dev/null 2>&1 &
ip netns exec wan sh -c 'while true; do nc -l -p 82 </dev/null >/tmp/up.part; mv /tmp/up.part /tmp/up; done' >/dev/null 2>&1 &
sleep 1

check "ping an IPv4 host through 64:ff9b::/96" ip netns exec lan ping -6 -c3 -W2 $S
check "the IPv4 host sees the outside address" seen "icmp type echo-request" 10.2.0.1 ip netns exec lan ping -6 -c2 -W2 $S
check "the device is up" sh -c "ip link show dev $dev | grep -q UP"
[ "$mode" = vrf ] && check "the device is in the VRF" sh -c "ip link show dev $dev | grep -q 'master isp'"
check "the kernel fast path is attached" sh -c "bgprouter cli -c 'show nat64 statistics' | grep -q 'Kernel fast path: ebpf'"
check "tc egress program on the device" sh -c "tc filter show dev $dev egress | grep -q 'bpf.*direct-action'"
check "show nat64 translations lists the host" sh -c "bgprouter cli -c 'show nat64 translations' | grep -Eq '2001:db8:1::2 +198\.18\.'"
check "show nat64 translations lists the static mapping" sh -c "bgprouter cli -c 'show nat64 translations' | grep -Eq '2001:db8:1::80 +10\.2\.0\.80 +static'"
check "TCP through NAT64" sh -c "timeout 20 ip netns exec lan nc -w 3 $S 80 </dev/null | grep -q hello"
check "3 MB download intact" download
check "3 MB upload intact" upload
# compared with what user space did, not with a number: how many packets 3 MB are depends on
# how many the kernel merges into one
stats=$(cli -c "show nat64 statistics")
most() { # most DIRECTION: the kernel translated at least ten times what user space did
  k=$(echo "$stats" | sed -n "s/^ *Kernel: .*$1 \([0-9]*\).*/\1/p")
  u=$(echo "$stats" | sed -n "s/^ *User space: .*$1 \([0-9]*\) of.*/\1/p")
  echo "        $1: kernel ${k:-none}, user space ${u:-none}" >&3
  [ "${k:-0}" -ge 40 ] && [ "$k" -ge $((${u:-$k} * 10)) ]
}
exec 3>&1
check "most packets were translated in the kernel" most "IPv6->IPv4"
check "and in both directions" most "IPv4->IPv6"
check "UDP through NAT64" seen "udp dport 5000" 10.2.0.1 sh -c "echo x | timeout 10 ip netns exec lan nc -u -w 1 $S 5000"
check "a source the access list denies is not translated" no ip netns exec lan ping -6 -I 2001:db8:1::66 -c2 -W2 $S
check "and is counted" more_than "$(counter 'access list')" 0
check "an IPv4 host reaches the static IPv6 host" ip netns exec wan ping -I 192.0.2.80 -c2 -W2 10.2.0.80
check "the router answers ARP for the static address" sh -c "ip netns exec wan ip neigh show 10.2.0.80 | grep -q lladdr"
check "the static host leaves as its own address" seen "icmp type echo-request" 10.2.0.80 ip netns exec lan ping -6 -I 2001:db8:1::80 -c2 -W2 $S
check "private IPv4 under the well-known prefix is refused" no ip netns exec lan ping -6 -c1 -W2 64:ff9b::a02:2

# path MTU: a narrower uplink must be discovered through the translator
ip link set wan0 mtu 1400
# a big ping draws "fragmentation needed" from the router's private address, which
# must come back as Packet Too Big (MTU + 20) even under the well-known prefix; the
# fragmented echo requests that follow are not translated (RFC 7915), TCP is
ip netns exec lan ping -6 -s 1400 -c 2 -W 2 $S >/dev/null 2>&1
check "a big ping teaches the host the path MTU" sh -c "ip netns exec lan ip -6 route get $S | grep -q 'mtu 1420'"
check "upload over the narrower uplink intact" upload
check "download over the narrower uplink intact" download
ip link set wan0 mtu 1500

# a network-specific prefix on the running router: devices stay, bindings stay
cfg -c "nat64 prefix stateful 2001:db8:64::/96"
check "a new prefix is used at once" ip netns exec lan ping -6 -c2 -W2 2001:db8:64::c000:250
check "and the old one is gone" no ip netns exec lan ping -6 -c1 -W2 $S
check "the binding survived the change" sh -c "bgprouter cli -c 'show nat64 translations' | grep -Eq '2001:db8:1::2 +198\.18\.'"
check "private IPv4 under a network-specific prefix is fine" ip netns exec lan ping -6 -c2 -W2 2001:db8:64::a02:2
cfg -c "no nat64 prefix stateful 2001:db8:64::/96"
check "without a prefix the device goes" no ip link show dev $dev
check "and nothing is translated" no ip netns exec lan ping -6 -c1 -W2 2001:db8:64::c000:250
cfg -c "nat64 prefix stateful 64:ff9b::/96"
check "back again" ip netns exec lan ping -6 -c2 -W2 $S

# queues for received traffic on both ports: the translator is before them on one, and the
# device it hands packets to is behind them on the other
cfg -c "policy-map INQ" -c "class class-default" -c "shape average 200000000" -c "fair-queue" -c exit -c exit \
  -c "interface lan0" -c "service-policy input INQ" -c "interface wan0" -c "service-policy input INQ"
sleep 3
queued() { tc -s qdisc show dev ifb-$1 | grep -A1 ' root ' | grep -Eq 'Sent [1-9]'; }
check "with queues for received traffic: ping" ip netns exec lan ping -6 -c3 -W2 $S
check "... download intact" download
check "... upload intact" upload
check "... packets from the IPv6 side were in the queues" queued lan0
check "... from the IPv4 side too" queued wan0
cfg -c "interface lan0" -c "no service-policy input INQ" -c "interface wan0" -c "no service-policy input INQ"
check "... and without them again" ip netns exec lan ping -6 -c3 -W2 $S
check "router log: no errors" sh -c "! grep -E 'level=(ERROR|WARN)' /tmp/router.log"
kill %1 %2 %3 %4 2>/dev/null
