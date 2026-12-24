#!/bin/bash
# 6rd (RFC 5969): the router under test as a customer, Linux sit devices as the border relay
# and as another customer, dnsmasq handing out DHCP option 212.
#
#  lan --lan0-- [router] --wan0 (IPv4 only)-- isp --+-- br (sit) --+-- inet  3fff:99::7
#                                                  +-- ce2 (sit)  2001:db8:6465:200::/56
cd /lab/scenarios || exit 1
. ./lib.sh
link() { ip ${2:+-n $2} link add "$1" type veth peer name "$3" netns ${4:-$$}
  ${2:+ip netns exec $2} ip link set "$1" up; ${4:+ip netns exec $4} ip link set "$3" up; }
S6=3fff:99::7 P=2001:db8:6464:200 L=2001:db8:6464:201
ip link set lo up
for ns in lan isp br inet ce2; do ip netns add $ns; nsx $ns ip link set lo up
  nsx $ns sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.default.accept_dad=0; done
for ns in br ce2; do nsx $ns sysctl -qw net.ipv6.conf.all.forwarding=1; done
link lan0 "" eth0 lan
link wan0 "" acc isp
link tb isp eth0 br
link tc isp eth0 ce2
link nat0 br eth0 inet
nsx lan sysctl -qw net.ipv6.conf.eth0.accept_ra=1
nsx isp ip addr add 10.100.100.1/24 dev acc
nsx isp ip addr add 10.0.0.254/24 dev tb
nsx isp ip addr add 10.100.101.1/24 dev tc
nsx br ip addr add 10.0.0.1/24 dev eth0
nsx br ip addr add 10.0.0.9/24 dev eth0
nsx br ip route add default via 10.0.0.254
nsx ce2 ip addr add 10.100.101.2/24 dev eth0
nsx ce2 ip route add default via 10.100.101.1
nsx br ip -6 addr add 3fff:99::1/64 dev nat0 nodad
nsx inet ip -6 addr add $S6/64 dev eth0 nodad
nsx inet ip -6 route add default via 3fff:99::1
relay() { # relay ADDRESS: the border relay is there
  nsx br ip link del rd 2>/dev/null
  nsx br ip link add rd type sit mode ip6ip local $1 6rd-prefix 2001:db8::/32 6rd-relay_prefix 10.0.0.0/8 ttl 64
  nsx br ip link set rd up mtu 1480
  nsx br ip -6 route add 2001:db8::/32 dev rd
}
relay 10.0.0.1
nsx ce2 ip link add rd type sit mode ip6ip local 10.100.101.2 6rd-prefix 2001:db8::/32 6rd-relay_prefix 10.0.0.0/8 ttl 64
nsx ce2 ip link set rd up mtu 1480
nsx ce2 ip -6 addr add 2001:db8:6465:200::1/128 dev lo
nsx ce2 ip -6 route add 2001:db8::/32 dev rd src 2001:db8:6465:200::1
dhcp() { # dhcp [RELAY]: the DHCP server, with option 212 when there is a relay
  [ -n "$dpid" ] && kill $dpid && wait $dpid 2>/dev/null
  local o=()
  [ -n "$1" ] && o=(--dhcp-option-force=212,08:20:20:01:0d:b8:00:00:00:00:00:00:00:00:00:00:00:00:$1)
  ip netns exec isp dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --interface=acc --bind-interfaces --user=root --dhcp-authoritative \
    --dhcp-leasefile=/tmp/leases --dhcp-range=10.100.100.2,10.100.100.3,2m --dhcp-host=${ADDRMAC:-02:00:00:00:01:01},${ADDR:-10.100.100.2} --dhcp-option=3,10.100.100.1 "${o[@]}" >/tmp/dnsmasq.log 2>&1 &
  dpid=$!
}
ip link set wan0 down; ip link set wan0 address 02:00:00:00:01:01; ip link set wan0 up
cat >/tmp/r.conf <<'EOC'
hostname cpe
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
ipv6 general-prefix ISP 6rd Tunnel1
interface wan0
 ip address dhcp
!
interface lan0
 ipv6 address ISP ::1:0:0:0:1/64
 ipv6 nd ra
 ipv6 nd ra interval 4
!
interface Tunnel1
 ipv6 address ISP ::1/128
 tunnel mode ipv6ip 6rd
 tunnel source wan0
 tunnel 6rd dhcp
!
firewall
 input-policy drop
!
ipv6 route ::/0 Tunnel1
end
EOC
start() { bgprouter -config /tmp/r.conf >>/tmp/r.log 2>&1 & rpid=$!; wait_router || { cat /tmp/r.log; exit 1; }; }
trap '[ "$fail" = 0 ] || { echo "== router"; tail -40 /tmp/r.log; cli -c "show tunnel" -c "show wan" -c "show ipv6 route"; ip -d addr show dev Tunnel1; ip -6 route; nft list tables; nft list table ip bgprouter_6rd_Tunnel1
  nsx lan ip -6 addr; nsx lan ip -6 route; tail -5 /tmp/dnsmasq.log; nsx br ip -s link show dev rd; }; pkill bgprouter; pkill dnsmasq' EXIT
head -c 3000000 /dev/urandom >/tmp/blob
sum=$(md5sum </tmp/blob)
nsx inet sh -c 'while true; do nc -6 -l -p 81 -N </tmp/blob; done' >/dev/null 2>&1 &
nsx inet sh -c 'while true; do nc -6 -l -p 82 </dev/null >/tmp/up.part; mv /tmp/up.part /tmp/up; done' >/dev/null 2>&1 &
nsx inet socat UDP6-LISTEN:5000,bind=[$S6],fork EXEC:cat >/dev/null 2>&1 &
download() { [ "$(nsx lan timeout 40 nc -w 5 $S6 81 </dev/null | md5sum)" = "$sum" ]; }
upload() { rm -f /tmp/up; nsx lan timeout 40 nc -N -w 5 $S6 82 </tmp/blob
  for i in 1 2 3 4 5; do [ -f /tmp/up ] && break; sleep 1; done; [ "$(md5sum </tmp/up)" = "$sum" ]; }
udp() { [ "$(head -c "$1" /tmp/blob | base64 -w0 | head -c "$1" | nsx lan socat -t3 -b9000 - UDP6:[$S6]:5000,shut-none | wc -c)" = "$1" ]; }
ping6() { nsx lan ping -6 -c2 -W2 "$@"; }
tun() { cli -c "show tunnel" | grep -q "$@"; }
down() { ip link show dev Tunnel1 && ! ip link show dev Tunnel1 | grep -q '[<,]UP[,>]'; }

section "6rd: from DHCP option 212"
dhcp
start
wait_for 40 "a lease" sh -c 'ip addr show dev wan0 | grep -q 10.100.100.2/24'
check "without the option the interface is down" down
check "and says why" tun "has not sent the 6rd option (212)"
dhcp 0a:00:00:01
wait_for 90 "the option comes with the next renewal" tun "uplink wan0, IPv4 source 10.100.100.2, far end 10.0.0.1 from DHCP, IPv6 MTU 1480"
check "the customer's prefix" tun "delegated prefix $P::/56"
check "show tunnel 6rd" sh -c 'bgprouter cli -c "show tunnel 6rd" | grep -q "V4 Common Prefix Length: 8, Value: 10.0.0.0"'
check "show tunnel 6rd destination" sh -c 'bgprouter cli -c "show tunnel 6rd destination 2001:db8:6465:200::/56" | grep -q "Destination: 10.100.101.2"'
wait_for 10 "the LAN is numbered" sh -c "ip -6 addr show dev lan0 | grep -q '$L::1/64'"
wait_for 20 "and advertised" sh -c "ip netns exec lan ip -6 addr show dev eth0 | grep -q '$L:'"
check "the rest of the prefix is unreachable" sh -c "ip -6 route show type unreachable | grep -q $P::/56"

section "6rd: traffic"
wait_for 20 "ping through the border relay" ping6 $S6
check "UDP" udp 500
check "3 MB download intact" download
check "3 MB upload intact" upload
check "the longest packet passes" ping6 -M do -s 1432 $S6
check "the host learns the MTU" sh -c "ip netns exec lan ping -6 -M do -s 1433 -c1 -W2 $S6 2>&1 | grep -qi 'mtu.*1480' || ip netns exec lan ip -6 route get $S6 | grep -q 'mtu 1480'"
# IPv6 hosts fragment themselves, so the MTU has to be known: a first datagram would be lost
check "UDP in fragments" udp 4000
nsx br ip link set rd down
check "another customer directly, without the relay" ping6 2001:db8:6465:200::1
nsx br ip link set rd up; nsx br ip -6 route replace 2001:db8::/32 dev rd
check "the router itself" ping -6 -c2 -W2 $S6

section "6rd: spoofing"
dropped() { nft list table ip bgprouter_6rd_Tunnel1 | sed -n 's/.*counter packets \([0-9]*\) .*/\1/p'; }
seen() { nsx lan timeout 4 tcpdump -c1 -ni eth0 "ip6 src $1" 2>/dev/null | grep -q .; }
LANH=$(nsx lan ip -6 -o addr show dev eth0 scope global | sed -n 's/.*inet6 \([^/]*\).*/\1/p' | head -1)
nsx ce2 ip link add fake type sit mode ip6ip local 10.100.101.2 remote 10.100.100.2 ttl 64
nsx ce2 ip link set fake up
nsx ce2 ip -6 addr add 3fff:99::66/128 dev lo
nsx ce2 ip -6 addr add 2001:db8:6466:200::1/128 dev lo
nsx ce2 ip -6 route add $LANH/128 dev fake
seen 3fff:99::66 & p=$!; sleep 1
nsx ce2 ping -6 -c2 -W1 -I 3fff:99::66 $LANH >/dev/null
refuse "a customer cannot send for the Internet" wait $p
check "it is counted" [ "$(dropped)" -ge 2 ]
seen 2001:db8:6466:200::1 & p=$!; sleep 1
nsx ce2 ping -6 -c2 -W1 -I 2001:db8:6466:200::1 $LANH >/dev/null
refuse "nor for another customer" wait $p
seen 2001:db8:6465:200::1 & p=$!; sleep 1
nsx ce2 ping -6 -c2 -W1 -I 2001:db8:6465:200::1 $LANH >/dev/null
check "but for itself" wait $p
nsx ce2 ip link del fake

section "6rd: changes while it runs"
relay 10.0.0.9
dhcp 0a:00:00:09
wait_for 90 "another border relay" tun "far end 10.0.0.9"
wait_for 20 "traffic goes on" ping6 $S6
relay 10.0.0.1
cfg "interface Tunnel1" "no tunnel 6rd dhcp" "tunnel 6rd prefix 2001:db8::/32" "tunnel 6rd ipv4 prefix-len 8" "tunnel 6rd br 10.0.0.1" >/tmp/cfg.out
wait_for 20 "configured as on IOS" tun "far end 10.0.0.1 from configuration"
wait_for 20 "traffic goes on" ping6 $S6
nsx isp ip addr flush dev acc; nsx isp ip addr add 10.100.100.1/24 dev acc
cfg "interface wan0" "no ip address dhcp" "ip address 10.100.100.77 255.255.255.0" >/tmp/cfg.out
cfg "ip route 10.0.0.0 255.0.0.0 10.100.100.1" >>/tmp/cfg.out
wait_for 20 "a new IPv4 address is a new prefix" tun "delegated prefix 2001:db8:6464:4d00::/56"
wait_for 20 "the LAN is renumbered" sh -c 'ip -6 addr show dev lan0 | grep -q 2001:db8:6464:4d01::1/64 && ! ip -6 addr show dev lan0 | grep -q 2001:db8:6464:201::1'
wait_for 30 "hosts have the new prefix, and traffic" sh -c "ip netns exec lan ip -6 addr show dev eth0 | grep -q 2001:db8:6464:4d01: && ip netns exec lan ping -6 -c1 -W2 $S6"
cli -c "write memory" >/dev/null
kill -9 $rpid; wait $rpid 2>/dev/null
start
wait_for 60 "traffic after a crash" ping6 $S6
cfg "no interface Tunnel1" >/dev/null
check "removal takes the device and the table" sh -c '! ip link show dev Tunnel1 && ! nft list tables | grep -q bgprouter_6rd'
check "and the LAN's address" sh -c '! ip -6 addr show dev lan0 | grep -q 2001:db8:6464'
check "no errors in the log" sh -c '! grep -E "level=ERROR|panic" /tmp/r.log'
summary
