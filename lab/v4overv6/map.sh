#!/bin/bash
# MAP-E and MAP-T customer edges against bgprouter as the border relay, with the rules from
# Kea (RFC 7598) or configured, and a second customer. lab/vpp/map.sh has VPP as the relay.
#
#   isp --tb-- br [bgprouter] --br0-- inet        isp --acc2-- ce2 [bgprouter] --lan2-- host2
#
# Rule: 2001:db8:100::/48 has 192.0.2.0/28 (MAP-T) or 192.0.2.16/28 (MAP-E), 16 customers an
# address. 2001:db8:100:3400::/56 is address 3, port set 4: 1280-1343, 2304-2367, ...
PD=2001:db8:100:3400::
. /lab/v4overv6/net.sh
for ns in br ce2 lan2; do ip netns add $ns; nsx $ns ip link set lo up; done
link tb isp eth0 br
link nat0 br br0 inet
link acc2 isp wan0 ce2
link lan0 ce2 eth0 lan2
nsx inet ip addr add 203.0.113.49/28 dev br0
nsx inet ip route add 192.0.2.0/27 via 203.0.113.50
nsx isp ip -6 addr add 2001:db8:c::1/64 dev tb nodad
nsx isp ip -6 addr add 2001:db8:8::1/64 dev acc2 nodad
nsx isp ip -6 route add 2001:db8:cc::/48 via 2001:db8:c::2
nsx isp ip -6 route add 2001:db8:100:5600::/56 via 2001:db8:8::2
nsx lan2 ip addr add 192.168.2.10/24 dev eth0
nsx lan2 ip route add default via 192.168.2.1
domains='nat64 map-t domain 1
 default-mapping-rule 2001:db8:cc:1::/64
 basic-mapping-rule
  ipv6-prefix 2001:db8:100::/48
  ipv4-prefix 192.0.2.0/28
  port-parameters share-ratio 16 start-port 1024
!
nat64 map-e domain 1
 border-relay 2001:db8:cc::1
 basic-mapping-rule
  ipv6-prefix 2001:db8:100::/48
  ipv4-prefix 192.0.2.16/28
  port-parameters share-ratio 16 start-port 1024
 forwarding-mapping-rule 1
  ipv6-prefix 2001:db8:100::/48
  ipv4-prefix 192.0.2.16/28
  port-parameters share-ratio 16 start-port 1024
!'
other() { # other NS: a bgprouter in another namespace, configuration on stdin
  mkdir -p /run/$1; cat >/tmp/$1.conf
  nsx $1 bgprouter -config /tmp/$1.conf >/tmp/$1.log 2>&1 &
}
BR() { BGPROUTER_API=/run/br/api.sock bgprouter cli "$@"; }
C2() { BGPROUTER_API=/run/ce2/api.sock bgprouter cli "$@"; }
other br <<EOC
hostname br
router-id 192.0.2.10
api socket /run/br/api.sock
ip routing
ipv6 unicast-routing
$domains
interface eth0
 ipv6 address 2001:db8:c::2/64
!
interface nat0
 ip address 203.0.113.50/28
!
interface Tunnel1
 tunnel mode nat64 map-t
 tunnel source eth0
 tunnel map domain 1
 tunnel map border-relay
!
interface Tunnel2
 tunnel mode map-e
 tunnel source eth0
 tunnel map domain 1
 tunnel map border-relay
!
ip route 0.0.0.0 0.0.0.0 203.0.113.49
ipv6 route ::/0 2001:db8:c::1
end
EOC
other ce2 <<EOC
hostname ce2
router-id 192.0.2.11
api socket /run/ce2/api.sock
ip routing
ipv6 unicast-routing
$domains
interface wan0
 ipv6 address 2001:db8:8::2/64
!
interface lan0
 ip address 192.168.2.1 255.255.255.0
 ip nat inside
!
interface Tunnel1
 ip nat outside
 tunnel mode map-e
 tunnel source wan0
 tunnel map domain 1
 tunnel map end-user-prefix 2001:db8:100:5600::/56
!
ip nat inside source static udp 192.168.2.10 5000 interface Tunnel1 1408
ip route 0.0.0.0 0.0.0.0 Tunnel1
ipv6 route ::/0 2001:db8:8::1
end
EOC
s46() { # s46 e|t: Kea hands out the rules, its own encoder writing the options
  local c=s46-cont-map$1 v4=192.0.2.16 last='"name": "s46-br", "data": "2001:db8:cc::1"'
  [ $1 = t ] && v4=192.0.2.0 last='"name": "s46-dmr", "data": "2001:db8:cc:1::/64"'
  kea ',{"name": "'$c'"},
    {"space": "'$c'-options", "name": "s46-rule", "data": "1, 8, 28, '$v4', 2001:db8:100::/48"},
    {"space": "'$c'-options", '"$last"'},
    {"space": "s46-rule-options", "name": "s46-portparams", "data": "6, 0/0"}'
}
kea; dns aftr.example.net,2001:db8:a::2
router <<EOC
hostname cpe
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
$domains
interface wan0
 ipv6 address autoconfig
 ipv6 dhcp client pd hint ::/56
!
interface lan0
 ip address 192.168.1.1 255.255.255.0
 ipv6 address dhcp-pd subnet-id 1
!
interface Tunnel1
 tunnel mode map-e
 tunnel source wan0
 tunnel map domain dhcp
!
firewall
 input-policy drop
 forward-policy drop
 rule forward accept in lan0 out Tunnel1
!
ip route 0.0.0.0 0.0.0.0 Tunnel1
end
EOC
nsx inet socat TCP4-LISTEN:83,bind=$S,fork,reuseaddr SYSTEM:'echo $SOCAT_PEERADDR $SOCAT_PEERPORT' >/dev/null 2>&1 &
inset() { # inset ADDRESS PSID: 40 connections all come from the address and the port set
  local i a p n=0
  for i in $(seq 40); do
    read -r a p <<<"$(nsx lan timeout 5 nc -w 3 $S 83 </dev/null)"
    [ "$a" = "$1" ] && [ $p -ge 1024 ] && [ $((p >> 6 & 15)) = "$2" ] || { echo "connection $i from $a $p"; return 1; }
    n=$((n + 1))
  done
  [ $n = 40 ]
}
traffic() { # traffic NAME ADDRESS MTU
  nsx lan ip route flush cache # what it learned from the mode before
  wait_for 20 "$1: ping an IPv4 host" ping4
  check "$1: 40 connections come from $2 and the port set" inset $2 4
  check "$1: UDP" udp 500
  check "$1: 3 MB download intact" download
  check "$1: 3 MB upload intact" upload
  check "$1: the longest packet passes with DF" longest $3
  check "$1: the host learns the MTU" sh -c "ip netns exec lan ping -M do -s $(($3 - 27)) -c1 -W2 $S 2>&1 | grep -qi 'mtu.*$3' || ip netns exec lan ip route get $S | grep -q 'mtu $3'"
  check "$1: UDP in fragments" udp 4000
}
refused() { nsx lan sh -c "echo x | socat -t2 - UDP4:$S:9" 2>&1 | grep -qi refused; }
peer() { [ "$(echo direct | nsx lan socat -t3 - UDP4:192.0.2.21:1408,shut-none)" = direct ]; }
nsx lan2 socat UDP4-LISTEN:5000,fork EXEC:cat >/dev/null 2>&1 &

section "MAP-E: rules from DHCPv6"
wait_for 40 "a prefix is delegated" sh -c 'bgprouter cli -c "show wan" | grep -q "2001:db8:100:3400::/56"'
check "without option 94 the interface is down" down
check "and says why" tun "has not sent the mapping rules (option 94)"
s46 e
wait_for 60 "the rules come with the next renewal" tun "IPv6 source 2001:db8:100:3400:0:c000:213:4, far end 2001:db8:cc::1 from DHCPv6"
wait_for 10 "the interface is up" up
check "address and ports" tun "IPv4 192.0.2.19 from the prefix 2001:db8:100:3400::/56, port set 4, 4032 ports in 63 ranges: 1280-1343"
check "show nat64 map-e" sh -c 'bgprouter cli -c "show nat64 map-e domain 1" | grep -q "Share-ratio 16   Contiguous-ports 64   Start-port 1024"'
traffic MAP-E 192.0.2.19 1460
check "MAP-E: ICMP errors come back" refused
wait_for 20 "another customer is reached" peer
BR -c "configure terminal" -c "interface Tunnel2" -c shutdown -c end >/dev/null
check "directly: also without the border relay" peer
refuse "which the Internet needs" ping4
BR -c "configure terminal" -c "interface Tunnel2" -c "no shutdown" -c end >/dev/null
wait_for 20 "until it is back" ping4

section "MAP-E: a configured domain, Linux's device"
cfg "interface Tunnel1" "tunnel map domain 1" "tunnel map hub-and-spoke" >/tmp/cfg.out
wait_for 20 "the device is an ip6tnl" sh -c "ip -d link show dev Tunnel1 | tr '\n' ' ' | grep -q 'ip6tnl ipip6 remote 2001:db8:cc::1 local 2001:db8:100:3400:0:c000:213:4'"
check "its address is on the uplink, and no source for anything else" sh -c 'ip -6 addr show dev wan0 | grep "2001:db8:100:3400:0:c000:213:4/128" | grep -q deprecated'
traffic "MAP-E, kernel" 192.0.2.19 1460
# a customer that answers directly would not be believed: both have to do the same
C2 -c "configure terminal" -c "interface Tunnel1" -c "tunnel map hub-and-spoke" -c end >/dev/null
wait_for 20 "another customer through the relay" peer

section "MAP-T: a configured domain"
cfg "interface Tunnel1" "no tunnel map hub-and-spoke" "tunnel mode nat64 map-t" >/tmp/cfg.out
wait_for 20 "up with the other rule" tun "IPv4 192.0.2.3 from the prefix"
check "nothing is left on the uplink" sh -c '! ip -6 addr show dev wan0 | grep -q c000:213'
traffic MAP-T 192.0.2.3 1480
check "MAP-T: ICMP errors come back" refused
check "most packets took the eBPF program" sh -c 'bgprouter cli -c "show tunnel" | sed -n "s/.*by eBPF: \([0-9]*\) to IPv6, \([0-9]*\) to IPv4.*/\1 \2/p" | awk "{exit !(\$1 >= 40 && \$2 >= 40)}"'
s46 t
cfg "interface Tunnel1" "tunnel map domain dhcp" >/tmp/cfg.out
wait_for 60 "MAP-T: the rules from DHCPv6 (option 95)" tun "far end 2001:db8:cc:1::/64 from DHCPv6"
wait_for 20 "traffic goes on" ping4

section "MAP: spoofing"
drops() { BR -c "show tunnel" | sed -n 's/^Tunnel1:.*, \([0-9]*\) dropped.*/\1/p'; }
a=$(drops)
# a neighbour with its own prefix and somebody else's port: the relay must not pass it
nsx ce2 ip -6 route add 2001:db8:cc:1::/64 via 2001:db8:8::1 2>/dev/null
nsx ce2 ip -6 addr add 2001:db8:100:5600:0:c000:205:6/128 dev lo
nsx ce2 sh -c "echo x | socat - UDP6:[2001:db8:cc:1:c6:3364:700::]:5000,bind=[2001:db8:100:5600:0:c000:205:6]:1280"
sleep 1
check "a port of somebody else is dropped at the relay" [ "$(drops)" -gt "$a" ]

section "MAP: renumbering and removal"
kill $keapid; wait $keapid 2>/dev/null; keapid=
nsx isp ip -6 route add 2001:db8:100:4500::/56 via fe80::ff:fe00:101 dev acc
cfg "interface Tunnel1" "tunnel map domain 1" "tunnel map end-user-prefix 2001:db8:100:4500::/56" >/tmp/cfg.out
wait_for 20 "the new prefix is another address and port set" tun "IPv4 192.0.2.4 from the prefix 2001:db8:100:4500::/56, port set 5"
wait_for 20 "traffic goes on" ping4
check "with the new ports" inset 192.0.2.4 5
check "the old address is gone" sh -c '! ip addr show dev Tunnel1 | grep -q 192.0.2.3/'
cli -c "write memory" >/dev/null
kill -9 $rpid; wait $rpid 2>/dev/null
check "a crash leaves the NAT table" sh -c 'nft list tables | grep -q bgprouter_map_Tunnel1'
bgprouter -config /tmp/r.conf >>/tmp/r.log 2>&1 &
rpid=$!
wait_router
wait_for 60 "traffic after a restart" ping4
cfg "no interface Tunnel1" >/dev/null
check "removal takes the device and the NAT" sh -c '! ip link show dev Tunnel1 && ! nft list tables | grep -q bgprouter_map'
cfg "no nat64 map-t domain 1" "no nat64 map-e domain 1" >/dev/null
check "and the domains" sh -c '! bgprouter cli -c "show running-config" | grep -q "nat64 map"'
check "no errors in the log" sh -c '! grep -hE "level=ERROR|panic" /tmp/r.log /tmp/br.log /tmp/ce2.log'
summary
