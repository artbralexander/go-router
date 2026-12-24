#!/bin/bash
# 464XLAT customer side against the NAT64 of another bgprouter and against TAYGA (net.sh).
. /lab/v4overv6/net.sh
kea; dns aftr.example.net,2001:db8:a::2
router <<'EOC'
hostname cpe
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
interface wan0
 ipv6 address autoconfig
 ipv6 dhcp client pd hint ::/56
!
zone security INSIDE
zone security OUTSIDE
interface lan0
 ip address 192.168.1.1 255.255.255.0
 ipv6 address dhcp-pd subnet-id 1
 zone-member security INSIDE
!
interface Tunnel1
 ip address 192.0.0.1 255.255.255.255
 zone-member security OUTSIDE
 tunnel mode nat64 clat
 tunnel source wan0
 tunnel clat source dhcp-pd subnet-id 15
!
class-map type inspect match-any ANY
 match protocol tcp
 match protocol udp
 match protocol icmp
!
policy-map type inspect OUT
 class type inspect ANY
  inspect
!
zone-pair security OUT source INSIDE destination OUTSIDE
 service-policy type inspect OUT
!
firewall
 forward-policy drop
!
ip route 0.0.0.0 0.0.0.0 Tunnel1
end
EOC

section "CLAT: discovery"
wait_for 40 "a prefix is delegated" sh -c 'bgprouter cli -c "show wan" | grep -q "2001:db8:100::/56"'
check "without a NAT64 prefix the interface is down" down
check "and says why" tun "no NAT64 prefix"
check "and there is no IPv4 default route" sh -c '! ip route show default | grep -q Tunnel1'
dns aftr.example.net,2001:db8:a::2 ipv4only.arpa,2001:db8:64::c000:aa ipv4only.arpa,2001:db8:64::c000:ab
wait_for 60 "the prefix is found in ipv4only.arpa (RFC 7050)" tun "far end 2001:db8:64::/96 from DNS"
wait_for 10 "the interface is up" up
wait_for 10 "the default route is back" sh -c 'ip route show default | grep -q Tunnel1'
check "the way back is in the routing table" sh -c 'ip -6 route show 2001:db8:100:f:64:464::/96 | grep -q Tunnel1 && bgprouter cli -c "show ipv6 route" | grep -q "^N.*2001:db8:100:f:64:464::/96"'

traffic() {
  wait_for 20 "$1: ping an IPv4 host" ping4
  check "$1: UDP" udp 500
  check "$1: 3 MB download intact" download
  check "$1: 3 MB upload intact" upload
}
mostly_bpf() { # ten times as many as in user space: how many packets 3 MB are depends on the offloads
  local a b c d
  read -r a b <<<"$(cli -c "show tunnel" | sed -n 's/.*by eBPF: \([0-9]*\) to IPv6, \([0-9]*\) to IPv4.*/\1 \2/p')"
  read -r c d <<<"$(cli -c "show tunnel" | sed -n 's/.*user space: \([0-9]*\) to IPv6, \([0-9]*\) to IPv4.*/\1 \2/p')"
  [ "$a" -ge 40 ] && [ "$b" -ge 40 ] && [ "$a" -ge $((c * 10)) ] && [ "$b" -ge $((d * 10)) ]
}
section "CLAT: traffic through bgprouter's NAT64"
traffic "NAT64"
check "most packets took the eBPF program" mostly_bpf
check "the longest packet passes with DF" longest 1480
refuse "one byte more does not" ping4 -M do -s 1453
check "the host learns the MTU" sh -c "ip netns exec lan ping -M do -s 1453 -c1 -W2 $S 2>&1 | grep -qi 'mtu.*1480' || ip netns exec lan ip route get $S | grep -q 'mtu 1480'"
nsx inet nft -f - <<'N'
table ip t { chain i { type filter hook input priority 0; udp dport 7 reject with icmp port-unreachable; }
}
N
refused() { echo x | nsx lan socat -t3 - UDP4:$S:7 2>&1 | grep -qi refused; }
check "ICMP errors come back" refused

section "CLAT: what the firewall sees"
check "unsolicited packets from outside are dropped by the zones" sh -c '! ip netns exec isp ping -6 -c1 -W2 -I 2001:db8:7::1 2001:db8:100:f:64:464:c0a8:10a'
nsx lan tcpdump -c1 -ni eth0 udp port 4444 >/tmp/cap 2>/dev/null &
cap=$!
sleep 1
# from inside the NAT64 prefix, as an attacker on the IPv4 side of a careless NAT64 could
nsx tayga ip -6 addr add 2001:db8:64::c633:6407/128 dev eth0 nodad
echo x | nsx tayga socat - "UDP6:[2001:db8:100:f:64:464:c0a8:10a]:4444,bind=[2001:db8:64::c633:6407]"
sleep 2
refuse "a translated new connection to the LAN is dropped" test -s /tmp/cap
kill $cap 2>/dev/null
nsx tayga ip -6 addr del 2001:db8:64::c633:6407/128 dev eth0

section "CLAT: through TAYGA, announced in router advertisements"
ispcfg "interface acc" "ipv6 nd ra nat64-prefix 2001:db8:64:1::/96" >/dev/null
wait_for 20 "PREF64 wins over DNS (RFC 8781)" tun "far end 2001:db8:64:1::/96 from router advertisement"
traffic "TAYGA"
# not a ping: the checksum of a fragmented ICMP message cannot be translated (RFC 7915)
check "UDP in fragments" udp 4000
ispcfg "interface acc" "no ipv6 nd ra nat64-prefix 2001:db8:64:1::/96" >/dev/null

section "CLAT: configured, one address, removal"
cfg "interface Tunnel1" "tunnel nat64 prefix 2001:db8:64::/96" "tunnel clat source autoconfig" "ip nat outside" "interface lan0" "ip nat inside" \
  "access-list 1 permit 192.168.1.0 0.0.0.255" "ip nat inside source list 1 interface Tunnel1 overload" >/tmp/cfg.out
wait_for 10 "the prefix is the configured one" tun "far end 2001:db8:64::/96 from configuration"
check "the old way back is gone" sh -c '! ip -6 route show 2001:db8:100:f:64:464::/96 | grep -q Tunnel1'
check "the uplink answers for the address" sh -c 'ip -6 neigh show proxy dev wan0 | grep -q "^2001:db8:7:0"'
traffic "one address"
cfg "interface Tunnel1" "shutdown" >/dev/null
wait_for 10 "shutdown is honoured" down
sleep 5
check "and stays" down
cfg "interface Tunnel1" "no shutdown" >/dev/null
wait_for 20 "back again" ping4
cfg "no ip nat inside source list 1 interface Tunnel1 overload" "no interface Tunnel1" >/dev/null
check "removal takes the device" sh -c '! ip link show dev Tunnel1'
check "and the proxy entry" sh -c '! ip -6 neigh show proxy | grep -q .'
check "and proxy_ndp" sh -c '[ "$(cat /proc/sys/net/ipv6/conf/wan0/proxy_ndp)" = 0 ]'
check "no errors in the log" sh -c '! grep -E "level=ERROR|panic" /tmp/r.log'
summary
