#!/bin/bash
# DS-Lite B4 against a Linux ip6tnl device as the AFTR, and Kea for its name (net.sh).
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
interface lan0
 ip address 192.168.1.1 255.255.255.0
 ipv6 address dhcp-pd subnet-id 1
!
interface Tunnel1
 ip address 192.0.0.2 255.255.255.248
 ip tcp adjust-mss 1420
 tunnel mode ds-lite
 tunnel source wan0
 tunnel destination dhcp
!
firewall
 input-policy drop
!
ip route 0.0.0.0 0.0.0.0 Tunnel1
end
EOC

section "DS-Lite: the AFTR from DHCPv6"
wait_for 40 "a prefix is delegated" sh -c 'bgprouter cli -c "show wan" | grep -q "2001:db8:100::/56"'
check "without option 64 the interface is down" down
check "and says why" tun "has not named an AFTR"
kea ',{"name": "aftr-name", "data": "aftr.example.net"}'
wait_for 60 "the name comes with the next renewal (RFC 6334)" tun "aftr.example.net) from DHCPv6"
wait_for 10 "the interface is up" up
wait_for 10 "the default route is there" sh -c 'ip route show default | grep -q Tunnel1'
check "Linux's device: ipip6, no encapsulation limit, both ends" sh -c "ip -d link show dev Tunnel1 | tr '\n' ' ' | grep 'ip6tnl ipip6 remote 2001:db8:a::2 local $CPE6' | grep -q 'encaplimit none'"

section "DS-Lite: traffic"
wait_for 20 "ping an IPv4 host" ping4
check "UDP" udp 500
check "3 MB download intact" download
check "3 MB upload intact" upload
check "the AFTR sees the LAN address: no NAT here" sh -c 'ip netns exec aftr nft list table ip t | grep -q "counter packets [1-9].*lan address"'
check "the longest packet passes with DF" ping4 -M do -s 1432
refuse "one byte more does not" ping4 -M do -s 1433
check "fragments, DF clear" ping4 -M dont -s 3000
refuse "another host cannot send into the tunnel" sh -c 'ip netns exec tayga ip link add fake type ip6tnl mode ipip6 local 2001:db8:b::2 remote '$CPE6' encaplimit none && ip netns exec tayga ip link set fake up && ip netns exec tayga ip addr add 192.0.0.6/32 dev fake && ip netns exec tayga ping -c2 -W1 -I fake 192.0.0.2'

section "DS-Lite: the AFTR moves"
nsx aftr ip -6 addr add 2001:db8:a::3/64 dev eth0 nodad
nsx aftr ip link set b4 type ip6tnl local 2001:db8:a::3
dns aftr.example.net,2001:db8:a::3
wait_for 90 "the new address is followed" tun "far end 2001:db8:a::3"
check "without making the device anew" sh -c '[ "$(grep -c "tunnel line protocol up" /tmp/r.log)" = 1 ]'
wait_for 20 "traffic goes on" ping4

section "DS-Lite: from a LAN numbered by delegation, and removal"
nsx aftr ip link set b4 type ip6tnl local 2001:db8:a::3 remote 2001:db8:100:1::1
cfg "interface Tunnel1" "tunnel source lan0" >/tmp/cfg.out
wait_for 40 "the source is the LAN's address" tun "IPv6 source 2001:db8:100:1::1"
wait_for 20 "traffic goes on" ping4
kill $rpid; wait $rpid 2>/dev/null
check "the device goes with the router" sh -c '! ip link show dev Tunnel1'
bgprouter -config /tmp/r.conf >>/tmp/r.log 2>&1 &
wait_router
nsx aftr ip link set b4 type ip6tnl local 2001:db8:a::3 remote $CPE6
wait_for 60 "and comes back after a restart" ping4
cfg "interface Tunnel1" "tunnel source $CPE6" >/tmp/cfg.out
sleep 3
check "the source may be an address" tun "uplink wan0, IPv6 source $CPE6"
wait_for 20 "traffic goes on" ping4
cfg "no interface Tunnel1" >/dev/null
check "removal takes the device" sh -c '! ip link show dev Tunnel1'
check "no errors in the log" sh -c '! grep -E "level=ERROR|panic" /tmp/r.log'
summary
