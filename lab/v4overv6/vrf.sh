#!/bin/bash
# 464XLAT and DS-Lite with the uplink and the LAN in VRFs (net.sh).
. /lab/v4overv6/net.sh
kea ',{"name": "aftr-name", "data": "aftr.example.net"}'
dns aftr.example.net,2001:db8:a::2 ipv4only.arpa,2001:db8:64::c000:aa ipv4only.arpa,2001:db8:64::c000:ab
router <<'EOC'
hostname cpe
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
vrf definition WAN
!
vrf definition HOME
!
interface wan0
 vrf forwarding WAN
 ipv6 address autoconfig
!
interface lan0
 vrf forwarding HOME
 ip address 192.168.1.1 255.255.255.0
!
interface Tunnel1
 vrf forwarding HOME
 ip address 192.0.0.2 255.255.255.248
 ip tcp adjust-mss 1420
 tunnel mode ds-lite
 tunnel source wan0
 tunnel destination dhcp
 tunnel vrf WAN
!
firewall
 input-policy drop
!
ip route vrf HOME 0.0.0.0 0.0.0.0 Tunnel1
end
EOC

section "DS-Lite: the uplink in one VRF, the LAN in another"
wait_for 60 "the AFTR's name comes without a delegated prefix, and is resolved in the VRF" tun "aftr.example.net) from DHCPv6"
wait_for 10 "the interface is up" up
wait_for 20 "ping an IPv4 host" ping4
check "UDP" udp 500
check "3 MB download intact" download
check "3 MB upload intact" upload
check "the global table has no part in it" sh -c '! ip route show default | grep -q . && ! ip -6 route show default | grep -q .'

section "CLAT: everything in one VRF"
cfg "no ip route vrf HOME 0.0.0.0 0.0.0.0 Tunnel1" "no interface Tunnel1" \
  "interface wan0" "vrf forwarding HOME" "ipv6 address autoconfig" "ipv6 dhcp client pd hint ::/56" \
  "interface Tunnel1" "vrf forwarding HOME" "ip address 192.0.0.1 255.255.255.255" \
  "tunnel mode nat64 clat" "tunnel source wan0" "tunnel clat source dhcp-pd subnet-id 15" \
  "ip route vrf HOME 0.0.0.0 0.0.0.0 Tunnel1" >/tmp/cfg.out
wait_for 90 "the prefix is found in the VRF's DNS" tun "far end 2001:db8:64::/96 from DNS"
wait_for 10 "the way back is in the VRF's table" sh -c 'ip -6 route show vrf HOME | grep "2001:db8:100:f:64:464::/96" | grep -q Tunnel1'
check "and not in the global one" sh -c '! ip -6 route show | grep -q "2001:db8:100:f:64:464"'
wait_for 20 "ping an IPv4 host" ping4
check "UDP" udp 500
check "3 MB download intact" download
check "3 MB upload intact" upload
cfg "no ip route vrf HOME 0.0.0.0 0.0.0.0 Tunnel1" "no interface Tunnel1" >/dev/null
check "removal takes the device" sh -c '! ip link show dev Tunnel1'
check "no errors in the log" sh -c '! grep -E "level=ERROR|panic" /tmp/r.log'
summary
