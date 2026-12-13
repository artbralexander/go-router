# Runs inside a router container: one host on each side of the firewall, both router
# interfaces in VRF "isp". Used by verify6.sh.
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; fi; }
for side in lan wan; do
  ip netns add $side
  ip link add ${side}0 type veth peer name eth0 netns $side
  ip link set ${side}0 up
  ip netns exec $side ip link set lo up
  ip netns exec $side ip link set eth0 up
done
cat >/tmp/r.cfg <<'CFG'
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
!
vrf definition isp
!
interface lan0
 vrf forwarding isp
 ip address 10.1.0.1/24
 ipv6 address fd01::1/64
 ip nat inside
!
interface wan0
 vrf forwarding isp
 ip address 10.2.0.1/24
 ipv6 address fd02::1/64
 ip nat outside
!
firewall
 input-policy accept
!
end
CFG
bgprouter -config /tmp/r.cfg >/tmp/router.log 2>&1 &
sleep 4
ip netns exec lan ip addr add 10.1.0.2/24 dev eth0
ip netns exec lan ip -6 addr add fd01::2/64 dev eth0 nodad
ip netns exec lan ip route add default via 10.1.0.1
ip netns exec lan ip -6 route add default via fd01::1
ip netns exec wan ip addr add 10.2.0.2/24 dev eth0
ip netns exec wan ip -6 addr add fd02::2/64 dev eth0 nodad
ip netns exec wan ip route add default via 10.2.0.1
ip netns exec wan ip -6 route add default via fd02::1
sleep 3
check "VRF: LAN reaches WAN over IPv4" ip netns exec lan ping -c2 -W2 10.2.0.2
check "VRF: LAN reaches WAN over IPv6" ip netns exec lan ping -6 -c2 -W2 fd02::2
blocked() { ! ip netns exec wan nc -w 3 -z "$1" 80; }
ip netns exec lan sh -c 'while true; do echo x | nc -l -p 80; done' >/dev/null 2>&1 &
sleep 1
check "VRF: the LAN server is listening" ip netns exec lan nc -w 3 -z 127.0.0.1 80
check "VRF: WAN cannot open a connection to the LAN over IPv4" blocked 10.1.0.2
check "VRF: WAN cannot open a connection to the LAN over IPv6" blocked fd01::2
check "VRF: the drop is the firewall's" sh -c 'nft list table inet bgprouter | grep -E "sdifname .*counter packets [1-9][0-9]* bytes [0-9]* drop"'
kill %1 %2 2>/dev/null
