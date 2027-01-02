#!/bin/sh
# The router's own addresses in a VRF, reached over an MPLS VPN from another PE: of an
# interface, of a loopback, IPv4 (VPNv4 label) and IPv6 (VPNv6 label). Two bgprouter PEs in
# network namespaces, a host behind each. Needs a kernel with MPLS; elsewhere it is skipped.
# Run in an isolated router container (in your private Docker daemon):
#   docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" -v /lib/modules:/lib/modules:ro --entrypoint sh bgplab-gorouter /lab/vpnlocal/inside.sh
set -u
pass=0
failed=0
ok() { echo "PASS $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; failed=$((failed + 1)); }
wait_for() {
  w_t=$1; w_n=$2; shift 2
  w_i=0
  while [ $w_i -lt "$w_t" ]; do
    if "$@" >/dev/null 2>&1; then ok "$w_n"; return; fi
    sleep 1; w_i=$((w_i + 1))
  done
  bad "$w_n"
}
never() { w_n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$w_n"; else ok "$w_n"; fi; }
modprobe -a mpls_router mpls_iptunnel 2>/dev/null
[ -e /proc/sys/net/mpls ] || { echo "SKIP no MPLS in this kernel"; exit 0; }

# h1 - pe1 (vrf red) - pe2 (vrf red) - h2
for n in h1 pe1 pe2 h2; do ip netns add $n; ip -n $n link set lo up; done
ip -n pe1 link add core type veth peer name core netns pe2
ip -n pe1 link add lan type veth peer name eth0 netns h1
ip -n pe2 link add lan type veth peer name eth0 netns h2
ip -n pe1 link set core up; ip -n pe2 link set core up
for x in 1 2; do
  ip -n h$x link set eth0 up
  ip -n h$x addr add 10.$x.0.10/24 dev eth0
  ip -n h$x addr add 2001:db8:$x::10/64 dev eth0 nodad
  ip -n h$x route add default via 10.$x.0.1
  ip -n h$x route add default via 2001:db8:$x::1
  mkdir -p /tmp/pe$x /run/pe$x
  cat >/tmp/pe$x/r.conf <<EOC
hostname pe$x
router-id 192.0.2.$x
api socket /run/pe$x/api.sock
ip routing
ipv6 unicast-routing
vrf definition red
 rd 65000:$x
 route-target both 65000:100
!
interface core
 ip address 198.51.100.$x 255.255.255.0
!
interface lan
 vrf forwarding red
 ip address 10.$x.0.1 255.255.255.0
 ipv6 address 2001:db8:$x::1/64
!
interface Loopback1
 vrf forwarding red
 ip address 10.255.0.$x 255.255.255.255
 ipv6 address 2001:db8:ff::$x/128
!
router bgp 65000
 no bgp default ipv4-unicast
 neighbor 198.51.100.$((3 - x)) remote-as 65000
 address-family vpnv4 unicast
  neighbor 198.51.100.$((3 - x)) activate
 exit-address-family
 address-family vpnv6 unicast
  neighbor 198.51.100.$((3 - x)) activate
 exit-address-family
 address-family ipv4 vrf red
  redistribute connected
 exit-address-family
 address-family ipv6 vrf red
  redistribute connected
 exit-address-family
EOC
  ip netns exec pe$x bgprouter -config /tmp/pe$x/r.conf >/tmp/pe$x/log 2>&1 &
done
cli() { ip netns exec pe$1 bgprouter cli -a /run/pe$1/api.sock -c "$2"; }
h() { h_n=$1; shift; ip netns exec h$h_n "$@"; }

echo "== transit over the VPN"
wait_for 60 "h2 -> h1, IPv4" h 2 ping -c1 -W1 10.1.0.10
wait_for 30 "h2 -> h1, IPv6" h 2 ping -c1 -W1 2001:db8:1::10

echo "== a PE's own addresses in the VRF"
for x in 1 2; do
  y=$((3 - x))
  for w in "its own host:$x" "the host behind the other PE:$y"; do
    n=${w##*:}; t=${w%:*}
    wait_for 5 "pe$x: interface address, from $t, IPv4" h $n ping -c1 -W1 10.$x.0.1
    wait_for 5 "pe$x: interface address, from $t, IPv6" h $n ping -c1 -W1 2001:db8:$x::1
    wait_for 5 "pe$x: loopback, from $t, IPv4" h $n ping -c1 -W1 10.255.0.$x
    wait_for 5 "pe$x: loopback, from $t, IPv6" h $n ping -c1 -W1 2001:db8:ff::$x
  done
done
echo "== from PE to PE, in the VRF"
wait_for 5 "pe2 pings pe1's loopback, IPv4" ip netns exec pe2 ip vrf exec red ping -c1 -W1 -I 10.255.0.2 10.255.0.1
wait_for 5 "pe2 pings pe1's loopback, IPv6" ip netns exec pe2 ip vrf exec red ping -c1 -W1 -I 2001:db8:ff::2 2001:db8:ff::1
wait_for 5 "pe2 pings pe1's interface address, IPv6" ip netns exec pe2 ip vrf exec red ping -c1 -W1 -I 2001:db8:ff::2 2001:db8:1::1

echo "== TCP to the addresses"
# a closed port answers with a reset: nc ends at once with 1, where lost packets leave it to
# timeout (143). The pings above have shown that h2 has a route.
reset() { h 2 timeout 3 nc "$@" </dev/null >/dev/null 2>&1; [ $? = 1 ]; }
echo over-the-vpn >/tmp/hello
ip netns exec pe1 ip vrf exec red nc -ll -p 4445 -e cat /tmp/hello >/dev/null 2>&1 &
served() { h 2 timeout 3 nc "$@" </dev/null 2>/dev/null | grep -q over-the-vpn; }
for a in "loopback, IPv4:10.255.0.1" "loopback, IPv6:2001:db8:ff::1" "interface address, IPv4:10.1.0.1" "interface address, IPv6:2001:db8:1::1"; do
  wait_for 3 "TCP reset from pe1's ${a%%:*}" reset "${a#*:}" 4444
  wait_for 3 "TCP service on pe1's ${a%%:*}" served "${a#*:}" 4445
done

echo "== an address in the global table stays out of reach"
never "pe1's address toward the other PE, from the VRF" h 2 ping -c1 -W1 198.51.100.1

if [ $failed -gt 0 ]; then
  for x in 1 2; do
    echo "---- pe$x"; grep -E 'WARN|ERROR' /tmp/pe$x/log | tail -20
    ip netns exec pe$x ip -f mpls route; ip netns exec pe$x ip -6 route show vrf red; ip netns exec pe$x ip -6 rule
    ip netns exec pe$x ip -6 route show table all type local
    cli $x "show bgp vpnv6 unicast all"; cli $x "show bgp summary"; tail -30 /tmp/pe$x/log
    ip netns exec pe$x ip -4 addr show core; ip netns exec pe$x ping -c1 -W1 198.51.100.$((3 - x))
  done
  echo "---- what pe1 sees of an IPv6 ping to its loopback"
  ip netns exec pe1 timeout 4 tcpdump -lnei any -c 12 'mpls or icmp6' 2>/dev/null &
  sleep 1; h 2 ping -c2 -W1 2001:db8:ff::1; wait %3 2>/dev/null; sleep 2
  ip netns exec pe1 nstat -az 2>/dev/null | grep -E 'Ip6.*(Discard|NoRoutes|Err)|Icmp6Out' | grep -v ' 0 '
  ip netns exec pe1 nft list ruleset 2>/dev/null | head -60
  ip netns exec pe1 ip -6 route get 2001:db8:2::10 from 2001:db8:ff::1 oif Loopback1
  ip netns exec pe1 ip -6 route get 2001:db8:2::10 from 2001:db8:ff::1 oif red
fi
echo "passed: $pass  failed: $failed"
[ $failed -eq 0 ]
