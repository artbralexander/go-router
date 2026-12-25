#!/bin/bash
# Scenario B-lite: an advanced homelab, kept small (configuration: vrf.conf).
#
#   isp1  wan0 203.0.113.0/24, 2001:db8:f::/64   default uplink
#   isp2  wan1 198.18.0.0/24,  2001:db8:e::/64   second uplink
#         both "internets" hold 198.51.100.10 and 2001:db8:ffff::10 and answer TCP 80
#         with their own name and the peer address, so the path taken is visible
#   glob  lang 10.1.0.0/24, 2001:db8:1::/64 (global table): policy-routed to isp2
#   red   lanr 192.168.1.0/24 in VRF red    } the same subnet twice, both NATed to
#   blue  lanb 192.168.1.0/24 in VRF blue   } wan0, each with a port forward
#   svc   svc0 10.50.0.0/24 in VRF shared: leaked to red (both ways) and to blue (one way)
#   zones OUT, GLOBAL, RED, BLUE, SHARED: RED may reach SHARED, BLUE may not
# Runs inside a bgplab-qa container: lab/scenarios/run.sh vrf.
cd "$(dirname "$0")" || exit 1
. ./lib.sh

ip link set lo up
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
veth wan0 isp1; veth wan1 isp2; veth lang glob; veth lanr red; veth lanb blue; veth svc0 svc
host() { # NS ADDR/LEN GW [ADDR6/LEN GW6]
  nsx "$1" ip addr add "$2" dev eth0; nsx "$1" ip route add default via "$3"
  [ -n "$4" ] && { nsx "$1" ip -6 addr add "$4" dev eth0 nodad; nsx "$1" ip -6 route add default via "$5"; }
  return 0
}
for n in 1 2; do
  ns=isp$n
  nsx $ns ip addr add 198.51.100.10/32 dev lo
  nsx $ns ip -6 addr add 2001:db8:ffff::10/128 dev lo
  nsx $ns socat TCP4-LISTEN:80,bind=198.51.100.10,fork,reuseaddr SYSTEM:"read l; echo isp$n peer=\$SOCAT_PEERADDR" &
  nsx $ns socat TCP6-LISTEN:80,bind=[2001:db8:ffff::10],fork,reuseaddr SYSTEM:"read l; echo isp$n peer=\$SOCAT_PEERADDR" &
done
nsx isp1 ip addr add 203.0.113.1/24 dev eth0; nsx isp1 ip -6 addr add 2001:db8:f::1/64 dev eth0 nodad
nsx isp2 ip addr add 198.18.0.1/24 dev eth0; nsx isp2 ip -6 addr add 2001:db8:e::1/64 dev eth0 nodad
nsx isp1 ip -6 route add 2001:db8:1::/64 via 2001:db8:f::2
nsx isp2 ip -6 route add 2001:db8:1::/64 via 2001:db8:e::2
host glob 10.1.0.10/24 10.1.0.1 2001:db8:1::10/64 2001:db8:1::1
host red 192.168.1.10/24 192.168.1.1
host blue 192.168.1.10/24 192.168.1.1
host svc 10.50.0.10/24 10.50.0.1
for ns in red blue; do nsx $ns socat TCP-LISTEN:80,fork,reuseaddr SYSTEM:"read l; echo $ns-web peer=\$SOCAT_PEERADDR" & done
nsx svc socat TCP-LISTEN:80,fork,reuseaddr SYSTEM:'read l; echo shared peer=$SOCAT_PEERADDR' &
nsx glob socat TCP-LISTEN:22,fork,reuseaddr SYSTEM:true &
nsx glob socat TCP6-LISTEN:22,fork,reuseaddr,ipv6only=1 SYSTEM:true &

cp vrf.conf /tmp/router.conf   # writable: the archive goes next to it
bgprouter -config /tmp/router.conf >/tmp/router.log 2>&1 &
wait_router || { echo "router did not start"; cat /tmp/router.log; exit 1; }
trap '[ "$fail" = 0 ] || { echo "---- router log"; grep -E "level=(WARN|ERROR)" /tmp/router.log | tail -20; echo "---- rules"; ip rule; ip -6 rule; echo "---- nft"; nft list ruleset | head -150; }' EXIT
get() { ip netns exec "$1" curl --http0.9 -s -m 4 "${@:2}"; }

section "the configuration runs"
check "no ERROR at startup" sh -c '! grep -q level=ERROR /tmp/router.log'
wait_for 20 "red's table has the leaked shared subnet" sh -c 'ip route show vrf red | grep -q "^10.50.0.0/24"'
check "blue's table has the leaked shared subnet" sh -c 'ip route show vrf blue | grep -q "^10.50.0.0/24"'
check "shared's table has red's subnet" sh -c 'ip route show vrf shared | grep -q "^192.168.1.0/24"'
refuse "shared's table has no route to blue (one-way import)" sh -c 'ip route show vrf shared | grep -c "^192.168.1.0/24" | grep -qx 2'

section "overlapping VRFs behind one WAN (VRF NAT)"
wait_for 15 "red reaches the internet through isp1, NATed to wan0" sh -c 'ip netns exec red curl --http0.9 -s -m 4 http://198.51.100.10/ | grep -qx "isp1 peer=203.0.113.2"'
check "blue reaches the internet through isp1, NATed to wan0" sh -c 'ip netns exec blue curl --http0.9 -s -m 4 http://198.51.100.10/ | grep -qx "isp1 peer=203.0.113.2"'
# the same source address and port from both VRFs at once: conntrack must keep them apart
ip netns exec red sh -c 'curl --http0.9 -s -m 6 --local-port 40001 http://198.51.100.10/ >/tmp/par.red' & p1=$!
ip netns exec blue sh -c 'curl --http0.9 -s -m 6 --local-port 40001 http://198.51.100.10/ >/tmp/par.blue' & p2=$!
wait $p1 $p2
check "the same 5-tuple from red and blue at once: both answered" sh -c 'grep -q isp1 /tmp/par.red && grep -q isp1 /tmp/par.blue'
check "show ip nat translations vrf red" sh -c 'bgprouter cli -c "show ip nat translations vrf red" | grep -q 192.168.1.10'
check "port forward wan0:8081 reaches red's server" sh -c 'ip netns exec isp1 curl --http0.9 -s -m 4 http://203.0.113.2:8081/ | grep -q "red-web peer=203.0.113.1"'
check "port forward wan0:8082 reaches blue's server" sh -c 'ip netns exec isp1 curl --http0.9 -s -m 4 http://203.0.113.2:8082/ | grep -q "blue-web peer=203.0.113.1"'
refuse "no forward on wan0:8083" ip netns exec isp1 curl --http0.9 -s -m 3 http://203.0.113.2:8083/
refuse "the port forward is not reachable through wan1" ip netns exec isp2 curl --http0.9 -s -m 3 http://198.18.0.2:8081/

section "policy routing to the second uplink"
check "the global LAN goes out through isp2 (IPv4), NATed to wan1" sh -c 'ip netns exec glob curl --http0.9 -s -m 4 http://198.51.100.10/ | grep -qx "isp2 peer=198.18.0.2"'
check "the global LAN goes out through isp2 (IPv6), untranslated" sh -c "ip netns exec glob curl --http0.9 -s -m 4 'http://[2001:db8:ffff::10]/' | grep -q 'isp2 peer=.2001:0db8:0001:0000:0000:0000:0000:0010'"
check "the router's own traffic follows the routing table (isp1)" sh -c 'curl --http0.9 -s -m 4 http://198.51.100.10/ | grep -q "^isp1"'
check "the VRFs are not policy routed (red still leaves through isp1)" sh -c 'ip netns exec red curl --http0.9 -s -m 4 http://198.51.100.10/ | grep -q "^isp1"'
check "show ip policy counts matches" sh -c 'bgprouter cli -c "show route-map VIA-ISP2" | grep -qE "[1-9][0-9]* packets|matches: [1-9]|[1-9][0-9]* match"'

section "shared services by route leaking, zones per VRF"
check "red reaches the shared server, which sees red's address" sh -c 'ip netns exec red curl --http0.9 -s -m 4 http://10.50.0.10/ | grep -qx "shared peer=192.168.1.10"'
refuse "blue cannot reach the shared server (no zone-pair, no way back)" ip netns exec blue curl --http0.9 -s -m 3 http://10.50.0.10/
refuse "the shared server cannot open connections to red (no SHARED->RED pair)" ip netns exec svc nc -z -w 3 192.168.1.10 80
refuse "red cannot reach the global LAN" ip netns exec red nc -z -w 3 10.1.0.10 22
refuse "the global LAN cannot reach red's subnet" ip netns exec glob nc -z -w 3 192.168.1.10 80
refuse "the internet cannot reach the global LAN (IPv6, no OUT->GLOBAL pair)" ip netns exec isp1 nc -z -w 3 2001:db8:1::10 22
refuse "the internet cannot reach the global LAN's private address" ip netns exec isp1 sh -c 'ip route add 10.1.0.0/24 via 203.0.113.2; nc -z -w 3 10.1.0.10 22'

section "router health"
check "no ERROR in the router log" sh -c '! grep -q level=ERROR /tmp/router.log'
summary
