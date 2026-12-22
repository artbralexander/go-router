#!/bin/sh
# NAT between two VRFs with real packets: the inside hosts are in VRF INSIDE behind a
# VLAN subinterface, the uplink is in VRF WAN, first a veth, then a PPPoE session (point
# to point, no ARP). Checks ICMP, TCP and UDP both ways round.
#
#   h     192.0.2.10 on VLAN 50 behind eth1
#   inet  198.51.100.10 behind the uplink (203.0.113.1, also the PPPoE server)
#
# Runs in a privileged container (vrf-return.sh) or in the VM image, whose kernel is
# another one: SCRIPT=nat/vrf-return-inside.sh bash lab/qos-vm.sh
check() { n=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; sed 's/^/        /' /tmp/check.out | tail -25; fi; }
no() { ! "$@"; }
ns() { _ns=$1; shift; ip netns exec "$_ns" "$@"; }
cfg() { _a=; bgprouter cli -c "configure terminal" "$@" -c end >/tmp/cli.log 2>&1; cat /tmp/cli.log; ! grep '^%' /tmp/cli.log | grep -qv 'write memory'; }
until_ok() { _t=$1; shift; while ! "$@"; do _t=$((_t - 1)); [ $_t -gt 0 ] || return 1; sleep 1; done; }

sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
ip link set lo up
ip netns add h
ip netns add inet
ip link add eth1 type veth peer name eth0 netns h
ip link add wan0 type veth peer name eth0 netns inet
ip link set eth1 up
ip link set wan0 up
for n in h inet; do ns $n ip link set lo up; ns $n ip link set eth0 up; done
ns h ip link add link eth0 name eth0.50 type vlan id 50
ns h ip link set eth0.50 up
ns h ip addr add 192.0.2.10/24 dev eth0.50
ns h ip route add default via 192.0.2.1
ns inet ip addr add 198.51.100.10/32 dev lo
while true; do echo tcp-answer | ns inet nc -l -p 80; done >/dev/null 2>&1 &
while true; do echo udp-answer | ns inet nc -u -l -s 198.51.100.10 -p 53 -w 2; done >/dev/null 2>&1 &
while true; do echo inside | ns h nc -l -p 80; done >/dev/null 2>&1 &

icmp() { ns h ping -c1 -W1 198.51.100.10; }
tcp() { ns h sh -c 'nc -w 3 198.51.100.10 80 </dev/null' | grep tcp-answer; }
# the server serves one client at a time: try again
udp() { for _i in 1 2 3; do ns h sh -c 'echo q | nc -u -w 2 198.51.100.10 53' | grep udp-answer && return; sleep 1; done; return 1; }
answers() { # WHAT
  check "$1: ICMP" until_ok 10 icmp
  check "$1: TCP" tcp
  check "$1: UDP" udp
}
trace() { ip route show vrf WAN; bgprouter cli -c "show conntrack detail" -c "show ip static route vrf WAN"; ip rule; }
# noted TEXT: the router says what is wrong, in the show command
noted() { bgprouter cli -c "show ip nat statistics" | tee /tmp/stat | grep -E "$1" || { cat /tmp/stat; return 1; }; }
STMT="ip nat inside source list 1 interface"
RET="ip route vrf WAN 192.0.2.0 255.255.255.0"

run() { # WAN interface
  wan=$1
  bgprouter -config /tmp/r.conf >/tmp/router.log 2>&1 &
  pid=$!
  up() { bgprouter cli -c "show version" && ip route show vrf INSIDE | grep "default.*$wan" && ip route show vrf WAN | grep "default.*$wan"; }
  check "$wan: the router starts and both VRFs have their default route" until_ok 40 up
  # the server knows a way to the inside prefix: only the router keeps it out
  ns inet ip route replace 192.0.2.0/24 via 203.0.113.2
  answers "$wan, plain statement and return route"
  check "the source is translated" sh -c 'bgprouter cli -c "show ip nat translations" | tee /dev/stderr | grep -q "203.0.113.2:.*192.0.2.10:"'
  check "no warning about it" no noted "^Warning"
  check "the outside cannot open connections to the inside" no sh -c 'ip netns exec inet nc -w 2 192.0.2.10 80 </dev/null | grep inside'
  ip neigh flush dev eth1.50
  answers "$wan, after the neighbours are forgotten"

  # the failure: translated, but the answers have no way back
  check "remove the return route" cfg -c "no $RET eth1.50 nexthop-vrf INSIDE"
  check "$wan, no return route: no answer" no icmp
  check "yet the connection is translated" sh -c 'bgprouter cli -c "show ip nat translations icmp" | grep -q "203.0.113.2:.*192.0.2.10:"'
  check "show ip nat statistics names the missing route" noted "^Warning: .*eth1.50.*vrf WAN"
  check "the log says so too" until_ok 40 grep -q 'level=WARN msg="nat: .*vrf WAN' /tmp/router.log

  check "the return route through the VRF device" cfg -c "$RET INSIDE nexthop-vrf INSIDE"
  answers "$wan, return route through the VRF device"
  check "no warning with it" no noted "^Warning"
  check "the outside still cannot open connections" no sh -c 'ip netns exec inet nc -w 2 192.0.2.10 80 </dev/null | grep inside'
  check "back to the interface" cfg -c "no $RET INSIDE nexthop-vrf INSIDE" -c "$RET eth1.50 nexthop-vrf INSIDE"

  check "zone firewall and input-policy drop" cfg -c "zone security IN" -c exit -c "zone security OUT" -c exit \
    -c "class-map type inspect match-any ALL" -c "match protocol tcp" -c "match protocol udp" -c "match protocol icmp" -c exit \
    -c "policy-map type inspect ALLOW" -c "class type inspect ALL" -c inspect -c exit -c exit \
    -c "interface eth1.50" -c "zone-member security IN" -c exit -c "interface $wan" -c "zone-member security OUT" -c exit \
    -c "zone-pair security IN-OUT source IN destination OUT" -c "service-policy type inspect ALLOW" -c exit \
    -c firewall -c "input-policy drop" -c "forward-policy drop" -c exit
  answers "$wan, zones and input-policy drop"
  check "zones: the outside cannot open connections" no sh -c 'ip netns exec inet nc -w 2 192.0.2.10 80 </dev/null | grep inside'

  check "vrf INSIDE on the statement, no return route" cfg -c "no $STMT $wan overload" -c "$STMT $wan vrf INSIDE overload" \
    -c "no $RET eth1.50 nexthop-vrf INSIDE"
  answers "$wan, vrf INSIDE on the statement"
  check "no warning without a return route" no noted "^Warning"
  check "vrf INSIDE: the outside cannot open connections" no sh -c 'ip netns exec inet nc -w 2 192.0.2.10 80 </dev/null | grep inside'

  check "the uplink's VRF on the statement" cfg -c "no $STMT $wan vrf INSIDE overload" -c "$STMT $wan vrf WAN overload"
  check "a statement that names the uplink's VRF is flagged" noted "^Warning: .*no ip nat inside interface.*vrf WAN"
  kill $pid; wait $pid
  ns inet ip route del 192.0.2.0/24 2>/dev/null || true # a PPPoE session takes it along
}

conf() { # the uplink's block, the next hop of INSIDE's default route, more routes
  cat >/tmp/r.conf <<CFG
hostname nat
router-id 192.0.2.1
vrf definition INSIDE
vrf definition WAN
!
interface eth1.50
 encapsulation dot1q 50
 vrf forwarding INSIDE
 ip address 192.0.2.1 255.255.255.0
 ip nat inside
!
$1
 vrf forwarding WAN
 ip nat outside
!
ip route vrf INSIDE 0.0.0.0 0.0.0.0 $2 nexthop-vrf WAN
$RET eth1.50 nexthop-vrf INSIDE
$3
access-list 1 permit 192.0.2.0 0.0.0.255
CFG
}

echo "== uplink: veth in VRF WAN =="
ns inet ip addr add 203.0.113.1/24 dev eth0
conf "interface wan0
 ip address 203.0.113.2 255.255.255.0" "wan0 203.0.113.1" "ip route vrf WAN 0.0.0.0 0.0.0.0 203.0.113.1"
echo "$STMT wan0 overload" >>/tmp/r.conf
run wan0

echo "== the router's own traffic from VRF INSIDE =="
# Its address 192.0.2.1 is local in the table of INSIDE only. In the table of WAN the
# route to the subnet covers it too, and must not send the router looking for itself.
sysctl -qw net.ipv6.conf.all.forwarding=1
ns h ip -6 addr add 2001:db8:1::10/64 dev eth0.50 nodad
ns h ip -6 route add default via 2001:db8:1::1
ns inet ip -6 addr add 2001:db8:2::1/64 dev eth0 nodad
ns inet ip -6 route replace 2001:db8:1::/64 via 2001:db8:2::2
ns inet ip route replace 192.0.2.0/24 via 203.0.113.2
self4() { ping -c1 -W1 -I INSIDE 198.51.100.10; }
self6() { ping -6 -c1 -W1 -I INSIDE 2001:db8:2::1; }
host6() { ns h ping -6 -c1 -W1 2001:db8:2::1; }
icmp_routed() { ns h ping -c1 -W1 203.0.113.1; }
in4() { ns inet ping -c1 -W1 192.0.2.1; }
in6() { ns inet ping -6 -c1 -W1 2001:db8:1::1; }
own() { ip route show vrf WAN | grep "192.0.2.1 dev INSIDE" && ip -6 route show vrf WAN | grep "2001:db8:1::1 dev INSIDE"; }
own_run() { # FORM
  bgprouter -config /tmp/r.conf >/tmp/router.log 2>&1 &
  pid=$!
  check "$1: the router starts" until_ok 40 sh -c 'bgprouter cli -c "show version" && ip route show vrf INSIDE | grep "default.*wan0"'
  check "$1: hosts, ICMP" until_ok 10 icmp
  check "$1: hosts, TCP" tcp
  check "$1: hosts, IPv6" until_ok 10 host6
  [ "$1" = "device" ] || check "$1: the router's address goes to the VRF device" until_ok 10 own
  check "$1: the router itself, translated" until_ok 10 self4
  check "$1: the router itself, IPv6" until_ok 10 self6
}
own_conf() { # NAT statement, return routes, VRF INSIDE lines, VRF WAN lines
  conf "interface wan0
 ip address 203.0.113.2 255.255.255.0
 ipv6 address 2001:db8:2::2/64" "wan0 203.0.113.1" "ip route vrf WAN 0.0.0.0 0.0.0.0 203.0.113.1
ipv6 route vrf INSIDE ::/0 wan0 2001:db8:2::1 nexthop-vrf WAN"
  grep -v "^$RET" /tmp/r.conf | sed "s/^ ip nat .*/!/; s/^ ip address 192.0.2.1 .*/&\n ipv6 address 2001:db8:1::1\/64/; s/^vrf definition INSIDE/&$3/; s/^vrf definition WAN/&$4/" >/tmp/r2.conf
  { cat /tmp/r2.conf; echo "$2"; echo "$1"; } >/tmp/r.conf
}
RULE="nat source rule 10
 outbound-interface name wan0
 source address 192.0.2.0/24
 translation address masquerade
 exit"
MEMBER="$RET eth1.50 nexthop-vrf INSIDE
ipv6 route vrf WAN 2001:db8:1::/64 eth1.50 nexthop-vrf INSIDE"
own_conf "$RULE" "$MEMBER"
own_run "static route"
check "one new connection to the router's address from outside: refused" no in4
check "IPv6: refused too" no in6
check "the guard counted them" sh -c 'nft list table inet bgprouter_own | tee /dev/stderr | grep "new connection" | grep -vq "packets 0 "'
check "input-policy drop, zones" cfg -c "zone security IN" -c exit -c "zone security OUT" -c exit \
  -c "class-map type inspect match-any ALL" -c "match protocol tcp" -c "match protocol udp" -c "match protocol icmp" -c exit \
  -c "policy-map type inspect ALLOW" -c "class type inspect ALL" -c inspect -c exit -c exit \
  -c "interface eth1.50" -c "zone-member security IN" -c exit -c "interface wan0" -c "zone-member security OUT" -c exit \
  -c "zone-pair security IN-OUT source IN destination OUT" -c "service-policy type inspect ALLOW" -c exit \
  -c firewall -c "input-policy drop" -c "forward-policy drop" -c exit
check "zones: hosts" until_ok 10 icmp
check "zones: the router itself" until_ok 10 self4
check "zones: the router itself, IPv6" until_ok 10 self6
check "zones: refused from outside" no in4
check "zones: refused from outside, IPv6" no in6
check "another VRF comes and goes" cfg -c "vrf definition OTHER" -c exit -c "no vrf definition OTHER"
check "without taking the routes away" no grep "disrupts.*vrf-own-addresses" /tmp/router.log
check "the router itself, still" self4
check "the routes go with the return route" cfg -c "no $RET eth1.50 nexthop-vrf INSIDE" -c "no ipv6 route vrf WAN 2001:db8:1::/64 eth1.50 nexthop-vrf INSIDE"
check "no route is left behind" until_ok 10 no sh -c 'ip route show vrf WAN | grep 192.0.2; ip -6 route show vrf WAN | grep 2001:db8:1:'
kill $pid; wait $pid

own_conf "$RULE" "!" "\n route-target export 65000:1" "\n route-target import 65000:1"
own_run "leaked by route target"
check "show ip route says where it goes" sh -c 'bgprouter cli -c "show ip route vrf WAN" -c "show ip route vrf WAN 192.0.2.10" | tee /tmp/sh | grep -q "directly connected, eth1.50 (vrf INSIDE)" && grep -q "^L.*192.0.2.1/32" /tmp/sh && ! grep "invalid IP" /tmp/sh'
check "leaked: refused from outside" no in4
kill $pid; wait $pid

own_conf "$RULE" "$RET INSIDE nexthop-vrf INSIDE
ipv6 route vrf WAN 2001:db8:1::/64 INSIDE nexthop-vrf INSIDE"
own_run "device"
kill $pid; wait $pid

# No firewall and no NAT: routing alone decides, so the leaked address answers. This
# also proves that the refusals above are the firewall's doing.
own_conf "!" "$MEMBER"
sed -i '/^access-list/d' /tmp/r.conf
bgprouter -config /tmp/r.conf >/tmp/router.log 2>&1 &
pid=$!
check "no firewall: the routes are there" until_ok 40 own
check "without a firewall the address answers from outside" until_ok 10 in4
check "IPv6 too" until_ok 10 in6
check "no guard table then" no nft list table inet bgprouter_own
check "with input-policy drop it does not" cfg -c firewall -c "input-policy drop" -c exit
check "refused" until_ok 10 no in4
check "refused, IPv6" until_ok 10 no in6
check "the hosts are still routed" until_ok 10 icmp_routed
kill $pid; wait $pid
ns inet ip route del 192.0.2.0/24

echo "== uplink: PPPoE in VRF WAN =="
ns inet ip addr flush dev eth0
[ -e /dev/ppp ] || mknod /dev/ppp c 108 0
mkdir -p /etc/ppp /run/isp
rm -rf /tmp/r.conf.* /tmp/archive*
echo 'subscriber * lab-only *' >/etc/ppp/chap-secrets
chmod 600 /etc/ppp/chap-secrets
cat >/tmp/isp.conf <<'CFG'
hostname isp
router-id 203.0.113.1
api socket /run/isp/api.sock
pppoe server eth0 203.0.113.1 203.0.113.2 1
CFG
ns inet bgprouter -config /tmp/isp.conf >/tmp/isp.log 2>&1 &
sleep 3
conf "interface pppoe0
 source interface wan0
 ppp chap hostname subscriber
 ppp chap password 0 lab-only
 ppp default-route" pppoe0 "!"
echo "$STMT pppoe0 overload" >>/tmp/r.conf
run pppoe0
