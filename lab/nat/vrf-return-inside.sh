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
  ns inet ip route del 192.0.2.0/24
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
