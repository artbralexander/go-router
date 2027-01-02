#!/bin/sh
# The PPPoE client's default route against other defaults, with a real kernel and pppd:
# a VRF whose table also gets a static default leaked by route target, the global table
# with floating and preferred static defaults, session loss, and a default route that
# something other than the router installed.
# Run inside a disposable privileged router container with --network none, as
# vrf-access.sh (docs/operations.md#pppoe-default-route-lab).
set -u
pass=0
failed=0
ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; why "$@"; fi; }
wait_for() {
  t=$1 name=$2; shift 2
  while [ "$t" -gt 0 ]; do
    if "$@" >/dev/null 2>&1; then ok "$name"; return; fi
    sleep 1; t=$((t - 1))
  done
  bad "$name"; why "$@"
}
isp() { ip netns exec isp "$@"; }
cli() { bgprouter cli "$@"; }
conf() {
  for l in "$@"; do set -- "$@" -c "$l"; shift; done
  bgprouter cli -c "configure terminal" "$@" -c end
}
# only FAMILY DEVICE [vrf NAME]: exactly one default route, and it uses the device
# why CHECK: the routes, when a check of a default route failed
why() {
  [ "$1" = only ] || return 0
  ip "$2" route show table all default | sed 's/^/    | /'
  ip "$2" route show ${5:+vrf "$5"} | sed 's/^/    # /'
  ip addr show dev "$3" | sed 's/^/    : /'
  cli -c "show ipv6 route vrf ${5:-WAN}" -c "show ip route vrf ${5:-WAN}" | grep -E '/0 ' | sed 's/^/    > /'
}
only() {
  fam=$1 dev=$2; shift 2
  r=$(ip "$fam" route show default "$@")
  [ "$(echo "$r" | grep -c '^default')" = 1 ] && echo "$r" | grep -q "dev $dev"
}
none() { fam=$1; shift; [ -z "$(ip "$fam" route show default "$@")" ]; }
shows() { cli -c "$1" | grep -Eq "$2"; }
hides() { ! cli -c "$1" | grep -Eq "$2"; }
wan_route() { bgprouter api /api/rib | tr -d ' \n' | tr '}' '\n' | grep '"prefix":"0.0.0.0/0"' | grep '"proto":"wan"' | grep -q '"selected":true'; }

ip netns add isp
isp ip link set lo up
isp ip addr add 198.51.100.1/32 dev lo
for dev in access access2; do
  ip link add "$dev" type veth peer name "$dev-peer"
  ip link set "$dev-peer" netns isp
  isp ip link set "$dev-peer" up
  ip link set "$dev" up
done
# the LAN side's gateway: a dead end, so a default through it breaks the pings
ip link add lan type dummy
ip link set lan up
ip link add up2 type dummy
ip link set up2 up
syslogd -O /tmp/messages
umask 077
echo "subscriber bgprouter lab-only *" >/etc/ppp/chap-secrets
cat >/tmp/server.conf <<'CONF'
router-id 192.0.2.1
api socket /run/bgprouter-isp/api.sock
pppoe server access-peer 10.1.0.1 10.1.0.2 1 ipv6 2001:db8:42::/64
pppoe server access2-peer 10.2.0.1 10.2.0.2 1 ipv6 2001:db8:43::/64
CONF
cat >/tmp/client.conf <<'CONF'
router-id 192.0.2.2
vrf definition LAN
 table 1001
 route-target export 65000:1
!
vrf definition WAN
 table 1002
 route-target export 65000:2
!
interface lan
 vrf forwarding LAN
 ip address 192.0.2.2/24
 ipv6 address 2001:db8:1::2/64
!
interface up2
 ip address 203.0.113.2/24
!
interface dial0
 vrf forwarding WAN
 source interface access
 ppp chap hostname subscriber
 ppp ipv6
 ppp default-route
!
interface dial1
 source interface access2
 ppp chap hostname subscriber
 ppp ipv6
 ppp default-route
!
ip route vrf LAN 0.0.0.0/0 192.0.2.1
ipv6 route vrf LAN ::/0 2001:db8:1::1
CONF
isp bgprouter -config /tmp/server.conf >/tmp/isp.log 2>&1 &
sleep 3
bgprouter -config /tmp/client.conf >/tmp/client.log 2>&1 &
pid=$!

echo "== VRF: the PPPoE default and a leaked one"
wait_for 30 "the kernel has the IPv4 default in the VRF" only -4 dial0 vrf WAN
wait_for 15 "and the IPv6 one" only -6 dial0 vrf WAN
check "show ip route vrf WAN lists it" shows "show ip route vrf WAN" '^P>\* 0.0.0.0/0 is directly connected, dial0'
check "and names the gateway of last resort" shows "show ip route vrf WAN" 'Gateway of last resort is (0.0.0.0|directly connected.*dial0)'
check "show ipv6 route vrf WAN lists it" shows "show ipv6 route vrf WAN" '^P>\* ::/0 is directly connected, dial0'
check "traffic uses it" ping -I WAN -c2 -W2 198.51.100.1
session=$(cat /sys/class/net/dial0/ifindex)
conf "vrf definition WAN" "route-target import 65000:1" >/dev/null
wait_for 10 "LAN's connected network is leaked into WAN" shows "show ip route vrf WAN" '^V.* 192.0.2.0/24 '
sleep 3
check "its static default is not: nothing redistributes it" hides "show ip route vrf WAN" '^V.* 0.0.0.0/0 '
check "show vrf leaks says why" shows "show vrf leaks WAN" 'static routes of LAN are not leaked to WAN'
conf "vrf definition LAN" "export static" >/dev/null
wait_for 10 "with export static LAN's default is leaked into WAN" shows "show ip route vrf WAN" '^V.* 0.0.0.0/0 '
sleep 3
check "the route-target edit did not redial the session" sh -c "[ \"\$(cat /sys/class/net/dial0/ifindex)\" = $session ]"
check "the PPPoE default still forwards" only -4 dial0 vrf WAN
check "for IPv6 too" only -6 dial0 vrf WAN
check "the Internet stays reachable" ping -I WAN -c2 -W2 198.51.100.1
conf "vrf definition WAN" "no route-target import 65000:1" >/dev/null
wait_for 10 "the leak ends" hides "show ip route vrf WAN" '^V'
check "the PPPoE default is still there" only -4 dial0 vrf WAN
check "and for IPv6" only -6 dial0 vrf WAN
conf "vrf definition LAN" "route-target import 65000:2" >/dev/null
sleep 3
check "the PPPoE default is not leaked to LAN" hides "show ip route vrf LAN" '^V.* 0.0.0.0/0 '

echo "== session loss"
conf "vrf definition WAN" "route-target import 65000:1" >/dev/null
sleep 2
kill -STOP "$(pgrep -f 'pppd.*dial0')" 2>/dev/null
isp ip link set access-peer down
kill -CONT "$(pgrep -f 'pppd.*dial0')" 2>/dev/null
wait_for 60 "with the session down the leaked default takes over" only -4 lan vrf WAN
check "show ip route has no PPPoE default" hides "show ip route vrf WAN" '^P'
isp ip link set access-peer up
wait_for 60 "after the redial the PPPoE default is back" only -4 dial0 vrf WAN
wait_for 15 "and for IPv6" only -6 dial0 vrf WAN
check "traffic flows again" ping -I WAN -c2 -W2 198.51.100.1

echo "== reload live: the sessions and their routes go on, and the RIB has them"
index=$(cat /sys/class/net/dial0/ifindex /sys/class/net/dial1/ifindex)
was=$(wc -l </tmp/client.log)
check "reload live" cli -c "reload live"
wait_for 20 "the VRF's default is in the RIB again" shows "show ip route vrf WAN" '^P>\* 0.0.0.0/0 is directly connected, dial0'
wait_for 20 "and the IPv6 one" shows "show ipv6 route vrf WAN" '^P>\* ::/0 is directly connected, dial0'
wait_for 20 "and that of the global table" shows "show ip route" '^P>\* 0.0.0.0/0 is directly connected, dial1'
check "with the same sessions" [ "$(cat /sys/class/net/dial0/ifindex /sys/class/net/dial1/ifindex)" = "$index" ]
check "no route was taken for a foreign one" sh -c "! tail -n +$((was + 1)) /tmp/client.log | grep -q 'default route not installed'"
check "one default in the kernel" only -4 dial0 vrf WAN
check "traffic flows" ping -I WAN -c2 -W2 198.51.100.1

echo "== global table: static routes"
check "one IPv4 default" only -4 dial1
check "one IPv6 default" only -6 dial1
conf "ip route 0.0.0.0 0.0.0.0 203.0.113.1 250" >/dev/null
sleep 3
check "a floating static does not displace it" only -4 dial1
conf "no ip route 0.0.0.0 0.0.0.0 203.0.113.1 250" "ip route 0.0.0.0 0.0.0.0 203.0.113.1" >/dev/null
wait_for 5 "a static default wins" only -4 up2
conf "no ip route 0.0.0.0 0.0.0.0 203.0.113.1" >/dev/null
wait_for 5 "and gives it back when removed" only -4 dial1
conf "wan uplink ISP" "interface dial1" "ip next-hop interface" >/dev/null
wait_for 10 "a multi-WAN uplink over the session installs the default" shows "show ip route" '^[^ ]*>\* 0.0.0.0/0 .*directly connected, dial1'
check "and it is multi-WAN's route" wan_route
check "one default in the kernel" only -4 dial1
conf "no wan uplink ISP" >/dev/null
wait_for 10 "without the uplink the PPPoE default returns" shows "show ip route" '^P>\* 0.0.0.0/0'
conf "interface dial1" "no ppp default-route" >/dev/null
wait_for 40 "without ppp default-route: the session comes up" sh -c "ip -4 addr show dev dial1 | grep -q 'inet 10.2.0.2'"
sleep 3
check "and there is no IPv4 default" none -4
check "nor an IPv6 one" none -6

echo "== a default route the router did not install"
ip route add default via 203.0.113.9 dev up2 proto boot
conf "interface dial1" "ppp default-route" >/dev/null
wait_for 40 "the session comes up" sh -c "ip -4 addr show dev dial1 | grep -q 'inet 10.2.0.2'"
sleep 4
check "the foreign default is left in place" only -4 up2
ip route del default via 203.0.113.9 dev up2
wait_for 10 "the PPPoE default follows once it is gone" only -4 dial1
kill -TERM "$pid"
wait "$pid"
check "nothing is left after a stop (VRF)" none -4 vrf WAN
check "nothing is left after a stop (global)" none -4

echo "== no fib-install: pppd installs the default, as before"
{ echo "no fib-install"; cat /tmp/client.conf; } >/tmp/nofib.conf
bgprouter -config /tmp/nofib.conf >/tmp/nofib.log 2>&1 &
pid=$!
wait_for 40 "the kernel has the default in the VRF" only -4 dial0 vrf WAN
wait_for 40 "and in the global table" only -4 dial1
kill -TERM "$pid"
wait "$pid"

echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ] || { grep -E 'WARN|ERROR' /tmp/client.log | tail -20; exit 1; }
