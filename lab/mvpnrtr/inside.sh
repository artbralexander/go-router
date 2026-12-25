#!/bin/sh
# Runs inside the lab's container: bgprouter and freeRtr as directly connected PEs that
# exchange the routes of a multicast VPN.
#
#   h1 -- eth1 [pe: bgprouter] eth0 -- eth1 [rtr: freeRtr]
exec 2>&1
pass=0 fail=0
ok() { echo "  PASS  $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL  $1"; fail=$((fail + 1)); }
wait_for() { # SECONDS NAME COMMAND
  end=$(($(date +%s) + $1))
  while :; do
    if eval "$3" >/dev/null 2>&1; then ok "$2"; return; fi
    [ $(date +%s) -ge $end ] && break; sleep 1
  done
  bad "$2"; eval "$3" 2>&1 | head -12 | sed 's/^/        /'
}
ns() { n=$1; shift; ip netns exec $n "$@"; }
cli() { ns pe bgprouter cli -a /run/pe.sock -c "$1"; }
configure() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | ns pe bgprouter cli -a /run/pe.sock | grep "^%"; }
# rtr COMMAND...: typed on freeRtr's console; its answer
rtr() { : >/tmp/rtr.out; for l in "$@"; do echo "$l" >&3; done; sleep 2; tr -d '\r' </tmp/rtr.out; }

for n in pe rtr h1; do ip netns add $n; ns $n ip link set lo up; done
link() { # NS IF NS IF
  ip link add ta mtu 1500 type veth peer name tb mtu 1500
  ip link set ta netns $1 name $2; ip link set tb netns $3 name $4
  # freeRtr gets the frames as they are: with checksums
  ns $1 ethtool -K $2 tx off gso off gro off tso off >/dev/null; ns $3 ethtool -K $4 tx off gso off gro off tso off >/dev/null
  ns $1 ip link set $2 up; ns $3 ip link set $4 up
}
link pe eth0 rtr eth1; link pe eth1 h1 eth0
ns rtr sysctl -qw net.ipv6.conf.all.disable_ipv6=1 # freeRtr is the router, not this namespace
ns pe sysctl -qw net.ipv4.ip_forward=1

ns rtr python3 /lab/udpif.py eth1 22001 21001 >/tmp/udpif.log 2>&1 &
mkfifo /tmp/console; : >/tmp/rtr.out
ns rtr java -Xmx512m -jar /rtr.jar routersc /lab/rtr-hw.txt /lab/rtr-sw.txt </tmp/console >>/tmp/rtr.out 2>&1 &
exec 3>/tmp/console
ns pe bgprouter -config /lab/pe.cfg >/tmp/pe.log 2>&1 </dev/null &
wait_for 90 "the BGP session is up" "cli 'show bgp summary' | grep -E '^10.9.0.2 ' | grep -qvE 'Idle|Active|Connect|Open'"
sed 's/^/    freeRtr: /' /tmp/rtr.out | head -20

echo "== routes of freeRtr"
wait_for 30 "its PE is known (type 1)" "cli 'show bgp ipv4 mvpn' | grep -qF '[1][65000:2]'"
wait_for 10 "its flow (type 3), with an mLDP tunnel, is kept" "cli 'show bgp ipv4 mvpn' | grep -F '[3][65000:2]' | grep -F '[192.168.2.10]' | grep -qF '[232.1.1.7]'"
cli "show bgp ipv4 mvpn" | sed 's/^/    /'
cli "show mvpn detail" | sed 's/^/    /'

echo "== routes of bgprouter"
rtr "show ipv4 bgp 1 mvpn database" >/tmp/db; sed 's/^/    /' /tmp/db
wait_for 30 "freeRtr has our type 1 route" "rtr 'show ipv4 bgp 1 mvpn database' | grep -q '65000:1$\|65000:1 '"
wait_for 5 "the VPN route names our PE and VRF" "cli 'show bgp vpnv4 unicast all neighbors 10.9.0.2 advertised-routes' | grep -F 192.168.1.0/24 | grep -q 'MVPN VRF:10.9.0.1:'"
rtr "conf t" "router bgp4 1" "no afi-vrf red adv-sa 232.1.1.7 192.168.2.10" end >/dev/null
wait_for 30 "freeRtr withdraws its flow" "! cli 'show bgp ipv4 mvpn' | grep -qF '[232.1.1.7]'"
configure "interface eth1" "no vrf forwarding RED" exit "router bgp 65000" "no address-family ipv4 vrf RED" exit "no ip multicast-routing vrf RED" "no vrf definition RED"
wait_for 30 "without the VRF our routes go" "! rtr 'show ipv4 bgp 1 mvpn database' | tail -n 20 | grep -q '65000:1$\|65000:1 '"
wait_for 1 "no session was reset, no errors in the log" "! grep -E 'level=ERROR|panic|NOTIFICATION' /tmp/pe.log"

if [ $fail != 0 ]; then
  grep -E 'WARN|ERROR|panic' /tmp/pe.log | cut -c1-250 | head -20
  rtr "show ipv4 bgp 1 summary" "show ipv4 bgp 1 mvpn database" "show ipv4 bgp 1 vpnuni database" | tail -60
  head /tmp/udpif.log
fi
echo "passed: $pass  failed: $fail"
[ $fail = 0 ]
