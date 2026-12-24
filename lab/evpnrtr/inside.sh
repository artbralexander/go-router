#!/bin/sh
# Runs inside the lab's container: bgprouter and freeRtr as directly connected PEs.
#
#   h1 -- eth1 [pe: bgprouter] eth0 -- eth1 [rtr: freeRtr] eth2 -- h2    EVPN-VPWS, service 101
#
# Needs no MPLS in the kernel: bgprouter's service is eBPF, freeRtr is a program.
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
configure() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | ns pe bgprouter cli -a /run/pe.sock >/dev/null; }
# rtr COMMAND...: typed on freeRtr's console; its answer
rtr() { : >/tmp/rtr.out; for l in "$@"; do echo "$l" >&3; done; sleep 2; tr -d '\r' </tmp/rtr.out; }

for n in pe rtr h1 h2; do ip netns add $n; ns $n ip link set lo up; done
link() { # NS IF NS IF
  ip link add ta mtu 1500 type veth peer name tb mtu 1500
  ip link set ta netns $1 name $2; ip link set tb netns $3 name $4
  # freeRtr gets the frames as they are: with checksums
  ns $1 ethtool -K $2 tx off gso off gro off tso off >/dev/null; ns $3 ethtool -K $4 tx off gso off gro off tso off >/dev/null
  ns $1 ip link set $2 up; ns $3 ip link set $4 up
}
link pe eth0 rtr eth1; link pe eth1 h1 eth0; link rtr eth2 h2 eth0
ns h1 ip addr add 192.168.10.1/24 dev eth0; ns h2 ip addr add 192.168.10.2/24 dev eth0
ns rtr sysctl -qw net.ipv6.conf.all.disable_ipv6=1 # freeRtr is the router, not this namespace
ns pe sysctl -qw net.ipv4.ip_forward=1

ns rtr python3 /lab/udpif.py eth1 22001 21001 eth2 22002 21002 >/tmp/udpif.log 2>&1 &
mkfifo /tmp/console; : >/tmp/rtr.out
ns rtr java -Xmx512m -jar /rtr.jar routersc /lab/rtr-hw.txt /lab/rtr-sw.txt </tmp/console >>/tmp/rtr.out 2>&1 &
exec 3>/tmp/console
ns pe bgprouter -config /lab/pe.cfg >/tmp/pe.log 2>&1 </dev/null &
wait_for 90 "the BGP session is up" "cli 'show bgp summary' | grep -E '^10.9.0.2 ' | grep -qvE 'Idle|Active|Connect|Open'"
sed 's/^/    freeRtr: /' /tmp/rtr.out | head -20

echo "== EVPN-VPWS"
wait_for 30 "the service is up, the PE is freeRtr" "cli 'show l2vpn evpn vc' | grep ' FREERTR ' | grep ' up ' | grep -q '10.9.0.2'"
cli "show bgp l2vpn evpn" | sed 's/^/    /'
rtr "show ipv4 bgp 1 evpn database" | sed 's/^/    /'
wait_for 30 "h1 -> h2" "ns h1 ping -c3 -W1 192.168.10.2"
wait_for 10 "h2 -> h1" "ns h2 ping -c3 -W1 192.168.10.1"
wait_for 10 "larger frames" "ns h1 ping -c2 -s 1400 -W1 192.168.10.2"
rtr "conf t" "router bgp4 1" "no afi-evpn 101 bridge 1" end >/dev/null
wait_for 30 "freeRtr removes the service: down here" "cli 'show l2vpn evpn vc' | grep -q 'no PE advertises service 101'"
rtr "conf t" "router bgp4 1" "afi-evpn 101 bridge 1" "afi-evpn 101 encap vpws" "afi-evpn 101 update eth1" end >/dev/null
wait_for 30 "it is back" "ns h1 ping -c2 -W1 192.168.10.2"
configure "l2vpn evpn instance 101 point-to-point" "vpws context FREERTR" "shutdown"
wait_for 20 "shutdown here: freeRtr has no path" "! ns h2 ping -c1 -W1 192.168.10.1"
configure "l2vpn evpn instance 101 point-to-point" "vpws context FREERTR" "no shutdown"
wait_for 30 "and again" "ns h2 ping -c2 -W1 192.168.10.1"

wait_for 1 "no session was reset, no errors in the log" "! grep -E 'level=ERROR|panic|NOTIFICATION' /tmp/pe.log"

if [ $fail != 0 ]; then
  grep -E 'WARN|ERROR|panic' /tmp/pe.log | cut -c1-250 | head -20
  cli "show l2vpn evpn evi detail"
  rtr "show ipv4 bgp 1 summary" "show bridge 1" "show mpls forwarding" | tail -60
  cat /tmp/udpif.log | head
fi
echo "passed: $pass  failed: $fail"
[ $fail = 0 ]
