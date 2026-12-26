#!/bin/sh
# Runs inside the lab's container:
#
#   pe1 eth1 -- eth1 rtr eth2 -- eth1 pe2 eth2 -- eth1 x      rtr is freeRtr, the others bgprouter
#
#   loopbacks 192.0.2.N, N = pe1 1, rtr 2, pe2 3, x 4; links 10.81.{1,2,3}.0/24
#   tunnels: pe1 to pe2 (freeRtr is transit) and to rtr (tail), rtr to x (head; pe2 is transit
#   and completes the explicit route, which freeRtr leaves loose), x to pe1 (both kinds of transit)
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
cli() { ns $1 bgprouter cli -a /run/$1.sock -c "$2"; }
configure() { _r=$1; shift; { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | ns $_r bgprouter cli -a /run/$_r.sock >/dev/null; }
# rtr COMMAND...: typed on freeRtr's console; its answer
rtr() { : >/tmp/rtr.out; for l in "$@"; do echo "$l" >&3; done; sleep 2; tr -d '\r' </tmp/rtr.out; }
up() { ns $1 bgprouter api -a /run/$1.sock /api/mpls/traffic-eng | jq -e --arg n Tunnel$2 '.tunnels[] | select(.name == $n) | .up'; }

for n in pe1 rtr pe2 x; do ip netns add $n; ns $n ip link set lo up; done
link() { # NS IF NS IF
  ip link add ta mtu 1500 type veth peer name tb mtu 1500
  ip link set ta netns $1 name $2; ip link set tb netns $3 name $4
  # freeRtr gets the frames as they are: with checksums
  ns $1 ethtool -K $2 tx off gso off gro off tso off >/dev/null; ns $3 ethtool -K $4 tx off gso off gro off tso off >/dev/null
  ns $1 ip link set $2 up; ns $3 ip link set $4 up
}
link pe1 eth1 rtr eth1; link rtr eth2 pe2 eth1; link pe2 eth2 x eth1
ns rtr sysctl -qw net.ipv6.conf.all.disable_ipv6=1 # freeRtr is the router, not this namespace
for n in pe1 pe2 x; do
  ns $n sysctl -qw net.ipv4.ip_forward=1
  # the answers come from addresses that pe2 has no route to: the kernel's filter would drop them
  ns $n sh -c 'for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 >$f; done'
done

iface() { echo "interface $1"; echo " ip address $2 255.255.255.0"; echo " ip ospf 1 area 0"; echo " ip ospf network point-to-point"; echo " mpls traffic-eng tunnels"; echo " ip rsvp bandwidth 50000"; }
tunnel() { echo "interface Tunnel$1"; echo " ip unnumbered Loopback0"; echo " tunnel mode mpls traffic-eng"; echo " tunnel destination $2"; echo " tunnel mpls traffic-eng bandwidth 3000"; echo " tunnel mpls traffic-eng record-route"; echo " tunnel mpls traffic-eng path-option 1 dynamic"; echo " tunnel mpls traffic-eng affinity 0x0 mask 0x0"; }
cfg() { # NAME N
  echo "hostname $1"; echo "router-id 192.0.2.$2"; echo "api socket /run/$1.sock"; echo "ip routing"; echo "mpls traffic-eng tunnels"
  echo "interface Loopback0"; echo " ip address 192.0.2.$2 255.255.255.255"; echo " ip ospf 1 area 0"
  echo "interface Loopback9"; echo " ip address 198.51.100.$2 255.255.255.255"
  case $1 in
  pe1) iface eth1 10.81.1.1; tunnel 1 192.0.2.3; tunnel 2 192.0.2.2; echo "ip route 198.51.100.3 255.255.255.255 Tunnel1" ;;
  pe2) iface eth1 10.81.2.3; iface eth2 10.81.3.3 ;;
  x) echo "interface Loopback8"; echo " ip address 10.99.0.2 255.255.255.255"; iface eth1 10.81.3.4; tunnel 1 192.0.2.1; echo "ip route 198.51.100.1 255.255.255.255 Tunnel1" ;;
  esac
  echo "router ospf 1"; echo " router-id 192.0.2.$2"; echo " mpls traffic-eng area 0"; echo " mpls traffic-eng router-id Loopback0"; echo end
}
for r in "pe1 1" "pe2 3" "x 4"; do set -- $r
  cfg $1 $2 > /lab/$1.cfg; ns $1 bgprouter -config /lab/$1.cfg >/tmp/$1.log 2>&1 </dev/null &
done
ns rtr python3 /lab/udpif.py eth1 22001 21001 eth2 22002 21002 >/tmp/udpif.log 2>&1 &
mkfifo /tmp/console; : >/tmp/rtr.out
ns rtr java -Xmx512m -jar /rtr.jar routersc /lab/rtr-hw.txt /lab/rtr-sw.txt </tmp/console >>/tmp/rtr.out 2>&1 &
exec 3>/tmp/console

echo "== TE database"
wait_for 120 "OSPF: all routers and links in pe1's database" "[ \"\$(ns pe1 bgprouter api -a /run/pe1.sock /api/mpls/traffic-eng/topology | jq -c '.[0].nodes | [length, ([.[].links[]?] | length)]')\" = '[4,6]' ]"
wait_for 5 "freeRtr's link: metric, colour, bandwidth" "cli pe1 'show mpls traffic-eng topology' | grep -A3 'Intf Address:10.81.1.2' > /tmp/t && grep 'TE metric:77.*flags:0x5' /tmp/t && grep 'physical_bw: 100000 (kbps)' /tmp/t"
echo "== RSVP"
wait_for 60 "pe1 to pe2: freeRtr is transit" "up pe1 1"
wait_for 60 "pe1 to freeRtr: it is the tail" "up pe1 2"
wait_for 60 "freeRtr to x: it is the head, pe2 completes the route" "cli x 'show mpls traffic-eng tunnels brief' | grep -E '192.0.2.4 +[^ ]+1 +- +up/up'"
wait_for 60 "x to pe1, through pe2 and freeRtr" "up x 1"
wait_for 5 "freeRtr's bandwidth is reserved on pe2" "cli pe2 'show ip rsvp interface' | grep -E '2 +ena +5000K'"
wait_for 5 "the recorded route has freeRtr's addresses" "cli pe1 'show mpls traffic-eng tunnels Tunnel1' | grep 'Record .*10.81.[12].2'"
rtr "show ipv4 rsvp v1 summary" | sed 's/^/    freeRtr: /'
if [ -d /proc/sys/net/mpls ]; then
  echo "== traffic"
  seen() { timeout 30 ip netns exec $1 tcpdump -p -lni $2 mpls >/tmp/cap 2>/dev/null & c=$!; sleep 1; eval "$3" >/dev/null 2>&1; sleep 1; kill $c 2>/dev/null; wait $c 2>/dev/null; }
  wait_for 20 "pe1 to pe2 over Tunnel1" "ns pe1 ping -c3 -W1 -I 192.0.2.1 198.51.100.3"
  seen pe1 eth1 "ns pe1 ping -c3 -W1 -I 192.0.2.1 198.51.100.3"
  wait_for 0 "labelled on the wire" "grep '192.0.2.1 > 198.51.100.3: ICMP echo request' /tmp/cap"
  configure pe1 "ip route 198.51.100.2 255.255.255.255 Tunnel2"
  wait_for 20 "x to pe1 over its tunnel" "ns x ping -c3 -W1 -I 192.0.2.4 198.51.100.1"
  seen pe2 eth1 "rtr 'ping 10.99.0.2 vrf v1 source lo0 repeat 5'; sleep 6; cp /tmp/rtr.out /tmp/p"
  wait_for 0 "freeRtr to x over its tunnel" "tr -d '\r' </tmp/p | grep -E 'recv/sent/lost[^=]*=[3-5]/5' "
  sed 's/^/    ping: /' /tmp/p; tail -4 /tmp/cap
else echo "  SKIP  traffic: this kernel has no MPLS"; fi
echo "== refresh and teardown"
sleep 200
wait_for 0 "all are up after several lifetimes" "up pe1 1 && up pe1 2 && up x 1 && cli x 'show mpls traffic-eng tunnels brief' | grep -E '192.0.2.4 +[^ ]+1 +- +up/up'"
wait_for 0 "and were never down" "cli pe1 'show mpls traffic-eng tunnels' | grep -c 'times up: 1' | grep -q 2"
configure pe1 "no interface Tunnel1"
wait_for 10 "pe1 removes its tunnel: freeRtr passes the teardown on" "! cli pe2 'show mpls traffic-eng tunnels brief' | grep 'Tunnel1 .*192.0.2.3'"
rtr "conf t" "no int tun1" end >/dev/null # "shutdown" leaves its path alone
wait_for 20 "freeRtr removes its own" "! cli x 'show mpls traffic-eng tunnels brief' | grep -E '^rtr:tunnel1' && ! cli pe2 'show ip rsvp interface' | grep -E '2 +ena +5000K'"
rtr "conf t" "$(sed -n '/^int tun1/,/^ exit/p' /lab/rtr-sw.txt)" end >/dev/null
wait_for 60 "and sets it up again" "cli x 'show mpls traffic-eng tunnels brief' | grep -E '192.0.2.4 +[^ ]+1 +- +up/up'"
wait_for 0 "no message was malformed" "! cli pe1 'show ip rsvp counters' | grep 'Malformed: [1-9]' && ! cli pe2 'show ip rsvp counters' | grep 'Malformed: [1-9]'"
wait_for 0 "no errors in the logs" "! grep -hE 'level=ERROR|panic' /tmp/pe1.log /tmp/pe2.log /tmp/x.log"

if [ $fail != 0 ]; then
  for r in pe1 pe2 x; do grep -E 'WARN|ERROR|panic' /tmp/$r.log | cut -c1-250 | head -8; cli $r "show mpls traffic-eng tunnels"; cli $r "show ip rsvp counters"; cli $r "show ip ospf neighbor"; done
  rtr "show ipv4 ospf 1 neighbor" "show ipv4 rsvp v1 summary" "show logging last 30" "show mpls forwarding" | tail -90
  head /tmp/udpif.log
fi
echo "passed: $pass  failed: $fail"
[ $fail = 0 ]
