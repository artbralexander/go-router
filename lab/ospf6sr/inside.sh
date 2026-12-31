#!/bin/sh
# Runs inside the lab's container, with the peer as argument:
#
#   pe1 eth1 -- eth1 peer eth2 -- eth1 pe2 eth3 -- eth1 x      peer is freeRtr or Holo, the
#   pe1 eth2 -- eth1  p2  eth2 -- eth2 pe2                     others are bgprouter
#
#   loopbacks 2001:db8::N and 192.0.2.N, N = pe1 1, peer 2, p2 3, pe2 4, x 5; SID index N, and
#   100+N for IPv4; the peer's global block starts at 17000, the others' at 16000. The way
#   over p2 costs more. IPv6 runs everywhere, IPv4 (RFC 5838) not on freeRtr, which has none.
#   x redistributes 2001:db8::9 with SID index 9.
PEER=$1
exec 2>&1
ok() { echo "  PASS  $PEER: $1"; }
bad() { echo "  FAIL  $PEER: $1"; failed=1; }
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
api() { ns $1 bgprouter api -a /run/$1.sock $2; }
configure() { _r=$1; shift; { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | ns $_r bgprouter cli -a /run/$_r.sock; }
rtr() { : >/tmp/rtr.out; for l in "$@"; do echo "$l" >&3; done; sleep 2; tr -d '\r' </tmp/rtr.out; }
# sid ROUTER PREFIX: "index node out-label@interface ..." of the SID in use
sid() { api $1 /api/segment-routing | jq -r --arg p $2 '.prefix_sids[] | select(.prefix == $p and .used) | "\(.index) \(.node) " + ([.paths[] | "\(.out // [] | map(tostring) | join("/"))@\(.interface)"] | sort | join(" "))'; }
# node ROUTER PROTO ID JQ: something of a node as ROUTER sees it
node() { api $1 /api/segment-routing | jq -ec --arg i $3 '.igps[] | select(.protocol == "'$2'") | .nodes[] | select(.id == $i) | '"$4"; }
seen() { # NS IF COMMAND: the labelled packets while COMMAND runs, in /tmp/cap
  timeout 30 ip netns exec $1 tcpdump -p -lni $2 mpls >/tmp/cap 2>/dev/null & c=$!; sleep 1; eval "$3" >/dev/null 2>&1; sleep 1; kill $c 2>/dev/null; wait $c 2>/dev/null
}
is() { [ "$1" = "$2" ] || { echo "is '$1', not '$2'"; return 1; }; }

[ $PEER = holo ] && FAMS="ipv6 ipv4" || FAMS=ipv6
for n in pe1 peer p2 pe2 x; do ip netns add $n; done
for n in pe1 peer p2 pe2 x; do
  ns $n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.default.accept_dad=0 2>/dev/null
  ns $n ip link set lo up
done
link() { # NS IF NS IF
  ip link add ta mtu 1600 type veth peer name tb mtu 1600
  ip link set ta netns $1 name $2; ip link set tb netns $3 name $4
  # freeRtr gets the frames as they are: with checksums
  ns $1 ethtool -K $2 tx off gso off gro off tso off >/dev/null; ns $3 ethtool -K $4 tx off gso off gro off tso off >/dev/null
  ns $1 ip link set $2 up; ns $3 ip link set $4 up
}
link pe1 eth1 peer eth1; link peer eth2 pe2 eth1; link pe1 eth2 p2 eth1; link p2 eth2 pe2 eth2; link pe2 eth3 x eth1
for n in pe1 p2 pe2 x; do
  ns $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  ns $n sh -c 'for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 >$f; done'
done

iface() { # IF LINK N COST [ONLY6]
  echo "interface $1"; echo " mtu 1600"; echo " ipv6 address 2001:db8:$2::$3/64"
  [ "$5" ] || echo " ip address 10.$2.0.$3 255.255.255.0"
  echo " ospfv3 network point-to-point"; echo " ospfv3 hello-interval 2"; echo " ospfv3 dead-interval 8"; echo " ospfv3 cost $4"; echo " ospfv3 1 ipv6 area 0"
  [ "$5" ] || echo " ospfv3 1 ipv4 area 0"
}
[ $PEER = freertr ] && only6=1 || only6=
cfg() { # NAME N
  echo "hostname $1"; echo "router-id 192.0.2.$2"; echo "api socket /run/$1.sock"; echo "ip routing"
  echo "interface Loopback0"; echo " ip address 192.0.2.$2 255.255.255.255"; echo " ipv6 address 2001:db8::$2/128"; echo " ospfv3 1 ipv6 area 0"; echo " ospfv3 1 ipv4 area 0"
  case $1 in
  pe1) iface eth1 81 1 10 $only6; iface eth2 83 1 50 ;;
  p2) iface eth1 83 3 50; iface eth2 84 3 50 ;;
  pe2) iface eth1 82 4 10 $only6; iface eth2 84 4 50; iface eth3 85 4 10 ;;
  x) echo "interface Loopback9"; echo " ipv6 address 2001:db8::9/128"; iface eth1 85 5 10 ;;
  esac
  echo "segment-routing mpls"; echo " connected-prefix-sid-map"
  echo "  address-family ipv4"; echo "   192.0.2.$2/32 index $((100 + $2)) range 1"; echo "  exit-address-family"
  echo "  address-family ipv6"; echo "   2001:db8::$2/128 index $2 range 1"; [ $1 = x ] && echo "   2001:db8::9/128 index 9 range 1"; echo "  exit-address-family"
  echo "router ospfv3 1"; echo " router-id 192.0.2.$2"; echo " segment-routing mpls"; [ $PEER = holo ] && echo " extended-lsa only"
  for f in ipv4 ipv6; do echo " address-family $f unicast"; [ $1 = x ] && [ $f = ipv6 ] && echo "  redistribute connected"; echo " exit-address-family"; done
  echo end
}
for r in "pe1 1" "p2 3" "pe2 4" "x 5"; do set -- $r
  cfg $1 $2 >/lab/$1.cfg; ns $1 bgprouter -config /lab/$1.cfg >/tmp/$1.log 2>&1 </dev/null &
done
set -- $PEER
case $PEER in
freertr)
  ns peer sysctl -qw net.ipv6.conf.all.disable_ipv6=1 # freeRtr is the router, not this namespace
  ns peer python3 /lab/udpif.py eth1 22001 21001 eth2 22002 21002 >/tmp/udpif.log 2>&1 &
  mkfifo /tmp/console; : >/tmp/rtr.out
  ns peer java -Xmx512m -jar /rtr.jar routersc /lab/rtr-hw.txt /lab/rtr-sw.txt </tmp/console >>/tmp/rtr.out 2>&1 &
  exec 3>/tmp/console
  echo "terminal length 0" >&3 ;;
holo)
  ns peer sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  ns peer sh -c 'echo 100000 >/proc/sys/net/mpls/platform_labels; for i in lo eth1 eth2; do echo 1 >/proc/sys/net/mpls/conf/$i/input; done' 2>/dev/null
  ns peer ip addr add 192.0.2.2/32 dev lo; ns peer ip addr add 2001:db8::2/128 dev lo; ns peer ip addr add fe80::1/64 dev lo
  for i in 1 2; do ns peer ip addr add 10.8$i.0.2/24 dev eth$i; ns peer ip addr add 2001:db8:8$i::2/64 dev eth$i; done
  ns peer sh -c 'for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 >$f; done'
  ns peer holod >/tmp/holod.log 2>&1 </dev/null &
  sleep 5; ns peer holo-cli --file /lab/holo.conf ;;
esac

for f in $FAMS; do
  case $f in
  ipv6) pr=ospf6; o=0; a=2001:db8::; m=128; big=9 ;;
  ipv4) pr=ospf6-ipv4; o=100; a=192.0.2.; m=32; big= ;;
  esac
  echo "== $PEER, $f: the control plane"
  wait_for 90 "$f: both routers next to it have it as neighbor" "cli pe1 'show ospfv3 $f neighbor' | grep '^192.0.2.2 .*FULL' && cli pe2 'show ospfv3 $f neighbor' | grep '^192.0.2.2 .*FULL'"
  wait_for 30 "$f: its global block" "is \"\$(node pe1 $pr 192.0.2.2 '[.segment_routing, .global_block[0].start]')\" '[true,17000]'"
  wait_for 30 "$f: its prefix SID, without a label for the last hop" "is \"\$(sid pe1 ${a}2/$m)\" '$((o + 2)) 192.0.2.2 @eth1'"
  wait_for 30 "$f: a SID behind it gets the label of its block" "is \"\$(sid pe1 ${a}4/$m)\" '$((o + 4)) 192.0.2.4 $((17004 + o))@eth1' && is \"\$(sid pe1 ${a}5/$m)\" '$((o + 5)) 192.0.2.5 $((17005 + o))@eth1'"
  wait_for 5 "$f: the label of our block toward p2" "is \"\$(sid p2 ${a}2/$m | cut -d' ' -f1,2)\" '$((o + 2)) 192.0.2.2'"
  [ $big ] && wait_for 30 "$f: the SID of an external prefix" "is \"\$(sid pe1 ${a}9/$m)\" '9 192.0.2.5 17009@eth1'"
  wait_for 30 "$f: its adjacency SIDs" "node pe1 $pr 192.0.2.2 '[.links[] | select(.adjacency_sids) | .to] | sort == [\"192.0.2.1\",\"192.0.2.4\"]'"
  if [ $PEER = freertr ]; then
    wait_for 30 "$f: it has labels for our SIDs" "rtr 'show mpls forwarding' > /tmp/t; grep -E '^17001 .*ethernet1 .* 3 ' /tmp/t && grep -E '^17004 .*ethernet2 .* 3 ' /tmp/t && grep -E '^17005 .*ethernet2 .* 16005 ' /tmp/t"
  elif [ -d /proc/sys/net/mpls ]; then
    wait_for 30 "$f: it has labels for our SIDs" "ns peer ip -f mpls route > /tmp/t; grep '^$((17001 + o)) ' /tmp/t && grep '^$((17004 + o)) ' /tmp/t && grep '^$((17005 + o)) as to $((16005 + o)) ' /tmp/t"
  fi
done
if [ $PEER = holo ]; then
  wait_for 5 "no LSA of RFC 5340 is left, on either side" "! cli pe1 'show ospfv3 database detail' | grep -E 'LS Type: (Router|Network|Intra-Area-Prefix|Link)$'"
fi
if [ -d /proc/sys/net/mpls ]; then
  for f in $FAMS; do
    [ $f = ipv6 ] && { o=0; a=2001:db8::; } || { o=100; a=192.0.2.; }
    echo "== $PEER, $f: traffic"
    wait_for 30 "$f: pe1 to x through it" "ns pe1 ping -c3 -W1 -I ${a}1 ${a}5"
    seen pe1 eth1 "ns pe1 ping -c3 -W1 -I ${a}1 ${a}5"
    wait_for 0 "$f: with the label of its block" "grep 'label $((17005 + o)),.*${a}1 > ${a}5' /tmp/cap"
    seen pe2 eth1 "ns pe1 ping -c3 -W1 -I ${a}1 ${a}5"
    wait_for 0 "$f: swapped to ours" "grep 'label $((16005 + o)),.*${a}1 > ${a}5' /tmp/cap"
    wait_for 0 "$f: and back, with its label for pe1" "grep 'label $((17001 + o)),.*${a}5 > ${a}1' /tmp/cap"
    if [ $PEER = freertr ]; then
      seen pe2 eth1 "rtr 'ping 2001:db8::5 vrf v1 source lo0 repeat 5'; sleep 6; cp /tmp/rtr.out /tmp/p"
      wait_for 0 "$f: from freeRtr itself" "tr -d '\r' </tmp/p | grep -E 'recv/sent/lost[^=]*=[3-5]/5'"
    else
      seen pe2 eth1 "ns peer ping -c3 -W1 -I ${a}2 ${a}5"
    fi
    wait_for 0 "$f: labelled by it" "grep 'label $((16005 + o)),.*${a}2 > ${a}5' /tmp/cap"
  done
else echo "  SKIP  traffic: this kernel has no MPLS"; fi
echo "== $PEER: changes"
ns pe1 ip link set eth1 down
for f in $FAMS; do
  [ $f = ipv6 ] && { o=0; a=2001:db8::; m=128; } || { o=100; a=192.0.2.; m=32; }
  wait_for 20 "$f: the link to it fails: over p2, with p2's label" "is \"\$(sid pe1 ${a}5/$m)\" '$((o + 5)) 192.0.2.5 $((16005 + o))@eth2'"
  [ -d /proc/sys/net/mpls ] || continue
  wait_for 10 "$f: with traffic" "ns pe1 ping -c3 -W1 -I ${a}1 ${a}5"
  # not through the peers: neither uses the SIDs of external prefixes (RFC 8666 section 6)
  [ $f = ipv6 ] && wait_for 5 "$f: the external prefix by its SID" "ns pe1 ping -c3 -W1 -I ${a}1 ${a}9"
done
ns pe1 ip link set eth1 up
wait_for 60 "and back" "is \"\$(sid pe1 2001:db8::5/128)\" '5 192.0.2.5 17005@eth1'"
configure pe2 "segment-routing mpls" "connected-prefix-sid-map" "address-family ipv6" "no 2001:db8::4/128 index 4 range 1" "2001:db8::4/128 index 44 range 1" >/dev/null
wait_for 20 "a new index" "is \"\$(sid pe1 2001:db8::4/128)\" '44 192.0.2.4 17044@eth1'"
[ $PEER = freertr ] && wait_for 20 "which it follows" "rtr 'show mpls forwarding' | grep -E '^17044 .*ethernet2 .* 3 '"
if [ $PEER = freertr ]; then
  # Flexible algorithms: freeRtr says that it takes part. It has no definitions, no link
  # attributes and no SIDs of an algorithm (Holo has nothing of all that), so it would drop
  # labelled packets of the algorithm: a metric that its links do not have keeps them away.
  echo "== $PEER: flexible algorithms"
  rtr "configure terminal" "vrf definition v2" exit "router ospf6 1" "flexalgo 128 v2" end >/tmp/flex.out
  for r in pe1 p2 pe2; do
    configure $r "router ospfv3 1" "flex-algo 128" >>/tmp/flex.out
    for i in eth1 eth2; do [ $r-$i = pe1-eth1 ] || [ $r-$i = pe2-eth1 ] || configure $r "interface $i" "ospfv3 1 ipv6 te-metric flex-algo 7" >>/tmp/flex.out; done
  done
  configure pe2 "segment-routing mpls" "connected-prefix-sid-map" "address-family ipv6 algorithm 128" "2001:db8::4/128 index 804 range 1" >>/tmp/flex.out
  configure pe1 "router ospfv3 1" "flex-algo 128" advertise-definition >>/tmp/flex.out
  wait_for 30 "it takes part in algorithm 128, by our reading of its LSA" "cli pe1 'show ospfv3 ipv6 topology flex-algo 128' | grep '^192.0.2.2 .*eth1'"
  wait_for 0 "its adjacencies stay, with our definition in the area" "cli pe1 'show ospfv3 ipv6 neighbor' | grep '^192.0.2.2 .*FULL' && rtr 'show ipv6 route v1' | grep -i '2001:db8::4/128'"
  configure pe1 "router ospfv3 1" "flex-algo 128" "metric-type te-metric" >>/tmp/flex.out
  wait_for 30 "with a metric that its links do not have, the algorithm goes around it" "cli pe1 'show ospfv3 ipv6 rib flex-algo 128' | grep '^2001:db8::4/128 .*eth2'"
  wait_for 0 "and the ordinary path does not" "is \"\$(sid pe1 2001:db8::5/128)\" '5 192.0.2.5 17005@eth1'"
  for r in pe1 p2 pe2; do configure $r "router ospfv3 1" "no flex-algo 128" >>/tmp/flex.out; done
  wait_for 20 "no algorithm is left" "! cli pe1 'show ospfv3 ipv6 rib flex-algo 128' | grep 2001:db8"
fi
if [ $PEER = freertr ]; then # SRv6 (RFC 9513): it announces a locator, and does not read those of others
  echo "== $PEER: SRv6"
  loc() { api pe1 /api/ospf6/srv6 | jq -ec '.[] | select(.router == "192.0.2.2") | .locators[] | select(.prefix == "2001:db8:f2::/64") | '"$1"; }
  wait_for 20 "its locator, with the End SID" "is \"\$(loc '[.algorithm, .metric, .sids[0].sid, .sids[0].behavior]')\" '[0,0,\"2001:db8:f2::1\",29]'"
  wait_for 0 "without SRv6 of our own: no route, it is in no LSA for prefixes" "! cli pe1 'show ipv6 route 2001:db8:f2::1' | grep eth1"
  configure pe1 "segment-routing srv6" "locators" "locator MAIN" "prefix 2001:db8:f1::/48" end "configure terminal" "interface eth1" "segment-routing srv6" "interface eth2" "segment-routing srv6" "router ospfv3 1" "segment-routing srv6 locator MAIN" >/tmp/srv6.cfg
  wait_for 20 "a route to it with SRv6, by its Locator LSA only" "cli pe1 'show ipv6 route 2001:db8:f2::1' | grep eth1"
  wait_for 10 "and it answers there" "ns pe1 ping -c3 -W1 -I 2001:db8::1 2001:db8:f2::1"
  wait_for 20 "it has the locator of pe1 as a prefix" "rtr 'show ipv6 route v1' | grep -i '2001:db8:f1::/48'"
  wait_for 20 "and floods the Locator LSA of pe1, which pe2 reads" "api pe2 /api/ospf6/srv6 | jq -e '.[] | select(.router == \"192.0.2.1\") | .locators[] | select(.prefix == \"2001:db8:f1::/48\")'"
  configure pe1 "router ospfv3 1" "no segment-routing srv6 locator MAIN" exit "no segment-routing srv6" >/dev/null
  wait_for 20 "pe1 stops SRv6: the locator goes everywhere" "! api pe2 /api/ospf6/srv6 | jq -e '.[] | select(.router == \"192.0.2.1\")' && ! rtr 'show ipv6 route v1' | grep -i '2001:db8:f1::/48'"
fi
configure x "router ospfv3 1" "no segment-routing mpls" >/dev/null
wait_for 20 "x stops segment routing: no SID, the route stays" "is \"\$(sid pe1 2001:db8::5/128)\" '' && cli pe1 'show ipv6 route 2001:db8::5' | grep eth1"
wait_for 0 "no adjacency was reset by it" "! grep -h 'from=FULL\|from=Full' /tmp/x.log"
wait_for 0 "no errors in the logs" "! grep -hE 'level=ERROR|panic' /tmp/pe1.log /tmp/p2.log /tmp/pe2.log /tmp/x.log"

if [ $failed ]; then
  for r in pe1 pe2; do grep -E 'WARN|ERROR|panic' /tmp/$r.log | cut -c1-250 | head -8; cli $r "show ospfv3 neighbor"; cli $r "show ospfv3 segment-routing"; cli $r "show mpls forwarding-table"; done
  cli pe1 "show ospfv3 database detail" | head -150
  if [ $PEER = freertr ]; then rtr "show ipv6 ospf 1 nei" "show ipv6 ospf 1 database 0" "show mpls forwarding" "show logging last 30" | grep -v 'unlabelled  *0$' | tail -110; head -5 /tmp/udpif.log
  else ns peer ip -f mpls route; ns peer ip -6 route | head -20; tail -20 /var/log/holod.log; fi
fi
echo "DONE $PEER"
