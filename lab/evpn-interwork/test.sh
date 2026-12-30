#!/bin/sh
# Runs inside the VM: bridge domains that join VXLAN, EVPN over MPLS and VPLS. See setup.sh.
# Prints PASS/FAIL lines and "INTERWORK VM TEST DONE".
here=$(dirname "$0")
export PATH=/mnt:$PATH # the bgprouter under test
exec 2>&1
: >/tmp/passes; : >/tmp/fails
ok() { echo "PASS $1"; echo >>/tmp/passes; }
bad() { echo "FAIL $1 ($(date +%H:%M:%S))"; echo >>/tmp/fails; }
wait_for() {
  t=$1 name=$2 cmd=$3; end=$(($(date +%s) + t))
  while :; do
    if eval "$cmd" >/dev/null 2>&1; then ok "$name"; return; fi
    [ $(date +%s) -ge $end ] && break; sleep 1
  done
  bad "$name"; echo "    command: $cmd"; eval "$cmd" 2>&1 | head -15 | sed 's/^/    /'
}
ns() { n=$1; shift; ip netns exec $n "$@"; }
cli() { n=$1; shift; ns $n bgprouter cli -a /run/$n.sock -c "$*"; }
has() { n=$1 re=$2; shift 2; cli $n "$*" | grep -qE -- "$re"; }
configure() { n=$1; shift; { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | ns $n bgprouter cli -a /run/$n.sock; }
start() { ip netns exec $1 bgprouter -config /etc/$1/pe.cfg >>/var/log/$1.log 2>&1 </dev/null & echo $! >/tmp/$1.pid; }
# role GW BD forwards|standby
role() { cli $1 show evpn multisite | grep -A1 "^Bridge-domain $2:" | grep -q "Role: $3"; }
mac() { ns $1 cat /sys/class/net/eth0/address; }
# bum NAME HOSTS FROM DSTMAC: 200 frames that are flooded; each other host of the bridge domain
# gets every one once, the sender none, nobody else any
all="hx hy h1 c3 h4 c4 a1 a2 b1 c1"
bum() {
  tag=T$(($(date +%s) % 1000))$3; bad=; out=; pids=
  for h in $all; do : >/tmp/c-$h; ns $h python3 $here/probe.py count eth0 $tag >/tmp/c-$h 2>&1 & pids="$pids $!"; done
  for h in $all; do for i in $(seq 100); do grep -q ready /tmp/c-$h && break; sleep 0.2; done; done
  ns $3 python3 $here/probe.py send eth0 $4 $tag 200 200
  sleep 1; pkill -TERM -f "probe.py count .* $tag"; wait $pids
  for h in $all; do
    c=$(grep "^$tag" /tmp/c-$h); out="$out $h: ${c#* };"
    want=0; case " $2 " in *" $h "*) [ $h = $3 ] || want=200 ;; esac
    [ "$c" = "$tag got=$want dup=0" ] || bad=1
  done
  if [ -z "$bad" ]; then ok "$1"; else bad "$1"; echo "    counted:$out"; fi
}
d10="hx h1 a1 a2" d11="hy h4 b1" d12="c1 c3 c4"
bums() {
  for x in $d10; do bum "$1: bridge domain 10 (VNI and instance), broadcast from $x: everyone once" "$d10" $x ff:ff:ff:ff:ff:ff; done
  for x in $d11; do bum "$1: bridge domain 11 (VNI and VPLS), broadcast from $x: everyone once" "$d11" $x ff:ff:ff:ff:ff:ff; done
  bum "$1: bridge domain 10, unknown unicast from hx" "$d10" hx 02:00:00:00:77:77
  bum "$1: bridge domain 11, unknown unicast from h4" "$d11" h4 02:00:00:00:77:77
}
# flows NAME LIMIT-MS SECONDS FROM TO-NS TO-IP COMMAND: 8 flows while COMMAND runs; none
# silent for longer than the limit, none twice
flows() {
  : >/tmp/sink
  ns $5 python3 $here/probe.py sink 9100 >/tmp/sink 2>&1 & sp=$!
  for i in $(seq 50); do grep -q ready /tmp/sink && break; sleep 0.2; done
  ns $4 python3 $here/probe.py flows $6 9100 8 50 $3 & fp=$!
  sleep 2; eval "$7"; wait $fp; sleep 1; pkill -TERM -f "probe.py sink"; wait $sp
  r=$(grep flows= /tmp/sink); gap=$(echo "$r" | sed -n 's/.*longest_gap_ms=\([0-9]*\).*/\1/p')
  echo "    $1: $r"
  if echo "$r" | grep -q 'flows=8 .*dup=0 ' && [ "${gap:-99999}" -le $2 ]; then ok "$1: no flow silent for more than $2 ms, none twice"
  else bad "$1: no flow silent for more than $2 ms, none twice"
    for n in gw1 gw2; do echo "---- $n, until $(date +%T)"; grep -E 'evpn multisite|session (up|down)' /var/log/$n.log | tail -16 | cut -c1-330; done; fi
}
# storm NAME LIMIT-MS SECONDS A B B-IP COMMAND: flows from A to B, and broadcasts of both hosts
# without a pause while COMMAND runs. None arrives twice, none comes back, and no more are lost
# than in twice the limit (the role goes and comes back)
storm() {
  n=$((200 * ($3 + 4))) sbad= most=$(($2 / 5 * 2)) sa=$4 sb=$5 sname=$1
  ns $sa python3 $here/probe.py count eth0 SA SB >/tmp/st-a 2>&1 & c1=$!
  ns $sb python3 $here/probe.py count eth0 SA SB >/tmp/st-b 2>&1 & c2=$!
  for f in a b; do for i in $(seq 50); do grep -q ready /tmp/st-$f && break; sleep 0.2; done; done
  ns $sa python3 $here/probe.py send eth0 ff:ff:ff:ff:ff:ff SA $n 200 & b1=$!
  ns $sb python3 $here/probe.py send eth0 ff:ff:ff:ff:ff:ff SB $n 200 & b2=$!
  flows "$1" $2 $3 $4 $5 $6 "$7"
  wait $b1 $b2; sleep 1; pkill -TERM -f "probe.py count .* SA SB"; wait $c1 $c2
  for x in "a SA" "b SB"; do
    grep -q "^${x#* } got=0 dup=0" /tmp/st-${x% *} || sbad="$sbad came back: $(grep "^${x#* } " /tmp/st-${x% *});"
  done
  for x in "a SB" "b SA"; do
    r=$(grep "^${x#* } " /tmp/st-${x% *}); g=$(echo "$r" | sed -n 's/.*got=\([0-9]*\) .*/\1/p')
    echo "    $sname: broadcasts ${x#* }: $((n - ${g:-0})) of $n lost,${r##*dup=} twice"
    { echo "$r" | grep -q 'dup=0$' && [ $((n - ${g:-0})) -le $most ]; } || sbad="$sbad $r;"
  done
  if [ -z "$sbad" ]; then ok "$sname: broadcasts: none twice, none back, at most $most lost"
  else bad "$sname: broadcasts: none twice, none back, at most $most lost"; echo "    $sbad"; fi
}
# signal GW NAME: to its daemon
signal() { kill -$2 $(cat /tmp/$1.pid); }
pings() { # NAME HOSTS NET: every pair
  for x in $2; do for y in $2; do
    [ $x = $y ] || wait_for 40 "$1: $x -> $y" "ns $x ping -c2 -i0.3 -W1 $(ns $y ip -4 -o addr show dev eth0 | sed 's/.*inet \([0-9.]*\).*/\1/')"
  done; done
}

echo "=== INTERWORK VM TEST START $(uname -r)"
# when nothing ran for a while, timers of a second or three expire: said next to failures
python3 -c '
import time
while True:
    t = time.monotonic(); time.sleep(0.05); d = time.monotonic() - t
    if d > 0.35: print(time.strftime("%H:%M:%S"), "nothing ran for %d ms" % (d * 1000), flush=True)' >/tmp/stalls 2>&1 &
sh $here/setup.sh
# a router that does not start fails every check after it: say why, and stop
for n in gw1 gw2 pe3 pe4; do
  wait_for 60 "$n runs" "cli $n show version | grep -q ."
done
if [ -s /tmp/fails ]; then
  for n in gw1 gw2 pe3 pe4; do echo "---- $n"; tail -5 /var/log/$n.log | cut -c1-400; done
  echo "INTERWORK VM TEST DONE passed=$(wc -l </tmp/passes) failed=$(wc -l </tmp/fails)"
  exit 1
fi

echo "== control plane"
for pe in gw1 gw2 pe3; do
  wait_for 90 "$pe: BGP session with p" "cli $pe show bgp summary | grep -E '^10.255.0.10 ' | grep -qvE 'Idle|Active|Connect|Open'"
done
for g in gw1 gw2; do
  wait_for 60 "$g: BGP session with the VTEP" "cli $g show bgp summary | grep -E '^10.254.0.1 ' | grep -qvE 'Idle|Active|Connect|Open'"
done
wait_for 60 "gw1 joins bridge domain 10, gw2 stands by" "role gw1 10 forwards && role gw2 10 standby"
wait_for 60 "gw2 joins bridge domain 11, gw1 stands by" "role gw2 11 forwards && role gw1 11 standby"
wait_for 10 "both know of each other" "has gw1 'Other gateways: 10.255.0.2' show evpn multisite && has gw2 'Other gateways: 10.255.0.1' show evpn multisite"
cli gw1 show evpn multisite | sed 's/^/    /'
cli gw2 show evpn multisite | sed 's/^/    /'
wait_for 30 "vt (FRR) floods VNI 10100 to gw1 only" "[ \"\$(ns vt bridge fdb show dev vxlan10100 | grep '^00:00:00:00:00:00' | grep -oE 'dst [0-9.]+' | sort -u)\" = 'dst 10.255.0.1' ]"
wait_for 60 "p (FRR, LDP) has labels for the pseudowires from both gateways" "[ \$(vtysh -N p -c 'show l2vpn atom binding' | grep -c 'Remote Label: *[0-9]') = 2 ]"
vtysh -N p -c 'show l2vpn atom binding' | sed 's/^/    /'
wait_for 30 "gw1's pseudowires of the VPLS are blocked, with the reason" "has gw1 'Down reason: another gateway joins' show l2vpn atom vc detail"

echo "== layer 2"
pings "VXLAN and EVPN over MPLS" "$d10"
pings "VXLAN and VPLS" "$d11"
pings "EVPN over MPLS and VPLS (RFC 8560)" "$d12"
wait_for 20 "vt (FRR) has h1's address behind gw1" "vtysh -N vt -c 'show evpn mac vni 10100' | grep $(mac h1) | grep -q 10.255.0.1"
wait_for 20 "pe3 has hx's address behind gw1" "cli pe3 show l2vpn evpn mac evi 10 | grep $(mac hx) | grep -q 10.255.0.1"
wait_for 20 "gw1 says which side an address is on" "cli gw1 show evpn multisite mac | grep $(mac hx) | grep -q vxlan && cli gw1 show evpn multisite mac | grep $(mac h1) | grep -q mpls"
bums "both gateways"
for x in $d12; do bum "bridge domain 12, broadcast from $x: everyone once" "$d12" $x ff:ff:ff:ff:ff:ff; done
flows "steady, hx to h1" 200 5 hx h1 192.168.10.3 true
flows "steady, h1 to hx" 200 5 h1 hx 192.168.10.1 true
flows "steady, hy to h4" 200 5 hy h4 192.168.11.4 true

echo "== a machine that moves between the sides"
# the ports stay up; where the machine is not, there is no address that could answer or speak
for round in 1 2; do
  for at in mx m3; do
    for n in mx m3; do ns $n ip addr flush dev eth0; done
    ns $at ip addr add 192.168.10.99/24 dev eth0
    ns $at arping -q -U -c2 -I eth0 192.168.10.99
    wait_for 15 "round $round: at $at, hx reaches it" "ns hx ping -c1 -W1 192.168.10.99 && ns $at ip -s neigh | grep -q 192.168.10.1"
    wait_for 15 "round $round: at $at, h1 reaches it" "ns h1 ping -c1 -W1 192.168.10.99"
    side=vxlan; [ $at = m3 ] && side=mpls
    wait_for 10 "round $round: gw1 has it on the $side side" "cli gw1 show evpn multisite mac | grep 02:00:00:00:00:99 | grep -q $side"
  done
done
ns m3 ip link set eth0 down; ns mx ip link set eth0 down

echo "== static addresses on either side"
# sticky N MAC GW: router N has the address behind GW, marked sticky
sticky() { cli $1 show l2vpn evpn mac evi 10 | grep $2 | grep -q $3 && cli $1 show bgp l2vpn evpn | grep -A8 $2 | grep -q 'sticky MAC'; }
speak() { ns $1 ip link set eth0 down; ns $1 ip link set eth0 address $2; ns $1 ip addr replace 192.168.10.98/24 dev eth0; ns $1 ip link set eth0 up; ns $1 arping -q -U -c3 -I eth0 192.168.10.98; }
s1=02:00:00:00:00:98 s2=02:00:00:00:00:97
ns vt bridge fdb replace $s1 dev p-hx master sticky static
wait_for 20 "static at vt (FRR): pe3 has it behind gw1, sticky" "sticky pe3 $s1 10.255.0.1"
speak m3 $s1
wait_for 10 "a second host with it at pe3: the log says so" "grep 'static at another vtep was heard here' /var/log/pe3.log | grep -q $s1"
wait_for 1 "and it stays where it is" "sticky pe3 $s1 10.255.0.1 && cli gw1 show evpn multisite mac | grep $s1 | grep vxlan | grep -q sticky"
ns m3 ip link set eth0 down
ns vt bridge fdb del $s1 dev p-hx master
wait_for 20 "removed at vt: gone at pe3" "! sticky pe3 $s1 10.255.0.1"
configure gw1 "l2vpn evpn" "vni 10100" "mac-address static 0200.0000.0097 interface eth2" >/dev/null
wait_for 10 "static at gw1: in its bridge" "ns gw1 bridge fdb show dev eth2 | grep $s2 | grep sticky | grep -q static"
wait_for 20 "pe3 has it, sticky" "sticky pe3 $s2 10.255.0.1"
wait_for 20 "vt (FRR) has it, sticky" "vtysh -N vt -c 'show bgp l2vpn evpn route type macip' | grep -A4 $s2 | grep -qi 'sticky'"
speak mx $s2; speak m3 $s2
sleep 3
wait_for 1 "heard at vt and at pe3: it stays at gw1" "ns gw1 bridge fdb show dev eth2 | grep $s2 | grep -q sticky && sticky pe3 $s2 10.255.0.1 && sticky gw2 $s2 10.255.0.1"
ns m3 ip link set eth0 down; ns mx ip link set eth0 down
configure gw1 "l2vpn evpn" "vni 10100" "no mac-address static 0200.0000.0097 interface eth2" >/dev/null
wait_for 20 "removed: gone from the bridge and from pe3" "! ns gw1 bridge fdb show | grep $s2 | grep -q sticky && ! sticky pe3 $s2 10.255.0.1"

echo "== failures"
flows "gw1 is killed, hx to h1" 6000 14 hx h1 192.168.10.3 "kill -9 \$(cat /tmp/gw1.pid); ns gw1 ip link set eth0 down; ns gw1 ip link set eth1 down"
wait_for 30 "gw2 joins both" "role gw2 10 forwards && role gw2 11 forwards"
wait_for 20 "h1 -> hx through gw2" "ns h1 ping -c2 -W1 192.168.10.1"
ns gw1 ip link set eth0 up; ns gw1 ip link set eth1 up
flows "gw1 comes back, hx to h1" 3000 45 hx h1 192.168.10.3 "start gw1"
wait_for 60 "gw1 joins bridge domain 10 again, gw2 stands by" "role gw1 10 forwards && role gw2 10 standby"
pings "after the restart" "$d10"
bums "after the restart"
flows "gw1 loses its link to the MPLS core, h1 to hx" 8000 20 h1 hx 192.168.10.1 "ns gw1 ip link set eth0 down"
wait_for 30 "gw2 has the role: gw1 has no PE" "role gw2 10 forwards && role gw1 10 standby"
wait_for 20 "hx -> h1" "ns hx ping -c2 -W1 192.168.10.3"
ns gw1 ip link set eth0 up
wait_for 90 "the link is back: gw1 has the role" "role gw1 10 forwards && role gw2 10 standby"
flows "gw1 loses its link to the fabric, hx to h1" 8000 20 hx h1 192.168.10.3 "ns gw1 ip link set eth1 down"
wait_for 30 "gw2 has the role: gw1 has no VTEP" "role gw2 10 forwards && role gw1 10 standby"
ns gw1 ip link set eth1 up
wait_for 90 "the link is back: gw1 has the role again" "role gw1 10 forwards && role gw2 10 standby"
pings "after the failures" "$d10"
bums "after the failures"

echo "== a gateway without its daemon: the links and the kernel's bridges stay"
# bridge domain 10 has an instance over MPLS and gw1 joins it, 11 has a VPLS and gw2 joins it
for case in "gw1 gw2 10 hx h1 192.168.10.3" "gw2 gw1 11 hy h4 192.168.11.4"; do
  set -- $case; dead=$1 o=$2 bd=$3 hosts="$4 $5 $6"
  has $dead 'If this daemon stood still.*BGP hold time' show evpn multisite && ok "$dead says how long it would forward" || bad "$dead says how long it would forward"
  storm "bridge domain $bd, $dead is killed" 3000 10 $hosts "signal $dead KILL"
  wait_for 1 "bridge domain $bd: $o joins the sides, the bridges of $dead are there" "role $o $bd forwards && ns $dead ip link show l2bd$bd up | grep -q UP && ns $dead ip link show vxlan$((9990 + 11 * bd)) | grep -q LOWER_UP"
  storm "bridge domain $bd, $dead comes back" 3000 45 $hosts "start $dead"
  wait_for 60 "bridge domain $bd: $dead has the role again" "role $dead $bd forwards && role $o $bd standby"
  storm "bridge domain $bd, $dead stands still for a second" 200 8 $hosts "signal $dead STOP; sleep 1; signal $dead CONT"
  wait_for 1 "bridge domain $bd: $dead has kept the role" "role $dead $bd forwards"
  storm "bridge domain $bd, $dead stands still for 12 s" 4500 50 $hosts "signal $dead STOP; sleep 12; signal $dead CONT"
  wait_for 1 "$dead noticed" "grep -q 'evpn multisite: this router stood still' /var/log/$dead.log"
  wait_for 60 "bridge domain $bd: $dead has the role once more" "role $dead $bd forwards && role $o $bd standby"
done
pings "after that" "$d10"
bums "after that"

echo "== the gateways do not hear of each other, the data plane is whole"
# both route reflectors keep the roles (type 1 and 4) of one gateway from the other
for n in p vt; do
  vtysh -N $n -c "conf t" -c "route-map ROLES deny 10" -c "match evpn route-type ead" -c "route-map ROLES deny 20" -c "match evpn route-type es" -c "route-map ROLES permit 30" \
    -c "router bgp 65000" -c "address-family l2vpn evpn" -c "neighbor 10.255.0.1 route-map ROLES out" -c "neighbor 10.255.0.2 route-map ROLES out" || echo "    $n: vtysh failed"
done
wait_for 40 "neither knows of the other" "has gw1 'Other gateways: none' show evpn multisite && has gw2 'Other gateways: none' show evpn multisite"
sleep 12
wait_for 20 "one of them forwards, the other says why it does not" "[ \$( (role gw1 10 forwards && echo; role gw2 10 forwards && echo) | wc -l) = 1 ] && { has gw1 'frames' show evpn multisite || has gw2 'frames' show evpn multisite; }"
cli gw2 show evpn multisite | sed 's/^/    /'
bum "no loop: broadcast from hx" "$d10" hx ff:ff:ff:ff:ff:ff
bum "no loop: broadcast from h1" "$d10" h1 ff:ff:ff:ff:ff:ff
for n in p vt; do
  vtysh -N $n -c "conf t" -c "router bgp 65000" -c "address-family l2vpn evpn" -c "no neighbor 10.255.0.1 route-map ROLES out" -c "no neighbor 10.255.0.2 route-map ROLES out"
done
wait_for 60 "they hear of each other again" "has gw1 'Other gateways: 10.255.0.2' show evpn multisite && has gw2 'Other gateways: 10.255.0.1' show evpn multisite"
wait_for 60 "one forwards" "role gw1 10 forwards && role gw2 10 standby"

echo "== changes while they run"
flows "handover: gw1 stops properly, hx to h1" 3000 12 hx h1 192.168.10.3 "kill \$(cat /tmp/gw1.pid)"
wait_for 5 "gw1 left nothing behind" "! ns gw1 ip -o link | grep -qE 'l2(bd|ev|eb|et)[0-9]|vxlan'"
start gw1
wait_for 90 "gw1 joins bridge domain 10 again" "role gw1 10 forwards"
configure gw1 "bridge-domain 10" "no member vni 10100" >/dev/null
wait_for 30 "no member vni on gw1: gw2 joins the sides" "role gw2 10 forwards"
wait_for 30 "gw1 is a PE like others: a1 -> hx" "ns a1 ping -c2 -W1 192.168.10.1"
configure gw1 "bridge-domain 10" "member vni 10100" >/dev/null
wait_for 60 "and again: gw1 joins them" "role gw1 10 forwards && role gw2 10 standby"
pings "at the end" "$d10"
bums "at the end"
wait_for 1 "no errors in the logs but those of the blocked gateway" "! grep -hE 'level=ERROR|ERROR|panic' /var/log/gw?.log /var/log/pe?.log | grep -vE 'another gateway forwards for a bridge domain'"

if [ -s /tmp/fails ]; then
  for n in gw1 gw2 pe3 pe4; do echo "---- $n"; grep -E 'WARN|ERROR|panic|multisite' /var/log/$n.log | cut -c1-260 | tail -25; cli $n show evpn multisite; cli $n show evpn multisite mac; cli $n show l2vpn; cli $n show l2vpn evpn evi detail; ns $n bridge fdb show | grep -v permanent | head -20; done
  for n in p vt; do echo "---- $n"; vtysh -N $n -c 'show bgp summary'; done
  vtysh -N vt -c 'show bgp l2vpn evpn' | head -80
  echo "---- stalls of the machine"; tail -40 /tmp/stalls
fi
echo "INTERWORK VM TEST DONE passed=$(wc -l </tmp/passes) failed=$(wc -l </tmp/fails)"
