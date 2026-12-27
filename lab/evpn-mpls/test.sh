#!/bin/sh
# Runs inside the VM: EVPN over MPLS between three PEs. See setup.sh for the topology.
# Prints PASS/FAIL lines and "EVPN MPLS VM TEST DONE". With the argument "crash" only the
# section where the forwarder's daemon dies, and the PEs hear of each other through the route
# reflector alone.
only=$1
here=$(dirname "$0")
export PATH=/mnt:$PATH # the bgprouter under test
exec 2>&1
: >/tmp/passes; : >/tmp/fails
ok() { echo "PASS $1"; echo >>/tmp/passes; }
bad() { echo "FAIL $1"; echo >>/tmp/fails; }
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
hasnt() { o=$(cli $1 "$3") && ! echo "$o" | grep -qE -- "$2"; }
v() { vtysh -N p -c "$*"; }
configure() { n=$1; shift; { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | ns $n bgprouter cli -a /run/$n.sock; }
capture() { # NS/IF FILTER COMMAND
  ip netns exec ${1%/*} tcpdump -p -lnev -i ${1#*/} "$2" >/tmp/cap 2>/dev/null & pid=$!
  sleep 2; eval "$3" >/dev/null 2>&1; sleep 1
  kill -INT $pid 2>/dev/null; wait $pid 2>/dev/null
  awk '/^[0-9]/ {if (l) print l; l=$0; next} l {l=l " " $0} END {if (l) print l}' /tmp/cap
}
start() { ns $1 bgprouter -config /etc/$1/pe.cfg >>/var/log/$1.log 2>&1 </dev/null & echo $! >/tmp/$1.pid; }
ifs() { if [ $1 = srv ]; then echo s-a,s-b; else echo eth0; fi; }
# bum NAME FROM DSTMAC: 200 frames that are flooded; each other host of instance 10 gets
# every one once, the sender none, and nobody outside the instance any
bum() {
  tag=T$(($(date +%s) % 1000))$2; bad=; out=; dev=eth0; [ $2 = srv ] && dev=bond0
  for h in srv sa h1 h2; do ns $h python3 $here/probe.py count $(ifs $h) $tag >/tmp/c-$h 2>&1 & echo $! >/tmp/c-$h.pid; done
  for h in srv sa h1 h2; do for i in $(seq 50); do grep -q ready /tmp/c-$h && break; sleep 0.2; done; done
  ns $2 python3 $here/probe.py send $dev $3 $tag 200 200
  sleep 1
  for h in srv sa h1 h2; do pkill -TERM -f "probe.py count .* $tag"; done; for h in srv sa h1 h2; do wait $(cat /tmp/c-$h.pid); done
  for h in srv sa h1 h2; do
    c=$(grep "^$tag" /tmp/c-$h); out="$out $h: ${c#* };"
    want=200; { [ $h = $2 ] || [ $h = h2 ]; } && want=0
    [ "$c" = "$tag got=$want dup=0" ] || bad=1
  done
  if [ -z "$bad" ]; then ok "$1"; else bad "$1"; echo "    counted:$out"; fi
}
bums() {
  for h in srv sa h1; do bum "$1: broadcast from $h: everyone once, nobody twice, none back" $h ff:ff:ff:ff:ff:ff; done
  bum "$1: unknown unicast from h1" h1 02:00:00:00:77:77
  bum "$1: unknown unicast from the server" srv 02:00:00:00:77:77
}
# flows NAME LIMIT-MS SECONDS FROM TO-NS TO-IP COMMAND: 16 flows while COMMAND runs; none
# silent for longer than the limit, none twice
flows() {
  ns $5 python3 $here/probe.py sink 9100 >/tmp/sink 2>&1 & sp=$!
  for i in $(seq 50); do grep -q ready /tmp/sink && break; sleep 0.2; done
  ns $4 python3 $here/probe.py flows $6 9100 16 50 $3 & fp=$!
  sleep 2; eval "$7"; wait $fp; sleep 1; pkill -TERM -f "probe.py sink"; wait $sp
  r=$(grep flows= /tmp/sink); gap=$(echo "$r" | sed -n 's/.*longest_gap_ms=\([0-9]*\).*/\1/p')
  echo "    $1: $r"
  if echo "$r" | grep -q 'flows=16 .*dup=0 ' && [ "${gap:-99999}" -le $2 ]; then ok "$1: no flow silent for more than $2 ms, none twice"
  else bad "$1: no flow silent for more than $2 ms, none twice"; fi
}

# storm NAME LIMIT-MS SECONDS FAR SITE SITE-IP COMMAND: flows from FAR to SITE as above, and
# 200 broadcasts a second from both: none twice, none back, no more lost than in LIMIT-MS
storm() {
  t0=$(date -u +%Y-%m-%dT%H:%M:%S) f0=$(wc -l </tmp/fails)
  sif=s-a,s-b sdev=bond0; [ $5 = site ] && sif=e-a,e-b sdev=br0
  num=$((200 * ($3 + 4))) sbad=
  ns $5 python3 $here/probe.py count $sif SA SB >/tmp/st-site 2>&1 & c1=$!
  ns $4 python3 $here/probe.py count eth0 SA SB >/tmp/st-far 2>&1 & c2=$!
  for f in site far; do for i in $(seq 50); do grep -q ready /tmp/st-$f && break; sleep 0.2; done; done
  ns $4 python3 $here/probe.py send eth0 ff:ff:ff:ff:ff:ff SA $num 200 & b1=$!
  ns $5 python3 $here/probe.py send $sdev ff:ff:ff:ff:ff:ff SB $num 200 & b2=$!
  sname=$1 smost=$((${BCAST:-$2} / 5 * ${TURNS:-1}))
  flows "$1" $2 $3 $4 $5 $6 "$7"
  wait $b1 $b2; sleep 1; pkill -TERM -f "probe.py count .* SA SB"; wait $c1 $c2
  for x in "site SB" "far SA"; do
    grep -q "^${x#* } got=0 dup=0" /tmp/st-${x% *} || sbad="$sbad came back to ${x% *}: $(grep "^${x#* } " /tmp/st-${x% *});"
  done
  for x in "site SA" "far SB"; do
    r=$(grep "^${x#* } " /tmp/st-${x% *}); g=$(echo "$r" | sed -n 's/.*got=\([0-9]*\) .*/\1/p')
    echo "    $sname: broadcasts to the ${x% *}: $((num - ${g:-0})) of $num lost,${r##*dup=} twice"
    { echo "$r" | grep -q 'dup=0$' && [ $((num - ${g:-0})) -le $smost ]; } || sbad="$sbad ${x% *}: $r;"
  done
  if [ -z "$sbad" ]; then ok "$sname: broadcasts: none twice, none back, at most $smost lost"
  else bad "$sname: broadcasts: none twice, none back, at most $smost lost"; echo "    $sbad"; fi
  [ $(wc -l </tmp/fails) = $f0 ] || timeline $t0
}
# timeline SINCE: what the PEs and the route reflector said meanwhile, in order
timeline() {
  for n in pe1 pe2 pe3; do
    grep -E 'designated forwarder|ethernet segment|session |adjacen|neighbor|proto=ldp|remote pe|path to pe|label|stood|duplicate|level=(WARN|ERROR)' /var/log/$n.log | sed "s/^time=//; s/^/$n /"
  done | awk -v t="$1" '$2 >= t' | sort -k2 | cut -c1-260 | head -150 | sed 's/^/      /'
  tail -30 /var/log/frr-p-bgpd.log /var/log/frr-p-ldpd.log 2>/dev/null | cut -c1-200 | sed 's/^/      /'
}
pe1_kill() { pkill -KILL -f 'bgprouter -config /etc/pe1/'; }
pe1_stop() { pkill -STOP -f 'bgprouter -config /etc/pe1/'; }
pe1_cont() { pkill -CONT -f 'bgprouter -config /etc/pe1/'; }
# forwarder PE INSTANCE
forwarder() { cli $1 show evpn es-evi | grep -qE "^$2 .*yes"; }

echo "=== EVPN MPLS VM TEST START $(uname -r)"
sh $here/setup.sh

echo "== the core"
for pe in 1 2 3; do # not n: the helpers set it
  wait_for 90 "pe$pe: LDP session with p" "has pe$pe 'Oper' 'show mpls ldp neighbor'"
  wait_for 90 "pe$pe: BGP session with the route reflector" "cli pe$pe show bgp summary | grep -E '^10.255.0.10 ' | grep -qvE 'Idle|Active|Connect|Open'"
  wait_for 60 "pe$pe: EVPN instance up" "has pe$pe '^10 .*up' 'show l2vpn evpn evi'"
done
if [ -s /tmp/fails ]; then # nothing below can work, and it would take an hour to find out
  for n in pe1 pe2 pe3; do echo "---- $n"; grep -vE 'proto=(ospf|ldp)' /var/log/$n.log | cut -c1-600 | head -30; done
  echo "EVPN MPLS VM TEST DONE passed=$(wc -l </tmp/passes) failed=$(wc -l </tmp/fails)"; exit
fi
if [ "$only" != crash ]; then
wait_for 60 "the bond has one LACP partner on both links" "[ \$(ns srv sh -c 'cat /sys/class/net/s-[ab]/bonding_slave/ad_partner_oper_port_state' | awk 'int(\$1/16)%4==3' | wc -l) = 2 ]"
wait_for 60 "p (FRR) reflects the multicast routes of the three PEs" "[ \$(v show bgp l2vpn evpn route type multicast | grep -oE '\[3\]:\[0\]:\[32\]:\[10.255.0.[123]\]' | sort -u | wc -l) = 3 ]"
wait_for 60 "p (FRR) has Ethernet segment and A-D routes" "v show bgp l2vpn evpn route type es | grep -q '\[4\]' && v show bgp l2vpn evpn route type ead | grep -q '\[1\]'"
wait_for 60 "pe3: two remote PEs with transport labels" "[ \$(cli pe3 show l2vpn evpn evi 10 detail | grep -c 'transport labels [0-9]') -ge 2 ]"
cli pe3 show l2vpn evpn evi 10 detail | sed 's/^/    /'

echo "== layer 2"
for x in "h1 192.168.10.10 srv" "h1 192.168.10.11 sa" "srv 192.168.10.21 h1" "sa 192.168.10.10 srv"; do
  set -- $x; wait_for 60 "$1 -> $3" "ns $1 ping -c2 -i0.3 -W1 $2"
done
wait_for 20 "pe3 knows the server behind both PEs" "cli pe3 show l2vpn evpn mac | grep -E \$(ns srv cat /sys/class/net/bond0/address) | grep '10.255.0.1' | grep -q '10.255.0.2'"
wait_for 20 "pe1 is the designated forwarder, pe2 is not" "cli pe1 show evpn es-evi | grep -qE '10 .*yes' && cli pe2 show evpn es-evi | grep -qE '10 .*no'"
capture p/to-pe3 "mpls" "ns h1 ping -c3 -i0.3 192.168.10.11" >/tmp/w
wait_for 1 "on the wire: two labels, the inner one of the instance" "grep -qE 'MPLS \(label [0-9]+, [^)]*\)[[:space:]]*\(label [0-9]+, [^)]*\[S\]|MPLS \(label [0-9]+.*\[S\]' /tmp/w"
capture pe1/eth0 "mpls" "ns h1 ping -c3 -i0.3 192.168.10.11" | head -2 | cut -c1-250 | sed 's/^/    /'
wait_for 10 "full size frames cross" "ns h1 ping -c2 -M do -s 1472 -W1 192.168.10.11"
bums "both PEs"
flows "steady, h1 to the server" 200 5 h1 srv 192.168.10.10 true
flows "steady, the server to h1" 200 5 srv h1 192.168.10.21 true
a0=$(ns srv cat /sys/class/net/s-a/statistics/rx_packets) b0=$(ns srv cat /sys/class/net/s-b/statistics/rx_packets)
ns srv python3 $here/probe.py sink 9200 >/dev/null 2>&1 &
ns h1 python3 $here/probe.py flows 192.168.10.10 9200 64 20 3; pkill -TERM -f "probe.py sink"
a=$(($(ns srv cat /sys/class/net/s-a/statistics/rx_packets) - a0)) b=$(($(ns srv cat /sys/class/net/s-b/statistics/rx_packets) - b0))
echo "    packets to the server: $a from pe1, $b from pe2"
wait_for 1 "aliasing: 64 flows to the server use both PEs" "[ $a -gt 900 ] && [ $b -gt 900 ]"

echo "== queues for received traffic on the ports"
configure pe1 "policy-map INQ" "class class-default" "shape average 100000000" "fair-queue" exit exit "interface eth0" "service-policy input INQ" "interface po1" "service-policy input INQ" >/dev/null
sleep 3
bum "queues: broadcast from srv: everyone once" srv ff:ff:ff:ff:ff:ff
bum "queues: broadcast from h1: everyone once" h1 ff:ff:ff:ff:ff:ff
wait_for 5 "queues: frames of the access port were in them" "ns pe1 tc -s qdisc show dev ifb-po1 | grep -A1 ' root ' | grep -Eq 'Sent [1-9]'"
configure pe1 "interface eth0" "no service-policy input INQ" "interface po1" "no service-policy input INQ" "no policy-map INQ" >/dev/null
sleep 2
echo "== routing (type 5 and symmetric IRB)"
wait_for 60 "pe1: vrf red has h3's subnet with an MPLS label" "ns pe1 ip route show vrf red 192.168.30.0/24 | grep -q 'encap mpls'"
wait_for 30 "sa -> its gateway" "ns sa ping -c2 -W1 192.168.10.254"
wait_for 60 "sa -> h3 (type 5)" "ns sa ping -c2 -W1 192.168.30.23"
wait_for 30 "h3 -> sa" "ns h3 ping -c2 -W1 192.168.10.11"
wait_for 60 "sa -> h2 (another instance)" "ns sa ping -c2 -W1 192.168.20.22"
wait_for 30 "h2 -> srv" "ns h2 ping -c2 -W1 192.168.10.10"
wait_for 60 "pe3: a host route to sa through pe1, with the label of its VRF" "ns pe3 ip route show vrf red 192.168.10.11 | grep -q 'encap mpls.*10.1.3.2'"
wait_for 60 "pe3: the server's host route goes to both PEs" "[ \$(ns pe3 ip route show vrf red 192.168.10.10 | grep -c 'encap mpls') = 2 ]"
wait_for 10 "p (FRR) has the type 5 route with the label" "v show bgp l2vpn evpn route type prefix | grep -q '192.168.30.0'"
capture pe3/eth0 "arp or mpls" "ns sa arping -c3 -I eth0 192.168.10.254 || true" >/tmp/w
wait_for 1 "ARP for the anycast gateway stays at its PE" "! grep -q '192.168.10.254' /tmp/w"

echo "== point-to-point services (EVPN-VPWS)"
# FRR before 10.3 reflects type 1 routes with the label 0, so the PEs also talk to each other
if vtysh -N p -c "show version" | grep -qE 'FRRouting ([0-9]\.|10\.[0-2])'; then
  wait_for 30 "a type 1 route that lost its label at the route reflector: pe3 says so" "has pe3 'has no label .label 0.: check the route reflector' show l2vpn evpn vc"
fi
for pe in 1 2 3; do for o in 1 2 3; do
  [ $pe = $o ] || configure pe$pe "router bgp 65000" "neighbor 10.255.0.$o remote-as 65000" "neighbor 10.255.0.$o update-source Loopback0" \
    "address-family l2vpn evpn" "neighbor 10.255.0.$o activate" >/dev/null
done; done
for pe in 1 2 3; do cli pe$pe "write memory" >/dev/null; done # pe1 is started again below
for pe in 1 2 3; do
  wait_for 60 "pe$pe: sessions with the other PEs" "[ \$(cli pe$pe show bgp summary | grep -E '^10.255.0.[123] ' | grep -vE 'Idle|Active|Connect|Open' | cut -d' ' -f1 | sort -u | wc -l) = 2 ]"
done
wait_for 60 "pe3: the three services are up" "[ \$(cli pe3 show l2vpn evpn vc | grep -c '^30 .* up ') = 3 ]"
cli pe3 show l2vpn evpn vc | sed 's/^/    /'
wait_for 30 "SOLO: w1 -> w2" "ns w1 ping -c2 -W1 192.168.40.2"
wait_for 10 "SOLO: full size frames" "ns w1 ping -c2 -M do -s 1472 -W1 192.168.40.2"
wait_for 30 "ALL: srv -> w3" "ns srv ping -c2 -W1 192.168.50.2"
wait_for 30 "SINGLE: dual -> w4" "ns dual ping -c2 -W1 192.168.60.2"
wait_for 5 "ALL: pe3 uses both PEs" "cli pe3 show l2vpn evpn vc | grep ' ALL ' | grep '10.255.0.1' | grep -q '10.255.0.2'"
wait_for 5 "SINGLE: pe3 uses pe1 only, pe2 is the backup" "cli pe3 show l2vpn evpn vc | grep ' SINGLE ' | grep -v '10.255.0.2' | grep -q '10.255.0.1' && has pe2 'standby: 10.255.0.1' show l2vpn evpn vc"
ns w1 python3 $here/probe.py count eth0 STP >/tmp/stp 2>&1 & sleep 2
ns w2 python3 $here/probe.py send eth0 01:80:c2:00:00:00 STP 20 50; sleep 1; pkill -TERM -f "probe.py count eth0 STP"; sleep 1
wait_for 1 "SOLO: frames to the spanning tree address cross, once" "grep -q 'STP got=20 dup=0' /tmp/stp"
capture h1/eth0 "net 192.168.40.0/24 or net 192.168.50.0/24 or (vlan and (net 192.168.40.0/24 or net 192.168.50.0/24))" "ns w1 ping -c3 -W1 192.168.40.99; ns srv ping -c3 -W1 192.168.50.99" >/tmp/w
wait_for 1 "nothing of a service reaches a bridge domain" "! grep . /tmp/w"
flows "ALL steady, w3 to srv" 200 5 w3 srv 192.168.50.1 true
flows "ALL, link to pe1 fails" 1500 8 w3 srv 192.168.50.1 "ns srv ip link set s-a down"
flows "ALL, link to pe1 returns" 1500 12 w3 srv 192.168.50.1 "ns srv ip link set s-a up"
flows "SINGLE, link to pe1 fails" 4000 12 w4 dual 192.168.60.1 "ns dual ip link set d-a down"
wait_for 30 "SINGLE: pe3 uses pe2" "cli pe3 show l2vpn evpn vc | grep ' SINGLE ' | grep -q '10.255.0.2'"
wait_for 30 "SINGLE: dual -> w4 through pe2" "ns dual ping -c2 -W1 192.168.60.2"
flows "SINGLE, link to pe1 returns" 4000 15 w4 dual 192.168.60.1 "ns dual ip link set d-a up"
wait_for 40 "SINGLE: pe3 uses pe1 again" "cli pe3 show l2vpn evpn vc | grep ' SINGLE ' | grep -q '10.255.0.1'"
wait_for 40 "SINGLE: dual -> w4 through pe1" "ns dual ping -c2 -W1 192.168.60.2"
ns w1 ip link set eth0 down
wait_for 20 "SOLO: w1's link goes down, pe3 hears of it" "cli pe3 show l2vpn evpn vc | grep ' SOLO ' | grep -q ' down '"
ns w1 ip link set eth0 up
wait_for 30 "SOLO: and up: w1 -> w2" "ns w1 ping -c2 -W1 192.168.40.2"

echo "== failures"
flows "link to pe2 fails, h1 to the server" 1500 8 h1 srv 192.168.10.10 "ns srv ip link set s-b down"
wait_for 30 "pe3: only pe1 is left" "cli pe3 show l2vpn evpn mac | grep -E \$(ns srv cat /sys/class/net/bond0/address) | grep -v 10.255.0.2 | grep -q 10.255.0.1"
bums "one link"
flows "link to pe2 returns, h1 to the server" 1500 12 h1 srv 192.168.10.10 "ns srv ip link set s-b up"
wait_for 40 "pe3: both PEs again" "cli pe3 show l2vpn evpn mac | grep -E \$(ns srv cat /sys/class/net/bond0/address) | grep '10.255.0.1' | grep -q '10.255.0.2'"
flows "pe1 (the forwarder) stops, h1 to the server" 4000 10 h1 srv 192.168.10.10 "kill \$(cat /tmp/pe1.pid)"
# whatever link the server's hash picks for an answer, none may lead to the PE that has stopped
wait_for 1 "pe1 took the server's link down before it stopped" "[ \"\$(ns srv cat /sys/class/net/s-a/carrier)\" = 0 ] && grep -q 'ethernet segment left to the other' /var/log/pe1.log"
wait_for 60 "pe2 is the forwarder" "cli pe2 show evpn es-evi | grep -qE '10 .*yes'"
f0=$(wc -l </tmp/fails)
wait_for 60 "h1 -> srv through pe2" "ns h1 ping -c2 -W1 192.168.10.10"
if [ $(wc -l </tmp/fails) != $f0 ]; then # where the ping, the ARP request or the answer is lost
  ns srv cat /proc/net/bonding/bond0; ns srv ip neigh; ns h1 ip neigh
  for n in pe2 pe3; do echo "---- $n"; tail -25 /var/log/$n.log; cli $n show evpn es detail; cli $n show l2vpn evpn mac; cli $n show l2vpn evpn evi 10 detail; ns $n bridge fdb show | grep -v permanent; ns $n bridge link; ns $n ip -br link; done
  for i in "srv s-a" "srv s-b" "srv bond0" "pe2 po1" "pe2 eth0" "pe3 eth0" "pe3 eth1"; do set -- $i; ns $1 timeout 5 tcpdump -lni $2 -c 40 "arp or icmp or (mpls)" >/tmp/cap-$1-$2 2>&1 & done
  sleep 1; ns h1 ping -c3 -W1 192.168.10.10; sleep 4
  for f in /tmp/cap-*; do echo "---- $f"; head -20 $f; done
fi
wait_for 5 "pe1 left nothing behind" "! ns pe1 ip -o link | grep -qE 'l2(bd|ev|eb|et|es)[0-9]'"
start pe1
wait_for 120 "pe1 is back: sa -> h1" "ns sa ping -c2 -W1 192.168.10.21"
wait_for 60 "pe1 is the forwarder again" "cli pe1 show evpn es-evi | grep -qE '10 .*yes'"
bums "after the restart"
fi

echo "== the daemon of the forwarder dies or stands still"
# BGP finds out after 9 s, so that this is the time that counts
for o in 1 2 3; do for q in 10 1 2 3; do
  [ $q = $o ] || { [ "$only" = crash ] && [ $q != 10 ]; } || configure pe$o "router bgp 65000" "neighbor 10.255.0.$q timers 3 9" >/dev/null
done; done
# saved, so that a new daemon has them too
for o in 1 2 3; do cli pe$o "write memory" >/dev/null; cli pe$o "clear ip bgp *" >/dev/null; done
sleep 5
back() { # INSTANCE
  wait_for 90 "pe1 is the forwarder of instance $1" "forwarder pe1 $1"
  if [ $1 = 40 ]; then wait_for 60 "h4 -> the site" "ns h4 ping -c2 -W1 192.168.70.1"
  else wait_for 60 "h1 -> srv" "ns h1 ping -c2 -W1 192.168.10.10"
    wait_for 60 "pe3: both PEs" "cli pe3 show l2vpn evpn mac | grep -E \$(ns srv cat /sys/class/net/bond0/address) | grep '10.255.0.1' | grep -q '10.255.0.2'"; fi
}
for kind in "single-active|h4 site 192.168.70.1|40" "all-active|h1 srv 192.168.10.10|10"; do
  k=${kind%%|*} inst=${kind##*|} w=${kind#*|}; w=${w%|*}
  back $inst
  storm "$k, steady" 200 5 $w true
  cli pe1 show evpn es detail | grep "stood still"
  storm "$k, pe1 killed, not started again" 1500 10 $w pe1_kill
  wait_for 1 "pe1 is dead" "! pgrep -f 'bgprouter -config /etc/pe1/'"
  storm "$k, pe1 started again" 1500 45 $w "start pe1"
  back $inst
  TURNS=2; storm "$k, pe1 killed, started again after 1 s" 1500 50 $w "pe1_kill; sleep 1; start pe1"; TURNS=1
  back $inst
  TURNS=2; storm "$k, pe1 killed, started again after 30 s" 1500 80 $w "pe1_kill; sleep 30; start pe1"; TURNS=1
  back $inst
  storm "$k, pe1 stands still for 5 s" 200 10 $w "pe1_stop; sleep 5; pe1_cont"
  wait_for 1 "pe1 is still the forwarder" "forwarder pe1 $inst"
  # pe1 stops before the first of its sessions can run out, and pe2 takes over after the last
  # one has: with sessions to p, pe2 and pe3 a keepalive interval (3 s) may lie between them
  still=1500; [ "$only" = crash ] || still=4500
  BCAST=1500; TURNS=2; storm "$k, pe1 stands still for 30 s" $still 80 $w "pe1_stop; sleep 30; pe1_cont"; TURNS=1; BCAST=
  wait_for 1 "pe1 noticed" "grep -q 'this router stood still' /var/log/pe1.log"
  back $inst
done
bums "after all of it"

if [ "$only" != crash ]; then
echo "== changes while it runs"
flows "control-word on, sa to h1" 6000 12 sa h1 192.168.10.21 "configure pe1 'l2vpn evpn instance 10 vlan-based' control-word >/dev/null; configure pe2 'l2vpn evpn instance 10 vlan-based' control-word >/dev/null; configure pe3 'l2vpn evpn instance 10 vlan-based' control-word >/dev/null"
wait_for 30 "h1 -> srv with the control word" "ns h1 ping -c2 -W1 192.168.10.10"
configure pe3 "router bgp 65000" "address-family ipv4 vrf red" "no advertise l2vpn evpn" >/dev/null
wait_for 30 "no advertise l2vpn evpn: pe1 loses h3's subnet" "[ -z \"\$(ns pe1 ip route show vrf red 192.168.30.0/24)\" ]"
configure pe3 "router bgp 65000" "address-family ipv4 vrf red" "advertise l2vpn evpn" >/dev/null
wait_for 30 "and again: sa -> h3" "ns sa ping -c2 -W1 192.168.30.23"
configure pe3 "no l2vpn evpn instance 20" >/dev/null
wait_for 30 "removing instance 20: its devices go, instance 10 stays" "! ns pe3 ip -o link | grep -q l2ev20 && ns h1 ping -c2 -W1 192.168.10.11"
fi
wait_for 1 "no errors in the PEs' logs" "! grep -hE 'level=ERROR|ERROR|panic' /var/log/pe?.log"

if [ -s /tmp/fails ]; then
  for n in pe1 pe2 pe3; do echo "---- $n"; grep -E 'WARN|ERROR|panic' /var/log/$n.log | sort | uniq -c | sort -rn | cut -c1-250 | head -12; cli $n show l2vpn evpn evi detail; cli $n show l2vpn evpn vc; cli $n show l2vpn evpn mac; cli $n show evpn es detail; ns $n ip route show vrf red; done
fi
echo "EVPN MPLS VM TEST DONE passed=$(wc -l </tmp/passes) failed=$(wc -l </tmp/fails)"
