#!/bin/sh
# Runs inside the VM: multicast VPN between four PEs. See setup.sh for the topology.
# Prints PASS/FAIL lines and "MVPN VM TEST DONE".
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
configure() { n=$1; shift; { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | ns $n bgprouter cli -a /run/$n.sock >/dev/null; }
# In the background use "ip netns exec", not ns: $! of a function is a shell, and killing that
# leaves the program running.
start() { ip netns exec $1 bgprouter -config /etc/$1/r.cfg >>/var/log/$1.log 2>&1 </dev/null & echo $! >/tmp/$1.pid; }
S1=192.168.1.10 S6=2001:db8:1::10
send() { ip netns exec $1 python3 $here/mc.py send $2 eth0 $3 ${4:-50} & echo $! >/tmp/send-$3; }
gone() { ! kill -0 $(cat /tmp/$1.pid); } # ROUTER: its process has ended
unsend() { kill $(cat /tmp/send-$1); rm /tmp/send-$1; }
join() { rm -f /tmp/r-$1-$2; ip netns exec $1 python3 $here/mc.py recv /tmp/r-$1-$2 $3 eth0 $4 & echo $! >/tmp/j-$1-$2; } # HOST NAME GROUP [SOURCE]
leave() { kill $(cat /tmp/j-$1-$2) 2>/dev/null; }
gets() { a=$(wc -l </tmp/r-$1-$2 2>/dev/null || echo 0); sleep 1; [ $(wc -l </tmp/r-$1-$2) -gt $((a + 10)) ]; }
fresh() { : >/tmp/r-$1-$2; }
# clean HOST NAME TEXT: nothing lost and nothing twice since "fresh"
clean() {
  r=$(python3 $here/mc.py report /tmp/r-$1-$2); echo "    $1: $r"
  if echo "$r" | grep -q ' lost=0 dup=0 ' && ! echo "$r" | grep -q '^packets=0 '; then ok "$3"; else bad "$3"; fi
}
nodup() { # HOST NAME TEXT MAX-LOST (at 50 packets per second)
  r=$(python3 $here/mc.py report /tmp/r-$1-$2); echo "    $1: $r"
  l=$(echo "$r" | sed -n 's/.* lost=\([0-9]*\) .*/\1/p')
  if echo "$r" | grep -q ' dup=0 ' && [ "${l:-9999}" -le $4 ]; then ok "$3"; else bad "$3"; fi
}
# labelled NS/IF SECONDS: labelled packets with a UDP multicast stream inside that leave there
labelled() { ns ${1%/*} timeout $2 tcpdump -Q out -lnni ${1#*/} mpls 2>/dev/null | grep -cE '\.5000: UDP|\.5000:'; }
from() { cli $1 show mvpn vrf RED detail | grep from-core | grep -E "$2" | grep -oE '10\.255\.0\.[0-9]+'; } # which PE sends

echo "=== MVPN VM TEST START $(uname -r)"
sh $here/setup.sh

echo "== the core"
for pe in 1 2 3 4; do
  wait_for 90 "pe$pe: LDP session with p" "has pe$pe 'Oper' 'show mpls ldp neighbor'"
  wait_for 90 "pe$pe: up for IPv4 and IPv6, knows the three others" "[ \$(cli pe$pe show mvpn | grep -cE 'VRF RED, ipv[46]: up') = 2 ] && [ \$(cli pe$pe show mvpn | grep 'Other PEs' | grep -oE '10\.255\.0\.[0-9]+' | wc -l) = 6 ]"
done
wait_for 60 "unicast between the sites" "ns h3 ping -c2 -W1 $S1 && ns h4 ping -c2 -W1 $S1 && ns h3 ping -6 -c2 -W1 $S6"
cli rr show bgp ipv4 mvpn | sed 's/^/    /'
wait_for 5 "the route reflector passes on the routes of type 1" "[ \$(cli rr show bgp ipv4 mvpn | grep -oE '\[1\]\[65000:[1-4]\]' | sort -u | wc -l) = 4 ]"

echo "== source specific"
send s1 232.1.1.1 a; join h3 a 232.1.1.1 $S1
wait_for 40 "h3 gets (s1, 232.1.1.1)" "gets h3 a"
fresh h3 a; sleep 5; clean h3 a "every packet once"
[ "$(from pe3 '232\.1\.1\.1 ')" = 10.255.0.2 ] && ok "from pe2, the higher address" || bad "from pe2, the higher address"
wait_for 1 "on the wire to p with two labels" "[ $(labelled pe2/eth0 3) -gt 50 ]"
wait_for 1 "p sends one copy to pe3 and none to pe4" "[ $(labelled p/to-pe3 3) -gt 50 ] && [ $(labelled p/to-pe4 3) = 0 ]"
join h4 a 232.1.1.1 $S1
wait_for 40 "h4 joins too" "gets h4 a"
wait_for 5 "pe2 has both as receivers" "cli pe2 show mvpn detail | grep -A3 to-core | grep -c 'PE 10.255.0.[34]: label' | grep -q 2"
cli pe2 show mvpn detail | sed 's/^/    /'
fresh h3 a; fresh h4 a; sleep 5; clean h3 a "h3: every packet once"; clean h4 a "h4: every packet once"
leave h4 a
wait_for 60 "h4 leaves: pe4 is no receiver any more" "! cli pe2 show mvpn detail | grep -q 'PE 10.255.0.4: label'"
send s1 ff3e::1:1 b; join h3 b ff3e::1:1 $S6; join h4 b ff3e::1:1 $S6
wait_for 40 "IPv6: h3 and h4 get the stream" "gets h3 b && gets h4 b"
fresh h3 b; fresh h4 b; sleep 5; clean h3 b "IPv6: h3, every packet once"; clean h4 b "IPv6: h4, every packet once"
send h4 232.1.2.1 c; join s2 c 232.1.2.1 192.168.4.10
wait_for 40 "the other way: a receiver on the network of two PEs" "gets s2 c"
fresh s2 c; sleep 5; clean s2 c "once, although both PEs are there"

echo "== any source, with the rendezvous point at pe1 and pe2"
join h3 d 239.1.1.1; sleep 2; send s2 239.1.1.1 d
wait_for 60 "h3 gets a source it did not name" "gets h3 d"
fresh h3 d; sleep 5; clean h3 d "every packet once"
wait_for 5 "announced as an active source" "cli pe3 show bgp ipv4 mvpn | grep -q '\[5\].*192.168.1.20'"
join h4 e 239.9.9.9
wait_for 20 "a group whose rendezvous point is nowhere: pe4 has a note" "cli pe4 show mvpn | grep -q 'only source trees cross the core'"
leave h4 e

echo "== the source moves between PEs"
fresh h3 a; ns pe2 ip link set eth1 down
wait_for 30 "pe2 loses the network: pe1 sends" "[ \"\$(from pe3 '232\.1\.1\.1 ')\" = 10.255.0.1 ] && gets h3 a"
nodup h3 a "nothing twice, less than 5 s lost" 250
sleep 3; fresh h3 a
ns pe2 ip link set eth1 up
wait_for 90 "pe2 is back, and sends again" "[ \"\$(from pe3 '232\.1\.1\.1 ')\" = 10.255.0.2 ]"
sleep 4; nodup h3 a "nothing lost, nothing twice" 0
wait_for 30 "IPv6 too: nothing twice at the end" "gets h3 b"
fresh h3 b; sleep 4; clean h3 b "IPv6: every packet once"

echo "== changes and restarts"
fresh h3 a; configure pe3 "vrf definition RED" "address-family ipv4" "no mdt default ingress-replication"
wait_for 20 "without mdt default: idle, says why" "cli pe3 show mvpn | grep -q 'ipv4: idle: no mdt default'"
wait_for 20 "h3 gets nothing, IPv6 goes on" "! gets h3 a && gets h3 b"
wait_for 20 "pe2 sends nothing to pe3 for it" "! cli pe2 show mvpn detail | grep -A4 '232.1.1.1 .*to-core' | grep -q 'PE 10.255.0.3'"
configure pe3 "vrf definition RED" "address-family ipv4" "mdt default ingress-replication"
wait_for 40 "again: the stream is back" "gets h3 a"
fresh h3 a; configure pe3 "vrf definition RED" "address-family ipv4" "mdt limit joins 500"; sleep 4
clean h3 a "changing a limit disturbs nothing"
wait_for 1 "pe3 has devices for it" "ns pe3 ip -o link | grep -qE 'mv[0-9]+[io]'"
kill -TERM $(cat /tmp/pe3.pid)
wait_for 20 "pe3 stops" "gone pe3"
wait_for 10 "pe3 stopped: no devices left" "! ns pe3 ip -o link | grep -qE 'mv[0-9]+[io]'"
start pe3
wait_for 120 "pe3 is back: h3 gets the streams" "gets h3 a && gets h3 b && gets h3 d"
kill -9 $(cat /tmp/pe2.pid); wait_for 5 "pe2 is killed" "gone pe2"; start pe2
wait_for 150 "pe2 killed and started: the streams are back" "[ \"\$(from pe3 '232\.1\.1\.1 ')\" = 10.255.0.2 ] && gets h3 a && gets h3 b && gets h3 d"
fresh h3 a; fresh h3 b; sleep 5; clean h3 a "every packet once"; clean h3 b "IPv6: every packet once"
ns pe3 sysctl -qw net.ipv4.conf.all.rp_filter=1
wait_for 20 "rp_filter for all interfaces: show mvpn has a note" "cli pe3 show mvpn | grep -q 'rp_filter is 1'"
ns pe3 sysctl -qw net.ipv4.conf.all.rp_filter=0
for f in a b c d; do unsend $f; done
for j in "h3 a" "h3 b" "h4 b" "s2 c" "h3 d"; do leave $j; done
wait_for 300 "everybody left: only routes of type 1 stay" "! cli rr show bgp ipv4 mvpn | grep -qE '\[(3|4|5|7)\]\[' && ! cli rr show bgp ipv6 mvpn | grep -qE '\[(3|4|5|7)\]\['"
wait_for 1 "no errors in the logs" "! grep -hE 'level=ERROR|ERROR|panic' /var/log/pe?.log /var/log/rr.log"

if [ -s /tmp/fails ]; then
  for n in pe1 pe2 pe3 pe4; do
    echo "---- $n"; grep -E 'WARN|ERROR|panic' /var/log/$n.log | cut -d' ' -f2- | sort | uniq -c | sort -rn | cut -c1-250 | head -12
    cli $n show mvpn detail; cli $n show ip mroute vrf RED; cli $n show bgp ipv4 mvpn; ns $n ip mroute show table all | head
  done
fi
echo "MVPN VM TEST DONE passed=$(wc -l </tmp/passes) failed=$(wc -l </tmp/fails)"
