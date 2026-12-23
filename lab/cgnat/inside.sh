#!/bin/sh
# Runs inside one privileged router container (see verify.sh).
#
#   sub   the subscribers: every address of 100.64.0.0/16, behind lan0
#   red   the same addresses in VRF red, behind red0
#   wan   servers 203.0.113.2 and 203.0.113.3 behind wan0; routes 198.51.100.0/24 here
check() { n=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; sed 's/^/        /' /tmp/check.out | tail -${LINES_OUT:-20}; fi; }
no() { ! "$@"; }
ns() { _ns=$1; shift; ip netns exec "$_ns" "$@"; }
gen() { _g=$1; shift; ip netns exec "$_g" /lab/gen "$@"; }
until_ok() { _t=$1; shift; _e=$(($(date +%s) + _t)); until "$@" >/dev/null 2>&1; do [ "$(date +%s)" -ge $_e ] && { "$@"; return 1; }; sleep 0.3; done; }

link() { # NAMESPACE INTERFACE ADDRESS/LEN
  ip netns add $1
  ip link add $2 type veth peer name eth0 netns $1
  ns $1 ip link set lo up; ns $1 ip link set eth0 up; ip link set $2 up
  ns $1 ip addr add $3 dev eth0
}
link sub lan0 10.64.0.2/24
link red red0 10.65.0.2/24
link wan wan0 203.0.113.2/24
ns wan ip addr add 203.0.113.3/24 dev eth0
ns wan ip route add 198.51.100.0/24 via 203.0.113.1
ns wan sysctl -qw net.core.rmem_max=16777216 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.eth0.rp_filter=0
ns sub ip route add default via 10.64.0.1
ns red ip route add default via 10.65.0.1
for n in sub red; do
  ns $n ip route add local 100.64.0.0/16 dev lo
  ns $n sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.eth0.rp_filter=0
done
sysctl -qw net.netfilter.nf_conntrack_max=1048576 2>/dev/null

cat >/tmp/base.cfg <<'CFG'
router-id 192.0.2.1
ip routing
!
vrf definition red
!
interface lan0
 ip address 10.64.0.1/24
 ip nat inside
!
interface red0
 vrf forwarding red
 ip address 10.65.0.1/24
 ip nat inside
!
interface wan0
 ip address 203.0.113.1/24
 ip nat outside
!
ip route 100.64.0.0 255.255.0.0 10.64.0.2
ip route vrf red 100.64.0.0 255.255.0.0 10.65.0.2
ip route vrf red 0.0.0.0 0.0.0.0 wan0 203.0.113.2 nexthop-vrf default
!
access-list 5 permit 100.64.0.0 0.0.255.255
ip nat pool SUBS 198.51.100.0 198.51.100.15 prefix-length 24
ip nat inside source list 5 pool SUBS overload
CFG
cp /tmp/base.cfg /tmp/r.cfg
start() { bgprouter -config /tmp/r.cfg >>/tmp/router.log 2>&1 & pid=$!; until_ok 20 bgprouter cli -c "show version" >/dev/null; }
start
gen wan serve 203.0.113.2:7000 203.0.113.2:7001 203.0.113.3:7000 >/tmp/serve.out 2>&1 &
gen wan collect 203.0.113.2:2055 >/tmp/flows 2>&1 &
sleep 2

cfg() { bgprouter cli -c "configure terminal" "$@" -c end >/tmp/cli.log 2>&1; cat /tmp/cli.log; ! grep '^%' /tmp/cli.log | grep -qv 'write memory'; }
cli() { bgprouter cli -c "$*"; }
api() { bgprouter api get "$1"; }
has() { _p=$1; shift; cli "$@" >/tmp/has.out; cat /tmp/has.out; grep -Eq -- "$_p" /tmp/has.out; }
result() { grep -Eq "$1" /tmp/many || { cat /tmp/many; return 1; }; cat /tmp/many; }
many() { _n=$1; shift; gen $_n many "$@" >/tmp/many 2>&1; }
flush() { cli "clear ip nat translation *" >/dev/null; }

echo "== off by default =="
check "the pool statement is an ordinary one" sh -c 'nft list table ip bgprouter_nat | grep -q "snat to 198.51.100.0-198.51.100.15" && ! nft list table ip bgprouter_cgn'
many sub -base 100.64.0.1 -n 50 -to 203.0.113.2:7000
check "it translates" result 'answered=50 '
flush

echo "== pairing and port blocks =="
check "configuration" cfg -c "ip nat settings mode cgn" -c "ip nat settings pap limit 120 bpa set-size 256 max-sets 2" -c "ip nat log translations syslog" \
  -c "ip nat log translations flow-export v9 udp destination 203.0.113.2 2055"
many sub -base 100.64.0.1 -n 1000 -k 5 -to 203.0.113.2:7000 -out /tmp/seen
check "1000 subscribers with 5 connections each are answered, each from one address, no port used twice" result 'answered=5000 of=5000 addresses=16 unpaired=0 clash=0'
api "/api/nat/port-blocks" >/tmp/blocks.json
check "every connection lies in the block the router shows for its subscriber" /lab/gen check -seen /tmp/seen -blocks /tmp/blocks.json
check "show ip nat cgn" has 'Subscribers: 1000 \(at most 63 on one address\)' "show ip nat cgn"
check "one log line per block, none per connection" sh -c 'a=$(grep -c "port block allocated" /tmp/router.log); b=$(grep -c "translation created" /tmp/router.log); echo $a $b; [ $a = 1000 ] && [ $b = 0 ]'
check "the log and the show command agree" sh -c 'l=$(grep "port block allocated" /tmp/router.log | grep "inside=100.64.1.44 "); echo "$l"; g=$(echo "$l" | sed "s/.*global=\([^ ]*\) .*/\1/"); p=$(echo "$l" | sed "s/.*ports=\([0-9]*\)-.*/\1/"); bgprouter cli -c "show ip nat port-blocks global $g port $((p+9))" | tee /dev/stderr | grep -q "^100.64.1.44 "'
check "the collector has the 1000 allocations (natEvent 16)" until_ok 10 sh -c '[ "$(grep -c "^v9 230=16 " /tmp/flows)" = 1000 ]'
check "ICMP: a ping gets through with an identifier of the block" sh -c 'ip netns exec sub ping -c3 -W1 -I 100.64.0.7 203.0.113.2 | grep -E "[1-3] received" && conntrack=1 && bgprouter cli -c "show ip nat translations inside 100.64.0.7" | grep -q "^icmp"'
check "large UDP datagrams (fragments) and pings" ns sub ping -c2 -W2 -s 4000 -I 100.64.0.7 203.0.113.2
check "GRE has no ports: dropped and counted" sh -c 'ip netns exec sub sh -c "ip link add g1 type gre local 100.64.0.7 remote 203.0.113.2; ip addr add 10.99.0.1/30 dev g1; ip link set g1 up; ping -c1 -W1 10.99.0.2; ip link del g1"; bgprouter cli -c "show ip nat cgn" | grep -E "[1-9][0-9]* of protocols without ports"'
check "show ip nat statistics counts the statement" has 'list 5 pool SUBS overload +0 +[1-9]' "show ip nat statistics"

echo "== a busy subscriber =="
many sub -base 100.64.2.1 -n 1 -k 550 -limit 400ms -to 203.0.113.2:7000
check "two blocks of 256 ports, not more" sh -c 'cat /tmp/many; n=$(sed "s/answered=\([0-9]*\).*/\1/" /tmp/many); [ $n -ge 400 ] && [ $n -le 512 ]'
check "both on one address" result 'addresses=1 unpaired=0'
check "the log says that it wants more" grep -q "has all its port blocks in use" /tmp/router.log
check "show ip nat port-blocks lists both" sh -c 'o=$(bgprouter cli -c "show ip nat port-blocks inside 100.64.2.1"); echo "$o"; echo "$o" | grep -q "^2 blocks"'

echo "== running connections survive =="
gen sub hold -src 100.64.0.9 -to 203.0.113.2:7000 -status /tmp/hold >/tmp/hold.out 2>&1 &
alive() { cat /tmp/hold; grep -q '^alive' /tmp/hold && a=$(sed 's/.*echoes=\([0-9]*\).*/\1/' /tmp/hold) && sleep 1 && b=$(sed 's/.*echoes=\([0-9]*\).*/\1/' /tmp/hold) && [ "$b" -gt "$a" ]; }
check "a TCP connection" until_ok 10 alive
check "a firewall change" cfg -c "firewall" -c "rule forward drop proto tcp dport 9999" -c exit
check "it goes on" alive
check "another number of blocks" cfg -c "ip nat settings pap limit 120 bpa set-size 256 max-sets 3"
check "it goes on" alive
cli "write memory" >/dev/null
before=$(cli "show ip nat port-blocks inside 100.64.0.9" | sed -n 2p | awk '{print $3, $4}')
kill -TERM $pid; wait $pid 2>/dev/null
check "while the router program is stopped: it goes on" alive
many sub -base 100.64.0.1 -n 100 -to 203.0.113.2:7000
check "and subscribers with a block can open connections" result 'answered=100 '
start
check "after the restart: it goes on, with the same block" sh -c 'a=$(bgprouter cli -c "show ip nat port-blocks inside 100.64.0.9" | sed -n 2p | awk "{print \$3, \$4}"); echo "$a, before '"$before"'"; [ "$a" = "'"$before"'" ]'
check "alive" alive
sleep 1; kill -KILL $pid; wait $pid 2>/dev/null
rm -f /var/lib/bgprouter/cgnat.json
start
check "after a crash without a saved state: the block is found from the connection" sh -c 'sleep 1; a=$(bgprouter cli -c "show ip nat port-blocks inside 100.64.0.9" | sed -n 2p | awk "{print \$3, \$4}"); echo "$a, before '"$before"'"; [ "$a" = "'"$before"'" ]'
check "alive" alive
many sub -base 100.64.0.1 -n 1000 -to 203.0.113.2:7000 -out /tmp/seen
check "all 1000 subscribers go on" result 'answered=1000 of=1000 addresses=16 unpaired=0 clash=0'
api "/api/nat/port-blocks" >/tmp/blocks.json
check "in their blocks" /lab/gen check -seen /tmp/seen -blocks /tmp/blocks.json

echo "== limits =="
flush
check "configuration" cfg -c "ip nat translation max-entries all-host 20" -c "ip nat translation max-entries host 100.64.3.2 40"
many sub -base 100.64.3.1 -n 1 -k 60 -limit 400ms -to 203.0.113.2:7000
check "20 translations of a host" result 'answered=20 '
many sub -base 100.64.3.2 -n 1 -k 60 -limit 400ms -to 203.0.113.2:7000
check "40 of the one with a line of its own" result 'answered=40 '
check "counted" has '[1-9][0-9]* over a host limit' "show ip nat cgn"
check "removed" cfg -c "no ip nat translation max-entries all-host 20" -c "no ip nat translation max-entries host 100.64.3.2 40"
many sub -base 100.64.3.1 -n 1 -k 60 -limit 400ms -to 203.0.113.2:7000
check "no limit" result 'answered=60 '

echo "== endpoint-independent mapping and filtering =="
gen sub ask -src 100.64.0.20:5000 -to 203.0.113.2:7000 >/dev/null
gen sub wait -src 100.64.0.21:5001 -to 203.0.113.2:7000 >/tmp/wait0 2>&1 & w=$!
sleep 1
check "by default another host cannot send to a mapping" no gen wan send -src 203.0.113.3:9000 -to "$(head -1 /tmp/wait0)"
kill $w 2>/dev/null
check "configuration" cfg -c "no ip nat settings support mapping outside" -c "ip nat hairpin"
gen sub wait -src 100.64.0.22:5002 -to 203.0.113.2:7000,203.0.113.2:7001,203.0.113.3:7000 >/tmp/wait1 2>&1 &
until_ok 10 sh -c '[ $(wc -l < /tmp/wait1) -ge 3 ]'
check "one outside port toward three servers" sh -c 'cat /tmp/wait1; [ "$(head -3 /tmp/wait1 | sort -u | wc -l)" = 1 ] && ! grep -q "no answer" /tmp/wait1'
check "a host that was never contacted reaches the mapping" gen wan send -src 203.0.113.3:9000 -to "$(head -1 /tmp/wait1)"
check "the subscriber sees its address" grep -q "^from 203.0.113.3:9000" /tmp/wait1
check "hairpin: another subscriber reaches it by the outside address" gen sub send -src 100.64.0.23:5003 -to "$(head -1 /tmp/wait1)"
check "and appears with its own outside address" sh -c 'tail -1 /tmp/wait1; tail -1 /tmp/wait1 | grep -q "^from 198.51.100."'
many sub -base 100.64.0.1 -n 1000 -k 3 -to 203.0.113.3:7000 -out /tmp/seen
check "1000 subscribers" result 'answered=3000 of=3000 addresses=16 unpaired=0 clash=0'
check "back to the default" cfg -c "ip nat settings support mapping outside" -c "no ip nat hairpin"
check "its maps are gone" sh -c '! nft -t list table ip bgprouter_cgn | grep -E "ei[mf]_"'

echo "== VRFs with the same addresses =="
check "configuration" cfg -c "ip nat inside source list 5 pool SUBS vrf red overload"
many red -base 100.64.0.1 -n 200 -k 2 -to 203.0.113.2:7000 -out /tmp/seenr
check "200 subscribers of VRF red" result 'answered=400 of=400 addresses=[0-9]+ unpaired=0 clash=0'
api "/api/nat/port-blocks?vrf=red" >/tmp/blocks.json
check "in blocks of their own" /lab/gen check -seen /tmp/seenr -blocks /tmp/blocks.json
api "/api/nat/port-blocks" >/tmp/all.json
check "no block has two owners" sh -c 'n=$(grep -c "\"first\"" /tmp/all.json); u=$(tr -d " \n" </tmp/all.json | grep -o "\"global\":\"[0-9.]*\",\"first\":[0-9]*" | sort -u | wc -l); echo "$n blocks, $u different"; [ $n = $u ] && [ $n -gt 200 ]'
check "VRF limit" cfg -c "ip nat translation max-entries vrf red 5"
check "existing translations are above it: nothing new" sh -c 'sleep 1; ip netns exec red /lab/gen many -base 100.64.0.1 -n 3 -limit 400ms -to 203.0.113.3:7000 | tee /dev/stderr | grep -q "answered=0 "'
check "removed" cfg -c "no ip nat translation max-entries vrf red 5" -c "no ip nat inside source list 5 pool SUBS vrf red overload"

echo "== deterministic =="
check "configuration" cfg -c "ip nat pool DET 198.51.100.64 198.51.100.127 prefix-length 24" -c "no ip nat inside source list 5 pool SUBS overload" \
  -c "ip nat inside source deterministic 100.64.0.0/20 pool DET" -c "ip nat inside source deterministic 100.64.0.0/24 pool DETR vrf red" -c "ip nat pool DETR 198.51.100.40 198.51.100.43 prefix-length 24"
flush
n=$(grep -c "port block allocated" /tmp/router.log)
many sub -base 100.64.0.0 -n 4096 -k 2 -to 203.0.113.2:7000 -out /tmp/seen
check "4096 hosts, the first packet of each" result 'answered=8192 of=8192 addresses=64 unpaired=0 clash=0'
check "computed ports: 100.64.1.7 has 8080-9087, the documented example" sh -c 'grep "^100.64.1.7 " /tmp/seen; bgprouter cli -c "show ip nat port-blocks inside 100.64.1.7" | tee /dev/stderr | grep -q "198.51.100.68 *8080-9087"'
check "the way back" sh -c 's=$(grep "^100.64.9.99 " /tmp/seen | head -1 | cut -d" " -f2); bgprouter cli -c "show ip nat port-blocks global ${s%:*} port ${s#*:}" | tee /dev/stderr | grep -q "^100.64.9.99 "'
for i in 0 1 2 3; do api "/api/nat/port-blocks?global=198.51.100.$((64+i*17))"; done | tr -d '\n' | sed 's/\]\[/,/g' >/tmp/blocks.json
grep -E " 198.51.100.(64|81|98|115):" /tmp/seen >/tmp/seen4
check "every connection has a port of its host" /lab/gen check -seen /tmp/seen4 -blocks /tmp/blocks.json
check "nothing was logged" sh -c '[ $(grep -c "port block allocated" /tmp/router.log) = '$n' ]'
many red -base 100.64.0.0 -n 256 -to 203.0.113.2:7000
check "in the VRF" result 'answered=256 of=256 addresses=4 unpaired=0 clash=0'

echo "== removal =="
check "all lines removed" cfg -c "no ip nat inside source deterministic 100.64.0.0/20 pool DET" -c "no ip nat inside source deterministic 100.64.0.0/24 pool DETR vrf red" \
  -c "no ip nat settings mode cgn" -c "no ip nat settings pap" -c "no ip nat log translations syslog" \
  -c "no ip nat log translations flow-export v9 udp destination 203.0.113.2 2055" -c "no ip nat pool SUBS" -c "no ip nat pool DET" -c "no ip nat pool DETR"
check "the table is gone" no nft list table ip bgprouter_cgn
check "show ip nat cgn says so" has 'not in use' "show ip nat cgn"
pkill gen; sleep 1
gen wan serve 203.0.113.2:7000 >/dev/null 2>&1 &

echo "== 10000 subscribers =="
cpu() { awk '{print $14 + $15}' /proc/$pid/stat; }
measure() { flush; sleep 1; c=$(cpu); many sub -base 100.64.0.1 -n 10000 -par 2000 -k ${2:-1} -to 203.0.113.2:7000; echo "  $1: $(cat /tmp/many) router-cpu=$(( ($(cpu) - c) * 10 ))ms rss=$(awk '/VmRSS/{print $2/1024}' /proc/$pid/status)MB"; }
cfg -c "ip nat pool BIG 198.51.100.0 198.51.100.127 prefix-length 24" -c "ip nat inside source list 5 pool BIG overload" >/dev/null
measure "ordinary overload"
cfg -c "ip nat settings mode cgn" -c "ip nat settings pap limit 120 bpa set-size 512" >/dev/null
measure "port blocks, no subscriber known"
check "every subscriber was served" result 'answered=10000 of=10000 addresses=128 unpaired=0 clash=0'
measure "port blocks, all known" 3
check "every connection too" result 'answered=30000 of=30000 addresses=128 unpaired=0 clash=0'
t() { s=$(date +%s%N); "$@" >/dev/null 2>&1; echo $(( ($(date +%s%N) - s) / 1000000 ))ms; }
echo "  firewall change: $(t cfg -c firewall -c 'rule forward drop proto tcp dport 9998' -c exit), change of the settings: $(t cfg -c 'ip nat settings pap limit 120 bpa max-sets 5'), show ip nat cgn: $(t cli show ip nat cgn), show ip nat port-blocks: $(t cli show ip nat port-blocks)"
cfg -c "no ip nat inside source list 5 pool BIG overload" -c "ip nat inside source deterministic 100.64.0.0/18 pool BIG" >/dev/null
echo "  deterministic /18 loaded: $(cat /tmp/cli.log | grep -c '^%.*error') errors"
measure "deterministic" 
check "every host was served" result 'answered=10000 of=10000 addresses=[0-9]+ unpaired=0 clash=0'
check "no errors in the router's log" sh -c '! grep -E "level=ERROR|panic|kernel refused" /tmp/router.log'
kill $pid; wait $pid 2>/dev/null
echo "== end =="
