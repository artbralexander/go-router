#!/bin/bash
# SRv6 locators of a flexible algorithm (RFC 9350, RFC 9352) with real packets: one VRF over
# the shortest path, one over the path with the lowest delay, both without any label or
# header that says so. Runs inside the VM: bash lab/srv6/vm.sh flex.sh, and with OSPFv3
# (RFC 9513) instead of IS-IS: bash lab/srv6/vm.sh flex.sh ospf
#
#             r2 (metric 10+10, delay 10+10 ms), no locator
#   a1,b1 -- r1                                 r3 -- a3,b3
#             r4 (metric 20+20, delay 1+1 ms),  no locator     r3 -- r5 -- a5 (level 1 only; area 1)
#
#   a*: VRF red, whose locators are in algorithm 128 (delay); b*: VRF blue, in the ordinary
#   ones; x at r1 and y at r4 are outsiders.
set +e
IGP=${1:-isis}
case $IGP in
  isis) RTR="router isis" SHOW=isis DIST=115 WHERE="at level-2" ;;
  ospf) RTR="router ospfv3 1" SHOW=ospfv3 DIST=110 WHERE="in OSPFv3 area 0.0.0.0" ;;
esac
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass+1)); }
bad() { echo "  FAIL  $*"; fail=$((fail+1)); }
check() { local n=$1; shift; if "$@" >/tmp/last 2>&1; then ok "$n"; else bad "$n"; sed 's/^/        /' /tmp/last | tail -12; fi; }
refute() { local n=$1; shift; if "$@" >/tmp/last 2>&1; then bad "$n"; sed 's/^/        /' /tmp/last | tail -12; else ok "$n"; fi; }
wait_for() { local s=$1 n=$2; shift 2; local e=$((SECONDS+s)); while [ $SECONDS -lt $e ]; do "$@" >/tmp/last 2>&1 && { ok "$n"; return 0; }; sleep 1; done; bad "$n (after $s s)"; sed 's/^/        /' /tmp/last | tail -12; return 1; }
section() { echo "== $* =="; }
N() { local n=$1; shift; ip netns exec "$n" "$@"; }

link() { ip -n $1 link add $2 type veth peer name $4 netns $3; ip -n $1 link set $2 up; ip -n $3 link set $4 up; }
for n in r1 r2 r3 r4 r5 a1 b1 a3 b3 a5 x y; do
  ip netns add $n; ip -n $n link set lo up
  N $n sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
link r1 eth0 r2 eth0; link r1 eth4 r4 eth0; link r2 eth3 r3 eth0; link r4 eth3 r3 eth4; link r3 eth5 r5 eth0
link a1 e0 r1 eth1; link b1 e0 r1 eth2; link a3 e0 r3 eth1; link b3 e0 r3 eth2; link a5 e0 r5 eth1; link x e0 r1 eth9; link y e0 r4 eth9
host() { ip -n $1 addr add $2/24 dev e0; ip -n $1 route add default via $3; ip -n $1 addr add $4/64 dev e0; ip -n $1 -6 route add default via $5; }
for i in 1 3 5; do host a$i 10.$i.0.2 10.$i.0.1 fd0$i::2 fd0$i::1; [ $i = 5 ] || host b$i 10.$i.0.2 10.$i.0.1 fd0$i::2 fd0$i::1; done
host x 192.0.2.2 192.0.2.1 2001:db8:9::2 2001:db8:9::1; host y 198.51.100.2 198.51.100.1 2001:db8:8::2 2001:db8:8::1
for n in r1 r2 r3 r4 r5; do N $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; done

mkdir -p /etc/go
common() { # NAME N LEVEL
  cat <<X
hostname $1
router-id 10.255.0.$2
interface Loopback0
 ip address 10.255.0.$2 255.255.255.255
 ipv6 address 2001:db8:ffff::$2/128
$([ $IGP = isis ] && echo " ip router isis" || echo " ospfv3 1 ipv6 area $(area $3)")
$RTR
$([ $IGP = isis ] && printf ' net 49.0001.0000.0000.000%s.00\n is-type %s\n hostname %s\n' $2 $3 $1)
 flex-algo 128
$(case $1 in r[13]) printf '  advertise-definition\n  metric-type delay\n' ;; esac)
segment-routing srv6
X
}
area() { case $1 in *level-1) echo 1 ;; *) echo 0 ;; esac; }
core() { # IF NET N METRIC DELAY [LEVEL]
  cat <<X
interface $1
 ip address 10.0.$2.$3 255.255.255.0
 ipv6 address 2001:db8:$2::$3/64
$(if [ $IGP = isis ]; then printf ' ip router isis\n isis network point-to-point\n isis hello-interval 1\n isis metric %s\n' $4; [ -z "$6" ] || echo " isis circuit-type $6"
  else printf ' ospfv3 1 ipv6 area %s\n ospfv3 network point-to-point\n ospfv3 hello-interval 1\n ospfv3 dead-interval 4\n ospfv3 cost %s\n' $(area $6) $4; fi)
 segment-routing srv6
performance-measurement
 interface $1
  delay-measurement
   advertise-delay $5
X
}
pe() { # N PEERS VRFS LOCATORS("name:algo:prefix")
  local v f i l n a p
  for v in $3; do
    printf 'vrf definition %s\n rd 65000:%s%s\n route-target export 65000:%s\n route-target import 65000:%s\n' $v $1 ${#v} ${#v} ${#v}
    printf 'interface %s\n vrf forwarding %s\n ip address 10.%s.0.1 255.255.255.0\n ipv6 address fd0%s::1/64\n' $([ $v = red ] && echo eth1 || echo eth2) $v $1 $1
  done
  printf 'segment-routing srv6\n encapsulation source-address 2001:db8:ffff::%s\n locators\n' $1
  for l in $4; do IFS=/ read -r n a p <<<"$l"; echo "  locator $n"; [ $a = 0 ] || echo "   algorithm $a"; echo "   prefix $p/48 block-len 32 node-len 16"; done
  for l in $4; do printf '%s\n segment-routing srv6 locator %s\n' "$RTR" ${l%%/*}; done
  echo "router bgp 65000"
  for i in $2; do echo " neighbor 2001:db8:ffff::$i remote-as 65000"; echo " neighbor 2001:db8:ffff::$i update-source Loopback0"; done
  for f in vpnv4 vpnv6; do echo " address-family $f"; for i in $2; do echo "  neighbor 2001:db8:ffff::$i activate"; echo "  neighbor 2001:db8:ffff::$i encapsulation-type srv6"; done; done
  for v in $3; do for f in ipv4 ipv6; do printf ' address-family %s vrf %s\n  redistribute connected\n  segment-routing srv6 locator %s\n' $f $v $([ $v = red ] && echo FAST || echo MAIN); done; done
}
{ common r1 1 level-2-only; core eth0 12 1 10 10000; core eth4 14 1 20 1000; pe 1 "3 5" "red blue" "MAIN/0/fc00:0:1:: FAST/128/fc00:80:1::"
  printf 'interface eth9\n ip address 192.0.2.1 255.255.255.0\n ipv6 address 2001:db8:9::1/64\n'; } > /etc/go/r1.cfg
{ common r2 2 level-2-only; core eth0 12 2 10 10000; core eth3 23 2 10 10000; } > /etc/go/r2.cfg
{ common r4 4 level-2-only; core eth0 14 4 20 1000; core eth3 34 4 20 1000
  printf 'interface eth9\n ip address 198.51.100.1 255.255.255.0\n ipv6 address 2001:db8:8::1/64\n'; } > /etc/go/r4.cfg
{ common r3 3 level-1-2; core eth0 23 3 10 10000 level-2-only; core eth4 34 3 20 1000 level-2-only; core eth5 35 3 10 500 level-1
  [ $IGP = isis ] && printf 'router isis\n redistribute isis ip level-2 into level-1\n'
  pe 3 "1 5" "red blue" "MAIN/0/fc00:0:3:: FAST/128/fc00:80:3::"; } > /etc/go/r3.cfg
{ common r5 5 level-1; core eth0 35 5 10 500 level-1; pe 5 "1 3" red "FAST/128/fc00:80:5::"; } > /etc/go/r5.cfg

start_go() {
  mkdir -p /etc/go/$1 /tmp/run/$1; [ -f /etc/go/$1/router.cfg ] || cp /etc/go/$1.cfg /etc/go/$1/router.cfg
  ip netns exec $1 unshare -m -u sh -c "hostname $1; mount --make-rprivate / 2>/dev/null; mkdir -p /run/bgprouter; mount --bind /tmp/run/$1 /run/bgprouter; exec /lab/bgprouter -config /etc/go/$1/router.cfg" >>/tmp/$1.log 2>&1 </dev/null &
  echo $! > /tmp/$1.pid
}
G() { local r=$1; shift; local a=(); for c in "$@"; do a+=(-c "$c"); done; nsenter -t $(cat /tmp/$r.pid) -m -n /lab/bgprouter cli "${a[@]}"; }
has() { local r=$1 c=$2; shift 2; G $r "$c" | tee /tmp/has | grep -qE -- "$*" || { cat /tmp/has; return 1; }; }
hasnot() { local r=$1 c=$2; shift 2; G $r "$c" >/tmp/has; [ -s /tmp/has ] && ! grep -E -- "$*" /tmp/has; }
conf() { local r=$1; shift; G $r "configure terminal" "$@" "end"; }
via() { local r=$1 p=$2 i=$3; ip -n $r -6 route show $p | tee /tmp/has | grep -q "dev $i " && [ "$(grep -c dev /tmp/has)" = 1 ]; }
png() { N $1 ping -c2 -i0.2 -W1 $2; }
# over VRF HOST TARGET ROUTER: the packets inside SRv6 pass ROUTER, which sees them once per ping
over() { local h=$1 d=$2 r=$3 i=eth0 t; N $r timeout 4 tcpdump -lnvi $i 'ip6 proto 4' > /tmp/over 2>/dev/null & t=$!; sleep 1; N $h ping -c3 -i0.2 -W1 $d >/dev/null; wait $t; grep -c "$d" /tmp/over | grep -qv '^0$'; }
sid() { G $1 "show segment-routing srv6 sid" | awk -v b="$2" -v c="$3" '$2==b && (c=="" || index($0,c)) {print $1; exit}'; }

section "routes of the algorithm"
for r in r1 r2 r3 r4 r5; do start_go $r; done
wait_for 60 "r1: r3's ordinary locator over r2, the shortest path" via r1 fc00:0:3::/48 eth0
wait_for 60 "r1: r3's locator of algorithm 128 over r4, the lowest delay" via r1 fc00:80:3::/48 eth4
check "with the delay as its metric" has r1 "show ipv6 route" "fc00:80:3::/48 .*\[$DIST/20[0-9][0-9]\]"
wait_for 30 "r3: the same the other way" via r3 fc00:80:1::/48 eth4
check "r2 and r4 have no locator, but routes to both" sh -c "ip -n r4 -6 route show fc00:80:1::/48 | grep -q eth0 && ip -n r4 -6 route show fc00:80:3::/48 | grep -q eth3 && ip -n r2 -6 route show fc00:80:3::/48 | grep -q dev"
wait_for 60 "r1: r5's locator, which r3 passed on from level 1" via r1 fc00:80:5::/48 eth4
wait_for 60 "r5: r1's locator, which r3 leaked from level 2" via r5 fc00:80:1::/48 eth0
lsp() { G $1 "show isis database detail" | awk -v n="$2.00-00" 'index($0,".00-00"){on=index($0,n)} on' | tee /tmp/has; }
notplain() { lsp r1 r3 >/dev/null; grep "fc00:80:3::/48" /tmp/has | grep -q "Locator" && ! grep "fc00:80:3::/48" /tmp/has | grep -v Locator && grep "fc00:0:3::/48" /tmp/has | grep -qv Locator; }
[ $IGP = ospf ] && notplain() { G r1 "show ospfv3 database detail" >/tmp/has; grep "fc00:80:3::/48" /tmp/has | grep -q "Locator.*Algorithm: 128" && ! grep "fc00:80:3::/48" /tmp/has | grep -v Locator && grep "fc00:0:3::/48" /tmp/has | grep -qv Locator; }
check "the locator of the algorithm is no ordinary prefix, the other one is" notplain
G r1 "show $SHOW flex-algo" "show $SHOW rib flex-algo 128" "show segment-routing srv6 locator" "show segment-routing srv6 manager" "show $SHOW segment-routing srv6 locators"
check "show $SHOW rib flex-algo" has r1 "show $SHOW rib flex-algo 128" "fc00:80:3::/48 .* $([ $IGP = isis ] && echo r3 || echo 10.255.0.3) .*eth4"

section "traffic"
wait_for 60 "red, a1 to a3" png a1 10.3.0.2
wait_for 60 "blue, b1 to b3" png b1 10.3.0.2
wait_for 60 "red into level 1, a1 to a5" png a1 10.5.0.2
check "IPv6 too" sh -c "ip netns exec a1 ping -c2 -W1 fd03::2 && ip netns exec a1 ping -c2 -W1 fd05::2 && ip netns exec b1 ping -c2 -W1 fd03::2"
check "red goes over r4" over a1 10.3.0.2 r4
refute "and not over r2" over a1 10.3.0.2 r2
check "blue goes over r2" over b1 10.3.0.2 r2
refute "and not over r4" over b1 10.3.0.2 r4
check "red to level 1 goes over r4" over a1 10.5.0.2 r4
lost() { N a1 ping -q -c 300 -i 0.01 -W2 10.3.0.2 | tee /tmp/p | grep " 0% packet loss"; }
check "300 pings, none lost" lost

section "a policy with the algorithm"
# r3 has no policy: only the way there changes. A second SID is in a routing header
asks() { local r=$1 t; N $r timeout 4 tcpdump -lnvi eth0 'ip6 dst net fc00::/16' > /tmp/asks 2>/dev/null & t=$!; sleep 1; N b1 ping -c3 -i0.2 -W1 10.3.0.2 >/dev/null; wait $t; cat /tmp/asks; grep -q "> 10.3.0.2: ICMP echo request" /tmp/asks; }
conf r1 "route-map FAST permit 10" "match extcommunity BLUE" "set extcommunity color 10" "route-map FAST permit 20" "bgp extcommunity-list standard BLUE seq 5 permit rt 65000:4" \
  "segment-routing traffic-eng" "policy BLUE" "color 10 end-point ipv6 2001:db8:ffff::3" "srv6" "candidate-paths" "preference 100" "constraints" "segments" "algorithm 128" "dynamic" \
  "router bgp 65000" "address-family vpnv4" "neighbor 2001:db8:ffff::3 route-map FAST in" >/tmp/c 2>&1; cat /tmp/c
wait_for 30 "blue's policy goes to r3's End SID of algorithm 128" has r1 "show segment-routing traffic-eng policy all" "SIDs: fc00:80:3:1::"
G r1 "show segment-routing traffic-eng policy all"
wait_for 20 "blue, which is in the ordinary locator, goes over r4 now" asks r4
refute "and not over r2" asks r2
check "both SIDs are on the wire" sh -c "ip netns exec r4 timeout 4 tcpdump -lnvi eth0 -c1 'ip6 dst fc00:80:3:1::' > /tmp/two 2>/dev/null & sleep 1; ip netns exec b1 ping -c3 -i0.2 -W1 10.3.0.2; wait; cat /tmp/two; grep -q 'fc00:80:3:1::.*RT6.*fc00:0:3:' /tmp/two"
conf r1 "no segment-routing traffic-eng" >/dev/null
wait_for 20 "without the policy: over r2 again" asks r2

section "the border holds for locators of an algorithm"
S1=$(sid r1 End.DT46 "vrf red"); S3=$(sid r3 End.DT46 "vrf red"); S5=$(sid r5 End.DT46 "vrf red"); X4=$(sid r1 End.X)
echo "red: r1 $S1, r3 $S3, r5 $S5"
check "the SIDs of red are in the locators of the algorithm" sh -c "echo '$S1 $S3 $S5' | grep -q 'fc00:80:1:.* fc00:80:3:.* fc00:80:5:'"
seen() { local h=$1 s=$2; shift 2; N $h timeout 4 tcpdump -lni e0 -c1 "icmp and src $s" > /tmp/seen 2>/dev/null & local t=$!; sleep 1; "$@" >/dev/null 2>&1; wait $t; grep -q "$s" /tmp/seen; }
shoot() { local n=$1 d=$2; shift 2; ip -n $n addr replace 10.66.6.6/32 dev lo; ip -n $n route replace $d/32 "$@"; N $n ping -c2 -i0.3 -W1 -I 10.66.6.6 $d; ip -n $n route del $d/32; }
check "control: from the core, r2, to r3's red SID" seen a3 10.66.6.6 shoot r2 10.3.0.2 encap seg6 mode encap segs $S3 via inet6 2001:db8:23::3 dev eth3
refute "x at r1: r1's red SID" seen a1 10.66.6.6 shoot x 10.1.0.2 encap seg6 mode encap segs $S1 via 192.0.2.1 dev e0
refute "x at r1: r3's" seen a3 10.66.6.6 shoot x 10.3.0.2 encap seg6 mode encap segs $S3 via 192.0.2.1 dev e0
refute "y at r4, which has no locator: r3's" seen a3 10.66.6.6 shoot y 10.3.0.2 encap seg6 mode encap segs $S3 via 198.51.100.1 dev e0
refute "y at r4: r5's, in the other level" seen a5 10.66.6.6 shoot y 10.5.0.2 encap seg6 mode encap segs $S5 via 198.51.100.1 dev e0

section "changes"
conf r4 "interface eth3" shutdown >/dev/null
wait_for 30 "r4 loses its link: algorithm 128 goes over r2" via r1 fc00:80:3::/48 eth0
wait_for 20 "red follows" over a1 10.3.0.2 r2
conf r2 "$RTR" "no flex-algo 128" >/dev/null
wait_for 30 "r2 leaves the algorithm: no route is left, the shortest path is no way out" sh -c "! ip -n r1 -6 route show fc00:80:3::/48 | grep ."
refute "red is cut off" png a1 10.3.0.2
check "blue goes on" png b1 10.3.0.2
refute "and the border knows r3's locator still: x" seen a3 10.66.6.6 shoot x 10.3.0.2 encap seg6 mode encap segs $S3 via 192.0.2.1 dev e0
conf r2 "$RTR" "flex-algo 128" >/dev/null; conf r4 "interface eth3" "no shutdown" >/dev/null
wait_for 40 "both back: over r4 again" via r1 fc00:80:3::/48 eth4
wait_for 30 "red works" png a1 10.3.0.2
conf r3 "$RTR" "no flex-algo 128" >/dev/null
wait_for 20 "r3 leaves the algorithm: its locator is announced no more" sh -c "! ip -n r1 -6 route show fc00:80:3::/48 | grep ."
check "it says why" has r3 "show segment-routing srv6 manager" "locator FAST is not announced $WHERE: .* has no .flex-algo 128"
conf r3 "$RTR" "flex-algo 128" "advertise-definition" "metric-type delay" >/dev/null
wait_for 60 "and back" png a1 10.3.0.2
conf r1 "segment-routing srv6" "locators" "locator FAST" "no algorithm" >/tmp/c 2>&1; cat /tmp/c
wait_for 40 "r1's locator without the algorithm: r3 sends to it over r2" via r3 fc00:80:1::/48 eth0
wait_for 40 "red works, on two different ways" png a1 10.3.0.2

section "stop"
for r in r1 r2 r3 r4 r5; do kill $(cat /tmp/$r.pid); wait $(cat /tmp/$r.pid) 2>/dev/null; done
check "nothing is left" sh -c '! for r in r1 r3 r5; do ip -n $r link show srv6 2>/dev/null; ip -n $r -6 route show | grep fc00; ip netns exec $r nft list tables | grep srv6; done | grep .'
grep -hE 'level=(WARN|ERROR)| WARN | ERROR |panic' /tmp/r?.log | sed 's/time=[^ ]* //' | sort | uniq -c | sort -rn | cut -c1-260 | head -30
refute "no panic" grep -l panic /tmp/r1.log /tmp/r2.log /tmp/r3.log /tmp/r4.log /tmp/r5.log
echo "passed=$pass failed=$fail"
