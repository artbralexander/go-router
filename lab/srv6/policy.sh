#!/bin/bash
# Segment routing policies over SRv6 (RFC 9256) with real packets, seen on every link.
# Runs inside the VM: bash lab/srv6/vm.sh policy.sh
#
#   a5 -- r5 --.   r2 (metric 10+10)
#   a1,b1,u1 -- r1                    r3 -- a3,b3,u3
#              x   r4 (metric 20+20)
#
#   a*: VRF red, whose routes get colour 10 at r1 and r5; b*: VRF blue, without a colour;
#   u*: the default table, IPv6, colour 20 at r1; x at r1 is an outsider. The shortest path
#   is over r2; r4 only carries what a policy sends there.
set +e
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass+1)); }
bad() { echo "  FAIL  $*"; fail=$((fail+1)); }
check() { local n=$1; shift; if "$@" >/tmp/last 2>&1; then ok "$n"; else bad "$n"; sed 's/^/        /' /tmp/last | tail -12; fi; }
refute() { local n=$1; shift; if "$@" >/tmp/last 2>&1; then bad "$n"; sed 's/^/        /' /tmp/last | tail -12; else ok "$n"; fi; }
wait_for() { local s=$1 n=$2; shift 2; local e=$((SECONDS+s)); while [ $SECONDS -lt $e ]; do "$@" >/tmp/last 2>&1 && { ok "$n"; return 0; }; sleep 1; done; bad "$n (after $s s)"; sed 's/^/        /' /tmp/last | tail -12; return 1; }
section() { echo "== $* =="; }
N() { local n=$1; shift; ip netns exec "$n" "$@"; }

link() { ip -n $1 link add $2 type veth peer name $4 netns $3; ip -n $1 link set $2 up; ip -n $3 link set $4 up; }
for n in r1 r2 r3 r4 r5 a1 b1 u1 a3 b3 u3 a5 x; do
  ip netns add $n; ip -n $n link set lo up
  N $n sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
link r1 eth0 r2 eth0; link r1 eth4 r4 eth0; link r2 eth3 r3 eth0; link r4 eth3 r3 eth4; link r5 eth0 r1 eth5
link a1 e0 r1 eth1; link b1 e0 r1 eth2; link u1 e0 r1 eth3; link x e0 r1 eth9
link a3 e0 r3 eth1; link b3 e0 r3 eth2; link u3 e0 r3 eth3; link a5 e0 r5 eth1
host() { ip -n $1 addr add $2/24 dev e0; ip -n $1 route add default via $3; ip -n $1 addr add $4/64 dev e0; ip -n $1 -6 route add default via $5; }
for i in 1 3 5; do host a$i 10.$i.0.2 10.$i.0.1 fd0$i::2 fd0$i::1; [ $i = 5 ] || host b$i 10.$i.0.2 10.$i.0.1 fd0$i::2 fd0$i::1; done
for i in 1 3; do host u$i 10.9$i.0.2 10.9$i.0.1 2001:db8:a$i::2 2001:db8:a$i::1; done
host x 192.0.2.2 192.0.2.1 2001:db8:9::2 2001:db8:9::1
for n in r1 r2 r3 r4 r5; do N $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; done

mkdir -p /etc/go
common() { # NAME N
  cat <<X
hostname $1
router-id 10.255.0.$2
interface Loopback0
 ip address 10.255.0.$2 255.255.255.255
 ipv6 address 2001:db8:ffff::$2/128
 ip router isis
router isis
 net 49.0001.0000.0000.000$2.00
 is-type level-2-only
 hostname $1
 nsf ietf
segment-routing srv6
 encapsulation source-address 2001:db8:ffff::$2
 locators
  locator MAIN
   prefix fc00:0:$2::/48 block-len 32 node-len 16
router isis
 segment-routing srv6 locator MAIN
X
}
core() { # IF NET N METRIC
  cat <<X
interface $1
 ip address 10.0.$2.$3 255.255.255.0
 ipv6 address 2001:db8:$2::$3/64
 ip router isis
 isis network point-to-point
 isis hello-interval 1
 isis metric $4
 segment-routing srv6
X
}
pe() { # N PEERS VRFS
  local v f i
  for v in $3; do
    printf 'vrf definition %s\n rd 65000:%s%s\n route-target export 65000:%s\n route-target import 65000:%s\n' $v $1 ${#v} ${#v} ${#v}
    printf 'interface %s\n vrf forwarding %s\n ip address 10.%s.0.1 255.255.255.0\n ipv6 address fd0%s::1/64\n' $([ $v = red ] && echo eth1 || echo eth2) $v $1 $1
  done
  echo "router bgp 65000"
  echo " bgp graceful-restart"
  for i in $2; do echo " neighbor 2001:db8:ffff::$i remote-as 65000"; echo " neighbor 2001:db8:ffff::$i update-source Loopback0"; done
  for f in vpnv4 vpnv6; do echo " address-family $f"; for i in $2; do echo "  neighbor 2001:db8:ffff::$i activate"; echo "  neighbor 2001:db8:ffff::$i encapsulation-type srv6"; done; done
  for v in $3; do for f in ipv4 ipv6; do printf ' address-family %s vrf %s\n  redistribute connected\n  segment-routing srv6 locator MAIN\n' $f $v; done; done
}
gold() { # N PEERS: red's routes get colour 10
  cat <<X
bgp extcommunity-list standard RED seq 5 permit rt 65000:3
route-map GOLD permit 10
 match extcommunity RED
 set extcommunity color 10
route-map GOLD permit 20
router bgp 65000
X
  for f in vpnv4 vpnv6; do echo " address-family $f"; for i in $2; do echo "  neighbor 2001:db8:ffff::$i route-map GOLD in"; done; done
}
{ common r1 1; core eth0 12 1 10; core eth4 14 1 20; core eth5 15 1 10; pe 1 "3 5" "red blue"; gold 1 "3 5"
  cat <<X
interface eth3
 ip address 10.91.0.1 255.255.255.0
 ipv6 address 2001:db8:a1::1/64
 ip router isis
interface eth9
 ip address 192.0.2.1 255.255.255.0
 ipv6 address 2001:db8:9::1/64
route-map SILVER permit 10
 set extcommunity color 20
router bgp 65000
 address-family ipv6 unicast
  neighbor 2001:db8:ffff::3 activate
  neighbor 2001:db8:ffff::3 route-map SILVER in
segment-routing traffic-eng
 segment-list name OVER4
  index 10 srv6 sid fc00:0:4:1::
 segment-list name OVER2
  index 10 srv6 sid fc00:0:2:1::
 segment-list name OVER4-OUT
  no topology-check
  index 10 srv6 sid fc00:0:4:1::
  index 20 srv6 sid 2001:db8:d6::2
 segment-list name OVER4-SID
  no topology-check
  index 10 srv6 sid fc00:0:4:1::
  index 20 srv6 sid 2001:db8:d6::1
 policy RED
  color 10 end-point ipv6 2001:db8:ffff::3
  candidate-paths
   preference 200
    explicit segment-list OVER4
   preference 100
    dynamic
 policy PLAIN
  color 20 end-point ipv6 2001:db8:ffff::3
  candidate-paths
   preference 100
    explicit segment-list OVER4-OUT
 policy BOUND
  color 30 end-point ipv6 2001:db8:ffff::3
  binding-sid srv6 fc00:0:1:9::
  candidate-paths
   preference 100
    explicit segment-list OVER4-SID
X
} > /etc/go/r1.cfg
{ common r2 2; core eth0 12 2 10; core eth3 23 2 10; } > /etc/go/r2.cfg
{ common r4 4; core eth0 14 4 20; core eth3 34 4 20; } > /etc/go/r4.cfg
{ common r3 3; core eth0 23 3 10; core eth4 34 3 20; pe 3 "1 5" "red blue"
  cat <<X
interface Loopback1
 ip address 10.255.1.3 255.255.255.255
 ipv6 address 2001:db8:d6::ff/64
 ip router isis
interface eth3
 ip address 10.93.0.1 255.255.255.0
 ipv6 address 2001:db8:a3::1/64
router bgp 65000
 address-family ipv6 unicast
  neighbor 2001:db8:ffff::1 activate
  network 2001:db8:a3::/64
X
} > /etc/go/r3.cfg
{ common r5 5; core eth0 15 5 10; pe 5 "1 3" red; gold 5 "3"
  cat <<X
segment-routing traffic-eng
 segment-list name BOUND
  index 10 srv6 sid fc00:0:1:9::
 policy RED
  color 10 end-point ipv6 2001:db8:ffff::3
  candidate-paths
   preference 100
    explicit segment-list BOUND
X
} > /etc/go/r5.cfg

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
sid() { G $1 "show segment-routing srv6 sid" | awk -v b="$2" -v c="$3" '$2==b && (c=="" || index($0,c)) {print $1; exit}'; }
# wire HOST TARGET ROUTER IF: a ping's packets that pass ROUTER on IF, each on one line
wire() {
  N $3 timeout 4 tcpdump -lnvi $4 ip6 > /tmp/wire1 2>/dev/null & local t=$!; sleep 1.5
  N $1 ping -c2 -i0.2 -W1 $2 >/dev/null; wait $t
  awk '/^[0-9][0-9]:/ { if (l) print l; l = $0; next } { l = l $0 } END { print l }' /tmp/wire1 > /tmp/wire
}
# seg HOST TARGET ROUTER IF REGEX: a request looks like this there
seg() { wire "$1" "$2" "$3" "$4"; grep "echo request" /tmp/wire | grep -E -- "$5" && return; cut -c1-600 /tmp/wire | head -8; return 1; }
none() { wire "$1" "$2" "$3" "$4"; grep "echo request" /tmp/wire && return 1; return 0; }
srh() { echo "type=4[^)]*segleft=$1.*\\[0\\]$2"; } # the routing header: SIDs left, and the last one
pol() { G r1 "show segment-routing traffic-eng policy name $1" | tee /tmp/has; }
polhas() { pol $1 | grep -qE -- "$2" || { cat /tmp/has; return 1; }; }
active() { pol $1 | grep -qE "Preference $2 .*: active"; }

section "policies come up"
for r in r1 r2 r3 r4 r5; do start_go $r; done
wait_for 90 "r1: RED uses its explicit path" active RED 200
wait_for 60 "PLAIN" active PLAIN 100
wait_for 60 "BOUND" active BOUND 100
S3=$(sid r3 End.DT46 "vrf red"); echo "r3's SID of red: $S3"
# what an implementation with USD does, which the kernel lacks: SIDs that decapsulate. The
# first goes on with the SIDs, the second in the default table
ip -n r3 -6 route add 2001:db8:d6::1/128 encap seg6local action End.DT6 table 1000320 dev eth0
ip -n r3 -6 route add 2001:db8:d6::2/128 encap seg6local action End.DT6 table main dev eth0
G r1 "show segment-routing traffic-eng policy" "show segment-routing srv6 sid" "show segment-routing srv6 manager"
check "the show command has the SIDs" polhas RED "SIDs: fc00:0:4:1::"

section "a VPN by colour, hop by hop"
wait_for 60 "red, a1 to a3" png a1 10.3.0.2
wait_for 60 "IPv6" png a1 fd03::2
check "the VPN route says so" has r1 "show ip route vrf red 10.3.0.2" "policy RED"
wait_for 60 "blue, b1 to b3" png b1 10.3.0.2
check "r1 to r4: to r4's End, the service SID behind it" seg a1 10.3.0.2 r1 eth4 "> fc00:0:4:1::.*$(srh 1 $S3)"
check "r4 to r3: to the service SID" seg a1 10.3.0.2 r4 eth3 "> $S3.*$(srh 0 $S3)"
check "nothing over r2" none a1 10.3.0.2 r2 eth3
check "blue goes over r2" seg b1 10.3.0.2 r2 eth3 "> fc00:0:3:"
check "blue not over r4" none b1 10.3.0.2 r4 eth3
lost() { N a1 ping -q -c 300 -i 0.01 -W2 10.3.0.2 | tee /tmp/p | grep " 0% packet loss"; }
check "300 pings, none lost" lost
check "the counters" polhas RED "Packets: [1-9]"

section "unicast by colour"
wait_for 30 "u1 to u3" png u1 2001:db8:a3::2
check "over r4, with the decapsulating SID last" seg u1 2001:db8:a3::2 r4 eth3 "> 2001:db8:d6::2"
conf r1 "segment-routing traffic-eng" "policy PLAIN" shutdown >/dev/null
wait_for 20 "without the policy: the ordinary way, over r2" sh -c "ip -n r1 -6 route show 2001:db8:a3::/64 | grep -q 'dev eth0'"
conf r1 "segment-routing traffic-eng" "policy PLAIN" "no shutdown" >/dev/null
wait_for 20 "and back" png u1 2001:db8:a3::2

section "binding SID"
wait_for 60 "a5 to a3 through r1's binding SID" png a5 10.3.0.2
check "r5 to r1: to the binding SID, the service SID behind it" seg a5 10.3.0.2 r5 eth0 "> fc00:0:1:9::.*$(srh 1 $S3)"
check "r1 to r4: in the policy's own header" seg a5 10.3.0.2 r1 eth4 "> fc00:0:4:1::.*$(srh 1 2001:db8:d6::1).*> $S3"
check "r4 to r3" seg a5 10.3.0.2 r4 eth3 "> 2001:db8:d6::1.*> $S3"
seen() { local h=$1 s=$2; shift 2; N $h timeout 4 tcpdump -lni e0 -c1 "icmp and src $s" > /tmp/seen 2>/dev/null & local t=$!; sleep 1; "$@" >/dev/null 2>&1; wait $t; grep -q "$s" /tmp/seen; }
shoot() { local n=$1 d=$2; shift 2; ip -n $n addr replace 10.66.6.6/32 dev lo; ip -n $n route replace $d/32 "$@"; N $n ping -c2 -i0.3 -W1 -I 10.66.6.6 $d; ip -n $n route del $d/32; }
check "control: from the core, r2" seen a3 10.66.6.6 shoot r2 10.3.0.2 encap seg6 mode encap segs fc00:0:1:9::,$S3 via inet6 2001:db8:12::1 dev eth0
refute "x at r1: the binding SID" seen a3 10.66.6.6 shoot x 10.3.0.2 encap seg6 mode encap segs fc00:0:1:9::,$S3 via 192.0.2.1 dev e0
refute "x at r1: r4's End" seen a3 10.66.6.6 shoot x 10.3.0.2 encap seg6 mode encap segs fc00:0:4:1::,$S3 via 192.0.2.1 dev e0

section "MTU"
M=$(ip -n r1 -j link show srv6pol | jq '.[0].mtu'); echo "MTU of the policies: $M"
check "less than the links by the longest header" [ "$M" = $((1500-40-8-32)) ]
check "IPv4: as large as that" N a1 ping -c2 -W1 -M do -s $((M-28)) 10.3.0.2
check "one more: the sender is told" sh -c "ip netns exec a1 ping -c3 -i0.3 -W1 -M do -s $((M-27)) 10.3.0.2 | tee /dev/stderr | grep -qi 'mtu.*$M'"
N a1 ping -6 -c3 -i0.5 -W1 -s 1440 fd03::2 >/dev/null
check "IPv6 larger than that arrives, once the sender knows" N a1 ping -6 -c2 -W1 -s 1440 fd03::2

section "weights"
conf r1 "segment-routing traffic-eng" "policy RED" "candidate-paths" "preference 200" "explicit segment-list OVER4 weight 3" "explicit segment-list OVER2 weight 1" >/dev/null
share() {
  N r4 timeout 7 tcpdump -lni eth3 'ip6 and not icmp6' > /tmp/s4 2>/dev/null & local a=$!; N r2 timeout 7 tcpdump -lni eth3 'ip6 and not icmp6' > /tmp/s2 2>/dev/null & local b=$!
  sleep 1.5; N a1 bash -c 'for i in $(seq 1200); do echo x > /dev/udp/10.3.0.2/7777; done' 2>/dev/null; wait $a $b
  local n4=$(grep -c '\.7777' /tmp/s4) n2=$(grep -c '\.7777' /tmp/s2); echo "over r4 $n4, over r2 $n2"
  [ $((n4+n2)) -ge 1150 ] && [ $((n4*10)) -gt $((n2*24)) ] && [ $((n4*10)) -lt $((n2*37)) ]
}
wait_for 20 "both lists are used" polhas RED "OVER2, weight 1"
check "1200 flows, 3 to 1" share; cat /tmp/last
conf r1 "segment-routing traffic-eng" "policy RED" "candidate-paths" "preference 200" "no explicit segment-list OVER2" >/dev/null

section "failover"
N a1 ping -i0.02 -W1 -c 700 10.3.0.2 > /tmp/fo 2>&1 & p=$!
sleep 2; ip -n r1 -ts -6 monitor route > /tmp/mon & m=$!; N r1 timeout 12 tcpdump -tttt -lni eth0 "ip6 dst fc00:0:3:1::" > /tmp/sw 2>/dev/null & sleep 1
conf r4 "interface eth0" shutdown "interface eth3" shutdown >/dev/null # both, or r3 still leads to it
wait_for 20 "r4 is gone: the next candidate, dynamic" active RED 100
check "over r2, to r3's End" seg a1 10.3.0.2 r2 eth3 "> fc00:0:3:1::.*$(srh 1 $S3)"
wait $p; kill $m; tail -3 /tmp/fo
# what the policy adds to the IGP: from the end of r1's route to r4 to the first packet on the next path
gone=$(grep 'Deleted.*fc00:0:4::/48' /tmp/mon | grep -oE '[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]+' | tail -1); grep -E 'fc00:0:4::/48' /tmp/mon
now=$(grep -oE '[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]+' /tmp/sw | head -1)
ms() { echo "$1" | awk -F'[:.]' '{print (($1*60+$2)*60+$3)*1000+substr($4,1,3)}'; }
late=$(($(ms $now)-$(ms $gone))); echo "route gone $gone, first packet on the next path $now: $late ms"
check "the policy follows the IGP within 200 ms" [ $late -lt 200 ]
check "all in all less than 5 seconds were lost" sh -c "[ \$(awk '/packets transmitted/{print \$1-\$4}' /tmp/fo) -lt 250 ]"
check "PLAIN says why it is down" polhas PLAIN "fc00:0:4:1::, is not reachable"
refute "the binding SID of a policy that is down is gone" has r1 "show segment-routing srv6 sid" "fc00:0:1:9::"
conf r4 "interface eth0" "no shutdown" "interface eth3" "no shutdown" >/dev/null
wait_for 60 "r4 returns: the explicit path" active RED 200
wait_for 30 "over r4 again" seg a1 10.3.0.2 r4 eth3 "> $S3"
wait_for 30 "and the binding SID" png a5 10.3.0.2
conf r1 "segment-routing traffic-eng" "no policy RED" >/dev/null
wait_for 20 "without a policy the colour means nothing" seg a1 10.3.0.2 r2 eth3 "> $S3"
conf r1 "segment-routing traffic-eng" "policy RED" "color 10 end-point ipv6 2001:db8:ffff::3" "candidate-paths" "preference 200" "explicit segment-list OVER4" "preference 100" dynamic >/dev/null
wait_for 20 "it is back" seg a1 10.3.0.2 r4 eth3 "> $S3"

restart() { # NAME HOW...: pings of all kinds while r1 restarts
  local name=$1; shift
  G r1 "write memory" >/dev/null
  N a1 ping -i0.05 -c 700 10.3.0.2 > /tmp/ra 2>&1 & local a=$!
  N u1 ping -i0.05 -c 700 2001:db8:a3::2 > /tmp/ru 2>&1 & local u=$!
  N a5 ping -i0.05 -c 700 10.3.0.2 > /tmp/r5 2>&1 & local b=$!
  sleep 2; "$@"
  sleep 5; check "$name: still over r4" seg a1 10.3.0.2 r4 eth3 "> $S3"
  wait $a $u $b
  for f in ra:VPN ru:unicast r5:"binding SID"; do
    tail -2 /tmp/${f%%:*} | head -1
    check "$name: ${f#*:}, nothing lost" grep -q " 0% packet loss" /tmp/${f%%:*}
  done
  wait_for 60 "$name: RED is active afterwards" active RED 200
  check "$name: its number did not change" [ "$(ip -n r1 route show vrf red 10.3.0.0/24 | grep -oE 'id [0-9]+')" = "$ID" ]
}
ID=$(ip -n r1 route show vrf red 10.3.0.0/24 | grep -oE 'id [0-9]+'); ip -n r1 route show vrf red 10.3.0.0/24
planned() { kill $(cat /tmp/r1.pid); wait $(cat /tmp/r1.pid) 2>/dev/null; sleep 1; start_go r1; }
crash() { kill -9 $(cat /tmp/r1.pid); sleep 1; start_go r1; }
live() { G r1 "reload live"; }
section "graceful restart" ; restart "graceful restart" planned
section "reload live" ; restart "reload live" live
section "a crash"; crash; sleep 3
wait_for 60 "a1 to a3" png a1 10.3.0.2
wait_for 60 "RED" active RED 200

section "stop"
conf r1 "router bgp 65000" "no bgp graceful-restart" >/dev/null; conf r1 "router isis" "no nsf ietf" >/dev/null
conf r1 "no segment-routing traffic-eng" >/dev/null
wait_for 20 "no policy: no binding SID" sh -c "! ip -n r1 -6 route show table 1000320 | grep fc00:0:1:9::"
wait_for 90 "and no device" sh -c "! ip -n r1 link show srv6pol 2>/dev/null"
check "red goes on" png a1 10.3.0.2
for r in r1 r2 r3 r4 r5; do kill $(cat /tmp/$r.pid); wait $(cat /tmp/$r.pid) 2>/dev/null; done
check "nothing is left on r1" sh -c '! { ip -n r1 link show srv6pol; ip -n r1 link show srv6; ip netns exec r1 nft list tables | grep srv6; } 2>/dev/null | grep .'
grep -hE 'level=(WARN|ERROR)| WARN | ERROR |panic' /tmp/r?.log | sed 's/time=[^ ]* //' | sort | uniq -c | sort -rn | cut -c1-260 | head -30
refute "no panic" grep -l panic /tmp/r1.log /tmp/r2.log /tmp/r3.log /tmp/r4.log /tmp/r5.log
echo "passed=$pass failed=$fail"
