#!/bin/bash
# SRv6 in OSPFv3 (RFC 9513) with real packets: a VPN over SIDs that OSPFv3 announces, through
# an FRR router that knows neither SRv6 nor the new LSAs, and through a border router between
# two areas. Runs inside the VM: bash lab/srv6/vm.sh ospf6.sh
#
#   a1,x -- r1 --(area 1)-- f (FRR) --(area 1)-- r2 --(area 0, a LAN)-- r3 -- a3
#                                                 |-- y
#
#   a*: VRF red; x and y are outsiders.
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
for n in r1 r2 r3 f a1 a3 x y; do
  ip netns add $n; ip -n $n link set lo up
  N $n sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
link r1 eth0 f eth0; link f eth1 r2 eth1; link r2 eth0 r3 eth0
link a1 e0 r1 eth1; link a3 e0 r3 eth1; link x e0 r1 eth9; link y e0 r2 eth9
host() { ip -n $1 addr add $2/24 dev e0; ip -n $1 route add default via $3; ip -n $1 addr add $4/64 dev e0; ip -n $1 -6 route add default via $5; }
for i in 1 3; do host a$i 10.$i.0.2 10.$i.0.1 fd0$i::2 fd0$i::1; done
host x 192.0.2.2 192.0.2.1 2001:db8:9::2 2001:db8:9::1; host y 198.51.100.2 198.51.100.1 2001:db8:8::2 2001:db8:8::1
for n in r1 r2 r3 f; do N $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; done

mkdir -p /etc/go
common() { # NAME N AREA
  cat <<X
hostname $1
router-id 10.255.0.$2
interface Loopback0
 ipv6 address 2001:db8:ffff::$2/128
 ipv6 ospf 1 area $3
ipv6 router ospf 1
 graceful-restart
segment-routing srv6
 encapsulation source-address 2001:db8:ffff::$2
 locators
  locator MAIN
   prefix fc00:0:$2::/48 block-len 32 node-len 16
ipv6 router ospf 1
 segment-routing srv6 locator MAIN
X
}
core() { # IF NET N AREA [NETWORK]
  cat <<X
interface $1
 ipv6 address 2001:db8:$2::$3/64
 ipv6 ospf 1 area $4
 ipv6 ospf hello-interval 1
 ipv6 ospf dead-interval 4
${5:+ ipv6 ospf network $5}
 segment-routing srv6
X
}
pe() { # N PEER
  cat <<X
vrf definition red
 rd 65000:$1
 route-target export 65000:1
 route-target import 65000:1
interface eth1
 vrf forwarding red
 ip address 10.$1.0.1 255.255.255.0
 ipv6 address fd0$1::1/64
router bgp 65000
 bgp graceful-restart
 neighbor 2001:db8:ffff::$2 remote-as 65000
 neighbor 2001:db8:ffff::$2 update-source Loopback0
 address-family vpnv4
  neighbor 2001:db8:ffff::$2 activate
  neighbor 2001:db8:ffff::$2 encapsulation-type srv6
 address-family vpnv6
  neighbor 2001:db8:ffff::$2 activate
  neighbor 2001:db8:ffff::$2 encapsulation-type srv6
 address-family ipv4 vrf red
  redistribute connected
  segment-routing srv6 locator MAIN
 address-family ipv6 vrf red
  redistribute connected
  segment-routing srv6 locator MAIN
X
}
{ common r1 1 1; core eth0 1 1 1 point-to-point; pe 1 3; printf 'interface eth9\n ip address 192.0.2.1 255.255.255.0\n ipv6 address 2001:db8:9::1/64\n'; } > /etc/go/r1.cfg
{ common r2 2 0; core eth1 2 2 1 point-to-point; core eth0 3 2 0; printf 'interface eth9\n ip address 198.51.100.1 255.255.255.0\n ipv6 address 2001:db8:8::1/64\n'; } > /etc/go/r2.cfg
{ common r3 3 0; core eth0 3 3 0; pe 3 1; } > /etc/go/r3.cfg

addgroup -S frr 2>/dev/null; addgroup -S frrvty 2>/dev/null; adduser -S -D -H -G frr frr 2>/dev/null; addgroup frr frrvty 2>/dev/null
mkdir -p /etc/frr/f /var/run/frr/f /var/lib/frr
cat > /etc/frr/f/frr.conf <<'X'
hostname f
interface lo
 ipv6 address 2001:db8:ffff::9/128
 ipv6 ospf6 area 0.0.0.1
interface eth0
 ipv6 address 2001:db8:1::9/64
 ipv6 ospf6 area 0.0.0.1
 ipv6 ospf6 network point-to-point
 ipv6 ospf6 hello-interval 1
 ipv6 ospf6 dead-interval 4
interface eth1
 ipv6 address 2001:db8:2::9/64
 ipv6 ospf6 area 0.0.0.1
 ipv6 ospf6 network point-to-point
 ipv6 ospf6 hello-interval 1
 ipv6 ospf6 dead-interval 4
router ospf6
 ospf6 router-id 10.255.0.9
X
touch /etc/frr/f/vtysh.conf; chown -R frr:frr /etc/frr /var/run/frr /var/lib/frr
start_frr() {
  for d in mgmtd zebra ospf6d; do N f unshare -u sh -c 'hostname f; exec "$@"' - /usr/lib/frr/$d -d -N f --log file:/tmp/frr-$d.log </dev/null >/dev/null 2>&1 || echo "FAILED to start $d"; done
  sleep 2; vtysh -N f -f /etc/frr/f/frr.conf > /tmp/vtysh.log 2>&1 || cat /tmp/vtysh.log
}
F() { vtysh -N f -c "$1"; }

start_go() {
  mkdir -p /etc/go/$1 /tmp/run/$1; [ -f /etc/go/$1/router.cfg ] || cp /etc/go/$1.cfg /etc/go/$1/router.cfg
  ip netns exec $1 unshare -m -u sh -c "hostname $1; mount --make-rprivate / 2>/dev/null; mkdir -p /run/bgprouter; mount --bind /tmp/run/$1 /run/bgprouter; exec /lab/bgprouter -config /etc/go/$1/router.cfg" >>/tmp/$1.log 2>&1 </dev/null &
  echo $! > /tmp/$1.pid
}
G() { local r=$1; shift; local a=(); for c in "$@"; do a+=(-c "$c"); done; nsenter -t $(cat /tmp/$r.pid) -m -n /lab/bgprouter cli "${a[@]}"; }
has() { local r=$1 c=$2; shift 2; G $r "$c" | tee /tmp/has | grep -qE -- "$*" || { cat /tmp/has; return 1; }; }
hasnot() { local r=$1 c=$2; shift 2; G $r "$c" >/tmp/has; [ -s /tmp/has ] && ! grep -E -- "$*" /tmp/has; }
conf() { local r=$1; shift; G $r "configure terminal" "$@" "end"; }
route() { ip -n $1 -6 route show $2 | tee /tmp/has | grep -q "dev $3"; }
none() { ! ip -n $1 -6 route show $2 | grep .; }
png() { N $1 ping -c2 -i0.2 -W1 $2; }
sid() { G $1 "show segment-routing srv6 sid" | awk -v b="$2" -v c="$3" '$2==b && (c=="" || index($0,c)) {print $1; exit}'; }

section "OSPFv3 announces the locators"
start_frr
for r in r1 r2 r3; do start_go $r; done
wait_for 60 "r1: r3's locator, over FRR and the border router" route r1 fc00:0:3::/48 eth0
wait_for 60 "r3: r1's" route r3 fc00:0:1::/48 eth0
wait_for 30 "f, FRR without SRv6, forwards to both as to any prefix" sh -c "ip -n f -6 route show fc00:0:1::/48 | grep -q eth0 && ip -n f -6 route show fc00:0:3::/48 | grep -q eth1"
wait_for 30 "FRR passes the locator LSAs on: r2 has r1's, with its End SID" has r2 "show ospfv3 segment-routing srv6 locators" "^ +fc00:0:1:1:: End$"
wait_for 30 "r3 knows r1's locator from r2, as one of another area" has r3 "show ospfv3 segment-routing srv6 locators" "Locator fc00:0:1::/48, inter-area"
wait_for 30 "End.X SIDs of the neighbors: r1 to FRR" has r2 "show ospfv3 segment-routing srv6 locators" "Adjacency 10.255.0.9: fc00:0:1:[0-9a-f]+:: End.X"
wait_for 30 "r2 to r3, on a LAN" has r3 "show ospfv3 segment-routing srv6 locators" "Adjacency 10.255.0.3: fc00:0:2:[0-9a-f]+:: End.X"
G r2 "show ospfv3 segment-routing srv6 locators" "show segment-routing srv6 manager" "show segment-routing srv6 sid"
check "the database in detail" has r2 "show ospfv3 database detail" "SRv6 Locator: fc00:0:1::/48, Route Type: intra-area"
check "FRR has no quarrel with our LSAs" sh -c "! grep -iE 'malform|invalid|too (short|long)' /tmp/frr-ospf6d.log"

section "traffic"
wait_for 60 "a1 to a3" png a1 10.3.0.2
wait_for 30 "IPv6" png a1 fd03::2
wait_for 30 "a3 to a1" png a3 10.1.0.2
lost() { N a1 ping -q -c 300 -i 0.01 -W2 10.3.0.2 | tee /tmp/p | grep " 0% packet loss"; }
check "300 pings, none lost" lost
inside() { N f timeout 4 tcpdump -lnvi eth0 'ip6 proto 4' > /tmp/in 2>/dev/null & local t=$!; sleep 1; N a1 ping -c3 -i0.2 -W1 10.3.0.2 >/dev/null; wait $t; grep -q "10.3.0.2" /tmp/in; }
check "in IPv6 packets, as FRR sees them" inside

section "the SIDs do their work"
S1=$(sid r1 End.DT46 "vrf red"); S3=$(sid r3 End.DT46 "vrf red"); X2=$(sid r2 End.X "eth0"); E2=$(sid r2 End)
echo "red: r1 $S1, r3 $S3; r2: End $E2, End.X to r3 $X2"
seen() { local h=$1 s=$2; shift 2; N $h timeout 4 tcpdump -lni e0 -c1 "icmp and src $s" > /tmp/seen 2>/dev/null & local t=$!; sleep 1; "$@" >/dev/null 2>&1; wait $t; grep -q "$s" /tmp/seen; }
shoot() { local n=$1 d=$2; shift 2; ip -n $n addr replace 10.66.6.6/32 dev lo; ip -n $n route replace $d/32 "$@"; N $n ping -c2 -i0.3 -W1 -I 10.66.6.6 $d; ip -n $n route del $d/32; }
check "control: from f, inside the domain, to r3's red SID" seen a3 10.66.6.6 shoot f 10.3.0.2 encap seg6 mode encap segs $S3 via inet6 2001:db8:2::2 dev eth1
check "by r2's End SID" seen a3 10.66.6.6 shoot f 10.3.0.2 encap seg6 mode encap segs $E2,$S3 via inet6 2001:db8:2::2 dev eth1
check "by the End.X SID of r2's adjacency with r3" seen a3 10.66.6.6 shoot f 10.3.0.2 encap seg6 mode encap segs $X2,$S3 via inet6 2001:db8:2::2 dev eth1

section "the border"
for t in "r1 $S1 a1 10.1.0.2" "r3 $S3 a3 10.3.0.2"; do set -- $t
  refute "x at r1: $1's red SID" seen $3 10.66.6.6 shoot x $4 encap seg6 mode encap segs $2 via 192.0.2.1 dev e0
  refute "y at r2: $1's" seen $3 10.66.6.6 shoot y $4 encap seg6 mode encap segs $2 via 198.51.100.1 dev e0
done
check "the border has the locators OSPFv3 learned" sh -c "ip netns exec r1 nft get element inet bgprouter_srv6 sids '{ fc00:0:3:: }' && ip netns exec r3 nft get element inet bgprouter_srv6 sids '{ fc00:0:1:: }'"

section "failures and changes"
stop_go() { kill -$2 $(cat /tmp/$1.pid); wait $(cat /tmp/$1.pid) 2>/dev/null; }
N a1 ping -q -i 0.05 -W1 10.3.0.2 > /tmp/long 2>&1 & long=$!
OX=$X2
stop_go r2 9; sleep 1
start_go r2
wait_for 60 "r2 crashes and returns" has r2 "show ospfv3 segment-routing srv6 locators" "Adjacency 10.255.0.3"
wait_for 60 "with the same End.X SID" sh -c "[ \"\$(nsenter -t \$(cat /tmp/r2.pid) -m -n /lab/bgprouter cli -c 'show segment-routing srv6 sid' | awk '\$2==\"End.X\" && /eth0/ {print \$1; exit}')\" = '$OX' ]"
wait_for 60 "a1 to a3 still" png a1 10.3.0.2
G r1 "write memory" >/dev/null
stop_go r1 TERM; start_go r1
wait_for 60 "r1 restarts as planned: a1 to a3" png a1 10.3.0.2
wait_for 60 "r2 has its locator" route r2 fc00:0:1::/48 eth1
kill -INT $long; wait $long; grep "packet loss" /tmp/long
ip -n f link set eth1 down
wait_for 30 "the link between FRR and r2 fails: r1 has no route to r3's locator" none r1 fc00:0:3::/48
ip -n f link set eth1 up; ip -n f addr replace 2001:db8:2::9/64 dev eth1
wait_for 90 "and it returns" png a1 10.3.0.2
conf r3 "segment-routing srv6" "locators" "locator MAIN" "prefix fc00:0:33::/48 block-len 32 node-len 16" >/dev/null
wait_for 60 "r3 gets another locator" route r1 fc00:0:33::/48 eth0
wait_for 30 "the old one is gone" none r1 fc00:0:3::/48
wait_for 60 "a1 to a3 with new SIDs" png a1 10.3.0.2
conf r3 "ipv6 router ospf 1" "no segment-routing srv6 locator MAIN" >/dev/null
wait_for 60 "OSPFv3 at r3 announces it no more" none r1 fc00:0:33::/48
wait_for 20 "nor any End.X SID" sh -c "! nsenter -t $(cat /tmp/r3.pid) -m -n /lab/bgprouter cli -c 'show segment-routing srv6 sid' | grep End.X"
conf r3 "ipv6 router ospf 1" "segment-routing srv6 locator MAIN" >/dev/null
wait_for 60 "and again" png a1 10.3.0.2
conf r2 "ipv6 router ospf 1" "segment-routing srv6 locator NOPE" >/dev/null
wait_for 10 "a locator that does not exist is reported" has r2 "show segment-routing srv6 manager" "ospf6: locator NOPE is not defined"

section "stop"
for r in r1 r2 r3; do conf $r "no segment-routing srv6" >/dev/null; done
wait_for 30 "without SRv6 no route to a locator is left, and OSPFv3 goes on" sh -c '! for r in r1 r2 r3 f; do ip -n $r -6 route show; done | grep fc00 && ip -n r1 -6 route show 2001:db8:ffff::3 | grep eth0'
check "nor anything else" sh -c '! for r in r1 r2 r3; do ip -n $r link show srv6 2>/dev/null; ip netns exec $r nft list tables | grep srv6; done | grep .'
for r in r1 r2 r3; do stop_go $r TERM; done
grep -hE 'level=(WARN|ERROR)| WARN | ERROR |panic' /tmp/r?.log | sed 's/time=[^ ]* //' | sort | uniq -c | sort -rn | cut -c1-260 | head -30
refute "no panic" grep -l panic /tmp/r1.log /tmp/r2.log /tmp/r3.log
echo "passed=$pass failed=$fail"
