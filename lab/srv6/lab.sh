#!/bin/bash
# SRv6 with real packets: L3VPN over SRv6 (RFC 9252) and IS-IS (RFC 9352) between two
# bgprouters and FRR, and attempts to get into a VRF from where nobody should. Runs inside
# the VM of vm.sh; every router is a network namespace.
#
#   a1,b1,x -- r1 (bgprouter) -- p (bgprouter, no SIDs) -- r2 (FRR) -- a2,b2
#                                |  |
#                               y   r3 (bgprouter, micro-SIDs) -- a3
#
#   a*: VRF red, b*: VRF blue with the same addresses as red; x and y are outsiders on
#   interfaces that are not part of the SR domain.
set +e
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass+1)); }
bad() { echo "  FAIL  $*"; fail=$((fail+1)); }
check() { local n=$1; shift; if "$@" >/tmp/last 2>&1; then ok "$n"; else bad "$n"; sed 's/^/        /' /tmp/last | tail -12; fi; }
refute() { local n=$1; shift; if "$@" >/tmp/last 2>&1; then bad "$n"; sed 's/^/        /' /tmp/last | tail -12; else ok "$n"; fi; }
wait_for() { local s=$1 n=$2; shift 2; local e=$((SECONDS+s)); while [ $SECONDS -lt $e ]; do "$@" >/tmp/last 2>&1 && { ok "$n"; return 0; }; sleep 1; done; bad "$n (after $s s)"; sed 's/^/        /' /tmp/last | tail -12; return 1; }
section() { echo "== $* =="; }
N() { local n=$1; shift; ip netns exec "$n" "$@"; }
sh_in() { local n=$1; shift; ip netns exec "$n" bash -c "$*"; }

# ---- namespaces and links
link() { ip -n $1 link add $2 type veth peer name $4 netns $3; ip -n $1 link set $2 up; ip -n $3 link set $4 up; }
for n in r1 p r2 r3 a1 b1 a2 b2 a3 x y; do
  ip netns add $n; ip -n $n link set lo up
  N $n sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
link r1 eth0 p eth1; link r2 eth0 p eth2; link r3 eth0 p eth3
ip -n r3 link set eth0 mtu 1400; ip -n p link set eth3 mtu 1400 # only r3 and p know
link a1 e0 r1 eth1; link b1 e0 r1 eth2; link x e0 r1 eth9
link a2 e0 r2 eth1; link b2 e0 r2 eth2; link a3 e0 r3 eth1; link y e0 p eth9
host() { ip -n $1 addr add $2/24 dev e0; ip -n $1 route add default via $3; ip -n $1 addr add $4/64 dev e0; ip -n $1 -6 route add default via $5; }
host a1 10.1.0.2 10.1.0.1 fd01::2 fd01::1; host b1 10.1.0.2 10.1.0.1 fd01::2 fd01::1
host a2 10.2.0.2 10.2.0.1 fd02::2 fd02::1; host b2 10.2.0.2 10.2.0.1 fd02::2 fd02::1
host a3 10.3.0.2 10.3.0.1 fd03::2 fd03::1
host x 192.0.2.2 192.0.2.1 2001:db8:9::2 2001:db8:9::1; host y 198.51.100.2 198.51.100.1 2001:db8:8::2 2001:db8:8::1
for h in a1 b1 a2 b2 a3; do sh_in $h "while :; do echo $h | nc -l -p 7 >/dev/null 2>&1; done" & done
who() { N $1 nc -w 2 $2 7 </dev/null 2>/dev/null; }
is() { [ "$(who $1 $2)" = $3 ]; }

# the images switch forwarding on (vm/mkimage.sh, docker-compose.yml); so does this lab
for n in r1 p r3; do N $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; done

# ---- bgprouter
mkdir -p /etc/go
common() { cat <<X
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
X
}
core() { cat <<X
interface $1
 ip address $2 255.255.255.0
 ipv6 address $3
 ip router isis
 isis network point-to-point
 isis hello-interval 1
 segment-routing srv6
X
}
vrf() { cat <<X
vrf definition $1
 rd 65000:$2
 route-target export 65000:$3
 route-target import 65000:$3
X
}
port() { cat <<X
interface $1
 vrf forwarding $2
 ip address $3 255.255.255.0
 ipv6 address $4
X
}
pe() { # NUMBER LOCATOR-NAME PEERS VRFS
  echo "router bgp 65000"; echo " bgp router-id 10.255.0.$1"
  for i in $3; do echo " neighbor 2001:db8:ffff::$i remote-as 65000"; echo " neighbor 2001:db8:ffff::$i update-source Loopback0"; done
  for f in vpnv4 vpnv6; do echo " address-family $f"; for i in $3; do echo "  neighbor 2001:db8:ffff::$i activate"; echo "  neighbor 2001:db8:ffff::$i encapsulation-type srv6"; done; done
  for v in $4; do for f in ipv4 ipv6; do
    echo " address-family $f vrf $v"; echo "  redistribute connected"; echo "  redistribute static"; echo "  maximum-paths ibgp 4"; echo "  segment-routing srv6 locator $2"; echo "  segment-routing srv6 alloc mode per-vrf"
  done; done
  echo "router isis"; echo " segment-routing srv6 locator $2"
}
{ common r1 1; core eth0 10.0.1.1 2001:db8:1::1/64; vrf red 11 100; vrf blue 12 200; port eth1 red 10.1.0.1 fd01::1/64; port eth2 blue 10.1.0.1 fd01::1/64
  printf 'interface eth9\n ip address 192.0.2.1 255.255.255.0\n ipv6 address 2001:db8:9::1/64\n'
  printf 'segment-routing srv6\n encapsulation source-address 2001:db8:ffff::1\n locators\n  locator MAIN\n   prefix fc00:0:1::/48 block-len 32 node-len 16 func-bits 16\n'
  pe 1 MAIN "2 3" "red blue"; } > /etc/go/r1.cfg
{ common p 9; core eth1 10.0.1.9 2001:db8:1::9/64; core eth2 10.0.2.9 2001:db8:2::9/64; core eth3 10.0.3.9 2001:db8:3::9/64
  printf 'interface eth9\n ip address 198.51.100.1 255.255.255.0\n ipv6 address 2001:db8:8::1/64\nsegment-routing srv6\n'; } > /etc/go/p.cfg
{ common r3 3; core eth0 10.0.3.3 2001:db8:3::3/64; vrf red 13 100; port eth1 red 10.3.0.1 fd03::1/64
  printf 'ip route vrf red 10.50.0.0 255.255.255.0 10.3.0.2\nipv6 route vrf red fd50::/64 fd03::2\n'
  printf 'segment-routing srv6\n encapsulation source-address 2001:db8:ffff::3\n locators\n  locator MICRO\n   format usid-f3216\n   prefix fcbb:bb00:3::/48\n'
  pe 3 MICRO "1 2" red; } > /etc/go/r3.cfg

# every daemon has a /run of its own: they share the VM's files otherwise
start_go() {
  mkdir -p /etc/go/$1 /tmp/run/$1; [ -f /etc/go/$1/router.cfg ] || cp /etc/go/$1.cfg /etc/go/$1/router.cfg
  ip netns exec $1 unshare -m -u sh -c "hostname $1; mount --make-rprivate / 2>/dev/null; mkdir -p /run/bgprouter; mount --bind /tmp/run/$1 /run/bgprouter; exec /lab/bgprouter -config /etc/go/$1/router.cfg" >>/tmp/$1.log 2>&1 </dev/null &
  echo $! > /tmp/$1.pid
}
G() { local r=$1; shift; local a=(); for c in "$@"; do a+=(-c "$c"); done; nsenter -t $(cat /tmp/$r.pid) -m -n /lab/bgprouter cli "${a[@]}"; }
has() { local r=$1 c=$2; shift 2; G $r "$c" | tee /tmp/has | grep -qE -- "$*" || { cat /tmp/has; return 1; }; }
conf() { local r=$1; shift; G $r "configure terminal" "$@" "end"; }

# ---- FRR
addgroup -S frr 2>/dev/null; addgroup -S frrvty 2>/dev/null; adduser -S -D -H -G frr frr 2>/dev/null; addgroup frr frrvty 2>/dev/null
for v in "red 1001 eth1" "blue 1002 eth2"; do set -- $v; ip -n r2 link add $1 type vrf table $2; ip -n r2 link set $1 up; ip -n r2 link set $3 master $1; done
N r2 sysctl -qw net.vrf.strict_mode=1 net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.eth0.seg6_enabled=1
ip -n r2 link add sr0 type dummy; ip -n r2 link set sr0 up
mkdir -p /etc/frr/r2 /var/run/frr/r2 /var/lib/frr
cat > /etc/frr/r2/frr.conf <<'X'
hostname r2
interface lo
 ip address 10.255.0.2/32
 ipv6 address 2001:db8:ffff::2/128
 ip router isis 1
 ipv6 router isis 1
 isis passive
interface eth0
 ip address 10.0.2.2/24
 ipv6 address 2001:db8:2::2/64
 ip router isis 1
 ipv6 router isis 1
 isis network point-to-point
 isis hello-interval 1
interface eth1 vrf red
 ip address 10.2.0.1/24
 ipv6 address fd02::1/64
interface eth2 vrf blue
 ip address 10.2.0.1/24
 ipv6 address fd02::1/64
vrf red
 ip route 10.50.0.0/24 10.2.0.2
 ipv6 route fd50::/64 fd02::2
exit-vrf
segment-routing
 srv6
  encapsulation
   source-address 2001:db8:ffff::2
  exit
  locators
   locator MAIN
    prefix fc00:0:2::/48 block-len 32 node-len 16 func-bits 16
   exit
  exit
 exit
exit
router isis 1
 net 49.0001.0000.0000.0002.00
 is-type level-2-only
 segment-routing srv6
  locator MAIN
router bgp 65000
 bgp router-id 10.255.0.2
 no bgp default ipv4-unicast
 neighbor 2001:db8:ffff::1 remote-as 65000
 neighbor 2001:db8:ffff::1 update-source lo
 neighbor 2001:db8:ffff::1 capability extended-nexthop
 neighbor 2001:db8:ffff::3 remote-as 65000
 neighbor 2001:db8:ffff::3 update-source lo
 neighbor 2001:db8:ffff::3 capability extended-nexthop
 segment-routing srv6
  locator MAIN
 address-family ipv4 vpn
  neighbor 2001:db8:ffff::1 activate
  neighbor 2001:db8:ffff::3 activate
 address-family ipv6 vpn
  neighbor 2001:db8:ffff::1 activate
  neighbor 2001:db8:ffff::3 activate
X
i=1; for v in red blue; do
cat >> /etc/frr/r2/frr.conf <<X
router bgp 65000 vrf $v
 bgp router-id 10.255.0.2
 sid vpn per-vrf export auto
 address-family ipv4 unicast
  redistribute connected
  redistribute static
  rd vpn export 65000:2$i
  rt vpn both 65000:${i}00
  export vpn
  import vpn
 address-family ipv6 unicast
  redistribute connected
  redistribute static
  rd vpn export 65000:2$i
  rt vpn both 65000:${i}00
  export vpn
  import vpn
X
i=2; done
touch /etc/frr/r2/vtysh.conf; chown -R frr:frr /etc/frr /var/run/frr /var/lib/frr
start_frr() {
  for d in mgmtd zebra staticd isisd bgpd; do N r2 unshare -u sh -c 'hostname r2; exec "$@"' - /usr/lib/frr/$d -d -N r2 --log file:/tmp/frr-$d.log </dev/null >/dev/null 2>&1 || echo "FAILED to start $d"; done
  sleep 2; vtysh -N r2 -f /etc/frr/r2/frr.conf > /tmp/vtysh.log 2>&1 || cat /tmp/vtysh.log
}
F() { vtysh -N r2 -c "$1"; }
fhas() { F "$1" | tee /tmp/has | grep -qE -- "$2" || { cat /tmp/has; return 1; }; }

section "start"
start_frr; for r in r1 p r3; do start_go $r; done
for r in r1 p r3; do wait_for 30 "$r started" G $r "show version" || tail -5 /tmp/$r.log; done

section "IS-IS SRv6 (RFC 9352) with FRR"
wait_for 60 "r1: route to FRR's locator" has r1 "show ipv6 route" "^i.*fc00:0:2::/48"
wait_for 60 "r1: route to r3's micro-SID locator" has r1 "show ipv6 route" "^i.*fcbb:bb00:3::/48"
wait_for 30 "FRR: route to r1's locator" fhas "show ipv6 route isis" "fc00:0:1::/48"
wait_for 30 "r1 reads FRR's locator, End and End.X SIDs" sh -c 'nsenter -t $(cat /tmp/r1.pid) -m -n /lab/bgprouter cli -c "show isis segment-routing srv6 locators" | tee /tmp/has; grep -A3 "^  r2" /tmp/has | grep -q "fc00:0:2" && grep -q "Adjacency.*fc00:0:2:" /tmp/has'
wait_for 30 "FRR reads r1's locator, End and End.X SIDs" fhas "show isis database detail" "End SID.*fc00:0:1:1::|fc00:0:1:1::"
G r1 "show isis segment-routing srv6 locators"; F "show isis database detail" | grep -iE "srv6|sid|^r[13]|locator" | head -60

section "L3VPN over SRv6 with FRR and between bgprouters"
wait_for 60 "r1: BGP to FRR" has r1 "show bgp summary" "2001:db8:ffff::2 .* [0-9:]+:[0-9]{2} +[1-9]"
wait_for 60 "r1: FRR's route in the kernel, with its SID" sh_in r1 "ip route show vrf red 10.2.0.0/24 | grep 'encap ip6 .*dst fc00:0:2:.*dev srv6'"
wait_for 30 "r1 -> FRR, red, IPv4" is a1 10.2.0.2 a2
wait_for 30 "r1 -> FRR, blue (same addresses)" is b1 10.2.0.2 b2
wait_for 30 "r1 -> FRR, red, IPv6" is a1 fd02::2 a2
check "r1 -> FRR, blue, IPv6" is b1 fd02::2 b2
check "FRR -> r1, red" is a2 10.1.0.2 a1
check "FRR -> r1, blue, IPv6" is b2 fd01::2 b1
wait_for 30 "r1 -> r3 (micro-SID), IPv4" is a1 10.3.0.2 a3
check "r3 -> r1, IPv6" is a3 fd01::2 a1
wait_for 30 "r3 -> FRR, IPv4" is a3 10.2.0.2 a2
check "FRR -> r3 (micro-SID), IPv6" is a2 fd03::2 a3
refute "blue has no way to r3's red network" N b1 ping -c2 -W1 10.3.0.2
check "r1 shows the SID of a VPN route" has r1 "show bgp ipv4 vpn 10.2.0.0/24" "SID: fc00:0:2:"
G r1 "show segment-routing srv6 manager" "show segment-routing srv6 locator" "show segment-routing srv6 sid" "show ip route vrf red"
F "show bgp ipv4 vpn 10.1.0.0/24"; F "show segment-routing srv6 locator"

section "on the wire"
N p timeout 8 tcpdump -lnvi eth1 'ip6 and not icmp6 and dst net fc00:0:2::/48' > /tmp/wire 2>/dev/null & sleep 1
N a1 ping -c3 -i0.3 -W1 10.2.0.2 >/dev/null; wait $!
check "one IPv6 header, source and SID as configured, no routing header" sh -c 'cat /tmp/wire; grep -q "2001:db8:ffff::1 > fc00:0:2:.*" /tmp/wire && grep -q "next-header IPIP (4)" /tmp/wire && ! grep -qi "srcrt\|RT6" /tmp/wire'

section "MTU"
N a1 ping -c2 -W1 -M do -s 1460 10.2.0.2 > /tmp/m4; N a1 ping -c2 -W1 -M do -s 1440 fd02::2 > /tmp/m6
check "IPv4: fragmentation needed, mtu 1460" grep -E "mtu ?= ?1460" /tmp/m4
check "IPv6: packet too big, mtu 1460" grep -E "mtu ?= ?1460" /tmp/m6
# one way: FRR's kernel adds a routing header, 64 bytes in all, and drops the answer
N a2 timeout 5 tcpdump -lni e0 -c1 'icmp[0]==8 and ip[2:2]==1460' > /tmp/full 2>/dev/null & t=$!; sleep 1
N a1 ping -c2 -W1 -M do -s 1432 10.2.0.2 >/dev/null; wait $t
check "1460 bytes arrive behind FRR" grep "echo request" /tmp/full
told() { N a1 ping -c2 -i0.3 -W1 -M do -s 1380 $1 | tee /tmp/has; grep -qE "mtu ?= ?1360" /tmp/has; }
wait_for 30 "a smaller MTU deeper in the core (1400) reaches the sender, IPv4" told 10.3.0.2
wait_for 30 "and IPv6" told fd03::2
check "and show says so" has r1 "show segment-routing srv6 manager" "inside: 1360 .*1400"
tcp() { # FROM TO ADDRESS: 3 MB arrive
  N $2 timeout 25 nc -l -p 9 > /tmp/got & local l=$!; sleep 1
  timeout 20 ip netns exec $1 nc -w 5 $3 9 < /tmp/sent; wait $l; cmp /tmp/sent /tmp/got; }
head -c 3000000 /dev/urandom > /tmp/sent
check "3 MB over TCP to FRR" tcp a1 a2 10.2.0.2
check "over the smaller link, IPv4" tcp a1 a3 10.3.0.2
check "and IPv6" tcp a1 a3 fd03::2
check "and back, IPv6" tcp a3 a1 fd01::2

section "several SIDs for a prefix"
wait_for 30 "IPv4: both routers in the kernel" sh_in r1 "r=\$(ip route show vrf red 10.50.0.0/24); echo \"\$r\"; echo \"\$r\" | grep -q 'dst fc00:0:2:' && echo \"\$r\" | grep -q 'dst fcbb:bb00:3:'"
check "IPv6: both routers in the kernel" sh_in r1 "r=\$(ip -6 route show vrf red fd50::/64); echo \"\$r\"; echo \"\$r\" | grep -q 'dst fc00:0:2:' && echo \"\$r\" | grep -q 'dst fcbb:bb00:3:'"
ip -n a2 addr add 10.50.0.1/32 dev lo; ip -n a3 addr add 10.50.0.1/32 dev lo; ip -n a2 addr add fd50::1/128 dev lo; ip -n a3 addr add fd50::1/128 dev lo
check "traffic over it, IPv4" N a1 ping -c2 -W1 10.50.0.1
check "traffic over it, IPv6" N a1 ping -c2 -W1 fd50::1

section "segments in a routing header and micro-SID lists"
sid() { G $1 "show segment-routing srv6 sid" | awk -v b="$2" -v c="$3" '$2==b && (c=="" || index($0,c)) {print $1; exit}'; }
S1=$(sid r1 End.DT46 "vrf red"); B1=$(sid r1 End.DT46 "vrf blue"); X1=$(sid r1 End.X); S3=$(sid r3 uDT46 "vrf red"); [ -n "$S3" ] || S3=$(sid r3 End.DT46 "vrf red")
echo "r1 red $S1 blue $B1 End.X $X1, r3 red $S3"
# one packet with a source nobody has, so that seeing it proves how it came in
seen() { # HOST SOURCE CMD...: HOST receives the packet that CMD sends
  local h=$1 s=$2; shift 2
  N $h timeout 4 tcpdump -lni e0 -c1 "icmp and src $s" > /tmp/seen 2>/dev/null & local t=$!; sleep 1
  "$@" >/dev/null 2>&1; wait $t; grep -q "$s" /tmp/seen; }
shoot() { # NS ENCAP...: a ping to 10.1.0.2 (or 10.3.0.2) from 10.66.6.6 with this route
  local n=$1 d=$2; shift 2; ip -n $n addr replace 10.66.6.6/32 dev lo; ip -n $n route replace $d/32 "$@"
  N $n ping -c2 -i0.3 -W1 -I 10.66.6.6 $d; ip -n $n route del $d/32; }
check "control: from the core, a packet to r1's red SID reaches a1" seen a1 10.66.6.6 shoot p 10.1.0.2 encap seg6 mode encap segs $S1 dev eth1
check "End, then End.DT46" seen a1 10.66.6.6 shoot p 10.1.0.2 encap seg6 mode encap segs fc00:0:1:1::,$S1 dev eth1
check "End.X sends to the neighbor: r1 back to p, on to r3" seen a3 10.66.6.6 shoot p 10.3.0.2 encap seg6 mode encap segs $X1,$S3 dev eth1
check "r3: a list of micro-SIDs, itself twice" seen a3 10.66.6.6 shoot p 10.3.0.2 encap seg6 mode encap segs $(echo $S3 | sed 's/bb00:3:/bb00:3:3:/') dev eth3
G r1 "show segment-routing srv6 sid"; G r3 "show segment-routing srv6 sid"
MANY=$(for i in 1 2 3 4; do printf 'fc00:0:1:1::,fcbb:bb00:3::,'; done)fc00:0:1:1::,
check "ten segments (the MSD IS-IS announces), over two routers" seen a1 10.66.6.6 shoot p 10.1.0.2 encap seg6 mode encap segs $MANY$S1 dev eth1

L= n=0; for i in 1 2 3 4 5 6 7 8 9; do L=$L'fc00:0:1:1::,'; seen a1 10.66.6.6 shoot p 10.1.0.2 encap seg6 mode encap segs $L$S1 dev eth1 || break; n=$i; done
echo "  one router takes $n End SIDs of its own in a row before the last one (the kernel's recursion limit)"

section "the border: nobody gets into a VRF from outside"
drops() { N $1 nft -j list table inet bgprouter_srv6 | jq --arg c "$2" '[.nftables[].rule? | select(.comment==$c) | .expr[] | .counter? // empty | .packets] | add'; }
d0=$(drops r1 from-outside)
refute "x at r1: a packet to r1's red SID" seen a1 10.66.6.6 shoot x 10.1.0.2 encap seg6 mode encap segs $S1 via 192.0.2.1 dev e0
refute "x at r1: with a routing header, End first" seen a1 10.66.6.6 shoot x 10.1.0.2 encap seg6 mode encap segs fc00:0:1:1::,$S1 via 192.0.2.1 dev e0
refute "x at r1: with r1's own address first" seen a1 10.66.6.6 shoot x 10.1.0.2 encap seg6 mode encap segs 2001:db8:9::1,$S1 via 192.0.2.1 dev e0
refute "x at r1: with r1's loopback first" seen a1 10.66.6.6 shoot x 10.1.0.2 encap seg6 mode encap segs 2001:db8:ffff::1,$S1 via 192.0.2.1 dev e0
check "r1 counted them" [ "$(drops r1 from-outside)" -gt "${d0:-0}" ]
S2=$(F "show segment-routing srv6 sid" 2>/dev/null | grep -oE 'fc00:0:2:[0-9a-f:]+' | head -1); S2R=$(N r1 ip route show vrf red 10.2.0.0/24 | grep -oE 'dst fc00:0:2:[0-9a-f:]+' | cut -d' ' -f2 | head -1)
echo "FRR red SID $S2R"
check "control: from the core, a packet to FRR's red SID reaches a2" seen a2 10.66.6.6 shoot p 10.2.0.2 encap seg6 mode encap segs $S2R dev eth2
refute "x at r1: across the domain to FRR's red SID" seen a2 10.66.6.6 shoot x 10.2.0.2 encap seg6 mode encap segs $S2R via 192.0.2.1 dev e0
refute "y at p: across the domain to FRR's red SID (p has no SIDs itself)" seen a2 10.66.6.6 shoot y 10.2.0.2 encap seg6 mode encap segs $S2R via 198.51.100.1 dev e0
refute "y at p: to r3's micro-SID" seen a3 10.66.6.6 shoot y 10.3.0.2 encap seg6 mode encap segs $S3 via 198.51.100.1 dev e0
# the tunnel device takes what comes for this router's addresses
tun() { local n=$1 d=$2 dst=$3; ip -n $n link add t6 type ip6tnl mode any local $4 remote $dst encaplimit none; ip -n $n link set t6 up; shoot $n $d dev t6; ip -n $n link del t6; }
i0=$(drops r1 into-tunnel)
refute "x: a plain IP-in-IPv6 packet to r1's loopback" seen a1 10.66.6.6 tun x 10.1.0.2 2001:db8:ffff::1 2001:db8:9::2
refute "x: the same with FRR's address as the source" seen a1 10.66.6.6 tun x 10.1.0.2 2001:db8:ffff::1 2001:db8:ffff::2
echo "  into-tunnel drops: $i0 -> $(drops r1 into-tunnel)"
refute "b1 (VRF blue): a packet to the red SID" seen a1 10.66.6.6 shoot b1 10.1.0.77 encap seg6 mode encap segs $S1 via 10.1.0.1 dev e0
refute "b1 (VRF blue): to FRR's red SID" seen a2 10.66.6.6 shoot b1 10.2.0.2 encap seg6 mode encap segs $S2R via 10.1.0.1 dev e0
refute "a1 reaches nothing of blue: r1's blue SID" seen b1 10.66.6.6 shoot a1 10.1.0.77 encap seg6 mode encap segs $B1 via 10.1.0.1 dev e0
check "traffic still works" is a1 10.2.0.2 a2
N x ping -c1 -W1 $S1 > /tmp/u6 2>&1; N y traceroute6 -n -q1 -w1 $S1 >> /tmp/u6 2>&1; refute "no answer to x from a SID" grep -q "bytes from" /tmp/u6
sh_in r1 "nft list table inet bgprouter_srv6" | grep -E 'counter|elements'

section "firewall sees the packets"
N r1 nft -f - <<'X'
table inet t {
  chain f {
    type filter hook forward priority 0;
    iifname "red" oifname "srv6" counter comment "out"
    iifname "red" oifname "eth1" counter comment "in"
  }
}
X
N a1 ping -c2 -W1 10.2.0.2 >/dev/null; N r1 nft list table inet t > /tmp/fw; N r1 nft delete table inet t
check "forward chain: into the tunnel, and out of the SID" sh -c 'cat /tmp/fw; grep -q "\"out\"" /tmp/fw && grep -q "\"in\"" /tmp/fw && ! grep -q "packets 0" /tmp/fw'

section "changes while running"
conf r1 "interface eth0" "no segment-routing srv6" > /tmp/c 2>&1; cat /tmp/c
wait_for 20 "the core interface leaves the domain: no route over it" sh_in r1 "! ip route show vrf red | grep -q 'dev srv6'"
refute "and no SID on it" seen a1 10.66.6.6 shoot p 10.1.0.2 encap seg6 mode encap segs $S1 dev eth1
conf r1 "interface eth0" "segment-routing srv6" >/dev/null 2>&1
wait_for 30 "back in the domain" is a1 10.2.0.2 a2
conf r1 "no segment-routing srv6" > /tmp/c 2>&1; cat /tmp/c; sleep 3
check "no segment-routing srv6: nothing is left in the kernel" sh_in r1 "ip link show srv6 2>&1; ip -6 rule; ip -6 route show table 1000320 2>&1; nft list tables; sysctl net.vrf.strict_mode; ! ip link show srv6 2>/dev/null && ! ip -6 rule | grep -q 1000320 && [ -z \"\$(ip -6 route show table 1000320 2>/dev/null)\" ] && ! nft list tables | grep -q bgprouter_srv6 && [ \$(sysctl -n net.vrf.strict_mode) = 0 ]"
wait_for 20 "FRR no longer has a SID for r1's routes (they carry the MPLS label instead)" sh -c 'vtysh -N r2 -c "show bgp ipv4 vpn 10.1.0.0/24" | tee /tmp/has; grep -q "Remote label" /tmp/has && ! grep -q "Remote SID" /tmp/has && ! ip -n r2 route show vrf red 10.1.0.0/24 | grep -q seg6'
kill $(cat /tmp/r1.pid); wait $(cat /tmp/r1.pid) 2>/dev/null; cp /etc/go/r1.cfg /etc/go/r1/router.cfg; start_go r1
wait_for 60 "r1 with its configuration again" is a1 10.2.0.2 a2
check "with the same SID as before" [ "$(sid r1 End.DT46 'vrf red')" = "$S1" ]
kill -9 $(cat /tmp/r1.pid); sleep 1; start_go r1
same_sid() { local s=$(sid r1 End.DT46 'vrf red'); echo "now $s, before $S1"; [ "$s" = "$S1" ]; }
wait_for 60 "after a crash the daemon has the same SID" same_sid
wait_for 60 "and traffic works" is a1 10.2.0.2 a2
refute "and the border" seen a1 10.66.6.6 shoot x 10.1.0.2 encap seg6 mode encap segs $S1 via 192.0.2.1 dev e0

section "IPv6 in a topology of its own (RFC 5120), with FRR"
for r in r1 p r3; do conf $r "router isis" "address-family ipv6" "multi-topology" >/dev/null 2>&1; done
vtysh -N r2 -c "configure terminal" -c "router isis 1" -c "topology ipv6-unicast" >/dev/null 2>&1
lsp() { G $1 "show isis database detail" | awk -v n="$2.00-00" 'index($0,".00-00"){on=index($0,n)} on' | tee /tmp/has; }
mt_ours() { lsp p r1 >/dev/null; grep -q "SRv6 Locator: fc00:0:1::/48 .* in ipv6-unicast" /tmp/has && [ "$(grep -c 'SRv6 Locator' /tmp/has)" = 1 ] && grep -A1 "MT Reachability: p" /tmp/has | grep -q "SRv6 adjacency SID" && [ "$(grep -c 'SRv6 adjacency SID' /tmp/has)" = 1 ] || { cat /tmp/has; return 1; }; }
wait_for 30 "r1's locator and End.X SID are in the IPv6 topology, and nowhere else" mt_ours
wait_for 60 "r1: route to FRR's locator" has r1 "show ipv6 route" "^i.*fc00:0:2::/48"
wait_for 30 "FRR: route to r1's locator" fhas "show ipv6 route isis" "fc00:0:1::/48"
echo "FRR's LSP:"; lsp r1 r2 | grep -iE "srv6|MT"
wait_for 60 "traffic: r1 -> FRR" is a1 10.2.0.2 a2
wait_for 30 "FRR -> r1" is a2 10.1.0.2 a1
wait_for 30 "r1 -> r3, IPv6" is a1 fd03::2 a3
refute "the border: x at r1 to FRR's red SID" seen a2 10.66.6.6 shoot x 10.2.0.2 encap seg6 mode encap segs $(N r1 ip route show vrf red 10.2.0.0/24 | grep -oE 'dst fc00:0:2:[0-9a-f:]+' | cut -d' ' -f2 | head -1) via 192.0.2.1 dev e0

section "graceful restart of r1 (IS-IS and BGP)"
for r in r1 r3; do conf $r "router bgp 65000" "bgp graceful-restart" >/dev/null 2>&1; done
conf r1 "router isis" "nsf ietf" >/dev/null 2>&1; G r1 "write memory"
G r1 "clear ip bgp *" >/dev/null 2>&1; G r3 "clear ip bgp *" >/dev/null 2>&1; sleep 5
wait_for 60 "traffic before it" is a1 10.3.0.2 a3
X1=$(sid r1 End.X); S1=$(sid r1 End.DT46 "vrf red"); S3=$(sid r3 uDT46 "vrf red"); [ -n "$S3" ] || S3=$(sid r3 End.DT46 "vrf red")
N a1 ping -i0.1 -w50 10.3.0.2 > /tmp/gr4 2>&1 & g4=$!
N a3 ping -i0.1 -w50 fd01::2 > /tmp/gr6 2>&1 & g6=$!
sleep 1; kill $(cat /tmp/r1.pid); wait $(cat /tmp/r1.pid) 2>/dev/null
check "r1 is away: its red SID works" seen a1 10.66.6.6 shoot p 10.1.0.2 encap seg6 mode encap segs $S1 dev eth1
check "and its End.X SID" seen a3 10.66.6.6 shoot p 10.3.0.2 encap seg6 mode encap segs $X1,$S3 dev eth1
refute "and the border: x to r1's red SID" seen a1 10.66.6.6 shoot x 10.1.0.2 encap seg6 mode encap segs $S1 via 192.0.2.1 dev e0
refute "x to r3's SID" seen a3 10.66.6.6 shoot x 10.3.0.2 encap seg6 mode encap segs $S3 via 192.0.2.1 dev e0
start_go r1
# as soon as the new process has written its border
newborder() { G r1 "show version"; }
wait_for 20 "r1 is back" newborder
check "r3's locator is in its border from the start" sh_in r1 "nft list table inet bgprouter_srv6 | tee /tmp/has | grep -q fcbb:bb00:3:"
check "the End.X SID too" [ "$(sid r1 End.X)" = "$X1" ]
refute "x to r3's SID during the restart" seen a3 10.66.6.6 shoot x 10.3.0.2 encap seg6 mode encap segs $S3 via 192.0.2.1 dev e0
wait $g4 $g6; tail -3 /tmp/gr4; tail -3 /tmp/gr6
lost() { awk '/packets transmitted/{print $1-$4}' $1; }
check "r1 -> r3, IPv4: at most 3 of 500 pings lost" sh -c "[ \"$(lost /tmp/gr4)\" -le 3 ]"
check "r3 -> r1, IPv6: at most 3 of 500 pings lost" sh -c "[ \"$(lost /tmp/gr6)\" -le 3 ]"
check "r1 -> r3 after it" is a1 10.3.0.2 a3
check "r1 -> FRR after it" is a1 10.2.0.2 a2
for l in "router bgp 65000|no bgp graceful-restart" "router isis|no nsf ietf"; do conf r1 "${l%|*}" "${l#*|}" >/dev/null 2>&1; done
kill $(cat /tmp/r1.pid); wait $(cat /tmp/r1.pid) 2>/dev/null
check "a clean stop leaves no SID" sh_in r1 "! ip link show srv6 2>/dev/null && ! ip -6 rule | grep -q 1000320 && ! nft list tables | grep -q bgprouter_srv6"

section "log"
grep -hE 'level=(WARN|ERROR)| WARN | ERROR |panic' /tmp/r1.log /tmp/p.log /tmp/r3.log | sort | uniq -c | sort -rn | cut -c1-260 | head -30
refute "no panic" grep -l panic /tmp/r1.log /tmp/p.log /tmp/r3.log
echo "passed=$pass failed=$fail"
