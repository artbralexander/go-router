#!/bin/sh
# go-router runs in this container; its peers in network namespaces:
#
#   LAN, no authentication                       eth1: no IPv4 addresses, HMAC-SHA-256
#   b1 BIRD   ---+                          +--- d2 babeld ---+
#   d1 babeld ---+--- eth0 go-router eth1 --+                 | x1/x2: a second way, cost 1000
#   f  FRR    ---+         | | +--- eth2, VRF red, keyed BLAKE2s --- b3 BIRD
#    \___________________  | wg0: WireGuard, link type tunnel --- d3 babeld
#                        \_|_________ d1 --- d2
#
# Every peer has 10.88.10N.1/32 and 2001:db8:88:10N::1/128; go-router 10.88.109.1.
set -u
pass=0
failed=0
ok() { echo "PASS $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; failed=$((failed + 1)); }
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
never() { n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n"; else ok "$n"; fi; }
wait_for() {
  t=$1; n=$2; shift 2
  i=0
  while [ $i -lt "$t" ]; do
    if "$@" >/dev/null 2>&1; then ok "$n ($i s)"; return; fi
    sleep 1; i=$((i + 1))
  done
  bad "$n"
  [ -n "${WHY:-}" ] && $WHY
}
cat >/run/f.sh <<'X'
cli() { bgprouter cli -c "$1"; }
h() { _ns=$1; shift; ip netns exec "$_ns" "$@"; }
b() { _b=$1; shift; birdc -s "/run/$_b.ctl" "$@"; }
vty() { vtysh --vty_socket /run/frr88 -c "$1"; }
bd() { h "$1" sh -c 'printf "dump\nquit\n" | nc -w1 ::1 33123'; }
r4() { ip route show "$@"; }
r6() { ip -6 route show "$@"; }
nbr() { cli "show babel neighbors" | grep -q "^$1 .*$2 *up "; }
X
. /run/f.sh
is() { sh -c ". /run/f.sh; $1"; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli; }
export HOLD
# every router's view of d2's loopback, of ours and of our static, printed when a wait fails
views() {
  for a in 10.88.104.1 10.88.109.1 192.0.2.0; do
    echo "-- $a in the kernels:"
    echo "   go: $(r4 to match $a)"
    for n in b1 d1 f d2; do echo "   $n: $(h $n ip route show to match $a)"; done
    echo "-- $a in d1 (babeld), b1 (BIRD), f (FRR), go-router:"
    bd d1 | grep -E "(route|xroute) .*$a/"
    b b1 show babel entries | grep "$a/"; b b1 show babel routes | grep "$a/"
    h f sh -c '. /run/f.sh; vty "show babel route"' | grep "$a/"
    cli "show babel topology" | grep -A4 "$a/"
  done
  bd d1 | grep neighbour
}
cli_nbrs() { cli "show babel neighbors"; bd d3 | grep neighbour; }
WHY=views

sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
ip netns add sw
h sw ip link add br0 type bridge mcast_snooping 0
h sw ip link set br0 up
for n in b1 d1 f d2 b3 d3; do
  ip netns add $n
  h $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  h $n ip link set lo up
  h $n ip link add dum0 type dummy
  h $n ip link set dum0 up
done
lan() { # NS DEV PORT: a LAN port of namespace NS ("" is go-router)
  ip ${1:+-n $1} link add "$2" type veth peer name "$3" netns sw
  h sw ip link set "$3" master br0 up
}
lan "" eth0 pgo; lan b1 eth0 pb1; lan d1 eth0 pd1; lan f eth0 pf
ip link add eth1 type veth peer name eth0 netns d2
ip link add eth2 type veth peer name eth0 netns b3
ip link add eth3 type veth peer name eth0 netns d3
ip -n d1 link add x1 type veth peer name x2 netns d2
for i in eth0 eth1 eth2 eth3; do ip link set $i up; done
k=100
for n in b1 d1 f d2 b3 d3; do
  k=$((k + 1))
  h $n ip link set eth0 up
  h $n ip addr add 10.88.$k.1/32 dev dum0
  h $n ip addr add 2001:db8:88:$k::1/128 dev dum0 nodad
done
h b1 ip addr add 10.88.1.1/24 dev eth0; h d1 ip addr add 10.88.1.2/24 dev eth0; h f ip addr add 10.88.1.3/24 dev eth0
h b3 ip addr add 10.88.3.1/24 dev eth0
h d1 ip link set x1 up; h d2 ip link set x2 up
h d1 ip addr add 10.88.8.1/30 dev x1; h d2 ip addr add 10.88.8.2/30 dev x2
h d2 ip route add blackhole 198.51.100.0/24 proto static

bird_conf() { # NAME ROUTER-ID INTERFACE-OPTIONS
  cat >"/run/$1.conf" <<X
log "/run/$1.log" all;
router id $2;
protocol device { scan time 2; }
protocol kernel { ipv4 { export where source != RTS_DEVICE; }; }
protocol kernel { ipv6 { export where source != RTS_DEVICE; }; }
protocol direct { ipv4; ipv6; interface "dum0"; }
protocol babel ba {
  randomize router id yes;
  ipv4 { import all; export where source = RTS_DEVICE || source = RTS_BABEL; };
  ipv6 { import all; export where source = RTS_DEVICE || source = RTS_BABEL; };
  interface "eth0" { type wired; hello interval 2 s; update interval 8 s; $3 };
}
X
}
bird_conf b1 10.255.88.1 ''
bird_conf b3 10.255.88.5 'authentication mac; password "bluekey88" { algorithm blake2s128; };'
bird_up() { h "$1" bird -c "/run/$1.conf" -s "/run/$1.ctl" -P "/run/$1.pid"; }
bird_up b1; bird_up b3

hexkey=$(printf 'hmackey88' | od -An -tx1 | tr -d ' \n')
# babeld takes the key as hexadecimal octets, go-router and BIRD as text
redist='redistribute local if dum0'
# babeld and FRR prefer the path they have for up to a minute after a better one returns;
# the checks compare with the shortest path, so their smoothing is off
smooth='smoothing-half-life 0'
d1_up() {
  h d1 babeld -D -I /run/babeld-d1.pid -L /run/babeld-d1.log -S /run/babeld-d1.state -g 33123 \
    -C "$smooth" -C 'default hello-interval 2 update-interval 8 type wired' -C 'interface x1 rxcost 1000' \
    -C "$redist" -C 'redistribute local deny' eth0 x1
}
d2_up() { # KEY-TYPE KEY
  h d2 babeld -D -I /run/babeld-d2.pid -L /run/babeld-d2.log -S /run/babeld-d2.state -g 33123 \
    -C "$smooth" -C "key id k1 type $1 value $2" -C 'default hello-interval 2 update-interval 8 type wired' \
    -C 'interface eth0 key k1' -C 'interface x2 rxcost 1000' \
    -C 'redistribute local if dum0' -C 'redistribute proto 4 metric 128' -C 'redistribute local deny' eth0 x2
}
d1_up; d2_up hmac-sha256 $hexkey

mkdir -p /run/frr88 && chown frr:frr /run/frr88
cat >/run/frr88/frr.conf <<'X'
hostname f
router babel
 babel smoothing-half-life 0
 network eth0
 network dum0
 redistribute ipv4 connected
 redistribute ipv6 connected
interface eth0
 babel wired
 babel hello-interval 2000
 babel update-interval 8000
X
chown frr:frr /run/frr88/frr.conf
for dm in zebra babeld; do
  h f /usr/lib/frr/$dm -d -N f88 -i /run/frr88/$dm.pid --vty_socket /run/frr88 -z /run/frr88/zserv.api -f /run/frr88/frr.conf 2>/dev/null
done

mkdir -p /etc/bgprouter /run/bgprouter
cat >/etc/bgprouter/config.json <<'X'
hostname go
router-id 10.255.88.9
ip routing
ipv6 unicast-routing
vrf definition red
!
key chain HKEY
 key 1
  key-string hmackey88
key chain BKEY
 key 1
  key-string bluekey88
!
interface Loopback0
 ip address 10.88.109.1 255.255.255.255
 ipv6 address 2001:db8:88:109::1/128
 babel enable
!
interface eth0
 ip address 10.88.1.9 255.255.255.0
 babel enable
 babel hello-interval 2
 babel update-interval 8
!
interface eth1
 babel enable
 babel hello-interval 2
 babel update-interval 8
 babel authentication mode hmac-sha-256
 babel authentication key-chain HKEY
!
interface eth2
 vrf forwarding red
 ip address 10.88.3.9 255.255.255.0
 babel enable
 babel hello-interval 2
 babel authentication mode blake2s-128
 babel authentication key-chain BKEY
!
interface eth3
 ip address 10.88.4.9 255.255.255.0
!
logging console debugging
logging level babel debugging
ip route 192.0.2.0 255.255.255.0 Null0
ip route vrf red 203.0.113.0 255.255.255.0 Null0
ip prefix-list NOSTATIC seq 5 deny 192.0.2.0/24
ip prefix-list NOSTATIC seq 10 permit 0.0.0.0/0 le 32
!
router babel
 redistribute static metric 50
!
router babel vrf red
 redistribute static
X
go_up() { bgprouter -config /etc/bgprouter/config.json >>/run/go.log 2>&1 & gopid=$!; }
h sw tcpdump -i br0 -nn -s0 -w /run/lan.pcap 'udp port 6696' >/dev/null 2>&1 &
go_up
echo "-- $(babeld -V 2>&1), $(bird --version 2>&1), $(/usr/lib/frr/babeld --version | head -1)"

# its greeting; Alpine's build does not know its own version
check "babeld runs on d1 and d2" is 'sleep 1; bd d1 | grep -q "^BABEL 1" && bd d2 | grep -q "^BABEL 1"'
ll() { h "$1" ip -6 -o addr show dev "$2" scope link | sed 's/.*inet6 \([^/]*\).*/\1/'; }
echo "== neighbors =="
wait_for 40 "b1 (BIRD) up" is "nbr $(ll b1 eth0) eth0"
wait_for 20 "d1 (babeld) up" is "nbr $(ll d1 eth0) eth0"
wait_for 20 "f (FRR babeld) up" is "nbr $(ll f eth0) eth0"
wait_for 20 "d2 (babeld, HMAC-SHA-256) up" is "nbr $(ll d2 eth0) eth1"
wait_for 20 "b3 (BIRD, BLAKE2s, VRF red) up" is 'cli "show babel vrf red neighbors" | grep -q "eth2 *up "'
check "BIRD measures no cost but ours, 96" is 'b b1 show babel neighbors | grep -q " 96 "'

echo "== routes and traffic =="
routes() {
  wait_for 30 "$1: IPv4 loopbacks of b1, d1 and f" is 'r4 10.88.101.1 | grep -q "via 10.88.1.1 dev eth0" && r4 10.88.102.1 | grep -q "via 10.88.1.2 dev eth0" && r4 10.88.103.1 | grep -q "via 10.88.1.3 dev eth0"'
  wait_for 30 "$1: d2's IPv4 loopback through an IPv6 next hop (RFC 9229)" is 'r4 10.88.104.1 | grep -q "via inet6 fe80::.* dev eth1"'
  wait_for 30 "$1: IPv6 loopbacks of all four" is 'for k in 101 102 103 104; do r6 2001:db8:88:$k::1 | grep -q "via fe80::" || exit 1; done'
  wait_for 30 "$1: b1, d1 and f have d2's and our loopbacks through us" is 'for n in b1 d1 f; do for a in 10.88.104.1 10.88.109.1; do h $n ip route show $a | grep -q "via 10.88.1.9" || exit 1; done; done'
  wait_for 30 "$1: d2 has the IPv4 loopbacks through an IPv6 next hop" is 'for a in 10.88.101.1 10.88.103.1 10.88.109.1; do h d2 ip route show $a | grep -q "via inet6 fe80::" || exit 1; done'
  wait_for 20 "$1: IPv4 traffic between all of them and d2" is 'for k in 1:b1 2:d1 3:f; do h ${k#*:} ping -c2 -W1 -I 10.88.10${k%:*}.1 10.88.104.1 || exit 1; done'
  wait_for 20 "$1: IPv6 traffic between all of them and d2" is 'for k in 1:b1 2:d1 3:f; do h ${k#*:} ping -c2 -W1 -I 2001:db8:88:10${k%:*}::1 2001:db8:88:104::1 || exit 1; done'
}
routes start
check "kernel protocol number 42 (babel)" is 'r4 10.88.101.1 | grep -qE "proto (babel|42)"'
check "show ip route: A with distance 100 and metric 96" is 'cli "show ip route babel" | grep "10.88.101.1/32" | grep -q "^A.*\[100/96\]"'
check "d2's redistributed static, metric 128 + 96" is 'cli "show ip route babel" | grep "198.51.100.0/24" | grep -q "\[100/224\]"'
check "our static, metric 50, at babeld and BIRD" is 'bd d1 | grep "prefix 192.0.2.0/24" | grep -q "refmetric 50" && h b1 ip route show 192.0.2.0/24 | grep -q "via 10.88.1.9"'
check "VRF red: b3's loopback in its table only" is 'r4 vrf red 10.88.105.1 | grep -q "via 10.88.3.1 dev eth2" && ! r4 10.88.105.1 | grep -q via'
check "b3 has the VRF's static and nothing of the default table" is 'h b3 ip route show 203.0.113.0/24 | grep -q "via 10.88.3.9" && ! h b3 ip route show 10.88.109.1 | grep -q via'
check "ping b3 in VRF red" ip vrf exec red ping -c2 -W1 10.88.105.1
check "every peer finds our packets well formed" is '[ -s /run/babeld-d1.log ] && [ -s /run/babeld-d2.log ] && ! grep -iE "malformed|truncated|invalid|bad " /run/babeld-*.log /run/b1.log /run/b3.log | grep -v "^$" | grep .'
[ -n "$(cli "show babel interface" | grep "ignored" | grep -v "malformed TLVs 0")" ] && { cli "show babel interface"; grep "malformed TLVs" /run/go.log; }
check "we find theirs well formed" is '! cli "show babel interface" | grep "ignored" | grep -v "malformed TLVs 0"'
check "tcpdump decodes them" is 'tcpdump -r /run/lan.pcap -nn -v 2>/dev/null | grep -q "babel 2" && ! tcpdump -r /run/lan.pcap -nn -v 2>/dev/null | grep -qi "malformed\|truncated"'

echo "== failures =="
wait_for 20 "d1 has a second way to d2, not in use" is 'bd d1 | grep "prefix 10.88.104.1/32" | grep -q "installed no"'
h d2 ping -i 0.1 -c 150 -W1 -I 10.88.104.1 10.88.102.1 >/run/ping.out 2>&1 &
pp=$!
sleep 2
ip link set eth1 down
wait_for 8 "eth1 down: our route to d2 moves to d1" is 'r4 10.88.104.1 | grep -q "via 10.88.1.2 dev eth0"'
wait $pp; echo "-- d2 to d1 while the link fails: $(grep received /run/ping.out)"
wait_for 10 "b1 reaches d2 through d1 (over us or directly)" is 'h b1 ping -c2 -W1 -I 10.88.101.1 10.88.104.1'
ip link set eth1 up
wait_for 60 "eth1 up: back, metric 96" is 'cli "show ip route babel" | grep "10.88.104.1/32" | grep -q "\[100/96\]"'
check "VRF red: b3 is a neighbor on eth2" is 'cli "show babel vrf red neighbors" | grep -q eth2'
h b3 ip link set eth0 down; sleep 1
check "eth2 loses its carrier: neighbor and routes are gone within a second" is 'ip link show eth2 | grep -q NO-CARRIER && ! cli "show babel vrf red neighbors" | grep -q eth2 && ! r4 vrf red 10.88.105.1 | grep -q via'
h b3 ip link set eth0 up
wait_for 60 "the carrier returns: b3's loopback is back" is 'r4 vrf red 10.88.105.1 | grep -q "via 10.88.3.1 dev eth2"'
check "babeld on d2 is there to be killed" kill -9 "$(cat /run/babeld-d2.pid)"; rm -f /run/babeld-d2.pid
wait_for 25 "babeld on d2 killed: its loopback leaves us, and nobody comes to us for it" is '! r4 10.88.104.1 | grep -q via && for n in b1 d1 f; do ! h $n ip route show 10.88.104.1 | grep -q "via 10.88.1.9" || exit 1; done'
# d1 may have told b1 of its own way before it noticed, and babeld does not retract that on the
# LAN its best entry points to (split horizon): b1 keeps it until it expires, 28 s (3.5 updates)
wait_for 35 "and b1 and d1, at the latest when what d1 announced expires" is 'for n in b1 d1; do ! h $n ip route show 10.88.104.1 | grep -q via || exit 1; done'
# f may have b1's copy: FRR ignores BIRD's retraction, which has no router-id, and drops the
# route only after a hold time of its own (4 x 8 s), when it next looks (every 22 to 45 s)
wait_for 80 "and f (FRR), which ignores BIRD's retraction, when b1's announcement expires" is '! h f ip route show 10.88.104.1 | grep -q via'
h d2 ip route flush proto 42; h d2 ip -6 route flush proto 42
d2_up hmac-sha256 $hexkey
wait_for 60 "started again: HMAC challenge, routes back" is 'r4 10.88.104.1 | grep -q "dev eth1"'

echo "== our restarts =="
kill -9 $gopid; wait $gopid 2>/dev/null
check "a crash leaves routes in the kernel" is 'r4 10.88.101.1 | grep -q via && r4 vrf red 10.88.105.1 | grep -q via'
# routes that nobody announces any more, and one that is not Babel's
ip route add 198.18.7.0/24 via 10.88.1.1 proto 42; ip -6 route add 2001:db8:7::/48 dev eth0 proto 42
ip route add 198.18.8.0/24 via 10.88.3.1 vrf red proto 42; ip route add 198.18.9.0/24 via 10.88.1.1 proto 99
go_up
wait_for 20 "the next start removes them, in the VRF too" is '! { r4 198.18.7.0/24; r6 2001:db8:7::/48; r4 vrf red 198.18.8.0/24; } | grep .'
check "and nothing else" is 'r4 198.18.9.0/24 | grep -q via'
ip route del 198.18.9.0/24 proto 99
routes "after kill -9"
kill $gopid; wait $gopid 2>/dev/null
check "a stop retracts: within a second b1 and d1 do not come to us any more" is 'sleep 1; for n in b1 d1; do ! h $n ip route show 192.0.2.0/24 | grep -q "via 10.88.1.9" || exit 1; done'
# They may still have a way through each other: d1 has told b1 of one through d2 when we were
# killed, and babeld does not retract it on the LAN where its new route comes from (split horizon).
# f may go through b1: FRR ignores a retraction without a router-id, and BIRD sends such ones.
# Ours it must obey.
wait_for 5 "and f (FRR) does not come to us any more" is '! h f ip route show 192.0.2.0/24 | grep -q "via 10.88.1.9"'
check "and our kernel routes are gone" is '! r4 10.88.101.1 | grep -q via'
wait_for 35 "what b1 and d1 told each other expires" is '! h b1 ip route show 192.0.2.0/24 | grep -q via && ! h d1 ip route show 192.0.2.0/24 | grep -q via'
go_up
routes "after a restart"

echo "== live changes =="
conf "router babel" "distribute-list prefix NOSTATIC out" >/dev/null
wait_for 5 "distribute-list out: nobody comes to us for our static" is 'for n in b1 d1 f; do ! h $n ip route show 192.0.2.0/24 | grep -q "via 10.88.1.9" || exit 1; done'
# d1 may have told b1 of a way through d2 before d2 lost it too, and does not retract it (as above)
wait_for 35 "it leaves b1 and d1" is 'for n in b1 d1; do ! h $n ip route show 192.0.2.0/24 | grep -q via || exit 1; done'
conf "router babel" "no distribute-list prefix NOSTATIC out" "default-information originate always metric 7" "distance 90" >/dev/null
wait_for 5 "and returns, with a default route" is 'h b1 ip route show 192.0.2.0/24 | grep -q via && h d1 ip route show default | grep -q "via 10.88.1.9"'
check "distance 90" is 'cli "show ip route babel" | grep "10.88.101.1/32" | grep -q "\[90/96\]"'
conf "interface eth0" "babel cost 300" >/dev/null
wait_for 20 "babel cost 300: b1 pays it for our loopback" is 'b b1 show babel routes | grep "10.88.109.1/32" | grep -q " 300 "'
conf "interface eth0" "no babel cost" "router babel" "passive-interface eth0" >/dev/null
wait_for 15 "passive-interface eth0: no neighbors there" is '! cli "show babel neighbors" | grep -q " eth0 "'
wait_for 15 "d2 still has its network" is 'bd d2 | grep -q "prefix 10.88.1.0/24"'
conf "router babel" "no passive-interface eth0" "no distance 90" "no default-information originate" >/dev/null
routes "after the changes"
conf "key chain HKEY" "key 1" "key-string wrong88" >/dev/null
wait_for 30 "another key: d2 goes" is '! cli "show babel neighbors" | grep -q " eth1 *up "'
conf "key chain HKEY" "key 1" "key-string hmackey88" >/dev/null
wait_for 40 "the right key: it returns" is 'cli "show babel neighbors" | grep -q " eth1 *up "'

echo "== WireGuard tunnel (link type tunnel) =="
wg_kernel=1
h d3 ip addr add 10.88.4.1/24 dev eth0
h d3 ip link add wg0 type wireguard 2>/dev/null || wg_kernel=
if [ -n "$wg_kernel" ]; then
  pub=$(cli "crypto key generate wireguard HOME" | sed -n 's/.*Public key: //p')
  wg genkey >/run/d3.key; pub3=$(wg pubkey </run/d3.key)
  h d3 wg set wg0 private-key /run/d3.key listen-port 51820 peer "$pub" allowed-ips 0.0.0.0/0,::/0 endpoint 10.88.4.9:51820
  h d3 ip addr add fe80::3/64 dev wg0; h d3 ip link set wg0 up
  h d3 tc qdisc add dev eth0 root netem delay 60ms 2>/dev/null
  h d3 babeld -D -I /run/babeld-d3.pid -L /run/babeld-d3.log -S /run/babeld-d3.state -g 33123 -C 'interface wg0 type tunnel hello-interval 2 update-interval 8' \
    -C 'redistribute local if dum0' -C 'redistribute local deny' wg0
  conf "interface wg0" "wireguard private-key HOME" "wireguard listen-port 51820" "wireguard peer d3" "public-key $pub3" "allowed-ips 0.0.0.0/0" "allowed-ips ::/0" "endpoint 10.88.4.1 port 51820" \
    "exit" "babel enable" "babel link-type tunnel" "babel hello-interval 2" "exit" >/run/wgconf.out
  wait_for 5 "without a link-local address show babel interface says why" is 'cli "show babel interface" | grep -A1 "^wg0" | grep -q "no IPv6 link-local address"'
  conf "interface wg0" "ipv6 address fe80::9/64" >>/run/wgconf.out
  wait_for 40 "d3 (babeld) up over wg0" is 'nbr fe80::3 wg0'
  wait_for 20 "its IPv4 loopback through the tunnel" is 'r4 10.88.106.1 | grep -q "via inet6 fe80::3 dev wg0"'
  wait_for 20 "traffic b1 -> d3" h b1 ping -c2 -W1 -I 10.88.101.1 10.88.106.1
  if h d3 tc qdisc show dev eth0 | grep -q netem; then
    WHY='cli_nbrs'
    wait_for 60 "round-trip time measured (60 ms) and paid for" is 'cli "show babel neighbors" | grep "^fe80::3 " | grep -qE "(5[89]|6[0-9])\.[0-9]+ ms" && [ "$(cli "show babel neighbors" | grep "^fe80::3 " | awk "{print \$8}")" -gt 120 ]'
    wait_for 60 "babeld measures the same" is 'bd d3 | grep "neighbour" | grep -oE "rtt [0-9.]+" | awk "{exit !(\$2 > 55 && \$2 < 75)}"'
    WHY=views
  else
    echo "-- SKIP round-trip time: this kernel has no netem"
  fi
else
  echo "-- SKIP WireGuard: not in this kernel"
fi

echo "== removal =="
conf "no router babel vrf red" >/dev/null
wait_for 5 "no router babel vrf red: its routes go, the default table's stay" is '! r4 vrf red 10.88.105.1 | grep -q via && r4 10.88.101.1 | grep -q via'
conf "no router babel" >/dev/null
wait_for 5 "no router babel: our kernel has no Babel route, b1 not ours" is '! ip route show proto 42 | grep . && ! ip -6 route show proto 42 | grep . && ! h b1 ip route show 10.88.109.1 | grep -q via'
never "the port is closed" is 'ss -lun | grep -q ":6696"'
check "no error in our log" is '! grep -E "level=ERROR|panic" /run/go.log'

echo; echo "passed: $pass  failed: $failed"
if [ $failed -gt 0 ]; then
  echo "-- our log"; grep -E "WARN|ERROR|babel" /run/go.log | tail -40
  cat /run/wgconf.out 2>/dev/null
  tail -5 /run/babeld-*.log
fi
[ -n "${HOLD:-}" ] && sleep 86400
[ $failed = 0 ]
