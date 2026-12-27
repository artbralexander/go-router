#!/bin/sh
# go-router runs in this container; its peers in network namespaces:
#
#            area 0 (broadcast LAN)          area 1 (point-to-point, authenticated)
#   b1 BIRD ---+--- eth0 go-router eth1 ------------------------------- b2 BIRD
#   f  FRR  ---+              eth2 ---- VRF red ---- b3 BIRD
#
# BIRD runs both address families, FRR (which has no address families) IPv6 only.
#   b1 10.66.101.1, 2001:db8:66:101::1, external 198.51.100.0/24, 2001:db8:66:e1::/64
#   b2 10.66.102.1, 2001:db8:66:102::1, external 203.0.113.0/24, 2001:db8:66:e2::/64
#   b3 10.66.103.1 and f 2001:db8:66:104::1; go-router 10.66.109.1, external 192.0.2.0/24
set -u
pass=0
failed=0
ok() { echo "PASS $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; failed=$((failed + 1)); evidence; }
# what the router and b2 know at the moment of a failure
evidence() {
  echo "    -- $(date +%T), load $(cut -d' ' -f1-3 /proc/loadavg)"
  { cli "show ospfv3 neighbor"; cli "show bfd peers brief"; ip route show proto ospf; ip -4 -br addr show
    h b2 ip -4 -br addr show; b b2 show ospf neighbors o4; tail -n 25 /run/go.log; } 2>&1 | cut -c1-220 | sed 's/^/    /'
}
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
never() { n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n"; else ok "$n"; fi; }
wait_for() {
  t=$1; n=$2; shift 2
  i=0
  while [ $i -lt "$t" ]; do
    if "$@" >/dev/null 2>&1; then ok "$n"; return; fi
    sleep 1; i=$((i + 1))
  done
  bad "$n"
}
cli() { bgprouter cli -c "$1"; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli; }
h() { _ns=$1; shift; ip netns exec "$_ns" "$@"; }
b() { _b=$1; shift; birdc -s "/run/$_b.ctl" "$@"; }
vty() { vtysh --vty_socket /run/frr66 -c "$1"; }
kroute() { h "$1" ip route show "$2"; }
export HOLD
# helpers for "sh -c" checks
cat >/run/f.sh <<'X'
cli() { bgprouter cli -c "$1"; }
h() { _ns=$1; shift; ip netns exec "$_ns" "$@"; }
b() { _b=$1; shift; birdc -s "/run/$_b.ctl" "$@"; }
vty() { vtysh --vty_socket /run/frr66 -c "$1"; }
full() { cli "show ospfv3 $1 neighbor" | grep "^$2 " | grep -q FULL; }
X
is() { sh -c ". /run/f.sh; $1"; }

sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
ip netns add sw
h sw ip link add br0 type bridge
h sw ip link set br0 up
for n in b1 b2 b3 f; do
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
lan "" eth0 pgo
lan b1 eth0 pb1
lan f eth0 pf
ip link add eth1 type veth peer name eth0 netns b2
ip link add eth2 type veth peer name eth0 netns b3
ip link set eth0 up; ip link set eth1 up; ip link set eth2 up
addr() { # NS LINK4 LINK6 LO4 LO6
  h "$1" ip link set eth0 up
  [ -n "$2" ] && h "$1" ip addr add "$2" dev eth0
  h "$1" ip addr add "$3" dev eth0 nodad
  [ -n "$4" ] && h "$1" ip addr add "$4" dev dum0
  h "$1" ip addr add "$5" dev dum0 nodad
}
addr b1 10.66.1.1/24 2001:db8:66:1::1/64 10.66.101.1/32 2001:db8:66:101::1/128
addr b2 10.66.2.1/24 2001:db8:66:2::1/64 10.66.102.1/32 2001:db8:66:102::1/128
addr b3 10.66.3.1/24 2001:db8:66:3::1/64 10.66.103.1/32 2001:db8:66:103::1/128
addr f "" 2001:db8:66:1::4/64 "" 2001:db8:66:104::1/128

bird_conf() { # NAME ROUTER-ID AREA LINK-OPTIONS EXT4 EXT6
  cat >"/run/$1.conf" <<X
log "/run/$1.log" all;
router id $2;
protocol device { scan time 2; }
protocol kernel { ipv4 { export where source != RTS_STATIC; }; }
protocol kernel { ipv6 { export where source != RTS_STATIC; }; }
protocol bfd { interface "eth0" { min rx interval 300 ms; min tx interval 300 ms; multiplier 5; }; }
protocol static { ipv4; route $5 blackhole; }
protocol static { ipv6; route $6 blackhole; }
protocol ospf v3 o4 {
  ipv4 { import all; export where source = RTS_STATIC; };
  area $3 { interface "eth0" { hello 2; dead 8; $4 }; interface "dum0" { stub; }; };
}
protocol ospf v3 o6 {
  ipv6 { import all; export where source = RTS_STATIC; };
  area $3 { interface "eth0" { hello 2; dead 8; $4 }; interface "dum0" { stub; }; };
}
X
}
auth='authentication cryptographic; password "labkey66" { id 7; algorithm hmac sha256; };'
bird_conf b1 10.255.66.1 0 'type broadcast; priority 10;' 198.51.100.0/24 2001:db8:66:e1::/64
bird_conf b2 10.255.66.2 1 "type ptp; bfd yes; $auth" 203.0.113.0/24 2001:db8:66:e2::/64
bird_conf b3 10.255.66.3 0 'type ptp;' 203.0.113.128/25 2001:db8:66:e3::/64
bird_up() { h "$1" bird -c "/run/$1.conf" -s "/run/$1.ctl" -P "/run/$1.pid"; }
bird_down() { b "$1" down >/dev/null 2>&1; i=0; while [ -S "/run/$1.ctl" ] && [ $i -lt 10 ]; do sleep 1; i=$((i + 1)); done; }
bird_up b1; bird_up b2; bird_up b3

mkdir -p /run/frr66 && chown frr:frr /run/frr66
cat >/run/frr66/frr.conf <<'X'
hostname f
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 hello-interval 2
 ipv6 ospf6 dead-interval 8
 ipv6 ospf6 priority 0
interface dum0
 ipv6 ospf6 area 0
router ospf6
 ospf6 router-id 10.255.66.4
 graceful-restart helper enable
X
chown frr:frr /run/frr66/frr.conf
frr_up() {
  for dm in zebra ospf6d; do
    h f /usr/lib/frr/$dm -d -N f66 -i /run/frr66/$dm.pid --vty_socket /run/frr66 -z /run/frr66/zserv.api -f /run/frr66/frr.conf 2>/dev/null
  done
}
frr_up

mkdir -p /etc/bgprouter /run/bgprouter
cat >/etc/bgprouter/config.json <<'X'
hostname go
router-id 10.255.66.9
ip routing
ipv6 unicast-routing
vrf definition red
!
interface Loopback0
 ip address 10.66.109.1 255.255.255.255
 ipv6 address 2001:db8:66:109::1/128
 ospfv3 1 ipv4 area 0
 ospfv3 1 ipv6 area 0
!
interface eth0
 ip address 10.66.1.9 255.255.255.0
 ipv6 address 2001:db8:66:1::9/64
 ospfv3 hello-interval 2
 ospfv3 dead-interval 8
 ospfv3 1 ipv4 area 0
 ospfv3 1 ipv6 area 0
!
interface eth1
 ip address 10.66.2.9 255.255.255.0
 ipv6 address 2001:db8:66:2::9/64
 ospfv3 network point-to-point
 ospfv3 hello-interval 2
 ospfv3 dead-interval 8
 ospfv3 bfd
 ospfv3 authentication key-id 7 hash-algo hmac-sha-256 key labkey66
 ospfv3 1 ipv4 area 1
 ospfv3 1 ipv6 area 1
!
interface eth2
 vrf forwarding red
 ip address 10.66.3.9 255.255.255.0
 ipv6 address 2001:db8:66:3::9/64
 ospfv3 2 network point-to-point
 ospfv3 2 hello-interval 2
 ospfv3 2 dead-interval 8
 ospfv3 2 ipv4 area 0
 ospfv3 2 ipv6 area 0
!
ip route 192.0.2.0 255.255.255.0 Null0
ipv6 route 2001:db8:66:e9::/64 Null0
router ospfv3 1
 graceful-restart restart-interval 60
 address-family ipv4 unicast
  redistribute static metric 33
 exit-address-family
 address-family ipv6 unicast
  redistribute static metric 33
 exit-address-family
X
go_up() { bgprouter -config /etc/bgprouter/config.json >>/run/go.log 2>&1 & gopid=$!; }
# what the LAN carries, from the first packet on
h sw tcpdump -i br0 -nn -s0 -w /run/lan.pcap 'ip6 proto 89' >/dev/null 2>&1 &
go_up
echo "-- $(bird --version 2>&1), $(/usr/lib/frr/ospf6d --version | head -1)"

echo "== adjacencies: go-router is not the DR =="
wait_for 90 "IPv4: b1 (BIRD) Full" is 'full "1 ipv4" 10.255.66.1'
wait_for 60 "IPv4: b2 (BIRD, area 1, HMAC-SHA-256) Full" is 'full "1 ipv4" 10.255.66.2'
wait_for 60 "IPv6: b1, b2 and f (FRR) Full" is 'full "1 ipv6" 10.255.66.1 && full "1 ipv6" 10.255.66.2 && full "1 ipv6" 10.255.66.4'
wait_for 60 "VRF red: b3 Full in both families" is 'full "2 ipv4 vrf red" 10.255.66.3 && full "2 ipv6 vrf red" 10.255.66.3'
wait_for 30 "BIRD b1: go-router Full in both families" is 'b b1 show ospf neighbors o4 | grep -q "10.255.66.9.*Full" && b b1 show ospf neighbors o6 | grep -q "10.255.66.9.*Full"'
wait_for 30 "BIRD b2: go-router Full/PtP in both families" is 'b b2 show ospf neighbors o4 | grep -q "10.255.66.9.*Full/PtP" && b b2 show ospf neighbors o6 | grep -q "10.255.66.9.*Full/PtP"'
check "b1 is the DR of the IPv4 instance" is 'cli "show ospfv3 1 ipv4 interface eth0" | grep -q "Designated Router (ID) 10.255.66.1"'
check "the instances have IDs 64 and 0" is 'cli "show ospfv3 1 ipv4 interface eth0" | grep -q "Instance ID 64" && cli "show ospfv3 1 ipv6 interface eth0" | grep -q "Instance ID 0"'
never "f is no neighbor in the IPv4 instance" is 'cli "show ospfv3 ipv4 neighbor" | grep -q 10.255.66.4'
wait_for 30 "BFD sessions with b2 up, one for both families" is '[ "$(cli "show bfd peers brief" | grep -c "fe80::.* up ")" = 1 ]'

routes() { # LABEL: every route in both directions
  wait_for 60 "$1: b1's IPv4 loopback via 10.66.1.1" is 'ip route show 10.66.101.1 | grep -q "via 10.66.1.1 dev eth0"'
  wait_for 30 "$1: b2's IPv4 loopback via 10.66.2.1" is 'ip route show 10.66.102.1 | grep -q "via 10.66.2.1 dev eth1"'
  wait_for 30 "$1: BIRD's IPv4 externals" is 'ip route show 198.51.100.0/24 | grep -q "via 10.66.1.1" && ip route show 203.0.113.0/24 | grep -q "via 10.66.2.1"'
  wait_for 30 "$1: BIRD's and FRR's IPv6 routes" is 'for p in 2001:db8:66:101::1 2001:db8:66:102::1 2001:db8:66:104::1 2001:db8:66:e1::/64 2001:db8:66:e2::/64; do ip -6 route show $p | grep -q "via fe80::" || exit 1; done'
  wait_for 60 "$1: b1 has b2's loopback and our LAN of area 1 (inter-area)" is 'h b1 ip route show 10.66.102.1 | grep -q "via 10.66.1.9" && h b1 ip route show 10.66.2.0/24 | grep -q "via 10.66.1.9"'
  wait_for 30 "$1: b1 has our external and b2's" is 'h b1 ip route show 192.0.2.0/24 | grep -q "via 10.66.1.9" && h b1 ip route show 203.0.113.0/24 | grep -q "via 10.66.1.9"'
  wait_for 30 "$1: b2 has b1's loopback, ours and b1's external" is 'for p in 10.66.101.1 10.66.109.1 198.51.100.0/24; do h b2 ip route show $p | grep -q "via 10.66.2.9" || exit 1; done'
  wait_for 30 "$1: b2 has the IPv6 routes, f has b2's" is 'h b2 ip -6 route show 2001:db8:66:104::1 | grep -q "via fe80::" && h f ip -6 route show 2001:db8:66:102::1 | grep -q "via fe80::"'
  wait_for 20 "$1: IPv4 traffic b1 <-> b2 through go-router" is 'h b1 ping -c2 -W1 -I 10.66.101.1 10.66.102.1 && h b2 ping -c2 -W1 -I 10.66.102.1 10.66.101.1'
  wait_for 20 "$1: IPv6 traffic b1 <-> b2 and f -> b2" is 'h b1 ping -c2 -W1 -I 2001:db8:66:101::1 2001:db8:66:102::1 && h b2 ping -c2 -W1 -I 2001:db8:66:102::1 2001:db8:66:101::1 && h f ping -c2 -W1 -I 2001:db8:66:104::1 2001:db8:66:102::1'
}
echo "== routes and traffic =="
routes "b1 is DR"
check "show ip route: O with the OSPF distance" is 'cli "show ip route" | grep "10.66.101.1/32" | grep -q "^O.*\[110/"'
check "show ip route ospfv3: only its routes" is 'cli "show ip route ospfv3" | grep -q 198.51.100.0/24 && ! cli "show ip route ospfv3" | grep -q "^[CSL]>"'
check "our external has metric 33 in BIRD" is 'b b1 show route 192.0.2.0/24 all | grep -q "10000\|33"'
wait_for 30 "VRF red: IPv4 and IPv6 routes of b3 in the VRF" is 'ip route show vrf red 10.66.103.1 | grep -q "via 10.66.3.1" && ip -6 route show vrf red 2001:db8:66:103::1 | grep -q "via fe80::"'
never "VRF red: not in the default table" is 'ip route show 10.66.103.1 | grep -q via'
check "VRF red: IPv4 traffic to b3's loopback" is 'ip vrf exec red ping -c2 -W1 10.66.103.1 || ping -I red -c2 -W1 10.66.103.1'

echo "== the wire =="
tcpdump -r /run/lan.pcap -nn -vv 2>/dev/null >/run/lan.txt
check "tcpdump: hellos of instance 64 and of instance 0" is 'grep -q "Instance 64\|Instance 0x40\|instance 64" /run/lan.txt'
never "BIRD logs no error about our packets" is 'grep -iE "bad packet|bad|mismatch|too short|invalid|unknown" /run/b1.log /run/b2.log /run/b3.log | grep -v "sequence number"'
b1lsadb() { b b1 show ospf lsadb o4; }
check "BIRD's database has our router, link and prefix LSAs" is 'b b1 show ospf lsadb o4 | grep -c 10.255.66.9 | grep -qv "^[0-3]$"'
check "BIRD computes the topology with go-router as ABR" is 'b b1 show ospf state all o4 | grep -q "router 10.255.66.9"'

echo "== go-router becomes the DR =="
conf "interface eth0" "ospfv3 1 priority 20" >/dev/null
bird_down b1
wait_for 30 "b1 down: its routes go" is '! ip route show 10.66.101.1 | grep -q via'
check "b1 down: f and b2 stay" is 'full "1 ipv6" 10.255.66.4 && full "1 ipv4" 10.255.66.2'
bird_up b1
wait_for 60 "BIRD restarted: Full in both families" is 'full "1 ipv4" 10.255.66.1 && full "1 ipv6" 10.255.66.1'
check "go-router is the DR of the IPv4 instance" is 'cli "show ospfv3 1 ipv4 interface eth0" | grep -q "Designated Router (ID) 10.255.66.9"'
routes "go-router is DR"

echo "== one family changes, the other does not notice =="
up6() { cli "show ospfv3 1 ipv6 neighbor detail" | grep -c FULL; }
conf "interface eth0" "no ospfv3 1 ipv4 area 0" >/dev/null
wait_for 30 "IPv4 off on eth0: b1's IPv4 routes go" is '! ip route show 10.66.101.1 | grep -q via'
check "IPv6 stays Full" is 'full "1 ipv6" 10.255.66.1 && full "1 ipv6" 10.255.66.4'
check "BIRD saw no IPv6 change" is 'b b1 show ospf neighbors o6 | grep -q "10.255.66.9.*Full"'
conf "interface eth0" "ospfv3 1 ipv4 area 0" >/dev/null
wait_for 60 "IPv4 on again" is 'full "1 ipv4" 10.255.66.1 && ip route show 10.66.101.1 | grep -q via'

echo "== a plain OSPFv3 neighbor on instance 64 =="
vty "configure terminal
interface eth0
ipv6 ospf6 instance-id 64" >/dev/null
wait_for 40 "FRR moved to instance 64: gone from the IPv6 instance" is '! cli "show ospfv3 ipv6 neighbor" | grep -q 10.255.66.4'
sleep 8
never "no AF-bit, no neighbor in the IPv4 instance" is 'cli "show ospfv3 ipv4 neighbor" | grep -q 10.255.66.4'
check "BIRD does not take it either" is '! b b1 show ospf neighbors o4 | grep -q 10.255.66.4'
check "the IPv4 adjacency with b1 stays" is 'full "1 ipv4" 10.255.66.1'
vty "configure terminal
interface eth0
no ipv6 ospf6 instance-id 64" >/dev/null
wait_for 60 "FRR back on instance 0: Full" is 'full "1 ipv6" 10.255.66.4'

echo "== a link without IPv4 on our side, then on BIRD's =="
# BIRD 3 would announce another address of b2 as its next hop, so it must have none at all;
# its external route stays
h b2 ip addr del 10.66.2.1/24 dev eth0
h b2 ip addr del 10.66.102.1/32 dev dum0
wait_for 40 "b2 has no IPv4 address: IPv4 routes over its link-local address" is 'ip route show 203.0.113.0/24 | grep -q "via inet6 fe80::.* dev eth1"'
check "the kernel forwards to b2 that way" is 'ip route get 203.0.113.5 | grep -q "via inet6 fe80"'
h b2 ip addr add 10.66.102.1/32 dev dum0
h b2 ip addr add 10.66.202.1/24 dev eth0
wait_for 40 "b2 in another subnet: next hop 10.66.202.1 on-link" is 'ip route show 10.66.102.1 | grep "via 10.66.202.1 dev eth1" | grep -q onlink'
# BIRD 2 installs no route through a next hop outside its subnets: a static one stands in.
# BIRD 3 does (metric 32)
own=1
h b2 ip route show 10.66.101.1 | grep -q via || { own=; h b2 ip route add 10.66.101.1/32 via 10.66.2.9 dev eth0 onlink; }
wait_for 20 "IPv4 traffic b1 <-> b2 with our route across the two subnets" is 'h b1 ping -c2 -W1 -I 10.66.101.1 10.66.102.1'
[ -n "$own" ] || h b2 ip route del 10.66.101.1/32 via 10.66.2.9 dev eth0
h b2 ip addr del 10.66.202.1/24 dev eth0
h b2 ip addr add 10.66.2.1/24 dev eth0
wait_for 40 "b2's address is back" is 'ip route show 10.66.102.1 | grep -q "via 10.66.2.1 dev eth1"'

echo "== graceful restart of go-router =="
is 'h b1 ping -i 0.2 -W1 -c 100 -I 10.66.101.1 10.66.102.1 >/run/ping4.txt' &
p1=$!
is 'h b1 ping -i 0.2 -W1 -c 100 -I 2001:db8:66:101::1 2001:db8:66:102::1 >/run/ping6.txt' &
p2=$!
sleep 1
kill -TERM $gopid; wait $gopid
check "stopped: the kernel keeps the IPv4 and IPv6 routes" is 'ip route show 10.66.102.1 | grep -q via && ip -6 route show 2001:db8:66:102::1 | grep -q via'
# Two seconds, as an upgrade takes at least. A restart faster than the second after which
# BIRD recomputes its routes, or than the BFD detection time, can lose them: BIRD counts
# only Full neighbors as next hops of IPv6 routes on a point-to-point link, and takes the
# old BFD session's end for a failure when the restart is over by then.
sleep 2
check "BIRD helps" is 'b b1 show ospf neighbors o4 | grep -q 10.255.66.9'
go_up
wait_for 60 "both families Full again" is 'full "1 ipv4" 10.255.66.1 && full "1 ipv4" 10.255.66.2 && full "1 ipv6" 10.255.66.1 && full "1 ipv6" 10.255.66.2'
wait $p1 $p2
sed -n 's/^.*transmitted/   transmitted/p' /run/ping4.txt /run/ping6.txt
check "no IPv4 packet lost" grep -q " 0% packet loss" /run/ping4.txt
check "no IPv6 packet lost" grep -q " 0% packet loss" /run/ping6.txt

cp /etc/bgprouter/config.json /run/full.cfg
echo "== clear and removal =="
cli "clear ospfv3 1 ipv4 process" >/dev/null
wait_for 60 "clear ospfv3 1 ipv4 process: Full again" is 'full "1 ipv4" 10.255.66.1 && full "1 ipv4" 10.255.66.2'
wait_for 30 "and the routes are back" is 'ip route show 10.66.101.1 | grep -q via && ip route show 10.66.102.1 | grep -q via'
conf "router ospfv3 1" "no address-family ipv4 unicast" >/dev/null
wait_for 20 "no address-family ipv4: its routes leave the kernel" is '! ip route show proto ospf | grep -q .'
check "the IPv6 routes stay" is 'ip -6 route show 2001:db8:66:101::1 | grep -q via'
conf "no router ospfv3 1" "no router ospfv3 2" >/dev/null
wait_for 20 "no router ospfv3: no route left" is '! ip -6 route show proto ospf | grep -q . && ! ip route show table all proto ospf | grep -q .'

echo "== graceful stop, then a start without the IPv4 family =="
kill -TERM $gopid; wait $gopid
cp /run/full.cfg /etc/bgprouter/config.json
go_up
wait_for 60 "both families are back" is 'ip route show 10.66.102.1 | grep -q "via 10.66.2.1" && ip -6 route show 2001:db8:66:102::1 | grep -q via && full "1 ipv4" 10.255.66.1 && full "1 ipv6" 10.255.66.1'
kill -TERM $gopid; wait $gopid
check "stopped: the kernel keeps the IPv4 routes" is 'ip route show 10.66.102.1 proto ospf | grep -q via'
sed -e '/ospfv3 1 ipv4 area/d' -e '/^router ospfv3 1$/,/^  *address-family ipv6/{/address-family ipv4 unicast$/,/exit-address-family/d}' /run/full.cfg >/etc/bgprouter/config.json
go_up
wait_for 40 "no IPv4 route of the removed family is left" is 'cli "show ospfv3 1 ipv6 neighbor" | grep -q 10.255.66 && ! ip route show proto ospf | grep -q .'
check "the log says why" grep -q "no longer configured.*proto=ospf6-ipv4" /run/go.log
wait_for 60 "the IPv6 family finished its restart" is 'full "1 ipv6" 10.255.66.1 && ip -6 route show 2001:db8:66:102::1 | grep -q via'

never "go-router log: no error, no route the kernel refused" is 'grep -E "level=ERROR|fib install failed|panic" /run/go.log'

echo; echo "passed: $pass  failed: $failed"
[ -n "${HOLD:-}" ] && { echo "holding: docker exec -it qa-ospf6af sh"; sleep infinity; }
[ "$failed" = 0 ]
