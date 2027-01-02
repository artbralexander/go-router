#!/bin/bash
# The router under test runs in this container's own namespace, the others in theirs:
#
#   hd 10.60.0.10 --+                         +-- rp  FRR: RIP (BFD), RIPng
#                   +-- default table --------+-- eg  FRR: EIGRP
#                   |                         +-- bd  babeld: Babel with HMAC-SHA-256
#                   |                         +-- p   bgprouter: EIGRP for IPv6
#   hr 10.61.0.10 --+-- VRF red --------------+-- ov  FRR: OSPF, OSPFv3, helping a restart
#                                             +-- rr  FRR: RIP
#                                             +-- br  BIRD: Babel
#                                             +-- p   bgprouter: IS-IS; EIGRP named mode, HMAC
#
# Router N has the loopbacks 10.71.N.1 and 2001:db8:71:N::1, which carry the pings, and 10.72.N.1,
# which it loses while no protocol runs. Only the protocol under test knows the way to and back.
set -u
pass=0; failed=0
ok() { echo "  PASS  $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL  $1"; failed=$((failed + 1)); }
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
wait_for() {
  local t=$1 n=$2 i; shift 2
  for ((i = 0; i < t; i++)); do "$@" >/dev/null 2>&1 && { ok "$n ($i s)"; return; }; sleep 1; done
  bad "$n"; return 1
}
ns() { local n=$1; shift; ip netns exec "$n" "$@"; }
cli() { bgprouter cli -c "$1"; }
P=/run/p.sock
pcli() { bgprouter cli -a $P -c "$1"; }
vty() { ns "$1" vtysh -N "$1" -c "$2"; }

sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
node() {
  ip netns add "$1"; ns "$1" ip link set lo up
  ns "$1" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
}
wire() { # PORT-HERE NS PORT-THERE NET4 NET6
  ip link add "$1" type veth peer name "$3" netns "$2"
  ip link set "$1" up; ns "$2" ip link set "$3" up
  ns "$2" ip addr add "$4.2/30" dev "$3"
}
loop() { # NS DEV N
  ns "$1" ip link show "$2" >/dev/null 2>&1 || { ns "$1" ip link add "$2" type dummy; ns "$1" ip link set "$2" up; }
  ns "$1" ip addr add "10.71.$3.1/32" dev "$2"; ns "$1" ip addr add "10.72.$3.1/32" dev "$2"
  ns "$1" ip addr add "2001:db8:71:$3::1/128" dev "$2" nodad
}
for n in hd hr ov rp rr eg bd br p; do node $n; done
i=0
for h in hd:hd0 hr:hr0; do
  n=${h%:*} d=${h#*:}
  ip link add $d type veth peer name eth0 netns $n; ip link set $d up
  ns $n ip link set eth0 up; ns $n ip addr add 10.6$i.0.10/24 dev eth0; ns $n ip addr add 2001:db8:6$i::10/64 dev eth0 nodad
  ns $n ip route add default via 10.6$i.0.1; ns $n ip -6 route add default via 2001:db8:6$i::1
  i=$((i + 1))
done
wire ov0 ov eth0 10.70.1; wire rp0 rp eth0 10.70.2; wire rr0 rr eth0 10.70.3; wire eg0 eg eth0 10.70.4
wire bd0 bd eth0 10.70.5; wire br0 br eth0 10.70.6; wire is0 p is0 10.70.7; wire er0 p er0 10.70.8; wire e60 p e60 10.70.9
loop ov dum0 1; loop rp dum0 2; loop rr dum0 3; loop eg dum0 4; loop bd dum0 5; loop br dum0 6

# ---- the neighbors
frr() { # NS DAEMONS: the configuration comes on stdin
  local n=$1 d; shift
  mkdir -p /etc/frr/$n /var/run/frr/$n /var/lib/frr/$n
  cat >/etc/frr/$n/frr.conf; echo "service integrated-vtysh-config" >/etc/frr/$n/vtysh.conf
  touch /run/$n.log
  chown -R frr:frr /etc/frr/$n /var/run/frr /var/lib/frr /run/$n.log
  for d in mgmtd zebra staticd "$@"; do ns $n /usr/lib/frr/$d -d -N $n </dev/null >/dev/null 2>&1 || bad "$d starts in $n"; done
  sleep 2
  vtysh -N $n -f /etc/frr/$n/frr.conf >/run/vtysh-$n.log 2>&1 || { bad "FRR takes the configuration of $n"; cat /run/vtysh-$n.log; }
}
frr ov ospfd ospf6d <<'X'
hostname ov
log file /run/ov.log debugging
debug ospf graceful-restart
debug ospf nsm
debug ospf event
debug ospf6 graceful-restart
interface eth0
 ip ospf area 0
 ip ospf network point-to-point
 ip ospf hello-interval 2
 ip ospf dead-interval 8
 ipv6 ospf6 area 0.0.0.0
 ipv6 ospf6 network point-to-point
 ipv6 ospf6 hello-interval 2
 ipv6 ospf6 dead-interval 8
interface dum0
 ip ospf area 0
 ipv6 ospf6 area 0.0.0.0
 ipv6 ospf6 passive
router ospf
 ospf router-id 10.71.1.1
 capability opaque
 log-adjacency-changes detail
 graceful-restart helper enable
 no graceful-restart helper strict-lsa-checking
router ospf6
 ospf6 router-id 10.71.1.1
 log-adjacency-changes detail
 graceful-restart helper enable
 graceful-restart helper lsa-check-disable
X
frr rp ripd ripngd bfdd <<'X'
hostname rp
log file /run/rp.log informational
interface eth0
 ip rip bfd
router rip
 version 2
 network 10.0.0.0/8
router ripng
 network eth0
 network dum0
X
frr rr ripd <<'X'
hostname rr
log file /run/rr.log informational
router rip
 version 2
 network 10.0.0.0/8
X
frr eg eigrpd <<'X'
hostname eg
log file /run/eg.log informational
router eigrp 100
 eigrp router-id 10.71.4.1
 network 10.0.0.0/8
X
key=$(printf 'hmackey88' | od -An -tx1 | tr -d ' \n')
ns bd babeld -D -I /run/bd.pid -L /run/bd.log -S /run/bd.state -g 33123 -C "key id k1 type hmac-sha256 value $key" \
  -C 'default hello-interval 2 update-interval 8 type wired' -C 'interface eth0 key k1' \
  -C 'redistribute local if dum0' -C 'redistribute local deny' eth0
cat >/run/br.conf <<'X'
log "/run/br.log" all;
debug protocols { states, interfaces, events };
router id 10.71.6.1;
protocol device { scan time 2; }
protocol kernel { ipv4 { export where source != RTS_DEVICE; }; }
protocol kernel { ipv6 { export where source != RTS_DEVICE; }; }
protocol direct { ipv4; ipv6; interface "dum0"; }
protocol babel ba {
  ipv4 { import all; export where source = RTS_DEVICE || source = RTS_BABEL; };
  ipv6 { import all; export where source = RTS_DEVICE || source = RTS_BABEL; };
  interface "eth0" { type wired; hello interval 2 s; update interval 8 s; };
}
X
ns br bird -c /run/br.conf -s /run/br.ctl -P /run/br.pid
cat >/run/p.conf <<X
api socket $P
hostname p
router-id 10.71.7.1
ip routing
ipv6 unicast-routing
interface Loopback7
 ip address 10.71.7.1 255.255.255.255
 ip address 10.72.7.1 255.255.255.255 secondary
 ip router isis
interface Loopback8
 ip address 10.71.8.1 255.255.255.255
 ip address 10.72.8.1 255.255.255.255 secondary
interface Loopback9
 ipv6 address 2001:db8:71:9::1/128
 ipv6 eigrp 100
interface is0
 ip address 10.70.7.2 255.255.255.252
 ip router isis
 isis network point-to-point
 isis bfd
interface er0
 ip address 10.70.8.2 255.255.255.252
interface e60
 ipv6 eigrp 100
router isis
 net 49.0002.0000.0000.0007.00
router eigrp RED
 address-family ipv4 unicast autonomous-system 200
  af-interface er0
   authentication mode hmac-sha-256 red-secret
  exit-af-interface
  network 10.70.8.0 0.0.0.3
  network 10.71.8.1 0.0.0.0
  network 10.72.8.1 0.0.0.0
 exit-address-family
ipv6 router eigrp 100
X
ns p bgprouter -config /run/p.conf >/run/p.log 2>&1 &

# ---- the router under test. eth ports have the names of their neighbors
mkdir -p /etc/bgprouter /run/bgprouter
cat >/etc/bgprouter/config.json <<'X'
hostname r
router-id 10.70.0.1
ip routing
ipv6 unicast-routing
vrf definition red
key chain HKEY
 key 1
  key-string hmackey88
interface hd0
 ip address 10.60.0.1 255.255.255.0
 ipv6 address 2001:db8:60::1/64
 ipv6 rip HOME enable
 ipv6 eigrp 100
interface hr0
 vrf forwarding red
 ip address 10.61.0.1 255.255.255.0
 ipv6 address 2001:db8:61::1/64
 ip ospf 2 area 0
 ipv6 ospf 2 area 0
 ip router isis CE
interface ov0
 vrf forwarding red
 ip address 10.70.1.1 255.255.255.252
 ip ospf 2 area 0
 ip ospf network point-to-point
 ip ospf hello-interval 2
 ip ospf dead-interval 8
 ipv6 ospf 2 area 0
 ipv6 ospf network point-to-point
 ipv6 ospf hello-interval 2
 ipv6 ospf dead-interval 8
interface rp0
 ip address 10.70.2.1 255.255.255.252
 ip rip bfd
 ipv6 rip HOME enable
interface rr0
 vrf forwarding red
 ip address 10.70.3.1 255.255.255.252
interface eg0
 ip address 10.70.4.1 255.255.255.252
interface bd0
 ip address 10.70.5.1 255.255.255.252
 babel enable
 babel hello-interval 2
 babel update-interval 8
 babel authentication mode hmac-sha-256
 babel authentication key-chain HKEY
interface br0
 vrf forwarding red
 ip address 10.70.6.1 255.255.255.252
 babel enable
 babel hello-interval 2
 babel update-interval 8
interface is0
 vrf forwarding red
 ip address 10.70.7.1 255.255.255.252
 ip router isis CE
 isis network point-to-point
 isis bfd
interface er0
 vrf forwarding red
 ip address 10.70.8.1 255.255.255.252
interface e60
 ip address 10.70.9.1 255.255.255.252
 ipv6 eigrp 100
router ospf 2 vrf red
 router-id 10.70.1.1
 redistribute babel
ipv6 router ospf 2 vrf red
 router-id 10.70.1.1
router isis CE vrf red
 net 49.0002.0000.0000.0001.00
router rip
 version 2
 network 10.60.0.0
 network 10.70.2.0
 address-family ipv4 vrf red
  version 2
  network 10.61.0.0
  network 10.70.3.0
 exit-address-family
ipv6 router rip HOME
router eigrp 100
 network 10.60.0.0 0.0.0.255
 network 10.70.4.0 0.0.0.3
router eigrp RED
 address-family ipv4 unicast vrf red autonomous-system 200
  af-interface er0
   authentication mode hmac-sha-256 red-secret
  exit-af-interface
  network 10.61.0.0 0.0.0.255
  network 10.70.8.0 0.0.0.3
 exit-address-family
ipv6 router eigrp 100
router babel
 redistribute connected
router babel vrf red
 redistribute connected
 redistribute ospf
X
echo "tftp-server /etc/motd" >>/etc/bgprouter/config.json
bgprouter -config /etc/bgprouter/config.json >>/run/r.log 2>&1 &

flows="ospf-vrf:hr:10.71.1.1 ospfv3-vrf:hr:2001:db8:71:1::1 rip:hd:10.71.2.1 ripng:hd:2001:db8:71:2::1 rip-vrf:hr:10.71.3.1
eigrp:hd:10.71.4.1 babel:hd:10.71.5.1 babel-v6:hd:2001:db8:71:5::1 babel-vrf:hr:10.71.6.1 isis-vrf:hr:10.71.7.1
eigrp-named-vrf:hr:10.71.8.1 eigrp-v6:hd:2001:db8:71:9::1 babel-to-ospf:ov:10.71.6.1"
neighbors="ov rp rr eg bd br p"
split() { name=${1%%:*}; local r=${1#*:}; from=${r%%:*} dst=${r#*:}; src=(); [ "$from" = ov ] && src=(-I 10.71.1.1); return 0; }

echo "== start =="
for f in $flows; do split "$f"; wait_for 90 "$name: $from reaches $dst" ns $from ping -c1 -W1 "${src[@]}" "$dst"; done
bfd_up() { [ "$(bgprouter cli -c "show bfd peers brief" | grep -ciw up)" = 3 ]; }
wait_for 30 "BFD is up with FRR, and with p for IPv4 and IPv6" bfd_up || cli "show bfd peers brief"
gone() { # N: the second loopback of router N is in no table
  ! { ip route show "10.72.$1.1"; ip route show vrf red "10.72.$1.1"; } | grep -q .
}
# FRR 10.2.1's eigrpd announces only one network of an interface, so router 4 has nothing to lose
for n in 1 2 3 5 6 7 8; do wait_for 30 "10.72.$n.1 is there" eval "! gone $n"; done
if [ $failed != 0 ]; then
  cli "show ip route"; cli "show ip route vrf red"; cli "show ipv6 route"; cli "show ip protocols"
  grep -E "WARN|ERROR" /run/r.log | tail -30; tail -5 /run/{ov,rp,rr,eg,bd,br,p}.log
fi
sleep 20 # databases and metrics settle

# What the neighbors and this router forget of each other's routes is in "ip monitor route".
watch() { # TAG
  local n
  mons=()
  for n in $neighbors; do ns $n ip -ts monitor route >"/run/mon.$1.$n" 2>&1 & mons+=($!); done
  ip -ts monitor route >"/run/mon.$1.r" 2>&1 & mons+=($!)
}
unwatch() { kill "${mons[@]}"; wait "${mons[@]}" 2>/dev/null; }
pings() { # TAG COUNT INTERVAL
  pids=()
  for f in $flows; do
    split "$f"
    ns $from ping -n -D -i "$3" -c "$2" -W 1 "${src[@]}" "$dst" >"/run/ping.$1.$name" 2>&1 & pids+=($!)
  done
}
count() { # TAG COUNT
  local f lost gap
  for f in $flows; do
    split "$f"
    read -r lost gap < <(awk -v all="$2" -F'[][ ]' '/icmp_seq=/ && /time=/ {n++; t=$2; if (p && t-p > g) g=t-p; p=t} END {printf "%d %d\n", all-n, g*1000}' "/run/ping.$1.$name")
    printf '    %-16s lost %4d of %d, longest gap %5d ms\n' "$name" "$lost" "$2" "$gap"
    check "$1: $name lost nothing ($lost)" [ "$lost" = 0 ]
  done
}
kept() { # TAG: nobody removed a route that carries a ping
  local n
  for n in $neighbors; do
    if grep -E "^(\[.*\] )?Deleted .*(10\.6[01]\.0\.0|2001:db8:6[01]::)/" "/run/mon.$1.$n" >/run/del; then bad "$1: $n kept the routes to our hosts"; cat /run/del
    else ok "$1: $n kept the routes to our hosts"; fi
  done
  if grep -E "Deleted .*(10\.71\.|2001:db8:71:)" "/run/mon.$1.r" >/run/del; then bad "$1: this router kept its routes"; cat /run/del; else ok "$1: this router kept its routes"; fi
}
runs() { [ "$(grep -c 'live upgrade: running' /run/r.log)" = "$1" ]; }
since() { tail -n +"$(($1 + 1))" /run/r.log; }

echo "== reload live =="
at=$(wc -l </run/r.log)
watch live; sleep 1; pings live 3000 0.01; sleep 3
cli "reload live" | tee /run/warn
check "it warns of none of these protocols" sh -c '! grep -iE "RIP|EIGRP|Babel|OSPF|IS-IS" /run/warn'
wait_for 20 "the new process runs" runs 1
wait "${pids[@]}"
sleep 45 # what nobody has confirmed is removed after at most a minute
unwatch
count live 3000; kept live
if since "$at" | grep -E "starting anew|level=ERROR|panic|stuck in active|proto=bfd.*to=Down" >/run/del; then bad "nothing starts anew"; cat /run/del; else ok "nothing starts anew"; fi
wait_for 60 "the new version is accepted" sh -c 'bgprouter cli -c "show reload live" | grep -qi accepted'

echo "== a network that goes while no protocol runs =="
pings gone 3000 0.01; sleep 2
cli "reload live" >/dev/null
sleep 0.7 # the order is carried out half a second after the answer
for n in ov:1 rp:2 rr:3 bd:5 br:6; do ns ${n%:*} ip addr del 10.72.${n#*:}.1/32 dev dum0; done
ns p ip addr del 10.72.7.1/32 dev Loopback7; ns p ip addr del 10.72.8.1/32 dev Loopback8
wait_for 20 "the new process runs" runs 2
wait "${pids[@]}"
count gone 3000
for n in 1 2 3 5 6 7 8; do
  wait_for 200 "10.72.$n.1 is withdrawn" gone $n
done
wait_for 60 "the new version is accepted" sh -c 'bgprouter cli -c "show reload live" | grep -qi accepted'

echo "== back to the old version =="
at=$(wc -l </run/r.log)
watch back; pings back 3200 0.05; sleep 2
# The trial sees a component that fails: the TFTP server's port is taken by somebody else as
# soon as the old process is gone, before the new one asks for it.
touch /run/squat
for v in "-6 -l -u ::" "-4 -l -u 0.0.0.0"; do
  (while [ -e /run/squat ]; do nc $v 69 </dev/null >/dev/null 2>&1; done) &
done
cli "reload live" >/dev/null
wait_for 20 "the new process runs" runs 3
wait_for 160 "it goes back after the trial" sh -c 'bgprouter cli -c "show reload live" | grep -qi returned'
rm /run/squat; pkill -x nc
wait "${pids[@]}"
sleep 30; unwatch
count back 3200; kept back
if since "$at" | grep -E "starting anew|panic|stuck in active|proto=bfd.*to=Down" >/run/del; then bad "nothing starts anew"; cat /run/del; else ok "nothing starts anew"; fi

echo; echo "passed: $pass  failed: $failed"
if [ $failed != 0 ]; then
  echo "-- our log"; grep -vE "level=DEBUG" /run/r.log | tail -150
  for n in ov rp rr eg bd br p; do echo "-- $n"; tail -15 /run/$n.log; done
fi
[ -n "${HOLD:-}" ] && sleep 86400
[ $failed = 0 ]
