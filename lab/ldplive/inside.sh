#!/bin/bash
# LDP through "reload live". Everything but r is FRR:
#
#   h1 -- pe1 ---- r ---- p ---- pe2 -- h2
#                  |
#                  h3
#
#   loopbacks: pe1 192.0.2.1, r 192.0.2.2, p 192.0.2.3, pe2 192.0.2.4; links 10.80.N.0/24
#   OSPF and LDP on the links, VPNv4 between pe1, r and pe2 (route reflector: pe2), hosts in
#   VRF red: 10.81.1.10, 10.81.2.10 and 10.81.3.10
#
# h1-h2 crosses r as a labelled packet both ways (r swaps toward pe2); h3-h2 starts and ends
# on r. pe1 opens the LDP connection to nobody, r opens the one to pe1 and p the one to r.
exec 2>&1
pass=0; fail=0
ok() { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
wait_for() {
  local t=$1 n=$2 end; shift 2; end=$((SECONDS+t))
  until "$@" >/dev/null 2>&1; do
    [ $SECONDS -ge $end ] && { bad "$n"; "$@" 2>&1 | head -10 | sed 's/^/    /'; diag; return 1; }
    sleep 1
  done
  ok "$n"
}
ns() { local n=$1; shift; ip netns exec "$n" "$@"; }
v() { vtysh -N "$1" -c "$2"; }
cli() { ns r bgprouter cli -c "$1"; }
diags=0
diag() {
  local n; diags=$((diags+1)); [ $diags -le 3 ] || return 0
  { cli "show mpls ldp neighbor"; cli "show mpls ldp bindings"; cli "show reload live"; ns r ip -f mpls route; ns r ip route
    for n in pe1 p; do v $n "show mpls ldp neighbor"; done
    grep -E 'WARN|ERROR|live' /var/log/r.log | tail -25; } 2>&1 | cut -c1-200 | sed 's/^/    | /'
}

echo "== start (kernel $(uname -r)) =="
modprobe mpls_router 2>/dev/null; modprobe mpls_iptunnel 2>/dev/null
[ -e /proc/sys/net/mpls ] || { echo "  FAIL  this kernel has no MPLS"; echo "LDP LIVE TEST DONE"; exit 1; }
link() { # NS_A IF_A NS_B IF_B
  ip link add tmpa type veth peer name tmpb
  ip link set tmpa netns $1 name $2; ip link set tmpb netns $3 name $4
  ns $1 ip link set $2 up; ns $3 ip link set $4 up
}
for n in pe1 r p pe2 h1 h2 h3; do
  ip netns add $n; ns $n ip link set lo up
  ns $n sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  ns $n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.lo.disable_ipv6=0
  case $n in h*) ;; *) ns $n sysctl -qw net.ipv4.ip_forward=1 net.ipv4.tcp_l3mdev_accept=1 net.mpls.platform_labels=100000 ;; esac
done
link pe1 eth1 r eth1; link r eth2 p eth1; link p eth2 pe2 eth1
link h1 eth0 pe1 ce; link h2 eth0 pe2 ce; link h3 eth0 r ce
for i in 1 2 3; do ns h$i ip link set eth0 mtu 1400; ns h$i ip addr add 10.81.$i.10/24 dev eth0; ns h$i ip route add default via 10.81.$i.1; done

frr() { # NAME N  ("IF ADDRESS")...
  local name=$1 n=$2 x; shift 2
  ns $name ip addr add 192.0.2.$n/32 dev lo
  mkdir -p /etc/frr/$name /var/run/frr/$name
  {
    echo "hostname $name"
    for x; do set -- $x
      echo "interface $1"; echo " ip ospf area 0"; echo " ip ospf network point-to-point"; echo " ip ospf hello-interval 1"; echo " ip ospf dead-interval 10"
    done
    echo "interface lo"; echo " ip ospf area 0"
    echo "router ospf"; echo " ospf router-id 192.0.2.$n"; echo " capability opaque"; echo " graceful-restart helper enable"; echo exit # "mpls ldp" is also an OSPF command
    echo "mpls ldp"; echo " router-id 192.0.2.$n"; echo " neighbor 192.0.2.2 password s3cret"
    echo " address-family ipv4"; echo "  discovery transport-address 192.0.2.$n"
    for x in $IFS_LDP; do echo "  interface $x"; done
    echo " exit-address-family"
  } >/etc/frr/$name/frr.conf
}
addr() { ns $1 ip addr add $3 dev $2; ns $1 sysctl -qw net.mpls.conf.$2.input=1; }
vrf() { # NAME N HOST-NET
  ns $1 ip link add red type vrf table 10; ns $1 ip link set red up; ns $1 ip link set ce master red; ns $1 ip addr add 10.81.$3.1/24 dev ce
  cat >>/etc/frr/$1/frr.conf <<C
router bgp 65000
 bgp router-id 192.0.2.$2
 no bgp default ipv4-unicast
 bgp cluster-id 192.0.2.$2
$4
router bgp 65000 vrf red
 address-family ipv4 unicast
  redistribute connected
  label vpn export $2$2$2
  rd vpn export 65000:$2
  rt vpn both 65000:1
  export vpn
  import vpn
C
}
nbr() { # OWN PEERS... : VPNv4 neighbors; pe2 reflects
  local own=$1 x; shift
  for x; do echo " neighbor 192.0.2.$x remote-as 65000"; echo " neighbor 192.0.2.$x update-source lo"; done
  echo " address-family ipv4 vpn"
  for x; do echo "  neighbor 192.0.2.$x activate"; [ "$own" != 4 ] || echo "  neighbor 192.0.2.$x route-reflector-client"; done
  echo " exit-address-family"
}
addr pe1 eth1 10.80.1.1/24; addr p eth1 10.80.2.3/24; addr p eth2 10.80.3.3/24; addr pe2 eth1 10.80.3.4/24
IFS_LDP="eth1" frr pe1 1 "eth1"; IFS_LDP="eth1 eth2" frr p 3 "eth1" "eth2"; IFS_LDP="eth1" frr pe2 4 "eth1"
vrf pe1 1 1 "$(nbr 1 4)"; vrf pe2 4 2 "$(nbr 4 1 2)"
for n in pe1 p pe2; do
  echo "service integrated-vtysh-config" >/etc/frr/$n/vtysh.conf
  chown -R frr:frr /etc/frr /var/run/frr
  for d in mgmtd zebra ospfd ldpd bgpd; do
    ns $n /usr/lib/frr/$d -d -N $n --log file:/var/log/frr-$n-$d.log </dev/null >/dev/null 2>&1 || echo "FAILED to start $d in $n"
  done
done
sleep 2
for n in pe1 p pe2; do vtysh -N $n -f /etc/frr/$n/frr.conf >/var/log/vtysh-$n.log 2>&1 || { echo "vtysh $n failed"; cat /var/log/vtysh-$n.log; }; done

cat >/etc/r.conf <<'C'
hostname r
ip http server [::1]:8099
router-id 192.0.2.2
ip routing
vrf definition red
 rd 65000:2
 route-target both 65000:1
mpls ldp neighbor 192.0.2.1 password s3cret
mpls ldp neighbor 192.0.2.3 password s3cret
mpls ldp session protection
interface Loopback0
 ip address 192.0.2.2 255.255.255.255
 ip ospf 1 area 0
interface eth1
 ip address 10.80.1.2 255.255.255.0
 ip ospf 1 area 0
 ip ospf network point-to-point
 ip ospf hello-interval 1
 ip ospf dead-interval 10
 mpls ip
interface eth2
 ip address 10.80.2.2 255.255.255.0
 ip ospf 1 area 0
 ip ospf network point-to-point
 ip ospf hello-interval 1
 ip ospf dead-interval 10
 mpls ip
interface ce
 vrf forwarding red
 ip address 10.81.3.1 255.255.255.0
router ospf 1
 nsf ietf
 mpls ldp sync
router bgp 65000
 bgp graceful-restart
 no bgp default ipv4-unicast
 neighbor 192.0.2.4 remote-as 65000
 neighbor 192.0.2.4 update-source Loopback0
 address-family vpnv4 unicast
  neighbor 192.0.2.4 activate
 exit-address-family
 address-family ipv4 vrf red
  redistribute connected
 exit-address-family
end
C
ns r bgprouter -config /etc/r.conf >>/var/log/r.log 2>&1 </dev/null &

up() { v $1 "show mpls ldp neighbor" | grep "192.0.2.2 " | grep -q OPERATIONAL; }
wait_for 60 "LDP: pe1 and r (MD5, r opens the connection)" up pe1
wait_for 60 "LDP: p and r (MD5, p opens the connection)" up p
wait_for 20 "the web server of r listens" sh -c "ip netns exec r ss -ltn | grep -F '[::1]:8099'"
wait_for 60 "h1 reaches h2 across r" ns h1 ping -c1 -W1 10.81.2.10
wait_for 60 "h3 reaches h2 from r" ns h3 ping -c1 -W1 10.81.2.10
wait_for 60 "h3 reaches h1 from r" ns h3 ping -c1 -W1 10.81.1.10
label() { cli "show mpls ldp bindings $1" | awk '/local binding: *label/ {print $NF; exit}'; }
L=$(label 192.0.2.4/32)
wait_for 10 "r swaps its label $L toward pe2" sh -c "ip netns exec r ip -f mpls route show $L | grep -q ' as '"
ns r tcpdump -p -c 4 -lni eth1 mpls >/tmp/cap 2>/dev/null & c=$!
sleep 1; ns h1 ping -c4 -i 0.2 10.81.2.10 >/dev/null; sleep 1; kill $c 2>/dev/null
check "the transit packets carry r's label" grep -q "label $L," /tmp/cap
[ $fail = 0 ] || { echo "  FAIL  the network is not up: nothing was measured"; echo "LDP LIVE TEST DONE"; exit 1; }
sleep 12 # databases and bindings settle

seconds() { # NEIGHBOR-NS: the uptime of its session with r in seconds
  v $1 "show mpls ldp neighbor" | awk '$2 == "192.0.2.2" {split($NF, t, ":"); print t[1]*3600 + t[2]*60 + t[3]}'
}
state() { # what must be the same before and after
  local n
  cli "show mpls ldp bindings" | grep -E 'lib entry|local binding|^ *[0-9.]+/' ; ns r ip -f mpls route show | sort; ns r ip route show vrf red | sort
  ns r ip route show | grep -v '^default' | sort
  for n in pe1 p; do v $n "show mpls ldp binding" | grep 192.0.2.2; done
}
pid() { pgrep -of 'bgprouter -config /etc/r.conf'; }
live() { cli "show reload live" | grep -qi "$1"; }
measure() { # NAME SECONDS COMMAND...: pings every 10 ms meanwhile; nothing may be lost
  local name=$1 n=$(($2 * 100)) f lost gap; shift 2
  state >/tmp/before; local u1 u2; u1=$(seconds pe1); u2=$(seconds p); local t0=$SECONDS
  for f in transit:h1:10.81.2.10 ingress:h3:10.81.2.10 php:h3:10.81.1.10; do
    IFS=: read -r f src dst <<<"$f"
    ns $src ping -n -D -i 0.01 -c $n -W 1 $dst >/tmp/ping.$f 2>&1 &
  done
  sleep 2
  "$@"
  while pgrep -x ping >/dev/null; do sleep 0.5; done
  for f in transit ingress php; do
    read -r lost gap < <(awk -F'[][ ]' -v n=$n '/icmp_seq=/ {k++; t=$2; if (p && t-p > g) g=t-p; p=t} END {printf "%d %d\n", n-k, g*1000}' /tmp/ping.$f)
    printf '    %-8s lost %4d of %d, longest gap %5d ms\n' $f $lost $n $gap
    check "$name: $f lost nothing ($lost)" [ "$lost" = 0 ]
  done
  local d=$((SECONDS - t0)) a b
  a=$(seconds pe1); b=$(seconds p)
  echo "    session uptime at FRR after ${d}s: pe1 $u1 -> $a, p $u2 -> $b"
  check "$name: pe1's session goes on" [ "${a:-0}" -ge $((u1 + d - 2)) ]
  check "$name: p's session goes on" [ "${b:-0}" -ge $((u2 + d - 2)) ]
  state >/tmp/after
  if diff /tmp/before /tmp/after >/tmp/diff; then ok "$name: labels and routes are the same, here and at FRR"
  else bad "$name: labels and routes are the same, here and at FRR"; head -20 /tmp/diff | sed 's/^/    /'; diag; fi
}

for i in 1 2; do
  echo "== reload live, $i =="
  measure "live $i" 40 eval 'cli "reload live"'
  wait_for 90 "live $i: the new version is accepted" live accepted
done
check "no label was withdrawn or given up" sh -c '! grep -E "routes did not come back|session not handed over|session down" /var/log/r.log'
grep -E 'labels confirmed|took_ms' /var/log/r.log | cut -c1-200 | sed 's/^/    /'

if [ "$RETURN" = 1 ]; then
  echo "== a version that is not healthy goes back =="
  # the address of the web server is gone: the old version has its socket, the new one gets none
  goback() {
    ns r ip -6 addr del ::1/128 dev lo
    cli "reload live"
    sleep 15; live "trial" && ok "the new version is on trial" || { bad "the new version is on trial"; cli "show reload live" | sed 's/^/    /'; }
    for _ in $(seq 1 150); do live returned && break; sleep 1; done
    ns r ip -6 addr add ::1/128 dev lo
  }
  measure "return" 170 goback
  check "the version before is back" live returned
  cli "show reload live" | sed 's/^/    /'
fi

echo "== a real change afterwards =="
ns p ip link set eth2 down
wait_for 30 "the label toward pe2 goes when its route does" sh -c "! ip netns exec r ip -f mpls route show $L | grep -q ."
ns p ip link set eth2 up; ns p ip addr replace 10.80.3.3/24 dev eth2
wait_for 60 "h1 reaches h2 again" ns h1 ping -c1 -W1 10.81.2.10
# the return is an error, and so is the web server that caused it
check "no other errors in the log" sh -c '! grep -E "panic|ERROR" /var/log/r.log | grep -vE "component=web|going back|back on this version"'
echo "LDP LIVE TEST DONE passed=$pass failed=$fail"
