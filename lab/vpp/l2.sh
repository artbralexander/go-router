#!/bin/bash
# Ethernet over MPLS in VPP: runs inside the bgplab-vpp image (bash lab/vpp/verify.sh l2).
# r1 is bgprouter with "dataplane vpp" and "mpls forwarding backend vpp"; pe2 and pe3 are
# bgprouters on the kernel dataplane, whose eBPF programs are the other implementation; p
# (FRR) is between them, with OSPF and LDP, so that frames carry two labels toward the PEs.
#
#   h1 .11 -- vpp2 \
#   w1     -- vpp3  \                       / pe2: h2 .12, w2, x2, v2, c2
#   x1     -- vpp4   r1 -- vpp1 -- p (FRR) -
#   v1     -- vpp5  /                       \ pe3: h3 .13, v3
#   red    -- vpp6 /
#   c1     -- vpp7
#   g1     -- vpp8                          (g2 at pe2, g3 at pe3)
#
#   h*   EVPN instance 10, 192.168.10.0/24, with interface BDI10 in VRF red (r1 .1, pe2 .2)
#   red  a routed host in VRF red, 192.168.30.10
#   w*   EVPN-VPWS          x*  an xconnect signalled by LDP     v*  a VPLS (LDP)
#   c*   EVPN instance 40 with "control-word", which VPP cannot add: the kernel has it, and
#        VPP hands it the labels
#   g*   bridge domain 80 of r1 joins EVPN instance 80 (g2) to VNI 10180 (g3: pe3 is a VTEP
#        for it): the kernel has it too, and VPP hands it the VXLAN packets
# Prints PASS/FAIL, or SKIP without MPLS in the kernel.
check() { n=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; failed=1; tail -8 /tmp/check.out | sed 's/^/    /'; fi; }
wait_for() { s=$1 n=$2; shift 2; e=$((SECONDS + s)); while [ $SECONDS -lt $e ]; do "$@" >/dev/null 2>&1 && break; sleep 1; done; check "$n" "$@"; }
no() { ! "$@"; }
# state prints what the parts of the path know, once after a failure
failed=
state() {
  [ -n "$failed" ] || return 0; failed=
  { cli "show dataplane"; for x in "l2vpn evpn evi 10 detail" "l2vpn evpn evi 40 detail" "l2vpn evpn mac" "l2vpn evpn vc" "l2vpn atom vc" "ip route"; do echo "r1# $x"; cli "show $x"; done
    echo "pe2:"; pe pe2 show l2vpn evpn evi 10 detail; pe pe2 show l2vpn atom vc
    $V show bridge-domain 16700010 detail; $V show l2fib all; $V show mpls tunnel; $V show mpls fib | tail -120; $V show interface; $V show errors; ip -br link
    tail -40 /tmp/router.log; } 2>&1 | cut -c1-220 | sed 's/^/    | /'
}
V="vppctl -s /run/bgprouter/vpp/cli.sock"
nsx() { local n=$1; shift; ip netns exec "$n" "$@"; }
cli() { bgprouter cli -c "$1" 2>&1; }
pe() { local n=$1; shift; nsx "$n" bgprouter cli -a "/run/$n.sock" -c "$*" 2>&1; }
cfg() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; bgprouter cli "${a[@]}" -c end 2>&1; }
mode() { cli "show dataplane" | grep "^$1 "; }
invpp() { mode "$1" | grep -qF " VPP, $2"; }
kmode() { mode "$1" | grep -qF "kernel (L2VPN attachment circuit ($2"; }
p2() { nsx "$1" ping -c 2 -i 0.3 -W 1 "${@:2}"; }
rx() { cat "/sys/class/net/$1/statistics/rx_packets"; }
# frames VPP took out of labels, and what it sent into the core (it does not count per tunnel)
vrx() { $V show interface | awk '/^[^ ]/ {t = $1 ~ /^mpls-tunnel/} t && /rx packets/ {n += $NF} END {print n + 0}'; }
vtx() { $V show interface host-veth1 | awk '/tx packets/ {n = $NF; exit} END {print n + 0}'; }
export V; export -f nsx cli pe mode invpp kmode p2

if [ ! -d /proc/sys/net/mpls ]; then echo "SKIP: this kernel has no MPLS"; exit 0; fi
[ -e /dev/vhost-net ] || mknod /dev/vhost-net c 10 238
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv4.ip_forward=1

link() { # NS_A IF_A NS_B IF_B MTU ("-": the container's own namespace)
  ip link add tmpa mtu $5 type veth peer name tmpb mtu $5
  for x in "tmpa $1 $2" "tmpb $3 $4"; do
    set -- $x
    if [ "$2" = - ]; then ip link set $1 name $3; ip link set $3 up; ethtool -K $3 tx off >/dev/null
    else ip link set $1 netns $2 name $3; nsx $2 ip link set $3 up; nsx $2 ethtool -K $3 tx off >/dev/null; fi
  done
}
for n in p pe2 pe3 h1 h2 h3 w1 w2 x1 x2 v1 v2 v3 red c1 c2 g1 g2 g3; do ip netns add $n; nsx $n ip link set lo up; done
for n in p pe2 pe3; do nsx $n sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0; done
link - veth1 p to-r1 1600; link pe2 eth0 p to-pe2 1600; link pe3 eth0 p to-pe3 1600
i=1; for s in to-r1 to-pe2 to-pe3; do nsx p ip addr add 10.1.$i.2/30 dev $s; i=$((i + 1)); done
i=2; for h in h1 w1 x1 v1 red c1 g1; do link - veth$i $h eth0 1500; i=$((i + 1)); done
i=1; for h in h2 w2 x2 v2 c2 g2; do link pe2 eth$i $h eth0 1500; i=$((i + 1)); done
link pe3 eth1 h3 eth0 1500; link pe3 eth2 v3 eth0 1500; link pe3 eth3 g3 eth0 1500
host() { nsx $1 ip link set eth0 address $3; nsx $1 ip addr add $2/24 dev eth0; [ -z "$4" ] || nsx $1 ip route add default via $4; }
host h1 192.168.10.11 02:aa:00:00:01:01 192.168.10.1
host h2 192.168.10.12 02:aa:00:00:01:02 192.168.10.1
host h3 192.168.10.13 02:aa:00:00:01:03 192.168.10.1
host red 192.168.30.10 02:aa:00:00:03:01 192.168.30.1
host w1 192.168.40.1 02:aa:00:00:04:01; host w2 192.168.40.2 02:aa:00:00:04:02
host x1 192.168.50.1 02:aa:00:00:05:01; host x2 192.168.50.2 02:aa:00:00:05:02
host v1 192.168.60.1 02:aa:00:00:06:01; host v2 192.168.60.2 02:aa:00:00:06:02; host v3 192.168.60.3 02:aa:00:00:06:03
host c1 192.168.70.1 02:aa:00:00:07:01; host c2 192.168.70.2 02:aa:00:00:07:02
host g1 192.168.80.1 02:aa:00:00:08:01; host g2 192.168.80.2 02:aa:00:00:08:02; host g3 192.168.80.3 02:aa:00:00:08:03

nsx p ip addr add 10.255.0.10/32 dev lo
nsx p sysctl -qw net.mpls.platform_labels=100000
for i in lo to-r1 to-pe2 to-pe3; do nsx p sysctl -qw net.mpls.conf.$i.input=1; done
mkdir -p /run/p; cat >/run/p/frr.conf <<'CFG'
hostname p
interface to-r1
 ip ospf network point-to-point
interface to-pe2
 ip ospf network point-to-point
interface to-pe3
 ip ospf network point-to-point
router ospf
 ospf router-id 10.255.0.10
 network 10.0.0.0/8 area 0
mpls ldp
 router-id 10.255.0.10
 address-family ipv4
  discovery transport-address 10.255.0.10
  interface to-r1
  interface to-pe2
  interface to-pe3
 exit-address-family
CFG
chown -R frr:frr /run/p
for dm in zebra ospfd ldpd; do
  nsx p /usr/lib/frr/$dm -d -N p -i /run/p/$dm.pid --vty_socket /run/p -z /run/p/zserv.api -f /run/p/frr.conf >/tmp/p-$dm.log 2>&1
done
# a daemon that lost a line of the file gets it again
i=0; until vtysh --vty_socket /run/p -f /run/p/frr.conf >/tmp/p-vtysh.log 2>&1 || [ $i -ge 20 ]; do sleep 0.5; i=$((i + 1)); done

base() { # N CORE: what the PEs have in common
  cat <<CFG
hostname pe$1
router-id 10.255.0.$1
vrf definition red
 rd 65000:10$1
 route-target both 65000:100
!
interface Loopback0
 ip address 10.255.0.$1 255.255.255.255
 ip ospf 1 area 0
!
interface $2
 ip address 10.1.$1.1 255.255.255.252
 mtu 1600
 ip ospf network point-to-point
 ip ospf 1 area 0
 mpls ip
!
router ospf 1
!
mpls ldp router-id 10.255.0.$1
!
router bgp 65000
CFG
  for n in 1 2 3; do [ $n = $1 ] || printf ' neighbor 10.255.0.%s remote-as 65000\n neighbor 10.255.0.%s update-source Loopback0\n' $n $n; done
  echo " address-family l2vpn evpn"
  for n in 1 2 3; do [ $n = $1 ] || echo "  neighbor 10.255.0.$n activate"; done
  printf ' exit-address-family\n!\nl2vpn evpn instance 10 vlan-based\n encapsulation mpls\n route-target both 65000:10\n!\nl2vpn vfi context CUST\n vpn id 60\n'
  for n in 1 2 3; do [ $n = $1 ] || echo " member 10.255.0.$n encapsulation mpls"; done
  echo "!"
}
wire() { # SOURCE TARGET IF
  printf 'l2vpn evpn instance 30 point-to-point\n encapsulation mpls\n route-target both 65000:30\n vpws context W\n  service target %s source %s\n  member %s\n!\n' $2 $1 $3
}
cwinst() { printf 'l2vpn evpn instance 40 vlan-based\n encapsulation mpls\n route-target both 65000:40\n control-word\n!\nbridge-domain 40\n member %s\n member evpn-instance 40\n!\n' $1; }
inst80() { printf 'l2vpn evpn instance 80 vlan-based\n encapsulation mpls\n route-target both 65000:80\n!\nbridge-domain 80\n member %s\n member evpn-instance 80\n%s!\n' $1 "$2"; }
vni80() { printf 'l2vpn evpn\n vtep source %s\n vni 10180\n  route-target both 65000:10180\n%s!\n' $1 "$2"; }
bd() { printf 'bridge-domain 10\n member %s\n member evpn-instance 10\n!\nbridge-domain 60\n member %s\n member vfi CUST\n!\n' $1 $2; }
{ echo "dataplane vpp"; for i in 1 2 3 4 5 6 7 8; do echo " port vpp$i af-packet veth$i"; done
  echo "!"; echo "mpls forwarding backend vpp"
  base 1 vpp1; wire 1 2 vpp3; cwinst vpp7; bd vpp2 vpp5
  vni80 10.255.0.1 ""; inst80 vpp8 " member vni 10180
"
  cat <<'CFG'
interface BDI10
 vrf forwarding red
 ip address 192.168.10.1 255.255.255.0
!
interface vpp6
 vrf forwarding red
 ip address 192.168.30.1 255.255.255.0
!
interface vpp4
 xconnect 10.255.0.2 7 encapsulation mpls
!
CFG
} >/tmp/r1.cfg
{ echo "api socket /run/pe2.sock"; base 2 eth0; wire 2 1 eth2; cwinst eth5; bd eth1 eth4; inst80 eth6 ""
  printf 'interface BDI10\n vrf forwarding red\n ip address 192.168.10.2 255.255.255.0\n!\ninterface eth3\n xconnect 10.255.0.1 7 encapsulation mpls\n!\n'; } >/tmp/pe2.cfg
{ echo "api socket /run/pe3.sock"; base 3 eth0; bd eth1 eth2; vni80 10.255.0.3 "  member interface eth3
"; } >/tmp/pe3.cfg
for n in 2 3; do mkdir -p /etc/pe$n; cp /tmp/pe$n.cfg /etc/pe$n/pe.cfg; nsx pe$n bgprouter -config /etc/pe$n/pe.cfg >/tmp/pe$n.log 2>&1 & done
mkdir -p /etc/r1; cp /tmp/r1.cfg /etc/r1/r.cfg
bgprouter -config /etc/r1/r.cfg >/tmp/router.log 2>&1 &
rpid=$!

echo "== Control plane =="
wait_for 60 "r1 runs with VPP" bash -c '$V show version'
if ! kill -0 $rpid; then echo "  FAIL  r1 does not start"; tail -5 /tmp/router.log; exit 1; fi
wait_for 90 "LDP between r1 and p (FRR), through VPP's port" bash -c 'cli "show mpls ldp neighbor" | grep -q Oper'
for n in 2 3; do
  wait_for 90 "pe$n: BGP with r1" bash -c "pe pe$n show bgp summary | grep '^10.255.0.1 ' | grep -qvE 'Idle|Active|Connect|Open'"
done
wait_for 60 "r1: both PEs of instance 10 have transport labels" bash -c '[ "$(cli "show l2vpn evpn evi 10 detail" | grep -c "transport labels [0-9]")" -ge 2 ]'

if ! cli "show mpls ldp neighbor" | grep -q Oper; then # nothing below can work
  tail -30 /tmp/router.log | cut -c1-240; cli "show dataplane"; cli "show ip ospf neighbor"; cat /tmp/p-*.log
  vtysh --vty_socket /run/p -c "show ip ospf neighbor" -c "show mpls ldp neighbor"; exit 1
fi
echo "== Where each service runs =="
check "vpp1, the core, is VPP's" bash -c 'mode vpp1 | grep -q " VPP" && ! mode vpp1 | grep -q kernel'
check "vpp2 is in bridge-domain 10 in VPP" invpp vpp2 "bridge-domain 10"
check "vpp3 (VPWS) and vpp4 (xconnect) are point-to-point services in VPP" bash -c 'invpp vpp3 "point-to-point service" && invpp vpp4 "point-to-point service"'
check "vpp5 (VPLS) is in bridge-domain 60 in VPP" invpp vpp5 "bridge-domain 60"
check "vpp7 is in the kernel, because of the control word" kmode vpp7 "a control word, which VPP can remove but not add"
# l2bd10 is the mirror of VPP's interface BDI10; a device is a pair, NAMEi and NAMEo
kdevs() { ip -o link | grep -oE '^[0-9]+: l2[a-z]+[0-9]+' | sed 's/.*: //; s/^l2et.*/l2et/; s/^l2pw.*/l2pw/' | sort -u | tr '\n' ' '; }
check "vpp8 is in the kernel, because of the VNI" kmode vpp8 "vni 10180 is bridged with the other members"
check "the kernel of r1 has devices of instances 40 and 80 only" bash -c 'echo "devices: $1"; [ "$1" = "l2bd10 l2bd40 l2bd80 l2eb40 l2eb80 l2et l2ev40 l2ev80 " ]' - "$(kdevs)"

traffic() { # LABEL SECONDS: every service, both ways
  wait_for $2 "$1 EVPN: h1 -> h2" p2 h1 192.168.10.12
  wait_for 30 "$1 EVPN: h3 -> h1" p2 h3 192.168.10.11
  wait_for 30 "$1 VPWS: w1 -> w2 and back" bash -c 'p2 w1 192.168.40.2 && p2 w2 192.168.40.1'
  wait_for 60 "$1 xconnect: x1 -> x2 and back" bash -c 'p2 x1 192.168.50.2 && p2 x2 192.168.50.1'
  wait_for 60 "$1 VPLS: v1 -> v2, v3 -> v1" bash -c 'p2 v1 192.168.60.2 && p2 v3 192.168.60.1'
  wait_for 60 "$1 control word, through VPP and the kernel: c1 -> c2 and back" bash -c 'p2 c1 192.168.70.2 && p2 c2 192.168.70.1'
  wait_for 60 "$1 VXLAN and EVPN over MPLS joined: g1, g2 (MPLS) and g3 (VXLAN) reach each other" bash -c 'p2 g1 192.168.80.2 && p2 g1 192.168.80.3 && p2 g2 192.168.80.3 && p2 g3 192.168.80.2'
}
echo "== Traffic =="
traffic "" 60
check "full size frames cross" bash -c 'for x in "h1 192.168.10.12" "h2 192.168.10.11" "w1 192.168.40.2" "x2 192.168.50.1" "v1 192.168.60.3" "c1 192.168.70.2"; do set -- $x; nsx $1 ping -c 2 -i 0.2 -W 1 -M do -s 1472 $2 || exit 1; done'
# 100 pings of each service: VPP's tunnels count them, the kernel does not see them
forwarded() { # NAME FROM TO PORT
  $V show errors >/dev/null
  local a=$(vrx) b=$(vtx) c=$(rx $4) d=$(rx vpp1) o
  o=$(nsx $2 ping -q -c 100 -i 0.02 -W 2 $3)
  a=$(($(vrx) - a)) b=$(($(vtx) - b)) c=$(($(rx $4) - c)) d=$(($(rx vpp1) - d))
  check "$1: 100 pings, none lost, none twice" bash -c 'echo "$1"; echo "$1" | grep -q "100 received, 0%" && ! echo "$1" | grep -q duplicates' - "$o"
  check "$1: VPP sent $b frames into the core and took $a out of labels, the kernel saw $c and $d" [ $a -ge 100 -a $b -ge 100 -a $c -lt 30 -a $d -lt 50 ]
}
forwarded "EVPN" h1 192.168.10.12 vpp2
forwarded "VPWS" w1 192.168.40.2 vpp3
forwarded "xconnect" x1 192.168.50.2 vpp4
forwarded "VPLS" v1 192.168.60.3 vpp5
check "the router's counters have what was received" bash -c 'cli "show l2vpn atom vc detail" >/tmp/vc; grep "transit packet totals" /tmp/vc; awk "/transit packet totals/ {r = \$5 + 0; if (r > 100 && /not counted by VPP/) n++} END {exit n < 2}" /tmp/vc'

state
echo "== Flooding, once to each and not back into the core =="
flood() { # NAME FROM ADDRESS
  o=$(nsx $2 busybox arping -b -c 10 -w 12 -I eth0 $3 2>&1)
  check "$1" bash -c 'echo "$1"; [ "$(echo "$1" | grep -c "reply from")" = 10 ]' - "$o"
}
flood "a broadcast of h1 reaches h3 once" h1 192.168.10.13
flood "a broadcast of h2 reaches h3 once: r1 does not send it on" h2 192.168.10.13
flood "a broadcast of h2 reaches h1 once" h2 192.168.10.11
flood "VPLS: a broadcast of v2 reaches v3 once" v2 192.168.60.3
flood "VPLS: a broadcast of v1 reaches v2 once" v1 192.168.60.2
flood "a broadcast of g3 (VXLAN) reaches g2 (MPLS) once" g3 192.168.80.2
flood "a broadcast of g2 (MPLS) reaches g3 (VXLAN) once" g2 192.168.80.3

echo "== MAC addresses =="
m1=02:aa:00:00:01:01 m2=02:aa:00:00:01:02
wait_for 20 "pe2 has h1's address behind r1" bash -c "pe pe2 show l2vpn evpn mac | grep $m1 | grep -q 10.255.0.1"
wait_for 20 "r1 has h2's address behind pe2, and VPP too, on a tunnel" bash -c "cli 'show l2vpn evpn mac' | grep $m2 | grep -q 10.255.0.2 && \$V show l2fib all | grep $m2 | grep -q mpls-tunnel"
check "nothing is learned from the core" bash -c '! $V show l2fib all | grep 02:aa:00:00:01 | grep -v "mpls-tunnel\|host-veth2"'
check "VPLS learns from its pseudowires" bash -c '$V show l2fib all | grep 02:aa:00:00:06:03 | grep -q mpls-tunnel'
roam() { # NS: 192.168.10.50 with its address is in this namespace now
  for n in h1 h2; do nsx $n ip link del roam 2>/dev/null; done
  nsx $1 ip link add link eth0 name roam address 02:bb:00:00:00:50 type macvlan mode bridge
  nsx $1 sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_filter=0
  nsx $1 ip addr add 192.168.10.50/32 dev roam; nsx $1 ip link set roam up
  nsx $1 ip route add 192.168.10.13/32 dev roam src 192.168.10.50
  nsx $1 ping -c 2 -i 0.3 -W 1 -I 192.168.10.50 192.168.10.13 >/dev/null
}
for x in "h2 pe2" "h1 r1" "h2 pe2"; do
  set -- $x; roam $1
  wait_for 20 "a host moves to $2: h3 reaches it" p2 h3 192.168.10.50
done
wait_for 20 "and r1 has it behind pe2" bash -c "cli 'show l2vpn evpn mac' | grep 02:bb:00:00:00:50 | grep -q 10.255.0.2"
nsx h2 ip link del roam

echo "== Routing in the instance (BDI10) =="
wait_for 20 "h1 -> its gateway" p2 h1 192.168.10.1
wait_for 20 "h2 -> the gateway, across the core" p2 h2 192.168.10.1
wait_for 20 "h1 -> pe2's address" p2 h1 192.168.10.2
wait_for 20 "h2 -> red, routed by r1" p2 h2 192.168.30.10
forwarded "routed" red 192.168.10.12 vpp6
wait_for 20 "red -> h1" p2 red 192.168.10.11

echo "== Changes =="
out=$(cfg "l2vpn evpn instance 10 vlan-based" "control-word")
wait_for 20 "instance 10 with control-word: vpp2 goes to the kernel" kmode vpp2 "a control word"
nsx pe2 bgprouter cli -a /run/pe2.sock -c "configure terminal" -c "l2vpn evpn instance 10 vlan-based" -c "control-word" -c end >/dev/null 2>&1
wait_for 60 "h1 -> h2 through the kernel" p2 h1 192.168.10.12
wait_for 20 "h2 -> the gateway" p2 h2 192.168.10.1
check "VPWS stays in VPP and works" bash -c 'invpp vpp3 "point-to-point service" && p2 w1 192.168.40.2'
cfg "l2vpn evpn instance 10 vlan-based" "no control-word" >/dev/null
wait_for 20 "back in VPP: vpp2" invpp vpp2 "bridge-domain 10"
wait_for 40 "pe2 wants a control word, which VPP cannot add: r1 says so" bash -c 'cli "show l2vpn evpn evi 10 detail" | grep -q "asks for a control word"'
wait_for 40 "h1 -> h3, which does not" p2 h1 192.168.10.13
nsx pe2 bgprouter cli -a /run/pe2.sock -c "configure terminal" -c "l2vpn evpn instance 10 vlan-based" -c "no control-word" -c end >/dev/null 2>&1
wait_for 60 "h1 -> h2 again" p2 h1 192.168.10.12
wait_for 20 "h2 -> the gateway again" p2 h2 192.168.10.1

state
echo "== VPP is killed =="
errs=$(grep -c 'level=ERROR' /tmp/router.log); grep 'level=ERROR' /tmp/router.log | head -5 | cut -c1-240 | sed 's/^/    log: /'
check "no errors in r1's log until now" [ "$errs" = 0 ]
kill -9 "$(pidof vpp)"; sleep 3
wait_for 60 "VPP is back" bash -c '$V show version'
wait_for 90 "LDP is back" bash -c 'cli "show mpls ldp neighbor" | grep -q Oper'
traffic "after it," 120
wait_for 30 "after it, h2 -> red, routed by r1" p2 h2 192.168.30.10

state
echo "== Everything removed =="
cfg "no bridge-domain 10" "no bridge-domain 40" "no bridge-domain 60" "no bridge-domain 80" "no l2vpn evpn instance 80" "no l2vpn evpn" "no l2vpn vfi context CUST" "no l2vpn evpn instance 10" "no l2vpn evpn instance 30" "no l2vpn evpn instance 40" \
  "no interface BDI10" "interface vpp4" "no xconnect" >/tmp/removed
wait_for 30 "VPP has no tunnel, no bridge domain and no address left" bash -c '! $V show mpls tunnel | grep -q mpls-tunnel && ! $V show bridge-domain | grep -qE "^ *16[0-9]{6}" && ! $V show l2fib all | grep -q 02:aa'
wait_for 10 "the kernel has none of the devices" bash -c '! ip -o link | grep -qE "l2(ev|eb|bd|pw|et|es)[0-9]"'
check "the configuration was accepted" bash -c 'cat /tmp/removed; ! grep -q "^% Configuration rejected" /tmp/removed'

echo "== API against VPP 26.10 =="
out=$(VPP_API_SOCK=/run/bgprouter/vpp/api.sock VPP_CLI_SOCK=/run/bgprouter/vpp/cli.sock vpptest -test.run 'TestVPPL2Live$' -test.v -test.count=1 2>&1)
check "TestVPPL2Live" bash -c 'echo "$1"; echo "$1" | grep -q "^--- PASS: TestVPPL2Live"' - "$out"

echo "== Daemon =="
check "r1 never restarted" kill -0 $rpid
check "no errors in the PEs' logs" no grep -hE 'level=ERROR|panic' /tmp/pe2.log /tmp/pe3.log
check "the only error in r1's log is VPP's death" bash -c "! grep 'level=ERROR' /tmp/router.log | grep -v 'vpp exited: signal: killed'"
grep -E 'level=(WARN|ERROR)' /tmp/router.log | head -15 | cut -c1-240 | sed 's/^/    log: /'
if [ -n "$HOLD" ]; then sleep infinity; fi
