#!/bin/bash
# EVPN over SRv6 (RFC 9252, RFC 9819) with real packets: three PEs around a router that knows
# nothing of EVPN. Runs inside the VM: bash lab/srv6/vm.sh evpn.sh
#
#   srv ==bond0==  r1 --\
#         \======  r2 --- p --- r3 -- h1 (instance 10)
#   sa ----------  r1             | \-- h2 (instance 20, another subnet)
#   w1 ----------  r1             \---- h3 (a routed port of vrf red), w2 (service to w1)
#
#   z -- x, where x has a link to p inside the domain and links to r1 and p outside of it.
#   Instance 10 is 192.168.10.0/24 with the anycast gateway .254; r2 has micro-SIDs.
set +e
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass+1)); }
bad() { echo "  FAIL  $*"; fail=$((fail+1)); }
check() { local n=$1; shift; if "$@" >/tmp/last 2>&1; then ok "$n"; else bad "$n"; sed 's/^/        /' /tmp/last | tail -12; fi; }
refute() { local n=$1; shift; if "$@" >/tmp/last 2>&1; then bad "$n"; sed 's/^/        /' /tmp/last | tail -12; else ok "$n"; fi; }
wait_for() { local s=$1 n=$2; shift 2; local e=$((SECONDS+s)); while [ $SECONDS -lt $e ]; do "$@" >/tmp/last 2>&1 && { ok "$n"; return 0; }; sleep 1; done; bad "$n (after $s s)"; sed 's/^/        /' /tmp/last | tail -12; return 1; }
section() { echo "== $* =="; }
N() { local n=$1; shift; ip netns exec "$n" "$@"; }

link() { ip -n $1 link add $2 mtu ${5:-1500} type veth peer name $4 netns $3 mtu ${5:-1500}; ip -n $1 link set $2 up; ip -n $3 link set $4 up; }
for n in r1 r2 r3 p srv sa h1 h2 h3 w1 w2 x z; do
  ip netns add $n; ip -n $n link set lo up
  N $n sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.icmp_echo_ignore_broadcasts=1
done
for i in 1 2 3; do link r$i eth0 p eth$i 1600; done
link r1 eth1 srv s-a; link r2 eth1 srv s-b; link r1 eth2 sa e0; link r1 eth3 w1 e0
link r3 eth1 h1 e0; link r3 eth2 h2 e0; link r3 eth3 h3 e0; link r3 eth4 w2 e0
link x in p eth8 1600; link x r1 r1 eth9 1600; link x out p eth9 1600; link z e0 x z
N srv sh -c 'ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4
  for i in s-a s-b; do ip link set $i down; ip link set $i master bond0; ip link set $i up; done; ip link set bond0 up'
host() { ip -n $1 addr add $3/24 dev $2; [ -z "$4" ] || ip -n $1 route add default via $4; }
host srv bond0 192.168.10.10 192.168.10.254; host sa e0 192.168.10.11 192.168.10.254; host h1 e0 192.168.10.21 192.168.10.254
host h2 e0 192.168.20.22 192.168.20.254; host h3 e0 192.168.30.23 192.168.30.1; host w1 e0 192.168.40.1; host w2 e0 192.168.40.2
host z e0 10.66.6.6; ip -n x addr add 10.66.6.1/24 dev z; ip -n z route add 10.66.7.0/24 via 10.66.6.1
ip -n x addr add 2001:db8:28::2/64 dev in; ip -n x addr add 2001:db8:19::2/64 dev r1; ip -n x addr add 2001:db8:29::2/64 dev out
for n in r1 r2 r3 p x; do N $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; done

mkdir -p /etc/go
common() { # NAME N
  cat <<X
hostname $1
router-id 10.255.0.$2
fabric forwarding anycast-gateway-mac 0200.5e00.0001
interface Loopback0
 ip address 10.255.0.$2 255.255.255.255
 ipv6 address 2001:db8:ffff::$2/128
 ip router isis
router isis
 net 49.0001.0000.0000.000$2.00
 is-type level-2-only
 hostname $1
segment-routing srv6
X
}
core() { # IF NET N
  cat <<X
interface $1
 mtu 1600
 ip address 10.9.$2.$3 255.255.255.0
 ipv6 address 2001:db8:$2::$3/64
 ip router isis
 isis network point-to-point
 isis hello-interval 1
 segment-routing srv6
X
}
pe() { # N LOCATOR FORMAT
  local i
  common r$1 $1; core eth0 $1 1
  cat <<X
vrf definition red
 rd 65000:10$1
 route-target both 65000:100
interface BDI10
 vrf forwarding red
 ip address 192.168.10.254 255.255.255.0
 fabric forwarding mode anycast-gateway
segment-routing srv6
 encapsulation source-address 2001:db8:ffff::$1
 locators
  locator MAIN
$([ -z "$3" ] && echo "   prefix $2 block-len 32 node-len 16" || printf '   format %s\n   prefix %s\n' "$3" "$2")
router isis
 segment-routing srv6 locator MAIN
router bgp 65000
X
  for i in 1 2 3; do [ $i = $1 ] || printf ' neighbor 2001:db8:ffff::%s remote-as 65000\n neighbor 2001:db8:ffff::%s update-source Loopback0\n neighbor 2001:db8:ffff::%s timers 3 9\n' $i $i $i; done
  echo " address-family l2vpn evpn"
  for i in 1 2 3; do [ $i = $1 ] || printf '  neighbor 2001:db8:ffff::%s activate\n  neighbor 2001:db8:ffff::%s encapsulation-type srv6\n' $i $i; done
  cat <<X
 address-family ipv4 vrf red
  advertise l2vpn evpn
  redistribute connected
  segment-routing srv6 locator MAIN
l2vpn evpn instance 10 vlan-based
 encapsulation srv6
 segment-routing srv6 locator MAIN
X
}
seg() { # PREFERENCE
  cat <<X
interface eth1
 channel-group 1 mode active
interface po1
 evpn ethernet-segment 1
port-channel 1 lacp rate fast
l2vpn evpn
 ethernet-segment delay-restore time 5
l2vpn evpn ethernet-segment 1
 identifier type 3 system-mac 0200.0000.ee01
 df-election algorithm preference
 df-election preference $1
X
}
svc() { # PORT TARGET SOURCE
  cat <<X
l2vpn evpn instance 30 point-to-point
 encapsulation srv6
 segment-routing srv6 locator MAIN
 vpws context SOLO
  service target $2 source $3
  member $1
X
}
{ common p 9; for i in 1 2 3; do core eth$i $i 9; done
  printf 'interface eth8\n mtu 1600\n ipv6 address 2001:db8:28::1/64\n segment-routing srv6\ninterface eth9\n mtu 1600\n ipv6 address 2001:db8:29::1/64\n'; } > /etc/go/p.cfg
{ pe 1 fc00:0:1::/48; seg 200; svc eth3 302 301
  printf 'interface eth9\n mtu 1600\n ipv6 address 2001:db8:19::1/64\nbridge-domain 10\n member po1\n member eth2\n member evpn-instance 10\n'; } > /etc/go/r1.cfg
{ pe 2 fcbb:bb00:2::/48 usid-f3216; seg 100; printf 'bridge-domain 10\n member po1\n member evpn-instance 10\n'; } > /etc/go/r2.cfg
{ pe 3 fc00:0:3::/48; svc eth4 301 302
  cat <<X
interface eth3
 vrf forwarding red
 ip address 192.168.30.1 255.255.255.0
interface BDI20
 vrf forwarding red
 ip address 192.168.20.254 255.255.255.0
l2vpn evpn instance 20 vlan-based
 encapsulation srv6
 segment-routing srv6 locator MAIN
bridge-domain 10
 member eth1
 member evpn-instance 10
bridge-domain 20
 member eth2
 member evpn-instance 20
X
} > /etc/go/r3.cfg

start_go() {
  mkdir -p /etc/go/$1 /tmp/run/$1; [ -f /etc/go/$1/router.cfg ] || cp /etc/go/$1.cfg /etc/go/$1/router.cfg
  ip netns exec $1 unshare -m -u sh -c "hostname $1; mount --make-rprivate / 2>/dev/null; mkdir -p /run/bgprouter; mount --bind /tmp/run/$1 /run/bgprouter; exec /lab/bgprouter -config /etc/go/$1/router.cfg" >>/tmp/$1.log 2>&1 </dev/null &
  echo $! > /tmp/$1.pid
}
G() { local r=$1; shift; local a=(); for c in "$@"; do a+=(-c "$c"); done; nsenter -t $(cat /tmp/$r.pid) -m -n /lab/bgprouter cli "${a[@]}"; }
has() { local r=$1 c=$2; shift 2; G $r "$c" | tee /tmp/has | grep -qE -- "$*" || { cat /tmp/has; return 1; }; }
hasnot() { local r=$1 c=$2; shift 2; G $r "$c" >/tmp/has; [ -s /tmp/has ] && ! grep -E -- "$*" /tmp/has; }
conf() { local r=$1; shift; G $r "configure terminal" "$@" "end"; }
png() { N $1 ping -c2 -i0.2 -W1 ${3:-} $2; }
srvmac=$(N srv cat /sys/class/net/bond0/address)
evi() { G $1 "show l2vpn evpn evi 10 detail"; }
mac() { G r3 "show l2vpn evpn mac" | grep "$srvmac" | tee /tmp/has; }
both() { mac | grep 'ffff::1' | grep -q 'ffff::2'; }
# bum FROM DEV: 50 broadcasts of a host; each other host of instance 10 gets every one once,
# the sender and instance 20 none
bum() {
  local h bad= out= p=() want i f="ether broadcast and icmp and src $3"
  for h in srv:s-a srv:s-b sa:e0 h1:e0 h2:e0; do N ${h%:*} tcpdump -Q in -p -lni ${h#*:} "$f" > /tmp/c-$h 2>/dev/null & p+=($!); done
  sleep 1; N $1 ping -b -q -c 50 -i 0.02 -W 1 192.168.10.255 >/dev/null 2>&1; sleep 1; kill -INT ${p[@]} 2>/dev/null; wait ${p[@]}
  cat /tmp/c-srv:s-a /tmp/c-srv:s-b > /tmp/c-srv; mv /tmp/c-sa:e0 /tmp/c-sa; mv /tmp/c-h1:e0 /tmp/c-h1; mv /tmp/c-h2:e0 /tmp/c-h2
  for h in srv sa h1 h2; do
    i=$(grep -c "echo request" /tmp/c-$h); out="$out $h:$i"; want=50; { [ $h = $1 ] || [ $h = h2 ]; } && want=0
    [ $i = $want ] || bad=1
  done
  echo "counted:$out"; [ -z "$bad" ]
}
bums() { check "$1: broadcasts of srv: everyone once, none back" bum srv bond0 192.168.10.10; check "$1: of sa" bum sa e0 192.168.10.11; check "$1: of h1" bum h1 e0 192.168.10.21; }
cap() { local n=$1 i=$2 f=$3; shift 3; N $n timeout 4 tcpdump -lnevi $i "$f" > /tmp/cap 2>/dev/null & local t=$!; sleep 1; "$@" >/dev/null 2>&1; wait $t; cat /tmp/cap; }

section "control plane"
for r in p r1 r2 r3; do start_go $r; done
for r in r1 r2 r3; do wait_for 90 "$r: instance 10 is up, with two other PEs" bash -c "$(declare -f G); [ \$(G $r 'show l2vpn evpn evi 10 detail' | grep -c 'PE 2001.*via') = 2 ]"; done
wait_for 60 "the bond has one partner on both links" sh -c "[ \$(ip netns exec srv cat /sys/class/net/s-a/bonding_slave/ad_partner_oper_port_state /sys/class/net/s-b/bonding_slave/ad_partner_oper_port_state | awk 'int(\$1/16)%4==3' | wc -l) = 2 ]"
G r3 "show l2vpn evpn summary" "show l2vpn evpn evi 10 detail" "show segment-routing srv6 sid"
check "SIDs of the instance: End.DT2U and End.DT2M" bash -c "$(declare -f G); G r1 'show segment-routing srv6 sid' | grep -q 'End.DT2U' && G r1 'show segment-routing srv6 sid' | grep -q 'End.DT2M'"
check "and micro-SIDs at r2" has r2 "show segment-routing srv6 sid" "uDT2M"

section "layer 2"
wait_for 60 "h1 to srv" png h1 192.168.10.10
wait_for 30 "h1 to sa" png h1 192.168.10.11
wait_for 30 "srv to h1" png srv 192.168.10.21
wait_for 30 "sa to srv" png sa 192.168.10.10
wait_for 30 "r3 knows srv behind both PEs" both
check "frames of 1500 bytes" png h1 192.168.10.11 "-M do -s 1472"
cap p eth1 "ip6 proto 143" N h1 ping -c3 -i0.2 192.168.10.11 | head -4
check "on the wire: Ethernet in IPv6, to a SID, without a routing header" sh -c "grep -q 'next-header Ethernet (143).*' /tmp/cap && grep -q '> fc00:0:1:' /tmp/cap && ! grep -qi 'srcrt\|RT6' /tmp/cap"
bums "both PEs"
lost() { N h1 ping -q -c 300 -i 0.01 -W2 192.168.10.10 | tee /tmp/p | grep " 0% packet loss"; }
check "300 pings, none lost" lost

section "routing: type 5 routes and symmetric IRB"
wait_for 60 "r1: h3's subnet has the SID of r3's vrf" sh -c "ip -n r1 route show vrf red 192.168.30.0/24 | tee /dev/stderr | grep -q 'dst fc00:0:3:'"
wait_for 30 "sa to its gateway" png sa 192.168.10.254
wait_for 60 "sa to h3" png sa 192.168.30.23
wait_for 30 "h3 to sa" png h3 192.168.10.11
wait_for 60 "sa to h2, in another instance" png sa 192.168.20.22
wait_for 30 "h2 to srv" png h2 192.168.10.10
wait_for 30 "r3: srv's host route goes to both PEs" sh -c "[ \$(ip -n r3 route show vrf red 192.168.10.10 | tee /dev/stderr | grep -c 'dst fc') = 2 ]"

section "point-to-point service"
wait_for 60 "w1 to w2" png w1 192.168.40.2
check "frames of 1500 bytes" png w1 192.168.40.2 "-M do -s 1472"
G r3 "show l2vpn evpn vc" "show l2vpn evpn evi 30 detail"
check "r3 shows the SID, End.DX2 at r1" bash -c "$(declare -f G); s=\$(G r1 'show segment-routing srv6 sid' | awk '/End.DX2/ {print \$1; exit}'); [ -n \"\$s\" ] && G r3 'show l2vpn evpn evi 30 detail' | grep -q \"SID \$s\""
ip -n w1 link set e0 down
wait_for 20 "w1's link is down: r3 hears of it" has r3 "show l2vpn evpn vc" "SOLO .* down "
ip -n w1 link set e0 up
wait_for 30 "and up" png w1 192.168.40.2

section "the border"
SM=$(G r1 "show segment-routing srv6 sid" | awk '/End.DT2M/ {print $1; exit}'); SW=$(G r1 "show segment-routing srv6 sid" | awk '/End.DX2/ {print $1; exit}')
echo "r1: floods $SM, service $SW"
# inject SID IF GW HOST: x puts z's frame to a SID; does it come out at the host?
inject() {
  ip -n x route replace 10.66.7.1/32 encap seg6 mode l2encap segs $1 via inet6 $3 dev $2 || return 9
  N $4 timeout 5 tcpdump -lni e0 -c1 "icmp and src 10.66.6.6" > /tmp/seen 2>/dev/null & local t=$!; sleep 1
  N z ping -c3 -i0.3 -W1 10.66.7.1 >/dev/null 2>&1; wait $t; ip -n x route del 10.66.7.1/32; grep -q 10.66.6.6 /tmp/seen
}
ip -n x -6 route add $SM/128 via 2001:db8:28::1; ip -n x -6 route add $SW/128 via 2001:db8:28::1
check "control: from inside the domain, a frame to the flood SID reaches sa" inject $SM in 2001:db8:28::1 sa
check "control: to the service's SID reaches w1" inject $SW in 2001:db8:28::1 w1
ip -n x -6 route replace $SM/128 via 2001:db8:19::1; ip -n x -6 route replace $SW/128 via 2001:db8:19::1
refute "from outside at r1: the flood SID" inject $SM r1 2001:db8:19::1 sa
refute "the service's" inject $SW r1 2001:db8:19::1 w1
ip -n x -6 route replace $SM/128 via 2001:db8:29::1; ip -n x -6 route replace $SW/128 via 2001:db8:29::1
refute "from outside at p, which has no EVPN: the flood SID" inject $SM out 2001:db8:29::1 sa
refute "the service's" inject $SW out 2001:db8:29::1 w1

section "changes and failures"
N srv ip link set s-b down
wait_for 30 "the link to r2 fails: r3 sends to r1 alone" bash -c "$(declare -f G); G r3 'show l2vpn evpn mac' | grep $srvmac | grep -v ffff::2 | grep -q ffff::1"
check "h1 to srv" png h1 192.168.10.10
bums "one link"
N srv ip link set s-b up
wait_for 60 "the link is back: both" both
conf r1 "segment-routing srv6" "locators" "locator MAIN" "no prefix fc00:0:1::/48 block-len 32 node-len 16" "prefix fc00:0:11::/48 block-len 32 node-len 16" >/tmp/c 2>&1; cat /tmp/c
wait_for 60 "r1's locator changes: r3 sends to the new SIDs" bash -c "$(declare -f G); G r3 'show l2vpn evpn evi 10 detail' | grep -q 'flood SID fc00:0:11:'"
wait_for 60 "h1 to sa" png h1 192.168.10.11
wait_for 60 "w1 to w2" png w1 192.168.40.2
wait_for 60 "sa to h3" png sa 192.168.30.23
conf r3 "router bgp 65000" "address-family l2vpn evpn" "no neighbor 2001:db8:ffff::1 encapsulation-type srv6" >/dev/null
wait_for 60 "r3 takes no SIDs from r1 any more" bash -c "$(declare -f G); ! G r3 'show l2vpn evpn evi 10 detail' | grep -q 'PE 2001:db8:ffff::1'"
refute "h1 to sa" png h1 192.168.10.11
conf r3 "router bgp 65000" "address-family l2vpn evpn" "neighbor 2001:db8:ffff::1 encapsulation-type srv6" >/dev/null
wait_for 60 "and again: h1 to sa" png h1 192.168.10.11
kill $(cat /tmp/r1.pid); wait $(cat /tmp/r1.pid) 2>/dev/null
wait_for 30 "r1 stops: h1 to srv over r2" png h1 192.168.10.10
check "r1 left nothing" sh -c '! { ip -n r1 -o link | grep -E "l2(bd|ev|eb|et|es|ew)[0-9]|srv6"; ip -n r1 -6 route show table all | grep -E "seg6local|fc00:0:11"; ip netns exec r1 nft list tables | grep srv6; } | grep .'
start_go r1
wait_for 120 "r1 is back: h1 to sa" png h1 192.168.10.11
wait_for 90 "both PEs again" both
bums "after the restart"

section "stop"
for r in r1 r2 r3 p; do kill $(cat /tmp/$r.pid); wait $(cat /tmp/$r.pid) 2>/dev/null; done
grep -hE 'level=(WARN|ERROR)| WARN | ERROR |panic' /tmp/r?.log /tmp/p.log | sed 's/time=[^ ]* //' | sort | uniq -c | sort -rn | cut -c1-260 | head -30
refute "no error, no panic" grep -hE "panic|level=ERROR| ERROR " /tmp/r1.log /tmp/r2.log /tmp/r3.log /tmp/p.log
if [ $fail != 0 ]; then for r in r1 r3; do echo "---- $r"; tail -40 /tmp/$r.log | cut -c1-300; done; fi
echo "passed=$pass failed=$fail"
