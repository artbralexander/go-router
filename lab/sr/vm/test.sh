#!/bin/sh
# Segment routing between bgprouter and FRR, once with IS-IS and once with OSPFv2, in
# namespaces: in the VM (run.sh) with MPLS and traffic, in a container (verify.sh) the
# control plane, and the traffic too if its kernel has MPLS. "test.sh mpls" (the default)
# or "test.sh control".
#
#              .1 eth1 -- eth1 .2  p1 (FRR)        eth2 .2 -- eth1 .4
#   h1 -- eth3 pe1 (bgprouter)                                 pe2 (FRR) eth3 -- h2
#              .1 eth2 -- eth1 .3  p2 (bgprouter)  eth2 .3 -- eth2 .4
#
#   loopbacks 192.0.2.N and 2001:db8::N, N = pe1 1, p1 2, p2 3, pe2 4; SID index N, and
#   100+N for IPv6 (IS-IS only)   links 10.80.{1,2,3,4}.0/24 in the order p1-left,
#   p2-left, p1-right, p2-right   VRF red: hosts 10.82.1.10 and 10.82.2.10, VPNv4 between
#   the PEs' loopbacks: its only transport is segment routing
MODE=${1:-mpls}
exec 2>&1
[ "$MODE" = mpls ] && echo "=== INTERAS VM TEST START $(uname -r)"
here=$(dirname "$0")
pass=0; fail=0
ok() { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
wait_for() { # SECONDS NAME COMMAND
  _end=$(($(date +%s) + $1))
  while :; do
    if eval "$3" >/dev/null 2>&1; then ok "$IGP: $2"; return 0; fi
    [ $(date +%s) -ge $_end ] && break; sleep 1
  done
  bad "$IGP: $2"; echo "    command: $3"; eval "$3" 2>&1 | head -12 | sed 's/^/    /'; diag; return 1
}
check() { wait_for 0 "$1" "$2"; }
ns() { _n=$1; shift; ip netns exec "$_n" "$@"; }
gcli() { ns $1 bgprouter cli -a /run/sr-$1.sock -c "$2"; }
gapi() { ns $1 bgprouter api -a /run/sr-$1.sock "$2"; }
gconf() { _r=$1; shift; { echo "configure terminal"; for _l; do echo "$_l"; done; echo end; } | ns $_r bgprouter cli -a /run/sr-$_r.sock; }
vty() { vtysh -N $1 -c "$2"; }
diags=0
diag() {
  diags=$((diags+1)); [ $diags -le 4 ] || return 0
  for r in pe1 p2; do
    gcli $r "show segment-routing mpls state"; gcli $r "show $SHOW segment-routing"; gcli $r "show mpls forwarding-table"
    grep -E 'level=(WARN|ERROR)' /var/log/sr-$r.log | tail -n 5 | cut -c1-240
  done | sed 's/^/    | /'
  [ $IGP = isis ] && vty p1 'show isis segment-routing node' | head -12 | sed 's/^/    | p1 /'
  gcli pe1 "show mpls ldp bindings" | grep -A6 192.0.2.4 | sed 's/^/    | /'; vty p1 "show mpls ldp binding" | grep -E '192.0.2.4|Local' | sed 's/^/    | p1 /'; vty p1 "show ip route 192.0.2.4" | tail -5 | sed 's/^/    | p1 /'
  vty p1 "show mpls table" | head -20 | sed 's/^/    | p1 /'; vty pe2 "show mpls table" | head -20 | sed 's/^/    | pe2 /'
}
# seen NS IF FILTER COMMAND: the packets on an interface while COMMAND runs, one per line
seen() {
  timeout 60 ip netns exec $1 tcpdump -p -lnv -i $2 $3 > /tmp/cap 2>/dev/null & _c=$!
  sleep 2; eval "$4" >/dev/null 2>&1; sleep 1; kill -TERM $_c 2>/dev/null; wait $_c 2>/dev/null
  awk '/^[0-9][0-9]:/ {if (l) print l; l=$0; next} {l=l " " $0} END {if (l) print l}' /tmp/cap
}

# ---- topology and configurations
link() { # NS_A IF_A NS_B IF_B
  ip link add tmpa type veth peer name tmpb
  ip link set tmpa netns $1 name $2; ip link set tmpb netns $3 name $4
  ns $1 ip link set $2 mtu 1600; ns $3 ip link set $4 mtu 1600
  ns $1 ip link set $2 up; ns $3 ip link set $4 up
}
build() {
  for n in pe1 p1 p2 pe2 h1 h2; do
    ip netns add $n
    ns $n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
    ns $n ip link set lo up
    ns $n sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
    case $n in h*) ;; *) ns $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.tcp_l3mdev_accept=1 ;; esac
  done
  link pe1 eth1 p1 eth1; link pe1 eth2 p2 eth1; link p1 eth2 pe2 eth1; link p2 eth2 pe2 eth2
  link pe1 eth3 h1 eth0; link pe2 eth3 h2 eth0
  for i in 1 2; do ns h$i ip addr add 10.82.$i.10/24 dev eth0; ns h$i ip route add default via 10.82.$i.1; done
  # more hosts behind h1: enough flows to use every path of a load-balanced route
  for i in 11 12 13 14 15 16 17 18; do ns h1 ip addr add 10.82.1.$i/24 dev eth0; done
  ns pe2 ip link add red type vrf table 10; ns pe2 ip link set red up; ns pe2 ip link set eth3 master red
}
if_go() { # IF ADDR/N
  echo "interface $1"; echo " mtu 1600"; echo " ip address $2 255.255.255.0"
  if [ $IGP = isis ]; then
    echo " ip router isis"; echo " isis network point-to-point"; echo " isis hello-interval 1"; echo " isis hello-multiplier 4"
  else
    echo " ip ospf 1 area 0"; echo " ip ospf network point-to-point"; echo " ip ospf hello-interval 1"; echo " ip ospf dead-interval 4"
  fi
}
go_cfg() { # NAME N
  echo "hostname $1"; echo "router-id 192.0.2.$2"; echo "api socket /run/sr-$1.sock"; echo "ip routing"; echo "ipv6 unicast-routing"
  [ $1 = pe1 ] && { echo "vrf definition red"; echo " rd 65000:1"; echo " route-target both 65000:1"; }
  echo "interface Loopback0"; echo " ip address 192.0.2.$2 255.255.255.255"; echo " ipv6 address 2001:db8::$2/128"
  if [ $IGP = isis ]; then echo " ip router isis"; else echo " ip ospf 1 area 0"; fi
  if [ $1 = pe1 ]; then
    if_go eth1 10.80.1.1; if_go eth2 10.80.2.1
    echo "interface eth3"; echo " vrf forwarding red"; echo " ip address 10.82.1.1 255.255.255.0"
  else if_go eth1 10.80.2.3; if_go eth2 10.80.4.3; fi
  echo "segment-routing mpls"; echo " connected-prefix-sid-map"
  echo "  address-family ipv4"; echo "   192.0.2.$2/32 index $2 range 1"
  [ $IGP = isis ] && { echo "  address-family ipv6"; echo "   2001:db8::$2/128 index 10$2 range 1"; }
  if [ $IGP = isis ]; then echo "router isis"; echo " net 49.0001.0000.0000.000$2.00"; echo " hostname $1"
  else echo "router ospf 1"; echo " router-id 192.0.2.$2"; echo " nsf ietf"; fi
  echo " segment-routing mpls"
  [ $1 = pe1 ] && cat <<X
router bgp 65000
 timers bgp 3 9
 no bgp default ipv4-unicast
 neighbor 192.0.2.4 remote-as 65000
 neighbor 192.0.2.4 update-source Loopback0
 address-family vpnv4 unicast
  neighbor 192.0.2.4 activate
 exit-address-family
 address-family ipv4 vrf red
  redistribute connected
 exit-address-family
X
  echo "end"
}
frr_cfg() { # NAME N
  echo "hostname $1"; echo "ip forwarding"; echo "ipv6 forwarding"
  set -- $1 $2 "eth1 10.80.$([ $1 = p1 ] && echo 1 || echo 3).$2" "eth2 10.80.$([ $1 = p1 ] && echo 3 || echo 4).$2"
  for x in "$3" "$4"; do
    echo "interface ${x% *}"; echo " ip address ${x#* }/24"
    if [ $IGP = isis ]; then
      echo " ip router isis 1"; echo " ipv6 router isis 1"; echo " isis network point-to-point"; echo " isis hello-interval 1"; echo " isis hello-multiplier 4"
    else echo " ip ospf area 0"; echo " ip ospf network point-to-point"; echo " ip ospf hello-interval 1"; echo " ip ospf dead-interval 4"; fi
  done
  echo "interface lo"; echo " ip address 192.0.2.$2/32"; echo " ipv6 address 2001:db8::$2/128"
  if [ $IGP = isis ]; then echo " ip router isis 1"; echo " ipv6 router isis 1"; echo " isis passive"; else echo " ip ospf area 0"; fi
  if [ $IGP = isis ]; then
    echo "router isis 1"; echo " net 49.0001.0000.0000.000$2.00"; echo " is-type level-2-only"; echo " metric-style wide"
  else
    echo "router ospf"; echo " ospf router-id 192.0.2.$2"; echo " capability opaque"; echo " graceful-restart helper enable"; echo " router-info area"
  fi
  echo " segment-routing on"; echo " segment-routing global-block 16000 23999 local-block 5000 5999"; echo " segment-routing node-msd 8"
  echo " segment-routing prefix 192.0.2.$2/32 index $2"
  [ $IGP = isis ] && echo " segment-routing prefix 2001:db8::$2/128 index 10$2"
  [ $1 = pe2 ] || return 0
  cat <<X
interface eth3 vrf red
 ip address 10.82.2.1/24
router bgp 65000
 bgp router-id 192.0.2.4
 timers bgp 3 9
 no bgp default ipv4-unicast
 neighbor 192.0.2.1 remote-as 65000
 neighbor 192.0.2.1 update-source lo
 address-family ipv4 vpn
  neighbor 192.0.2.1 activate
 exit-address-family
router bgp 65000 vrf red
 bgp router-id 192.0.2.4
 address-family ipv4 unicast
  redistribute connected
  label vpn export auto
  rd vpn export 65000:2
  rt vpn both 65000:1
  export vpn
  import vpn
 exit-address-family
X
}
start_go() { # NAME N
  mkdir -p /etc/sr/$1
  [ -f /etc/sr/$1/$1.cfg ] || go_cfg $1 $2 > /etc/sr/$1/$1.cfg
  ip netns exec $1 bgprouter -config /etc/sr/$1/$1.cfg >>/var/log/sr-$1.log 2>&1 </dev/null &
  echo $! > /tmp/sr-$1.pid
}
stop_go() {
  _p=$(cat /tmp/sr-$1.pid); kill $_p 2>/dev/null
  _k=0; while kill -0 $_p 2>/dev/null && [ $_k -lt 30 ]; do sleep 1; _k=$((_k+1)); done
}
start_frr() { # NAME N
  ns $1 sysctl -qw net.mpls.platform_labels=100000 2>/dev/null
  for i in lo eth1 eth2; do ns $1 sysctl -qw net.mpls.conf.$i.input=1 2>/dev/null; done
  mkdir -p /etc/frr/$1 /var/run/frr/$1 /var/lib/frr/$1 /lib/frr/$1
  frr_cfg $1 $2 > /etc/frr/$1/frr.conf; echo "service integrated-vtysh-config" > /etc/frr/$1/vtysh.conf
  chown -R frr:frr /etc/frr/$1 /var/run/frr /var/lib/frr
  for d in mgmtd zebra ${IGPD} ldpd bgpd; do ns $1 /usr/lib/frr/$d -d -N $1 </dev/null >/dev/null 2>&1 || bad "$d starts in $1"; done
  sleep 2; vtysh -N $1 -f /etc/frr/$1/frr.conf >/var/log/vtysh-$1.log 2>&1 || { bad "FRR takes the configuration of $1"; grep -v "^Waiting\|processing failure" /var/log/vtysh-$1.log | head -8; }
}
teardown() {
  # with nsf a stop is a restart: the labels would stay for the next process
  [ $IGP = ospf ] && gconf p2 "router ospf 1" "no nsf ietf" >/dev/null
  for r in pe1 p2; do stop_go $r; done
  for r in pe1 p2; do
    check "$r leaves no labels and no labelled routes after a clean stop" "! { ns $r ip -f mpls route show; ns $r ip route show table all | grep 'encap mpls'; } 2>/dev/null | grep ."
  done
  for r in p1 pe2; do for f in /var/run/frr/$r/*.pid; do kill $(cat $f) 2>/dev/null; done; done
  sleep 3
  for n in pe1 p1 p2 pe2 h1 h2; do ip netns del $n; done
  rm -rf /etc/sr /var/run/frr/p1 /var/run/frr/pe2; rm -f /run/sr-*.sock
}

# ---- what the checks look at
# sid ROUTER PREFIX: "label outgoing..." of a prefix SID at a bgprouter
sid() { gapi $1 /api/segment-routing | jq -r --arg p $2 '.prefix_sids[]? | select(.prefix == $p) | [.label, ((.paths // [])[] | (.out // ["pop"])[0])] | map(tostring) | join(" ")'; }
labels() { ns $1 ip -f mpls route show $2; }
kernel() { ns $1 ip route show $2; }
hping() { ns h1 ping -c3 -i0.2 -W1 10.82.2.10; }
flows() { # every flow gets through, whichever path it hashes to
  _bad=0
  for _i in 11 12 13 14 15 16 17 18; do ns h1 ping -c3 -i0.1 -W1 -I 10.82.1.$_i 10.82.2.10 >/dev/null || { echo "10.82.1.$_i does not get through"; _bad=1; }; done
  return $_bad
}

controlplane() {
  wait_for 90 "pe1 knows the SIDs of all routers" "[ \$(gapi pe1 /api/segment-routing | jq '[.prefix_sids[] | select(.prefix | endswith(\"/32\"))] | length') = 4 ]"
  wait_for 30 "pe2's label over both neighbors" "[ \"\$(sid pe1 192.0.2.4/32)\" = '16004 16004 16004' ]"
  check "p1's label: penultimate hop popping" "[ \"\$(sid pe1 192.0.2.2/32)\" = '16002 pop' ]"
  check "FRR's blocks are read" "gcli pe1 'show $SHOW segment-routing' | grep -E '16000-23999 +5000-5999'"
  check "pe1 has an adjacency SID for each neighbor" "[ \$(gapi pe1 /api/segment-routing | jq '[.igps[].adjacency_sids[] | select(.next_hop | startswith(\"10.\"))] | length') = 2 ]"
  if [ $IGP = isis ]; then
    wait_for 30 "IPv6 SIDs" "[ \"\$(sid pe1 2001:db8::4/128)\" = '16104 16104 16104' ]"
    wait_for 30 "FRR has a label for pe1's SID" "vty p1 'show isis segment-routing prefix-sids' | grep -E '192.0.2.1/32' || vty p1 'show isis route prefix-sid' | grep -E '192.0.2.1/32.* 1 '"
    wait_for 30 "FRR reads our block and algorithm" "vty p1 'show isis segment-routing node' | grep -E '0000.0000.0001 .*16000 - 23999.*SPF'"
    check "FRR reads our adjacency SIDs" "vty p1 'show isis database detail pe1.00-00' | grep -iE 'Adjacency-SID: [0-9]+'"
    check "FRR reads our local block and the N flag" "vty p1 'show isis database detail pe1.00-00' | grep -iE 'Local Block.*15000' && vty p1 'show isis database detail pe1.00-00' | grep -iE 'SR Prefix-SID Index: 1,.*NODE'"
  else
    wait_for 30 "FRR has pe1's node with block and SID" "vty p1 'show ip ospf database segment-routing' | grep -A12 'SR-Node: 192.0.2.1' | grep -E '16000/23999|16000/8000|\[16000'"
    wait_for 30 "FRR has a label for pe1's SID" "vty p1 'show ip ospf database segment-routing' | grep -E '192.0.2.1/32 .*SR Pfx \(idx 1\)'"
    check "FRR reads our adjacency SIDs" "vty p1 'show ip ospf database segment-routing' | grep -A12 'SR-Node: 192.0.2.1' | grep -iE 'Adj'"
    check "FRR takes our opaque LSAs" "vty p1 'show ip ospf database opaque-area adv-router 192.0.2.1' | grep -iE 'Prefix SID|Index: 1'"
  fi
}

traffic() {
  wait_for 60 "pe1's route to pe2 has both labels in the kernel" "[ \$(kernel pe1 192.0.2.4 | grep -o 'encap mpls *16004' | wc -l) = 2 ]"
  wait_for 20 "p2's label table: pe2's label popped toward it, pe1's too" "labels p2 16004 | grep 'via inet 10.80.4.4 dev eth2' && ! labels p2 16004 | grep ' as to ' && labels p2 16001 | grep 'via inet 10.80.2.1 dev eth1'"
  check "our own label ends in the loopback" "labels pe1 16001 | grep 'dev lo'"
  wait_for 30 "FRR's label table has pe1's label" "labels p1 16001 | grep 10.80.1.1"
  check "loopback to loopback" "ns pe1 ping -c3 -i0.2 -W1 -I 192.0.2.1 192.0.2.4"
  if [ $IGP = isis ]; then
    wait_for 30 "IPv6: labels in the kernel" "ns pe1 ip -6 route show 2001:db8::4 | grep 'encap mpls *16104'"
    check "IPv6: loopback to loopback" "ns pe1 ping -c3 -i0.2 -W1 -I 2001:db8::1 2001:db8::4"
  fi
  wait_for 90 "the VPN over segment routing: h1 reaches h2" "hping"
  check "its route carries the SID's label under the VPN's" "ns pe1 ip route show vrf red 10.82.2.0/24 | grep -E 'encap mpls *16004/'"
  # through p2 only, so that the capture sees every packet
  ns p1 ip link set eth2 down
  wait_for 30 "p1 loses its link to pe2: one path is left" "[ \"\$(sid pe1 192.0.2.4/32)\" = '16004 16004' ] && hping"
  seen pe1 eth2 mpls hping > /tmp/s1
  check "two labels on the wire: 16004 and the VPN's" "grep -E 'label 16004.*label [0-9]+.*10.82.1.10 > 10.82.2.10: ICMP echo request' /tmp/s1"
  seen pe2 eth2 mpls hping > /tmp/s2
  check "p2 popped the outer one" "grep '10.82.1.10 > 10.82.2.10: ICMP echo request' /tmp/s2 && ! grep 'label 16004' /tmp/s2"
  check "traceroute from h1 gets to h2" "ns h1 traceroute -n -q1 -w2 10.82.2.10 | grep '10.82.2.10  '"

  # labelled packets made by hand on p2: a rule sends its own packets another way
  adj=$(gapi pe1 /api/segment-routing | jq '[.igps[].adjacency_sids[] | select(.interface == "eth1" and (.next_hop | startswith("10.")))][0].label')
  vpn=$(ns pe1 ip -f mpls route show | awk '/dev red/ {print $1; exit}')
  ns p2 ip rule add pref 10 from 192.0.2.3 lookup 99
  ns p2 ip route add table 99 192.0.2.1/32 encap mpls 16001 via 10.80.2.1 dev eth1
  check "a packet with our own label reaches the router" "ns p2 ping -c3 -i0.2 -W1 -I 192.0.2.3 192.0.2.1"
  ns p2 ip route add table 99 192.0.2.2/32 encap mpls $adj via 10.80.2.1 dev eth1
  seen pe1 eth1 icmp "ns p2 ping -c3 -i0.2 -W1 -I 192.0.2.3 192.0.2.2" > /tmp/s3
  check "a packet with an adjacency SID ($adj) goes out on that link" "grep '192.0.2.3 > 192.0.2.2: ICMP echo request' /tmp/s3"
  ns p2 ip route add table 99 10.82.1.0/24 encap mpls 16001/$vpn via 10.80.2.1 dev eth1
  seen h1 eth0 icmp "ns p2 ping -c3 -i0.2 -W1 -I 192.0.2.3 10.82.1.10" > /tmp/s4
  check "our own label over a VPN label ($vpn): both are taken off" "grep '192.0.2.3 > 10.82.1.10: ICMP echo request' /tmp/s4"
  ns p2 ip rule del pref 10; ns p2 ip route flush table 99

  echo "== $IGP: changes on running routers =="
  up() { if [ $IGP = isis ]; then vty pe2 "show isis neighbor detail" | grep -c "State: Up"; else vty pe2 "show ip ospf neighbor" | grep -c Full; fi; }
  gconf pe1 "segment-routing mpls" "set-attributes" "address-family ipv4" "explicit-null" >/dev/null
  wait_for 20 "explicit-null: FRR and p2 send label 0" "labels p2 16001 | grep 'as to 0 ' && { labels p1 16001 | grep 'as to 0 ' || vty p1 'show mpls table' | grep -E '16001.*(IPv4 Explicit Null|explicit)'; }"
  check "and the VPN still works" "hping"
  gconf pe1 "segment-routing mpls" "set-attributes" "address-family ipv4" "no explicit-null" >/dev/null
  wait_for 20 "without it p2 pops again" "labels p2 16001 | grep . && ! labels p2 16001 | grep 'as to'"
  gconf p2 "segment-routing mpls" "global-block 30000 30999" >/dev/null
  wait_for 20 "p2 with another block: pe1 pushes 30004" "kernel pe1 192.0.2.4 | grep 'encap mpls *30004' && labels p2 30004 && ! labels p2 16004 | grep ."
  wait_for 20 "and the VPN follows" "hping"
  gconf p2 "segment-routing mpls" "no global-block" >/dev/null
  wait_for 20 "back to the default block" "kernel pe1 192.0.2.4 | grep 'encap mpls *16004' && hping"
  ns p1 ip link set eth2 up
  wait_for 40 "p1's link is back: both paths" "[ \"\$(sid pe1 192.0.2.4/32)\" = '16004 16004 16004' ]"
  if [ $IGP = ospf ]; then graceful; else multitopology; fi

  echo "== $IGP: next to LDP =="
  # LDP on all of p1's links: FRR announces implicit null for a route whose next hop has no
  # LDP, and would then get the VPN's label as the outer one
  for x in "p1 2 eth1 eth2" "pe2 4 eth1"; do set -- $x; _r=$1 _n=$2; shift 2
    { echo "configure terminal"; echo "mpls ldp"; echo " router-id 192.0.2.$_n"; echo " address-family ipv4"; echo "  discovery transport-address 192.0.2.$_n"; for _if in $*; do echo "  interface $_if"; done; } > /tmp/ldp; vtysh -N $_r -f /tmp/ldp >/dev/null
  done
  wait_for 60 "LDP session between the FRR routers" "vty pe2 'show mpls ldp neighbor' | grep OPERATIONAL"
  gconf pe1 "interface eth1" "mpls ip" >/dev/null
  wait_for 60 "LDP session with p1" "gcli pe1 'show mpls ldp neighbor' | grep 'State: Oper'"
  wait_for 20 "LDP's label is used toward p1, the SID toward p2" "kernel pe1 192.0.2.4 | grep 'mpls *16004 via 10.80.2.3' && kernel pe1 192.0.2.4 | grep 'mpls.* via 10.80.1.2' && ! kernel pe1 192.0.2.4 | grep 'mpls *16004 via 10.80.1.2'"
  check "the VPN works over both" "flows"
  gconf pe1 "segment-routing mpls" "set-attributes" "address-family ipv4" "sr-label-preferred" >/dev/null
  wait_for 20 "sr-label-preferred: the SID toward both" "[ \$(kernel pe1 192.0.2.4 | grep -o 'encap mpls *16004' | wc -l) = 2 ]"
  gconf pe1 "segment-routing mpls" "set-attributes" "address-family ipv4" "no sr-label-preferred" "interface eth1" "no mpls ip" >/dev/null
  wait_for 40 "LDP off: the SID again" "[ \$(kernel pe1 192.0.2.4 | grep -o 'encap mpls *16004' | wc -l) = 2 ] && hping"
  # and off in FRR: pe2 would go on using p1's label for pe1, which leads nowhere without pe1's LDP
  for r in p1 pe2; do vtysh -N $r -c "configure terminal" -c "no mpls ldp" >/dev/null; done
  wait_for 40 "LDP off everywhere: no LDP label in pe2" "vty pe2 'show mpls table' > /tmp/tab && ! grep LDP /tmp/tab"

  before=$(up)
  gconf pe1 "no segment-routing mpls" >/dev/null
  wait_for 20 "no segment-routing mpls: no labels left on pe1" "! kernel pe1 192.0.2.4 | grep mpls && ! ns pe1 ip -f mpls route show | grep -E '^16[0-9]{3} '"
  wait_for 20 "and advertises no SID any more" "! if_sr_left"
  if frr_keeps_sids; then
    echo "  SKIP  $IGP: and p1 has forgotten its SID (FRR 10.7 keeps the SIDs of LSAs that were flushed; the ping would follow them)"
    check "no adjacency was lost" "[ $before = 2 ] && [ \$(up) = 2 ]"
  else
    wait_for 20 "and p1 has forgotten its SID" "! labels p1 16001 | grep ."
    check "no adjacency was lost" "[ $before = 2 ] && [ \$(up) = 2 ] && ns pe1 ping -c2 -W1 -I 192.0.2.1 192.0.2.4"
  fi
}

# FRR 10.7's ospfd tells its segment routing about new LSAs only, no more about flushed ones
# (the hook for those has no handler). True when that is what happened: this version, OSPF,
# and the label still there 20 seconds after our LSAs went.
frr_keeps_sids() {
  [ $IGP = ospf ] && vty p1 "show version" | grep -qE 'FRRouting 10\.7' || return 1
  _n=0; while [ $_n -lt 20 ]; do labels p1 16001 | grep -q . || return 1; sleep 1; _n=$((_n+1)); done
}

if_sr_left() { # what FRR still has in pe1's advertisements; no LSP at all is no answer either
  if [ $IGP = isis ]; then
    vty p1 'show isis database detail 0000.0000.0001.00-00' > /tmp/left
    grep -q 192.0.2.1/32 /tmp/left || { echo "no LSP of pe1"; return 0; }
    grep -iE 'SID|Global Block' /tmp/left
  else # a flushed LSA (LS age 3600) is withdrawn, but FRR lists it for another minute
    vty p1 'show ip ospf database opaque-area adv-router 192.0.2.1' | awk '/LS age:/ {gone = $3 >= 3600} !gone && /LS age|Opaque-Type|SID/' | grep .
  fi
}

multitopology() { # IPv6 SIDs in a topology of their own (RFC 5120)
  for r in p1 pe2; do vtysh -N $r -c "configure terminal" -c "router isis 1" -c "topology ipv6-unicast" >/dev/null; done
  for r in pe1 p2; do gconf $r "router isis" "address-family ipv6" "multi-topology" >/dev/null; done
  wait_for 60 "multi-topology: FRR's IPv6 SIDs from the IPv6 topology" "gcli pe1 'show isis topology' | grep 'IPv6 (multi-topology)' && [ \"\$(sid pe1 2001:db8::4/128)\" = '16104 16104 16104' ] && [ \"\$(sid p2 2001:db8::4/128)\" = '16104 pop' ]"
  check "the IPv6 prefix SID is only in the IPv6 topology of our LSP" "vty p1 'show isis database detail pe1.00-00' > /tmp/mt && grep -A3 'MT IPv6 Reachability: 2001:db8::1/128' /tmp/mt | grep 'Index: 101' && ! grep '^ *IPv6 Reachability' /tmp/mt"
  wait_for 30 "FRR forwards our IPv6 SID in the IPv6 topology" "labels p1 16101 | grep 'dev eth1' && ns pe2 ip -6 route show 2001:db8::1 | grep 'encap mpls *16101'"
  check "IPv6 over it: loopback to loopback" "ns pe1 ping -c3 -i0.2 -W1 -I 2001:db8::1 2001:db8::4"
  check "IPv4 is as before" "[ \"\$(sid pe1 192.0.2.4/32)\" = '16004 16004 16004' ] && hping"
}

graceful() { # p2 restarts gracefully while it is the only way
  ns p1 ip link set eth2 down
  wait_for 30 "only p2 is left" "[ \"\$(sid pe1 192.0.2.4/32)\" = '16004 16004' ] && hping"
  gcli p2 "write memory" >/dev/null
  # not through ns: the shell in between would ignore the interrupt
  ip netns exec h1 ping -n -i 0.1 -w 300 10.82.2.10 > /tmp/gr.ping 2>&1 & _g=$!
  stop_go p2
  check "p2 stopped gracefully: its labels stay" "labels p2 16004 | grep . && hping"
  sleep 3; start_go p2 3
  wait_for 60 "p2 is back" "[ \"\$(sid p2 192.0.2.4/32)\" = '16004 pop' ]"
  sleep 8; kill -INT $_g; wait $_g 2>/dev/null
  check "the VPN lost nothing through the restart" "grep ' 0% packet loss' /tmp/gr.ping || { tail -3 /tmp/gr.ping; false; }"
  ns p1 ip link set eth2 up
  wait_for 40 "both paths again" "[ \"\$(sid pe1 192.0.2.4/32)\" = '16004 16004 16004' ]"
}

# ---- run
[ $MODE = mpls ] && {
  rc-service bgprouter stop >/dev/null 2>&1
  for m in mpls_router mpls_iptunnel mpls_gso vrf dummy veth; do modprobe $m 2>/dev/null; done
  [ -x $here/bgprouter ] && cp $here/bgprouter "$(command -v bgprouter)"
  addgroup -S frr 2>/dev/null; addgroup -S frrvty 2>/dev/null; adduser -S -D -H -G frr frr 2>/dev/null; addgroup frr frrvty 2>/dev/null
}
for IGP in ${IGPS:-isis ospf}; do
  echo "== $IGP =="
  case $IGP in isis) IGPD=isisd SHOW=isis ;; ospf) IGPD=ospfd SHOW="ip ospf" ;; esac
  rm -rf /etc/sr; build
  start_go pe1 1; start_go p2 3; start_frr p1 2; start_frr pe2 4
  for r in pe1 p2; do wait_for 60 "$r started" "gcli $r 'show version'" || tail -5 /var/log/sr-$r.log; done
  controlplane
  if [ $MODE = mpls ] || [ -d /proc/sys/net/mpls ]; then traffic; else
    check "without MPLS in the kernel the router says so" "gcli pe1 'show mpls forwarding-table' | grep -i 'does not forward MPLS'"
    check "and its routes stay in the kernel, as plain IP" "kernel pe1 192.0.2.4 | grep 'via 10.80.1.2' && kernel pe1 192.0.2.4 | grep 'via 10.80.2.3' && ! kernel pe1 192.0.2.4 | grep mpls"
  fi
  teardown
  for r in pe1 p2; do
    grep -E 'level=(ERROR)|panic|DATA RACE' /var/log/sr-$r.log | head -5 | cut -c1-240 | sed 's/^/    /' > /tmp/errs
    if [ -s /tmp/errs ]; then bad "$IGP: no errors in $r's log"; cat /tmp/errs; else ok "$IGP: no errors in $r's log"; fi
    rm -f /var/log/sr-$r.log
  done
done
if [ $MODE = mpls ]; then echo "INTERAS VM TEST DONE passed=$pass failed=$fail"; else echo "SR TEST DONE passed=$pass failed=$fail"; fi
