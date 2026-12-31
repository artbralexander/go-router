#!/bin/sh
# Flexible algorithms (RFC 9350) in namespaces: in the VM (run.sh) with MPLS and traffic, in
# a container (verify.sh) the control plane, and the traffic too if its kernel has MPLS.
# "test.sh mpls" (the default) or "test.sh control".
#
#        .1 eth1 -- eth1 .2  p1  eth2 .2 -- eth1 .4       links 10.80.{1,2,3,4}.0/24 in the
#   pe1                                             pe2   order p1-left, p2-left, p1-right,
#        .1 eth2 -- eth1 .3  p2  eth2 .3 -- eth2 .4       p2-right
#        .1 eth3 -- eth1 .5  x   eth2 .5 -- eth3 .4       OSPF only: 10.80.5 and 10.80.6
#
#   IS-IS: pe1 and p2 are bgprouter, p1 and pe2 FRR, which computes algorithms with the IGP
#   metric only, and only in level 1: isisd 10.2 looks for definitions in no other level. OSPFv2: FRR has no flexible algorithms there (freeRtr reads neither
#   definitions nor SIDs of them), so the four are bgprouter, in two areas with p1, p2 and x
#   as border routers; x is FRR without segment routing on the shortest path of all.
#
#   OSPFv3 (ospf6): the same as OSPFv2, with IPv6 and beside it IPv4 (RFC 5838), which x does
#   not run. No other implementation has its definitions or SIDs (docs/segment-routing.md).
#
#   loopbacks 192.0.2.N, N = pe1 1, p1 2, p2 3, pe2 4, x 5. SID index N, 800+N in algorithm
#   128 (delay: p1's links are fast), 900+N in 129 (IGP metric without RED links: the link
#   p1-pe2 is RED); IPv6 in IS-IS: 2001:db8::N, 100+N and 1900+N in 129.
#   In OSPFv3 IPv6 has the indexes N, 800+N and 900+N, and IPv4 100+N, 1800+N and 1900+N.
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
gcli() { ns $1 bgprouter cli -a /run/fa-$1.sock -c "$2"; }
gapi() { ns $1 bgprouter api -a /run/fa-$1.sock "$2"; }
gconf() { _r=$1; shift; { echo "configure terminal"; for _l; do echo "$_l"; done; echo end; } | ns $_r bgprouter cli -a /run/fa-$_r.sock; }
vty() { vtysh -N $1 -c "$2"; }
vconf() { # ROUTER LINE...: vtysh in configuration mode
  _r=$1; shift; for _l; do echo "$_l"; done > /tmp/vconf; vtysh -N $_r -f /tmp/vconf
}
diags=0
diag() {
  diags=$((diags+1)); [ $diags -le 3 ] || return 0
  for r in $GO; do
    echo "--- $r"; gcli $r "show segment-routing mpls state"; gcli $r "show $SHOW flex-algo"
    gcli $r "show $SHOW rib flex-algo 128"; gcli $r "show $SHOW rib flex-algo 129"; gcli $r "show mpls forwarding-table"
    grep -E 'level=(WARN|ERROR)' /var/log/fa-$r.log | tail -n 5 | cut -c1-240
  done | sed 's/^/    | /'
  [ $IGP = isis ] && for r in p1 pe2; do vty $r "show isis flex-algo 129"; vty $r "show isis route algorithm 129"; vty $r "show mpls table"; done | head -90 | sed 's/^/    | FRR /'
  [ $IGP = isis ] && vty p1 "show isis database detail" | head -150 | sed 's/^/    | /'
}
# seen NS IF FILTER COMMAND: the packets on an interface while COMMAND runs, one per line
seen() {
  rm -f /tmp/cap.err; : > /tmp/cap.err
  timeout 60 ip netns exec $1 tcpdump -p -lnv -i $2 $3 > /tmp/cap 2>/tmp/cap.err & _c=$!
  _k=0; while ! grep -q "listening on" /tmp/cap.err && [ $_k -lt 100 ]; do sleep 0.2; _k=$((_k+1)); done
  eval "$4" >/dev/null 2>&1; sleep 1; kill -TERM $_c 2>/dev/null; wait $_c 2>/dev/null
  awk '/^[0-9][0-9]:/ {if (l) print l; l=$0; next} {l=l " " $0} END {if (l) print l}' /tmp/cap
}

link() { # NS_A IF_A NS_B IF_B
  ip link add tmpa type veth peer name tmpb
  ip link set tmpa netns $1 name $2; ip link set tmpb netns $3 name $4
  ns $1 ip link set $2 mtu 1600; ns $3 ip link set $4 mtu 1600
  ns $1 ip link set $2 up; ns $3 ip link set $4 up
}
build() {
  for n in $GO $FRR; do
    ip netns add $n
    ns $n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
    ns $n ip link set lo up
    ns $n sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  done
  link pe1 eth1 p1 eth1; link pe1 eth2 p2 eth1; link p1 eth2 pe2 eth1; link p2 eth2 pe2 eth2
  [ $IGP != isis ] && { link pe1 eth3 x eth1; link x eth2 pe2 eth3; }
}
num() { case $1 in pe1) echo 1 ;; p1) echo 2 ;; p2) echo 3 ;; pe2) echo 4 ;; x) echo 5 ;; esac; }
# ifs ROUTER: "interface net area delay colour cost" per interface
ifs() {
  case $1 in
    pe1) echo "eth1 1 0 2000 - 10"; echo "eth2 2 0 5000 - 10"; [ $IGP != isis ] && echo "eth3 5 0 - - 1" ;;
    p1) echo "eth1 1 0 2000 - 10"; echo "eth2 3 1 2000 RED 10" ;;
    p2) echo "eth1 2 0 5000 - 10"; echo "eth2 4 1 5000 - 10" ;;
    pe2) echo "eth1 3 1 2000 RED 10"; echo "eth2 4 1 5000 - 10"; [ $IGP != isis ] && echo "eth3 6 1 - - 1" ;;
    x) echo "eth1 5 0 - - 1"; echo "eth2 6 1 - - 1" ;;
  esac
}
go_cfg() { # NAME
  _n=$(num $1); case $IGP in isis) _p=isis ;; ospf) _p="ip ospf" ;; ospf6) _p=ospfv3 ;; esac
  echo "hostname $1"; echo "router-id 192.0.2.$_n"; echo "api socket /run/fa-$1.sock"; echo "ip routing"; echo "ipv6 unicast-routing"
  echo "interface Loopback0"; echo " ip address 192.0.2.$_n 255.255.255.255"; echo " ipv6 address 2001:db8::$_n/128"
  _a=$([ $1 = pe2 ] && echo 1 || echo 0)
  case $IGP in isis) echo " ip router isis" ;; ospf) echo " ip ospf 1 area $_a" ;; ospf6) echo " ospfv3 1 ipv6 area $_a"; echo " ospfv3 1 ipv4 area $_a" ;; esac
  ifs $1 | while read _if _net _area _delay _col _cost; do
    echo "interface $_if"; echo " mtu 1600"; echo " ip address 10.80.$_net.$_n 255.255.255.0"
    if [ $IGP = isis ]; then echo " ip router isis"; echo " isis network point-to-point"; echo " isis hello-interval 1"; echo " isis hello-multiplier 4"
    elif [ $IGP = ospf ]; then echo " ip ospf 1 area $_area"; echo " ip ospf network point-to-point"; echo " ip ospf hello-interval 1"; echo " ip ospf dead-interval 4"; echo " ip ospf cost $_cost"
    else
      echo " ipv6 address 2001:db8:80$_net::$_n/64"; echo " ospfv3 1 ipv6 area $_area"; [ $_if = eth3 ] || echo " ospfv3 1 ipv4 area $_area"
      echo " ospfv3 network point-to-point"; echo " ospfv3 hello-interval 1"; echo " ospfv3 dead-interval 4"; echo " ospfv3 cost $_cost"
    fi
    [ $_col = - ] || { echo " $_p affinity flex-algo"; echo "  name $_col"; }
  done
  echo "performance-measurement"
  ifs $1 | while read _if _net _area _delay _x; do
    [ $_delay = - ] || { echo " interface $_if"; echo "  delay-measurement"; echo "   advertise-delay $_delay"; }
  done
  echo "segment-routing mpls"; echo " connected-prefix-sid-map"
  if [ $IGP = ospf6 ]; then _b=10 _c=180 _d=190; else _b= _c=80 _d=90; fi
  echo "  address-family ipv4"; echo "   192.0.2.$_n/32 index $_b$_n range 1"
  echo "  address-family ipv4 algorithm 128"; echo "   192.0.2.$_n/32 index $_c$_n range 1"
  echo "  address-family ipv4 algorithm 129"; echo "   192.0.2.$_n/32 index $_d$_n range 1"
  [ $IGP = ospf6 ] && {
    echo "  address-family ipv6"; echo "   2001:db8::$_n/128 index $_n range 1"
    echo "  address-family ipv6 algorithm 128"; echo "   2001:db8::$_n/128 index 80$_n range 1"
    echo "  address-family ipv6 algorithm 129"; echo "   2001:db8::$_n/128 index 90$_n range 1"
  }
  [ $IGP = isis ] && {
    echo "  address-family ipv6"; echo "   2001:db8::$_n/128 index 10$_n range 1"
    echo "  address-family ipv6 algorithm 129"; echo "   2001:db8::$_n/128 index 190$_n range 1"
  }
  if [ $IGP = ospf6 ]; then echo "router ospfv3 1"; echo " router-id 192.0.2.$_n"
  elif [ $IGP = isis ]; then echo "router isis"; echo " net 49.0001.0000.0000.000$_n.00"; echo " hostname $1"; echo " is-type level-1"
  else echo "router ospf 1"; echo " router-id 192.0.2.$_n"; fi
  echo " segment-routing mpls"; echo " affinity-map RED bit-position 0"
  echo " flex-algo 128"
  case $1 in pe*) echo "  advertise-definition"; echo "  metric-type delay"; [ $IGP != isis ] && echo "  prefix-metric" ;; esac
  echo " flex-algo 129"
  case $1 in pe*) echo "  advertise-definition"; echo "  affinity"; echo "   exclude-any"; echo "    name RED" ;; esac
  [ $IGP = ospf6 ] && for _f in ipv6 ipv4; do echo " address-family $_f unicast"; echo " exit-address-family"; done
  echo "end"
}
frr_cfg() { # NAME
  _n=$(num $1)
  echo "hostname $1"; echo "log file /tmp/frr-$1.log"; echo "ip forwarding"; echo "ipv6 forwarding"; [ $IGP = isis ] && echo "affinity-map RED bit-position 0"
  ifs $1 | while read _if _net _area _delay _col _cost; do
    echo "interface $_if"; echo " ip address 10.80.$_net.$_n/24"
    if [ $IGP = isis ]; then
      echo " ip router isis 1"; echo " ipv6 router isis 1"; echo " isis network point-to-point"; echo " isis hello-interval 1"; echo " isis hello-multiplier 4"
      echo " link-params"; echo "  delay $_delay min $_delay max $_delay"; [ $_col = - ] || echo "  affinity $_col"; echo " exit-link-params"
    elif [ $IGP = ospf6 ]; then echo " ipv6 address 2001:db8:80$_net::$_n/64"; echo " ipv6 ospf6 area $_area"; echo " ipv6 ospf6 network point-to-point"; echo " ipv6 ospf6 hello-interval 1"; echo " ipv6 ospf6 dead-interval 4"; echo " ipv6 ospf6 cost $_cost"
    else echo " ip ospf area $_area"; echo " ip ospf network point-to-point"; echo " ip ospf hello-interval 1"; echo " ip ospf dead-interval 4"; echo " ip ospf cost $_cost"; fi
  done
  echo "interface lo"; echo " ip address 192.0.2.$_n/32"
  if [ $IGP = ospf ]; then
    echo " ip ospf area 0"; echo "router ospf"; echo " ospf router-id 192.0.2.$_n"; echo " capability opaque"; echo " router-info area"
    return
  fi
  if [ $IGP = ospf6 ]; then
    echo " ipv6 address 2001:db8::$_n/128"; echo " ipv6 ospf6 area 0"; echo "router ospf6"; echo " ospf6 router-id 192.0.2.$_n"
    return
  fi
  echo " ipv6 address 2001:db8::$_n/128"; echo " ip router isis 1"; echo " ipv6 router isis 1"; echo " isis passive"
  echo "router isis 1"; echo " net 49.0001.0000.0000.000$_n.00"; echo " is-type level-1"; echo " metric-style wide"; echo " mpls-te on"
  echo " flex-algo 129"; echo "  dataplane sr-mpls"
  # FRR can say that an algorithm uses the delay, not compute it
  [ $1 = p1 ] && { echo " flex-algo 128"; echo "  advertise-definition"; echo "  metric-type delay"; echo "  priority 200"; }
  echo " segment-routing on"; echo " segment-routing global-block 16000 23999 local-block 5000 5999"; echo " segment-routing node-msd 8"
  echo " segment-routing prefix 192.0.2.$_n/32 index $_n"; echo " segment-routing prefix 192.0.2.$_n/32 algorithm 129 index 90$_n"
  echo " segment-routing prefix 2001:db8::$_n/128 index 10$_n"; echo " segment-routing prefix 2001:db8::$_n/128 algorithm 129 index 190$_n"
}
start_go() { # NAME
  mkdir -p /etc/fa/$1; go_cfg $1 > /etc/fa/$1/$1.cfg
  ip netns exec $1 bgprouter -config /etc/fa/$1/$1.cfg >>/var/log/fa-$1.log 2>&1 </dev/null &
  echo $! > /tmp/fa-$1.pid
}
stop_go() {
  _p=$(cat /tmp/fa-$1.pid); kill $_p 2>/dev/null
  _k=0; while kill -0 $_p 2>/dev/null && [ $_k -lt 30 ]; do sleep 1; _k=$((_k+1)); done
}
start_frr() { # NAME
  ns $1 sysctl -qw net.mpls.platform_labels=100000 2>/dev/null
  for i in lo eth1 eth2; do ns $1 sysctl -qw net.mpls.conf.$i.input=1 2>/dev/null; done
  rm -f /tmp/frr-$1.log; : > /tmp/frr-$1.log; chown frr:frr /tmp/frr-$1.log; mkdir -p /etc/frr/$1 /var/run/frr/$1 /var/lib/frr/$1 /lib/frr/$1
  frr_cfg $1 > /etc/frr/$1/frr.conf; echo "service integrated-vtysh-config" > /etc/frr/$1/vtysh.conf
  chown -R frr:frr /etc/frr/$1 /var/run/frr /var/lib/frr
  for d in mgmtd zebra ${IGPD}; do ns $1 /usr/lib/frr/$d -d -N $1 </dev/null >/dev/null 2>&1 || bad "$d starts in $1"; done
  sleep 2; vtysh -N $1 -f /etc/frr/$1/frr.conf >/var/log/vtysh-$1.log 2>&1 || { bad "FRR takes the configuration of $1"; grep -v "^Waiting\|processing failure" /var/log/vtysh-$1.log | head -8; }
}
teardown() {
  for r in $GO; do stop_go $r; done
  for r in $GO; do check "$r leaves no labels after a clean stop" "! ns $r ip -f mpls route show 2>/dev/null | grep ."; done
  for r in $FRR; do for f in /var/run/frr/$r/*.pid; do kill $(cat $f) 2>/dev/null; done; done
  sleep 3
  for n in $GO $FRR; do ip netns del $n; rm -rf /var/run/frr/$n; done
  rm -rf /etc/fa; rm -f /run/fa-*.sock
}

# ---- what the checks look at
# sid ROUTER ALGORITHM PREFIX: "label interface=outgoing..." of a prefix SID at a bgprouter
sid() { gapi $1 /api/segment-routing | jq -r --argjson a $2 --arg p $3 '.prefix_sids[]? | select(.prefix == $p and (.algorithm // 0) == $a) | [.label, ((.paths // [])[] | .interface + "=" + ((.out // ["pop"])[0] | tostring))] | map(tostring) | join(" ")'; }
flex() { gapi $1 /api/segment-routing | jq -r --argjson a $2 --arg p "${4:-$PROTO}" ".igps[] | select(.protocol == \$p) | .flex_algo[]? | select(.algorithm == \$a) | $3"; }
labels() { ns $1 ip -f mpls route show $2; }
# send ROUTER LABEL VIA IF: ROUTER's own packets to pe2 get LABEL; unsend takes it back
send() { ns $1 ip rule add pref 10 from 192.0.2.$(num $1) to 192.0.2.4 lookup 99; ns $1 ip route add table 99 192.0.2.4/32 encap mpls $2 via $3 dev $4; }
unsend() { ns $1 ip rule del pref 10; ns $1 ip route flush table 99; }
send6() { ns $1 ip -6 rule add pref 10 from 2001:db8::$(num $1) to 2001:db8::4 lookup 99; ns $1 ip -6 route add table 99 2001:db8::4/128 encap mpls $2 via $3 dev $4; }
unsend6() { ns $1 ip -6 rule del pref 10; ns $1 ip -6 route flush table 99; }
fping6() { ns $1 ping -c${2:-3} -i0.2 -W1 -I 2001:db8::$(num $1) 2001:db8::4; }
fping() { ns $1 ping -c${2:-3} -i0.2 -W1 -I 192.0.2.$(num $1) 192.0.2.4; }

isis() {
  # FRR sends a changed LSP up to 30 s after the last one (lsp-gen-interval): 30 s is too short here
  wait_for 90 "pe1 runs algorithm 129 with its own definition" "[ \"\$(flex pe1 129 '[.active, .definition.router] | join(\" \")')\" = 'true 0000.0000.0001' ]"
  wait_for 60 "FRR elects bgprouter's definition and runs it" "vty p1 'show isis flex-algo 129' > /tmp/f && grep 'Source: 0000.0000.0001' /tmp/f && grep 'Local state: enabled' /tmp/f && grep -A3 'Exclude-any admin-group' /tmp/f | grep 'Bit positions: 0'"
  wait_for 60 "pe1 to pe2 without the RED link: over p2 only" "[ \"\$(sid pe1 129 192.0.2.4/32)\" = '16904 eth2=16904' ]"
  check "the ordinary SID uses both ways" "[ \"\$(sid pe1 0 192.0.2.4/32)\" = '16004 eth1=16004 eth2=16004' ]"
  wait_for 60 "IPv6 in the algorithm" "[ \"\$(sid pe1 129 2001:db8::4/128)\" = '17904 eth2=17904' ]"
  wait_for 60 "FRR's p1 goes to pe2 through bgprouter" "vty p1 'show isis route algorithm 129' | grep '192.0.2.4/32' | grep '10.80.1.1'"
  check "FRR reads bgprouter's delays and affinities" "vty p1 'show isis database detail p2.00-00' > /tmp/f && grep -i 'Applications: 0x10.*Flex-Algo' /tmp/f && grep 'Min/Max Link Delay: 5000 / 5000' /tmp/f"
  check "FRR reads the definitions as they were meant" "vty p1 'show isis database detail pe1.00-00' > /tmp/f && grep -A3 'Flex-Algo Definition: 128' /tmp/f | grep 'Metric-Type: 1' && grep -A3 'Flex-Algo Definition: 129' /tmp/f | grep 'Metric-Type: 0' && ! grep -i 'unsupported sub-TLV' /tmp/f"
  check "nothing in the log of FRR's IS-IS about our TLVs" "! grep -iE 'malformed|unsupported|TLV.*(length|size)' /tmp/frr-p1.log /tmp/frr-pe2.log"
  wait_for 60 "algorithm 128: FRR's definition wins with priority 200" "[ \"\$(flex pe1 128 '[.definition.router, .definition.priority, .definition.metric_type] | map(tostring) | join(\" \")')\" = '0000.0000.0002 200 Delay' ]"
  check "it runs between the bgprouters; FRR takes no part" "[ \"\$(sid pe1 128 192.0.2.3/32)\" = '16803 eth2=pop' ] && [ -z \"\$(sid pe1 128 192.0.2.4/32)\" ]"
  gcli pe1 "show isis flex-algo"; gcli pe1 "show isis topology flex-algo 129"; gcli pe1 "show isis rib flex-algo 129"
  if [ $TRAFFIC = 1 ]; then
    wait_for 20 "labels in the kernels" "labels pe1 16904 | grep 'as to 16904 via inet 10.80.2.3' && labels p2 16904 | grep 'via inet 10.80.4.4' && labels p1 16904 | grep 'as to 16904 via inet 10.80.1.1'"
    send p1 16904 10.80.1.1 eth1
    seen pe1 eth2 mpls "fping p1" > /tmp/s1
    check "from FRR's p1 through both bgprouters to pe2" "fping p1 && grep -E 'label 16904.*192.0.2.2 > 192.0.2.4: ICMP echo request' /tmp/s1 || { echo captured:; cat /tmp/s1 /tmp/cap.err; false; }"
    unsend p1
    send pe1 16904 10.80.1.2 eth1
    seen pe1 eth1 mpls "fping pe1" > /tmp/s2
    check "FRR forwards the algorithm's label: back over pe1, not over the RED link" "fping pe1 && [ \$(grep -cE 'label 16904.*192.0.2.1 > 192.0.2.4: ICMP echo request' /tmp/s2) = 6 ]"
    unsend pe1
  fi

  echo "== $IGP: changes on running routers =="
  vconf p1 "interface eth2" "link-params" "no affinity RED" >/dev/null; vconf pe2 "interface eth1" "link-params" "no affinity RED" >/dev/null
  wait_for 40 "the link is not RED any more: both ways" "[ \"\$(sid pe1 129 192.0.2.4/32)\" = '16904 eth1=16904 eth2=16904' ]"
  vconf p1 "interface eth2" "link-params" "affinity RED" >/dev/null
  wait_for 40 "RED at p1's end only: pe1 avoids it" "[ \"\$(sid pe1 129 192.0.2.4/32)\" = '16904 eth2=16904' ]"
  gconf pe1 "router isis" "flex-algo 129" "metric-type te" >/dev/null
  wait_for 20 "another metric, and FRR leaves: it cannot compute it" "vty p1 'show isis flex-algo 129' | grep 'disabled (unsupported definition)' && [ -z \"\$(sid pe1 129 192.0.2.4/32)\" ]"
  gconf pe1 "router isis" "flex-algo 129" "metric-type igp" >/dev/null
  wait_for 40 "and back" "[ \"\$(sid pe1 129 192.0.2.4/32)\" = '16904 eth2=16904' ]"
  gconf pe1 "router isis" "flex-algo 129" "no advertise-definition" >/dev/null
  wait_for 20 "nobody defines 129: it stops, with the reason" "[ -z \"\$(sid pe1 129 192.0.2.3/32)\" ] && [ -z \"\$(sid p2 129 192.0.2.1/32)\" ] && gcli pe1 'show isis flex-algo 129' | grep 'Disabled: Yes (no'"
  check "the ordinary SIDs are untouched" "[ \"\$(sid pe1 0 192.0.2.4/32)\" = '16004 eth1=16004 eth2=16004' ]"
  [ $TRAFFIC = 1 ] && wait_for 10 "its labels are gone from the kernel" "! ns pe1 ip -f mpls route show | grep '^169' && ! ns p2 ip -f mpls route show | grep '^169'"
  vconf p1 "router isis 1" "flex-algo 129" "advertise-definition" "affinity exclude-any RED" >/dev/null
  wait_for 40 "FRR defines it: bgprouter follows" "[ \"\$(flex pe1 129 '.definition.router')\" = 0000.0000.0002 ] && [ \"\$(sid pe1 129 192.0.2.4/32)\" = '16904 eth2=16904' ]"
}

ospf() {
  wait_for 90 "both algorithms run on pe1" "[ \"\$(flex pe1 128 .active) \$(flex pe1 129 .active)\" = 'true true' ]"
  wait_for 60 "border routers run them in both areas" "[ \$(flex p1 128 '.active' | grep -c true) = 2 ] && [ \$(flex p2 129 '.active' | grep -c true) = 2 ]"
  wait_for 30 "128, delay: to pe2 in the other area over p1" "[ \"\$(sid pe1 128 192.0.2.4/32)\" = '16804 eth1=16804' ]"
  check "its metric is the delay of the whole way" "flex pe1 128 '.prefixes[] | select(.prefix == \"192.0.2.4/32\") | .metric' | grep -xE '400[0-9]'"
  wait_for 30 "129, without RED: over p2" "[ \"\$(sid pe1 129 192.0.2.4/32)\" = '16904 eth2=16904' ]"
  wait_for 60 "the shortest path is over x, which takes no part" "ns pe1 ip route show 192.0.2.4 | grep 'via 10.80.5.5'"
  wait_for 30 "back from pe2" "[ \"\$(sid pe2 128 192.0.2.1/32)\" = '16801 eth1=16801' ] && [ \"\$(sid pe2 129 192.0.2.1/32)\" = '16901 eth2=16901' ]"
  wait_for 20 "FRR keeps and floods the opaque LSAs" "vty x 'show ip ospf database opaque-area adv-router 192.0.2.1' | grep 'Opaque-Type 4' && vty x 'show ip ospf database opaque-area adv-router 192.0.2.4' | grep 'Opaque-Type 7'"
  gcli pe1 "show ip ospf flex-algo"; gcli pe1 "show ip ospf topology flex-algo 128"; gcli pe1 "show ip ospf rib flex-algo 128"
  if [ $TRAFFIC = 1 ]; then
    wait_for 20 "labels in the kernels" "labels pe1 16804 | grep 'as to 16804 via inet 10.80.1.2' && labels p1 16804 | grep 'via inet 10.80.3.4' && labels p2 16904 | grep 'via inet 10.80.4.4'"
    # nothing pushes an algorithm's label by itself: the packets go to pe1 with it
    send p2 16804 10.80.2.1 eth1
    seen pe1 eth1 mpls "fping p2" > /tmp/s1
    check "a packet with 16804 takes the fast way" "fping p2 && grep -E 'label 16804.*192.0.2.3 > 192.0.2.4: ICMP echo request' /tmp/s1"
    unsend p2
    send p1 16904 10.80.1.1 eth1
    seen pe2 eth2 icmp "fping p1" > /tmp/s2
    check "a packet with 16904 stays off the RED link" "fping p1 && grep '192.0.2.2 > 192.0.2.4: ICMP echo request' /tmp/s2"
    unsend p1
    gconf pe1 "segment-routing traffic-eng" "policy FAST" "color 128 end-point ipv4 192.0.2.4" "binding-sid mpls 15128" "candidate-paths" "preference 100" "constraints" "segments" "algorithm 128" "exit" "exit" "dynamic" >/dev/null
    wait_for 20 "a segment routing policy with algorithm 128 is up, its binding SID in the kernel" "labels pe1 15128 | grep 'as to 16804 via inet 10.80.1.2'"
    send p2 15128 10.80.2.1 eth1
    seen pe1 eth1 mpls "fping p2" > /tmp/s3
    check "packets with the binding SID take the algorithm's way" "fping p2 && grep -E 'label 16804.*192.0.2.3 > 192.0.2.4: ICMP echo request' /tmp/s3"
    unsend p2
    gconf pe1 "no segment-routing traffic-eng" >/dev/null
    wait_for 10 "without the policy its label is gone" "! labels pe1 15128 | grep ."
    send p2 16804 10.80.2.1 eth1
  fi

  echo "== $IGP: changes on running routers =="
  gconf p1 "performance-measurement" "interface eth2" "delay-measurement" "advertise-delay 20000" >/dev/null
  wait_for 30 "p1's right link got slow: 128 moves to p2" "[ \"\$(sid pe1 128 192.0.2.4/32)\" = '16804 eth2=16804' ]"
  [ $TRAFFIC = 1 ] && wait_for 10 "and the packets with it" "fping p2"
  gconf p1 "performance-measurement" "interface eth2" "delay-measurement" "advertise-delay 2000" >/dev/null
  wait_for 30 "fast again" "[ \"\$(sid pe1 128 192.0.2.4/32)\" = '16804 eth1=16804' ]"
  ns p1 ip link set eth2 down
  wait_for 30 "the link fails: over p2" "[ \"\$(sid pe1 128 192.0.2.4/32)\" = '16804 eth2=16804' ]"
  [ $TRAFFIC = 1 ] && { wait_for 10 "traffic too" "fping p2"; unsend p2; }
  ns p2 ip link set eth2 down
  wait_for 30 "no way left in the algorithms; the ordinary one still works over x" "[ -z \"\$(sid pe1 128 192.0.2.4/32)\" ] && [ -z \"\$(sid pe1 129 192.0.2.4/32)\" ] && ns pe1 ping -c1 -W1 192.0.2.4"
  ns p1 ip link set eth2 up; ns p2 ip link set eth2 up
  wait_for 60 "both links are back" "[ \"\$(sid pe1 128 192.0.2.4/32)\" = '16804 eth1=16804' ] && [ \"\$(sid pe1 129 192.0.2.4/32)\" = '16904 eth2=16904' ]"
  for r in pe1 pe2; do gconf $r "router ospf 1" "no flex-algo 129" >/dev/null; done
  wait_for 30 "nobody defines 129 any more: it stops on p2" "[ \$(flex p2 129 .active | grep -c false) = 2 ] && [ -z \"\$(sid p2 129 192.0.2.2/32)\" ]"
  check "128 goes on" "[ \"\$(sid pe1 128 192.0.2.4/32)\" = '16804 eth1=16804' ]"
  command -v tshark >/dev/null || return 0
  echo "== $IGP: read by Wireshark =="
  timeout 60 ip netns exec x tcpdump -p -U -i eth1 -w /tmp/ospf.pcap proto ospf 2>/dev/null & _c=$!
  sleep 2; vty x "clear ip ospf process" >/dev/null; sleep 15; kill -TERM $_c; wait $_c 2>/dev/null
  tshark -r /tmp/ospf.pcap -V > /tmp/ospf.txt 2>/dev/null
  check "definition: algorithm, delay, M flag" "grep -iE 'Flexible Algorithm Definition|Flex-Algo.* Definition' /tmp/ospf.txt && grep -iE 'Metric.Type.*(Delay|1)' /tmp/ospf.txt"
  check "link attributes for flexible algorithms with the delay" "grep -iE 'Application.Specific Link Attributes' /tmp/ospf.txt && grep -iE 'Delay.*2000' /tmp/ospf.txt"
  # the prefix metric (sub-TLV 3) is not known to Wireshark 4.4: only the unit tests read it
  check "nothing malformed" "! grep -iE 'malformed|expert info .(error|warning)' /tmp/ospf.txt"
  grep -iE 'flex|algorithm|delay' /tmp/ospf.txt | sed 's/^ *//' | sort | uniq -c | sort -rn | head -30 | sed 's/^/    /'
}

# ospfv3: the way is as in ospf(); x is on the shortest path of IPv6 only
ospf6() {
  d=2001:db8::
  wait_for 90 "both algorithms run on pe1, in both address families" "[ \"\$(flex pe1 128 .active) \$(flex pe1 129 .active) \$(flex pe1 128 .active ospf6-ipv4) \$(flex pe1 129 .active ospf6-ipv4)\" = 'true true true true' ]"
  wait_for 60 "border routers run them in both areas" "[ \$(flex p1 128 '.active' | grep -c true) = 2 ] && [ \$(flex p2 129 '.active' | grep -c true) = 2 ] && [ \$(flex p2 129 '.active' ospf6-ipv4 | grep -c true) = 2 ]"
  wait_for 30 "128, delay: to pe2 in the other area over p1" "[ \"\$(sid pe1 128 ${d}4/128)\" = '16804 eth1=16804' ] && [ \"\$(sid pe1 128 192.0.2.4/32)\" = '17804 eth1=17804' ]"
  check "its metric is the delay of the whole way" "flex pe1 128 '.prefixes[] | select(.prefix == \"${d}4/128\") | .metric' | grep -xE '400[0-9]'"
  wait_for 30 "129, without RED: over p2" "[ \"\$(sid pe1 129 ${d}4/128)\" = '16904 eth2=16904' ] && [ \"\$(sid pe1 129 192.0.2.4/32)\" = '17904 eth2=17904' ]"
  wait_for 60 "the shortest path is over x, which takes no part and has no extended LSAs" "ns pe1 ip -6 route show ${d}4 | grep 'dev eth3'"
  check "where every router takes part it is over both" "ns pe1 ip route show 192.0.2.4 > /tmp/r; grep -q eth1 /tmp/r && grep -q eth2 /tmp/r"
  wait_for 30 "back from pe2" "[ \"\$(sid pe2 128 ${d}1/128)\" = '16801 eth1=16801' ] && [ \"\$(sid pe2 129 ${d}1/128)\" = '16901 eth2=16901' ]"
  wait_for 20 "FRR keeps the LSAs it does not know: router information and E-Router-LSA of pe1" "vty x 'show ipv6 ospf6 database dump' > /tmp/x; grep -A3 -i 'a0 *0c\|a0 *21' /tmp/x | grep . || vty x 'show ipv6 ospf6 database' | grep -iE 'unknown.*192.0.2.1'"
  gcli pe1 "show ospfv3 ipv6 flex-algo"; gcli pe1 "show ospfv3 ipv6 topology flex-algo 128"; gcli pe1 "show ospfv3 ipv4 rib flex-algo 128"
  if [ $TRAFFIC = 1 ]; then
    wait_for 20 "labels in the kernels" "labels pe1 16804 | grep 'as to 16804 via inet6 fe80.*eth1' && labels p1 16804 | grep 'via inet6 fe80.*eth2' && labels p2 16904 | grep 'via inet6 fe80.*eth2' && labels pe1 17804 | grep 'as to 17804 via inet 10.80.1.2'"
    send6 p2 16804 2001:db8:802::1 eth1
    seen pe1 eth1 mpls "fping6 p2" > /tmp/s1
    check "a packet with 16804 takes the fast way" "fping6 p2 && grep -E 'label 16804.*${d}3 > ${d}4: .*ICMP6, echo request' /tmp/s1"
    unsend6 p2
    send6 p1 16904 2001:db8:801::1 eth1
    seen pe2 eth2 icmp6 "fping6 p1" > /tmp/s2
    check "a packet with 16904 stays off the RED link" "fping6 p1 && grep '${d}2 > ${d}4: .*ICMP6, echo request' /tmp/s2"
    unsend6 p1
    send p2 17804 10.80.2.1 eth1
    seen pe1 eth1 mpls "fping p2" > /tmp/s4
    check "IPv4 over OSPFv3: a packet with 17804 takes the fast way" "fping p2 && grep -E 'label 17804.*192.0.2.3 > 192.0.2.4: ICMP echo request' /tmp/s4"
    unsend p2
    gconf pe1 "segment-routing traffic-eng" "policy FAST" "color 128 end-point ipv6 ${d}4" "binding-sid mpls 15128" "candidate-paths" "preference 100" "constraints" "segments" "algorithm 128" "exit" "exit" "dynamic" >/dev/null
    wait_for 20 "a segment routing policy with algorithm 128 is up, its binding SID in the kernel" "labels pe1 15128 | grep 'as to 16804 via inet6 fe80.*eth1'"
    send6 p2 15128 2001:db8:802::1 eth1
    seen pe1 eth1 mpls "fping6 p2" > /tmp/s3
    check "packets with the binding SID take the algorithm's way" "fping6 p2 && grep -E 'label 16804.*${d}3 > ${d}4: .*ICMP6, echo request' /tmp/s3"
    unsend6 p2
    gconf pe1 "no segment-routing traffic-eng" >/dev/null
    wait_for 10 "without the policy its label is gone" "! labels pe1 15128 | grep ."
    send6 p2 16804 2001:db8:802::1 eth1
  fi

  echo "== $IGP: changes on running routers =="
  gconf p1 "performance-measurement" "interface eth2" "delay-measurement" "advertise-delay 20000" >/dev/null
  wait_for 30 "p1's right link got slow: 128 moves to p2" "[ \"\$(sid pe1 128 ${d}4/128)\" = '16804 eth2=16804' ] && [ \"\$(sid pe1 128 192.0.2.4/32)\" = '17804 eth2=17804' ]"
  [ $TRAFFIC = 1 ] && wait_for 10 "and the packets with it" "fping6 p2"
  gconf p1 "performance-measurement" "interface eth2" "delay-measurement" "advertise-delay 2000" >/dev/null
  wait_for 30 "fast again" "[ \"\$(sid pe1 128 ${d}4/128)\" = '16804 eth1=16804' ]"
  ns p1 ip link set eth2 down
  wait_for 30 "the link fails: over p2" "[ \"\$(sid pe1 128 ${d}4/128)\" = '16804 eth2=16804' ]"
  [ $TRAFFIC = 1 ] && { wait_for 10 "traffic too" "fping6 p2"; unsend6 p2; }
  ns p2 ip link set eth2 down
  wait_for 30 "no way left in the algorithms; the ordinary one still works over x" "[ -z \"\$(sid pe1 128 ${d}4/128)\" ] && [ -z \"\$(sid pe1 129 ${d}4/128)\" ] && ns pe1 ping -c1 -W1 -I ${d}1 ${d}4"
  ns p1 ip link set eth2 up; ns p2 ip link set eth2 up
  wait_for 60 "both links are back" "[ \"\$(sid pe1 128 ${d}4/128)\" = '16804 eth1=16804' ] && [ \"\$(sid pe1 129 ${d}4/128)\" = '16904 eth2=16904' ] && [ \"\$(sid pe1 128 192.0.2.4/32)\" = '17804 eth1=17804' ]"
  for r in $GO; do gconf $r "router ospfv3 1" "address-family ipv6 unicast" "extended-lsa only" >/dev/null; done
  wait_for 60 "extended LSAs only: the same ways; x, which has none, is out" "[ \"\$(sid pe1 128 ${d}4/128)\" = '16804 eth1=16804' ] && [ \"\$(sid pe1 129 ${d}4/128)\" = '16904 eth2=16904' ] && ns pe1 ip -6 route show ${d}4 > /tmp/r && grep -q 'dev eth[12]' /tmp/r && ! grep -q 'dev eth3' /tmp/r"
  for r in $GO; do gconf $r "router ospfv3 1" "address-family ipv6 unicast" "no extended-lsa only" >/dev/null; done
  wait_for 60 "and back" "[ \"\$(sid pe1 128 ${d}4/128)\" = '16804 eth1=16804' ] && ns pe1 ip -6 route show ${d}4 | grep -q 'dev eth3'"
  for r in pe1 pe2; do gconf $r "router ospfv3 1" "no flex-algo 129" >/dev/null; done
  wait_for 30 "nobody defines 129 any more: it stops on p2" "[ \$(flex p2 129 .active | grep -c false) = 2 ] && [ -z \"\$(sid p2 129 ${d}2/128)\" ]"
  check "128 goes on" "[ \"\$(sid pe1 128 ${d}4/128)\" = '16804 eth1=16804' ]"
  command -v tshark >/dev/null || return 0
  echo "== $IGP: read by Wireshark =="
  timeout 60 ip netns exec x tcpdump -p -U -i eth1 -w /tmp/ospf6.pcap ip6 proto 89 2>/dev/null & _c=$!
  sleep 2; vty x "clear ipv6 ospf6 process" >/dev/null; sleep 15; kill -TERM $_c; wait $_c 2>/dev/null
  tshark -r /tmp/ospf6.pcap -V > /tmp/ospf6.txt 2>/dev/null
  check "definition: algorithm, delay, M flag" "grep -iE 'Flexible Algorithm Definition|Flex-Algo.* Definition' /tmp/ospf6.txt && grep -iE 'Metric.Type.*(Delay|1)' /tmp/ospf6.txt"
  # Wireshark 4.4 does not know extended LSAs (types 33 to 41): only the unit tests read them
  check "nothing malformed" "! grep -iE 'malformed|expert info .(error|warning)' /tmp/ospf6.txt | grep -v 'Unknown LSA Type'"
  grep -iE 'flex|algorithm|delay|LS Type|sub-tlv|unknown' /tmp/ospf6.txt | sed 's/^ *//' | sort | uniq -c | sort -rn | head -60 | sed 's/^/    /'
}

# ---- run
[ $MODE = mpls ] && {
  rc-service bgprouter stop >/dev/null 2>&1
  for m in mpls_router mpls_iptunnel mpls_gso dummy veth; do modprobe $m 2>/dev/null; done
  [ -x $here/bgprouter ] && cp $here/bgprouter "$(command -v bgprouter)"
  addgroup -S frr 2>/dev/null; addgroup -S frrvty 2>/dev/null; adduser -S -D -H -G frr frr 2>/dev/null; addgroup frr frrvty 2>/dev/null
}
TRAFFIC=0; [ -d /proc/sys/net/mpls ] && TRAFFIC=1
[ $MODE = mpls ] && [ $TRAFFIC = 0 ] && bad "the kernel has MPLS"
for IGP in ${IGPS:-isis ospf ospf6}; do
  echo "== $IGP =="
  case $IGP in
    isis) IGPD=isisd PROTO=isis SHOW=isis GO="pe1 p2" FRR="p1 pe2" ;;
    ospf) IGPD=ospfd PROTO=ospf SHOW="ip ospf" GO="pe1 p1 p2 pe2" FRR="x" ;;
    ospf6) IGPD=ospf6d PROTO=ospf6 SHOW=ospfv3 GO="pe1 p1 p2 pe2" FRR="x" ;;
  esac
  rm -rf /etc/fa; build
  for r in $GO; do start_go $r; done; for r in $FRR; do start_frr $r; done
  for r in $GO; do wait_for 60 "$r started" "gcli $r 'show version'" || tail -5 /var/log/fa-$r.log; done
  $IGP
  teardown
  for r in $GO; do
    grep -E 'level=(ERROR)|panic|DATA RACE' /var/log/fa-$r.log | head -5 | cut -c1-240 | sed 's/^/    /' > /tmp/errs
    if [ -s /tmp/errs ]; then bad "$IGP: no errors in $r's log"; cat /tmp/errs; else ok "$IGP: no errors in $r's log"; fi
    rm -f /var/log/fa-$r.log
  done
done
if [ $MODE = mpls ]; then echo "INTERAS VM TEST DONE passed=$pass failed=$fail"; else echo "FLEXALGO TEST DONE passed=$pass failed=$fail"; fi
