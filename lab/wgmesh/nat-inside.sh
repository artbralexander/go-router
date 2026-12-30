#!/bin/bash
# Inside a privileged container without network (lab/wgmesh/nat.sh). Two sites, a NAT in front
# of each, an anchor, and a router that is the Internet:
#
#   a 192.168.1.10 - na - [cgna] - 198.51.100.1 \
#                                                 inet - 192.0.2.1 (and .2) anchor
#   b 192.168.2.10 - nb ---------- 203.0.113.1  /
#
# Every site is a NAT router itself: conntrack, masquerade, and an input chain that drops.
set -u
B=/lab/wgnat.test S=/tmp/nat
pass=0 fail=0 table=()
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
no() { echo "  FAIL $1"; fail=$((fail + 1)); }
check() { local n=$1; shift; if "$@"; then ok "$n"; else no "$n"; fi; }
n() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
prog() { local ns=$1; shift; n "$ns" env WGNAT="$1" $B -test.run '^TestWGNATLab$' -test.timeout 0; }
link() { # ns1 if1 addr1 ns2 if2 addr2
  ip link add "$2" netns "$1" type veth peer name "$5" netns "$4"
  n "$1" ip addr add "$3" dev "$2"; n "$1" ip link set "$2" up
  n "$4" ip addr add "$6" dev "$5"; n "$4" ip link set "$5" up
}
clean() {
  local p
  p=$(jobs -p); [ -z "$p" ] || kill $p 2>/dev/null
  pkill -f "$B" 2>/dev/null
  wait 2>/dev/null
  local x; for x in $(ip netns list | cut -d' ' -f1); do ip netns del "$x"; done
  rm -rf $S; mkdir -p $S
}
trap clean EXIT

# nat NS KIND OUTSIDE HOST: port 51821 and 51822 of the host behind it become 34567 and 34568.
nat() {
  local ns=$1 kind=$2 out=$3 host=$4 post pre="" input="iif wan udp dport 1024-65535 drop"
  local map="snat ip to $out : udp sport map { 51821 : 34567, 51822 : 34568 }"
  case $kind in
    eim|short|open) post="$map" ;;
    sym) post="masquerade fully-random" ;;
    cone) post="$map"; pre="iif wan ip daddr $out udp dport { 34567, 34568 } dnat ip to $host : udp dport map { 34567 : 51821, 34568 : 51822 }" ;;
  esac
  [ "$kind" != open ] || input="" # a Linux NAT without a firewall: strangers' packets get a conntrack entry
  [ "$kind" != short ] || n "$ns" sysctl -qw net.netfilter.nf_conntrack_udp_timeout=12 net.netfilter.nf_conntrack_udp_timeout_stream=12
  n "$ns" sysctl -qw net.ipv4.ip_forward=1
  n "$ns" nft -f - <<X || no "nft $kind"
table ip nat {
  chain pre { type nat hook prerouting priority dstnat; $pre; }
  chain post { type nat hook postrouting priority srcnat; oif wan ip saddr $host udp sport { 51821, 51822 } $post; oif wan masquerade; }
  chain in { type filter hook input priority 0; $input; }
}
X
}

site() { # NS ADDR GATEWAY [vrf]: a firewall and NAT of its own
  local ns=$1 gw=$3
  n "$ns" sysctl -qw net.ipv4.ip_forward=1
  if [ "${4:-}" = vrf ]; then
    n "$ns" ip link add internet type vrf table 100; n "$ns" ip link set internet up
    n "$ns" ip link set eth0 master internet
    n "$ns" ip route add default via "$gw" vrf internet
    n "$ns" ip rule add pref 970 fwmark 0x10000064 lookup 100
    n "$ns" sysctl -qw net.ipv4.udp_l3mdev_accept=1
  else
    n "$ns" ip route add default via "$gw"
  fi
  n "$ns" nft -f - <<X
table ip fw {
  chain in { type filter hook input priority 0; policy drop; ct state established,related accept; iifname "lo" accept; iifname "wg-*" accept; udp dport { 51821, 51822 } accept; }
  chain post { type nat hook postrouting priority srcnat; oifname { "eth0", "internet" } masquerade; }
}
X
}

# topo KIND_A KIND_B [OPTION...]: double (carrier NAT before na), vrf (a's underlay in a VRF)
topo() {
  local ka=$1 kb=$2 opts=" ${*:3} "
  clean
  for x in inet anchor a b na nb cgna; do ip netns add $x; n $x ip link set lo up; done
  link anchor eth0 192.0.2.1/24 inet anc 192.0.2.254/24
  n anchor ip addr add 192.0.2.2/24 dev eth0; n anchor ip route add default via 192.0.2.254
  n inet sysctl -qw net.ipv4.ip_forward=1
  if [[ $opts == *" double "* ]]; then
    link cgna wan 198.51.100.1/24 inet ia 198.51.100.254/24; n cgna ip route add default via 198.51.100.254
    link na wan 100.64.0.2/24 cgna lan 100.64.0.1/24; n na ip route add default via 100.64.0.1
    link a eth0 192.168.1.10/24 na lan 192.168.1.1/24
    # the home router gives out ports 34567 and 34568; the carrier's NAT maps those again
    nat na eim 100.64.0.2 192.168.1.10
    n cgna sysctl -qw net.ipv4.ip_forward=1
    local post="snat ip to 198.51.100.1 : udp sport map { 34567 : 45671, 34568 : 45672 }"
    [ "$ka" != sym ] || post="masquerade fully-random"
    n cgna nft -f - <<X
table ip nat {
  chain post { type nat hook postrouting priority srcnat; oif wan udp sport { 34567, 34568 } $post; oif wan masquerade; }
  chain in { type filter hook input priority 0; iif wan udp dport 1024-65535 drop; }
}
X
  else
    link na wan 198.51.100.1/24 inet ia 198.51.100.254/24; n na ip route add default via 198.51.100.254
    link a eth0 192.168.1.10/24 na lan 192.168.1.1/24
    nat na "$ka" 198.51.100.1 192.168.1.10
  fi
  link nb wan 203.0.113.1/24 inet ib 203.0.113.254/24; n nb ip route add default via 203.0.113.254
  link b eth0 192.168.2.10/24 nb lan 192.168.2.1/24
  nat nb "$kb" 203.0.113.1 192.168.2.10
  delays
  avrf=""; [[ $opts != *" vrf "* ]] || avrf=vrf
  site a 192.168.1.10 192.168.1.1 $avrf; site b 192.168.2.10 192.168.2.1
}
delays() { local d; for d in anc ia ib; do n inet tc qdisc add dev $d root netem delay 8ms 2>/dev/null; done; }

# same HAIRPIN ISOLATED: both sites behind na, in one LAN or in two that do not reach each other
same() {
  clean
  for x in inet anchor a b na; do ip netns add $x; n $x ip link set lo up; done
  link anchor eth0 192.0.2.1/24 inet anc 192.0.2.254/24
  n anchor ip addr add 192.0.2.2/24 dev eth0; n anchor ip route add default via 192.0.2.254
  n inet sysctl -qw net.ipv4.ip_forward=1
  link na wan 198.51.100.1/24 inet ia 198.51.100.254/24; n na ip route add default via 198.51.100.254
  n na sysctl -qw net.ipv4.ip_forward=1
  link a eth0 192.168.1.10/24 na lana 192.168.1.1/24
  link b eth0 192.168.2.10/24 na lanb 192.168.2.1/24
  local iso="" hair=""
  [ "$2" = 0 ] || iso='iifname { "lana", "lanb" } oifname { "lana", "lanb" } ct original ip daddr 192.168.0.0/16 drop;'
  [ "$1" = 0 ] || hair='ip daddr 198.51.100.1 dnat ip to udp dport map { 34567 : 192.168.1.10 . 51821, 34568 : 192.168.1.10 . 51822, 35567 : 192.168.2.10 . 51821, 35568 : 192.168.2.10 . 51822 };'
  n na nft -f - <<X || no "nft same NAT"
table ip nat {
  chain pre { type nat hook prerouting priority dstnat; iifname { "lana", "lanb" } $hair }
  chain post { type nat hook postrouting priority srcnat
    oif wan ip saddr 192.168.1.10 snat ip to 198.51.100.1 : udp sport map { 51821 : 34567, 51822 : 34568 }
    oif wan ip saddr 192.168.2.10 snat ip to 198.51.100.1 : udp sport map { 51821 : 35567, 51822 : 35568 }
    ct status dnat ip saddr 192.168.1.10 snat ip to 198.51.100.1 : udp sport map { 51821 : 34567, 51822 : 34568 }
    ct status dnat ip saddr 192.168.2.10 snat ip to 198.51.100.1 : udp sport map { 51821 : 35567, 51822 : 35568 }
  }
  chain fwd { type filter hook forward priority 0; $iso }
  chain in { type filter hook input priority 0; iif wan udp dport 1024-65535 drop; iifname { "lana", "lanb" } ip daddr 198.51.100.1 drop; }
}
X
  [ "$1" = 1 ] || n na nft delete chain ip nat pre 2>/dev/null
  avrf=""
  delays
  site a 192.168.1.10 192.168.1.1; site b 192.168.2.10 192.168.2.1
}

echo_on() {
  prog anchor '{"Mode":"echo","Echo":["192.0.2.1:7001","192.0.2.1:7002","192.0.2.2:7001"]}' &
  sleep 1
}
E='"Echo":["192.0.2.1:7001","192.0.2.1:7002","192.0.2.2:7001"]'

# probe NS MAPPING FILTERING: is the NAT what its name says?
probe() {
  local out; out=$(prog "$1" "{\"Mode\":\"probe\",$E}" | grep '^probe:')
  if [[ $out == *"mapping $2, filtering $3,"* ]]; then ok "NAT of $1: mapping $2, filtering $3"; else no "NAT of $1: want $2, $3; $out"; fi
}
declare -A MAP=([eim]=endpoint-independent [open]=endpoint-independent [short]=endpoint-independent [cone]=endpoint-independent [sym]=address-and-port-dependent)
declare -A FIL=([eim]=address-and-port-dependent [open]=address-and-port-dependent [short]=address-and-port-dependent [cone]=endpoint-independent [sym]=address-and-port-dependent)

start() {
  pkill -f "$B" 2>/dev/null; sleep .3
  local dev="" mark=0; [ "$avrf" != vrf ] || { dev=internet; mark=$((0x10000064)); }
  prog anchor "{\"Mode\":\"anchor\",\"Anchor\":\"192.0.2.1\",\"Status\":\"$S/anchor\"}" >$S/anchor.log 2>&1 &
  sleep .5
  prog a "{\"Mode\":\"site\",\"Name\":\"a\",\"Anchor\":\"192.0.2.1\",\"Local\":\"192.168.1.10\",\"VRF\":\"$dev\",\"Mark\":$mark,\"Status\":\"$S/a\"}" >$S/a.log 2>&1 &
  prog b "{\"Mode\":\"site\",\"Name\":\"b\",\"Anchor\":\"192.0.2.1\",\"Local\":\"192.168.2.10\",\"Status\":\"$S/b\"}" >$S/b.log 2>&1 &
}
paths() { grep -o '"Path":"[a-z]*"' $S/a $S/b 2>/dev/null | cut -d'"' -f4 | sort | uniq -c | tr -s ' \n' ' '; }
all() { [ "$(paths)" = " 4 $1 " ]; } # two devices at two sites
await() { local i; for i in $(seq $(($2 * 5))); do all "$1" && return 0; sleep .2; done; return 1; }
pings() { # both devices, both directions; prints the losses
  local out="" i
  for i in 0 1; do
    out+="$(n a ping -q -i .05 -c "${1:-20}" -W 1 10.9.$i.2 | grep -o '[0-9]*% packet loss') "
    out+="$(n b ping -q -i .05 -c "${1:-20}" -W 1 10.9.$i.1 | grep -o '[0-9]*% packet loss') "
  done
  echo "$out"
}
traffic() { local p; p=$(pings "${1:-20}"); [ "$p" = "0% packet loss 0% packet loss 0% packet loss 0% packet loss " ] || { echo "    $p"; return 1; }; }
logs() { grep -h 'wireguard mesh\|send' $S/a.log $S/b.log | head -${1:-12} | sed 's/^/    /'; }

# expect NAME PATH: both sites, both devices, and traffic
expect() {
  local name=$1 want=$2 got
  start
  if ! await "$([ "$want" = punched ] && echo punched || echo relay)" 40; then
    no "$name: want $want, got $(paths)"; logs 20; table+=("$name|$want|$(paths)|-"); return 1
  fi
  if [ "$want" = relay ]; then # stays there after the attempt
    for i in $(seq 100); do [ "$(grep -h 'hole punching failed' $S/a.log $S/b.log | wc -l)" -ge 4 ] && break; sleep .2; done
    check "$name: every device says that and why punching failed" [ "$(grep -h 'hole punching failed' $S/a.log $S/b.log | wc -l)" = 4 ]
    check "$name: on the relay" all relay
  else
    ok "$name: punched"
    check "$name: one line per device says that it worked" [ "$(grep -h 'hole punching worked' $S/a.log $S/b.log | wc -l)" = 4 ]
    sleep 1; local r1 r2; r1=$(grep -o '"Packets[AB]*":[0-9]*' $S/anchor | tr '\n' ' ')
  fi
  check "$name: traffic in both directions" traffic
  if [ "$want" = punched ]; then
    sleep .5; r2=$(grep -o '"Packets[AB]*":[0-9]*' $S/anchor | tr '\n' ' ')
    check "$name: nothing goes over the relay any more" [ "$r1" = "$r2" ]
  fi
  got=$(grep -h 'hole punching' $S/a.log | head -1 | sed 's/.*\(endpoint=[^ ]*\).*\(took=[^ ]*\).*/\1 \2/; s/.*reason=\("[^"]*"\).*/\1/')
  logs 2
  table+=("$name|$want|$(paths)|$got")
}

want() { # the rule, not the result: a symmetric NAT needs a full cone at the other end
  case "$1 $2" in "sym cone"|"cone sym") echo punched ;; *sym*) echo relay ;; *) echo punched ;; esac
}

pair() {
  echo "== $1 and $2 =="
  topo "$1" "$2"
  echo_on
  probe a "${MAP[$1]}" "${FIL[$1]}"; probe b "${MAP[$2]}" "${FIL[$2]}"
  expect "$1 - $2" "$(want "$1" "$2")"
}

c_eim() { pair eim eim; }
c_sym() { pair eim sym; }
c_symsym() { pair sym sym; }
c_cone() { pair cone sym; }
c_cones() { pair cone eim; }
c_open() { pair open open; }

c_double() {
  local k
  for k in eim sym; do
    echo "== carrier NAT ($k) and home router, and a port-restricted NAT =="
    topo $k eim double
    echo_on; probe a "${MAP[$k]}" address-and-port-dependent
    expect "carrier $k + home - eim" "$(want $k eim)"
  done
}

c_same() {
  local h i w
  for i in "0 0 punched" "1 1 punched" "0 1 relay"; do
    read -r h i w <<<"$i"
    echo "== both behind the same NAT: hairpin $h, the LANs are apart $i =="
    same "$h" "$i"
    expect "same NAT, hairpin $h, isolated $i" "$w"
  done
}

c_short() {
  echo "== a NAT that forgets UDP after 12 s =="
  topo short eim
  echo_on
  probe a endpoint-independent address-and-port-dependent
  local x; x=$(prog a "{\"Mode\":\"probe\",\"Delay\":15,$E}" | grep '^probe:')
  check "the NAT has forgotten a mapping after 15 s ($x)" [ "$x" = "probe: after 15 s: false" ]
  expect "short timeout - eim" punched
  sleep 45 # longer than WireGuard's keepalive and the NAT's timeout
  check "still punched after 45 s without traffic" all punched
  check "traffic at once" traffic
}

c_blocked() {
  echo "== UDP between the sites is blocked, then not, then dies =="
  topo eim eim
  n inet nft -f - <<X
table ip f { chain fwd { type filter hook forward priority 0; ip saddr { 198.51.100.1, 203.0.113.1 } ip daddr { 198.51.100.1, 203.0.113.1 } udp dport 1024-65535 counter drop; } }
X
  expect "eim - eim, UDP blocked" relay
  n inet nft delete table ip f
  check "punched by a later attempt" await punched 90
  check "traffic" traffic
  n a ping -q -i .02 -c 1500 10.9.0.2 >$S/ping 2>&1 &
  local pid=$!
  sleep 5
  n inet nft -f - <<X
table ip f { chain fwd { type filter hook forward priority 0; ip saddr { 198.51.100.1, 203.0.113.1 } ip daddr { 198.51.100.1, 203.0.113.1 } drop; } }
X
  check "back on the relay after the direct path died" await relay 20
  wait $pid
  echo "    ping during the failure: $(grep loss $S/ping)"
  check "traffic on the relay" traffic
  logs 8
}

# what changing from the relay to the direct path costs
c_switch() {
  echo "== traffic while the path changes =="
  topo eim eim
  n inet nft -f - <<X
table ip f { chain fwd { type filter hook forward priority 0; ip saddr { 198.51.100.1, 203.0.113.1 } ip daddr { 198.51.100.1, 203.0.113.1 } drop; } }
X
  start; await relay 20
  for i in $(seq 60); do grep -q 'hole punching failed' $S/a.log && break; sleep .2; done
  n inet nft delete table ip f
  n a ping -q -i .01 -c 9000 10.9.0.2 >$S/ping 2>&1 &
  local pid=$!
  check "punched" await punched 90
  sleep 3; kill -INT $pid; wait $pid
  local l; l=$(grep transmitted $S/ping); echo "    $l"
  set -- $l
  check "fewer than 30 of $1 pings lost" [ $(($1 - $4)) -lt 30 ]
  table+=("change from relay to direct|-|$(($1 - $4)) of $1 pings lost (100 a second)|-")
}

c_vrf() {
  echo "== the underlay of a in a VRF =="
  topo eim eim vrf
  expect "eim (VRF) - eim" punched
}

c_flood() {
  echo "== a flood of messages that look like ours =="
  topo cone eim
  expect "cone - eim" punched
  local pid t0 t1 l; pid=$(for x in $(pgrep -f "$B"); do grep -qa '"Name":"a"' /proc/$x/environ && echo $x; done | tail -1)
  t0=$(awk '{print $14+$15}' /proc/$pid/stat)
  prog inet '{"Mode":"flood","To":["198.51.100.1:34567"],"Secs":10}' | grep '^flood' | sed 's/^/    /' &
  l=$(n a ping -q -i .02 -c 400 10.9.0.2 | grep transmitted); wait $!
  t1=$(awk '{print $14+$15}' /proc/$pid/stat)
  echo "    site a's daemon used $((t1 - t0)) hundredths of a second in 10 s; ping: $l"
  table+=("flood from a stranger|-|daemon: $(((t1 - t0) / 10))% of a CPU; $l|-")
  check "the daemon uses less than a quarter of a CPU" [ $((t1 - t0)) -lt 250 ]
  check "still punched" all punched
  check "traffic" traffic
}

c_speed() {
  echo "== throughput =="
  topo sym sym
  n inet tc qdisc del dev anc root; n inet tc qdisc del dev ia root; n inet tc qdisc del dev ib root
  pkill -f "$B"; sleep .3
  prog anchor "{\"Mode\":\"anchor\",\"Anchor\":\"192.0.2.1\",\"Status\":\"$S/anchor\"}" >$S/anchor.log 2>&1 &
  sleep .5
  n inet ip addr add 192.0.2.77/24 dev anc
  local out; out=$(prog inet '{"Mode":"blast","Anchor":"192.0.2.1","Local":"192.0.2.77","Secs":5}' | grep '^blast\|FAIL\|refused'); echo "$out" | sed 's/^/    /'
  table+=("relay alone|-|$(echo "$out" | sed 's/blast: //' | tr '\n' ';')|-")
  start; await relay 20; sleep 6
  prog b '{"Mode":"sink","TCP":"10.9.0.2:5001"}' >/dev/null 2>&1 &
  sleep .5
  out=$(prog a '{"Mode":"tcp","TCP":"10.9.0.2:5001","Secs":5}' | grep '^tcp'); echo "    through WireGuard and the relay: $out"
  table+=("TCP through WireGuard and the relay|-|$out|-")
}

ALL="eim sym symsym cone cones open double same short blocked switch vrf flood speed"
for c in ${*:-$ALL}; do c_"$c"; done
echo; echo "== results =="
printf '%s\n' "${table[@]}" | awk -F'|' '{printf "%-38s want %-8s got %-24s %s\n", $1, $2, $3, $4}'
echo "CPUs: $(nproc), kernel $(uname -r)"
echo "passed: $pass  failed: $fail"
[ $fail = 0 ]
