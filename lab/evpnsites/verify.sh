#!/usr/bin/env bash
# Two VXLAN fabrics whose layer 2 VNIs are joined by two border gateways.
#
#   a1 --\        /-- g1 --\
#         sa ----<          >---- sb --- b1
#   a2 --/        \-- g2 --/
#
# a1, a2, b1: FRR, leaves (65001, 65002; 65003). sa, sb: FRR, the spines and route servers of
# the fabrics (65100, 65200). g1, g2: bgprouter (65011, 65012), "evpn multisite border-gateway".
# No fabric hears of the VTEPs of the other one.
#
#   192.168.10.0/24   VNI 10100 in fabric A, VNI 20100 in fabric B; route targets by hand
#   192.168.20.0/24   VNI 10201 in both, with the route targets that FRR makes itself
#                     (an odd number: each gateway forwards one of the two)
#
# Each leaf and each gateway has a host in both (namespaces h10 and h20). Frames are counted
# one by one with lab/evpnmh/probe.py; what it printed stays in the output directory.
#
# Run from the repo root in your private Docker daemon, after the lab image is built:
#   bash lab/evpnsites/verify.sh [--section reach,flood,...] [--list]
# KEEP=1 leaves it up; BIN=/path/to/bgprouter runs that static binary instead of the image's.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
. ../lib.sh
lab_begin evpnsites "$@"
nodes="sa sb a1 a2 b1 g1 g2" leaves="a1 a2 b1"
FRR=quay.io/frrouting/frr:10.2.1
here=$PWD

x() { local n=$1; shift; docker exec "est-$n" "$@"; }
sh_() { local n=$1; shift; docker exec "est-$n" sh -c "$*"; }
h() { local n=$1 v=$2; shift 2; docker exec "est-$n" ip netns exec "h$v" "$@"; }
cli() { local n=$1; shift; docker exec "est-$n" bgprouter cli -c "$*"; }
look() { local out; out=$(cat); echo "$out"; grep -qE -- "$1" <<<"$out"; }
none() { local out; out=$(cat); echo "$out"; [ -n "$out" ] && ! grep -qE -- "$1" <<<"$out"; }
has() { local n=$1 re=$2; shift 2; cli "$n" "$*" | look "$re"; }
novty() { local n=$1 re=$2; shift 2; x "$n" vtysh -c "$*" | none "$re"; }
conf() { local n=$1; shift; { echo "configure terminal"; printf '%s\n' "$@"; echo end; } | docker exec -i "est-$n" bgprouter cli; }
pid() { docker inspect -f '{{.State.Pid}}' "est-$1"; }
wire() { # NODE IF NODE IF
  docker exec est-wire sh -c "ip link add ew0 netns $(pid "$1") mtu 1600 type veth peer name ew1 netns $(pid "$3") mtu 1600 &&
    nsenter -t $(pid "$1") -n ip link set ew0 name $2 && nsenter -t $(pid "$3") -n ip link set ew1 name $4" || echo "wire $* failed"
}
gw_() { # NAME N
  # /hold keeps the container, and with it the kernel's devices, when the daemon ends
  docker run -d --name "est-$1" --hostname "$1" --network none --privileged ${BIN:+-v "$BIN:/usr/local/bin/bgprouter:ro"} \
    -v "$here/$1.conf:/r.conf:ro" --entrypoint sh bgplab-gorouter -c \
    "until ip link show eth1 >/dev/null 2>&1; do sleep 0.1; done; ip link set lo up; ip link set eth0 up; ip link set eth1 up
     for v in 10 20; do e=eth\$((v / 10 + 1)); ip netns add h\$v; ip link add \$e type veth peer name eth0 netns h\$v; ip link set \$e up
       ip netns exec h\$v sh -c \"ip link set eth0 address 02:00:00:00:\$v:1$2; ip link set eth0 up; ip addr add 192.168.\$v.1$2/24 dev eth0\"; done
     sysctl -qw net.ipv4.conf.all.rp_filter=0; mkdir -p /var/lib/bgprouter; cp /r.conf /var/lib/bgprouter/r.conf
     while :; do
       bgprouter -config /var/lib/bgprouter/r.conf; e=\$?
       [ -e /hold ] || exit \$e
       while [ -e /hold ]; do sleep 0.1; done
     done" >/dev/null
}
frr_() { # NAME ROLE N VNI10
  docker run -d --name "est-$1" --hostname "$1" --network none --privileged --ulimit nofile=65536:65536 -e "ROLE=$2" -e "N=$3" -e "V10=$4" -e V20=10201 \
    -v "$here/$1.frr:/lab/frr.conf:ro" -v "$here/frr-start.sh:/lab/start.sh:ro" -v "$here/../evpnmh/probe.py:/probe.py:ro" --entrypoint sh $FRR /lab/start.sh >/dev/null
}
down() { for n in $nodes wire; do docker rm -f -v "est-$n" >/dev/null 2>&1; done; }
up() {
  down
  docker run -d --name est-wire --privileged --pid host --network host --entrypoint sleep bgplab-gorouter infinity >/dev/null
  frr_ sa spine; frr_ sb spine; frr_ a1 leaf 1 10100; frr_ a2 leaf 2 10100; frr_ b1 leaf 3 20100; gw_ g1 1; gw_ g2 2
  # eth2 of the spines last: they wait for it
  wire a1 eth0 sa eth0; wire a2 eth0 sa eth1; wire g2 eth0 sa eth3; wire g1 eth0 sa eth2
  wire b1 eth0 sb eth0; wire g1 eth1 sb eth1; wire g2 eth1 sb eth2
}
diag() {
  local n
  for n in g1 g2; do diag_gorouter "$1" est-$n bgp evpn nft bpf
    dump "$1/est-$n.sites.txt" docker exec est-$n bgprouter cli -c "show evpn multisite" -c "show evpn multisite mac" -c "show evpn mac" -c "show bgp l2vpn evpn"; done
  for n in sa sb $leaves; do diag_frr "$1" est-$n
    dump "$1/est-$n.evpn.txt" docker exec est-$n vtysh -c "show evpn vni detail" -c "show evpn mac vni all" -c "show bgp l2vpn evpn"
    dump "$1/est-$n.evpn.txt" docker exec est-$n sh -c 'bridge fdb; bridge vlan; ip -d link'; done
}

# ---- measuring --------------------------------------------------------------------
BC=ff:ff:ff:ff:ff:ff UU=02:00:00:00:77:77
runs=0 d=
fresh() { runs=$((runs + 1)); d=$LAB_OUT/count/$runs; mkdir -p "$d"; echo "$1" > "$d/name.txt"; }
ready() { local f i; for f; do for i in $(seq 100); do grep -q ready "$f" && break; sleep 0.1; done; done; }
finish() { # count|sink PID...
  local n what=$1 end=$((SECONDS + 60)); shift; sleep 1
  while kill -0 "$@" 2>/dev/null && [ $SECONDS -lt $end ]; do
    for n in $leaves; do x $n pkill -TERM -f "probe.py $what"; done
    for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$@" 2>/dev/null || break; sleep 0.1; done
  done
  await 5 "$@"
}
# bum NAME NET FROM DSTMAC: 300 flooded frames; every leaf's host but the sender gets each
# one exactly once, the sender none
bum() {
  local name=$1 v=$2 from=$3 dst=$4 n c bad= out= want counters=() files=() tag=T$((RANDOM % 1000))
  fresh "$name"
  for n in $leaves; do files+=("$d/$n"); : > "$d/$n"; h $n $v python3 /probe.py count eth0 $tag > "$d/$n" 2>&1 & counters+=($!); done
  ready "${files[@]}"
  h "$from" $v python3 /probe.py send eth0 "$dst" $tag 300 200
  finish count "${counters[@]}"
  for n in $leaves; do
    c=$(grep "^$tag" "$d/$n"); out="$out $n: ${c#* };"; want=300; [ $n = "$from" ] && want=0
    [ "$c" = "$tag got=$want dup=0" ] || bad=1
  done
  if [ -z "$bad" ]; then ok "$name"; else echo "$out" > "$_lab_cap"; _lab_failed "$name" 1 0 "" counted "$out"; fi
}
bums() { # LABEL
  local v n
  for v in 10 20; do for n in $leaves; do bum "$1: 192.168.$v.0, broadcast from $n: everyone once, none back" $v $n $BC; done
    bum "$1: 192.168.$v.0, unknown unicast from a1" $v a1 $UU; bum "$1: 192.168.$v.0, unknown unicast from b1" $v b1 $UU; done
}
# event NAME LIMIT-MS SECONDS COMMAND...: while COMMAND runs, flows between the fabrics in
# both networks, and broadcasts from both ends. No flow is silent for longer than the limit,
# nothing arrives twice or comes back.
num() { case $1 in a1) echo 1 ;; a2) echo 2 ;; b1) echo 3 ;; esac; }
event() {
  local name=$1 limit=$2 secs=$3 p v a b port r c n t bad= sinks=() senders=() counters=() files=() total; shift 3
  local pairs="10:a1:b1:9101 10:b1:a2:9102 20:a2:b1:9103 20:b1:a1:9104"
  total=$((200 * (secs + 3)))
  fresh "$name"
  for v in 10 20; do for n in $leaves; do files+=("$d/c$v$n"); : > "$d/c$v$n"; h $n $v python3 /probe.py count eth0 SA SB > "$d/c$v$n" 2>&1 & counters+=($!); done; done
  for p in $pairs; do IFS=: read -r v a b port <<<"$p"; files+=("$d/$port"); : > "$d/$port"; h "$b" $v python3 /probe.py sink "$port" > "$d/$port" 2>&1 & sinks+=($!); done
  ready "${files[@]}"
  for v in 10 20; do
    h a1 $v python3 /probe.py send eth0 $BC SA $total 200 & senders+=($!)
    h b1 $v python3 /probe.py send eth0 $BC SB $total 200 & senders+=($!)
  done
  for p in $pairs; do IFS=: read -r v a b port <<<"$p"; h "$a" $v python3 /probe.py flows "192.168.$v.$(num "$b")" "$port" 8 50 "$secs" & senders+=($!); done
  sleep 3
  "$@" >/dev/null 2>&1
  await $((secs + 60)) "${senders[@]}"
  finish sink "${sinks[@]}"; finish count "${counters[@]}"
  for p in $pairs; do
    IFS=: read -r v a b port <<<"$p"; r=$(grep flows= "$d/$port")
    measure "$name, 192.168.$v.0, $a to $b" "$(sed -E 's/.*lost=([0-9]+) dup=([0-9]+) .*longest_gap_ms=([0-9]+)/\3 ms, \1 lost, \2 twice/' <<<"$r")" "of $((8 * 50 * secs))"
    [[ "$r" =~ received=([0-9]+)\ lost=([0-9]+) ]] && [ $((BASH_REMATCH[1] + BASH_REMATCH[2])) = $((8 * 50 * secs)) ] || bad="$bad $v:$a>$b(packets missing: $r)"
    [[ "$r" =~ flows=8\ .*dup=0\ .*longest_gap_ms=([0-9]+) ]] && [ "${BASH_REMATCH[1]}" -le "$limit" ] || bad="$bad $v:$a>$b($r)"
  done
  for v in 10 20; do for n in $leaves; do for t in SA SB; do
    c=$(grep "^$t " "$d/c$v$n"); [[ "$c" =~ got=([0-9]+)\ dup=0$ ]] || { bad="$bad $v:$n broadcasts ${c:-$t: no answer}"; continue; }
    case $n$t in
      a1SA | b1SB) [ "${BASH_REMATCH[1]}" = 0 ] || bad="$bad $v:$n came back: $c" ;;
      a2SA) [ "${BASH_REMATCH[1]}" = "$total" ] || bad="$bad $v:$n in its own fabric: $c" ;;
      *) measure "$name, 192.168.$v.0, broadcasts $t at $n" "$((total - BASH_REMATCH[1])) lost, 0 twice" "of $total" ;;
    esac
  done; done; done
  if [ -z "$bad" ]; then ok "$name: no flow silent for more than $limit ms, nothing twice or back"
  else echo "$bad" > "$_lab_cap"; _lab_failed "$name: no flow silent for more than $limit ms, nothing twice or back" 1 0 "" measured "$bad"; fi
}
# role GW BD forwards|standby
role() { cli "$1" show evpn multisite | grep -A1 "^Bridge-domain $2:" | look "Role: $3"; }
# which gateway of a bridge domain forwards; the election is by VNI, so ask instead of knowing
fwd() { if role g1 "$1" forwards >/dev/null; then echo g1; else echo g2; fi; }
settled() { local bd; for bd in 10 20; do cli g1 show evpn multisite | grep -A1 "^Bridge-domain $bd:"; cli g2 show evpn multisite | grep -A1 "^Bridge-domain $bd:"
  { role g1 $bd forwards && role g2 $bd standby; } >/dev/null || { role g2 $bd forwards && role g1 $bd standby; } >/dev/null || return 1; done; }
pinged() { h "$1" "$2" ping -c2 -i0.3 -W1 "192.168.$2.$3"; }
mesh() { # LABEL
  local l=$1 v p a b
  for v in 10 20; do for p in "a1 3" "a2 3" "b1 1" "b1 2" "a1 2" "a1 11" "a1 12" "b1 11" "b1 12"; do
    read -r a b <<<"$p"; wait_for 40 "$l: 192.168.$v.0, $a reaches .$b" pinged "$a" $v "$b"; done; done
}

[ -n "$_lab_list" ] || up
section reach "hosts of both fabrics" && {
  wait_for 120 "for each bridge domain one gateway joins the fabrics, one stands by" settled
  measure "forwarding gateway" "$(fwd 10), $(fwd 20)" "of bridge domain 10 and 20"
  shared() { cli g1 show evpn multisite; [ "$(fwd 10)" != "$(fwd 20)" ]; }
  check "each gateway forwards one of them" shared
  mesh "both gateways"
  check "b1 knows no way to a1's VTEP" novty b1 "10.0.0.1/32" "show ip route"
  check "a1 none to b1's" novty a1 "10.0.0.3/32" "show ip route"
  vteps() { x a1 vtysh -c "show evpn vni $1" | none "10.0.0.3"; }
  check "a1 has no VTEP of fabric B" vteps 10100
  check "nor where the number is the same" vteps 10201
  onegw() { x b1 bridge fdb show dev vx$1; [ "$(x b1 bridge fdb show dev vx$1 | grep '^00:00:00:00:00:00' | grep -oE 'dst [0-9.]+' | sort -u)" = "dst 10.0.0.1$(fwd "$2" | tr -d g)" ]; }
  wait_for 20 "b1 floods VNI 20100 to one gateway" onegw 20100 10
  wait_for 20 "and VNI 10201" onegw 10201 20
  atgw() { x b1 vtysh -c "show evpn mac vni 20100" | look "02:00:00:00:10:01 +remote.*10.0.0.1$(fwd 10 | tr -d g)"; }
  wait_for 20 "b1 has a1's host behind the forwarding gateway" atgw
  check "the gateway says which fabric an address is in" has "$(fwd 10)" "02:00:00:00:10:03.*other-fabric" "show evpn multisite mac"
  check "show evpn vni names the other VNI" has g1 "20100" "show evpn vni"
}
section flood "flooded frames, counted" && { quiet_wait 120 settled; mesh "before"; bums "both gateways"; }
section move "a machine that moves between the fabrics" && {
  quiet_wait 120 settled
  # it keeps its address; where it is not, its port is down
  goes() { local n; for n in $leaves; do sh_ $n "ip link set p-m10 down; ip netns exec m10 ip addr flush dev eth0"; done
    sh_ "$1" "ip link set p-m10 up; ip netns exec m10 sh -c 'ip addr add 192.168.10.99/24 dev eth0; ip link set eth0 up; for i in 1 2 3; do arping -c1 -A -I eth0 192.168.10.99 || ping -c1 -W1 192.168.10.1; done'"; }
  was= pings=()
  for at in a1 b1 a2 b1 a1; do
    fresh "the machine goes to $at"
    # 50 pings a second for 16 s from both fabrics; those lost are the time without the machine
    for from in a1 b1; do h $from 10 ping -q -c800 -i0.02 -W1 192.168.10.99 > "$d/$from" 2>&1 & pings+=($!); done
    sleep 2; goes $at >/dev/null 2>&1; await 40 "${pings[@]}"; pings=()
    if [ -n "$was" ]; then for from in a1 b1; do
      tx=$(sed -nE 's/^([0-9]+) packets transmitted.*/\1/p' "$d/$from"); rx=$(sed -nE 's/.*, ([0-9]+) (packets )?received.*/\1/p' "$d/$from")
      measure "from $was to $at, seen from $from" "$(((${tx:-0} - ${rx:-0}) * 20))" "ms without it, with the lab's commands (${rx:-0} of ${tx:-0} answers)"
      moved() { cat "$d/$from"; [ "${tx:-0}" = 800 ] && [ $((tx - rx)) -le 250 ]; }
      check "from $was to $at: $from misses it for 5 s at most" moved
    done; fi
    for from in a1 a2 b1; do wait_for 15 "at $at: $from reaches it" pinged $from 10 99; done
    was=$at side=vxlan; [ $at = b1 ] && side=other-fabric
    wait_for 10 "at $at: the gateway has it on the side $side" has "$(fwd 10)" "02:00:00:00:10:99.*$side" "show evpn multisite mac"
  done
  nodup() { cli g1 show evpn multisite mac | none duplicate && cli g2 show evpn multisite mac | none duplicate; }
  check "five moves are no duplicate address" nodup
}
section failure "a gateway fails" && {
  quiet_wait 120 settled; mesh "before"
  event "nothing happens" 200 6 true
  one=$(fwd 10); other=g1; [ $one = g1 ] && other=g2
  event "$one stops properly" 3000 14 sh_ $one 'touch /hold; pkill -TERM -x bgprouter'
  wait_for 10 "$other joins both" role $other 10 forwards
  wait_for 1 "bridge domain 20 too" role $other 20 forwards
  left() { sh_ $one 'ip -o link | grep -E "vxlan|l2bd"; nft list tables | grep evpnfar; echo end' | none "vxlan|l2bd|evpnfar"; }
  check "$one left nothing behind" left
  event "$one starts again" 3000 45 sh_ $one 'rm /hold'
  wait_for 60 "both share the work again" settled
  one=$(fwd 10)
  event "the daemon of $one is killed, its kernel goes on" 4000 14 sh_ $one 'touch /hold; pkill -KILL -x bgprouter'
  event "the daemon of $one is back" 3000 45 sh_ $one 'rm /hold'
  wait_for 60 "both share the work again" settled
  one=$(fwd 10)
  two=$(fwd 20)
  event "the daemon of $two is killed, the other bridge domain" 4000 14 sh_ $two 'touch /hold; pkill -KILL -x bgprouter'
  event "the daemon of $two is back" 3000 45 sh_ $two 'rm /hold'
  wait_for 60 "both share the work again" settled
  event "the daemon of $one stands still for 14 s" 6000 50 sh_ $one 'pkill -STOP -x bgprouter; sleep 14; pkill -CONT -x bgprouter'
  wait_for 60 "both share the work again" settled
  one=$(fwd 10)
  event "$one loses its link to fabric B" 8000 25 sh_ $one 'ip link set eth1 down'
  sh_ $one 'ip link set eth1 up'
  wait_for 90 "both share the work again" settled
  mesh "after the failures"
  bums "after the failures"
}
section config "taking it back" && {
  quiet_wait 120 settled
  one=$(fwd 10); other=g1; [ $one = g1 ] && other=g2
  conf $one "l2vpn evpn" "vni 10100" "no route-target both 65200:20100 stitching" >/dev/null
  check "$one says what is missing" has $one "no .route-target import ... stitching" "show evpn multisite"
  wait_for 30 "$other joins the fabrics" role $other 10 forwards
  wait_for 30 "a1's host reaches b1's" pinged a1 10 3
  conf $one "l2vpn evpn" "vni 10100" "route-target both 65200:20100 stitching" >/dev/null
  wait_for 60 "and back" settled
  mesh "at the end"
  clean_log() { docker logs "est-$1" 2>&1 | none "panic|level=ERROR"; }
  check "g1 log: no errors" clean_log g1
  check "g2 log: no errors" clean_log g2
}
[ -n "$_lab_list$KEEP" ] || down
lab_end
