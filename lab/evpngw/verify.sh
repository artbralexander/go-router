#!/usr/bin/env bash
# Border gateways: two bgprouters that join two VXLAN fabrics and an MPLS VPN in VRF red.
#
#           g1 (bgprouter, 65011)
#         /  |  \
#   a ---    |    --- b         a, b: FRR, one leaf each of two fabrics (65001, 65002)
#         \  |  /               pe: FRR, a PE of an MPLS VPN (65003), on both gateways
#           g2 (bgprouter, 65012)
#
# Every leaf passes the routes of one gateway to the other, so each gateway hears its own
# routes and the other's again: the loop that D-PATH has to stop. The host N behind a, b
# and pe is 10.N.0.10 and 2001:db8:N::10.
#
# VRF blue has another L3VNI in each fabric: 5010 at a, 6010 at b, and both at the gateways.
# Its hosts are 10.1N.0.10, and 10.2N.0.10 in a layer 2 VNI of the leaf; IPv6 likewise.
#
# Run from the repo root in your private Docker daemon, after the lab image is built:
#   bash lab/evpngw/verify.sh [--section fabrics,vnis,vpn,...] [--list]
# KEEP=1 leaves it up; BIN=/path/to/bgprouter runs that static binary instead of the
# image's. Without kernel MPLS (WSL2) the traffic to pe is skipped.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
. ../lib.sh
lab_begin evpngw "$@"
nodes="a b pe g1 g2"
FRR=quay.io/frrouting/frr:10.2.1
here=$PWD

x() { local n=$1; shift; docker exec "egw-$n" "$@"; }
sh_() { local n=$1; shift; docker exec "egw-$n" sh -c "$*"; }
cli() { local n=$1; shift; docker exec "egw-$n" bgprouter cli -c "$*"; }
# These print what they looked at: it is the evidence when a check fails.
look() { local out; out=$(cat); echo "$out"; grep -qE -- "$1" <<<"$out"; }
none() { local out; out=$(cat); echo "$out"; [ -n "$out" ] && ! grep -qE -- "$1" <<<"$out"; }
has() { local n=$1 re=$2; shift 2; cli "$n" "$*" | look "$re"; }
hasnt() { local n=$1 re=$2; shift 2; cli "$n" "$*" | none "$re"; }
vty() { local n=$1 re=$2; shift 2; x "$n" vtysh -c "$*" | look "$re"; }
novty() { local n=$1 re=$2; shift 2; x "$n" vtysh -c "$*" | none "$re"; }
kern() { local n=$1 re=$2; shift 2; sh_ "$n" "$*" | look "$re"; }
nokern() { local n=$1 re=$2; shift 2; sh_ "$n" "$* 2>&1; echo end" | none "$re"; }
conf() { local n=$1; shift; { echo "configure terminal"; printf '%s\n' "$@"; echo end; } | docker exec -i "egw-$n" bgprouter cli; }
logs() { docker logs "egw-$1" 2>&1; }
pid() { docker inspect -f '{{.State.Pid}}' "egw-$1"; }
wire() { # NODE IF NODE IF
  docker exec egw-wire sh -c "ip link add gww0 netns $(pid "$1") mtu 1600 type veth peer name gww1 netns $(pid "$3") mtu 1600 &&
    nsenter -t $(pid "$1") -n ip link set gww0 name $2 && nsenter -t $(pid "$3") -n ip link set gww1 name $4" || echo "wire $* failed"
}
go_() { # NAME
  docker run -d --name "egw-$1" --hostname "$1" --network none --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 ${BIN:+-v "$BIN:/usr/local/bin/bgprouter:ro"} \
    -v "$here/$1.conf:/r.conf:ro" --entrypoint sh bgplab-gorouter -c \
    "until ip link show eth2 >/dev/null 2>&1; do sleep 0.1; done; ip link set lo up; for i in 0 1 2; do ip link set eth\$i up; done
     sysctl -qw net.ipv4.conf.all.rp_filter=0; mkdir -p /var/lib/bgprouter; cp /r.conf /var/lib/bgprouter/r.conf
     while :; do # a daemon that ends takes the container along, unless the lab has stopped it (/hold)
       bgprouter -config /var/lib/bgprouter/r.conf; e=\$?
       [ -e /hold ] || exit \$e
       while [ -e /hold ]; do sleep 0.1; done
     done" >/dev/null
}
frr_() { # NAME N
  docker run -d --name "egw-$1" --hostname "$1" --network none --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 -e "N=$2" \
    -v "$here/$1.frr:/lab/frr.conf:ro" -v "$here/frr-start.sh:/lab/start.sh:ro" --entrypoint sh $FRR /lab/start.sh >/dev/null
}
down() { for n in $nodes wire; do docker rm -f -v "egw-$n" >/dev/null 2>&1; done; }
up() {
  down
  docker run -d --name egw-wire --privileged --pid host --network host --entrypoint sleep bgplab-gorouter infinity >/dev/null
  frr_ a 1; frr_ b 2; frr_ pe 3; go_ g1; go_ g2
  local i n p
  for i in 1 2; do p=0; for n in a b pe; do wire $n eth$((i - 1)) g$i eth$p; p=$((p + 1)); done; done
}
diag() {
  local n
  for n in g1 g2; do diag_gorouter "$1" egw-$n bgp evpn
    dump "$1/egw-$n.gw.txt" docker exec egw-$n bgprouter cli -c "show bgp l2vpn evpn" -c "show bgp vpnv4" -c "show ip bgp vrf red" -c "show ip bgp vrf red 10.1.0.0/24" -c "show ip bgp vrf red 10.2.0.0/24" -c "show ip route vrf red" -c "show ip route" -c "show vrf detail" -c "show ip bgp vrf blue" -c "show ip route vrf blue" -c "show ipv6 route vrf blue"
    dump "$1/egw-$n.gw.txt" docker exec egw-$n sh -c 'ip route show vrf red; ip -6 route show vrf red; ip route show vrf blue; ip -6 route show vrf blue; ip -s link; ip neigh; bridge fdb; ip -f mpls route'; done
  for n in a b pe; do diag_frr "$1" egw-$n
    dump "$1/egw-$n.gw.txt" docker exec egw-$n vtysh -c "show bgp l2vpn evpn" -c "show bgp ipv4 vpn" -c "show ip route vrf red" -c "show ipv6 route vrf red" -c "show ip route" -c "show evpn vni detail" -c "show ip route vrf blue" -c "show ipv6 route vrf blue"
    dump "$1/egw-$n.gw.txt" docker exec egw-$n sh -c 'ip route show vrf red; ip neigh; bridge fdb; ip -f mpls route'; done
}
num() { case $1 in a) echo 1 ;; b) echo 2 ;; pe) echo 3 ;; esac; }
ping4() { x "$1" ip netns exec host ping -c2 -i0.2 -W1 "10.$(num "$2").0.10"; }
ping6() { x "$1" ip netns exec host ping -6 -c2 -i0.2 -W1 "2001:db8:$(num "$2")::10"; }
# VRF blue: FROM TO HOST(blue|svi) 1|2 (10.1N or 10.2N) [COUNT]
bping4() { x "$1" ip netns exec "$3" ping -c"${5:-2}" -i0.2 -W1 "10.$4$(num "$2").0.10"; }
bping6() { x "$1" ip netns exec "$3" ping -6 -c2 -i0.2 -W1 "2001:db8:$4$(num "$2")::10"; }
detail() { x "$1" vtysh -c "show bgp l2vpn evpn route detail type prefix"; }
# [NS=blue] event NAME LIMIT-LOST FROM TO COMMAND...: 100 pings a second for 14 s while COMMAND runs
event() {
  local name=$1 limit=$2 from=$3 to=$4 out tx rx; shift 4
  out=$LAB_OUT/event-$(printf %s "$name" | tr -c 'a-z0-9' -).txt
  x "$from" ip netns exec "${NS:-host}" ping -q -c1400 -i0.01 -W1 "10.${NS:+1}$(num "$to").0.10" > "$out" 2>&1 & local job=$!
  sleep 3; "$@" >/dev/null 2>&1; wait $job
  tx=$(sed -nE 's/^([0-9]+) packets transmitted.*/\1/p' "$out"); rx=$(sed -nE 's/.*, ([0-9]+) (packets )?received.*/\1/p' "$out")
  measure "$name, $from to $to" "$((${tx:-0} - ${rx:-0})) lost" "of ${tx:-0}, 100 a second"
  if [ -n "$tx" ] && [ -n "$rx" ] && [ $((tx - rx)) -le "$limit" ]; then ok "$name: at most $limit packets lost"
  else no "$name: at most $limit packets lost" "$(cat "$out")"; fi
}
quiet() { # NODE: its table of updates sent stands still for five seconds
  sent() { x a vtysh -c "show bgp l2vpn evpn summary json" | grep -E '"(tableVersion|msgRcvd)"' | grep table; }
  local was now; was=$(sent); sleep 5; now=$(sent); echo "$was"; echo "$now"; [ -n "$was" ] && [ "$was" = "$now" ]
}
mpls=; docker run --rm --privileged --network none --entrypoint sh bgplab-gorouter -c '[ -d /proc/sys/net/mpls ]' && mpls=1

up
section fabrics "two VXLAN fabrics" && {
  both() { local r; r=$(x a vtysh -c "show ip route vrf red 10.2.0.0/24"); echo "$r"; grep -q "10.0.0.11[, ]" <<<"$r" && grep -q "10.0.0.12[, ]" <<<"$r"; }
  wait_for 90 "a has b's prefix from both gateways" both
  wait_for 60 "a's host reaches b's" ping4 a b
  wait_for 30 "and b's host a's" ping4 b a
  wait_for 30 "IPv6" ping6 a b
  for g in g1 g2; do
    wait_for 30 "$g sends to a's VTEP itself" kern $g "10.1.0.0/24 .*via 10.0.0.1 " "ip route show vrf red"
    wait_for 30 "$g sends to b's VTEP itself" kern $g "10.2.0.0/24 .*via 10.0.0.2 " "ip route show vrf red"
  done
  check "b knows no way to a's VTEP" novty b "10.0.0.1/32" "show ip route"
  nexthops() { x b vtysh -c "show ip route vrf red 10.1.0.0/24" | none "10.0.0.1[, ]"; }
  check "b's way to a's prefix ends at a gateway" nexthops
  check "g1: a's route on its way to b" has g1 "10.1.0.0" "show bgp l2vpn evpn"
}
section loop "routes that come back" && {
  # a passes g1's routes to g2 and the other way round
  echo_() { cli "$1" "show bgp l2vpn evpn" | look "10.2.0.0/24"; cli "$1" "show ip bgp vrf red 10.2.0.0/24" | look "Domain path: 65000:2 \(EVPN\)"; }
  for g in g1 g2; do
    wait_for 30 "$g hears b's prefix from the other gateway, through a, with the domain it left" echo_ $g
    check "$g prefers the original" has $g "best \(Domain Path\)" "show ip bgp vrf red 10.2.0.0/24"
  done
  wait_for 30 "the tables are at rest" quiet
}
section vnis "another L3VNI in each fabric" && {
  both_() { local r; r=$(x "$1" vtysh -c "show ip route vrf blue $2"); echo "$r"; grep -q "10.0.0.11[, ]" <<<"$r" && grep -q "10.0.0.12[, ]" <<<"$r"; }
  wait_for 90 "a has b's prefix from both gateways" both_ a 10.12.0.0/24
  wait_for 30 "and b a's" both_ b 10.11.0.0/24
  for p in "a b" "b a"; do
    wait_for 60 "${p% *}'s host reaches ${p#* }'s" bping4 $p blue 1
    wait_for 30 "IPv6" bping6 $p blue 1
  done
  for g in g1 g2; do
    for f in "" "-6 "; do
      if [ -z "$f" ]; then p1=10.11.0.0/24 p2=10.12.0.0/24 v=; else p1=2001:db8:11::/64 p2=2001:db8:12::/64 v=::ffff:; fi
      wait_for 30 "$g sends to a with VNI 5010 ($p1)" kern $g "$p1 .*via ${v}10.0.0.1 dev l3br5010" "ip ${f}route show vrf blue"
      wait_for 30 "$g sends to b with VNI 6010 ($p2)" kern $g "$p2 .*via ${v}10.0.0.2 dev l3br6010" "ip ${f}route show vrf blue"
    done
    check "$g: show vrf detail" has $g "Fabric-external L3VNI 6010, EVPN RD 10.0.0.1[12]:6010" "show vrf detail"
    wait_for 30 "$g hears b's prefix from the other gateway, through a, with the domain it left" has $g "Domain path: 65000:2 \(EVPN\)" "show ip bgp vrf blue 10.12.0.0/24"
    check "$g prefers the original" has $g "best \(Domain Path\)" "show ip bgp vrf blue 10.12.0.0/24"
  done
  check "a sees nothing of b's VNI" novty a "RT:65000:6010" "show bgp l2vpn evpn"
  check "b sees nothing of a's VNI" novty b "RT:65000:5010" "show bgp l2vpn evpn"
  # what the kernels of the gateways carried
  carried() { local n=0 g i; for g in g1 g2; do for i in rx tx; do n=$((n + $(x $g cat "/sys/class/net/l3vx$1/statistics/${i}_packets"))); done; done; echo $n; }
  was5=$(carried 5010); was6=$(carried 6010)
  check "20 pings from a to b" bping4 a b blue 1 20
  used() { local n; n=$(($(carried "$1") - $2)); echo "$n packets with VNI $1"; [ $n -ge 40 ]; }
  check "in and out with VNI 5010 on a's side" used 5010 "$was5"
  check "and with VNI 6010 on b's" used 6010 "$was6"
  # hosts in a layer 2 VNI, once they have spoken
  for n in a b; do sh_ $n "ip netns exec svi ping -c2 -W1 10.2$(num $n).0.1; ip netns exec svi ping -6 -c2 -W1 2001:db8:2$(num $n)::1" >/dev/null; done
  for g in g1 g2; do
    wait_for 30 "$g has a's host from its type 2 route" kern $g "10.21.0.10 .*via 10.0.0.1 dev l3br5010" "ip route show vrf blue"
    wait_for 30 "and b's, of the other fabric" kern $g "10.22.0.10 .*via 10.0.0.2 dev l3br6010" "ip route show vrf blue"
    wait_for 30 "IPv6" kern $g "2001:db8:22::10 .*via ::ffff:10.0.0.2 dev l3br6010" "ip -6 route show vrf blue"
  done
  wait_for 30 "b has the way to a's host from the gateways" vty b "10.0.0.1[12][, ]" "show ip route vrf blue 10.21.0.10/32"
  wait_for 30 "and a to b's" vty a "10.0.0.1[12][, ]" "show ip route vrf blue 10.22.0.10/32"
  wait_for 30 "these hosts reach each other" bping4 a b svi 2
  wait_for 30 "IPv6" bping6 b a svi 2
  NS=blue event "g1 loses its link to b in blue" 300 a b x g1 ip link set eth1 down
  wait_for 30 "g1 reaches b through g2, with their fabric's VNI" kern g1 "10.12.0.0/24 .*via 10.0.0.12 dev l3br5010" "ip route show vrf blue"
  x g1 ip link set eth1 up
  wait_for 60 "and directly again" kern g1 "10.12.0.0/24 .*via 10.0.0.2 dev l3br6010" "ip route show vrf blue"
  wait_for 60 "for a too" both_ a 10.12.0.0/24
  wait_for 60 "and b" both_ b 10.11.0.0/24
}
section vpn "a VXLAN fabric and an MPLS VPN" && {
  wait_for 90 "pe has a's prefix from a gateway" vty pe "10.1.0.0/24" "show ip route vrf red"
  wait_for 30 "and b's" vty pe "10.2.0.0/24" "show ip route vrf red"
  wait_for 60 "a has pe's prefix as an EVPN route" vty a "B.*10.3.0.0/24.*10.0.0.1[12]" "show ip route vrf red"
  wait_for 30 "and b" vty b "B.*10.3.0.0/24.*10.0.0.1[12]" "show ip route vrf red"
  check "IPv6 is not sent on without its line" novty pe "2001:db8:1::" "show bgp ipv6 vpn"
  if [ -n "$mpls" ]; then
    for p in "a pe" "pe a" "b pe" "pe b"; do wait_for 60 "${p% *}'s host reaches ${p#* }'s" ping4 $p; done
  else skip "traffic between VXLAN and MPLS" "this kernel has no MPLS"; fi
}
section failure "a gateway fails" && {
  event "g1 loses its link to b" 300 a b x g1 ip link set eth1 down
  g1b() { cli g1 "show ip bgp vrf red 10.2.0.0/24" | look "Domain path"; }
  wait_for 30 "g1 reaches b through g2" g1b
  viag2() { x a vtysh -c "show ip route vrf red 10.2.0.0/24" | none "10.0.0.11[, ]"; }
  wait_for 30 "and does not offer that way to a" viag2
  x g1 ip link set eth1 up
  wait_for 60 "it is back" kern g1 "10.2.0.0/24 .*via 10.0.0.2 " "ip route show vrf red"
  wait_for 60 "for a too" vty a "10.0.0.11[, ]" "show ip route vrf red 10.2.0.0/24"
  # its links stay up: only BGP tells the neighbors (their hold time is 9 s)
  stop_g2() { sh_ g2 'touch /hold; pkill -TERM -x bgprouter'; sleep 3; x a vtysh -c "show ip route vrf red 10.2.0.0/24" > "$LAB_OUT/a-after-stop.txt"; x pe vtysh -c "show ip route vrf red 10.1.0.0/24" > "$LAB_OUT/pe-after-stop.txt"; }
  event "g2 stops" 100 a b stop_g2
  left() { cat "$LAB_OUT/$1-after-stop.txt"; grep -q "$2" "$LAB_OUT/$1-after-stop.txt" && ! grep -q "$3" "$LAB_OUT/$1-after-stop.txt"; }
  check "a had left it within three seconds" left a "10.0.0.11[, ]" "10.0.0.12[, ]"
  check "and pe" left pe "10.100.31.2[, ]" "10.100.32.2[, ]"
  sh_ g2 'rm /hold'
  wait_for 60 "a uses g2 again after its start" vty a "10.0.0.12[, ]" "show ip route vrf red 10.2.0.0/24"
  event "g2 is killed" 1100 a b docker rm -f -v egw-g2
  wait_for 20 "a's host reaches b's through g1" ping4 a b
}
section config "taking it back" && {
  conf g1 "router bgp 65011" "address-family vpnv4" "no import l2vpn evpn re-originate" >/dev/null
  wait_for 20 "pe loses the fabrics' prefixes" novty pe "10.[12].0.0/24" "show bgp ipv4 vpn"
  conf g1 "router bgp 65011" "address-family l2vpn evpn" "no neighbor 10.100.21.1 peer-type fabric-external" >/dev/null
  wait_for 20 "b has no way through g1 to a any more" novty b "10.0.0.11[, ]" "show ip route vrf red 10.1.0.0/24"
  conf g1 "router bgp 65011" "address-family l2vpn evpn" "neighbor 10.100.21.1 peer-type fabric-external" "address-family vpnv4" "import l2vpn evpn re-originate" >/dev/null
  wait_for 30 "and on again" ping4 a b
  wait_for 30 "for pe too" vty pe "10.1.0.0/24" "show ip route vrf red"
  event "blue loses its second L3VNI, red" 5 a b conf g1 "vrf definition blue" "no vni 6010 fabric-external"
  wait_for 20 "b has no way through g1 to a's blue any more" novty b "10.0.0.11[, ]" "show ip route vrf blue 10.11.0.0/24"
  nodev() { ! x g1 ip link show l3br6010; }
  check "and its device is gone" nodev
  conf g1 "vrf definition blue" "vni 6010 fabric-external" >/dev/null
  wait_for 60 "and on again" bping4 a b blue 1
  wait_for 60 "with the hosts of the other fabric" kern g1 "10.22.0.10 .*dev l3br6010" "ip route show vrf blue"
  # blue was restarted on purpose above, and the router says so; nothing else may be wrong
  clean_log() { logs g1 | grep -v 'msg="configuration change disrupts" unit="vrf blue"' | none "level=ERROR|panic|level=WARN.*(malformed|fib|vrf|evpn)"; }
  check "g1 log: no errors" clean_log
}
[ -n "$KEEP" ] || down
lab_end
