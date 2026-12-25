#!/usr/bin/env bash
# Routing in EVPN: one anycast gateway on two bgprouter VTEPs and an FRR one, host routes
# (symmetric IRB), hosts that move, ARP and ND suppression, a server on an Ethernet
# segment, and a central gateway.
#
#                    core (FRR: loopbacks and EVPN routes, eBGP)
#             /                  |                    \
#   v1 (bgprouter)        v2 (bgprouter)          f3 (FRR)
#    VNI 10100: h1         VNI 10100: h2           VNI 10100: h3
#                          VNI 10200: g2           VNI 10200: g3
#    VNI 10400: gateway    VNI 10400: c2
#   hm: one host with a cable to each VTEP in VNI 10100, of which one is in use (a virtual
#       machine that moves); srv: a server with an LACP bond to v1 and v2.
#
# VNI 10100 is 192.168.100.0/24 and 2001:db8:100::/64, VNI 10200 is .200, both in VRF red
# with L3VNI 5000 and the same gateway on each VTEP. v1 does not have VNI 10200.
#
# Run from the repo root in your private Docker daemon, after the lab image is built:
#   bash lab/evpnirb/verify.sh [--section gateway,routes,...] [--list]
# KEEP=1 leaves it up; BIN=/path/to/bgprouter runs that static binary instead of the
# image's.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
. ../lib.sh
lab_begin evpnirb "$@"
nodes="core v1 v2 f3 h1 h2 h3 hm g2 g3 c2 srv"
FRR=quay.io/frrouting/frr:10.2.1
GW=02:00:5e:00:00:01
here=$PWD

x() { local n=$1; shift; docker exec "eib-$n" "$@"; }
sh_() { local n=$1; shift; docker exec "eib-$n" sh -c "$*"; }
cli() { local n=$1; shift; docker exec "eib-$n" bgprouter cli -c "$*"; }
# These print what they looked at: it is the evidence when a check fails.
look() { local out; out=$(cat); echo "$out"; grep -qE -- "$1" <<<"$out"; }
none() { local out; out=$(cat); echo "$out"; [ -n "$out" ] && ! grep -qE -- "$1" <<<"$out"; }
has() { local n=$1 re=$2; shift 2; cli "$n" "$*" | look "$re"; }
vty() { local n=$1 re=$2; shift 2; x "$n" vtysh -c "$*" | look "$re"; }
kern() { local n=$1 re=$2; shift 2; sh_ "$n" "$*" | look "$re"; }
nokern() { local n=$1 re=$2; shift 2; sh_ "$n" "$*" | none "$re"; }
cache() { cli "$1" "show evpn arp-cache vni ${3:-10100}" | look "$2"; }
cache_gone() { cli "$1" "show evpn arp-cache vni 10100" | none "$2 "; }
macips() { x "$1" vtysh -c "show bgp l2vpn evpn route type macip"; }
logs() { docker logs "eib-$1" 2>&1; }
conf() { local n=$1; shift; { echo "configure terminal"; printf '%s\n' "$@"; echo end; } | docker exec -i "eib-$n" bgprouter cli; }
pid() { docker inspect -f '{{.State.Pid}}' "eib-$1"; }
wire() { # NODE IF NODE IF
  docker exec eib-wire sh -c "ip link add irw0 netns $(pid "$1") mtu 1600 type veth peer name irw1 netns $(pid "$3") mtu 1600 &&
    nsenter -t $(pid "$1") -n ip link set irw0 name $2 && nsenter -t $(pid "$3") -n ip link set irw1 name $4" || echo "wire $* failed"
}
go_() { # NAME LAST-INTERFACE
  docker run -d --name "eib-$1" --hostname "$1" --network none --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 ${BIN:+-v "$BIN:/usr/local/bin/bgprouter:ro"} \
    -v "$here/$1.conf:/r.conf:ro" --entrypoint sh bgplab-gorouter -c \
    "until ip link show $2 >/dev/null 2>&1; do sleep 0.1; done; ip link set lo up; ip link set eth0 up
     sysctl -qw net.ipv4.conf.all.rp_filter=0; mkdir -p /var/lib/bgprouter; cp /r.conf /var/lib/bgprouter/r.conf
     exec bgprouter -config /var/lib/bgprouter/r.conf" >/dev/null
}
frr_() { # NAME ROLE
  docker run -d --name "eib-$1" --hostname "$1" --network none --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 -e "ROLE=$2" \
    -v "$here/$1.frr:/lab/frr.conf:ro" -v "$here/frr-start.sh:/lab/start.sh:ro" --entrypoint sh $FRR /lab/start.sh >/dev/null
}
host_() { # NAME
  docker run -d --name "eib-$1" --hostname "$1" --network none --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
    -v "$here/../evpnmh/probe.py:/probe.py:ro" -v "$here/wire.py:/wire.py:ro" --entrypoint sh $FRR -c "exec sleep infinity" >/dev/null
}
ip_() { # NAME DEV SUBNET HOST: addresses and default routes through the anycast gateway
  sh_ "$1" "ip addr add 192.168.$3.$4/24 dev $2; ip addr add 2001:db8:$3::$4/64 dev $2 nodad; ip link set $2 mtu 1500 up
    ip route replace default via 192.168.$3.1; ip -6 route replace default via 2001:db8:$3::1"
}
down() { for n in $nodes wire; do docker rm -f -v "eib-$n" >/dev/null 2>&1; done; }
up() {
  down
  docker run -d --name eib-wire --privileged --pid host --network host --entrypoint sleep bgplab-gorouter infinity >/dev/null
  frr_ core core; frr_ f3 vtep; go_ v1 eth3; go_ v2 eth5
  local h; for h in h1 h2 h3 hm g2 g3 c2 srv; do host_ $h; done
  sh_ hm 'ip link add bond0 type bond mode active-backup num_grat_arp 2'
  sh_ srv 'ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4'
  # the last interface of each router is wired last: it is what they wait for
  wire core eth1 v1 eth0; wire core eth2 v2 eth0; wire core eth3 f3 eth0
  wire v1 eth1 h1 eth0; wire v1 eth2 hm m-1; wire v1 eth3 srv s-1
  wire v2 eth1 h2 eth0; wire v2 eth2 hm m-2; wire v2 eth3 srv s-2; wire v2 eth4 g2 eth0; wire v2 eth5 c2 eth0
  wire f3 eth1 h3 eth0; wire f3 eth2 hm m-3; wire f3 eth3 g3 eth0
  sh_ hm 'for i in m-1 m-2 m-3; do ip link set $i down; ip link set $i mtu 1500 master bond0; ip link set $i up; done; ip link set bond0 type bond active_slave m-1'
  sh_ srv 'for i in s-1 s-2; do ip link set $i down; ip link set $i mtu 1500 master bond0; ip link set $i up; done'
  ip_ h1 eth0 100 11; ip_ h2 eth0 100 12; ip_ h3 eth0 100 13; ip_ hm bond0 100 50; ip_ srv bond0 100 60
  ip_ g2 eth0 200 12; ip_ g3 eth0 200 13
  sh_ c2 'ip addr add 192.168.104.12/24 dev eth0; ip link set eth0 mtu 1500 up; ip route add default via 192.168.104.1'
}
diag() {
  local n
  for n in v1 v2; do diag_gorouter "$1" eib-$n bgp evpn
    dump "$1/eib-$n.irb.txt" docker exec eib-$n bgprouter cli -c "show fabric forwarding anycast-gateway" -c "show evpn arp-cache" -c "show evpn mac" -c "show evpn duplicate" -c "show bgp l2vpn evpn" -c "show ip route vrf red" -c "show ipv6 route vrf red"
    dump "$1/eib-$n.irb.txt" docker exec eib-$n sh -c 'ip neigh; ip -6 neigh; bridge fdb; ip route show vrf red; ip -6 route show vrf red; ip -d addr; tc filter show dev vxlan10100 ingress'; done
  for n in core f3; do diag_frr "$1" eib-$n
    dump "$1/eib-$n.irb.txt" docker exec eib-$n vtysh -c "show evpn arp-cache vni all" -c "show evpn mac vni all" -c "show bgp l2vpn evpn" -c "show ip route vrf red" -c "show ipv6 route vrf red" -c "show evpn vni detail"
    dump "$1/eib-$n.irb.txt" docker exec eib-$n sh -c 'ip neigh; ip -6 neigh; bridge fdb'; done
}

# ---- measuring --------------------------------------------------------------------
# Every measurement has a directory of its own, which stays with the results.
runs=0; run=
new_run() { runs=$((runs + 1)); run=$LAB_OUT/measured/$runs; mkdir -p "$run"; }
ready() { local f i; for f; do for i in $(seq 100); do grep -q ready "$f" && break; sleep 0.1; done; done; }
addr() { case $1 in h1) echo 192.168.100.11 ;; h2) echo 192.168.100.12 ;; h3) echo 192.168.100.13 ;; hm) echo "${HMADDR:-192.168.100.50}" ;; srv) echo 192.168.100.60 ;; g2) echo 192.168.200.12 ;; g3) echo 192.168.200.13 ;; esac; }
# event NAME LIMIT-MS SECONDS "FROM:TO..." COMMAND...: 8 flows per pair of 100 packets/s
# while COMMAND runs; no flow may be silent for longer than the limit
event() {
  local name=$1 limit=$2 secs=$3 pairs=$4 p a b port bad= r i=0; shift 4
  new_run
  local senders=() sinks=()
  for p in $pairs; do b=${p#*:}; port=$((9300 + i)); i=$((i + 1)); : > "$run/$port"; x "$b" python3 /probe.py sink $port > "$run/$port" 2>&1 & sinks+=($!); done
  ready "$run"/*
  i=0
  for p in $pairs; do a=${p%:*}; b=${p#*:}; x "$a" python3 /probe.py flows "$(addr "$b")" $((9300 + i)) 8 100 "$secs" & senders+=($!); i=$((i + 1)); done
  sleep 3
  "$@"
  wait "${senders[@]}"; sleep 1
  for p in $pairs; do x "${p#*:}" pkill -TERM -f 'probe.py sink'; done
  wait "${sinks[@]}"
  i=0
  for p in $pairs; do
    r=$(grep flows= "$run/$((9300 + i))"); i=$((i + 1))
    measure "$name, ${p/:/ to }" "$(sed -E 's/.*lost=([0-9]+) dup=([0-9]+) .*longest_gap_ms=([0-9]+)/\3 ms, \1 lost, \2 twice/' <<<"$r")" "of $((800 * secs))"
    [[ "$r" =~ received=([0-9]+)\ lost=([0-9]+) ]] && [ $((BASH_REMATCH[1] + BASH_REMATCH[2])) = $((800 * secs)) ] || bad="$bad $p(packets missing: $r)"
    [[ "$r" =~ longest_gap_ms=([0-9]+) ]] && [ "${BASH_REMATCH[1]}" -le "$limit" ] || bad="$bad $p($r)"
  done
  if [ -z "$bad" ]; then ok "$name: no flow silent for more than $limit ms"
  else echo "$bad" > "$_lab_cap"; _lab_failed "$name: no flow silent for more than $limit ms" 1 0 "" measured "$bad"; fi
}
ping4() { x "$1" ping -c2 -i0.2 -W1 "$2"; }
ping6() { x "$1" ping -6 -c2 -i0.2 -W1 "$2"; }
# watchers IP SECONDS HOST...: what arrives at each host about an address, in $run/HOST
watchers() {
  local a=$1 s=$2 h; shift 2; new_run; watching=()
  for h; do : > "$run/$h"; x "$h" python3 /wire.py watch eth0 "$s" "$a" > "$run/$h" 2>&1 & watching+=($!); done
  ready "$run"/*
}
unseen() { cat "$run"/*; [ "$(cat "$run"/* | grep -c 'asked=0 ')" = "$1" ]; }
gone() { sh_ "$1" "ip neigh flush all; ip -6 neigh flush all" >/dev/null 2>&1; }
gwreply() { # HOST DEV KIND SRC GW: exactly one answer, from the fabric's MAC
  x "$1" python3 /wire.py "$3" "$2" "$4" "$5" | look "^replies=1 macs=$GW\$"
}

up
section gateway "one gateway on every VTEP" && {
  quiet_wait 60 ping4 h3 192.168.100.1 # nobody knows a host that has never spoken
  wait_for 90 "v1 hears of h3 behind f3 (FRR)" cache v1 "192.168.100.13 .*remote.*10.0.0.3"
  for h in h1:v1 h2:v2 h3:f3; do n=${h%:*}
    wait_for 20 "$n: the gateway of ${h#*:} answers, once, with the fabric's MAC" gwreply $n eth0 gw "$(addr $n)" 192.168.100.1
    wait_for 20 "$n: the same for IPv6" gwreply $n eth0 gw6 "2001:db8:100::1${n#h}" 2001:db8:100::1
  done
  check "v1: the bridge has the fabric's MAC" kern v1 "$GW" "ip link show br10100"
  check "v1: and the link-local address made from it, no other" sh -c "docker exec eib-v1 ip -6 addr show br10100 scope link | tee /dev/stderr | grep -c 'inet6 fe80' | grep -x 1 && docker exec eib-v1 ip -6 addr show br10100 | grep fe80::5eff:fe00:1"
  for n in v1 v2; do check "$n: no duplicate of the gateway address found" nokern $n "dadfailed|tentative" "ip -6 addr"; done
  watchers 192.168.100.1 4 h2 h3
  for i in 1 2 3; do gwreply h1 eth0 gw 192.168.100.11 192.168.100.1 >/dev/null; done; wait "${watching[@]}"
  check "h2 and h3 do not see h1 ask for the gateway" unseen 2
  gwroute() { macips core | none "\\[(192.168.100.1|2001:db8:100::1)\\]|\\[$GW\\]"; }
  check "nobody advertises the gateway" gwroute
  check "show fabric forwarding anycast-gateway" has v1 "10100 +br10100 +red +5000 +yes +yes +no" "show fabric forwarding anycast-gateway"
}
section routes "host routes and routing between the VNIs" && {
  for p in h1:100.12 h1:100.13 h1:200.12 h1:200.13 h2:200.12 h2:200.13 h3:200.12 g3:100.11 g2:100.11; do n=${p%:*} s=${p#*:}
    wait_for 40 "$n to 192.168.$s" ping4 $n "192.168.$s"
    wait_for 40 "$n to 2001:db8:${s%.*}::${s#*.}" ping6 $n "2001:db8:${s%.*}::${s#*.}"
  done
  # f3's bridge floods what is for the gateway MAC into the tunnels: v1 and v2 must not route it
  once() { x "$1" ping -c5 -i0.2 -W1 "$2" | tee /dev/stderr | none "duplicate" && x "$1" ping -c5 -i0.2 -W1 "$2" | look "5 (packets )?received"; }
  check "h3 to g3, both behind f3: every packet once" once h3 192.168.200.13
  check "the same for IPv6" once h3 2001:db8:200::13
  wait_for 20 "v1: host route to g3 through the L3VNI" kern v1 "^192.168.200.13 .*via 10.0.0.3 .*onlink" "ip route show vrf red"
  wait_for 20 "v1: host route to g2" kern v1 "^192.168.200.12 .*via 10.0.0.2 .*onlink" "ip route show vrf red"
  wait_for 20 "v1: the same for IPv6" kern v1 "^2001:db8:200::13 " "ip -6 route show vrf red"
  check "v1: no host route for its own host" nokern v1 "^192.168.100.11 " "ip route show vrf red"
  frrhost() { x f3 vtysh -c "show ${3:-ip} route vrf red" | grep -A1 "$1" | look "$2"; }
  wait_for 20 "FRR: host route to h1" frrhost 192.168.100.11/32 10.0.0.1
  wait_for 20 "FRR: host route to g2" frrhost 192.168.200.12/32 10.0.0.2
  wait_for 20 "FRR: the same for IPv6" frrhost 2001:db8:100::11/128 "::ffff:a00:1," ipv6
  attrs() { macips f3 | grep -A5 '192.168.100.11\]' | look "$1"; }
  check "FRR: the route of h1 has the route target of the VNI" attrs "RT:65000:10100"
  check "FRR: and of the VRF" attrs "RT:65000:5000"
  check "FRR: and the router MAC" attrs "Rmac:"
  wait_for 20 "FRR: h1 in its ARP cache, behind v1" vty f3 "192.168.100.11 .*remote .*10.0.0.1" "show evpn arp-cache vni 10100"
}
section moves "a host that moves" && {
  wait_for 30 "hm is reached behind v1" ping4 g3 192.168.100.50
  flows="h1:hm g2:hm g3:hm hm:g3 hm:h2"
  use() { sh_ hm "ip link set bond0 type bond active_slave m-$1"; }
  frrcache() { x f3 vtysh -c 'show evpn arp-cache vni 10100' | look "$1"; }
  event "hm moves from v1 to v2" 1000 8 "$flows" use 2
  wait_for 10 "v1 knows" cache v1 "192.168.100.50 .*remote.*10.0.0.2 +[1-9]"
  wait_for 10 "f3 knows" frrcache "192.168.100.50 .*remote.*10.0.0.2"
  wait_for 10 "its IPv6 address moved as well" cache v1 "2001:db8:100::50 .*remote.*10.0.0.2"
  event "hm moves from v2 to f3 (FRR)" 3000 8 "$flows" use 3
  for n in v1 v2; do wait_for 10 "$n knows" cache $n "192.168.100.50 .*remote.*10.0.0.3"; done
  event "hm moves from f3 to v1" 1000 8 "$flows" use 1
  wait_for 10 "v2: the host route leads to v1" kern v2 "^192.168.100.50 .*via 10.0.0.1 " "ip route show vrf red"
  quiet_log() { logs "$1" | none duplicate; }
  for n in v1 v2; do check "$n: not taken for a duplicate" quiet_log $n; done
}
section silent "a host that says nothing" && {
  sh_ g2 'ip addr add 192.168.200.99/24 dev eth0'
  check "no route for 192.168.200.99 yet" nokern v1 "^192.168.200.99 " "ip route show vrf red"
  wait_for 10 "h1 reaches it through the subnet: the VTEPs ask for it" ping4 h1 192.168.200.99
  wait_for 10 "now it has a host route" kern v1 "^192.168.200.99 .*via 10.0.0.2 " "ip route show vrf red"
  sh_ g2 'ip addr del 192.168.200.99/24 dev eth0'
}
section suppression "ARP and ND suppression" && {
  h1mac=$(sh_ h1 'cat /sys/class/net/eth0/address')
  # questions of h1: a VTEP's gateway may ask its own host whether it is still there
  notasked() { cat "$run"/*; [ -n "$h1mac" ] && [ "$(cat "$run"/* | grep -c 'asked=')" = "$1" ] && ! cat "$run"/* | grep -q "askers=.*$h1mac"; }
  askedby() { cat "$run"/*; cat "$run"/* | grep -q "askers=.*$h1mac"; }
  ask() { gone h1; x h1 ping -c1 -W1 "$1"; }
  for a in 192.168.100.13 2001:db8:100::13; do
    watchers $a 3 h2; ask $a >/dev/null; wait "${watching[@]}"
    check "off: h2 sees h1 ask for $a" askedby
  done
  for n in v1 v2; do conf $n "l2vpn evpn" "vni 10100" suppress-arp >/dev/null; done
  wait_for 10 "the bridge port suppresses" kern v1 "neigh_suppress on" "bridge -d link show dev vxlan10100"
  # a VTEP answers for what it knows: h3 speaks, so that FRR has its addresses (it forgets idle ones)
  x h3 ping -c1 -W1 192.168.100.1 >/dev/null; x h3 ping -6 -c1 -W1 2001:db8:100::1 >/dev/null
  for a in 192.168.100.13 2001:db8:100::13; do
    wait_for 20 "v1 knows $a" cache v1 "$a .*remote.*10.0.0.3"
    watchers $a 3 h2 h3; check "on: h1 gets its answer for $a" ask $a; wait "${watching[@]}"
    check "h2 and h3 see no question of h1" notasked 2
  done
  for n in v1 v2; do conf $n "l2vpn evpn" "vni 10100" "no suppress-arp" >/dev/null; done
  wait_for 10 "off again" kern v1 "neigh_suppress off" "bridge -d link show dev vxlan10100"
}
section central "a gateway for a VTEP that only bridges" && {
  wait_for 30 "c2 (on v2) reaches the gateway on v1" ping4 c2 192.168.104.1
  wait_for 20 "v2 has the gateway from the route, sticky" cache v2 "192.168.104.1 .*remote.*10.0.0.1.*sticky" 10400
  defgw() { macips f3 | grep -A5 '192.168.104.1\]' | look "[Dd]efault [Gg]ateway"; }
  check "FRR: the route has the default gateway community" defgw
}
section segment "a server on two VTEPs" && {
  wait_for 90 "f3 reaches the server" ping4 g3 192.168.100.60
  x srv ping -c1 -W1 192.168.100.13 >/dev/null
  for n in v1 v2; do wait_for 30 "$n has the server as a host of its own" cache $n "192.168.100.60 .*local .*po1"; done
  both() { [ "$(x f3 vtysh -c 'show ip route vrf red' | grep -A1 192.168.100.60/32 | tee /dev/stderr | grep -cE 'via 10.0.0.[12]')" = 2 ]; }
  wait_for 20 "FRR: the server's host route has both VTEPs" both
  flows="g3:srv srv:g3 h3:srv srv:h3"
  event "the server's link to v1 fails" 1000 8 "$flows" sh_ srv 'ip link set s-1 down'
  event "and returns" 1000 14 "$flows" sh_ srv 'ip link set s-1 up'
  event "the server's link to v2 fails" 1000 8 "$flows" sh_ srv 'ip link set s-2 down'
  event "and returns, v2" 1000 14 "$flows" sh_ srv 'ip link set s-2 up'
}
section gatewayip "a network behind a host that moves (type 5 with a gateway address)" && {
  # hm is the way to two networks; v2 and f3 have the static routes, wherever hm is
  use() { sh_ hm "ip link set bond0 type bond active_slave m-$1"; }
  sh_ hm 'ip addr add 203.0.113.1/32 dev lo; ip addr add 198.51.100.1/32 dev lo'
  hm_at() { x hm ping -c1 -W1 192.168.100.1 >/dev/null; cache "$1" "192.168.100.50 .*remote.*$2"; } # it may have been silent
  use 1; wait_for 30 "hm is behind v1" hm_at v2 10.0.0.1
  # sessions between the VTEPs: FRR 10.2.1 (core) passes type 5 routes on without their gateway
  peer_f3() { x f3 vtysh -c "configure terminal" -c "router bgp 65003" -c "neighbor $2 remote-as $1" -c "neighbor $2 ebgp-multihop 5" -c "neighbor $2 update-source lo" \
    -c "neighbor $2 timers 3 9" -c "neighbor $2 timers connect 2" -c "address-family l2vpn evpn" -c "neighbor $2 activate" >/dev/null; }
  peer_() { local n=$1 as=$2 l=() p; shift 2; for p; do l+=("neighbor ${p#*:} remote-as ${p%:*}" "neighbor ${p#*:} ebgp-multihop 5" "neighbor ${p#*:} update-source Loopback0"); done
    l+=("address-family l2vpn evpn"); for p; do l+=("neighbor ${p#*:} activate"); done; conf $n "router bgp $as" "${l[@]}" >/dev/null; }
  peer_f3 65001 10.0.0.1; peer_f3 65002 10.0.0.2
  peer_ v1 65001 65002:10.0.0.2 65003:10.0.0.3; peer_ v2 65002 65001:10.0.0.1 65003:10.0.0.3
  direct() { x f3 vtysh -c "show bgp l2vpn evpn summary" | tee /dev/stderr | grep -cE "^10.0.0.[12] .* 00:.* [1-9][0-9]* +[1-9]" | grep -qx 2; }
  wait_for 60 "f3 has sessions with v1 and v2" direct
  conf v2 "ip route vrf red 203.0.113.0 255.255.255.0 192.168.100.50" "router bgp 65002" "address-family ipv4 vrf red" "redistribute static" >/dev/null
  wait_for 20 "without a gateway v1 sends everything to v2" kern v1 "^203.0.113.0/24 .*via 10.0.0.2 " "ip route show vrf red"
  conf v2 "router bgp 65002" "address-family ipv4 vrf red" "export-gateway-ip" >/dev/null
  wait_for 20 "the route names its gateway" has v1 "GW:192.168.100.50" "show bgp l2vpn evpn"
  conf v1 "router bgp 65001" "address-family l2vpn evpn" "enable-resolve-overlay-index" >/dev/null
  x f3 vtysh -c "configure terminal" -c "router bgp 65003" -c "address-family l2vpn evpn" -c "enable-resolve-overlay-index" >/dev/null
  wait_for 20 "v1 sends it to its own host" kern v1 "^203.0.113.0/24 .*via 192.168.100.50 dev br10100" "ip route show vrf red"
  # FRR 10.2.1 accepts the gateway, but goes on using the VNI of the route
  wait_for 20 "FRR has the route we sent" kern f3 "^203.0.113.0/24 .*via 10.0.0.2 " "ip route show vrf red"
  x f3 vtysh -c "configure terminal" -c "vrf red" -c "ip route 198.51.100.0/24 192.168.100.50" -c "exit-vrf" -c "router bgp 65003 vrf red" -c "address-family ipv4 unicast" -c "redistribute static" \
    -c "exit-address-family" -c "address-family l2vpn evpn" -c "no advertise ipv4 unicast" -c "advertise ipv4 unicast gateway-ip" >/dev/null
  wait_for 20 "v1 follows the gateway FRR sends" kern v1 "^198.51.100.0/24 .*via 192.168.100.50 dev br10100" "ip route show vrf red"
  for h in h1 g2 g3; do wait_for 20 "$h reaches the network behind hm" ping4 $h 203.0.113.1; done
  # FRR learns the address of a host that has moved from ARP only. Nothing makes f3 ask for it here: its route to
  # the network goes to v2 (above), and hm's answer to v2's question is for the gateway's MAC, which f3 has too.
  # So hm asks for its gateway, as a host does whose ARP entry has aged, until it gets an answer.
  use3() { local i; use 3; for i in 1 2 3 4 5; do sh_ hm 'ip neigh flush dev bond0; ping -c1 -W1 192.168.100.1 >/dev/null' && return; done; }
  HMADDR=203.0.113.1 event "hm moves from v1 to f3, with its networks" 3000 8 "h1:hm g2:hm g3:hm" use3
  wait_for 10 "v1: both networks are behind f3 now" sh -c '[ "$(docker exec eib-v1 ip route show vrf red | grep -E "^(203.0.113|198.51.100).0/24 .*via 10.0.0.3 " | tee /dev/stderr | wc -l)" = 2 ]'
  HMADDR=203.0.113.1 event "and to v2" 1000 8 "h1:hm g3:hm" use 2
  wait_for 10 "v1: behind v2" kern v1 "^203.0.113.0/24 .*via 10.0.0.2 " "ip route show vrf red"
  wait_for 10 "v1: the network FRR has the route of, too" kern v1 "^198.51.100.0/24 .*via 10.0.0.2 " "ip route show vrf red"
  # v2 asks a silent host again after 220 s only. Somebody who goes on sending to it makes the kernel ask
  # as soon as it stops taking hm for reachable, up to 45 s after hm's last word
  sh_ hm 'ip link set bond0 down'; docker exec -d eib-g2 ping -w 100 192.168.100.50
  wait_for 90 "nobody has the gateway: v1 has the subnet only" cache_gone v1 192.168.100.50
  x g2 pkill ping
  check "but keeps the routes, whose gateway is in its subnet" kern v1 "^203.0.113.0/24 " "ip route show vrf red"
  sh_ hm 'ip link set bond0 up'; ip_ hm bond0 100 50 2>/dev/null; use 1
  conf v1 "router bgp 65001" "address-family l2vpn evpn" "no enable-resolve-overlay-index" >/dev/null
  wait_for 20 "off again: to the VTEP that sent it" kern v1 "^203.0.113.0/24 .*via 10.0.0.2 " "ip route show vrf red"
  conf v2 "no ip route vrf red 203.0.113.0 255.255.255.0 192.168.100.50" >/dev/null
  wait_for 20 "the route goes" nokern v1 "^203.0.113.0/24 " "ip route show vrf red"
  for n in v1:65001 v2:65002; do conf ${n%:*} "router bgp ${n#*:}" "no neighbor 10.0.0.1" "no neighbor 10.0.0.2" "no neighbor 10.0.0.3" >/dev/null; done
  x f3 vtysh -c "configure terminal" -c "router bgp 65003" -c "no neighbor 10.0.0.1" -c "no neighbor 10.0.0.2" >/dev/null
}
section static "a MAC address that never moves" && {
  h1mac=$(sh_ h1 'cat /sys/class/net/eth0/address'); h2mac=$(sh_ h2 'cat /sys/class/net/eth0/address')
  h1cisco=$(tr -d : <<<"$h1mac" | sed -E 's/(....)(....)(....)/\1.\2.\3/')
  sticky() { macips f3 | grep -A5 "$h1mac" | look "sticky"; }
  plain() { macips f3 | grep -A5 "$h1mac" | none "sticky"; }
  check "h1 has no sticky route yet" plain
  conf v1 "l2vpn evpn" "vni 10100" "mac-address static $h1cisco interface eth1" >/dev/null
  wait_for 10 "v1: a static entry in the bridge" kern v1 "$h1mac dev eth1 .*sticky.*static" "bridge fdb show br br10100"
  wait_for 10 "FRR: the route says that the MAC is sticky" sticky
  sh_ h2 "ip link set eth0 address $h1mac"
  for i in 1 2 3 4; do x h2 ping -c2 -i0.5 -W1 192.168.100.13 >/dev/null; done
  heard() { logs v2 | look "static at another vtep.*$h1mac"; }
  check "v2 logs that it has heard h1's address" heard
  check "v1 keeps h1" kern v1 "$h1mac dev eth1 .*static" "bridge fdb show br br10100"
  stays() { x f3 vtysh -c "show evpn mac vni 10100" | look "$h1mac +remote .*10.0.0.1"; }
  check "f3 still sends to v1" stays
  check "h3 reaches h1" ping4 h3 192.168.100.11
  sh_ h2 "ip link set eth0 address $h2mac"
  wait_for 20 "h2 is back" ping4 h2 192.168.100.13
  sh_ h1 'ip link set eth0 down'
  noroute() { macips f3 | none "$h1mac"; }
  wait_for 20 "h1's cable is out: no route" noroute
  sh_ h1 'ip link set eth0 up'
  wait_for 20 "it is back, before h1 has said anything" sticky
  ip_ h1 eth0 100 11 2>/dev/null
  wait_for 20 "h1 reaches g3" ping4 h1 192.168.200.13
  conf v1 "l2vpn evpn" "vni 10100" "no mac-address static $h1cisco interface eth1" >/dev/null
  unstick() { x h1 ping -c1 -W1 192.168.100.13 >/dev/null; sticky_gone; }
  sticky_gone() { macips f3 | grep -A5 "$h1mac" | none "sticky"; }
  wait_for 20 "an ordinary MAC again" unstick
  check "v1: no static entry left" nokern v1 "$h1mac dev eth1 .*static" "bridge fdb show br br10100"
}
section duplicate "two hosts with one address" && {
  for n in v1 v2; do conf $n "l2vpn evpn" "ip duplication limit 3 time 60 freeze permanent" >/dev/null; done
  sh_ h1 'ip addr add 192.168.100.77/24 dev eth0'; sh_ h2 'ip addr add 192.168.100.77/24 dev eth0'
  for i in 1 2 3 4 5 6 7 8; do for h in h1 h2; do x $h python3 /wire.py gw eth0 192.168.100.77 192.168.100.1 >/dev/null; done; done
  dups() { for n in v1 v2; do cli $n "show evpn duplicate"; done; }
  frozen() { dups | look "192.168.100.77 .*not followed"; }
  thawed() { dups | none "not followed"; }
  duplog() { { logs v1; logs v2; } | grep 'duplicate ip' | look 192.168.100.77; }
  wait_for 10 "the VTEPs stop following it" frozen
  forever() { dups | look "192.168.100.77 .*until cleared"; }
  check "until somebody clears it, as configured" forever
  check "logged" duplog
  sh_ h1 'ip addr del 192.168.100.77/24 dev eth0'
  for n in v1 v2; do cli $n "clear evpn dup-addr vni all" >/dev/null; done
  check "cleared" thawed
  left() { x h2 python3 /wire.py gw eth0 192.168.100.77 192.168.100.1; cache v1 "192.168.100.77 .*remote.*10.0.0.2"; }
  wait_for 20 "the host that is left has it" left
  for n in v1 v2; do conf $n "l2vpn evpn" "no ip duplication" >/dev/null; done
  sh_ h2 'ip addr del 192.168.100.77/24 dev eth0'
}
section vtepfail "a VTEP fails" && {
  wait_for 60 "the server is reached" ping4 g3 192.168.100.60
  # both cables at once, then the machine: its daemon has no time to say goodbye
  power_off() { sh_ core 'ip link set eth2 down' & sh_ srv 'ip link set s-2 down' & sleep 1; docker rm -f -v eib-v2 >/dev/null; }
  event "v2 loses its power" 2000 14 "g3:srv srv:g3 h1:g3 h3:h1" power_off
  wait_for 20 "v1: the routes through v2 are gone" nokern v1 "via 10.0.0.2 " "ip route show vrf red"
}
section config "taking it back" && {
  clean_log() { logs v1 | none "level=ERROR|panic|level=WARN.*(fdb|neighbor|gateway|suppression|address)"; }
  check "v1 log: no errors" clean_log
  conf v1 "interface br10100" "no fabric forwarding mode anycast-gateway" >/dev/null
  wait_for 20 "v1: the filter is gone" sh -c '! docker exec eib-v1 tc filter show dev vxlan10100 ingress | grep bgpr_evpn_gw'
  wait_for 20 "v1: the bridge has a MAC of its own" nokern v1 "$GW" "ip link show br10100"
  wait_for 20 "v1: no neighbour entry of a remote host" sh -c '! docker exec eib-v1 ip neigh show dev br10100 | grep extern_learn'
  noh1() { macips core | none '192.168.100.11\]'; }
  wait_for 20 "h1's address is no longer advertised" noh1
  conf v1 "interface br10100" "fabric forwarding mode anycast-gateway" >/dev/null
  wait_for 20 "and on again" gwreply h1 eth0 gw 192.168.100.11 192.168.100.1
  wait_for 20 "h1 reaches g3" ping4 h1 192.168.200.13
}
[ -n "$KEEP" ] || down
lab_end
