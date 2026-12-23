#!/usr/bin/env bash
# EVPN multihoming with real frames: a server with an LACP bond to two VTEPs, once with
# two bgprouter VTEPs and once with bgprouter and FRR, and a remote VTEP of each kind.
#
#   srv ==bond0==  va (bgprouter) --\            /-- r1 (bgprouter) -- h1
#         \======  vb (bgprouter  ---- core (FRR) --- r2 (FRR, no multihoming) -- h2
#                      or FRR)             eBGP: loopbacks and EVPN routes
#   sa ----------  va
#
# It counts every broadcast, multicast and unknown unicast frame at every host (none
# twice, none back at its segment, none lost), checks that traffic to the server uses
# both VTEPs, and measures what numbered UDP flows lose when a link, an uplink or a VTEP
# fails and when it returns.
#
# Run from the repo root in your private Docker daemon, after the lab image is built:
#   bash lab/evpnmh/verify.sh [--section go,frr] [--list]
# KEEP=1 leaves it up; BIN=/path/to/bgprouter runs that static binary instead of the
# image's.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0; skipped=0
. ../lib.sh
lab_begin evpnmh "$@"
nodes="core va vb r1 r2 srv sa h1 h2"
FRR=quay.io/frrouting/frr:10.2.1
ESI=03:44:38:39:ff:ff:01:00:00:01
here=$PWD

x() { local n=$1; shift; docker exec "emh-$n" "$@"; }
sh_() { local n=$1; shift; docker exec "emh-$n" sh -c "$*"; }
cli() { local n=$1; shift; docker exec "emh-$n" bgprouter cli -c "$*"; }
has() { local n=$1 re=$2; shift 2; cli "$n" "$*" | grep -qE -- "$re"; }
hasnt() { local out; out=$(cli "$1" "$3") || return 1; ! grep -qE -- "$2" <<<"$out"; }
vty() { local n=$1 re=$2; shift 2; x "$n" vtysh -c "$*" | grep -qE -- "$re"; }
pid() { docker inspect -f '{{.State.Pid}}' "emh-$1"; }
wire() { # NODE IF NODE IF: a cable (made under another name: the daemon has an eth0 too)
  docker exec emh-wire sh -c "ip link add mhw0 netns $(pid "$1") mtu 1600 type veth peer name mhw1 netns $(pid "$3") mtu 1600 &&
    nsenter -t $(pid "$1") -n ip link set mhw0 name $2 && nsenter -t $(pid "$3") -n ip link set mhw1 name $4" || echo "wire $* failed"
}
go_() { # NAME LAST-INTERFACE
  docker run -d --name "emh-$1" --hostname "$1" --network none --privileged ${BIN:+-v "$BIN:/usr/local/bin/bgprouter:ro"} \
    -v "$here/$1.conf:/r.conf:ro" --entrypoint sh bgplab-gorouter -c \
    "until ip link show $2 >/dev/null 2>&1; do sleep 0.1; done; ip link set lo up; ip link set eth0 up
     sysctl -qw net.ipv4.fib_multipath_hash_policy=1; mkdir -p /var/lib/bgprouter; cp /r.conf /var/lib/bgprouter/r.conf
     exec bgprouter -config /var/lib/bgprouter/r.conf" >/dev/null
}
frr_() { # NAME ROLE ID
  docker run -d --name "emh-$1" --hostname "$1" --network none --privileged -e "ROLE=$2" -e "ID=$3" \
    -v "$here/$1.frr:/lab/frr.conf:ro" -v "$here/frr-start.sh:/lab/start.sh:ro" --entrypoint sh $FRR /lab/start.sh >/dev/null
}
host_() { # NAME IP
  docker run -d --name "emh-$1" --hostname "$1" --network none --privileged -v "$here/probe.py:/probe.py:ro" --entrypoint sh $FRR -c "exec sleep infinity" >/dev/null
}
down() { for n in $nodes wire; do docker rm -f -v "emh-$n" >/dev/null 2>&1; done; }
start_vb() {
  if [ "$MIX" = go ]; then go_ vb eth1; else frr_ vb mhvtep 2; fi
  wire vb eth0 core eth2; wire vb eth1 srv s-b
  sh_ core 'ip link set eth2 up'
  sh_ srv 'ip link set s-b down; ip link set s-b mtu 1500 master bond0; ip link set s-b up'
}
up() {
  down
  docker run -d --name emh-wire --privileged --pid host --network host --entrypoint sleep bgplab-gorouter infinity >/dev/null
  frr_ core core 0; go_ va eth2; go_ r1 eth1; frr_ r2 vtep 4
  local h; for h in srv sa h1 h2; do host_ $h; done
  sh_ srv 'ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4'
  wire va eth0 core eth1; wire va eth1 srv s-a; wire va eth2 sa eth0
  wire r1 eth0 core eth3; wire r1 eth1 h1 eth0
  wire r2 eth0 core eth4; wire r2 eth1 h2 eth0
  start_vb
  sh_ srv 'ip link set s-a down; ip link set s-a mtu 1500 master bond0; ip link set s-a up; ip addr add 192.168.100.10/24 dev bond0; ip link set bond0 up'
  sh_ sa 'ip addr add 192.168.100.11/24 dev eth0; ip link set eth0 mtu 1500 up'
  sh_ h1 'ip addr add 192.168.100.21/24 dev eth0; ip link set eth0 mtu 1500 up'
  sh_ h2 'ip addr add 192.168.100.22/24 dev eth0; ip link set eth0 mtu 1500 up'
}
diag() {
  local n
  for n in va vb r1; do [ $n = vb ] && [ "$MIX" = frr ] || { diag_gorouter "$1" emh-$n bgp evpn nft
    dump "$1/emh-$n.es.txt" docker exec emh-$n bgprouter cli -c "show evpn es detail" -c "show evpn es-evi" -c "show evpn l2-nh" -c "show evpn mac" -c "show bgp l2vpn evpn"
    dump "$1/emh-$n.es.txt" docker exec emh-$n sh -c 'ip nexthop; tc -s filter show dev po1 egress; cat /proc/net/bonding/po1'; }; done
  for n in core r2 vb; do [ $n = vb ] && [ "$MIX" = go ] || { diag_frr "$1" emh-$n
    dump "$1/emh-$n.evpn.txt" docker exec emh-$n vtysh -c "show evpn es detail" -c "show evpn es-evi" -c "show evpn mac vni all" -c "show evpn l2-nh" -c "show bgp l2vpn evpn"
    dump "$1/emh-$n.evpn.txt" docker exec emh-$n sh -c 'ip nexthop; bridge fdb; tc -s filter show dev bond1 egress; ip -d link'; }; done
}

# ---- measuring --------------------------------------------------------------------
tmp=$(mktemp -d)
wire_of() { if [ "$1" = srv ]; then echo s-a,s-b; else echo eth0; fi; }
# ready FILE...: the counters have started; finish: have them print what they counted
finish() { local h; sleep 1; for h in srv sa h1 h2; do x $h pkill -TERM -f 'probe.py (count|sink)'; done; wait; }
ready() { local f i; for f; do for i in $(seq 100); do grep -q ready "$f" && break; sleep 0.1; done; done; }
# bum NAME FROM DSTMAC [HOSTS]: 300 flooded frames; every host but the sender gets each
# one exactly once, the sender none
bum() {
  local name=$1 from=$2 dst=$3 h bad= out dev=eth0 c; tag=T$((RANDOM % 1000))
  [ "$from" = srv ] && dev=bond0
  rm -f "$tmp"/*
  for h in srv sa h1 h2; do : > "$tmp/$h"; x $h python3 /probe.py count "$(wire_of $h)" $tag > "$tmp/$h" 2>&1 & done
  ready "$tmp"/*
  x "$from" python3 /probe.py send $dev "$dst" $tag 300 200
  finish
  out=
  for h in srv sa h1 h2; do
    c=$(grep "^$tag" "$tmp/$h"); out="$out $h: ${c#* };"
    if [ $h = "$from" ]; then [ "$c" = "$tag got=0 dup=0" ] || bad=1; else [ "$c" = "$tag got=300 dup=0" ] || bad=1; fi
  done
  if [ -z "$bad" ]; then ok "$name"; else echo "$out" > "$_lab_cap"; _lab_failed "$name" 1 0 "" counted "$out"; echo "        counted:$out"; fi
}
BC=ff:ff:ff:ff:ff:ff MC=01:00:5e:01:02:03 UU=02:00:00:00:77:77
bums() { # LABEL [no unknown unicast]
  local h
  for h in h1 h2 sa srv; do bum "$1: broadcast from $h: everyone once, nobody twice, none back" $h $BC; done
  bum "$1: multicast from h1" h1 $MC
  bum "$1: multicast from the server" srv $MC
  if [ -z "${2:-}" ]; then
    bum "$1: unknown unicast from h1" h1 $UU
    bum "$1: unknown unicast from the server" srv $UU
  fi
}
# event NAME LIMIT-MS SECONDS COMMAND...: flows between the server and everyone else
# while COMMAND runs; no flow may be without packets for longer than the limit, and none
# may arrive twice
pairs="h1:srv:9101 srv:h1:9102 h2:srv:9103 srv:h2:9104 sa:srv:9105 srv:sa:9106"
addr() { case $1 in srv) echo 192.168.100.10 ;; sa) echo 192.168.100.11 ;; h1) echo 192.168.100.21 ;; h2) echo 192.168.100.22 ;; esac; }
event() {
  local name=$1 limit=$2 secs=$3 p a b port bad= r; shift 3
  rm -f "$tmp"/*
  for p in $pairs; do IFS=: read -r a b port <<<"$p"; : > "$tmp/$port"; x "$b" python3 /probe.py sink "$port" > "$tmp/$port" 2>&1 & done
  ready "$tmp"/*
  local senders=()
  for p in $pairs; do IFS=: read -r a b port <<<"$p"; x "$a" python3 /probe.py flows "$(addr "$b")" "$port" 16 50 "$secs" & senders+=($!); done
  sleep 3
  "$@"
  wait "${senders[@]}"
  finish
  for p in $pairs; do
    IFS=: read -r a b port <<<"$p"; r=$(grep flows= "$tmp/$port")
    measure "$name, $a to $b" "$(sed -E 's/.*lost=([0-9]+) dup=([0-9]+) .*longest_gap_ms=([0-9]+)/\3 ms, \1 lost, \2 twice/' <<<"$r")" "of $((16 * 50 * secs))"
    # every packet is accounted for, so a dead counter cannot pass
    [[ "$r" =~ received=([0-9]+)\ lost=([0-9]+) ]] && [ $((BASH_REMATCH[1] + BASH_REMATCH[2])) = $((16 * 50 * secs)) ] || bad="$bad $a>$b(packets missing: $r)"
    [[ "$r" =~ flows=16\  ]] && [[ "$r" =~ dup=0\  ]] && [[ "$r" =~ longest_gap_ms=([0-9]+) ]] && [ "${BASH_REMATCH[1]}" -le "$limit" ] || bad="$bad $a>$b($r)"
  done
  if [ -z "$bad" ]; then ok "$name: no flow silent for more than $limit ms, no packet twice"
  else echo "$bad" > "$_lab_cap"; _lab_failed "$name: no flow silent for more than $limit ms, no packet twice" 1 0 "" measured "$bad"; fi
}
rx() { x srv cat /sys/class/net/s-a/statistics/rx_packets /sys/class/net/s-b/statistics/rx_packets | tr '\n' ' '; }
balance() { # FROM
  local a b c d; read -r a b <<<"$(rx)"
  x "$1" python3 /probe.py flows 192.168.100.10 9200 64 20 3
  read -r c d <<<"$(rx)"; a=$((c - a)); b=$((d - b))
  measure "packets from $1 to the server by link" "$a va, $b vb" "of 3840"
  echo "$a $b" > "$_lab_cap"
  if [ $a -gt 960 ] && [ $b -gt 960 ]; then ok "$1: 64 flows to the server use both VTEPs"; else _lab_failed "$1: 64 flows to the server use both VTEPs" 1 0 "" balance "$1"; fi
}
bundled() { [ "$(sh_ srv 'cat /sys/class/net/s-[ab]/bonding_slave/ad_partner_oper_port_state' | awk 'int($1/16)%4==3' | wc -l)" = "$1" ] && [ "$(sh_ srv 'cat /sys/class/net/s-[ab]/bonding_slave/ad_aggregator_id' | sort -u | wc -l)" = 1 ]; }
warm() { local h; for h in 11 21 22; do x srv ping -c1 -W1 192.168.100.$h >/dev/null; done; }
pings() { local h; for h in 11 21 22; do x srv ping -c2 -i0.2 -W1 192.168.100.$h || return 1; done; }

# both cables at once, then the machine: its daemon has no time to say goodbye
power_off() {
  sh_ core 'ip link set eth2 down' & sh_ srv 'ip link set s-b down' &
  sleep 1; docker rm -f -v emh-vb >/dev/null
  # the kernel may keep the dead container's end of the cables for a while
  sh_ core 'ip link del eth2 2>/dev/null'; sh_ srv 'ip link del s-b 2>/dev/null'
}
# limit GO FRR: how long a flow may be silent when vb is bgprouter, and when it is FRR. FRR
# asks for traffic as soon as the bond has a carrier, 2 s before LACP has agreed, and
# gives the server its link back with the uplink, before BGP has any routes. And
# when its uplink fails it puts the bond's members into protodown, which the other end of
# a real cable sees, but not that of a veth pair: there LACP has to time out.
limit() { if [ "$MIX" = go ]; then echo "$1"; else echo "$2"; fi; }
run_mix() {
  local both="both VTEPs"
  up
  wait_for 90 "the server's bond has one LACP partner on both links, after the start-up delay" bundled 2
  wait_for 60 "va: the segment is up, with vb in the election" has va "10.0.0.2 +yes +yes|10.0.0.2.*preference 100" "show evpn es detail"
  wait_for 60 "traffic between the server and every other host" pings
  if [ "$MIX" = frr ]; then
    check "FRR vb: va is a VTEP of the segment, preference 200, va is the forwarder" sh -c "o=\$(docker exec emh-vb vtysh -c 'show evpn es $ESI'); echo \"\$o\"; echo \"\$o\" | grep -q 'DF status: non-df' && echo \"\$o\" | grep -q '10.0.0.1.*df_pref: 200'"
    check "FRR core: Ethernet segment and A-D routes of va and vb" sh -c "o=\$(docker exec emh-core vtysh -c 'show bgp l2vpn evpn route type es' -c 'show bgp l2vpn evpn route type ead'); echo \"\$o\"; [ \$(echo \"\$o\" | grep -oE '\\[4\\]:\\[$ESI\\]:\\[32\\]:\\[10.0.0.[12]\\]' | sort -u | wc -l) = 2 ]"
  fi
  wait_for 20 "va is the designated forwarder (preference 200)" has va "10100 .*yes" "show evpn es-evi"
  [ "$MIX" = go ] && wait_for 20 "vb is not, and says why" has vb "not DF: 10.0.0.1 is .highest preference 200" "show evpn es detail"
  wait_for 20 "r1: the server's MAC points at a next hop group of both VTEPs" has r1 "10.0.0.1, 10.0.0.2" "show evpn l2-nh"
  wait_for 20 "r1 kernel: the VXLAN entry has a next hop id, the group two members" sh -c "docker exec emh-r1 sh -c 'bridge fdb show dev vxlan10100 | grep nhid && ip nexthop show | grep group.*/'"
  wait_for 20 "r2 (FRR): the segment has both VTEPs" vty r2 "10.0.0.1.*10.0.0.2|10.0.0.2.*10.0.0.1" "show evpn es"

  echo "-- flooded frames, counted"
  # FRR has no filter for flooded unicast that these rules could do for it
  bums "$both" "$([ "$MIX" = frr ] && echo skip)"
  [ "$MIX" = frr ] && skip "unknown unicast" "FRR on plain Linux does not filter it; the run with two bgprouter VTEPs checks it"
  balance h1; balance h2
  event "steady" 100 5 true

  echo "-- one link of the server"
  event "link to vb fails" 1000 8 sh_ srv 'ip link set s-b down'
  wait_for 20 "r1: only va is left behind the segment" hasnt r1 "10.0.0.1, 10.0.0.2" "show evpn l2-nh"
  bums "one link" "$([ "$MIX" = frr ] && echo skip)"
  event "link to vb returns" "$(limit 500 4000)" 10 sh_ srv 'ip link set s-b up'
  wait_for 40 "both links bundled again" bundled 2
  wait_for 30 "r1: both VTEPs again" has r1 "10.0.0.1, 10.0.0.2" "show evpn l2-nh"
  event "link to va (the forwarder) fails" 1000 8 sh_ srv 'ip link set s-a down'
  if [ "$MIX" = go ]; then wait_for 10 "vb is the designated forwarder now" has vb "10100 .*yes" "show evpn es-evi"; fi
  bum "forwarder's link down: broadcast from h1" h1 $BC
  bum "forwarder's link down: broadcast from the server" srv $BC
  # sa hangs on va alone and reaches the server through vb
  event "link to va returns" 500 10 sh_ srv 'ip link set s-a up'
  wait_for 40 "both links bundled again" bundled 2
  wait_for 20 "va is the designated forwarder again" has va "10100 .*yes" "show evpn es-evi"

  echo "-- the uplink of a VTEP"
  event "uplink of vb fails" "$(limit 1500 7000)" 8 sh_ core 'ip link set eth2 down'
  if [ "$MIX" = go ]; then check "vb holds the server's link down, and says why" has vb "uplinks are down" "show evpn es detail"; fi
  bum "uplink down: broadcast from h1" h1 $BC
  event "uplink of vb returns" "$(limit 500 8000)" 18 sh_ core 'ip link set eth2 up'
  wait_for 40 "both links bundled again" bundled 2

  echo "-- a whole VTEP"
  wait_for 30 "r1: both VTEPs" has r1 "10.0.0.1, 10.0.0.2" "show evpn l2-nh"
  event "vb loses its power" 1500 8 power_off
  bum "one VTEP: broadcast from the server" srv $BC
  event "vb returns" "$(limit 500 8000)" 30 start_vb
  wait_for 60 "both links bundled again" bundled 2
  wait_for 30 "r1: both VTEPs again" has r1 "10.0.0.1, 10.0.0.2" "show evpn l2-nh"
  bums "after all of it" "$([ "$MIX" = frr ] && echo skip)"
  balance h1

  echo "-- configuration"
  check "va log: no errors" sh -c '! docker logs emh-va 2>&1 | grep -E "level=ERROR|panic|level=WARN.*(fdb|next hop|filter|learning)"'
  docker exec -i emh-va bgprouter cli >/dev/null 2>&1 <<X
configure terminal
interface po1
no evpn ethernet-segment 1
end
X
  wait_for 20 "segment removed from va: no filter, no marks, no segment routes" sh -c "docker exec emh-va sh -c '! tc filter show dev po1 egress | grep bgpr_evpn_mh && ! nft list table ip bgprouter_evpnmh' && ! docker exec emh-core vtysh -c 'show bgp l2vpn evpn route type es' | grep -F ':[32]:[10.0.0.1]'"
  [ -n "$KEEP" ] || down
}

section go "two bgprouter VTEPs" && { MIX=go; run_mix; }
section frr "bgprouter and FRR on one segment" && { MIX=frr; run_mix; }
rm -rf "$tmp"
lab_end
