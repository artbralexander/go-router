#!/usr/bin/env bash
# Selective multicast in an EVPN (RFC 9251) with real hosts and frames.
#
#   srv ==bond== va (bgprouter) --\
#         \===== vb (bgprouter) --- rr (bgprouter: route reflector, the feature is off)
#   sa --------- va                /  \
#   sb --------- vb   hc -- vc (bgprouter)  vd (FRR, which does not know it) -- hd
#   hr --------- va, routed (PIM on the VNI's interface)
#
# The hosts are ordinary Linux hosts that join groups with IGMP and MLD. The lab counts
# every packet at every receiver (none lost, none twice) and every VXLAN frame on the way to
# each VTEP, so that it sees who gets a group without having receivers. It then fails links,
# kills and stops daemons, turns the feature off and on, and measures what receivers lose.
#
# Run from the repo root in your private Docker daemon, after the lab image is built:
#   bash lab/evpnmcast/verify.sh [--section ID] [--list]
# KEEP=1 leaves it up. The kernel must have multicast entries for VXLAN devices (Linux 6.4).
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
. ../lib.sh
lab_begin evpnmcast "$@"
FRR=quay.io/frrouting/frr:10.2.1
here=$PWD
tmp=$(mktemp -d)
nodes="rr va vb vc vd srv sa sb hc hd hr wire"

x() { local n=$1; shift; docker exec "emc-$n" "$@"; }
sh_() { local n=$1; shift; docker exec "emc-$n" sh -c "$*"; }
cli() { local n=$1; shift; docker exec "emc-$n" bgprouter cli -c "$*"; }
has() { local n=$1 re=$2; shift 2; cli "$n" "$*" | tee /dev/stderr | grep -qE -- "$re"; }
hasnt() { local n=$1 re=$2 out; shift 2; out=$(cli "$n" "$*") || return 1; echo "$out"; ! grep -qE -- "$re" <<<"$out"; }
conft() { local n=$1 a=(-c "configure terminal"); shift; for l; do a+=(-c "$l"); done; docker exec "emc-$n" bgprouter cli "${a[@]}" -c end; }
pid() { docker inspect -f '{{.State.Pid}}' "emc-$1"; }
wire() { # NODE IF NODE IF: a cable
  docker exec emc-wire sh -c "ip link add mcw0 netns $(pid "$1") mtu 1600 type veth peer name mcw1 netns $(pid "$3") mtu 1600 &&
    nsenter -t $(pid "$1") -n ip link set mcw0 name $2 && nsenter -t $(pid "$3") -n ip link set mcw1 name $4" || echo "wire $* failed"
}
go_() { # NAME LAST-INTERFACE ROUTED-INTERFACES
  docker run -d --name "emc-$1" --hostname "$1" --network none --privileged -v "$here/$1.conf:/r.conf:ro" --entrypoint sh bgplab-gorouter -c \
    "until ip link show $2 >/dev/null 2>&1; do sleep 0.1; done; ip link set lo up; for i in $3; do ip link set \$i up; done
     mkdir -p /var/lib/bgprouter; cp /r.conf /var/lib/bgprouter/r.conf
     trap 'kill -TERM \$p' TERM
     while :; do
       bgprouter -config /var/lib/bgprouter/r.conf & p=\$!
       while :; do wait \$p; e=\$?; kill -0 \$p 2>/dev/null || break; done
       [ -e /hold ] || exit \$e
       while [ -e /hold ]; do sleep 0.1; done
     done" >/dev/null
}
host_() { docker run -d --name "emc-$1" --hostname "$1" --network none --privileged -v "$here/mc.py:/mc.py:ro" --entrypoint sh $FRR -c "exec sleep infinity" >/dev/null; }
down() { local n; for n in $nodes; do docker rm -f -v "emc-$n" >/dev/null 2>&1; done; }
up() {
  down
  docker run -d --name emc-wire --privileged --pid host --network host --entrypoint sleep bgplab-gorouter infinity >/dev/null
  go_ rr eth4 "eth1 eth2 eth3 eth4"; go_ va eth3 "eth0 eth3"; go_ vb eth2 eth0; go_ vc eth1 eth0
  docker run -d --name emc-vd --hostname vd --network none --privileged -v "$here/vd.frr:/lab/frr.conf:ro" -v "$here/frr-start.sh:/lab/start.sh:ro" --entrypoint sh $FRR /lab/start.sh >/dev/null
  local h; for h in srv sa sb hc hd hr; do host_ $h; done
  sh_ srv 'ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer2'
  wire rr eth1 va eth0; wire rr eth2 vb eth0; wire rr eth3 vc eth0; wire rr eth4 vd eth0
  wire va eth1 srv s-a; wire va eth2 sa eth0; wire vb eth1 srv s-b; wire vb eth2 sb eth0
  wire vc eth1 hc eth0; wire vd eth1 hd eth0; wire va eth3 hr eth0
  sh_ srv 'ip link set s-a down; ip link set s-b down; ip link set s-a mtu 1500 master bond0; ip link set s-b mtu 1500 master bond0; ip link set s-a up; ip link set s-b up'
  local i=10 d
  for h in srv sa sb hc hd; do
    d=eth0; [ $h = srv ] && d=bond0; i=$((i+1))
    # the lab counts duplicates on the wire: nothing here may hide them. rp_filter is for sources that are routed
    sh_ $h "ip link set $d mtu 1500; ip addr add 192.0.2.$i/24 dev $d; ip addr add 2001:db8::$i/64 dev $d nodad; ip link set $d up; ip route add default via 192.0.2.1"
  done
  sh_ hr 'ip link set eth0 mtu 1500; ip addr add 198.51.100.9/24 dev eth0; ip link set eth0 up; ip route add default via 198.51.100.1'
}
diag() {
  local n
  for n in rr va vb vc; do
    diag_gorouter "$1" emc-$n bgp evpn
    dump "$1/emc-$n.mc.txt" docker exec emc-$n bgprouter cli -c "show l2vpn evpn multicast detail" -c "show bgp l2vpn evpn" -c "show evpn es detail" -c "show ip igmp groups" -c "show ip mroute"
    dump "$1/emc-$n.mc.txt" docker exec emc-$n sh -c 'bridge -d mdb; ip -d link show br10100; tc -s filter show dev vxlan10100 egress; tc -s filter show dev po1 egress'
  done
  diag_frr "$1" emc-vd
}

# ---- measuring --------------------------------------------------------------------
ready() { local f i; for f; do for i in $(seq 100); do grep -q ready "$f" 2>/dev/null && break; sleep 0.1; done; done; }
dev() { [ "$1" = srv ] && echo bond0 || echo eth0; }
declare -A job
recv() { # NAME HOST GROUP[,SRC] PORT: a receiver that joins, until fin NAME
  : > "$tmp/$1"; x "$2" python3 /mc.py recv "$(dev "$2")" "$3" "$4" > "$tmp/$1" 2>&1 & job[$1]="$2|recv $(dev "$2") $3 $4|$!"; ready "$tmp/$1"
}
hear() { # the same without joining: what the port gets
  : > "$tmp/$1"; x "$2" python3 /mc.py hear "$(dev "$2")" "$3" "$4" > "$tmp/$1" 2>&1 & job[$1]="$2|hear $(dev "$2") $3 $4|$!"; ready "$tmp/$1"
}
fin() { # NAME...: end them, their results are in the files
  local n h what p
  for n; do IFS='|' read -r h what p <<<"${job[$n]}"; x "$h" pkill -TERM -f "mc.py $what"; wait "$p" 2>/dev/null; unset "job[$n]"; done
}
val() { sed -n "s/.*\b$2=\([-0-9]*\).*/\1/p" "$tmp/$1"; }
enough() { local n m=$1; shift; for n; do [ "$(val "$n" got)" -ge "$m" ] || return 1; done; } # N NAME...
short() { local n m=$1; shift; for n; do [ "$(val "$n" gap)" -gt 0 ] && [ "$(val "$n" gap)" -lt "$m" ] || return 1; done; } # MS NAME...: the longest gap, of those that got something
send() { x "$1" python3 /mc.py send "$(dev "$1")" "$2" "$3" "$4" "$5"; } # HOST GROUP PORT PPS SECONDS
wires() { # start counting toward every VTEP; wires_end prints "va vb vc vd" of a GROUP
  local i; wp=()
  for i in 1 2 3 4; do : > "$tmp/w$i"
    docker run --rm --name "emc-w$i" --network container:emc-rr --cap-add NET_ADMIN --cap-add NET_RAW -v "$here/mc.py:/mc.py:ro" --entrypoint python3 $FRR /mc.py wire "eth$i" > "$tmp/w$i" 2>&1 & wp+=($!); done
  ready "$tmp"/w[1-4]
}
wires_end() { sleep 0.5; docker kill -s TERM emc-w1 emc-w2 emc-w3 emc-w4 >/dev/null; wait "${wp[@]}" 2>/dev/null; }
toward() { local i v out=; for i in 1 2 3 4; do v=$(sed -n "s/^$1=//p" "$tmp/w$i"); out="$out ${v:-0}"; done; echo "${out# }"; }
all() { # NAME N: every packet, once
  same "$1 gets all $2 packets once" "got=$2 dup=0 lost=0" "$(sed -n 's/ gap=.*//p' "$tmp/$1")"
}
groups_gone() { ! cli "$1" "show l2vpn evpn multicast" | grep -q "$2"; }
selective() { has "$1" 'selective' show l2vpn evpn multicast; }
all_selective() { selective va && selective vb && selective vc; }
base() { all_selective && has rr '\[3\].*10\.0\.0\.4' show bgp l2vpn evpn && x vd bridge fdb show dev vxlan10100 | grep -q 'dst 10.0.0.3' &&
  x vc bridge fdb show dev vxlan10100 | grep -q 'dst 10.0.0.4'; }

[ -n "$_lab_list" ] || { up; trap '[ "${KEEP:-0}" = 1 ] || down; rm -rf "$tmp" "$_lab_cap"; stall_stop' EXIT
  wait_for 150 "the lab is up: sessions, flood lists, every VTEP selective" base || { lab_end; exit 1; }; }

section start "Start: learning, then selective" && {
  wait_for 90 "every VTEP is selective" all_selective
  check "the route reflector knows the proxies" has rr 'Mcast-Flags:IGMP-proxy\+MLD-proxy' show bgp l2vpn evpn
  check "it does not run the feature itself" has rr 'not configured' show l2vpn evpn multicast
  check "the VTEP without it is known as such" has va '10\.0\.0\.4 +no +no +everything' show l2vpn evpn multicast detail
}

section select "Groups go to VTEPs with receivers only" && {
  G=239.1.1.1
  recv hc hc $G 5001; hear sb sb $G 5001; hear hd hd $G 5001
  wait_for 10 "the sender's VTEP knows of the receiver" has va "$G .*10\.0\.0\.3" show l2vpn evpn multicast
  wires; send sa $G 5001 200 5; wires_end; fin hc sb hd
  all hc 1000
  same "VXLAN frames toward va, vb, vc, vd (FRR gets everything)" "0 0 1000 1000" "$(toward $G)"
  same "a host that did not join sees nothing" "got=0" "$(sed -n 's/ dup=.*//p' "$tmp/sb")"
  timed "the group is gone after the leave" 15 groups_gone va $G
  wires; send sa 239.9.9.9 5001 200 2; wires_end
  same "a group without receivers" "0 0 0 400" "$(toward 239.9.9.9)"
  wires; send sa 224.0.0.77 5001 200 2; wires_end
  same "a link-local group is flooded" "0 400 400 400" "$(toward 224.0.0.77)"
}

section versions "IGMPv2, a source, IPv6" && {
  sh_ hc 'echo 2 > /proc/sys/net/ipv4/conf/eth0/force_igmp_version'
  recv hc hc 239.1.2.1 5001; recv hd hd 239.1.2.1 5001
  wait_for 10 "an IGMPv2 host is announced" has va '239\.1\.2\.1 .*10\.0\.0\.3' show l2vpn evpn multicast
  send sa 239.1.2.1 5001 200 3; fin hc hd; all hc 600; all hd 600
  timed "its leave too" 15 groups_gone va 239.1.2.1
  sh_ hc 'echo 0 > /proc/sys/net/ipv4/conf/eth0/force_igmp_version'
  recv hc hc 232.1.1.1,192.0.2.12 5001; recv sb sb 232.1.1.1,192.0.2.14 5001
  wait_for 10 "sources are announced" has va '232\.1\.1\.1 +192\.0\.2\.12 .*10\.0\.0\.3' show l2vpn evpn multicast
  wait_for 10 "of each VTEP its own" has va '232\.1\.1\.1 +192\.0\.2\.14 .*10\.0\.0\.2' show l2vpn evpn multicast
  wires; send sa 232.1.1.1 5001 200 3; wires_end; fin hc sb; all hc 600
  same "a source goes to those that asked for it" "0 0 600 600" "$(toward 232.1.1.1)"
  recv hc hc ff0e::1234 5001; recv s6 sb ff3e::99,2001:db8::12 5001
  wait_for 10 "MLD" has va 'ff0e::1234 .*10\.0\.0\.3' show l2vpn evpn multicast
  wait_for 10 "MLD with a source" has va 'ff3e::99 +2001:db8::12 .*10\.0\.0\.2' show l2vpn evpn multicast
  wires; send sa ff0e::1234 5001 200 3; send sa ff3e::99 5001 200 3; wires_end; fin hc s6
  all hc 600; all s6 600
  same "IPv6 any source" "0 0 600 600" "$(toward ff0e::1234)"
  same "IPv6 one source" "0 600 0 600" "$(toward ff3e::99)"
}

section segment "A multihomed host: both VTEPs know what one of them hears" && {
  G=239.1.3.1
  recv srv srv $G 5001
  for v in va vb; do wait_for 10 "$v gives the group to the segment" has $v "$G .*po1" show l2vpn evpn multicast; done
  check "the report is synchronised with a type 7 route" has rr '\[7\].*239\.1\.3\.1' show bgp l2vpn evpn
  wires; for h in sa sb hc hd; do send $h $G 5001 100 2; done; wires_end; fin srv
  # each sender numbers from 0: four of each number
  same "every sender's packets, once each" "got=200 dup=600" "$(sed -n 's/ lost=.*//p' "$tmp/srv")"
  wait_for 10 "the leave is synchronised with a type 8 route" has rr '\[8\].*239\.1\.3\.1' show bgp l2vpn evpn
  for v in va vb; do timed "the group is gone at $v" 15 groups_gone $v $G; done
  wait_for 15 "and so are the routes" hasnt rr '\[[678]\].*239\.1\.3\.1' show bgp l2vpn evpn
  # two receivers at the segment, one leaves: the other must lose nothing
  recv one srv $G 5001; recv two srv $G 5002; sleep 3
  send hc $G 5002 200 12 & p=$!; sleep 1; fin one; wait $p; fin two; all two 2400
}

section fail "The link and the VTEP that heard the report fail" && {
  G=239.1.4.1
  recv srv srv $G 5001; sleep 3
  send hc $G 5001 200 20 & p=$!; sleep 2
  sh_ srv 'ip link set s-a down'; sleep 7; sh_ srv 'ip link set s-a up'; wait $p; fin srv
  measure "longest gap, link of the designated forwarder down and up" "$(val srv gap)" ms
  check "never longer than the change of the forwarder" short 3000 srv
  check "to the end" enough 3300 srv
  same "nothing twice" 0 "$(val srv dup)"
  wait_for 60 "the segment is whole again" has va 'po1 .*yes' show l2vpn evpn multicast detail
  recv srv srv $G 5001; sleep 3
  send hc $G 5001 200 25 & p=$!; sleep 2
  sh_ va 'touch /hold; date -u +"        killed %T.%3N" >&2; pkill -9 bgprouter'
  sh_ srv 'ip link set s-a down; date -u +"        its link down %T.%3N" >&2'; sleep 10
  sh_ va 'rm /hold; date -u +"        started %T.%3N" >&2'; sh_ srv 'ip link set s-a up'; wait $p; fin srv; cat "$tmp/srv"
  measure "longest gap, designated forwarder dead" "$(val srv gap)" ms
  check "the other VTEP takes over" short 4000 srv
  check "to the end" enough 4100 srv
  same "nothing twice" 0 "$(val srv dup)"
  wait_for 90 "selective again" all_selective
}

section dead "A daemon that is killed, and one that stands still" && {
  quiet_wait 90 all_selective
  recv old hc 239.1.5.1 5001; recv srv srv 239.1.5.1 5001; sleep 3
  send sa 239.1.5.1 5001 200 20 & p=$!; sleep 2
  sh_ va 'touch /hold; date -u +"        killed %T.%3N" >&2; pkill -9 bgprouter'; sleep 2
  recv new hc 239.1.5.2 5001
  send sa 239.1.5.2 5001 200 3; fin new
  all new 600 # who joins while it is dead
  sh_ va 'rm /hold; date -u +"        started %T" >&2'; wait $p; fin old srv; cat "$tmp/old"
  measure "longest gap at a receiver, sender's VTEP killed and started" "$(val old gap)" ms
  check "it loses nothing to speak of" short 1000 old
  check "to the end" enough 3800 old
  same "the multihomed host gets nothing twice" 0 "$(val srv dup)"
  wait_for 90 "selective again" all_selective

  recv srv srv 239.1.5.3 5001; sleep 3
  sh_ va 'pkill -STOP bgprouter'
  recv new hc 239.1.5.3 5001
  send sa 239.1.5.3 5001 200 18; fin new srv
  measure "a receiver that joins while the sender's VTEP stands still waits" "$(val new first)" ms
  check "at most the lease" test "$(val new first)" -lt 12500 -a "$(val new first)" -ge 0
  same "nothing twice at the multihomed host" 0 "$(val srv dup)"
  sh_ va 'pkill -CONT bgprouter'
  wait_for 90 "selective again" all_selective
}

section change "Turned off and on, and restarted, with receivers" && {
  G=239.1.6.1
  quiet_wait 90 all_selective
  recv hc hc $G 5001; recv srv srv $G 5001; sleep 3
  for v in va vc; do
    for how in disable restart-off enable restart; do
      recv a hc $G 5002; recv b srv $G 5002
      send sa $G 5002 200 18 & p=$!; sleep 2
      case $how in
        restart*) sh_ $v 'touch /hold; pkill -TERM bgprouter; while pgrep bgprouter >/dev/null; do sleep 0.1; done; rm /hold' ;;
        *) conft $v "l2vpn evpn" "vni 10100" "multicast advertise $how" >/dev/null; cli $v write memory >/dev/null ;; # the next start reads it
      esac
      wait $p; fin a b
      measure "$v, $how: longest gap at hc and at srv" "$(val a gap)/$(val b gap)" ms
      # a gap at the end is not seen as one
      check "$v, $how: the packets arrive to the end" enough 2800 a b
      # a restart takes the VTEP's own links down on purpose
      [[ $how = restart* ]] || { check "$v, $how: no gap" short 500 a b; }
      same "$v, $how: nothing twice" "0 0" "$(val a dup) $(val b dup)"
      [ $how = disable ] && { check "$v, off: nothing is left" sh -c "! docker exec emc-$v tc filter show dev vxlan10100 egress | grep bgpr_ev_mcast"
        check "$v, off: no routes are left" hasnt $v "\[6\].*10\.0\.0\.$([ $v = va ] && echo 1 || echo 3)[^0-9]" show bgp l2vpn evpn; }
    done
    wait_for 90 "selective again" all_selective
  done
  fin hc srv
}

section pim "PIM on the VNI's interface: routed multicast" && {
  G=239.1.7.1
  quiet_wait 90 all_selective
  recv hc hc $G 5001
  wait_for 15 "PIM hears of a receiver behind another VTEP" has va "$G .*br10100|br10100.*$G|$G" show ip igmp groups
  send hr $G 5001 100 3 # the first packets make the tree
  wires; x hc true; send hr $G 5001 200 3; wires_end; fin hc
  same "routed packets go to the VTEP with the receiver" "0 0 600 600" "$(toward $G)"
  check "and arrive" test "$(val hc got)" -ge 595
  # a source in the VNI behind another VTEP, wanted by a routed receiver
  recv hr hr 239.1.7.2 5001; sleep 3
  check "the router asks the VTEPs for every group" has rr '\[6\]:.*(\*|0).*10\.0\.0\.1' show bgp l2vpn evpn
  send hc 239.1.7.2 5001 100 3; fin hr; send hc 239.1.7.2 5001 100 1
  check "and forwards it" test "$(val hr got)" -ge 295
}

section wireformat "The routes as Wireshark reads them" && {
  if docker image inspect bgprouter-tshark >/dev/null 2>&1 || docker build -q -t bgprouter-tshark - >/dev/null 2>&1 <<'X'
FROM alpine:3.21
RUN apk add --no-cache tshark
X
  then
    docker rm -f emc-cap >/dev/null 2>&1
    docker run -d --name emc-cap --network container:emc-rr --cap-add NET_ADMIN --cap-add NET_RAW bgprouter-tshark tshark -l -i eth3 -Y bgp.type==2 -V >/dev/null
    wait_for 60 "tshark captures" sh -c "docker logs emc-cap 2>&1 | grep 'Capturing on'"
    recv hc hc 239.1.8.1 5001; recv srv srv 239.1.8.2 5001; sleep 4; fin srv; sleep 4; fin hc
    seen() { wait_for 20 "$1" sh -c "docker logs emc-cap 2>&1 | grep -iE 'EVPN NLRI: .*($2)' || { docker logs emc-cap 2>&1 | grep -E 'NLRI:|Capturing|rror' | tail -20; false; }"; }
    seen "type 6" 'Selective Multicast'
    seen "type 7" '(Multicast Membership Report|IGMP Join) Synch'
    seen "type 8" '(Multicast|IGMP) Leave Synch'
    docker logs emc-cap > "$tmp/cap" 2>&1; docker rm -f emc-cap >/dev/null
    # its reader of type 8 knows the older layout, without the reserved octets and the response time
    check "types 6 and 7 are well formed" python3 -c '
import re, sys
all = [b for b in re.split(r"(?=EVPN NLRI: )", open(sys.argv[1]).read()) if re.match("EVPN NLRI: (Selective|IGMP Join|Multicast Membership)", b)]
bad = [b for b in all if "alformed" in b]
print(len(all), "routes", bad[:1]); sys.exit(not all or bool(bad))' "$tmp/cap"
  else skip "Wireshark" "the image cannot be built"; fi
}

section log "Afterwards" && {
  for v in rr va vb vc; do check "$v logged no panic and no refusal of its peers" sh -c "! docker logs emc-$v 2>&1 | grep -E 'panic|malformed|refused the state'"; done
}
lab_end
