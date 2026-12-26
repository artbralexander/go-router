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
# The same again over an IPv6 underlay (sections go6 and frr6; there the FRR routers are a
# version that has IPv6 VTEPs), and with a single-active segment: then the site is not a bond
# but a switch without spanning tree with one cable to each VTEP, so that two forwarders at
# once would be a loop. The sections crash and crashall kill the forwarder's daemon or make it
# stand still, and count what is lost and what comes twice meanwhile.
#
# Run from the repo root in your private Docker daemon, after the lab image is built:
#   bash lab/evpnmh/verify.sh [--section go,frr,go6,frr6,single,crash,crashall] [--list]
# KEEP=1 leaves it up; BIN=/path/to/bgprouter runs that static binary instead of the
# image's.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0; skipped=0
. ../lib.sh
lab_begin evpnmh "$@"
nodes="core va vb r1 r2 srv sa h1 h2"
FRR=quay.io/frrouting/frr:10.2.1
FRR6=quay.io/frrouting/frr:10.7.1 # VTEPs with IPv6 addresses came with 10.6
ESI=03:44:38:39:ff:ff:01:00:00:01
here=$PWD

conf=$(mktemp -d)
# underlay 4|6 [single]: the configurations of this run in $conf, made from the files here
underlay() {
  local f
  UL=$1; FAM=ip; BITS=32; V1=10.0.0.1; V2=10.0.0.2; IMG=$FRR
  if [ "$1" = 6 ]; then FAM=ip6; BITS=128; V1=2001:db8::1; V2=2001:db8::2; IMG=$FRR6; fi
  for f in *.conf *.frr; do
    if [ "$1" = 6 ]; then
      sed -E -e 's/^ ip address 10\.0\.0\.([0-9]+)( 255.*|\/32)$/ ipv6 address 2001:db8::\1\/128/' \
        -e 's/^ ip address 10\.100\.([0-9])\.([12])( 255.*|\/30)$/ ipv6 address 2001:db8:100:\1::\2\/64/' \
        -e 's/neighbor 10\.100\.([0-9])\.([12]) /neighbor 2001:db8:100:\1::\2 /' -e 's/address-family ipv4 unicast/address-family ipv6 unicast/' \
        -e 's/network 10\.0\.0\.([0-9]+)( mask.*|\/32)$/network 2001:db8::\1\/128/' -e 's/vtep source 10\.0\.0\./vtep source 2001:db8::/' "$f"
    else cat "$f"; fi | if [ "${2:-}" = single ]; then
      sed -e 's/channel-group 1 mode active/channel-group 1 mode on/' -e '/lacp rate/d' -e 's/^ identifier type 3 .*/&\n redundancy single-active/'
    else cat; fi > "$conf/$f"
  done
}
# nothing may hang: the longest event takes about a minute
x() { local n=$1; shift; timeout -k 5 300 docker exec "emh-$n" "$@"; }
sh_() { local n=$1; shift; timeout -k 5 300 docker exec "emh-$n" sh -c "$*"; }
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
    -v "$conf/$1.conf:/r.conf:ro" --entrypoint sh bgplab-gorouter -c \
    "until ip link show $2 >/dev/null 2>&1; do sleep 0.1; done; ip link set lo up; ip link set eth0 up
     for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > \$f; done # see frr-start.sh
     sysctl -qw net.ipv4.fib_multipath_hash_policy=1; mkdir -p /var/lib/bgprouter; cp /r.conf /var/lib/bgprouter/r.conf
     trap 'kill -TERM \$p' TERM # docker stop asks the shell, which has to pass it on
     while :; do # a daemon that ends takes the container along, unless the lab has killed it (/hold)
       bgprouter -config /var/lib/bgprouter/r.conf & p=\$!
       while :; do wait \$p; e=\$?; kill -0 \$p 2>/dev/null || break; done # the signal ends wait too
       [ -e /hold ] || exit \$e
       while [ -e /hold ]; do sleep 0.1; done
     done" >/dev/null
}
frr_() { # NAME ROLE ID
  docker run -d --name "emh-$1" --hostname "$1" --network none --privileged -e "ROLE=$2" -e "ID=$3" -e "UL=$UL" \
    -v "$conf/$1.frr:/lab/frr.conf:ro" -v "$here/frr-start.sh:/lab/start.sh:ro" --entrypoint sh $IMG /lab/start.sh >/dev/null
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
  if [ "$SITE" = switch ]; then sh_ srv 'ip link add bond0 type bridge'
  else sh_ srv 'ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4'; fi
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
finish() { # count|sink PID...
  local h what=$1 end=$((SECONDS + 60)); shift; sleep 1
  # again until they have ended: one that was only starting misses the signal
  while kill -0 "$@" 2>/dev/null && [ $SECONDS -lt $end ]; do
    for h in srv sa h1 h2; do x $h pkill -TERM -f "probe.py $what"; done
    for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$@" 2>/dev/null || break; sleep 0.1; done
  done
  kill -0 "$@" 2>/dev/null && for h in srv sa h1 h2; do x $h pkill -KILL -f "probe.py $what"; done
  await 5 "$@"
}
ready() { local f i; for f; do for i in $(seq 100); do grep -q ready "$f" && break; sleep 0.1; done; done; }
# bum NAME FROM DSTMAC [HOSTS]: 300 flooded frames; every host but the sender gets each
# one exactly once, the sender none
bum() {
  local name=$1 from=$2 dst=$3 h bad= out dev=eth0 c counters=(); tag=T$((RANDOM % 1000))
  [ "$from" = srv ] && dev=bond0
  rm -f "$tmp"/*
  for h in srv sa h1 h2; do : > "$tmp/$h"; x $h python3 /probe.py count "$(wire_of $h)" $tag > "$tmp/$h" 2>&1 & counters+=($!); done
  ready "$tmp"/*
  x "$from" python3 /probe.py send $dev "$dst" $tag 300 200
  finish count "${counters[@]}"
  out=
  for h in srv sa h1 h2; do
    c=$(grep "^$tag" "$tmp/$h"); out="$out $h: ${c#* };"
    if [ $h = "$from" ] || [[ -n "${only:-}" && " $only " != *" $h "* ]]; then [ "$c" = "$tag got=0 dup=0" ] || bad=1; else [ "$c" = "$tag got=300 dup=0" ] || bad=1; fi
  done
  if [ -z "$bad" ]; then ok "$name"; else echo "$out" > "$_lab_cap"; _lab_failed "$name" 1 0 "" counted "$out"; echo "        counted:$out"; fi
}
BC=ff:ff:ff:ff:ff:ff MC=01:00:5e:01:02:03 UU=02:00:00:00:77:77
# bum1 NAME FROM DSTMAC HOSTS: only HOSTS get them
bum1() { only=$4 bum "$1" "$2" "$3"; }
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
  local name=$1 limit=$2 secs=$3 p a b port bad= r sinks=(); shift 3
  rm -f "$tmp"/*
  for p in $pairs; do IFS=: read -r a b port <<<"$p"; : > "$tmp/$port"; x "$b" python3 /probe.py sink "$port" > "$tmp/$port" 2>&1 & sinks+=($!); done
  ready "$tmp"/*
  local senders=()
  for p in $pairs; do IFS=: read -r a b port <<<"$p"; x "$a" python3 /probe.py flows "$(addr "$b")" "$port" 16 50 "$secs" & senders+=($!); done
  sleep 3
  "$@"
  await $((secs + 60)) "${senders[@]}"
  finish sink "${sinks[@]}"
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
# storm: an event during which h1 and the server also send 200 broadcasts a second each.
# Every host but the sender gets each at most once, the sender none (one that came back
# through the site or the tunnels), and no more are lost than belong to LIMIT-MS. Counted on
# the server's cables, so a loop shows as thousands. TURNS is how often the role changes
# hands in the test, each time for LIMIT-MS at most
storm() { # NAME LIMIT-MS SECONDS COMMAND...
  local name=$1 limit=$2 secs=$3 d h t c r bad= counters=() n; d=$(mktemp -d); n=$((200 * (secs + 5))); local most=$((limit / 5 * ${TURNS:-1}))
  for h in srv h1 h2; do : > "$d/$h"; x $h python3 /probe.py count "$(wire_of $h)" SA SB > "$d/$h" 2>&1 & counters+=($!); done
  ready "$d"/*
  x h1 python3 /probe.py send eth0 $BC SA $n 200 & local s1=$!
  x srv python3 /probe.py send bond0 $BC SB $n 200 & local s2=$!
  event "$@"
  await 60 $s1 $s2
  finish count "${counters[@]}"
  for h in srv h1 h2; do for t in SA SB; do
    c=$(grep "^$t " "$d/$h"); c=${c:-$t: no answer}
    case $h$t in
      srvSB) # see run_crash about ECHO
        r=$(sed -E 's/.*got=([0-9]+) dup=([0-9]+)/\1 \2/' <<<"$c"); [ "$r" = "0 0" ] || measure "$name, broadcasts from srv that came back to it" "${r% *}, ${r#* } twice" "of $n"
        [ "${r#* }" = 0 ] && [ "${r% *}" -le "${ECHO:-0}" ] || bad="$bad came back to srv: $c;" ;;
      h1SA) [ "$c" = "$t got=0 dup=0" ] || bad="$bad came back to $h: $c;" ;;
      *) measure "$name, broadcasts from $([ $t = SA ] && echo h1 || echo srv) at $h" "$(sed -E 's/.*got=([0-9]+) dup=([0-9]+)/\1 \2/' <<<"$c" | { read -r g u; echo "$((n - g)) lost, $u twice"; })" "of $n"
        [[ "$c" =~ got=([0-9]+)\ dup=0$ ]] && [ $((n - BASH_REMATCH[1])) -le $most ] || bad="$bad $h: $c;" ;;
    esac
  done; done
  rm -rf "$d"
  local back="none back"; [ "${ECHO:-0}" = 0 ] || back="at most $ECHO back at srv"
  if [ -z "$bad" ]; then ok "$name: of $n broadcasts from either side none twice, $back, at most $most lost"
  else echo "$bad" > "$_lab_cap"; _lab_failed "$name: of $n broadcasts from either side none twice, $back, at most $most lost" 1 0 "" counted "$bad"; echo "        counted:$bad"; fi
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
  wait_for 60 "va: the segment is up, with vb in the election" has va "$V2 +yes +yes|$V2.*preference 100" "show evpn es detail"
  wait_for 60 "traffic between the server and every other host" pings
  if [ "$MIX" = frr ]; then
    check "FRR vb: va is a VTEP of the segment, preference 200, va is the forwarder" sh -c "o=\$(docker exec emh-vb vtysh -c 'show evpn es $ESI'); echo \"\$o\"; echo \"\$o\" | grep -q 'DF status: non-df' && echo \"\$o\" | grep -q '$V1.*df_pref: 200'"
    check "FRR core: Ethernet segment and A-D routes of va and vb" sh -c "o=\$(docker exec emh-core vtysh -c 'show bgp l2vpn evpn route type es' -c 'show bgp l2vpn evpn route type ead'); echo \"\$o\"; [ \$(echo \"\$o\" | grep -oE '\\[4\\]:\\[$ESI\\]:\\[$BITS\\]:\\[${V1%1}[12]\\]' | sort -u | wc -l) = 2 ]"
  fi
  wait_for 20 "va is the designated forwarder (preference 200)" has va "10100 .*yes" "show evpn es-evi"
  [ "$MIX" = go ] && wait_for 20 "vb is not, and says why" has vb "not DF: $V1 is .highest preference 200" "show evpn es detail"
  wait_for 20 "r1: the server's MAC points at a next hop group of both VTEPs" has r1 "$V1, $V2" "show evpn l2-nh"
  wait_for 20 "r1 kernel: the VXLAN entry has a next hop id, the group two members" sh -c "docker exec emh-r1 sh -c 'bridge fdb show dev vxlan10100 | grep nhid && ip nexthop show | grep group.*/'"
  wait_for 20 "r2 (FRR): the segment has both VTEPs" vty r2 "$V1.*$V2|$V2.*$V1" "show evpn es"

  echo "-- flooded frames, counted"
  # FRR has no filter for flooded unicast that these rules could do for it
  bums "$both" "$([ "$MIX" = frr ] && echo skip)"
  [ "$MIX" = frr ] && skip "unknown unicast" "FRR on plain Linux does not filter it; the run with two bgprouter VTEPs checks it"
  balance h1; balance h2
  event "steady" 100 5 true

  echo "-- one link of the server"
  event "link to vb fails" 1000 8 sh_ srv 'ip link set s-b down'
  wait_for 20 "r1: only va is left behind the segment" hasnt r1 "$V1, $V2" "show evpn l2-nh"
  bums "one link" "$([ "$MIX" = frr ] && echo skip)"
  event "link to vb returns" "$(limit 500 4000)" 10 sh_ srv 'ip link set s-b up'
  wait_for 40 "both links bundled again" bundled 2
  wait_for 30 "r1: both VTEPs again" has r1 "$V1, $V2" "show evpn l2-nh"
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
  wait_for 30 "r1: both VTEPs" has r1 "$V1, $V2" "show evpn l2-nh"
  event "vb loses its power" 1500 8 power_off
  bum "one VTEP: broadcast from the server" srv $BC
  event "vb returns" "$(limit 500 8000)" 30 start_vb
  wait_for 60 "both links bundled again" bundled 2
  wait_for 30 "r1: both VTEPs again" has r1 "$V1, $V2" "show evpn l2-nh"
  bums "after all of it" "$([ "$MIX" = frr ] && echo skip)"
  balance h1
  if [ "$MIX" = go ]; then
    # its cable goes with the container, so only the log tells whether it was first
    docker stop -t 20 emh-vb >/dev/null
    check "vb is stopped: it took the server's link down before its BGP sessions" sh -c "docker logs emh-vb 2>&1 | grep 'ethernet segment left to the other'"
  fi

  echo "-- configuration"
  check "va log: no errors" sh -c '! docker logs emh-va 2>&1 | grep -E "level=ERROR|panic|level=WARN.*(fdb|next hop|filter|learning)"'
  docker exec -i emh-va bgprouter cli >/dev/null 2>&1 <<X
configure terminal
interface po1
no evpn ethernet-segment 1
end
X
  wait_for 20 "segment removed from va: no filter, no marks, no segment routes" sh -c "docker exec emh-va sh -c '! tc filter show dev po1 egress | grep bgpr_evpn_mh && ! nft list table $FAM bgprouter_evpnmh' && ! docker exec emh-core vtysh -c 'show bgp l2vpn evpn route type es' | grep -F ':[$BITS]:[$V1]'"
  [ -n "$KEEP" ] || down
}

# forwards VTEP: it is the designated forwarder and its port is open; the other's is blocked
forwards() {
  local o=vb; [ "$1" = vb ] && o=va
  has "$1" "10100 .*yes" "show evpn es-evi" && ! sh_ "$1" 'tc filter show dev po1 ingress' | grep -q bgpr_evpn_sa || return 1
  sh_ $o 'tc filter show dev po1 ingress; tc filter show dev po1 egress' | grep -c bgpr_evpn_sa | grep -qx 2
}
# quiet: frames on the site's cables in one second with nobody sending; a loop has thousands
quiet() { local a b; a=$(sh_ srv 'cat /sys/class/net/s-?/statistics/rx_packets | paste -sd+ | sed "s/$/\n/"'); sleep 1; b=$(sh_ srv 'cat /sys/class/net/s-?/statistics/rx_packets | paste -sd+'); [ $((b - a)) -lt 200 ] || { echo "$((b - a)) packets in a second"; return 1; }; }
run_single() {
  up
  wait_for 60 "va forwards for the site (preference 200), vb is blocked" forwards va
  wait_for 60 "traffic between the site and every other host" pings
  check "vb says so" has vb "the port is blocked in both directions" "show evpn es detail"
  check "only va's Ethernet A-D route for the VNI is there" sh -c "o=\$(docker exec emh-core vtysh -c 'show bgp l2vpn evpn route type ead'); echo \"\$o\"; [ \$(echo \"\$o\" | grep -cE '\[1\]:\[0\]:\[$ESI\]') = 1 ]"
  check "r1: the server is behind va alone" has r1 "$V1" "show evpn mac"
  wait_for 20 "r2 (FRR): the server is behind va alone" sh -c "docker exec emh-r2 bridge fdb show dev vxlan10100 | grep -v 00:00:00:00:00:00 | grep -E 'dst $V1|nhid'"
  bums "single-active"
  check "no loop" quiet
  event "steady" 100 5 true

  echo "-- the forwarder's cable"
  event "cable to va fails" 1000 8 sh_ srv 'ip link set s-a down'
  wait_for 10 "vb forwards now" forwards vb
  bums "on vb"
  event "cable to va returns" 1000 12 sh_ srv 'ip link set s-a up'
  wait_for 10 "va forwards again" forwards va
  check "no loop" quiet
  bums "on va again"

  echo "-- the other cable changes nothing"
  event "cable to vb fails" 100 6 sh_ srv 'ip link set s-b down'
  event "cable to vb returns" 100 8 sh_ srv 'ip link set s-b up'
  check "va still forwards" forwards va

  echo "-- the uplink of the forwarder"
  # sa hangs on va and is cut off with it
  local all=$pairs; pairs="h1:srv:9101 srv:h1:9102 h2:srv:9103 srv:h2:9104"
  event "uplink of va fails" 1500 8 sh_ core 'ip link set eth1 down'
  pairs=$all
  bum1 "uplink of va down: broadcast from h1" h1 $BC "h2 srv"
  sh_ core 'ip link set eth1 up'
  wait_for 40 "va forwards again after its delay" forwards va
  bums "after it"

  echo "-- election"
  docker exec -i emh-va bgprouter cli >/dev/null 2>&1 <<X
configure terminal
l2vpn evpn ethernet-segment 1
df-election preference 50
end
X
  wait_for 10 "maintenance: a lower preference hands the site to vb" forwards vb
  check "no loop" quiet
  for n in va vb; do docker exec -i emh-$n bgprouter cli >/dev/null 2>&1 <<X
configure terminal
l2vpn evpn ethernet-segment 1
df-election preference $([ $n = va ] && echo 200 || echo 100)
df-election non-revertive
end
X
  done
  wait_for 15 "va again, now non-revertive" forwards va
  sh_ srv 'ip link set s-a down'
  wait_for 10 "its cable fails: vb" forwards vb
  event "cable of a non-revertive va returns" 100 8 sh_ srv 'ip link set s-a up'
  check "vb keeps the role, and va announces vb's preference" sh -c 'docker exec emh-va bgprouter cli -c "show evpn es detail" | tee /dev/stderr | grep -q "configured preference 200 is not announced"'
  check "vb still forwards" forwards vb
  power_off_vb() { power_off; }
  event "vb loses its power" 1500 8 power_off_vb
  wait_for 10 "va forwards, with its own preference" has va "$V1 .this router.: algorithm preference, preference 200" "show evpn es detail"

  echo "-- it returns, and is blocked until it is known"
  start_vb
  wait_for 60 "vb is back and blocked" forwards va
  check "no loop" quiet

  echo "-- the daemon of the blocked VTEP is killed: its port stays blocked without it"
  # notes every moment without one of the two filters, until /watched goes
  docker exec -d emh-vb sh -c 'touch /watched; : >/opened; while [ -e /watched ]; do echo >>/looked
    for d in ingress egress; do tc filter show dev po1 $d 2>&1 | grep -q bgpr_evpn_sa || echo "$(date +%T) $d: $(ip -br link show po1 2>&1)" >>/opened; done; done'
  closed() { sh_ "$1" 'tc filter show dev po1 ingress; tc filter show dev po1 egress' | tee /dev/stderr | grep -c bgpr_evpn_sa | grep -qx 2; }
  dead() { ! sh_ vb 'pgrep -x bgprouter'; }
  event "the daemon of vb is killed" 100 6 sh_ vb 'touch /hold; pkill -KILL -x bgprouter'
  check "it is dead" dead
  check "its port is still blocked, in both directions" closed vb
  check "no loop" quiet
  bums "vb without its daemon"
  event "the daemon of vb starts again" 100 15 sh_ vb 'rm /hold'
  wait_for 60 "vb is back and blocked" forwards va
  sh_ vb 'rm /watched'
  check "its port was never open meanwhile" sh -c 'docker exec emh-vb sh -c "wc -l </looked; cat /opened; [ \$(wc -l </looked) -gt 50 ] && [ ! -s /opened ]"'
  check "no loop" quiet
  bums "vb with a new daemon"
  sh_ srv 'ip link set s-a down'
  wait_for 10 "the new daemon opens the port when its turn comes" forwards vb
  check "traffic through vb" pings
  sh_ srv 'ip link set s-a up'
  check "no loop" quiet
  check "va log: no errors" sh -c '! docker logs emh-va 2>&1 | grep -E "level=ERROR|panic|level=WARN.*(fdb|next hop|filter|learning|segment)"'
  for n in va vb; do docker exec -i emh-$n bgprouter cli >/dev/null 2>&1 <<X
configure terminal
interface po1
no evpn ethernet-segment 1
end
X
  done
  wait_for 20 "segment removed: no port is blocked" sh -c "! docker exec emh-va tc filter show dev po1 ingress | grep bgpr_evpn_sa && ! docker exec emh-vb tc filter show dev po1 ingress | grep bgpr_evpn_sa"
  [ -n "$KEEP" ] || down
}

# ---- the daemon of the forwarder dies or stands still ---------------------------------
# Its kernel keeps the ports, the tunnels and their entries. The other VTEP hears of a dead
# daemon at once, and of one that stands still after the hold time (9 s) or by BFD.
kill_va() { sh_ va 'touch /hold; pkill -KILL -x bgprouter'; }
free_va() { sh_ va 'rm -f /hold'; }
kill_for() { kill_va; sleep "$1"; free_va; }
stop_for() { sh_ va 'pkill -STOP -x bgprouter'; sleep "$1"; sh_ va 'pkill -CONT -x bgprouter'; }
run_crash() { # LIMIT-MS of a return
  local back=$1 is_back
  up
  wait_for 90 "va is the forwarder" has va "10100 .*yes" "show evpn es-evi"
  wait_for 60 "traffic between the site and every other host" pings
  if [ "$SITE" = switch ]; then is_back() { forwards va; }; else is_back() { has va "10100 .*yes" "show evpn es-evi" && bundled 2; }; fi
  # When the link of an all-active segment comes back, the server uses it as soon as LACP
  # agrees, and vb hears a moment later that va serves the segment again. Until then it takes
  # va's copies of the server's broadcasts for those of another host. At most 60, 300 ms, may
  # come back in a test with a return; a single-active segment allows none.
  local echoes=0; [ "$SITE" = bond ] && echoes=60
  # sa hangs on va alone, and is cut off with its daemon
  pairs="h1:srv:9101 srv:h1:9102 h2:srv:9103 srv:h2:9104"
  check "va says how long it would forward without its daemon" has va "stop forwarding for the segments in [0-9.]+m?s .BGP hold time" "show evpn es detail"
  storm "steady" 100 5 true
  storm "killed, not started again" 1000 10 kill_va
  check "it is dead" sh -c "! docker exec emh-va pgrep -x bgprouter"
  [ "$SITE" = switch ] && check "no loop" quiet
  ECHO=$echoes storm "started again" "$back" 25 free_va
  wait_for 60 "va is the forwarder again" is_back
  TURNS=2 ECHO=$echoes storm "killed, started again after 1 s" "$back" 30 kill_for 1
  wait_for 60 "va is the forwarder again" is_back
  TURNS=2 ECHO=$echoes storm "killed, started again after 30 s" "$back" 60 kill_for 30
  wait_for 60 "va is the forwarder again" is_back
  storm "stands still for 5 s, less than the hold time" 100 10 stop_for 5
  check "va is still the forwarder" has va "10100 .*yes" "show evpn es-evi"
  TURNS=2 ECHO=$echoes storm "stands still for 30 s" "$back" 60 stop_for 30
  check "va noticed" sh -c 'docker logs emh-va 2>&1 | grep "this router stood still"'
  wait_for 60 "va is the forwarder again" is_back
  x core vtysh -c 'configure terminal' -c 'router bgp 65100' -c 'neighbor 10.100.1.2 bfd' >/dev/null
  docker exec -i emh-va bgprouter cli >/dev/null 2>&1 <<X
configure terminal
router bgp 65001
neighbor 10.100.1.1 fall-over bfd
end
X
  wait_for 40 "BFD between va and the core" vty core "Status: up" "show bfd peers"
  wait_for 60 "va is the forwarder" is_back
  check "BFD is what counts now" has va "stop forwarding for the segments in [0-9.]+m?s .BFD" "show evpn es detail"
  TURNS=2 ECHO=$echoes storm "with BFD, stands still for 5 s" "$back" 40 stop_for 5
  wait_for 60 "va is the forwarder again" is_back
  [ "$SITE" = switch ] && check "no loop" quiet
  bums "after all of it"
  check "the logs: no errors" sh -c '! { docker logs emh-va; docker logs emh-vb; } 2>&1 | grep -E "level=ERROR|panic"'
  pairs="$pairs sa:srv:9105 srv:sa:9106"
  [ -n "$KEEP" ] || down
}

SITE=bond
section go "two bgprouter VTEPs" && { MIX=go; underlay 4; run_mix; }
section frr "bgprouter and FRR on one segment" && { MIX=frr; underlay 4; run_mix; }
section go6 "two bgprouter VTEPs, IPv6 underlay" && { MIX=go; underlay 6; run_mix; }
section frr6 "bgprouter and FRR on one segment, IPv6 underlay" && { MIX=frr; underlay 6; run_mix; }
section single "a single-active segment" && { MIX=go; SITE=switch; underlay 4 single; run_single; }
section crash "single-active, the forwarder's daemon dies or stands still" && { MIX=go; SITE=switch; underlay 4 single; run_crash 1000; }
section crashall "all-active, the forwarder's daemon dies or stands still" && { MIX=go; SITE=bond; underlay 4; run_crash 1000; }
rm -rf "$tmp" "$conf"
lab_end
