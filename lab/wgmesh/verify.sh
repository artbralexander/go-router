#!/bin/bash
# The WireGuard mesh with real kernel tunnels: an anchor (1) and two or three spokes (2, 3, 4).
# Run from the repository root with Git Bash. Requires the standard lab image.
#
# One run is one scenario, picked by at most one of these (none: failure tests of the base mesh):
#   CACHE=1      all anchors lost, no direct peering; site 3's certificate lives for SHORT
#                seconds (default 420) from the moment the configurations are generated
#   DIRECT=1     a third spoke (site 4) and direct peering: sessions between spokes outlive the anchor
#                DROP=1 with it: "stale-sites drop-after 5": only sessions that are down end
#                ONLY=1 with it: the anchor is "discovery-only"
#   ROTATE=1     (implies DIRECT=1) site 3 rotates its WireGuard key with the anchor stopped
#   ANCHOR=1     the anchor rotates its WireGuard key; the spokes follow by themselves, and their
#                "anchor ... key" lines are changed afterwards. ANCHOR=before: before the switch.
#                DIRECT=1 works with both.
#   RESTART=1    the anchor restarts, is killed, and loses its state. DIRECT=1 works with it.
#   DUAL=1       IPv4 and IPv6 underlay; the preferred IPv6 path is blocked by a packet filter
#   NAT=1        site 3 is behind a NAT router whose public address changes
#   HOSTILE=1    a host that sends garbage, floods, recorded requests and bad certificates
#   CERTS=1      certificates that end within minutes: renewed by the anchor's issuer under traffic and
#                after they have ended, a new site with a join token, signed revocation lists, and a
#                host that asks for certificates it may not have
# and changed by any of these:
#   V6=1         IPv6 site IDs (fd00:255::N)
#   SHARED=1     shared-secret mode: no root, signing key or certificate is configured
#   UNDERLAY=1   every router's underlay (eth0) is in VRF internet, with "vrf internet" in the mesh
#                block (docs/wg-mesh.md#underlay-in-a-vrf)
#   DEBUG=1      routers run with -debug: the logs then say why enrollments and site routes were refused
#   KEEP=1       leaves the containers up; remove them with
#                "docker rm -f $(docker ps -aq -f name=bgp-wg-)"
#
# Every run records the underlay from before the first router starts to the end, and then looks
# for BGP or any other port in clear and for site IDs, keys and route targets that can be read.
suite=wgmesh
for x in V6 SHARED UNDERLAY CACHE DIRECT DROP ONLY ROTATE ANCHOR RESTART DUAL NAT HOSTILE CERTS; do
  case ${!x:-0} in 0) ;; 1) suite=$suite-$x ;; *) suite=$suite-$x-${!x} ;; esac
done
. "$(dirname "$0")/../lib.sh"
lab_begin "$suite" "$@"
[ -n "$_lab_list" ] && exit 0
root=$(pwd -W 2>/dev/null || pwd)
ROTATE=${ROTATE:-0} DIRECT=${DIRECT:-0} CACHE=${CACHE:-0} ANCHOR=${ANCHOR:-0} DUAL=${DUAL:-0}
V6=${V6:-0} SHARED=${SHARED:-0} UNDERLAY=${UNDERLAY:-0} DROP=${DROP:-0} ONLY=${ONLY:-0} RESTART=${RESTART:-0} NAT=${NAT:-0} HOSTILE=${HOSTILE:-0} CERTS=${CERTS:-0}
[ "$ROTATE" = 1 ] || [ "$ONLY" = 1 ] && DIRECT=1
n=0; for x in $CACHE $DUAL $NAT $HOSTILE $CERTS; do [ "$x" != 0 ] && n=$((n+1)); done
[ "$DIRECT$ANCHOR$RESTART" != 000 ] && n=$((n+1))
m=0; for x in $ROTATE $ANCHOR $RESTART; do [ "$x" != 0 ] && m=$((m+1)); done
[ $n -le 1 ] && [ $m -le 1 ] || { echo "these are different scenarios: run them one at a time" >&2; exit 2; }
[ "$HOSTILE$SHARED" != 11 ] || { echo "HOSTILE=1 needs certificates of a root: not with SHARED=1" >&2; exit 2; }
[ "$CERTS" = 0 ] || [ "$SHARED$UNDERLAY" = 00 ] || { echo "CERTS=1 is for a mesh with a root, and its new site has no VRF for the underlay" >&2; exit 2; }
N=3; [ "$DIRECT" = 1 ] && N=4
tag=bgp-wg-$$-$RANDOM
vol=$tag-files
net=$tag-net
br=wg$RANDOM # the bridge of the underlay, where everything is recorded
nodes=()
extra= # a router that comes later
cleanup() {
  [ "${KEEP:-0}" = 1 ] && { echo "containers kept: $tag-*"; return; }
  [ ${#nodes[@]} -gt 0 ] && docker rm -f -v "${nodes[@]}" >/dev/null 2>&1
  docker network rm "$net" >/dev/null 2>&1
  docker volume rm "$vol" >/dev/null 2>&1
}
trap 'cleanup; rm -f "$_lab_cap"; stall_stop' EXIT
infra() { echo "INFRASTRUCTURE: $*" >&2; exit 2; }

# ---- the routers ------------------------------------------------------------------
docker volume create "$vol" >/dev/null || infra "docker does not answer"
v6net=(); [ "$DUAL" = 1 ] && v6net=(--ipv6 --subnet 2001:db8:231::/64)
docker network create --internal -o com.docker.network.bridge.name="$br" --subnet 172.29.231.0/24 "${v6net[@]}" "$net" >/dev/null || infra "no lab network"
short=0; [ "$CACHE" = 1 ] && short=${SHORT:-420}
# ROTATE keeps wg-ctl without its first handshakes: a session may end there only when the mesh ends it
hold=9; [ "$ROTATE" = 1 ] && hold=30
two=0; [ "$ROTATE" = 1 ] || [ "$ANCHOR" != 0 ] && two=1
docker run --rm -v "$root:/src:ro" -v "$vol:/lab" -v bgprouter-gocache:/root/.cache/go-build -w /src \
  -e BGPROUTER_WG_LAB=1 -e BGPROUTER_WG_LAB_NAT="$NAT" -e BGPROUTER_WG_LAB_ONLY="$ONLY" -e BGPROUTER_WG_LAB_V6="$V6" -e BGPROUTER_WG_LAB_DIRECT="$DIRECT" \
  -e BGPROUTER_WG_LAB_HOLD="$hold" -e BGPROUTER_WG_LAB_ROTATE="$two" -e BGPROUTER_WG_LAB_DROP="$DROP" -e BGPROUTER_WG_LAB_SHARED="$SHARED" \
  -e BGPROUTER_WG_LAB_UNDERLAY="$UNDERLAY" -e BGPROUTER_WG_LAB_DUAL="$DUAL" -e BGPROUTER_WG_LAB_SHORT="$short" -e BGPROUTER_WG_LAB_CERTS="$CERTS" golang:1.24 sh -ec '
  CGO_ENABLED=0 go test -count=1 -run ^TestWGMeshLabConfigs$ .
  CGO_ENABLED=0 go test -c -o /lab/tool .
  CGO_ENABLED=0 go build -o /lab/router .' || infra "the router or its configurations do not build"
# the recorder: on the host's side of the bridge, so that it outlives the routers' restarts
docker run -d --name "$tag-cap" --network host --pid host --privileged --tmpfs /cap:size=512m,mode=1777 -v "$vol:/lab:ro" \
  --entrypoint sh bgplab-gorouter -c 'tcpdump -U -n -s 0 -B 16384 -i "$1" -w /cap/u.pcap not src net 172.29.231.64/26 2>/cap/u.err; sleep 36000' \
  sh "$br" >/dev/null || infra "the recorder does not start"
nodes+=("$tag-cap")
quiet_wait 15 docker exec "$tag-cap" grep -q 'listening on' /cap/u.err || infra "the underlay is not recorded"
if [ "$NAT" = 1 ]; then
  docker run -d --name "$tag-nat" --network "$net" --ip 172.29.231.30 --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
    --sysctl net.ipv4.conf.all.promote_secondaries=1 --entrypoint sh bgplab-gorouter -ec '
      nft add table ip nat
      nft "add chain ip nat post { type nat hook postrouting priority 100; }"
      nft add rule ip nat post oifname eth0 masquerade
      exec sleep 36000' >/dev/null || infra "the NAT router does not start"
  nodes+=("$tag-nat")
fi
router() { # NUMBER
  local i=$1 name=$tag-$1 ip6=() at
  [ "$DUAL" = 1 ] && ip6=(--ip6 "2001:db8:231::1$i")
  at=(--network "$net" --ip "172.29.231.1$i" "${ip6[@]}"); [ "$NAT-$i" = 1-3 ] && at=(--network none)
  # only site 3 has its site ID on a loopback; the mesh puts the others on wg-ctl
  docker run -d --name "$name" "${at[@]}" --cap-add NET_ADMIN -e SITEV6="$V6" -e RDEBUG="${DEBUG:+-debug}" \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.tcp_l3mdev_accept=1 --sysctl net.ipv4.udp_l3mdev_accept=1 \
    -v "$vol:/lab:ro" --entrypoint sh bgplab-gorouter -ec '
      [ -d /run/site ] || cp -a "/lab/$1" /run/site
      [ -e /run/forget ] && rm -f /run/forget /run/site/wg-enroll.json
      until ip link show eth0 >/dev/null 2>&1; do sleep 0.2; done
      if [ "$1" != 3 ]; then :
      elif [ "$SITEV6" = 1 ]; then ip -6 addr add "fd00:255::$1/128" dev lo nodad; else ip addr add "10.255.9.$1/32" dev lo; fi
      exec /lab/router -config /run/site/router.json $RDEBUG' sh "$i" >/dev/null || infra "router $i does not start"
  nodes+=("$name")
}
for i in $(seq 1 $N); do router "$i"; done
if [ "$NAT" = 1 ]; then # a cable between site 3 and the NAT router
  docker exec "$tag-cap" sh -ec '
    ip link add "$3a" type veth peer name "$3b" # names that are free here, where eth0 is not
    ip link set "$3b" netns "$2" name in0
    ip link set "$3a" netns "$1" name eth0
    nsenter -t "$2" -n sh -c "ip addr add 172.29.232.30/24 dev in0; ip link set in0 up"
    nsenter -t "$1" -n sh -c "ip addr add 172.29.232.13/24 dev eth0; ip link set eth0 up"' \
    sh "$(docker inspect -f '{{.State.Pid}}' "$tag-3")" "$(docker inspect -f '{{.State.Pid}}' "$tag-nat")" "$br" || infra "no link to the NAT router"
fi
# the stall watcher needs an image with bash: FRR's, when it is here
docker create --name "$tag-bash" --network none quay.io/frrouting/frr:10.2.1 >/dev/null 2>&1 && nodes+=("$tag-bash") && stall_start "$tag-bash"
sid() { if [ "$V6" = 1 ]; then echo "fd00:255::$1"; else echo "10.255.9.$1"; fi; }

# ---- helpers ----------------------------------------------------------------------
run() { local i=$1; shift; docker exec "$tag-$i" "$@"; }
cli() { local i=$1 a=() x; shift; for x in "$@"; do a+=(-c "$x"); done; run "$i" /lab/router cli "${a[@]}"; }
hush() { local o; o=$("$@" 2>&1); local rc=$?; printf '%s\n' "$o"; return $rc; }
not() { ! "$@"; }
# has WHAT command...: the output has a line that matches; prints the output for a failure
has() { local re=$1 o; shift; o=$("$@" 2>&1); printf '%s\n' "$o"; grep -Eq -- "$re" <<<"$o"; }
hasnt() { local re=$1 o; shift; o=$("$@" 2>&1) || { printf '%s\n' "$o"; return 1; }; printf '%s\n' "$o"; ! grep -Eq -- "$re" <<<"$o"; }
logged() { docker logs "$tag-$1" 2>&1 | grep -E "$2" | grep -E -- "${3:-.}" | tail -n 3 | grep .; }
paths() { cli "$1" 'show wireguard mesh paths'; }
route() { has "10\.44\.$3\.1 dev wg-$2" run "$1" ip route show vrf "$2"; } # site vrf to-site
noroute() { hasnt "10\.44\.$3\.1" run "$1" ip route show vrf "$2"; }
png() { hush run "$1" ping -I "$2" -I "10.44.$1.1" -c "${4:-3}" -W 2 "10.44.$3.1"; } # site vrf to-site
png6() { hush run "$1" ping -6 -I "$2" -I "2001:db8:44:$1::1" -c 3 -W 2 "2001:db8:44:$3::1"; }
png1() { png "$1" "$2" "$3" 1; }
ready() { route 2 red 3 && route 3 blue 2 && route 2 blue 3 && route 3 red 2; }
addrs() { # site vrf...: the customer networks, on the VRF devices
  local i=$1 v; shift
  for v in "$@"; do
    quiet_wait 30 run "$i" ip link show "$v"
    run "$i" ip addr replace "10.44.$i.1/32" dev "$v"
    run "$i" ip -6 addr replace "2001:db8:44:$i::1/128" dev "$v" nodad
  done
}
est() { cli "$1" 'show bgp summary' | grep -E "^ *$(sid "$2")( |$)" | grep -vE 'Idle|Active|Connect|OpenSent|OpenConfirm' | grep .; }
alldirect() { est 2 3 && est 2 4 && est 3 2 && est 3 4 && est 4 2 && est 4 3; }
conf() { # site line...: configure terminal and save; the API of a router that has just started may not answer yet
  local i=$1 o t=0; shift
  until o=$(cli "$i" 'configure terminal' "$@" end 'write memory' 2>&1) && ! grep '^%' <<<"$o" | grep -qv 'differs from the saved one'; do
    t=$((t+1)); [ $t -ge 10 ] && { printf '%s\n' "$o"; return 1; }; sleep 1
  done
  printf '%s\n' "$o"
}
# flow_start SITE VRF TO: five pings a second until flow_stop SITE VRF TO, which sets
# got (replies), lost, and gap (the longest time without a reply, in seconds)
flow_start() {
  docker exec -d "$tag-$1" sh -c "echo \$\$ > /tmp/flow-$2-$3.pid; exec ping -D -I $2 -I 10.44.$1.1 -i 0.2 -w 900 10.44.$3.1 > /tmp/flow-$2-$3 2>&1"
}
flow_stop() {
  run "$1" sh -c "kill -INT \$(cat /tmp/flow-$2-$3.pid); sleep 1" >/dev/null 2>&1
  read -r got lost gap <<<"$(run "$1" cat "/tmp/flow-$2-$3" | awk '
    /bytes from/ { t = substr($1, 2) + 0; if (!n) first = t; else if (t - last > gap) gap = t - last; last = t; n++ }
    /packets transmitted/ { sent = $1; total = $0; sub(/.*time /, "", total); total += 0 }
    END { if (!n) { print 0, 0, 999; exit }
      end = first + total / 1000; if (end - last > gap) gap = end - last
      printf "%d %d %.1f\n", n, sent - n, gap }')"
}
# flow_check NAME SITE VRF TO MAXGAP: ends the flow; the longest silence must not exceed MAXGAP
flow_check() {
  flow_stop "$2" "$3" "$4"
  measure "$1: lost of $((got + lost)) pings" "$lost" pings
  measure "$1: longest silence" "$gap" s
  check "$1: traffic stands still for at most $5 s" awk -v g="$gap" -v m="$5" -v n="$got" 'BEGIN { print "replies " n ", longest silence " g " s"; exit !(n > 0 && g <= m) }'
}
downs() { docker logs "$tag-$1" 2>&1 | grep 'session down' | grep -cE -- "$(sid "$2")([^0-9]|$)"; } # site other: ended BGP sessions
enrolled() { has 'Anchor 172\.29\.231\.11.*: enrolled, BGP session up' cli "$1" 'show wireguard mesh'; }
tool() { # container command...: wgmesh_labtool_test.go
  local c=$1; shift
  docker exec -e BGPROUTER_WG_TOOL="$*" "$tag-$c" /lab/tool -test.run '^TestWGLabTool$' -test.count=1
}
# judge: what the recorder saw
judge() {
  local o hostile=0
  docker exec "$tag-cap" sh -c 'pkill -INT tcpdump; sleep 1'
  o=$(tool cap capture /cap/u.pcap 2>&1)
  judged() { printf '%s\n' "$o"; grep -Eq -- "$1" <<<"$o"; }
  printf '%s\n' "$o" | grep -E '^(BAD|frames|enrollment|WireGuard)' | sed 's/^/  ----  underlay: /'
  check "the underlay was recorded without a gap" has '^0 packets dropped by kernel' docker exec "$tag-cap" cat /cap/u.err
  check "it carried enrollments" judged '^enrollment answers: [1-9]'
  check "and tunnels" judged '^WireGuard handshakes: [1-9]'
  check "nothing else, and nothing readable" judged '^kinds of offence: 0$'
  [ "$HOSTILE" = 1 ] && hostile=1
  if [ $hostile = 1 ]; then check "the hostile host got the one answer to its good certificate" judged '^answers to the hostile host: 1$'
  else check "nobody else was answered" not judged '^answers to the hostile host'; fi
}
diag() {
  local d=$1 i
  for i in $(seq 1 $N) $extra; do
    diag_gorouter "$d" "$tag-$i" wg nft vrf bgp kernel
    dump "$d/mesh-$i.txt" docker exec "$tag-$i" /lab/router cli -c 'show wireguard mesh' -c 'show wireguard mesh paths' -c 'show wireguard mesh sites'
  done
}
finish() {
  section capture "What crossed the underlay" && judge
  if [ "$fail" -gt 0 ]; then
    local i
    for i in $(seq 1 $N) $extra; do
      echo "---- router $i ----"
      docker logs "$tag-$i" 2>&1 | grep -E 'level=(WARN|ERROR)|mesh' | grep -vE 'route rejected|expires soon|MPLS|sysctl' | sed 's/^time=[^ ]*T\([^ .]*\)[^ ]* /\1 /' | tail -n 15
      docker logs "$tag-$i" 2>&1 | grep -E 'discovery route rejected|enrollment refused' | sed 's/^time=[^ ]* //' | sort | uniq -c | head -8
      cli "$i" 'show wireguard mesh'
      paths "$i"
      cli "$i" 'show bgp summary'
    done 2>&1 | redact
  fi
  lab_end
}

# ---- every scenario starts with this ------------------------------------------------
section mesh "The mesh forms"
for i in $(seq 2 $N); do addrs "$i" red blue; done
wait_for 60 "every spoke has the other's VPN routes in both VRFs" ready || finish
for i in $(seq 2 $N); do wait_for 20 "site $i is enrolled and has its session" enrolled "$i"; done
check "no BGP neighbor on the underlay" hasnt '172\.29\.' cli 1 'show bgp summary'
check "the site ID is on wg-ctl" has "$(sid 2)/" run 2 ip addr show dev wg-ctl
check "but not when a loopback has it" hasnt "$(sid 3)/" run 3 ip addr show dev wg-ctl
if [ "$UNDERLAY" = 1 ]; then
  # site 3 is reachable from site 2 only through VRF internet: the tunnel between them works
  # only if WireGuard sends through the VRF
  noglobal() { ! run 2 ip route get "172.29.231.$1" 2>/dev/null | grep eth0; }
  check "site 3 cannot be reached in the global table" noglobal 13
  check "nor the anchor" noglobal 11
  check "the rule for the underlay mark" has 'lookup 900' run 2 ip rule show pref 970
  check "show names the underlay VRF" has 'Underlay vrf internet \(fwmark 0x10000384\)' paths 2
fi
check "the MSS clamp is loaded" has 'maxseg' run 2 nft list table inet bgprouter_wg
for vrf in red blue; do
  wait_for 20 "IPv6 routes in $vrf" has "2001:db8:44:3::1 dev wg-$vrf" run 2 ip -6 route show vrf $vrf
  wait_for 20 "IPv4 between the spokes in $vrf" png 2 $vrf 3
  wait_for 20 "IPv6 between the spokes in $vrf" png6 3 $vrf 2
done
check "no customer route in the global table" hasnt '10\.44\.' run 2 ip route show
ctlping() { run 2 ping $([ "$V6" = 1 ] && echo -6) -I "$(sid 2)" -c 1 -W 1 "$(sid 3)"; }
check "the control tunnel lets no ping pass" not ctlping
# fault SITE STEP TEXT [OTHER]: the first thing that "test wireguard mesh" finds wrong
fault() { local o; o=$(cli "$1" "test wireguard mesh${4:+ site $(sid "$4")}" 2>&1); printf '%s\n' "$o"; grep -A1 '^The first thing' <<<"$o" | tr '\n' ' ' | grep -Eq -- "\"$2\":.*$3"; }
healthy() { has 'Nothing is wrong' cli "$1" "test wireguard mesh${2:+ site $(sid "$2")}"; }
for i in $(seq 1 $N); do wait_for 20 "\"test wireguard mesh\" finds nothing wrong at site $i" healthy "$i"; done
wait_for 20 "nor toward site 3 from site 2, with full packets" healthy 2 3
check "nor at the anchor about site 3" healthy 1 3
check "it measures the MTU inside the tunnel" has 'ok +MTU: wg-red: packets of [0-9]+ octets reach the site' cli 2 "test wireguard mesh site $(sid 3)"
check "a site that does not exist: it says so" fault 2 advertisement 'no anchor knows the site' 99

# ---- CACHE: no anchor and no direct peering -------------------------------------------
if [ "$CACHE" = 1 ]; then
  section cache "Every anchor is lost, without direct peering"
  stale() { has "wg-$2 site $(sid "$3") .*no anchor vouches" paths "$1"; }
  fresh() { has "wg-$2 site $(sid "$3") " paths "$1" && ! stale "$@"; }
  known() { cli "$1" 'show wireguard mesh sites' | grep "^  $(sid "$2") "; }
  check "site 3 is fresh while the anchor is there" fresh 2 red 3
  docker stop -t 4 "$tag-1" >/dev/null
  # Routes do not outlive their BGP session: with the anchor gone and no direct peering, the
  # VPN routes are withdrawn as soon as the session drops, not kept stale.
  wait_for 40 "the VPN route goes with its BGP session" noroute 2 red 3
  check "nothing answers without the session" not png 2 red 3 2
  if [ "$SHARED" = 1 ]; then
    skip "the certificate warnings" "shared-secret certificates always live for 30 days"
  else
    check "site 2 warns about site 3's certificate" logged 2 'certificate expires soon' "site=$(sid 3)"
    check "site 3 warns about its own" logged 3 'certificate expires soon' 'this site'
  fi
  wait_for 120 "the cached site is dropped after the grace" not known 2 3
  docker start "$tag-1" >/dev/null
  back() { ready && fresh 2 red 3; }
  wait_for 90 "the anchor's return restores sites and routes" back
  wait_for 10 "and traffic" png 2 red 3
  finish
fi

# ---- DUAL: two endpoints, the preferred one blocked -------------------------------------
if [ "$DUAL" = 1 ]; then
  via() { has "wg-$2 site $(sid 3) via $(case $3 in 6) echo '\[2001:db8:231::13\]' ;; 4) echo '172\.29\.231\.13' ;; esac):[0-9]+ up" paths "$1"; }
  via6() { via 2 red 6 && via 2 blue 6 && via 2 ctl 6; }
  # block SITE ADDRESS...: SITE hears no UDP from these, as when a filter on the way drops it
  block() {
    local i=$1 a; shift
    run "$i" nft add table inet wg_test
    run "$i" nft 'add chain inet wg_test input { type filter hook input priority -40; policy accept; }'
    for a in "$@"; do run "$i" nft add rule inet wg_test input ip6 saddr "$a" meta l4proto udp drop; done
  }
  unblock() { local i; for i in 1 2 3; do run $i nft delete table inet wg_test 2>/dev/null; done; }
  blocked() { # name: traffic must come back over IPv4, and go back to IPv6 afterwards
    local t0=$SECONDS vrf
    for vrf in red blue; do
      wait_for 15 "$1: $vrf answers again" png1 2 $vrf 3 || {
        quiet_wait 240 png1 2 $vrf 3 && measure "$1: $vrf came back after" $((SECONDS-t0)) s || echo "  ----  $1: $vrf still silent after $((SECONDS-t0)) s"; }
    done
    flow_check "$1, red" 2 red 3 15
    flow_check "$1, blue" 2 blue 3 15
    [ -n "${2:-}" ] || check "$1: the tunnels moved to IPv4" via 2 red 4
    flow_start 2 red 3
    unblock
    wait_for 90 "$1: back to IPv6 when it works again" via6
    flow_check "$1, return to IPv6" 2 red 3 3
    wait_for 60 "$1: all routes are there" ready
  }
  section pair "The preferred path between two sites is blocked"
  wait_for 60 "all tunnels use IPv6, the preferred family" via6
  flow_start 2 red 3; flow_start 2 blue 3
  sleep 3
  block 2 2001:db8:231::13; block 3 2001:db8:231::12
  blocked "IPv6 between sites 2 and 3 blocked"

  section all "A site loses IPv6 altogether"
  flow_start 2 red 3; flow_start 2 blue 3
  sleep 3
  block 2 2001:db8:231::11 2001:db8:231::13; block 3 2001:db8:231::12; block 1 2001:db8:231::12
  blocked "all IPv6 of site 2 blocked"

  section oneway "The preferred path works in one direction only"
  flow_start 2 red 3; flow_start 2 blue 3
  sleep 3
  block 2 2001:db8:231::13
  blocked "IPv6 from site 3 to site 2 blocked" oneway
  finish
fi

# ---- ANCHOR: the anchor's key ---------------------------------------------------------------
if [ "$ANCHOR" != 0 ]; then
  section anchor "The anchor rotates its WireGuard key (the spokes' lines are changed ${ANCHOR/#1/after} the switch)"
  delay=60
  old=$(run 1 /lab/router mesh key show -dir /run/site/keys wg)
  new=$(run 1 /lab/router mesh key show -dir /run/site/keys wg2)
  check "the anchor has a second key" test -n "$new" -a "$new" != "$old"
  [ "$DIRECT" = 1 ] && wait_for 90 "direct sessions between every pair" alldirect
  spokes=$(seq 2 $N)
  announced() { local i; for i in $spokes; do has "wg-ctl site $(sid 1) .*next key" paths "$i" || return 1; done; }
  epoch2() { local i; for i in $spokes; do has "wg-ctl site $(sid 1) via .* up, epoch 2" paths "$i" || return 1; done; }
  sessions() { local i; for i in $spokes; do est "$i" 1 || { echo "site $i has no session with the anchor"; return 1; }; done; }
  lines() { # the operator visits one spoke after the other
    local i
    for i in $spokes; do
      check "site $i: the anchor line gets the new key" conf "$i" 'wireguard mesh' "anchor 172.29.231.11 port 51820 key $new"
      sleep 3
    done
  }
  wait_for 30 "every spoke has its session with the anchor" sessions
  flow_start 2 red 3; flow_start 3 blue 2
  cert=('next-certificate site2'); [ "$SHARED" = 1 ] && cert=() # issued by itself
  check "the anchor announces its next key" conf 1 'wireguard mesh' 'next-identity key wg2' "${cert[@]}" "rotation-delay $delay" || finish
  wait_for 30 "every spoke knows the next key" announced
  [ "$ANCHOR" = before ] && lines
  wait_for $((delay + 20)) "the anchor switches" logged 1 'switching to the next key'
  t0=$SECONDS
  wait_for 90 "every spoke has the anchor at epoch 2, tunnel up" epoch2
  wait_for 60 "every spoke has its session with the anchor again" sessions
  wait_for 60 "every VPN route is there" ready
  measure "from the switch until all is well" $((SECONDS-t0)) s
  flow_check "anchor rotation, sites 2 to 3 in red" 2 red 3 10
  flow_check "anchor rotation, sites 3 to 2 in blue" 3 blue 2 10
  oldline() { has 'Note: the "anchor" line has the old key' cli "$1" 'show wireguard mesh'; }
  if [ "$ANCHOR" != before ]; then
    for i in $spokes; do check "site $i says that its line has the old key" oldline "$i"; done
    flow_start 2 red 3
    lines
    sleep 5
    flow_check "changing the lines" 2 red 3 1
  fi
  for i in $spokes; do check "site $i has nothing to say about its line" not oldline "$i"; done
  section settle "The configuration catches up, and a restart uses the new key"
  flow_start 2 red 3
  cert=('certificate site2' 'no next-certificate'); [ "$SHARED" = 1 ] && cert=()
  check "the anchor's identity is the new key now" conf 1 'wireguard mesh' 'local-identity key wg2' "${cert[@]}" 'no next-identity key' 'no rotation-delay'
  sleep 15
  check "nothing changed for the spokes" epoch2
  flow_check "configuration catches up" 2 red 3 1
  docker restart -t 4 "$tag-3" >/dev/null
  addrs 3 red blue
  wait_for 90 "a spoke that restarts finds the anchor by its new key" ready
  wait_for 20 "and has traffic" png 3 red 2
  docker restart -t 4 "$tag-1" >/dev/null
  wait_for 90 "the anchor restarts with its new key" sessions
  wait_for 60 "and the routes return" ready
  check "still epoch 2" epoch2
  finish
fi

# ---- RESTART: the anchor goes and comes ------------------------------------------------------
if [ "$RESTART" = 1 ]; then
  [ "$DIRECT" = 1 ] && wait_for 90 "direct sessions between every pair" alldirect
  limit=30; [ "$DIRECT" = 1 ] && limit=1 # routes of direct sessions do not need the anchor
  # the anchor's own view: its new process has sessions only when they are new
  whole() { local i; for i in $(seq 2 $N); do est 1 "$i" || return 1; done; ready; }
  again() { # name command...: ends when the anchor runs again
    local name=$1 t0 d; shift
    d=$(downs 2 3)
    flow_start 2 red 3; flow_start 3 blue 2
    sleep 2
    t0=$SECONDS
    "$@" >/dev/null
    wait_for 90 "$name: every session and route is back" whole
    measure "$name: whole again after" $((SECONDS-t0)) s
    sleep 10
    check "$name: and stays" whole
    flow_check "$name, red" 2 red 3 $limit
    flow_check "$name, blue" 3 blue 2 $limit
    [ "$DIRECT" = 1 ] && same "$name: direct sessions that ended" "$d" "$(downs 2 3)"
  }
  crash() { docker kill -s KILL "$tag-1"; sleep 5; docker start "$tag-1"; }
  amnesia() { run 1 touch /run/forget; docker restart -t 4 "$tag-1"; }
  section restart "The anchor restarts"
  again "restart" docker restart -t 4 "$tag-1"
  section crash "The anchor is killed and starts after 5 seconds"
  again "crash" crash
  section clear "The operator clears the enrollment of a live site"
  accepted() { cli 1 'show wireguard mesh' | sed -n 's/.*Requests:.* accepted \([0-9]*\).*/\1/p' | grep . || echo 0; }
  n=$(accepted)
  forget() { cli 1 "clear wireguard mesh enrollment $(sid 2)"; sleep 3; } # the old session may take a moment to end
  again "clear" forget
  check "site 2 has enrolled again" test "$(accepted)" -gt "$n"
  check "it was cleared" logged 1 'enrollment cleared' "site=$(sid 2)"
  section amnesia "The anchor restarts without its list of sites"
  again "lost list" amnesia
  check "the sites have enrolled again" has "Requests: .*accepted [1-9]" cli 1 'show wireguard mesh'
  finish
fi

# ---- NAT: a site without an address of its own ---------------------------------------------------
if [ "$NAT" = 1 ]; then
  section nat "Site 3 is behind NAT"
  at() { has "wg-$2 site $(sid 3) via 172\.29\.231\.$3:[0-9]+ up" paths "$1"; } # site vrf public-address
  everywhere() { at 1 ctl "$1" && at 2 ctl "$1" && at 2 red "$1" && at 2 blue "$1"; }
  wait_for 30 "the others have it at the NAT router's address" everywhere 30
  check "its inside address is not used" hasnt '172\.29\.232\.' paths 2
  section renumber "The NAT router gets another public address"
  d="$(downs 1 3) $(downs 3 1)"
  flow_start 2 red 3; flow_start 3 blue 2
  sleep 3
  docker exec "$tag-nat" ip addr add 172.29.231.31/24 dev eth0
  docker exec "$tag-nat" ip addr del 172.29.231.30/24 dev eth0
  wait_for 30 "the others follow it to the new address" everywhere 31
  sleep 12 # longer than the BGP hold time (9 s)
  flow_check "new public address, towards site 3" 2 red 3 10
  flow_check "new public address, from site 3" 3 blue 2 10
  same "BGP sessions of site 3 that ended" "$d" "$(downs 1 3) $(downs 3 1)"
  check "site 3 is still enrolled" enrolled 3
  check "every route is there" ready
  section natrestart "Both ends restart"
  docker restart -t 4 "$tag-1" >/dev/null
  back() { est 1 3 && ready; }
  wait_for 90 "the anchor restarts, and site 3 finds it again" back
  docker restart -t 4 "$tag-2" >/dev/null
  addrs 2 red blue
  wait_for 90 "site 2 restarts, and site 3 calls it" ready
  wait_for 20 "with traffic" png 2 red 3
  finish
fi

# ---- HOSTILE: what anybody on the Internet can send ------------------------------------------------
if [ "$HOSTILE$CERTS" != 00 ]; then
  docker run -d --name "$tag-evil" --network "$net" --ip 172.29.231.66 --cap-add NET_ADMIN -v "$vol:/lab:ro" --entrypoint sh bgplab-gorouter -ec '
    for i in $(seq 67 85); do ip addr add "172.29.231.$i/32" dev eth0; done; exec sleep 36000' >/dev/null || infra "the hostile host does not start"
  nodes+=("$tag-evil")
  a=172.29.231.11:51819
  requests() { cli 1 'show wireguard mesh' | sed -n "s/.*Requests:.* $1 \([0-9]*\).*/\1/p" | grep . || echo 0; }
  # everything about the peers and sites that an attacker might change
  state() {
    paths 1 | grep ' site ' | sort
    cli 1 'show wireguard mesh' | sed -n 's/^ *\(Site .*, key [^,]*\), enrolled.*, \(.*session.*\)/\1 \2/p' | sort
    run 1 ip route show dev wg-ctl
  }
  refused() { # name counter command...: no answer, counted, and nothing changed
    local name=$1 kind=$2 before n o; shift 2
    before=$(state); n=$(requests "$kind")
    o=$(tool evil "$@" 2>&1)
    silent() { printf '%s\n' "$o"; grep -Eq '^sent [1-9][0-9]*, answers 0$' <<<"$o"; }
    check "$name: no answer" silent
    counted() { local now; now=$(requests "$kind"); echo "$kind: $n before, $now now"; [ "$now" -gt "$n" ]; }
    check "$name: counted as $kind" counted
    same "$name: peers, sites and routes" "$before" "$(state)"
    sleep 8 # the rate limit of the address
  }
  record() { docker exec "$tag-cap" cat /cap/u.pcap | docker exec -i "$tag-evil" sh -c 'cat > /tmp/u.pcap'; }
fi
if [ "$HOSTILE" = 1 ]; then
  section hostile "Garbage, bad certificates and recorded requests"
  flow_start 2 red 3
  refused "random datagrams" malformed random 200 $a
  check "those with a good code were not decrypted" test "$(requests undecryptable)" -gt 0
  refused "a certificate of an unknown root" certificate enroll stranger 3 $a
  check "site 67's certificate is revoked" conf 1 'wireguard mesh' 'trust revoke serial 67'
  refused "a revoked certificate" certificate enroll revoked 3 $a
  refused "an expired certificate" certificate enroll expired 3 $a
  record
  refused "recorded requests of site 2" replayed replay /tmp/u.pcap 172.29.231.12 $a
  flow_check "during all this" 2 red 3 1
  docker stop -t 4 "$tag-3" >/dev/null
  wait_for 30 "site 3 is away" noroute 2 red 3
  refused "recorded requests of site 3 while it is away" replayed replay /tmp/u.pcap 172.29.231.13 $a
  docker restart -t 4 "$tag-1" >/dev/null
  wait_for 60 "the anchor has restarted" est 1 2
  sleep 5
  refused "and after a restart of the anchor" replayed replay /tmp/u.pcap 172.29.231.13 $a
  docker start "$tag-3" >/dev/null
  addrs 3 red blue
  wait_for 60 "site 3 itself is let in" ready

  section flood "A flood of requests that only the anchor can tell from good ones"
  flow_start 2 red 3
  d="$(downs 1 2) $(downs 1 3)"
  tool evil flood 60 1000 $a $(seq 67 85 | sed 's/^/172.29.231./') > "$_lab_cap.flood" 2>&1 &
  flood=$!
  sleep 15
  same "BGP sessions that ended in the flood" "$d" "$(downs 1 2) $(downs 1 3)"
  flow_check "in the flood" 2 red 3 1
  docker restart -t 4 "$tag-3" >/dev/null
  addrs 3 red blue
  whole() { est 1 3 && ready; }
  wait_for 30 "a site restarts and is back in the flood" whole
  check "the flood was still running" kill -0 $flood
  wait $flood
  check "the flood got no answer" has '^sent [1-9][0-9]*, answers 0$' cat "$_lab_cap.flood"
  rm -f "$_lab_cap.flood"
  check "it was limited" test "$(requests rate-limited)" -gt 10000

  section good "The same host with a good certificate" # or all the silence above proves nothing
  check "is answered" has '^sent 1, answers 1$' tool evil enroll valid 1 $a
  check "and listed" has "Site $(sid 69) " cli 1 'show wireguard mesh'
  check "is removed again" cli 1 "clear wireguard mesh enrollment $(sid 69)"
  wait_for 10 "and gone" hasnt "Site $(sid 69) " cli 1 'show wireguard mesh'
  finish
fi

# ---- CERTS: the life of certificates -------------------------------------------------------------------
if [ "$CERTS" = 1 ]; then
  offline() { docker run --rm -i --network none -v "$vol:/lab" --entrypoint /lab/router bgplab-gorouter mesh "$@"; } # the machine with the root key
  issued() { has 'Certificate [0-9]+ ends .* by issuer 50' cli "$1" 'show wireguard mesh'; }
  renewals() { docker logs "$tag-1" 2>&1 | grep 'certificate renewed' | grep -cE -- "site=$(sid "$1") "; }
  list() { has "Revocation list $2 of root" cli "$1" 'show wireguard mesh'; }
  lists() { local n=$1 i; shift; for i in "$@"; do list "$i" "$n" || return 1; done; }
  known() { cli "$1" 'show wireguard mesh sites' | grep "^  $(sid "$2") "; }
  out() { local i; for i in "$@"; do known "$i" 3 && return 1; done; noroute 2 red 3; }
  section renew "The anchor's issuer renews certificates, and nobody notices"
  # The first certificates last 5 minutes, and an issuer prolongs only when it can give more than what
  # is left: with 2 minutes, from the third minute on. However fast the mesh formed.
  for i in 1 2 3; do wait_for 240 "site $i has a certificate of the issuer" issued $i; done
  check "the test command knows that site 2 renews its own" has 'ok +renewal: (renews itself from|is due now)' cli 2 "test wireguard mesh"
  check "and what the anchor's issuer does" has 'ok +issuer: renews certificates until' cli 1 "test wireguard mesh"
  flow_start 2 red 3; flow_start 2 blue 3
  d="$(downs 1 2) $(downs 1 3)"; r2=$(renewals 2) r3=$(renewals 3)
  sleep 200 # each certificate lasts 120 seconds
  for i in 2 3; do check "site $i has renewed its certificate at least twice" test "$(renewals $i)" -ge $(((i == 2 ? r2 : r3) + 2)); done
  same "BGP sessions that ended meanwhile" "$d" "$(downs 1 2) $(downs 1 3)"
  flow_check "over the renewals, red" 2 red 3 1
  flow_check "over the renewals, blue" 2 blue 3 1

  section thief "Others ask for certificates"
  flow_start 2 red 3
  refused "a certificate of an unknown root" not-renewed certify stranger 3 $a
  check "site 67's certificate is revoked" conf 1 'wireguard mesh' 'trust revoke serial 67'
  refused "a revoked certificate" not-renewed certify revoked 3 $a
  refused "an expired certificate" not-renewed certify expired 3 $a
  refused "a good one without the root's approval" not-renewed certify valid 3 $a
  record
  refused "recorded requests of site 2" not-renewed replay /tmp/u.pcap 172.29.231.12 $a
  flow_check "during all this" 2 red 3 1

  section ended "A site was away until its certificate had ended"
  docker stop -t 4 "$tag-3" >/dev/null
  sleep 125
  check "the anchor has forgotten it" not known 1 3
  docker start "$tag-3" >/dev/null
  addrs 3 red blue
  wait_for 60 "it renews its certificate and is back" ready
  wait_for 10 "with traffic" png 2 red 3

  section join "A new site joins with a token"
  ikey=$(run 1 /lab/router mesh key show -dir /run/site/keys issuer); akey=$(run 1 /lab/router mesh key show -dir /run/site/keys wg)
  token=$(offline token create -dir /lab/offline -root ROOT -issuer "$ikey" -site "$(sid 5)" -asn 4200000105 -rt 65000:100 -serial 5 -anchor "172.29.231.11,$akey")
  check "the token is made" test "${token%%.*}" = bgpmesh1
  router 5; extra=5
  join() { docker exec -i "$tag-$1" /lab/router mesh join -dir "$2" -source-interface eth0 "${@:3}" <<<"$token" 2>&1; }
  quiet_wait 20 cli 5 'show version'
  check "one command on the new site" has 'changed and saved' join 5 /run/site/keys -apply
  wait_for 30 "it is enrolled and has its session" enrolled 5
  check "it gets its VRF" conf 5 'vrf definition red' 'rd 10.255.9.5:1' 'route-target both 65000:100' wireguard-overlay 'listen-port 51901' 'tunnel-address 100.64.1.5/24' exit exit \
    'router bgp 4200000105' 'address-family ipv4 vrf red' 'network 10.44.5.1/32'
  addrs 5 red
  wait_for 60 "site 2 has its route" route 2 red 5
  wait_for 20 "traffic to it" png 2 red 5
  before=$(state)
  check "the token is good only once" has 'no answer' join evil /tmp/keys
  docker restart -t 4 "$tag-1" >/dev/null
  wait_for 60 "the anchor has restarted" est 1 5
  check "also after a restart of the anchor" has 'no answer' join evil /tmp/keys
  check "the test command at the anchor says why" has 'join token: .*the token has been used already' cli 1 "test wireguard mesh site $(sid 5)"
  same "peers, sites and routes" "$before" "$(state)"
  # shown nowhere, and not kept
  leaked() { local i; for i in 1 5; do docker logs "$tag-$i" 2>&1; cli $i 'show running-config' 'show wireguard mesh'; run $i sh -c 'cat /run/site/*.json /run/site/keys/*'; done | grep -F -- "${token#bgpmesh1.}"; }
  check "nobody has written it down" not leaked

  section list "A revocation list is given to one router"
  wait_for 30 "all sites are there" ready
  revoke() { offline crl issue -dir /lab/offline -root ROOT "$@"; }
  import() { docker exec -i "$tag-$1" /lab/router mesh crl import -dir /run/site/keys <<<"$2" 2>&1; }
  one=$(revoke -revoke 77) two=$(revoke -revoke 3)
  check "list 1, at site 2" has 'list 1 with 1 serial' import 2 "$one"
  wait_for 15 "every router has it" lists 1 1 2 3 5
  docker cp "$tag-2:/run/site/keys" "$LAB_OUT/keys2" >/dev/null 2>&1; old=$(ls "$LAB_OUT"/keys2/mesh-crl-* | head -n 1)
  check "nobody is gone" ready
  check "list 2 revokes site 3; at site 5" has 'list 2 with 2 serials' import 5 "$two"
  t0=$SECONDS
  wait_for 15 "site 3 is out everywhere" out 1 2 5
  measure "a revoked site is out after" $((SECONDS - t0)) s
  wait_for 15 "the others have list 2" lists 2 1 2 5
  check "no traffic" not png 2 red 3 2
  check "the older list is refused" has 'not newer' import 2 "$one"
  docker stop -t 4 "$tag-1" >/dev/null
  docker cp "$old" "$tag-1:/run/site/keys/$(basename "$old")" >/dev/null # somebody has put the old one back
  docker start "$tag-1" >/dev/null
  wait_for 60 "the anchor has list 2 again after a restart" lists 2 1
  sleep 15
  check "and site 3 is still out" out 1 2 5
  check "the test command compares the lists" has 'ok +revocation list: list 2 is in force here and at 2 other sites' cli 2 "test wireguard mesh"
  check "site 2 still reaches site 5" png 2 red 5
  three=$(revoke -remove 3)
  check "list 3 takes it back; at the anchor" has 'list 3 with 1 serial' import 1 "$three"
  wait_for 15 "the others have list 3" lists 3 1 2 5
  # it has no session over which the list could come (docs/wg-mesh.md)
  check "site 3 needs it from its operator" has 'list 3 with 1 serial' import 3 "$three"
  wait_for 90 "site 3 is back" ready
  wait_for 20 "with traffic" png 2 red 3
  rm -rf "$LAB_OUT/keys2"
  finish
fi

# ---- DIRECT: sessions between the spokes -------------------------------------------------
if [ "$DIRECT" = 1 ]; then
  # Three spokes (2, 3, 4) offer direct peering. They learn each other from the anchor, open
  # eBGP sessions between the site IDs, and keep them when the anchor is gone.
  section direct "Direct sessions"
  wait_for 90 "direct sessions between every pair" alldirect
  wait_for 30 "routes to the third spoke" route 2 red 4
  if [ "$ONLY" = 1 ]; then
    section only "The anchor is for discovery only"
    warns() { has 'no VPN routes are exchanged' cli 4 'show wireguard mesh'; }
    check "the sites know that" has 'discovery only' cli 2 'show wireguard mesh'
    check "a spoke has the others' VPN routes in BGP" has '10\.44\.3\.' cli 2 'show bgp vpnv4 unicast all'
    check "the anchor has no customer route" hasnt '10\.44\.' cli 1 'show bgp vpnv4 unicast all'
    check "site 4 has nothing to complain about" not warns
    check "site 4 loses direct-peering" conf 4 'wireguard mesh' 'no direct-peering'
    wait_for 20 "it says that it gets no routes" warns
    wait_for 30 "and has none" noroute 4 red 2
    check "it is in the log" logged 4 'no VPN routes are exchanged'
    check "the others keep theirs" route 2 red 3
    check "site 4 gets direct-peering again" conf 4 'wireguard mesh' 'direct-peering'
    wait_for 90 "the direct sessions return" alldirect
    wait_for 10 "the complaint is gone" not warns
  fi
  if [ "$ROTATE" = 1 ]; then
    # Site 3 announces a new key; every site learns it from the anchor, then the anchor is
    # stopped. Site 3 switches while pings run through its VRF, and the others follow it from
    # their caches, because the new key completes a handshake. The first one comes in a VRF's
    # tunnel here: wg-ctl, where only BGP speaks, hears nothing until the others have followed.
    # Its session and the site must stay although the new key has not been seen there.
    # In blue nothing but the pings of site 2 passes, and site 3 leaves them unanswered: no BFD,
    # no reply. What site 2 sends there arrives again only when site 3 calls by itself; the
    # kernel would do so at its next keepalive, 10 to 25 seconds later.
    section rotate "Site 3 rotates its key while the anchor is stopped"
    for i in 2 3 4; do check "site $i has no BFD in blue, and the default keepalive" conf $i 'vrf definition blue' wireguard-overlay 'no bfd' 'keepalive 25'; done
    wait_for 30 "blue is up without it" png 2 blue 3
    run 3 nft 'add table inet wg_mute; add chain inet wg_mute pre { type filter hook prerouting priority -400; policy accept; }; add rule inet wg_mute pre iifname "wg-blue" ip saddr 10.44.2.1 icmp type echo-request drop'
    cert=('next-certificate site2'); [ "$SHARED" = 1 ] && cert=() # issued by itself
    check "site 3 announces its next key" conf 3 'wireguard mesh' 'next-identity key wg2' "${cert[@]}" 'rotation-delay 70' || finish
    sleep 69.5 & due=$!
    announced() { has "wg-ctl site $(sid 3) .*next key" paths "$1"; }
    wait_for 60 "site 2 knows the next key" announced 2
    wait_for 60 "site 4 knows the next key" announced 4
    wait_for 60 "the direct sessions are up" alldirect
    docker stop -t 4 "$tag-1" >/dev/null
    for i in 2 4; do flow_start $i red 3; done
    docker exec -d "$tag-3" sh -c 'exec tcpdump -l -n -tt -i wg-blue host 10.44.2.1 > /tmp/oneway 2>/dev/null'
    for i in 2 4; do docker exec -d "$tag-$i" sh -c 'exec tcpdump -l -n -tttt -i wg-ctl tcp port 179 > /tmp/ctl 2>/dev/null'; done
    sleep 1; flow_start 2 blue 3
    follows() { docker logs "$tag-$1" 2>&1 | grep 'switched to its next key' | grep -F "site=$(sid 3) " | head -n 1 | grep -E "device=wg-${2:-.}"; }
    down2=$(downs 2 3) down4=$(downs 4 3)
    wait "$due"
    pids=(); for i in 2 3 4; do
      run $i nft 'add table inet wg_test; add chain inet wg_test input { type filter hook input priority -40; policy accept; }; add rule inet wg_test input udp dport 51820 drop' & pids+=($!)
    done; wait "${pids[@]}"
    n=0; until follows 2 >/dev/null && follows 4 >/dev/null || [ $((n+=1)) -gt 40 ]; do sleep 0.1; done
    pids=(); for i in 2 3 4; do run $i nft delete table inet wg_test & pids+=($!); done; wait "${pids[@]}"
    wait_for 30 "site 3 switches" logged 3 'switching to the next key'
    for i in 2 4; do wait_for 60 "site $i follows, first in a VRF" follows $i '(red|blue)'; done
    for i in 2 4; do wait_for 30 "site $i follows in wg-ctl after that" logged $i 'switched to its next key' "site=$(sid 3) device=wg-ctl"; done
    sleep 15
    end=$(run 3 date +%s); run 2 sh -c 'kill -INT $(cat /tmp/flow-blue-3.pid)'; run 3 pkill -INT tcpdump
    run 3 nft delete table inet wg_mute
    read -r n back gap <<<"$(run 3 cat /tmp/oneway | awk -v end="$end" '
      $3 == "10.44.2.1" { if (n++ && $1 - last > gap) gap = $1 - last; last = $1; next } $2 ~ /^IP/ { back++ }
      END { if (end - last > gap) gap = end - last; printf "%d %d %.1f\n", n, back, gap }')"
    measure "one way to site 3: arrived" "$n" pings
    measure "one way to site 3: longest silence" "$gap" s
    same "packets of site 3 in that tunnel" 0 "$back"
    check "what only site 2 sends arrives again within 6 s" awk -v g="$gap" -v n="$n" 'BEGIN { print n " pings, longest silence " g " s"; exit !(n > 100 && g <= 6) }'
    for i in 2 4; do flow_check "key change of site 3, seen from site $i" $i red 3 8; done
    check "the direct sessions are still up" alldirect
    check "site 2 has not ended its session" test "$(downs 2 3)" = "$down2"
    check "site 4 has not ended its session" test "$(downs 4 3)" = "$down4"
    for i in 2 4; do
      check "site $i: the mesh has removed no session" not logged $i 'automatic session removed'
      check "site $i still has site 3" has "^  $(sid 3) " cli $i 'show wireguard mesh sites'
      run $i pkill -INT tcpdump; docker cp "$tag-$i:/tmp/ctl" "$LAB_OUT/wg-ctl-$i.txt" >/dev/null 2>&1 # BGP in wg-ctl
    done
    for i in 2 4; do check "site $i has not gone back to the old key" not logged $i 'went back to the key before'; done
    check "traffic with the new key, red" png 2 red 3
    check "traffic with the new key, blue" png 3 blue 4
    docker start "$tag-1" >/dev/null
    wait_for 90 "the anchor returns and passes on epoch 2" has "wg-ctl site $(sid 3) .*epoch 2" paths 2
    wait_for 10 "traffic after that" png 2 red 3
    finish
  fi
  wait_for 10 "traffic from 2 to 4" png 2 red 4
  wait_for 10 "traffic from 3 to 4" png 3 red 4
  section noanchor "The anchor is stopped"
  docker stop -t 4 "$tag-1" >/dev/null
  if [ "$DROP" = 1 ]; then
    # Only the cache vouches for the other sites now, yet the healthy sessions stay up: the
    # direct eBGP sessions carry the survivability. Site 3 then goes away; its session is not
    # established and stale beyond the grace period, so it is removed. The one to site 4 stays.
    sleep 15
    check "an established session survives drop-after" est 2 4
    docker stop -t 4 "$tag-3" >/dev/null
    wait_for 60 "a dead one is removed" logged 2 "automatic session removed\" peer=$(sid 3)"
    check "the other one stays" est 2 4
    finish
  fi
  # 30 s, longer than the BGP hold time (9 s). The sites live from the cache now, which is no
  # reason to send the routes again: about 9 keepalives, not the table in every second.
  sent() { cli 2 'show bgp neighbors' | awk -v n="$(sid 4)," '/^BGP neighbor is/ { on = $4 == n } on && /Total messages:/ { print $5; exit }'; }
  sleep 5; m1=$(sent); sleep 25; m2=$(sent)
  measure "messages from site 2 to 4 in 25 s without an anchor" "$((${m2:-0} - ${m1:-0}))" messages
  few() { echo "sent before: '$m1', after: '$m2'"; [ -n "$m1" ] && [ -n "$m2" ] && [ $((m2 - m1)) -ge 1 ] && [ $((m2 - m1)) -le 25 ]; }
  check "the direct session is quiet" few
  check "the direct sessions stay up" alldirect
  check "traffic from 2 to 4" png 2 red 4
  check "traffic from 4 to 3" png 4 blue 3
  metrics() { run 2 wget -qO- http://127.0.0.1:9179/metrics; }
  check "metrics: two direct sessions" has 'bgprouter_wg_direct_sessions\{state="established"\} 2' metrics
  check "metrics: stale sites" has 'bgprouter_wg_stale_sites [1-9]' metrics
  check "metrics: certificate expiry" has "bgprouter_wg_cert_expiry_seconds\{site=\"$(sid 3)\",self=\"false\"\}" metrics
  check "metrics: handshake age" has "bgprouter_wg_handshake_age_seconds\{device=\"wg-red\",site=\"$(sid 3)\"\}" metrics
  check "show lists site 3 as stale" has "^  $(sid 3) .*stale" cli 2 'show wireguard mesh sites'
  check "show lists its direct session" has 'direct session' cli 2 'show wireguard mesh sites'
  section restart "A spoke restarts without an anchor"
  docker restart -t 4 "$tag-3" >/dev/null
  addrs 3 red blue
  both3() { est 3 2 && est 3 4; }
  wait_for 90 "its direct sessions come back from the cache" both3
  wait_for 30 "the route to site 4" route 3 red 4
  wait_for 30 "the route to site 2" route 3 red 2
  wait_for 10 "traffic to site 2" png 3 red 2
  wait_for 10 "traffic to site 4" png 3 red 4
  section revoke "Site 3 revokes site 4"
  serial=$(cli 3 'show wireguard mesh sites' | grep -A1 "^  $(sid 4) " | sed -n 's/.*Certificate serial \([0-9]*\) .*/\1/p')
  [ "$SHARED" = 1 ] || same "the serial of site 4" 4 "$serial"
  check "site 3 revokes serial $serial" conf 3 'wireguard mesh' "trust revoke serial $serial"
  wait_for 30 "the session ends" not est 3 4
  check "the revoked site does not answer" not png 3 red 4 2
  wait_for 60 "the session with site 2 is up" est 3 2
  wait_for 30 "with its route" route 3 red 2
  check "and traffic" png 3 red 2
  finish
fi

# ---- the base mesh: failures and changes -----------------------------------------------------
if section bfd "One VRF's tunnel is interrupted"; then
  # Interrupt only the red tunnel. BGP and blue remain up.
  run 2 nft add table inet wg_test
  run 2 nft 'add chain inet wg_test input { type filter hook input priority -40; policy accept; }'
  run 2 nft add rule inet wg_test input udp dport 51901 drop
  wait_for 12 "BFD withdraws the route in red" noroute 2 red 3
  check "blue keeps working" png 2 blue 3
  check "the test command names the tunnel" fault 2 "tunnel wg-red" "BFD is down inside the tunnel" 3
  run 2 nft delete table inet wg_test
  wait_for 30 "red returns" ready
  wait_for 10 "with traffic" png 2 red 3
fi
if section endpoint "The address of a site changes"; then
  # Introduce a lower numbered address, then return to the original WAN address.
  endpoint() { has "wg-ctl site $(sid 3) via $1:51820" paths 2; }
  run 3 ip addr add 172.29.231.9/32 dev eth0
  wait_for 20 "site 2 uses the new address" endpoint 172.29.231.9
  run 3 ip addr del 172.29.231.9/32 dev eth0
  wait_for 20 "and the old one again" endpoint 172.29.231.13
  wait_for 30 "all routes are there" ready
  wait_for 10 "with traffic" png 2 red 3
fi
if section change "Overlay VRFs and MSS change on the running router"; then
  fence() { has "$1" run 2 nft list table inet bgprouter_wg; }
  nofence() { hasnt "$1" run 2 nft list table inet bgprouter_wg; }
  flow_start 2 blue 3
  for i in 2 3; do
    check "site $i gets VRF green" conf $i 'vrf definition green' "rd 10.255.9.$i:3" 'route-target both 65000:300' \
      'wireguard-overlay' 'listen-port 51903' "tunnel-address 100.64.3.$i/24" exit exit \
      "router bgp $((4200000100 + i))" 'address-family ipv4 vrf green' "network 10.44.$i.1/32"
    addrs $i green
  done
  wait_for 60 "routes in green" route 2 green 3
  wait_for 20 "traffic in green" png 2 green 3
  wait_for 10 "the MSS clamp covers wg-green" fence '"wg-green" tcp flags'
  check "red gets tcp adjust-mss 1200" conf 2 'vrf definition red' wireguard-overlay 'tcp adjust-mss 1200'
  wait_for 10 "the clamp of wg-red is 1200" fence '"wg-red" .*maxseg size set 1200'
  check "the clamp of wg-blue is still automatic" fence '"wg-blue" .*maxseg size set rt mtu'
  check "red gets no tcp adjust-mss" conf 2 'vrf definition red' wireguard-overlay 'no tcp adjust-mss'
  wait_for 10 "wg-red has no clamp" nofence '"wg-red"'
  check "red gets tcp adjust-mss auto" conf 2 'vrf definition red' wireguard-overlay 'tcp adjust-mss auto'
  wait_for 10 "the clamp of wg-red is automatic" fence '"wg-red" .*maxseg size set rt mtu'
  check "the control tunnel is still fenced" fence 'iifname "wg-ctl" drop'
  flow_check "these changes, in blue" 2 blue 3 2
fi
if section device "The device of one VRF fails"; then
  # Somebody else's interface takes the name: the router may neither use nor remove it.
  wait_for 30 "all routes are there" ready
  flow_start 2 blue 3
  # The router makes a deleted device again before anybody else can take the name. So the two
  # change names, which is faster, and the router's is deleted after that.
  check "a foreign interface takes the place of wg-red" run 2 sh -c '
    ip link add foreign type dummy
    for n in $(seq 20); do
      printf "link set wg-red down\nlink set wg-red name wg-old\nlink set foreign name wg-red\n" | ip -batch - && break
      sleep 1
    done
    ip link del wg-old
    ip -d link show wg-red | tee /dev/stderr | grep -q dummy'
  sleep 5
  check "blue keeps its route" route 2 blue 3
  check "the mesh is not idle" hasnt 'Idle:' paths 2
  sleep 10
  check "blue still has traffic" png 2 blue 3
  check "the foreign interface was left alone" has dummy run 2 ip -d link show wg-red
  check "show names the interface" has 'wg-red.*(not managed|exists)' paths 2
  run 2 ip link del wg-red
  wait_for 60 "red returns when the name is free" ready
  wait_for 20 "with traffic" png 2 red 3
  flow_check "wg-red fails and returns, in blue" 2 blue 3 2
fi
if section stop "A site is shut down"; then
  docker stop -t 4 "$tag-3" >/dev/null
  wait_for 20 "its routes are withdrawn" noroute 2 red 3
  check "the test command: no anchor knows it any more" fault 2 advertisement 'no anchor knows the site' 3
  docker stop -t 4 "$tag-1" >/dev/null
  quiet_wait 20 not est 2 1
  check "and with the anchor gone, that is the first fault" fault 2 'anchor 172\.29\.231\.11:51819' '(does not answer|do not arrive)'
fi
finish
