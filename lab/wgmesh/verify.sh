#!/bin/bash
# The WireGuard mesh with real kernel tunnels: an anchor (1) and two or three spokes (2, 3, 4).
# Run from the repository root with Git Bash. Requires the standard lab image.
#
# One run is one scenario, picked by at most one of these (none: failure tests of the base mesh):
#   CACHE=1      all anchors lost, no direct peering; site 3's certificate lives for SHORT
#                seconds (default 420) from the moment the configurations are generated
#   DIRECT=1     a third spoke (site 4) and direct peering: sessions between spokes outlive the anchor
#                DROP=1 with it: "stale-sites drop-after 5": only sessions that are down end
#   ROTATE=1     (implies DIRECT=1) site 3 rotates its WireGuard key with the anchor stopped
#   ANCHOR=1     the anchor rotates its WireGuard key; the "anchor ... key" lines of the spokes are
#                changed after the switch. ANCHOR=before: before it. DIRECT=1 works with both.
#   DUAL=1       IPv4 and IPv6 underlay; the preferred IPv6 path is blocked by a packet filter
#   FRR=1        FRR is one more discovery neighbor of the anchor (verify-frr.sh), then the base tests
# and changed by any of these:
#   V6=1         IPv6 site IDs (fd00:255::N) and IPv6 unicast discovery
#   SHARED=1     shared-secret mode: no root, signing key or certificate is configured
#   UNDERLAY=1   every router's underlay (eth0) is in VRF internet, with "vrf internet" in the mesh
#                block (docs/wg-mesh.md#underlay-in-a-vrf)
#   DEBUG=1      routers run with -debug: the logs then say why discovery routes were rejected
#   KEEP=1       leaves the containers up; remove them with
#                "docker rm -f $(docker ps -aq -f name=bgp-wg-)"
suite=wgmesh
for x in V6 SHARED UNDERLAY CACHE DIRECT DROP ROTATE ANCHOR DUAL FRR; do
  case ${!x:-0} in 0) ;; 1) suite=$suite-$x ;; *) suite=$suite-$x-${!x} ;; esac
done
. "$(dirname "$0")/../lib.sh"
lab_begin "$suite" "$@"
[ -n "$_lab_list" ] && exit 0
root=$(pwd -W 2>/dev/null || pwd)
ROTATE=${ROTATE:-0} DIRECT=${DIRECT:-0} CACHE=${CACHE:-0} ANCHOR=${ANCHOR:-0} DUAL=${DUAL:-0}
V6=${V6:-0} SHARED=${SHARED:-0} UNDERLAY=${UNDERLAY:-0} FRR=${FRR:-0} DROP=${DROP:-0}
[ "$ROTATE" = 1 ] && DIRECT=1
n=0; [ "$CACHE" != 0 ] && n=$((n+1)); [ "$DIRECT" != 0 ] || [ "$ANCHOR" != 0 ] && n=$((n+1)); [ "$DUAL" != 0 ] && n=$((n+1))
[ $n -le 1 ] && ! { [ "$ROTATE" != 0 ] && [ "$ANCHOR" != 0 ]; } ||
  { echo "CACHE, DIRECT, ROTATE, ANCHOR and DUAL are different scenarios: run them one at a time" >&2; exit 2; }
N=3; [ "$DIRECT" = 1 ] && N=4
tag=bgp-wg-$$-$RANDOM
vol=$tag-files
net=$tag-net
nodes=()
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
docker network create --internal --subnet 172.29.231.0/24 "${v6net[@]}" "$net" >/dev/null || infra "no lab network"
short=0; [ "$CACHE" = 1 ] && short=${SHORT:-420}
two=0; [ "$ROTATE" = 1 ] || [ "$ANCHOR" != 0 ] && two=1
docker run --rm -v "$root:/src:ro" -v "$vol:/lab" -v bgprouter-gocache:/root/.cache/go-build -w /src \
  -e BGPROUTER_WG_LAB=1 -e BGPROUTER_WG_LAB_FRR="$FRR" -e BGPROUTER_WG_LAB_V6="$V6" -e BGPROUTER_WG_LAB_DIRECT="$DIRECT" \
  -e BGPROUTER_WG_LAB_ROTATE="$two" -e BGPROUTER_WG_LAB_DROP="$DROP" -e BGPROUTER_WG_LAB_SHARED="$SHARED" \
  -e BGPROUTER_WG_LAB_UNDERLAY="$UNDERLAY" -e BGPROUTER_WG_LAB_DUAL="$DUAL" -e BGPROUTER_WG_LAB_SHORT="$short" golang:1.24 sh -ec '
  CGO_ENABLED=0 go test -count=1 -run ^TestWGMeshLabConfigs$ .
  CGO_ENABLED=0 go build -o /lab/router .' || infra "the router or its configurations do not build"
for i in $(seq 1 $N); do
  name=$tag-$i
  ip6=(); [ "$DUAL" = 1 ] && ip6=(--ip6 "2001:db8:231::1$i")
  docker run -d --name "$name" --network "$net" --ip "172.29.231.1$i" "${ip6[@]}" --cap-add NET_ADMIN -e SITEV6="$V6" -e RDEBUG="${DEBUG:+-debug}" \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.tcp_l3mdev_accept=1 --sysctl net.ipv4.udp_l3mdev_accept=1 \
    -v "$vol:/lab:ro" --entrypoint sh bgplab-gorouter -ec '
      [ -d /run/site ] || cp -a "/lab/$1" /run/site
      if [ "$SITEV6" = 1 ]; then ip -6 addr add "fd00:255::$1/128" dev lo nodad; else ip addr add "10.255.9.$1/32" dev lo; fi
      exec /lab/router -config /run/site/router.json $RDEBUG' sh "$i" >/dev/null || infra "router $i does not start"
  nodes+=("$name")
done
# the stall watcher needs an image with bash: FRR's, when it is here
docker create --name "$tag-bash" --network none quay.io/frrouting/frr:10.2.1 >/dev/null 2>&1 && nodes+=("$tag-bash") && stall_start "$tag-bash"
sid() { if [ "$V6" = 1 ]; then echo "fd00:255::$1"; else echo "10.255.9.$1"; fi; }
frrconf=frr.conf fam=ipv4; [ "$V6" = 1 ] && frrconf=frr6.conf fam=ipv6
if [ "$FRR" = 1 ]; then
  docker run -d --name "$tag-frr" --network "$net" --ip 172.29.231.20 --privileged \
    -v "$root/lab/daemons:/etc/frr/daemons" -v "$root/lab/vtysh.conf:/etc/frr/vtysh.conf" \
    -v "$root/lab/wgmesh/$frrconf:/etc/frr/frr.conf" quay.io/frrouting/frr:10.2.1 >/dev/null || infra "FRR does not start"
  nodes+=("$tag-frr")
  # FRR will not carry IPv6 unicast over a session unless the interface has a global IPv6 address
  docker exec "$tag-frr" sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0
  docker exec "$tag-frr" ip -6 addr add fd00:231::20/64 dev eth0 nodad
fi

# ---- helpers ----------------------------------------------------------------------
run() { local i=$1; shift; docker exec "$tag-$i" "$@"; }
cli() { local i=$1 a=() x; shift; for x in "$@"; do a+=(-c "$x"); done; run "$i" /lab/router cli "${a[@]}"; }
frr() { docker exec "$tag-frr" vtysh "$@"; }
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
diag() {
  local d=$1 i
  for i in $(seq 1 $N); do
    diag_gorouter "$d" "$tag-$i" wg nft vrf bgp kernel
    dump "$d/mesh-$i.txt" docker exec "$tag-$i" /lab/router cli -c 'show wireguard mesh' -c 'show wireguard mesh paths' -c 'show wireguard mesh sites'
  done
  [ "$FRR" = 1 ] && diag_frr "$d" "$tag-frr"
}
finish() {
  if [ "$fail" -gt 0 ]; then
    local i
    for i in $(seq 1 $N); do
      echo "---- router $i ----"
      docker logs "$tag-$i" 2>&1 | grep -E 'level=(WARN|ERROR)|mesh' | grep -vE 'route rejected|expires soon|MPLS|sysctl' | sed 's/^time=[^ ]*T\([^ .]*\)[^ ]* /\1 /' | tail -n 15
      docker logs "$tag-$i" 2>&1 | grep 'discovery route rejected' | sed 's/^time=[^ ]* //' | sort | uniq -c | head -8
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
if [ "$FRR" = 1 ]; then
  # FRR is an ordinary neighbor of the anchor and receives the site routes with their Tunnel
  # Encapsulation attribute. It must take all three without resetting the session or
  # withdrawing a route (FRR 10.2.1 used to treat them as malformed).
  wait_for 30 "FRR has the three site routes" has '"pfxRcd":3' frr -c "show bgp $fam unicast summary json"
  check "FRR's session was never reset" has '"connectionsEstablished":1' frr -c "show bgp neighbors 172.29.231.11 json"
  best3() { local o; o=$(frr -c "show bgp $fam unicast"); echo "$o"; [ "$(grep -c '^ *\*>' <<<"$o")" = 3 ]; }
  check "FRR selects all three" best3
  check "FRR logs no malformed attribute" hasnt '[Tt]unnel [Ee]ncap|treating as withdrawal|errors in attr' docker logs "$tag-frr"
fi
if [ "$UNDERLAY" = 1 ]; then
  # site 3 is reachable from site 2 only through VRF internet: the tunnel between them works
  # only if WireGuard sends through the VRF
  noglobal() { ! run 2 ip route get 172.29.231.13 2>/dev/null | grep eth0; }
  check "site 3 cannot be reached in the global table" noglobal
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
  section anchor "The anchor rotates its WireGuard key (anchor lines changed ${ANCHOR/#1/after} the switch)"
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
  wait_for 30 "every spoke has its VPN session with the anchor" sessions
  flow_start 2 red 3; flow_start 3 blue 2
  cert=('next-certificate site2'); [ "$SHARED" = 1 ] && cert=() # issued by itself
  check "the anchor announces its next key" conf 1 'wireguard mesh' 'next-identity key wg2' "${cert[@]}" "rotation-delay $delay" || finish
  wait_for 30 "every spoke knows the next key" announced
  [ "$ANCHOR" = before ] && lines
  wait_for $((delay + 20)) "the anchor switches" logged 1 'switching to the next key'
  t0=$SECONDS
  if [ "$ANCHOR" != before ]; then
    sleep 20 # an operator who starts when the key has changed
    lines
  fi
  healed=1
  wait_for 90 "every spoke has the anchor at epoch 2, tunnel up" epoch2 || healed=0
  wait_for 60 "every spoke has its VPN session with the anchor again" sessions || healed=0
  wait_for 60 "every VPN route is there" ready || healed=0
  measure "from the switch until all is well" $((SECONDS-t0)) s
  # Without direct sessions the routes hang on the session with the anchor. A spoke whose line
  # is changed only after the switch has none until then: 20 s here, and the time for the lines.
  limit=10; [ "$ANCHOR" != before ] && [ "$DIRECT" != 1 ] && limit=45
  flow_check "anchor rotation, sites 2 to 3 in red" 2 red 3 $limit
  flow_check "anchor rotation, sites 3 to 2 in blue" 3 blue 2 $limit
  if [ $healed = 0 ]; then
    # what an operator would try next: does a new discovery session help?
    for i in $spokes; do cli "$i" 'clear ip bgp 172.29.231.11' >/dev/null 2>&1; done
    quiet_wait 90 epoch2 && quiet_wait 60 ready && echo "  ----  it healed only after clear ip bgp of the discovery sessions"
  fi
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

# ---- DIRECT: sessions between the spokes -------------------------------------------------
if [ "$DIRECT" = 1 ]; then
  # Three spokes (2, 3, 4) offer direct peering. They learn each other from the anchor, open
  # eBGP sessions between the site IDs, and keep them when the anchor is gone.
  section direct "Direct sessions"
  wait_for 90 "direct sessions between every pair" alldirect
  wait_for 30 "routes to the third spoke" route 2 red 4
  if [ "$ROTATE" = 1 ]; then
    # Site 3 announces a new key; every site learns it from the anchor, then the anchor is
    # stopped. Site 3 switches while pings run through its VRF, and the others follow it from
    # their caches, because the new key completes a handshake.
    section rotate "Site 3 rotates its key while the anchor is stopped"
    cert=('next-certificate site2'); [ "$SHARED" = 1 ] && cert=() # issued by itself
    check "site 3 announces its next key" conf 3 'wireguard mesh' 'next-identity key wg2' "${cert[@]}" 'rotation-delay 70' || finish
    announced() { has "wg-ctl site $(sid 3) .*next key" paths "$1"; }
    wait_for 60 "site 2 knows the next key" announced 2
    wait_for 60 "site 4 knows the next key" announced 4
    wait_for 60 "the direct sessions are up" alldirect
    docker stop -t 4 "$tag-1" >/dev/null
    for i in 2 4; do flow_start $i red 3; done
    wait_for 100 "site 3 switches" logged 3 'switching to the next key'
    for i in 2 4; do wait_for 60 "site $i follows" logged $i 'switched to its next key' "site=$(sid 3)"; done
    sleep 15
    for i in 2 4; do flow_check "key change of site 3, seen from site $i" $i red 3 8; done
    check "the direct sessions are still up" alldirect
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
    wait_for 60 "a dead one is removed" logged 2 "direct peer removed\" peer=$(sid 3)"
    check "the other one stays" est 2 4
    finish
  fi
  sleep 25   # longer than the BGP hold time (9 s)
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
fi
finish
