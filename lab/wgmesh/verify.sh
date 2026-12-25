#!/bin/bash
# Run from the repository root with Git Bash. Requires the standard lab image.
# DEBUG=1 runs the routers with -debug (the failure dump then shows why discovery routes were rejected).
# V6=1 uses IPv6 site IDs (fd00:255::N) and IPv6 unicast discovery.
# CACHE=1 runs the site-cache scenario (all anchors lost) instead of the failure tests; site 3's
# certificate lives for SHORT seconds (default 420) from the moment the configurations are generated.
# DIRECT=1 adds a third spoke (site 4) and turns on direct peering, then runs the direct-session
# scenario instead of the failure tests.
# DROP=1 (with DIRECT=1) sets "direct-peering stale-sites drop-after 5": sessions to stale sites that are down end; established ones stay.
# SHARED=1 runs the base scenario in shared-secret mode: no root, signing key or certificate is
# configured, every site and the anchor hold one secret and issue their own certificates.
# ROTATE=1 (implies DIRECT=1) rotates site 3's WireGuard key with the anchor stopped, while pinging.
# FRR=1 sends every discovery session through an FRR route server (see verify-frr.sh).
# UNDERLAY=1 puts every router's underlay (eth0) in VRF internet with "vrf internet" in the mesh
# block: the tunnels must leave through the VRF (docs/wg-mesh.md#underlay-in-a-vrf).
set -euo pipefail
# grep -q that reads all its input. The real one stops at the first match, the program
# before it dies of the closed pipe, and with pipefail the match counts as "not found".
# (Not >/dev/null alone: GNU grep then stops early as well.)
grep() {
  case "$1" in
    -*q*) local f=${1//q/}; shift
      if [ "$f" = - ]; then command grep "$@" | cat >/dev/null; else command grep "$f" "$@" | cat >/dev/null; fi ;;
    *) command grep "$@" ;;
  esac
}
export MSYS_NO_PATHCONV=1
root=$(pwd -W 2>/dev/null || pwd)
[ "${ROTATE:-0}" = 1 ] && DIRECT=1
N=3; [ "${DIRECT:-0}" = 1 ] && N=4
tag=bgp-wg-$$-$RANDOM
vol=$tag-files
net=$tag-net
nodes=()
cleanup() {
  for c in "${nodes[@]}"; do docker rm -f "$c" >/dev/null || true; done
  docker network rm "$net" >/dev/null || true
  docker volume rm "$vol" >/dev/null || true
}
docker volume create "$vol" >/dev/null
# KEEP=1 leaves the containers up for inspection; remove them with "docker rm -f $(docker ps -aq -f name=bgp-wg-)".
[ "${KEEP:-0}" = 1 ] || trap cleanup EXIT
docker network create --internal --subnet 172.29.231.0/24 "$net" >/dev/null
docker run --rm --network none -v "$root:/src:ro" -v "$vol:/lab" -w /src -e BGPROUTER_WG_LAB=1 -e BGPROUTER_WG_LAB_FRR="${FRR:-0}" -e BGPROUTER_WG_LAB_V6="${V6:-0}" -e BGPROUTER_WG_LAB_DIRECT="${DIRECT:-0}" -e BGPROUTER_WG_LAB_ROTATE="${ROTATE:-0}" -e BGPROUTER_WG_LAB_DROP="${DROP:-0}" -e BGPROUTER_WG_LAB_SHARED="${SHARED:-0}" -e BGPROUTER_WG_LAB_UNDERLAY="${UNDERLAY:-0}" -e BGPROUTER_WG_LAB_SHORT="$([ "${CACHE:-0}" = 1 ] && echo "${SHORT:-420}" || echo 0)" golang:1.24 sh -ec '
  go test -count=1 -run ^TestWGMeshLabConfigs$ .
  CGO_ENABLED=0 go build -o /lab/router .'
for i in $(seq 1 $N); do
  name=$tag-$i
  docker run -d --name "$name" --network "$net" --ip "172.29.231.1$i" --cap-add NET_ADMIN -e SITEV6="${V6:-0}" -e RDEBUG="${DEBUG:+-debug}" \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.tcp_l3mdev_accept=1 --sysctl net.ipv4.udp_l3mdev_accept=1 \
    -v "$vol:/lab:ro" --entrypoint sh bgplab-gorouter -ec '
      cp -a "/lab/$1" /run/site
      if [ "$SITEV6" = 1 ]; then ip -6 addr add "fd00:255::$1/128" dev lo nodad; else ip addr add "10.255.9.$1/32" dev lo; fi
      exec /lab/router -config /run/site/router.json $RDEBUG' sh "$i" >/dev/null
  nodes+=("$name")
done
sid() { if [ "${V6:-0}" = 1 ]; then echo "fd00:255::$1"; else echo "10.255.9.$1"; fi; }
frrconf=frr.conf; [ "${V6:-0}" = 1 ] && frrconf=frr6.conf
fam=ipv4; [ "${V6:-0}" = 1 ] && fam=ipv6
if [ "${FRR:-0}" = 1 ]; then
  docker run -d --name "$tag-frr" --network "$net" --ip 172.29.231.20 --privileged \
    -v "$root/lab/daemons:/etc/frr/daemons" -v "$root/lab/vtysh.conf:/etc/frr/vtysh.conf" \
    -v "$root/lab/wgmesh/$frrconf:/etc/frr/frr.conf" quay.io/frrouting/frr:10.2.1 >/dev/null
  nodes+=("$tag-frr")
  # FRR will not carry IPv6 unicast over a session unless the interface has a global IPv6 address
  docker exec "$tag-frr" sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0
  docker exec "$tag-frr" ip -6 addr add fd00:231::20/64 dev eth0 nodad
fi
run() { local i=$1; shift; docker exec "$tag-$i" "$@"; }
dump() {
  if [ "${FRR:-0}" = 1 ]; then
    docker logs --tail 40 "$tag-frr" || true
    docker exec "$tag-frr" vtysh -c "show bgp $fam unicast summary" -c "show bgp $fam unicast" \
      -c "show bgp $fam unicast $(sid 2)/128" -c "show bgp $fam unicast $(sid 2)/32" || true
  fi
  for i in $(seq 1 $N); do
    docker logs --tail 15 "$tag-$i" || true
    docker logs "$tag-$i" 2>&1 | grep 'discovery route rejected' | sed 's/^time=[^ ]* //' | sort | uniq -c | head -8 || true
    run "$i" /lab/router cli -c 'show wireguard mesh paths' -c 'show bgp summary' || true
    run "$i" ip route show table all || true
  done
}
trap dump ERR
frr() { docker exec "$tag-frr" vtysh "$@"; }
for i in $(seq 2 $N); do
  for vrf in red blue; do
    for _ in {1..25}; do run "$i" ip link show "$vrf" &>/dev/null && break; sleep 1; done
    run "$i" ip addr add "10.44.$i.1/32" dev "$vrf"
    run "$i" ip -6 addr add "2001:db8:44:$i::1/128" dev "$vrf" nodad
  done
done
ready() {
  run 2 ip route show vrf red | grep -q '10.44.3.1 dev wg-red' &&
  run 3 ip route show vrf blue | grep -q '10.44.2.1 dev wg-blue'
}
for _ in {1..45}; do ready && break; sleep 1; done
ready
if [ "${FRR:-0}" = 1 ]; then
  # FRR is an ordinary neighbor of the anchor and receives the site routes with their Tunnel
  # Encapsulation attribute. It must take all three without resetting the session or
  # withdrawing a route (FRR 10.2.1 used to treat them as malformed).
  frr -c "show bgp $fam unicast summary" || true
  frr -c "show bgp $fam unicast summary json" | grep -q '"pfxRcd":3'
  frr -c "show bgp neighbors 172.29.231.11 json" | grep -q '"connectionsEstablished":1'
  [ "$(frr -c "show bgp $fam unicast" | grep -c '^ *\*>')" = 3 ]
  if docker logs "$tag-frr" 2>&1 | grep -i 'tunnel encap\|treating as withdrawal\|errors in attr'; then echo 'FRR rejected the attribute'; exit 1; fi
  echo 'PASS FRR accepts the site routes and their Tunnel Encapsulation attribute'
fi
if [ "${UNDERLAY:-0}" = 1 ]; then
  # site 3 is reachable from site 2 only through VRF internet: the tunnel between them works
  # only if WireGuard sends through the VRF
  if run 2 ip route get 172.29.231.13 2>/dev/null | grep -q eth0; then echo 'site 3 reachable in the global table'; exit 1; fi
  run 2 ip rule show pref 970 | grep -q 'lookup 900'
  run 2 /lab/router cli -c 'show wireguard mesh paths' | grep -q 'Underlay vrf internet (fwmark 0x10000384)'
  echo 'PASS the mesh runs over an underlay in VRF internet'
fi
run 2 nft list table inet bgprouter_wg | grep -q 'maxseg'
run 2 /lab/router cli -c 'show wireguard mesh paths' -c 'show bgp summary'
for vrf in red blue; do
  run 2 ip -6 route show vrf "$vrf" | grep -q "2001:db8:44:3::1 dev wg-$vrf"
  run 2 ping -I "$vrf" -I 10.44.2.1 -c 3 -W 2 10.44.3.1
  run 3 ping -6 -I "$vrf" -I 2001:db8:44:3::1 -c 3 -W 2 2001:db8:44:2::1
done
if run 2 ip route show | grep -q '10.44.'; then echo 'VRF leak'; exit 1; fi
if [ "${V6:-0}" = 1 ]; then ctlping="ping -6 -I $(sid 2) -c 1 -W 1 $(sid 3)"; else ctlping="ping -I $(sid 2) -c 1 -W 1 $(sid 3)"; fi
if run 2 $ctlping; then echo 'control tunnel allowed ping'; exit 1; fi
if [ "${CACHE:-0}" = 1 ]; then
  # Site 2 and 3 learned each other from the anchor. Everything below happens with no anchor.
  stale() { run "$1" /lab/router cli -c 'show wireguard mesh paths' | grep -q "wg-$2 site $(sid $3) .*no anchor vouches"; }
  fresh() { ! stale "$@"; }
  addrs() {
    for vrf in red blue; do
      for _ in {1..25}; do run "$1" ip link show "$vrf" &>/dev/null && break; sleep 1; done
      run "$1" ip addr add "10.44.$1.1/32" dev "$vrf" 2>/dev/null || true
    done
  }
  fresh 2 red 3
  docker stop -t 4 "$tag-1" >/dev/null
  # Routes do not outlive their BGP session: with the anchor gone and no direct peering, the
  # VPN routes are withdrawn as soon as the session drops, not kept stale.
  for _ in {1..40}; do run 2 ip route show vrf red | grep -q '10.44.3.1' || break; sleep 1; done
  if run 2 ip route show vrf red | grep -q '10.44.3.1'; then echo 'route outlived its BGP session'; exit 1; fi
  if run 2 ping -I red -I 10.44.2.1 -c 2 -W 2 10.44.3.1; then echo 'route answered without a session'; exit 1; fi
  # The certificate warning still fires without an anchor.
  docker logs "$tag-2" 2>&1 | grep 'certificate expires soon' | grep -q "site=$(sid 3)"
  docker logs "$tag-3" 2>&1 | grep 'certificate expires soon' | grep -q 'this site'
  # Only direct sessions keep a site: with none, the cached site is dropped after the grace.
  for _ in {1..120}; do run 2 /lab/router cli -c 'show wireguard mesh sites' | grep -q "^  $(sid 3) " || break; sleep 1; done
  if run 2 /lab/router cli -c 'show wireguard mesh sites' | grep -q "^  $(sid 3) "; then echo 'stale site kept without a direct session'; exit 1; fi
  echo 'PASS routes die with their BGP session and stale sites without a direct session are dropped'
  # An anchor returning rebuilds everything.
  docker start "$tag-1" >/dev/null
  for _ in {1..90}; do ready && fresh 2 red 3 && break; sleep 1; done
  ready
  fresh 2 red 3
  run 2 ping -I red -I 10.44.2.1 -c 3 -W 2 10.44.3.1
  echo 'PASS the anchor returning restores sites and routes'
  exit 0
fi
if [ "${DIRECT:-0}" = 1 ]; then
  # Three spokes (2, 3, 4) offer direct peering. They learn each other from the anchor, open
  # eBGP sessions between the site IDs, and keep them when the anchor is gone.
  est() { run "$1" /lab/router cli -c 'show bgp summary' | grep -E "^ *$(sid $2)( |$)" | grep -qvE 'Idle|Active|Connect|OpenSent|OpenConfirm'; }
  addrs() {
    for vrf in red blue; do
      for _ in {1..25}; do run "$1" ip link show "$vrf" &>/dev/null && break; sleep 1; done
      run "$1" ip addr add "10.44.$1.1/32" dev "$vrf" 2>/dev/null || true
    done
  }
  alldirect() { est 2 3 && est 2 4 && est 3 2 && est 3 4 && est 4 2 && est 4 3; }
  for _ in {1..90}; do alldirect && break; sleep 1; done
  alldirect
  if [ "${ROTATE:-0}" = 1 ]; then
    # Site 3 announces a new key; every site learns it from the anchor, then the anchor is
    # stopped. Site 3 switches while pings run through its VRF, and the others follow it from
    # their caches, because the new key completes a handshake.
    for _ in {1..30}; do run 2 ip route show vrf red | grep -q '10.44.3.1 dev wg-red' && break; sleep 1; done
    # The daemon's API can still be starting: retry, and show the error if it never works.
    for _ in {1..20}; do
      run 3 /lab/router cli -c 'configure terminal' -c 'wireguard mesh' -c 'next-identity key wg2' -c 'next-certificate site2' -c 'rotation-delay 70' -c end >/tmp/rotcfg.out 2>&1 && break
      sleep 1
    done
    cat /tmp/rotcfg.out
    addrs 3
    announced() { run "$1" /lab/router cli -c 'show wireguard mesh paths' | grep -q "wg-ctl site $(sid 3) .*next key"; }
    for _ in {1..60}; do announced 2 && announced 4 && break; sleep 1; done
    announced 2
    announced 4
    echo 'PASS the next key is announced to every site'
    for _ in {1..60}; do alldirect && break; sleep 1; done
    alldirect
    docker stop -t 4 "$tag-1" >/dev/null
    for i in 2 4; do
      docker exec -d "$tag-$i" sh -c "ping -I red -I 10.44.$i.1 -i 0.2 -w 60 -q 10.44.3.1 > /tmp/rot.ping 2>&1"
    done
    for _ in {1..100}; do docker logs "$tag-3" 2>&1 | grep -q 'switching to the next key' && break; sleep 1; done
    docker logs "$tag-3" 2>&1 | grep -q 'switching to the next key'
    sleep 40
    for i in 2 4; do
      docker logs "$tag-$i" 2>&1 | grep 'switched to its next key' | grep -q "site=$(sid 3)"
    done
    for i in 2 4; do
      docker exec "$tag-$i" cat /tmp/rot.ping
      line=$(docker exec "$tag-$i" grep 'packets transmitted' /tmp/rot.ping)
      tx=$(echo "$line" | awk '{print $1}'); rx=$(echo "$line" | awk '{print $4}')
      echo "site $i: $((tx - rx)) of $tx pings lost across the key change"
      [ "$((tx - rx))" -le 40 ]
      [ "$rx" -gt 100 ]
    done
    alldirect
    run 2 ping -I red -I 10.44.2.1 -c 3 -W 2 10.44.3.1
    run 3 ping -I blue -I 10.44.3.1 -c 3 -W 2 10.44.4.1
    echo 'PASS key rotation with the anchor stopped: cached sites and direct sessions follow'
    docker start "$tag-1" >/dev/null
    for _ in {1..90}; do run 2 /lab/router cli -c 'show wireguard mesh paths' | grep "wg-ctl site $(sid 3) " | grep -q 'epoch 2' && break; sleep 1; done
    run 2 /lab/router cli -c 'show wireguard mesh paths' | grep "wg-ctl site $(sid 3) " | grep -q 'epoch 2'
    run 2 ping -I red -I 10.44.2.1 -c 3 -W 2 10.44.3.1
    echo 'PASS the anchor returns and the new key is advertised at epoch 2'
    exit 0
  fi
  for _ in {1..30}; do run 2 ip route show vrf red | grep -q '10.44.4.1 dev wg-red' && break; sleep 1; done
  run 2 ping -I red -I 10.44.2.1 -c 3 -W 2 10.44.4.1
  run 3 ping -I red -I 10.44.3.1 -c 3 -W 2 10.44.4.1
  echo 'PASS three spokes: direct sessions between every pair'
  docker stop -t 4 "$tag-1" >/dev/null
  if [ "${DROP:-0}" = 1 ]; then
    # Only the cache vouches for the other sites now, yet the healthy sessions stay up: the
    # direct eBGP sessions carry the survivability. Site 3 then goes away; its session is not
    # established and stale beyond the grace period, so it is removed. The one to site 4 stays.
    sleep 15
    est 2 4
    docker stop -t 4 "$tag-3" >/dev/null
    for _ in {1..60}; do docker logs "$tag-2" 2>&1 | grep -q "direct peer removed\" peer=$(sid 3)" && break; sleep 1; done
    docker logs "$tag-2" 2>&1 | grep -q "direct peer removed\" peer=$(sid 3)"
    est 2 4
    echo 'PASS drop-after: an established direct session survives without anchors; a dead one is removed'
    exit 0
  fi
  sleep 25   # longer than the BGP hold time (9 s)
  alldirect
  run 2 ping -I red -I 10.44.2.1 -c 3 -W 2 10.44.4.1
  run 4 ping -I blue -I 10.44.4.1 -c 3 -W 2 10.44.3.1
  echo 'PASS direct sessions stay up with the anchor stopped'
  # The metrics endpoint and the sites listing describe that state.
  metrics=$(run 2 wget -qO- http://127.0.0.1:9179/metrics)
  echo "$metrics" | grep -q 'bgprouter_wg_direct_sessions{state="established"} 2'
  echo "$metrics" | grep -qE 'bgprouter_wg_stale_sites [1-9]'
  echo "$metrics" | grep -q 'bgprouter_wg_cert_expiry_seconds{site="'"$(sid 3)"'",self="false"}'
  echo "$metrics" | grep -qE 'bgprouter_wg_handshake_age_seconds\{device="wg-red",site="'"$(sid 3)"'"\}'
  run 2 /lab/router cli -c 'show wireguard mesh sites' | grep -A1 "^  $(sid 3) " | grep -q 'stale'
  run 2 /lab/router cli -c 'show wireguard mesh sites' | grep -q 'direct session'
  echo 'PASS metrics and show wireguard mesh sites with the anchor stopped'
  # A restart with no anchor: sites come from the cache, sessions re-form, routes return.
  docker restart -t 4 "$tag-3" >/dev/null
  addrs 3
  for _ in {1..90}; do est 3 2 && est 3 4 && break; sleep 1; done
  est 3 2
  est 3 4
  for _ in {1..30}; do run 3 ip route show vrf red | grep -q '10.44.4.1 dev wg-red' && run 3 ip route show vrf red | grep -q '10.44.2.1 dev wg-red' && break; sleep 1; done
  run 3 ping -I red -I 10.44.3.1 -c 3 -W 2 10.44.2.1
  run 3 ping -I red -I 10.44.3.1 -c 3 -W 2 10.44.4.1
  echo 'PASS a restart with no anchor learns the routes again through direct sessions'
  # Revoking site 4 (serial 4) on site 3 ends that session and its routes.
  run 3 /lab/router cli -c 'configure terminal' -c 'wireguard mesh' -c 'trust revoke serial 4' -c end >/dev/null
  for _ in {1..30}; do est 3 4 || break; sleep 1; done
  if est 3 4; then echo 'session to the revoked site still up'; exit 1; fi
  if run 3 ping -I red -I 10.44.3.1 -c 2 -W 2 10.44.4.1; then echo 'revoked site still answers'; exit 1; fi
  addrs 3
  for _ in {1..60}; do est 3 2 && run 3 ip route show vrf red | grep -q '10.44.2.1 dev wg-red' && break; sleep 1; done
  run 3 ping -I red -I 10.44.3.1 -c 2 -W 2 10.44.2.1
  echo 'PASS revoking a site ends its direct session and keeps the others'
  exit 0
fi
# Interrupt only the red tunnel. BGP and blue remain up.
run 2 nft add table inet wg_test
run 2 nft 'add chain inet wg_test input { type filter hook input priority -40; policy accept; }'
run 2 nft add rule inet wg_test input udp dport 51901 drop
for _ in {1..12}; do
  if ! run 2 ip route show vrf red | grep -q '10.44.3.1'; then break; fi
  sleep 1
done
if run 2 ip route show vrf red | grep -q '10.44.3.1'; then echo 'BFD did not withdraw red'; dump; exit 1; fi
run 2 ping -I blue -I 10.44.2.1 -c 2 -W 2 10.44.3.1
run 2 nft delete table inet wg_test
for _ in {1..25}; do ready && break; sleep 1; done
ready
run 2 ping -I red -I 10.44.2.1 -c 3 -W 2 10.44.3.1 | grep '3 received'
echo 'PASS per-VRF BFD failure and recovery'
# Introduce a lower numbered address, then return to the original WAN address.
endpoint() {
  run 2 /lab/router cli -c 'show wireguard mesh paths' | grep -q "wg-ctl site $(sid 3) via $1:51820"
}
run 3 ip addr add 172.29.231.9/32 dev eth0
for _ in {1..15}; do endpoint 172.29.231.9 && break; sleep 1; done
endpoint 172.29.231.9
run 3 ip addr del 172.29.231.9/32 dev eth0
for _ in {1..15}; do endpoint 172.29.231.13 && break; sleep 1; done
endpoint 172.29.231.13
for _ in {1..25}; do ready && break; sleep 1; done
ready
run 2 ping -I red -I 10.44.2.1 -c 3 -W 2 10.44.3.1
echo 'PASS signed dynamic WAN endpoint changes'
docker stop -t 4 "$tag-3" >/dev/null
for _ in {1..20}; do
  if ! run 2 ip route show vrf red | grep -q '10.44.3.1'; then break; fi
  sleep 1
done
if run 2 ip route show vrf red | grep -q '10.44.3.1'; then echo 'stale VPN'; exit 1; fi
echo 'PASS signed discovery, VPNv4 and VPNv6, overlapping VRFs, control isolation and withdrawal'
