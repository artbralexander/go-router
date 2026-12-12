#!/bin/bash
# Run from the repository root with Git Bash. Requires the standard lab image.
set -euo pipefail
export MSYS_NO_PATHCONV=1
root=$(pwd -W 2>/dev/null || pwd)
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
trap cleanup EXIT
docker network create --internal --subnet 172.29.231.0/24 "$net" >/dev/null
docker run --rm --network none -v "$root:/src:ro" -v "$vol:/lab" -w /src -e BGPROUTER_WG_LAB=1 golang:1.24 sh -ec '
  go test -count=1 -run ^TestWGMeshLabConfigs$ .
  CGO_ENABLED=0 go build -o /lab/router .'
for i in 1 2 3; do
  name=$tag-$i
  docker run -d --name "$name" --network "$net" --ip "172.29.231.1$i" --cap-add NET_ADMIN \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.tcp_l3mdev_accept=1 --sysctl net.ipv4.udp_l3mdev_accept=1 \
    -v "$vol:/lab:ro" --entrypoint sh bgplab-gorouter -ec '
      cp -a "/lab/$1" /run/site
      ip addr add "10.255.9.$1/32" dev lo
      exec /lab/router -config /run/site/router.json' sh "$i" >/dev/null
  nodes+=("$name")
done
run() { local i=$1; shift; docker exec "$tag-$i" "$@"; }
dump() {
  for i in 1 2 3; do
    docker logs --tail 15 "$tag-$i" || true
    run "$i" /lab/router cli -c 'show wireguard mesh paths' -c 'show bgp summary' || true
    run "$i" ip route show table all || true
  done
}
trap dump ERR
for i in 2 3; do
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
run 2 nft list table inet bgprouter_wg | grep -q 'maxseg'
run 2 /lab/router cli -c 'show wireguard mesh paths' -c 'show bgp summary'
for vrf in red blue; do
  run 2 ip -6 route show vrf "$vrf" | grep -q "2001:db8:44:3::1 dev wg-$vrf"
  run 2 ping -I "$vrf" -I 10.44.2.1 -c 3 -W 2 10.44.3.1
  run 3 ping -6 -I "$vrf" -I 2001:db8:44:3::1 -c 3 -W 2 2001:db8:44:2::1
done
if run 2 ip route show | grep -q '10.44.'; then echo 'VRF leak'; exit 1; fi
if run 2 ping -I 10.255.9.2 -c 1 -W 1 10.255.9.3; then echo 'control tunnel allowed ping'; exit 1; fi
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
  run 2 /lab/router cli -c 'show wireguard mesh paths' | grep -q "wg-ctl site 10.255.9.3 via $1:51820"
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
