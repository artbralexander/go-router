#!/bin/bash
# Run on the private daemon after docker compose build in the repository root.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
docker compose up -d --force-recreate
trap 'docker compose down' EXIT
go_cli() { docker compose exec -T go bgprouter cli -c "$1"; }
frr_cli() { docker compose exec -T frr vtysh -c "$1"; }
for ((i=0;i<60;i++)); do
  if go_cli 'show ip bgp 198.51.100.0/24' | grep -q 'Label: 3' &&
     go_cli 'show bgp ipv6 unicast 2001:db8:2::/48' | grep -q 'Label: 3' &&
     frr_cli 'show bgp ipv4 labeled-unicast' | grep -Fq '192.0.2.0/24' &&
     frr_cli 'show bgp ipv6 labeled-unicast' | grep -Fq '2001:db8:1::/48'; then
    echo 'PASS IPv4 and IPv6 labeled unicast in both directions'
    exit 0
  fi
  sleep 1
done
docker compose logs --tail 20
exit 1
