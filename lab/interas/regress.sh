#!/bin/bash
# Regression runs for the MPLS features the inter-AS work touches: single-AS MPLS/LDP
# with VPNv4/VPNv6 (lab/mpls, VM), pseudowires and VPLS (unit tests with the fake
# dataplane and the eBPF interpreter; lab/l2vpn needs a Cisco and is run by hand), the
# WireGuard mesh (lab/wgmesh) and the main lab's VPNv4/VPNv6 sections (lab/verify.sh).
# Run it inside your private Docker daemon from a copy of the repository:
#   docker exec -w /src-N $lab bash lab/interas/regress.sh [mpls] [l2vpn] [wgmesh] [main]
# Default: all four. Each part prints its own PASS/FAIL lines; the summary is at the end.
set -u
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
parts=${*:-mpls l2vpn wgmesh main}
out=${OUT:-/tmp/interas-regress}
mkdir -p $out
declare -A rc
for p in $parts; do
  echo "=== $p"
  case $p in
  mpls) bash lab/mpls/run.sh > $out/mpls.txt 2>&1 ;;
  l2vpn) docker run --rm -v "$(pwd):/src" -w /src golang:1.24-alpine \
      go test -count=1 -run 'L2VPN|PW|VPLS|Pseudo|LDPPW|PWEther' . > $out/l2vpn.txt 2>&1 ;;
  wgmesh) docker compose build >/dev/null 2>&1 && bash lab/wgmesh/verify.sh > $out/wgmesh.txt 2>&1 ;;
  main) docker compose up -d --build --force-recreate >/dev/null 2>&1 && bash lab/verify.sh > $out/main.txt 2>&1 ;;
  *) echo "unknown part $p"; continue ;;
  esac
  rc[$p]=$?
  grep -E '^ *FAIL|passed[:=]|^(ok|FAIL|---)' $out/$p.txt | tail -15
done
echo "=== summary"
for p in $parts; do echo "$p: $([ "${rc[$p]:-1}" = 0 ] && echo PASS || echo FAIL) (log $out/$p.txt)"; done
