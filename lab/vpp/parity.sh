#!/bin/bash
# Parity of the VPP dataplane with the kernel dataplane: the main lab's checks
# (lab/verify.sh) against go-router running "dataplane vpp", every lab network on
# a VPP port. Run from the repo root, in the worktree's private Docker daemon
# (AGENTS.md); it takes the lab over with --force-recreate.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.." || exit 1
compose="docker compose -f docker-compose.yml -f lab/vpp/compose.yml"
$compose up -d --build --force-recreate >/dev/null || exit 1
for i in $(seq 1 90); do
  docker exec go-router bgprouter cli -c "show dataplane" 2>/dev/null | grep -q "running, pid" && break
  sleep 2
done
echo "== go-router on the VPP dataplane =="
docker exec go-router bgprouter cli -c "show dataplane" | sed 's/^/    /'
bash lab/verify.sh
rc=$?
echo "== VPP after the checks =="
docker exec go-router bgprouter cli -c "show dataplane vpp fib" | sed 's/^/    /'
docker exec go-router sh -c 'grep -E "level=(WARN|ERROR).*vpp" /var/log/bgprouter.log 2>/dev/null | head' || true
docker logs go-router 2>&1 | grep -E 'proto=vpp.*level=(WARN|ERROR)|level=(WARN|ERROR).*proto=vpp' | head -20 | sed 's/^/    log: /'
exit $rc
