#!/bin/bash
# Multi-WAN lab: two DHCP uplinks, probes, balancing, persistence, failover and
# recovery (lab/mwan/inside.sh). Needs the lab image: docker compose build gorouter.
# Run it in your private Docker daemon (AGENTS.md). HOLD=start, ipv6, pd or end keeps the lab
# running there for debugging (docker exec into the container; stop it with docker rm -f).
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
image=${IMAGE:-bgplab-gorouter}
out=$(docker run -i --rm --network none --privileged -e HOLD=${HOLD:-} --entrypoint sh "$image" -s < inside.sh 2>&1 | tee /dev/stderr)
pass=$(echo "$out" | grep -c '  PASS'); fail=$(echo "$out" | grep -c '  FAIL')
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
