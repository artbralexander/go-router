#!/bin/bash
# "ip nat outside source" with real packets: see outside-inside.sh. Needs the lab image:
# docker compose build gorouter. Run it in your private Docker daemon (AGENTS.md). For the
# VM image's kernel: SCRIPT=nat/outside-inside.sh bash lab/qos-vm.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
out=$(docker run --rm --network none --privileged -v "$PWD:/lab:ro" --entrypoint sh bgplab-gorouter /lab/outside-inside.sh 2>&1)
echo "$out"
pass=$(echo "$out" | grep -c '  PASS'); fail=$(echo "$out" | grep -c '  FAIL')
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
