#!/bin/bash
# Carrier-grade NAT with real packets and many subscribers (docs/cgnat.md): pairing, port
# blocks, growth, the log and its export, deterministic NAT both ways, limits, endpoint-
# independent mapping and filtering, hairpin, ICMP, fragments, VRFs with the same addresses,
# firewall reloads and restarts of the router with a running connection, removal, and a
# measurement with 10000 subscribers. Needs the lab image (docker compose build gorouter)
# and golang:1.24-alpine. Run it in your private Docker daemon (AGENTS.md).
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
# GEN=1: lab/cgnat/gen is there already
[ -n "${GEN:-}" ] || docker run --rm -v "$PWD":/w -w /w -e CGO_ENABLED=0 golang:1.24-alpine go build -o gen gen.go || exit 1
out=$(docker run -i --rm --network none --privileged --sysctl net.ipv4.ip_forward=1 -v "$PWD":/lab:ro \
  --entrypoint sh "${IMAGE:-bgplab-gorouter}" -s < inside.sh 2>&1 | tee /dev/stderr)
[ -n "${GEN:-}" ] || rm -f gen
pass=$(echo "$out" | grep -c '  PASS'); fail=$(echo "$out" | grep -c '  FAIL')
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ] && echo "$out" | grep -q '^== end'
