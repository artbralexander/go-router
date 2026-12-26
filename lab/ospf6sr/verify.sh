#!/bin/bash
# Segment routing in OSPFv3 (RFC 8666) with other implementations: freeRtr beside the LSAs of
# RFC 5340 (the sparse mode of RFC 8362), and Holo with extended LSAs only, in both address
# families. FRR's ospf6d has no segment routing.
# Run from the repo root in Git Bash, in your private Docker daemon:  bash lab/ospf6sr/verify.sh
# Needs the lab image (docker compose build gorouter), and the network once for the peers.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
out=$(mktemp)
for p in ${1:-freertr holo}; do
  docker build -q -t bgplab-ospf6sr-$p -f $p/Dockerfile . >/dev/null || { echo "INFRASTRUCTURE: cannot build the image with $p"; exit 2; }
  docker run --rm --privileged bgplab-ospf6sr-$p 2>&1 | tee "$out.$p"
  grep -q "^DONE" "$out.$p" || echo "  FAIL  $p: the lab did not run to its end" | tee -a "$out.$p"
done
pass=$(cat "$out".* | grep -c '^  PASS'); fail=$(cat "$out".* | grep -c '^  FAIL'); rm -f "$out" "$out".*
echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
