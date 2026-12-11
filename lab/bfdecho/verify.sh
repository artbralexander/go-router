#!/bin/bash
# BFD echo function against FRR bfdd, both directions: be-go sends echo packets that be-fa's
# kernel loops back, and be-fa's echo packets come back through be-go's kernel (it forwards).
# Blocking the echo path (not the control packets) must take the session down quickly.
# Run from the repo root in Git Bash:  bash lab/bfdecho/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=2)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 2; done; echo "  FAIL  $n"; fail=$((fail+1)); }
docker compose up -d --force-recreate >/dev/null 2>&1
echo "== BFD echo function (vs FRR bfdd) =="
wait_for 60 "go-router: session Up" sh -c 'docker exec be-go bgprouter cli -c "show bfd peers" | grep -q "Status: up"'
wait_for 30 "FRR: session up" sh -c 'docker exec be-fa vtysh -c "show bfd peers" | grep -q "Status: up"'
wait_for 30 "go-router: echo function active" sh -c 'docker exec be-go bgprouter cli -c "show bfd peers" | grep -q "Echo function: active"'
sleep 3
check "go-router: its echo packets come back through FRR (returned > 20)" sh -c 'n=$(docker exec be-go bgprouter cli -c "show bfd peers" | sed -n "s/.*active (\([0-9]*\) sent, \([0-9]*\) returned).*/\2/p"); [ "${n:-0}" -gt 20 ]'
check "FRR: advertises an echo receive interval" sh -c 'docker exec be-fa vtysh -c "show bfd peers" | grep -i "echo receive interval" | grep -q 50ms'
check "session still Up after 5 s of slow control packets" sh -c 'sleep 5; docker exec be-go bgprouter cli -c "show bfd peers" | grep -q "Status: up"'
# block the echo path only: FRR stops forwarding, so it no longer loops our echo packets back
# (its own control packets, delivered locally, keep flowing)
docker exec be-fa sysctl -w net.ipv4.ip_forward=0 >/dev/null
wait_for 10 "echo blocked: go-router session goes Down on echo failure" sh -c 'docker exec be-go bgprouter cli -c "show bfd peers" | grep -q "Diagnostics: echo"'
check "go-router log: no errors" sh -c '! docker logs be-go 2>&1 | grep -E "level=ERROR"'
echo; echo "passed: $pass  failed: $fail"
docker compose down >/dev/null 2>&1
[ "$fail" = 0 ]
