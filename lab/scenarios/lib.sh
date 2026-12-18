# Shared helpers of the QA scenarios (lab/scenarios). Source it from bash.
# check NAME CMD...      PASS if CMD succeeds now, else FAIL
# wait_for SECS NAME CMD...  PASS as soon as CMD succeeds, FAIL after SECS
# refuse NAME CMD...     PASS if CMD fails (a negative check: something must NOT work)
# skip NAME WHY          SKIP, naming the missing feature
# feature NAME WHY CMD... PASS if CMD succeeds, else SKIP naming the missing feature:
#                        for behaviour the router does not have yet
# summary                prints the counts and exits non-zero on any FAIL
pass=0; fail=0; skips=0; failed=()
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); failed+=("$n"); fi; }
refuse() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  FAIL  $n"; fail=$((fail+1)); failed+=("$n"); else echo "  PASS  $n"; pass=$((pass+1)); fi; }
wait_for() {
  local t=$1 n=$2; shift 2; local end=$((SECONDS+t))
  while :; do
    if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); return 0; fi
    [ $SECONDS -ge $end ] && break; sleep 1
  done
  echo "  FAIL  $n"; fail=$((fail+1)); failed+=("$n"); return 1
}
skip() { echo "  SKIP  $1 (missing: $2)"; skips=$((skips+1)); }
feature() { local n=$1 why=$2; shift 2; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else skip "$n" "$why"; fi; }
section() { echo "== $* =="; }
summary() {
  echo
  [ ${#failed[@]} -gt 0 ] && { echo "failed checks:"; printf '  - %s\n' "${failed[@]}"; }
  echo "passed: $pass  failed: $fail  skipped: $skips"
  [ "$fail" = 0 ]
}
cli() { bgprouter cli "$@"; }
# cfg LINE...: one configure terminal session with the given lines
cfg() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; bgprouter cli "${a[@]}" -c end; }
# nsx NS CMD...: run in a network namespace
nsx() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
# veth ROUTER-IF NS: a host namespace NS behind ROUTER-IF (the host side is eth0)
veth() {
  ip netns add "$2"
  ip link add "$1" type veth peer name eth0 netns "$2"
  ip link set "$1" up
  nsx "$2" ip link set lo up
  nsx "$2" ip link set eth0 up
}
# wait_router: the daemon's API answers
wait_router() { local i; for i in $(seq 1 60); do bgprouter cli -c "show version" >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }
