#!/bin/bash
# Our RTR client in version 2 against a cache we did not write: RTRTR 0.3.3 with VRPs and ASPA
# records, which change while it runs, and a restart of the cache. FRR supplies the paths:
# 10.87.121.0/24 comes as 65020 65099, so what AS 65099's record says decides it.
# lab/stayrtr has versions 1 and 0, lab/aspa the cases a well-behaved cache cannot show.
# Run from the repo root in Git Bash, in your private Docker daemon:  bash lab/rtrtr/verify.sh
# Needs the lab image (docker compose build gorouter); the RTRTR image is pulled once.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2 e; e=$((SECONDS+t)); shift 2; while :; do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; [ $SECONDS -ge $e ] && break; sleep 1; done; echo "  FAIL  $n"; fail=$((fail+1)); { show "show ip bgp rpki servers"; show "show ip bgp rpki aspa route 10.87.121.0/24"; } | sed 's/^/        /'; }
show() { docker exec rtrtr-go bgprouter cli -c "$1"; }
has() { local out; out=$(show "$1") || return 1; shift; local w; for w in "$@"; do grep -qF -- "$w" <<<"$out" || return 1; done; }
origin() { show "show ip bgp $1" | grep -qiE "rpki[^,]*$2|origin validation[^,]*$2"; }
aspa() { has "show ip bgp rpki aspa route $1" "ASPA: $2 (upstream"; }
established() { docker exec rtrtr-cust vtysh -c "show bgp neighbors 10.87.1.2 json" | grep -oE '"connectionsEstablished":[0-9]+' | head -1; }
# records ASPA...: each is CUSTOMER:PROVIDER[,PROVIDER]. The file is replaced at once: RTRTR reads it any time.
records() {
	local a c p out=
	for a in "$@"; do c=${a%%:*}; p=${a#*:}; out+="${out:+,}{\"customer\":\"AS$c\",\"providers\":[\"AS${p//,/\",\"AS}\"],\"ta\":\"lab\"}"; done
	echo '{"metadata":{"buildtime":"2026-12-01T00:00:00Z"},"roas":[{"asn":"AS65020","prefix":"10.87.120.0/24","maxLength":24,"ta":"lab"},{"asn":"AS65020","prefix":"10.87.121.0/24","maxLength":24,"ta":"lab"}],"routerKeys":[],"aspas":['"$out"']}' > work/new && mv work/new work/records.json
}
mkdir -p work
records 65020:65001 65099:65020,65030
docker compose down -t 1 >/dev/null 2>&1
docker compose up -d --force-recreate > work/compose.log 2>&1 || { tail -5 work/compose.log; echo "INFRASTRUCTURE: the lab did not start"; exit 2; }

echo "== version 2 =="
wait_for 90 "agreed on version 2: 2 ASPA records and 2 VRPs" has "show ip bgp rpki servers" "synchronized" "RTR version 2, 2 ASPA records" "VRPs in use: 2"
check "no fallback to an older version" sh -c '! docker logs rtrtr-go 2>&1 | grep "next=1"'
wait_for 60 "BGP is up" has "show ip bgp" "10.87.120.0/24" "10.87.121.0/24"
wait_for 20 "origin valid" origin 10.87.120.0/24 valid
wait_for 20 "origin invalid" origin 10.87.121.0/24 invalid
check "both providers of the record arrived" has "show ip bgp rpki aspa customer 65099" 65020 65030
wait_for 20 "the path through a listed provider is valid" aspa 10.87.121.0/24 valid
up=$(established)
lost() { docker logs rtrtr-go 2>&1 | grep -c "RPKI cache unavailable"; }
l0=$(lost) # the first attempts may come before the cache listens

echo "== records change while the session is up =="
records 65020:65001 65099:65030
wait_for 30 "AS 65020 is no provider any more: invalid" aspa 10.87.121.0/24 invalid
records 65020:65001
wait_for 30 "the record is withdrawn: unknown" aspa 10.87.121.0/24 unknown
check "one record is left" has "show ip bgp rpki servers" "RTR version 2, 1 ASPA record"
records 65020:65001 65099:65020
wait_for 30 "it is back: valid" aspa 10.87.121.0/24 valid
check "the cache connection was kept for all of it" test "$(lost)" = "$l0"

echo "== the cache restarts =="
docker stop -t 1 rtrtr-cache >/dev/null
records 65020:65001 65099:65030
docker start rtrtr-cache >/dev/null
wait_for 90 "in version 2 again, with what changed meanwhile" aspa 10.87.121.0/24 invalid
check "synchronized in version 2" has "show ip bgp rpki servers" "synchronized" "RTR version 2, 2 ASPA records"

check "the BGP session was not reset by any of this" test -n "$up" -a "$up" = "$(established)"
check "go-router log: no errors, no panic" sh -c '! docker logs rtrtr-go 2>&1 | grep -E "level=ERROR|panic"'
check "RTRTR got no error report and no bad PDU from us" sh -c '! docker logs rtrtr-cache 2>&1 | grep -iE "error report|corrupt|invalid|malformed"'
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]
