#!/bin/bash
# Our RTR client against a cache we did not write: StayRTR 0.6.4 with VRPs and router keys in
# RTR version 1 (its highest) and version 0, a table of the Internet's size, changes while it
# runs, a restart of the cache and the change from one cache to the other. It has no ASPA
# records: it refuses version 2, and with "-protocol 2" it answers in version 0.
# lab/aspa has the cases a well-behaved cache cannot show.
# Run from the repo root in Git Bash, in your private Docker daemon:  bash lab/stayrtr/verify.sh
# Needs the lab image (docker compose build gorouter); the StayRTR image is pulled once.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2 e; e=$((SECONDS+t)); shift 2; while :; do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; [ $SECONDS -ge $e ] && break; sleep 1; done; echo "  FAIL  $n"; fail=$((fail+1)); show "show ip bgp rpki servers" | sed 's/^/        /'; }
show() { docker exec srtr-go bgprouter cli -c "$1"; }
has() { local out; out=$(show "$1") || return 1; shift; local w; for w in "$@"; do grep -qF -- "$w" <<<"$out" || return 1; done; }
goconf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | docker exec -i srtr-go bgprouter cli >/dev/null; }
origin() { show "show ip bgp $1" | grep -qiE "rpki[^,]*$2|origin validation[^,]*$2"; }
established() { docker exec srtr-cust vtysh -c "show bgp neighbors 10.86.1.2 json" | grep -oE '"connectionsEstablished":[0-9]+' | head -1; }

# json FILE VRPS ROA...: VRPS filler records and the given ones (PREFIX,MAXLEN,ASN). The file is replaced at once: StayRTR reads it any time.
json() {
	local f=$1 nv=$2; shift 2
	awk -v nv="$nv" -v args="$*" 'BEGIN {
		until = "\"expires\":4102444800"
		printf "{\"metadata\":{\"buildtime\":\"2026-12-01T00:00:00Z\"},\"roas\":["
		for (i = 0; i < nv; i++) {
			if (i % 4 == 3) p = sprintf("2001:%x:%x::/48\",\"maxLength\":%d", 0x1000 + int(i / 65536), i % 65536, 48 + i % 17)
			else p = sprintf("%d.%d.%d.0/24\",\"maxLength\":%d", 20 + int(i / 65536), int(i / 256) % 256, i % 256, 24 + i % 9)
			printf "%s{\"asn\":%d,\"prefix\":\"%s,\"ta\":\"lab\",%s}", (n++ ? "," : ""), 100000 + i % 7000, p, until
		}
		m = split(args, a, " ")
		for (i = 1; i <= m; i++) {
			split(a[i], r, ",")
			printf "%s{\"asn\":%d,\"prefix\":\"%s\",\"maxLength\":%d,\"ta\":\"lab\",%s}", (n++ ? "," : ""), r[3], r[1], r[2], until
		}
		printf "],\"bgpsec_keys\":[{\"asn\":65020,\"ski\":\"5d4250e2d81d4448d8a29efce91d29ff075ec9e2\",\"pubkey\":\"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgFcjQ/g//LAQerAH2Mpp+GucTDBwDPDLvyU9wNSEWN8Q0QMYGLXrLXAvqBzYcRVTsQVQXOZzF4Rf6bTvPw==\",\"ta\":\"lab\",%s}],\"aspas\":[", until
		print "]}"
	}' > "work/$f.new" && mv "work/$f.new" "work/$f"
}
roas="10.86.120.0/24,24,65020 10.86.121.0/24,24,65020 2001:db8:86::/48,64,65020"
mkdir -p work
json v1.json 0 $roas
json v0.json 0 $roas 10.86.122.0/24,24,65020
docker compose down -t 1 >/dev/null 2>&1
docker compose up -d --force-recreate > work/compose.log 2>&1 || { tail -5 work/compose.log; echo "INFRASTRUCTURE: the lab did not start"; exit 2; }

echo "== version negotiation and origin validation =="
wait_for 90 "asked in version 2 (ASPA is on), agreed on 1: 3 VRPs, the router key ignored" has "show ip bgp rpki servers" "synchronized" "RTR version 1, 0 ASPA records (ASPA needs version 2)" "VRPs in use: 3"
check "StayRTR refused version 2 with a proper error" sh -c 'docker logs srtr-go 2>&1 | grep -q "version=2 next=1 reason=.*unsupported protocol version"'
wait_for 60 "BGP is up" has "show ip bgp" "10.86.120.0/24" "10.86.121.0/24"
wait_for 20 "origin valid" origin 10.86.120.0/24 valid
wait_for 20 "origin invalid: another AS than the record's" origin 10.86.121.0/24 invalid
wait_for 20 "origin not found" origin 10.86.122.0/24 "not.found"
up=$(established)

echo "== changes while it runs (Serial Notify and an incremental answer) =="
json v1.json 0 $roas 10.86.122.0/24,24,65020
wait_for 30 "a VRP is added: valid" origin 10.86.122.0/24 valid
json v1.json 0 10.86.120.0/24,24,65021 10.86.121.0/24,24,65099
wait_for 30 "VRPs change: 10.86.120.0/24 is invalid" origin 10.86.120.0/24 invalid
wait_for 10 "10.86.121.0/24 is valid" origin 10.86.121.0/24 valid
wait_for 10 "10.86.122.0/24 is not found again" origin 10.86.122.0/24 "not.found"
check "the count is right" has "show ip bgp rpki servers" "RTR version 1" "VRPs in use: 2"
check "the first connection was kept for all of it" sh -c '! docker logs srtr-go 2>&1 | grep "RPKI cache unavailable"'

echo "== a table of the Internet's size =="
json v1.json 600000 $roas
wait_for 120 "600003 VRPs arrive" has "show ip bgp rpki servers" "VRPs in use: 600003"
wait_for 20 "origin valid with the big table" origin 10.86.120.0/24 valid
docker restart -t 1 srtr-v1 >/dev/null
sleep 5
wait_for 60 "the cache restarts with a new session ID: everything is there again" has "show ip bgp rpki servers" "synchronized" "RTR version 1" "VRPs in use: 600003"
check "the old records were in use until then" sh -c '! docker logs srtr-go 2>&1 | grep -F "caches=[]"'
json v1.json 0 $roas
wait_for 120 "and it shrinks again" has "show ip bgp rpki servers" "RTR version 1" "VRPs in use: 3"

echo "== a second cache, of version 0 =="
goconf "router bgp 65001" "bgp rpki server tcp 10.86.1.41 port 8282 preference 2"
wait_for 60 "agreed on version 0" has "show ip bgp rpki servers" "RTR version 0, 0 ASPA records"
check "the preferred cache is the one in use" has "show ip bgp rpki servers" "VRPs in use: 3"
docker stop -t 1 srtr-v1 >/dev/null
wait_for 30 "the preferred cache stops: the other one is used" has "show ip bgp rpki servers" "VRPs in use: 4"
wait_for 20 "its record is used" origin 10.86.122.0/24 valid
docker start srtr-v1 >/dev/null
wait_for 60 "the preferred cache is back" has "show ip bgp rpki servers" "VRPs in use: 3"
wait_for 20 "and the other one's record is not used" origin 10.86.122.0/24 "not.found"

check "the BGP session was not reset by any of this" test "$up" = "$(established)"
check "go-router log: no errors, no panic" sh -c '! docker logs srtr-go 2>&1 | grep -E "level=ERROR|panic"'
check "StayRTR got no error report and no bad PDU from us" sh -c '! { docker logs srtr-v1; docker logs srtr-v0; } 2>&1 | grep -iE "error report|corrupt|invalid|malformed|wrong pdu"'
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]
