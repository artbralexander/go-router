#!/bin/bash
# BGP roles and the Only to Customer attribute (RFC 9234) against FRR 10.2.1 bgpd as our
# provider, customer and peer, and ASPA path validation with records from RPKI caches of
# this lab (rtrd.go) that speak RTR version 2, version 1 and version 0.
# FRR has no ASPA validation, so it only supplies the paths.
# Run from the repo root in Git Bash, in your private Docker daemon:  bash lab/aspa/verify.sh
# Needs the lab image (docker compose build gorouter) and golang:1.24-alpine for rtrd.go.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2 i; shift 2; for ((i=0;i<t;i+=2)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 2; done; echo "  FAIL  $n"; fail=$((fail+1)); }
show() { docker exec aspa-go bgprouter cli -c "$1"; }
has() { local out; out=$(show "$1") || return 1; shift; local w; for w in "$@"; do grep -qF -- "$w" <<<"$out" || return 1; done; }
hasnot() { local out; out=$(show "$1") || return 1; [ -n "$out" ] && ! grep -qF -- "$2" <<<"$out"; }
frrhas() { local out; out=$(docker exec "aspa-$1" vtysh -c "$2" 2>&1) || return 1; grep -qiF -- "$3" <<<"$out"; }
frrnot() { local out; out=$(docker exec "aspa-$1" vtysh -c "$2" 2>&1) || return 1; [ -n "$out" ] && ! grep -qiF -- "$3" <<<"$out"; }
goconf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | docker exec -i aspa-go bgprouter cli >/dev/null; }
frr() { local r=$1; shift; local a=(-c "conf t"); for l in "$@"; do a+=(-c "$l"); done; local out; out=$(docker exec "aspa-$r" vtysh "${a[@]}" 2>&1) || { echo "  FAIL  FRR $r refused a command: $out"; fail=$((fail+1)); }; }
# FRR applies a changed role at the next session only.
frrclear() { docker exec aspa-cust vtysh -c "clear bgp 10.85.1.2" >/dev/null; }
est() { show "show ip bgp summary" | awk -v a="$1" '$1==a{print $7}' | grep -qE '^[0-9]+$'; }
notest() { [ -n "$(show 'show ip bgp summary')" ] && ! est "$1"; }
# state PREFIX STATE upstream|downstream: a prefix can have a path of each direction
state() { has "show ip bgp rpki aspa route $1" "ASPA: $2 ($3" ; }
# frompath PREFIX NEIGHBOR: the lines of the path from that neighbor only
frompath() { show "show ip bgp $1" | awk -v n="from $2 " '/ from /{on=index($0,n)>0} on'; }
nomark() { local out; out=$(frompath "$1" "$2"); [ -n "$out" ] && ! grep -q "Only to customer" <<<"$out"; }
established() { docker exec "aspa-$1" vtysh -c "show bgp neighbors 10.85.1.2 json" | grep -oE '"connectionsEstablished":[0-9]+' | head -1; }

docker run --rm -v "$PWD":/w -w /w -e CGO_ENABLED=0 golang:1.24-alpine go build -o rtrd rtrd.go || exit 2
mkdir -p work
records() { printf '%s\n' "$@" > work/new && mv work/new "work/$file"; }
file=records1 records "vrp 10.85.0.0/16 24 65001" "vrp 10.85.120.0/24 24 65020" "vrp 10.85.121.0/24 24 65099"
base=("vrp 10.85.120.0/24 24 65020" "vrp 10.85.121.0/24 24 65099" "aspa 65020 65001 65010" "aspa 65010 0")
file=records2 records "${base[@]}" "aspa 65099 65020"
docker compose down -t 1 >/dev/null 2>&1 # a fresh network, with none of an earlier run's addresses taken
docker compose up -d --force-recreate > work/compose.log 2>&1 || { tail -5 work/compose.log; echo "INFRASTRUCTURE: the lab did not start"; exit 2; }

echo "== roles with FRR (RFC 9234) =="
for n in 10.85.1.10 10.85.1.20 10.85.1.30; do wait_for 90 "session with $n" est $n; done
check "go: we are the customer of 10.85.1.10, both sides announced it" has "show ip bgp neighbors 10.85.1.10" "Local Role: customer (strict-mode)" "Remote Role: provider"
check "go: we are the provider of 10.85.1.20" has "show ip bgp neighbors 10.85.1.20" "Local Role: provider" "Remote Role: customer"
check "FRR prov: remote role customer" frrhas prov "show bgp neighbors 10.85.1.2" "Remote Role: customer"
check "FRR cust: remote role provider" frrhas cust "show bgp neighbors 10.85.1.2" "Remote Role: provider"
check "FRR peer: remote role peer" frrhas peer "show bgp neighbors 10.85.1.2" "Remote Role: peer"

echo "== Only to Customer =="
wait_for 30 "from the provider: marked with its AS" has "show ip bgp 10.85.110.0/24" "Only to customer: 65010"
wait_for 30 "from the peer: marked with its AS" has "show ip bgp 10.85.130.0/24" "Only to customer: 65030"
wait_for 30 "from the customer directly: not marked" has "show ip bgp 10.85.120.0/24" "65020"
check "from the customer directly: no mark" nomark 10.85.120.0/24 10.85.1.20
check "the same route through the provider: marked" sh -c "docker exec aspa-go bgprouter cli -c 'show ip bgp 10.85.120.0/24' | grep -q 'Only to customer: 65010'"
wait_for 30 "FRR cust gets the peer's route with OTC 65030" frrhas cust "show bgp ipv4 unicast 10.85.130.0/24" "otc 65030"
wait_for 30 "FRR cust gets our own route with OTC 65001" frrhas cust "show bgp ipv4 unicast 10.85.50.0/24" "otc 65001"
wait_for 30 "FRR prov gets our customer's route" frrhas prov "show bgp ipv4 unicast 10.85.120.0/24" "65001 65020"
wait_for 30 "FRR peer gets our customer's route with OTC 65001" frrhas peer "show bgp ipv4 unicast 10.85.120.0/24" "otc 65001"
check "FRR peer does not get the provider's route" frrnot peer "show bgp ipv4 unicast" "10.85.110.0/24"
check "FRR prov does not get the peer's route" frrnot prov "show bgp ipv4 unicast" "10.85.130.0/24"
wait_for 30 "IPv6: the provider's route is marked" has "show bgp ipv6 unicast 2001:db8:110::/48" "Only to customer: 65010"
wait_for 30 "IPv6: FRR cust gets the peer's route with OTC" frrhas cust "show bgp ipv6 unicast 2001:db8:130::/48" "otc 65030"
check "IPv6: FRR peer does not get the provider's route" frrnot peer "show bgp ipv6 unicast" "2001:db8:110::/48"

echo "== a leak: the customer passes on its other provider's routes =="
check "no leaks yet" has "show ip bgp leaks" "No route leaks"
frr cust "router bgp 65020" "no neighbor 10.85.1.2 local-role customer"; frrclear
wait_for 60 "the customer has no role any more; the session is up (not strict)" has "show ip bgp neighbors 10.85.1.20" "Local Role: provider" "Remote Role: undefined" "Established"
wait_for 60 "go refuses the provider's route from the customer and says why" has "show ip bgp leaks" "10.85.110.0/24 from 10.85.1.20 (AS 65020), not used" "it carries Only to Customer 65010 and our role is provider"
wait_for 30 "and the IPv6 one" has "show ip bgp leaks" "2001:db8:110::/48 from 10.85.1.20"
check "the customer's own route is still used" has "show ip bgp 10.85.120.0/24" "from 10.85.1.20"
check "the provider's route stays through the provider" has "show ip route 10.85.110.0" "10.85.1.10"
check "show ip bgp neighbors counts the leaks" has "show ip bgp neighbors 10.85.1.20" "Routes refused as leaks"
check "log: route leak refused" sh -c 'docker logs aspa-go 2>&1 | grep -q "route leak refused"'

echo "== role mismatch and strict mode =="
frr cust "router bgp 65020" "neighbor 10.85.1.2 local-role peer"; frrclear
wait_for 60 "a customer that says it is a peer: no session" notest 10.85.1.20
wait_for 30 "go names the reason" has "show ip bgp neighbors 10.85.1.20" "ole mismatch"
wait_for 60 "FRR got or sent NOTIFICATION Role Mismatch" frrhas cust "show bgp neighbors 10.85.1.2" "role mismatch"
frr cust "router bgp 65020" "neighbor 10.85.1.2 local-role customer"; frrclear
wait_for 120 "right role: session back" est 10.85.1.20
goconf "router bgp 65001" "neighbor 10.85.1.20 local-role provider strict-mode"
wait_for 90 "strict-mode with a neighbor that announces its role: up" has "show ip bgp neighbors 10.85.1.20" "Local Role: provider (strict-mode)" "Remote Role: customer" "Established"
frr cust "router bgp 65020" "no neighbor 10.85.1.2 local-role customer"; frrclear
wait_for 60 "strict-mode with a neighbor without a role: no session" notest 10.85.1.20
goconf "router bgp 65001" "neighbor 10.85.1.20 local-role provider"
frr cust "router bgp 65020" "neighbor 10.85.1.2 local-role customer"; frrclear
wait_for 120 "session back" est 10.85.1.20
wait_for 30 "no leaks left" has "show ip bgp leaks" "No route leaks"

echo "== ASPA records over RTR version 2 =="
check "the cache is synchronized in version 2" has "show ip bgp rpki servers" "synchronized" "RTR version 2, 3 ASPA records" "ASPA records in use: 3"
check "show the record of a customer" has "show ip bgp rpki aspa customer 65020" "65001 65010"
check "AS 0 means no provider" has "show ip bgp rpki aspa records" "none (AS 0)"
wait_for 30 "upstream: a customer's own route is valid" state 10.85.120.0/24 valid upstream
wait_for 30 "upstream: prepended path through the customer is valid" state 10.85.121.0/24 valid upstream
check "the prepended path is what FRR sent" has "show ip bgp rpki aspa route 10.85.121.0/24" "65020 65020 65020 65099"
wait_for 30 "downstream: the provider's own route is valid" state 10.85.110.0/24 valid downstream
wait_for 30 "downstream: missing records give unknown, with their AS numbers" has "show ip bgp rpki aspa route 10.85.111.0/24" "ASPA: unknown (downstream" "no ASPA record: 65098, 65097"
wait_for 30 "IPv6 paths are validated too" state 2001:db8:120::/48 valid upstream
check "show ip bgp shows the state" has "show ip bgp 10.85.121.0/24" "valid"

up_cust=$(established cust); up_prov=$(established prov)
queries() { docker logs aspa-cache2 2>&1 | grep -c "query version 2 type $1"; }
resets=$(queries 2)
file=records2 records "${base[@]}" "aspa 65099 65098" "aspa 65097 65099"
wait_for 20 "the record changes: the path is a leak now" state 10.85.121.0/24 invalid upstream
check "the failing hop is named" has "show ip bgp rpki aspa route 10.85.121.0/24" "AS 65099 does not list AS 65020 as a provider" "NOT an authorized provider"
check "downstream: neither 65097 nor 65010 is a customer of 65098: invalid" state 10.85.111.0/24 invalid downstream
check "only marked, still used" has "show ip bgp rpki aspa route 10.85.121.0/24" "10.85.121.0/24 from 10.85.1.20 (AS 65020), used"
check "it is listed as a leak" has "show ip bgp leaks" "10.85.121.0/24"
check "it was an incremental update (no new reset query)" test "$(queries 2)" = "$resets"
goconf "router bgp 65001" "bgp rpki aspa reject-invalid"
wait_for 20 "reject-invalid: the leaked route is gone" hasnot "show ip bgp" "10.85.121.0/24"
wait_for 20 "and withdrawn from the provider" frrnot prov "show bgp ipv4 unicast neighbors 10.85.1.2 routes" "10.85.121.0/24"
check "the kernel has no route for it" sh -c '! docker exec aspa-go ip route | grep -q 10.85.121.0/24'
check "other routes are still there" has "show ip bgp" "10.85.120.0/24" "10.85.110.0/24"
file=records2 records "${base[@]}" "aspa 65099 65020 65098" "aspa 65097 65098" "aspa 65098 0"
wait_for 20 "the record is repaired: the route is back without asking the neighbor" has "show ip bgp" "10.85.121.0/24"
wait_for 20 "downstream: 65097 up to 65098, a peering at the top, 65010 down: valid" state 10.85.111.0/24 valid downstream
file=records2 records "${base[@]}"
wait_for 20 "the record is withdrawn: unknown, used" has "show ip bgp rpki aspa route 10.85.121.0/24" "ASPA: unknown (upstream" "used"
goconf "route-map CUST permit 10" "match aspa unknown" "set local-preference 70" "route-map CUST permit 20" "router bgp 65001" "neighbor 10.85.1.20 route-map CUST in"
wait_for 20 "route-map match aspa unknown sets local preference 70" has "show ip bgp 10.85.121.0/24" "localpref 70"
check "a valid path is not matched" hasnot "show ip bgp 10.85.120.0/24" "localpref 70"
file=records2 records "${base[@]}" "aspa 65099 65020"
wait_for 20 "the record is back: the route-map runs again" hasnot "show ip bgp 10.85.121.0/24" "localpref 70"
check "no session was reset by any of this" test "$up_cust/$up_prov" = "$(established cust)/$(established prov)"

echo "== caches of older versions, several caches =="
goconf "router bgp 65001" "bgp rpki server tcp 10.85.1.41 port 3323 preference 2" "bgp rpki server tcp 10.85.1.42 port 3323 preference 3"
wait_for 30 "version 1 cache: tried with 2, agreed on 1" has "show ip bgp rpki servers" "RTR version 1, 0 ASPA records (ASPA needs version 2)"
check "the cache refused version 2 first" sh -c 'docker logs aspa-cache1 2>&1 | grep -q "query version 2 refused"'
wait_for 30 "version 0 cache that closes silently: agreed on 0" has "show ip bgp rpki servers" "RTR version 0, 0 ASPA records"
check "the preferred cache is still the one in use" has "show ip bgp rpki servers" "ASPA records in use: 3"
docker stop -t 1 aspa-cache2 >/dev/null
wait_for 30 "the version 2 cache stops: the next one is used, without ASPA records" has "show ip bgp rpki servers" "ASPA records in use: 0" "VRPs in use: 3"
wait_for 20 "paths become unknown, not invalid" state 10.85.121.0/24 unknown upstream
docker start aspa-cache2 >/dev/null
wait_for 40 "it is back: its records are used again" has "show ip bgp rpki servers" "ASPA records in use: 3"
wait_for 20 "and the path is valid" state 10.85.121.0/24 valid upstream

echo "== turning it off =="
goconf "router bgp 65001" "no bgp rpki aspa reject-invalid" "no bgp rpki aspa validate"
wait_for 20 "off" has "show ip bgp rpki aspa" "ASPA path validation is off"
wait_for 20 "no state on the routes" has "show ip bgp rpki aspa route 10.85.120.0/24" "ASPA validation is off"
wait_for 20 "the cache is asked in version 1 again" sh -c 'docker logs --since 30s aspa-cache2 2>&1 | grep -q "query version 1"'
check "still no session reset" test "$up_cust/$up_prov" = "$(established cust)/$(established prov)"
check "go-router log: no errors, no panic" sh -c '! docker logs aspa-go 2>&1 | grep -E "level=ERROR|ERROR|panic"'
check "caches got no error report from us" sh -c '! docker logs aspa-cache2 2>&1 | grep -q "reports error"'
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]
