#!/bin/bash
# The link-local address in IPv6 next hops (RFC 2545), against FRR: absent on iBGP sessions
# between loopbacks (nl-fa), where FRR would prefer it, find it on its own loopback and
# reject the route; present for directly connected neighbors (nl-fb), over an IPv6 and
# over an IPv4 session.
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image is
# built (docker compose build):  bash lab/nhlinklocal/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2 e; shift 2; e=$((SECONDS+t)); while :; do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; [ $SECONDS -ge $e ] && break; sleep 1; done; echo "  FAIL  $n"; fail=$((fail+1)); }
# path ROUTER PREFIX NEIGHBOR: the path FRR has from that neighbor, without blanks
path() { docker exec "$1" vtysh -c "show bgp ipv6 unicast $2 json" | tr -d ' \n' | sed 's/{"aspath"/\n&/g' | grep "\"peerId\":\"$3\""; }
# global, local: the next hops in it
global() { path "$1" "$2" "$3" | grep -q "\"ip\":\"$4\""; }
ll() { path "$1" "$2" "$3" | grep -q '"scope":"link-local"'; }
noll() { path "$1" "$2" "$3" | grep -q '"scope":"global"' && ! ll "$1" "$2" "$3"; }
used() { docker exec "$1" vtysh -c "show ipv6 route $2" | grep -q 'Known via "bgp".*best' && docker exec "$1" ip -6 route show "$2" | grep -q 'via'; }
export -f path global ll noll used
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== iBGP between loopbacks, IPv6 session =="
wait_for 60 "network: FRR has the route with our loopback as next hop" global nl-fa 2001:db8:a::/48 2001:db8:ff::2 2001:db8:ff::2
check "without a link-local address" noll nl-fa 2001:db8:a::/48 2001:db8:ff::2
wait_for 10 "FRR uses it and the kernel has it" used nl-fa 2001:db8:a::/48
wait_for 30 "next-hop-self: a route of the eBGP neighbor, with our loopback" global nl-fa 2001:db8:b::/48 2001:db8:ff::2 2001:db8:ff::2
check "without a link-local address" noll nl-fa 2001:db8:b::/48 2001:db8:ff::2
wait_for 10 "FRR uses it and the kernel has it" used nl-fa 2001:db8:b::/48
check "default-originate: without one" noll nl-fa ::/0 2001:db8:ff::2
echo "== iBGP between loopbacks, IPv4 session =="
wait_for 30 "network: our loopback's IPv6 address" global nl-fa 2001:db8:a::/48 192.0.2.2 2001:db8:ff::2
check "without a link-local address" noll nl-fa 2001:db8:a::/48 192.0.2.2

echo "== directly connected neighbors =="
wait_for 60 "IPv6 session: our address on the link" global nl-fb 2001:db8:a::/48 2001:db8:131::2 2001:db8:131::2
check "with the link-local address" ll nl-fb 2001:db8:a::/48 2001:db8:131::2
wait_for 30 "IPv4 session: our IPv6 address on the link" global nl-fb 2001:db8:a::/48 10.131.1.2 2001:db8:131::2
check "with the link-local address" ll nl-fb 2001:db8:a::/48 10.131.1.2
wait_for 10 "FRR uses the route" used nl-fb 2001:db8:a::/48

check "router log: no errors" sh -c '! docker logs nl-go 2>&1 | grep -E "level=ERROR|panic"'
if [ "$fail" != 0 ]; then
  for c in nl-fa nl-fb; do echo "---- $c"; docker exec $c vtysh -c "show bgp summary" -c "show bgp ipv6 unicast" -c "show bgp ipv6 unicast 2001:db8:a::/48" -c "show ipv6 route"; done
  docker logs nl-go 2>&1 | grep -E 'WARN|ERROR' | tail -20
fi
echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1 # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]
