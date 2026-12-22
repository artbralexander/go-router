#!/bin/bash
# Details of OSPF, OSPFv3 and IS-IS that only show with another implementation, against
# FRR in real kernels: opaque LSAs (traffic engineering, router information), forwarding
# addresses, prefixes that share a network address, route tags, an ASBR two areas away,
# type 7 LSAs that an FRR border router translates, and IS-IS with narrow metrics and
# without the three-way handshake.
#
#   fc --area 1-- go --core LAN, area 0 (and IS-IS)-- fa --area 2-- fd (ASBR)
#                 |              |                    |
#                 |           host .50 (no OSPF)      |
#                 +-- vrf red ------- NSSA area 3 ----+
#
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image
# is built (docker compose build):  bash lab/igpinterop/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
cat > /tmp/iio-fn.sh <<'FN'
go() { docker exec iio-go bgprouter cli -c "$1"; }
frr() { docker exec "iio-$1" vtysh -c "$2"; }
FN
export BASH_ENV=/tmp/iio-fn.sh
docker compose up -d --force-recreate >/dev/null 2>&1
sleep 3
for c in go fa fc fd host; do
	[ "$(docker inspect -f '{{.State.Running}}' iio-$c 2>/dev/null)" = true ] || { echo "iio-$c is not running:"; docker logs iio-$c 2>&1 | tail -5; exit 2; }
done

echo "== OSPFv2 with opaque LSAs in FRR's database =="
wait_for 90 "go-router: fa Full" bash -c 'go "show ip ospf neighbor" | grep -qi "10.87.0.3 .*full"'
wait_for 60 "FRR fa originates opaque LSAs (precondition)" bash -c 'frr fa "show ip ospf database" | grep -A9 "Area-Local Opaque-LSA (Area 0.0.0.0)" | grep -q "10.87.0.3"'
wait_for 30 "go-router's database shows fa's type 10 LSAs" bash -c 'go "show ip ospf database" | grep -A9 "Type-10 Area-Local Opaque" | grep -q "10.87.0.3"'
# FRR makes them only once it has an opaque-capable neighbor, so the first database
# exchange carried none: form the adjacency again
frr() { docker exec "iio-$1" vtysh -c "$2"; }
frr fa "clear ip ospf neighbor 10.87.0.2" >/dev/null 2>&1
sleep 3
check "FRR fa still has opaque LSAs (precondition)" bash -c 'frr fa "show ip ospf database" | grep -A9 "Area-Local Opaque-LSA (Area 0.0.0.0)" | grep -q "10.87.0.3"'
wait_for 60 "FRR fa: go-router Full again, with opaque LSAs in the database exchange" bash -c 'frr fa "show ip ospf neighbor" | grep -q "10.87.0.2 .*Full"'
wait_for 30 "go-router: fa Full again" bash -c 'go "show ip ospf neighbor" | grep -qi "10.87.0.3 .*full"'
wait_for 60 "FRR fc: Full with go-router in area 1" bash -c 'frr fc "show ip ospf neighbor" | grep -q "10.87.0.2 .*Full"'

echo "== forwarding addresses =="
wait_for 30 "FRR fa sets a forwarding address (precondition)" bash -c 'frr fa "show ip ospf database external 203.0.113.0" | grep -q "Forward Address: 10.87.1.50"'
wait_for 30 "go-router: 203.0.113.0/24 straight to the forwarding address, not through fa" bash -c 'docker exec iio-go ip route show 203.0.113.0/24 | grep -q "via 10.87.1.50 dev eth0"'
wait_for 10 "traffic to it arrives" docker exec iio-go ping -c2 -W1 203.0.113.1
wait_for 60 "OSPFv3: 2001:db8:f0::/48 straight to the forwarding address" bash -c 'docker exec iio-go ip -6 route show 2001:db8:f0::/48 | grep -q "via fd00:87:1::50 dev eth0"'
wait_for 10 "IPv6 traffic to it arrives" docker exec iio-go ping -6 -c2 -W1 2001:db8:f0::1
check "the route tag arrives (OSPF)" bash -c 'go "show ip route 203.0.113.0/24" | grep -qi "tag 77"'
check "the route tag arrives (OSPFv3)" bash -c 'go "show ipv6 route 2001:db8:f0::/48" | grep -qi "tag 77"'

echo "== prefixes that share a network address =="
for m in 10 16 24; do
	wait_for 30 "FRR fa has go-router's 10.64.0.0/$m" bash -c "frr fa 'show ip route 10.64.0.0/$m' | grep -q 'Known via \"ospf\"'"
	wait_for 30 "FRR fc has go-router's 10.64.0.0/$m" bash -c "frr fc 'show ip route 10.64.0.0/$m' | grep -q 'Known via \"ospf\"'"
done
for m in 12 16 24; do
	wait_for 30 "go-router has fa's 10.80.0.0/$m" bash -c "docker exec iio-go ip route show 10.80.0.0/$m | grep -q 'via 10.87.1.3'"
done
check "FRR fa: go-router's tag 640" bash -c 'frr fa "show ip ospf database external 10.64.0.0" | grep -q "External Route Tag: 640"'

echo "== an ASBR two areas away =="
wait_for 60 "go-router: fd's 192.0.2.0/24 via fa" bash -c 'docker exec iio-go ip route show 192.0.2.0/24 | grep -q "via 10.87.1.3"'
wait_for 30 "FRR fc: 192.0.2.0/24 via go-router" bash -c 'frr fc "show ip route 192.0.2.0/24" | grep -q "10.87.2.2"'
wait_for 60 "go-router: fd's 2001:db8:ee::/48" bash -c 'docker exec iio-go ip -6 route show 2001:db8:ee::/48 | grep -q "dev eth0"'
wait_for 30 "FRR fc: an Inter-Area-Router LSA for fd from go-router" bash -c 'frr fc "show ipv6 ospf6 database inter-router" | grep -q "10.87.0.2"'
wait_for 30 "FRR fc: 2001:db8:ee::/48 over OSPFv3" bash -c 'frr fc "show ipv6 route 2001:db8:ee::/48" | grep -q "Known via \"ospf6\""'
wait_for 30 "FRR fc reaches fd's loopback through both border routers" docker exec iio-fc ping -c2 -W1 -I 10.87.100.4 10.87.100.5
wait_for 30 "the same over IPv6" docker exec iio-fc ping -6 -c2 -W1 -I 2001:db8:100::4 2001:db8:100::5

echo "== type 7 LSAs of a VRF instance, translated by FRR =="
wait_for 60 "vrf red: fa Full (OSPF)" bash -c 'go "show ip ospf vrf red neighbor" | grep -qi "10.87.0.3 .*full"'
wait_for 60 "vrf red: fa Full (OSPFv3)" bash -c 'go "show ipv6 ospf vrf red neighbor" | grep -qi "10.87.0.3.*full"'
# FRR 10.2.1 loses a translated LSA when adjacencies change while it translates: fa has the
# type 5 and fd does not get it (OSPFv2), or fd has it but not yet a route to the forwarding
# address and never looks again (OSPFv3). So withdraw the prefixes and announce them again
# once everything has converged, which also shows that a withdrawal is translated.
wait_for 60 "FRR fd: routes to the forwarding addresses" bash -c 'frr fd "show ip route 10.87.4.0/24" | grep -q "Known via \"ospf\"" && frr fd "show ipv6 route fd00:87:4::/64" | grep -q "Known via \"ospf6\""'
red() { docker exec iio-go bgprouter cli -c "configure terminal" -c "router ospf 2 vrf red" -c "$1" -c "exit" -c "ipv6 router ospf 2 vrf red" -c "$1" -c "end" >/dev/null 2>&1; }
red "no redistribute static"
wait_for 60 "FRR: the withdrawn prefixes are gone from fa and fd" bash -c 'for r in fa fd; do ! frr $r "show ip route 198.51.100.0/24" | grep -q "Known via" && ! frr $r "show ipv6 route 2001:db8:51::/48" | grep -q "Known via" || exit 1; done'
red "redistribute static"
# fa still lists the flushed LSA at its maximum age (3600): the new one must be newer than that
wait_for 9 "FRR fa takes the type 7 LSA announced again at once" bash -c 'frr fa "show ip ospf database nssa-external 198.51.100.0" | grep "LS age" | grep -qv 3600'
wait_for 60 "FRR fd: 198.51.100.0/24, translated by fa" bash -c 'frr fd "show ip route 198.51.100.0/24" | grep -q "Known via \"ospf\""'
wait_for 60 "FRR fd: 2001:db8:51::/48, translated by fa" bash -c 'frr fd "show ipv6 route 2001:db8:51::/48" | grep -q "Known via \"ospf6\""'
wait_for 30 "go-router's default instance learns it back from fa with its tag" bash -c 'go "show ip route 198.51.100.0/24" | grep -qi "tag 5100"'

echo "== IS-IS: narrow metrics, link metric 100, no three-way handshake in FRR =="
wait_for 60 "go-router: fa Up" bash -c 'go "show isis neighbors" | grep -qE "eth0 +10.87.1.3 +UP"'
wait_for 30 "FRR fa: go-router Up" bash -c 'frr fa "show isis neighbor" | grep -q "Up"'
wait_for 30 "go-router: 10.87.200.3/32 over IS-IS" bash -c 'docker exec iio-go ip route show 10.87.200.3 | grep -q "via 10.87.1.3 dev eth0"'
wait_for 30 "FRR fa: 10.87.200.2/32 over IS-IS" bash -c 'frr fa "show ip route 10.87.200.2/32" | grep -q "Known via \"isis\""'
check "traffic between the two" docker exec iio-go ping -c2 -W1 -I 10.87.200.2 10.87.200.3

check "FRR fa: no O-bit warning about go-router's hellos" bash -c '! docker logs iio-fa 2>&1 | grep -q "O-bit abuse"'
check "go-router log: no error" bash -c '! docker logs iio-go 2>&1 | grep -iE "fib install failed|invalid gateway|level=ERROR"'
check "FRR logs: no crash" bash -c 'for c in fa fc fd; do docker logs iio-$c 2>&1 | grep -iE "crashed|assert|SIGSEGV" && exit 1; done; exit 0'
echo; echo "passed: $pass  failed: $fail"
rm -f /tmp/iio-fn.sh
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1 # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]
