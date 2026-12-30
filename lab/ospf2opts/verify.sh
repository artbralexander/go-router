#!/bin/bash
# The options of ospf2_opts.go against FRR in real kernels: prefix suppression, max-metric
# options, the cost of a range, RFC 1583 path preference, a key chain on a virtual link, limits, TTL security (with a
# second bgprouter: FRR has none for OSPF), database filter, shutdown and multi-area adjacencies.
#
#   fa (FRR) --area 0, broadcast-- go --area 1, broadcast-- fd (FRR, DR, area 3 behind it)
#                                  |
#                                  +--area 0, point-to-point-- gb (bgprouter)
#
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image is
# built (docker compose build):  bash lab/ospf2opts/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=2)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 2; done; echo "  FAIL  $n"; fail=$((fail+1)); }
fn=$(mktemp)
cat > "$fn" <<'FN'
go() { docker exec o2o-go bgprouter cli -c "$1"; }
gb() { docker exec o2o-gb bgprouter cli -c "$1"; }
conf() { local r=$1; shift; { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | docker exec -i "o2o-$r" bgprouter cli; }
frr() { docker exec "o2o-$1" vtysh -c "$2"; }
frrconf() { local r=$1 a=(-c "configure terminal"); shift; for l in "$@"; do a+=(-c "$l"); done; docker exec "o2o-$r" vtysh "${a[@]}"; }
has() { frr "$1" "show ip route $2" | grep 'Known via "ospf"'; }
gone() { ! has "$1" "$2"; }
gbhas() { docker exec o2o-gb ip route show "$1" | grep "proto ospf"; }
gbgone() { ! gbhas "$1"; }
sum() { frr fa "show ip ospf database summary $1 adv-router 10.76.0.2"; }     # go's type 3 LSA
rangecost() { has fa 10.76.30.0/24 | grep "metric $1,"; } # fa's cost: the summary's and 10; its LSA may have another ID (RFC 2328 appendix E)
full() { go "show ip ospf neighbor" | grep "$1 .*FULL"; }                      # go's neighbor
up() { frr "$1" "show ip ospf neighbor json" | tr -d ' \n' | grep -o '"upTimeInMsec":[0-9]*' | cut -d: -f2 | sort -n | tail -1; }
FN
. "$fn"
export BASH_ENV=$fn
docker compose up -d --force-recreate >/dev/null 2>&1
sleep 3
for c in go gb fa fd; do
	[ "$(docker inspect -f '{{.State.Running}}' o2o-$c 2>/dev/null)" = true ] || { echo "o2o-$c is not running:"; docker logs o2o-$c 2>&1 | tail -5; exit 2; }
done

echo "== before =="
for r in 10.76.0.3 10.76.0.5 10.76.0.6; do wait_for 90 "go: $r Full" full $r; done
wait_for 40 "FRR fa has every link" bash -c 'has fa 10.76.2.0/24 && has fa 10.76.3.0/24 && has fa 10.76.100.5/32 && has fa 10.76.100.6/32'
wait_for 20 "FRR fd too" bash -c 'has fd 10.76.1.0/24 && has fd 10.76.3.0/24'
ufa=$(up fa); ufd=$(up fd); t0=$SECONDS

echo "== prefix suppression =="
conf go "router ospf 1" "prefix-suppression" >/dev/null
conf gb "router ospf 1" "prefix-suppression" >/dev/null
wait_for 30 "FRR fa loses the point-to-point link" gone fa 10.76.3.0/24
wait_for 30 "FRR fd loses the broadcast link, whose DR is go" gone fd 10.76.1.0/24
check "go's network LSA has the mask /32" bash -c 'frr fa "show ip ospf database network self-originate" >/dev/null; frr fa "show ip ospf database network 10.76.1.2" | grep -q "Network Mask: /32"'
check "and no host route for it" bash -c 'gone fd 10.76.1.2/32 && gbgone 10.76.1.2'
check "FRR fd's link is there still: its DR is FRR" has fa 10.76.2.0/24
frrconf fd "interface eth1" "ip ospf prefix-suppression" >/dev/null
wait_for 30 "FRR as DR suppresses it: gone at fa and gb" bash -c 'gone fa 10.76.2.0/24 && gbgone 10.76.2.0/24 && gbgone 10.76.2.5'
wait_for 20 "loopbacks stay" bash -c 'has fa 10.76.100.5/32 && has fa 10.76.100.6/32 && has fd 10.76.100.3/32 && gbhas 10.76.100.5'
wait_for 20 "traffic between loopbacks: fa to fd" docker exec o2o-fa ping -c1 -W1 -I 10.76.100.3 10.76.100.5
conf go "interface eth0" "ip ospf prefix-suppression disable" >/dev/null
wait_for 30 "disable on the interface: fd has the link again" has fd 10.76.1.0/24
conf go "interface eth0" "no ip ospf prefix-suppression" "router ospf 1" "no prefix-suppression" >/dev/null
conf gb "router ospf 1" "no prefix-suppression" >/dev/null
frrconf fd "interface eth1" "no ip ospf prefix-suppression" >/dev/null
wait_for 30 "off: everything is back" bash -c 'has fa 10.76.2.0/24 && has fa 10.76.3.0/24 && has fd 10.76.1.0/24'

echo "== max-metric options =="
conf go "router ospf 1" "max-metric router-lsa external-lsa 5000 include-stub summary-lsa 6000" >/dev/null
wait_for 30 "summary-lsa: FRR fa" bash -c 'sum 10.76.100.5 | grep -q "Metric: 6000"'
wait_for 10 "external-lsa: FRR fa" bash -c 'frr fa "show ip ospf database external 192.0.2.0" | grep -q "Metric: 5000"'
wait_for 10 "include-stub: every link of go has 65535" bash -c 'o=$(frr fa "show ip ospf database router 10.76.0.2" | grep "TOS 0 Metric"); echo "$o" | grep -q 65535 && ! echo "$o" | grep -v 65535'
conf go "router ospf 1" "no max-metric router-lsa" >/dev/null
wait_for 30 "off: the usual metrics" bash -c 'sum 10.76.100.5 | grep -q "Metric: 10$" && frr fa "show ip ospf database external 192.0.2.0" | grep -q "Metric: 20"'

echo "== cost of a range =="
conf go "router ospf 1" "area 0.0.0.1 range 10.76.30.0 255.255.255.0" >/dev/null
wait_for 30 "a range has the highest cost of its parts" bash -c 'rangecost 70'
# FRR 10.2.1 as the far end of a virtual link crashes in its SPF (signal 11) when this range
# covers its networks, with FRR in place of go-router too (2 of 3 runs): FRR's bug
conf go "router ospf 1" "no area 0.0.0.1 range 10.76.30.0 255.255.255.0" >/dev/null
wait_for 30 "without the range: its parts" bash -c 'gone fa 10.76.30.0/24 && has fa 10.76.30.0/25 && has fa 10.76.30.128/25'

echo "== key chain on a virtual link =="
check "area 3 is not reachable yet" gone fa 10.76.40.0/24
frrconf fd "router ospf" "area 0.0.0.1 virtual-link 10.76.0.2" "area 0.0.0.1 virtual-link 10.76.0.2 hello-interval 2 dead-interval 8" "area 0.0.0.1 virtual-link 10.76.0.2 authentication key-chain VL" >/dev/null
conf go "router ospf 1" "area 0.0.0.1 virtual-link 10.76.0.5" "area 0.0.0.1 virtual-link 10.76.0.5 hello-interval 2 dead-interval 8" >/dev/null
sleep 12
check "not without the key" bash -c '! go "show ip ospf virtual-links" | grep -q FULL'
conf go "router ospf 1" "area 0.0.0.1 virtual-link 10.76.0.5 authentication key-chain VL" >/dev/null
wait_for 60 "Full with it" bash -c 'go "show ip ospf virtual-links" | grep -q FULL && frr fd "show ip ospf neighbor" | grep -q "10.76.0.2 .*Full.*VLINK"'
wait_for 30 "FRR fa has area 3" has fa 10.76.40.0/24

echo "== limits =="
conf go "router ospf 1" "redistribute maximum-prefix 2" >/dev/null
wait_for 30 "redistribute maximum-prefix 2: one of three goes" bash -c '[ $(for p in 0 64 128; do has fa 192.0.2.$p/26; done | wc -l) = 2 ]'
check "show ip ospf says so" bash -c 'go "show ip ospf" | grep -q "redistributed prefixes 2, exceeded"'
conf go "router ospf 1" "no redistribute maximum-prefix" >/dev/null
wait_for 30 "off: all three" bash -c '[ $(for p in 0 64 128; do has fa 192.0.2.$p/26; done | wc -l) = 3 ]'
conf gb "router ospf 1" "max-lsa 3" >/dev/null
wait_for 90 "max-lsa 3 on gb: OSPF stops after a minute" bash -c 'gb "show ip ospf" | grep -q "Max-lsa exceeded" && ! full 10.76.0.6'
conf gb "router ospf 1" "max-lsa 1000" >/dev/null
gb "clear ip ospf process" >/dev/null
wait_for 60 "a higher limit and clear ip ospf process: Full" full 10.76.0.6

echo "== TTL security =="
conf go "interface eth2" "ip ospf ttl-security" >/dev/null
wait_for 20 "gb sends with TTL 1: dropped" bash -c '! full 10.76.0.6'
conf gb "router ospf 1" "ttl-security all-interfaces" >/dev/null
wait_for 60 "both ends: Full" bash -c 'full 10.76.0.6 && gb "show ip ospf neighbor" | grep -q "10.76.0.2 .*FULL"'
check "show ip ospf interface" bash -c 'go "show ip ospf interface eth2" | grep -q "ttl-security hops 1"'

echo "== database filter and shutdown =="
conf gb "router ospf 1" "redistribute static" >/dev/null
wait_for 30 "FRR fa has gb's externals (precondition)" has fa 198.51.100.0/26
conf go "interface eth0" "ip ospf database-filter all out" >/dev/null
conf gb "ip route 198.51.100.192 255.255.255.192 Null0" >/dev/null
wait_for 30 "database-filter: go learns a new one (precondition)" bash -c 'go "show ip route 198.51.100.192/26" | grep -qi ospf'
sleep 5
check "and does not tell fa" gone fa 198.51.100.192/26
conf go "interface eth0" "no ip ospf database-filter all out" >/dev/null
el=$(( (SECONDS - t0) * 1000 ))
for r in fa fd; do
	b=u$r; n=$(up $r)
	check "none of this reset the adjacency with $r (${!b} + $el -> $n ms)" test "${n:-0}" -gt $(( ${!b} + el - 6000 ))
done
conf go "interface eth0" "ip ospf shutdown" >/dev/null
wait_for 5 "ip ospf shutdown: fa knows before its dead interval" bash -c '! frr fa "show ip ospf neighbor" | grep -q "10.76.0.2 .*Full"'
conf go "interface eth0" "no ip ospf shutdown" >/dev/null
wait_for 60 "back: fa has every route, the filtered one too" bash -c 'has fa 198.51.100.192/26 && has fa 10.76.40.0/24'
conf go "router ospf 1" "shutdown" >/dev/null
wait_for 30 "router shutdown: no neighbors, no routes" bash -c '! frr fd "show ip ospf neighbor" | grep -q Full && ! docker exec o2o-go ip route | grep -q "proto ospf"'
conf go "router ospf 1" "no shutdown" >/dev/null
wait_for 90 "no shutdown: every route again" bash -c 'has fa 10.76.40.0/24 && has fa 10.76.100.6/32 && has fd 192.0.2.128/26 && gbhas 10.76.100.3'
wait_for 20 "traffic fa to area 3" docker exec o2o-fa ping -c1 -W1 -I 10.76.100.3 10.76.40.1

echo "== RFC 1583 path preference =="
# go and fa get a second link, a VLAN on the first one, in area 1 and ten times as dear. Each
# is an AS boundary router for the other, reachable through both areas.
docker exec o2o-fa sh -c 'ip link add link eth0 name eth0.9 type vlan id 9 && ip addr add 10.76.9.3/24 dev eth0.9 && ip link set eth0.9 up'
frrconf fa "interface eth0.9" "ip ospf area 0.0.0.1" "ip ospf cost 100" "ip ospf hello-interval 2" "ip ospf dead-interval 8" \
	"interface dum0" "ip address 203.0.113.1/26" "router ospf" "redistribute connected" >/dev/null
conf go "interface eth0.9" "encapsulation dot1q 9" "ip address 10.76.9.2 255.255.255.0" "ip ospf 1 area 0.0.0.1" "ip ospf cost 100" "ip ospf hello-interval 2" "ip ospf dead-interval 8" >/dev/null
wait_for 60 "Full over both links" bash -c '[ $(go "show ip ospf neighbor" | grep -c "10.76.0.3 .*FULL") = 2 ]'
govia() { docker exec o2o-go ip route show 203.0.113.0/26 | grep "via $1 "; }
favia() { has fa 192.0.2.0/26 && frr fa "show ip route 192.0.2.0/26" | grep "\* $1,"; }
export -f govia favia
wait_for 30 "FRR fa, whose default is the RFC 2328 rule, takes area 1: its LSAs are there (precondition)" favia 10.76.9.2
sleep 3
wait_for 30 "go: compatible rfc1583 is the default: the cheaper path, through the backbone" govia 10.76.1.3
check "show ip ospf says so" bash -c 'go "show ip ospf" | grep -q "RFC1583 compatibility enabled"'
frrconf fa "router ospf" "ospf rfc1583compatibility" >/dev/null
wait_for 30 "FRR fa with rfc1583compatibility: the same" favia 10.76.1.2
conf go "router ospf 1" "no compatible rfc1583" >/dev/null
wait_for 30 "go: no compatible rfc1583: through area 1" govia 10.76.9.3
check "show ip ospf says so" bash -c 'go "show ip ospf" | grep -q "RFC1583 compatibility disabled"'
frrconf fa "router ospf" "no ospf rfc1583compatibility" >/dev/null
wait_for 30 "FRR fa without: the same" favia 10.76.9.2
conf go "router ospf 1" "compatible rfc1583" >/dev/null
wait_for 30 "go: and back" govia 10.76.1.3

echo "== multi-area adjacency =="
# gb is in area 0 only: without an adjacency in area 1 it has the networks of area 1 from go's
# summaries, with one from the routers of the area.
gbintra() { gb "show ip ospf database router" | grep -A200 "(Area 0.0.0.1)" | grep "10.76.0.5"; }
nbrs() { go "show ip ospf neighbor" | grep -c "$1 .*FULL"; }
export -f gbintra nbrs
check "gb has no LSA of area 1 yet" bash -c '! gbintra'
conf go "interface eth2" "ip ospf multi-area 1 cost 7" >/dev/null
conf gb "interface eth2" "ip ospf multi-area 1 cost 7" >/dev/null
wait_for 60 "two adjacencies with gb over one link" bash -c '[ $(nbrs 10.76.0.6) = 2 ]'
wait_for 30 "gb has the routers of area 1" gbintra
check "show ip ospf interface names it" bash -c 'go "show ip ospf interface eth2" | grep -qi "multi-area"'
# between loopbacks: Docker drops packets to an address of another of its networks
wait_for 20 "traffic gb to area 1" docker exec o2o-gb ping -c1 -W1 -I 10.76.100.6 10.76.100.5
wait_for 20 "FRR fd sees the link in area 1, with the neighbor's address" bash -c 'frr fd "show ip ospf database router 10.76.0.2" | grep -A1 "Neighboring Router ID: 10.76.0.6" | grep -q "10.76.3.6"'
conf go "interface eth2" "no ip ospf multi-area 1" >/dev/null
wait_for 20 "taken back at one end: one adjacency stays" bash -c '[ $(nbrs 10.76.0.6) = 1 ] && gb "show ip ospf neighbor" | grep -c FULL | grep -qx 1'
conf gb "interface eth2" "no ip ospf multi-area 1" >/dev/null
# the other end may be an ordinary point-to-point interface of the area: FRR
frrconf fa "interface eth0.9" "ip ospf network point-to-point" >/dev/null
conf go "interface eth0.9" "ip ospf network point-to-point" "ip ospf 1 area 0" "ip ospf multi-area 1" >/dev/null
wait_for 60 "FRR fa, in area 1 on that link: Full" bash -c 'go "show ip ospf neighbor detail" | grep -A6 "10.76.0.3" | grep -q "0.0.0.1" && [ $(nbrs 10.76.0.3) = 2 ]'
conf go "router ospf 1" "no compatible rfc1583" >/dev/null
wait_for 30 "FRR fa routes through it" favia 10.76.9.2
wait_for 30 "and go too" govia 10.76.9.3
conf go "router ospf 1" "compatible rfc1583" >/dev/null

check "logs: no error of the kernel, no panic" bash -c '! { docker logs o2o-go; docker logs o2o-gb; } 2>&1 | grep -iE "fib install failed|panic"'
check "FRR logs: no crash" bash -c 'for c in fa fd; do docker logs o2o-$c 2>&1 | grep -iE "crashed|assert|SIGSEGV|received signal" && exit 1; done; exit 0'
echo; echo "passed: $pass  failed: $fail"
rm -f "$fn"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1 # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]
