#!/bin/bash
# Firewall against a real kernel and FRR: with "input-policy drop" the router still runs
# BGP, OSPF and BFD with its peer and nothing else gets in; rules change without
# resetting sessions; removing the firewall removes its tables. Then IOS-style NAT.
# Run from the repo root in Git Bash (needs the bgplab-gorouter image):
#   docker build -t bgplab-gorouter . && bash lab/firewall/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
cli() { docker exec fw-go bgprouter cli "$@"; }
cfg() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; cli "${a[@]}" -c end; }
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== input-policy drop: configured protocols work =="
wait_for 90 "BGP Established" sh -c 'docker exec fw-fa vtysh -c "show bgp summary json" | grep -q "\"state\":\"Established\""'
wait_for 90 "OSPF neighbor Full" sh -c 'docker exec fw-fa vtysh -c "show ip ospf neighbor" | grep -q Full'
wait_for 60 "BFD up" sh -c 'docker exec fw-fa vtysh -c "show bfd peers" | grep -q "Status: up"'
check "the BGP rule names the neighbor" sh -c 'docker exec fw-go nft list table inet bgprouter | grep -q "ip saddr 10.96.1.3 tcp dport 179 counter"'
check "rules count packets" sh -c 'docker exec fw-go nft list table inet bgprouter | grep -q "counter packets [1-9]"'
check "show firewall prints the ruleset" sh -c 'docker exec fw-go bgprouter cli -c "show firewall" | grep -q "policy drop"'

echo "== nothing else gets in =="
docker exec -d fw-go sh -c 'while true; do echo open | nc -l -p 9999; done'
docker exec fw-fa ip addr add 10.96.1.50/24 dev eth0
sleep 1
check "the peer reaches BGP from its configured address" docker exec fw-fa nc -w 3 -z -s 10.96.1.3 10.96.1.2 179
check "BGP is closed to any other address" sh -c '! docker exec fw-fa nc -w 3 -z -s 10.96.1.50 10.96.1.2 179'
check "an unconfigured port is closed" sh -c '! docker exec fw-fa nc -w 3 -z 10.96.1.2 9999'

echo "== rules change on the running router =="
pid() { docker exec fw-go pidof bgprouter; }
starts() { docker logs fw-go 2>&1 | grep -c 'router started'; }
downs() { docker logs fw-go 2>&1 | grep -c 'session down'; }
before_starts=$(starts); before_downs=$(downs)
cfg firewall "rule input accept proto tcp dport 9999" >/dev/null
check "a new accept rule opens the port" docker exec fw-fa nc -w 3 -z 10.96.1.2 9999
cfg firewall "rule input drop proto icmp log comment no ping" >/dev/null
check "a drop rule blocks ping" sh -c '! docker exec fw-fa ping -c1 -W2 10.96.1.2'
check "the drop rule counted it and logs" sh -c 'docker exec fw-go nft list table inet bgprouter | grep -E "log prefix \"fw drop: \" counter packets [1-9]"'
check "BGP session was not reset" [ "$(downs)" = "$before_downs" ]
check "the router did not restart" [ "$(starts)" = "$before_starts" ]
echo "== removing the firewall =="
cfg "no firewall" >/dev/null
check "its tables are gone" sh -c '! docker exec fw-go nft list tables | grep -q bgprouter'
check "the port is open again from anywhere" docker exec fw-fa nc -w 3 -z -s 10.96.1.50 10.96.1.2 179
check "BGP still Established" sh -c 'docker exec fw-fa vtysh -c "show bgp summary json" | grep -q "\"state\":\"Established\""'
check "go-router log: no errors" sh -c '! docker logs fw-go 2>&1 | grep -E "level=ERROR"'
echo "== NAT, configured as on IOS =="
for mode in plain vrf; do
  out=$(docker run -i --rm --network none --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN --security-opt apparmor:unconfined \
    --sysctl net.ipv4.ip_forward=1 --entrypoint sh bgplab-gorouter -s $mode 2>/dev/null < nat-inside.sh)
  echo "$out"
  pass=$((pass + $(echo "$out" | grep -c '  PASS'))); fail=$((fail + $(echo "$out" | grep -c '  FAIL')))
  check "$mode: the NAT checks ran" [ "$(echo "$out" | grep -c 'PASS\|FAIL')" = 10 ]
done
echo "== zone firewall, access lists, reverse path (zones.sh) =="
for mode in plain vrf; do
  out=$(docker run -i --rm --network none --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN --security-opt apparmor:unconfined \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv4.tcp_l3mdev_accept=1 \
    --entrypoint sh bgplab-gorouter -s $mode 2>/dev/null < zones.sh)
  echo "$out"
  pass=$((pass + $(echo "$out" | grep -c '  PASS'))); fail=$((fail + $(echo "$out" | grep -c '  FAIL')))
  check "$mode: the zone checks ran" [ "$(echo "$out" | grep -c 'PASS\|FAIL')" = 36 ]
done
echo "== limits, extension headers, DNS-name groups (limits.sh) =="
root=$(cd ../.. && pwd); command -v cygpath >/dev/null && root=$(cygpath -m "$root")
docker run --rm -v "$root:/src" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
  go build -trimpath -o lab/fwaccel/probe.bin ./lab/fwaccel/probe
out=$(docker run -i --rm --privileged --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
  -v "$root/lab:/lab:ro" -e PROBE=/lab/fwaccel/probe.bin --entrypoint sh bgplab-gorouter -s 2>/dev/null < limits.sh)
echo "$out"
pass=$((pass + $(echo "$out" | grep -c '  PASS'))); fail=$((fail + $(echo "$out" | grep -c '  FAIL')))
check "the limits checks ran" sh -c "echo \"\$0\" | grep -q 'LIMITS DONE'" "$out"
echo "== SYN proxy (synproxy.sh) =="
out=$(docker run -i --rm --privileged --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
  -v "$root/lab:/lab:ro" -e PROBE=/lab/fwaccel/probe.bin --entrypoint sh bgplab-gorouter -s 2>/dev/null < synproxy.sh)
echo "$out"
pass=$((pass + $(echo "$out" | grep -c '  PASS'))); fail=$((fail + $(echo "$out" | grep -c '  FAIL')))
check "the SYN proxy checks ran" sh -c "echo \"\$0\" | grep -q 'SYNPROXY DONE'" "$out"
echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1  # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]
