#!/bin/bash
# OSPF point-to-multipoint, point-to-multipoint non-broadcast and NBMA networks, BGP peer
# templates and BGP long-lived graceful restart (RFC 9494) against FRR 10.2.1.
# LDP session protection is not here: LDP cannot run in Docker (no kernel MPLS); it is
# covered by TestLDPSessionProtectionLab.
# Run from the repo root in Git Bash, in your private Docker daemon:  bash lab/protocols4/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
goconf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | docker exec -i p4-go bgprouter cli >/dev/null; }
frr() { local r=$1; shift; local a=(-c "conf t"); for l in "$@"; do a+=(-c "$l"); done; docker exec "p4-$r" vtysh "${a[@]}" >/dev/null 2>&1; }
gofull() { [ "$(docker exec p4-go bgprouter cli -c 'show ip ospf neighbor' | grep -ci full)" = 2 ]; }
frrfull() { docker exec "p4-$1" vtysh -c "show ip ospf neighbor" | grep "10.89.0.9" | grep -qi "full$2"; }
goroute() { docker exec p4-go bgprouter cli -c "show ip route" | grep -q "$1"; }
frrospf() { docker exec "p4-$1" vtysh -c "show ip route $2" | grep -q 'Known via "ospf"'; }
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== OSPF point-to-multipoint (vs FRR ospfd) =="
wait_for 120 "go-router: both FRR neighbors Full" gofull
wait_for 30 "FRR fa: go-router Full" frrfull fa ""
check "go: no DR on the interface, type point-to-multipoint" sh -c 'out=$(docker exec p4-go bgprouter cli -c "show ip ospf interface"); echo "$out" | grep -qi "point-to-multipoint" && ! echo "$out" | grep -q "Designated Router 10.89.1"'
wait_for 30 "go: FRR loopbacks learned" sh -c 'docker exec p4-go bgprouter cli -c "show ip route" | grep -q "10.89.9.1/32" && docker exec p4-go bgprouter cli -c "show ip route" | grep -q "10.89.9.2/32"'
wait_for 30 "go: host routes to the neighbors (10.89.1.3/32, 10.89.1.4/32)" sh -c 'docker exec p4-go bgprouter cli -c "show ip route" | grep -q "10.89.1.3/32" && docker exec p4-go bgprouter cli -c "show ip route" | grep -q "10.89.1.4/32"'
wait_for 30 "FRR fa: host route to go-router 10.89.1.2/32 by OSPF" frrospf fa 10.89.1.2/32
wait_for 30 "FRR fa: go-router loopback by OSPF" frrospf fa 10.89.9.9/32
check "FRR sees go's router LSA: point-to-point links and a /32 stub" sh -c 'out=$(docker exec p4-fa vtysh -c "show ip ospf database router 10.89.0.9"); echo "$out" | grep -q "another Router (point-to-point)" && echo "$out" | grep -A1 "(Link ID) Net: 10.89.1.2" | grep -q "255.255.255.255"'

echo "== OSPF non-broadcast (NBMA): unicast hellos to configured neighbors, DR election =="
goconf "router ospf 1" "neighbor 10.89.1.3 priority 1" "neighbor 10.89.1.4 priority 1 poll-interval 10" "interface eth0" "ip ospf network non-broadcast"
frr fa "router ospf" "neighbor 10.89.1.2 priority 1" "neighbor 10.89.1.4 priority 1" "interface eth0" "ip ospf network non-broadcast"
frr fb "router ospf" "neighbor 10.89.1.2 priority 1" "neighbor 10.89.1.3 priority 1" "interface eth0" "ip ospf network non-broadcast"
check "running-config has the neighbor lines" sh -c 'docker exec p4-go bgprouter cli -c "show running-config" | grep -q "^ neighbor 10.89.1.4 priority 1 poll-interval 10$"'
wait_for 120 "go-router: both neighbors Full on NBMA" gofull
wait_for 60 "FRR fa: go-router Full as DR or Backup" sh -c 'docker exec p4-fa vtysh -c "show ip ospf neighbor" | grep 10.89.0.9 | grep -qiE "full/(DR|Backup)"'
check "FRR fa: interface type NBMA" sh -c 'docker exec p4-fa vtysh -c "show ip ospf interface eth0" | grep -q "Network Type NBMA"'
check "go: type non-broadcast with a DR" sh -c 'out=$(docker exec p4-go bgprouter cli -c "show ip ospf interface"); echo "$out" | grep -qi "non-broadcast" && echo "$out" | grep -qE "Designated Router.*10\.89\.1\.|DR 10\.89\.1\."'
wait_for 60 "go: FRR loopbacks over NBMA" sh -c 'docker exec p4-go bgprouter cli -c "show ip route" | grep -q "10.89.9.1/32" && docker exec p4-go bgprouter cli -c "show ip route" | grep -q "10.89.9.2/32"'
wait_for 30 "FRR fb: go-router loopback over NBMA" frrospf fb 10.89.9.9/32

echo "== OSPF point-to-multipoint non-broadcast =="
goconf "interface eth0" "ip ospf network point-to-multipoint non-broadcast"
frr fa "interface eth0" "ip ospf network point-to-multipoint non-broadcast"
frr fb "interface eth0" "ip ospf network point-to-multipoint non-broadcast"
wait_for 120 "go-router: both neighbors Full (p2mp non-broadcast)" gofull
wait_for 60 "FRR fa: host route to go-router again" frrospf fa 10.89.1.2/32
wait_for 30 "go: FRR loopbacks" sh -c 'docker exec p4-go bgprouter cli -c "show ip route" | grep -q "10.89.9.2/32"'

echo "== BGP peer templates (vs FRR bgpd) =="
est() { docker exec p4-go bgprouter cli -c "show ip bgp summary" | awk -v a="$1" '$1==a{print $7}' | grep -qE '^[0-9]+$'; }
wait_for 90 "session with fa (remote-as from template FA)" est 10.89.1.3
wait_for 30 "session with fb" est 10.89.1.4
check "FRR fa: hold time 9 from the inherited template FRR" sh -c 'docker exec p4-fa vtysh -c "show bgp neighbors 10.89.1.2" | grep -q "Hold time is 9 seconds"'
check "show ip bgp neighbors names the templates" sh -c 'out=$(docker exec p4-go bgprouter cli -c "show ip bgp neighbors 10.89.1.3"); echo "$out" | grep -q "Inherits from template FA for session parameters" && echo "$out" | grep -q "Inherits from template OUT for policy parameters"'
check "show ip bgp template peer-session FA: inherited timers" sh -c 'docker exec p4-go bgprouter cli -c "show ip bgp template peer-session FA" | grep -A3 "Inherited session commands" | grep -q "timers 3 9"'
fa_up0=$(docker exec p4-fa vtysh -c "show bgp neighbors 10.89.1.2 json" | grep -o '"bgpTimerUpMsec":[0-9]*' | head -1 | cut -d: -f2)
goconf "router bgp 65001" "template peer-policy OUT" "route-map TAG out" "exit-peer-policy"
wait_for 30 "policy template change: FRR fa sees community 65001:77" sh -c 'docker exec p4-fa vtysh -c "show bgp ipv4 unicast 10.89.50.0/24" | grep -q "65001:77"'
wait_for 30 "and so does fb (same template)" sh -c 'docker exec p4-fb vtysh -c "show bgp ipv4 unicast 10.89.50.0/24" | grep -q "65001:77"'
fa_up1=$(docker exec p4-fa vtysh -c "show bgp neighbors 10.89.1.2 json" | grep -o '"bgpTimerUpMsec":[0-9]*' | head -1 | cut -d: -f2)
check "no session reset for a policy template change ($fa_up0 -> $fa_up1 ms)" test "${fa_up1:-0}" -ge "${fa_up0:-1}"
[ "${fa_up1:-0}" -ge "${fa_up0:-1}" ] || { # which side ended it, or whether FRR only gave no answer
  docker exec p4-fa vtysh -c "show bgp neighbors 10.89.1.2" 2>&1 | grep -E 'BGP state|Last reset|Message|dropped'; docker logs --since 60s p4-go 2>&1 | tail -20; docker logs --since 60s p4-fa 2>&1 | tail -10; }
goconf "router bgp 65001" "template peer-session FRR" "timers 2 6" "exit-peer-session"
wait_for 60 "session template change: FRR fa negotiates hold 6" sh -c 'docker exec p4-fa vtysh -c "show bgp neighbors 10.89.1.2" | grep -q "Hold time is 6 seconds"'
wait_for 60 "fa session back" est 10.89.1.3
wait_for 60 "fb session back" est 10.89.1.4

echo "== BGP long-lived graceful restart (RFC 9494) =="
check "FRR fa: LLGR capability advertised and received" sh -c 'docker exec p4-fa vtysh -c "show bgp neighbors 10.89.1.2" | grep -qi "Long-lived Graceful Restart: advertised and received"'
check "go: LLGR both ways in show ip bgp neighbors" sh -c 'docker exec p4-go bgprouter cli -c "show ip bgp neighbors 10.89.1.3" | grep -q "Long-lived graceful restart: local stale time 120 s, neighbor stale time 120 s"'
wait_for 30 "go learned fa's 10.89.61.0/24" sh -c 'docker exec p4-go bgprouter cli -c "show ip bgp" | grep -q "10.89.61.0/24"'
docker pause p4-fa >/dev/null
wait_for 60 "fa silent: after its 5 s restart time the route is long-lived stale (llgr-stale)" sh -c 'docker exec p4-go bgprouter cli -c "show ip bgp 10.89.61.0/24" | grep -q "llgr-stale"'
check "go: show ip bgp neighbors counts the long-lived stale route" sh -c 'docker exec p4-go bgprouter cli -c "show ip bgp neighbors 10.89.1.3" | grep -q "Long-lived stale routes kept: 1"'
check "go: the kernel route stays (forwarding kept)" sh -c 'docker exec p4-go ip route show 10.89.61.0/24 | grep -q via'
wait_for 30 "FRR fb (LLGR-capable) gets the route with LLGR_STALE" sh -c 'docker exec p4-fb vtysh -c "show bgp ipv4 unicast 10.89.61.0/24" | grep -q "llgr-stale"'
docker unpause p4-fa >/dev/null
wait_for 90 "fa back: session up again" est 10.89.1.3
wait_for 60 "fa back: route refreshed, no longer llgr-stale" sh -c 'out=$(docker exec p4-go bgprouter cli -c "show ip bgp 10.89.61.0/24"); echo "$out" | grep -q 10.89.61.0 && ! echo "$out" | grep -q "llgr-stale"'
wait_for 30 "fb: LLGR_STALE gone" sh -c '! docker exec p4-fb vtysh -c "show bgp ipv4 unicast 10.89.61.0/24" | grep -q "llgr-stale"'
# FRR as the helper of our capability: go goes silent longer than its restart time (30 s)
docker pause p4-go >/dev/null
sleep 45
check "FRR fa keeps our route as long-lived stale (llgr-stale) after our restart time" sh -c 'docker exec p4-fa vtysh -c "show bgp ipv4 unicast 10.89.50.0/24" | grep -q "llgr-stale"'
docker unpause p4-go >/dev/null
wait_for 90 "go back: session with fa" est 10.89.1.3

check "go-router log: no errors" sh -c '! docker logs p4-go 2>&1 | grep -E "level=ERROR"'
check "FRR log: no crash" sh -c '! docker logs p4-fa 2>&1 | grep -iE "crashed|assert|SIGSEGV" && ! docker logs p4-fb 2>&1 | grep -iE "crashed|assert|SIGSEGV"'
echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1  # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]
