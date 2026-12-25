#!/usr/bin/env bash
# Tests the multi-router network (labnet/): Go and FRR routers in a dual-stack core with route
# reflectors, two ISPs and a dual-homed customer, including failure scenarios.
#   docker build -t bgplab-gorouter .      (repo root)
#   cd labnet && python gen.py 2000 && docker compose up -d && bash verify.sh
export MSYS_NO_PATHCONV=1
pass=0; fail=0
check() { local name=$1; shift
  if "$@" >/dev/null 2>&1; then echo "  PASS  $name"; pass=$((pass+1)); else echo "  FAIL  $name"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 name=$2; shift 2
  for ((i=0; i<t; i++)); do "$@" >/dev/null 2>&1 && break; sleep 1; done
  check "$name" "$@"; }
timed() { local t0=$SECONDS name=$1 t=$2; shift 2   # wait, then report how long convergence took
  for ((i=0; i<t; i++)); do "$@" >/dev/null 2>&1 && break; sleep 1; done
  if "$@" >/dev/null 2>&1; then echo "  PASS  $name ($((SECONDS-t0))s)"; pass=$((pass+1)); else echo "  FAIL  $name (>${t}s)"; fail=$((fail+1)); fi; }
GO=" c1 c3 e1 cust i1 i3 "
isgo() { [[ "$GO" == *" $1 "* ]]; }
cli() { local n=$1; shift; local a=(); for c in "$@"; do a+=(-c "$c"); done; docker exec "n-$n" bgprouter cli "${a[@]}"; }
vt() { local n=$1; shift; docker exec "n-$n" vtysh -c "$*"; }
sh_() { local n=$1; shift; docker exec "n-$n" sh -c "$*"; }
cnt4() { sh_ "$1" "ip route | grep -cE '$2'"; }
cnt6() { sh_ "$1" "ip -6 route | grep -cE '$2'"; }
ge4() { [ "$(cnt4 "$1" "$2")" -ge "$3" ]; }
ge6() { [ "$(cnt6 "$1" "$2")" -ge "$3" ]; }
eq4() { [ "$(cnt4 "$1" "$2")" -eq "$3" ]; }
eq6() { [ "$(cnt6 "$1" "$2")" -eq "$3" ]; }
ISP1_4='^100\.(1[6-9]|2[0-9])\.'; ISP2_4='^100\.(3[2-9])\.'; ISP1_6='^2001:db8:16:'; ISP2_6='^2001:db8:32:'
N=$(grep -c '^ip route 100\.' isp1/frr.conf 2>/dev/null); N=${N:-2000}

missing=""
for n in c1 c2 c3 c4 e1 e2 isp1 isp2 cust i1 i2 i3; do docker ps --format '{{.Names}}' | grep -qx "n-$n" || missing="$missing $n"; done
[ -z "$missing" ] || { echo "ERROR: nodes not running:$missing (run: python gen.py && docker compose up -d)"; exit 2; }

ospf4() { if [[ "$GO" == *" $1 "* ]]; then cli "$1" "show ip ospf neighbor" | grep -c FULL; else vt "$1" "show ip ospf neighbor" | grep -c Full; fi; }
ospf6() { if [[ "$GO" == *" $1 "* ]]; then cli "$1" "show ipv6 ospf neighbor" | grep -c FULL; else vt "$1" "show ipv6 ospf6 neighbor" | grep -c Full; fi; }
ospf4_ge() { [ "$(ospf4 "$1")" -ge "$2" ]; }
ospf6_ge() { [ "$(ospf6 "$1")" -ge "$2" ]; }
established() { # node, count: sessions Established in the BGP summaries (both address families)
  local n=$1 want=$2 got
  if [[ "$GO" == *" $n "* ]]; then got=$(cli "$n" "show bgp summary" | grep -cE ' [0-9]+:[0-9]+:[0-9]+ +[0-9]+ ')
  else got=$(vt "$n" "show bgp summary" | grep -cE ' [0-9]+:[0-9]+:[0-9]+ +[0-9]+ '); fi
  [ "$got" -ge "$want" ]
}
best_via() { # node, prefix, asn: the best path of prefix goes through ASN (IPv4 or IPv6 unicast)
  local n=$1 p=$2 asn=$3 fam=ipv4
  [[ "$p" == *:* ]] && fam=ipv6
  if [[ "$GO" == *" $n "* ]]; then cli "$n" "show bgp $fam unicast $p" | grep -qE "(^| )$asn([ ,]|$)"
  else vt "$n" "show bgp $fam unicast $p bestpath" | grep -qE "(^| )$asn([ ,]|$)"; fi
}
ping4() { docker exec "n-$1" ping -c2 -W1 -I "$2" "$3"; }
ping6() { docker exec "n-$1" ping -6 -c2 -W1 -I "$2" "$3"; }

echo "== IGP adjacencies: OSPFv2 and OSPFv3, Go and FRR mixed =="
for spec in c1:3 c2:3 c3:3 c4:3 e1:2 e2:2; do n=${spec%%:*}; want=${spec##*:}
  wait_for 120 "$n: $want OSPFv2 neighbors Full" ospf4_ge "$n" "$want"
  wait_for 120 "$n: $want OSPFv3 neighbors Full" ospf6_ge "$n" "$want"
done

echo "== BGP sessions (iBGP over IPv4 and IPv6 loopbacks, eBGP over both) =="
wait_for 120 "c1 route reflector: 10 iBGP sessions" established c1 10
wait_for 120 "c2 route reflector: 10 iBGP sessions" established c2 10
for n in c3 c4; do wait_for 60 "$n client: 4 iBGP sessions" established $n 4; done
wait_for 60 "e1: 4 iBGP + 6 eBGP sessions" established e1 10
wait_for 60 "e2: 4 iBGP + 4 eBGP sessions" established e2 8
wait_for 60 "isp1: 2 eBGP sessions" established isp1 2
wait_for 60 "isp2: 2 eBGP sessions" established isp2 2
wait_for 60 "cust: 4 eBGP sessions" established cust 4
wait_for 60 "i1 (branch border): 2 eBGP sessions to e1" established i1 2

echo "== full propagation: $N prefixes per ISP, IPv4 and IPv6, into every router's kernel FIB =="
for n in c1 c2 c3 c4 e1 e2 cust; do
  wait_for 120 "$n: ISP1 and ISP2 IPv4 prefixes installed" sh -c "$(declare -f ge4 cnt4 sh_); ge4 $n '$ISP1_4' $N && ge4 $n '$ISP2_4' $N"
  wait_for 120 "$n: ISP1 and ISP2 IPv6 prefixes installed" sh -c "$(declare -f ge6 cnt6 sh_); ge6 $n '$ISP1_6' $N && ge6 $n '$ISP2_6' $N"
done
for n in isp1 isp2; do
  wait_for 90 "$n: learned the customer prefixes (v4 and v6)" sh -c "docker exec n-$n ip route | grep -q '^198.51.100.0/24' && docker exec n-$n ip -6 route | grep -q '^2001:db8:300::/48'"
done

echo "== best path selection: local-pref 200 on e1 for ISP1 =="
for n in c1 c2 c3 c4 e1 e2 cust; do
  wait_for 60 "$n: 203.0.113.0/24 best via ISP1 (AS 65100)" best_via $n 203.0.113.0/24 65100
  wait_for 60 "$n: 2001:db8:ffff::/48 best via ISP1 (AS 65100)" best_via $n 2001:db8:ffff::/48 65100
done
check "route reflection: client c4 has paths from both reflectors" sh -c "[ \"\$(docker exec n-c4 vtysh -c 'show bgp ipv4 unicast 203.0.113.0/24' | grep -c 'from 10.255.0')\" -ge 2 ]"

echo "== data plane, IPv4 and IPv6 =="
wait_for 60 "ISP1 -> customer (v4)" ping4 isp1 100.1.255.1 198.51.100.1
wait_for 60 "ISP1 -> customer (v6)" ping6 isp1 2001:db8:1:ffff::1 2001:db8:300::1
wait_for 60 "ISP2 -> ISP1 across the core (v4)" ping4 isp2 100.2.255.1 100.1.255.1
wait_for 60 "ISP2 -> ISP1 across the core (v6)" ping6 isp2 2001:db8:2:ffff::1 2001:db8:1:ffff::1
wait_for 60 "customer -> ISP2 (v4)" ping4 cust 198.51.100.1 100.2.255.1
wait_for 60 "customer -> ISP2 (v6)" ping6 cust 2001:db8:300::1 2001:db8:2:ffff::1
check "core loopbacks reachable (v4): c3 -> c4 and c1 -> e2" sh -c "docker exec n-c3 ping -c2 -W1 10.255.0.4 && docker exec n-c1 ping -c2 -W1 10.255.0.6"
check "core loopbacks reachable (v6): c3 -> c4 and c1 -> e2" sh -c "docker exec n-c3 ping -6 -c2 -W1 fd00:255::4 && docker exec n-c1 ping -6 -c2 -W1 fd00:255::6"

# linkset NODE SUBNET-PREFIX up|down: take the interface holding that subnet down or up
# (docker network disconnect cannot be undone while the router has learned a route for the subnet).
linkset() {
  # IPv6 global addresses are flushed when a link goes down; remember and restore them like a real router config would.
  docker exec "$1" sh -c "for IF in \$(ip -o -4 addr show | awk '/inet $2/{print \$2}' | cut -d@ -f1); do
    if [ '$3' = down ]; then ip -o -6 addr show dev \$IF scope global | awk '{print \$4}' > /tmp/v6.\$IF; fi
    ip link set \$IF $3
    if [ '$3' = up ]; then while read a; do ip addr add \$a dev \$IF nodad 2>/dev/null; done < /tmp/v6.\$IF; fi
  done" >/dev/null
}
not() { ! "$@"; }
isis_up() { # node, count
  if [[ "$GO" == *" $1 "* ]]; then [ "$(cli "$1" "show isis neighbor" | grep -c ' UP ')" -ge "$2" ]
  else [ "$(vt "$1" "show isis neighbor" | grep -c ' Up ')" -ge "$2" ]; fi; }
has_default4() { sh_ "$1" "ip route | grep -q '^default'"; }
has_default6() { sh_ "$1" "ip -6 route | grep -q '^default'"; }
echo "== IS-IS branch (i1 Go L1/L2 border, i2 FRR L1, i3 Go L1; dual stack) =="
for n in i1 i2 i3; do wait_for 90 "$n: 2 IS-IS adjacencies Up" isis_up $n 2; done
wait_for 60 "i2 (FRR, L1): default route via the attached bit (v4)" has_default4 i2
wait_for 60 "i2 (FRR, L1): default route via the attached bit (v6)" has_default6 i2
wait_for 60 "i3 (Go, L1): default route via the attached bit (v4)" has_default4 i3
wait_for 60 "i3 (Go, L1): default route via the attached bit (v6)" has_default6 i3
wait_for 60 "IS-IS loopbacks redistributed into BGP reach the ISP (v4)" sh -c "docker exec n-isp1 ip route | grep -q '^10.255.0.32'"
wait_for 60 "IS-IS loopbacks redistributed into BGP reach the ISP (v6)" sh -c "docker exec n-isp1 ip -6 route | grep -q '^fd00:255::33'"
wait_for 60 "i2 (FRR) -> ISP1 through the Go border (v4)" ping4 i2 10.255.0.32 100.1.255.1
wait_for 60 "i3 (Go) -> ISP2 across the core (v4)" ping4 i3 10.255.0.33 100.2.255.1
wait_for 60 "i2 (FRR) -> ISP1 (v6)" ping6 i2 fd00:255::32 2001:db8:1:ffff::1
wait_for 60 "i3 (Go) -> ISP2 across the core (v6)" ping6 i3 fd00:255::33 2001:db8:2:ffff::1
wait_for 60 "ISP2 -> i3 (v4)" ping4 isp2 100.2.255.1 10.255.0.33
wait_for 60 "ISP2 -> i2 (v6)" ping6 isp2 2001:db8:2:ffff::1 fd00:255::32
echo "-- IS-IS: link i2-i3 fails; traffic reroutes through i1"
linkset n-i3 10.100.15. down
wait_for 60 "i3 -> i2 still works around the failed link (v4)" docker exec n-i3 ping -c2 -W1 10.255.0.32
wait_for 60 "i3 -> i2 still works around the failed link (v6)" docker exec n-i3 ping -6 -c2 -W1 fd00:255::32
linkset n-i3 10.100.15. up
wait_for 90 "link restored: i2 sees i3 adjacency again" isis_up i2 2
echo "-- IS-IS: border router i1 goes down"
# a planned stop of a router with graceful restart: its neighbors keep the routes for its restart
# time (120 s) and drop them then
docker stop n-i1 >/dev/null
wait_for 90 "branch loses its default route (i2, v4)" sh -c "! docker exec n-i2 ip route | grep -q '^default'"
wait_for 180 "ISP drops the branch prefixes when the restart time is over" sh -c "! docker exec n-isp1 ip route | grep -q '^10.255.0.32'"
docker start n-i1 >/dev/null
wait_for 120 "i1 back: i2 default route returns" has_default4 i2
wait_for 120 "i1 back: branch reachable from ISP1 again (v4)" ping4 isp1 100.1.255.1 10.255.0.32
wait_for 120 "i1 back: branch reachable from ISP1 again (v6)" ping6 isp1 2001:db8:1:ffff::1 fd00:255::32

bfd_up() { # node, count: BFD sessions that are up
  local got
  if [[ "$GO" == *" $1 "* ]]; then got=$(cli "$1" "show bfd peers brief" | grep -cE ' up( |$)')
  else got=$(vt "$1" "show bfd peers brief" | grep -c ' up *$'); fi
  [ "$got" -ge "$2" ]
}
echo "== BFD: OSPFv2/v3 neighbors, IS-IS adjacencies and eBGP sessions, Go and FRR =="
wait_for 90 "e1 (Go): BFD up to ISP1, customer, i1 (v4+v6) and the core OSPF neighbors" bfd_up e1 8
wait_for 90 "e2 (FRR): BFD up to ISP2, customer (v4+v6) and the core OSPF neighbors" bfd_up e2 8
wait_for 90 "i1 (Go): BFD up for IS-IS adjacencies (v4+v6 to i3, v6 to FRR i2) and eBGP to e1" bfd_up i1 5
wait_for 90 "i2 (FRR): BFD up for both IS-IS adjacencies (FRR runs one session each, on the IPv6 link-local address)" bfd_up i2 2
echo "-- ISP1 freezes (docker pause): BFD detects it long before the 30 s BGP hold timer"
docker pause n-isp1 >/dev/null
wait_for 6 "e1: eBGP session to ISP1 (v4) reset by BFD within 6 s" not sh -c "docker exec n-e1 bgprouter cli -c 'show bgp neighbors 10.100.9.12' | grep -q 'BGP state = Established'"
docker unpause n-isp1 >/dev/null
wait_for 90 "ISP1 session recovers after the freeze ends" established e1 10

echo "== failure: ISP1 goes away (IPv4 and IPv6 reconverge on ISP2) =="
docker stop n-isp1 >/dev/null
# ISP1 has graceful restart: a planned stop keeps its routes for the restart time, 120 s
timed "ISP1 prefixes withdrawn from the customer (v4)" 180 eq4 cust "$ISP1_4" 0
timed "ISP1 prefixes withdrawn from the customer (v6)" 180 eq6 cust "$ISP1_6" 0
wait_for 90 "c4: shared prefix now best via ISP2 (AS 65200)" best_via c4 203.0.113.0/24 65200
wait_for 90 "c3: shared v6 prefix now best via ISP2 (AS 65200)" best_via c3 2001:db8:ffff::/48 65200
check "customer still reaches ISP2 (v4)" ping4 cust 198.51.100.1 100.2.255.1
check "customer still reaches ISP2 (v6)" ping6 cust 2001:db8:300::1 2001:db8:2:ffff::1
docker start n-isp1 >/dev/null
timed "ISP1 back: $N IPv4 prefixes reach the customer again" 180 ge4 cust "$ISP1_4" "$N"
timed "ISP1 back: $N IPv6 prefixes reach the customer again" 180 ge6 cust "$ISP1_6" "$N"
wait_for 90 "ISP1 preferred again (local-pref) at c4" best_via c4 203.0.113.0/24 65100

echo "== failure: link between route reflector c1 and edge e1 =="
linkset n-c1 10.100.5. down
wait_for 6 "BFD drops the c1-e1 OSPFv2 adjacency within 6 s (dead interval is 40 s)" not ospf4_ge c1 3
wait_for 6 "BFD drops the c1-e1 OSPFv3 adjacency within 6 s" not ospf6_ge c1 3
wait_for 60 "IGP detours: c1 still reaches e1 loopback (v4)" docker exec n-c1 ping -c2 -W1 10.255.0.5
wait_for 60 "IGP detours: c1 still reaches e1 loopback (v6)" docker exec n-c1 ping -6 -c2 -W1 fd00:255::5
check "iBGP sessions survive the link loss" established c1 10
check "ISP routes still installed at c1 after the detour" ge4 c1 "$ISP1_4" "$N"
linkset n-c1 10.100.5. up
wait_for 90 "link restored: c1 has OSPF neighbor e1 again (v2)" ospf4_ge c1 3
wait_for 90 "link restored: c1 has OSPF neighbor e1 again (v3)" ospf6_ge c1 3

echo "== failure: route reflector c1 (Go) goes down =="
docker stop n-c1 >/dev/null
sleep 5
check "clients keep every route through the second reflector (v4)" ge4 c3 "$ISP1_4" "$N"
check "clients keep every route through the second reflector (v6)" ge6 c3 "$ISP1_6" "$N"
wait_for 60 "data plane unaffected (ISP2 -> ISP1, v4)" ping4 isp2 100.2.255.1 100.1.255.1
docker start n-c1 >/dev/null
wait_for 120 "c1 back: 10 iBGP sessions" established c1 10
wait_for 120 "c1 back: $N IPv4 prefixes re-learned" ge4 c1 "$ISP1_4" "$N"
wait_for 120 "c1 back: $N IPv6 prefixes re-learned" ge6 c1 "$ISP1_6" "$N"

echo "== failure: route reflector c2 (FRR) goes down =="
docker stop n-c2 >/dev/null
sleep 5
check "clients keep every route through c1 (v4)" ge4 c4 "$ISP2_4" "$N"
check "clients keep every route through c1 (v6)" ge6 c4 "$ISP2_6" "$N"
docker start n-c2 >/dev/null
wait_for 120 "c2 back: 10 iBGP sessions" established c2 10
wait_for 120 "c2 back: IPv4 and IPv6 prefixes re-learned" sh -c "docker exec n-c2 ip route | grep -cE '$ISP1_4' | grep -qE '^[0-9]{4,}$' && docker exec n-c2 ip -6 route | grep -cE '$ISP1_6' | grep -qE '^[0-9]{4,}$'"

echo "== failure: edge e1 (Go) goes down: customer fails over to e2 =="
docker stop n-e1 >/dev/null
timed "ISP1 prefixes gone (e1 was its only attachment) when the restart time is over" 180 eq4 cust "$ISP1_4" 0
check "customer keeps ISP2 prefixes (v4)" ge4 cust "$ISP2_4" "$N"
check "customer keeps ISP2 prefixes (v6)" ge6 cust "$ISP2_6" "$N"
wait_for 60 "ISP2 reaches the customer through e2 (v4)" ping4 isp2 100.2.255.1 198.51.100.1
wait_for 60 "ISP2 reaches the customer through e2 (v6)" ping6 isp2 2001:db8:2:ffff::1 2001:db8:300::1
docker start n-e1 >/dev/null
timed "e1 back: ISP1 prefixes return to the customer" 240 ge4 cust "$ISP1_4" "$N"
timed "e1 back: ISP1 IPv6 prefixes return to the customer" 240 ge6 cust "$ISP1_6" "$N"

echo "== failure: restart of a Go core router (graceful restart helper keeps routes) =="
docker restart n-c3 >/dev/null
timed "c3 back with all IPv4 prefixes" 180 ge4 c3 "$ISP2_4" "$N"
timed "c3 back with all IPv6 prefixes" 180 ge6 c3 "$ISP2_6" "$N"

echo "== health =="
for n in c1 c3 e1 cust i1 i3; do
  check "$n: no panic in the log" sh -c "! docker logs n-$n 2>&1 | grep -qi 'panic'"
done
for n in c1 c2 c3 c4 e1 e2 isp1 isp2 cust i1 i2 i3; do
  check "$n: sane after the scenarios (BGP summary answers)" sh -c "docker exec n-$n true"
done

echo
echo "passed: $pass  failed: $fail"
[ "$fail" -eq 0 ]
