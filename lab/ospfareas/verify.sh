#!/bin/bash
# OSPFv2 area options, summaries, timers and keys against FRR in real kernels:
#
#   fc (ASBR) --area 1, NSSA-- go ==two links, area 0== fa (ASBR, default route)
#                              | |                      |
#         area 3 -- fd --area 2+ +-- vrf red --area 5---+
#
# Everything is configured on the running routers, and at the end no adjacency may have been
# reset by it. Run from the repo root in Git Bash, in your private Docker daemon, after the
# lab image is built (docker compose build):  bash lab/ospfareas/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=2)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 2; done; echo "  FAIL  $n"; fail=$((fail+1)); }
fn=$(mktemp)
cat > "$fn" <<'FN'
go() { docker exec oaa-go bgprouter cli -c "$1"; }
goconf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | docker exec -i oaa-go bgprouter cli; }
frr() { docker exec "oaa-$1" vtysh -c "$2"; }
frrconf() { local r=$1 a=(-c "configure terminal"); shift; for l in "$@"; do a+=(-c "$l"); done; docker exec "oaa-$r" vtysh "${a[@]}"; }
kroute() { docker exec oaa-go ip route show "$@"; }
ext() { frr "$1" "show ip ospf database external $2" | grep "$3"; }          # router, link state ID, text
has() { frr "$1" "show ip route $2" | grep 'Known via "ospf"'; }              # an OSPF route
gone() { ! has "$1" "$2"; }
# whether a packet from fc for an address inside go-router's summary that nothing covers is sent on to fa
loops() { docker exec oaa-fc traceroute -n -w1 -q1 -m5 -s 10.86.100.4 192.0.2.100 2>&1 | grep -E "10.86.(1|4).3"; }
alive() { frr "$1" "show ip ospf neighbor json" | grep -o '"upTimeInMsec":[0-9]*' | cut -d: -f2 | sort -n | head -1; }                       # its youngest adjacency, ms
oldest() { frr "$1" "show ip ospf neighbor json" | tr -d ' \n' | grep -o '"upTimeInMsec":[0-9]*' | cut -d: -f2 | sort -n | tail -1; }
FN
. "$fn"
export BASH_ENV=$fn
docker compose up -d --force-recreate >/dev/null 2>&1
sleep 3
for c in go fa fc fd; do
	[ "$(docker inspect -f '{{.State.Running}}' oaa-$c 2>/dev/null)" = true ] || { echo "oaa-$c is not running:"; docker logs oaa-$c 2>&1 | tail -5; exit 2; }
done

echo "== before: plain areas =="
for r in fa:2 fc:1 fd:1; do
	wait_for 90 "FRR ${r%:*}: ${r#*:} adjacencies with go-router Full" bash -c "[ \$(frr ${r%:*} 'show ip ospf neighbor' | grep '10.86.0.2 .*Full' | wc -l) = ${r#*:} ]"
done
wait_for 60 "vrf red: Full" bash -c 'go "show ip ospf vrf red neighbor" | grep -q "10.86.0.3 .*FULL"'
wait_for 30 "FRR fa has the specific externals" bash -c 'has fa 192.0.2.0/26 && has fa 192.0.2.128/26 && has fa 198.51.100.0/25 && has fa 203.0.113.0/24'
wait_for 30 "FRR fc: the default go-router injects into the NSSA" has fc 0.0.0.0/0
sleep 5
t0=$SECONDS
for r in fa fc fd; do eval "up_$r=$(alive $r)"; done

echo "== summary-address =="
wait_for 30 "go-router: default route from fa" bash -c 'kroute default | grep -q "proto ospf"'
goconf "router ospf 1" "summary-address 192.0.2.0 255.255.255.0 tag 55" >/dev/null
# its link state ID is 192.0.2.255: 192.0.2.0 belongs to the /26 being withdrawn (ospf_lsid.go)
wait_for 30 "FRR fa: 192.0.2.0/24 with tag 55" bash -c 'ext fa 192.0.2.255 "External Route Tag: 55" && ext fa 192.0.2.255 "Network Mask: /24" && has fa 192.0.2.0/24'
wait_for 30 "FRR fa: its components are gone" bash -c 'gone fa 192.0.2.0/26 && gone fa 192.0.2.128/26'
wait_for 10 "go-router: kernel discard route for the summary" bash -c 'kroute type blackhole 192.0.2.0/24 | grep -q "proto ospf"'
check "traffic to an uncovered address ends here" bash -c '! loops'
goconf "router ospf 1" "no discard-route external" >/dev/null
wait_for 10 "no discard-route external: the route is gone" bash -c '[ -z "$(kroute type blackhole 192.0.2.0/24)" ]'
wait_for 10 "and that traffic loops between go-router and fa (precondition of the check above)" loops
goconf "router ospf 1" "discard-route external" >/dev/null
wait_for 10 "discard-route external: it is back" bash -c 'kroute type blackhole 192.0.2.0/24 | grep -q "proto ospf"'
check "show ip ospf summary-address" bash -c 'go "show ip ospf summary-address" | grep -E "192.0.2.0/24 +summary-address +advertised +2 +0 +20 \(type 2\) +55"'
goconf "router ospf 1" "summary-address 192.0.2.0 255.255.255.0 not-advertise" >/dev/null
wait_for 30 "not-advertise: nothing is left" gone fa 192.0.2.0/24
frrconf fa "router ospf" "summary-address 198.18.0.0/16 tag 66" >/dev/null
wait_for 40 "go-router: FRR's summary-address, with its tag" bash -c 'go "show ip route 198.18.0.0/16" | grep -qi "tag 66"'
wait_for 10 "go-router: FRR's components are gone" bash -c '[ -z "$(kroute 198.18.1.0/24)" ]'
goconf "router ospf 2 vrf red" "summary-address 198.19.0.0 255.255.0.0" >/dev/null
wait_for 30 "vrf red: FRR fa has 198.19.0.0/16 only" bash -c 'has fa 198.19.0.0/16 && gone fa 198.19.1.0/24 && gone fa 198.19.2.0/24'
wait_for 10 "vrf red: discard route in its table" bash -c 'kroute vrf red type blackhole 198.19.0.0/16 | grep -q "proto ospf"'

echo "== area authentication, on running adjacencies =="
goconf "interface eth1" "ip ospf message-digest-key 1 md5 keyone" "router ospf 1" "area 0.0.0.1 authentication message-digest" >/dev/null
frrconf fc "interface eth1" "ip ospf message-digest-key 1 md5 keyone" "router ospf" "area 0.0.0.1 authentication message-digest" >/dev/null
sleep 10
check "FRR fc: still Full, more than a dead interval later" bash -c 'frr fc "show ip ospf neighbor" | grep -q "10.86.0.2 .*Full"'
check "go-router: still Full" bash -c 'go "show ip ospf neighbor" | grep -q "10.86.0.4 .*FULL"'
check "FRR signs with it (precondition)" bash -c 'frr fc "show ip ospf" | grep -qi "message digest authentication"'

echo "== MD5 key change =="
goconf "interface eth1" "ip ospf message-digest-key 2 md5 keytwo" >/dev/null
sleep 10
check "go-router has two keys, FRR the old one: Full" bash -c 'frr fc "show ip ospf neighbor" | grep -q "10.86.0.2 .*Full" && go "show ip ospf neighbor" | grep -q "10.86.0.4 .*FULL"'
frrconf fc "interface eth1" "ip ospf message-digest-key 2 md5 keytwo" >/dev/null
sleep 5
goconf "interface eth1" "no ip ospf message-digest-key 1" >/dev/null
sleep 10
check "the old key removed here: Full" bash -c 'frr fc "show ip ospf neighbor" | grep -q "10.86.0.2 .*Full" && go "show ip ospf neighbor" | grep -q "10.86.0.4 .*FULL"'
frrconf fc "interface eth1" "no ip ospf message-digest-key 1" >/dev/null
check "no key in show running-config" bash -c '! go "show running-config" | grep -qE "keyone|keytwo"'

echo "== NSSA options =="
goconf "router ospf 1" "area 0.0.0.1 nssa default-information-originate metric 33 metric-type 2" >/dev/null
wait_for 30 "FRR fc: the default as type 2 with metric 33" bash -c 'frr fc "show ip ospf database nssa-external 0.0.0.0" | tr -d "\n" | grep -q "Metric Type: 2.*Metric: 33"'
goconf "router ospf 1" "no summary-address 192.0.2.0 255.255.255.0" "no area 0.0.0.1 nssa default-information-originate" "area 0.0.0.1 nssa no-default-information" >/dev/null
wait_for 30 "no-default-information: FRR fc has no default" gone fc 0.0.0.0/0
wait_for 30 "FRR fc has go-router's externals as type 7 (precondition)" has fc 192.0.2.0/26
goconf "router ospf 1" "area 0.0.0.1 nssa no-default-information no-redistribution" >/dev/null
wait_for 30 "no-redistribution: FRR fc loses them" gone fc 192.0.2.0/26
check "and FRR fa keeps them" has fa 192.0.2.0/26
check "FRR fa: a forwarding address in the translated LSA (precondition)" bash -c '! ext fa 198.51.100.0 "Forward Address: 0.0.0.0"'
goconf "router ospf 1" "area 0.0.0.1 nssa translate type7 suppress-fa" >/dev/null
wait_for 30 "suppress-fa: 0.0.0.0" ext fa 198.51.100.0 "Forward Address: 0.0.0.0"
goconf "router ospf 1" "area 0.0.0.1 nssa range 198.51.100.0/24" >/dev/null
wait_for 30 "nssa range: FRR fa has 198.51.100.0/24, metric 21" bash -c 'ext fa 198.51.100.255 "Network Mask: /24" && ext fa 198.51.100.255 "Metric: 21" && has fa 198.51.100.0/24'
wait_for 30 "and not its components" bash -c 'gone fa 198.51.100.0/25 && gone fa 198.51.100.128/25 && has fa 203.0.113.0/24'
docker exec oaa-fc ip addr add 198.51.100.129/32 dev lo
wait_for 20 "fa reaches a host behind the range" docker exec oaa-fa ping -c1 -W1 -I 10.86.100.3 198.51.100.129
goconf "router ospf 1" "area 0.0.0.1 nssa translate type7 never" >/dev/null
wait_for 30 "translate never: FRR fa loses the NSSA's externals" bash -c 'gone fa 198.51.100.0/24 && gone fa 203.0.113.0/24'
goconf "router ospf 1" "area 0.0.0.1 nssa translate type7 always" >/dev/null
wait_for 30 "translate always: they are back" bash -c 'has fa 198.51.100.0/24 && has fa 203.0.113.0/24'

echo "== virtual link with its own timers and key =="
check "FRR fa has nothing of area 3 yet" gone fa 10.86.30.0/24
goconf "router ospf 1" "area 0.0.0.2 virtual-link 10.86.0.5 hello-interval 1 dead-interval 5 authentication message-digest" "area 0.0.0.2 virtual-link 10.86.0.5 message-digest-key 7 md5 vlkey" >/dev/null
frrconf fd "router ospf" "area 0.0.0.2 virtual-link 10.86.0.2 hello-interval 1 dead-interval 5" "area 0.0.0.2 virtual-link 10.86.0.2 authentication message-digest" "area 0.0.0.2 virtual-link 10.86.0.2 message-digest-key 7 md5 vlkey" >/dev/null
wait_for 60 "go-router: virtual link up and Full" bash -c 'go "show ip ospf virtual-links" | tr "\n" " " | grep -q "10.86.0.5 is up.*Adjacency State FULL.*Hello 1s, Dead 5s"'
wait_for 60 "FRR fd: virtual link Full" bash -c 'frr fd "show ip ospf neighbor" | grep -q "10.86.0.2 .*Full.*VLINK"'
wait_for 60 "go-router: FRR's area range over the virtual link" bash -c 'kroute 10.86.30.0/24 | grep -q "via 10.86.3.5"'
wait_for 30 "FRR fa: area 3 through the virtual link" has fa 10.86.30.0/24
wait_for 20 "traffic fa to area 3" docker exec oaa-fa ping -c1 -W1 -I 10.86.100.3 10.86.30.129

echo "== area range options =="
# fd is a border router too, over the virtual link, and announces its loopback itself
wait_for 30 "FRR fa has fd's loopback (precondition)" has fa 10.86.100.5/32
goconf "router ospf 1" "area 0.0.0.2 range 10.86.100.0 255.255.255.128 cost 44" "discard-route internal" >/dev/null
wait_for 30 "range with a cost: FRR fa" bash -c 'has fa 10.86.100.0/25 && ! frr fa "show ip ospf database summary 10.86.100.5 adv-router 10.86.0.2" | grep "LS age" | grep -qv 3600 && frr fa "show ip ospf database summary 10.86.100.0" | grep -q "Metric: 44"'
wait_for 10 "discard-route internal: kernel route" bash -c 'kroute type blackhole 10.86.100.0/25 | grep -q "proto ospf"'
goconf "router ospf 1" "area 0.0.0.2 range 10.86.100.0 255.255.255.128 substitute 10.86.200.0/25" >/dev/null
wait_for 30 "substitute: FRR fa has the other prefix" bash -c 'has fa 10.86.200.0/25 && gone fa 10.86.100.0/25'
goconf "router ospf 1" "no area 0.0.0.2 range 10.86.100.0 255.255.255.128" "no discard-route internal" >/dev/null
wait_for 30 "no range: go-router announces the loopback again" bash -c 'frr fa "show ip ospf database summary 10.86.100.5 adv-router 10.86.0.2" | grep "LS age" | grep -qv 3600 && gone fa 10.86.200.0/25'

echo "== maximum-paths =="
wait_for 20 "go-router: two paths to fa's loopback" bash -c '[ $(kroute 10.86.100.3 | grep -c nexthop) = 2 ]'
goconf "router ospf 1" "maximum-paths 1" >/dev/null
wait_for 20 "maximum-paths 1: one" bash -c 'kroute 10.86.100.3 | grep -q "via" && [ $(kroute 10.86.100.3 | grep -c nexthop) = 0 ]'
goconf "router ospf 1" "no maximum-paths" >/dev/null
wait_for 20 "no maximum-paths: two" bash -c '[ $(kroute 10.86.100.3 | grep -c nexthop) = 2 ]'

echo "== fast hellos =="
goconf "interface eth3" "no ip ospf hello-interval" "ip ospf dead-interval minimal hello-multiplier 4" "ip ospf retransmit-interval 3" "ip ospf transmit-delay 2" >/dev/null &
frrconf fa "interface eth3" "no ip ospf hello-interval 2" "ip ospf dead-interval minimal hello-multiplier 5" >/dev/null
wait
wait_for 40 "Full with a dead interval of 1 s" bash -c 'go "show ip ospf neighbor eth3" | grep -q "10.86.0.3 .*FULL" && go "show ip ospf interface eth3" | grep -q "Dead 1s, Retransmit 3s"'
sleep 8
check "and it stays: more than 5 s in that state" bash -c '[ $(frr fa "show ip ospf neighbor json" | tr -d " \n" | grep -o "\"upTimeInMsec\":[0-9]*" | cut -d: -f2 | sort -n | head -1) -gt 5000 ]'
docker exec oaa-fa ip link set eth3 down
wait_for 6 "a silent loss is noticed: go-router routes over the other link" bash -c 'kroute 10.86.100.3 | grep -q "via 10.86.1.3" && [ $(kroute 10.86.100.3 | grep -c nexthop) = 0 ]'
docker exec oaa-fa ip link set eth3 up
wait_for 40 "back again" bash -c 'go "show ip ospf neighbor eth3" | grep -q "10.86.0.3 .*FULL"'

echo "== show =="
check "border-routers: fc and fa as ASBR, fd as ABR" bash -c 'o=$(go "show ip ospf border-routers"); echo "$o" | grep -q "i 10.86.0.4 .* ASBR, Area 0.0.0.1" && echo "$o" | grep -q "i 10.86.0.5 .* ABR, Area 0.0.0.2" && echo "$o" | grep -q "i 10.86.0.3 .*ASBR, Area 0.0.0.0"'
check "neighbor detail" bash -c 'go "show ip ospf neighbor 10.86.0.4" | tr "\n" " " | grep -q "In the area 0.0.0.1 via interface eth1.*State is FULL"'
f0=$fail
check "database router: what FRR prints for the same LSA" bash -c 'a=$(go "show ip ospf database router 10.86.0.4" | sed -n "s/.*(Link ID)[^:]*: //p" | sort); b=$(frr fc "show ip ospf database router 10.86.0.4" | sed -n "s/.*(Link ID)[^:]*: //p" | sort); [ -n "$a" ] && [ "$a" = "$b" ]'
[ $fail = $f0 ] || { go "show ip ospf database router 10.86.0.4"; frr fc "show ip ospf database router 10.86.0.4"; } | grep -E "Seq|Link ID"
check "database external adv-router" bash -c 'go "show ip ospf database external 198.18.0.0 adv-router 10.86.0.3" | grep -q "External Route Tag: 66"'
check "database opaque-area does not fail" bash -c 'go "show ip ospf database opaque-area" | grep -q "OSPF Router with ID (10.86.0.2)"'

echo "== nothing above reset an adjacency =="
el=$(( (SECONDS - t0) * 1000 ))
for r in fc fd; do # fa's eth3 changed its timers
	b=up_$r; n=$(docker exec oaa-$r vtysh -c "show ip ospf neighbor json" | tr -d ' \n' | grep -o '"upTimeInMsec":[0-9]*' | cut -d: -f2 | sort -n | tail -1)
	check "FRR $r: the same adjacency since the start (${!b} + $el -> $n ms)" test "${n:-0}" -gt $(( ${!b} + el - 4000 ))
done

echo "== graceful restart helper options =="
goconf "router ospf 1" "graceful-restart helper supported-grace-time 30" "graceful-restart helper planned-only" >/dev/null
gr() { frrconf $1 "router ospf" "graceful-restart grace-period $2" >/dev/null; frr $1 "graceful-restart prepare ip ospf" >/dev/null 2>&1; sleep 1; docker exec oaa-$1 pkill -STOP ospfd; sleep 12; }
gr fc 60
check "fc asks for 60 s, 30 s allowed: not helped, fc is dropped" bash -c '! go "show ip ospf neighbor" | grep -q 10.86.0.4'
docker exec oaa-fc pkill -CONT ospfd
wait_for 60 "Full again" bash -c 'go "show ip ospf neighbor" | grep -q "10.86.0.4 .*FULL" && frr fc "show ip ospf neighbor" | grep -q "10.86.0.2 .*Full"'
gr fd 25
check "fd asks for 25 s: helped, the adjacency and routes stay" bash -c 'go "show ip ospf neighbor eth2 detail" | grep -q "helping this neighbor" && kroute 10.86.100.5 | grep -q "via 10.86.3.5"'
docker exec oaa-fd pkill -CONT ospfd
wait_for 60 "Full afterwards" bash -c 'frr fd "show ip ospf neighbor" | grep -q "10.86.0.2 .*Full" && go "show ip ospf neighbor eth2" | grep -q "10.86.0.5 .*FULL"'

echo "== clear =="
# fd formed its adjacency again a moment ago: let it age, so that a newer one can be told apart
for _ in $(seq 40); do b=$(oldest fd); [ "${b:-0}" -gt 30000 ] && break; sleep 2; done
go "clear ip ospf neighbor 10.86.0.5" >/dev/null
wait_for 60 "clear ip ospf neighbor: a new adjacency with fd" bash -c "n=\$(oldest fd); frr fd 'show ip ospf neighbor' | grep -q '10.86.0.2 .*Full' && [ \"\$n\" -lt $b ]"
wait_for 60 "FRR fa has fd's networks again (precondition)" bash -c 'has fa 10.86.30.0/24'
b=$(oldest fc)
go "clear ip ospf process" >/dev/null
wait_for 60 "clear ip ospf process: FRR fc Full again, newer than before" bash -c "n=\$(oldest fc); frr fc 'show ip ospf neighbor' | grep -q '10.86.0.2 .*Full' && [ \"\$n\" -lt $b ]"
wait_for 60 "FRR fa has every route again" bash -c 'has fa 198.51.100.0/24 && has fa 10.86.100.5/32 && has fa 10.86.30.0/24 && has fa 192.0.2.0/26'
wait_for 30 "and traffic flows" docker exec oaa-fa ping -c1 -W1 -I 10.86.100.3 10.86.30.129

echo "== what was configured survives a restart =="
go "write memory" >/dev/null
check "running and startup configuration agree" bash -c 'a=$(go "show running-config" | grep -E "^ (area|summary-address|graceful)"); b=$(go "show startup-config" | grep -E "^ (area|summary-address|graceful)"); [ -n "$a" ] && [ "$a" = "$b" ]'
check "go-router log: no error" bash -c '! docker logs oaa-go 2>&1 | grep -iE "fib install failed|panic|level=ERROR"'
check "FRR logs: no crash" bash -c 'for c in fa fc fd; do docker logs oaa-$c 2>&1 | grep -iE "crashed|assert|SIGSEGV|received signal" && exit 1; done; exit 0'
echo; echo "passed: $pass  failed: $fail"
rm -f "$fn"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1 # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]
