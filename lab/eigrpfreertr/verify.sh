#!/bin/bash
# EIGRP against freeRtr, a second implementation: IPv4 and IPv6, external routes and queries,
# which FRR's eigrpd lacks. freeRtr has no wide metrics and no authentication, and it writes
# the bandwidth unscaled, so metrics are not compared; nor are tags that it sends (docs/eigrp.md, Interoperability).
#
#   go (classic, 10.89.5.2) -- freeRtr (.9) -- peer (named mode, 10.89.6.3)
#
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image is
# built (docker compose build):  bash lab/eigrpfreertr/verify.sh
# The first run builds freeRtr from its pinned source, which needs the network.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=1)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 1; done; echo "  FAIL  $n"; fail=$((fail+1)); }
on() { local r=$1 a=(); shift; for c in "$@"; do a+=(-c "$c"); done; docker exec "eigrpfree-$r" bgprouter cli "${a[@]}"; }
conf() { local r=$1; shift; on "$r" "configure terminal" "$@" end >/dev/null 2>&1; }
has() { local re=$1; shift; "$@" 2>&1 | grep -qE "$re"; }
hasnt() { ! has "$@"; }
k4() { local r=$1; shift; docker exec "eigrpfree-$r" ip route show "$@"; }
k6() { local r=$1; shift; docker exec "eigrpfree-$r" ip -6 route show "$@"; }
# free LINE...: types the lines into freeRtr's command line
free() { (sleep 1; for l in "terminal length 0" "$@"; do echo "$l"; sleep 0.5; done; sleep 1) | docker exec -i eigrpfree-rtr nc -w 3 127.0.0.1 2323 | tr -d '\r\000'; }
png() { docker exec "eigrpfree-$1" ping -c1 -W1 -I "$2" "$3"; }
docker compose build rtr >/dev/null 2>&1 || { echo "INFRASTRUCTURE: cannot build freeRtr (its source is downloaded)"; exit 2; }
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== adjacencies =="
wait_for 60 "go: IPv4 neighbor freeRtr" has '10\.89\.5\.9 +eth0 +[0-9]+ [0-9]+:' on go "show ip eigrp neighbors"
wait_for 20 "go: IPv6 neighbor freeRtr" has 'fe80::9 +eth0 +[0-9]+ [0-9]+:' on go "show ipv6 eigrp neighbors"
wait_for 20 "peer, named mode: IPv4" has '10\.89\.6\.9 +eth0' on peer "show ip eigrp neighbors"
wait_for 20 "peer, named mode: IPv6" has 'fe80::9 +eth0' on peer "show ipv6 eigrp neighbors"
wait_for 10 "freeRtr lists both over IPv4" sh -c "(sleep 1; echo 'show ipv4 eigrp 1 summary'; sleep 2) | docker exec -i eigrpfree-rtr nc -w 3 127.0.0.1 2323 | tr -d '\r' | grep -cE '10\.89\.(5\.2|6\.3) ' | grep -qx 2"

echo "== routes =="
wait_for 20 "go: freeRtr's 10.88.9.9" has 'via 10.89.5.9 dev eth0 proto (eigrp|192)' k4 go 10.88.9.9
wait_for 20 "go: peer's 10.88.0.3, through freeRtr" has 'via 10.89.5.9' k4 go 10.88.0.3
wait_for 20 "peer: go's 10.88.0.2" has 'via 10.89.6.9' k4 peer 10.88.0.2
wait_for 20 "go: freeRtr's 2001:db8:889::9" has 'via fe80::9 dev eth0' k6 go 2001:db8:889::9
wait_for 20 "go: peer's 2001:db8:88::3" has 'via fe80::9' k6 go 2001:db8:88::3
wait_for 20 "peer: go's 2001:db8:88::2" has 'via fe80::9' k6 peer 2001:db8:88::2
check "freeRtr takes go's static as external (IPv4)" has 'D EX +10\.88\.50\.0/24' free "show ipv4 route v1"
check "freeRtr takes go's static as external (IPv6)" has 'D EX +2001:db8:850::/48' free "show ipv6 route v1"
check "peer has it from freeRtr with distance 170 (IPv4)" has '10\.88\.50\.0/24 \[170/' on peer "show ip route eigrp"
check "peer has it from freeRtr with distance 170 (IPv6)" has '2001:db8:850::/48 \[170/' on peer "show ipv6 route eigrp"
wait_for 10 "ping go to peer, IPv4" png go 10.88.0.2 10.88.0.3
wait_for 10 "ping go to peer, IPv6" png go 2001:db8:88::2 2001:db8:88::3

echo "== withdrawals and queries =="
conf go "no ip route 10.88.50.0 255.255.255.0 Null0 tag 77" "no ipv6 route 2001:db8:850::/48 Null0 tag 78"
wait_for 10 "static removed at go: gone at peer (IPv4)" hasnt via k4 peer 10.88.50.0/24
wait_for 10 "static removed at go: gone at peer (IPv6)" hasnt via k6 peer 2001:db8:850::/48
conf go "ip route 10.88.50.0 255.255.255.0 Null0 tag 77" "ipv6 route 2001:db8:850::/48 Null0 tag 78"
wait_for 10 "and back (IPv4)" has via k4 peer 10.88.50.0/24
wait_for 10 "and back (IPv6)" has via k6 peer 2001:db8:850::/48
conf peer "interface Loopback0" shutdown
wait_for 10 "peer's loopback down: go loses it (IPv4)" hasnt via k4 go 10.88.0.3
wait_for 10 "peer's loopback down: go loses it (IPv6)" hasnt via k6 go 2001:db8:88::3
for r in go peer; do for f in ip ipv6; do wait_for 5 "$r: nothing stays active ($f)" hasnt '^A ' on $r "show $f eigrp topology"; done; done
conf peer "interface Loopback0" "no shutdown"
wait_for 10 "and back (IPv4)" has via k4 go 10.88.0.3
wait_for 10 "and back (IPv6)" has via k6 go 2001:db8:88::3

echo "== freeRtr as a stub =="
free "configure terminal" "router eigrp4 1" "stub conn" end >/dev/null
wait_for 20 "go shows the stub, in a new adjacency" has 'Stub Peer Advertising \(.*CONNECTED' on go "show ip eigrp neighbors detail"
# freeRtr sends its routes again after an INIT, but no INIT of its own. As a stub it only says
# so in its hellos: what it advertises stays the same.
wait_for 20 "and its routes come again" has 'via 10.89.5.9' k4 go 10.88.9.9
free "configure terminal" "router eigrp4 1" "no stub conn" end >/dev/null
wait_for 20 "no stub" hasnt 'Stub Peer' on go "show ip eigrp neighbors detail"
wait_for 20 "the routes are back" has 'via 10.89.5.9' k4 go 10.88.0.3
on go "clear ip eigrp neighbors" >/dev/null
wait_for 20 "and after clear ip eigrp neighbors" sh -c 'docker exec eigrpfree-go bgprouter cli -c "show ip eigrp neighbors detail" | grep -qE "Prefixes: [1-9]"'

echo "== restart =="
docker pause eigrpfree-rtr >/dev/null
wait_for 25 "freeRtr frozen: its routes go with the hold time (IPv4)" hasnt via k4 go 10.88.9.9
wait_for 25 "freeRtr frozen (IPv6)" hasnt via k6 go 2001:db8:889::9
# Started anew, not only thawed: a freeRtr that lost its neighbors in a freeze may leave the thread
# of one behind, which repeats its INIT every 15 s for ever and resets the adjacency (docs/eigrp.md).
docker unpause eigrpfree-rtr >/dev/null; docker restart -t 0 eigrpfree-rtr >/dev/null
wait_for 60 "and back (IPv4)" has via k4 go 10.88.0.3
wait_for 40 "and back (IPv6)" has via k6 go 2001:db8:88::3
conf go "no router eigrp 100" "no ipv6 router eigrp 100"
wait_for 20 "no router eigrp at go: peer loses its routes" sh -c '! docker exec eigrpfree-peer ip route show 10.88.0.2 | grep -q via && ! docker exec eigrpfree-peer ip -6 route show 2001:db8:88::2 | grep -q via'
for r in go peer; do check "$r: no error in the log" sh -c "! docker logs eigrpfree-$r 2>&1 | grep -E 'level=ERROR|panic'"; done

echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1 # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]
