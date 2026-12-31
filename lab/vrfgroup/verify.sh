#!/bin/bash
# BGP peer groups in VRFs against FRR 10.2.1. The neighbors in VRF red and VRF blue have no
# settings of their own (but one AS number): AS, password, timers, BFD and the filters of
# each address family come from the group CE of their VRF. The default instance has a group
# of that name too, with other settings.
#
#   a (192.0.2.2, AS 65010) --+--eth0, VRF red-- go --eth1, VRF blue-- c (192.0.2.2, AS 65020)
#   b (192.0.2.3, AS 65011) --+
#
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image is
# built (docker compose build):  bash lab/vrfgroup/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2 e=$((SECONDS+$1)); shift 2; while ((SECONDS<e)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 1; done; echo "  FAIL  $n"; fail=$((fail+1)); }
cli() { docker exec vg-go bgprouter cli -c "$1"; }
conf() { printf '%s\n' "configure terminal" "router bgp 65001" "$@" "end" | docker exec -i vg-go bgprouter cli; }
up() { cli "show bgp vrf $1 neighbors $2" | grep -q "BGP state = Established"; }
notup() { ! up "$@"; }
never() { local e=$((SECONDS+$1)); shift; while ((SECONDS<e)); do up "$@" && return 1; sleep 1; done; }
got() { cli "show bgp vrf $1 $2 unicast" | grep -q "$3"; } # VRF, family, prefix
notgot() { ! got "$@"; }
frr() { local r=$1 as=$2 a=(); shift 2; for l in "configure terminal" "router bgp $as" "$@"; do a+=(-c "$l"); done; docker exec "vg-$r" vtysh "${a[@]}"; }
# how often a session of the FRR router came up: a reset makes it one more
times() { docker exec "vg-$1" vtysh -c "show bgp neighbors $2 json" | sed -n 's/.*"connectionsEstablished": *\([0-9]*\).*/\1/p' | head -1; }
community() { docker exec "vg-$1" vtysh -c "show bgp $2 unicast $3" | grep -q "Community: $4"; }
running() { cli "show running-config" | sed -n '/^router bgp/,/^[^ ]*$/p'; }
export -f cli conf up notup never got notgot frr times community running
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== sessions with the settings of the VRF's group only =="
wait_for 60 "red: a, IPv4" up red 192.0.2.2
wait_for 30 "red: a, IPv6" up red 2001:db8:9::2
wait_for 30 "red: b, with an AS of its own" up red 192.0.2.3
wait_for 30 "blue: c, another group CE" up blue 192.0.2.2
check "nothing is reported as refused" bash -c '! for v in red blue; do cli "show bgp vrf $v neighbors"; done | grep -q "connections are refused"'
check "hold time of the group on the session" bash -c 'docker exec vg-a vtysh -c "show bgp neighbors 192.0.2.1" | grep -q "Hold time is 9 seconds"'
wait_for 30 "BFD from the group" bash -c 'docker exec vg-a vtysh -c "show bfd peers brief" | grep "192.0.2.1 " | grep -qw up'
check "blue: no BFD, its group has none" bash -c 'b=$(cli "show bfd peers brief"); grep -qw red <<<"$b" && ! grep -qw blue <<<"$b"'
check "neighbors name their group" bash -c 'cli "show bgp vrf red neighbors 192.0.2.2" | grep -q "Member of peer-group CE"'
check "show peer-group" bash -c 'cli "show bgp vrf red peer-group CE" | tee /dev/stderr | grep -q "192.0.2.2 .*Established" && cli "show bgp vrf blue peer-group CE" | grep -q "remote AS 65020"'

echo "== filters per address family =="
wait_for 20 "red: IPv4 route that IN4 permits" got red ipv4 198.51.100.10/32
wait_for 20 "red: IPv6 route that IN6 permits" got red ipv6 2001:db8:a:2::/64
check "red: IPv4 route that IN4 denies" notgot red ipv4 10.66.0.2/32
check "red: IPv6 route that IN6 denies" notgot red ipv6 2001:db8:b:2::/64
wait_for 20 "blue: no filter" got blue ipv4 10.66.0.2/32
wait_for 20 "route-map out of the ipv4 block" community a ipv4 172.16.4.0/24 65001:4
wait_for 20 "route-map out of the ipv6 block" community a ipv6 2001:db8:4::/64 65001:6

echo "== live: the group's policy changes, no session is reset =="
a4=$(times a 192.0.2.1) a6=$(times a 2001:db8:9::1) b4=$(times b 192.0.2.1)
conf "address-family ipv4 vrf red" "neighbor CE prefix-list WIDE in" >/dev/null
wait_for 20 "the wider prefix-list counts for a" got red ipv4 10.66.0.2/32
wait_for 20 "and for b" got red ipv4 10.66.0.3/32
check "the ipv6 filter is untouched" notgot red ipv6 2001:db8:b:2::/64
conf "address-family ipv4 vrf red" "no neighbor CE route-map OUT4 out" >/dev/null
wait_for 20 "the route-map is gone: no community" bash -c '! community a ipv4 172.16.4.0/24 65001:4'
export a4 a6 b4
check "no session was reset ($a4 $a6 $b4)" bash -c '[ -n "$a4$a6$b4" ] && [ "$(times a 192.0.2.1) $(times a 2001:db8:9::1) $(times b 192.0.2.1)" = "$a4 $a6 $b4" ]'

echo "== live: the group's password changes =="
c4=$(times c 192.0.2.1); export c4
conf "address-family ipv4 vrf red" "neighbor CE password new-key" >/dev/null
wait_for 20 "a: the session ends" notup red 192.0.2.2
check "a: the old key opens none" never 8 red 192.0.2.2
check "a: nor over IPv6, whose block repeats the group" never 3 red 2001:db8:9::2
frr a 65010 "neighbor 192.0.2.1 password new-key" "neighbor 2001:db8:9::1 password new-key"
frr b 65011 "neighbor 192.0.2.1 password new-key"
wait_for 45 "a: up with the new key" up red 192.0.2.2
wait_for 45 "a: IPv6 too" up red 2001:db8:9::2
wait_for 45 "b: too" up red 192.0.2.3
check "blue is not disturbed" bash -c 'up blue 192.0.2.2 && [ "$(times c 192.0.2.1)" = "$c4" ]'

echo "== neighbors from the VRF's listen range =="
frr a 65010 "neighbor 203.0.113.1 remote-as 65001" "neighbor 203.0.113.1 timers connect 2"
check "no key: refused" never 8 red 203.0.113.2
frr a 65010 "neighbor 203.0.113.1 password new-key"
wait_for 45 "the group's key: established" up red 203.0.113.2
check "listed as dynamic" bash -c 'cli "show bgp vrf red peer-group" | grep -q "203.0.113.2 .*dynamic"'

echo "== activation of the group =="
conf "address-family ipv6 vrf red" "no neighbor CE activate" >/dev/null
wait_for 20 "off in ipv6: the IPv6 neighbor ends" notup red 2001:db8:9::2
check "the IPv4 neighbors stay" up red 192.0.2.2
conf "address-family ipv6 vrf red" "neighbor CE activate" >/dev/null
wait_for 45 "on again" up red 2001:db8:9::2

echo "== save and restart =="
cli "write memory" >/dev/null
before=$(running); pid=$(docker exec vg-go pidof bgprouter)
check "the memberships are in the running configuration" bash -c 'running | grep -q "^  neighbor 2001:db8:9::2 peer-group CE$"'
docker exec vg-go sh -c "kill $pid"
wait_for 30 "the router is a new process" bash -c 'p=$(docker exec vg-go pidof bgprouter) && [ -n "$p" ] && [ "$p" != "'"$pid"'" ] && cli "show version"'
wait_for 60 "a: up again" up red 192.0.2.2
wait_for 60 "a: IPv6 up again" up red 2001:db8:9::2
wait_for 60 "b: up again" up red 192.0.2.3
wait_for 60 "c: up again" up blue 192.0.2.2
after=$(running); export before after
check "the same configuration as before" bash -c '[ -n "$before" ] && [ "$before" = "$after" ]'
wait_for 20 "red: the changed filter still counts" got red ipv4 10.66.0.2/32
check "red: IPv6 filter" notgot red ipv6 2001:db8:b:2::/64

echo "== the group goes =="
conf "address-family ipv4 vrf blue" "no neighbor CE peer-group" >/dev/null
wait_for 20 "blue: its member goes with it" bash -c '! cli "show bgp vrf blue summary" | grep -q "^192.0.2.2 "'
check "red keeps its group" up red 192.0.2.2
conf "address-family ipv4 vrf blue" "neighbor 192.0.2.2 remote-as 65020" "neighbor 192.0.2.2 password blue-key" "neighbor 192.0.2.2 peer-group CE" >/tmp/vg.$$ 2>&1
check "a member of a group that is not there: warned" grep -q "Warning: vrf blue: neighbor 192.0.2.2 names peer-group CE" /tmp/vg.$$
rm -f /tmp/vg.$$
wait_for 45 "and up with its own settings" up blue 192.0.2.2

check "go log: no errors" sh -c '! docker logs vg-go 2>&1 | grep -iE "level=ERROR| ERROR |panic"'
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] || { cli "show bgp vrf red neighbors"; docker logs vg-go 2>&1 | tail -40; }
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1  # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]
