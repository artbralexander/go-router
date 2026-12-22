#!/bin/bash
# TCP MD5 keys of BGP neighbors against FRR 10.2.1, in both directions: the default table,
# VRF red and VRF blue each have a neighbor with the same IPv4 and IPv6 address, but with
# keys of their own.
#
#   def  ==eth0== go ==eth1, VRF red==  red        every link: go 192.0.2.1, 2001:db8:9::1
#                    ==eth2, VRF blue== blue       and FRR 192.0.2.2, 2001:db8:9::2
#   unnum ==eth0, eth1== go eth3, eth4: unnumbered, one link-local address, two keys
#
# go starts passive, so FRR opens every session; later FRR is passive and go opens them.
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image
# is built (docker compose build):  bash lab/bgp-keys/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2 e=$((SECONDS+$1)); shift 2; while ((SECONDS<e)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 1; done; echo "  FAIL  $n"; fail=$((fail+1)); }
cli() { docker exec bky-go bgprouter cli -c "$1"; }
conf() { printf '%s\n' "configure terminal" "$@" "end" | docker exec -i bky-go bgprouter cli; }
invrf() { [ "$1" = def ] || echo " vrf $1"; }
up() { cli "show bgp$(invrf "$1") neighbors ${2:-192.0.2.2}" | grep -q "BGP state = Established"; }
notup() { ! up "$@"; }
route() { docker exec bky-go ip route show $([ "$1" = def ] || echo "vrf $1") | grep -q "^$2 "; }
frr() { local r=$1 a=(); shift; for l in "configure terminal" "router bgp 6500$([ "$r" = unnum ] && echo 3 || echo 2)" "$@"; do a+=(-c "$l"); done; docker exec "bky-$r" vtysh "${a[@]}"; }
# inbound: go's end of the session is port 179, so the neighbor opened it
inbound() { docker exec bky-go netstat -tn | grep ESTABLISHED | awk '{print $4}' | grep -c ':179$' | grep -qx "$1"; }
# stays N: no session of $@ comes up for N seconds
never() { local e=$((SECONDS+$1)); shift; while ((SECONDS<e)); do up "$@" && return 1; sleep 1; done; }
export -f cli conf invrf up notup route frr inbound never
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== FRR opens the sessions: every key is its VRF's =="
for v in def red blue; do
  wait_for 60 "$v: IPv4 session, password $v-key" up $v
  wait_for 30 "$v: IPv6 session, password $v-key6" up $v 2001:db8:9::2
done
wait_for 30 "unnumbered: link one" up def eth3
wait_for 30 "unnumbered: link two, the same link-local address and another key" up def eth4
check "one link-local address on both links" sh -c '[ "$(docker exec bky-unnum ip -o -6 addr show | grep -E " eth[01] " | awk "{print \$4}" | sort -u | wc -l)" = 1 ]'
check "all eight were opened by the neighbor" inbound 8
wait_for 20 "each table has its own neighbor's route" bash -c 'route def 198.51.100.10 && route red 198.51.100.20 && route blue 198.51.100.30 && ! route def 198.51.100.20 && ! route red 198.51.100.30'
check "a listening socket per VRF" bash -c '[ "$(cli "show control-plane host open-ports" | grep -c ":179 .*LISTEN\|:179.*LISTEN")" -ge 3 ]'
check "nothing is reported as refused" bash -c '! for v in "" " vrf red" " vrf blue"; do cli "show bgp$v neighbors"; done | grep -q "connections are refused"'

echo "== FRR opens: wrong key, another VRF's key, no key =="
frr red "neighbor 192.0.2.1 password blue-key" "neighbor 2001:db8:9::1 password wrong"
frr blue "no neighbor 192.0.2.1 password" "no neighbor 2001:db8:9::1 password"
frr def "no neighbor 192.0.2.1 password" "neighbor 2001:db8:9::1 password red-key6"
frr unnum "neighbor eth1 password link-one"
for v in def red blue; do wait_for 20 "$v: IPv4 session ends" notup $v; wait_for 20 "$v: IPv6 session ends" notup $v 2001:db8:9::2; done
wait_for 20 "unnumbered link two: session ends" notup def eth4
check "red: the key of VRF blue does not open a session" never 10 red
check "red: a wrong key does not (IPv6)" never 5 red 2001:db8:9::2
check "blue: an unsigned session is refused" never 5 blue
check "blue: an unsigned session is refused (IPv6)" never 5 blue 2001:db8:9::2
check "def: an unsigned session is refused" never 5 def
check "def: the key of VRF red does not open a session (IPv6)" never 5 def 2001:db8:9::2
check "unnumbered: the other link's key does not" never 5 def eth4
check "unnumbered: link one is not disturbed" up def eth3

echo "== FRR passive, go opens: the same keys =="
for v in def red blue; do frr $v "neighbor 192.0.2.1 passive" "neighbor 2001:db8:9::1 passive"; done
conf "router bgp 65001" "no neighbor 192.0.2.2 transport connection-mode passive" "no neighbor 2001:db8:9::2 transport connection-mode passive" \
  "address-family ipv4 vrf red" "no neighbor 192.0.2.2 transport connection-mode passive" "exit-address-family" \
  "address-family ipv6 vrf red" "no neighbor 2001:db8:9::2 transport connection-mode passive" "exit-address-family" \
  "address-family ipv4 vrf blue" "no neighbor 192.0.2.2 transport connection-mode passive" "exit-address-family" \
  "address-family ipv6 vrf blue" "no neighbor 2001:db8:9::2 transport connection-mode passive" "exit-address-family" >/dev/null
for v in def red blue; do
  check "$v: no session while the keys differ" never 5 $v
  check "$v: no session while the keys differ (IPv6)" never 5 $v 2001:db8:9::2
done
for v in def red blue; do frr $v "neighbor 192.0.2.1 password $v-key" "neighbor 2001:db8:9::1 password $v-key6"; done
for v in def red blue; do
  wait_for 45 "$v: IPv4 session with the right key" up $v
  wait_for 45 "$v: IPv6 session with the right key" up $v 2001:db8:9::2
done
frr unnum "neighbor eth1 password link-two"
wait_for 45 "unnumbered link two: again with its own key" up def eth4
check "only the two unnumbered sessions were opened by the neighbor" inbound 2

echo "== live changes in one VRF =="
for v in red blue; do frr $v "no neighbor 192.0.2.1 passive"; done
conf "router bgp 65001" "address-family ipv4 vrf red" "neighbor 192.0.2.2 transport connection-mode passive" "neighbor 192.0.2.2 password new-key" >/dev/null
check "red: go's password changed, the old key does not open a session" never 8 red
check "blue: not disturbed" up blue
frr red "neighbor 192.0.2.1 password new-key"
wait_for 45 "red: both sides have the new key" up red
conf "router bgp 65001" "address-family ipv4 vrf red" "no neighbor 192.0.2.2 password" >/dev/null
check "red: signed by FRR, no password here: no session" never 8 red
frr red "no neighbor 192.0.2.1 password"
wait_for 45 "red: no password on either side" up red
conf "router bgp 65001" "address-family ipv4 vrf red" "neighbor 192.0.2.2 password red-key" >/dev/null
check "red: a password again, the unsigned session is refused" never 8 red
frr red "neighbor 192.0.2.1 password red-key"
wait_for 45 "red: established with it" up red

echo "== neighbors from a listen range =="
frr def "neighbor 203.0.113.1 remote-as 65001" "neighbor 203.0.113.1 timers connect 2" "neighbor 203.0.113.1 timers 3 9"
check "no key: refused" never 8 def 203.0.113.2
check "and no neighbor was made for it" bash -c '! cli "show bgp summary" | grep -q "^203.0.113.2 "'
frr def "neighbor 203.0.113.1 password def-key"
check "a static neighbor's key: refused" never 8 def 203.0.113.2
frr def "neighbor 203.0.113.1 password range-key"
wait_for 45 "the peer group's key: established" up def 203.0.113.2

echo "== BGP removed =="
conf "no router bgp 65001" >/dev/null 2>&1
check "without BGP nothing listens" bash -c '! docker exec bky-go netstat -tln | grep -q ":179 "'

check "go log: no errors" sh -c '! docker logs bky-go 2>&1 | grep -iE "level=ERROR| ERROR |panic"'
echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1  # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]
