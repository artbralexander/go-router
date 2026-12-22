#!/bin/bash
# iBGP between loopbacks with BFD, to an FRR route reflector whose peer-group has
# `capability dynamic` and `addpath-tx-all-paths`: the session depends on the route to
# the peer's loopback. Does bgprouter reset the session when it should not, and does it
# recover when the route comes back?
#
#   go-router Loopback0 fd97:ff::2/128, FRR hub lo fd97:ff::3/128; each reaches the other's
#   loopback by a static route over the shared link (standing in for the IGP route).
#   BFD on both sides (multihop between the loopbacks).
#
# Sections:
#   1. steady: BFD up on both sides, no reset for WATCH seconds
#   2. blips: the hub's route to go-router's loopback disappears for ~0.3 s, shorter than
#      BFD's detection time: no reset
#   3. kernel route deleted behind go-router's back: written again, no lasting outage
#   4. flaps: go-router's route to the hub's loopback is removed for 10 s, FLAPS times:
#      BFD takes the session down each time, and it comes back after each restore;
#      then no further reset for WATCH seconds (the production symptom was a reset every
#      3-5 minutes)
#
# Run from the repo root in Git Bash, in your private Docker daemon:
#   bash lab/frr-flap/loopback.sh       (FRR=8.3.1|10.2.1 [8.3.1], WATCH [300], FLAPS [4])
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
FRR=${FRR:-8.3.1}; WATCH=${WATCH:-300}; FLAPS=${FLAPS:-4}
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }

mkdir -p gen
cat > gen/hub.conf <<'EOF'
frr defaults traditional
hostname ff-hub
log stdout informational
interface lo
 ipv6 address fd97:ff::3/128
ipv6 route fd97:ff::2/128 fd97::2
router bgp 65000
 bgp router-id 10.97.0.3
 no bgp ebgp-requires-policy
 neighbor GO peer-group
 neighbor GO remote-as 65000
 neighbor GO capability dynamic
 neighbor GO update-source fd97:ff::3
 neighbor GO bfd
 neighbor fd97:ff::2 peer-group GO
 neighbor 10.97.0.11 remote-as 65101
 neighbor 10.97.0.12 remote-as 65102
 neighbor fd97::11 remote-as 65101
 neighbor fd97::12 remote-as 65102
 address-family ipv4 unicast
  neighbor GO activate
  neighbor GO route-reflector-client
  neighbor GO addpath-tx-all-paths
  neighbor GO next-hop-self
  no neighbor fd97::11 activate
  no neighbor fd97::12 activate
 exit-address-family
 address-family ipv6 unicast
  neighbor GO activate
  neighbor GO route-reflector-client
  neighbor GO addpath-tx-all-paths
  neighbor GO next-hop-self
  neighbor fd97::11 activate
  neighbor fd97::12 activate
  network fd97:ff::3/128
 exit-address-family
EOF
cat > gen/go.cfg <<'EOF'
hostname ff-go
router-id 10.97.0.2
interface Loopback0
 ipv6 address fd97:ff::2/128
ip route 10.97.50.0 255.255.255.0 Null0
ipv6 route fd97:50::/64 Null0
ipv6 route fd97:ff::3/128 fd97::3
router bgp 65000
 neighbor fd97:ff::3 remote-as 65000
 neighbor fd97:ff::3 update-source Loopback0
 neighbor fd97:ff::3 bfd
 neighbor fd97:ff::3 addpath-rx
 address-family ipv4 unicast
  neighbor fd97:ff::3 activate
  network 10.97.50.0/24
 exit-address-family
 address-family ipv6 unicast
  neighbor fd97:ff::3 activate
  network fd97:50::/64
 exit-address-family
end
EOF
routes() {
  local i
  for ((i=0;i<300;i++)); do echo "route add blackhole $((11 + i/65536)).$(((i/256)%256)).$((i%256)).0/24"; done
  for ((i=0;i<100;i++)); do printf 'route add blackhole 2001:db8:0:%x::/64\n' $i; done
}

FRR_HUB_IMAGE=quay.io/frrouting/frr:$FRR docker compose up -d --force-recreate >/dev/null 2>&1
for u in 1 2; do routes | docker exec -i ff-u$u ip -force -batch - >/dev/null 2>&1; done
goconf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | docker exec -i ff-go bgprouter cli >/dev/null 2>&1; }
hubest() { docker exec ff-hub vtysh -c "show bgp neighbors fd97:ff::2 json" | grep -oE '"connectionsEstablished": ?[0-9]+' | grep -oE '[0-9]+$'; }
hubup() { docker exec ff-hub vtysh -c "show bgp neighbors fd97:ff::2" | grep -q "BGP state = Established"; }
goup() { docker exec ff-go bgprouter cli -c "show bgp summary" | grep "fd97:ff::3" | grep -qE "[0-9]+:[0-9]{2}:[0-9]{2}"; }
godown() { docker logs ff-go 2>&1 | grep -c 'msg="session down".*fd97:ff::3'; }

echo "== 1. iBGP between loopbacks with BFD, FRR $FRR route reflector =="
wait_for 150 "hub: session to go-router's loopback Established" hubup
wait_for 60 "go-router: session Established" goup
wait_for 60 "hub: BFD session to go-router up (multihop)" sh -c 'docker exec ff-hub vtysh -c "show bfd peers" | grep -A12 "peer fd97:ff::2" | grep -qi "Status: up"'
wait_for 60 "go-router: BFD session up" sh -c 'docker exec ff-go bgprouter cli -c "show bfd peers brief" | grep "fd97:ff::3" | grep -qi up'
wait_for 120 "go-router: routes from the hub (two paths per prefix)" sh -c '[ "$(docker exec ff-go bgprouter cli -c "show bgp summary" | awk '"'"'$1=="fd97:ff::3"{print $7}'"'"' | sed -n 1p)" -ge 600 ]'
e0=$(hubest); d0=$(godown)
echo "  ..  watching ${WATCH}s"
sleep "$WATCH"
check "no reset in ${WATCH}s (hub established stays $e0, go-router logged no session down)" sh -c "[ \"\$(docker exec ff-hub vtysh -c 'show bgp neighbors fd97:ff::2 json' | grep -oE '\"connectionsEstablished\": ?[0-9]+' | grep -oE '[0-9]+\$')\" = $e0 ] && [ \"\$(docker logs ff-go 2>&1 | grep -c 'msg=\"session down\".*fd97:ff::3')\" = $d0 ]"

echo "== 2. route to go-router's loopback blips on the hub for ~0.3 s (shorter than BFD detection) =="
e0=$(hubest)
for i in 1 2 3 4 5; do
  docker exec ff-hub sh -c 'ip -6 route del fd97:ff::2/128; sleep 0.3; ip -6 route replace fd97:ff::2/128 via fd97::2 proto static' >/dev/null 2>&1
  sleep 5
done
sleep 10
check "five blips: no reset (hub established stays $e0)" sh -c "[ \"\$(docker exec ff-hub vtysh -c 'show bgp neighbors fd97:ff::2 json' | grep -oE '\"connectionsEstablished\": ?[0-9]+' | grep -oE '[0-9]+\$')\" = $e0 ]"
check "hub and go-router still Established" sh -c 'docker exec ff-hub vtysh -c "show bgp neighbors fd97:ff::2" | grep -q "BGP state = Established"'

echo "== 3. kernel route to the hub's loopback deleted behind go-router's back =="
e0=$(hubest)
docker exec ff-go ip -6 route del fd97:ff::3/128 >/dev/null 2>&1
wait_for 15 "go-router writes the route again" sh -c 'docker exec ff-go ip -6 route show fd97:ff::3/128 | grep -q "via fd97::3"'
sleep 10
check "no reset (hub established stays $e0)" sh -c "[ \"\$(docker exec ff-hub vtysh -c 'show bgp neighbors fd97:ff::2 json' | grep -oE '\"connectionsEstablished\": ?[0-9]+' | grep -oE '[0-9]+\$')\" = $e0 ]"

echo "== 4. go-router's route to the hub's loopback removed for 10 s, $FLAPS times =="
for ((f=1;f<=FLAPS;f++)); do
  e0=$(hubest)
  goconf "no ipv6 route fd97:ff::3/128 fd97::3"
  wait_for 30 "flap $f: session goes down (BFD)" sh -c '! docker exec ff-go bgprouter cli -c "show bgp summary" | grep "fd97:ff::3" | grep -qE "[0-9]+:[0-9]{2}:[0-9]{2}"'
  sleep 10
  goconf "ipv6 route fd97:ff::3/128 fd97::3"
  wait_for 150 "flap $f: session back after the route returns" sh -c "goup() { docker exec ff-go bgprouter cli -c 'show bgp summary' | grep 'fd97:ff::3' | grep -qE '[0-9]+:[0-9]{2}:[0-9]{2}'; }; goup && docker exec ff-hub vtysh -c 'show bgp neighbors fd97:ff::2' | grep -q 'BGP state = Established'"
  wait_for 60 "flap $f: BFD up again" sh -c 'docker exec ff-go bgprouter cli -c "show bfd peers brief" | grep "fd97:ff::3" | grep -qi up'
  e1=$(hubest)
  check "flap $f: exactly one new session ($e0 -> $e1)" test "$e1" = $((e0+1))
done
e0=$(hubest); d0=$(godown)
echo "  ..  watching ${WATCH}s after the last flap"
sleep "$WATCH"
check "no reset in ${WATCH}s after recovery (hub established stays $e0)" sh -c "[ \"\$(docker exec ff-hub vtysh -c 'show bgp neighbors fd97:ff::2 json' | grep -oE '\"connectionsEstablished\": ?[0-9]+' | grep -oE '[0-9]+\$')\" = $e0 ] && [ \"\$(docker logs ff-go 2>&1 | grep -c 'msg=\"session down\".*fd97:ff::3')\" = $d0 ]"
wait_for 60 "go-router: all routes from the hub again" sh -c '[ "$(docker exec ff-go bgprouter cli -c "show bgp summary" | awk '"'"'$1=="fd97:ff::3"{print $7}'"'"' | sed -n 1p)" -ge 600 ]'
echo "  ..  go-router session down log lines:"; docker logs ff-go 2>&1 | grep -E 'session down|bfd down' | sed 's/^/        /' | tail -12
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]
