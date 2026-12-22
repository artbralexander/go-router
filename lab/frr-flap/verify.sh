#!/bin/bash
# iBGP from go-router to an FRR hub whose peer-group has `capability dynamic` and
# `addpath-tx-all-paths`, over an IPv6 session carrying IPv4 and IPv6 unicast.
# Production saw such a session (FRR 8.3.1 route reflector) reset every 3-5 minutes,
# with FRR naming "No AFI/SAFI activated for peer" as the last reset reason. This lab
# watches the session for WATCH seconds while the upstreams churn and fails on any
# reset, then shows where FRR's misleading reason comes from (see docs/routing.md,
# "FRR's last reset reason").
#
#   ff-u1, ff-u2 (FRR 10.2.1, eBGP) originate the same ROUTES IPv4 and ROUTES6 IPv6
#   prefixes (kernel blackhole routes, redistribute kernel), so the hub has two paths
#   for each and sends both with ADD-PATH.
#
# Run from the repo root in Git Bash, in your private Docker daemon:
#   bash lab/frr-flap/verify.sh
# Variables (defaults in brackets):
#   FRR=8.3.1|10.2.1 [8.3.1]            the hub's FRR version
#   MODE=both|dyn|addpath|none [both]   the hub's peer-group options
#   GOADDPATH=1|0 [1]                   go-router advertises ADD-PATH receive
#   WATCH=seconds [300]  ROUTES [300]  ROUTES6 [100]  CHURN=1|0 [1]
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
FRR=${FRR:-8.3.1}; MODE=${MODE:-both}; GOADDPATH=${GOADDPATH:-1}
WATCH=${WATCH:-300}; ROUTES=${ROUTES:-300}; ROUTES6=${ROUTES6:-100}; CHURN=${CHURN:-1}
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }

mkdir -p gen
dyn=""; ap=""
case $MODE in both) dyn=1 ap=1 ;; dyn) dyn=1 ;; addpath) ap=1 ;; none) ;; *) echo "MODE: both|dyn|addpath|none"; exit 2 ;; esac
{
  echo "frr defaults traditional"
  echo "hostname ff-hub"
  echo "log stdout informational"
  echo "router bgp 65000"
  echo " bgp router-id 10.97.0.3"
  echo " no bgp ebgp-requires-policy"
  echo " neighbor GO peer-group"
  echo " neighbor GO remote-as 65000"
  [ -n "$dyn" ] && echo " neighbor GO capability dynamic"
  echo " neighbor fd97::2 peer-group GO"
  echo " neighbor 10.97.0.11 remote-as 65101"
  echo " neighbor 10.97.0.12 remote-as 65102"
  echo " neighbor fd97::11 remote-as 65101"
  echo " neighbor fd97::12 remote-as 65102"
  echo " address-family ipv4 unicast"
  echo "  neighbor GO activate"
  echo "  neighbor GO route-reflector-client"
  [ -n "$ap" ] && echo "  neighbor GO addpath-tx-all-paths"
  echo "  no neighbor fd97::11 activate"
  echo "  no neighbor fd97::12 activate"
  echo " exit-address-family"
  echo " address-family ipv6 unicast"
  echo "  neighbor GO activate"
  echo "  neighbor GO route-reflector-client"
  [ -n "$ap" ] && echo "  neighbor GO addpath-tx-all-paths"
  echo "  neighbor fd97::11 activate"
  echo "  neighbor fd97::12 activate"
  echo " exit-address-family"
} > gen/hub.conf
{
  echo "hostname ff-go"
  echo "router-id 10.97.0.2"
  echo "ip route 10.97.50.0 255.255.255.0 Null0"
  echo "ipv6 route fd97:50::/64 Null0"
  echo "router bgp 65000"
  echo " neighbor fd97::3 remote-as 65000"
  [ "$GOADDPATH" = 1 ] && echo " neighbor fd97::3 addpath-rx"
  echo " address-family ipv4 unicast"
  echo "  neighbor fd97::3 activate"
  echo "  network 10.97.50.0/24"
  echo " exit-address-family"
  echo " address-family ipv6 unicast"
  echo "  neighbor fd97::3 activate"
  echo "  network fd97:50::/64"
  echo " exit-address-family"
  echo "end"
} > gen/go.cfg

# routes(VERB FAMILY FIRST COUNT): ip -batch lines for blackhole routes in 11.0.0.0/8 and
# up (/24s) or 2001:db8::/32 (/64s)
routes() {
  local verb=$1 fam=$2 first=$3 count=$4 i
  for ((i=first;i<first+count;i++)); do
    if [ "$fam" = 4 ]; then echo "route $verb blackhole $((11 + i/65536)).$(((i/256)%256)).$((i%256)).0/24"
    else printf 'route %s blackhole 2001:db8:%x:%x::/64\n' "$verb" $((i/65536)) $((i%65536)); fi
  done
}
batch() { docker exec -i "$1" ip -force -batch - >/dev/null 2>&1; }

FRR_HUB_IMAGE=quay.io/frrouting/frr:$FRR docker compose up -d --force-recreate >/dev/null 2>&1
echo "== iBGP to FRR $FRR route reflector (peer-group: $MODE; go addpath-rx: $GOADDPATH; $ROUTES+$ROUTES6 prefixes) =="
paths=1; [ -n "$ap" ] && [ "$GOADDPATH" = 1 ] && paths=2
for u in 1 2; do
  { routes add 4 0 "$ROUTES"; routes add 6 0 "$ROUTES6"; } | batch ff-u$u
done
hubnb() { docker exec ff-hub vtysh -c "show bgp neighbors fd97::2 json"; }
jnum() { grep -oE "\"$1\": ?[0-9]+" | head -1 | grep -oE '[0-9]+$'; }
# PfxRcd of the hub in "show bgp summary" (line 1 IPv4, line 2 IPv6) is at least $2:
# the upstreams also redistribute the container's own kernel routes (the default route)
pfxis() { [ "$(docker exec ff-go bgprouter cli -c "show bgp summary" | awk '$1=="fd97::3"{print $7}' | sed -n "$1p")" -ge "$2" ] 2>/dev/null; }
wait_for 120 "hub: go-router Established" sh -c 'docker exec ff-hub vtysh -c "show bgp neighbors fd97::2" | grep -q "BGP state = Established"'
wait_for 60 "go-router: session Established" sh -c 'docker exec ff-go bgprouter cli -c "show bgp summary" | grep fd97::3 | grep -qE "[0-9]+:[0-9]{2}:[0-9]{2}"'
case $FRR in 8.*) [ -n "$dyn" ] && check "hub: dynamic capability advertised, not received" sh -c 'docker exec ff-hub vtysh -c "show bgp neighbors fd97::2" | grep -i "dynamic:" | grep -qx " *Dynamic: advertised"' ;; esac
[ -n "$ap" ] && [ "$GOADDPATH" = 1 ] && check "hub: ADD-PATH transmit negotiated" sh -c 'docker exec ff-hub vtysh -c "show bgp neighbors fd97::2" | grep -A4 -i "addpath" | grep -qi "TX"'
wait_for 300 "go-router: $((ROUTES*paths)) IPv4 paths from the hub" pfxis 1 $((ROUTES*paths))
wait_for 120 "go-router: $((ROUTES6*paths)) IPv6 paths from the hub" pfxis 2 $((ROUTES6*paths))
wait_for 60 "hub: go-router's own prefixes received" sh -c 'docker exec ff-hub vtysh -c "show bgp ipv4 unicast 10.97.50.0/24" | grep -q "fd97::2" && docker exec ff-hub vtysh -c "show bgp ipv6 unicast fd97:50::/64" | grep -q "fd97::2"'

est0=$(hubnb | jnum connectionsEstablished); upd0=$(hubnb | jnum updatesSent)
echo "  ..  watching ${WATCH}s (churn: $CHURN), hub established=$est0 updatesSent=$upd0"
end=$((SECONDS+WATCH)); n=0
c4=$((ROUTES < 50 ? ROUTES : 50)); c6=$((ROUTES6 < 20 ? ROUTES6 : 20))
while [ $SECONDS -lt $end ]; do
  if [ "$CHURN" = 1 ]; then
    # u1 withdraws and re-announces c4 IPv4 prefixes, u2 c6 IPv6 prefixes
    routes del 4 0 $c4 | batch ff-u1; routes del 6 0 $c6 | batch ff-u2
    sleep 5
    routes add 4 0 $c4 | batch ff-u1; routes add 6 0 $c6 | batch ff-u2
    n=$((n+1))
  fi
  sleep 10
done
nb=$(hubnb); est1=$(echo "$nb" | jnum connectionsEstablished); drop1=$(echo "$nb" | jnum connectionsDropped); upd1=$(echo "$nb" | jnum updatesSent)
echo "  ..  after: hub established=$est1 dropped=$drop1 updatesSent=$upd1 (churn rounds: $n)"
check "no session reset while watching (hub connectionsEstablished stays $est0)" test "$est1" = "$est0"
check "hub still Established" sh -c "echo '$nb' | grep -q '\"bgpState\": \?\"Established\"'"
# a churn round withdraws and re-announces c4+c6 prefixes, at most one UPDATE per
# prefix and path each way; an update loop would send far more
check "hub sent a bounded number of UPDATEs ($((upd1-upd0)) for $n churn rounds)" test $((upd1-upd0)) -le $(( (n+1)*4*(c4+c6) + 100 ))
check "go-router log: no session errors" sh -c '! docker logs ff-go 2>&1 | grep -E "level=(ERROR|WARN)" | grep -iE "bgp|session|notification"'
check "hub log: no session went down" sh -c '! docker logs ff-hub 2>&1 | grep -E "fd97::2.*(ADJCHANGE.*Down|Hold Timer Expired|sending NOTIFICATION|received NOTIFICATION)"'

echo "== FRR's last reset reason when go-router opens the connection =="
# Make the hub passive so that the next session is the one go-router opens, then reset
# it from the hub. FRR copies the reason of the temporary peer it created for the
# accepted connection ("No AFI/SAFI activated for peer") into the real peer, so the
# reason it shows says nothing about why the previous session ended.
docker exec ff-hub vtysh -c "conf t" -c "router bgp 65000" -c "neighbor GO passive" >/dev/null
sleep 2
docker exec ff-hub vtysh -c "clear bgp fd97::2" >/dev/null
wait_for 120 "hub: session back, opened by go-router" sh -c 'docker exec ff-hub vtysh -c "show bgp neighbors fd97::2" | grep -q "BGP state = Established"'
reason=$(docker exec ff-hub vtysh -c "show bgp neighbors fd97::2" | grep "Last reset")
echo "  ..  hub:$reason"
check "hub names 'No AFI/SAFI activated for peer' after a reset it made itself" sh -c "echo '$reason' | grep -q 'No AFI/SAFI activated for peer'"
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]
