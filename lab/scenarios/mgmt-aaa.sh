#!/bin/bash
# Scenario: a management VRF with AAA. The web UI listens only in VRF mgmt; the RADIUS
# server (FreeRADIUS) is reachable only through VRF mgmt; web logins use RADIUS with
# local users as the fallback when no server answers. Checks: the operator in the
# management network logs in with RADIUS users and gets their privilege, the default
# VRF can neither reach the web UI nor route to the RADIUS server, a RADIUS reject does
# not fall back, local users work only while the server is down (killed, or unreachable
# after the server group's VRF is removed live), and accounting reaches the server.
#
# Runs in the bgplab-qa-aaa image (lab/scenarios/run.sh mgmt-aaa):
#   mgr 10.9.0.2 (FreeRADIUS, the operator) -- m0 10.9.0.1 (VRF mgmt)
#   out 10.8.0.2                             -- d0 10.8.0.1 (default VRF)
cd "$(dirname "$0")" || exit 1
. ./lib.sh
ip link set lo up
veth m0 mgr; veth d0 out
nsx mgr ip addr add 10.9.0.2/24 dev eth0; nsx mgr ip route add default via 10.9.0.1
nsx out ip addr add 10.8.0.2/24 dev eth0; nsx out ip route add default via 10.8.0.1

cat >>/etc/raddb/clients.conf <<'R'
client router {
	ipaddr = 10.9.0.1
	secret = radkey123
}
R
cat >/etc/raddb/mods-config/files/authorize <<'R'
alice Cleartext-Password := "wonderland"
	Cisco-AVPair = "shell:priv-lvl=15"
bob Cleartext-Password := "builder"
	Service-Type = NAS-Prompt-User
R
rad_start() { nsx mgr radiusd -f -l stdout >>/tmp/radius.log 2>&1 & }
rad_start

cat >/tmp/router.conf <<'C'
hostname qa-mgmt
router-id 10.8.0.1
vrf definition mgmt
!
interface m0
 vrf forwarding mgmt
 ip address 10.9.0.1 255.255.255.0
!
interface d0
 ip address 10.8.0.1 255.255.255.0
!
ip http server 0.0.0.0:8080
ip http vrf mgmt
ip http authentication aaa
username admin secret adminpw
aaa new-model
radius server R1
 address ipv4 10.9.0.2
 key radkey123
 timeout 2
 retransmit 1
aaa group server radius RADS
 server name R1
 ip vrf forwarding mgmt
aaa authentication login default group RADS local
aaa authorization exec default group RADS if-authenticated
aaa accounting exec default start-stop group RADS
C
bgprouter -config /tmp/router.conf >/tmp/router.log 2>&1 &
wait_router || { echo "router did not start"; tail -20 /tmp/router.log; exit 1; }
trap '[ "$fail" = 0 ] || { tail -20 /tmp/router.log; tail -20 /tmp/radius.log; cli -c "show aaa servers"; }' EXIT
# code NS USER PASS PATH [post]: the HTTP status of a web API request from NS
code() {
  local ns=$1 u=$2 pw=$3 path=$4 a=() addr=10.9.0.1
  [ "$ns" = out ] && addr=10.8.0.1
  [ "$5" = post ] && a=(-X POST -H "X-Requested-With: bgprouter" -d x)
  nsx "$ns" curl -s -o /dev/null -m 10 -w '%{http_code}' -u "$u:$pw" "${a[@]}" "http://$addr:8080$path"
}
is() { [ "$(code "${@:2}")" = "$1" ]; }

section "the web UI is in the management VRF"
wait_for 30 "the web UI answers from the management network" sh -c "ip netns exec mgr curl -s -o /dev/null -m 3 http://10.9.0.1:8080/"
refuse "the default VRF cannot reach the web UI" nsx out curl -s -o /dev/null -m 3 http://10.8.0.1:8080/
refuse "the default VRF has no route to the RADIUS server" ip route get 10.9.0.2
check "the router reaches the server in VRF mgmt" sh -c "ip route get 10.9.0.2 vrf mgmt | grep -q m0"

section "RADIUS logins through VRF mgmt"
wait_for 20 "alice (RADIUS, level 15) logs in" is 200 mgr alice wonderland /api/system
check "alice may change things" is 200 mgr alice wonderland /api/logs/clear post
check "bob (NAS-Prompt) logs in" is 200 mgr bob builder /api/system
check "bob is read only" is 403 mgr bob builder /api/logs/clear post
check "a wrong password is rejected" is 401 mgr alice wrong /api/system
check "a RADIUS reject does not fall back to the local user" is 401 mgr admin adminpw /api/system
check "show users lists alice's web session through RADS" sh -c 'bgprouter cli -c "show users" | grep -q "http.*alice.*group RADS"'
wait_for 10 "accounting reached the server" sh -c 'grep -rqs "User-Name = \"alice\"" /var/log/radius/radacct/'
check "show aaa servers counts the accepts" sh -c 'bgprouter cli -c "show aaa servers" | grep -A1 "RADIUS server R1" | grep -q "accepts [1-9]"'
check "the key is hidden" sh -c '! bgprouter cli -c "show running-config" | grep -q radkey123'

section "server down: local fallback"
pkill -x radiusd; sleep 1
check "the RADIUS server is down" sh -c '! pgrep -x radiusd'
wait_for 20 "the local admin logs in while RADIUS does not answer" is 200 mgr admin adminpw /api/system
check "the local admin has level 15" is 200 mgr admin adminpw /api/logs/clear post
# a web session stays valid until it is idle for 10 minutes or cleared (docs/aaa.md):
# end alice's so that her next request has to log in again
bgprouter cli -c "clear users alice" >/dev/null
check "alice cannot log in (she is not a local user)" is 401 mgr alice wonderland /api/system
rad_start
wait_for 30 "server back: alice logs in again" is 200 mgr alice wonderland /api/system
bgprouter cli -c "clear users admin" >/dev/null
check "and the local admin is rejected again (a new login)" is 401 mgr admin adminpw /api/system

section "live change: the server group leaves the VRF"
cfg "aaa group server radius RADS" "no ip vrf forwarding mgmt" >/dev/null
bgprouter cli -c "clear users alice" >/dev/null
wait_for 30 "RADIUS is unreachable from the default table: local fallback" is 200 mgr admin adminpw /api/system
check "alice fails" is 401 mgr alice wonderland /api/system
bgprouter cli -c "clear users admin" >/dev/null
cfg "aaa group server radius RADS" "ip vrf forwarding mgmt" >/dev/null
wait_for 30 "back in VRF mgmt: alice logs in" is 200 mgr alice wonderland /api/system
check "no ERROR logged" sh -c '! grep -q "level=ERROR" /tmp/router.log'
summary
