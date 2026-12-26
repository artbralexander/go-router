#!/bin/bash
# DHCPv6 prefix delegation server and relay agent against real clients: two downstream
# bgprouters whose WAN PD clients ask for prefixes, one directly and one through a
# bgprouter relay agent; then the relay agent in front of Kea. One privileged container
# of the QA image (lab/scenarios: kea-dhcp6), without networking:
#   docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" bgplab-qa bash /lab/dhcp/pd.sh
#
#   h1 --lan-- cpe1 --wan/dl1-- R --core/upl-- relay --acc/wan-- cpe2 --lan-- h2
#                                            relay --kl-- kea
# R (this namespace) delegates /56s: to cpe1 from pool CUST (pool on interface dl1), to
# cpe2 from pool FAR (a pool for requests relayed from 2001:db8:5::/64).
cd /lab/scenarios 2>/dev/null || cd "$(dirname "$0")/../scenarios" || exit 1
. ./lib.sh
RL() { BGPROUTER_API=/run/bgprouter-relay/api.sock bgprouter cli "$@"; }
C1() { BGPROUTER_API=/run/bgprouter-cpe1/api.sock bgprouter cli "$@"; }
C2() { BGPROUTER_API=/run/bgprouter-cpe2/api.sock bgprouter cli "$@"; }
# cfgx API LINE...: configure terminal on another router
cfgx() { local s=$1 a=(-c "configure terminal") l; shift; for l in "$@"; do a+=(-c "$l"); done; BGPROUTER_API=$s bgprouter cli "${a[@]}" -c end; }
wait_sock() { local i; for i in $(seq 1 60); do BGPROUTER_API=$1 bgprouter cli -c "show version" >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }
# link A NSA B NSB: a veth pair, A in NSA ("" = here), B in NSB
link() {
  ip link add "$1" type veth peer name "$3"
  [ -n "$2" ] && ip link set "$1" netns "$2"
  [ -n "$4" ] && ip link set "$3" netns "$4"
  ${2:+ip netns exec $2} ip link set "$1" up
  ${4:+ip netns exec $4} ip link set "$3" up
}
ip link set lo up
for ns in cpe1 cpe2 relay h1 h2 kea; do ip netns add $ns; nsx $ns ip link set lo up; done
link dl1 "" wan cpe1
link core "" upl relay
link acc relay wan cpe2
link lan cpe1 eth0 h1
link lan cpe2 eth0 h2
link kl relay eth0 kea
nsx kea ip -6 addr add 2001:db8:a::2/64 dev eth0 nodad
nsx kea ip -6 route add default via 2001:db8:a::1

cat >/tmp/r.conf <<'EOC'
hostname server
router-id 192.0.2.1
ipv6 local pool CUST 2001:db8:100::/48 56
ipv6 local pool FAR 2001:db8:300::/48 56
ipv6 dhcp database /tmp/dh6.json
ipv6 dhcp pool dl1
 prefix-delegation pool CUST lifetime 600 300
!
ipv6 dhcp pool far
 link-address 2001:db8:5::/64
 prefix-delegation pool FAR lifetime 600 300
!
interface dl1
 ipv6 address 2001:db8:f1::1/64
 ipv6 nd ra
 ipv6 nd ra interval 4
!
interface core
 ipv6 address 2001:db8:9::1/64
!
EOC
cat >/tmp/relay.conf <<'EOC'
hostname relay1
router-id 192.0.2.2
api socket /run/bgprouter-relay/api.sock
ipv6 unicast-routing
ipv6 dhcp-relay option remote-id
interface upl
 ipv6 address 2001:db8:9::2/64
!
interface kl
 ipv6 address 2001:db8:a::1/64
!
interface acc
 ipv6 address 2001:db8:5::1/64
 ipv6 nd ra
 ipv6 nd ra interval 4
 ipv6 dhcp relay destination 2001:db8:9::1
!
ipv6 route ::/0 2001:db8:9::1
EOC
for n in 1 2; do cat >/tmp/cpe$n.conf <<EOC
hostname cpe$n
router-id 192.0.2.1$n
api socket /run/bgprouter-cpe$n/api.sock
interface wan
 ipv6 address autoconfig
 ipv6 dhcp client pd hint ::/56
!
interface lan
 ipv6 address dhcp-pd subnet-id 1
 ipv6 nd ra
 ipv6 nd ra interval 4
!
EOC
done
bgprouter -config /tmp/r.conf >/tmp/r.log 2>&1 &
rpid=$!
nsx relay bgprouter -config /tmp/relay.conf >/tmp/relay.log 2>&1 &
wait_router || { echo "server did not start"; cat /tmp/r.log; exit 1; }
wait_sock /run/bgprouter-relay/api.sock || { echo "relay did not start"; cat /tmp/relay.log; exit 1; }
nsx cpe1 bgprouter -config /tmp/cpe1.conf >/tmp/cpe1.log 2>&1 &
nsx cpe2 bgprouter -config /tmp/cpe2.conf >/tmp/cpe2.log 2>&1 &
trap '[ "$fail" = 0 ] || { for f in r relay cpe1 cpe2; do echo "== $f"; grep -E "WARN|ERROR|deleg|prefix" /tmp/$f.log | tail -15; done;
  cli -c "show ipv6 dhcp binding" -c "show ipv6 dhcp statistics";
 RL -c "show ip dhcp relay"; ip -6 route; tail -20 /tmp/kea6.log 2>/dev/null; }' EXIT

diag() { for ns in cpe1 h1 relay cpe2 h2; do echo "== $ns"; nsx $ns ip -6 route; nsx $ns sysctl net.ipv6.conf.all.forwarding net.ipv6.conf.wan.accept_ra 2>/dev/null; done; ip -6 route; nft list ruleset | head -60; }
host_v6() { nsx "$1" ip -6 -o addr show dev eth0 scope global | grep -q "$2"; }
rroute() { ip -6 route show "$1" | grep -q "$2"; }

section "direct delegation: cpe1 on dl1"
wait_for 60 "server binds a /56 from CUST to cpe1" sh -c 'bgprouter cli -c "show ipv6 dhcp binding" | grep "2001:db8:100::/56" | grep -q bound'
check "route to it through cpe1's link-local address on dl1" rroute 2001:db8:100::/56 "via fe80::.* dev dl1"
check "show ipv6 route lists it (protocol dhcp6-pd)" sh -c 'bgprouter cli -c "show ipv6 route" | grep -q "2001:db8:100::/56"'
wait_for 30 "cpe1 numbers its LAN from the prefix" sh -c 'ip netns exec cpe1 ip -6 addr show dev lan | grep -q "2001:db8:100:1::1/64"'
wait_for 30 "h1 forms an address in it" host_v6 h1 "2001:db8:100:1:"
wait_for 20 "h1 reaches the server through the delegated prefix" nsx h1 ping -6 -c 1 -W 2 2001:db8:9::1 || diag

section "relayed delegation: cpe2 behind the relay agent"
wait_for 60 "server binds a /56 from FAR to cpe2 (link-address selects the pool)" sh -c 'bgprouter cli -c "show ipv6 dhcp binding" | grep "2001:db8:300::/56" | grep -q bound'
check "server routes it through the relay agent" rroute 2001:db8:300::/56 "via 2001:db8:9::2 dev core"
check "relay agent lists the delegation (show ipv6 dhcp relay binding)" sh -c 'BGPROUTER_API=/run/bgprouter-relay/api.sock bgprouter cli -c "show ipv6 dhcp relay binding" | grep "2001:db8:300::/56" | grep -q "fe80::.*acc"'
check "relay agent routes it through cpe2's link-local address" sh -c 'ip netns exec relay ip -6 route show 2001:db8:300::/56 | grep -q "via fe80::.* dev acc"'
wait_for 30 "h2 forms an address in it" host_v6 h2 "2001:db8:300:1:"
wait_for 20 "h2 reaches the server through relay and delegated prefix" nsx h2 ping -6 -c 1 -W 2 2001:db8:9::1
check "show ipv6 local pool: one prefix in use in each pool" sh -c 'o=$(bgprouter cli -c "show ipv6 local pool"); echo "$o" | grep -qE "^CUST .* 255 +1$" && echo "$o" | grep -qE "^FAR .* 255 +1$"'
check "statistics count the delegations and relayed requests" sh -c 'o=$(bgprouter cli -c "show ipv6 dhcp statistics"); echo "$o" | grep -qE "pd-delegated +2" && echo "$o" | grep -qE "relayed-replies +[1-9]"'
check "relay counters (show ip dhcp relay)" sh -c 'BGPROUTER_API=/run/bgprouter-relay/api.sock bgprouter cli -c "show ip dhcp relay" | grep -qE "pd-routes6: [1-9]"'

section "bindings survive a restart of the server"
kill -TERM $rpid; wait $rpid 2>/dev/null
check "routes withdrawn while the server is down" sh -c '! ip -6 route show 2001:db8:100::/56 | grep -q via'
bgprouter -config /tmp/r.conf >>/tmp/r.log 2>&1 &
rpid=$!
wait_router || { echo "server did not restart"; exit 1; }
wait_for 10 "both routes back from the lease file, before any renewal" sh -c 'ip -6 route show 2001:db8:100::/56 | grep -q "dev dl1" && ip -6 route show 2001:db8:300::/56 | grep -q "dev core"'
check "same prefixes bound" sh -c 'o=$(bgprouter cli -c "show ipv6 dhcp binding"); echo "$o" | grep -q "2001:db8:100::/56" && echo "$o" | grep -q "2001:db8:300::/56"'
wait_for 20 "h1 reaches the server again" nsx h1 ping -6 -c 1 -W 2 2001:db8:9::1

section "release through the relay agent"
pd_off() { cfgx "$1" "interface lan" "no ipv6 address dhcp-pd subnet-id 1" "interface wan" "no ipv6 dhcp client pd"; }
pd_on() { cfgx "$1" "interface wan" "ipv6 dhcp client pd hint ::/56" "interface lan" "ipv6 address dhcp-pd subnet-id 1"; }
check "cpe2 drops its PD client" pd_off /run/bgprouter-cpe2/api.sock
wait_for 20 "server drops the binding on Release" sh -c '! bgprouter cli -c "show ipv6 dhcp binding" | grep -q "2001:db8:300::/56"'
check "server route removed" sh -c '! ip -6 route show 2001:db8:300::/56 | grep -q via'
wait_for 10 "relay agent route removed" sh -c '! ip netns exec relay ip -6 route show 2001:db8:300::/56 | grep -q via'

section "relay agent in front of Kea"
cat >/tmp/kea6.json <<'EOC'
{"Dhcp6": {
  "interfaces-config": {"interfaces": ["eth0/2001:db8:a::2"]},
  "lease-database": {"type": "memfile", "persist": false},
  "renew-timer": 100, "rebind-timer": 160, "preferred-lifetime": 200, "valid-lifetime": 300,
  "subnet6": [{"id": 1, "subnet": "2001:db8:5::/64",
    "pd-pools": [{"prefix": "2001:db8:700::", "prefix-len": 48, "delegated-len": 56}]}],
  "loggers": [{"name": "kea-dhcp6", "output_options": [{"output": "/tmp/kea6.log"}], "severity": "DEBUG", "debuglevel": 99}]
}}
EOC
mkdir -p /run/kea /var/lib/kea /var/run/kea
KEA_PIDFILE_DIR=/tmp KEA_LOCKFILE_DIR=none KEA_LOG_FILE_DIR=/tmp ip netns exec kea kea-dhcp6 -c /tmp/kea6.json >/tmp/kea6.out 2>&1 &
cfgx /run/bgprouter-relay/api.sock "interface acc" "no ipv6 dhcp relay destination 2001:db8:9::1" "ipv6 dhcp relay destination 2001:db8:a::2" >/dev/null
sleep 2
check "cpe2 asks again" pd_on /run/bgprouter-cpe2/api.sock
wait_for 60 "cpe2 gets a prefix from Kea through the relay agent" sh -c 'BGPROUTER_API=/run/bgprouter-cpe2/api.sock bgprouter cli -c "show wan" | grep -q "2001:db8:700:"'
check "Kea saw the Remote-Id and Interface-Id" sh -c 'grep -q "type=00037" /tmp/kea6.log && grep -q "type=00018" /tmp/kea6.log'
check "relay agent routes Kea's delegation" sh -c 'ip netns exec relay ip -6 route show | grep "^2001:db8:700:" | grep -q "dev acc"'
wait_for 30 "h2 forms an address in Kea's prefix" host_v6 h2 "2001:db8:700:"
wait_for 20 "h2 reaches the relay agent through it" nsx h2 ping -6 -c 1 -W 2 2001:db8:5::1

section "clear, in-place change, removal"
check "clear ipv6 dhcp binding PREFIX removes binding and route" sh -c 'bgprouter cli -c "clear ipv6 dhcp binding 2001:db8:100::/56" | grep -q "1 cleared" && ! ip -6 route show 2001:db8:100::/56 | grep -q via'
pd_cycle() { pd_off "$1" && sleep 1 && pd_on "$1"; }
check "cpe1 drops its PD client and asks again" pd_cycle /run/bgprouter-cpe1/api.sock
wait_for 60 "cpe1 bound again" rroute 2001:db8:100::/56 "dev dl1"
cfg "ipv6 dhcp pool dl1" "prefix-delegation pool CUST lifetime 900 600" >/dev/null
sleep 2
check "a lifetime change keeps the binding and its route" rroute 2001:db8:100::/56 "dev dl1"
cfg "no ipv6 dhcp pool dl1" >/dev/null
wait_for 10 "removing the pool removes the route" sh -c '! ip -6 route show 2001:db8:100::/56 | grep -q via'
check "and the binding" sh -c '! bgprouter cli -c "show ipv6 dhcp binding" | grep -q "2001:db8:100::/56"'
pkill -TERM bgprouter 2>/dev/null; pkill kea-dhcp6 2>/dev/null; wait 2>/dev/null
summary
