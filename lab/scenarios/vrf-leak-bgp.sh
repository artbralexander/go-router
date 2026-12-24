#!/bin/bash
# Scenario: VRF route leaking with a route-map, advertised by BGP to an FRR peer. VRF
# svc originates 10.50.0.0/24 (a server) and 10.51.0.0/24 with community 65000:100;
# VRF cust imports svc's routes through "import map LEAK-IN" (only 10.50.0.0/24, adds
# 65000:777) and has an eBGP session to FRR (AS 65060), which announces 192.168.60.0/24
# back; svc imports cust's routes for the return path. Checks: FRR learns only the
# permitted prefix with both communities (the origin's and the map's), traffic from FRR
# reaches the server across the leak, the denied prefix is neither advertised nor
# reachable, and live changes of the import map and of the origin's route-map reach FRR
# without resetting the session.
#
# Runs in the bgplab-gr image (FRR in the root namespace, bgprouter in rtr):
#   FRR to-rtr 10.60.0.3 (lo 192.168.60.1) -- rtr:eth0 10.60.0.2 (VRF cust)
#   rtr:svc0 10.50.0.1 (VRF svc) -- srv 10.50.0.10;  rtr:svc1 10.51.0.1 (VRF svc) -- srv2 10.51.0.10
cd "$(dirname "$0")" || exit 1
. ./lib.sh
R="ip netns exec rtr"
ip link set lo up
for n in rtr srv srv2; do ip netns add $n; nsx $n ip link set lo up; done
ip link add eth0 netns rtr type veth peer name to-rtr
ip link add svc0 netns rtr type veth peer name eth0 netns srv
ip link add svc1 netns rtr type veth peer name eth0 netns srv2
ip link set to-rtr up; ip addr add 10.60.0.3/24 dev to-rtr
$R ip link set eth0 up; $R ip link set svc0 up; $R ip link set svc1 up
nsx srv ip link set eth0 up; nsx srv ip addr add 10.50.0.10/24 dev eth0; nsx srv ip route add default via 10.50.0.1
nsx srv2 ip link set eth0 up; nsx srv2 ip addr add 10.51.0.10/24 dev eth0; nsx srv2 ip route add default via 10.51.0.1

cat >/etc/frr/frr.conf <<'F'
frr defaults traditional
hostname frr-cust
log stdout informational
!
interface lo
 ip address 192.168.60.1/24
!
router bgp 65060
 bgp router-id 10.60.0.3
 no bgp ebgp-requires-policy
 no bgp network import-check
 timers bgp 3 9
 neighbor 10.60.0.2 remote-as 65000
 address-family ipv4 unicast
  network 192.168.60.0/24
 exit-address-family
!
F
sed -i 's/^ospfd=yes/ospfd=no/; s/^ospf6d=yes/ospf6d=no/; s/^isisd=yes/isisd=no/; s/^bfdd=yes/bfdd=no/; s/^bgpd=no/bgpd=yes/' /etc/frr/daemons
/usr/lib/frr/frrinit.sh start >/tmp/frr.log 2>&1

cat >/tmp/rtr.conf <<'C'
hostname qa-leak
router-id 10.60.0.2
ip routing
vrf definition svc
 route-target export 65000:50
 route-target import 65000:60
!
vrf definition cust
 route-target export 65000:60
 route-target import 65000:50
 import map LEAK-IN
!
interface eth0
 vrf forwarding cust
 ip address 10.60.0.2 255.255.255.0
!
interface svc0
 vrf forwarding svc
 ip address 10.50.0.1 255.255.255.0
!
interface svc1
 vrf forwarding svc
 ip address 10.51.0.1 255.255.255.0
!
ip prefix-list SVC-NETS seq 5 permit 10.50.0.0/24
route-map SVC-TAG permit 10
 set community 65000:100
!
route-map LEAK-IN permit 10
 match ip address prefix-list SVC-NETS
 set community 65000:777 additive
!
router bgp 65000
 timers bgp 3 9
 address-family ipv4 vrf svc
  network 10.50.0.0 mask 255.255.255.0 route-map SVC-TAG
  network 10.51.0.0 mask 255.255.255.0 route-map SVC-TAG
 exit-address-family
 !
 address-family ipv4 vrf cust
  neighbor 10.60.0.3 remote-as 65060
 exit-address-family
C
$R bgprouter -config /tmp/rtr.conf >/tmp/router.log 2>&1 &
wait_router || { echo "router did not start"; tail -20 /tmp/router.log; exit 1; }
trap '[ "$fail" = 0 ] || { tail -30 /tmp/router.log; vtysh -c "show bgp ipv4 unicast" 2>/dev/null; bgprouter cli -c "show vrf leaks"; }' EXIT
comm() { vtysh -c "show bgp ipv4 unicast $1 json" 2>/dev/null | jq -r '.paths[0].community.string // empty'; }
has_comm() { comm "$1" | tr ' ' '\n' | grep -qx "$2"; }
frr_has() { vtysh -c "show bgp ipv4 unicast $1 json" 2>/dev/null | jq -e '.paths | length > 0' >/dev/null; }
estab() { vtysh -c "show bgp neighbors 10.60.0.2 json" 2>/dev/null | jq -r '.["10.60.0.2"].connectionsEstablished'; }

section "leak and advertisement"
wait_for 60 "FRR session up" sh -c "vtysh -c 'show bgp summary json' | jq -e '.ipv4Unicast.peers[\"10.60.0.2\"].state == \"Established\"'"
wait_for 30 "FRR learns 10.50.0.0/24 (leaked from svc into cust)" frr_has 10.50.0.0/24
check "with the origin's community 65000:100 ($(comm 10.50.0.0/24))" has_comm 10.50.0.0/24 65000:100
check "and the import map's 65000:777" has_comm 10.50.0.0/24 65000:777
check "the AS path is ours only (65000)" sh -c "vtysh -c 'show bgp ipv4 unicast 10.50.0.0/24 json' | jq -e '.paths[0].aspath.string == \"65000\"'"
refuse "the import map denies 10.51.0.0/24: FRR does not learn it" frr_has 10.51.0.0/24
check "the router lists the leak" sh -c "bgprouter cli -c 'show vrf leaks cust' | grep -q 10.50.0.0/24"
wait_for 30 "svc has FRR's 192.168.60.0/24 (reverse leak)" sh -c "$R ip route show vrf svc 192.168.60.0/24 | grep -q ."
check "FRR reaches the server through the leak" ping -c2 -W2 -I 192.168.60.1 10.50.0.10
refuse "FRR cannot reach the denied prefix" ping -c1 -W1 -I 192.168.60.1 10.51.0.10
e0=$(estab)

section "live policy changes"
cfg "route-map LEAK-IN permit 20" "set community 65000:888 additive" >/dev/null
wait_for 20 "a new map entry: FRR learns 10.51.0.0/24" frr_has 10.51.0.0/24
check "with 65000:888 and the origin's 65000:100" sh -c "has_comm() { vtysh -c 'show bgp ipv4 unicast 10.51.0.0/24 json' | jq -r '.paths[0].community.string' | tr ' ' '\n' | grep -qx \$1; }; has_comm 65000:888 && has_comm 65000:100"
wait_for 10 "and traffic to it works" ping -c1 -W1 -I 192.168.60.1 10.51.0.10
cfg "route-map LEAK-IN permit 10" "no set community 65000:777 additive" "set community 65000:999 additive" >/dev/null
wait_for 20 "a changed set clause: FRR sees 65000:999" has_comm 10.50.0.0/24 65000:999
refuse "and no longer 65000:777" has_comm 10.50.0.0/24 65000:777
cfg "route-map SVC-TAG permit 10" "no set community 65000:100" "set community 65000:101" >/dev/null
wait_for 20 "the origin's route-map changed: FRR sees 65000:101 through the leak" has_comm 10.50.0.0/24 65000:101
refuse "and not 65000:100" has_comm 10.50.0.0/24 65000:100
cfg "no route-map LEAK-IN permit 20" >/dev/null
wait_for 20 "the entry removed: FRR loses 10.51.0.0/24" sh -c "! vtysh -c 'show bgp ipv4 unicast 10.51.0.0/24 json' | jq -e '.paths | length > 0'"
check "the session was never reset ($e0 -> $(estab) establishments)" [ "$(estab)" = "$e0" ]
check "traffic to the server still works" ping -c2 -W2 -I 192.168.60.1 10.50.0.10
check "no ERROR logged" sh -c '! grep -q "level=ERROR" /tmp/router.log'
summary
