#!/bin/sh
# Connectivity fault management on real ports:
#
#   h1 --c1 [r1] t1 -- t1 [r2] t2 -- t1 [r3] c1-- h3          VLAN 10
#                          p1 -- eth0 [d1]                     dot1ag-utils, no VLAN tag
#                          p2 -- eth0 [d2]                     dot1ag-utils, VLAN 10 tagged
#
# CUST, level 5: up MEPs 1 (r1 c1) and 3 (r3 c1), and 4 on d2; MIPs in r2.
# OPER, level 2: down MEPs on both ends of r1-r2. LINK, level 0: p1, a port's service.
set -u
. "${LAB:-/lab}/lib.sh"
for i in r1 r2 r3 h1 h3 d1 d2; do ns $i; done
cable r1 c1 h1 eth0; cable r1 t1 r2 t1; cable r2 t2 r3 t1; cable r3 c1 h3 eth0
cable r2 p1 d1 eth0; cable r2 p2 d2 eth0
ip -n h1 addr add 10.10.0.1/24 dev eth0; ip -n h3 addr add 10.10.0.3/24 dev eth0
ip -n d2 link add link eth0 name eth0.10 type vlan id 10; ip -n d2 link set eth0.10 up

head_() { printf 'hostname %s\nrouter-id 10.255.0.%s\napi socket /run/%s/api.sock\nethernet cfm global\n' "$1" "${1#r}" "$1"; }
cust='ethernet cfm domain CUST level 5
 service S10 vlan 10
  continuity-check
  continuity-check interval 1s'
{ head_ r1; cat <<X; } >/tmp/r1.conf
ethernet cfm alarm delay 2500
ethernet cfm alarm reset 2500
$cust
ethernet cfm domain OPER level 2
 service L vlan 10 direction down
  continuity-check
  continuity-check interval 100ms
track 1 ethernet cfm mep domain CUST service S10 mpid 3
vlan 10
interface c1
 switchport mode access
 switchport access vlan 10
 ethernet cfm mep domain CUST mpid 1 vlan 10
interface t1
 switchport mode trunk
 ethernet cfm mep domain OPER mpid 101 vlan 10
X
{ head_ r2; cat <<X; } >/tmp/r2.conf
ethernet cfm domain CUST level 5
 mip auto-create
 service S10 vlan 10
ethernet cfm domain OPER level 2
 service L vlan 10 direction down
  continuity-check
  continuity-check interval 100ms
ethernet cfm domain LINK level 0
 service P1 port
  continuity-check
  continuity-check interval 1s
vlan 10
interface t1
 switchport mode trunk
 ethernet cfm mep domain OPER mpid 102 vlan 10
interface t2
 switchport mode trunk
interface p1
 ip address 10.20.0.2 255.255.255.0
 ethernet cfm mep domain LINK mpid 21 port
interface p2
 switchport mode trunk
X
{ head_ r3; cat <<X; } >/tmp/r3.conf
$cust
vlan 10
interface t1
 switchport mode trunk
interface c1
 switchport mode access
 switchport access vlan 10
 ethernet cfm mep domain CUST mpid 3 vlan 10
X
start r1; start r2; start r3
ping4() { ip netns exec "$1" ping -c1 -W1 "$2"; }

echo "== continuity checks =="
wait_for 20 "r1 hears MEP 3 of r3 through r2" has r1 "show ethernet cfm maintenance-points remote" "^3 CUST S10 vlan 10 5 .* Up Up - c1 up"
wait_for 20 "r3 hears MEP 1 of r1" has r3 "show ethernet cfm maintenance-points remote" "^1 CUST S10 .* up"
wait_for 20 "the operator's MEPs hear each other" has r1 "show ethernet cfm maintenance-points remote" "^102 OPER L .* t1 up"
check "no errors" has r1 "show ethernet cfm errors" "No continuity check errors"
check "the track object is up" has r1 "show track 1" "is Up"
check "r2 has MIPs on its trunks" has r2 "show ethernet cfm maintenance-points local" "MIP t2"
wait_for 10 "the hosts reach each other" ping4 h1 10.10.0.3
# nothing of level 5 or below leaves the customer's port, and nothing of it comes in
ip netns exec h1 timeout 4 tshark -i eth0 -f 'ether proto 0x8902 or (vlan and ether proto 0x8902)' -w /tmp/h1.pcap >/dev/null 2>&1
check "the customer's port shows no CFM frames" sh -c 'test "$(tshark -r /tmp/h1.pcap 2>/dev/null | wc -l)" = 0'

echo "== the frames, read by tshark =="
ip netns exec r2 timeout 4 tshark -i t2 -f 'vlan and ether proto 0x8902' -w /tmp/t2.pcap >/dev/null 2>&1
tshark -r /tmp/t2.pcap -V 2>/dev/null >/tmp/t2.txt
check "a CCM of level 5 with the names" sh -c 'grep -q "MD Level: 5\|CFM MD Level: 5" /tmp/t2.txt && grep -q "CUST" /tmp/t2.txt && grep -q "S10" /tmp/t2.txt'
check "nothing is malformed" sh -c 'test -s /tmp/t2.txt && ! grep -i malformed /tmp/t2.txt'
check "the operator's level does not leave r2" sh -c '! grep "MD Level: 2" /tmp/t2.txt'

echo "== loopback and linktrace =="
check "ping ethernet to a MEP ID" has r1 "ping ethernet mpid 3 domain CUST vlan 10 repeat 5 timeout 1" "100 percent|\(5/5\)"
check "ping ethernet to every MEP" has r1 "ping ethernet multicast domain CUST vlan 10 repeat 2 timeout 1" "Answered: "
check "with data" has r1 "ping ethernet mpid 3 domain CUST vlan 10 size 1200 repeat 3 timeout 1" "\(3/3\)"
sh_ r1 "traceroute ethernet mpid 3 domain CUST vlan 10 timeout 3" >/tmp/trace.txt
check "traceroute passes r2 and ends in r3" sh -c 'cat /tmp/trace.txt; tr -s " " </tmp/trace.txt | grep -Eq "^[12] r2 .* RlyFDB FWD" && tr -s " " </tmp/trace.txt | grep -Eq "^[23] r3 .* RlyHit Not FWD"'
mip=$(sh_ r2 "show ethernet cfm maintenance-points local" | tr -s ' ' | grep 'MIP t1' | grep -oE '([0-9a-f]{2}:){5}[0-9a-f]{2}' | head -1)
check "ping ethernet to a MIP of r2 ($mip)" has r1 "ping ethernet $mip domain CUST vlan 10 repeat 3 timeout 1" "\(3/3\)"
check "ping ethernet over the operator's link" has r1 "ping ethernet mpid 102 domain OPER vlan 10 repeat 3 timeout 1" "\(3/3\)"

echo "== defects =="
ip -n r3 link set c1 down # the customer's port: MEP 3 goes on and says so
wait_for 10 "a port that is down: r1 is told" has r1 "show ethernet cfm maintenance-points remote" "^3 CUST .* Down"
wait_for 10 "and the track object goes down" has r1 "show track 1" "is Down"
ip -n r3 link set c1 up
wait_for 10 "up again" has r1 "show track 1" "is Up"
ip netns exec r2 tc qdisc add dev t2 clsact 2>/dev/null
ip netns exec r2 tc filter add dev t2 egress pref 1 protocol all matchall action drop # one direction only
wait_for 10 "r3 loses MEP 1" has r3 "show ethernet cfm maintenance-points remote" "^1 CUST .* down"
wait_for 10 "r3's MEP reports it" has r3 "show ethernet cfm maintenance-points local detail" "Defects: .*RemoteCCM"
wait_for 10 "r1 still hears MEP 3, with RDI" has r1 "show ethernet cfm maintenance-points remote" "^3 CUST .* RDI c1 up"
wait_for 10 "the log has the defect" grep -q "defect" /tmp/r3.log
ip netns exec r2 tc filter del dev t2 egress pref 1
wait_for 15 "all is well again" has r3 "show ethernet cfm maintenance-points local detail" "Defects: none"
ip -n r2 link set t1 down
wait_for 5 "the operator's MEP sees a dead link within a second or two" has r1 "show ethernet cfm maintenance-points remote" "^102 OPER .* down"
ip -n r2 link set t1 up
wait_for 20 "and its return" has r1 "show ethernet cfm maintenance-points remote" "^102 OPER .* t1 up"
conf r3 "ethernet cfm domain CUST level 5" "service S10 vlan 10" "continuity-check interval 100ms"
wait_for 10 "another interval is an error, not a neighbor" has r1 "show ethernet cfm errors" "[Ii]nterval"
conf r3 "ethernet cfm domain CUST level 5" "service S10 vlan 10" "continuity-check interval 1s"
wait_for 15 "and the end of it" has r1 "show ethernet cfm maintenance-points remote" "^3 CUST .* up"

echo "== dot1ag-utils =="
d1mac=$(ip -n d1 -br link show eth0 | awk '{print $3}')
p1mac=$(sh_ r2 "show ethernet cfm maintenance-points local" | tr -s ' ' | grep '^21 LINK' | grep -oE '([0-9a-f]{2}:){5}[0-9a-f]{2}' | head -1)
ip netns exec d1 dot1agd -i eth0 >/tmp/dot1agd.log 2>&1 &
ip netns exec d1 dot1ag_ccd -i eth0 -t 1000 -d LINK -a P1 -m 22 -l 0 -V >/tmp/ccd.log 2>&1 &
ccd=$!
wait_for 10 "r2 hears its continuity checks" has r2 "show ethernet cfm maintenance-points remote" "^22 LINK P1 port 0 $d1mac .* p1 up"
check "it answers our loopback" has r2 "ping ethernet $d1mac domain LINK port repeat 3 timeout 1" "\(3/3\)"
check "and our linktrace" has r2 "traceroute ethernet mpid 22 domain LINK port timeout 2" "$d1mac .* RlyHit"
timeout 10 ip netns exec d1 ethping -i eth0 -l 0 -c 3 "$p1mac" >/tmp/ethping.txt 2>&1
check "ethping reaches our MEP" sh -c 'cat /tmp/ethping.txt; grep -c "from $1" /tmp/ethping.txt | grep -q 3' x "$p1mac"
timeout 20 ip netns exec d1 ethtrace -i eth0 -l 0 "$p1mac" >/tmp/ethtrace.txt 2>&1
check "ethtrace too" sh -c 'cat /tmp/ethtrace.txt; grep -qi "$1" /tmp/ethtrace.txt && grep -qi hit /tmp/ethtrace.txt' x "$p1mac"
kill $ccd
wait_for 8 "r2 notices when it stops" has r2 "show ethernet cfm maintenance-points remote" "^22 LINK .* down"
ip netns exec d2 dot1ag_ccd -i eth0 -v 10 -t 1000 -d CUST -a S10 -m 4 -l 5 >/tmp/ccd2.log 2>&1 &
wait_for 10 "tagged, through our MIPs, as a third MEP" has r3 "show ethernet cfm maintenance-points remote" "^4 CUST S10 .* up"
m3=$(sh_ r3 "show ethernet cfm maintenance-points local" | tr -s ' ' | grep '^3 CUST' | grep -oE '([0-9a-f]{2}:){5}[0-9a-f]{2}' | head -1)
timeout 20 ip netns exec d2 ethtrace -i eth0 -v 10 -l 5 "$m3" >/tmp/ethtrace2.txt 2>&1
check "ethtrace through r2 to r3" sh -c 'cat /tmp/ethtrace2.txt; test "$(grep -ciE "reply from|ttl" /tmp/ethtrace2.txt)" -ge 2'

echo "== the daemon away =="
stop r3 KILL
wait_for 8 "a crash is a lost MEP for the others" has r1 "show ethernet cfm maintenance-points remote" "^3 CUST .* down"
check "traffic goes on" ping4 h1 10.10.0.3
ip netns exec h3 timeout 3 tshark -i eth0 -f 'ether proto 0x8902' -w /tmp/h3.pcap >/dev/null 2>&1
check "and the customer still sees no CFM frames" sh -c 'test "$(tshark -r /tmp/h3.pcap 2>/dev/null | wc -l)" = 0'
start r3
wait_for 15 "back after a new start" has r1 "show ethernet cfm maintenance-points remote" "^3 CUST .* up"
conf r3 "no ethernet cfm global"
wait_for 5 "without CFM nothing stays: the classifiers" sh -c '! ip netns exec r3 tc filter show dev c1 ingress | grep cfm && ! ip netns exec r3 tc filter show dev c1 egress | grep cfm'
check "and the device" sh -c '! ip -n r3 link show oam0'
stop r2
check "a stopped router leaves nothing" sh -c '! ip -n r2 link show oam0 && ! ip netns exec r2 tc filter show dev t1 ingress | grep cfm'
finish
