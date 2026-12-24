#!/bin/bash
# Layer 2: VLANs, trunks, SVIs, bridge groups, spanning tree, LACP, MAC table and LLDP
# (including lldpd interop), all in one container. Run from the repo root in Git Bash:
#   bash lab/l2/verify.sh      (needs the image: docker build -t bgplab-gorouter .)
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
L=l2-lab
dut() { docker exec $L bgprouter cli -c "$1"; }
sw()  { docker exec $L ip netns exec "$1" bgprouter cli -a "/run/bgprouter-$1/api.sock" -c "$2"; }
ns()  { local n=$1; shift; docker exec $L ip netns exec "$n" "$@"; }
ping1() { ns "$1" ping -c2 -W2 "$2"; }
docker compose build >/dev/null 2>&1
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== layer 2 devices =="
wait_for 60 "DUT daemon is up" sh -c "docker exec $L bgprouter cli -c 'show version'"
wait_for 30 "switch bridge sw0 is VLAN-aware with STP on" sh -c "docker exec $L ip -d link show sw0 | grep -q 'vlan_filtering 1' && docker exec $L ip -d link show sw0 | grep -q 'stp_state 1'"
check "classic bridge bg1 exists without VLAN filtering" sh -c "docker exec $L ip -d link show bg1 | grep -q 'vlan_filtering 0'"
check "port-channel po1 is an 802.3ad bond" sh -c "docker exec $L ip -d link show po1 | grep -q 'bond mode 802.3ad'"
check "SVI vlan10 sits on sw0" sh -c "docker exec $L ip -d link show vlan10 | grep -q 'vlan protocol 802.1Q id 10'"
check "p1 is an access port: PVID 10 untagged" sh -c "docker exec $L bridge vlan show dev p1 | grep -q '10 .*PVID.*Egress Untagged'"
check "t1 is a trunk carrying VLANs 10 and 20 tagged" sh -c "docker exec $L bridge vlan show dev t1 | grep -q '^t1 *10' || docker exec $L bridge vlan show dev t1 | grep -q '10$'"

echo "== VLANs and switching =="
wait_for 90 "h1 -> h2 (same VLAN, switched)" ping1 h1 10.10.0.12
check "show vlan lists users and servers with their ports" sh -c "dut() { docker exec $L bgprouter cli -c \"\$1\"; }; dut 'show vlan' | grep -q 'users.*p1' && dut 'show vlan' | grep -q 'servers.*p3'"
wait_for 30 "MAC table learned h1 on p1 in VLAN 10" sh -c "docker exec $L bgprouter cli -c 'show mac address-table vlan 10' | grep -qi DYNAMIC"
check "VLAN isolation: a VLAN-20 address on h1 cannot reach h3 at layer 2" sh -c "docker exec $L ip netns exec h1 ip addr add 10.20.0.99/24 dev eth0 && ! docker exec $L ip netns exec h1 ping -c2 -W2 -I 10.20.0.99 10.20.0.13"
docker exec $L ip netns exec h1 ip addr del 10.20.0.99/24 dev eth0 >/dev/null 2>&1
wait_for 30 "inter-VLAN routing through the SVIs: h1 -> h3" ping1 h1 10.20.0.13
check "show interfaces switchport p1" sh -c "docker exec $L bgprouter cli -c 'show interfaces switchport p1' | grep -q 'Access Mode VLAN: 10'"
check "show running-config round-trips the switchport settings" sh -c "docker exec $L bgprouter cli -c 'show running-config' | grep -q 'switchport trunk allowed vlan 10,20'"

echo "== trunk to sw2 and spanning tree =="
wait_for 90 "h1 -> h4 across the trunk (VLAN 10)" ping1 h1 10.10.0.14
wait_for 30 "h3 -> h5 across the trunk (VLAN 20)" ping1 h3 10.20.0.15
wait_for 60 "DUT is the spanning-tree root (priority 4096)" sh -c "docker exec $L bgprouter cli -c 'show spanning-tree' | grep -q 'This bridge is the root'"
wait_for 60 "sw2 blocks exactly one of its two uplinks" sh -c "[ \$(docker exec $L ip netns exec sw2 bgprouter cli -a /run/bgprouter-sw2/api.sock -c 'show spanning-tree' | grep -c BLK) = 1 ]"
check "DUT forwards on both trunk ports" sh -c "! docker exec $L bgprouter cli -c 'show spanning-tree' | grep -E '^t[12] ' | grep -q BLK"
check "kernel agrees: sw2 has a blocking port" sh -c "docker exec $L ip netns exec sw2 bridge link show | grep -q 'state blocking'"
# take down the DUT port that carries traffic: the blocked link must take over
docker exec $L ip link set t1 down; docker exec $L ip link set t2 down; docker exec $L ip link set t1 up; docker exec $L ip link set t2 up
wait_for 90 "STP reconverges after a link flap: h1 -> h4" ping1 h1 10.10.0.14
wait_for 60 "STP topology is stable again: one blocking port on sw2" sh -c "[ \$(docker exec $L ip netns exec sw2 bgprouter cli -a /run/bgprouter-sw2/api.sock -c 'show spanning-tree' | grep -c BLK) = 1 ]"

echo "== LACP port-channel to sw3 =="
wait_for 90 "po1 bundles both links (LACP)" sh -c "docker exec $L bgprouter cli -c 'show etherchannel summary' | grep -q 'l1(P)' && docker exec $L bgprouter cli -c 'show etherchannel summary' | grep -q 'l2(P)'"
check "show etherchannel: po1 in use" sh -c "docker exec $L bgprouter cli -c 'show etherchannel summary' | grep -q 'po1(SU)'"
wait_for 60 "h1 -> h6 through the port-channel (VLAN 10)" ping1 h1 10.10.0.16
docker exec $L ip link set l1 down
wait_for 30 "one member down: traffic still flows" ping1 h1 10.10.0.16
wait_for 30 "show etherchannel marks l1 down" sh -c "docker exec $L bgprouter cli -c 'show etherchannel summary' | grep -q 'l1(D)'"
docker exec $L ip link set l1 up
wait_for 60 "member back: bundled again" sh -c "docker exec $L bgprouter cli -c 'show etherchannel summary' | grep -q 'l1(P)'"
wait_for 60 "traffic flows through both members: h1 -> h6" ping1 h1 10.10.0.16
wait_for 30 "and h2 -> h6" ping1 h2 10.10.0.16
# a change that has nothing to do with it must leave the port-channel alone
po=$(docker exec $L cat /sys/class/net/po1/ifindex)
docker exec $L bgprouter cli -c 'configure terminal' -c 'interface x1.61' -c 'encapsulation dot1q 61' -c 'end' >/dev/null
wait_for 12 "a subinterface is added elsewhere" docker exec $L ip link show x1.61
check "the port-channel is the same device" sh -c "[ \"\$(docker exec $L cat /sys/class/net/po1/ifindex)\" = $po ]"
check "h2 -> h6 goes on" ping1 h2 10.10.0.16
docker exec $L bgprouter cli -c 'configure terminal' -c 'no interface x1.61' -c 'end' >/dev/null
# the LACP rate needs a new bond: it must come back complete
docker exec $L bgprouter cli -c 'configure terminal' -c 'port-channel 1 lacp rate slow' -c 'end' >/dev/null
wait_for 12 "the LACP rate is changed" docker exec $L grep -q 'LACP rate: slow' /proc/net/bonding/po1
wait_for 12 "with both members" sh -c "[ \$(docker exec $L grep -c 'Slave Interface' /proc/net/bonding/po1) = 2 ]"
check "and its VLANs" sh -c "docker exec $L bridge vlan show dev po1 | tr -s '[:space:]' ' ' | grep -q '10 20'"
docker exec $L bgprouter cli -c 'configure terminal' -c 'port-channel 1 lacp rate fast' -c 'end' >/dev/null
wait_for 90 "h1 -> h6 again" ping1 h1 10.10.0.16

echo "== classic bridge group =="
wait_for 60 "hb1 -> hb2 through bridge group 1" ping1 hb1 10.50.0.22
check "show bridge lists the group and its ports" sh -c "docker exec $L bgprouter cli -c 'show bridge' | grep -q 'Bridge group 1' && docker exec $L bgprouter cli -c 'show bridge' | grep -q 'b1, b2'"
wait_for 30 "routed from the bridge group to a VLAN: hb1 -> h1" ping1 hb1 10.10.0.11

echo "== LLDP (vs lldpd and between routers) =="
wait_for 60 "DUT discovers lldpd system as neighbor" sh -c "docker exec $L bgprouter cli -c 'show lldp neighbors' | grep -q x1"
check "neighbor detail shows lldpd's port and management address" sh -c "docker exec $L bgprouter cli -c 'show lldp neighbors detail' | grep -q 'x1b'"
wait_for 60 "lldpd sees the DUT" sh -c "docker exec $L ip netns exec lp lldpcli show neighbors | grep -q 'SysName: *dut'"
check "lldpd sees the DUT's management address" sh -c "docker exec $L ip netns exec lp lldpcli show neighbors | grep -q '10.99.0.1'"
check "lldpd sees the DUT's capabilities (Router)" sh -c "docker exec $L ip netns exec lp lldpcli show neighbors | grep -qi 'Capability:.*Router'"
wait_for 60 "DUT sees sw2 over the bridged trunk (bridge capability)" sh -c "docker exec $L bgprouter cli -c 'show lldp neighbors' | grep -q sw2"
wait_for 60 "sw2 sees the DUT" sh -c "docker exec $L ip netns exec sw2 bgprouter cli -a /run/bgprouter-sw2/api.sock -c 'show lldp neighbors' | grep -q dut"
wait_for 60 "DUT sees sw3 through the port-channel members" sh -c "docker exec $L bgprouter cli -c 'show lldp neighbors' | grep -q sw3"

echo "== subinterfaces and Cisco names =="
wait_for 30 "x1.50 is an 802.1Q device with id 50 on x1" sh -c "docker exec $L ip -d link show x1.50 | grep -q 'vlan protocol 802.1Q id 50' && docker exec $L ip -d link show x1.50 | grep -q '@x1'"
check "x1.50 carries the configured address" sh -c "docker exec $L ip -4 addr show x1.50 | grep -q '10.98.0.1/30'"
wait_for 30 "the router reaches lp through the tagged subinterface" sh -c "docker exec $L ping -c2 -W2 -I x1.50 10.98.0.2"
check "tagged traffic: lp sees VLAN 50 frames only on its x1b.50" sh -c "docker exec $L ip netns exec lp ip -s link show x1b.50 | grep -A1 'RX:' | tail -1 | grep -qv '^ *0 '"
check "x1.50 is not announced by LLDP (no neighbor on it)" sh -c "! docker exec $L bgprouter cli -c 'show lldp neighbors' | grep -q 'x1.50'"
check "CLI: configure a second subinterface with Cisco spelling and it exists at once" sh -c "docker exec $L bgprouter cli -c 'configure terminal' -c 'interface x1.60' -c 'encapsulation dot1q 60' -c 'ip address 10.97.0.1 255.255.255.252' -c 'end' && sleep 8 && docker exec $L ip -d link show x1.60 | grep -q 'id 60'"
check "CLI: removing it deletes the device" sh -c "docker exec $L bgprouter cli -c 'configure terminal' -c 'no interface x1.60' -c 'end' && sleep 8 && ! docker exec $L ip link show x1.60"

echo "== configuration from the CLI =="
check "protected ports: h1 and h2 can no longer talk" sh -c "docker exec $L bgprouter cli -c 'configure terminal' -c 'interface p1' -c 'switchport protected' -c 'exit' -c 'interface p2' -c 'switchport protected' -c 'end' && sleep 8 && ! docker exec $L ip netns exec h1 ping -c2 -W2 10.10.0.12"
check "removing 'switchport protected' restores it" sh -c "docker exec $L bgprouter cli -c 'configure terminal' -c 'interface p1' -c 'no switchport protected' -c 'exit' -c 'interface p2' -c 'no switchport protected' -c 'end' && sleep 8 && docker exec $L ip netns exec h1 ping -c3 -W2 10.10.0.12"
check "the change was not saved (config files untouched, needs write memory)" sh -c "! docker exec $L cat /lab/dut.cfg | grep -q protected"

echo "== ports that are deleted and recreated =="
# the kernel forgets bridge, VLANs and settings with the device: the router puts them back
idx() { docker exec $L cat "/sys/class/net/$1/ifindex"; }
master() { docker exec $L sh -c "basename \$(readlink /sys/class/net/$1/master) 2>/dev/null"; }
in_master() { [ "$(master "$1")" = "$2" ]; }
vlans() { docker exec $L bridge vlan show dev "$1" | tr -s '[:space:]' ' '; } # one line
replug() { # HOST PORT ADDR GW [ip link options]: like host() in start.sh
  docker exec $L sh -c "ip link del $2; ip link add $2 $5 type veth peer name eth0 netns $1 && ip link set $2 up &&
    ip -n $1 addr add $3 dev eth0 && ip -n $1 link set eth0 up && ip -n $1 route add default via $4"
}
docker exec $L bgprouter cli -c 'configure terminal' -c 'interface p1' -c 'switchport protected' -c 'end' >/dev/null
sleep 3
before=$(vlans p1) old=$(idx p1)
wait_for 30 "h2 -> h6 works before the port is replaced" ping1 h2 10.10.0.16
# traffic between two other ports must not notice
docker exec $L ip netns exec h2 ping -q -i 0.1 -c 150 -W1 10.10.0.16 > /tmp/l2-others.$$ 2>&1 & others=$!
sleep 1
replug h1 p1 10.10.0.11/24 10.10.0.1
wait_for 12 "access port p1 is back in sw0" in_master p1 sw0
check "it is a new device" [ "$(idx p1)" != "$old" ]
check "its VLANs are as before ($before)" [ "$(vlans p1)" = "$before" ]
check "it is protected, as before" sh -c "docker exec $L bridge -d link show dev p1 | grep -q 'isolated on'"
wait_for 30 "h1 reaches its gateway" ping1 h1 10.10.0.1
wait $others
echo "  ----  $(grep loss /tmp/l2-others.$$)"
check "traffic between other ports lost nothing" grep -q ' 0% packet loss' /tmp/l2-others.$$
rm -f /tmp/l2-others.$$
docker exec $L bgprouter cli -c 'configure terminal' -c 'interface p1' -c 'no switchport protected' -c 'end' >/dev/null

before=$(vlans t1)
docker exec $L sh -c 'ip link del t1; ip link add t1 type veth peer name t1b netns sw2; ip link set t1 up; ip -n sw2 link set t1b up'
wait_for 12 "trunk t1 is back in sw0" in_master t1 sw0
check "with its VLANs ($before)" [ "$(vlans t1)" = "$before" ]
wait_for 12 "the other switch took its end back, too" sh -c "docker exec $L ip -n sw2 link show t1b | grep -q 'master sw0'"
wait_for 60 "h1 -> h4 across the trunks" ping1 h1 10.10.0.14
wait_for 60 "one blocking port on sw2 again" sh -c "[ \$(docker exec $L ip netns exec sw2 bgprouter cli -a /run/bgprouter-sw2/api.sock -c 'show spanning-tree' | grep -c BLK) = 1 ]"
wait_for 30 "LLDP on the new trunk device sees sw2" sh -c "docker exec $L bgprouter cli -c 'show lldp neighbors' | grep sw2 | grep -q t1"

docker exec $L sh -c 'ip link del l1; ip link add l1 type veth peer name l1b netns sw3'
wait_for 12 "port-channel member l1 is back in po1" in_master l1 po1
wait_for 60 "and bundled (LACP)" sh -c "docker exec $L bgprouter cli -c 'show etherchannel summary' | grep -q 'l1(P)'"
docker exec $L ip link set l2 down
wait_for 30 "it carries the traffic alone: h1 -> h6" ping1 h1 10.10.0.16
docker exec $L ip link set l2 up

replug hb1 b1 10.50.0.21/24 10.50.0.1
wait_for 12 "bridge-group port b1 is back in bg1" in_master b1 bg1
wait_for 60 "hb1 -> hb2" ping1 hb1 10.50.0.22

# a subinterface is deleted with the device under it
mkv() { docker exec $L sh -c 'ip netns add hv 2>/dev/null; ip link add v1 type veth peer name eth0 netns hv; ip link set v1 up; ip -n hv link set eth0 up
  ip -n hv link add link eth0 name eth0.70 type vlan id 70; ip -n hv addr add 10.50.0.23/24 dev eth0.70; ip -n hv link set eth0.70 up'; }
mkv
docker exec $L bgprouter cli -c 'configure terminal' -c 'interface v1.70' -c 'encapsulation dot1q 70' -c 'bridge-group 1' -c 'end' >/dev/null
wait_for 60 "a subinterface as bridge-group port: hv -> hb2" ping1 hv 10.50.0.22
docker exec $L ip link del v1; mkv
wait_for 12 "the port under it recreated: v1.70 is back in bg1" in_master v1.70 bg1
wait_for 60 "hv -> hb2" ping1 hv 10.50.0.22
docker exec $L bgprouter cli -c 'configure terminal' -c 'no interface v1.70' -c 'end' >/dev/null

# somebody else's use of the new device is respected until the next configuration change
docker exec $L ip link add br-lab type bridge
replug h2 p2 10.10.0.12/24 10.10.0.1 "master br-lab"
sleep 8
check "a new p2 that somebody put into br-lab stays there" in_master p2 br-lab
check "and the log says so" sh -c "docker logs $L 2>&1 | grep -q 'in use elsewhere.*interface=p2 master=br-lab configured=sw0'"
docker exec $L bgprouter cli -c 'configure terminal' -c 'interface x1' -c 'description changed' -c 'end' >/dev/null
wait_for 12 "the next configuration change puts it back into sw0" in_master p2 sw0
wait_for 30 "h2 -> h1" ping1 h2 10.10.0.11
docker exec $L ip link set p2 nomaster
sleep 8
check "a port taken out by hand stays out" in_master p2 ""
docker exec $L bgprouter cli -c 'configure terminal' -c 'interface x1' -c 'no description' -c 'end' >/dev/null
wait_for 12 "until the next configuration change" in_master p2 sw0
docker exec $L ip link del br-lab

echo "== the switch keeps its MAC address =="
mac() { docker exec $L cat "/sys/class/net/$1/address"; }
sw=$(mac sw0) svi=$(mac vlan10)
root=$(docker exec $L bgprouter cli -c 'show spanning-tree' | grep -A3 'Bridge ID')
docker exec $L sh -c 'ip link add low0 address 02:00:00:00:00:01 type veth peer name low1 && ip link set low1 up'
# p2 has just come back into the switch: it forwards only once spanning tree lets it
wait_for 60 "h2 reaches its gateway before the change" ping1 h2 10.10.0.1
docker exec $L ip netns exec h2 ping -i 0.1 -c 120 -W1 10.10.0.1 >/tmp/l2-mac.$$ 2>&1 & pinger=$!
docker exec $L bgprouter cli -c 'configure terminal' -c 'interface low0' -c 'switchport mode access' -c 'switchport access vlan 10' -c 'end' >/dev/null
wait_for 12 "a port with a lower MAC address joins" in_master low0 sw0
sleep 2
check "sw0 has the address it had ($sw)" [ "$(mac sw0)" = "$sw" ]
check "the VLAN interface too ($svi)" [ "$(mac vlan10)" = "$svi" ]
check "the bridge ID of the spanning tree is the same" [ "$(docker exec $L bgprouter cli -c 'show spanning-tree' | grep -A3 'Bridge ID')" = "$root" ]
docker exec $L ip link del low0
wait $pinger
echo "  ----  $(grep loss /tmp/l2-mac.$$); missing: $(for i in $(seq 120); do grep -q "seq=$i .*time=" /tmp/l2-mac.$$ || printf '%s ' $i; done)"
check "h2 loses no packet to its gateway" grep -q ' 0% packet loss' /tmp/l2-mac.$$
rm -f /tmp/l2-mac.$$
check "sw0 has it still without that port" [ "$(mac sw0)" = "$sw" ]

echo "== logs =="
check "DUT log: no unexpected warnings or errors" sh -c "! docker logs $L 2>&1 | grep -E 'level=(ERROR|WARN)' | grep -vE 'sysctl|ssh server|layer 2 command failed.*(mstpctl|rc-service)|bfd|session down|configuration archive: revisions are not being written|layer 2 port is in use elsewhere'"
check "sw2 log: no errors" sh -c "! docker exec $L cat /var/log/lab/sw2.log | grep -E 'level=(ERROR)'"
check "sw3 log: no errors" sh -c "! docker exec $L cat /var/log/lab/sw3.log | grep -E 'level=(ERROR)'"
check "no crash anywhere" sh -c "! docker logs $L 2>&1 | grep -iE 'panic|goroutine [0-9]+ \[|SIGSEGV'"
echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1  # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]
