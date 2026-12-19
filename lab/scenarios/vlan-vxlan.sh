#!/bin/bash
# Scenario: a VLAN-aware bridge stretched over a VXLAN overlay. Two routers (r1, r2)
# each have the switch sw0 with access ports in VLANs 10 and 20 and a trunk port, and
# one VXLAN interface per VLAN (VLAN 10 = VNI 10010, VLAN 20 = VNI 10020, static flood
# lists) as an access port of its VLAN. Every host is in 10.10.0.0/24, so only the VLANs
# keep them apart. Checks: hosts of a VLAN reach each other across the overlay (access
# and trunk ports), hosts of different VLANs do not (locally or remotely), each VLAN
# travels in its own VNI, MACs are learned behind the right VTEP, and moving a port to
# another VLAN live moves its host.
#
# Runs in the bgplab-qa image (lab/scenarios/run.sh vlan-vxlan):
#   r1:wan 192.0.2.1 ---- 192.0.2.2 r2:wan (underlay)
#   r1: p10 -> a1 10.10.0.11 (VLAN 10), p20 -> b1 10.10.0.21 (VLAN 20),
#       tr (trunk 10,20) -> t1 eth0.10 10.10.0.12, eth0.20 10.10.0.22
#   r2: p10 -> a2 10.10.0.13 (VLAN 10), p20 -> b2 10.10.0.23 (VLAN 20)
cd "$(dirname "$0")" || exit 1
. ./lib.sh
for n in r1 r2 a1 b1 t1 a2 b2; do ip netns add $n; nsx $n ip link set lo up; done
ip link add wan netns r1 type veth peer name wan netns r2
nsx r1 ip link set wan up; nsx r2 ip link set wan up
host() { # ROUTER PORT HOST ADDR
  ip link add "$2" netns "$1" type veth peer name eth0 netns "$3"
  nsx "$1" ip link set "$2" up
  nsx "$3" ip link set eth0 mtu 1450 up
  [ -n "$4" ] && nsx "$3" ip addr add "$4/24" dev eth0
}
host r1 p10 a1 10.10.0.11; host r1 p20 b1 10.10.0.21; host r1 tr t1
host r2 p10 a2 10.10.0.13; host r2 p20 b2 10.10.0.23
nsx t1 ip link add link eth0 name eth0.10 type vlan id 10; nsx t1 ip link add link eth0 name eth0.20 type vlan id 20
nsx t1 ip addr add 10.10.0.12/24 dev eth0.10; nsx t1 ip link set eth0.10 up
nsx t1 ip addr add 10.10.0.22/24 dev eth0.20; nsx t1 ip link set eth0.20 up
# t1's two VLAN interfaces share a subnet: answer ARP only on the interface asked
nsx t1 sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_filter=1
nsx t1 ip rule add from 10.10.0.22 table 20; nsx t1 ip route add 10.10.0.0/24 dev eth0.20 table 20

conf() { # N PEER-N: one router's configuration
  cat <<C
hostname r$1
router-id 192.0.2.$1
api socket /run/r$1.sock
vlan 10
vlan 20
!
interface wan
 ip address 192.0.2.$1 255.255.255.0
!
interface p10
 switchport mode access
 switchport access vlan 10
!
interface p20
 switchport mode access
 switchport access vlan 20
!
interface vxlan10
 vxlan vni 10010
 vxlan source wan
 vxlan ingress-replication 192.0.2.$2
 mtu 1450
 switchport mode access
 switchport access vlan 10
!
interface vxlan20
 vxlan vni 10020
 vxlan source wan
 vxlan ingress-replication 192.0.2.$2
 mtu 1450
 switchport mode access
 switchport access vlan 20
C
  [ "$1" = 1 ] && printf 'interface tr\n switchport mode trunk\n switchport trunk allowed vlan 10,20\n'
}
conf 1 2 >/tmp/r1.conf; conf 2 1 >/tmp/r2.conf
nsx r1 bgprouter -config /tmp/r1.conf >/tmp/r1.log 2>&1 &
nsx r2 bgprouter -config /tmp/r2.conf >/tmp/r2.log 2>&1 &
c1() { bgprouter cli -a /run/r1.sock "$@"; }
c2() { bgprouter cli -a /run/r2.sock "$@"; }
up() { for i in $(seq 1 60); do c1 -c "show version" >/dev/null 2>&1 && c2 -c "show version" >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }
trap '[ "$fail" = 0 ] || { tail -20 /tmp/r1.log /tmp/r2.log; nsx r1 bridge vlan show; nsx r1 bridge fdb show | grep -v permanent | head; }' EXIT
p() { nsx "$1" ping -c1 -W1 "$2"; }

section "start"
check "both routers start" up
wait_for 30 "r1: vxlan10 is a port of sw0 in VLAN 10 only" sh -c "ip netns exec r1 bridge -j vlan show dev vxlan10 | jq -e '[.[0].vlans[].vlan] == [10]'"
check "r1: vxlan20 in VLAN 20 only" sh -c "ip netns exec r1 bridge -j vlan show dev vxlan20 | jq -e '[.[0].vlans[].vlan] == [20]'"
check "r1: VNI 10010 floods to r2" sh -c "ip netns exec r1 bridge fdb show dev vxlan10 | grep -q 'dst 192.0.2.2'"

section "same VLAN across the overlay"
wait_for 20 "VLAN 10: a1 reaches a2 (access to access)" p a1 10.10.0.13
wait_for 20 "VLAN 20: b1 reaches b2" p b1 10.10.0.23
wait_for 20 "VLAN 10 on the trunk: t1.10 reaches a2" sh -c "ip netns exec t1 ping -c1 -W1 -I eth0.10 10.10.0.13"
wait_for 20 "VLAN 20 on the trunk: t1.20 reaches b2" sh -c "ip netns exec t1 ping -c1 -W1 -I 10.10.0.22 10.10.0.23"
check "locally: a1 reaches t1.10" p a1 10.10.0.12
check "large frames fit (1422-byte ping, mtu 1450)" nsx a1 ping -c1 -W1 -M do -s 1422 10.10.0.13

section "VLANs stay apart"
refuse "a1 (VLAN 10) cannot reach b2 (VLAN 20, remote)" p a1 10.10.0.23
refuse "a1 cannot reach b1 (VLAN 20, same switch)" p a1 10.10.0.21
refuse "b2 cannot reach a2 (VLAN 10, same switch)" p b2 10.10.0.13
refuse "b1 cannot reach t1.10" p b1 10.10.0.12
check "r1 learned a2's MAC on vxlan10 behind r2" sh -c "m=\$(ip netns exec a2 cat /sys/class/net/eth0/address); ip netns exec r1 bridge fdb show dev vxlan10 | grep -q \"\$m dst 192.0.2.2\""
check "r1 learned a2's MAC in VLAN 10 of the switch" sh -c "m=\$(ip netns exec a2 cat /sys/class/net/eth0/address); ip netns exec r1 bridge fdb show br sw0 | grep \"\$m\" | grep -q 'vlan 10'"
check "r1 did not learn a2's MAC in VLAN 20" sh -c "m=\$(ip netns exec a2 cat /sys/class/net/eth0/address); ! ip netns exec r1 bridge fdb show br sw0 | grep \"\$m\" | grep -q 'vlan 20'"
# the VNI of each VXLAN packet carrying b1's pings (tcpdump prints the inner packet
# on the line after the outer one)
nsx r1 timeout 4 tcpdump -nn -l -i wan udp port 4789 >/tmp/vni.out 2>&1 &
td=$!; sleep 0.5; nsx b1 ping -c3 -W1 10.10.0.23 >/dev/null; wait $td
awk '/vni/ {v=$NF} /10\.10\.0\.2[13] > 10\.10\.0\.2[13]: ICMP/ {print v}' /tmp/vni.out >/tmp/vni.list
check "b1's pings to b2 crossed the overlay ($(wc -l </tmp/vni.list) packets seen)" [ "$(wc -l </tmp/vni.list)" -ge 6 ]
check "all of them in VNI 10020 (VLAN 20), none in 10010" sh -c '[ "$(sort -u /tmp/vni.list)" = 10020 ]'

section "live change: a port moves to another VLAN"
c2 -c "configure terminal" -c "interface p20" -c "switchport access vlan 10" -c "end" >/dev/null
wait_for 20 "b2 now in VLAN 10: a1 reaches it" p a1 10.10.0.23
refuse "and b1 (VLAN 20) no longer does" p b1 10.10.0.23
c2 -c "configure terminal" -c "interface p20" -c "switchport access vlan 20" -c "end" >/dev/null
wait_for 20 "moved back: b1 reaches b2 again" p b1 10.10.0.23
refuse "and a1 does not" p a1 10.10.0.23
check "show vlan lists the VXLAN ports" sh -c "c1() { bgprouter cli -a /run/r1.sock \"\$@\"; }; c1 -c 'show vlan brief' | grep -E '^10 ' | grep -q vxlan10"
check "no ERROR logged" sh -c '! grep -q "level=ERROR" /tmp/r1.log /tmp/r2.log'
summary
