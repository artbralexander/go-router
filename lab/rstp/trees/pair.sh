#!/bin/sh
# Runs on VM a and drives both switches.
exec > /dev/ttyS0 2>&1
. /mnt/lib.sh
echo "=== TREES START $(uname -r) $(bgprouter cli -c 'show version' | head -1)"
chk "control link to b" "b hostname"
T='spanning-tree hello-time 1|spanning-tree forward-time 4|spanning-tree max-age 6'
oldifs=$IFS
t() { IFS='|'; set -- $T; IFS=$oldifs; conf "$@"; bconf "$@"; }

echo "--- MSTP: instance 1 on l1, instance 2 on l2"
region="spanning-tree mst configuration|name lab|revision 1|instance 1 vlan 10-19|instance 2 vlan 20-29|exit"
both() { IFS='|'; set -- $1; IFS=$oldifs; conf "$@"; bconf "$@"; }
both "spanning-tree mode mst|$region"; t
conf "spanning-tree mst 0-1 priority 4096" "spanning-tree mst 2 priority 8192" "interface l2" "spanning-tree mst 2 cost 100"
bconf "spanning-tree mst 2 priority 4096" "spanning-tree mst 0-1 priority 8192"
want 20 "hosts of three VLANs reach each other" pings "cli show spanning-tree mst; b 'bgprouter cli -c \"show spanning-tree mst\"'"
sleep 3
chk "user-space spanning tree on both" "[ \$(cat /sys/class/net/sw0/bridge/stp_state) = 2 ] && [ \$(b cat /sys/class/net/sw0/bridge/stp_state) = 2 ]"
cli show spanning-tree mst; echo "--- b"; b 'bgprouter cli -c "show spanning-tree mst"'
chk "a is the root of MST1, b of MST2" "cli show spanning-tree mst 1 | grep -q 'this switch for MST1' && b 'bgprouter cli -c \"show spanning-tree mst 2\"' | grep -q 'this switch for MST2'"
chk "one region: no boundary port" "! cli show spanning-tree mst | grep -q Bound"
chk "MST2 has its root port on l2, l1 is the alternate" "cli show spanning-tree mst 2 | grep -q 'l2 *Root  FWD' && cli show spanning-tree mst 2 | grep -q 'l1 *Altn  BLK'"
chk "the kernel blocks VLAN 20 on l1 only" "[ \"\$(kstate l1 20)\" = blocking ] && [ \"\$(kstate l2 20)\" = forwarding ] && [ \"\$(kstate l1 10)\" = forwarding ]" "bridge -d vlan show"
chk "the port itself forwards" "[ \$(cat /sys/class/net/l1/brport/state) = 3 ]"
chk "VLAN 10 crosses l1" "via l1 10" "cat /tmp/dump"
chk "VLAN 20 crosses l2" "via l2 20" "cat /tmp/dump"
chk "no loop" quiet
chk "tcpdump decodes the BPDUs as MSTP" "timeout 5 tcpdump -nn -v -c1 -i l1 'ether dst 01:80:c2:00:00:00' 2>/dev/null | grep -q 'STP 802.1s'"
watch 10; watch 20; sleep 1
ip link set l2 down; sleep 6
L20=$(lost 20); L10=$(lost 10)
echo "l2 fails: VLAN 20 lost $L20 pings of 0.2 s, VLAN 10 lost $L10"
chk "VLAN 20 moves to l1 in under 5 s" "[ $L20 -lt 25 ]"
chk "VLAN 10 on the other link loses nothing" "[ $L10 = 0 ]"
watch 10; watch 20; ip link set l2 up; sleep 8
echo "l2 returns: VLAN 20 lost $(lost 20), VLAN 10 lost $(lost 10)"
chk "VLAN 20 is back on l2" "via l2 20"
chk "no loop after the link returned" quiet

echo "--- a VLAN moves to another instance, on both"
both "spanning-tree mst configuration|instance 2 vlan 30"
want 15 "VLAN 30 goes with instance 2" "via l2 30" "cli show spanning-tree mst; bridge -d vlan show"
chk "no loop" quiet
echo "--- different regions"
conf "spanning-tree mst configuration" "revision 2"
want 10 "the ports are at the region's boundary" "cli show spanning-tree mst | grep -q 'Bound(MST)'"
want 20 "hosts reach each other across regions" pings "cli show spanning-tree mst"
chk "all instances share the way of instance 0" "[ \"\$(kstate l1 10)\" = \"\$(kstate l1 20)\" ] && [ \"\$(kstate l2 10)\" = \"\$(kstate l2 20)\" ]" "cli show spanning-tree mst"
chk "no loop across regions" quiet
conf "spanning-tree mst configuration" "revision 1"
want 15 "one region again" "! cli show spanning-tree mst | grep -q Bound && pings"

echo "--- neighbors with another protocol"
bconf "spanning-tree mode rstp"
want 20 "MSTP with an RSTP neighbor" "cli show spanning-tree mst | grep -q 'Bound(RSTP)' && pings" "cli show spanning-tree mst"
chk "no loop" quiet
bconf "spanning-tree mode stp"
want 40 "MSTP with the kernel's 802.1D as neighbor" "cli show spanning-tree mst | grep -q 'Bound(STP)' && pings" "cli show spanning-tree mst; b 'bgprouter cli -c \"show spanning-tree\"'"
chk "b's kernel runs its own protocol, without the helper" "[ \$(b cat /sys/class/net/sw0/bridge/stp_state) = 1 ] && [ -z \"\$(b ls /sbin/bridge-stp 2>/dev/null)\" ]"
chk "no loop" quiet

echo "--- Rapid PVST+"
both "spanning-tree mode rapid-pvst"
chk "extend system-id was added" "cli show running-config | grep -q '^spanning-tree extend system-id'"
conf "spanning-tree vlan 1,10 priority 4096" "spanning-tree vlan 20,30 priority 8192" "interface l2" "spanning-tree vlan 20 cost 100"
bconf "spanning-tree vlan 20,30 priority 4096" "spanning-tree vlan 1,10 priority 8192"
want 20 "hosts of three VLANs reach each other" pings "cli show spanning-tree; b 'bgprouter cli -c \"show spanning-tree\"'"
sleep 3; cli show spanning-tree
chk "a is the root in VLANs 1 and 10 only" "cli show spanning-tree summary | grep -q 'Root bridge for: VLAN0001, VLAN0010\$'" "cli show spanning-tree summary"
chk "VLAN 10 crosses l1" "via l1 10"
chk "VLAN 20 crosses l2" "via l2 20"
chk "VLAN 30 crosses l1" "via l1 30"
chk "no loop" quiet
timeout 5 tcpdump -nn -e -v -c 8 -i l1 'ether dst 01:00:0c:cc:cc:cd' > /tmp/dump 2>/dev/null; head -6 /tmp/dump
chk "tcpdump decodes a tagged PVST+ BPDU" "grep -q 'vlan 10.*PVST' /tmp/dump && grep -q 'STP 802.1w' /tmp/dump" "cat /tmp/dump"
watch 10; watch 20; sleep 1; ip link set l2 down; sleep 6
L20=$(lost 20); L10=$(lost 10); echo "l2 fails: VLAN 20 lost $L20, VLAN 10 lost $L10"
chk "VLAN 20 moves to l1 in under 5 s, VLAN 10 loses nothing" "[ $L20 -lt 25 ] && [ $L10 = 0 ]"
ip link set l2 up; sleep 6
echo "--- native VLAN mismatch"
# at b, the root of VLAN 20: its BPDUs for it now leave untagged, and a takes them for VLAN 1
bconf "interface l1" "switchport trunk native vlan 20"
want 10 "both VLANs are inconsistent on l1" "cli show spanning-tree inconsistentports | grep -q 'VLAN0020.*VLAN ID Mismatch' && cli show spanning-tree inconsistentports | grep -q 'VLAN0001.*VLAN ID Mismatch'" "cli show spanning-tree inconsistentports"
chk "no loop" quiet
bconf "interface l1" "no switchport trunk native vlan"
want 15 "consistent again" "cli show spanning-tree inconsistentports | grep -q 'system : 0' && pings" "cli show spanning-tree inconsistentports"
echo "--- loop guard and BPDU filter"
bconf "spanning-tree loopguard default"
conf "interface l2" "spanning-tree bpdufilter enable"
want 15 "b blocks l2, which stopped hearing BPDUs" "b 'bgprouter cli -c \"show spanning-tree inconsistentports\"' | grep -q 'l2.*Loop Inconsistent'" "b 'bgprouter cli -c \"show spanning-tree\"'"
chk "no loop although a sends no BPDUs on l2" quiet
conf "interface l2" "no spanning-tree bpdufilter"
want 15 "it recovers with the next BPDU" "b 'bgprouter cli -c \"show spanning-tree inconsistentports\"' | grep -q 'system : 0' && pings"
bconf "no spanning-tree loopguard default"
echo "--- root guard"
conf "interface l2" "spanning-tree guard root"
want 10 "a refuses b as root of VLAN 20 on l2" "cli show spanning-tree inconsistentports | grep -q 'VLAN0020 *l2 *Root Inconsistent'" "cli show spanning-tree inconsistentports"
want 10 "VLAN 20 takes l1" "via l1 20"
conf "interface l2" "no spanning-tree guard"
want 10 "root guard lets go" "cli show spanning-tree inconsistentports | grep -q 'system : 0' && via l2 20"
echo "--- a VLAN without a tree, a VLAN added and removed"
conf "vlan 40"; want 5 "VLAN 40 gets a tree" "cli show spanning-tree vlan 40 | grep -q VLAN0040"
conf "no vlan 40"; want 5 "and loses it" "cli show spanning-tree vlan 40 | grep -q 'No spanning tree'"

echo "--- live changes of mode"
for m in rstp mst rapid-pvst stp rstp stp rapid-pvst; do
  both "spanning-tree mode $m"
  want 45 "mode $m on both: hosts reach each other" pings "cli show spanning-tree; bridge -d vlan show; b 'bgprouter cli -c \"show spanning-tree\"'"
  chk "mode $m: no loop" quiet
done
both "spanning-tree mode mst"; want 20 "mode mst before spanning tree goes" pings
# one link is left, or the VLANs would loop. QEMU's link keeps its carrier when the far
# end is shut, so a would go on sending to the MAC addresses it learned there: shut both.
bconf "interface l2" "shutdown"; both "no spanning-tree mode"
echo "a's addresses on l2 while only b has shut it:"; bridge fdb show dev l2 | grep vlan | grep -v permanent
conf "interface l2" "shutdown"
want 10 "without a spanning tree every VLAN forwards" pings "bridge -d vlan show; b bridge -d vlan show; bridge fdb show | grep vlan; b 'bridge fdb show | grep vlan'"
chk "no port or VLAN stays blocked" "! bridge -d vlan show | grep -q 'state blocking' && ! grep -q 4 /sys/class/net/l1/brport/state && ! b bridge -d vlan show | grep -q 'state blocking'"
chk "the helper is gone, spanning tree is off" "[ ! -e /sbin/bridge-stp ] && [ \$(cat /sys/class/net/sw0/bridge/stp_state) = 0 ]"
echo "--- warnings in the logs"
grep -h 'WARN\|ERROR' /tmp/r.log | grep -v 'loop guard\|root guard\|inconsistent\|unit=spanning-tree' | sort | uniq -c | head
b "grep -h 'WARN\|ERROR' /tmp/r.log" | grep -v 'loop guard\|root guard\|inconsistent\|unit=spanning-tree' | head
chk "no unexpected warnings" "! grep 'WARN\|ERROR' /tmp/r.log | grep -qv 'loop guard\|root guard\|inconsistent\|unit=spanning-tree'"
save
