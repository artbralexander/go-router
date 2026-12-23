#!/bin/sh
# Runs on VM a after pair.sh: the switch against mstpd, another implementation of MSTP, which
# runs a second bridge (br1) in the same namespace, joined to sw0 by two links.
exec > /dev/ttyS0 2>&1
. /mnt/lib.sh
echo "--- mstpd $(cat /mnt/peer/version)"
mstpctl() { chroot /mnt/peer /mstpctl "$@"; }
pkill bgprouter; sleep 1; ip link set l1 down; ip link set l2 down
mount -o remount,rw /mnt; mkdir -p /mnt/peer/sys /mnt/peer/proc /mnt/peer/dev /mnt/peer/run /mnt/peer/var/run
for d in sys proc dev; do mount --bind /$d /mnt/peer/$d; done
for n in 1 2; do ip link add m$n type veth peer name n$n; ip link set m$n up; ip link set n$n up; done
# br1 is handed to user space before bgprouter's own helper, which speaks for sw0 only, exists
printf '#!/bin/sh\nexit 0\n' > /sbin/bridge-stp; chmod 755 /sbin/bridge-stp
ip link add br1 type bridge vlan_filtering 1 vlan_default_pvid 1; ip link set br1 address 02:00:00:00:00:77
for n in 1 2; do ip link set n$n master br1; bridge vlan add dev n$n vid 10; bridge vlan add dev n$n vid 20; done
ip link set br1 up; ip link set br1 type bridge stp_state 1
chk "the kernel hands br1 to user space" "[ \$(cat /sys/class/net/br1/bridge/stp_state) = 2 ]"
chroot /mnt/peer /mstpd -d -v 2 > /tmp/mstpd.log 2>&1 &
sleep 1
mstpctl addbridge br1; sleep 1
mstpctl setmstconfid br1 7 lab
mstpctl createtree br1 1; mstpctl createtree br1 2
mstpctl setvid2fid br1 1:10-19; mstpctl setvid2fid br1 2:20-29
mstpctl setfid2mstid br1 1:1; mstpctl setfid2mstid br1 2:2
mstpctl setforcevers br1 mstp
mstpctl setmaxage br1 6; mstpctl setfdelay br1 4; mstpctl sethello br1 1
mstpctl settreeprio br1 0 3; mstpctl settreeprio br1 1 3; mstpctl settreeprio br1 2 1
cat > /tmp/m.cfg <<X
hostname swa
router-id 10.255.0.1
spanning-tree mode mst
spanning-tree hello-time 1
spanning-tree forward-time 4
spanning-tree max-age 6
spanning-tree mst configuration
 name lab
 revision 7
 instance 1 vlan 10-19
 instance 2 vlan 20-29
spanning-tree mst 0-1 priority 4096
spanning-tree mst 2 priority 8192
vlan 10
vlan 20
interface m1
 switchport mode trunk
interface m2
 switchport mode trunk
 spanning-tree mst 2 cost 100
end
X
bgprouter -config /tmp/m.cfg > /tmp/m.log 2>&1 &
want 20 "sw0 in user space beside br1" "[ \$(cat /sys/class/net/sw0/bridge/stp_state) = 2 ]"
peer() { mstpctl showbridge br1; mstpctl showmstconfid br1; for i in 0 1 2; do mstpctl showtree br1 $i; for n in 1 2; do mstpctl showtreeport br1 n$n $i; done; done; }
mine() { cli show spanning-tree mst; cli show spanning-tree mst configuration digest; }
want 20 "sw0 is the root of MST1, br1 of MST2" "cli show spanning-tree mst 1 | grep -q 'this switch for MST1' && cli show spanning-tree mst 2 | grep -q 'Root *address 0200.0000.0077'" "mine; peer; tail -5 /tmp/mstpd.log"
sleep 3; mine
chk "same region: no boundary" "! cli show spanning-tree mst | grep -q Bound"
D=$(cli show spanning-tree mst configuration digest | sed -n 's/.*0x\([0-9A-Fa-f]*\).*/\1/p' | tr a-f A-F | head -1)
chk "both computed the digest $D" "[ ${#D} = 32 ] && mstpctl showmstconfid br1 | tr a-f A-F | grep -q $D" "mstpctl showmstconfid br1"
chk "MST2: root port m2, alternate m1" "cli show spanning-tree mst 2 | grep -q 'm2 *Root  FWD' && cli show spanning-tree mst 2 | grep -q 'm1 *Altn  BLK'"
chk "mstpd: n1 is the root port of MST1, n2 the alternate" "mstpctl showtreeport br1 n1 1 | grep -q 'role *Root' && mstpctl showtreeport br1 n2 1 | grep -q 'role *Alternate'" "peer"
chk "mstpd: root port and forwarding in instance 0" "mstpctl showtreeport br1 n1 0 | grep -q 'role *Root' && mstpctl showtreeport br1 n1 0 | grep -q 'state *forwarding'" "peer"
ip link set m1 down
want 10 "a failed link: mstpd takes n2 as root port, sw0 keeps m2" "mstpctl showtreeport br1 n2 1 | grep -q 'role *Root' && cli show spanning-tree mst 2 | grep -q 'm2 *Root  FWD'" "mine; peer"
ip link set m1 up
want 15 "and back" "mstpctl showtreeport br1 n1 1 | grep -q 'role *Root' && mstpctl showtreeport br1 n2 1 | grep -q 'role *Alternate'" "peer"
mstpctl setmstconfid br1 8 lab
want 15 "another revision: a boundary" "cli show spanning-tree mst | grep -q 'Bound(MST)' && mstpctl showtreeport br1 n1 0 | grep -q 'role *Root'" "mine; peer"
mstpctl setforcevers br1 rstp
want 15 "mstpd as an RSTP bridge" "cli show spanning-tree mst | grep -q 'Bound(RSTP)' && mstpctl showtreeport br1 n2 0 | grep -q 'role *Alternate'" "mine; peer"
mstpctl setforcevers br1 stp
want 25 "mstpd as an 802.1D bridge" "cli show spanning-tree mst | grep -q 'Bound(STP)' && mstpctl showtreeport br1 n1 0 | grep -q 'state *forwarding'" "mine; peer"
mstpctl setforcevers br1 mstp; mstpctl setmstconfid br1 7 lab
cli clear spanning-tree detected-protocols; mstpctl portmcheck br1 n1; mstpctl portmcheck br1 n2
want 15 "one region again after clear spanning-tree detected-protocols" "! cli show spanning-tree mst | grep -q Bound && cli show spanning-tree mst 2 | grep -q 'm2 *Root  FWD'" "mine; peer"
echo "--- BPDU guard"
conf "interface m2" "spanning-tree bpduguard enable"
want 10 "a BPDU disables the port" "cli show spanning-tree | grep m2 | grep -q ERR_DISABLED" "cli show spanning-tree"
want 5 "it is blocked in the kernel" "[ \"\$(kstate m2 10)\" != forwarding ] || [ \$(cat /sys/class/net/m2/brport/state) = 0 ]" "bridge -d vlan show dev m2; cat /sys/class/net/m2/brport/state"
want 5 "its link is down" "cli show interfaces status err-disabled | grep m2 | grep -q bpduguard && ip link show m2 | grep -q 'state DOWN'" "cli show interfaces status err-disabled; ip link show m2"
conf "interface m2" "no spanning-tree bpduguard" "shutdown"; sleep 1; conf "interface m2" "no shutdown"
want 15 "shutdown and no shutdown bring it back" "cli show spanning-tree mst 2 | grep -q 'm2 *Root  FWD'" "cli show spanning-tree mst"
grep 'WARN\|ERROR' /tmp/m.log | grep -v 'bpduguard' | sort | uniq -c | head
chk "no unexpected warnings" "! grep 'WARN\|ERROR' /tmp/m.log | grep -qv 'bpduguard\|BPDU guard'"
save
echo "=== TREES DONE passed=$pass failed=$fail"
