#!/bin/sh
# Runs in each VM: hosts in VLANs 10, 20 and 30, a control link, and the switch.
exec > /dev/ttyS0 2>&1
side=$1; n=1; [ "$side" = b ] && n=2
. /mnt/new-binary.sh
# the NICs by their MAC address: links 1 and 2 are the trunks, 3 is control
for l in 1 2 3; do
  for d in /sys/class/net/*; do
    case $(cat $d/address) in 52:54:00:*:00:0$l) ip link set ${d##*/} down; ip link set ${d##*/} name l$l ;; esac
  done
done
ip addr flush dev l3; ip addr add 192.0.2.$n/24 dev l3; ip link set l3 up
for v in 10 20 30; do
  ip netns add h$v; ip link add p$v type veth peer name eth0 netns h$v; ip link set p$v up
  ip netns exec h$v ip addr add 10.10.$v.1$n/24 dev eth0; ip netns exec h$v ip link set eth0 up
done
cat > /tmp/base <<X
hostname sw$side
router-id 10.255.0.$n
vlan 10
vlan 20
vlan 30
interface l1
 switchport mode trunk
interface l2
 switchport mode trunk
X
for v in 10 20 30; do printf 'interface p%s\n switchport access vlan %s\n spanning-tree portfast\n' $v $v >> /tmp/base; done
{ cat /tmp/base; echo end; } > /tmp/r.cfg
bgprouter -config /tmp/r.cfg > /tmp/r.log 2>&1 &
# VM b does what VM a sends to this port; a private link of the two test VMs
[ "$side" = b ] && { nc -lk -p 9999 -e sh >/dev/null 2>&1 & }
i=0; while [ $i -lt 120 ] && ! bgprouter cli -c "show version" 2>/dev/null | grep -qv "^%"; do sleep 1; i=$((i+1)); done
echo "SETUP DONE $side"
