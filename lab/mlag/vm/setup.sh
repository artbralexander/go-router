#!/bin/sh
# Runs in each VM: names the NICs, makes the hosts and starts the router.
exec > /dev/ttyS0 2>&1
side=$1
. /mnt/new-binary.sh
case $side in
a) n=1; names="1:pl 2:ka 3:leg 5:x 7:ctl" ;;
b) n=2; names="1:pl 2:ka 4:leg 6:x 8:ctl" ;;
d) n=3; names="3:la 4:lb 5:xa 6:xb 7:ca 8:cb" ;;
esac
for e in $names; do
  for d in /sys/class/net/*; do
    case $(cat $d/address) in 52:54:00:*:00:0${e%:*}) ip link set ${d##*/} down; ip link set ${d##*/} name ${e#*:} ;; esac
  done
done
addr() { ip addr flush dev $1; ip addr add $2 dev $1; ip link set $1 up; }
case $side in
a) addr ctl 192.0.2.1/30 ;;
b) addr ctl 192.0.2.5/30 ;;
d) addr ca 192.0.2.2/30; addr cb 192.0.2.6/30 ;;
esac
[ $side = d ] || ip link set ka up # the router leaves that to the system
for v in 10 20; do
  ip netns add h$v; ip link add p$v type veth peer name eth0 netns h$v; ip link set p$v up
  ip netns exec h$v ip addr add 10.10.$v.$n/24 dev eth0; ip netns exec h$v ip link set eth0 up
done
{
  cat <<X
hostname sw$side
router-id 10.255.0.$n
vlan 10
vlan 20
port-channel 1 lacp rate fast
spanning-tree mode rstp
spanning-tree forward-time 4
spanning-tree max-age 6
interface po1
 switchport mode trunk
X
  for v in 10 20; do printf 'interface p%s\n switchport access vlan %s\n spanning-tree portfast\n' $v $v; done
  if [ $side = d ]; then
    for l in la lb; do printf 'interface %s\n channel-group 1 mode active\n' $l; done
    for l in xa xb; do printf 'interface %s\n switchport mode trunk\n' $l; done
  else
    cat <<X
interface leg
 channel-group 1 mode active
interface po1
 vpc 1
interface x
 switchport mode trunk
interface pl
 switchport mode trunk
 vpc peer-link
interface ka
 ip address 198.51.100.$n 255.255.255.0
vpc domain 7
 peer-keepalive destination 198.51.100.$((3-n)) source 198.51.100.$n interval 400 timeout 3
 key lab-vpc-key
 role priority ${n}00
 delay restore 3
 auto-recovery reload-delay 60
X
  fi
  echo end
} > /tmp/r.cfg
cat > /tmp/run <<'X'
bgprouter -config /tmp/r.cfg >> /tmp/r.log 2>&1 &
X
sh /tmp/run
[ $side = d ] || { nc -lk -p 9999 -e sh >/dev/null 2>&1 & }
i=0; while [ $i -lt 120 ] && ! bgprouter cli -c "show version" 2>/dev/null | grep -qv "^%"; do sleep 1; i=$((i+1)); done
echo "SETUP DONE $side"
