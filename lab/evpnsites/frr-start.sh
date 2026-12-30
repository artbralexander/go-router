#!/bin/sh
# An FRR router. ROLE=spine: routes only. ROLE=leaf: a VTEP with the VNIs $V10 (hosts of
# 192.168.10.0/24, namespace h10) and $V20 (192.168.20.0/24, namespace h20). N is its number.
last=eth0; [ "$ROLE" = spine ] && last=eth2
until ip link show $last >/dev/null 2>&1; do sleep 0.2; done
printf 'zebra=yes\nbgpd=yes\nvtysh_enable=yes\nzebra_options="  -A 127.0.0.1 -s 90000000"\nbgpd_options="   -A 127.0.0.1"\n' > /etc/frr/daemons
cp /lab/frr.conf /etc/frr/frr.conf; : > /etc/frr/vtysh.conf; chown -R frr:frr /etc/frr
sysctl -qw net.ipv4.ip_forward=1
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > $f; done
ip link set lo up
for i in $(ls /sys/class/net); do [ $i = lo ] || ip link set $i mtu 1600 up; done
host() { # NAMESPACE VID MAC ADDRESS
	ip netns add $1; ip link add p-$1 type veth peer name eth0 netns $1
	ip netns exec $1 sh -c "ip link set lo up; ip link set eth0 address $3; ip link set eth0 mtu 1500 up; [ -z '$4' ] || ip addr add $4 dev eth0"
	ip link set p-$1 master br0; bridge vlan add dev p-$1 vid $2 pvid untagged
	[ -z "$4" ] || ip link set p-$1 up
}
if [ "$ROLE" = leaf ]; then
	ip addr add 10.0.0.$N/32 dev lo
	ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0
	ip link set br0 up
	for v in "100 $V10" "200 $V20"; do
		set -- $v
		ip link add vx$2 type vxlan id $2 local 10.0.0.$N dstport 4789 nolearning
		ip link set vx$2 master br0 addrgenmode none; bridge link set dev vx$2 learning off
		bridge vlan add dev vx$2 vid $1 pvid untagged
		ip link set vx$2 up
	done
	host h10 100 02:00:00:00:10:0$N 192.168.10.$N/24
	host h20 200 02:00:00:00:20:0$N 192.168.20.$N/24
	# a machine that can be at every leaf: the lab gives it its address, and
	# its port a link, where it is
	host m10 100 02:00:00:00:10:99
fi
# FRR can lose interface blocks while it starts: load the file again when an address is missing
(
	for try in 1 2 3 4 5 6 7 8 9 10; do
		sleep 1
		run=$(vtysh -c 'show running-config' 2>/dev/null) || continue
		echo "$run" | grep -q '^router bgp' || continue
		missing=$(grep -E '^ ip address' /lab/frr.conf | while read -r l; do echo "$run" | grep -qF " $l" || echo "$l;"; done)
		[ -z "$missing" ] && exit
		echo "lab: FRR lost a part of its configuration while starting, loading it again:" $missing
		vtysh -f /lab/frr.conf
	done
) &
exec /sbin/tini -- /usr/lib/frr/docker-start
