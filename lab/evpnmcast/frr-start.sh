#!/bin/sh
# The VTEP without selective multicast: FRR with one access port, eth1.
until ip link show eth1 >/dev/null 2>&1; do sleep 0.2; done
printf 'zebra=yes\nbgpd=yes\nstaticd=yes\nvtysh_enable=yes\nzebra_options="  -A 127.0.0.1 -s 90000000"\nbgpd_options="   -A 127.0.0.1"\n' > /etc/frr/daemons
cp /lab/frr.conf /etc/frr/frr.conf; : > /etc/frr/vtysh.conf; chown -R frr:frr /etc/frr
sysctl -qw net.ipv4.ip_forward=1
ip link set lo up; ip link set eth0 mtu 1600 up; ip link set eth1 mtu 1500
ip addr add 10.0.0.4/32 dev lo
ip link add br0 type bridge
ip link add vxlan10100 type vxlan id 10100 local 10.0.0.4 dstport 4789 nolearning
ip link set vxlan10100 master br0; ip link set eth1 master br0
bridge link set dev vxlan10100 learning off
ip link set br0 up; ip link set vxlan10100 up; ip link set eth1 up
exec /sbin/tini -- /usr/lib/frr/docker-start
