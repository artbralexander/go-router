#!/bin/sh
# An FRR router with a host behind it (namespace "host") in VRF red: a and b are the leaves
# of two VXLAN fabrics, pe is a PE of an MPLS VPN. N is its number. The leaves also have VRF
# blue, whose L3VNI is another one in each fabric: with a routed host (namespace "blue",
# 10.1N.0.10) and one in a layer 2 VNI (namespace "svi", 10.2N.0.10), which FRR announces
# with a type 2 route.
until ip link show eth1 >/dev/null 2>&1; do sleep 0.2; done
printf 'zebra=yes\nbgpd=yes\nvtysh_enable=yes\nzebra_options="  -A 127.0.0.1 -s 90000000"\nbgpd_options="   -A 127.0.0.1"\n' > /etc/frr/daemons
cp /lab/frr.conf /etc/frr/frr.conf; : > /etc/frr/vtysh.conf; chown -R frr:frr /etc/frr
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
ip addr add 10.0.0.$N/32 dev lo; ip link set lo up
for i in 1 2; do
	ip addr add 10.100.$N$i.1/30 dev eth$((i - 1)); ip link set eth$((i - 1)) mtu 1600 up
done
ip link add red type vrf table 1001; ip link set red up
ip netns add host
ip link add h0 type veth peer name eth0 netns host
ip link set h0 master red up
ip addr add 10.$N.0.1/24 dev h0; ip addr add 2001:db8:$N::1/64 dev h0 nodad
ip netns exec host sh -c "ip link set lo up; ip addr add 10.$N.0.10/24 dev eth0; ip addr add 2001:db8:$N::10/64 dev eth0 nodad; ip link set eth0 up
	ip route add default via 10.$N.0.1; ip -6 route add default via 2001:db8:$N::1"
if [ "$N" = 3 ]; then
	[ -d /proc/sys/net/mpls ] && sysctl -qw net.mpls.platform_labels=100000 net.mpls.conf.eth0.input=1 net.mpls.conf.eth1.input=1
else
	ip link add blue type vrf table 1002; ip link set blue up
	ip link add br100 type bridge; ip link set br100 master blue addrgenmode none
	ip link add vx100 type vxlan id 100$N local 10.0.0.$N dstport 4789 nolearning
	ip link set vx100 master br100 addrgenmode none; bridge link set dev vx100 learning off
	for h in blue svi; do
		ip netns add $h; ip link add h-$h type veth peer name eth0 netns $h
	done
	ip link set h-blue master blue up; ip link set h-svi master br100 up; ip link set vx100 up; ip link set br100 up
	gw() { # DEV NETNS M: 10.MN.0.0/24
		ip addr add 10.$3$N.0.1/24 dev $1; ip addr add 2001:db8:$3$N::1/64 dev $1 nodad
		ip netns exec $2 sh -c "ip link set lo up; ip addr add 10.$3$N.0.10/24 dev eth0; ip addr add 2001:db8:$3$N::10/64 dev eth0 nodad; ip link set eth0 up
			ip route add default via 10.$3$N.0.1; ip -6 route add default via 2001:db8:$3$N::1"
	}
	gw h-blue blue 1; gw br100 svi 2
	l3vni() { # VRF VNI
		# the L3VNI only after bgpd has the VRF (see lab/frr-evpn/setup.sh)
		until vtysh -c "show bgp vrfs" 2>/dev/null | grep -q " $1 "; do sleep 0.5; done
		# FRR 10.2.1 can lose the line at the start on a busy machine
		until vtysh -c "show running-config" | grep -q "^ vni $2"; do
			vtysh -c "configure terminal" -c "vrf $1" -c "vni $2"; sleep 0.5
		done
		ip link add l3$1 type bridge; ip link set l3$1 master $1 addrgenmode none
		ip link add vx$1 type vxlan id $2 local 10.0.0.$N dstport 4789 nolearning
		ip link set vx$1 master l3$1 addrgenmode none; bridge link set dev vx$1 learning off
		ip link set l3$1 up; ip link set vx$1 up
	}
	(
		l3vni red 5000
		if [ "$N" = 1 ]; then l3vni blue 5010; else l3vni blue 6010; fi
	) &
fi
exec /sbin/tini -- /usr/lib/frr/docker-start
