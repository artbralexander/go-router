#!/bin/sh
# An FRR router: waits for its links, sets up the kernel for its role, starts FRR.
#   ROLE=core | vtep: VNIs 10100 and 10200 with anycast gateways in VRF red, L3VNI 5000,
#   and VNI 10400, which it only bridges. All in one VLAN-aware bridge, as FRR wants it.
until ip link show eth3 >/dev/null 2>&1; do sleep 0.2; done
printf 'zebra=yes\nbgpd=yes\nvtysh_enable=yes\nzebra_options="  -A 127.0.0.1 -s 90000000"\nbgpd_options="   -A 127.0.0.1"\n' > /etc/frr/daemons
cp /lab/frr.conf /etc/frr/frr.conf; : > /etc/frr/vtysh.conf; chown -R frr:frr /etc/frr
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
for i in $(ls /sys/class/net); do [ $i = lo ] || ip link set $i mtu 1600 up; done
vni() { # VNI VLAN
	ip link add vxlan$1 type vxlan id $1 local 10.0.0.3 dstport 4789 nolearning
	ip link set vxlan$1 master br0 addrgenmode none
	bridge vlan add dev vxlan$1 vid $2 pvid untagged
	bridge link set dev vxlan$1 learning off
	ip link set vxlan$1 up
}
gateway() { # VLAN
	ip link add vlan$1 link br0 address 02:00:5e:00:00:01 type vlan id $1
	bridge vlan add dev br0 vid $1 self
	ip link set vlan$1 master red
	sysctl -qw net.ipv6.conf.vlan$1.accept_dad=0 net.ipv4.conf.vlan$1.rp_filter=0
	ip addr add 192.168.$1.1/24 dev vlan$1; ip addr add 2001:db8:$1::1/64 dev vlan$1 nodad
	ip link set vlan$1 up
}
# FRR 10.2.1 can lose its interfaces' and VRFs' lines at startup (zebra's part of the file,
# without a word in the log): read the file again until the uplink has its address
(
	for i in 1 2 3 4 5 6; do
		sleep 5
		vtysh -c "show running-config" 2>/dev/null | grep -q "^ ip address 10.100" && break
		echo "frr-start: the interfaces' configuration is missing, reading the file again"
		vtysh -b
	done
) &
if [ "$ROLE" != core ]; then
	ip addr add 10.0.0.3/32 dev lo
	ip link set eth1 mtu 1500; ip link set eth2 mtu 1500; ip link set eth3 mtu 1500
	ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0
	ip link set br0 addrgenmode none
	ip link set br0 up
	ip link add red type vrf table 1001; ip link set red up
	vni 10100 100; vni 10200 200; vni 10400 400
	for p in eth1:100 eth2:100 eth3:200; do
		ip link set ${p%:*} master br0; bridge vlan add dev ${p%:*} vid ${p#*:} pvid untagged
	done
	gateway 100; gateway 200
	# the L3VNI only after bgpd has the VRF (see lab/frr-evpn/setup.sh)
	(
		until vtysh -c "show bgp vrfs" 2>/dev/null | grep -q " red "; do sleep 0.5; done
		# and once it has the VNI in its configuration: on a busy machine the line is lost at
		# the start, and the VNI becomes one that only bridges
		until vtysh -c "show running-config" | grep -q "^ vni 5000"; do
			vtysh -c "configure terminal" -c "vrf red" -c "vni 5000"; sleep 0.5
		done
		vni 5000 500
		ip link add vlan500 link br0 type vlan id 500
		bridge vlan add dev br0 vid 500 self
		ip link set vlan500 master red addrgenmode none
		sysctl -qw net.ipv4.conf.vlan500.rp_filter=0
		ip link set vlan500 up
	) &
fi
exec /sbin/tini -- /usr/lib/frr/docker-start
