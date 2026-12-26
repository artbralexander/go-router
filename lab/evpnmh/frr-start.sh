#!/bin/sh
# An FRR router: waits for its links, sets up the kernel for its role, starts FRR.
# UL=6 makes the underlay IPv6.
#   ROLE=core | vtep (one access port eth1) | mhvtep (eth1 in a bond shared with va)
last=eth1; [ "$ROLE" = core ] && last=eth4
until ip link show $last >/dev/null 2>&1; do sleep 0.2; done
printf 'zebra=yes\nbgpd=yes\nbfdd=yes\nvtysh_enable=yes\nzebra_options="  -A 127.0.0.1 -s 90000000"\nbgpd_options="   -A 127.0.0.1"\n' > /etc/frr/daemons
cp /lab/frr.conf /etc/frr/frr.conf; : > /etc/frr/vtysh.conf; chown -R frr:frr /etc/frr
V=10.0.0. proto=ip
[ "$UL" = 6 ] && V=2001:db8:: proto=ipv6
sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv6.fib_multipath_hash_policy=1
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.fib_multipath_hash_policy=1
# the kernel of a VTEP whose daemon is dead still sends, from an address without a route
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > $f; done
for i in $(ls /sys/class/net); do [ $i = lo ] || ip link set $i mtu 1600 up; done
if [ "$ROLE" != core ]; then
	if [ "$UL" = 6 ]; then ip addr add $V$ID/128 dev lo; else ip addr add $V$ID/32 dev lo; fi
	ip link set eth1 mtu 1500
	ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0
	ip link add vxlan10100 type vxlan id 10100 local $V$ID dstport 4789 nolearning
	port=eth1
	if [ "$ROLE" = mhvtep ]; then
		port=bond1
		ip link add bond1 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4 ad_actor_system 44:38:39:ff:ff:01
		ip link set eth1 down; ip link set eth1 master bond1; ip link set bond1 up
	fi
	ip link set vxlan10100 master br0; ip link set $port master br0
	for p in vxlan10100 $port; do bridge vlan add dev $p vid 100 pvid untagged; done
	bridge link set dev vxlan10100 learning off
	ip link set br0 up; ip link set vxlan10100 up; ip link set $port up
fi
if [ "$ROLE" = mhvtep ]; then
	# FRR elects the designated forwarder and knows who shares the segment, but leaves the
	# filters to the switch chip behind it: the Linux kernel gets none. These rules do its
	# part, so that what the lab counts is bgprouter's behaviour. Frames are marked with
	# the VTEP they came from and flooded ones are dropped on the bond: from va always
	# (split horizon), from the others while FRR is not the designated forwarder.
	tc qdisc add dev eth0 clsact; tc qdisc add dev bond1 clsact
	tc filter add dev eth0 ingress prio 1 protocol $proto flower ip_proto udp dst_port 4789 src_ip ${V}1 action skbedit mark 1
	tc filter add dev eth0 ingress prio 2 protocol $proto flower ip_proto udp dst_port 4789 action skbedit mark 2
	tc filter add dev bond1 egress prio 1 protocol all handle 1 fw action goto chain 1
	tc filter add dev bond1 egress chain 1 prio 1 protocol all flower dst_mac 01:00:00:00:00:00/01:00:00:00:00:00 action drop
	tc filter add dev bond1 egress chain 2 prio 1 protocol all flower dst_mac 01:00:00:00:00:00/01:00:00:00:00:00 action drop
	(
		was=
		while sleep 0.3; do
			case $(vtysh -c 'show evpn es 03:44:38:39:ff:ff:01:00:00:01' 2>/dev/null) in
			*'DF status: df'*) now=df ;;
			*) now=non-df ;;
			esac
			[ "$now" = "$was" ] && continue
			if [ $now = df ]; then tc filter del dev bond1 egress prio 2
			else tc filter replace dev bond1 egress prio 2 protocol all handle 2 fw action goto chain 2; fi
			was=$now; echo "lab: designated forwarder: $now"
		done
	) &
fi
# FRR can lose interface blocks while it starts ("Current configuration object was
# deleted by another process"): then the uplink has no address, or the bond no segment.
# Load the file again when a line of them is missing, and say so.
(
	for try in 1 2 3 4 5 6 7 8 9 10; do
		sleep 1
		run=$(vtysh -c 'show running-config' 2>/dev/null) || continue
		echo "$run" | grep -q '^router bgp' || continue
		missing=$(grep -E '^ (ip address|ipv6 address|evpn mh es-)' /lab/frr.conf | while read -r l; do echo "$run" | grep -qF " $l" || echo "$l;"; done)
		[ -z "$missing" ] && exit
		echo "lab: FRR lost a part of its configuration while starting, loading it again:" $missing
		vtysh -f /lab/frr.conf
	done
) &
exec /sbin/tini -- /usr/lib/frr/docker-start
