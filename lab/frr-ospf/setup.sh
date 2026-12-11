#!/bin/sh
# Docker does not order a container's interfaces reliably across recreates, but the FRR
# configuration names them. Name each interface after the network it is on:
# eth0 = backbone link to go-router (10.91.2.0/24), eth1 = area 1 link (10.91.6.0/24).
set -e
rename() {
	cur=$(ip -o -4 addr show | awk -v n="$1" '$4 ~ "^"n"/" {print $2}' | head -1)
	cur=${cur%%@*}
	[ -n "$cur" ] && [ "$cur" != "$2" ] || return 0
	v6=$(ip -o -6 addr show dev "$cur" scope global | awk '{print $4}')
	ip link set "$cur" down
	ip link set "$cur" name "tmp$2"
	ip link set "tmp$2" up
	for a in $v6; do ip addr add "$a" dev "tmp$2" nodad 2>/dev/null || true; done
}
rename 10.91.2.3 eth0
rename 10.91.6.3 eth1
for i in eth0 eth1; do ip link set "tmp$i" name "$i" 2>/dev/null || true; ip link set "$i" up; done
# Multicast receiver host "mrcv" (PIM lab): 10.96.0.100 behind mr0 (10.96.0.1).
ip netns add mrcv 2>/dev/null || true
ip link add mr0 type veth peer name eth0 netns mrcv 2>/dev/null || true
ip addr add 10.96.0.1/24 dev mr0 2>/dev/null || true
ip link set mr0 up
ip netns exec mrcv ip addr add 10.96.0.100/24 dev eth0 2>/dev/null || true
ip netns exec mrcv ip link set eth0 up
ip netns exec mrcv ip link set lo up
ip netns exec mrcv ip route add default via 10.96.0.1 2>/dev/null || true
exec /sbin/tini -- /usr/lib/frr/docker-start
