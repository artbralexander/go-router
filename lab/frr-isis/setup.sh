#!/bin/sh
# Docker does not order a container's interfaces reliably across recreates, but the FRR
# configuration names them. Name each interface after the network it is on:
# eth0 = point-to-point link to go-router (10.91.3.0/24), eth1 = broadcast LAN (10.91.5.0/24).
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
rename 10.91.3.3 eth0
rename 10.91.5.3 eth1
for i in eth0 eth1; do ip link set "tmp$i" name "$i" 2>/dev/null || true; ip link set "$i" up; done
exec /sbin/tini -- /usr/lib/frr/docker-start
