#!/bin/sh
# setup.sh KIND NET=IFACE...: names each interface after its network, whatever order
# Docker attached them in, and takes Docker's addresses away. The addresses of the lab
# come from the routers' configurations: the same ones on three separate links.
set -e
kind=$1; shift
net() { case $1 in na) echo 10.89.1.;; nb) echo 10.89.2.;; nc) echo 10.89.3.;; nd) echo 10.89.4.;; ne) echo 10.89.5.;; esac; }
for x in "$@"; do
	cur=$(ip -o -4 addr show | awk -v n="$(net "${x%=*}")" 'index($4, n) == 1 {print $2}' | head -1)
	cur=${cur%%@*}
	ip link set "$cur" down
	ip link set "$cur" name "tmp${x#*=}"
done
for x in "$@"; do
	i=${x#*=}
	ip link set "tmp$i" name "$i"
	ip -4 addr flush dev "$i"
	ip -6 addr flush dev "$i" scope global
	# the FRR router with two links has one MAC, so one link-local address, on both
	[ "$kind" = frr ] && ip link set "$i" address 02:00:00:00:00:99
	echo 0 >"/proc/sys/net/ipv6/conf/$i/disable_ipv6" # in case Docker set it
	ip link set "$i" up
done
ip route flush default 2>/dev/null || true
ip -6 route flush default 2>/dev/null || true
[ "$kind" = go ] && exec bgprouter -config /etc/bgprouter/config.cfg
sed "s/NAME/$NAME/g; s/ID/$ID/g" /frr.conf >/etc/frr/frr.conf
exec /sbin/tini -- /usr/lib/frr/docker-start
