#!/bin/sh
# setup.sh KIND NET=IFACE...: names each interface after its network, whatever order
# Docker attached them in, and takes its addresses away. Only an IPv6 link-local address
# stays. The FRR routers use one MAC address on both of their links, so both have the
# same link-local address, as VLANs on one port do.
set -e
kind=$1; shift
net() { case $1 in na) echo 10.88.1.;; nb) echo 10.88.2.;; nc) echo 10.88.3.;; nd) echo 10.88.4.;; ne) echo 10.88.5.;; esac; }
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
	[ "$kind" = frr ] && ip link set "$i" address 02:00:00:00:00:99
	echo 0 >"/proc/sys/net/ipv6/conf/$i/disable_ipv6" # in case Docker set it
	ip link set "$i" up
done
ip route flush default 2>/dev/null || true
ip -6 route flush default 2>/dev/null || true
case $kind in
go) exec bgprouter -config /etc/bgprouter/config.cfg ;;
host) exec sleep infinity ;;
esac
exec /sbin/tini -- /usr/lib/frr/docker-start
