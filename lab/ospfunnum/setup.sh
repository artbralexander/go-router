#!/bin/sh
# Turns the links Docker numbered into unnumbered ones: each interface is named after
# its network (go-router: na = eth0, nb = eth1, whatever order Docker attached them in;
# FRR: eth0) and loses
# every address Docker gave it, IPv4 and global IPv6. Only the IPv6 link-local address
# stays. The routers then borrow their loopback address for the links.
set -e
rename() {
	cur=$(ip -o -4 addr show | awk -v n="$1" 'index($4, n) == 1 {print $2}' | head -1)
	cur=${cur%%@*}
	[ -n "$cur" ] || return 0
	ip link set "$cur" down
	ip link set "$cur" name "tmp$2"
}
if [ "$1" = go ]; then
	rename 10.87.1. eth0
	rename 10.87.2. eth1
else
	rename 10.87. eth0 # an FRR router has one link
fi
for i in eth0 eth1; do
	ip link set "tmp$i" name "$i" 2>/dev/null || continue
	ip -4 addr flush dev "$i"
	ip link set "$i" up
	ip -6 addr flush dev "$i" scope global
done
if [ "$1" = go ]; then
	exec bgprouter -config /etc/bgprouter/config.cfg
fi
# FRR: the loopback address goes on lo and on the link (FRR's unnumbered form: a /32 on
# a point-to-point interface)
exec /sbin/tini -- /usr/lib/frr/docker-start
