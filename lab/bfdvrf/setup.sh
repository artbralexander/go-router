#!/bin/sh
# Names each interface after its network, whatever order Docker attached them in
# (go-router: na = eth0, nb = eth1, nc = eth2; FRR: its one link is eth0), and removes
# Docker's addresses: the routers then use the same addresses on all three links.
rename() {
	cur=$(ip -o -4 addr show | awk -v n="$1" 'index($4, n) == 1 {print $2}' | head -1)
	cur=${cur%%@*}
	[ -n "$cur" ] || return 0
	ip link set "$cur" down
	ip link set "$cur" name "tmp$2"
}
if [ "$1" = go ]; then
	rename 10.86.1. eth0
	rename 10.86.2. eth1
	rename 10.86.3. eth2
else
	rename 10.86. eth0
fi
for i in eth0 eth1 eth2; do
	ip link set "tmp$i" name "$i" 2>/dev/null || continue
	ip addr flush dev "$i"
	ip link set "$i" up
	echo 0 > /proc/sys/net/ipv6/conf/$i/accept_dad
done
if [ "$1" = go ]; then
	cp /etc/bgprouter/config.cfg /tmp/config.cfg
	exec bgprouter -config /tmp/config.cfg
fi
exec /sbin/tini -- /usr/lib/frr/docker-start
