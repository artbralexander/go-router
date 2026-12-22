#!/bin/sh
# Names each interface after its network, whatever order Docker attached them in:
# ethN for 10.87.(N+1).0/24. FRR routers get dum0, whose address only IS-IS advertises.
if [ "$1" = host ]; then
	ip addr add 203.0.113.1/24 dev lo
	ip -6 addr add 2001:db8:f0::1/48 dev lo
	exec sleep infinity
fi
set -e
for n in 1 2 3 4; do
	cur=$(ip -o -4 addr show | awk -v n="10.87.$n." 'index($4, n) == 1 {print $2}' | head -1)
	cur=${cur%%@*}
	[ -n "$cur" ] || continue
	ip link set "$cur" down
	ip link set "$cur" name "t$n"
done
for n in 1 2 3 4; do
	ip link set "t$n" name "eth$((n - 1))" 2>/dev/null || continue
	ip link set "eth$((n - 1))" up
done
# taking a link down dropped its IPv6 address
ip -o -4 addr show | awk '$4 ~ /^10\.87\./ {split($4, a, "[./]"); print $2, a[3], a[4]}' | while read -r dev net host; do
	ip -6 addr replace "fd00:87:$net::$host/64" dev "${dev%%@*}" nodad
done
[ "$1" = go ] && exec bgprouter -config /etc/bgprouter/config.cfg
ip link add dum0 type dummy
ip link set dum0 up
exec /sbin/tini -- /usr/lib/frr/docker-start
