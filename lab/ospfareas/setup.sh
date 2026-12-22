#!/bin/sh
# Names each interface after its network, whatever order Docker attached them in:
# ethN for 10.86.(N+1).0/24. Docker's default route goes: it would hide the routers' own.
set -e
for n in 1 2 3 4 5; do
	cur=$(ip -o -4 addr show | awk -v n="10.86.$n." 'index($4, n) == 1 {print $2}' | head -1)
	cur=${cur%%@*}
	[ -n "$cur" ] || continue
	ip link set "$cur" down
	ip link set "$cur" name "t$n"
done
for n in 1 2 3 4 5; do
	ip link set "t$n" name "eth$((n - 1))" 2>/dev/null || continue
	ip link set "eth$((n - 1))" up
done
ip route del default 2>/dev/null || true
if [ "$1" = go ]; then
	mkdir -p /etc/bgprouter
	cp /go.cfg /etc/bgprouter/config.cfg # a copy: "write memory" must work
	exec bgprouter -config /etc/bgprouter/config.cfg
fi
for d in dum0 dum1; do
	ip link add $d type dummy
	ip link set $d up
done
exec /sbin/tini -- /usr/lib/frr/docker-start
