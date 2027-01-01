#!/bin/sh
# Names each interface after its network, whatever order Docker attached them in
# (go-router: core = eth0, cust = eth1; FRR: its one link is eth0). FRR routers also
# get dum0, whose network RIP advertises as connected.
set -e
rename() {
	cur=$(ip -o -4 addr show | awk -v n="$1" 'index($4, n) == 1 {print $2}' | head -1)
	cur=${cur%%@*}
	[ -n "$cur" ] || return 0
	[ "$cur" = "$2" ] && return 0
	ip link set "$cur" down
	ip link set "$cur" name "tmp$2"
}
if [ "$1" = go ]; then
	rename 10.87.1. eth0
	rename 10.87.2. eth1
else
	rename 10.87. eth0
fi
for i in eth0 eth1; do
	ip link set "tmp$i" name "$i" 2>/dev/null || continue
	ip link set "$i" up
done
if [ "$1" = go ]; then
	# a child, so that verify.sh can kill it (-9) while the kernel keeps its routes; /hold keeps
	# the next one from starting
	trap 'kill -TERM $pid; wait $pid; exit' TERM
	while :; do
		bgprouter -config /etc/bgprouter/config.cfg &
		pid=$!
		wait $pid || true
		while [ -e /hold ]; do sleep 0.2; done
	done
fi
ip link add dum0 type dummy
ip link set dum0 up
exec /sbin/tini -- /usr/lib/frr/docker-start
