#!/bin/sh
# Docker does not order interfaces reliably: name each after its link (l<N>) using its IPv4 address.
for m in $IFMAP; do
	ip4=${m%%:*}; want=${m##*:}
	cur=$(ip -o -4 addr show | awk -v n="$ip4" '$4 ~ "^"n"/" {print $2}' | head -1)
	cur=${cur%%@*}
	[ -n "$cur" ] && [ "$cur" != "$want" ] || continue
	v6=$(ip -o -6 addr show dev "$cur" scope global | awk '{print $4}')
	ip link set "$cur" down
	ip link set "$cur" name "tmp$want"
	ip link set "tmp$want" up
	for a in $v6; do ip addr add "$a" dev "tmp$want" nodad 2>/dev/null || true; done
done
for m in $IFMAP; do want=${m##*:}; ip link set "tmp$want" name "$want" 2>/dev/null || true; ip link set "$want" up; done
exec /sbin/tini -- /usr/lib/frr/docker-start
