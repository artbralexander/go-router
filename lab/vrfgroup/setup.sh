#!/bin/sh
# setup.sh KIND NET=IFACE...: names each interface after its network, whatever order Docker
# attached them in, and takes Docker's addresses away: the routers' configurations have the
# addresses, the same ones on both links.
set -e
kind=$1; shift
net() { case $1 in na) echo 10.89.11.;; nb) echo 10.89.12.;; esac; }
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
	echo 0 >"/proc/sys/net/ipv6/conf/$i/disable_ipv6"
	ip link set "$i" up
done
ip route flush default 2>/dev/null || true
ip -6 route flush default 2>/dev/null || true
if [ "$kind" = go ]; then
	mkdir -p /etc/bgprouter
	cp /go.cfg /etc/bgprouter/config.cfg
	# verify.sh kills the router to start it again from what it saved
	while :; do
		bgprouter -config /etc/bgprouter/config.cfg || true
		sleep 1
	done
fi
sed "s/@NAME@/$NAME/g; s/@ID@/$ID/g; s/@HOST@/$HOST/g; s/@AS@/$AS/g; s/@KEY@/$KEY/g" /frr.conf >/etc/frr/frr.conf
# the group of VRF blue has no BFD
[ "$NAME" != c ] || sed -i '/ bfd$/d' /etc/frr/frr.conf
exec /sbin/tini -- /usr/lib/frr/docker-start
