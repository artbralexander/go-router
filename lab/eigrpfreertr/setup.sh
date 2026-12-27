#!/bin/sh
# Names the interfaces after their networks. freeRtr has its own IP stack: the kernel's
# addresses go, and rawInt carries the frames between each interface and freeRtr's UDP ports.
set -e
ifof() { ip -o -4 addr show | awk -v n="$1" 'index($4, n) == 1 {print $2}'; }
if [ "$1" != rtr ]; then
	cur=$(ifof 10.89.)
	[ "$cur" = eth0 ] || { ip link set "$cur" down; ip link set "$cur" name eth0; ip link set eth0 up; }
	exec bgprouter -config /etc/bgprouter/config.cfg
fi
a=$(ifof 10.89.5.); b=$(ifof 10.89.6.)
for i in "$a" "$b"; do
	ip addr flush dev "$i"
	ip link set "$i" promisc on
done
# rawInt ends when nobody listens on the other port yet, so it is started again
carry() { while :; do /rawInt "$1" "$3" 127.0.0.1 "$2" 127.0.0.1 >/dev/null 2>&1 </dev/null || true; sleep 1; done; }
carry "$a" 26011 26021 &
carry "$b" 26012 26022 &
exec java -Xmx256m -jar /rtr.jar routers /hw.txt /sw.txt
