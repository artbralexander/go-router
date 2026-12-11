#!/bin/sh
# Runs in each VM: stop the stock service, add a host behind port p1 and start the switch.
exec > /dev/ttyS0 2>&1
side=$1
rc-service bgprouter stop >/dev/null 2>&1; pkill bgprouter; sleep 1
ip netns add h; ip link add p1 type veth peer name eth0 netns h; ip link set p1 up
if [ "$side" = a ]; then addr=10.10.0.11; else addr=10.10.0.12; fi
ip netns exec h ip addr add $addr/24 dev eth0; ip netns exec h ip link set eth0 up
ip link show eth1 >/dev/null && ip link show eth2 >/dev/null || ip -br link
bgprouter -config /mnt/$side.cfg > /tmp/r.log 2>&1 &
echo "SETUP DONE $side"
