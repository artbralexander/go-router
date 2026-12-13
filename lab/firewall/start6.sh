#!/bin/sh
# A LAN host in its own namespace behind lan0.
ip netns add lanhost
ip link add lan0 type veth peer name eth0 netns lanhost
ip link set lan0 up
ip netns exec lanhost ip link set lo up
ip netns exec lanhost ip link set eth0 up
# A second LAN port with no cable yet: the far end stays down.
ip link add lan1 type veth peer name eth1 netns lanhost
ip link set lan1 up
exec bgprouter -config /etc/bgprouter/config.cfg
