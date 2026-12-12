#!/bin/sh
# Run in an isolated router container with NET_ADMIN and SYS_ADMIN.
set -eu
ip netns add peer
ip link add wan type veth peer name underlay netns peer
ip addr add 192.0.2.1/30 dev wan
ip link set wan up
ip -n peer link set lo up
ip -n peer addr add 192.0.2.2/30 dev underlay
ip -n peer link set underlay up
ip -n peer link add gre1 type gre local 192.0.2.2 remote 192.0.2.1 key 42
ip -n peer link set gre1 up
ip -n peer addr add 10.0.0.2/30 dev gre1
ip -n peer addr add 2001:db8::2/64 dev gre1 nodad
cat >/tmp/gre.conf <<'EOF'
router-id 192.0.2.1
interface Tunnel1
 tunnel source 192.0.2.1
 tunnel destination 192.0.2.2
 tunnel key 42
 tunnel ttl 64
 tunnel mtu 1400
 ip address 10.0.0.1/30
 ipv6 address 2001:db8::1/64
EOF
bgprouter -config /tmp/gre.conf &
pid=$!
sleep 3
ip -d link show Tunnel1
ping -c 2 -W 2 10.0.0.2
ping -6 -c 2 -W 2 2001:db8::2
kill -TERM "$pid"
wait "$pid"
if ip link show Tunnel1 2>/dev/null; then exit 1; fi
echo 'GRE traffic and cleanup passed'
