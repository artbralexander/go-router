#!/bin/sh
# Loopback interfaces and VRFs on a real kernel. Run in an isolated router container:
#   docker run --rm --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/loopback.sh
set -eu
# a second router across a veth pair, for sessions and tunnels sourced from a loopback
ip netns add peer
ip link add wan type veth peer name underlay netns peer
ip addr add 192.0.2.1/30 dev wan
ip link set wan up
ip -n peer link set lo up
ip -n peer addr add 192.0.2.2/30 dev underlay
ip -n peer link set underlay up
ip link add lan type veth peer name lanpeer
ip link set lan up
ip link set lanpeer up
cat >/tmp/peer.conf <<'EOC'
router-id 192.0.2.2
api socket /run/bgprouter-peer/api.sock
ip route 10.8.0.1 255.255.255.255 192.0.2.1
interface Tunnel1
 tunnel source 192.0.2.2
 tunnel destination 10.8.0.1
 ip address 10.0.0.2/30
router bgp 65000
 neighbor 10.8.0.1 remote-as 65000
EOC
cat >/tmp/lo.conf <<'EOC'
router-id 192.0.2.1
vrf definition red
interface Loopback0
 vrf forwarding red
 ip address 10.9.0.1 255.255.255.255
 ipv6 address 2001:db8:9::1/128
interface Loopback1
 ip address 10.8.0.1 255.255.255.255
interface Loopback2
interface lan
 ip address 10.7.0.1 255.255.255.0
interface Tunnel1
 tunnel source Loopback1
 tunnel destination 192.0.2.2
 ip address 10.0.0.1/30
router bgp 65000
 neighbor 192.0.2.2 remote-as 65000
 neighbor 192.0.2.2 update-source Loopback1
EOC
ip netns exec peer bgprouter -config /tmp/peer.conf >/tmp/peer.log 2>&1 &
peer=$!
bgprouter -config /tmp/lo.conf &
pid=$!
sleep 15
cli() { bgprouter cli -c "$1"; }
fail() { echo "FAIL: $1"; kill "$pid"; exit 1; }
ip -d link show Loopback0 | grep -q dummy || fail "Loopback0 is not a dummy device"
ip link show Loopback0 | grep -q 'master red' || fail "Loopback0 is not in vrf red"
ip link show Loopback2 >/dev/null || fail "an empty block made no device"
ping -c1 -W2 -I red 10.9.0.1 >/dev/null || fail "no ping in vrf red"
ping -c1 -W2 10.8.0.1 >/dev/null || fail "no ping to the global loopback"
brief=$(cli "show ip interface brief")
echo "$brief"
echo "$brief" | grep -q Loopback0 || fail "Loopback0 not listed"
if echo "$brief" | grep -qw red; then fail "the vrf device is listed"; fi
vrf=$(cli "show ip route vrf red")
echo "$vrf"
echo "$vrf" | grep -q 10.9.0.1/32 || fail "loopback route missing from vrf red"
if cli "show ip route" | grep -q 10.9.0.1; then fail "vrf loopback leaked into the global table"; fi
cli "show ip route" | grep -q 10.8.0.1/32 || fail "global loopback route missing"
cli "show vrf"
# the peer only accepts 10.8.0.1, so an established session proves the source
bgp=$(cli "show ip bgp neighbors")
echo "$bgp" | grep -q Established || { echo "$bgp"; fail "no BGP session from Loopback1"; }
ping -c2 -W2 10.0.0.2 >/dev/null || fail "no traffic through the tunnel sourced from Loopback1"
kill -TERM "$peer"

# as on IOS, moving an interface into a VRF removes its addresses, from the kernel too
ip addr show lan | grep -q 10.7.0.1/24 || fail "lan has no address"
moved=$(printf '%s\n' "configure terminal" "interface lan" "vrf forwarding red" "end" | bgprouter cli)
echo "$moved"
echo "$moved" | grep -q "removed due to enabling VRF red" || fail "no message about the removed address"
sleep 8
ip link show lan | grep -q 'master red' || fail "lan is not in vrf red"
if ip addr show lan | grep -q 10.7.0.1; then fail "the old address is still on lan"; fi
kill -TERM "$pid"
wait "$pid"
if ip link show Loopback0 2>/dev/null || ip link show red 2>/dev/null; then fail "devices left behind"; fi
echo 'loopback and vrf checks passed'
