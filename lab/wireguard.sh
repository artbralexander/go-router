#!/bin/sh
# Two routers joined by a WireGuard tunnel, configured through the CLI, with real kernel
# WireGuard. Run in an isolated container with NET_ADMIN and SYS_ADMIN:
#   docker compose build gorouter
#   docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
#     --sysctl net.ipv6.conf.all.disable_ipv6=0 --entrypoint sh \
#     -v "$PWD/lab/wireguard.sh:/wireguard.sh" bgplab-gorouter /wireguard.sh
set -eu
ip netns add peer
ip link add wan type veth peer name underlay netns peer
ip addr add 192.0.2.1/30 dev wan
ip link set wan up
ip -n peer link set lo up
ip -n peer addr add 192.0.2.2/30 dev underlay
ip -n peer link set underlay up
ip -n peer link add lan type dummy
ip -n peer link set lan up
ip -n peer addr add 198.51.100.1/24 dev lan

mkdir /tmp/a /tmp/b
echo 'router-id 192.0.2.1' >/tmp/a/router.conf
# two daemons on one filesystem: the second has its own API socket
printf 'router-id 192.0.2.2\napi socket /run/bgprouter-b/api.sock\n' >/tmp/b/router.conf

a() { bgprouter cli "$@"; }
b() { ip netns exec peer bgprouter cli -a /run/bgprouter-b/api.sock "$@"; }
start_a() { bgprouter -config /tmp/a/router.conf >/tmp/a/log 2>&1 & pid_a=$!; }
start_b() { ip netns exec peer bgprouter -config /tmp/b/router.conf >/tmp/b/log 2>&1 & pid_b=$!; }
fail() {
	echo "FAIL: $1"
	cat /tmp/a/log /tmp/b/log
	exit 1
}
start_a
start_b
sleep 3

pub_a=$(a -c "crypto key generate wireguard HOME" | sed -n 's/.*Public key: //p')
pub_b=$(b -c "crypto key generate wireguard HOME" | sed -n 's/.*Public key: //p')
[ -n "$pub_a" ] && [ -n "$pub_b" ] || fail "key generation"
psk=$(head -c 32 /dev/urandom | base64)
a -c "crypto key import wireguard-preshared LINK $psk"
b -c "crypto key import wireguard-preshared LINK $psk"

# Router A listens; B dials it and keeps the path open. A learns B's address.
a <<EOF
configure terminal
interface wg0
ip address 10.9.0.1 255.255.255.0
ipv6 address 2001:db8:9::1/64
wireguard private-key HOME
wireguard listen-port 51820
wireguard peer branch
public-key $pub_b
preshared-key LINK
allowed-ips 10.9.0.2/32
allowed-ips 2001:db8:9::2/128
allowed-ips 198.51.100.0/24
exit
exit
ip route 198.51.100.0 255.255.255.0 10.9.0.2
end
write memory
EOF
b <<EOF
configure terminal
interface wg0
ip address 10.9.0.2 255.255.255.0
ipv6 address 2001:db8:9::2/64
wireguard private-key HOME
wireguard peer home
public-key $pub_a
preshared-key LINK
allowed-ips 10.9.0.1/32
allowed-ips 2001:db8:9::1/128
endpoint 192.0.2.1 port 51820
persistent-keepalive 5
end
write memory
EOF
sleep 6

ping -c 2 -W 2 10.9.0.2 || fail "IPv4 over the tunnel"
ping -6 -c 2 -W 2 2001:db8:9::2 || fail "IPv6 over the tunnel"
ping -c 2 -W 2 198.51.100.1 || fail "static route behind the peer"
a -c "show wireguard" | tee /tmp/a/show
grep -q 'peer: branch' /tmp/a/show && grep -q 'endpoint: 192.0.2.2:' /tmp/a/show &&
	grep -q 'latest handshake: [0-9]' /tmp/a/show || fail "show wireguard"
a -c "show crypto key wireguard"
grep -q "$psk" /tmp/a/router.conf && fail "the preshared key is in the configuration"

# A restart rebuilds the interface from the saved configuration.
kill -TERM "$pid_a"
wait "$pid_a" || true
ip link show wg0 >/dev/null 2>&1 && fail "wg0 left behind after shutdown"
start_a
sleep 3
# A has to hear from B again. B starts a new handshake once its data goes unanswered.
up=
for i in $(seq 40); do
	ip netns exec peer ping -c 1 -W 1 10.9.0.1 >/dev/null 2>&1 && { up=1; break; }
	sleep 1
done
[ -n "$up" ] || fail "tunnel after restart"

# A reload keeps the device, so the session survives: A can still reach B at once, with
# B silent apart from a keepalive every 120 s.
b -c "configure terminal" -c "interface wg0" -c "wireguard peer home" -c "persistent-keepalive 120" -c end
sleep 2
index=$(cat /sys/class/net/wg0/ifindex)
a -c "configure terminal" -c "hostname reloaded" -c "interface wg0" -c "ip address 10.9.0.1 255.255.255.0" -c end
sleep 3
[ "$(cat /sys/class/net/wg0/ifindex)" = "$index" ] || fail "a reload recreated wg0"
ping -c 2 -W 2 10.9.0.2 || fail "session lost by a reload"
# Removing a peer and a preshared key takes effect on the kept device.
a -c "configure terminal" -c "interface wg0" -c "wireguard peer spare" -c "public-key CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=" -c end
sleep 3
a -c "show wireguard" | grep -q 'peer: spare' || fail "added peer"
a -c "configure terminal" -c "interface wg0" -c "no wireguard peer spare" -c end
sleep 3
a -c "show wireguard" | grep -q 'CCCCCCCC' && fail "removed peer is still on the device"

a -c "configure terminal" -c "no ip route 198.51.100.0 255.255.255.0 10.9.0.2" -c "no interface wg0" -c end
sleep 3
ip link show wg0 >/dev/null 2>&1 && fail "wg0 left behind after no interface"
kill -TERM "$pid_a" "$pid_b"
wait "$pid_a" "$pid_b" || true
echo 'WireGuard CLI, traffic and cleanup passed'
