#!/bin/sh
# WireGuard over an underlay in a VRF ("wireguard vrf NAME"): router A's only way to the
# peer is an interface in VRF "internet", as with a PPPoE uplink in a VRF. The inside of
# the tunnel stays in the global table. Real kernel WireGuard, VRF and ip rules. Run in an
# isolated container with NET_ADMIN and SYS_ADMIN (its /proc/sys is read-only, so the
# sysctl the router would set is given to docker):
#   docker compose build gorouter
#   docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
#     --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv4.udp_l3mdev_accept=1 --entrypoint sh \
#     -v "$PWD/lab/wg-vrf.sh:/wg-vrf.sh" bgplab-gorouter /wg-vrf.sh
set -eu
ip netns add peer
ip link add wan type veth peer name underlay netns peer
ip link set wan up
ip -n peer link set lo up
ip -n peer addr add 192.0.2.2/30 dev underlay
ip -n peer addr add 2001:db8:2::2/64 dev underlay nodad
ip -n peer link set underlay up

mkdir /tmp/a /tmp/b
echo 'router-id 192.0.2.1' >/tmp/a/router.conf
printf 'router-id 192.0.2.2\napi socket /run/bgprouter-b/api.sock\n' >/tmp/b/router.conf

a() { bgprouter cli "$@"; }
b() { ip netns exec peer bgprouter cli -a /run/bgprouter-b/api.sock "$@"; }
fail() {
	echo "FAIL: $1"
	ip rule; ip -6 rule; ip route show vrf internet || true
	cat /tmp/a/log /tmp/b/log
	exit 1
}
pings() { # pings ADDRESS: true when the address answers within 20 s
	for _ in $(seq 20); do
		ping -c 1 -W 1 "$1" >/dev/null 2>&1 && return 0
		sleep 1
	done
	return 1
}
bgprouter -config /tmp/a/router.conf >/tmp/a/log 2>&1 &
pid_a=$!
ip netns exec peer bgprouter -config /tmp/b/router.conf >/tmp/b/log 2>&1 &
pid_b=$!
sleep 3

pub_a=$(a -c "crypto key generate wireguard HOME" | sed -n 's/.*Public key: //p')
pub_b=$(b -c "crypto key generate wireguard HOME" | sed -n 's/.*Public key: //p')
[ -n "$pub_a" ] && [ -n "$pub_b" ] || fail "key generation"

# A: the uplink is in VRF internet, which has the only route to the peer. A dials B, so
# A's packets must leave through the VRF (the mark and the ip rule) and B's answers must
# reach A's unbound socket from the VRF (udp_l3mdev_accept).
a <<EOF
configure terminal
vrf definition internet
exit
interface wan
vrf forwarding internet
ip address 192.0.2.1 255.255.255.252
ipv6 address 2001:db8:2::1/64
exit
interface wg0
ip address 10.9.0.1 255.255.255.0
wireguard private-key HOME
wireguard vrf internet
wireguard peer branch
public-key $pub_b
allowed-ips 10.9.0.2/32
endpoint 192.0.2.2 port 51820
persistent-keepalive 5
end
EOF
b <<EOF
configure terminal
interface wg0
ip address 10.9.0.2 255.255.255.0
wireguard private-key HOME
wireguard listen-port 51820
wireguard peer home
public-key $pub_a
allowed-ips 10.9.0.1/32
end
EOF
sleep 3
ip route show table main | grep -q 192.0.2 && fail "the underlay subnet leaked into the global table"
ip rule show pref 970 | grep -q 'lookup' || fail "no IPv4 underlay rule"
ip -6 rule show pref 970 | grep -q 'lookup' || fail "no IPv6 underlay rule"
[ "$(cat /proc/sys/net/ipv4/udp_l3mdev_accept)" = 1 ] || fail "udp_l3mdev_accept"
pings 10.9.0.2 || fail "IPv4 through a tunnel over the VRF"
a -c "show wireguard" | tee /tmp/a/show
grep -q 'underlay: vrf internet (fwmark 0x1000' /tmp/a/show || fail "show wireguard underlay"
grep -q 'latest handshake: [0-9]' /tmp/a/show || fail "no handshake"

# B dials A over IPv6, into the VRF: the answer path alone
b -c "configure terminal" -c "interface wg0" -c "wireguard peer home" -c "endpoint 2001:db8:2::1 port 51821" -c "persistent-keepalive 5" -c end
a -c "configure terminal" -c "interface wg0" -c "wireguard listen-port 51821" -c "wireguard peer branch" -c "no endpoint 192.0.2.2 port 51820" -c "no persistent-keepalive 5" -c end
sleep 3
ip netns exec peer ping -c 1 -W 2 10.9.0.1 >/dev/null 2>&1 || sleep 6
ip netns exec peer ping -c 2 -W 2 10.9.0.1 || fail "IPv6 underlay, B dials A"

# without "wireguard vrf" the packets go to the global table, which has no route
a -c "configure terminal" -c "interface wg0" -c "no wireguard vrf internet" -c "wireguard peer branch" -c "endpoint 192.0.2.2 port 51820" -c end
sleep 3
ip rule show pref 970 | grep -q lookup && fail "the rule outlived the last underlay"
a -c "show wireguard" | grep -q underlay && fail "underlay still shown"
ip link set wg0 down; ip link set wg0 up # drop the learned path
b -c "configure terminal" -c "interface wg0" -c "wireguard peer home" -c "no endpoint 2001:db8:2::1 port 51821" -c "no persistent-keepalive 5" -c end
sleep 2
ping -c 2 -W 1 10.9.0.2 >/dev/null 2>&1 && echo "note: reached without the VRF (cached session)" || echo "as expected: no path without the underlay VRF"

# and back: the same device takes the mark again, without being recreated
index=$(cat /sys/class/net/wg0/ifindex)
a -c "configure terminal" -c "interface wg0" -c "wireguard vrf internet" -c end
sleep 3
[ "$(cat /sys/class/net/wg0/ifindex)" = "$index" ] || fail "wg0 recreated"
pings 10.9.0.2 || fail "tunnel after the underlay came back"

a -c "configure terminal" -c "no interface wg0" -c end
sleep 3
ip rule show pref 970 | grep -q lookup && fail "rule left after the tunnel went"
kill -TERM "$pid_a" "$pid_b"
wait "$pid_a" "$pid_b" || true
echo 'WireGuard over an underlay VRF passed'
