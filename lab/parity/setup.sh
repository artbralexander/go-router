#!/bin/sh
# What the operating system does before the routing daemon starts: WireGuard
# tunnels (as wg-quick would), a VRF, and the addresses of the test hosts.
set -e
node=$(hostname)

key() { printf 'parity-lab %s' "$1" | sha256sum | cut -c1-64 | sed 's/../\\x&/g' | { read -r e; printf "$e"; } | base64; }

# tunnel IFACE LINK SIDE PEERSIDE PORT PEERHOST LINKLOCAL
tunnel() {
  ip link add "$1" type wireguard
  key "$2 $3" >/tmp/$1.key
  wg set "$1" private-key /tmp/$1.key listen-port "$5" \
    peer "$(key "$2 $4" | wg pubkey)" allowed-ips 0.0.0.0/0,::/0 endpoint "$6:$5" persistent-keepalive 5
  ip -6 addr add "$7/64" dev "$1" nodad
  ip link set "$1" mtu 1420 up
}
addr() { dev=$1; shift; for a in "$@"; do ip addr add "$a" dev "$dev" nodad 2>/dev/null || ip addr add "$a" dev "$dev"; done; }
lan() { ip link add "$1" type dummy; ip link set "$1" up; addr "$@"; }

case $node in
hub)
  ip link add overlay type vrf table 100
  ip link set overlay up
  tunnel wg10 l10 a b 51810 10.200.0.3 fe80::1
  addr wg10 10.99.10.1/30
  tunnel wg11 l11 a b 51811 10.200.0.4 fe80::1
  addr wg11 10.99.11.1/30
  tunnel wg6 l6 a b 51806 10.200.0.4 fe80::1
  tunnel wg1 l1 a b 51801 10.200.0.5 fe80::1
  ip link set wg1 master overlay
  # wg1 lost its IPv6 addresses when it joined the VRF
  ip -6 addr replace fe80::1/64 dev wg1 nodad
  ip -6 addr replace 2001:db8:2::1/64 dev wg1 nodad
  # what the hosting provider's default route does on the real machine
  ip route add 192.0.2.254/32 via 10.200.0.6
  ip -6 route add 2001:db8:ffff::1/128 via fd00:200::6
  exec bgprouter -config /lab/hub.conf
  ;;
site1)
  tunnel wg10 l10 b a 51810 10.200.0.2 fe80::2
  addr wg10 10.99.10.2/30
  addr lo 192.0.2.100/32 2001:db8:f::100/128
  lan lan0 10.100.1.1/24 2001:db8:a100::1/64
  ;;
site2)
  tunnel wg11 l11 b a 51811 10.200.0.2 fe80::2
  addr wg11 10.99.11.2/30
  tunnel wg6 l6 b a 51806 10.200.0.2 fe80::2
  addr lo 192.0.2.12/32 2001:db8:f::12/128
  lan lan0 192.168.8.1/24
  ;;
down)
  tunnel wg1 l1 b a 51801 10.200.0.2 fe80::2
  addr wg1 2001:db8:2::2/64
  lan lan0 203.0.113.1/24 2001:db8:200::1/48
  ;;
upstream)
  addr lo 192.0.2.254/32 2001:db8:ffff::1/128
  ;;
esac
exec /sbin/tini -- /usr/lib/frr/docker-start
