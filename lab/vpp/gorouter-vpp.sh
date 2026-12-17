#!/bin/sh
# Entry point of go-router on the VPP dataplane (lab/vpp/parity.sh). Docker gives
# the container ethN with addresses; each becomes "port ethN af-packet xethN":
# the device is renamed, its addresses move into the configuration, and the
# linux-cp mirror that VPP creates takes the name ethN. Then the usual start.
set -e
[ -e /dev/vhost-net ] || mknod /dev/vhost-net c 10 238
ports='[]' ifaces='[]'
for dev in $(ls /sys/class/net | grep '^eth'); do
  addrs=$(ip -j addr show dev "$dev" | jq -c '[.[0].addr_info[] | select(.scope == "global") | "\(.local)/\(.prefixlen)"]')
  ip link set "$dev" down
  ip addr flush dev "$dev"
  ip link set "$dev" name "x$dev"
  # AF_PACKET hands VPP frames whose checksum the veth would have filled in
  ethtool -K "x$dev" tx off >/dev/null 2>&1 || true
  ip link set "x$dev" up
  ports=$(echo "$ports" | jq -c --arg n "$dev" '. + [{name: $n, af_packet: ("x" + $n)}]')
  ifaces=$(echo "$ifaces" | jq -c --arg n "$dev" --argjson a "$addrs" '. + [{name: $n, addresses: $a}]')
done
jq --argjson p "$ports" --argjson i "$ifaces" '.vpp = {ports: $p} | .interfaces = ((.interfaces // []) + $i)' \
  /etc/bgprouter/config.json >/tmp/config-vpp.json
sed 's|/etc/bgprouter/config.json|/tmp/config-vpp.json|' /usr/local/bin/gorouter-start >/tmp/gorouter-start
exec sh /tmp/gorouter-start "$@"
