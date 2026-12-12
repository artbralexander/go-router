#!/usr/bin/env bash
# Build the router image first with docker build -t pppoe-codex-lab .
set -eu
export MSYS_NO_PATHCONV=1
docker run --rm -i --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --sysctl net.ipv6.conf.all.forwarding=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  --entrypoint sh "${IMAGE:-pppoe-codex-lab}" -eu <<'LAB'
ip netns add host
ip link add lan0 type veth peer name eth0 netns host
ip link set lan0 up
ip netns exec host ip link set lo up
ip netns exec host ip link set eth0 up
ip -6 addr add 2001:db8:1::1/64 dev lan0 nodad
ip link add link lan0 name guest0 type vlan id 20
ip link set guest0 up
ip -6 addr add 2001:db8:2::1/64 dev guest0 nodad
ip netns exec host ip link add link eth0 name eth0.20 type vlan id 20
ip netns exec host ip link set eth0.20 up
for i in 1 2 3 4 5; do
  ip -6 addr show dev lan0 scope link | grep -v tentative | grep -q inet6 &&
    ip -6 addr show dev guest0 scope link | grep -v tentative | grep -q inet6 && break
  sleep 1
done
cat >/tmp/router.conf <<'CFG'
router-id 192.0.2.1
ipv6 dhcp database /tmp/leases.json
ipv6 dhcp pool lan0
 address range 2001:db8:1::100 2001:db8:1::1ff
 dns-server 2001:db8:1::53
 domain-name lab.example
 lease 600
!
ipv6 dhcp pool guest0
 address range 2001:db8:2::100 2001:db8:2::1ff
!
interface guest0
 ipv6 nd ra
!
interface lan0
 ipv6 nd ra
 ipv6 nd ra interval 5
CFG
cat >/tmp/client <<'HOOK'
#!/bin/sh
if [ "$1" = bound ] || [ "$1" = renew ]; then
  echo "address=$ipv6 dns=$dns"
  ip -6 addr replace "$ipv6/64" dev "$interface" nodad
fi
HOOK
chmod +x /tmp/client
bgprouter -config /tmp/router.conf &
pid=$!
sleep 1
ip netns exec host udhcpc6 -i eth0 -f -n -q -t 4 -T 2 -s /tmp/client
bgprouter cli -c 'show ipv6 dhcp binding' | grep '2001:db8:1::100'
ip netns exec host ping -6 -I 2001:db8:1::100 -c1 -W2 2001:db8:1::1
ip netns exec host udhcpc6 -i eth0.20 -f -n -q -t 4 -T 2 -s /tmp/client
bgprouter cli -c 'show ipv6 dhcp binding' | grep '2001:db8:2::100.*guest0'
ip netns exec host ping -6 -I 2001:db8:2::100 -c1 -W2 2001:db8:2::1
kill -HUP "$pid"
sleep 2
bgprouter cli -c 'show ipv6 dhcp binding' | grep '2001:db8:1::100'
bgprouter cli -c 'show ipv6 dhcp binding' | grep '2001:db8:2::100.*guest0'
kill "$pid"
wait "$pid"
LAB
