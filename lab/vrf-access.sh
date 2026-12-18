#!/bin/sh
# Run inside a disposable privileged router container with --network none.
set -eu
ip netns add isp
isp() { ip netns exec isp "$@"; }
isp ip link set lo up
for dev in wan access; do
  ip link add "$dev" type veth peer name "$dev-peer"
  ip link set "$dev-peer" netns isp
  isp ip link set "$dev-peer" up
  ip link set "$dev" up
done
ip link add lan type dummy
ip link set lan up
syslogd -O /tmp/messages
umask 077
echo "subscriber bgprouter lab-only *" >/etc/ppp/chap-secrets
cat >/tmp/common <<'EOF'
vrf definition blue
 table 1001
!
vrf definition transit
 table 1002
!
EOF
cat >/tmp/server.conf <<'EOF'
router-id 192.0.2.1
api socket /run/bgprouter-isp/api.sock
EOF
cat /tmp/common >>/tmp/server.conf
cat >>/tmp/server.conf <<'EOF'
interface wan-peer
 vrf forwarding transit
 ip address 192.0.2.1/24
 ipv6 address 2001:db8:1::1/64
!
ip dhcp pool wan-peer
 address range 192.0.2.2 192.0.2.2
!
ipv6 dhcp pool wan-peer
 address range 2001:db8:1::100 2001:db8:1::101
!
interface access-peer
 vrf forwarding transit
!
pppoe server access-peer 10.1.0.1 10.1.0.2 1 ipv6 2001:db8:42::/64 pd 2001:db8:100::/56 56 vrf blue
!
interface Tunnel1
 vrf forwarding blue
 tunnel vrf transit
 tunnel source 192.0.2.1
 tunnel destination 192.0.2.2
 ip address 10.0.0.1/30
 ipv6 address 2001:db8::1/64
EOF
cat >/tmp/client.conf <<'EOF'
router-id 192.0.2.2
EOF
cat /tmp/common >>/tmp/client.conf
cat >>/tmp/client.conf <<'EOF'
interface wan
 vrf forwarding transit
 ip address dhcp
!
interface Tunnel1
 vrf forwarding blue
 tunnel vrf transit
 tunnel source 192.0.2.2
 tunnel destination 192.0.2.1
 ip address 10.0.0.2/30
 ipv6 address 2001:db8::2/64
EOF
# Separate WAN clients, one at a time.
isp bgprouter -config /tmp/server.conf &
sleep 3
bgprouter -config /tmp/client.conf &
pid=$!
sleep 6
ip route show vrf transit | grep 'default via 192.0.2.1'
test -z "$(ip route show default)"
udhcpc6 -i wan -f -n -q -t 4 -T 2 -s /bin/true
isp bgprouter cli -a /run/bgprouter-isp/api.sock -c 'show ipv6 dhcp binding' | grep '2001:db8:1::100'
ping -I blue -c2 -W2 10.0.0.1
ping -6 -I blue -c2 -W2 2001:db8::1
kill -TERM "$pid"
wait "$pid"
cat >/tmp/ppp.conf <<'EOF'
router-id 192.0.2.2
EOF
cat /tmp/common >>/tmp/ppp.conf
cat >>/tmp/ppp.conf <<'EOF'
interface access
 vrf forwarding transit
!
interface pppoe0
 source interface access
 ppp chap hostname subscriber
 ppp ipv6
 ppp default-route
 ppp reject-dns
 vrf forwarding blue
 ipv6 dhcp client pd hint ::/56
!
interface lan
 vrf forwarding blue
 ipv6 address dhcp-pd subnet-id 7
EOF
bgprouter -config /tmp/ppp.conf &
pid=$!
for i in $(seq 1 25); do
  ip -6 route show table 1001 | grep -q 'unreachable 2001:db8:100::/56' && break
  sleep 1
done
ip route show vrf blue | grep 'default dev pppoe0'
ip -6 route show vrf blue | grep 'default dev pppoe0'
ip -6 route show vrf blue | grep 'unreachable 2001:db8:100::/56'
isp ip -6 route show vrf blue | grep '2001:db8:100::/56 dev ppp'
test -z "$(ip route show default)"
test -z "$(ip -6 route show default)"
ping -I blue -c2 -W2 10.1.0.1
isp ping -6 -I blue -c2 -W2 2001:db8:100:7::1
kill -TERM "$pid"
wait "$pid"
