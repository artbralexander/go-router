#!/bin/sh
# DHCPv4 server and DNS forwarder against real clients (busybox udhcpc and nslookup).
# Run inside a disposable privileged router container with --network none:
#   docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/dhcp-dns.sh
set -eu
fail() { echo "FAIL: $1"; cat /tmp/router.log; exit 1; }
ip netns add host
ip link add lan type veth peer name eth0 netns host
ip link set lan up
ip netns exec host ip link set lo up
ip netns exec host ip link set eth0 up
cat >/tmp/r.conf <<'EOC'
router-id 192.0.2.1
interface lan
 ip address 192.168.7.1 255.255.255.0
!
ip dns server
ip domain name home
ip name-server 192.0.2.53
ip host nas 192.168.7.5
!
ip dhcp pool lan
 address range 192.168.7.100 192.168.7.101
 default-router 192.168.7.1
 dns-server 192.168.7.1
 domain-name home
EOC
bgprouter -config /tmp/r.conf >/tmp/router.log 2>&1 &
pid=$!
for i in $(seq 1 30); do bgprouter cli -c "show dns" >/dev/null 2>&1 && break; sleep 0.5; done

# a lease, and the router remembers it
ip netns exec host udhcpc -i eth0 -n -q -t 5 -T 1 -s /bin/true -x hostname:laptop >/tmp/udhcpc.log 2>&1 || fail "no lease"
grep -q "192.168.7.100" /tmp/udhcpc.log || fail "lease from the range: $(cat /tmp/udhcpc.log)"
bgprouter cli -c "show ip dhcp binding" | grep -q "192.168.7.100" || fail "binding not shown"
ip netns exec host ip addr add 192.168.7.100/24 dev eth0

# local names, the DHCP client's name, and an upstream that does not answer
q() { ip netns exec host nslookup "$1" 192.168.7.1 2>&1; }
q nas.home | grep -q "192.168.7.5" || fail "ip host name: $(q nas.home)"
q laptop.home | grep -q "192.168.7.100" || fail "DHCP client name: $(q laptop.home)"
start=$(date +%s)
q www.example.com | grep -qiE "SERVFAIL|server failure|can't find" || fail "unreachable upstream did not give SERVFAIL"
[ $(( $(date +%s) - start )) -le 8 ] || fail "SERVFAIL took too long"

bgprouter cli -c "show ip dhcp binding" | grep -c "192.168.7.10" | grep -qx 1 || fail "unexpected bindings"

kill -TERM $pid
wait $pid || true
echo "DHCP and DNS checks passed"
