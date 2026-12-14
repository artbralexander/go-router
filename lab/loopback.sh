#!/bin/sh
# Loopback interfaces and VRFs on a real kernel. Run in an isolated router container:
#   docker run --rm --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/loopback.sh
set -eu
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
EOC
bgprouter -config /tmp/lo.conf &
pid=$!
sleep 7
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
kill -TERM "$pid"
wait "$pid"
if ip link show Loopback0 2>/dev/null || ip link show red 2>/dev/null; then fail "devices left behind"; fi
echo 'loopback and vrf checks passed'
