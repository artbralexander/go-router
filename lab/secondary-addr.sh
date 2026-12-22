#!/bin/sh
# Changing the primary IPv4 address of an interface on a real kernel: the secondaries
# stay, and the kernel ends up with the addresses and the order a fresh boot gives, with
# and without promote_secondaries. Run in an isolated router container:
#   docker run --rm --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/secondary-addr.sh
set -u
pass=0
failed=0
ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }
conf() {
  for l in "$@"; do set -- "$@" -c "$l"; shift; done
  bgprouter cli -c "configure terminal" "$@" -c end
}
kernel() { ip -4 -o addr show dev "$1" | awk '{print $4}' | tr '\n' ' ' | sed 's/ $//'; }
# expect NAME DEVICE ADDRESSES: the kernel's IPv4 addresses, in order, within 5 seconds
expect() {
  for i in 1 2 3 4 5; do
    [ "$(kernel "$2")" = "$3" ] && { ok "$1"; return; }
    sleep 1
  done
  bad "$1: $2 has $(kernel "$2"), want $3"
}
source_of() { ip -4 route get "$1" | sed -n 's/.* src \([0-9.]*\).*/\1/p'; }

ip link add lan type dummy
ip link set lan up
for promote in 0 1; do
  echo "== promote_secondaries $promote"
  echo "$promote" >/proc/sys/net/ipv4/conf/all/promote_secondaries
  echo "$promote" >/proc/sys/net/ipv4/conf/default/promote_secondaries
  echo "$promote" >/proc/sys/net/ipv4/conf/lan/promote_secondaries
  ip addr flush dev lan
  cat >/tmp/r.conf <<'CONF'
router-id 192.0.2.1
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip address 198.51.100.1 255.255.255.255 secondary
 ipv6 address 2001:db8::1/128
!
interface lan
 ip address 203.0.113.1 255.255.255.0
 ip address 203.0.113.2 255.255.255.0 secondary
 ip address 198.51.100.129 255.255.255.128 secondary
CONF
  bgprouter -config /tmp/r.conf >/tmp/r.log 2>&1 &
  pid=$!
  for i in 1 2 3 4 5 6 7 8 9 10; do [ -n "$(kernel Loopback0)" ] && break; sleep 1; done
  expect "Loopback0 at boot" Loopback0 "192.0.2.1/32 198.51.100.1/32"
  expect "lan at boot" lan "203.0.113.1/24 198.51.100.129/25 203.0.113.2/24"
  conf "interface Loopback0" "ip address 192.0.2.9 255.255.255.255" >/dev/null
  expect "a new loopback primary keeps the secondary" Loopback0 "192.0.2.9/32 198.51.100.1/32"
  if ip -6 addr show dev Loopback0 | grep -q 2001:db8::1/128; then ok "IPv6 untouched"; else bad "IPv6 untouched"; fi
  conf "interface lan" "ip address 203.0.113.9 255.255.255.0" >/dev/null
  expect "a new primary in the secondary's subnet" lan "203.0.113.9/24 198.51.100.129/25 203.0.113.2/24"
  if [ "$(source_of 203.0.113.200)" = 203.0.113.9 ]; then ok "it is the source address"; else bad "source is $(source_of 203.0.113.200)"; fi
  conf "interface lan" "ip address 203.0.113.2 255.255.255.0" >/dev/null
  expect "a secondary promoted to primary" lan "203.0.113.2/24 198.51.100.129/25"
  conf "interface lan" "ip address 203.0.113.3 255.255.255.0 secondary" >/dev/null
  expect "a secondary added" lan "203.0.113.2/24 198.51.100.129/25 203.0.113.3/24"
  conf "interface lan" "no ip address 198.51.100.129 255.255.255.128 secondary" >/dev/null
  expect "a secondary removed" lan "203.0.113.2/24 203.0.113.3/24"
  if bgprouter cli -c "show running-config" | grep -q "^ ip address 203.0.113.3 255.255.255.0 secondary"; then ok "running configuration"; else bad "running configuration"; fi
  conf "interface lan" "no ip address" >/dev/null
  expect "no ip address removes them all" lan ""
  kill -TERM "$pid"
  wait "$pid"
done
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]
