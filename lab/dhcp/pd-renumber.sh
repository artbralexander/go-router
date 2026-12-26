#!/bin/bash
# DHCPv6-PD renumbering against a real ISP server (Kea). Runs in one privileged
# container of the QA image (lab/scenarios: kea-dhcp6, rdisc6), without networking:
#   docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" bgplab-qa bash /lab/dhcp/pd-renumber.sh
# The ISP delegates a /56 from one pool, then restarts with another pool and no memory
# of the first delegation, as an ISP renumbering a customer does. The router must move
# its LAN to the new prefix, advertise the old one deprecated, and serve DHCPv6 and the
# RA's DNS address from the new one.
cd /lab/scenarios 2>/dev/null || cd "$(dirname "$0")/../scenarios" || exit 1
. ./lib.sh
ip link set lo up
veth wan0 isp
veth lan1 lan1
nsx isp ip link set eth0 name isp0
nsx isp ip -6 addr add 2001:db8:f::1/64 dev isp0 nodad
nsx lan1 sysctl -qw net.ipv6.conf.eth0.accept_ra=2 net.ipv6.conf.eth0.accept_ra_rt_info_max_plen=64
for i in $(seq 1 30); do
  nsx isp ip -6 addr show dev isp0 scope link | grep -v tentative | grep -q fe80 &&
    ip -6 addr show dev wan0 scope link | grep -v tentative | grep -q fe80 && break
  sleep 0.5
done
kea() { # kea POOL: (re)start the ISP's DHCPv6 server delegating from POOL::/48
  if [ -f /tmp/kea6.kea-dhcp6.pid ]; then
    kill "$(cat /tmp/kea6.kea-dhcp6.pid)"
    for _ in $(seq 1 20); do [ -f /tmp/kea6.kea-dhcp6.pid ] || break; sleep 0.2; done
    rm -f /tmp/kea6.kea-dhcp6.pid
  fi
  cat >/tmp/kea6.json <<EOC
{"Dhcp6": {
  "interfaces-config": {"interfaces": ["isp0"]},
  "lease-database": {"type": "memfile", "persist": false},
  "renew-timer": 6, "rebind-timer": 10, "preferred-lifetime": 40, "valid-lifetime": 60,
  "subnet6": [{"id": 1, "subnet": "2001:db8:f::/64", "interface": "isp0",
    "pd-pools": [{"prefix": "$1::", "prefix-len": 48, "delegated-len": 56}]}],
  "loggers": [{"name": "kea-dhcp6", "output_options": [{"output": "/tmp/kea6.log"}], "severity": "INFO"}]
}}
EOC
  mkdir -p /run/kea /var/lib/kea /var/run/kea
  KEA_PIDFILE_DIR=/tmp KEA_LOCKFILE_DIR=none KEA_LOG_FILE_DIR=/tmp ip netns exec isp kea-dhcp6 -c /tmp/kea6.json >>/tmp/kea6.out 2>&1 &
}
kea 2001:db8:a00
cat >/tmp/router.conf <<'EOC'
hostname cpe
router-id 192.0.2.1
ip dns server
interface wan0
 ipv6 dhcp client pd hint ::/56
!
interface lan1
 ipv6 address dhcp-pd subnet-id 1
 ipv6 nd ra
 ipv6 nd ra interval 4
 ipv6 nd ra lifetime 30
!
ipv6 dhcp pool lan1
 address delegated ::100 ::1ff
EOC
bgprouter -config /tmp/router.conf >/tmp/router.log 2>&1 &
wait_router || { echo "router did not start"; cat /tmp/router.log; exit 1; }
trap '[ "$fail" = 0 ] || { tail -30 /tmp/router.log; tail -15 /tmp/kea6.log; cli -c "show wan" -c "show ipv6 ra"; nsx lan1 ip -6 addr; }' EXIT

host_addr() { nsx lan1 ip -6 -o addr show dev eth0 scope global | grep "$1" | grep -qv "$2"; }
section "first delegation"
wait_for 30 "LAN numbered from the first prefix" sh -c 'ip -6 addr show dev lan1 | grep -q "2001:db8:a00:1::1/64"'
wait_for 30 "host forms a SLAAC address in it" host_addr "2001:db8:a00:1:" deprecated
check "RA names the router's address as DNS server" sh -c 'nsx() { ip netns exec "$@"; }; nsx lan1 rdisc6 -1 eth0 | grep -i "Recursive DNS server" -A0 | grep -q "2001:db8:a00:1::1"'

section "the ISP renumbers"
kea 2001:db8:b00
wait_for 60 "LAN moves to the new prefix" sh -c 'ip -6 addr show dev lan1 | grep -q "2001:db8:b00:1::1/64"'
check "old LAN address removed" sh -c '! ip -6 addr show dev lan1 | grep -q "2001:db8:a00:1::1"'
wait_for 30 "host forms an address in the new prefix" host_addr "2001:db8:b00:1:" deprecated
wait_for 30 "host deprecates its old address (preferred lifetime 0)" sh -c 'ip netns exec lan1 ip -6 -o addr show dev eth0 | grep "2001:db8:a00:1:" | grep -q deprecated'
check "RA advertises the new prefix and the new DNS address" sh -c 'ip netns exec lan1 rdisc6 -1 eth0 > /tmp/ra.txt; grep -q "2001:db8:b00:1::/64" /tmp/ra.txt && grep -A0 -i "Recursive DNS" /tmp/ra.txt | grep -q "2001:db8:b00:1::1"'
check "RA no longer names the old DNS address" sh -c '! grep -q "2001:db8:a00:1::1" /tmp/ra.txt'
check "show wan reports the new delegation" sh -c 'bgprouter cli -c "show wan" | grep -q "2001:db8:b00"'

section "RA options on the wire"
cfg "interface lan1" "ipv6 nd router-preference high" "ipv6 nd ra dns search-list home.example" \
  "ipv6 nd ra route 2001:db8:100::/48 preference low lifetime 900" "ipv6 nd prefix 2001:db8:c00::/64 600 300 off-link" >/dev/null
wait_for 20 "router preference, search list, route and prefix flags reach the host" sh -c 'ip netns exec lan1 rdisc6 -1 eth0 > /tmp/ra2.txt;
  grep -qi "preference *: *high" /tmp/ra2.txt && grep -qi "home.example" /tmp/ra2.txt && grep -qi "Route *: *2001:db8:100::/48" /tmp/ra2.txt &&
  grep -A4 "2001:db8:c00::/64" /tmp/ra2.txt | grep -qi "On-link *: *No"'
check "the host installs the advertised route" sh -c 'ip netns exec lan1 ip -6 route show 2001:db8:100::/48 | grep -q via'
cfg "interface lan1" "ipv6 nd ra suppress all" >/dev/null
refuse "suppress all: no answer to a solicitation" sh -c 'ip netns exec lan1 rdisc6 -1 -w 1500 -r 2 eth0'
summary
