# The network of the IPv4 over IPv6 labs, sourced by the scripts next to it.
#
#  lan --lan0-- [router under test] --wan0 (IPv6 only)-- isp --+-- NAT64 of the isp's bgprouter --+
#                                                             +-- aftr (Linux ip6tnl, NAT44) ----+-- inet
#                                                             +-- tayga (NAT64, NAT44) ----------+   198.51.100.7
# isp also runs Kea (prefix delegation, DNS server, AFTR name) and dnsmasq (DNS).
cd /lab/scenarios || exit 1
. ./lib.sh
ISP() { BGPROUTER_API=/run/isp/api.sock bgprouter cli "$@"; }
ispcfg() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; ISP "${a[@]}" -c end; }
link() { # link A NSA B NSB: a veth pair; "" is this namespace
  ip link add "$1" type veth peer name "$3"
  [ -n "$2" ] && ip link set "$1" netns "$2"
  [ -n "$4" ] && ip link set "$3" netns "$4"
  ${2:+ip netns exec $2} ip link set "$1" up
  ${4:+ip netns exec $4} ip link set "$3" up
}
S=198.51.100.7
CPE6=2001:db8:7::ff:fe00:101 # what wan0 makes of its MAC address
: ${PD:=2001:db8:100::} # delegated to the router under test, a /56
ip link set lo up
for ns in lan isp aftr tayga inet; do ip netns add $ns; nsx $ns ip link set lo up; done
nsx isp sysctl -qw net.ipv6.conf.default.accept_dad=0 # Kea does not wait for it
link lan0 "" eth0 lan
link wan0 "" acc isp
link ta isp eth0 aftr
link tt isp eth0 tayga
link v4 isp isp0 inet
link nat0 aftr aftr0 inet
link nat0 tayga tayga0 inet
ip link set wan0 down; ip link set wan0 address 02:00:00:00:01:01; ip link set wan0 up
nsx lan ip addr add 192.168.1.10/24 dev eth0
nsx lan ip route add default via 192.168.1.1
nsx inet ip addr add $S/32 dev lo
nsx inet ip addr add 203.0.113.1/28 dev isp0
nsx inet ip addr add 203.0.113.17/28 dev aftr0
nsx inet ip addr add 203.0.113.33/28 dev tayga0
nsx isp sysctl -qw net.ipv6.conf.all.forwarding=1
nsx isp ip -6 addr add 2001:db8:53::53/128 dev lo

# the AFTR: Linux's own device, and NAT for the customers' private addresses
nsx aftr sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
nsx aftr ip -6 addr add 2001:db8:a::2/64 dev eth0 nodad
nsx aftr ip -6 route add default via 2001:db8:a::1
nsx aftr ip addr add 203.0.113.18/28 dev nat0
nsx aftr ip route add default via 203.0.113.17
nsx aftr ip link add b4 type ip6tnl mode ipip6 local 2001:db8:a::2 remote $CPE6 encaplimit none
nsx aftr ip link set b4 up mtu 1460
nsx aftr ip route add 192.168.0.0/16 dev b4
nsx aftr ip route add 192.0.0.0/29 dev b4
nsx aftr nft -f - <<'N'
table ip t { chain p { type nat hook postrouting priority srcnat; oifname "nat0" masquerade; }
  chain f { type filter hook forward priority 0; iifname "b4" ip saddr 192.168.1.10 counter comment "lan address"; }
}
N

# TAYGA: stateless to 10.64/16, then NAT44
nsx tayga sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
nsx tayga ip -6 addr add 2001:db8:b::2/64 dev eth0 nodad
nsx tayga ip -6 route add default via 2001:db8:b::1
nsx tayga ip addr add 203.0.113.34/28 dev nat0
nsx tayga ip route add default via 203.0.113.33
nsx tayga nft -f - <<'N'
table ip t { chain p { type nat hook postrouting priority srcnat; oifname "nat0" masquerade; }
}
N
mkdir -p /tayga/dev/net /tayga/tmp /dev/net
[ -e /dev/net/tun ] || mknod /dev/net/tun c 10 200
mknod /tayga/dev/net/tun c 10 200; mknod /tayga/dev/urandom c 1 9; mknod -m 666 /tayga/dev/null c 1 3
cat >/tayga/tmp/tayga.conf <<'N'
tun-device nat64
ipv4-addr 10.64.0.1
prefix 2001:db8:64:1::/96
dynamic-pool 10.64.0.0/16
data-dir /tmp
N
nsx tayga chroot /tayga /usr/sbin/tayga -c /tmp/tayga.conf --mktun >/tmp/tayga.log 2>&1
nsx tayga ip link set nat64 up
nsx tayga ip route add 10.64.0.0/16 dev nat64
nsx tayga ip -6 route add 2001:db8:64:1::/96 dev nat64
nsx tayga chroot /tayga /usr/sbin/tayga -c /tmp/tayga.conf -d >>/tmp/tayga.log 2>&1 &

# the provider's router: RA, stateful NAT64 (bgprouter), routes
cat >/tmp/isp.conf <<'EOC'
hostname isp
router-id 192.0.2.9
api socket /run/isp/api.sock
ip routing
ipv6 unicast-routing
interface acc
 ipv6 address 2001:db8:7::1/64
 ipv6 nd ra
 ipv6 nd ra interval 4
 nat64 enable
!
interface ta
 ipv6 address 2001:db8:a::1/64
!
interface tt
 ipv6 address 2001:db8:b::1/64
!
interface v4
 ip address 203.0.113.2/28
 nat64 enable
!
ip route 0.0.0.0 0.0.0.0 203.0.113.1
ipv6 route 2001:db8:64:1::/96 2001:db8:b::2
ipv6 access-list CUST
 permit ipv6 2001:db8::/32 any
!
nat64 prefix stateful 2001:db8:64::/96
nat64 v6v4 list CUST interface v4 overload
end
EOC
mkdir -p /run/isp /run/kea /var/lib/kea /var/run/kea
nsx isp bgprouter -config /tmp/isp.conf >/tmp/isp.log 2>&1 &
nsx isp ip -6 route add $PD/56 via fe80::ff:fe00:101 dev acc
dns() { # dns ENTRY...: (re)start the provider's DNS with these records
  [ -n "$dnspid" ] && kill "$dnspid" && wait "$dnspid" 2>/dev/null
  local a=() r; for r in "$@"; do a+=("--host-record=$r"); done
  ip netns exec isp dnsmasq --keep-in-foreground --conf-file=/dev/null --no-resolv --no-hosts --bind-interfaces --listen-address=2001:db8:53::53 --log-queries --log-facility=/tmp/dns.log --user=root "${a[@]}" &
  dnspid=$!
}
kea() { # kea [OPTION-JSON]: (re)start the DHCPv6 server
  [ -n "$keapid" ] && kill "$keapid" && wait "$keapid" 2>/dev/null
  cat >/tmp/kea6.json <<EOC
{"Dhcp6": {"interfaces-config": {"interfaces": ["acc"]},
  "lease-database": {"type": "memfile", "persist": false},
  "renew-timer": 20, "rebind-timer": 40, "preferred-lifetime": 60, "valid-lifetime": 90,
  "option-data": [{"name": "dns-servers", "data": "2001:db8:53::53"}$1],
  "subnet6": [{"id": 1, "subnet": "2001:db8:7::/64", "interface": "acc",
    "pd-pools": [{"prefix": "$PD", "prefix-len": 56, "delegated-len": 56}]}],
  "loggers": [{"name": "kea-dhcp6", "output_options": [{"output": "/tmp/kea6.log"}], "severity": "INFO"}]}}
EOC
  KEA_PIDFILE_DIR=/tmp KEA_LOCKFILE_DIR=none ip netns exec isp kea-dhcp6 -c /tmp/kea6.json >/tmp/kea6.out 2>&1 &
  keapid=$!
}
router() { # router: starts the router under test with the configuration on stdin
  cat >/tmp/r.conf
  bgprouter -config /tmp/r.conf >>/tmp/r.log 2>&1 &
  rpid=$!
  wait_router || { echo "the router did not start"; cat /tmp/r.log; exit 1; }
}
trap '[ "$fail" = 0 ] || { echo "== router"; tail -40 /tmp/r.log; cli -c "show tunnel" -c "show wan"; ip -d addr show dev Tunnel1; ip route; ip -6 route; ip -6 neigh;
  echo "== isp"; tail -8 /tmp/isp.log; nsx isp ip -6 route; ISP -c "show nat64 statistics"; tail -5 /tmp/dns.log /tmp/kea6.log /tmp/kea6.out /tmp/tayga.log; }; pkill bgprouter; pkill dnsmasq; pkill kea-dhcp6; pkill tayga' EXIT

# servers on the IPv4 Internet
head -c 3000000 /dev/urandom >/tmp/blob
sum=$(md5sum </tmp/blob)
nsx inet sh -c 'while true; do nc -l -p 81 -N </tmp/blob; done' >/dev/null 2>&1 &
nsx inet sh -c 'while true; do nc -l -p 82 </dev/null >/tmp/up.part; mv /tmp/up.part /tmp/up; done' >/dev/null 2>&1 &
nsx inet socat UDP4-LISTEN:5000,bind=$S,fork EXEC:cat >/dev/null 2>&1 &
download() { [ "$(nsx lan timeout 40 nc -w 5 $S 81 </dev/null | md5sum)" = "$sum" ]; }
upload() {
  rm -f /tmp/up
  nsx lan timeout 40 nc -N -w 5 $S 82 </tmp/blob
  for i in 1 2 3 4 5; do [ -f /tmp/up ] && break; sleep 1; done
  [ "$(md5sum </tmp/up)" = "$sum" ]
}
# shut-none: the empty datagram that socat sends at the end would overtake fragments
udp() { [ "$(head -c "$1" /tmp/blob | base64 -w0 | head -c "$1" | nsx lan socat -t3 -b9000 - UDP4:$S:5000,shut-none | wc -c)" = "$1" ]; }
longest() { # longest BYTES: a ping of this size (with headers) with DF reaches the server
  nsx inet timeout 6 tcpdump -c1 -ni any "icmp[0] = 8 and ip[2:2] = $1" >/tmp/longest 2>/dev/null &
  local p=$!
  sleep 1
  nsx lan ping -c2 -W1 -M do -s $(($1 - 28)) $S >/dev/null
  wait $p
  [ -s /tmp/longest ]
}
ping4() { nsx lan ping -c2 -W2 "$@" $S; }
tun() { cli -c "show tunnel" | grep -q "$@"; }
up() { ip link show dev Tunnel1 | grep -q '[<,]UP[,>]'; }
down() { ip link show dev Tunnel1 && ! up; }
