#!/bin/sh
# DHCPv4 server, relay agent and WAN client against real clients (busybox udhcpc).
# Three routers in one disposable privileged container with --network none:
#   R     (this namespace)  the DHCP server: an interface pool on lan, a network pool for
#                           a relayed subnet, and an interface pool for the CPE uplink
#   relay (netns relay)     a second bgprouter with "ip helper-address" and option 82
#   cpe   (netns cpe)       a third bgprouter whose WAN takes its address from R
# Clients: netns host (on R's lan) and netns far (behind the relay).
#   docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/dhcp/verify.sh
set -eu
pass=0
ok() { pass=$((pass + 1)); echo "PASS: $1"; }
fail() {
  echo "FAIL: $1"
  for f in /tmp/r.log /tmp/relay.log /tmp/cpe.log; do echo "== $f"; tail -30 "$f" 2>/dev/null || true; done
  exit 1
}
R() { bgprouter cli "$@"; }
RL() { BGPROUTER_API=/run/bgprouter-relay/api.sock bgprouter cli "$@"; }
CPE() { BGPROUTER_API=/run/bgprouter-cpe/api.sock bgprouter cli "$@"; }
wait_api() { for _ in $(seq 1 40); do "$@" -c "show version" >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }
# veth NAME NS PEER: NAME here (or in netns $4), PEER in netns NS
veth() {
  ip link add "$1" type veth peer name "$3" netns "$2"
  ip netns exec "$2" ip link set "$3" up
  ip link set "$1" up
}
for ns in host far relay cpe; do ip netns add $ns; ip netns exec $ns ip link set lo up; done
veth lan host eth0
veth core relay core
veth isp cpe wan
ip netns exec relay ip link add acc type veth peer name eth0 netns far
ip netns exec relay ip link set acc up
ip netns exec far ip link set eth0 up

# udhcpc prints what it was given
cat >/tmp/dump.sh <<'EOS'
#!/bin/sh
[ "$1" = bound ] || [ "$1" = renew ] || exit 0
echo "ip=$ip"; echo "router=$router"; echo "dns=$dns"; echo "domain=$domain"; echo "search=$search"
echo "staticroutes=$staticroutes"; echo "ntpsrv=$ntpsrv"; echo "lease=$lease"; echo "serverid=$serverid"
EOS
chmod +x /tmp/dump.sh
# dhcp NS IFACE [udhcpc args]: one exchange, then exit
dhcp() { ns=$1; ifc=$2; shift 2; ip netns exec "$ns" udhcpc -i "$ifc" -n -q -f -t 4 -T 1 -s /tmp/dump.sh \
  -O search -O staticroutes -O ntpsrv "$@" 2>&1; }
setmac() { ip netns exec "$1" ip link set "$2" down; ip netns exec "$1" ip link set "$2" address "$3"; ip netns exec "$1" ip link set "$2" up; }

cat >/tmp/r.conf <<'EOC'
hostname server
router-id 192.0.2.1
interface lan
 ip address 192.168.7.1 255.255.255.0
!
interface core
 ip address 10.9.0.1 255.255.255.252
!
interface isp
 ip address 198.51.100.1 255.255.255.0
!
ip route 192.168.20.0 255.255.255.0 10.9.0.2
ip dhcp database /tmp/leases.json
ip dhcp excluded-address 192.168.7.101
ip dhcp pool lan
 address range 192.168.7.100 192.168.7.102
 default-router 192.168.7.1
 dns-server 192.168.7.1
 domain-name home.lab
 domain-search home.lab lab
 classless-static-route 0.0.0.0/0 192.168.7.1
 classless-static-route 10.0.0.0/8 192.168.7.254
 option 42 ip 192.168.7.123
 lease 0 0 2
 address 192.168.7.50 hardware-address 02:00:00:00:00:99
 address 192.168.7.51 client-id 0070726e74
!
ip dhcp pool far
 network 192.168.20.0 255.255.255.0
 address range 192.168.20.100 192.168.20.110
 default-router 192.168.20.1
 dns-server 192.0.2.53
!
ip dhcp pool isp
 default-router 198.51.100.1
 classless-static-route 0.0.0.0/0 198.51.100.1
 classless-static-route 203.0.113.0/24 198.51.100.254
EOC
cat >/tmp/relay.conf <<'EOC'
hostname relay1
router-id 192.0.2.2
api socket /run/bgprouter-relay/api.sock
interface core
 ip address 10.9.0.2 255.255.255.252
!
interface acc
 ip address 192.168.20.1 255.255.255.0
 ip helper-address 10.9.0.1
!
ip route 0.0.0.0 0.0.0.0 10.9.0.1
ip dhcp relay information option
EOC
cat >/tmp/cpe.conf <<'EOC'
hostname cpe1
router-id 192.0.2.3
api socket /run/bgprouter-cpe/api.sock
interface wan
 ip address dhcp hostname cpe1
 ip dhcp client client-id ascii cpe1
 ip dhcp client default-router distance 10
 ip dhcp client classless-static-route
EOC
bgprouter -config /tmp/r.conf >/tmp/r.log 2>&1 &
rpid=$!
wait_api R || fail "server did not start"

echo "== server: interface pool"
out=$(dhcp host eth0 -x hostname:laptop) || fail "no lease: $out"
echo "$out" | grep -qx "ip=192.168.7.100" || fail "first address of the range: $out"
echo "$out" | grep -qx "router=192.168.7.1" && echo "$out" | grep -qx "dns=192.168.7.1" || fail "router and dns: $out"
echo "$out" | grep -qx "domain=home.lab" || fail "domain: $out"
echo "$out" | grep -qx "search=home.lab lab" || fail "domain search (119): $out"
echo "$out" | grep -qx "staticroutes=0.0.0.0/0 192.168.7.1 10.0.0.0/8 192.168.7.254" || fail "classless routes (121): $out"
echo "$out" | grep -qx "ntpsrv=192.168.7.123" || fail "custom option 42: $out"
echo "$out" | grep -qx "lease=120" || fail "lease time: $out"
ok "lease with routers, DNS, domain, search list, classless routes, custom option, lease time"
R -c "show ip dhcp binding" | grep "192.168.7.100" | grep -q laptop || fail "binding: $(R -c 'show ip dhcp binding')"
ok "show ip dhcp binding names the client"

# exhaustion: .101 is excluded, so two clients fill the range
setmac host eth0 02:00:00:00:00:02
out=$(dhcp host eth0) || fail "second client: $out"
echo "$out" | grep -qx "ip=192.168.7.102" || fail "excluded address skipped: $out"
ok "excluded address is never offered"
setmac host eth0 02:00:00:00:00:03
if out=$(dhcp host eth0); then fail "exhausted pool gave a lease: $out"; fi
R -c "show ip dhcp pool lan" | grep -qi "exhausted" || fail "pool not shown as exhausted: $(R -c 'show ip dhcp pool lan')"
grep -q "exhausted" /tmp/r.log || fail "no exhaustion warning in the log"
ok "exhausted pool: no offer, shown and logged"

# reservations: by MAC, and by client-id even when the pool is full
setmac host eth0 02:00:00:00:00:99
out=$(dhcp host eth0) || fail "reserved MAC: $out"
echo "$out" | grep -qx "ip=192.168.7.50" || fail "MAC reservation: $out"
out=$(dhcp host eth0 -x 0x3d:0070726e74) || fail "reserved client-id: $out"
echo "$out" | grep -qx "ip=192.168.7.51" || fail "client-id reservation: $out"
ok "reservations by hardware address and by client identifier"

# clear one binding: the address is free again
R -c "clear ip dhcp binding 192.168.7.102" >/dev/null || fail "clear failed"
R -c "show ip dhcp binding" | grep -q "192.168.7.102" && fail "binding still shown after clear"
setmac host eth0 02:00:00:00:00:03
out=$(dhcp host eth0) || fail "after clear: $out"
echo "$out" | grep -qx "ip=192.168.7.102" || fail "cleared address reused: $out"
ok "clear ip dhcp binding frees the address"

echo "== server: restart keeps the leases"
kill -TERM $rpid; wait $rpid || true
grep -q "192.168.7.100" /tmp/leases.json || fail "lease database: $(cat /tmp/leases.json)"
bgprouter -config /tmp/r.conf >>/tmp/r.log 2>&1 &
rpid=$!
wait_api R || fail "server did not restart"
R -c "show ip dhcp binding" | grep -q "192.168.7.100" || fail "lease lost on restart: $(R -c 'show ip dhcp binding')"
# the first client asks for its address again (INIT-REBOOT), a new client cannot take it
setmac host eth0 02:00:00:00:00:04
if out=$(dhcp host eth0); then fail "restarted server reissued a leased address: $out"; fi
ok "leases survive a restart and stay reserved for their clients"

echo "== relay agent with option 82"
tcpdump -i core -nn -vv -l port 67 >/tmp/core.pcap.txt 2>/dev/null &
tpid=$!
ip netns exec relay bgprouter -config /tmp/relay.conf >/tmp/relay.log 2>&1 &
wait_api RL || fail "relay did not start"
sleep 1
out=$(dhcp far eth0 -x hostname:farhost) || fail "no lease through the relay: $out"
echo "$out" | grep -qx "ip=192.168.20.100" || fail "relayed lease from the network pool: $out"
echo "$out" | grep -qx "router=192.168.20.1" || fail "relayed router: $out"
ok "client behind the relay gets an address from the network pool"
sleep 1; kill $tpid 2>/dev/null || true
grep -q "Agent-Information" /tmp/core.pcap.txt || fail "no option 82 on the relayed request: $(head -40 /tmp/core.pcap.txt)"
grep -q "Circuit-ID" /tmp/core.pcap.txt || fail "no circuit-id sub-option"
ok "relayed requests carry option 82 (circuit and remote id)"
R -c "show ip dhcp binding" | grep "192.168.20.100" | grep -q far || fail "relayed binding in pool far: $(R -c 'show ip dhcp binding')"
RL -c "show ip dhcp relay" | grep -q acc || fail "show ip dhcp relay: $(RL -c 'show ip dhcp relay')"
ok "server and relay show the relayed binding"
# a renewal through the relay: unicast to the server via the relay router
out=$(dhcp far eth0 -r 192.168.20.100) || fail "relayed renewal: $out"
echo "$out" | grep -qx "ip=192.168.20.100" || fail "relayed renewal kept the address: $out"
ok "relayed client gets the same address again"
# a new range applies in place, and a client outside it moves at once
out=$(printf "%s\n" "configure terminal" "ip dhcp pool far" "no address range 192.168.20.100 192.168.20.110" \
  "address range 192.168.20.120 192.168.20.130" "end" | R 2>&1)
echo "$out" | grep -qi "rejected\|invalid" && fail "range change: $out"
for _ in $(seq 1 20); do grep -q "pools updated in place" /tmp/r.log && break; sleep 0.5; done
grep -q "pools updated in place" /tmp/r.log || fail "range change was not applied in place: $(tail -5 /tmp/r.log)"
grep -q "unit=dhcp action=restart" /tmp/r.log && fail "range change restarted the DHCP server"
out=$(dhcp far eth0 -r 192.168.20.100) || fail "after the range change: $out"
echo "$out" | grep -qx "ip=192.168.20.120" || fail "client outside the new range: $out"
R -c "show ip dhcp binding" | grep -q "192.168.7.100" || fail "other pools lost their leases"
ok "a new range is applied in place; a client outside it gets a new address"

echo "== WAN DHCP client"
# The client sends from 0.0.0.0 even when another interface has an address (RFC 2131
# 4.1), and reads the offer through a packet socket, so strict rp_filter does not drop it.
ip netns exec cpe ip link add lan type dummy
ip netns exec cpe ip link set lan up
ip netns exec cpe ip addr add 192.168.99.1/24 dev lan
ip netns exec cpe sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1
ip netns exec cpe tcpdump --immediate-mode -l -i wan -nn udp port 67 >/tmp/discover.txt 2>/tmp/discover.err &
tdp=$!
for _ in $(seq 1 100); do grep -q "listening on" /tmp/discover.err && break; sleep 0.1; done
ip netns exec cpe bgprouter -config /tmp/cpe.conf >/tmp/cpe.log 2>&1 &
cpid=$!
wait_api CPE || fail "cpe did not start"
for _ in $(seq 1 30); do ip netns exec cpe ip -4 addr show wan | grep -q "198.51.100." && break; sleep 0.5; done
addr=$(ip netns exec cpe ip -4 -o addr show wan | awk '{print $4}')
[ -n "$addr" ] || fail "WAN got no address: $(tail /tmp/cpe.log)"
ok "WAN address $addr"
for _ in $(seq 1 50); do [ -s /tmp/discover.txt ] && break; sleep 0.1; done
kill $tdp 2>/dev/null || true
grep -q "0.0.0.0.68 > 255.255.255.255.67" /tmp/discover.txt || fail "DISCOVER not from 0.0.0.0: $(head -5 /tmp/discover.txt)"
grep -q "192.168.99.1.68 >" /tmp/discover.txt && fail "a request left from the LAN address"
ok "requests leave from 0.0.0.0 with a LAN address present and rp_filter strict"
routes=$(ip netns exec cpe ip -4 route show)
echo "$routes" | grep -q "^default via 198.51.100.1" || fail "default route: $routes"
CPE -c "show ip route" | grep "0.0.0.0/0" | grep -q "\[10/" || fail "distance 10: $(CPE -c 'show ip route')"
echo "$routes" | grep -q "^203.0.113.0/24 via 198.51.100.254" || fail "classless route: $routes"
ok "classless static routes installed at distance 10"
BGPROUTER_API=/run/bgprouter-cpe/api.sock bgprouter api /api/wan | grep -q '203.0.113.0/24 via 198.51.100.254' || fail "status shows the routes: $(BGPROUTER_API=/run/bgprouter-cpe/api.sock bgprouter api /api/wan)"
ok "WAN status lists the DHCP routes"
R -c "show ip dhcp binding" | grep "${addr%/*}" | grep -q "0063.7065.31" || fail "client-id cpe1 at the server: $(R -c 'show ip dhcp binding')"
ok "server sees the configured client identifier"
out=$(printf "%s\n" "configure terminal" "interface wan" "no ip address dhcp" "end" | CPE 2>&1)
echo "$out" | grep -q 'need "ip address dhcp"' || fail "client options left without ip address dhcp: $out"
ok "client options without ip address dhcp are rejected"
out=$(printf "%s\n" "configure terminal" "interface wan" "no ip dhcp client client-id" "no ip dhcp client default-router" \
  "no ip dhcp client classless-static-route" "no ip address dhcp" "end" | CPE 2>&1)
echo "$out" | grep -qi "rejected\|invalid" && fail "removing the uplink: $out"
for _ in $(seq 1 20); do R -c "show ip dhcp binding" | grep -q "${addr%/*}" || break; sleep 0.5; done
R -c "show ip dhcp binding" | grep -q "${addr%/*}" && fail "server still holds the lease after the CPE dropped DHCP"
ip netns exec cpe ip -4 route show | grep -q "203.0.113.0/24" && fail "classless route left behind"
ok "removing ip address dhcp releases the lease and its routes"

kill -TERM $cpid $rpid 2>/dev/null || true
pkill -TERM bgprouter 2>/dev/null || true
wait 2>/dev/null || true
echo "DHCPv4 lab: $pass checks passed"
