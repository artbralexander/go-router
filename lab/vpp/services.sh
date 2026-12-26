#!/bin/bash
# Router services on the VPP dataplane, with real traffic: runs inside the
# bgplab-vpp image (bash lab/vpp/verify.sh services). bgprouter ("r1") runs with
# "dataplane vpp" and AF_PACKET ports:
#   vpp1  LAN 192.168.10.0/24 through a Linux bridge (netns sw1) with host1 and a
#         second bgprouter (netns r2, kernel dataplane): VRRP group 10, VIP .254
#   vpp2  uplink to the ISP 203.0.113.0/24 (isp: server 198.51.100.10)
#   vpp3  LAN 192.168.30.0/24 with ip helper-address: host3 leases through the relay
#   vpp4  servers 192.168.20.0/24: srv (.5 and .6) runs the DHCP server, SSH clients
#         and a web server for the port forward
#   vpp5  VRF mgmt 10.9.0.0/24: mgr (.2 and .3), SSH, DNS and NTP through
#         "ip ssh server vrf", "ip dns server vrf" and "ntp vrf"
#   vpp6  VRF red 192.168.60.0/24: host6, isolated from the default VRF
# Then, live: the input firewall, an interface ACL, NAT (overload and a port
# forward) are added and removed, a port is moved between VRFs, and multi-WAN is
# refused, and Pebble (ACME) behind vpp4 and vpp5 validates the router over http-01.
# L2TPv3 pseudowires from vpp6 run over vpp4 (forwarded by VPP) and vpp1 (kernel).
# After each change "show dataplane" must name the new port modes, and
# the daemon must not have restarted. Prints PASS/FAIL.
check() { n=$1; shift; if "$@" >/dev/null 2>/tmp/check.err; then echo "  PASS  $n"; else echo "  FAIL  $n"; failed=$((failed+1)); sed 's/^/    /' /tmp/check.err | head -30; fi; }
wait_for() { s=$1 n=$2; shift 2; i=0; while [ $i -lt "$s" ]; do "$@" >/dev/null 2>&1 && break; sleep 1; i=$((i+1)); done; check "$n" "$@"; }
no() { ! "$@"; }
cli() { bgprouter cli -c "$1" 2>&1; }
cfg() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; bgprouter cli "${a[@]}" -c end 2>&1; }
# applied OUTPUT: a configure session printed no error (the unsaved-changes note and
# IOS's note that a VRF change removed the interface's addresses are not errors)
applied() { local e; e=$(echo "$1" | grep '^%' | grep -v 'differs from the saved' | grep -v 'disabled and address(es) removed due to'); [ -z "$e" ] || { echo "$e" | sed 's/^/    cli: /' >&2; return 1; }; }
nsx() { local n=$1; shift; ip netns exec "$n" "$@"; }
mode() { cli "show dataplane" | grep "^$1 "; }
vppmode() { mode "$1" | grep -q " VPP"; }
r2cli() { ip netns exec r2 bgprouter cli -a /run/r2.sock -c "$1" 2>&1; }
# state ROUTER: VRRP group 10 IPv4 state (MASTER, BACKUP, ...)
state() { if [ "$1" = r1 ]; then cli "show vrrp brief"; else r2cli "show vrrp brief"; fi | awk '$2 == 10 && $3 == "IPv4" {print $8}'; }
export -f cli mode vppmode nsx r2cli state
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=4 -o LogLevel=ERROR"
# ssho NS SRC DST: the ops user's CLI over SSH from NS with source address SRC
ssho() { local o; o=$(ip netns exec "$1" ssh $SSHOPT -b "$2" -i /tmp/k/ops "ops@$3" 'show privilege' 2>&1); echo "$o" | grep -q 'level is 15' || { echo "$o" | tail -3 >&2; return 1; }; }
export -f ssho; export SSHOPT

[ -e /dev/vhost-net ] || mknod /dev/vhost-net c 10 238
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
sysctl -qw net.ipv4.ip_forward=1

mk() { # mk NS N [ADDR GW]: a host behind vethN (N > 1)
  ip netns add $1
  ip link add veth$2 type veth peer name eth0 netns $1
  nsx $1 ip link set lo up
  nsx $1 ip link set eth0 address 02:aa:00:00:00:0$2 up
  [ -n "$3" ] && nsx $1 ip addr add $3 dev eth0
  [ -n "$4" ] && nsx $1 ip route add default via $4
  nsx $1 ethtool -K eth0 tx off >/dev/null
  ethtool -K veth$2 tx off >/dev/null
}
# vpp1's LAN: a bridge in sw1 joins the router's port, host1 and r2
ip netns add sw1; ip netns add host1; ip netns add r2
nsx sw1 ip link add br0 type bridge
nsx sw1 ip link set br0 up
ip link add veth1 type veth peer name p1 netns sw1
ip link add h1 netns sw1 type veth peer name eth0 netns host1
ip link add r2p netns sw1 type veth peer name eth0 netns r2
for p in p1 h1 r2p; do nsx sw1 ip link set $p master br0 up; done
for n in host1 r2; do nsx $n ip link set lo up; nsx $n ip link set eth0 up; nsx $n ethtool -K eth0 tx off >/dev/null; done
ethtool -K veth1 tx off >/dev/null
nsx host1 ip addr add 192.168.10.10/24 dev eth0
nsx host1 ip route add default via 192.168.10.254
nsx r2 ip addr add 192.168.10.2/24 dev eth0
nsx r2 sysctl -qw net.ipv4.ip_forward=1
mk isp 2 203.0.113.1/24
mk host3 3
mk srv 4 192.168.20.5/24 192.168.20.1
mk mgr 5 10.9.0.2/24 10.9.0.1
mk host6 6 192.168.60.10/24 192.168.60.1
nsx srv ip addr add 192.168.20.6/24 dev eth0
nsx mgr ip addr add 10.9.0.3/24 dev eth0
nsx isp bash -c 'ip addr add 198.51.100.10/32 dev lo
  for n in 10 20 30 60; do ip route add 192.168.$n.0/24 via 203.0.113.2; done'
# servers: the ISP answers with the address it saw; srv's web server answers "srv"
nsx isp socat -T2 TCP4-LISTEN:80,fork,reuseaddr SYSTEM:'echo peer=$SOCAT_PEERADDR' >/dev/null 2>&1 &
nsx srv socat -T2 TCP4-LISTEN:8080,fork,reuseaddr SYSTEM:'echo srv' >/dev/null 2>&1 &
nsx srv socat -T2 TCP4-LISTEN:8081,fork,reuseaddr SYSTEM:'echo srv8081' >/dev/null 2>&1 &
# a service of the router itself, for the input firewall
socat -T2 TCP4-LISTEN:7001,fork,reuseaddr SYSTEM:'echo router' >/dev/null 2>&1 &
# srv's DHCP server for host3's LAN, reached through the relay on vpp3
mkdir -p /var/lib/misc; touch /tmp/udhcpd.leases
cat >/tmp/udhcpd.conf <<'EOF'
start 192.168.30.100
end 192.168.30.150
interface eth0
lease_file /tmp/udhcpd.leases
opt subnet 255.255.255.0
opt router 192.168.30.1
EOF
nsx srv busybox udhcpd -f /tmp/udhcpd.conf >/tmp/udhcpd.log 2>&1 &

mkdir -p /tmp/k; ssh-keygen -q -t ed25519 -N '' -f /tmp/k/ops

cat >/tmp/r.cfg <<CFG
hostname vppsvc
router-id 10.255.0.1
ip routing
!
vrf definition red
vrf definition mgmt
!
dataplane vpp
 port vpp1 af-packet veth1
 port vpp2 af-packet veth2
 port vpp3 af-packet veth3
 port vpp4 af-packet veth4
 port vpp5 af-packet veth5
 port vpp6 af-packet veth6
!
ip ssh server
username ops ssh public-key $(cat /tmp/k/ops.pub)
access-list 20 permit 192.168.20.5
access-list 20 permit 10.9.0.2
line vty 0 4
 access-class 20 in
!
interface vpp1
 ip address 192.168.10.1/24
 vrrp 10 address-family ipv4
  address 192.168.10.254 primary
  priority 150
  timers advertise 500
!
interface vpp2
 ip address 203.0.113.2/24
!
interface vpp3
 ip address 192.168.30.1/24
 ip helper-address 192.168.20.5
!
interface vpp4
 ip address 192.168.20.1/24
!
interface vpp5
 vrf forwarding mgmt
 ip address 10.9.0.1/24
!
interface vpp6
 vrf forwarding red
 ip address 192.168.60.1/24
!
ip route 198.51.100.0 255.255.255.0 203.0.113.1
!
end
CFG
cat >/tmp/r2.cfg <<'CFG'
hostname r2
router-id 10.255.0.2
api socket /run/r2.sock
ip routing
interface eth0
 ip address 192.168.10.2/24
 vrrp 10 address-family ipv4
  address 192.168.10.254 primary
  priority 100
  timers advertise 500
!
end
CFG
bgprouter -config /tmp/r.cfg >/tmp/router.log 2>&1 &
pid=$!
ip netns exec r2 bgprouter -config /tmp/r2.cfg >/tmp/r2.log 2>&1 &
same_daemon() { kill -0 $pid && [ "$(pgrep -f 'bgprouter -config /tmp/r.cfg' | head -1)" = "$pid" ]; }

echo "== VPP services: start =="
wait_for 90 "VPP runs" bash -c 'bgprouter cli -c "show dataplane" | grep -q "running, pid"'
check "the configuration was accepted (no ERROR)" no grep -q 'level=ERROR' /tmp/router.log
cli "show dataplane" | sed -n '/^Port/,/^$/p' | sed 's/^/    /'
check "vpp1: kernel, VRRP" bash -c 'mode vpp1 | grep -q "VRRP"'
check "vpp3: kernel, DHCP relay" bash -c 'mode vpp3 | grep -q "DHCP relay"'
for p in vpp2 vpp4 vpp5 vpp6; do check "$p: forwarded by VPP" vppmode $p; done

echo "== VRRP on a VPP port =="
wait_for 30 "r1 (priority 150) is master" bash -c '[ "$(state r1)" = MASTER ]'
wait_for 30 "r2 is backup" bash -c '[ "$(state r2)" = BACKUP ]'
mac1=$(cat /sys/class/net/vpp1/address); mac2=$(nsx r2 cat /sys/class/net/eth0/address)
vipmac() { ip netns exec host1 ip neigh show 192.168.10.254 | awk '{print $5}'; }
export -f vipmac
check "host1 pings the virtual address" nsx host1 ping -c 2 -W 2 192.168.10.254
check "the virtual address answers with r1's MAC ($mac1)" bash -c "[ \"\$(vipmac)\" = $mac1 ]"
check "host1 reaches the Internet server through the virtual gateway" nsx host1 ping -c 2 -W 2 198.51.100.10
out=$(cfg "interface vpp1" "vrrp 10 address-family ipv4" "shutdown")
check "r1's group shut down live" applied "$out"
wait_for 10 "r2 takes over" bash -c '[ "$(state r2)" = MASTER ]'
check "r1 no longer holds the virtual address" no bash -c 'ip -4 addr show dev vpp1 | grep -q 192.168.10.254'
wait_for 10 "host1 still pings the virtual address" nsx host1 ping -c 1 -W 1 192.168.10.254
check "the virtual address now answers with r2's MAC ($mac2)" bash -c "[ \"\$(vipmac)\" = $mac2 ]"
out=$(cfg "interface vpp1" "vrrp 10 address-family ipv4" "no shutdown")
wait_for 10 "r1 preempts back" bash -c '[ "$(state r1)" = MASTER ]'
wait_for 10 "the virtual address moves back to r1's MAC" bash -c "ip netns exec host1 ping -c 1 -W 1 192.168.10.254 && [ \"\$(vipmac)\" = $mac1 ]"

echo "== HSRP on a VPP port =="
standby() { if [ "$1" = r1 ]; then cli "show standby brief"; else r2cli "show standby brief"; fi | awk '$2 == 11 {print $5}'; }
hmac() { ip netns exec host1 ip neigh show 192.168.10.253 | awk '{print $5}'; }
export -f standby hmac
# without r1's VRRP group for now: show dataplane names one reason for a port
out=$(cfg "interface vpp1" "no vrrp 10 address-family ipv4" "standby version 2" "standby delay minimum 0 reload 0" "standby 11 ip 192.168.10.253" "standby 11 timers msec 300 msec 1000" "standby 11 priority 150" "standby 11 preempt")
check "HSRP group added live" applied "$out"
printf 'configure terminal\ninterface eth0\nstandby version 2\nstandby delay minimum 0 reload 0\nstandby 11 ip 192.168.10.253\nstandby 11 timers msec 300 msec 1000\nend\n' | nsx r2 bgprouter cli -a /run/r2.sock >/dev/null 2>&1
check "vpp1: kernel, HSRP" bash -c 'mode vpp1 | grep -q "HSRP"'
wait_for 20 "r1 is active" bash -c '[ "$(standby r1)" = Active ]'
wait_for 20 "r2 is standby" bash -c '[ "$(standby r2)" = Standby ]'
nsx host1 ip route replace default via 192.168.10.253
check "host1 reaches the Internet server through the HSRP gateway" nsx host1 ping -c 2 -W 2 198.51.100.10
check "it has the virtual MAC 0000.0c9f.f00b" bash -c '[ "$(hmac)" = 00:00:0c:9f:f0:0b ]'
out=$(cfg "interface vpp1" "no standby 11" "no standby version" "no standby delay")
check "group removed live" applied "$out"
wait_for 5 "r2 takes over" bash -c '[ "$(standby r2)" = Active ]'
check "host1 still pings the virtual address" nsx host1 ping -c 1 -W 1 192.168.10.253
check "r1 has no classifier left" no bash -c 'tc filter show dev vpp1 ingress | grep -q bgprouter_vmac'
check "vpp1: no HSRP reason left" no bash -c 'mode vpp1 | grep -q HSRP'
nsx host1 ip route replace default via 192.168.10.254
# as before: r2 without the group (it would be active, and the source of the
# configuration sync below), r1 with its VRRP group
printf 'configure terminal\ninterface eth0\nno standby 11\nno standby version\nno standby delay\nend\n' | nsx r2 bgprouter cli -a /run/r2.sock >/dev/null 2>&1
out=$(cfg "interface vpp1" "vrrp 10 address-family ipv4" "address 192.168.10.254 primary" "priority 150" "timers advertise 500")
check "VRRP group back" applied "$out"
wait_for 20 "r1 is VRRP master again" bash -c '[ "$(state r1)" = MASTER ]'

echo "== DHCP relay on a VPP port =="
cat >/tmp/udhcpc.sh <<'EOF'
#!/bin/sh
[ "$1" = bound ] || exit 0
ip addr add $ip/${mask:-24} dev $interface
[ -n "$router" ] && ip route replace default via ${router%% *}
echo "$ip router=$router" >/tmp/lease.$(ip netns identify)
EOF
chmod +x /tmp/udhcpc.sh
nsx host3 timeout 30 busybox udhcpc -i eth0 -n -q -t 8 -T 2 -s /tmp/udhcpc.sh >/tmp/udhcpc.host3 2>&1
check "host3 leased 192.168.30.100-150 from srv through the relay" grep -q '^192\.168\.30\.1[0-5][0-9] ' /tmp/lease.host3
check "the lease names the router 192.168.30.1" grep -q 'router=192.168.30.1' /tmp/lease.host3
check "host3 reaches the DHCP server with its lease" nsx host3 ping -c 2 -W 2 192.168.20.5

echo "== SSH access class (traffic on a VPP-forwarded port) =="
wait_for 30 "sshd listens" bash -c 'ss -ltnH | grep -q ":22 "'
wait_for 20 "permitted 192.168.20.5 logs in" ssho srv 192.168.20.5 192.168.20.1
check "192.168.20.6 is refused by access-class 20" no ssho srv 192.168.20.6 192.168.20.1
check "vpp4 is still forwarded by VPP" vppmode vpp4

echo "== Management VRF: ip ssh server vrf mgmt (live) =="
out=$(cfg "ip ssh server vrf mgmt")
check "accepted" applied "$out"
wait_for 30 "sshd listens in VRF mgmt" bash -c 'ss -ltnH | grep -q "%mgmt:22"'
wait_for 20 "permitted 10.9.0.2 logs in through VRF mgmt (VPP port vpp5)" ssho mgr 10.9.0.2 10.9.0.1
check "10.9.0.3 is refused by the access class in the VRF" no ssho mgr 10.9.0.3 10.9.0.1
check "no SSH through the default VRF any more" no ssho srv 192.168.20.5 192.168.20.1
check "vpp5 is still forwarded by VPP" vppmode vpp5

echo "== Services in chosen VRFs: SSH, DNS and NTP (live) =="
# ntpask NS ADDR: a 48 byte answer to an NTP client request
# (from a file: through a pipe nc could send the request as two datagrams)
(printf '\043'; head -c 47 /dev/zero) >/tmp/ntp.req
ntpask() { [ "$(ip netns exec "$1" nc -u -w 2 "$2" 123 </tmp/ntp.req | wc -c)" = 48 ]; }
dnsask() { ip netns exec "$1" dig +time=2 +tries=1 +short $3 "@$2" printer.lan | grep -qx 192.168.20.9; }
export -f ntpask dnsask
out=$(cfg "ip ssh server vrf default" "access-list 21 permit any" "ntp access-group serve-only 21" "ntp master 5" "ntp vrf mgmt" "ntp vrf red" \
  "ip dns server" "ip dns server vrf mgmt" "ip dns server vrf default" "ip host printer.lan 192.168.20.9")
check "accepted" applied "$out"
wait_for 30 "SSH answers in the global table again (VPP port vpp4)" ssho srv 192.168.20.5 192.168.20.1
wait_for 10 "and in VRF mgmt" ssho mgr 10.9.0.2 10.9.0.1
for t in +notcp +tcp; do
  wait_for 10 "DNS answers VRF mgmt ($t)" dnsask mgr 10.9.0.1 $t
  wait_for 10 "DNS answers the global table ($t)" dnsask srv 192.168.20.1 $t
  check "DNS does not answer VRF red ($t)" no dnsask host6 192.168.60.1 $t
done
wait_for 10 "NTP answers VRF mgmt" ntpask mgr 10.9.0.1
wait_for 10 "NTP answers VRF red" ntpask host6 192.168.60.1
check "NTP does not answer the global table" no ntpask srv 192.168.20.1
check "the ports are still forwarded by VPP" bash -c 'vppmode vpp4 && vppmode vpp5 && vppmode vpp6'
out=$(cfg "no ip ssh server vrf default" "no ntp vrf mgmt" "no ntp vrf red" "no ntp master 5" "no ntp access-group serve-only 21" "no access-list 21" \
  "no ip host printer.lan 192.168.20.9" "no ip dns server vrf mgmt" "no ip dns server vrf default" "no ip dns server")
check "removed" applied "$out"

echo "== TWAMP and STAMP through a VPP port (live) =="
out=$(cfg "ip sla server twamp" "vrf default" "vrf mgmt" "exit" "ip sla responder twamp" "exit" \
  "ip sla responder twamp-light test-session 1 local-ip 192.168.20.1 local-port 5000 remote-ip 192.168.20.5" \
  "ip sla 90" "twamp-light 192.168.20.5 5001 num-packets 20 interval 10" "frequency 3" "timeout 1000" "exit" \
  "ip sla schedule 90 life forever start-time now")
check "accepted" applied "$out"
cat >/tmp/tw.cfg <<'CFG'
hostname srv
router-id 192.168.20.5
api socket /run/srv.sock
ip sla responder twamp-light test-session 1 local-ip 192.168.20.5 local-port 5001 remote-ip 192.168.20.1
ip sla 1
 twamp 192.168.20.1 num-packets 20 interval 10
  frequency 3
  timeout 1000
ip sla 2
 twamp-light 192.168.20.1 5000 num-packets 20 interval 10
  frequency 3
  timeout 1000
ip sla schedule 1 life forever start-time now
ip sla schedule 2 life forever start-time now
CFG
# srv shares the container's filesystem: with r1's state files in its sight it would
# take r1's SSH users for its own, without an ssh server, and delete them
ip netns exec srv sh -c 'mkdir -p /var/lib/bgprouter /run/bgprouter
  mount -t tmpfs tmpfs /var/lib/bgprouter && mount -t tmpfs tmpfs /run/bgprouter &&
  exec bgprouter -config /tmp/tw.cfg' >/tmp/tw.log 2>&1 &
twpid=$!
slaok() { bgprouter cli $1 -c "show ip sla statistics $2" 2>&1 | tee /dev/stderr | grep -q "return code: OK"; }
export -f slaok
wait_for 30 "srv measures with TWAMP toward the router" slaok "-a /run/srv.sock" 1
wait_for 15 "and with STAMP" slaok "-a /run/srv.sock" 2
wait_for 15 "the router measures toward srv" slaok "" 90
check "vpp4 is still forwarded by VPP" vppmode vpp4
kill $twpid; wait $twpid 2>/dev/null
out=$(cfg "no ip sla 90" "no ip sla responder twamp-light test-session 1" "no ip sla responder twamp" "no ip sla server twamp")
check "removed" applied "$out"
check "nothing listens any more" no bash -c 'ss -lnutH | tee /dev/stderr | grep -E ":(862|5000) "'

echo "== PTP through a VPP port (live) =="
# both read the machine's clock, and neither sets it: only the messages are checked; the
# difference is what the machine takes to hand them over, some ms when it is busy
ptpat() { bgprouter cli $1 -c "show ptp clock dataset parent" -c "show ptp clock dataset current" -c "show ptp port counters" 2>&1 | tee /tmp/ptp.out >&2
  grep -q "Parent Port Identity" /tmp/ptp.out && awk '/Offset From Master/ { o = $4 < 0 ? -$4 : $4 } /Mean Path Delay/ { d = $4 } END { exit !(o > 0 && o < 50000000 && d > 0) }' /tmp/ptp.out; }
export -f ptpat
printf 'hostname srv\nrouter-id 192.168.20.5\napi socket /run/srv.sock\n' >/tmp/ptp.cfg
ip netns exec srv sh -c 'mkdir -p /var/lib/bgprouter /run/bgprouter
  mount -t tmpfs tmpfs /var/lib/bgprouter && mount -t tmpfs tmpfs /run/bgprouter &&
  exec bgprouter -config /tmp/ptp.cfg' >/tmp/ptp.log 2>&1 &
ptpid=$!
wait_for 30 "srv is up" bgprouter cli -a /run/srv.sock -c "show version"
srvcfg() { { echo "configure terminal"; printf '%s\n' "$@"; echo end; } | bgprouter cli -a /run/srv.sock 2>&1; }
PF="sync interval -3|announce interval -1|delay-req interval -3"
IFS='|' read -ra PF <<<"$PF"
for t in ipv4 ipv6 ethernet; do
  out=$(srvcfg "no ptp clock" "ptp clock ordinary domain 3" "clock-port S slave" "transport $t multicast interface eth0" "${PF[@]}")
  out=$(cfg "ptp clock ordinary domain 3" "clock-port M master" "transport $t multicast interface vpp4" "${PF[@]}")
  check "$t: accepted" applied "$out"
  if [ $t = ethernet ]; then wait_for 10 "$t: the port is the kernel's" bash -c 'mode vpp4 | grep -q "PTP over Ethernet"'
  else check "$t: vpp4 is forwarded by VPP" vppmode vpp4; fi
  wait_for 30 "$t: srv follows the router" ptpat "-a /run/srv.sock"
  out=$(srvcfg "no ptp clock" "ptp clock ordinary domain 3" "clock-port M master" "transport $t multicast interface eth0" "${PF[@]}")
  out=$(cfg "no ptp clock" "ptp clock ordinary domain 3" "clock-port S slave" "transport $t multicast interface vpp4" "${PF[@]}")
  wait_for 30 "$t: the router follows srv" ptpat ""
  out=$(cfg "no ptp clock")
done
kill $ptpid; wait $ptpid 2>/dev/null
check "removed" applied "$out"
wait_for 10 "vpp4 is forwarded by VPP again" vppmode vpp4
check "nothing listens any more" no bash -c 'ss -lnutH | tee /dev/stderr | grep -E ":(319|320) "'

echo "== VRF isolation in VPP =="
check "host6 reaches its gateway in VRF red" nsx host6 ping -c 2 -W 2 192.168.60.1
check "host6 (red) cannot reach srv (default VRF)" no nsx host6 ping -c 2 -W 1 192.168.20.5
check "srv cannot reach host6" no nsx srv ping -c 2 -W 1 192.168.60.10
check "mgr (mgmt) cannot reach srv" no nsx mgr ping -c 2 -W 1 192.168.20.5
check "host6 cannot reach the router's default-VRF address 192.168.20.1" no nsx host6 nc -z -w 2 192.168.20.1 7001
check "the red table in VPP has no route to 192.168.20.0/24" bash -c "t=\$(ip -d link show red | sed -n 's/.*table \([0-9]*\).*/\1/p'); vppctl -s /run/bgprouter/vpp/cli.sock show ip fib table \$t 192.168.20.5/32 | grep -q 'dpo-drop\|unreachable\|drop'"
echo "-- move vpp6 out of VRF red (live)"
out=$(cfg "interface vpp6" "no vrf forwarding red" "ip address 192.168.60.1 255.255.255.0")
check "accepted" applied "$out"
wait_for 20 "host6 now reaches srv" nsx host6 ping -c 1 -W 1 192.168.20.5
check "vpp6 is still forwarded by VPP" vppmode vpp6
out=$(cfg "interface vpp6" "vrf forwarding red" "ip address 192.168.60.1 255.255.255.0")
check "moved back into red" applied "$out"
wait_for 20 "host6 reaches its gateway again" nsx host6 ping -c 1 -W 1 192.168.60.1
check "and is isolated from srv again" no nsx host6 ping -c 2 -W 1 192.168.20.5

echo "== Input firewall on a VPP port (live) =="
check "before: 192.168.20.6 reaches the router's TCP 7001" nsx srv nc -z -w 2 -s 192.168.20.6 192.168.20.1 7001
check "before: 192.168.20.6 pings the router" nsx srv ping -c 1 -W 1 -I 192.168.20.6 192.168.20.1
out=$(cfg "firewall" "rule input drop src 192.168.20.6/32 proto tcp dport 7001" "rule input drop src 192.168.20.6/32 proto icmp")
check "accepted" applied "$out"
wait_for 10 "192.168.20.6 no longer reaches TCP 7001" no nsx srv nc -z -w 2 -s 192.168.20.6 192.168.20.1 7001
check "192.168.20.5 still does" nsx srv nc -z -w 2 -s 192.168.20.5 192.168.20.1 7001
check "192.168.20.6's pings to the router are dropped too" no nsx srv ping -c 2 -W 1 -I 192.168.20.6 192.168.20.1
check "an input rule keeps vpp4 in VPP" vppmode vpp4
out=$(cfg "no firewall")
wait_for 10 "removed: 192.168.20.6 reaches TCP 7001 again" nsx srv nc -z -w 2 -s 192.168.20.6 192.168.20.1 7001

echo "== Control plane policing (live): the kernel polices what VPP hands over =="
out=$(cfg "ip access-list extended CPBAD" "permit tcp host 192.168.20.6 any eq 7001" "permit icmp host 192.168.20.6 any" exit \
  "class-map match-any CPBAD" "match access-group name CPBAD" exit \
  "policy-map COPP" "class CPBAD" "police rate 1 pps burst 1 packets conform-action drop exceed-action drop" exit exit \
  "control-plane" "service-policy input COPP")
check "accepted" applied "$out"
wait_for 10 "192.168.20.6 no longer reaches TCP 7001" no nsx srv nc -z -w 2 -s 192.168.20.6 192.168.20.1 7001
check "nor pings the router" no nsx srv ping -c 2 -W 1 -I 192.168.20.6 192.168.20.1
check "192.168.20.5 still reaches it" nsx srv nc -z -w 2 -s 192.168.20.5 192.168.20.1 7001
check "show policy-map control-plane counts the drops" bash -c 'cli "show policy-map control-plane" | grep -Eq "(conformed|exceeded) [1-9][0-9]* packets"'
check "show dataplane explains it" bash -c 'cli "show dataplane" | grep -i "control.plane"'
check "vpp4 stays in VPP" vppmode vpp4
out=$(cfg "control-plane" "no service-policy input COPP" exit "no policy-map COPP" "no class-map match-any CPBAD" "no ip access-list extended CPBAD" "no firewall")
wait_for 10 "removed: 192.168.20.6 reaches TCP 7001 again" nsx srv nc -z -w 2 -s 192.168.20.6 192.168.20.1 7001

echo "== Interface ACL (live): every port to the kernel and back =="
check "before: the ISP reaches srv:8081" nsx isp nc -z -w 2 192.168.20.5 8081
out=$(cfg "ip access-list extended WAN-IN" "permit tcp any host 192.168.20.5 eq 8080" "deny ip any any" "exit" "interface vpp2" "ip access-group WAN-IN in")
check "accepted" applied "$out"
wait_for 30 "vpp4 goes to the kernel, show dataplane names the access group" bash -c 'mode vpp4 | grep -qi "kernel.*access"'
mode vpp4 | sed 's/^/    /'
check "the ISP still reaches srv:8080 (permitted)" nsx isp nc -z -w 2 192.168.20.5 8080
check "the ISP no longer reaches srv:8081 (denied)" no nsx isp nc -z -w 2 192.168.20.5 8081
# an address list from a URL (docs/firewall.md): a local web server gives the ISP's own address
printf 'HTTP/1.0 200 OK\r\nContent-Length: 17\r\n\r\n198.51.100.0/24 \n' >/tmp/feed.http
nsx srv socat -T2 TCP4-LISTEN:8099,fork,reuseaddr SYSTEM:'head -c 10 >/dev/null; cat /tmp/feed.http; sleep 0.3' >/dev/null 2>&1 & lpid=$!
check "before: 198.51.100.10 reaches srv:8080" nsx isp nc -z -w 2 -s 198.51.100.10 192.168.20.5 8080
out=$(cfg "address-list FEED" "url http://192.168.20.5:8099/feed" "exit" "object-group network BLOCKED" "address-list FEED" "exit" \
  "ip access-list extended WAN-IN" "5 deny ip object-group BLOCKED any")
check "accepted" applied "$out"
wait_for 60 "the address list is loaded" bash -c 'bgprouter cli -c "show address-list" | grep -qE "^FEED +ok"'
check "198.51.100.10, in the list, no longer reaches srv:8080" no nsx isp nc -z -w 2 -s 198.51.100.10 192.168.20.5 8080
check "203.0.113.1 still does" nsx isp nc -z -w 2 -s 203.0.113.1 192.168.20.5 8080
out=$(cfg "interface vpp2" "no ip access-group WAN-IN in" "exit" "no ip access-list extended WAN-IN" "no object-group network BLOCKED" "no address-list FEED")
check "removed" applied "$out"
kill $lpid
wait_for 30 "vpp4 is forwarded by VPP again" vppmode vpp4
check "the ISP reaches srv:8081 again" nsx isp nc -z -w 2 192.168.20.5 8081
# what Linux sends through a mirror must still leave: leaving kernel mode used to
# reset the tap to drop frames for other MACs (fixed in vpp_fib.go)
check "back in VPP, srv reaches the router's TCP 7001 (Linux answers through the mirror)" nsx srv nc -z -w 2 192.168.20.1 7001
check "and pings the router" nsx srv ping -c 1 -W 2 192.168.20.1

echo "== NAT: overload and a port forward (live) =="
out=$(cfg "access-list 1 permit 192.168.0.0 0.0.255.255" \
  "interface vpp2" "ip nat outside" "exit" "interface vpp4" "ip nat inside" "exit" \
  "ip nat inside source list 1 interface vpp2 overload" \
  "ip nat inside source static tcp 192.168.20.5 8080 interface vpp2 2222")
check "accepted" applied "$out"
wait_for 30 "every port in the kernel, reason NAT" bash -c 'mode vpp6 | grep -qi "kernel.*NAT"'
mode vpp6 | sed 's/^/    /'
wait_for 20 "srv reaches the server as 203.0.113.2" bash -c 'ip netns exec srv curl -s --http0.9 -m 3 http://198.51.100.10/ | grep -q "peer=203.0.113.2"'
check "port forward: the ISP reaches srv:8080 at 203.0.113.2:2222" bash -c 'ip netns exec isp curl -s --http0.9 -m 3 http://203.0.113.2:2222/ | grep -q "^srv$"'
check "show ip nat translations lists srv" bash -c 'cli "show ip nat translations" | grep -q 192.168.20.5'
check "VRRP survived the mode change: r1 master" bash -c '[ "$(state r1)" = MASTER ]'
check "VRF red still isolated under the kernel" no nsx host6 ping -c 2 -W 1 192.168.20.5
out=$(cfg "interface vpp4" "ip nat port-mapping")
check "port mapping accepted" applied "$out"
# NAT-PMP: TCP port 8080 as 2323 for 600 s; the answer has code 0 and the port
natpmp() { printf "$1" | nsx "$2" socat -T2 - UDP4:"$3":5351 | od -An -tx1 | tr -d ' \n'; }
pmpmap() { natpmp '\0\002\0\0\037\220\011\023\0\0\002\130' srv 192.168.20.1 | grep -Eq '^00820000.{8}1f90091300000258$'; }
wait_for 15 "srv opens a port with NAT-PMP" pmpmap
check "the ISP reaches srv:8080 at 203.0.113.2:2323" bash -c 'ip netns exec isp curl -s --http0.9 -m 3 http://203.0.113.2:2323/ | grep -q "^srv$"'
check "discovery (SSDP multicast) is answered" bash -c 'printf "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n" | ip netns exec srv socat -T3 - UDP4-DATAGRAM:239.255.255.250:1900,bind=192.168.20.5 | grep -qi "^location: http://192.168.20.1:2869/"'
check "nothing is answered on the uplink" no bash -c 'printf "\0\0" | ip netns exec isp socat -T2 - UDP4:203.0.113.2:5351 | grep -q .'
out=$(cfg "interface vpp4" "no ip nat port-mapping")
check "port mapping removed" applied "$out"
check "the port is closed" no nsx isp nc -z -w 2 203.0.113.2 2323
out=$(cfg "no ip nat inside source static tcp 192.168.20.5 8080 interface vpp2 2222" \
  "no ip nat inside source list 1 interface vpp2 overload" \
  "interface vpp2" "no ip nat outside" "exit" "interface vpp4" "no ip nat inside" "exit" "no access-list 1")
check "removed" applied "$out"
wait_for 30 "vpp6 is forwarded by VPP again" vppmode vpp6
f0=$failed
wait_for 20 "srv reaches the server untranslated" bash -c 'ip netns exec srv curl -s --http0.9 -m 3 http://198.51.100.10/ | grep -q "peer=192.168.20.5"'
[ "$failed" = "$f0" ] || { # where it is lost, and who answered whom
  nsx srv curl -sv --http0.9 -m 3 http://198.51.100.10/; cli "show dataplane"
  for n in srv isp; do echo "-- $n"; nsx $n ip neigh; nsx $n ip route get 198.51.100.10; done
  echo "-- router"; ip neigh; ip -br link; ip route show; ip rule; nft list ruleset | grep -n 'nat\|drop' | head -30
  for i in "srv eth0" "isp eth0"; do set -- $i; nsx $1 timeout 6 tcpdump -enli $2 -c 30 "arp or tcp port 80 or icmp" >/tmp/cap-$1 2>&1 & done
  timeout 6 tcpdump -enli vpp4 -c 30 "arp or tcp port 80 or icmp" >/tmp/cap-vpp4 2>&1 &
  vppctl -s /run/bgprouter/vpp/cli.sock clear errors; vppctl -s /run/bgprouter/vpp/cli.sock clear trace; vppctl -s /run/bgprouter/vpp/cli.sock trace add af-packet-input 40; vppctl -s /run/bgprouter/vpp/cli.sock trace add af-packet2-input 40
  sleep 1; nsx srv curl -s --http0.9 -m 3 http://198.51.100.10/; nsx srv ping -c 2 -W 1 198.51.100.10; sleep 3
  for i in srv isp vpp4; do echo "-- capture $i"; cat /tmp/cap-$i; done
  vppctl -s /run/bgprouter/vpp/cli.sock show errors; vppctl -s /run/bgprouter/vpp/cli.sock show interface; vppctl -s /run/bgprouter/vpp/cli.sock show mode; vppctl -s /run/bgprouter/vpp/cli.sock show ip neighbors; vppctl -s /run/bgprouter/vpp/cli.sock show ip fib 198.51.100.10/32; vppctl -s /run/bgprouter/vpp/cli.sock show ip fib 192.168.20.5/32; vppctl -s /run/bgprouter/vpp/cli.sock show trace max 12
} 2>&1 | sed 's/^/    diag: /' | cut -c1-200 | head -400
check "back in VPP, SSH through VRF mgmt still works" ssho mgr 10.9.0.2 10.9.0.1
check "back in VPP, host6 reaches its gateway in VRF red" nsx host6 ping -c 1 -W 2 192.168.60.1

echo "== Port mirroring, storm control and CDP (live): their ports to the kernel and back =="
cfg "interface vpp6" "no vrf forwarding red" "no ip address" >/dev/null # a mirror destination has neither
out=$(cfg "monitor session 1 source interface vpp4" "monitor session 1 destination interface vpp6" "cdp run" "interface vpp2" "storm-control broadcast level pps 1000" "interface vpp3" "cdp enable")
check "a mirror session, storm control and cdp enable added live" applied "$out"
wait_for 30 "show dataplane names the mirrored port" bash -c 'mode vpp4 | grep -q "kernel (port mirroring source"'
check "... the destination" bash -c 'mode vpp6 | grep -q "kernel (port mirroring destination"'
check "... the port with storm control" bash -c 'mode vpp2 | grep -q "kernel (storm-control"'
check "... and the one with cdp enable" bash -c 'mode vpp3 | grep -q "kernel (CDP"'
check "cdp run alone leaves vpp5 in VPP" vppmode vpp5
wait_for 20 "traffic of the mirrored port goes on" nsx srv ping -c 3 -W 2 203.0.113.1
check "its frames are copied" bash -c 'cli "show monitor session 1 detail" | grep -Eq "Copies to vpp6 *: *[1-9][0-9]* frames, [0-9]+ bytes, 0 failed"'
out=$(cfg "no monitor session 1" "no cdp run" "interface vpp2" "no storm-control broadcast level" "interface vpp3" "no cdp enable" "interface vpp6" "vrf forwarding red" "ip address 192.168.60.1/24")
check "removed again" applied "$out"
for p in vpp2 vpp4 vpp6; do wait_for 30 "$p back in VPP" vppmode $p; done
wait_for 20 "and it forwards" nsx srv ping -c 3 -W 2 203.0.113.1
wait_for 20 "also the port that was the destination" nsx host6 ping -c 1 -W 2 192.168.60.1

echo "== Multi-WAN stays refused on VPP =="
out=$(cfg "wan uplink A" "interface vpp2" "ip next-hop 203.0.113.1")
echo "$out" | grep '^%' | head -2 | sed 's/^/    cli: /'
check "refused with a message naming VPP" bash -c "echo \"\$0\" | grep '^%' | grep -qi vpp" "$out"
check "the running configuration has no uplink" no bash -c 'cli "show running-config" | grep -q "^wan uplink"'

echo "== Configuration synchronisation with a router on the kernel dataplane (live) =="
r2cfg() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; ip netns exec r2 bgprouter cli -a /run/r2.sock "${a[@]}" -c end 2>&1; }
insync() { cli "show redundancy config-sync" | grep -q "sync: IN-SYNC" && r2cli "show redundancy config-sync" | grep -q "sync: IN-SYNC"; }
export -f insync
# r2 has no SSH server, so it cannot take the SSH user
out=$(cfg "redundancy" "config sync exclude users" "config sync interface vpp1 peer 192.168.10.2" "config sync key vpp-lab-key-0123456789")
check "r1 (VPP): accepted" applied "$out"
out=$(r2cfg "redundancy" "config sync interface eth0 peer 192.168.10.1" "config sync key vpp-lab-key-0123456789")
check "r2 (kernel): accepted" applied "$out"
wait_for 40 "both in sync: r2 had none of the shared sections" insync
check "r2 has r1's access list" bash -c 'r2cli "show running-config" | grep -q "access-list 20 permit.* 10.9.0.2"'
check "the port of the link is a kernel port" bash -c 'mode vpp1 | grep -qi kernel'
out=$(cfg "ip prefix-list SYNCED seq 5 permit 192.0.2.0/24")
check "a change on r1" applied "$out"
wait_for 20 "arrives at r2" bash -c 'r2cli "show running-config" | grep -q "prefix-list SYNCED seq 5"'
out=$(r2cfg "ip prefix-list SYNCED seq 10 permit 198.51.100.0/24")
check "a change on r2, the VRRP backup" applied "$(echo "$out" | grep -v "Warning: this router is not the source\|synchronised sections are not copied")"
wait_for 20 "is reported, not copied" bash -c 'cli "show redundancy config-sync" | grep -qi "not the source\|changed-there\|changed on"'
check "r1 is unchanged" no bash -c 'cli "show running-config" | grep -q "prefix-list SYNCED seq 10"'
cli "redundancy config-sync pull section policy force" | sed 's/^/    /'
wait_for 20 "pull: r1 (VPP) has it" bash -c 'cli "show running-config" | grep -q "prefix-list SYNCED seq 10"'
for p in vpp2 vpp4 vpp5 vpp6; do check "$p: still forwarded by VPP" vppmode $p; done
cli "show redundancy config-sync" | sed 's/^/    /' | head -40
out=$(cfg "no ip prefix-list SYNCED" "redundancy" "no config sync exclude users" "no config sync interface" "no config sync key")
check "removed" applied "$out"

echo "== ACME http-01: the challenge arrives on a VPP port (live) =="
# Pebble in srv (vpp4) and in mgr (vpp5, VRF mgmt) certifies the router's address there,
# so that it needs no DNS. Input is closed: only the challenge may open port 80.
mkdir -p /tmp/ca; cd /tmp/ca
{ openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=Lab ACME CA" \
    -addext keyUsage=critical,keyCertSign
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout srv.key -out srv.csr -subj "/CN=pebble"
  echo 'subjectAltName=IP:192.168.20.5,IP:10.9.0.2' >san
  openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile san -out srv.pem; } >/tmp/ca/openssl.log 2>&1
cat >pebble.json <<'EOF'
{"pebble": {"listenAddress": "0.0.0.0:14000", "managementListenAddress": "0.0.0.0:15000", "certificate": "/tmp/ca/srv.pem", "privateKey": "/tmp/ca/srv.key",
 "httpPort": 80, "tlsPort": 443, "ocspResponderURL": "", "externalAccountBindingRequired": false,
 "profiles": {"default": {"description": "lab", "validityPeriod": 86400}}}}
EOF
cd /
for n in srv mgr; do PEBBLE_VA_NOSLEEP=1 PEBBLE_AUTHZREUSE=0 ip netns exec $n pebble -config /tmp/ca/pebble.json -strict >/tmp/pebble.$n 2>&1 & done
for n in srv mgr; do wait_for 60 "the CA in $n listens" ip netns exec $n nc -z -w 2 127.0.0.1 14000; done
port80() { ip netns exec $1 nc -z -w 2 $2 80; }
# answered FROM: the router answered a challenge that came from this address
answered() { grep 'acme challenge answered' /tmp/router.log | grep -q "from=$1:"; }
trust() { bgprouter cli -c "show crypto pki certificates $1" | grep -q "alternative names: $2"; }
export -f port80 answered trust
out=$(cfg "firewall" "input-policy drop" "exit" "crypto pki trustpoint LABCA" "exit" \
  "crypto pki trustpoint WEB" "enrollment protocol acme url https://192.168.20.5:14000/dir" "enrollment protocol acme ca-trustpoint LABCA" \
  "enrollment protocol acme terms-of-service agreed" "subject-alt-name 192.168.20.1" "eckeypair WEB" "exit" \
  "crypto pki trustpoint MGMT" "enrollment protocol acme url https://10.9.0.2:14000/dir" "enrollment protocol acme ca-trustpoint LABCA" \
  "enrollment protocol acme terms-of-service agreed" "subject-alt-name 10.9.0.1" "eckeypair MGMT" "vrf mgmt")
check "accepted" applied "$out"
cli "crypto pki import LABCA ca url /tmp/ca/ca.pem" >/dev/null
check "vpp4 and vpp5 are forwarded by VPP" bash -c 'vppmode vpp4 && vppmode vpp5'
check "port 80 is closed on vpp4" no port80 srv 192.168.20.1
cli "crypto pki enroll WEB" >/tmp/acme.web
check "a certificate for the address on vpp4" trust WEB 192.168.20.1
trust WEB 192.168.20.1 || sed 's/^/    /' /tmp/acme.web
check "the challenge came in from srv, through vpp4" answered 192.168.20.5
cli "crypto pki enroll MGMT" >/tmp/acme.mgmt
check "a certificate for the address on vpp5, in VRF mgmt" trust MGMT 10.9.0.1
trust MGMT 10.9.0.1 || sed 's/^/    /' /tmp/acme.mgmt
check "the challenge came in from mgr, through vpp5" answered 10.9.0.2
check "port 80 is closed again on both" bash -c '! port80 srv 192.168.20.1 && ! port80 mgr 10.9.0.1'
check "vpp4 and vpp5 stayed in VPP" bash -c 'vppmode vpp4 && vppmode vpp5'
out=$(cfg "no crypto pki trustpoint WEB" "no crypto pki trustpoint MGMT" "no crypto pki trustpoint LABCA" "no firewall")
check "removed" applied "$out"

echo "== L2TPv3 pseudowires (live): the core port in VPP, then a kernel port =="
# host6 on vpp6 (the attachment circuit, a kernel port) reaches a customer behind r3 (in
# srv, over vpp4, which VPP forwards: it must hand IP protocol 115 to Linux), and then one
# behind r2 (over vpp1, a kernel port because of VRRP). Both sessions are signalled.
if ! ip l2tp show tunnel >/dev/null 2>&1; then echo "  SKIP  L2TPv3 (this kernel has none)"; else
far() { # far NS: a customer (netns NSce, 192.168.60.20) on port ce of the router in NS
  ip netns add $1ce; ip link add ce netns $1 type veth peer name eth0 netns $1ce
  nsx $1 ip link set ce up; nsx $1ce ip link set eth0 up; nsx $1ce ethtool -K eth0 tx off >/dev/null
  nsx $1ce ip addr add 192.168.60.20/24 dev eth0; }
far srv; far r2
l2tpconf() { printf '%s\n' "l2tp-class LAB" "digest secret l2tp-lab-secret" "cookie size 8" "hello 5" "exit" "pseudowire-class L3" "encapsulation l2tpv3" "protocol l2tpv3 LAB" "ip local interface $1" "exit"; }
mkdir -p /tmp/r3 # its own directory: the configuration archive is beside the file
cat >/tmp/r3/r3.cfg <<CFG
hostname r3
router-id 10.255.0.3
api socket /run/r3.sock
$(l2tpconf eth0 | sed -E 's/^exit$/!/; /^(l2tp-class|pseudowire-class|!)/!s/^/ /')
interface eth0
 ip address 192.168.20.5/24
 ip address 192.168.20.6/24 secondary
interface ce
 xconnect 192.168.20.1 60 encapsulation l2tpv3 pw-class L3
end
CFG
nsx srv bgprouter -config /tmp/r3/r3.cfg >/tmp/r3.log 2>&1 & r3=$!
mapfile -t L < <(l2tpconf vpp4)
out=$(cfg "${L[@]}" "interface vpp6" "no vrf forwarding red" "xconnect 192.168.20.5 60 encapsulation l2tpv3 pw-class L3")
check "the xconnect is accepted live" applied "$out"
pwup() { cli "show l2vpn atom vc detail" | grep -q "Destination address: $1, VC ID: 60, VC status: up"; }; export -f pwup
wait_for 60 "over vpp4: the session is up" pwup 192.168.20.5
check "vpp4 is still forwarded by VPP" vppmode vpp4
check "vpp6 is a kernel port and names the attachment circuit" bash -c 'mode vpp6 | grep -q "kernel (L2VPN attachment circuit"'
wait_for 20 "over vpp4: traffic" nsx host6 ping -c 3 -i 0.3 -W 1 192.168.60.20
check "over vpp4: full-size frames (the outer packets are fragments)" nsx host6 ping -c 5 -i 0.3 -W 1 -s 1472 192.168.60.20
sleep 16
check "over vpp4: up after three hellos" pwup 192.168.20.5
check "over vpp4: traffic goes on, no packet lost" bash -c 'ip netns exec host6 ping -c 20 -i 0.1 -W 1 192.168.60.20 | grep -q " 0% packet loss"'
vppctl -s /run/bgprouter/vpp/cli.sock show errors 2>/dev/null | grep -iE "punt|l2tp|unknown|reass" | sed 's/^/    vpp: /' | head
cli "show l2vpn atom vc detail" | sed 's/^/    /' | head -24
out=$(cfg "pseudowire-class L3" "ip local interface vpp1" "interface vpp6" "no xconnect" "xconnect 192.168.10.2 60 encapsulation l2tpv3 pw-class L3")
check "moved to r2 over vpp1" applied "$out"
mapfile -t L < <(l2tpconf eth0)
out=$(r2cfg "${L[@]}" "interface ce" "xconnect 192.168.10.1 60 encapsulation l2tpv3 pw-class L3")
check "r2 accepts its side" applied "$(echo "$out" | grep -v synchronised)" # r2 is the standby of an HA pair and says so
check "vpp1 is a kernel port" bash -c 'mode vpp1 | grep -q kernel'
wait_for 60 "over vpp1: the session is up" pwup 192.168.10.2
wait_for 20 "over vpp1: traffic" nsx host6 ping -c 3 -i 0.3 -W 1 192.168.60.20
check "over vpp1: full-size frames" nsx host6 ping -c 5 -i 0.3 -W 1 -s 1472 192.168.60.20
kill $r3; wait $r3 2>/dev/null
r2cfg "interface ce" "no xconnect" "exit" "no pseudowire-class L3" "no l2tp-class LAB" >/dev/null
out=$(cfg "interface vpp6" "no xconnect" "vrf forwarding red" "ip address 192.168.60.1/24" "exit" "no pseudowire-class L3" "no l2tp-class LAB")
check "removed" applied "$out"
wait_for 30 "vpp6 back in VPP" vppmode vpp6
wait_for 20 "and it forwards" nsx host6 ping -c 1 -W 2 192.168.60.1
check "no L2TP tunnel left in the kernel" bash -c '[ -z "$(ip l2tp show tunnel)" ]'
grep -E 'level=(WARN|ERROR)' /tmp/r3.log | head -5 | sed 's/^/    r3: /'
fi

echo "== Daemon =="
check "the daemon never restarted (same PID through every change)" same_daemon
check "no router errors" no grep -q 'level=ERROR' /tmp/router.log
grep -E 'level=(WARN|ERROR)' /tmp/router.log | head -15 | cut -c1-240 | sed 's/^/    log: /'
if [ -n "$HOLD" ]; then sleep infinity; fi
