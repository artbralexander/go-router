#!/bin/bash
# Scenario: what a change of the daemon costs the traffic, per feature. Hosts send a ping
# every 10 ms through a router (static, OSPF, BGP, GRE, WireGuard, VRF, switch, SVI, VXLAN,
# EVPN, NAT, VRRP, HSRP, PPPoE) while its daemon is replaced. The other router keeps running.
# OSPF, BGP and a static route use BFD with its default timers.
#
# Runs in the bgplab-qa image (lab/scenarios/run.sh live-upgrade). MODES says how the
# daemon is replaced: restart (SIGTERM), crash (kill -9), live (docs/live-upgrade.md).
# Every loss is printed; only the modes in STRICT must lose nothing.
cd "$(dirname "$0")" || exit 1
. ./lib.sh
MODES=${MODES:-restart crash live}
STRICT=${STRICT:-live}
B=/run/up-peer.sock

for n in rtr peer; do
  ip netns add $n; nsx $n ip link set lo up
  nsx $n sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
ip link add wan netns rtr type veth peer name wan netns peer
nsx rtr ip link set wan up; nsx peer ip link set wan up
host() { # ROUTER PORT HOST ADDRESS/LEN [GATEWAY]
  ip netns add "$3"; nsx "$3" ip link set lo up
  ip link add "$2" netns "$1" type veth peer name eth0 netns "$3"
  nsx "$1" ip link set "$2" up; nsx "$3" ip link set eth0 mtu 1400 up
  nsx "$3" ip addr add "$4" dev eth0
  [ -z "$5" ] || nsx "$3" ip route add default via "$5"
}
host rtr lan1 hs 10.10.1.10/24 10.10.1.1    # static routes
host rtr lan2 ho 10.10.2.10/24 10.10.2.1    # OSPF
host rtr lan3 hb 10.10.3.10/24 10.10.3.1    # BGP
host rtr lan4 hg 10.10.4.10/24 10.10.4.1    # GRE
host rtr lan5 hw 10.10.5.10/24 10.10.5.1    # WireGuard
host rtr lan6 hv 10.10.6.10/24 10.10.6.254  # VRRP
host rtr lan7 hh 10.10.7.10/24 10.10.7.254  # HSRP
host rtr lan8 hn 10.10.8.10/24 10.10.8.1    # NAT: the other router has no route back
ip link add dsl netns rtr type veth peer name bras netns peer # PPPoE
nsx rtr ip link set dsl up; nsx peer ip link set bras up
mkdir -p /etc/ppp; echo 'alice * "alice-pw" *' >/etc/ppp/chap-secrets; chmod 600 /etc/ppp/chap-secrets
[ -e /dev/ppp ] || mknod /dev/ppp c 108 0
host rtr red1 r1 10.20.1.10/24 10.20.1.1    # VRF
host rtr red2 r2 10.20.2.10/24 10.20.2.1
host rtr p1 s1 10.30.0.11/24 10.30.0.1      # switch, VLAN 10
host rtr p2 s2 10.30.0.12/24 10.30.0.1
host rtr p3 x1 10.40.0.11/24                # VLAN 20 over VXLAN
host peer p3 x2 10.40.0.12/24
host rtr p4 e1 10.50.0.11/24                # EVPN
host peer p4 e2 10.50.0.12/24
for i in 1 3 4 5 6; do nsx peer ip addr add 172.16.$i.1/32 dev lo; done

mkdir -p /tmp/a /tmp/b
conf() { # NAME OWN PEER AS PEER-AS
  cat <<C
hostname $1
router-id 192.0.2.$2
ip routing
vlan 10
vlan 20
interface wan
 ip address 192.0.2.$2 255.255.255.252
 ip ospf bfd
interface Tunnel1
 ip address 10.9.1.$2 255.255.255.252
 tunnel source 192.0.2.$2
 tunnel destination 192.0.2.$3
interface p3
 switchport mode access
 switchport access vlan 20
interface vxlan20
 vxlan vni 10020
 vxlan source wan
 vxlan ingress-replication 192.0.2.$3
 mtu 1450
 switchport mode access
 switchport access vlan 20
router ospf 1
 nsf ietf
 network 192.0.2.0 0.0.0.3 area 0
 network 10.10.2.0 0.0.0.255 area 0
 network 172.16.2.1 0.0.0.0 area 0
router bgp $4
 bgp graceful-restart
 neighbor 192.0.2.$3 remote-as $5
 neighbor 192.0.2.$3 bfd
 address-family ipv4 unicast
  neighbor 192.0.2.$3 activate
C
}
{
  conf rtr 1 2 65001 65002
  cat <<'C'
  network 10.10.3.0 mask 255.255.255.0
 address-family l2vpn evpn
  neighbor 192.0.2.2 activate
l2vpn evpn
 vtep source 192.0.2.1
 vni 10100
  route-target both 65000:10100
  member interface p4
vrf definition red
interface lan1
 ip address 10.10.1.1 255.255.255.0
interface lan2
 ip address 10.10.2.1 255.255.255.0
interface lan3
 ip address 10.10.3.1 255.255.255.0
interface lan4
 ip address 10.10.4.1 255.255.255.0
interface lan5
 ip address 10.10.5.1 255.255.255.0
interface lan6
 ip address 10.10.6.1 255.255.255.0
 vrrp 6 address-family ipv4
  address 10.10.6.254 primary
interface lan7
 ip address 10.10.7.1 255.255.255.0
 standby version 2
 standby 7 ip 10.10.7.254
interface lan8
 ip address 10.10.8.1 255.255.255.0
 ip nat inside
interface wan
 ip nat outside
access-list 8 permit 10.10.8.0 0.0.0.255
ip nat inside source list 8 interface wan overload
ip route 172.16.6.1 255.255.255.255 192.0.2.2
interface dial0
 source interface dsl
 ppp chap hostname alice
 ppp chap password 0 alice-pw
interface red1
 vrf forwarding red
 ip address 10.20.1.1 255.255.255.0
interface red2
 vrf forwarding red
 ip address 10.20.2.1 255.255.255.0
interface p1
 switchport mode access
 switchport access vlan 10
interface p2
 switchport mode access
 switchport access vlan 10
interface vlan10
 ip address 10.30.0.1 255.255.255.0
ip route 172.16.1.1 255.255.255.255 192.0.2.2 bfd
ip route 172.16.4.1 255.255.255.255 10.9.1.2
C
} >/tmp/a/router.conf
{
  echo "api socket $B"
  conf peer 2 1 65002 65001
  cat <<'C'
  network 172.16.3.1 mask 255.255.255.255
 address-family l2vpn evpn
  neighbor 192.0.2.1 activate
l2vpn evpn
 vtep source 192.0.2.2
 vni 10100
  route-target both 65000:10100
  member interface p4
interface Loopback0
 ip address 172.16.2.1 255.255.255.255
ip route 10.10.1.0 255.255.255.0 192.0.2.1 bfd
ip route 10.10.6.0 255.255.254.0 192.0.2.1
ip local pool SUBS 10.8.0.10 10.8.0.11
pppoe server bras 10.8.0.1 pool SUBS
ip route 10.10.4.0 255.255.255.0 10.9.1.1
C
} >/tmp/b/router.conf

start() { nsx rtr bgprouter -config /tmp/a/router.conf >>/tmp/a/log 2>&1 & wait_router; }
nsx peer bgprouter -config /tmp/b/router.conf >/tmp/b/log 2>&1 &
b() { bgprouter cli -a $B "$@"; }
trap '[ "$fail" = 0 ] || { grep -E "WARN|ERROR" /tmp/a/log | tail -30; }' EXIT

section "start"
check "the router starts" start
wait_for 20 "the peer starts" b -c "show version"
ka=$(cli -c "crypto key generate wireguard K" | sed -n 's/.*Public key: //p')
kb=$(b -c "crypto key generate wireguard K" | sed -n 's/.*Public key: //p')
wg() { # OWN PEER KEY NETWORK
  printf '%s\n' "configure terminal" "interface wg0" "ip address 10.9.2.$1 255.255.255.252" "wireguard private-key K" \
    "wireguard listen-port 51820" "wireguard peer other" "public-key $3" "allowed-ips 0.0.0.0/0" "endpoint 192.0.2.$2 port 51820" \
    exit exit "ip route $4 10.9.2.$2" end "write memory"
}
wg 1 2 "$kb" "172.16.5.1 255.255.255.255" | cli
wg 2 1 "$ka" "10.10.5.0 255.255.255.0" | b

flows="static:hs:172.16.1.1 ospf:ho:172.16.2.1 bgp:hb:172.16.3.1 gre:hg:172.16.4.1 wireguard:hw:172.16.5.1
vrf:r1:10.20.2.10 switch:s1:10.30.0.12 svi:s1:10.10.1.10 vxlan:x1:10.40.0.12 evpn:e1:10.50.0.12
nat:hn:172.16.6.1 vrrp:hv:172.16.1.1 hsrp:hh:172.16.1.1 pppoe:rtr:10.8.0.1"
for f in $flows; do
  IFS=: read -r name ns dst <<<"$f"
  wait_for 60 "$name: $ns reaches $dst" nsx "$ns" ping -c1 -W1 "$dst"
done
wait_for 30 "BFD is up on both routers" sh -c "bgprouter cli -c 'show bfd peers brief' | grep -qw up && bgprouter cli -a $B -c 'show bfd peers brief' | grep -qw up"
sleep 5 # adjacencies and databases settle

replace() { # MODE: the daemon that runs afterwards is a new process
  local old i
  old=$(cat /run/up-a.pid 2>/dev/null || pgrep -of 'bgprouter -config /tmp/a/router.conf')
  case $1 in
    restart) kill -TERM "$old" ;;
    crash) kill -9 "$old" ;;
    live) cli -c "reload live"; return ;;
  esac
  for i in $(seq 1 100); do kill -0 "$old" 2>/dev/null || break; sleep 0.1; done
  start
}
# what the other router logged about lost neighbors
LOST='session down|neighbor dead|msg="neighbor state".* from=Full|bfd.*to=Down'
downs() { grep -cE "$LOST" /tmp/b/log; }
kept() { # COUNT BEFORE: says what was lost
  : >/tmp/lost; [ "$(downs)" = "$1" ] && return
  grep -E "$LOST" /tmp/b/log | tail -n +$(($1 + 1)) >/tmp/lost
  false
}
for mode in $MODES; do
  section "$mode"
  was=$(downs)
  for f in $flows; do
    IFS=: read -r name ns dst <<<"$f"
    nsx "$ns" ping -n -D -i 0.01 -c 2500 -W 1 "$dst" >"/tmp/ping.$mode.$name" 2>&1 &
  done
  sleep 2
  t0=${EPOCHREALTIME/./}; check "$mode: a new daemon runs" replace "$mode"
  echo "    the change of the daemon took $(( (${EPOCHREALTIME/./} - t0) / 1000 )) ms"
  while pgrep -x ping >/dev/null; do sleep 0.5; done
  case " $STRICT " in *" $mode "*) echo "    started $(date -d @$((t0 / 1000000)) +%T)"
    check "$mode: the other router lost no neighbor" kept "$was"; cat /tmp/lost ;; esac
  for f in $flows; do
    name=${f%%:*}
    # lost pings, and the longest time without an answer
    read -r lost gap < <(awk -F'[][ ]' '/icmp_seq=/ {n++; t=$2; if (p && t-p > g) g=t-p; p=t} END {printf "%d %d\n", 2500-n, g*1000}' "/tmp/ping.$mode.$name")
    printf '    %-8s %-10s lost %4d of 2500, longest gap %5d ms\n' "$mode" "$name" "$lost" "$gap"
    case " $STRICT " in *" $mode "*) check "$mode: $name lost nothing ($lost)" [ "$lost" = 0 ] ;; esac
  done
  for f in $flows; do
    IFS=: read -r name ns dst <<<"$f"
    wait_for 60 "$mode: $name works afterwards" nsx "$ns" ping -c1 -W1 "$dst"
  done
  sleep 5
done
summary
