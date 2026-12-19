#!/bin/bash
# Lifecycle soak (lab/soak/run.sh): SOAK_ITER iterations of
#   link flap of both LAN ports, VRF add and remove (with a port and a route),
#   GRE tunnel add and remove, configure replace to a second configuration and back
# on one running router, while its goroutines, open descriptors, resident memory and
# kernel objects (links, links bgprouter owns, ip rules, nftables, routes of every
# table, the whole normalised kernel state) are sampled. At the end the configuration
# is the one it started with, so the kernel state must equal the baseline exactly,
# and the process resources must stay within small bounds.
#
# Runs in one privileged container of the bgplab-qa image; the router is in netns rtr:
#   rtr:lan0 -- h1 (10.10.0.10)   rtr:lan1 -- h2 (10.20.0.10)
#   rtr:up0  -- peer (10.66.0.2, a second bgprouter, AS 65002: BGP must stay up)
. /lab/scenarios/lib.sh
R="ip netns exec rtr"
ITER=${SOAK_ITER:-50}

for n in rtr peer h1 h2; do ip netns add $n; ip netns exec $n ip link set lo up; done
ip link add lan0 netns rtr type veth peer name eth0 netns h1
ip link add lan1 netns rtr type veth peer name eth0 netns h2
ip link add up0 netns rtr type veth peer name eth0 netns peer
for n in lan0 lan1 up0; do $R ip link set $n up; done
for n in peer h1 h2; do nsx $n ip link set eth0 up; done
nsx h1 ip addr add 10.10.0.10/24 dev eth0; nsx h1 ip route add default via 10.10.0.1
nsx h2 ip addr add 10.20.0.10/24 dev eth0; nsx h2 ip route add default via 10.20.0.1
nsx peer ip addr add 10.66.0.2/24 dev eth0
nsx peer ip addr add 172.16.0.1/32 dev lo

cat >/tmp/peer.conf <<'EOF'
hostname peer
router-id 10.66.0.2
api socket /run/qa-peer.sock
interface eth0
 ip address 10.66.0.2 255.255.255.0
!
router bgp 65002
 timers bgp 3 9
 neighbor 10.66.0.1 remote-as 65001
 address-family ipv4 unicast
  network 172.16.0.1 mask 255.255.255.255
EOF
nsx peer bgprouter -config /tmp/peer.conf >/tmp/peer.log 2>&1 &

# A: NAT, an input rule, a DHCP pool, a static route, BGP
cat >/tmp/a.conf <<'EOF'
hostname soak
router-id 10.66.0.1
ip routing
interface up0
 ip address 10.66.0.1 255.255.255.0
 ip nat outside
!
interface lan0
 ip address 10.10.0.1 255.255.255.0
 ipv6 address 2001:db8:10::1/64
 ip nat inside
!
interface lan1
 ip address 10.20.0.1 255.255.255.0
!
access-list 1 permit 10.0.0.0 0.255.255.255
ip nat inside source list 1 interface up0 overload
firewall
 rule input drop src 192.0.2.0/24
!
ip dhcp pool lan0
 address range 10.10.0.100 10.10.0.150
 default-router 10.10.0.1
!
ip route 10.200.0.0 255.255.0.0 10.20.0.10
!
router bgp 65001
 timers bgp 3 9
 neighbor 10.66.0.2 remote-as 65002
EOF
# B: no NAT; a VLAN subinterface, an interface ACL, the DNS forwarder, other routes and pool
cat >/tmp/b.conf <<'EOF'
hostname soak
router-id 10.66.0.1
ip routing
interface up0
 ip address 10.66.0.1 255.255.255.0
!
interface lan0
 ip address 10.10.0.1 255.255.255.0
 ipv6 address 2001:db8:10::1/64
!
interface lan0.100
 encapsulation dot1q 100
 ip address 10.100.0.1 255.255.255.0
!
interface lan1
 ip address 10.20.0.1 255.255.255.0
 ip access-group LAN1-IN in
!
ip access-list extended LAN1-IN
 permit ip 10.20.0.0 0.0.0.255 any
!
ip dns server
ip host nas 10.10.0.5
ip dhcp pool lan0
 address range 10.10.0.160 10.10.0.180
 default-router 10.10.0.1
!
ip route 10.210.0.0 255.255.0.0 10.20.0.10
ipv6 route 2001:db8:99::/48 2001:db8:10::10
!
router bgp 65001
 timers bgp 3 9
 neighbor 10.66.0.2 remote-as 65002
EOF
cp /tmp/a.conf /tmp/run.conf
$R bgprouter -config /tmp/run.conf >/tmp/router.log 2>&1 &
wait_router
pid=$(pgrep -f 'bgprouter -config /tmp/run.conf')

peer_route() { $R ip route show 172.16.0.1 | grep -q 10.66.0.2; }
errs=0; errlog=/tmp/cfg-errors
# c LABEL CMD...: a configuration step; a % line is an error, except the unsaved note
# and IOS's note that a VRF change removed the interface's addresses
c() {
  local l=$1 o e; shift; o=$("$@" 2>&1)
  e=$(echo "$o" | grep '^%' | grep -v 'differs from the saved' | grep -v 'disabled and address(es) removed due to')
  if [ -n "$e" ]; then errs=$((errs+1)); { echo "[$it] $l"; echo "$e"; } >>$errlog; fi
}
flap() { local i; for i in lan0 lan1; do $R ip link set $i down; done; sleep 0.5; for i in lan0 lan1; do $R ip link set $i up; done; }
vrf_add() { cfg "vrf definition soak" "exit" "interface lan1" "vrf forwarding soak" "ip address 10.20.0.1 255.255.255.0" "exit" "ip route vrf soak 10.201.0.0 255.255.0.0 10.20.0.10"; }
vrf_del() { cfg "no ip route vrf soak 10.201.0.0 255.255.0.0 10.20.0.10" "interface lan1" "no vrf forwarding soak" "ip address 10.20.0.1 255.255.255.0" "exit" "no vrf definition soak"; }
tun_add() { cfg "interface Tunnel9" "tunnel mode gre ip" "tunnel source 10.66.0.1" "tunnel destination 10.66.0.2" "ip address 10.99.0.1 255.255.255.252"; }
tun_del() { cfg "no interface Tunnel9"; }
replace() { cli -c "configure replace /tmp/$1.conf force"; }

# sample: goroutines fds rss_kib links owned_links rules nft_lines routes
sample() {
  local g f r
  g=$(bgprouter api /api/processes | jq .goroutines)
  f=$(ls /proc/$pid/fd | wc -l)
  r=$(awk '/^VmRSS:/ {print $2}' /proc/$pid/status)
  echo "$g $f $r $($R ip -o link | wc -l) $($R ip -d link | grep -c 'alias bgprouter') \
$({ $R ip rule; $R ip -6 rule; } | wc -l) $($R nft list ruleset | wc -l) \
$({ $R ip route show table all; $R ip -6 route show table all; } | wc -l)"
}
hdr="goroutines fds rss_kib links owned rules nft_lines routes"

section "boot"
wait_for 60 "BGP session to the peer" peer_route
check "h1 reaches lan0" nsx h1 ping -c1 -W2 10.10.0.1
est=$(grep -c "session established" /tmp/router.log)

section "warm-up (2 iterations, not measured)"
for it in w1 w2; do
  flap; c vrf_add vrf_add; c tun_add tun_add; c vrf_del vrf_del; c tun_del tun_del
  c replace-b replace b; c replace-a replace a
done
sleep 10
wait_for 60 "BGP route back after warm-up" peer_route
kstate rtr >/tmp/state.base
base=$(sample)
echo "  $hdr"; echo "  base: $base"

section "soak: $ITER iterations"
t0=$SECONDS
for it in $(seq 1 "$ITER"); do
  flap
  c vrf_add vrf_add
  c tun_add tun_add
  flap
  c vrf_del vrf_del
  c tun_del tun_del
  c replace-b replace b
  flap
  c replace-a replace a
  if [ $((it % 10)) = 0 ]; then
    echo "  $it: $(sample)  ($((SECONDS - t0)) s)"
    [ "$it" = $((ITER / 2 / 10 * 10)) ] && mid=$(sample)
  fi
done
mid=${mid:-$base}
sleep 10
wait_for 60 "BGP route from the peer after the loop" peer_route
end=$(sample)
echo "  end:  $end"
kstate rtr >/tmp/state.end

section "results"
set -- $base; bg=$1 bf=$2 br=$3
set -- $mid; mr=$3
set -- $end; eg=$1 ef=$2 er=$3
check "configuration steps without error ($errs errors)" [ "$errs" = 0 ]
[ "$errs" = 0 ] || head -20 $errlog | sed 's/^/    /'
check "the daemon never restarted" [ "$(pgrep -f 'bgprouter -config /tmp/run.conf')" = "$pid" ]
check "BGP to the unrelated peer never reset ($(grep -c 'session established' /tmp/router.log) establishments, $est at the start)" \
  [ "$(grep -c 'session established' /tmp/router.log)" = "$est" ]
check "no ERROR logged" sh -c '! grep -q "level=ERROR" /tmp/router.log'
check "no recovered panics" [ "$(bgprouter api /api/processes | jq .recovered_panics)" = 0 ]
check "goroutines: $bg -> $eg (bound +10)" [ "$eg" -le $((bg + 10)) ]
check "open descriptors: $bf -> $ef (bound +10)" [ "$ef" -le $((bf + 10)) ]
check "resident memory: $br -> $er KiB (bound +40 MiB)" [ "$er" -le $((br + 40960)) ]
check "resident memory in the second half: $mr -> $er KiB (bound +16 MiB)" [ "$er" -le $((mr + 16384)) ]
check "kernel state equals the baseline (links, addresses, routes of every table, rules, nftables, sysctls, sockets)" \
  diff /tmp/state.base /tmp/state.end
diff /tmp/state.base /tmp/state.end | head -30 | sed 's/^/    /'
check "no device of the soak VRF or tunnel is left" sh -c "! $R ip link show soak 2>/dev/null && ! $R ip link show Tunnel9 2>/dev/null"
check "h1 reaches h2 through the router" nsx h1 ping -c1 -W2 10.20.0.10
check "the DHCP pool of configuration A is back" sh -c 'bgprouter cli -c "show running-config" | grep -q "address range 10.10.0.100 10.10.0.150"'
grep -E 'level=(WARN|ERROR)' /tmp/router.log | sed -E 's/time=[^ ]+ //' | sort | uniq -c | sort -rn | head -10 | cut -c1-220 | sed 's/^/    log: /'
summary
