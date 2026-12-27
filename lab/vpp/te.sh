#!/bin/bash
# RSVP-TE on VPP: runs inside the bgplab-vpp image (bash lab/vpp/verify.sh te). r1 is
# bgprouter with "dataplane vpp" and "mpls forwarding backend vpp", a and c are bgprouters
# on the kernel dataplane, b too:
#
#   a eth0 -- veth1 (vpp1) r1 (vpp2) veth2 -- b eth0, eth1 -- c eth0
#
#   loopbacks 10.255.0.N: a 1, r1 2, b 3, c 4; links 10.1.N.0/24
#   Tunnel1 of a to c: r1 swaps its label. Tunnel1 of c to a: r1 pops it (penultimate hop).
#   Tunnel1 of r1 to c: r1 pushes it. Path messages to c and a cross r1 without being
#   addressed to it: VPP must hand them to the host (IP router alert option)
# Prints PASS/FAIL, or SKIP without MPLS in the kernel.
check() { n=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; failed=1; tail -8 /tmp/check.out | sed 's/^/    /'; fi; }
wait_for() { s=$1 n=$2; shift 2; e=$((SECONDS + s)); while [ $SECONDS -lt $e ]; do "$@" >/dev/null 2>&1 && break; sleep 1; done; check "$n" "$@"; }
V="vppctl -s /run/bgprouter/vpp/cli.sock"
nsx() { local n=$1; shift; ip netns exec "$n" "$@"; }
cli() { bgprouter cli -c "$1" 2>&1; }
pe() { local n=$1; shift; nsx "$n" bgprouter cli -a "/run/$n.sock" -c "$*" 2>&1; }
cfg() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; bgprouter cli "${a[@]}" -c end 2>&1; }
mode() { cli "show dataplane" | grep "^$1 "; }
rx() { cat "/sys/class/net/$1/statistics/rx_packets"; }
vtx() { $V show interface "host-$1" | awk '/tx packets/ {n = $NF; exit} END {print n + 0}'; }
export V; export -f nsx cli pe mode
if [ ! -d /proc/sys/net/mpls ]; then echo "SKIP: this kernel has no MPLS"; exit 0; fi
[ -e /dev/vhost-net ] || mknod /dev/vhost-net c 10 238
sysctl -qw net.ipv4.ip_forward=1
link() { # NS_A IF_A NS_B IF_B ("-": the container's own namespace)
  ip link add tmpa type veth peer name tmpb
  for x in "tmpa $1 $2" "tmpb $3 $4"; do
    set -- $x
    if [ "$2" = - ]; then ip link set $1 name $3; ip link set $3 up; ethtool -K $3 tx off >/dev/null
    else ip link set $1 netns $2 name $3; nsx $2 ip link set $3 up; nsx $2 ethtool -K $3 tx off >/dev/null; fi
  done
}
for n in a b c; do ip netns add $n; nsx $n ip link set lo up; nsx $n sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0; done
link a eth0 - veth1; link - veth2 b eth0; link b eth1 c eth0

base() { # NAME N
  printf 'hostname %s\nrouter-id 10.255.0.%s\nmpls traffic-eng tunnels\nip rsvp signalling hello\ninterface Loopback0\n ip address 10.255.0.%s 255.255.255.255\n ip ospf 1 area 0\n!\n' $1 $2 $2
  printf 'interface Loopback9\n ip address 198.51.100.%s 255.255.255.255\n!\nrouter ospf 1\n mpls traffic-eng area 0\n!\n' $2
}
port() { printf 'interface %s\n ip address %s 255.255.255.0\n ip ospf network point-to-point\n ip ospf 1 area 0\n ip ospf hello-interval 1\n ip ospf dead-interval 4\n mpls traffic-eng tunnels\n ip rsvp bandwidth 100000\n!\n' $1 $2; }
tunnel() { # N_OF_TAIL
  printf 'interface Tunnel1\n ip unnumbered Loopback0\n tunnel mode mpls traffic-eng\n tunnel destination 10.255.0.%s\n tunnel mpls traffic-eng path-option 1 dynamic\n tunnel mpls traffic-eng bandwidth 1000\n!\nip route 198.51.100.%s 255.255.255.255 Tunnel1\n' $1 $1
}
{ echo "dataplane vpp"; echo " port vpp1 af-packet veth1"; echo " port vpp2 af-packet veth2"; echo "!"; echo "mpls forwarding backend vpp"
  base r1 2; port vpp1 10.1.1.2; port vpp2 10.1.2.2; tunnel 4; } >/tmp/r1.cfg
{ echo "api socket /run/a.sock"; base a 1; port eth0 10.1.1.1; tunnel 4; } >/tmp/a.cfg
{ echo "api socket /run/b.sock"; base b 3; port eth0 10.1.2.3; port eth1 10.1.3.3; } >/tmp/b.cfg
{ echo "api socket /run/c.sock"; base c 4; port eth0 10.1.3.4; tunnel 1; } >/tmp/c.cfg
for n in a b c; do mkdir -p /etc/$n; cp /tmp/$n.cfg /etc/$n/r.cfg; nsx $n bgprouter -config /etc/$n/r.cfg >/tmp/$n.log 2>&1 & done
mkdir -p /etc/r1; cp /tmp/r1.cfg /etc/r1/r.cfg
bgprouter -config /etc/r1/r.cfg >/tmp/router.log 2>&1 &

wait_for 60 "r1 runs with VPP" bash -c '$V show version'
wait_for 90 "the database has all links" bash -c '[ "$(cli "show mpls traffic-eng topology" | grep -c "TE metric")" = 6 ]'
check "both ports are VPP's" bash -c 'mode vpp1 | grep " VPP" | grep -v kernel && mode vpp2 | grep " VPP" | grep -v kernel'
wait_for 60 "r1's own tunnel is up" bash -c 'cli "show mpls traffic-eng tunnels brief" | grep -E "Tunnel1 +10.255.0.4 +- .*up/up"'
wait_for 60 "a's tunnel is up: VPP hands the Path messages for c to the host" bash -c 'pe a show mpls traffic-eng tunnels brief | grep -E "Tunnel1 +10.255.0.4 +- .*up/up"'
wait_for 60 "and c's to a" bash -c 'pe c show mpls traffic-eng tunnels brief | grep -E "Tunnel1 +10.255.0.1 +- .*up/up"'
l=$(cli "show mpls label table" | awk '/rsvp-te/ {print $1}' | tr '\n' ' ')
check "VPP has the labels of both ($l)" bash -c '[ $# = 2 ] && $V show mpls fib >/tmp/fib && for x; do grep -E "^ *$x[:/ ]" /tmp/fib || exit 1; done' - $l
wait_for 20 "r1's route over its tunnel pushes a label in VPP" bash -c '$V show ip fib 198.51.100.4/32 | grep -iE "mpls|label"'
through() { # NAME FROM TO OUT_PORT SOURCE: 100 pings that VPP forwards and the kernel does not see
  local a=$(vtx $4) k=$(rx vpp1) j=$(rx vpp2) o
  o=$(nsx $2 ping -q -c 100 -i 0.02 -W 2 -I $5 $3); sleep 1
  a=$(($(vtx $4) - a)) k=$(($(rx vpp1) - k + $(rx vpp2) - j))
  check "$1: 100 pings, none lost" bash -c 'echo "$1"; echo "$1" | grep -q "100 received, 0%"' - "$o"
  check "$1: VPP sent $a packets, the kernel saw $k" [ $a -ge 100 -a $k -lt 60 ]
}
through "a to c, swapped by VPP" a 198.51.100.4 veth2 10.255.0.1
through "c to a, popped by VPP" c 198.51.100.1 veth1 10.255.0.4
check "r1 to c over its own tunnel" ping -c3 -i0.2 -W1 -I 10.255.0.2 198.51.100.4
sleep 170
check "after the lifetime of the state everything is still up" bash -c 'pe a show mpls traffic-eng tunnels Tunnel1 | grep "times up: 1" && pe c show mpls traffic-eng tunnels Tunnel1 | grep "times up: 1"'
cfg "mpls forwarding backend linux" >/dev/null
wait_for 20 "with the kernel's label table the ports leave VPP, with the reason" bash -c 'mode vpp1 | grep "kernel (.*mpls traffic-eng tunnels: mpls forwarding backend linux"'
wait_for 30 "and traffic goes on" nsx a ping -c2 -W1 -I 10.255.0.1 198.51.100.4
cfg "mpls forwarding backend vpp" >/dev/null
wait_for 30 "back in VPP" bash -c 'mode vpp1 | grep " VPP" | grep -v kernel && nsx a ping -c2 -W1 -I 10.255.0.1 198.51.100.4'
check "no errors in the log" bash -c '! grep -E "level=ERROR|panic" /tmp/router.log /tmp/a.log /tmp/b.log /tmp/c.log'
if [ -n "$failed" ]; then
  { cli "show dataplane"; cli "show mpls traffic-eng tunnels"; cli "show ip rsvp counters"; cli "show ip ospf neighbor"; $V show mpls fib | tail -60; $V show errors; $V show interface
    pe a show mpls traffic-eng tunnels; pe a show ip rsvp counters; tail -30 /tmp/router.log; } 2>&1 | cut -c1-200 | sed 's/^/    | /'
fi
