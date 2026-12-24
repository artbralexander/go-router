#!/bin/sh
# VRF membership against a real kernel: whatever way a configuration is reached (attach,
# detach, a move between VRFs, VRF deletion, revert of a timed change, repair of drift),
# the kernel must look as if the router had just booted with it. The comparison is made
# with a second router that boots the running configuration in a network namespace of its
# own: masters, admin state, IPv4 and IPv6 addresses with link-local ones, the routes of
# every table and the per-interface sysctls. It covers a port, a dot1q subinterface,
# loopbacks, a WireGuard and a GRE interface, and also what "shutdown" does to an address.
# Run in an isolated router container (in your private Docker daemon):
#   docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/interfaces/vrf.sh
set -u
pass=0
failed=0
ok() { echo "PASS $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; failed=$((failed + 1)); }
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
never() { n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n"; else ok "$n"; fi; }
wait_for() {
  t=$1; n=$2; shift 2
  i=0
  while [ $i -lt "$t" ]; do
    if "$@" >/dev/null 2>&1; then ok "$n"; return; fi
    sleep 1; i=$((i + 1))
  done
  bad "$n"
}
cli() { bgprouter cli -c "$1"; }
session() { for l in "$@"; do echo "$l"; done | bgprouter cli; }
conf() { session "configure terminal" "$@" end; }
h() { ip netns exec h1 "$@"; }
master() { basename "$(readlink "/sys/class/net/$1/master" 2>/dev/null)" 2>/dev/null; }
in_vrf() { [ "$(master "$1")" = "$2" ]; }
no_master() { [ ! -e "/sys/class/net/$1/master" ]; }
has_ll() { ip -6 addr show dev "$1" scope link | grep -v tentative | grep -q 'inet6 fe80'; }

DEVS="eth1 eth1.50 eth2 Loopback0 Loopback1 wg0 Tunnel1"

# links: the ports, with the same names and MAC addresses in both namespaces
links() { # links NETNS HOST-NETNS
  ip netns add "$2"
  for i in 1 2; do
    ip -n "$1" link add eth$i address 02:00:00:00:00:0$i type veth peer name eth$i netns "$2"
    ip -n "$1" link set eth$i up
    ip -n "$2" link set eth$i up
  done
}

# kstate NETNS: what the kernel has, in a form two namespaces can be compared by
kstate() {
  ip netns exec "$1" sh -c '
    for d in '"$DEVS"'; do
      [ -e /sys/class/net/$d ] || { echo "$d absent"; continue; }
      m=$(readlink /sys/class/net/$d/master); echo "$d master=${m##*/}"
      ip link show dev $d | grep -q "[<,]UP[,>]" && echo "$d up" || echo "$d down"
      ip -o addr show dev $d | awk "{print \$2, \$3, \$4, \$5, \$6, \$7, \$8}" | sed "s/ *\\\\.*//"
      for k in ipv6/conf/$d/keep_addr_on_down ipv6/conf/$d/accept_ra ipv6/conf/$d/forwarding \
        ipv6/conf/$d/disable_ipv6 ipv6/conf/$d/addr_gen_mode ipv4/conf/$d/rp_filter ipv4/conf/$d/proxy_arp; do
        echo "$k=$(cat /proc/sys/net/$k)"
      done
    done
    ip route show table all | sed "s/^/4 /"
    ip -6 route show table all | sed "s/^/6 /"
    ip rule | sed "s/^/rule4 /"; ip -6 rule | sed "s/^/rule6 /"' |
    grep -v ' dev \(red\|blue\) ' |
    sed -E 's/fe80::[0-9a-f:]+/LL/; s/ (linkdown|tentative|dadfailed|proto kernel_ll)//g; s/[[:space:]]+$//' | sort
}

# like_boot NAME: the kernel is what a boot of the running configuration makes
like_boot() {
  sleep 2 # duplicate address detection, the connected scan
  rm -rf /tmp/boot; cp -r /tmp/main /tmp/boot
  { cli "show running-config" | sed -n '/^router-id/,$p' | sed -e '/^api socket/d'; echo 'api socket /run/boot/api.sock'; } >/tmp/boot/r.conf
  ip netns add boot
  ip -n boot link set lo up
  links boot hboot
  ip netns exec boot bgprouter -config /tmp/boot/r.conf >/tmp/boot/log 2>&1 &
  bpid=$!
  i=0
  while [ $i -lt 30 ] && ! ip netns exec boot bgprouter cli -a /run/boot/api.sock -c "show version" >/dev/null 2>&1; do sleep 1; i=$((i + 1)); done
  sleep 4
  kstate boot >/tmp/want
  kstate main >/tmp/have
  kill $bpid; wait $bpid 2>/dev/null
  ip netns del hboot; ip netns del boot
  sleep 1
  if [ -s /tmp/want ] && diff /tmp/want /tmp/have >/tmp/diff; then ok "$1: the kernel is as after a boot"; else
    bad "$1: the kernel is as after a boot"; grep '^[-+][^-+]' /tmp/diff | sed 's/^-/      boot /; s/^+/      here /'; fi
}

if [ "${INSIDE:-}" != 1 ]; then # the router under test gets a namespace too, so both look alike
  mkdir -p /tmp/main /run/boot
  ip netns add main
  ip -n main link set lo up
  links main h1
  INSIDE=1 exec ip netns exec main sh "$0"
fi

h sysctl -qw net.ipv6.conf.eth1.accept_ra=0
h ip addr add 192.168.1.10/24 dev eth1
h ip -6 addr add 2001:db8:1::10/64 dev eth1 nodad
h ip link add link eth1 name eth1.50 type vlan id 50
h ip link set eth1.50 up
h ip addr add 192.168.50.10/24 dev eth1.50
h ip -6 addr add 2001:db8:50::10/64 dev eth1.50 nodad
h ip addr add 10.2.0.10/24 dev eth2
h ip route add 10.255.0.0/16 via 192.168.1.1
h ip -6 route add 2001:db8:ff::/48 via 2001:db8:1::1

cat >/tmp/main/r.conf <<'EOC'
router-id 10.255.0.1
ip routing
ipv6 unicast-routing
vrf definition red
!
vrf definition blue
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ipv6 address 2001:db8:ff::1/128
interface Loopback1
 ip address 10.255.1.1 255.255.255.255
 ipv6 address 2001:db8:ff:1::1/128
interface eth1
 ip address 192.168.1.1 255.255.255.0
 ip address 192.168.2.1 255.255.255.0 secondary
 ipv6 address 2001:db8:1::1/64
interface eth1.50
 encapsulation dot1q 50
 ip address 192.168.50.1 255.255.255.0
 ipv6 address 2001:db8:50::1/64
interface eth2
 ip address 10.2.0.1 255.255.255.0
 ipv6 address 2001:db8:2::1/64
interface Tunnel1
 tunnel mode gre ip
 tunnel source 10.2.0.1
 tunnel destination 10.2.0.10
 ip address 10.8.0.1 255.255.255.252
 ipv6 address 2001:db8:8::1/64
ip route 10.99.0.0 255.255.0.0 10.9.0.2
ip route 10.98.0.0 255.255.0.0 10.8.0.2
EOC
bgprouter -config /tmp/main/r.conf >/tmp/main/log 2>&1 &
pid=$!
wait_for 30 "router API answers" bgprouter cli -c "show version"
cli "crypto key generate wireguard HOME" >/dev/null
cat >/tmp/wg <<'EOC'
interface wg0
 ip address 10.9.0.1 255.255.255.0
 ipv6 address 2001:db8:9::1/64
 wireguard private-key HOME
 wireguard listen-port 51820
EOC
{ echo "configure terminal"; cat /tmp/wg; echo end; } | bgprouter cli >/dev/null

# the addresses "vrf forwarding" removes, to be entered again
into() { # into VRF: the lines that put the three interfaces of the outage into a VRF
  v="vrf forwarding $1"; [ "$1" = none ] && v="no vrf forwarding"
  echo "interface eth1
$v
ip address 192.168.1.1 255.255.255.0
ip address 192.168.2.1 255.255.255.0 secondary
ipv6 address 2001:db8:1::1/64
interface eth1.50
$v
ip address 192.168.50.1 255.255.255.0
ipv6 address 2001:db8:50::1/64
interface wg0
$v
ip address 10.9.0.1 255.255.255.0
ipv6 address 2001:db8:9::1/64"
}
soft() { # soft VRF: the same for the loopback and the tunnel
  v="vrf forwarding $1"; [ "$1" = none ] && v="no vrf forwarding"
  echo "interface Loopback1
$v
ip address 10.255.1.1 255.255.255.255
ipv6 address 2001:db8:ff:1::1/128
interface Tunnel1
$v
ip address 10.8.0.1 255.255.255.252
ipv6 address 2001:db8:8::1/64"
}
heard_ra() { # the host hears a router advertisement from eth1 within 12 s
  timeout 12 ip netns exec h1 tcpdump -lni eth1 -c1 'icmp6 and ip6[40] == 134' 2>/dev/null | grep -q 'router advertisement'
}
feed() { { echo "configure terminal${TIMER:-}"; cat; echo end; } | bgprouter cli; }

echo "== booted"
wait_for 10 "the static route uses the WireGuard next hop" sh -c 'ip route show 10.99.0.0/16 | grep -q "dev wg0"'
like_boot "initial configuration"

echo "== a timed change is reverted"
into red | TIMER=" revert timer 15" feed >/tmp/out 2>&1 || cat /tmp/out
check "the port joined the VRF" in_vrf eth1 red
wait_for 5 "the port has a link-local address in the VRF" has_ll eth1
wait_for 5 "the subinterface has a link-local address in the VRF" has_ll eth1.50
like_boot "in the VRF"
cli "configure revert now" >/dev/null
for d in eth1 eth1.50 wg0; do check "revert takes $d out of the VRF" no_master $d; done
wait_for 10 "the static route is back in the global table" sh -c 'ip route show 10.99.0.0/16 | grep -q "dev wg0"'
wait_for 5 "the host reaches the port" h ping -c1 -W1 192.168.1.1
wait_for 5 "the host reaches the port over IPv6" h ping -c1 -W1 2001:db8:1::1
like_boot "after configure revert now"

echo "== a timed change expires"
into red | TIMER=" revert timer 1" feed >/dev/null 2>&1
check "the port joined the VRF" in_vrf eth1 red
wait_for 90 "the port leaves it when the timer expires" no_master eth1
like_boot "after the timer expired"

echo "== attach, move, detach"
{ into red; soft red; } | feed >/dev/null
for d in eth1 eth1.50 wg0 Loopback1 Tunnel1; do check "$d joined red" in_vrf $d red; done
wait_for 5 "IPv6 to the port's address in the VRF" h ping -c1 -W1 2001:db8:1::1
wait_for 5 "IPv6 to a loopback in the VRF" h ping -c1 -W1 2001:db8:ff:1::1
wait_for 5 "IPv4 to a loopback in the VRF" h ping -c1 -W1 10.255.1.1
wait_for 5 "IPv6 to the subinterface in the VRF" h ping -c1 -W1 2001:db8:50::1
wait_for 5 "neighbor discovery from the VRF" ip vrf exec red ping -c1 -W1 2001:db8:1::10
conf "interface eth1" "ipv6 nd ra" "ipv6 nd ra interval 4" >/dev/null
check "router advertisements from a port in a VRF" heard_ra
like_boot "attached"
{ into blue; soft blue; } | feed >/dev/null
for d in eth1 eth1.50 wg0 Loopback1 Tunnel1; do check "$d moved to blue" in_vrf $d blue; done
like_boot "moved"
{ into none; soft none; } | feed >/dev/null
for d in eth1 eth1.50 wg0 Loopback1 Tunnel1; do check "$d left the VRF" no_master $d; done
wait_for 5 "IPv6 to the loopback in the global table" h ping -c1 -W1 2001:db8:ff:1::1
check "router advertisements go on after leaving the VRF" heard_ra
conf "interface eth1" "no ipv6 nd ra interval 4" "no ipv6 nd ra" >/dev/null
like_boot "detached"

echo "== a VRF is deleted under its interfaces"
{ into blue; soft blue; } | feed >/dev/null
{ into none; soft none; echo "no vrf definition blue"; } | feed >/dev/null
never "the VRF device is gone" ip link show blue
{ into none; soft none; } | feed >/dev/null
like_boot "VRF deleted"
session "configure terminal" "vrf definition blue" "interface eth1" "vrf forwarding blue" "ip address 192.168.1.1 255.255.255.0" \
  "ip address 192.168.2.1 255.255.255.0 secondary" "ipv6 address 2001:db8:1::1/64" end >/dev/null
conf "no vrf definition blue" "interface eth1" "no vrf forwarding" "ip address 192.168.1.1 255.255.255.0" \
  "ip address 192.168.2.1 255.255.255.0 secondary" "ipv6 address 2001:db8:1::1/64" >/dev/null
check "a VRF deleted with a member still in it frees the port" no_master eth1
like_boot "VRF deleted with a member"
conf "vrf definition blue" >/dev/null

echo "== drift is repaired"
ip link set eth1 master red
ip link set wg0 master red
conf "interface eth1" "vrf forwarding red" "no vrf forwarding" "ip address 192.168.1.1 255.255.255.0" \
  "ip address 192.168.2.1 255.255.255.0 secondary" "ipv6 address 2001:db8:1::1/64" >/dev/null
check "a change that ends where it began takes the port out" no_master eth1
check "and every other interface that drifted" no_master wg0
like_boot "drift repaired"
ip link add br9 type bridge
ip link add vother type vrf table 990
ip link set eth2 master br9
ip link set wg0 master vother
conf "interface Loopback0" "description x" >/dev/null
check "a bridge the router does not manage keeps its port" in_vrf eth2 br9
check "a VRF the router does not manage keeps its port" in_vrf wg0 vother
ip link set eth2 nomaster; ip link set wg0 nomaster
ip link del br9; ip link del vother

echo "== an interface that is shut while its VRF changes"
conf "interface eth1" "shutdown" "interface eth1.50" "shutdown" >/dev/null
into red | feed >/dev/null
like_boot "shut, in the VRF"
into none | feed >/dev/null
like_boot "shut, out again"
conf "interface eth1" "no shutdown" "interface eth1.50" "no shutdown" >/dev/null
wait_for 5 "no shutdown brings the port back" h ping -c1 -W1 192.168.1.1
like_boot "no shutdown"

echo "== shutdown silences the addresses"
wait_for 5 "the subinterface answers" h ping -c1 -W1 192.168.50.1
h ip route add 192.168.50.1/32 via 192.168.1.1
h ip -6 route add 2001:db8:50::1/128 via 2001:db8:1::1
check "through another port too" h ping -c1 -W1 192.168.50.1
conf "interface eth1.50" "shutdown" >/dev/null
never "a shut subinterface's IPv4 address does not answer" h ping -c1 -W1 192.168.50.1
never "a shut subinterface's IPv6 address does not answer" h ping -c1 -W1 2001:db8:50::1
never "nor to the router itself" ping -c1 -W1 192.168.50.1
check "its address is still shown" sh -c 'bgprouter cli -c "show ip interface eth1.50" | grep -q 192.168.50.1'
conf "interface eth1.50" "no ip address 192.168.50.1 255.255.255.0" "ip address 192.168.50.1 255.255.255.0" "description y" >/dev/null
never "nor after another change to it" h ping -c1 -W1 192.168.50.1
like_boot "shut"
conf "interface eth1.50" "no shutdown" "no description" >/dev/null
wait_for 5 "no shutdown makes it answer again" h ping -c1 -W1 192.168.50.1
wait_for 5 "over IPv6 too" h ping -c1 -W1 2001:db8:50::1
check "a session can use the loopback as its source" ping -c1 -W1 -I 10.255.1.1 192.168.1.10
conf "interface Loopback1" "shutdown" >/dev/null
never "a session cannot use a shut loopback as its source" ping -c1 -W1 -I 10.255.1.1 192.168.1.10
never "a shut loopback does not answer" h ping -c1 -W1 10.255.1.1
never "a shut loopback does not answer over IPv6" h ping -c1 -W1 2001:db8:ff:1::1
conf "interface Loopback1" "no shutdown" >/dev/null
wait_for 5 "the loopback answers again" h ping -c1 -W1 10.255.1.1
wait_for 5 "the loopback answers again over IPv6" h ping -c1 -W1 2001:db8:ff:1::1
h ip route add 192.168.50.1/32 via 10.2.0.1 2>/dev/null || h ip route replace 192.168.50.1/32 via 10.2.0.1
h ip route replace 10.255.1.1/32 via 10.2.0.1
conf "interface eth1" "shutdown" >/dev/null
never "a subinterface of a shut port does not answer either" h ping -c1 -W1 192.168.50.1
check "a loopback still does, through another port" h ping -c1 -W1 10.255.1.1
conf "interface eth1" "no shutdown" >/dev/null
wait_for 5 "both come back with the port" h ping -c1 -W1 192.168.50.1
like_boot "at the end"

echo "== an unnumbered interface keeps the address it borrowed from a shut loopback"
ip link add eth3 address 02:00:00:00:00:03 type veth peer name eth3 netns h1
ip link set eth3 up; h ip link set eth3 up
h ip addr add 10.255.0.4/32 dev eth3
h ip route add 10.255.0.1/32 dev eth3 src 10.255.0.4
conf "interface eth3" "ip unnumbered Loopback0" "ip route 10.255.0.4 255.255.255.255 eth3" >/dev/null
wait_for 10 "the unnumbered link answers" h ping -c1 -W1 10.255.0.1
conf "interface Loopback0" "shutdown" >/dev/null
check "and still does with the loopback shut" h ping -c1 -W1 10.255.0.1
conf "interface Loopback0" "no shutdown" >/dev/null

echo "== link-local addresses the kernel does not make (addr_gen_mode none)"
# as on a system where a network manager makes them: each link cycle loses them
sysctl -qw net.ipv6.conf.eth1.addr_gen_mode=1
ip -6 addr flush dev eth1 scope link
ip -6 addr add fe80::77/64 dev eth1
sleep 2
into red | feed >/dev/null
wait_for 5 "a link-local address set by hand survives joining a VRF" sh -c 'ip -6 addr show dev eth1 | grep -v tentative | grep -q "fe80::77/64"'
into none | feed >/dev/null
wait_for 5 "and leaving it" sh -c 'ip -6 addr show dev eth1 | grep -v tentative | grep -q "fe80::77/64"'
ip -6 addr flush dev eth1 scope link
wait_for 10 "an interface with IPv6 but no link-local address gets one" has_ll eth1

check "no panic" sh -c '! grep -q "^panic" /tmp/main/log'
kill $pid; wait $pid 2>/dev/null
[ $failed -eq 0 ] || { echo "--- router log"; grep -E 'WARN|ERROR' /tmp/main/log | tail -20; }
echo "passed: $pass  failed: $failed"
[ $failed -eq 0 ]
