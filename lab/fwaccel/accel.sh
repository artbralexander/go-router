#!/bin/sh
# Firewall acceleration against a real kernel. Runs as root on a Linux host that has
# bgprouter, probe (lab/fwaccel/probe), nft, ip and ping: in a container (verify.sh) or
# in the VM image (vm.sh). Two network namespaces, lan and wan, are routed by bgprouter
# in the root namespace; the WAN interface has inbound IPv4 and IPv6 access lists.
#
# The same probes run under each backend: plain nftables, nftables with the flowtable,
# and XDP-assisted nftables. Each probe records whether a packet arrived; the three
# results must be identical and as the lists say. Then: revoking a permit stops a
# running (offloaded) connection, an unrelated change does not, bypass attempts
# (fragments, IPv6 extension headers, truncated headers, spoofed sources), interface
# recreation, a crash and restart, VLAN upper devices, VRFs, NAT and NAT64.
#
#   FLOWTABLE=yes|no   whether the kernel has nf_flow_table (Docker Desktop's has not)
#   PROBE=path         the probe binary (default: probe in PATH)
FLOWTABLE=${FLOWTABLE:-auto}
PROBE=${PROBE:-probe}
pass=0 fail=0
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { t=$1 n=$2; shift 2; i=0; while [ $i -lt $t ]; do if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); return; fi; sleep 1; i=$((i+1)); done; echo "  FAIL  $n"; fail=$((fail+1)); }
no() { ! "$@"; }
same() { [ "$1" = "$2" ]; }
# is NAME WANT CMD...: CMD (a shell function too) prints WANT
is() { n=$1 want=$2; shift 2; got=$("$@"); check "$n" same "$got" "$want"; [ "$got" = "$want" ] || echo "        got: $got"; }
cli() { bgprouter cli "$@"; }
cfg() { a=; for l in "$@"; do a="$a -c \"$l\""; done; eval bgprouter cli -c \"configure terminal\" $a -c end >/tmp/cli.log 2>&1; }
inns() { ns=$1; shift; ip netns exec "$ns" "$@"; }

sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 2>/dev/null || true
if [ "$FLOWTABLE" = auto ]; then
  ip link add fttest0 type veth peer name fttest1
  if nft -f - >/dev/null 2>&1 <<EOF
table inet fttest {
  flowtable f {
    hook ingress priority filter
    devices = { fttest0 }
  }
}
EOF
  then FLOWTABLE=yes; nft delete table inet fttest; else FLOWTABLE=no; fi
  ip link del fttest0
fi

setup_links() {
  for side in lan wan; do
    ip netns del $side 2>/dev/null
    ip link del ${side}0 2>/dev/null
    ip netns add $side
    ip link add ${side}0 type veth peer name eth0 netns $side
    ip link set ${side}0 up
    inns $side ip link set lo up
    inns $side ip link set eth0 up
    inns $side sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.eth0.accept_dad=0 2>/dev/null
  done
  sysctl -qw net.ipv6.conf.lan0.accept_dad=0 net.ipv6.conf.wan0.accept_dad=0 2>/dev/null
  inns lan ip addr add 10.1.0.2/24 dev eth0
  inns lan ip addr add 2001:db8:1::2/64 dev eth0 nodad
  inns lan ip route add default via 10.1.0.1
  inns lan ip -6 route add default via 2001:db8:1::1
  inns wan ip addr add 10.2.0.2/24 dev eth0
  inns wan ip addr add 192.0.2.66/32 dev eth0
  inns wan ip addr add 2001:db8:2::2/64 dev eth0 nodad
  inns wan ip route add 10.1.0.0/24 via 10.2.0.1
  inns wan ip -6 route add 2001:db8:1::/64 via 2001:db8:2::1
}

# the lists; nothing in them logs or matches TCP flags, so both interfaces may join
# the flowtable
ACL='ip access-list extended WAN-IN
 deny ip 192.0.2.0 0.0.0.255 any
 permit tcp any host 10.1.0.2 eq 80
 permit tcp any host 10.1.0.2 range 8000 8010
 deny udp any any eq 5353
 permit udp any host 10.1.0.2 eq 53
 permit icmp any any echo
 permit icmp any any echo-reply
 permit icmp any any unreachable
 permit tcp any eq 9000 any
 permit udp any eq 53 any
 permit tcp any eq 9100 any
ipv6 access-list WAN6
 permit tcp any host 2001:db8:1::2 eq 80
 permit icmp any any echo-request
 permit icmp any any echo-reply
 permit tcp any eq 9000 any
 permit icmp any any packet-too-big'

write_config() { # write_config [VRF]
  vrfdef= vrfif=
  if [ -n "$1" ]; then vrfdef="vrf definition $1"; vrfif=" vrf forwarding $1"; fi
  cat >/tmp/r.cfg <<CFG
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
$vrfdef
!
$ACL
!
interface lan0
$vrfif
 ip address 10.1.0.1/24
 ipv6 address 2001:db8:1::1/64
 firewall acceleration flowtable
 firewall acceleration xdp
!
interface wan0
$vrfif
 ip address 10.2.0.1/24
 ipv6 address 2001:db8:2::1/64
 ip access-group WAN-IN in
 ipv6 traffic-filter WAN6 in
 firewall acceleration flowtable
 firewall acceleration xdp
!
firewall
!
end
CFG
}

start_router() {
  bgprouter -config /tmp/r.cfg >>/tmp/router.log 2>&1 &
  i=0; while [ $i -lt 30 ] && ! cli -c "show version" >/dev/null 2>&1; do sleep 1; i=$((i+1)); done
  sleep 1
}
stop_router() { kill "$(pidof bgprouter)" 2>/dev/null; sleep 2; }

backend() { # backend nft|flowtable|xdp: switch the global acceleration live
  case $1 in
    nft) cfg firewall "no acceleration flowtable" "no acceleration xdp" ;;
    flowtable) cfg firewall "acceleration flowtable" "no acceleration xdp" ;;
    xdp) cfg firewall "no acceleration flowtable" "acceleration xdp" ;;
  esac
  sleep 1
}

# arrive NS HOOK MATCH -- CMD...: 1 if a packet matching MATCH reached NS while CMD ran
arrive() {
  ns=$1 hook=$2 m=$3; shift 3
  run=; [ "$ns" != root ] && run="ip netns exec $ns"
  prio=-500; [ "$hook" = input ] && prio=100
  $run nft -f - <<EOF
table inet seen
delete table inet seen
table inet seen {
  chain c {
    type filter hook $hook priority $prio; policy accept;
    $m counter
  }
}
EOF
  "$@" >/dev/null 2>&1
  sleep 0.3
  if $run nft list table inet seen | grep -q "counter packets [1-9]"; then echo 1; else echo 0; fi
  $run nft delete table inet seen
}
ok() { if "$@" >/dev/null 2>&1; then echo 1; else echo 0; fi; }

# the decision probes; prints "name=0|1" lines
probes() {
  echo "tcp80=$(arrive lan prerouting 'tcp dport 80' inns wan $PROBE connect 10.1.0.2:80 -w 1)"
  echo "tcp81=$(arrive lan prerouting 'tcp dport 81' inns wan $PROBE connect 10.1.0.2:81 -w 1)"
  echo "tcp8005=$(arrive lan prerouting 'tcp dport 8005' inns wan $PROBE connect 10.1.0.2:8005 -w 1)"
  echo "udp53=$(arrive lan prerouting 'udp dport 53' inns wan $PROBE udp-send 10.1.0.2:53)"
  echo "udp5353=$(arrive lan prerouting 'udp dport 5353' inns wan $PROBE udp-send 10.1.0.2:5353)"
  echo "udp54=$(arrive lan prerouting 'udp dport 54' inns wan $PROBE udp-send 10.1.0.2:54)"
  echo "ping=$(arrive lan prerouting 'icmp type echo-request' inns wan ping -c1 -W1 10.1.0.2)"
  echo "spoofed=$(arrive lan prerouting 'icmp type echo-request' inns wan ping -c1 -W1 -I 192.0.2.66 10.1.0.2)"
  echo "router22=$(arrive root input 'tcp dport 22' inns wan $PROBE connect 10.2.0.1:22 -w 1)"
  echo "routerping=$(ok inns wan ping -c1 -W1 10.2.0.1)"
  echo "pingfrag=$(arrive lan prerouting 'icmp type echo-request' inns wan ping -c1 -W1 -s 3000 10.1.0.2)"
  echo "udpfrag5353=$(arrive lan prerouting 'ip protocol udp' inns wan $PROBE udp-send 10.1.0.2:5353 -size 3000)"
  echo "short80=$(arrive lan prerouting 'ip protocol tcp' inns wan $PROBE rawtcp4 10.1.0.2:80 -size 4)"
  echo "short81=$(arrive lan prerouting 'ip protocol tcp' inns wan $PROBE rawtcp4 10.1.0.2:81 -size 4)"
  echo "out9000=$(ok inns lan $PROBE connect 10.2.0.2:9000 -w 2)"
  echo "outdns=$(ok inns lan $PROBE rtt 10.2.0.2:53 -n 1 -w 2)"
  echo "v6tcp80=$(arrive lan prerouting 'tcp dport 80' inns wan $PROBE connect [2001:db8:1::2]:80 -w 1)"
  echo "v6tcp81=$(arrive lan prerouting 'tcp dport 81' inns wan $PROBE connect [2001:db8:1::2]:81 -w 1)"
  echo "v6ping=$(arrive lan prerouting 'icmpv6 type echo-request' inns wan ping -6 -c1 -W1 2001:db8:1::2)"
  echo "v6udp53=$(arrive lan prerouting 'udp dport 53' inns wan $PROBE udp-send [2001:db8:1::2]:53)"
  echo "v6ext80=$(arrive lan prerouting 'tcp dport 80' inns wan $PROBE ext6 [2001:db8:1::2]:80)"
  echo "v6ext81=$(arrive lan prerouting 'tcp dport 81' inns wan $PROBE ext6 [2001:db8:1::2]:81)"
  echo "v6out9000=$(ok inns lan $PROBE connect [2001:db8:2::2]:9000 -w 2)"
}
EXPECT="tcp80=1 tcp81=0 tcp8005=1 udp53=1 udp5353=0 udp54=0 ping=1 spoofed=0 router22=0 routerping=1 pingfrag=1 udpfrag5353=0 short80=1 short81=0 out9000=1 outdns=1 v6tcp80=1 v6tcp81=0 v6ping=1 v6udp53=0 v6ext80=1 v6ext81=0 v6out9000=1"

servers() {
  inns wan $PROBE tcp-sink :9000 >/dev/null 2>&1 &
  inns wan $PROBE udp-echo :53 >/dev/null 2>&1 &
  inns wan $PROBE push :9100 >/dev/null 2>&1 &
}

xdp_on() { ip link show wan0 | grep -q 'xdp'; }

echo "=== FWACCEL TEST START (flowtable in kernel: $FLOWTABLE) ==="
setup_links
write_config
start_router
servers
pid0=$(pidof bgprouter)
for i in $(seq 60); do grep -q 'router started' /tmp/router.log && break; sleep 0.5; done # logged after the API answers
starts0=$(grep -c 'router started' /tmp/router.log)

for b in nft flowtable xdp; do
  echo "== backend $b: decisions =="
  backend $b
  case $b in
    flowtable)
      if [ "$FLOWTABLE" = yes ]; then
        check "the flowtable is loaded" sh -c 'nft list table inet bgprouter | grep -q "flowtable ft"'
        check "show: flowtable backend active" sh -c 'bgprouter cli -c "show firewall acceleration" | grep -q "flowtable (software)"'
      else
        check "the kernel refuses the flowtable: plain nftables" sh -c '! nft list table inet bgprouter | grep -q flowtable'
        check "show: the refusal is reported" sh -c 'bgprouter cli -c "show firewall acceleration" | grep -q "the kernel refused the flowtable"'
        check "show errors: the kernel's message" sh -c 'bgprouter cli -c "show firewall acceleration errors" | grep -q "kernel refused the flowtable"'
      fi ;;
    xdp)
      check "an XDP program is attached to wan0" xdp_on
      check "show interfaces: wan0 uses XDP" sh -c 'bgprouter cli -c "show firewall acceleration interfaces" | grep -E "^wan0 .* (native|generic) "' ;;
  esac
  probes > /tmp/decisions.$b
  got=$(tr '\n' ' ' < /tmp/decisions.$b | sed 's/ $//')
  check "decisions as the lists say" same "$got" "$EXPECT"
  [ "$got" = "$EXPECT" ] || echo "        got:  $got"
done
check "nftables and flowtable decide alike" cmp /tmp/decisions.nft /tmp/decisions.flowtable
check "nftables and XDP decide alike" cmp /tmp/decisions.nft /tmp/decisions.xdp
echo "        pids: $(pidof bgprouter) (was $pid0), starts: $(grep -c 'router started' /tmp/router.log) (was $starts0)"
check "switching backends restarted nothing" sh -c "[ \"\$(pidof bgprouter)\" = $pid0 ] && [ \$(grep -c 'router started' /tmp/router.log) = $starts0 ]"

echo "== XDP drops what the list denies before nftables =="
backend xdp
before=$(nft list table inet bgprouter | sed -n 's/.*counter packets \([0-9]*\) .*ip WAN-IN implicit deny.*/\1/p')
inns wan $PROBE udp-send 10.1.0.2:54 -n 50
after=$(nft list table inet bgprouter | sed -n 's/.*counter packets \([0-9]*\) .*ip WAN-IN implicit deny.*/\1/p')
check "nftables never saw them" [ "$before" = "$after" ]
check "XDP counted the implicit deny" sh -c 'bgprouter cli -c "show firewall acceleration statistics" | grep -E "^  ip +- +implicit deny +[1-9][0-9]+ "'
check "fragments were left to nftables" sh -c 'bgprouter cli -c "show firewall acceleration statistics" | grep -E "fragment [1-9]"'
check "IPv6 extension headers were left to nftables" sh -c 'bgprouter cli -c "show firewall acceleration statistics" | grep -E "extension header [1-9]"'
check "show programs: instructions and maps" sh -c 'bgprouter cli -c "show firewall acceleration programs" | grep -q "wan0: .* XDP, program id [0-9]*, [0-9]* instructions"'
check "show programs detail: disassembly" sh -c 'bgprouter cli -c "show firewall acceleration programs detail" | grep -q "call bpf_map_lookup_elem#1"'

echo "== an entry XDP cannot enforce (log) is left to nftables =="
cfg firewall "acceleration flowtable" "acceleration xdp"
cfg "ip access-list extended WAN-IN" "deny tcp any any eq 2222 log"
sleep 1
check "show: the entry is deferred" sh -c 'bgprouter cli -c "show firewall acceleration" | grep -q "eq 2222 log: logs every packet"'
is "its packets are still dropped" 0 arrive lan prerouting 'tcp dport 2222' inns wan $PROBE connect 10.1.0.2:2222 -w 1
# the kernel log of a container's network namespace stays empty (nf_log_all_netns):
# the log rule's counter shows that nftables, not XDP, dropped them
check "and logged" sh -c 'nft list table inet bgprouter | grep "acl WAN-IN deny" | grep -Eq "counter packets [1-9]"'
check "wan0 left the flowtable (its list logs)" sh -c 'bgprouter cli -c "show firewall acceleration interfaces" | grep "^wan0" | grep -q "logs packets"'
cfg "ip access-list extended WAN-IN" "no deny tcp any any eq 2222 log"
cfg firewall "no acceleration flowtable"

for b in nft flowtable xdp; do
  echo "== backend $b: revoking a permit stops a running connection =="
  backend $b
  inns lan $PROBE pull 10.2.0.2:9100 -t 120s -i 500ms > /tmp/pull.$b 2>/dev/null &
  pull=$!
  sleep 3
  if [ $b = flowtable ] && [ "$FLOWTABLE" = yes ]; then
    check "the connection is offloaded" sh -c 'bgprouter cli -c "show firewall acceleration flows" | grep -q "10.2.0.2:9100"'
  fi
  cfg "ip access-list extended WAN-IN" "deny udp any any eq 6000"   # unrelated
  t1=$($PROBE now)
  sleep 2
  t1b=$($PROBE now)
  cfg "ip access-list extended WAN-IN" "no permit tcp any eq 9100 any"
  t2=$($PROBE now)
  # measured from the change, not from the start: on a busy machine the changes take seconds
  sleep 5
  pkill -f "pull 10[.]2[.]0[.]2:9100"; wait $pull 2>/dev/null
  check "an unrelated change kept it flowing" sh -c "awk -v a=$t1 -v b=$t1b '\$1>a+500 && \$1<b {n++; if (\$2>0) ok++} END {exit !(n>0 && ok==n)}' /tmp/pull.$b"
  awk -v a=$t1 -v b=$t1b '$1>a+500 && $1<b && $2==0 {z++} END {if (z) print "        empty intervals after the change:", z}' /tmp/pull.$b
  check "after revocation nothing more arrives" sh -c "awk -v b=$t2 '\$1>b+1500 {n++; if (\$2>0) bad++} END {exit !(n>0 && bad==0)}' /tmp/pull.$b"
  awk -v a=$t1 -v b=$t2 '$1>a {t=t " " $1-b ":" $2} END {print "        ms from the revocation:bytes" t}' /tmp/pull.$b
  cfg "ip access-list extended WAN-IN" "no deny udp any any eq 6000" "permit tcp any eq 9100 any"
  sleep 1
done
[ $b = xdp ] && check "XDP dropped the revoked connection" sh -c 'bgprouter cli -c "show firewall acceleration statistics" | grep -E "^  ip +- +implicit deny"'

echo "== VLAN upper device: XDP steps back, nftables still enforces =="
backend xdp
ip link add link wan0 name wan0.100 type vlan id 100
wait_for 10 "XDP detached from wan0 (upper device)" no xdp_on
check "show: the reason" sh -c 'bgprouter cli -c "show firewall acceleration interfaces" | grep "^wan0" | grep -q "upper device wan0.100"'
is "denied traffic is still dropped" 0 arrive lan prerouting 'tcp dport 81' inns wan $PROBE connect 10.1.0.2:81 -w 1
ip link del wan0.100
wait_for 10 "XDP back on wan0 when the VLAN is gone" xdp_on

echo "== wan0 is deleted and created again =="
ip link del wan0
ip link add wan0 type veth peer name eth0 netns wan
ip link set wan0 up
sysctl -qw net.ipv6.conf.wan0.accept_dad=0 2>/dev/null
ip addr add 10.2.0.1/24 dev wan0 2>/dev/null; ip addr add 2001:db8:2::1/64 dev wan0 nodad 2>/dev/null
inns wan ip link set eth0 up
inns wan ip addr add 10.2.0.2/24 dev eth0
inns wan ip addr add 192.0.2.66/32 dev eth0
inns wan ip addr add 2001:db8:2::2/64 dev eth0 nodad
inns wan ip route add 10.1.0.0/24 via 10.2.0.1
inns wan ip -6 route add 2001:db8:1::/64 via 2001:db8:2::1
servers
wait_for 15 "XDP attached to the new wan0" xdp_on
is "the new wan0 still denies" 0 arrive lan prerouting 'tcp dport 81' inns wan $PROBE connect 10.1.0.2:81 -w 1
is "and permits" 1 arrive lan prerouting 'tcp dport 80' inns wan $PROBE connect 10.1.0.2:80 -w 1

echo "== the router crashes: the policy stays, and the restart takes over =="
cli -c "write memory" >/dev/null   # the restart reads the file: keep "acceleration xdp" in it
kill -9 "$(pidof bgprouter)"; sleep 1
check "XDP stays attached without the router" xdp_on
is "denied traffic stays denied" 0 arrive lan prerouting 'tcp dport 81' inns wan $PROBE connect 10.1.0.2:81 -w 1
start_router
check "the restarted router took the program over" sh -c 'bgprouter cli -c "show firewall acceleration interfaces" | grep -E "^wan0 .* (native|generic) "'
# iproute2 prints "prog/xdp id N", or one "prog/xdpdrv" and one "prog/xdpgeneric" line for two
is "one program on wan0" 1 sh -c 'ip -d link show wan0 | grep -c "prog/xdp"'
kill -9 "$(pidof bgprouter)"; sleep 1
sed -i '/firewall acceleration xdp/d' /tmp/r.cfg
start_router
check "a restart without XDP removes the stale program" no xdp_on
is "and nftables still denies" 0 arrive lan prerouting 'tcp dport 81' inns wan $PROBE connect 10.1.0.2:81 -w 1

echo "== back to the full configuration =="
stop_router
write_config
start_router
backend xdp
check "lan0 asks for nothing XDP could do (no inbound list)" sh -c 'bgprouter cli -c "show firewall acceleration interfaces" | grep "^lan0" | grep -q "no inbound access list"'

if [ "$FLOWTABLE" = yes ]; then
  echo "== hardware offload is refused by veth: software flowtable =="
  cfg firewall "acceleration flowtable hardware-offload"
  sleep 1
  check "flowtable still loaded" sh -c 'nft list table inet bgprouter | grep -q "flowtable ft"'
  check "show: hardware offload refused" sh -c 'bgprouter cli -c "show firewall acceleration" | grep -Eq "hardware offload refused|flowtable \(hardware offload\)"'
  cfg firewall "acceleration flowtable"
fi

echo "== NAT overload with acceleration =="
backend flowtable
inns wan ip route del 10.1.0.0/24 via 10.2.0.1
cfg "access-list 1 permit 10.1.0.0 0.0.0.255" "ip nat inside source list 1 interface wan0 overload" \
    "interface lan0" "ip nat inside" "interface wan0" "ip nat outside"
check "translated connection opens" inns lan $PROBE connect 10.2.0.2:9000 -w 2
if [ "$FLOWTABLE" = yes ]; then
  inns lan $PROBE pull 10.2.0.2:9100 -t 4s >/dev/null 2>&1 &
  pull=$!
  sleep 2
  check "the translated connection is offloaded" sh -c 'bgprouter cli -c "show firewall acceleration flows" | grep "10.2.0.2:9100" | grep -q "10.2.0.1"'
  wait $pull
fi
backend xdp
check "translated connection opens with XDP" inns lan $PROBE connect 10.2.0.2:9000 -w 2
is "the outside still cannot reach port 81" 0 arrive root input 'tcp dport 81' inns wan $PROBE connect 10.2.0.1:81 -w 1

echo "== NAT64 next to XDP =="
cfg "interface lan0" "nat64 enable" "interface wan0" "nat64 enable" "exit" \
    "nat64 prefix stateful 2001:db8:64::/96" "nat64 v6v4 static 2001:db8:1::2 10.2.0.100"
# NAT64 is not a firewall change: the router restarts, which takes a while in an emulated VM
wait_for 60 "NAT64 is up" sh -c 'bgprouter cli -c "show nat64 statistics" | grep -q "Prefix 2001:db8:64::/96"'
inns lan ping -6 -c3 -W3 2001:db8:64::a02:2 >/dev/null 2>&1; r=$?
check "IPv6 host pings an IPv4 host through NAT64" [ $r = 0 ]
[ $r = 0 ] ||
  { cat /tmp/cli.log; cli -c "show nat64 statistics"; cli -c "show running-config" | grep -i nat64
    grep -E "WARN|ERROR|nat64|reload|started" /tmp/router.log | tail -6 | cut -c1-300; } | sed 's/^/        /'
check "XDP is still on wan0" xdp_on
check "XDP passed the translated replies" sh -c 'bgprouter cli -c "show firewall acceleration statistics" | grep -E "permit icmp any any echo-reply +[1-9]"'

echo "== VRF =="
stop_router
inns wan ip route replace 10.1.0.0/24 via 10.2.0.1   # the NAT section took it away
write_config blue
start_router
for b in nft xdp; do
  backend $b
  probes | grep -E '^(tcp80|tcp81|udp5353|ping|spoofed|v6tcp80|v6tcp81|v6ping)=' > /tmp/vrf.$b
done
check "in a VRF, nftables and XDP decide alike" cmp /tmp/vrf.nft /tmp/vrf.xdp
is "and as the lists say" "ping=1 spoofed=0 tcp80=1 tcp81=0 udp5353=0 v6ping=1 v6tcp80=1 v6tcp81=0" sh -c "sort /tmp/vrf.xdp | tr '\\n' ' ' | sed 's/ \$//'"
backend flowtable
check "VRF interfaces stay out of the flowtable, with the reason" sh -c 'bgprouter cli -c "show firewall acceleration interfaces" | grep "^wan0" | grep -q "in vrf blue"'

check "router log: no errors" sh -c '! grep "level=ERROR" /tmp/router.log'
grep "level=ERROR" /tmp/router.log | head -5 | sed 's/^/        /'
stop_router
echo "=== FWACCEL TEST DONE passed=$pass failed=$fail ==="
