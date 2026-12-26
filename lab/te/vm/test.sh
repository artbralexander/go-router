#!/bin/sh
# Traffic engineering with RSVP-TE between bgprouters, once over OSPFv2 and once over
# IS-IS, and FRR, which has no RSVP but reads and originates the same TE database. In the
# VM (run.sh), or in a container (verify.sh), with traffic where the kernel has MPLS.
#
#                 .1 eth1 -- eth1 .2  p1  eth2 .2 -- eth1 .4
#   h1 -- eth3 pe1                   eth3                    pe2 eth3 -- h2
#                                     |  .2/.3
#                                    eth3
#                 .1 eth2 -- eth1 .3  p2  eth2 .3 -- eth2 .4
#                                    eth4 .3 -- eth1 .5  f (FRR)
#
#   loopbacks 192.0.2.N, N = pe1 1, p1 2, p2 3, pe2 4, f 5
#   links 10.80.X.0/24: pe1-p1 1, pe1-p2 2, p1-pe2 3, p2-pe2 4, p1-p2 5, p2-f 6
#   the links over p2 cost 30, the others 10. 100 Mb/s can be reserved on each
#   VRF red: hosts 10.82.1.10 and 10.82.2.10, VPNv4 between the PEs' loopbacks: without
#   LDP and segment routing the tunnels are its only transport
MODE=${1:-mpls}
exec 2>&1
[ "$MODE" = mpls ] && echo "=== INTERAS VM TEST START $(uname -r)"
here=$(dirname "$0")
pass=0; fail=0
ok() { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
wait_for() { # SECONDS NAME COMMAND
  _t0=$(date +%s); _end=$((_t0 + $1))
  while :; do
    if eval "$3" >/dev/null 2>&1; then
      _d=$(($(date +%s) - _t0)); [ $_d -gt 3 ] && ok "$IGP: $2 (${_d}s)" || ok "$IGP: $2"; return 0
    fi
    [ $(date +%s) -ge $_end ] && break; sleep 1
  done
  bad "$IGP: $2"; echo "    command: $3"; eval "$3" 2>&1 | head -12 | sed 's/^/    /'; diag; return 1
}
check() { wait_for 0 "$1" "$2"; }
ns() { _n=$1; shift; ip netns exec "$_n" "$@"; }
gcli() { ns $1 bgprouter cli -a /run/te-$1.sock -c "$2"; }
# a tunnel stays on a path that works until it is asked to look for a better one
reopt() { gcli pe1 "mpls traffic-eng reoptimize"; gcli pe2 "mpls traffic-eng reoptimize"; sleep 2; } >/dev/null
gapi() { ns $1 bgprouter api -a /run/te-$1.sock "$2"; }
gconf() { _r=$1; shift; { echo "configure terminal"; for _l; do echo "$_l"; done; echo end; } | ns $_r bgprouter cli -a /run/te-$_r.sock; }
vty() { vtysh -N $1 -c "$2"; }
diags=0
diag() {
  diags=$((diags+1)); [ $diags -le 4 ] || return 0
  for r in pe1 p1 p2 pe2; do
    { gcli $r "show mpls traffic-eng tunnels"; gcli $r "show ip rsvp counters"; ns $r ip -f mpls route show; } 2>&1 | head -60 | sed "s/^/    | $r /"
    grep -E 'WARN|ERROR' /var/log/te-$r.log | tail -5 | cut -c1-220 | sed "s/^/    | $r /"
  done
}
# seen NS IF FILTER COMMAND: the packets on an interface while COMMAND runs, one per line
seen() {
  timeout 60 ip netns exec $1 tcpdump -p -lnv -i $2 $3 > /tmp/cap 2>/dev/null & _c=$!
  sleep 2; eval "$4" >/dev/null 2>&1; sleep 1; kill -TERM $_c 2>/dev/null; wait $_c 2>/dev/null
  awk '/^[0-9][0-9]:/ {if (l) print l; l=$0; next} {l=l " " $0} END {if (l) print l}' /tmp/cap
}
# pinging NAME MAX COMMAND: no more than MAX of the packets of h1 to h2, 100 a second, are
# lost while COMMAND runs
pinging() {
  ip netns exec h1 ping -n -i 0.01 -w 120 10.82.2.10 > /tmp/ping 2>&1 & _g=$!
  sleep 1; eval "$3" >/dev/null 2>&1; sleep 1; kill -INT $_g; wait $_g 2>/dev/null
  _l=$(awk '/packets transmitted/ {print $1 - $4}' /tmp/ping)
  if [ -n "$_l" ] && [ $_l -le $2 ]; then ok "$IGP: $1 (lost $_l of 100 a second)"; else bad "$IGP: $1: lost ${_l:-all}"; tail -3 /tmp/ping; diag; fi
}

# ---- topology and configurations
link() { # NS_A IF_A NS_B IF_B
  ip link add tmpa type veth peer name tmpb
  ip link set tmpa netns $1 name $2; ip link set tmpb netns $3 name $4
  ns $1 ip link set $2 up; ns $3 ip link set $4 up
}
build() {
  for n in pe1 p1 p2 pe2 f h1 h2; do
    ip netns add $n; ns $n ip link set lo up
    ns $n sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
    case $n in h*) ;; *) ns $n sysctl -qw net.ipv4.ip_forward=1 net.ipv4.tcp_l3mdev_accept=1 ;; esac
  done
  link pe1 eth1 p1 eth1; link pe1 eth2 p2 eth1; link p1 eth2 pe2 eth1; link p2 eth2 pe2 eth2; link p1 eth3 p2 eth3; link p2 eth4 f eth1
  link pe1 eth3 h1 eth0; link pe2 eth3 h2 eth0
  for i in 1 2; do ns h$i ip addr add 10.82.$i.10/24 dev eth0; ns h$i ip route add default via 10.82.$i.1; done
}
if_go() { # IF ADDR COST COLOUR
  echo "interface $1"; echo " ip address $2 255.255.255.0"
  if [ $IGP = isis ]; then
    echo " ip router isis"; echo " isis network point-to-point"; echo " isis hello-interval 1"; echo " isis hello-multiplier 4"; echo " isis metric $3"
  else
    echo " ip ospf 1 area 0"; echo " ip ospf network point-to-point"; echo " ip ospf hello-interval 1"; echo " ip ospf dead-interval 4"; echo " ip ospf cost $3"
  fi
  echo " mpls traffic-eng tunnels"; echo " mpls traffic-eng attribute-flags $4"; echo " ip rsvp bandwidth 100000"
}
tunnel() { # NUMBER N_OF_TAIL OPTION LINE...
  echo "interface Tunnel$1"; echo " ip unnumbered Loopback0"; echo " tunnel mode mpls traffic-eng"; echo " tunnel destination 192.0.2.$2"
  echo " tunnel mpls traffic-eng path-option 10 $3"; shift 3
  echo " tunnel mpls traffic-eng affinity 0x0 mask 0x0" # any link: every one here has a colour
  for _x; do echo " tunnel mpls traffic-eng $_x"; done
}
go_cfg() { # NAME N
  echo "hostname $1"; echo "router-id 192.0.2.$2"; echo "api socket /run/te-$1.sock"; echo "ip routing"
  case $1 in pe*) echo "vrf definition red"; echo " rd 65000:$2"; echo " route-target both 65000:1" ;; esac
  echo "mpls traffic-eng tunnels"; echo "ip rsvp signalling hello"; echo "ip rsvp signalling refresh reduction"
  echo "interface Loopback0"; echo " ip address 192.0.2.$2 255.255.255.255"
  if [ $IGP = isis ]; then echo " ip router isis"; else echo " ip ospf 1 area 0"; fi
  case $1 in
  pe1) if_go eth1 10.80.1.1 10 0x1; if_go eth2 10.80.2.1 30 0x2; tunnel 1 4 dynamic "bandwidth 60000" "autoroute announce" record-route fast-reroute ;;
  p1) if_go eth1 10.80.1.2 10 0x1; if_go eth2 10.80.3.2 10 0x1; if_go eth3 10.80.5.2 30 0x4 ;;
  p2) if_go eth1 10.80.2.3 30 0x2; if_go eth2 10.80.4.3 30 0x2; if_go eth3 10.80.5.3 30 0x4; if_go eth4 10.80.6.3 30 0x8 ;;
  pe2) if_go eth1 10.80.3.4 10 0x1; if_go eth2 10.80.4.4 30 0x2; tunnel 1 1 dynamic "bandwidth 10000" "autoroute announce" ;;
  esac
  case $1 in pe*) echo "interface eth3"; echo " vrf forwarding red"; echo " ip address 10.82.$((($2+2)/3)).1 255.255.255.0" ;; esac
  if [ $IGP = isis ]; then echo "router isis"; echo " net 49.0001.0000.0000.000$2.00"; echo " hostname $1"; echo " is-type level-2-only"; echo " mpls traffic-eng level-2"
  else echo "router ospf 1"; echo " router-id 192.0.2.$2"; echo " mpls traffic-eng area 0"; fi
  echo " mpls traffic-eng router-id Loopback0"
  case $1 in pe*) cat <<Y
router bgp 65000
 timers bgp 3 9
 no bgp default ipv4-unicast
 neighbor 192.0.2.$((5-$2)) remote-as 65000
 neighbor 192.0.2.$((5-$2)) update-source Loopback0
 address-family vpnv4 unicast
  neighbor 192.0.2.$((5-$2)) activate
 exit-address-family
 address-family ipv4 vrf red
  redistribute connected
 exit-address-family
Y
  esac
  echo "end"
}
frr_cfg() {
  echo "hostname f"; echo "ip forwarding"; echo "interface eth1"; echo " ip address 10.80.6.5/24"
  echo " link-params"; echo "  enable"; echo "  metric 77"; echo "  max-bw 1.25e+07"; echo "  max-rsv-bw 5e+06"
  for i in 0 1 2 3 4 5 6 7; do echo "  unrsv-bw $i 2.5e+06"; done
  echo "  admin-grp 0x20"; echo " exit-link-params"
  if [ $IGP = isis ]; then
    echo " ip router isis 1"; echo " isis network point-to-point"; echo " isis hello-interval 1"; echo " isis hello-multiplier 4"
    echo "interface lo"; echo " ip address 192.0.2.5/32"; echo " ip router isis 1"; echo " isis passive"
    echo "router isis 1"; echo " net 49.0001.0000.0000.0005.00"; echo " is-type level-2-only"; echo " metric-style wide"
    echo " mpls-te on"; echo " mpls-te router-address 192.0.2.5"; echo " mpls-te export"
  else
    echo " ip ospf area 0"; echo " ip ospf network point-to-point"; echo " ip ospf hello-interval 1"; echo " ip ospf dead-interval 4"
    echo "interface lo"; echo " ip address 192.0.2.5/32"; echo " ip ospf area 0"
    echo "router ospf"; echo " ospf router-id 192.0.2.5"; echo " capability opaque"
    echo " mpls-te on"; echo " mpls-te router-address 192.0.2.5"; echo " mpls-te export"
  fi
}
start_go() { # NAME N
  mkdir -p /etc/te/$1
  [ -f /etc/te/$1/$1.cfg ] || go_cfg $1 $2 > /etc/te/$1/$1.cfg
  ip netns exec $1 bgprouter -config /etc/te/$1/$1.cfg >>/var/log/te-$1.log 2>&1 </dev/null &
  echo $! > /tmp/te-$1.pid
}
stop_go() {
  _p=$(cat /tmp/te-$1.pid); kill $_p 2>/dev/null
  _k=0; while kill -0 $_p 2>/dev/null && [ $_k -lt 30 ]; do sleep 1; _k=$((_k+1)); done
}
start_frr() {
  mkdir -p /etc/frr/f /var/run/frr/f /var/lib/frr/f /lib/frr/f
  frr_cfg > /etc/frr/f/frr.conf; echo "service integrated-vtysh-config" > /etc/frr/f/vtysh.conf
  chown -R frr:frr /etc/frr/f /var/run/frr /var/lib/frr
  for d in mgmtd zebra $IGPD; do ns f /usr/lib/frr/$d -d -N f </dev/null >/dev/null 2>&1 || bad "$d starts"; done
  sleep 2; vtysh -N f -f /etc/frr/f/frr.conf >/var/log/vtysh-f.log 2>&1 || { bad "FRR takes its configuration"; grep -v "^Waiting" /var/log/vtysh-f.log | head -8; }
}
teardown() {
  for r in pe1 pe2 p1 p2; do stop_go $r; done
  for r in pe1 p1 p2 pe2; do
    check "$r leaves no labels, labelled routes or tunnel devices after a clean stop" "! { ns $r ip -f mpls route show; ns $r ip route show table all | grep 'encap mpls'; ns $r ip -o link show | grep ': Tunnel'; } 2>/dev/null | grep ."
  done
  for f in /var/run/frr/f/*.pid; do kill $(cat $f) 2>/dev/null; done
  sleep 3
  for n in pe1 p1 p2 pe2 f h1 h2; do ip netns del $n; done
  rm -rf /etc/te /var/run/frr/f; rm -f /run/te-*.sock
}

# ---- what the checks look at
# tun ROUTER NUMBER: "up|down" and the next hops of its explicit route
tun() { gapi $1 /api/mpls/traffic-eng | jq -r --arg n Tunnel$2 '.tunnels[] | select(.name == $n) | [(if .up then "up" else "down" end), (.path.explicit_route // [])[]] | join(" ")'; }
hping() { ns h1 ping -c3 -i0.2 -W1 10.82.2.10; }
free() { gapi $1 /api/mpls/traffic-eng | jq -r --arg n $2 '.links[] | select(.name == $n) | .free_kbps[7]'; }

controlplane() {
  wait_for 60 "pe1's database has all five routers and twelve links" "[ \"\$(gapi pe1 /api/mpls/traffic-eng/topology | jq -c '.[0].nodes | [length, ([.[].links[]?] | length)]')\" = '[5,12]' ]"
  { gcli pe1 "show mpls traffic-eng topology"; vty f "show ip ospf neighbor"; vty f "show ip ospf mpls-te interface"; vty f "show ip ospf database opaque-area self-originate"; vty f "show isis neighbor"; vty f "show isis mpls-te interface"; vty f "show isis database detail f.00-00"; cat /var/log/vtysh-f.log; } > /tmp/topo-$IGP 2>&1
  [ "$fail" = 0 ] || sed 's/^/    | /' /tmp/topo-$IGP
  check "FRR's link: metric, colour, bandwidth" "gcli pe1 'show mpls traffic-eng topology' | grep -A3 'Intf Address:10.80.6.5' > /tmp/t && grep 'TE metric:77.*flags:0x20' /tmp/t && grep 'physical_bw: 100000 (kbps), max_reservable_bw_global: 40000' /tmp/t && grep 'bw\\[7\\] 20000' /tmp/t"
  if [ $IGP = isis ]; then
    wait_for 20 "FRR reads our links" "vty f 'show isis database detail' > /tmp/d && grep -iE 'Router ID: *192.0.2.1|192.0.2.1' /tmp/d && grep -iE 'Admin.*Group.*0x0*2' /tmp/d && grep -i 'Maximum Reservable.*1.25e+07' /tmp/d"
    wait_for 20 "and builds its TE database of them" "vty f 'show isis mpls-te database vertex' | grep -c '192.0.2' | grep -E '^ *[5-9]'"
  else
    wait_for 20 "FRR reads our links" "vty f 'show ip ospf database opaque-area adv-router 192.0.2.1' > /tmp/d && grep 'Router-Address: 192.0.2.1' /tmp/d && grep -iE 'class/color: 0x2' /tmp/d && grep -iE 'Reservable Bandwidth: 1.25e\\+07' /tmp/d"
    wait_for 20 "and builds its TE database of them" "vty f 'show ip ospf mpls-te database vertex' | grep -c '192.0.2' | grep -E '^ *[5-9]'"
  fi
  # a tunnel that came up over p2 before p1's adjacencies were there stays until it is asked to look again
  wait_for 30 "Tunnel1 is up over p1" "reopt; [ \"\$(tun pe1 1)\" = 'up 10.80.1.2 10.80.3.4 192.0.2.4' ] || [ \"\$(tun pe1 1)\" = 'up 10.80.1.2 10.80.3.4' ]"
  wait_for 30 "and the one back" "reopt; tun pe2 1 | grep '^up 10.80.3.2'"
  check "p1 has reserved its bandwidth" "[ \$(free p1 eth2) = 40000 ]"
  wait_for 20 "and the database says so everywhere" "gcli pe2 'show mpls traffic-eng topology' | grep -A4 'Intf Address:10.80.3.2' | grep 'bw\\[7\\] 40000'"
  check "show ip rsvp: hellos and refresh reduction with p1" "gcli pe1 'show ip rsvp neighbor' | grep -E '^10.80.1.2 .* yes +up'"
  check "show mpls traffic-eng tunnels brief" "gcli pe1 'show mpls traffic-eng tunnels brief' | grep -E 'Tunnel1 +192.0.2.4 +- +[^ ]+1 +up/up'"
  check "the tunnel is recorded" "gcli pe1 'show mpls traffic-eng tunnels Tunnel1' | grep 'Record   Route: 10.80'"

  gconf pe1 "ip explicit-path name south" "next-address 10.80.2.3" "next-address 10.80.4.4" >/dev/null
  # Tunnel2 first: two that ask for the last bandwidth at the same time get it in any order
  tunnel 2 4 "explicit name south" "bandwidth 60000" > /tmp/lines
  (IFS='
'; gconf pe1 $(cat /tmp/lines) >/dev/null)
  wait_for 20 "an explicit path" "tun pe1 2 | grep '^up 10.80.2.3 10.80.4.4'"
  { tunnel 3 4 dynamic "bandwidth 60000"; tunnel 4 4 dynamic "bandwidth 100" "affinity 0x2 mask 0x2"; } > /tmp/lines
  (IFS='
'; gconf pe1 $(cat /tmp/lines) >/dev/null)
  wait_for 20 "a tunnel that finds no bandwidth says so" "gcli pe1 'show mpls traffic-eng tunnels Tunnel3' | grep -i 'Reason.*bandwidth' && [ \"\$(tun pe1 3)\" = down ]"
  wait_for 20 "affinity: only links of colour 2" "tun pe1 4 | grep '^up 10.80.2.3 10.80.4.4'"
  gconf pe1 "interface Tunnel3" "tunnel mpls traffic-eng priority 3 3" >/dev/null
  wait_for 40 "priority 3 takes the bandwidth of a tunnel of priority 7" "tun pe1 3 | grep '^up'"
  gconf pe1 "no interface Tunnel3" "no interface Tunnel4" >/dev/null
  # Tunnel1 may have taken Tunnel2's links before p1 told that its own are free again
  wait_for 60 "without it the others are back" "reopt; tun pe1 1 | grep '^up' && tun pe1 2 | grep '^up'"
  wait_for 20 "and its state is gone" "! gcli p1 'show mpls traffic-eng tunnels brief' | grep Tunnel3 && ! gcli p2 'show mpls traffic-eng tunnels brief' | grep -E 'Tunnel[34]'"
  wait_for 30 "Tunnel1 is on its best path" "reopt; tun pe1 1 | grep '^up 10.80.1.2'"
}

traffic() {
  wait_for 60 "autoroute: pe1's route to pe2 has the tunnel's label" "ns pe1 ip route show 192.0.2.4 | grep 'encap mpls *[0-9]* via 10.80.1.2 dev eth1'"
  check "loopback to loopback" "ns pe1 ping -c3 -i0.2 -W1 -I 192.0.2.1 192.0.2.4"
  wait_for 90 "the VPN over the tunnels: h1 reaches h2" "hping"
  check "two labels in the VRF's route" "ns pe1 ip route show vrf red 10.82.2.0/24 | grep -E 'encap mpls *[0-9]+/[0-9]+ via 10.80.1.2'"
  l=$(ns pe1 ip route show 192.0.2.4 | grep -o 'mpls *[0-9]*' | tr -dc 0-9)
  seen pe1 eth1 mpls hping > /tmp/s1
  check "on the wire: label $l and the VPN's" "grep -E 'label $l,.*label [0-9]+,.*10.82.1.10 > 10.82.2.10: ICMP echo request' /tmp/s1"
  seen pe2 eth1 mpls hping > /tmp/s2
  check "p1 popped the outer one" "grep '10.82.1.10 > 10.82.2.10: ICMP echo request' /tmp/s2 && ! grep 'echo request' /tmp/s2 | grep -E 'label .*label '"
  check "traceroute from h1 gets to h2" "ns h1 traceroute -n -q1 -w2 10.82.2.10 | grep '10.82.2.10  '"
  gconf pe2 "interface Loopback9" "ip address 198.51.100.1 255.255.255.255" >/dev/null
  gconf pe1 "ip route 198.51.100.0 255.255.255.0 Tunnel2" >/dev/null
  wait_for 20 "a static route over Tunnel2" "ns pe1 ping -c2 -i0.2 -W1 -I 192.0.2.1 198.51.100.1"
  seen pe1 eth2 mpls "ns pe1 ping -c3 -i0.2 -W1 -I 192.0.2.1 198.51.100.1" > /tmp/s3
  check "takes the explicit path" "grep 'label.*192.0.2.1 > 198.51.100.1: ICMP echo request' /tmp/s3"

  echo "== $IGP: changes on running routers =="
  hping >/dev/null
  pinging "make before break: another bandwidth" 0 'gconf pe1 "interface Tunnel1" "tunnel mpls traffic-eng bandwidth 70000"; sleep 5'
  check "it has it" "[ \$(free p1 eth2) = 30000 ]"
  gconf pe1 "ip explicit-path name over-p2" "next-address 10.80.2.3" "next-address 10.80.4.4" "interface Tunnel2" "tunnel mpls traffic-eng bandwidth 100" >/dev/null
  sleep 10 # its old path is kept for some seconds, with the bandwidth
  pinging "make before break: another path" 0 'gconf pe1 "interface Tunnel1" "tunnel mpls traffic-eng path-option 5 explicit name over-p2"; sleep 6'
  check "it is on it" "tun pe1 1 | grep '^up 10.80.2.3'"
  pinging "and back" 0 'gconf pe1 "interface Tunnel1" "no tunnel mpls traffic-eng path-option 5"; sleep 6'
  wait_for 5 "over p1 again" "tun pe1 1 | grep '^up 10.80.1.2'"
  for b in ebpf-tc ebpf-xdp linux; do
    pinging "p1 with the forwarding backend $b" $([ $b = linux ] && echo 5 || echo 20) "gconf p1 'mpls forwarding backend $b'; sleep 3"
    check "forwards the tunnel" "hping"
  done
  # the global route falls back to the IGP's when the tunnel goes, at once
  ip netns exec pe1 ping -n -i 0.01 -w 60 -I 192.0.2.1 192.0.2.4 > /tmp/ping 2>&1 & g=$!
  sleep 1; gconf pe1 "interface Tunnel1" "shutdown" >/dev/null; sleep 3
  check "tunnel shut down: the route is the IGP's" "ns pe1 ip route show 192.0.2.4 | grep 'via 10.80.1.2' && ! ns pe1 ip route show 192.0.2.4 | grep mpls"
  gconf pe1 "interface Tunnel1" "no shutdown" >/dev/null
  wait_for 20 "and the tunnel's again" "ns pe1 ip route show 192.0.2.4 | grep 'encap mpls'"
  sleep 1; kill -INT $g; wait $g 2>/dev/null
  check "lost no more than 3 packets of 100 a second" "awk '/packets transmitted/ {exit !(\$1 - \$4 <= 3)}' /tmp/ping || { tail -3 /tmp/ping; false; }"

  echo "== $IGP: failures =="
  wait_for 20 "the VPN works" "hping"
  # without protection
  pinging "p1's link to pe2 fails, no protection: the head moves the tunnel" 400 'ns p1 ip link set eth2 down; sleep 6'
  check "it is on p2" "tun pe1 1 | grep '^up 10.80.2.3'"
  ns p1 ip link set eth2 up; sleep 8
  wait_for 40 "link back, reoptimized: over p1" "reopt; tun pe1 1 | grep '^up 10.80.1.2' && tun pe2 1 | grep '^up 10.80.3.2' && hping"
  # with it: both directions
  { echo "ip explicit-path name around"; echo "exclude-address 10.80.3.4"; tunnel 9 4 "explicit name around"; echo "interface eth2"; echo " mpls traffic-eng backup-path Tunnel9"; } > /tmp/lines
  (IFS='
'; gconf p1 $(cat /tmp/lines) >/dev/null)
  { echo "ip explicit-path name around"; echo "exclude-address 10.80.3.2"; tunnel 9 2 "explicit name around"; echo "interface eth1"; echo " mpls traffic-eng backup-path Tunnel9"; echo "interface Tunnel1"; echo " tunnel mpls traffic-eng fast-reroute"; } > /tmp/lines
  (IFS='
'; gconf pe2 $(cat /tmp/lines) >/dev/null)
  wait_for 30 "p1 and pe2 have backup tunnels ready" "gcli p1 'show mpls traffic-eng tunnels' | grep 'Tunnel9 (ready)' && gcli pe2 'show mpls traffic-eng tunnels' | grep 'Tunnel9 (ready)'"
  sleep 3
  pinging "the link fails again, protected" 15 'ns p1 ip link set eth2 down; sleep 8'
  wait_for 20 "the heads have moved the tunnels then" "tun pe1 1 | grep '^up 10.80.2.3' && tun pe2 1 | grep '^up 10.80.4.3'"
  ns p1 ip link set eth2 up; sleep 8
  wait_for 40 "back over p1" "reopt; tun pe1 1 | grep '^up 10.80.1.2' && tun pe2 1 | grep '^up 10.80.3.2' && hping"
  kill -9 $(cat /tmp/te-p1.pid)
  wait_for 40 "p1's process is killed: the tunnels go over p2" "tun pe1 1 | grep '^up 10.80.2.3' && hping"
  start_go p1 2
  wait_for 60 "p1 is back" "[ \$(gapi p1 /api/mpls/traffic-eng/topology | jq '(.[0].nodes | length)') = 5 ]"
  wait_for 40 "and used again" "reopt; tun pe1 1 | grep '^up 10.80.1.2' && hping"
}

# Tunnels and segment routing policies lead to the same next hop: a route with a policy's
# colour takes the policy, then the tunnel, then segment routing's own path.
policies() {
  echo "== $IGP: with a segment routing policy =="
  for x in "pe1 1" "p1 2" "p2 3" "pe2 4"; do
    gconf ${x% *} "segment-routing mpls" "connected-prefix-sid-map" "address-family ipv4" "192.0.2.${x#* }/32 index ${x#* } range 1" "$([ $IGP = isis ] && echo router isis || echo router ospf 1)" "segment-routing mpls" >/dev/null
  done
  red() { ns pe1 ip route show vrf red 10.82.2.0/24; }
  wait_for 40 "segment routing runs: pe1 knows pe2's SID" "gapi pe1 /api/segment-routing | jq -e '.prefix_sids[] | select(.prefix == \"192.0.2.4/32\" and .label == 16004)'"
  check "the VPN goes on over the tunnel" "red | grep -E 'encap mpls *$(ns pe1 ip route show 192.0.2.4 | grep -o 'mpls *[0-9]*' | tr -dc 0-9)/[0-9]+ via 10.80.1.2' && hping"
  gconf pe1 "route-map COLOUR permit 10" "set extcommunity color 10" "router bgp 65000" "address-family vpnv4 unicast" "neighbor 192.0.2.4 route-map COLOUR in" >/dev/null
  gconf pe1 "segment-routing traffic-eng" "segment-list name OVER-P2" "index 10 mpls label 16003" "index 20 mpls label 16004" \
    "policy SOUTH" "color 10 end-point ipv4 192.0.2.4" "candidate-paths" "preference 100" "explicit segment-list OVER-P2" >/dev/null
  wait_for 20 "the policy goes before the tunnel" "red | grep -E 'encap mpls *16004/[0-9]+ via 10.80.2.3 dev eth2'"
  seen pe1 eth2 mpls hping > /tmp/s4
  check "on the wire, over p2" "hping && grep -E 'label 16004,.*label [0-9]+,.*10.82.1.10 > 10.82.2.10: ICMP echo request' /tmp/s4"
  check "the route without a colour stays on the tunnel" "ns pe1 ip route show 192.0.2.4 | grep 'encap mpls *[0-9]* via 10.80.1.2'"
  pinging "the policy is shut down: the tunnel takes over" 3 'gconf pe1 "segment-routing traffic-eng" "policy SOUTH" "shutdown"; sleep 3'
  check "the VPN is on it" "red | grep 'via 10.80.1.2' && ! red | grep 'mpls *16004/'"
  pinging "the tunnel too: segment routing's path" 3 'gconf pe1 "interface Tunnel1" "shutdown"; sleep 4'
  check "the VPN is on it" "red | grep -E 'mpls *16004/[0-9]+ via 10.80.1.2'"
  pinging "all back" 3 'gconf pe1 "interface Tunnel1" "no shutdown" "segment-routing traffic-eng" "policy SOUTH" "no shutdown"; sleep 6'
  check "the VPN is on the policy" "red | grep -E 'mpls *16004/[0-9]+ via 10.80.2.3'"
  gconf pe1 "no segment-routing traffic-eng" >/dev/null
  wait_for 20 "without policies: the tunnel" "red | grep 'via 10.80.1.2' && ! red | grep 'mpls *16004/' && hping"
  for r in pe1 p1 p2 pe2; do gconf $r "no segment-routing mpls" >/dev/null; done
  wait_for 20 "no segment routing: its labels are gone" "! ns pe1 ip -f mpls route show | grep '^16'"
}

off() {
  gconf p1 "no mpls traffic-eng tunnels" >/dev/null
  wait_for 30 "no mpls traffic-eng tunnels on p1: tunnels avoid it, its links are gone from the database" "tun pe1 1 | grep '^up 10.80.2.3' && gapi p1 /api/mpls/traffic-eng | grep -E '\"enabled\": ?false'"
  # p1 was killed: the labels of that process stay for three minutes, as neighbors may use them
  wait_for 200 "and p1 has no label left" "! ns p1 ip -f mpls route show 2>/dev/null | grep ."
}

# ---- run
[ $MODE = mpls ] && {
  rc-service bgprouter stop >/dev/null 2>&1
  for m in mpls_router mpls_iptunnel mpls_gso vrf dummy veth; do modprobe $m 2>/dev/null; done
  [ -x $here/bgprouter ] && cp $here/bgprouter "$(command -v bgprouter)"
  addgroup -S frr 2>/dev/null; addgroup -S frrvty 2>/dev/null; adduser -S -D -H -G frr frr 2>/dev/null; addgroup frr frrvty 2>/dev/null
}
for IGP in ${IGPS:-ospf isis}; do
  echo "== $IGP =="
  case $IGP in isis) IGPD=isisd ;; ospf) IGPD=ospfd ;; esac
  rm -rf /etc/te; build
  start_go pe1 1; start_go p1 2; start_go p2 3; start_go pe2 4; start_frr
  for r in pe1 p1 p2 pe2; do wait_for 60 "$r started" "gcli $r 'show version'" || tail -5 /var/log/te-$r.log; done
  controlplane
  if [ $MODE = mpls ] || [ -d /proc/sys/net/mpls ]; then traffic; policies; else echo "  SKIP  $IGP: traffic: this kernel has no MPLS"; fi
  off
  teardown
  for r in pe1 p1 p2 pe2; do
    grep -E 'level=(ERROR)|panic|DATA RACE' /var/log/te-$r.log | head -5 | cut -c1-240 | sed 's/^/    /' > /tmp/errs
    if [ -s /tmp/errs ]; then bad "$IGP: no errors in $r's log"; cat /tmp/errs; else ok "$IGP: no errors in $r's log"; fi
    rm -f /var/log/te-$r.log
  done
done
if [ $MODE = mpls ]; then echo "INTERAS VM TEST DONE passed=$pass failed=$fail"; else echo "TE TEST DONE passed=$pass failed=$fail"; fi
