#!/bin/sh
# TI-LFA in the VM (run.sh), once with IS-IS and once with OSPFv2. s and pe1 are bgprouter,
# the others FRR:
#
#   h1 -- pe1 -- s ==br1== e -- h2      the ring s - e - d - c - b - s; every link costs
#                |         |            10, e - d costs 100
#                b -- c -- d
#
#   loopbacks 192.0.2.N and 2001:db8::N, SID index N and (IS-IS) 100+N:
#   pe1 1, s 2, d 3, e 4, c 5, b 6      VRF red: hosts 10.82.1.10 and 10.82.2.10
#
# When s loses its link to e, nobody can help as a loop-free alternate: even d still sends
# packets for e back through s. The repair is d's SID and d's adjacency SID for e. br1
# stands for a switch: its port to s down is a loss of carrier on s; ports that do not
# forward to each other are a failure that only BFD notices. b and c wait 2 s before their
# SPF, so a router that goes to its new path before them has its packets sent back.
# The loss is counted one way, at the receiver: the way back is up to FRR.
exec 2>&1
echo "=== INTERAS VM TEST START $(uname -r)"
here=$(dirname "$0")
pass=0; fail=0
ok() { echo "  PASS  $IGP: $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $IGP: $1"; fail=$((fail+1)); }
wait_for() { # SECONDS NAME COMMAND; fails when the check does
  _end=$(($(date +%s) + $1))
  while :; do
    if eval "$3" >/dev/null 2>&1; then ok "$2"; return 0; fi
    [ $(date +%s) -ge $_end ] && break; sleep 1
  done
  bad "$2"; echo "    command: $3"; eval "$3" 2>&1 | head -12 | sed 's/^/    /'; diag; return 1
}
check() { wait_for 0 "$1" "$2"; }
ns() { _n=$1; shift; ip netns exec "$_n" "$@"; }
gcli() { ns $1 bgprouter cli -a /run/ti-$1.sock -c "$2"; }
gconf() { _r=$1; shift; { echo "configure terminal"; for _l; do echo "$_l"; done; echo end; } | ns $_r bgprouter cli -a /run/ti-$_r.sock; }
vty() { vtysh -N $1 -c "$2"; }
diags=0
diag() {
  diags=$((diags+1)); [ $diags -le 3 ] || return 0
  { gcli s "show $SHOW fast-reroute 192.0.2.4"; gcli s "show $SHOW segment-routing"; gcli s "show mpls forwarding-table"; ns s ip route show; ns s ip -f mpls route show
    for r in s pe1; do grep -E 'level=(WARN|ERROR)' /var/log/ti-$r.log | tail -n 5 | cut -c1-240; done; } | sed 's/^/    | /'
  vty d "show mpls table" | head -20 | sed 's/^/    | d /'
}

link() { # NS_A IF_A NS_B IF_B
  ip link add tmpa type veth peer name tmpb
  ip link set tmpa netns $1 name $2; ip link set tmpb netns $3 name $4
  ns $1 ip link set $2 mtu 1600; ns $3 ip link set $4 mtu 1600
  ns $1 ip link set $2 up; ns $3 ip link set $4 up
}
port() { # NS IF: a port of the switch
  ip link add br1-$1 mtu 1600 type veth peer name tmpb; ip link set tmpb netns $1 name $2; ns $1 ip link set $2 mtu 1600; ns $1 ip link set $2 up
  ip link set br1-$1 master br1; ip link set br1-$1 up
}
N="pe1 s d e c b h1 h2"
build() {
  for n in $N; do
    ip netns add $n
    ns $n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
    ns $n ip link set lo up
    case $n in h*) ;; *) ns $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.tcp_l3mdev_accept=1 ;; esac
  done
  ip link add br1 mtu 1600 type bridge mcast_snooping 0; ip link set br1 up
  link pe1 eth1 s eth1; port s eth2; port e eth1; link s eth3 b eth1; link b eth2 c eth1; link c eth2 d eth1; link d eth2 e eth2
  link pe1 eth3 h1 eth0; link e eth3 h2 eth0
  for i in 1 2; do ns h$i ip addr add 10.82.$i.10/24 dev eth0; ns h$i ip route add default via 10.82.$i.1; done
  ns e ip link add red type vrf table 10; ns e ip link set red up; ns e ip link set eth3 master red
}
if_go() { # IF ADDR
  echo "interface $1"; echo " mtu 1600"; echo " ip address $2 255.255.255.0"
  if [ $IGP = isis ]; then
    echo " ip router isis"; echo " isis network point-to-point"; echo " isis hello-interval 3"; echo " isis hello-multiplier 4"; echo " isis metric 10"; echo " isis bfd"
  else
    echo " ip ospf 1 area 0"; echo " ip ospf network point-to-point"; echo " ip ospf hello-interval 3"; echo " ip ospf dead-interval 12"; echo " ip ospf cost 10"; echo " ip ospf bfd"
  fi
}
go_cfg() { # NAME N
  echo "hostname $1"; echo "router-id 192.0.2.$2"; echo "api socket /run/ti-$1.sock"; echo "ip routing"; echo "ipv6 unicast-routing"
  [ $1 = pe1 ] && { echo "vrf definition red"; echo " rd 65000:1"; echo " route-target both 65000:1"; }
  echo "interface Loopback0"; echo " ip address 192.0.2.$2 255.255.255.255"; echo " ipv6 address 2001:db8::$2/128"
  if [ $IGP = isis ]; then echo " ip router isis"; else echo " ip ospf 1 area 0"; fi
  if [ $1 = pe1 ]; then
    if_go eth1 10.80.1.1; echo "interface eth3"; echo " vrf forwarding red"; echo " ip address 10.82.1.1 255.255.255.0"
  else if_go eth1 10.80.1.2; if_go eth2 10.80.2.2; if_go eth3 10.80.3.2; fi
  echo "segment-routing mpls"; echo " connected-prefix-sid-map"
  echo "  address-family ipv4"; echo "   192.0.2.$2/32 index $2 range 1"
  [ $IGP = isis ] && { echo "  address-family ipv6"; echo "   2001:db8::$2/128 index 10$2 range 1"; }
  if [ $IGP = isis ]; then echo "router isis"; echo " net 49.0001.0000.0000.000$2.00"; echo " hostname $1"
  else echo "router ospf 1"; echo " router-id 192.0.2.$2"; fi
  echo " segment-routing mpls"
  [ $1 = pe1 ] && cat <<X
router bgp 65000
 no bgp default ipv4-unicast
 neighbor 192.0.2.4 remote-as 65000
 neighbor 192.0.2.4 update-source Loopback0
 address-family vpnv4 unicast
  neighbor 192.0.2.4 activate
 exit-address-family
 address-family ipv4 vrf red
  redistribute connected
 exit-address-family
X
  echo "end"
}
frr_cfg() { # NAME N, then IF ADDR COST...
  _name=$1 _num=$2; shift 2
  echo "hostname $_name"; echo "ip forwarding"; echo "ipv6 forwarding"
  while [ $# -gt 0 ]; do
    echo "interface $1"; echo " ip address $2/24"
    if [ $IGP = isis ]; then
      echo " ip router isis 1"; echo " ipv6 router isis 1"; echo " isis network point-to-point"; echo " isis hello-interval 3"; echo " isis hello-multiplier 4"; echo " isis metric $3"; echo " isis bfd"
    else echo " ip ospf area 0"; echo " ip ospf network point-to-point"; echo " ip ospf hello-interval 3"; echo " ip ospf dead-interval 12"; echo " ip ospf cost $3"; echo " ip ospf bfd"; fi
    shift 3
  done
  echo "interface lo"; echo " ip address 192.0.2.$_num/32"; echo " ipv6 address 2001:db8::$_num/128"
  if [ $IGP = isis ]; then echo " ip router isis 1"; echo " ipv6 router isis 1"; echo " isis passive"; else echo " ip ospf area 0"; fi
  if [ $IGP = isis ]; then
    echo "router isis 1"; echo " net 49.0001.0000.0000.000$_num.00"; echo " is-type level-2-only"; echo " metric-style wide"
    case $_name in b|c) echo " spf-delay-ietf init-delay 2000 short-delay 2000 long-delay 2000 holddown 5000 time-to-learn 5000" ;; esac
  else
    echo "router ospf"; echo " ospf router-id 192.0.2.$_num"; echo " capability opaque"; echo " router-info area"
  fi
  echo " segment-routing on"; echo " segment-routing global-block 16000 23999 local-block 5000 5999"; echo " segment-routing node-msd 8"
  echo " segment-routing prefix 192.0.2.$_num/32 index $_num"
  [ $IGP = isis ] && echo " segment-routing prefix 2001:db8::$_num/128 index 10$_num"
  [ $_name = e ] || return 0
  cat <<X
interface eth3 vrf red
 ip address 10.82.2.1/24
router bgp 65000
 bgp router-id 192.0.2.4
 no bgp default ipv4-unicast
 neighbor 192.0.2.1 remote-as 65000
 neighbor 192.0.2.1 update-source lo
 address-family ipv4 vpn
  neighbor 192.0.2.1 activate
 exit-address-family
router bgp 65000 vrf red
 bgp router-id 192.0.2.4
 address-family ipv4 unicast
  redistribute connected
  label vpn export auto
  rd vpn export 65000:2
  rt vpn both 65000:1
  export vpn
  import vpn
 exit-address-family
X
}
# uts NAME COMMAND: in the namespace, with a host name of its own, which IS-IS tells the others
uts() { _u=$1; shift; exec ip netns exec $_u unshare -u sh -c 'hostname $0; exec "$@"' $_u "$@"; }
start_go() { # NAME N
  mkdir -p /etc/ti/$1; go_cfg $1 $2 > /etc/ti/$1/$1.cfg
  uts $1 bgprouter -config /etc/ti/$1/$1.cfg >>/var/log/ti-$1.log 2>&1 </dev/null &
  echo $! > /tmp/ti-$1.pid
}
stop_go() {
  _p=$(cat /tmp/ti-$1.pid); kill $_p 2>/dev/null
  _k=0; while kill -0 $_p 2>/dev/null && [ $_k -lt 30 ]; do sleep 1; _k=$((_k+1)); done
}
start_frr() { # as frr_cfg
  ns $1 sysctl -qw net.mpls.platform_labels=100000
  for i in lo eth1 eth2; do ns $1 sysctl -qw net.mpls.conf.$i.input=1; done
  mkdir -p /etc/frr/$1 /var/run/frr/$1 /var/lib/frr/$1 /lib/frr/$1
  frr_cfg "$@" > /etc/frr/$1/frr.conf; echo "service integrated-vtysh-config" > /etc/frr/$1/vtysh.conf
  chown -R frr:frr /etc/frr/$1 /var/run/frr /var/lib/frr
  for d in mgmtd zebra ${IGPD} bfdd bgpd; do (uts $1 /usr/lib/frr/$d -d -N $1 --log file:/var/log/frr-$1-$d.log --log-level info) </dev/null >/dev/null 2>&1 || bad "$d starts in $1"; done
  sleep 2; vtysh -N $1 -f /etc/frr/$1/frr.conf >/var/log/vtysh-$1.log 2>&1 || { bad "FRR takes the configuration of $1"; grep -v "^Waiting\|processing failure" /var/log/vtysh-$1.log | head -8; }
}
teardown() {
  for r in pe1 s; do stop_go $r; done
  check "s leaves no labels after a stop" "! ns s ip -f mpls route show | grep ."
  for r in d e c b; do for f in /var/run/frr/$r/*.pid; do kill $(cat $f) 2>/dev/null; done; done
  sleep 3
  # the kernel takes a namespace's links away later: the next network has the same names
  for x in s e; do ip link del br1-$x; done
  for n in $N; do ip netns del $n; done
  ip link del br1; rm -rf /etc/ti; for r in d e c b; do rm -rf /var/run/frr/$r; done; rm -f /run/ti-*.sock
}

# ---- measuring
COUNT=1200 # packets, one per timer tick of the kernel or 10 ms
silent() { for x in s e; do ip link set br1-$x type bridge_slave isolated $1; done; }
arrivals() { # NS FILE FILTER...: starts a capture of what arrives
  _ns=$1 _f=$2; shift 2
  ip netns exec $_ns tcpdump -p -ln -tt -Q in "$@" > $_f 2>$_f.err &
  caps="$caps $!"
}
# missing FILE: the time without packets, the longest hole and its start, in ms. ping sends
# them further apart than it is told, so the captured times say how far.
missing() {
  sed -nE 's/^([0-9.]+) .* seq ([0-9]+).*/\1 \2/p' $1 | awk -v n=$COUNT '
    {s[$2]=1; if (!f) {f=$2; t=$1}; l=$2; u=$1}
    END {if (l <= f) {print 99999, 99999, 0; exit}; d=1000*(u-t)/(l-f)
      for (i=1; i<=n; i++) if (i in s) run=0; else {m++; if (++run > max) {max=run; at=i-run}}; printf "%d %d %d\n", m*d, max*d, at*d}'
}
# measure NAME carrier|far|silent: three flows while br1 fails (far: only e loses the carrier);
# sets lv (VPN from pe1: s swaps labels), l4 and l6 (s's own packets to e), the ms lost
measure() {
  caps=
  arrivals h2 /tmp/av -i eth0 'icmp[icmptype] == icmp-echo and src 10.82.1.10'
  arrivals e /tmp/a4 -i any 'icmp[icmptype] == icmp-echo and dst 192.0.2.4'
  arrivals e /tmp/a6 -i any 'icmp6 and ip6[40] == 128 and dst 2001:db8::4'
  _w=0; until [ $(cat /tmp/av.err /tmp/a4.err /tmp/a6.err | grep -c "listening on") = 3 ] || [ $_w -ge 60 ]; do sleep 0.5; _w=$((_w+1)); done
  [ $_w -le 4 ] || echo "    the captures took $((_w/2)) s to start"
  ip netns exec h1 ping -n -q -i 0.01 -c $COUNT -W 1 10.82.2.10 >/dev/null 2>&1 & p1=$!
  ip netns exec s ping -n -q -i 0.01 -c $COUNT -W 1 -I 192.0.2.2 192.0.2.4 >/dev/null 2>&1 & p2=$!
  [ $IGP = isis ] && { ip netns exec s ping -n -q -i 0.01 -c $COUNT -W 1 -I 2001:db8::2 2001:db8::4 >/dev/null 2>&1 & p3=$!; }
  watch_on
  sleep 2
  case $2 in silent) silent on ;; far) ip link set br1-e down ;; *) ip link set br1-s down ;; esac
  _t0=$(cut -d" " -f1 /proc/uptime) _at=$(date +%H:%M:%S); sample & sampler=$!
  sleep 1.4; gcli s "show ip route 192.0.2.4" > /tmp/during; ns s ip -f mpls route show 16004 > /tmp/during.mpls
  wait $p1 $p2 $p3; kill $sampler; wait $sampler 2>/dev/null; sleep 1; watch_off; kill $caps 2>/dev/null; wait $caps 2>/dev/null; p3=
  set -- "$1" $(missing /tmp/av) $(missing /tmp/a4) $(missing /tmp/a6); lv=$2 l4=$5 l6=$8
  [ $IGP = isis ] || l6=$l4
  echo "    $1: ms lost: VPN $lv (longest hole $3 from $4), s to e $l4 ($6 from $7)$([ $IGP = isis ] && echo ", IPv6 $l6 ($9 from ${10})")"
  [ $IGP = isis ] || set -- "$1" $2 $3 $4 $5 $6 $7 0 0 0
  for _h in "$3 $4" "$6 $7" "$9 ${10}"; do # 2 s after the start of the flows something fails, not before
    [ ${_h% *} -eq 0 ] || [ ${_h% *} -lt 100 ] || [ ${_h#* } -ge 1500 ] || { bad "$1: the traffic flows before the failure"; { evidence; cat /tmp/samples; ns s ip neigh; ns s ip route; tail -n 15 /var/log/ti-s.log | cut -c1-200; } | sed 's/^/    | /'; break; }
  done
  _d=$(sed -n 's/^\([0-9]*\) packets* dropped by kernel.*/\1/p' /tmp/av.err /tmp/a4.err /tmp/a6.err | awk '{n+=$1} END {print n+0}')
  [ $_d = 0 ] || bad "$1: the captures saw every packet ($_d dropped)"
  alive > /tmp/alive || { bad "FRR's daemons are all alive"; sed 's/^/    | /' /tmp/alive | cut -c1-240; }
}
# what the kernels of the routers changed, as they say it themselves, and whether this machine
# stood still: a loop that only sleeps and reads the clock
watch_on() {
  watchers=
  for _r in s b c d; do for _f in inet mpls; do
    ip netns exec $_r ip -ts -f $_f monitor route > /tmp/mon.$_r.$_f 2>&1 & watchers="$watchers $!"
  done; done
  { while :; do
      read -r _u _x < /proc/uptime; awk -v u=$_u 'NR == 1 {print u, $9}' /proc/stat; sleep 0.1
    done; } > /tmp/beat & watchers="$watchers $!"
}
watch_off() { kill $watchers 2>/dev/null; wait $watchers 2>/dev/null; }
evidence() { # after a check that failed; times are seconds after the failure
  awk -v t=$_t0 'NR > 1 && $1 - p > 0.5 {printf "stood still for %.1f s until %+.1f s (stolen %d ticks)\n", $1 - p, $1 - t, $2 - s} {p=$1; s=$2} END {print NR, "beats"}' /tmp/beat
  for _r in s b c d; do for _f in inet mpls; do
    awk -v r=$_r '/^\[/ {split($0, a, /[]T:.]/); at=a[2] ":" a[3] ":" a[4] "." substr(a[5], 1, 3); sub(/^\[[^]]*\] */, "")} /192.0.2.[34] |^(Deleted )?(16003|16004|50[0-9][0-9]) / {print at, r ": " $0}' /tmp/mon.$_r.$_f
  done; done | sort | head -60
  echo "failure at $_at"
}
sample() { # how the routers forward, whenever that changes
  : > /tmp/samples; rm -f /tmp/was
  while :; do
    { ns s ip route show 192.0.2.4; for _r in s b c d; do ns $_r ip -f mpls route show 16004 | sed "s/^/$_r: /"; done; gcli s "show bfd peers" | grep -ciw up; } 2>&1 | tr -s ' ' > /tmp/now
    cmp -s /tmp/now /tmp/was || { awk -v t=$_t0 '{printf "+%.1f s\n", $1 - t}' /proc/uptime; cat /tmp/now; } >> /tmp/samples
    cp /tmp/now /tmp/was; sleep 0.2
  done
}
alive() { # every FRR daemon still runs
  _a=0
  for _r in d e c b; do for _d in zebra $IGPD bfdd bgpd; do
    kill -0 $(cat /var/run/frr/$_r/$_d.pid) 2>/dev/null || { echo "$_d of $_r is gone"; tail -n 40 /var/log/frr-$_r-$_d.log; _a=1; }
  done; done
  return $_a
}
less() { [ $lv -le $1 ] && [ $l4 -le $1 ] && [ $l6 -le $1 ]; }
more() { [ $lv -ge $1 ] && [ $l4 -ge $1 ] && [ $l6 -ge $1 ]; }
ready() { ns s ip route show 192.0.2.4 | grep 'dev eth2' && ns s ip -f mpls route show 16004 | grep 'dev eth2' && ns h1 ping -c2 -i0.2 -W1 10.82.2.10; }
heal() { ip link set br1-s up; ip link set br1-e up; silent off; wait_for 90 "$1: the link is used again" ready; sleep 6; }
FRR() { gcli s "show $SHOW fast-reroute 192.0.2.4" | tr -s '\n ' '  '; }

# lost NAME MS WHAT HOW: measure WHAT HOW, at most MS may be lost
lost() {
  measure "$3" $4
  check "$1" "less $2" || { evidence; cat /tmp/samples; tail -n 15 /var/log/ti-s.log | cut -c1-200; } | sed 's/^/    | /'
}
avoid() { # the failures, with microloop avoidance
  lost "at most 0.2 s of traffic lost" 200 "carrier lost, TI-LFA and microloop avoidance" carrier
  check "s's routes were on the repair path meanwhile" "grep -E '16003' /tmp/during"
  check "and so were labelled packets" "grep -E 'as to 16003/[0-9]+ .*dev eth3' /tmp/during.mpls"
  check "after the delay they are on the new path" "ns s ip route show 192.0.2.4 | grep -E 'encap mpls *16004 .*dev eth3' && ns s ip -f mpls route show 16004 | grep 'as to 16004 .*dev eth3'"
  heal "carrier"
  wait_for 20 "the repair is back" "FRR | grep 'TI-LFA segments: $1, $1-$2'"
  lost "e's link state or BFD (0.9 s) starts the repair, at most 0.4 s more lost" 1300 "carrier lost at e's end only" far
  check "far end: the routes were on the repair path meanwhile" "grep -E '16003' /tmp/during"
  heal "far end"
  wait_for 20 "far end: the repair is back" "FRR | grep 'TI-LFA segments: $1, $1-$2'"
  lost "at most the detection time of BFD (0.9 s) and 0.4 s lost" 1300 "failure behind the switch, BFD" silent
  heal "BFD"
}

run() {
  gconf s "$1" "$2" >/dev/null
  sleep 3
  check "loop-free alternates only: nobody can repair" "FRR | grep 'no repair path'"
  measure "carrier lost, no TI-LFA" carrier
  check "the traffic waits for the others (precondition: more than 1 s)" "more 1000"
  heal "no TI-LFA"

  gconf s "$1" "$3" >/dev/null
  wait_for 20 "TI-LFA: the repair goes to $4, then over its link to e" "FRR | grep 'TI-LFA segments: $4, $4-$5'"
  gcli s "show $SHOW fast-reroute 192.0.2.4" | sed 's/^/    /'
  check "through b, with d's SID" "FRR | grep -E 'via 10.80.3.6, eth3, label 16003/[0-9]+'"
  measure "carrier lost, TI-LFA" carrier
  sed 's/^/    | /' /tmp/samples; tail -n 12 /var/log/ti-s.log | cut -c1-200 | sed 's/^/    | /'
  check "without microloop avoidance s is on the new path before b (precondition)" "more 1000"
  heal "TI-LFA"

  gconf s "$1" "microloop avoidance protected" "microloop avoidance rib-update-delay 5000" >/dev/null
  wait_for 20 "the repair is there again" "FRR | grep 'TI-LFA segments: $4, $4-$5'"
  for _i in $(seq ${REPEAT:-1}); do avoid "$4" "$5"; done

  gconf s "$1" "no $3" >/dev/null
  wait_for 20 "no TI-LFA: no repair path" "FRR | grep 'no repair path'"
}

# ---- run
rc-service bgprouter stop >/dev/null 2>&1
# The captures go to memory: while a busy host keeps the VM's disk waiting, tcpdump waits with
# its file, the kernel drops what it does not read, and that looks like seconds of lost traffic.
mount -t tmpfs tmpfs /tmp || exit 1
for m in mpls_router mpls_iptunnel mpls_gso vrf dummy veth bridge; do modprobe $m 2>/dev/null; done
[ -x $here/bgprouter ] && cp $here/bgprouter "$(command -v bgprouter)"
addgroup -S frr 2>/dev/null; addgroup -S frrvty 2>/dev/null; adduser -S -D -H -G frr frr 2>/dev/null; addgroup frr frrvty 2>/dev/null
REPEAT=$(sed -n 's/^repeat=//p' $here/scenarios) # "run.sh repeat=10 ospf": look for what is rare
IGPS=$(grep -xE 'isis|ospf' $here/scenarios | tr '\n' ' ') # "run.sh isis": that one only
for IGP in ${IGPS:-isis ospf}; do
  echo "== $IGP =="
  case $IGP in isis) IGPD=isisd SHOW=isis ;; ospf) IGPD=ospfd SHOW="ip ospf" ;; esac
  rm -rf /etc/ti; build
  start_go pe1 1; start_go s 2
  start_frr d 3 eth1 10.80.5.3 10 eth2 10.80.6.3 100
  start_frr e 4 eth1 10.80.2.4 10 eth2 10.80.6.4 100
  start_frr c 5 eth1 10.80.4.5 10 eth2 10.80.5.5 10
  start_frr b 6 eth1 10.80.3.6 10 eth2 10.80.4.6 10
  wait_for 120 "h1 reaches h2 through the VPN, s forwards by label" ready
  # not in the configuration they start with: ospfd 10.2.1 crashes when it gets segment
  # routing LSAs before its first SPF run
  [ $IGP = ospf ] && for r in b c; do vtysh -N $r -c "configure terminal" -c "router ospf" -c "timers throttle spf 2000 2000 5000"; done
  sleep 5
  if [ $IGP = isis ]; then run "router isis" "fast-reroute per-prefix level-2 all" "fast-reroute ti-lfa level-2" d e
  else run "router ospf 1" "fast-reroute per-prefix enable prefix-priority low" "fast-reroute per-prefix ti-lfa" 192.0.2.3 192.0.2.4; fi
  teardown; rm -f /var/log/frr-*.log
  for r in pe1 s; do
    grep -E 'level=(ERROR)|panic|DATA RACE' /var/log/ti-$r.log | head -5 | cut -c1-240 | sed 's/^/    /' > /tmp/errs
    if [ -s /tmp/errs ]; then bad "no errors in $r's log"; cat /tmp/errs; else ok "no errors in $r's log"; fi
    rm -f /var/log/ti-$r.log
  done
done
echo "INTERAS VM TEST DONE passed=$pass failed=$fail"
