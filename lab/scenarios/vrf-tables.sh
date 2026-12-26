#!/bin/bash
# Scenario: VRF table numbers. A VRF without "table N" gets a kernel table, a conntrack
# zone and a packet mark from the router. All parts of the router must agree on that
# number when VRFs before it in the configuration come and go, when the configuration is
# replaced, and when the daemon restarts beside the kernel state of the previous one.
#
#   a, b, d  192.168.1.0/24 behind lana, lanb, land: the same subnet in every VRF
#   c        10.50.0.0/24 behind lanc; leaks routes to and from b
#   glob     10.9.0.0/24 behind lang, global table; policy routed ("set vrf") to
#            10.7.0.10 in one of the VRFs
#   inet     198.51.100.10 behind wan0; every VRF is NATed to wan0
#
# A TCP connection from c through NAT runs during all of it. Runs inside a bgplab-qa
# container: lab/scenarios/run.sh vrf-tables.
cd "$(dirname "$0")" || exit 1
. ./lib.sh

ip link set lo up
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
veth wan0 inet; veth lang glob
nsx inet ip addr add 203.0.113.1/24 dev eth0
nsx inet ip addr add 198.51.100.10/32 dev lo
nsx glob ip addr add 10.9.0.10/24 dev eth0; nsx glob ip route add default via 10.9.0.1
for v in a b c d; do
  veth lan$v h$v
  net=192.168.1; [ $v = c ] && net=10.50.0
  nsx h$v ip addr add $net.10/24 dev eth0; nsx h$v ip route add default via $net.1
  nsx h$v ip addr add 10.7.0.10/32 dev lo   # only a route of the VRF leads here
  nsx h$v socat TCP-LISTEN:80,fork,reuseaddr SYSTEM:"read l; echo host-$v" 2>/dev/null &
done
nsx inet socat TCP-LISTEN:80,fork,reuseaddr SYSTEM:'read l; echo inet peer=$SOCAT_PEERADDR' 2>/dev/null &
nsx inet socat TCP-LISTEN:5000,fork,reuseaddr EXEC:cat 2>/dev/null &

# conf PBR-VRF VRF...: the configuration with these VRFs in this order
conf() {
  local pbr=$1 v gw; shift
  printf 'hostname vt\nrouter-id 203.0.113.2\n'
  for v in "$@"; do
    echo "vrf definition ${v%=*}"
    case $v in *=*) echo " table ${v#*=}" ;; esac
    case $v in b*|c*) printf ' route-target export 65000:1\n route-target import 65000:1\n' ;; esac
  done
  printf '!\ninterface wan0\n ip address 203.0.113.2 255.255.255.0\n ip nat outside\n'
  printf 'interface lang\n ip address 10.9.0.1 255.255.255.0\n ip policy route-map TO-VRF\n'
  for v in "$@"; do v=${v%=*}
    gw=192.168.1; [ "$v" = c ] && gw=10.50.0
    printf 'interface lan%s\n vrf forwarding %s\n ip address %s.1 255.255.255.0\n ip nat inside\n' $v $v $gw
  done
  printf '!\nip access-list extended TO-LAB\n permit ip any 10.7.0.0 0.0.0.255\n'
  printf 'route-map TO-VRF permit 10\n match ip address TO-LAB\n set vrf %s\n!\n' "$pbr"
  printf 'access-list 1 permit any\nip route 0.0.0.0 0.0.0.0 203.0.113.1\n'
  for v in "$@"; do v=${v%=*}
    gw=192.168.1; [ "$v" = c ] && gw=10.50.0
    echo "ip route vrf $v 0.0.0.0 0.0.0.0 wan0 203.0.113.1 nexthop-vrf default"
    echo "ip route vrf $v 10.9.0.0 255.255.255.0 lang nexthop-vrf default"
    echo "ip route vrf $v 10.7.0.0 255.255.255.0 $gw.10"
    echo "ip nat inside source list 1 interface wan0 vrf $v overload"
  done
}
start() { bgprouter -config /tmp/router.conf >>/tmp/router.log 2>&1 & pid=$!; wait_router; }
stop() { kill "-$1" $pid; wait $pid 2>/dev/null; }
replace() { ! cli -c "configure replace $1 force" 2>&1 | tee /tmp/replace.out | grep '^%' | grep -v 'differs from the saved'; }
table() { ip -d -j link show "$1" | jq -r '.[0].linkinfo.info_data.table'; }
tables() { for v in "$@"; do printf '%s=%s ' "$v" "$(table "$v")"; done; echo; }
out() { nsx "h$1" curl --http0.9 -s -m 3 http://198.51.100.10/ | grep -qx "inet peer=203.0.113.2"; }
pbr() { nsx glob curl --http0.9 -s -m 3 http://10.7.0.10/ | grep -qx "host-$1"; }
leak() { nsx "h$1" curl --http0.9 -s -m 3 "http://$3/" | grep -qx "host-$2"; }
# agree VRF...: the ip rules of NAT look up exactly the tables of these VRFs' devices, and
# each of those tables has the VRF's subnet
agree() {
  local v want got
  want=$(for v in "$@"; do table "$v"; done | sort -n | xargs)
  got=$(ip rule show pref 990 | sed 's/.*lookup //' | xargs -n1 | sort -n | xargs)
  [ "$want" = "$got" ] || { echo "devices $want, rules $got"; return 1; }
  for v in "$@"; do ip route show table "$(table "$v")" | grep -q "dev lan$v " || { echo "no lan$v in the table of $v"; return 1; }; done
}
conn() { local n; n=$(grep -c line /tmp/conn.log); sleep 1.5; [ "$(grep -c line /tmp/conn.log)" -gt "$n" ]; }
# works WHAT PBR-VRF VRF...
works() {
  local what=$1 p=$2 v; shift 2
  echo "    tables: $(tables "$@")"
  check "$what: devices, routes and NAT rules use the same tables" agree "$@"
  for v in "$@"; do wait_for 8 "$what: $v reaches the internet through NAT" out $v; done
  wait_for 5 "$what: the global LAN reaches $p by policy routing" pbr $p
  case " $* " in *" b "*) check "$what: b reaches c's host by a leaked route" leak b c 10.50.0.10 ;; esac
  check "$what: the old connection from c goes on" conn
}
trap '[ "$fail" = 0 ] || { echo "---- router log"; grep -E "level=(WARN|ERROR)" /tmp/router.log | tail -20; echo "---- rules"; ip rule; echo "---- vrfs"; ip -d link show type vrf | grep -E "vrf|^[0-9]"; echo "---- nft"; nft list ruleset | grep -E "zone|mark"; }' EXIT

section "three VRFs"
conf b a b c >/tmp/router.conf
start || { cat /tmp/router.log; exit 1; }
cat >/tmp/conn.sh <<'EOF'
exec 3<>/dev/tcp/198.51.100.10/5000 || exit 1
i=0
while echo "line $i" >&3; do read -t 3 -r l <&3 && echo "$l"; i=$((i+1)); sleep 0.2; done
EOF
wait_for 15 "c reaches the internet" out c
nsx hc bash /tmp/conn.sh >/tmp/conn.log 2>&1 &
sleep 1
works "at the start" b a b c
tb=$(table b); tc=$(table c)

section "the first VRF is removed"
remove_a() {
  ! cfg "no ip nat inside source list 1 interface wan0 vrf a overload" "no ip route vrf a 0.0.0.0 0.0.0.0 wan0 203.0.113.1 nexthop-vrf default" \
    "no ip route vrf a 10.9.0.0 255.255.255.0 lang nexthop-vrf default" "no ip route vrf a 10.7.0.0 255.255.255.0 192.168.1.10" \
    "interface lana" "no vrf forwarding" exit "no vrf definition a" 2>&1 | tee /tmp/remove.out | grep '^%' | grep -v 'write memory\|address(es) removed'
}
check "no vrf definition a, by hand" remove_a
check "the device of a is gone" sh -c '! ip link show a'
works "without a" b b c
check "b and c keep their tables" [ "$(table b) $(table c)" = "$tb $tc" ]

section "a VRF is removed and another added in one change"
conf d c d >/tmp/n.conf
check "the configuration is replaced" replace /tmp/n.conf
works "c and d" d c d
check "c keeps its table" [ "$(table c)" = "$tc" ]
td=$(table d)

section "the order of the VRFs changes"
conf c d b c >/tmp/n.conf
check "the configuration is replaced" replace /tmp/n.conf
works "d, b and c" c d b c
check "c and d keep their tables" [ "$(table c) $(table d)" = "$tc $td" ]

section "the daemon restarts beside the kernel state of the previous process"
check "the configuration is saved" sh -c '! bgprouter cli -c "write memory" | grep "^%"'
was=$(tables d b c)
stop KILL; start
works "after a crash" c d b c
check "after a crash the tables are the same" [ "$(tables d b c)" = "$was" ]
stop TERM; start
works "after a restart" c d b c
check "after a restart c keeps its table" [ "$(table c)" = "$tc" ]
# an older version left no file with the numbers: the devices in the kernel tell
stop KILL; rm -f /run/bgprouter/api.sock.vrfs; start
works "after a crash of an older version" c d b c
check "without the file the tables are the same" [ "$(tables d b c)" = "$was" ]

section "a table number typed by the operator"
conf c "b=$td" d c >/tmp/n.conf
check "table $td, which d has, for b" replace /tmp/n.conf
works "b with d's number" c b d c
check "b has the table asked for, d another one" sh -c "[ $(table b) = $td ] && [ $(table d) != $td ]"

section "router health"
check "no route of a former VRF's table is taken for one that something else removed" sh -c '! grep "removed from the kernel by something else" /tmp/router.log'
check "no ERROR in the router log" sh -c '! grep -q level=ERROR /tmp/router.log'
summary
