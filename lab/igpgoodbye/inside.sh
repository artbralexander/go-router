#!/bin/bash
# Runs in the container of lab/igpgoodbye/verify.sh. Triangles side by side, one for each
# protocol and network type, every node a network namespace:
#
#   fa (FRR) ---- go (bgprouter) ---- fb (FRR)     the way of the traffic from fa to fb
#     `------------ cost 100 ----------'           the way that is left when go stops
#
# go is stopped in order, while its links stay up: nothing but its goodbye, or the dead and
# hold timers (40 s and 30 s), tells FRR. The outage is the longest gap between answers of a
# ping every 20 ms.
#
# In the triangles "*-fast" fa is a bgprouter too, with fast reroute and microloop avoidance,
# and the answers always go the direct way: the goodbye alone has to start the repair and the
# wait, so hardly anything is lost. The captures and logs are in memory: a busy disk of the
# machine would look like an outage.
mount -t tmpfs tmpfs /tmp
. /lib.sh
labs=${LABS:-ospf-p2p ospf-lan ospf6-p2p ospf6-lan isis-p2p isis-lan ospf-fast ospf6-fast isis-fast}
cat >/tmp/f.sh <<'X'
h() { local n=$1; shift; ip netns exec "$n" "$@"; }
v() { vtysh --vty_socket "/run/$1" -c "$2"; }
dst() { case $1 in ospf6*) echo 2001:db8:76::2;; *) echo 10.76.255.2;; esac; }
src() { case $1 in ospf6*) echo 2001:db8:76::1;; *) echo 10.76.255.1;; esac; }
fast() { [ "${1#*-}" = fast ]; }
over() { ip netns exec "$1-fa" ip route get "$(dst "$1")" from "$(src "$1")" | grep -q "dev $2 "; }
back() { fast "$1" && return 0; ip netns exec "$1-fb" ip route get "$(src "$1")" from "$(dst "$1")" | grep -q "dev $2 "; }
X
. /tmp/f.sh; export BASH_ENV=/tmp/f.sh

frr() { # NAME LAB ID: eth0 leads to go, eth1 to the other FRR
  local n=$1 lab=$2 id=$3 d net=point-to-point
  [ "${lab#*-}" = lan ] && net=broadcast
  mkdir -p "/run/$n"
  {
    echo "hostname $n"
    for i in lo eth0 eth1; do
      echo "interface $i"
      case $lab in
      ospf-*) echo " ip ospf area 0"; [ $i = lo ] || echo " ip ospf network $net"; [ $i = eth1 ] && echo " ip ospf cost 100"; fast $lab && [ $i = eth0 ] && echo " ip ospf cost 200" ;;
      ospf6-*) echo " ipv6 ospf6 area 0"; [ $i = lo ] || echo " ipv6 ospf6 network $net"; [ $i = eth1 ] && echo " ipv6 ospf6 cost 100"; fast $lab && [ $i = eth0 ] && echo " ipv6 ospf6 cost 200" ;;
      isis-*) echo " ip router isis X"; [ $i != lo ] && [ $net = point-to-point ] && echo " isis network point-to-point"; [ $i = eth1 ] && echo " isis metric 100"; fast $lab && [ $i = eth0 ] && echo " isis metric 200" ;;
      esac
    done
    case $lab in
    ospf-*) echo "router ospf"; echo " ospf router-id 10.76.255.$id" ;;
    ospf6-*) echo "router ospf6"; echo " ospf6 router-id 10.76.255.$id" ;;
    isis-*) echo "router isis X"; echo " net 49.0001.0000.0000.000$id.00"; echo " is-type level-2-only" ;;
    esac
  } >"/run/$n/frr.conf"
  chown -R frr:frr "/run/$n"
  case $lab in ospf-*) d=ospfd;; ospf6-*) d=ospf6d;; *) d=isisd;; esac
  for d in zebra $d; do
    h "$n" "/usr/lib/frr/$d" -d -N "$n" -i "/run/$n/$d.pid" --vty_socket "/run/$n" -z "/run/$n/zserv.api" -f "/run/$n/frr.conf" 2>/dev/null
  done
}

router() { # LAB [fa]: go, or fa with fast reroute
  local lab=$1 n=$1-${2:-go} id=3 net=point-to-point i cost=10
  [ "${lab#*-}" = lan ] && net=broadcast
  mkdir -p "/run/$n"
  {
    [ -n "$2" ] && id=1
    echo "hostname $n"; echo "router-id 10.76.255.$id"; echo "api socket /run/$n/api.sock"
    if [ -n "$2" ]; then
      echo "interface Loopback0"; echo " ip address 10.76.255.1 255.255.255.255"; echo " ipv6 address 2001:db8:76::1/128"
      case $lab in ospf-*) echo " ip ospf 1 area 0.0.0.0" ;; ospf6-*) echo " ipv6 ospf 1 area 0.0.0.0" ;; *) echo " ip router isis" ;; esac
    fi
    for i in 0 1; do
      echo "interface eth$i"
      if [ -z "$2" ]; then echo " ip address 10.76.1$i.3 255.255.255.0"; echo " ipv6 address 2001:db8:76:1$i::3/64"
      else echo " ip address 10.76.1$((2 * i)).1 255.255.255.0"; echo " ipv6 address 2001:db8:76:1$((2 * i))::1/64"; [ $i = 1 ] && cost=100; fi
      case $lab in
      ospf-*) echo " ip ospf 1 area 0.0.0.0"; echo " ip ospf network $net"; echo " ip ospf cost $cost" ;;
      ospf6-*) echo " ipv6 ospf 1 area 0.0.0.0"; echo " ipv6 ospf network $net"; echo " ipv6 ospf cost $cost" ;;
      isis-*) echo " ip router isis"; echo " isis network $net"; echo " isis metric $cost" ;;
      esac
    done
    case $lab in
    ospf-*) echo "router ospf 1" ;;
    ospf6-*) echo "ipv6 router ospf 1" ;;
    isis-*) echo "router isis"; echo " net 49.0001.0000.0000.000$id.00"; echo " is-type level-2-only" ;;
    esac
    if [ -n "$2" ]; then
      case $lab in isis-*) echo " fast-reroute per-prefix level-2 all" ;; *) echo " fast-reroute per-prefix enable prefix-priority low" ;; esac
      echo " microloop avoidance protected"
    fi
  } >"/tmp/$n.cfg"
  ip netns exec "$n" bgprouter -config "/tmp/$n.cfg" >"/tmp/$n.log" 2>&1 &
  echo $! >"/run/$n/pid"
}

link() { ip link add "$2" netns "$1" type veth peer name "$4" netns "$3"; h "$1" ip link set "$2" up; h "$3" ip link set "$4" up; }
addr() { h "$1" ip addr add "10.76.$3/24" dev "$2"; h "$1" ip addr add "2001:db8:76:$4/64" dev "$2" nodad; }
for l in $labs; do
  for n in fa go fb; do
    ip netns add "$l-$n"
    h "$l-$n" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
    h "$l-$n" ip link set lo up
  done
  link "$l-fa" eth0 "$l-go" eth0; link "$l-go" eth1 "$l-fb" eth0; link "$l-fa" eth1 "$l-fb" eth1
  addr "$l-fa" eth0 10.1 10::1; addr "$l-fb" eth0 11.2 11::2; addr "$l-fa" eth1 12.1 12::1; addr "$l-fb" eth1 12.2 12::2
  fast $l || { h "$l-fa" ip addr add 10.76.255.1/32 dev lo; h "$l-fa" ip addr add 2001:db8:76::1/128 dev lo; }
  h "$l-fb" ip addr add 10.76.255.2/32 dev lo; h "$l-fb" ip addr add 2001:db8:76::2/128 dev lo
  if fast $l; then router $l fa; else frr "$l-fa" $l 1; fi
  frr "$l-fb" $l 2; router $l
done

section "before"
for l in $labs; do
  wait_for 120 "$l: the traffic goes through bgprouter" bash -c "over $l eth0 && back $l eth0"
done
cli_fa() { local l=$1; shift; bgprouter cli -a "/run/$l-fa/api.sock" -c "$*"; }
backup() { case $1 in ospf6-*) cli_fa $1 show ipv6 route repair-paths ;; *) cli_fa $1 show ip route repair-paths ;; esac; }
export -f cli_fa backup
for l in $labs; do
  fast $l && wait_for 30 "$l: fa has a repair path" bash -c "backup $l | grep -q 'Backup via .*eth1'"
done
sleep 35 # the back-off timers of the first exchange, and FRR's lsp-gen-interval of 30 s

section "bgprouter stops"
for l in $labs; do
  ip netns exec "$l-fa" ping -D -n -i 0.02 -W 1 -I "$(src $l)" "$(dst $l)" >"/tmp/$l.ping" 2>&1 &
  echo $! >"/run/$l.ping"
done
# the same over a link that no routing protocol decides about: its gaps are the machine's
ip netns exec "${l}-fa" ping -D -n -i 0.02 -W 1 10.76.12.2 >/tmp/control.ping 2>&1 &
echo $! >/run/control.ping
sleep 2
for l in $labs; do kill -TERM "$(cat "/run/$l-go/pid")"; done
sleep 1.5
for l in $labs; do
  fast $l && check "$l: 1.5 s later the route is on its repair path, and waits" bash -c "backup $l | grep -q 'in use'"
done
for l in $labs; do wait_for 70 "$l: the other way" bash -c "over $l eth1 && back $l eth1"; done
sleep 2
for l in $labs control; do kill -INT "$(cat "/run/$l.ping")"; done # it writes what it has kept back
sleep 1
gap() { # the longest time without an answer, in seconds
  sed -n 's/^\[\([0-9.]*\)\] .*bytes from.*/\1/p' "/tmp/$1.ping" | awk 'NR > 1 && $1 - p > g { g = $1 - p } { p = $1 } END { printf "%.2f", (NR > 50 ? g : 999) }'
}
alone=$(gap control)
[ "$alone" != 999.00 ] || { echo "  FAIL  the pings have no answers to measure"; fail=$((fail + 1)); head -5 /tmp/control.ping; }
echo "  the machine alone: $alone s without an answer over a link that stays"
for l in $labs; do
  gap=$(gap "$l")
  echo "  $l: outage $gap s"
  if fast $l; then
    if awk "BEGIN { exit !($gap >= 0.3 && $gap - $alone < 0.3) }"; then
      skip "$l: less than 0.3 s with fast reroute" "the machine itself stood still for $alone s: run again"
    else check "$l: less than 0.3 s with fast reroute" awk "BEGIN { exit !($gap < 0.3) }"; fi
  elif awk "BEGIN { exit !($gap >= 3 && $gap - $alone < 3) }"; then
    skip "$l: less than 3 s, not the dead or hold time" "the machine itself stood still for $alone s: run again"
  else
    check "$l: less than 3 s, not the dead or hold time" awk "BEGIN { exit !($gap < 3) }"
  fi
done
check "no panic" bash -c '! grep -i panic /tmp/*-go.log /tmp/*-fa.log'
if [ "$fail" != 0 ]; then for l in $labs; do echo "-- $l"; head -4 "/tmp/$l.ping"; tail -4 "/tmp/$l.ping"; tail -5 "/tmp/$l-go.log"; h "$l-fa" ip route
  case $l in isis-*) for n in fa fb; do echo "-- $l-$n"; v "$l-$n" "show isis neighbor detail"; v "$l-$n" "show isis database detail"; v "$l-$n" "show isis topology"; done ;; esac
done; fi
summary
