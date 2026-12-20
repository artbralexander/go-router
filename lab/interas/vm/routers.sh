#!/bin/sh
# Starting and stopping the routers of a scenario. IMPL_<router>=frr makes that router
# FRR instead of bgprouter (the interop runs).

FRR_DAEMONS="mgmtd zebra staticd isisd ldpd bgpd"

frr_users() {
  # the image is built without package scripts, so FRR's users are missing
  addgroup -S frr 2>/dev/null; addgroup -S frrvty 2>/dev/null
  adduser -S -D -H -G frr frr 2>/dev/null; addgroup frr frrvty 2>/dev/null
}

# frr_prep ROUTER: the devices FRR does not create itself (VRFs, VLANs), MPLS input
frr_prep() {
  r=$1
  case $r in
  pe*)
    for v in "red 10 5" "blue 11 6"; do
      set -- $v
      ns $r ip link add $1 type vrf table $2; ns $r ip link set $1 up
      ns $r ip link set eth$3 master $1
    done ;;
  asbr*)
    if [ $SC = A ]; then
      for i in 3 4; do for v in "100 red 10" "200 blue 11"; do
        set -- $v
        ns $r ip link show $2 >/dev/null 2>&1 || { ns $r ip link add $2 type vrf table $3; ns $r ip link set $2 up; }
        ns $r ip link add link eth$i name eth$i.$1 type vlan id $1
        ns $r ip link set eth$i.$1 master $2; ns $r ip link set eth$i.$1 up
      done; done
    fi ;;
  esac
  frr_mpls $r
}

start_router() {
  r=$1
  mkdir -p /etc/ia
  if [ "$(impl $r)" = frr ]; then
    frr_users
    frr_prep $r
    mkdir -p /etc/frr/$r /var/run/frr/$r /lib/frr/$r
    frrcfg $r > /etc/frr/$r/frr.conf
    echo "service integrated-vtysh-config" > /etc/frr/$r/vtysh.conf
    chown -R frr:frr /etc/frr /var/run/frr
    for d in $FRR_DAEMONS; do
      ns $r /usr/lib/frr/$d -d -N $r --log file:/var/log/frr-$r-$d.log </dev/null >/dev/null 2>&1 || echo "FAILED to start $d in $r"
    done
    sleep 2
    vtysh -N $r -f /etc/frr/$r/frr.conf >/var/log/vtysh-$r.log 2>&1 || { echo "vtysh $r failed:"; tail -5 /var/log/vtysh-$r.log; }
  else
    # one directory per router: the configuration archive (and the last known good
    # configuration a failed load falls back to) lives next to the file
    # (emptied first, so a failed load cannot fall back to an earlier scenario's)
    rm -rf /etc/ia/$r; mkdir -p /etc/ia/$r; gocfg $r > /etc/ia/$r/$r.cfg
    # ip netns exec execs the daemon, so $! is its pid (a shell function would fork)
    ip netns exec $r bgprouter -config /etc/ia/$r/$r.cfg >>/var/log/ia-$r.log 2>&1 </dev/null &
    echo $! > /tmp/ia-$r.pid
  fi
}

# stop_router ROUTER: a clean stop (SIGTERM), waiting for the process to exit
stop_router() {
  r=$1
  if [ "$(impl $r)" = frr ]; then
    for d in $FRR_DAEMONS; do [ -f /var/run/frr/$r/$d.pid ] && kill $(cat /var/run/frr/$r/$d.pid) 2>/dev/null; done
    sleep 2
  else
    p=$(cat /tmp/ia-$r.pid 2>/dev/null)
    [ -n "$p" ] || return 0
    kill $p 2>/dev/null
    for i in $(seq 1 30); do kill -0 $p 2>/dev/null || break; sleep 1; done
    kill -9 $p 2>/dev/null
    rm -f /tmp/ia-$r.pid
  fi
}

# go_started ROUTER: the daemon answers on its API socket
go_started() { [ "$(impl $1)" = frr ] || gcli $1 "show version" >/dev/null 2>&1; }

# start_all: start every router; returns non-zero when a bgprouter did not start (its
# configuration was refused, typically a command the tree under test does not know)
start_all() {
  _down=0
  for r in $ROUTERS; do start_router $r; done
  for r in $ROUTERS; do
    wait_for 60 "$r ($(impl $r)) started" "go_started $r" || { _down=1; echo "    log:"; tail -5 /var/log/ia-$r.log 2>/dev/null | cut -c1-300 | sed 's/^/    /'; }
  done
  return $_down
}

# stop_all: stop every router; a bgprouter must leave no labelled or protocol route behind
stop_all() {
  for r in $ROUTERS; do stop_router $r; done
  for r in $ROUTERS; do
    [ "$(impl $r)" = go ] || continue
    check "$r leaves no MPLS or protocol routes after a clean stop" "[ -z \"\$(stale $r)\" ] || { stale $r; false; }"
  done
}

# log_errors: WARN/ERROR lines of the go routers, minus those the failure tests cause
# (sessions and adjacencies going down while links are down or a router restarts)
log_errors() {
  for r in $ROUTERS; do
    [ "$(impl $r)" = go ] || continue
    grep -E 'level=(WARN|ERROR)' /var/log/ia-$r.log 2>/dev/null | grep -v -e 'use of closed network connection' -e 'connection reset by peer' \
      -e 'network is unreachable' -e 'connection refused' -e 'hold timer expired' -e 'i/o timeout' -e 'fib delete failed' -e 'no route to host' \
      -e 'msg="session down"' -e 'msg="neighbor dead"' -e 'msg="session flapping, holding off"' |
      sed "s/^/$r: /" | head -5
  done
}
