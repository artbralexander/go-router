# What test.sh and vpn.sh share: results, and routers in network namespaces.
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  PASS $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL $1"; [ -n "${2:-}" ] && echo "$2" | sed 's/^/       /'; return 0; }
check() { n=$1; shift; if o=$("$@" 2>&1); then ok "$n"; else bad "$n" "$(echo "$o" | tail -5)"; fi; }
wait_for() {
  t=$1 n=$2; shift 2; end=$(($(date +%s) + t))
  while ! "$@" >/dev/null 2>&1; do
    if [ $(date +%s) -ge $end ]; then bad "$n (not within $t s)"; diag; return 1; fi
    sleep 0.2
  done
  ok "$n"
}
ns() { n_=$1; shift; ip netns exec $n_ "$@"; }
pinging() { # OPTIONS DESTINATION: pings from host1 in the background until quiet
  ip netns exec host1 ping "$@" >/tmp/bg.out 2>&1 & }
quiet() { pkill ping; sleep 0.2; }
cli() { r_=$1; shift; ip netns exec $r_ bgprouter cli -a /run/bgprouter-$r_/api.sock "$@"; }
conf() { # ROUTER: configuration lines on stdin
  { echo "configure terminal"; cat; echo "end"; } | cli $1; }
start() { # ROUTER
  mkdir -p /etc/lab-$1
  ip netns exec $1 bgprouter -config /etc/lab-$1/$1.cfg >>/tmp/$1.log 2>&1 </dev/null &
  echo $! >/tmp/$1.pid
  for i in $(seq 100); do cli $1 -c "show version" >/dev/null 2>&1 && return; sleep 0.1; done
  bad "$1 starts" "$(tail -5 /tmp/$1.log)"
}
stop() { # ROUTER [SIGNAL]
  p=$(cat /tmp/$1.pid); kill ${2:--TERM} $p; for i in $(seq 200); do kill -0 $p 2>/dev/null || return; sleep 0.1; done; bad "$1 stops"
}
sas() { ip -n $1 xfrm state | grep -o 'spi 0x[0-9a-f]*' | grep -v 0x00000000 | sort; }
running() { [ $(grep -c 'live upgrade: running' /tmp/$1.log) -gt $2 ]; }
FLOWS= FLOWPIDS=
flow() { # NAME PREFIX OPTIONS DESTINATION: 1500 pings, one every 10 ms, for the next "upgrade"
  $2 ping $3 -n -q -c 1500 -i 0.01 -W 1 $4 >/tmp/flow.$1 2>&1 &
  FLOWPIDS="$FLOWPIDS $!" FLOWS="$FLOWS $1"; }
upgrade() { # ROUTER [rekeying]: "reload live" under the flows. They lose nothing, and the SAs stay
  u_=$1; a_=$(sas $u_); n_u=$(grep -c 'live upgrade: running' /tmp/$u_.log); g_=$(grep -c 'live upgrade: ipsec goes on' /tmp/$u_.log)
  sleep 2; cli $u_ -c "reload live" >/tmp/live.out 2>&1
  wait_for 30 "$u_: reload live" running $u_ $n_u || sed 's/^/       /' /tmp/live.out
  grep Warning /tmp/live.out | sed 's/^/       /'
  [ $(grep -c 'live upgrade: ipsec goes on' /tmp/$u_.log) -gt $g_ ] && ok "$u_: $(grep 'live upgrade: ipsec goes on' /tmp/$u_.log | tail -1 | grep -o 'ike_sas=.*')" || bad "$u_: IPsec goes on" "$(grep 'live upgrade' /tmp/$u_.log | tail -5)"
  [ -n "${2:-}" ] || { [ -n "$a_" ] && [ "$a_" = "$(sas $u_)" ] && ok "$u_: the kernel has the same SAs" || bad "$u_: the kernel has the same SAs" "$a_ -- $(sas $u_)"; }
  [ -z "$FLOWPIDS" ] || wait $FLOWPIDS # without an argument it waits for strongSwan too
  for f_ in $FLOWS; do
    l_=$(awk '/packets transmitted/{print $1 - $4}' /tmp/flow.$f_)
    [ "${l_:-none}" = 0 ] && ok "$u_ upgraded: $f_ lost nothing" || bad "$u_ upgraded: $f_ lost nothing" "$(tail -3 /tmp/flow.$f_)"
  done
  FLOWS= FLOWPIDS=; }
accepted() { wait_for 90 "$1: the new version is accepted" sh -c "ip netns exec $1 bgprouter cli -a /run/bgprouter-$1/api.sock -c 'show reload live' | grep -q accepted"; }
