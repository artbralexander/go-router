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
