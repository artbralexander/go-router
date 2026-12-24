# Sourced by the tests in the VM.
pass=$(cat /tmp/pass 2>/dev/null || echo 0); fail=$(cat /tmp/fail 2>/dev/null || echo 0)
ok() { echo "PASS $1"; pass=$((pass+1)); }
bad() { echo "FAIL $1"; fail=$((fail+1)); }
chk() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; [ -z "${3:-}" ] || eval "$3"; fi; }
# want SECONDS NAME COMMAND [COMMAND ON FAILURE]: until it is true
want() {
  local end=$(($(cut -d. -f1 /proc/uptime) + $1))
  while :; do
    eval "$3" >/dev/null 2>&1 && { ok "$2"; return; }
    [ "$(cut -d. -f1 /proc/uptime)" -lt $end ] || break
    sleep 0.25
  done
  bad "$2"; [ -z "${4:-}" ] || eval "$4"
}
b() { echo "$*" | nc 192.0.2.2 9999; }
cli() { bgprouter cli -c "$*"; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli 2>&1 | grep '^%' | grep -v 'differs from the saved'; true; }
bconf() { local l t='configure terminal\n'; for l in "$@"; do t="$t$l\\n"; done; b "printf '${t}end\n' | bgprouter cli 2>&1 | grep ^%" | grep -v "differs from the saved"; true; }
ping1() { ip netns exec h$1 ping -c1 -W1 10.10.$1.12; }
pings() { ping1 10 && ping1 20 && ping1 30; }
# kstate PORT VLAN: the kernel's state of a VLAN on a port of this VM
kstate() { bridge -d vlan show dev $1 | awk -v v=$2 '/state/ && r {print $0; exit} {for (i=1;i<=NF;i++) if ($i ~ /^[0-9]+(-[0-9]+)?$/) {split($i, a, "-"); hi = a[2] ? a[2] : a[1]; r = (v >= a[1] && v <= hi)}} /state/ && r {print $0; exit}' | sed -n 's/.*state \([a-z]*\).*/\1/p'; }
# quiet: no broadcast goes round
quiet() {
  local x y
  ip netns exec h10 ping -c2 -i 0.2 -W1 -b 10.10.10.255 >/dev/null 2>&1
  x=$(cat /sys/class/net/l1/statistics/rx_packets /sys/class/net/l2/statistics/rx_packets | awk '{s+=$1} END {print s}'); sleep 2
  y=$(cat /sys/class/net/l1/statistics/rx_packets /sys/class/net/l2/statistics/rx_packets | awk '{s+=$1} END {print s}')
  [ $((y-x)) -lt 300 ]
}
# via PORT VLAN: the pings of the VLAN leave through the port, tagged
via() {
  local r
  timeout 10 tcpdump -nn -e -c 3 -i $1 "vlan $2 and icmp" >/tmp/dump 2>/dev/null & r=$!
  sleep 2; ip netns exec h$2 ping -c6 -i 0.3 -W1 10.10.$2.12 >/dev/null; wait $r
  [ "$(wc -l < /tmp/dump)" -ge 3 ]
}
# watch VLAN: ping it in the background; lost VLAN: how many of these got no answer. The
# last one does not count: its answer may have been on the way when ping was stopped
watch() { ip netns exec h$1 ping -i 0.2 -W1 10.10.$1.12 > /tmp/ping$1 2>&1 & echo $! > /tmp/pid$1; }
lost() {
  kill -INT $(cat /tmp/pid$1); sleep 0.3
  awk '/seq=/ {sub(/.*seq=/, ""); got[$0+0]=1} /transmitted/ {first=(0 in got)?0:1; for (k=first; k<first+$1-1; k++) if (!(k in got)) n++; print n+0}' /tmp/ping$1
}
save() { echo $pass > /tmp/pass; echo $fail > /tmp/fail; }
