# Sourced by drive.sh on VM d.
pass=0; fail=0
ok() { echo "PASS $1"; pass=$((pass+1)); }
bad() { echo "FAIL $1"; fail=$((fail+1)); }
show_all() {
  local r # drive.sh loops with a variable of this name
  cli show spanning-tree; bridge -d vlan show | head -60
  for r in a b; do echo "--- $r"; on $r 'bgprouter cli -c "show vpc" -c "show vpc history" -c "show spanning-tree" | tail -n 90; bridge -d vlan show | head -60'; done
}
chk() { if eval "$2" >/tmp/chk 2>&1; then ok "$1"; else bad "$1"; tail -5 /tmp/chk; show_all; fi; }
now() { cut -d. -f1 /proc/uptime; }
want() {
  local end=$(($(now) + $1))
  while :; do
    eval "$3" >/tmp/chk 2>&1 && { ok "$2"; return; }
    [ "$(now)" -lt $end ] || break
    sleep 0.3
  done
  bad "$2"; tail -5 /tmp/chk; show_all
}
on() { local a=192.0.2.1; [ $1 = b ] && a=192.0.2.5; shift; echo "$*" | timeout 60 nc $a 9999; } # nothing may hang
cli() { bgprouter cli -c "$*"; }
conf() { # a|b|d LINE...
  local r=$1 l t='configure terminal\n'; shift
  for l in "$@"; do t="$t$l\\n"; done
  if [ $r = d ]; then printf "${t}end\nwrite memory\n" | bgprouter cli 2>&1; else on $r "printf '${t}end\nwrite memory\n' | bgprouter cli 2>&1"; fi | grep '^%' | grep -v 'differs from the saved'
  true
}
all() { conf a "$@"; conf b "$@"; conf d "$@"; }
both() { conf a "$@"; conf b "$@"; }
vpc_up() { on $1 'bgprouter cli -c "show vpc"' | grep -Eq '^1 +po1 +up'; }
# the role stays where it is when a router comes back
secondary() { on a 'bgprouter cli -c "show vpc"' | grep -Eq '^Role +: secondary' && echo a || echo b; }
session() { on $1 'bgprouter cli -c "show vpc"' | grep -Eq '^State +: up'; }
bundle() { [ "$(grep -A1 'Active Aggregator' /proc/net/bonding/po1 >/dev/null; sed -n 's/.*Number of ports: //p' /proc/net/bonding/po1)" = "$1" ]; }
ready() { session a && session b && vpc_up a && vpc_up b && bundle 2; }
ip_of() { case $1 in a) echo 1 ;; b) echo 2 ;; d) echo 3 ;; esac; }
ping_() { ip netns exec h$2 ping -c1 -W1 10.10.$2.$(ip_of $1) >/dev/null; }
pings() { # the last line says who does not answer
  local r v
  for v in 10 20; do for r in a b; do ping_ $r $v || { echo "no answer in VLAN $v from d to $r"; return 1; }; done; done
  on a "ip netns exec h10 ping -c1 -W1 10.10.10.2" | grep -q ' 0% ' || { echo "no answer in VLAN 10 from a to b"; return 1; }
}
# flood FROM VLAN: 20 broadcasts reach both other hosts once, and never come back
flood() {
  local s=$(ip_of $1) v=$2 r c w=
  for r in a b d; do
    c="timeout 8 ip netns exec h$v tcpdump -nn -Q in -i eth0 'icmp[0] = 8 and src 10.10.$v.$s and dst 10.10.$v.255' 2>/dev/null | grep -c 'echo request'"
    if [ $r = d ]; then eval "$c" > /tmp/n.$r & else on $r "$c" > /tmp/n.$r & fi
    w="$w $!"
  done
  sleep 2
  c="ip netns exec h$v ping -c20 -i 0.05 -W1 -b 10.10.$v.255 >/dev/null 2>&1"
  if [ $1 = d ]; then eval "$c"; else on $1 "$c"; fi
  wait $w # each ends by itself
  for r in a b d; do
    c=20; [ $r = $1 ] && c=0
    [ "$(cat /tmp/n.$r)" = $c ] || { echo "$1 floods VLAN $v: $(cat /tmp/n.a) at a, $(cat /tmp/n.b) at b, $(cat /tmp/n.d) at d"; return 1; }
  done
}
floods() { flood a 10 && flood b 10 && flood d 10 && flood b 20; }
# state of a port of d in a VLAN: rstp has one per port
dstate() {
  if [ "$mode" = rstp ]; then case $(cat /sys/class/net/$1/brport/state) in 3) echo forwarding ;; 4) echo blocking ;; *) echo other ;; esac; return; fi
  bridge -d vlan show dev $1 | awk -v v=$2 '/state/ && r {print $0; exit} {for (i=1;i<=NF;i++) if ($i ~ /^[0-9]+(-[0-9]+)?$/) {split($i, a, "-"); hi = a[2] ? a[2] : a[1]; r = (v >= a[1] && v <= hi)}} /state/ && r {print $0; exit}' | sed -n 's/.*state \([a-z]*\).*/\1/p'
}
watch() { ip netns exec h$2 ping -D -i 0.1 -W1 10.10.$2.$(ip_of $1) > /tmp/ping$1$2 2>&1 & echo $! > /tmp/pid$1$2; }
lost() {
  kill -INT $(cat /tmp/pid$1$2); sleep 0.3
  awk '/seq=/ {sub(/.*seq=/, ""); got[$0+0]=1} /transmitted/ {first=(0 in got)?0:1; for (k=first; k<first+$1-1; k++) if (!(k in got)) n++; print n+0}' /tmp/ping$1$2
}
# from when to when nothing came back
gaps() { awk -v h=$1 '/seq=/ {t=substr($1, 2, 14); sub(/.*seq=/, ""); if (n && $0+0 > n+1) printf "  %s: silent %s to %s (%d)\n", h, last, t, $0-n-1; n=$0+0; last=t}' /tmp/ping$1$2; }
# what the ports and the trees did, with the time, on all three
trace() {
  local r
  if [ $1 = start ]; then
    for r in a b; do on $r 'bgprouter cli -c "debug spanning-tree" 2>&1 | grep ^%; : > /tmp/mon; (bridge -t monitor link fdb > /tmp/mon 2>&1 &) >/dev/null 2>&1'; done
    cli debug spanning-tree | grep ^%; bridge -t monitor link fdb > /tmp/mon 2>&1 &
    return
  fi
  echo "=== hosts"; for r in a b; do echo "$r $(on $r 'ip netns exec h10 cat /sys/class/net/eth0/address')"; done; echo "d $(ip netns exec h10 cat /sys/class/net/eth0/address)"
  echo "=== d"; cat /tmp/mon; echo "== log"; tail -n 1500 /tmp/r.log
  for r in a b; do echo "=== $r"; on $r 'cat /tmp/mon; echo "== log"; tail -n 1500 /tmp/r.log'; done
}
dup() { grep -c DUP /tmp/ping$1$2; }
# when it happened, beside what the routers did
dups() { grep DUP /tmp/ping$1$2 && { date +%s; echo "--- d"; tail -n 40 /tmp/r.log; for r in a b; do echo "--- $r"; on $r 'date +%s; tail -n 40 /tmp/r.log'; done; } | cut -c1-200; true; }
# a socket cable of QEMU has a carrier always: both ends go down
cable() { # up|down CABLE
  case $2 in
  leg-a) ip link set la $1; [ $1 = up ] || on a "ip link set leg down"; [ $1 = down ] || on a "ip link set leg up" ;;
  leg-b) ip link set lb $1; [ $1 = up ] || on b "ip link set leg down"; [ $1 = down ] || on b "ip link set leg up" ;;
  peer) on a "ip link set pl $1"; on b "ip link set pl $1" ;;
  esac
}
# a router without power: nothing of it forwards, and no cable to it has a carrier
off() { local p=la; [ $1 = b ] && p=lb
  on $1 'pkill -9 bgprouter; for i in pl ka leg x; do ip link set $i down; done; ip link del vpc-peer; ip link del sw0; ip link del po1'
  local q=b; [ $1 = b ] && q=a
  ip link set $p down; ip link set x$1 down; on $q "ip link set pl down; ip link set ka down"; }
power() { local p=la q=b; [ $1 = b ] && { p=lb; q=a; }
  on $q "ip link set pl up; ip link set ka up"; ip link set $p up; ip link set x$1 up
  on $1 'for i in pl ka x; do ip link set $i up; done; sh /tmp/run'; }
