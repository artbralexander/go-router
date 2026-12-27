#!/bin/sh
# Runs on VM d and drives all three.
exec > /dev/ttyS0 2>&1
. /mnt/lib.sh; . /mnt/modes
echo "=== VPC START $(uname -r) $(cli show version | head -1)"
chk "control cables" "on a hostname && on b hostname"
prio() { # ROUTER PRIORITY: in every tree of the mode
  case $mode in
  rstp) conf $1 "spanning-tree priority $2" ;;
  mst) conf $1 "spanning-tree mst 0-1 priority $2" ;;
  rapid-pvst) conf $1 "spanning-tree vlan 1,10,20 priority $2" ;;
  esac
}
root_of() { cli "show spanning-tree" | tr 'A-F' 'a-f' | grep -m1 -A3 -i 'root id' | grep -oE '[0-9a-f]{2}(:[0-9a-f]{2}){5}|[0-9a-f]{4}(\.[0-9a-f]{4}){2}' | head -1; }
tidy() { ready && pings && floods; }
daemons() { # is killed and comes back: the kernel goes on, and nothing is to arrive twice
  echo "--- $mode: a daemon"
  for r in b a; do
    watch $r 10; watch d 10; sleep 1; on $r "pkill -9 bgprouter"; sleep 1
    on $r "sh /tmp/run"
    want 60 "$mode: $r's daemon was killed and is back" tidy
    kill -INT $(cat /tmp/pidd10)
    echo "lost, of 0.1 s: $(lost $r 10) to $r; twice $(dup $r 10)"; dups $r 10
    chk "$mode: nothing arrived twice" "[ $(dup $r 10) = 0 ]"
  done
}
for mode in $MODES; do
  echo "--- $mode"
  all "spanning-tree mode $mode"
  [ $mode = mst ] && all "spanning-tree mst configuration" "name lab" "revision 1" "instance 1 vlan 20" "exit"
  prio a 4096; prio b 8192; prio d 32768
  want 60 "$mode: the vPC is up on both routers, every host reaches the others" "ready && pings"
  chk "$mode: user-space spanning tree" "[ \$(cat /sys/class/net/sw0/bridge/stp_state) = 2 ] && on a cat /sys/class/net/sw0/bridge/stp_state | grep -q 2"
  want 20 "$mode: d blocks its two single cables, not the bundle" "[ \$(dstate xa 10) = blocking ] && [ \$(dstate xb 10) = blocking ] && [ \$(dstate po1 10) = forwarding ]"
  chk "$mode: every broadcast arrives once" floods

  if [ $PART = legs ]; then
    trace start
    for i in $(seq $REPEAT); do for r in a b; do
      watch a 10; watch b 10; sleep 1; echo "--- $mode: $r's leg, $i: down $(date +%s.%N | cut -c1-14)"; cable down leg-$r
      want 15 "$mode: without $r's leg every host reaches the others" pings
      sleep 5; echo "up $(date +%s.%N | cut -c1-14)"; cable up leg-$r
      want 40 "$mode: with it again" "ready && pings"
      sleep 5; A=$(lost a 10); B=$(lost b 10); echo "lost, of 0.1 s: $A to a, $B to b"; gaps a 10; gaps b 10
    done; done
    trace stop; continue
  fi
  if [ $PART = daemon ]; then for i in $(seq $REPEAT); do daemons; done; continue; fi
  if [ $PART = all ]; then
  echo "--- $mode: d is the root"
  prio d 0
  want 30 "$mode: every broadcast arrives once" "pings && floods"
  chk "$mode: the bundle forwards at both routers" "ready && [ \$(dstate po1 10) = forwarding ]"
  prio d 32768
  want 30 "$mode: a is the root again" "[ \$(dstate xa 10) = blocking ] && pings"

  for r in a b; do
    echo "--- $mode: the cable of $r's leg"
    watch a 10; watch b 10; sleep 1; cable down leg-$r
    want 15 "$mode: without $r's leg every broadcast arrives once" "pings && floods"
    cable up leg-$r
    want 40 "$mode: with it again" tidy
    A=$(lost a 10); B=$(lost b 10); dups a 10; dups b 10; echo "lost, of 0.1 s: $A to a, $B to b; twice: $(dup a 10) $(dup b 10)"
    chk "$mode: not more than 2.5 s lost, nothing twice" "[ $A -lt 25 ] && [ $B -lt 25 ] && [ $(dup a 10) = 0 ] && [ $(dup b 10) = 0 ]"
  done

  echo "--- $mode: the peer link"
  sec=$(secondary); pri=b; [ $sec = b ] && pri=a
  watch a 10; watch b 10; sleep 1; cable down peer
  want 20 "$mode: the secondary leaves its vPC, and hangs on its single cable" "! vpc_up $sec && vpc_up $pri && [ \$(dstate x$sec 10) = forwarding ] && pings"
  want 15 "$mode: every broadcast arrives once" floods # d may still be on its way to the other cable
  cable up peer
  want 60 "$mode: the peer link is back" tidy
  echo "lost, of 0.1 s: $(lost a 10) to a, $(lost b 10) to b; twice: $(dup a 10) $(dup b 10)"; dups a 10; dups b 10
  chk "$mode: nothing arrived twice" "[ $(dup a 10) = 0 ] && [ $(dup b 10) = 0 ]"

  daemons

  echo "--- $mode: the primary loses its power"
  watch b 10; sleep 1; off a
  want 30 "$mode: b carries on" "vpc_up b && ping_ b 10 && ping_ b 20"
  B=$(lost b 10); echo "lost, of 0.1 s: $B"
  chk "$mode: under 6 s" "[ $B -lt 60 ]"
  power a
  want 90 "$mode: a returns" tidy

  fi # PART

  echo "--- $mode: peer-switch"
  prio a 4096; prio b 4096
  both "vpc domain 7" "peer-switch"
  want 60 "$mode: both routers are one bridge, the root" "ready && root_of | tr -d .: | grep -q 027670630007 && pings"
  chk "$mode: every broadcast arrives once" floods
  want 5 "$mode: show vpc says so" "on a 'bgprouter cli -c \"show vpc\"' | grep -q 'peer-switch\$'"
  watch b 10; sleep 1; off a; sleep 5
  chk "$mode: without a the root is the same" "root_of | tr -d .: | grep -q 027670630007"
  want 20 "$mode: b carries on" "vpc_up b && ping_ b 10"
  B=$(lost b 10); echo "lost, of 0.1 s: $B"
  power a
  want 90 "$mode: a returns" tidy
  for i in $(seq $REPEAT); do
    sec=$(secondary); watch a 10; watch b 10; sleep 1; date +%T.%N; cable down peer
    want 20 "$mode: the peer link fails: every host reaches the others" "! vpc_up $sec && pings"
    A=$(lost a 10); B=$(lost b 10); echo "lost, of 0.1 s: $A to a, $B to b, the secondary is $sec"
    chk "$mode: not more than 8 s lost" "[ $A -lt 80 ] && [ $B -lt 80 ]"
    [ $A -lt 80 ] && [ $B -lt 80 ] || for r in a b; do echo "--- $r"; on $r 'tail -n 40 /tmp/r.log' | cut -c1-220; done
    chk "$mode: every broadcast arrives once" floods
    cable up peer
    want 60 "$mode: the peer link is back" tidy
  done
  prio b 8192
  want 10 "$mode: other priorities, no peer-switch, and show vpc says why" "on a 'bgprouter cli -c \"show vpc\"' | grep -q 'peer-switch has no effect'"
  want 30 "$mode: every broadcast arrives once" "pings && floods"
  both "vpc domain 7" "no peer-switch"
  want 30 "$mode: as before" tidy
done

echo "--- the routers have different modes"
conf b "spanning-tree mode rstp"; conf a "spanning-tree mode mst"
want 20 "the secondary closes its vPC and says why" "{ ! vpc_up a || ! vpc_up b; } && { on a 'bgprouter cli -c \"show vpc\"'; on b 'bgprouter cli -c \"show vpc\"'; } | grep -q 'spanning-tree mode differs'"
want 30 "every broadcast arrives once" "pings && floods"
chk "show vpc consistency-parameters" "on b 'bgprouter cli -c \"show vpc consistency-parameters global\"' | grep -E 'spanning-tree mode +1 .*differs'"
echo "VPC DONE passed=$pass failed=$fail"
