#!/bin/sh
# Runs on VM a once both switches are up: rapid convergence, then a silent failure.
exec > /dev/ttyS0 2>&1
up() { cut -d' ' -f1 /proc/uptime; }
pass=0; fail=0
ok() { echo "PASS $1"; pass=$((pass+1)); }
bad() { echo "FAIL $1"; fail=$((fail+1)); }
chk() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
peer=10.10.0.12
t0=$(up); i=0
while [ $i -lt 150 ]; do ip netns exec h ping -c1 -W1 $peer >/dev/null 2>&1 && break; i=$((i+1)); sleep 0.2; done
t1=$(up); R=$(echo "$t1 $t0" | awk '{printf "%.1f", $1-$2}'); echo "first ping across the pair after $R s"
chk "hosts reach each other across the RSTP pair" "ip netns exec h ping -c2 -W1 $peer >/dev/null"
chk "both ends are user-space STP" "[ \"\$(cat /sys/class/net/sw0/bridge/stp_state)\" = 2 ]"
chk "a is the root" "bgprouter cli -c 'show spanning-tree' | grep -q 'This bridge is the root'"
chk "a's trunk ports are designated and forwarding" "[ \$(bgprouter cli -c 'show spanning-tree' | grep -c 'Desg  FWD') = 3 ]"
chk "neither trunk is in legacy mode (RSTP both sides)" "! bgprouter cli -c 'show spanning-tree' | grep -q 'Peer(STP)'"
sleep 3
echo "--- a"; bgprouter cli -c "show spanning-tree"
# silent failure: eth1 on a stops, b's carrier stays up and only the BPDUs stop
t2=$(up); ip link set eth1 down
i=0; while [ $i -lt 200 ]; do ip netns exec h ping -c1 -W1 $peer >/dev/null 2>&1 && break; i=$((i+1)); sleep 0.2; done
t3=$(up); F=$(echo "$t3 $t2" | awk '{printf "%.1f", $1-$2}'); echo "failover took $F s"
chk "failover well under 802.1D's 20 s (got $F s)" "[ \$(echo $F | awk '{print (\$1<8)}') = 1 ]"
ip link set eth1 up; sleep 6
chk "ping works after the link returns" "ip netns exec h ping -c2 -W1 $peer >/dev/null"
chk "no warnings in a's log" "! grep -i 'WARN' /tmp/r.log"
grep -i rstp /tmp/r.log | tail -8
echo "=== PAIR CHECK DONE passed=$pass failed=$fail"
