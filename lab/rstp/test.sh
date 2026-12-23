#!/bin/sh
# Runs inside the VM (a real kernel). The router under test runs RSTP in the initial network
# namespace (the kernel only hands BPDUs to user space for bridges there); a second bgprouter
# in a namespace runs the kernel's 802.1D and is joined by two links, a loop. Besides
# checking the engine against a real kernel, this is an interoperability test: the router
# must fall back to 802.1D timers on the links to the legacy bridge.
exec > /dev/ttyS0 2>&1
up() { cut -d' ' -f1 /proc/uptime; }
pass=0; fail=0
ok() { echo "PASS $1"; pass=$((pass+1)); }
bad() { echo "FAIL $1"; fail=$((fail+1)); }
chk() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
echo "=== RSTP VM TEST START $(uname -r)"
. /mnt/new-binary.sh
ip netns add sw2; ip netns exec sw2 ip link set lo up
for n in 1 2; do ip link add t$n type veth peer name t${n}b netns sw2; ip link set t$n up; ip netns exec sw2 ip link set t${n}b up; done
ip netns add h1; ip netns add h2
ip link add p1 type veth peer name eth0 netns h1; ip link set p1 up
ip netns exec sw2 ip link add s1 type veth peer name eth0 netns h2; ip netns exec sw2 ip link set s1 up
ip netns exec h1 ip addr add 10.10.0.11/24 dev eth0; ip netns exec h1 ip link set eth0 up
ip netns exec h2 ip addr add 10.10.0.14/24 dev eth0; ip netns exec h2 ip link set eth0 up
# sw2 first: a router in "mode stp" removes /sbin/bridge-stp, which the two share here and the
# one under test needs
ip netns exec sw2 bgprouter -config /mnt/sw2.cfg > /tmp/sw2.log 2>&1 &
i=0; while [ $i -lt 60 ] && [ "$(ip netns exec sw2 cat /sys/class/net/sw0/bridge/stp_state 2>/dev/null)" != 1 ]; do i=$((i+1)); sleep 0.5; done
T0=$(up)
bgprouter -config /mnt/dut.cfg > /tmp/dut.log 2>&1 &
# convergence from a cold start: first ping across the trunk
i=0; while [ $i -lt 80 ]; do
  ip netns exec h1 ping -c1 -W1 10.10.0.14 >/dev/null 2>&1 && break; i=$((i+1)); sleep 0.5
done
T1=$(up); echo "first ping after $(echo "$T1 $T0" | awk '{printf "%.1f", $1-$2}') s"
chk "ping across the RSTP trunk" "ip netns exec h1 ping -c2 -W1 10.10.0.14 >/dev/null"
sleep 3
chk "dut bridge in user STP mode (stp_state 2)" "[ \"\$(cat /sys/class/net/sw0/bridge/stp_state)\" = 2 ]"
chk "sw2 runs the kernel's 802.1D (stp_state 1)" "[ \"\$(ip netns exec sw2 cat /sys/class/net/sw0/bridge/stp_state)\" = 1 ]"
blk=0
for p in t1 t2; do [ "$(cat /sys/class/net/$p/brport/state)" = 4 ] && blk=$((blk+1)); done
for p in t1b t2b; do [ "$(ip netns exec sw2 cat /sys/class/net/$p/brport/state)" = 4 ] && blk=$((blk+1)); done
chk "exactly one of the four trunk ports blocks (got $blk)" "[ $blk = 1 ]"
echo "--- dut"; bgprouter cli -c "show spanning-tree"
echo "--- sw2"; ip netns exec sw2 bgprouter cli -a /run/bgprouter-sw2/api.sock -c "show spanning-tree"
chk "dut is the root" "bgprouter cli -c 'show spanning-tree' | grep -q 'This bridge is the root'"
chk "sw2 sees the root through a root port" "ip netns exec sw2 bgprouter cli -a /run/bgprouter-sw2/api.sock -c 'show spanning-tree' | grep -q 'Root.*FWD'"
chk "ports to the 802.1D bridge show Peer(STP)" "bgprouter cli -c 'show spanning-tree' | grep t1 | grep -q 'Peer(STP)'"
chk "ports report P2p" "bgprouter cli -c 'show spanning-tree' | grep -q 'P2p'"
chk "host port is an edge port" "bgprouter cli -c 'show spanning-tree' | grep p1 | grep -q Edge"

# fail the link that carries traffic: whichever sw2 root port forwards
RP=$(ip netns exec sw2 bgprouter cli -a /run/bgprouter-sw2/api.sock -c 'show spanning-tree' | awk '/Root +FWD/ {print $1; exit}')
echo "sw2 root port is $RP"
case $RP in t1b) DUTP=t1;; *) DUTP=t2;; esac
ip netns exec h1 ping -c1 -W1 10.10.0.14 >/dev/null
T2=$(up); ip link set $DUTP down
i=0; while [ $i -lt 100 ]; do
  ip netns exec h1 ping -c1 -W1 10.10.0.14 >/dev/null 2>&1 && break; i=$((i+1)); sleep 0.2
done
T3=$(up); R=$(echo "$T3 $T2" | awk '{printf "%.1f", $1-$2}'); echo "failover took $R s"
chk "traffic recovers after the active link fails (under 15 s)" "[ \$(echo $R | awk '{print (\$1<15)}') = 1 ]"
echo "--- sw2 after failover"; ip netns exec sw2 bgprouter cli -a /run/bgprouter-sw2/api.sock -c "show spanning-tree"
ip link set $DUTP up; sleep 14
chk "ping works after the link returns" "ip netns exec h1 ping -c2 -W1 10.10.0.14 >/dev/null"
blk=0
for p in t1 t2; do [ "$(cat /sys/class/net/$p/brport/state)" = 4 ] && blk=$((blk+1)); done
for p in t1b t2b; do [ "$(ip netns exec sw2 cat /sys/class/net/$p/brport/state)" = 4 ] && blk=$((blk+1)); done
chk "still exactly one blocked port (got $blk)" "[ $blk = 1 ]"
chk "daemon logs show rstp started" "grep -q 'rstp started' /tmp/dut.log"
chk "no rstp warnings in the dut log" "! grep -i 'WARN.*rstp' /tmp/dut.log"
grep -i 'rstp' /tmp/dut.log | tail -12
echo "=== RSTP VM TEST DONE passed=$pass failed=$fail"
