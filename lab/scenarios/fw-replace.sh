#!/bin/bash
# Scenario: the firewall during "configure replace". Ten replacements between two
# configurations with the same firewall policy and other differences (routes, a DHCP
# pool, an unrelated rule), while two allowed connections run (outbound through NAT,
# and inbound to a permitted port) and probes try closed ports every 0.1 s. Checks:
# the connections continue, nothing closed is ever reachable, and a third replacement
# that removes the inbound permit stops that connection (the firewall re-evaluates
# established connections in the original direction: docs/firewall.md).
#
# Runs inside one privileged container of the bgplab-qa image
# (lab/scenarios/run.sh fw-replace). The router runs in network namespace rtr:
#   rtr:lan0 -- h1 (10.10.0.10, inside, NAT)   rtr:up0 -- out (10.66.0.2)
cd "$(dirname "$0")" || exit 1
. ./lib.sh
R="ip netns exec rtr"

for n in rtr h1 out; do ip netns add $n; nsx $n ip link set lo up; done
ip link add lan0 netns rtr type veth peer name eth0 netns h1
ip link add up0 netns rtr type veth peer name eth0 netns out
$R ip link set lan0 up; $R ip link set up0 up; nsx h1 ip link set eth0 up; nsx out ip link set eth0 up
nsx h1 ip addr add 10.10.0.10/24 dev eth0; nsx h1 ip route add default via 10.10.0.1
nsx out ip addr add 10.66.0.2/24 dev eth0; nsx out ip route add 10.10.0.0/24 via 10.66.0.1

common='hostname fwr
router-id 10.66.0.1
ip routing
interface up0
 ip address 10.66.0.1 255.255.255.0
 ip nat outside
!
interface lan0
 ip address 10.10.0.1 255.255.255.0
 ip nat inside
!
access-list 1 permit 10.10.0.0 0.0.0.255
ip nat inside source list 1 interface up0 overload
'
printf '%s' "$common" >/tmp/a.conf
cat >>/tmp/a.conf <<'EOF'
firewall
 input-policy drop
 forward-policy drop
 rule input accept in lan0
 rule forward accept in lan0
 rule forward accept in up0 dst 10.10.0.10/32 proto tcp dport 7003
!
ip route 10.200.0.0 255.255.0.0 10.10.0.10
EOF
printf '%s' "$common" >/tmp/b.conf
cat >>/tmp/b.conf <<'EOF'
firewall
 input-policy drop
 forward-policy drop
 rule input accept in lan0
 rule forward accept in lan0
 rule forward accept in up0 dst 10.10.0.10/32 proto tcp dport 7003
 rule input accept in up0 proto icmp
!
ip route 10.201.0.0 255.255.0.0 10.10.0.10
ip dhcp pool lan0
 address range 10.10.0.100 10.10.0.120
 default-router 10.10.0.1
EOF
# C: as A without the inbound permit
grep -v 'dport 7003' /tmp/a.conf >/tmp/c.conf
cp /tmp/a.conf /tmp/run.conf
$R bgprouter -config /tmp/run.conf >/tmp/router.log 2>&1 &
wait_router
pid=$(pgrep -f 'bgprouter -config /tmp/run.conf')

# services: an echo server outside, an allowed (7003) and a closed (7002) port on h1,
# a closed port on the router (7001)
nsx out socat TCP-LISTEN:5000,fork,reuseaddr EXEC:cat >/dev/null 2>&1 &
nsx h1 socat TCP-LISTEN:7003,fork,reuseaddr EXEC:cat >/dev/null 2>&1 &
nsx h1 socat TCP-LISTEN:7002,fork,reuseaddr SYSTEM:'echo open' >/dev/null 2>&1 &
$R socat TCP-LISTEN:7001,fork,reuseaddr SYSTEM:'echo open' >/dev/null 2>&1 &
sleep 1
# stream NS HOST PORT: one line every 0.2 s on one connection, each echo logged
cat >/tmp/stream.sh <<'EOF'
exec 3<>/dev/tcp/$1/$2 || exit 1
i=0
while [ ! -e /tmp/stream.stop ]; do
  echo "line $i" >&3
  if read -t 3 -r l <&3; then echo "$(date +%s.%N) $l"; else echo "$(date +%s.%N) timeout"; fi
  i=$((i+1)); sleep 0.2
done
EOF

section "before"
refuse "the outside cannot reach h1:7002" nsx out nc -z -w 2 10.10.0.10 7002
refuse "the outside cannot reach the router's 7001" nsx out nc -z -w 2 10.66.0.1 7001
check "the outside reaches h1:7003 (permitted)" nsx out nc -z -w 2 10.10.0.10 7003
nsx h1 bash /tmp/stream.sh 10.66.0.2 5000 >/tmp/s-out.log 2>&1 &
nsx out bash /tmp/stream.sh 10.10.0.10 7003 >/tmp/s-in.log 2>&1 &
wait_for 10 "both streams run" sh -c 'grep -q "line 3$" /tmp/s-out.log && grep -q "line 3$" /tmp/s-in.log'
cat >/tmp/probe.sh <<'EOF'
while [ ! -e /tmp/probe.stop ]; do
  ip netns exec out nc -z -w 1 10.10.0.10 7002 && echo "forward-open $(date +%s.%N)"
  ip netns exec out nc -z -w 1 10.66.0.1 7001 && echo "input-open $(date +%s.%N)"
  sleep 0.1
done
EOF
bash /tmp/probe.sh >/tmp/probe.out 2>&1 &

section "ten replacements A <-> B"
errs=0
for i in 1 2 3 4 5; do
  for f in b a; do
    o=$(cli -c "configure replace /tmp/$f.conf force" 2>&1)
    echo "$o" | grep '^%' | grep -qv 'differs from the saved' && { errs=$((errs+1)); echo "$o" | grep '^%' | sed 's/^/    /'; }
    sleep 1
  done
done
sleep 2
touch /tmp/probe.stop; sleep 1.5
check "every replacement applied ($errs errors)" [ "$errs" = 0 ]
check "the daemon did not restart" [ "$(pgrep -f 'bgprouter -config /tmp/run.conf')" = "$pid" ]
check "the running configuration is A again" sh -c 'bgprouter cli -c "show running-config" | grep -q "ip route 10.200.0.0 255.255.0.0 10.10.0.10"'
check "nothing closed was ever reachable from the outside" sh -c '! grep -q open /tmp/probe.out'
grep -m3 open /tmp/probe.out | sed 's/^/    probe: /'
n0=$(grep -c line /tmp/s-out.log); n1=$(grep -c line /tmp/s-in.log)
check "the outbound NAT stream never waited 3 s ($(grep -c timeout /tmp/s-out.log) timeouts, $n0 echoes)" sh -c '! grep -q timeout /tmp/s-out.log'
check "the inbound permitted stream never waited 3 s ($(grep -c timeout /tmp/s-in.log) timeouts, $n1 echoes)" sh -c '! grep -q timeout /tmp/s-in.log'
sleep 1
check "both streams still run" sh -c "[ \$(grep -c line /tmp/s-out.log) -gt $n0 ] && [ \$(grep -c line /tmp/s-in.log) -gt $n1 ]"

section "replacement that removes the inbound permit"
o=$(cli -c "configure replace /tmp/c.conf force" 2>&1)
check "applied" sh -c "! echo '$o' | grep '^%' | grep -qv 'differs from the saved'"
sleep 4
n1=$(grep -c line /tmp/s-in.log); sleep 2
check "the inbound stream stopped (no echo in 2 s)" [ "$(grep -c line /tmp/s-in.log)" = "$n1" ]
check "the outbound stream continues" sh -c "tail -1 /tmp/s-out.log | grep -q line"
refuse "a new inbound connection to h1:7003 is refused" nsx out nc -z -w 2 10.10.0.10 7003
touch /tmp/stream.stop
check "no ERROR logged" sh -c '! grep -q "level=ERROR" /tmp/router.log'
pkill -x bgprouter
summary
