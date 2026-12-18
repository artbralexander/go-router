#!/bin/sh
# System area on a real kernel: NTP client and server, remote syslog, time zone, host
# name, access-class, privilege levels, persistent logging. Run in an isolated router
# container:
#   docker run --rm --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/system.sh
set -u
ip netns add peer
ip link add wan type veth peer name up0 netns peer
ip addr add 192.0.2.1/30 dev wan
ip link set wan up
ip -n peer link set lo up
ip -n peer addr add 192.0.2.2/30 dev up0
ip -n peer link set up0 up
# the peer is an NTP server for 192.0.2.0/30 and nothing else
cat >/tmp/peer.conf <<'EOC'
router-id 192.0.2.2
api socket /run/bgprouter-peer/api.sock
access-list 20 permit 192.0.2.0 0.0.0.3
ntp access-group serve-only 20
ntp master 7
EOC
cat >/tmp/sys.conf <<'EOC'
hostname sysedge
router-id 192.0.2.1
access-list 10 permit 10.99.99.0 0.0.0.255
ip http server 0.0.0.0:8080
username admin secret adminpw
username viewer privilege 1 secret look
ip http access-class 10
clock timezone Europe/Berlin
ntp server 192.0.2.2 iburst minpoll 4
no ntp update-clock
logging host 192.0.2.2 transport udp port 5514
logging trap informational
logging persistent url /tmp/plog
logging level ntp debugging
EOC
ip netns exec peer sh -c 'nc -l -u -p 5514 >/tmp/syslog.out 2>&1' &
ip netns exec peer bgprouter -config /tmp/peer.conf >/tmp/peer.log 2>&1 &
bgprouter -config /tmp/sys.conf >/tmp/sys.log 2>&1 &
pid=$!
pass=0
failed=0
ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
cli() { bgprouter cli -c "$1"; }
sleep 25

check "kernel host name follows hostname" sh -c '[ "$(hostname)" = sysedge ]'
check "/etc/localtime is the configured zone" sh -c 'date +%Z | grep -Eq "CET|CEST"'
check "show clock uses the zone" sh -c 'bgprouter cli -c "show clock" | grep -Eq "CET|CEST"'
assoc=$(cli "show ntp associations")
echo "$assoc"
check "NTP server chosen as system peer" sh -c "echo '$assoc' | grep -q '^\*~192.0.2.2'"
check "NTP server answered (stratum 7)" sh -c "echo '$assoc' | grep '192.0.2.2' | awk '{print \$3}' | grep -qx 7"
check "the peer counts the replies it served" sh -c 'BGPROUTER_API=/run/bgprouter-peer/api.sock bgprouter cli -a /run/bgprouter-peer/api.sock -c "show ntp status" | grep -q "serving time: [1-9]"'
cli "show logging" | head -8
check "syslog message reached the server" sh -c 'grep -q "bgprouter" /tmp/syslog.out'
check "syslog is RFC 5424 with the host name" sh -c 'grep -Eq "<1[0-9][0-9]>1 [0-9T:.+-]+ sysedge bgprouter" /tmp/syslog.out'
check "persistent log file written" sh -c 'grep -q ntp /tmp/plog/bgprouter.log'
check "access-class rules in nftables" sh -c 'nft list table inet bgprouter_mgmt | grep -q "tcp dport 8080"'
check "access-class drops a denied source" sh -c '! ip netns exec peer wget -T 3 -q -O- http://admin:adminpw@192.0.2.1:8080/api/system'
check "loopback still reaches the web UI" wget -T 3 -q -O- http://admin:adminpw@127.0.0.1:8080/api/system
check "privilege 1 may read" wget -T 3 -q -O- http://viewer:look@127.0.0.1:8080/api/system
check "privilege 1 may not change" sh -c 'wget -T 3 -q -O- --header "X-Requested-With: bgprouter" --post-data x http://viewer:look@127.0.0.1:8080/api/logs/clear 2>&1 | grep -q 403'
check "reload in is refused in a container" sh -c '! bgprouter cli -c "reload in 30" </dev/null'
check "show processes cpu" sh -c 'bgprouter cli -c "show processes cpu sorted" | grep -q "CPU utilization"'
check "show file systems" sh -c 'bgprouter cli -c "show file systems" | grep -q "%"'

# removing the commands puts the system back
cat >/tmp/sys.conf <<'EOC'
router-id 192.0.2.1
EOC
kill -HUP "$pid"
sleep 5
check "time zone file restored" sh -c '! date +%Z | grep -Eq "CET|CEST"'
check "access-class table removed" sh -c '! nft list table inet bgprouter_mgmt'
kill "$pid"
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]
