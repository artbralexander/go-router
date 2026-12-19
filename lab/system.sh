#!/bin/sh
# System area on a real kernel: NTP client and server, remote syslog (UDP and TLS), time
# zone, host name, access-class, privilege levels, persistent logging, remote archive
# backups (HTTP PUT and scp), kron, login block-for and password min-length. Build the
# receiver, then run in an isolated router container:
#   docker run --rm -v "$PWD/lab/system:/m" -w /m -e CGO_ENABLED=0 golang:1.24-alpine go build -o recv recv.go
#   docker run --rm --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/system.sh
# The scp checks install openssh-server at run time and are skipped without network.
set -u
ip netns add peer
ip link add wan type veth peer name up0 netns peer
ip addr add 192.0.2.1/30 dev wan
ip link set wan up
ip -n peer link set lo up
ip -n peer addr add 192.0.2.2/30 dev up0
ip -n peer link set up0 up
# a second subnet for the TLS syslog and backup receiver
ip addr add 198.51.100.1/24 dev wan
ip -n peer addr add 198.51.100.2/24 dev up0
ip netns exec peer /lab/system/recv -ip 198.51.100.2 -pass bkpw-secret9 >/tmp/recv.log 2>&1 &
sshd=0
if apk add -q --no-cache openssh-server openssh-keygen >/dev/null 2>&1; then
	ssh-keygen -A >/dev/null 2>&1
	mkdir -p /root/.ssh /tmp/scp && chmod 700 /root/.ssh
	ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519
	cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys
	ip netns exec peer /usr/sbin/sshd -o PermitRootLogin=prohibit-password && sshd=1
fi
sleep 1
# the peer is an NTP server for 192.0.2.0/30 and nothing else
cat >/tmp/peer.conf <<'EOC'
router-id 192.0.2.2
api socket /run/bgprouter-peer/api.sock
access-list 20 permit 192.0.2.0 0.0.0.3
ntp access-group serve-only 20
ntp master 7
EOC
syncookies0=$(cat /proc/sys/net/ipv4/tcp_syncookies); ports0=$(cat /proc/sys/net/ipv4/ip_local_port_range | tr -s ' \t' ' ')
newcookies=$((1 - syncookies0)); [ "$syncookies0" = 2 ] && newcookies=0
cat >/tmp/sys.conf <<EOC
sysctl net.ipv4.tcp_syncookies $newcookies
sysctl net.ipv4.ip_local_port_range 20000 40000
EOC
cat >>/tmp/sys.conf <<'EOC'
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
logging host 198.51.100.2 transport tls ca-file /tmp/ca.pem
archive
 path http://bk:bkpw-secret9@198.51.100.2:8081/cfg/$h-$t.cfg
 write-memory
security passwords min-length 4
login block-for 20 attempts 3 within 60
kron policy-list LAB
 cli write memory
kron occurrence ONCE in 1 oneshot
 policy-list LAB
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

# syslog over TLS (RFC 5425 octet counting, certificate checked against ca-file)
check "TLS syslog message reached the receiver" sh -c 'grep -Eq "^<1[0-9][0-9]>1 [0-9T:.+-]+ sysedge bgprouter" /tmp/tls-syslog.out'
check "TLS syslog frames well formed" sh -c '! grep -q "BAD FRAME" /tmp/tls-syslog.out'
check "show logging lists the TLS host" sh -c 'bgprouter cli -c "show logging" | grep -q "198.51.100.2.*tls"'
check "archive password hidden in show running-config" sh -c 'r=$(bgprouter cli -c "show running-config"); echo "$r" | grep -q "path http://bk:.*@198.51.100.2" && ! echo "$r" | grep -q bkpw-secret9'

# kron: "in 1 oneshot" runs "write memory" a minute after start; write-memory uploads a copy
for i in $(seq 75); do ls /tmp/put/sysedge-*.cfg >/dev/null 2>&1 && break; sleep 1; done
bgprouter cli -c "show kron schedule detail"
check "kron ran its policy list" sh -c 'grep -q "kron: occurrence done" /tmp/sys.log'
check "kron counts the run" sh -c 'bgprouter cli -c "show kron schedule detail" | grep -q "runs 1, failures 0"'
check "write memory uploaded a copy over HTTP PUT" sh -c 'ls /tmp/put/sysedge-*.cfg'
check "uploaded copy is redacted" sh -c 'f=$(ls /tmp/put/sysedge-*.cfg | head -1); grep -q "^hostname sysedge" $f && grep -q "secret \*\*\*\*\*\*\*\*" $f && ! grep -q -e adminpw -e bkpw-secret9 $f'
n0=$(ls /tmp/put | wc -l)
sleep 1
check "archive config uploads at once" bgprouter cli -c "archive config"
check "a second file arrived" sh -c "[ \$(ls /tmp/put | wc -l) -gt $n0 ]"
check "show archive reports the uploads" sh -c 'bgprouter cli -c "show archive" | grep -q "Remote backup: http://bk@198.51.100.2"'
if [ "$sshd" = 1 ]; then
	printf '%s\n' "configure terminal" "archive" 'path scp://root@198.51.100.2/tmp/scp/$h.cfg' "end" | bgprouter cli >/dev/null
	check "archive config over scp" bgprouter cli -c "archive config"
	check "scp copy arrived" sh -c 'grep -q "^hostname sysedge" /tmp/scp/sysedge.cfg'
	check "scp host key learned (accept-new)" sh -c 'grep -q 198.51.100.2 /root/.ssh/known_hosts'
else
	echo "SKIP: scp backup (no openssh-server)"
fi
printf '%s\n' "configure terminal" "archive" "path http://bk:wrong@198.51.100.2:8081/cfg/x" "end" | bgprouter cli >/dev/null
check "a refused upload is an error" sh -c '! bgprouter cli -c "archive config"'
check "show archive keeps the error" sh -c 'bgprouter cli -c "show archive" | grep -q 401'

# security passwords min-length refuses a short new secret; the running config stays
out=$(printf '%s\n' "configure terminal" "username shorty secret abc" "end" | bgprouter cli 2>&1)
echo "$out" | tail -2
check "username with a 3-character secret refused" sh -c "echo '$out' | grep -q 'min-length is 4'"
check "refused user not configured" sh -c '! bgprouter cli -c "show running-config" | grep -q shorty'

# login block-for: three failures from one source block it, even with the right password
for i in 1 2 3; do wget -T 3 -q -O- http://admin:nope@127.0.0.1:8080/api/system >/dev/null 2>&1; done
check "source blocked after 3 failures" sh -c 'wget -T 3 -q -O- http://admin:adminpw@127.0.0.1:8080/api/system 2>&1 | grep -q 429'
check "show login lists the block" sh -c 'bgprouter cli -c "show login" | grep -q "127.0.0.1"'
check "the API socket is not blocked" sh -c 'bgprouter cli -c "show version"'

# kernel parameters (sysctl.go)
check "sysctl: tcp_syncookies set" [ "$(cat /proc/sys/net/ipv4/tcp_syncookies)" = "$newcookies" ]
check "sysctl: a two-field value set" sh -c '[ "$(cat /proc/sys/net/ipv4/ip_local_port_range | tr -s " \t" " ")" = "20000 40000" ]'
check "show sysctl lists the original" sh -c "bgprouter cli -c 'show sysctl' | grep -E 'net.ipv4.tcp_syncookies +$newcookies +$newcookies +$syncookies0'"
check "sysctl: a managed parameter is refused" sh -c 'bgprouter cli -c "configure terminal" -c "sysctl net.ipv4.ip_forward 0" -c end 2>&1 | grep -q "managed by the router"'

# removing the commands puts the system back
cat >/tmp/sys.conf <<'EOC'
router-id 192.0.2.1
EOC
kill -HUP "$pid"
sleep 5
check "time zone file restored" sh -c '! date +%Z | grep -Eq "CET|CEST"'
check "access-class table removed" sh -c '! nft list table inet bgprouter_mgmt'
check "sysctl: tcp_syncookies restored" [ "$(cat /proc/sys/net/ipv4/tcp_syncookies)" = "$syncookies0" ]
check "sysctl: port range restored" sh -c "[ \"\$(cat /proc/sys/net/ipv4/ip_local_port_range | tr -s ' \t' ' ')\" = '$ports0' ]"
kill "$pid"
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]
