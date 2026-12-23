#!/bin/sh
# AAA on a real kernel (run by lab/aaa/verify.sh in the bgplab-aaa image).
#   netns mgr: 10.9.0.2, reached through VRF mgmt (m0, 10.9.0.1): FreeRADIUS and the
#              TACACS+ test server; the management station that may SSH in
#   netns out: 10.8.0.2, reached in the default VRF (d0, 10.8.0.1): may not SSH in
set -u
pass=0
failed=0
ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
wait_for() {
	secs=$1; name=$2; shift 2
	i=0
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/dev/null 2>&1; then ok "$name"; return; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"
}
cli() { bgprouter cli -c "$1"; }
# web REQUEST: wget's status line ends up in the output; the code is what the tests grep
web() { # USER PASS PATH [post] [address]
	addr=${5:-127.0.0.1}
	if [ "${4:-}" = post ]; then
		wget -S -T 20 -q -O /dev/null --header "X-Requested-With: bgprouter" --post-data x "http://$1:$2@$addr:8080$3" 2>&1 | grep -o 'HTTP/1.[01] [0-9]*' | tail -1 | cut -d' ' -f2
	else
		wget -S -T 20 -q -O /dev/null "http://$1:$2@$addr:8080$3" 2>&1 | grep -o 'HTTP/1.[01] [0-9]*' | tail -1 | cut -d' ' -f2
	fi
}
code_is() { [ "$(web "$@" | tail -1)" = "$WANT" ]; }
expect() { WANT=$1; shift; name=$1; shift; got=$(web "$@"); if [ "$got" = "$WANT" ]; then ok "$name"; else bad "$name (HTTP $got, want $WANT)"; fi; }

ip netns add mgr
ip netns add out
ip link add m0 type veth peer name m1 netns mgr
ip link add d0 type veth peer name d1 netns out
for ns in mgr out; do ip -n $ns link set lo up; done
ip -n mgr addr add 10.9.0.2/24 dev m1
ip -n mgr link set m1 up
ip -n mgr route add default via 10.9.0.1
ip -n out addr add 10.8.0.2/24 dev d1
ip -n out link set d1 up
ip -n out route add default via 10.8.0.1
ip link set m0 up
ip link set d0 up

# SSH keys of the management station
mkdir -p /tmp/k
ssh-keygen -q -t ed25519 -N '' -f /tmp/k/ops
ssh-keygen -q -t ed25519 -N '' -f /tmp/k/viewer
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 -o LogLevel=ERROR"

# FreeRADIUS in mgr: alice is level 15 (Cisco-AVPair), bob NAS-Prompt (level 1)
cat >>/etc/raddb/clients.conf <<'EOC'
client aaalab {
	ipaddr = 10.9.0.1
	secret = radkey123
}
EOC
cat >/etc/raddb/mods-config/files/authorize <<'EOC'
alice Cleartext-Password := "wonderland"
	Cisco-AVPair = "shell:priv-lvl=15"
bob Cleartext-Password := "builder"
	Service-Type = NAS-Prompt-User
radview Cleartext-Password := "viewpw"
	Cisco-AVPair = "shell:cli-view-name=OPERATOR"
radlost Cleartext-Password := "viewpw"
	Cisco-AVPair = "shell:cli-view-name=NOWHERE"
EOC
ip netns exec mgr radiusd -f -l /tmp/radius.log &
radpid=$!
# the TACACS+ test server (TestAAALabServer): ops level 15, viewer level 1, "clear" denied
ip netns exec mgr env AAA_LAB_SERVER=10.9.0.2:11812,10.9.0.2:49,/tmp/tac.records aaatest -test.run '^TestAAALabServer$' >/tmp/tac.log 2>&1 &
tacpid=$!

conf() { # the router configuration; $1 is the web login list
	cat >/tmp/aaa.conf <<EOC
hostname aaalab
router-id 10.8.0.1
vrf definition mgmt
interface m0
 vrf forwarding mgmt
 ip address 10.9.0.1 255.255.255.0
interface d0
 ip address 10.8.0.1 255.255.255.0
ip http server 0.0.0.0:8080
username admin secret adminpw
ip ssh server
ip ssh server vrf mgmt
username ops ssh public-key $(cat /tmp/k/ops.pub)
username viewer ssh public-key $(cat /tmp/k/viewer.pub)
aaa new-model
radius server R1
 address ipv4 10.9.0.2
 key radkey123
 timeout 2
 retransmit 1
tacacs server T1
 address ipv4 10.9.0.2
 key tackey123
 timeout 2
aaa group server radius RADS
 server name R1
 ip vrf forwarding mgmt
aaa group server tacacs+ TACS
 server name T1
 ip vrf forwarding mgmt
aaa authentication login default group RADS local
aaa authentication login TACL group TACS local
aaa authorization exec default group RADS group TACS if-authenticated
aaa authorization commands 15 default group TACS if-authenticated
aaa accounting exec default start-stop group RADS
aaa accounting commands 15 default stop-only group TACS
aaa local authentication attempts max-fail 3
$1
EOC
}
conf "ip http authentication aaa"
bgprouter -config /tmp/aaa.conf >/tmp/router.log 2>&1 &
pid=$!
wait_for 40 "router API up" bgprouter cli -c "show version"
wait_for 30 "sshd listens in VRF mgmt" sh -c 'ss -ltnH | grep -q "%mgmt:22"'

echo "== management VRF =="
wait_for 20 "SSH through VRF mgmt" sh -c "ip netns exec mgr ssh $SSHOPT -i /tmp/k/ops ops@10.9.0.1 'show privilege' | grep -q 'level is 15'"
check "no SSH through the default VRF" sh -c "! ip netns exec out ssh $SSHOPT -i /tmp/k/ops ops@10.8.0.1 'show privilege'"

echo "== web UI through RADIUS (FreeRADIUS) =="
expect 200 "RADIUS user logs in" alice wonderland /api/system
expect 200 "RADIUS level 15 (Cisco-AVPair) may change" alice wonderland /api/logs/clear post
expect 200 "NAS-Prompt user logs in" bob builder /api/system
expect 403 "NAS-Prompt user is read only" bob builder /api/logs/clear post
expect 401 "RADIUS reject" alice wrong /api/system
expect 401 "a reject does not fall back to local" admin adminpw /api/system
check "show users lists the web session" sh -c 'bgprouter cli -c "show users" | grep -q "http.*alice.*group RADS"'
wait_for 10 "RADIUS accounting start received" sh -c 'grep -rqs "User-Name = \"alice\"" /var/log/radius/radacct/ && grep -rqs "Acct-Status-Type = Start" /var/log/radius/radacct/'
check "clear users ends the web session" sh -c 'bgprouter cli -c "clear users alice" | grep -q cleared'
expect 401 "cleared web session must log in again" alice wonderland /api/system
expect 200 "and then logs in" alice wonderland /api/system
wait_for 10 "RADIUS accounting stop received" grep -rqs "Acct-Status-Type = Stop" /var/log/radius/radacct/
check "show aaa servers counts" sh -c 'bgprouter cli -c "show aaa servers" | grep -A1 "RADIUS server R1" | grep -q "accepts [1-9]"'
check "keys hidden in show running-config" sh -c '! bgprouter cli -c "show running-config" | grep -Eq "radkey123|tackey123"'
check "keys hidden in the log" sh -c '! grep -Eq "radkey123|tackey123" /tmp/router.log'

echo "== SSH CLI sessions through TACACS+ =="
ssho() { ip netns exec mgr ssh $SSHOPT -i /tmp/k/$1 $1@10.9.0.1 "$2" 2>&1; }
check "exec authorization: ops level 15" sh -c "ip netns exec mgr ssh $SSHOPT -i /tmp/k/ops ops@10.9.0.1 'show privilege' | grep -q 'level is 15'"
check "exec authorization: viewer level 1" sh -c "ip netns exec mgr ssh $SSHOPT -i /tmp/k/viewer viewer@10.9.0.1 'show privilege' | grep -q 'level is 1\$'"
out=$(ssho ops "show version")
check "permitted command runs" sh -c "echo '$out' | grep -qi 'version'"
out=$(ssho ops "clear logging")
check "denied command: Command authorization failed" sh -c "echo '$out' | grep -q 'Command authorization failed'"
printf 'configure terminal\nlogging buffered 100000\nend\n' | ip netns exec mgr ssh $SSHOPT -i /tmp/k/ops ops@10.9.0.1 >/tmp/cfg.out 2>&1
check "configuration over SSH applied" sh -c 'bgprouter cli -c "show running-config" | grep -q "logging buffered 100000"'
wait_for 10 "TACACS+ command accounting (level 15)" grep -q "cmd=logging buffered 100000 <cr>" /tmp/tac.records
check "configuration lines authorized one by one" grep -q "cmd=logging cmd-arg=buffered cmd-arg=100000" /tmp/tac.records
check "TACACS+ exec authorization asked" grep -q "ops service=shell cmd=" /tmp/tac.records
wait_for 10 "RADIUS exec accounting of the SSH session" sh -c 'grep -rqs "User-Name = \"ops\"" /var/log/radius/radacct/'
check "show users over SSH lists the vty session" sh -c "ip netns exec mgr ssh $SSHOPT -i /tmp/k/ops ops@10.9.0.1 'show users' | grep -q vty"
check "root on the socket is not subject to AAA" sh -c 'bgprouter cli -c "show privilege" | grep -q "level is 15"'

. /lab/aaa/roles.sh

echo "== web UI through TACACS+ =="
conf "ip http authentication aaa login-authentication TACL"
kill -HUP $pid
WANT=200
wait_for 20 "TACACS+ web login" code_is ops opspw /api/system
expect 200 "TACACS+ level 15 may change (command authorization: api)" ops opspw /api/logs/clear post
expect 403 "TACACS+ level 1 is read only" viewer viewpw /api/logs/clear post

echo "== servers down: fallback =="
kill $radpid $tacpid
sleep 1
expect 200 "local user logs in when TACACS+ is down" admin adminpw /api/system
out=$(ssho ops "clear logging")
check "commands: if-authenticated after TACACS+ is down" sh -c "! echo '$out' | grep -q 'authorization failed'"
for i in 1 2 3; do web admin bad /api/system post 10.8.0.1 >/dev/null; done
expect 401 "local user locked out after max-fail" admin adminpw /api/system "" 10.8.0.1
check "show aaa local user lockout" sh -c 'bgprouter cli -c "show aaa local user lockout" | grep -q "admin.*true"'
check "clear aaa local user lockout" bgprouter cli -c "clear aaa local user lockout all"
expect 200 "unlocked user logs in" admin adminpw /api/system "" 10.8.0.1

echo "== AAA removed =="
grep -v -e '^aaa' -e '^radius' -e '^tacacs' -e '^ address' -e '^ key' -e '^ timeout' -e '^ retransmit' -e '^ server name' -e '^ ip vrf' -e '^ip http authentication' /tmp/aaa.conf >/tmp/plain.conf
cp /tmp/plain.conf /tmp/aaa.conf
kill -HUP $pid
wait_for 20 "web UI local again" code_is admin adminpw /api/system
check "SSH CLI without AAA" sh -c "ip netns exec mgr ssh $SSHOPT -i /tmp/k/viewer viewer@10.9.0.1 'show privilege' | grep -q 'level is 15'"
kill $pid
grep -E 'WARN|ERROR' /tmp/router.log | grep -v 'servers unavailable' | tail -15
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]
