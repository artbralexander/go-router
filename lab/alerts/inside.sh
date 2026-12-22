#!/bin/bash
# Runs inside the container of lab/alerts/verify.sh.
#
#   nb (FRR: BGP AS 65002, OSPF) --eth1-- router --eth2-- rx (webhooks, Postfix; later in vrf mgmt)
#   fl (nothing)                 --eth3--        --eth4-- isp (the gateway of a WAN uplink)
set -u
pass=0
failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then ok "$name"; else bad "$name"; head -5 /tmp/check.out | cut -c1-300; fi; }
wait_for() {
	local secs=$1 name=$2 i=0; shift 2
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/dev/null 2>&1; then ok "$name"; return 0; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"
}
cli() { bgprouter cli -c "$1"; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli >/tmp/conf.out 2>&1; grep '^%' /tmp/conf.out; true; }
got() { python3 /lab/alerts/got.py /tmp/hook.log "$1"; }
mail_has() { grep -h '^[A-Za-z0-9+/=]*$' /var/mail/noc 2>/dev/null | python3 -c '
import base64, re, sys
box = open("/var/mail/noc").read()
text = ""
for m in re.split(r"(?m)^From ", box)[1:]:
    head, _, body = m.partition("\n\n")
    text += head + "\n" + base64.b64decode(body).decode() + "\n"
sys.exit(0 if re.search(sys.argv[1], text) else 1)' "$1"; }

sysctl -qw net.ipv4.ip_forward=1
host() { # host NAME PORT ADDR GW
	ip netns add "$1"
	ip link add "$2" type veth peer name eth0 netns "$1"
	ip link set "$2" up
	ip -n "$1" link set lo up
	ip -n "$1" link set eth0 up
	ip -n "$1" addr add "$3" dev eth0
	ip -n "$1" route add default via "$4"
}
host nb eth1 10.1.0.2/24 10.1.0.1
host rx eth2 192.0.2.2/24 192.0.2.1
host fl eth3 10.3.0.2/24 10.3.0.1
host isp eth4 203.0.113.1/24 203.0.113.2

# ---- the lab CA, one that expires soon, and the receivers' certificate
mkdir -p /tmp/ca && cd /tmp/ca || exit 1
ca() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.pem" -days "$3" -subj "/CN=$2" \
	-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null; }
ca lab "Lab CA" 365
ca old "Old CA" 5
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout srv.key -out srv.csr -subj "/CN=mail.example.com" 2>/dev/null
printf 'subjectAltName=DNS:mail.example.com,DNS:hooks.example.com,IP:192.0.2.2\n' >srv.ext
openssl x509 -req -in srv.csr -CA lab.pem -CAkey lab.key -CAcreateserial -days 90 -extfile srv.ext -out srv.pem 2>/dev/null
cd / || exit 1

# ---- receivers
: >/tmp/hook.log
ip netns exec rx python3 /lab/alerts/recv.py 192.0.2.2 443 /tmp/hook.log /tmp/ca/srv.pem /tmp/ca/srv.key 2>/tmp/recv1.err &
ip netns exec rx python3 /lab/alerts/recv.py 192.0.2.2 8080 /tmp/plain.log 2>/tmp/recv2.err &
mkdir -p /etc/sasl2
printf 'pwcheck_method: auxprop\nauxprop_plugin: sasldb\nmech_list: PLAIN LOGIN\n' >/etc/sasl2/smtpd.conf
echo mailpass77 | saslpasswd2 -p -c -u mail.example.com router
chgrp postfix /etc/sasl2/sasldb2 /etc/sasldb2 2>/dev/null; chmod 640 /etc/sasl2/sasldb2 /etc/sasldb2 2>/dev/null
postconf -e myhostname=mail.example.com mydestination=example.com inet_interfaces=all inet_protocols=ipv4 mynetworks=127.0.0.0/8 \
	smtpd_tls_cert_file=/tmp/ca/srv.pem smtpd_tls_key_file=/tmp/ca/srv.key smtpd_tls_security_level=may smtpd_tls_auth_only=yes \
	smtpd_sasl_auth_enable=yes smtpd_sasl_path=smtpd 'smtpd_sasl_local_domain=$myhostname' mail_spool_directory=/var/mail \
	'smtpd_recipient_restrictions=permit_sasl_authenticated,reject' maillog_file=/dev/stdout smtpd_peername_lookup=no
postconf -M submission/inet="submission inet n - n - - smtpd"
postconf -M smtps/inet="smtps inet n - n - - smtpd -o smtpd_tls_wrappermode=yes"
newaliases 2>/dev/null
mkdir -p /var/mail
ip netns exec rx postfix start-fg >/tmp/postfix.log 2>&1 &

# ---- the neighbor
cat >/tmp/frr.conf <<'X'
hostname nb
router bgp 65002
 bgp router-id 10.0.0.2
 no bgp ebgp-requires-policy
 neighbor 10.1.0.1 remote-as 65001
 neighbor 10.1.0.1 timers 3 9
 neighbor 10.1.0.1 timers connect 2
interface eth0
 ip ospf area 0
 ip ospf hello-interval 1
 ip ospf dead-interval 4
router ospf
 ospf router-id 10.0.0.2
X
mkdir -p /run/frr && chown frr:frr /run/frr /tmp/frr.conf
frr() { ip netns exec nb "/usr/lib/frr/$1" -d -A 127.0.0.1 -f /tmp/frr.conf -i "/run/frr/$1.pid" >/tmp/$1.log 2>&1 || ip netns exec nb "/usr/sbin/$1" -d -A 127.0.0.1 -f /tmp/frr.conf -i "/run/frr/$1.pid" >>/tmp/$1.log 2>&1; }
frr zebra; sleep 1; frr bgpd; frr ospfd

echo '192.0.2.2 mail.example.com hooks.example.com' >>/etc/hosts
cat >/tmp/r.conf <<'X'
hostname edge1
router-id 10.0.0.1
username admin secret adminpw
ip http server 192.0.2.1:8088
crypto pki trustpoint LAB
crypto pki trustpoint OLD
interface eth1
 description to the neighbor
 ip address 10.1.0.1 255.255.255.0
 ip ospf 1 area 0
 ip ospf hello-interval 1
 ip ospf dead-interval 4
 vrrp 5 address-family ipv4
  address 10.1.0.254 primary
interface eth2
 ip address 192.0.2.1 255.255.255.0
interface eth3
 ip address 10.3.0.1 255.255.255.0
interface eth4
 ip address 203.0.113.2 255.255.255.0
router ospf 1
router bgp 65001
 neighbor 10.1.0.2 remote-as 65002
 neighbor 10.1.0.2 description transit
wan uplink ISP1
 interface eth4
 ip next-hop 203.0.113.1
call-home
 sender from router@example.com
 mail-server mail.example.com priority 1 username router password mailpass77
 trustpoint LAB
 hold-time 5
 group-delay 3
 rate-limit 600
 threshold certificate 30
 profile HOOK
  destination address http https://hooks.example.com/services/s3cretpath
  destination http-header Authorization Bearer s3crettoken
  subscribe-to-alert-group all
  subscribe-to-alert-group syslog severity warnings pattern "source blocked"
 profile MAIL
  destination address email noc@example.com
  subscribe-to-alert-group bgp
  subscribe-to-alert-group igp
X
start_router() {
	bgprouter -config /tmp/r.conf >>/tmp/router.log 2>&1 &
	pid=$!
	local i=0
	until cli "show version" >/dev/null 2>&1 || [ $i -gt 30 ]; do sleep 1; i=$((i + 1)); done
}
start_router

echo "== start =="
wait_for 60 "BGP to FRR established" sh -c 'bgprouter cli -c "show ip bgp summary" | grep "^10.1.0.2" | grep -vq "Active\|Idle\|Connect\|Open"'
wait_for 60 "OSPF to FRR full" sh -c 'bgprouter cli -c "show ip ospf neighbor" | grep -qi full'
cli "call-home test" >/tmp/test0.out 2>&1
check "without the lab CA the certificates are refused" sh -c 'grep "Profile HOOK" /tmp/test0.out | grep -qi "failed.*\(trustpoint\|unknown authority\)"'
check "import both CAs" sh -c 'bgprouter cli -c "crypto pki import LAB ca url /tmp/ca/lab.pem" | grep -q accepted && bgprouter cli -c "crypto pki import OLD ca url /tmp/ca/old.pem" | grep -q accepted'

echo "== test command =="
cli "call-home test message Hello from the lab" >/tmp/test1.out 2>&1
check "both destinations answer" sh -c 'grep -q "Profile HOOK, http https://hooks.example.com: sent" /tmp/test1.out && grep -q "Profile MAIL, email noc@example.com: sent" /tmp/test1.out'
cat /tmp/test1.out
check "the webhook got JSON, the path and the header" got 'any(p["path"] == "/services/s3cretpath" and p["auth"] == "Bearer s3crettoken" and p["doc"]["test"] and "Hello from the lab" in p["doc"]["text"] and p["doc"]["router"] == "edge1" for p in posts)'
wait_for 15 "Postfix delivered the mail" mail_has 'Hello from the lab'
check "over TLS, with the login" sh -c 'grep -q "sasl_method=PLAIN, sasl_username=router" /tmp/postfix.log && grep -q "starttls=1 auth=1 mail=1 rcpt=1 data=1" /tmp/postfix.log'
wait_for 15 "alert: the router started" got 'one("system", "start")'
wait_for 40 "alert: the CA that expires in 4 days" got 'any("Old CA" in a["text"] and "expires in 4 days" in a["text"] for a in one("certificate", "OLD", "problem"))'
wait_for 20 "alert: the router became VRRP master" got 'any("is now Master" in a["text"] for a in one("vrrp", "eth1/5"))'

echo "== the neighbor's BGP daemon dies and returns =="
kill -9 "$(cat /run/frr/bgpd.pid)"
wait_for 30 "webhook: BGP neighbor down" got 'any("BGP neighbor 10.1.0.2 (transit) is down" in a["text"] for a in one("bgp", "10.1.0.2", "problem"))'
wait_for 20 "mail: BGP neighbor down" mail_has 'PROBLEM errors: BGP neighbor 10.1.0.2 \(transit\) is down'
check "show call-home alerts" sh -c 'bgprouter cli -c "show call-home alerts" | grep -q "reported .*errors .*bgp .*10.1.0.2"'
rm -f /run/frr/bgpd.pid; frr bgpd
wait_for 60 "webhook: recovery with its duration" got 'any(a["duration_seconds"] >= 5 and "is up, AS 65002, after" in a["text"] for a in one("bgp", "10.1.0.2", "recovered"))'
wait_for 20 "mail: recovery" mail_has 'RECOVERED errors: BGP neighbor 10.1.0.2'
check "the subject of the mail" mail_has 'Subject: \[edge1\] PROBLEM: BGP neighbor 10.1.0.2'

echo "== a cable is pulled: everything over it in few messages =="
n0=$(got 'len(posts)')
ip -n nb link set eth0 down
wait_for 40 "interface, OSPF and BGP alerts" got 'one("interface", "eth1", "problem") and one("igp", "ospf/eth1/10.0.0.2", "problem") and len(one("bgp", "10.1.0.2", "problem")) == 2'
n1=$(got 'len(posts)')
echo "     $((n1 - n0)) messages"
check "in at most 4 messages" test $((n1 - n0)) -le 4
ip -n nb link set eth0 up; ip -n nb route replace default via 10.1.0.1
wait_for 90 "all of them recovered" got 'one("interface", "eth1", "recovered") and one("igp", "ospf/eth1", "recovered") and len(one("bgp", "10.1.0.2", "recovered")) == 2'

echo "== a link that flaps 60 times =="
for i in $(seq 60); do ip -n fl link set eth0 down; sleep 0.4; ip -n fl link set eth0 up; sleep 0.4; done
wait_for 60 "recovered once it is quiet" got 'one("interface", "eth3", "recovered")'
got '[(a["status"], a["text"], a.get("count")) for a in one("interface", "eth3")]'
check "one alert and one recovery for 60 flaps" got 'len(one("interface", "eth3")) == 2 and "Flapping" in one("interface", "eth3")[0]["text"] and one("interface", "eth3")[1]["count"] == 60'

echo "== an uplink fails =="
ip -n isp link set eth0 down
wait_for 40 "alert: WAN uplink ISP1 down" got 'any("WAN uplink ISP1 (eth4) is down" in a["text"] for a in one("wan", "ISP1", "problem"))'
ip -n isp link set eth0 up
wait_for 60 "recovery of the uplink" got 'one("wan", "ISP1", "recovered")'

echo "== disk, lockout, log line, configuration =="
dd if=/dev/zero of=/dev/shm/fill bs=1M count=$(( $(df -m /dev/shm | awk 'NR==2{print $4}') * 95 / 100 )) 2>/dev/null
wait_for 60 "alert: file system nearly full" got 'any("full" in a["text"] for a in one("environment", "disk:/dev/shm", "problem"))'
rm -f /dev/shm/fill
wait_for 60 "recovery of the file system" got 'one("environment", "disk:/dev/shm", "recovered")'
for i in $(seq 7); do ip netns exec rx curl -s -o /dev/null -u admin:wrong$i http://192.0.2.1:8088/api/system; done
wait_for 20 "alert: login lockout" got 'any("192.0.2.2 is blocked" in a["text"] for a in one("login", "web"))'
wait_for 10 "alert: the log line that matches the pattern" got 'one("syslog", "web UI")'
conf "interface eth4" "description one"
wait_for 20 "alert: configuration changed" got 'one("configuration")'

echo "== the way to the receivers is cut for 45 seconds =="
ip -n rx link set eth0 down
sleep 5
kill -9 "$(cat /run/frr/bgpd.pid)"; rm -f /run/frr/bgpd.pid
at=$(date +%s)
sleep 40
check "the alerts wait" sh -c 'bgprouter cli -c "show call-home" | grep -q "queued [1-9]"'
check "the log says the delivery failed, without secrets" sh -c 'grep "call-home: delivery failed" /tmp/router.log | grep -v s3cret | grep -q "profile=HOOK"'
ip -n rx link set eth0 up; ip -n rx route replace default via 192.0.2.1
wait_for 60 "delivered afterwards with the original time" got "any(abs(a['happened'] - $at) <= 12 and a['arrived'] - a['happened'] > 25 for a in one('bgp', '10.1.0.2', 'problem'))"
wait_for 60 "also by mail" mail_has '(PROBLEM errors: BGP[\s\S]*){3}'
frr bgpd
wait_for 60 "BGP is back" got 'len(one("bgp", "10.1.0.2", "recovered")) == 3'
check "no alert was delivered twice" got 'len({a["id"] for a in alerts if a["id"] != "test"}) == len([a for a in alerts if a["id"] != "test"])'

echo "== a body of its own, plain HTTP, exclude, a refusing server =="
conf "call-home" "exclude configuration *" "profile CHAT" "destination address http http://192.0.2.2:8080/chat" \
	'body {"text":"$text","n":$count,"router":"$hostname"}' "subscribe-to-alert-group interface"
check "test only profile CHAT" sh -c 'bgprouter cli -c "call-home test profile CHAT" | grep -c Profile | grep -qx 1'
check "the document of the template" python3 -c 'import json; d=json.loads(json.loads(open("/tmp/plain.log").readlines()[-1])["body"]); assert "Test message" in d["text"] and d["n"]==1 and d["router"]=="edge1", d'
conf "call-home" "profile CHAT" "destination address http http://192.0.2.2:8080/refuse/s3cretplain"
cli "call-home test profile CHAT" >/tmp/test2.out 2>&1
check "a refusal is shown without the secret path" sh -c 'grep -q "failed: HTTP 403" /tmp/test2.out && ! grep -q s3cretplain /tmp/test2.out'
conf "call-home" "no mail-server mail.example.com" "mail-server mail.example.com priority 1 username router password wrongpw"
cli "call-home test profile MAIL" >/tmp/test3.out 2>&1
check "a wrong mail password is shown without the password" sh -c 'grep -q "failed.*login: 535" /tmp/test3.out && ! grep -q wrongpw /tmp/test3.out'
conf "call-home" "no mail-server mail.example.com" "mail-server mail.example.com priority 1 secure tls username router password mailpass77"
check "TLS from the start, port 465" sh -c 'bgprouter cli -c "call-home test profile MAIL" | grep -q ": sent"'
conf "call-home" "profile MAIL" "destination address email nobody-here@example.com"
check "one unknown recipient does not stop the other" sh -c 'bgprouter cli -c "call-home test profile MAIL" | grep -q ": sent"'
c0=$(got 'len(one("configuration"))')
conf "interface eth4" "description two"; sleep 8
check "excluded: no alert for the change" got "len(one('configuration')) == $c0"
check "no secret in show running-config" sh -c '! bgprouter cli -c "show running-config" | grep -q "s3cret\|mailpass77"'
check "no secret in the log" sh -c '! grep -q "s3cret\|mailpass77\|wrongpw" /tmp/router.log'

echo "== receivers in a VRF, source interface =="
conf "vrf definition mgmt" "exit" "interface eth2" "vrf forwarding mgmt" "ip address 192.0.2.1 255.255.255.0" "exit" \
	"interface Loopback5" "vrf forwarding mgmt" "ip address 198.51.100.5 255.255.255.255"
sleep 3
check "from the global table there is no way" sh -c 'bgprouter cli -c "call-home test profile HOOK" 2>&1 | grep -q failed'
conf "call-home" "vrf mgmt" "source-interface Loopback5" "profile HOOK" "destination address http https://192.0.2.2/services/s3cretpath" \
	"exit" "no mail-server mail.example.com" "mail-server 192.0.2.2 priority 1 username router password mailpass77"
cli "call-home test" >/tmp/test4.out 2>&1
check "through vrf mgmt both work" sh -c 'grep -q "HOOK.*: sent" /tmp/test4.out && grep -q "MAIL.*: sent" /tmp/test4.out'
check "from the source interface's address" got 'posts[-1]["from"] == "198.51.100.5"'
grep Profile /tmp/test4.out

echo "== restart and removal =="
cli "write memory" >/dev/null 2>&1
s0=$(got 'len(one("system", "start"))')
kill -TERM "$pid"; wait "$pid"
start_router
wait_for 40 "after a restart: the router started" got "len(one('system', 'start')) == $s0 + 1"
wait_for 40 "alert: a component that cannot start (the web UI's address is in the VRF now)" got 'any("Component web has failed" in a["text"] for a in one("component", "web", "problem"))'
conf "no call-home"
check "show call-home: not configured" sh -c 'bgprouter cli -c "show call-home" | grep -q "not configured"'
check "nothing left in the configuration" sh -c '! bgprouter cli -c "show running-config" | grep -q call-home'
n=$(got 'len(posts)')
ip -n fl link set eth0 down; sleep 15
check "no more messages" got "len(posts) == $n"
kill -TERM "$pid"; wait "$pid"
check "no error and no panic in the log" sh -c '! grep -E "level=ERROR|panic" /tmp/router.log | grep -v component=web'
if [ "$failed" -ne 0 ]; then
	echo "--- router log"; grep -E 'WARN|ERROR|call-home' /tmp/router.log | tail -40 | cut -c1-300
	echo "--- postfix"; tail -15 /tmp/postfix.log
	echo "--- alerts"; got '"\n".join(" ".join([a["time"], a["group"], a["object"], a["status"], a["text"]]) for a in alerts)'
	cat /tmp/test*.out /tmp/recv*.err
fi
ip netns exec rx postfix stop >/dev/null 2>&1
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]
