#!/bin/sh
# Run by lab/netconf/verify.sh.
#   netns mgr: 10.8.0.2, the management station; the router is 10.8.0.1 on d0
#   netns far: 10.9.0.2 behind d2 in VRF mgmt
set -u
pass=0
failed=0
ok() { echo "  PASS  $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL  $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then ok "$name"; else bad "$name"; sed 's/^/        /' /tmp/check.out | cut -c1-600 | head -20; fi; }
refuse() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then bad "$name"; sed 's/^/        /' /tmp/check.out | cut -c1-600 | head -20; else ok "$name"; fi; }
wait_for() {
	secs=$1; name=$2; shift 2
	i=0
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/tmp/check.out 2>&1; then ok "$name"; return; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"; sed 's/^/        /' /tmp/check.out | cut -c1-600 | head -20
}
cli() { bgprouter cli -c "$1"; }
conf() { printf '%s\n' "configure terminal" "$@" end >/tmp/conf.in; bgprouter cli </tmp/conf.in; }
shown() { cli "$1" | grep -qE "$2"; }
m() { ip netns exec mgr "$@"; }
SSHO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -o ConnectTimeout=5"
EOM=']]>]]>'
HELLO="<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>$EOM"
rpc() { printf '<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1">%s</rpc>%s' "$1" "$EOM"; }
# raw NETNS ADDRESS USER SSHARGS RPC: one request over the OpenSSH client, the answer's text
# The input stays open until the server has ended the session: closing it earlier cuts the answer off.
raw() {
	rm -f /tmp/raw.end
	{ printf '%s' "$HELLO"; rpc "$5"; rpc "<close-session/>"; i=0; while [ ! -e /tmp/raw.end ] && [ "$i" -lt 100 ]; do sleep 0.2; i=$((i + 1)); done; } |
		{ ip netns exec "$1" timeout 20 ssh $SSHO -i /tmp/k/"$3" $4 "$3@$2" -s netconf; touch /tmp/raw.end; }
}

ip netns add mgr; ip netns add far
ip link add d0 type veth peer name d1 netns mgr
ip link add d2 type veth peer name d3 netns far
ip -n mgr link set lo up; ip -n far link set lo up
ip -n mgr addr add 10.8.0.2/24 dev d1; ip -n mgr addr add 10.8.0.3/24 dev d1; ip -n mgr link set d1 up
ip -n far addr add 10.9.0.2/24 dev d3; ip -n far link set d3 up
ip link set d0 up; ip link set d2 up
mkdir -p /work /tmp/k
for u in ops viewer limited; do ssh-keygen -q -t ed25519 -N '' -f /tmp/k/$u; done
cat >/work/router.conf <<EOC
hostname lab1
router-id 10.8.0.1
vrf definition mgmt
 rd 65001:1
interface d0
 description uplink "one" & <two>
 ip address 10.8.0.1 255.255.255.0
 ipv6 address 2001:db8:8::1/64
interface d2
 vrf forwarding mgmt
 ip address 10.9.0.1 255.255.255.0
ip route 203.0.113.0 255.255.255.0 10.8.0.2
ntp server 10.8.0.2 iburst
snmp-server community writer rw
ip ssh server
username ops ssh public-key $(cat /tmp/k/ops.pub)
username viewer ssh public-key $(cat /tmp/k/viewer.pub)
username viewer ssh privilege 1
username limited ssh public-key $(cat /tmp/k/limited.pub)
router bgp 65001
 neighbor 10.8.0.2 remote-as 65002
 neighbor 10.8.0.2 password peerpass
EOC
bgprouter -config /work/router.conf >/tmp/router.log 2>&1 &
wait_for 40 "router API up" cli "show version"
wait_for 30 "sshd listens" sh -c 'ss -ltnH | grep -q ":22 "'
[ "$failed" = 0 ] || { echo "the router did not start:"; tail -20 /tmp/router.log; echo "passed: $pass  failed: $failed"; exit 1; }

echo "== off by default =="
check "nothing on port 830" sh -c '! ss -ltnH | grep -q ":830 "'
raw mgr 10.8.0.1 ops "" "<get/>" >/tmp/off.out 2>&1
check "no subsystem on port 22" sh -c '! grep -q "<hello" /tmp/off.out'
conf netconf-yang >/dev/null
wait_for 20 "netconf-yang opens port 830" sh -c 'ss -ltnH | grep -q ":830 "'
check "show netconf-yang status" shown "show netconf-yang status" "830"

echo "== OpenSSH's client =="
F='<get-config><source><running/></source></get-config>'
for p in 830 22; do
	raw mgr 10.8.0.1 ops "-p $p" "$F" >/tmp/raw$p.out 2>&1
	check "the subsystem answers on port $p" grep -q "<hostname>lab1</hostname>" /tmp/raw$p.out
done
check "port 830 gives no CLI" sh -c "! ip netns exec mgr timeout 5 ssh $SSHO -p 830 -i /tmp/k/ops ops@10.8.0.1 'show version' </dev/null 2>&1 | grep -qi uptime"
check "port 22 still does" sh -c "ip netns exec mgr ssh $SSHO -i /tmp/k/ops ops@10.8.0.1 'show privilege' | grep -q 15"
check "no secrets" sh -c '! grep peerpass /tmp/raw830.out'
raw mgr 10.8.0.1 viewer "-p 830" "<edit-config><target><running/></target><config/></edit-config>" >/tmp/view.out 2>&1
check "privilege 1 cannot edit" grep -q access-denied /tmp/view.out
raw mgr 10.8.0.1 viewer "-p 830" "$F" >/tmp/view.out 2>&1
check "but read" grep -q "<hostname>lab1" /tmp/view.out

echo "== ncclient, writable running =="
runpy() {
	m python3 /lab/netconf/client.py "$1" >/tmp/client.out 2>&1
	grep -E '^  (PASS|FAIL)|^        ' /tmp/client.out
	pass=$((pass + $(grep -c '^  PASS' /tmp/client.out))); failed=$((failed + $(grep -c '^  FAIL' /tmp/client.out)))
	check "the client ran to its end ($1)" grep -q '^done$' /tmp/client.out
	grep -q '^done$' /tmp/client.out || tail -15 /tmp/client.out
}
runpy running
check "the CLI sees the change" shown "show running-config" "^hostname nc-running"

echo "== ncclient, candidate =="
conf "netconf-yang feature candidate-datastore" >/dev/null
runpy candidate
check "sessions are listed no more" sh -c '! bgprouter cli -c "show netconf-yang sessions" | grep -q " ops "'

echo "== a change that cuts the client off =="
m python3 /lab/netconf/client.py cutoff >/tmp/cut.out 2>&1 &
wait_for 20 "the change is there" shown "show running-config" "^hostname nc-cutoff"
wait_for 60 "and is undone when the session is gone" sh -c '! bgprouter cli -c "show running-config" | grep -q "^hostname nc-cutoff"'
cat /tmp/cut.out

echo "== models, with libyang =="
mkdir -p /tmp/own
for n in native state operations deviations; do
	raw mgr 10.8.0.1 ops "-p 830" "<get-schema xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\"><identifier>bgprouter-$n</identifier></get-schema>" >/tmp/schema.out 2>&1
	python3 - "$n" <<'EOP'
import re, sys, xml.etree.ElementTree as E
for part in open("/tmp/schema.out").read().split("]]>]]>"):
    if "ietf-netconf-monitoring" in part and "<data" in part:
        text = E.fromstring(part.strip()).findtext("{urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}data")
        open("/tmp/own/bgprouter-%s@%s.yang" % (sys.argv[1], re.search(r"revision (\S+)", text)[1]), "w").write(text)
EOP
done
check "get-schema gives the router's four modules" sh -c '[ "$(ls /tmp/own/*.yang | wc -l)" = 4 ]'
# The published ietf-netconf-notifications has a mistake: the "when" of a "uses" is evaluated
# from the notification itself (RFC 7950, 7.21.5), so its "../confirm-event" finds nothing and
# every event with a user is invalid. Notifications are checked with the path corrected;
# the check after them shows that the rule (a timeout names nobody) is still in force.
mkdir -p /work/fixed
for f in /yang/ietf-netconf-notifications@*.yang; do
	sed "s|when \"../confirm-event != 'timeout'\"|when \"confirm-event != 'timeout'\"|" "$f" >/work/fixed/"${f##*/}"
done
cat >/work/lint.sh <<'EOP'
cd /yang
n=/yang; [ "$1" != nc-notif ] || n=/work/fixed
exec yanglint -p /yang -p /tmp/own -F ietf-interfaces:if-mib -F ietf-ip: -F ietf-routing:router-id -F ietf-system:ntp,timezone-name \
	/yang/ietf-interfaces@*.yang /yang/ietf-ip@*.yang /yang/iana-if-type@*.yang /yang/ietf-routing@*.yang /yang/ietf-ipv4-unicast-routing@*.yang \
	/yang/ietf-ipv6-unicast-routing@*.yang /yang/ietf-system@*.yang /yang/ietf-restconf-monitoring@*.yang /yang/ietf-datastores@*.yang \
	/yang/ietf-netconf-monitoring@*.yang $n/ietf-netconf-notifications@*.yang /tmp/own/bgprouter-*.yang -t "$1" "$2"
EOP
# the last <data> of a file as a document without the envelope
bare() {
	python3 - "$1" "$2" <<'EOP'
import re, sys
t = [p for p in open(sys.argv[1]).read().split("]]>]]>") if "<data>" in p][-1]
open(sys.argv[2], "w").write(re.search(r"<data>(.*)</data>", t, re.S)[1])
EOP
}
raw mgr 10.8.0.1 ops "-p 830" "<get/>" >/tmp/get.out 2>&1; bare /tmp/get.out /tmp/get.xml
raw mgr 10.8.0.1 ops "-p 830" "$F" >/tmp/cfg.out 2>&1; bare /tmp/cfg.out /tmp/cfg.xml
check "libyang accepts <get>" sh /work/lint.sh data /tmp/get.xml
check "and <get-config>" sh /work/lint.sh config /tmp/cfg.xml
check "they are not empty" sh -c 'grep -q 203.0.113.0 /tmp/cfg.xml && grep -q "<session-id>" /tmp/get.xml && grep -q if-index /tmp/get.xml'
check "libyang accepts the notifications" sh -c 'ls /tmp/notif-*.xml && for f in /tmp/notif-*.xml; do sh /work/lint.sh nc-notif $f >/tmp/lint.out 2>&1 || { grep -v "^libyang warn" /tmp/lint.out; cat $f; exit 1; }; done'
cat >/tmp/bad.xml <<'EOP'
<notification xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><eventTime>2026-01-01T00:00:00Z</eventTime>
<netconf-confirmed-commit xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-notifications"><username>u</username><session-id>1</session-id><confirm-event>timeout</confirm-event></netconf-confirmed-commit></notification>
EOP
check "and would refuse a timeout that names a user" sh -c '! sh /work/lint.sh nc-notif /tmp/bad.xml >/tmp/bad.out 2>&1 && grep -q "confirm-event != .timeout.. not satisfied" /tmp/bad.out'

echo "== who may connect =="
raw far 10.9.0.1 ops "-p 830" "$F" >/tmp/vrf.out 2>&1
check "without ip ssh server vrf it answers in every VRF, as SSH" grep -q "<hello" /tmp/vrf.out
conf "ip ssh server vrf mgmt" >/dev/null
wait_for 20 "ip ssh server vrf: NETCONF moves too" sh -c 'ss -ltnH | grep -q "%mgmt:830"'
raw far 10.9.0.1 ops "-p 830" "$F" >/tmp/vrf.out 2>&1
check "it answers in the VRF" grep -q "<hostname>" /tmp/vrf.out
refuse "and not outside" m nc -z -w 3 10.8.0.1 830
conf "no ip ssh server vrf mgmt" "ip ssh server" >/dev/null
wait_for 20 "back in the default VRF" m nc -z -w 3 10.8.0.1 830
conf "access-list 10 permit host 10.8.0.2" "line vty 0 4" "access-class 10 in" >/dev/null
wait_for 20 "access-class has a rule for the port" sh -c 'nft list table inet bgprouter_mgmt | grep -q "dport 830"'
check "access-class lets a permitted host in" m nc -z -w 3 10.8.0.1 830
refuse "and stops others on port 830" m nc -z -w 3 -s 10.8.0.3 10.8.0.1 830
conf "line vty 0 4" "no access-class 10 in" >/dev/null

conf "aaa new-model" "enable secret e" "parser view OPS" "secret s" "commands exec include show version" "exit" "username limited ssh view OPS" >/dev/null
raw mgr 10.8.0.1 limited "-p 830" "$F" >/tmp/lim.out 2>&1
check "a user of a parser view gets nothing" sh -c '! grep -q "<hostname>" /tmp/lim.out'
check "and the log has the reason" sh -c 'bgprouter cli -c "show logging" | grep "session refused" | grep limited | grep -q "parser view OPS"'

echo "== the port, and off again =="
conf "netconf-yang ssh port 2830" >/dev/null
wait_for 20 "another port" sh -c 'ss -ltnH | grep -q ":2830 " && ! ss -ltnH | grep -q ":830 "'
raw mgr 10.8.0.1 ops "-p 2830" "$F" >/tmp/raw.out 2>&1
check "answers there" grep -q "<hostname>" /tmp/raw.out
m python3 /lab/netconf/client.py hold >/tmp/hold.out 2>&1 &
wait_for 20 "a session holds the lock" shown "show configuration lock" "netconf"
conf "no username limited" >/dev/null 2>&1
check "its lock stops the CLI" sh -c 'bgprouter cli -c "show running-config" | grep -q "^username limited"'
cli "clear configuration lock" >/dev/null
conf "no netconf-yang" >/dev/null
wait_for 20 "no netconf-yang closes the port" sh -c '! ss -ltnH | grep -q ":2830 "'
wait_for 20 "and ends the session" grep -q '^ended$' /tmp/hold.out
check "SSH goes on" sh -c "ip netns exec mgr ssh $SSHO -i /tmp/k/ops ops@10.8.0.1 'show privilege' | grep -q 15"
check "no ERROR in the log" sh -c '! grep -E "level=ERROR| ERROR |panic" /tmp/router.log'
echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ]
