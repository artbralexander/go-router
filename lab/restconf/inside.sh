#!/bin/sh
# Run by lab/restconf/verify.sh.
#   netns mgr: 10.8.0.2, the management station; the router is 10.8.0.1 on d0
#   netns far: 10.9.0.2 behind d2 in VRF mgmt, a collector there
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

ip netns add mgr; ip netns add far
ip link add d0 type veth peer name d1 netns mgr
ip link add d2 type veth peer name d3 netns far
ip -n mgr link set lo up; ip -n far link set lo up
ip -n mgr addr add 10.8.0.2/24 dev d1; ip -n mgr link set d1 up
ip -n far addr add 10.9.0.2/24 dev d3; ip -n far link set d3 up
ip link set d0 up; ip link set d2 up
mkdir -p /work
cat >/work/router.conf <<'EOC'
hostname lab1
router-id 10.8.0.1
vrf definition mgmt
 rd 65001:1
interface d0
 description uplink "one" & <two>
 ip address 10.8.0.1 255.255.255.0
 ip address 10.8.0.10 255.255.255.0 secondary
 ipv6 address 2001:db8:8::1/64
interface d2
 vrf forwarding mgmt
 ip address 10.9.0.1 255.255.255.0
interface Loopback1
 ip address 198.51.100.1 255.255.255.255
ip route 203.0.113.0 255.255.255.0 10.8.0.2
ip route 203.0.113.0 255.255.255.0 10.8.0.3
ip route 192.0.2.0 255.255.255.0 Null0
ipv6 route 2001:db8:9::/48 2001:db8:8::2
ntp server 10.8.0.2 iburst
clock timezone Europe/Berlin
ip prefix-list P seq 5 permit 192.0.2.0/24
route-map R permit 10
 match ip address prefix-list P
 set community 65001:1 additive
ip http server 10.8.0.1:443
ip http secure-server
username admin privilege 15 secret adminpass
username viewer privilege 1 secret viewerpass
snmp-server community writer rw
router bgp 65001
 neighbor 10.8.0.2 remote-as 65002
 neighbor 10.8.0.2 password peerpass
EOC
bgprouter -config /work/router.conf >/tmp/router.log 2>&1 &
wait_for 40 "router API up" cli "show version"
wait_for 30 "HTTPS listens" sh -c 'ss -ltnH | grep -q ":443 "'
[ "$failed" = 0 ] || { echo "the router did not start:"; tail -20 /tmp/router.log; echo "passed: $pass  failed: $failed"; exit 1; }
cp "$(find / -name web.crt -not -path '/proc/*' 2>/dev/null | head -1)" /tmp/router.crt
U=https://10.8.0.1/restconf
get() { m curl -sf --cacert /tmp/router.crt -u admin:adminpass "$@"; }

echo "== off by default =="
refuse "no RESTCONF without the command" get $U/data
conf restconf >/dev/null
check "restconf turns it on" get $U
check "show restconf" shown "show restconf" "https://10.8.0.1:443/restconf"

echo "== the protocol, from Python =="
m python3 /lab/restconf/client.py /tmp/router.crt >/tmp/client.out 2>&1
cat /tmp/client.out
pass=$((pass + $(grep -c '^  PASS' /tmp/client.out))); failed=$((failed + $(grep -c '^  FAIL' /tmp/client.out)))
check "the client ran to its end" grep -q '^done$' /tmp/client.out

echo "== models, with libyang and pyang =="
mkdir -p /tmp/own
get $U/data/ietf-yang-library:yang-library >/tmp/lib.json
python3 - >/tmp/own/list <<'EOP'
import json
for m in json.load(open("/tmp/lib.json"))["ietf-yang-library:yang-library"]["module-set"][0]["module"]:
    for l in m.get("location", []):
        print(m["name"], m["revision"], l)
EOP
while read -r n rev url; do get -H 'Accept: application/yang' "$url" >"/tmp/own/$n@$rev.yang"; done </tmp/own/list
check "the router's four modules are downloaded" sh -c '[ "$(ls /tmp/own/*.yang | wc -l)" = 4 ]'
check "pyang accepts them" sh -c 'pyang -p /yang:/tmp/own /tmp/own/*.yang 2>&1 | tee /tmp/pyang.out | grep -v ": warning:" | grep . && exit 1; exit 0'
cat >/work/lint.sh <<'EOP'
# lint.sh TYPE FILE: an answer against the published modules with the router's deviations
cd /yang
exec yanglint -p /yang -p /tmp/own -F ietf-interfaces:if-mib -F ietf-ip: -F ietf-routing:router-id -F ietf-system:ntp,timezone-name \
	/yang/ietf-interfaces@*.yang /yang/ietf-ip@*.yang /yang/iana-if-type@*.yang /yang/ietf-routing@*.yang /yang/ietf-ipv4-unicast-routing@*.yang \
	/yang/ietf-ipv6-unicast-routing@*.yang /yang/ietf-system@*.yang /yang/ietf-restconf-monitoring@*.yang /yang/ietf-datastores@*.yang \
	/tmp/own/bgprouter-*.yang -t "$1" "$2"
EOP
# the whole datastore, whose references and mandatory nodes can be checked; without the wrapper "data"
bare() {
	python3 - "$1" <<'EOP'
import json, re, sys
t = open(sys.argv[1]).read()
if sys.argv[1].endswith(".json"):
    t = json.dumps(json.loads(t)["ietf-restconf:data"])
else:
    # cut as text: ElementTree drops the namespace prefixes that only values (identities) use
    t, n = re.subn(r"^\s*(<\?xml[^>]*\?>)?\s*<data\b[^>]*>(.*)</data>\s*$", r"\2", t, flags=re.S)
    assert n == 1, "no wrapper"
open(sys.argv[1], "w").write(t)
EOP
}
get "$U/data" >/tmp/all.json; get -H 'Accept: application/yang-data+xml' "$U/data" >/tmp/all.xml
get "$U/data?content=config" >/tmp/config.json; get -H 'Accept: application/yang-data+xml' "$U/data?content=config" >/tmp/config.xml
for f in all.json all.xml config.json config.xml; do bare /tmp/$f; done
check "libyang accepts the datastore in JSON" sh /work/lint.sh data /tmp/all.json
check "in XML" sh /work/lint.sh data /tmp/all.xml
check "the configuration alone in JSON" sh /work/lint.sh config /tmp/config.json
check "and in XML" sh /work/lint.sh config /tmp/config.xml
check "the answers are not empty" sh -c 'grep -q 203.0.113.0 /tmp/config.json && grep -q 65002 /tmp/config.xml && grep -q 10.8.0.10 /tmp/all.xml && grep -q if-index /tmp/all.json'

echo "== telemetry to Telegraf (gRPC dial-out) =="
cat >/work/telegraf.conf <<'EOC'
[agent]
  flush_interval = "1s"
  omit_hostname = true
[[inputs.cisco_telemetry_mdt]]
  transport = "grpc"
  service_address = ":57000"
[[outputs.file]]
  files = ["/tmp/telegraf.out"]
  data_format = "json"
EOC
: >/tmp/telegraf.out
# not m: $! has to be Telegraf itself, not a shell in front of it
ip netns exec mgr telegraf --config /work/telegraf.conf >/tmp/telegraf.log 2>&1 &
tg=$!
wait_for 90 "Telegraf listens" sh -c 'ip netns exec mgr ss -ltnH | grep ":57000 " >/dev/null' # its start alone took 25 s on a busy machine
conf "telemetry ietf subscription 101" "encoding encode-kvgpb" "filter xpath /ietf-interfaces:interfaces/interface/statistics" \
	"update-policy periodic 100" "receiver ip address 10.8.0.2 57000 protocol grpc-tcp" >/dev/null
wait_for 30 "Telegraf has the counters" grep -q '"name":"d0"' /tmp/telegraf.out
check "with the fields and the path" sh -c 'grep "\"name\":\"d0\"" /tmp/telegraf.out | grep "statistics/in_octets\|statistics/in-octets" | grep -q "ietf-interfaces:interfaces/interface"'
check "and the router's name" grep -q '"source":"lab1"' /tmp/telegraf.out
check "show telemetry says connected" shown "show telemetry ietf subscription 101 receiver" "Connected"
kill $tg; wait $tg 2>/dev/null
check "Telegraf is gone" sh -c '! ip netns exec mgr ss -ltnH | grep -q ":57000 "'
wait_for 20 "a lost collector is noticed" shown "show telemetry ietf subscription 101 receiver" "Disconnected|Connecting"
: >/tmp/telegraf.out
ip netns exec mgr telegraf --config /work/telegraf.conf >>/tmp/telegraf.log 2>&1 &
tg=$!
wait_for 75 "and found again" grep -q '"name":"d0"' /tmp/telegraf.out

echo "== telemetry over TLS, with a trustpoint =="
cd /work || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=labca -keyout ca.key -out ca.crt >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj /CN=collector -keyout coll.key -out coll.csr >/dev/null 2>&1
echo "subjectAltName=IP:10.8.0.2" >san; openssl x509 -req -in coll.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile san -out coll.crt >/dev/null 2>&1
sed 's/57000/57001/; s|/tmp/telegraf.out|/tmp/tls.out|; s|transport = "grpc"|transport = "grpc"\n  tls_cert = "/work/coll.crt"\n  tls_key = "/work/coll.key"|' telegraf.conf >tls.conf
: >/tmp/tls.out
m telegraf --config /work/tls.conf >/tmp/telegraf-tls.log 2>&1 &
wait_for 90 "Telegraf listens with TLS" sh -c 'ip netns exec mgr ss -ltnH | grep ":57001 " >/dev/null'
conf "telemetry ietf subscription 102" "filter xpath /ietf-system:system/hostname" "update-policy periodic 100" \
	"receiver ip address 10.8.0.2 57001 protocol grpc-tls" >/dev/null
wait_for 20 "an unknown CA is refused" shown "show telemetry ietf subscription 102 receiver" "certificate"
python3 - >/tmp/conf.in <<'EOP'
import base64, re
der = base64.b64decode(re.sub("-----.*-----|\\s", "", open("/work/ca.crt").read())).hex().upper()
print("configure terminal\ncrypto pki trustpoint COLL\n enrollment terminal\n exit\ncrypto pki certificate chain COLL\n certificate ca 01")
for i in range(0, len(der), 64):
    print("  " + " ".join(der[j:j+8] for j in range(i, min(i+64, len(der)), 8)))
print("  quit\n exit\ntelemetry ietf subscription 102\n receiver ip address 10.8.0.2 57001 protocol grpc-tls profile COLL\nend")
EOP
bgprouter cli </tmp/conf.in >/tmp/tp.out 2>&1 || cat /tmp/tp.out
wait_for 75 "with the trustpoint the data arrives" grep -q lab1 /tmp/tls.out

echo "== HTTP receiver in a VRF, on change =="
ip netns exec far python3 /lab/restconf/sink.py 10.9.0.2 8080 /tmp/sink.out &
conf "telemetry ietf subscription 103" "filter xpath /ietf-interfaces:interfaces/interface[name='Loopback1']/description" "update-policy on-change" \
	"source-vrf mgmt" "receiver ip address 10.9.0.2 8080 protocol http path /in" "exit" "interface Loopback1" "description first" >/dev/null
wait_for 30 "the first update has everything" grep -q '/in .*push-update.*"first"' /tmp/sink.out
conf "interface Loopback1" "description second" >/dev/null
wait_for 15 "a change is sent as a change" grep -q 'push-change-update.*"second"' /tmp/sink.out
n=$(wc -l </tmp/sink.out); sleep 4
check "nothing is sent while nothing changes" [ "$(wc -l </tmp/sink.out)" = "$n" ]
check "the changes are valid YANG patches" python3 -c '
import json
for l in open("/tmp/sink.out"):
    n = json.loads(l.split(" ", 1)[1])["ietf-restconf:notification"]
    if "ietf-yang-push:push-change-update" in n:
        for e in n["ietf-yang-push:push-change-update"]["datastore-changes"]["yang-patch"]["edit"]:
            assert e["operation"] in ("create", "replace", "delete") and e["target"].startswith("/ietf-interfaces:interfaces/interface=Loopback1"), e'

echo "== a receiver that does not read =="
m python3 -c '
import socket, time
s = socket.socket(); s.bind(("10.8.0.2", 57009)); s.listen()
c = []
while True: c.append(s.accept())' &
conf "telemetry ietf subscription 104" "filter xpath /bgprouter-native:native" "update-policy periodic 100" "receiver ip address 10.8.0.2 57009 protocol http" >/dev/null
sleep 12
check "costs messages, not the subscription" shown "show telemetry ietf subscription 104 detail" "Updates: ([5-9]|1[0-9]),"
check "the router answers at once" timeout 5 bgprouter cli -c "show version"
mem=$(awk '/VmRSS/{print int($2/1024)}' "/proc/$(pidof bgprouter | tr ' ' '\n' | sort -n | head -1)/status")
check "and its memory stays small ($mem MB)" [ "$mem" -lt 300 ]

echo "== event stream =="
m timeout 12 curl -sN --cacert /tmp/router.crt -u admin:adminpass $U/streams/subscription-103 >/tmp/stream.out 2>/tmp/stream.err &
sp=$!
sleep 3; conf "interface Loopback1" "description third" >/dev/null
wait $sp
check "the stream begins with everything" grep -q '"second"' /tmp/stream.out
check "and goes on with the change" grep -q 'push-change-update.*' /tmp/stream.out
check "in the form of server-sent events" sh -c '! grep -v "^data: \|^: \|^$" /tmp/stream.out'

echo "== the web interface, without a browser =="
conf "aaa new-model" "enable secret enablepw" "parser view OPS" "secret s" "commands exec include show version" "exit" \
	"username opsweb view OPS secret opspass12" >/dev/null
m python3 /lab/restconf/web.py /tmp/router.crt >/tmp/web.out 2>&1
cat /tmp/web.out
pass=$((pass + $(grep -c '^  PASS' /tmp/web.out))); failed=$((failed + $(grep -c '^  FAIL' /tmp/web.out)))
check "the client ran to its end" grep -q '^done$' /tmp/web.out

echo "== clean removal =="
conf "no telemetry ietf subscription 101" "no telemetry ietf subscription 102" "no telemetry ietf subscription 103" "no telemetry ietf subscription 104" "no restconf" >/dev/null
sleep 2
# -p: a closed connection whose peer does not close (57009) stays in the kernel for a while, without a process
check "no connection to a collector is left" sh -c '! ss -tnpH | grep -E ":(57000|57001|57009|8080) .*bgprouter"'
refuse "RESTCONF is off again" get $U/data
m python3 /lab/restconf/web.py /tmp/router.crt guess >/tmp/web.out 2>&1 # last: it blocks this address
cat /tmp/web.out
pass=$((pass + $(grep -c '^  PASS' /tmp/web.out))); failed=$((failed + $(grep -c '^  FAIL' /tmp/web.out)))
check "the router log has no panic" sh -c '! grep -i "panic\|model does not hold" /tmp/router.log'

echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ] || { echo "--- router log"; grep -E 'WARN|ERROR' /tmp/router.log | tail -30; echo "--- telegraf"; tail -5 /tmp/telegraf.log /tmp/telegraf-tls.log; exit 1; }
