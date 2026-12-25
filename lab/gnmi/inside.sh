#!/bin/sh
# Run by lab/gnmi/verify.sh.
#   netns mgr: 10.8.0.2 and .3, the management station; the router is 10.8.0.1 on d0
#   netns far: 10.9.0.2 behind d2 in VRF mgmt
set -u
pass=0
failed=0
ok() { echo "  PASS  $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL  $1"; failed=$((failed + 1)); sed 's/^/        /' /tmp/check.out | cut -c1-600 | head -20; }
check() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then ok "$name"; else bad "$name"; fi; }
refuse() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then bad "$name"; else ok "$name"; fi; }
wait_for() {
	secs=$1; name=$2; shift 2
	i=0
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/tmp/check.out 2>&1; then ok "$name"; return; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"
}
cli() { bgprouter cli -c "$1"; }
conf() { printf '%s\n' "configure terminal" "$@" end >/tmp/conf.in; bgprouter cli </tmp/conf.in; }
shown() { cli "$1" | grep -qE "$2"; }
m() { ip netns exec mgr "$@"; }
S="-a 10.8.0.1:9339"
OPS="-u ops -p ops-password"
# g ARGS: gnmic as ops over TLS without a look at the certificate
g() { m timeout 20 gnmic $S --skip-verify $OPS "$@"; }
# from which address the station calls
from3() { ip -n mgr route replace 10.8.0.1/32 dev d1 src 10.8.0.3; }
from2() { ip -n mgr route del 10.8.0.1/32 dev d1; }
# has PATTERN COMMAND: the command answers with the pattern. fails: it fails with the pattern
has() { p=$1; shift; "$@" >/tmp/has.out 2>&1; r=$?; cat /tmp/has.out; [ $r = 0 ] && grep -qE "$p" /tmp/has.out; }
fails() { p=$1; shift; "$@" >/tmp/has.out 2>&1; r=$?; cat /tmp/has.out; [ $r != 0 ] && grep -qE "$p" /tmp/has.out; }

ip netns add mgr; ip netns add far
ip link add d0 type veth peer name d1 netns mgr
ip link add d2 type veth peer name d3 netns far
ip -n mgr link set lo up; ip -n far link set lo up
ip -n mgr addr add 10.8.0.2/24 dev d1; ip -n mgr addr add 10.8.0.3/24 dev d1; ip -n mgr link set d1 up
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
interface d2
 vrf forwarding mgmt
 ip address 10.9.0.1 255.255.255.0
access-list 10 permit 10.8.0.3
ip route 203.0.113.0 255.255.255.0 10.8.0.2
snmp-server community lab-community rw
username ops secret ops-password
username viewer privilege 1 secret viewer-password
router bgp 65001
 neighbor 10.8.0.2 remote-as 65002
 neighbor 10.8.0.2 password sekrit-peer
EOC
bgprouter -config /work/router.conf >/tmp/router.log 2>&1 &
wait_for 40 "router API up" cli "show version"
[ "$failed" = 0 ] || { echo "the router did not start:"; tail -20 /tmp/router.log; echo "passed: $pass  failed: $failed"; exit 1; }

echo "== off by default =="
check "nothing on its ports" sh -c '! ss -ltnH | grep -qE ":(9339|50052) "'
conf gnxi >/dev/null
check "gnxi alone does not answer" sh -c '! ss -ltnH | grep -qE ":(9339|50052) "'
check "show gnxi state says so" shown "show gnxi state" "does not answer"
conf "gnxi server" "gnxi secure-server" >/dev/null
wait_for 20 "gnxi secure-server opens 9339" sh -c 'ss -ltnH | grep -q ":9339 "'
check "without TLS on the loopback only" sh -c 'ss -ltnH | grep ":50052 " | grep -q 127.0.0.1 && ! ss -ltnH | grep ":50052 " | grep -vE "127.0.0.1|\[::1\]"'

echo "== logins and TLS =="
check "capabilities" has "0\.8\.0" g capabilities
check "JSON_IETF is among the encodings" grep -q JSON_IETF /tmp/has.out
check "the self-signed certificate is not trusted" fails "certificate" m timeout 20 gnmic $S $OPS capabilities
check "no login" fails "Unauthenticated" m timeout 20 gnmic $S --skip-verify capabilities
check "a wrong password" fails "Unauthenticated" m timeout 20 gnmic $S --skip-verify -u ops -p sekrit-wrong capabilities
check "no TLS on the secure port" fails "." m timeout 20 gnmic $S --insecure $OPS capabilities --timeout 5s
check "not without TLS from outside" fails "refused" m timeout 20 gnmic -a 10.8.0.1:50052 --insecure $OPS capabilities --timeout 5s
check "without TLS on the router itself" has "0\.8\.0" timeout 20 gnmic -a 127.0.0.1:50052 --insecure $OPS capabilities
check "privilege 1 reads" has lab1 m timeout 20 gnmic $S --skip-verify -u viewer -p viewer-password -e json_ietf get --path /system/hostname
check "and cannot change" fails PermissionDenied m timeout 20 gnmic $S --skip-verify -u viewer -p viewer-password -e json_ietf set --update-path /system/hostname --update-value x

echo "== a certificate from a trustpoint =="
conf "crypto pki trustpoint GNMI" " enrollment selfsigned" " subject-name CN=lab1.example.com" " subject-alt-name lab1.example.com" >/tmp/pki.out 2>&1
cli "crypto pki enroll GNMI" >>/tmp/pki.out 2>&1
conf "gnxi secure-trustpoint GNMI" >>/tmp/pki.out 2>&1
m sh -c 'timeout 5 openssl s_client -connect 10.8.0.1:9339 -alpn h2 </dev/null 2>/dev/null | openssl x509' >/tmp/ca.pem 2>/dev/null
verified() { m timeout 20 gnmic $S --tls-ca /tmp/ca.pem --tls-server-name lab1.example.com $OPS capabilities; }
wait_for 20 "gnmic verifies it" has "0\.8\.0" verified
check "another name does not match" fails "lab1.example.com" m timeout 20 gnmic $S --tls-ca /tmp/ca.pem --tls-server-name other.example.com $OPS capabilities
[ "$failed" = 0 ] || cat /tmp/pki.out

echo "== Get =="
for e in json json_ietf proto; do check "a leaf as $e" has lab1 g -e $e get --path /ietf-system:system/hostname; done
check "an entry with a module of its own inside" has '"ietf-ip:ipv4"' g -e json_ietf get --path "/interfaces/interface[name=d0]"
check "the origin names the module" has 'uplink' g -e json_ietf get --path "ietf-interfaces:/interfaces/interface[name=d0]/description"
check "a wildcard" sh -c '[ "$(ip netns exec mgr gnmic -a 10.8.0.1:9339 --skip-verify -u ops -p ops-password -e json_ietf get --path "/interfaces/interface[name=*]/oper-status" | grep -c \"Path\")" -ge 2 ]'
check "prefix and gzip" has 65002 g --gzip -e json_ietf get --prefix /bgprouter-native:native/bgp --path "neighbors[address=10.8.0.2]/remote_as"
check "state only" has 'oper-status"' g -e json_ietf get --type state --path "/interfaces/interface[name=d0]"
check "has no description" sh -c '! grep -q uplink /tmp/has.out'
check "the state of the router" has 'bgprouter-state' g -e json_ietf get --path /bgprouter-state:state/interfaces
check "everything" has 'ietf-interfaces' g -e json_ietf get --path /
check "without secrets" sh -c '! grep -qE "sekrit|[$]6[$]" /tmp/has.out'
check "nothing there" fails NotFound g -e json_ietf get --path "/interfaces/interface[name=nope]"
check "no such path" fails "InvalidArgument" g -e json_ietf get --path /nope
check "ASCII is refused" fails "Unimplemented" g -e ascii get --path /system

echo "== Set =="
check "update" g -e json_ietf set --update-path /system/hostname --update-value lab2
check "the CLI sees it" shown "show running-config" "^hostname lab2"
check "it is saved" grep -q '^hostname lab2' /work/router.conf
echo '{"name":"d0","type":"iana-if-type:ethernetCsmacd","description":"from a file","ietf-ip:ipv4":{"address":[{"ip":"10.8.0.1","prefix-length":24}]}}' >/tmp/d0.json
check "replace with a file" g -e json_ietf set --replace-path "/interfaces/interface[name=d0]" --replace-file /tmp/d0.json
check "the CLI sees that" shown "show running-config" "description from a file"
check "and still answers over the address" g capabilities
check "delete" g set --delete "/interfaces/interface[name=d0]/description"
refuse "it is gone" shown "show running-config" "description from a file"
check "typed values" g set --update "/bgprouter-native:native/bgp/neighbors[address=10.8.0.2]/description:::string:::peer"
check "the password of the neighbor stayed" grep -q sekrit-peer /work/router.conf
cp /work/router.conf /tmp/before.conf
check "all or nothing" fails "InvalidArgument" g -e json_ietf set --update-path /system/hostname --update-value lab3 --update-path /bgprouter-native:native/router_id --update-value sekrit-wrong
check "nothing changed" cmp /tmp/before.conf /work/router.conf
check "a secret can be set" g -e json_ietf set --update-path "/bgprouter-native:native/bgp/neighbors[address=10.8.0.2]/password" --update-value sekrit-new
check "and is there" grep -q sekrit-new /work/router.conf
check "the change is in the archive" shown "show archive" "gnmi"

echo "== Subscribe =="
check "once" has lab2 g -e json_ietf subscribe --mode once --path /system/hostname
check "once as scalars" has '"/?.*mtu|oper-status' g -e proto subscribe --mode once --path "/interfaces/interface[name=d0]"
m timeout 60 gnmic --log $S --skip-verify $OPS -e json_ietf subscribe --stream-mode on-change --path "/interfaces/interface/description" --path /system/hostname >/tmp/stream.out 2>&1 &
m timeout 25 gnmic $S --skip-verify $OPS -e json_ietf subscribe --stream-mode sample --sample-interval 2s --path "/interfaces/interface[name=d0]/statistics/in-octets" >/tmp/sample.out 2>&1 &
wait_for 10 "the stream begins" grep -q lab2 /tmp/stream.out
check "show gnxi state detail lists them" shown "show gnxi state detail" "ops from 10.8.0.2: STREAM"
conf "hostname lab4" "interface d2" " description changed-in-the-cli" >/dev/null
wait_for 10 "a change in the CLI arrives" grep -q lab4 /tmp/stream.out
wait_for 10 "with the interface's" grep -q changed-in-the-cli /tmp/stream.out
conf "interface d2" " no description" >/dev/null
wait_for 10 "so does a removal" grep -q '"deletes"' /tmp/stream.out
wait_for 15 "samples go on" sh -c '[ "$(grep -c in-octets /tmp/sample.out)" -ge 3 ]'
# the 9th Subscribe
for i in 1 2 3 4 5 6; do m timeout 20 gnmic $S --skip-verify $OPS -e json_ietf subscribe --stream-mode on-change --path /system/hostname >/tmp/s$i.out 2>&1 & done
wait_for 10 "8 subscriptions" shown "show gnxi state" "subscriptions: 8 of 8"
check "one more is refused" fails "ResourceExhausted|which is the most" m timeout 6 gnmic $S --skip-verify $OPS -e json_ietf subscribe --mode once --path /system/hostname
conf "username guest privilege 1 secret guest-password" >/dev/null
wait_for 10 "a change of the users ends them, with a reason" grep -qi "log in again" /tmp/stream.out

echo "== a client without a login =="
cat >/tmp/idle.py <<'EOP'
import socket, ssl, sys, time
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE; c.set_alpn_protocols(["h2"])
held, refused = [], 0
for i in range(30):
    try:
        s = c.wrap_socket(socket.create_connection(("10.8.0.1", 9339), 5))
        s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\4\0\0\0\0\0")
        held.append(s)
    except OSError:
        refused += 1
print("held", len(held), "refused", refused)
t = time.time()
for s in held:
    s.settimeout(45)
    try:
        while s.recv(4096): pass
    except TimeoutError:
        print("still open"); sys.exit(1)
    except OSError: pass
print("closed after", round(time.time() - t))
sys.exit(not (0 < len(held) <= 16 and refused >= 14))
EOP
m python3 /tmp/idle.py >/tmp/idle.out 2>&1 &
idle=$!
sleep 3
from3
check "another address is still served" g capabilities
from2
wait $idle; r=$?; cat /tmp/idle.out >/tmp/check.out
if [ $r = 0 ]; then ok "at most 16 connections from one address, closed without a login"; else bad "at most 16 connections from one address, closed without a login"; fi

echo "== access class and VRF =="
conf "gnxi access-class 10" >/dev/null
wait_for 10 "the access class refuses others" fails "." m timeout 10 gnmic $S --skip-verify $OPS capabilities --timeout 3s
from3
check "and admits its own" g capabilities
from2
conf "no gnxi access-class 10" "gnxi vrf mgmt" >/dev/null
wait_for 20 "it answers in the VRF" has "0\.8\.0" ip netns exec far timeout 10 gnmic -a 10.9.0.1:9339 --skip-verify $OPS capabilities
check "and nowhere else" fails "." m timeout 10 gnmic $S --skip-verify $OPS capabilities --timeout 3s
conf "no gnxi vrf mgmt" >/dev/null
wait_for 20 "without it in all" has "0\.8\.0" g capabilities

echo "== no secrets where they do not belong =="
conf "logging console debugging" "logging buffered debugging" >/dev/null 2>&1
g --metadata "x-extra=sekrit-metadata" -e json_ietf get --path "/bgprouter-native:native/bgp/neighbors[address=sekrit-key]" >/dev/null 2>&1
g -e json_ietf set --update-path "/bgprouter-native:native/bgp/neighbors[address=10.8.0.2]/password" --update-value sekrit-last >/dev/null 2>&1
m timeout 20 gnmic $S --skip-verify -u ops -p sekrit-again capabilities >/dev/null 2>&1
cli "show logging" >/tmp/logging.out 2>&1
check "the log knows of the changes" grep -q gnmi /tmp/router.log
check "the log has no password or value" sh -c '! grep -nE "sekrit|ops-password|viewer-password" /tmp/router.log /tmp/logging.out'
cd /work && cli "show tech-support archive /work/tech.tgz" >/tmp/tech.out 2>&1
check "an archive was made" sh -c 'mkdir -p /tmp/tech && tar xzf /work/tech.tgz -C /tmp/tech && [ "$(find /tmp/tech -type f | wc -l)" -gt 5 ]'
[ -f /work/tech.tgz ] || cat /tmp/tech.out
# the clients run on this machine, so its list of processes has their command lines
check "tech-support neither" sh -c '! grep -rnE "sekrit|ops-password|viewer-password" /tmp/tech | grep -v "kernel/ps_.*gnmic "'
cd /

echo "== off again =="
check "no goroutine panicked" sh -c '! grep -nE "panic|a call failed" /tmp/router.log'
conf "no gnxi" >/dev/null
wait_for 10 "the ports are closed" sh -c '! ss -ltnH | grep -qE ":(9339|50052) "'

echo
echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ]
