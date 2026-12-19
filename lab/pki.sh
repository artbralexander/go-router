#!/bin/sh
# PKI on a real kernel: a local CA for the web UI checked with curl --cacert, a CSR signed
# by an outside CA and imported, renewal without a restart, an expired certificate
# refused, TLS syslog with mutual authentication, key files at 0600 and no key in the
# configuration. Build the helper, then run in an isolated router container:
#   docker run --rm -v "$PWD/lab/pki:/m" -w /m -e CGO_ENABLED=0 golang:1.24-alpine go build -o pkitool pkitool.go
#   docker run --rm --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/pki.sh
# curl is installed at run time; without network the helper verifies HTTPS instead.
set -u
T=/lab/pki/pkitool
ip netns add peer
ip link add wan type veth peer name up0 netns peer
ip addr add 192.0.2.1/24 dev wan
ip link set wan up
ip -n peer link set lo up
ip -n peer addr add 192.0.2.2/24 dev up0
ip -n peer link set up0 up
curl=0
apk add -q --no-cache curl >/dev/null 2>&1 && curl=1
$T ca /tmp/extca
ip netns exec peer $T syslog /tmp/extca 192.0.2.2:6514 192.0.2.2 /tmp/syslog.out >/tmp/syslogd.log 2>&1 &
mkdir -p /tmp/pki
cat >/tmp/pki/router.conf <<'EOC'
hostname pkiedge
router-id 192.0.2.1
ip http server 192.0.2.1:8443
ip http secure-server
username admin secret adminpw
crypto pki trustpoint ROOT
 enrollment selfsigned
 subject-name CN=Lab Root,O=bgprouter lab
 validity 30
!
crypto pki trustpoint WEB
 enrollment trustpoint ROOT
 subject-name CN=pkiedge
 subject-alt-name 192.0.2.1
 eckeypair WEB
!
crypto pki trustpoint EXT
 subject-name CN=pkiedge
 subject-alt-name 192.0.2.1
 eckeypair EXT 384
!
crypto pki trustpoint CAONLY
!
crypto pki trustpoint OLD
!
EOC
chmod 600 /tmp/pki/router.conf
bgprouter -config /tmp/pki/router.conf >/tmp/router.log 2>&1 &
pid=$!
pass=0
failed=0
ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
cli() { bgprouter cli -c "$@"; }
conf() { bgprouter cli -c "configure terminal" "$@" -c end; }
for i in $(seq 1 30); do bgprouter cli -c "show version" >/dev/null 2>&1 && break; sleep 1; done
https() { # URL CAFILE: verified GET as admin; prints the leaf's fingerprint (helper)
	if [ $curl = 1 ]; then
		ip netns exec peer curl -sf --max-time 5 --cacert "$2" -u admin:adminpw -o /dev/null "$1" || return 1
	fi
	ip netns exec peer $T get "$1" "$2" admin:adminpw
}

check "enroll the self-signed root" sh -c 'bgprouter cli -c "crypto pki enroll ROOT" | grep -q "Certificate installed: CN=Lab Root"'
check "enroll WEB from the local CA" sh -c 'bgprouter cli -c "crypto pki enroll WEB" | grep -q "issued by CN=Lab Root"'
cli "crypto pki export ROOT pem terminal" >/tmp/root.pem
check "export the root certificate" grep -q "BEGIN CERTIFICATE" /tmp/root.pem
conf -c "ip http secure-trustpoint WEB" >/tmp/conf1.out 2>&1
check "web UI switched to the WEB trustpoint" sh -c 'bgprouter cli -c "show running-config" | grep -q "^ip http secure-trustpoint WEB"'
sleep 2
fp1=$(https https://192.0.2.1:8443/api/system /tmp/root.pem | awk '{print $1}')
check "HTTPS verified with the local CA (curl --cacert: $curl)" test -n "$fp1"
check "HTTPS not trusted without the CA" sh -c '! ip netns exec peer /lab/pki/pkitool get https://192.0.2.1:8443/api/system /tmp/extca/ca.pem admin:adminpw'
cli "crypto pki enroll WEB" >/dev/null
fp2=$(https https://192.0.2.1:8443/api/system /tmp/root.pem | awk '{print $1}')
check "renewed certificate served without a restart" sh -c "[ -n '$fp2' ] && [ '$fp1' != '$fp2' ]"

# an outside CA: CSR, signature, import
cli "crypto pki enroll EXT" >/tmp/ext.out
check "terminal enrollment prints a CSR" grep -q "BEGIN CERTIFICATE REQUEST" /tmp/ext.out
$T sign /tmp/extca /tmp/ext.out /tmp/ext.pem
check "import the signed certificate and its CA" sh -c 'bgprouter cli -c "crypto pki import EXT pem url /tmp/ext.pem" | grep -q "accepted"'
check "show crypto pki certificates EXT: expiring (7 days), days left" sh -c 'bgprouter cli -c "show crypto pki certificates EXT" | grep -q "Status: expiring" && bgprouter cli -c "show crypto pki certificates EXT" | grep -q "days left:  6"'
check "the log warns that EXT expires soon" grep -q 'certificate expires soon.*trustpoint=EXT' /tmp/router.log
conf -c "ip http secure-trustpoint EXT" >/dev/null 2>&1
sleep 2
check "HTTPS verified with the outside CA" sh -c 'ip netns exec peer /lab/pki/pkitool get https://192.0.2.1:8443/api/system /tmp/extca/ca.pem admin:adminpw | grep -q "CN=pkiedge"'
if [ $curl = 1 ]; then
	check "curl --cacert outside CA" ip netns exec peer curl -sf --max-time 5 --cacert /tmp/extca/ca.pem -u admin:adminpw -o /dev/null https://192.0.2.1:8443/api/system
fi

# expired certificates are refused
$T expired /tmp/extca /tmp/old.pem
check "expired certificate refused with its date" sh -c 'bgprouter cli -c "crypto pki import OLD pem url /tmp/old.pem" 2>&1 | grep -q "expired on"'
check "the refused key was not stored" test ! -e /tmp/pki/keys/OLD

# TLS syslog: the server requires a client certificate from the outside CA
conf -c "logging host 192.0.2.2 transport tls trustpoint EXT" >/dev/null 2>&1
conf -c "hostname pkiedge" -c "ntp server 192.0.2.9" >/dev/null 2>&1
for i in $(seq 1 15); do grep -q pkiedge /tmp/syslog.out 2>/dev/null && break; sleep 1; done
check "mutual TLS: the receiver saw the router's client certificate" grep -q "^CLIENT pkiedge" /tmp/syslog.out
check "TLS syslog message arrived" sh -c 'grep -Eq "^<1[0-9][0-9]>1 [0-9T:.Z+-]+ pkiedge bgprouter" /tmp/syslog.out'
check "show logging lists the TLS host" sh -c 'bgprouter cli -c "show logging" | grep -q "192.0.2.2.*tls"'
# a trustpoint with only the CA verifies the server but has no client certificate
check "import a CA-only trustpoint" sh -c 'bgprouter cli -c "crypto pki import CAONLY ca url /tmp/extca/ca.pem" | grep -q accepted'
conf -c "no logging host 192.0.2.2" -c "logging host 192.0.2.2 transport tls trustpoint CAONLY" >/dev/null 2>&1
conf -c "ntp server 192.0.2.8" >/dev/null 2>&1
for i in $(seq 1 15); do grep -q "^REJECTED" /tmp/syslog.out 2>/dev/null && break; sleep 1; done
check "receiver refuses a router without a client certificate" grep -q "^REJECTED" /tmp/syslog.out

# keys and the configuration
check "key files are 0600 in a 0700 directory" sh -c '[ "$(stat -c %a /tmp/pki/keys)" = 700 ] && ! stat -c %a /tmp/pki/keys/* | grep -vqx 600'
check "running configuration holds certificates, no key" sh -c 'bgprouter cli -c "show running-config" | grep -q "crypto pki certificate chain EXT" && ! bgprouter cli -c "show running-config" | grep -q PRIVATE'
check "show crypto key mypubkey" sh -c 'bgprouter cli -c "show crypto key mypubkey ec" | grep -q "EC P-384"'
check "a used key cannot be zeroized" sh -c 'bgprouter cli -c "crypto key zeroize ec EXT" 2>&1 | grep -q "used by trustpoint EXT"'
cli "write memory" >/dev/null
check "saved configuration keeps the chains, mode 0600" sh -c 'grep -q "crypto pki certificate chain WEB" /tmp/pki/router.conf && [ "$(stat -c %a /tmp/pki/router.conf)" = 600 ] && ! grep -q PRIVATE /tmp/pki/router.conf'
# a restart serves the saved certificate
kill "$pid"
wait "$pid" 2>/dev/null
bgprouter -config /tmp/pki/router.conf >/tmp/router2.log 2>&1 &
pid=$!
for i in $(seq 1 30); do ip netns exec peer $T get https://192.0.2.1:8443/api/system /tmp/extca/ca.pem admin:adminpw >/dev/null 2>&1 && break; sleep 1; done
check "after a restart the imported certificate is served" sh -c 'ip netns exec peer /lab/pki/pkitool get https://192.0.2.1:8443/api/system /tmp/extca/ca.pem admin:adminpw | grep -q "CN=pkiedge"'
check "no errors in the log" sh -c '! grep -E "level=ERROR| ERROR " /tmp/router.log /tmp/router2.log'
kill "$pid"
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]
