#!/bin/bash
# Runs inside the qa-acme container (lab/acme/verify.sh). Topology:
#
#   net  203.0.113.80   the internet: Pebble (14000; 14001 wants an external account)
#        203.0.113.53   and BIND, primary of example.net
#        198.51.100.80  the same, behind the router's VRF red
#   router wan0 203.0.113.2 (ip nat outside: input closed but for 443), red0 198.51.100.2
. /sc/lib.sh
ip link set lo up
veth wan0 net
ip link add red0 type veth peer name eth1 netns net
nsx net ip link set eth1 up
nsx net ip addr add 203.0.113.80/24 dev eth0
nsx net ip addr add 203.0.113.53/24 dev eth0
nsx net ip addr add 198.51.100.80/24 dev eth1

# ---- BIND
mkdir -p /tmp/dns /tmp/ca /tmp/r; cd /tmp/dns
tsig=$(openssl rand -base64 32)
cat >example.zone <<'EOZ'
$TTL 5
@ SOA ns host 1 60 60 600 5
@ NS ns
ns A 203.0.113.53
gw A 203.0.113.2
moved A 203.0.113.99
red A 198.51.100.2
EOZ
cat >named.conf <<EOC
key "acme.example.net" { algorithm hmac-sha256; secret "$tsig"; };
options { directory "/tmp/dns"; listen-on { 203.0.113.53; }; listen-on-v6 { none; }; recursion no; dnssec-validation no; pid-file "/tmp/dns/named.pid"; };
zone "example.net" { type primary; file "example.zone"; update-policy { grant acme.example.net name _acme-challenge.example.net TXT; }; };
EOC
nsx net named -g -c named.conf >/tmp/named.log 2>&1 &

# ---- Pebble: HTTPS with a CA of its own, certificates of two minutes
cd /tmp/ca
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=Lab ACME CA" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout srv.key -out srv.csr -subj "/CN=pebble" 2>/dev/null
printf 'subjectAltName=IP:203.0.113.80,IP:198.51.100.80\n' >san
openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile san -out srv.pem 2>/dev/null
eab=$(openssl rand 32 | base64 | tr '+/' '-_' | tr -d '=\n')
pebble_conf() { # port mgmt-port lifetime eab-required
  cat <<EOP
{"pebble": {"listenAddress": "0.0.0.0:$1", "managementListenAddress": "0.0.0.0:$2", "certificate": "/tmp/ca/srv.pem", "privateKey": "/tmp/ca/srv.key",
 "httpPort": 80, "tlsPort": 443, "ocspResponderURL": "", "externalAccountBindingRequired": $4,
 "externalAccountMACKeys": {"kid-1": "$eab"}, "certificateValidityPeriod": $3, "retryAfter": {"authz": 1, "order": 1},
 "profiles": {"default": {"description": "lab", "validityPeriod": $3}}}}
EOP
}
pebble_conf 14000 15000 120 false >p1.json
pebble_conf 14001 15001 86400 true >p2.json
# a third of the nonces refused; no authorization is reused, so every order is validated
export PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=33 PEBBLE_AUTHZREUSE=0
# not through nsx: $! must be Pebble itself
ca1() { ip netns exec net pebble -config p1.json -strict -dnsserver 203.0.113.53:53 >>/tmp/pebble1.log 2>&1 & ca1=$!; }
ca1
nsx net pebble -config p2.json -strict -dnsserver 203.0.113.53:53 >/tmp/pebble2.log 2>&1 &
pcurl() { nsx net curl -s --max-time 5 --cacert /tmp/ca/ca.pem "$@"; }
for i in $(seq 1 30); do pcurl https://203.0.113.80:14001/dir >/dev/null && break; sleep 0.5; done
fetch_root() { # its management port may open later than the ACME port
  for _i in $(seq 1 30); do
    pcurl https://203.0.113.80:15000/roots/0 >/tmp/ca/issued.pem && grep -q 'BEGIN CERTIFICATE' /tmp/ca/issued.pem && return 0
    sleep 0.5
  done
  echo "the CA does not give its root certificate"; exit 1
}
fetch_root
orders() { grep -ci 'added order' /tmp/pebble1.log; }

# ---- the router
cat >/tmp/r/router.conf <<EOC
hostname gw
router-id 203.0.113.2
vrf definition red
interface wan0
 ip address 203.0.113.2 255.255.255.0
 ip nat outside
interface red0
 vrf forwarding red
 ip address 198.51.100.2 255.255.255.0
firewall
 rule input accept proto tcp dport 443
ip http server 0.0.0.0:443
ip http secure-server
username admin secret adminpw
ip ddns update method ZONE
 DDNS
  server 203.0.113.53
  zone example.net
  key acme.example.net hmac-sha256 $tsig
crypto pki trustpoint LABCA
!
crypto pki trustpoint WEB
 enrollment protocol acme url https://203.0.113.80:14000/dir
 enrollment protocol acme ca-trustpoint LABCA
 subject-alt-name gw.example.net
 eckeypair WEB 256
!
EOC
chmod 600 /tmp/r/router.conf
start() { bgprouter -config /tmp/r/router.conf >>/tmp/router.log 2>&1 & pid=$!; wait_router; }
start || { cat /tmp/router.log; exit 1; }
has() { local w=$1; shift; "$@" 2>&1 | grep -qF -- "$w"; }
lacks() { ! has "$@"; }
acme() { cli -c "show crypto pki acme $1"; }
served() { nsx net openssl s_client -connect 203.0.113.2:443 -servername gw.example.net </dev/null 2>/dev/null | openssl x509 -noout -serial 2>/dev/null; }
port80() { nsx net curl -s --max-time 2 -o /dev/null http://203.0.113.2/; }

section "http-01 through a closed firewall"
check "import the lab CA that verifies the ACME server" has accepted cli -c "crypto pki import LABCA ca url /tmp/ca/ca.pem"
check "no order without auto-enroll or enroll" [ "$(orders)" = 0 ]
refuse "port 80 is closed before" port80
check "the CA's terms must be accepted first" has "terms of service must be accepted" cli -c "crypto pki enroll WEB"
cfg "crypto pki trustpoint WEB" "enrollment protocol acme terms-of-service agreed" >/dev/null
cli -c "crypto pki enroll WEB" >/tmp/enroll.out 2>&1
check "enroll orders a certificate" grep -q "Certificate installed: gw.example.net" /tmp/enroll.out || cat /tmp/enroll.out
refuse "port 80 is closed again" port80
check "no firewall rule is left" lacks "acme http-01" nft list table inet bgprouter
check "the certificate is not in the configuration" lacks "certificate chain WEB" cli -c "show running-config"
cfg "ip http secure-trustpoint WEB" >/dev/null
verified() { nsx net curl -s --max-time 5 --cacert /tmp/ca/issued.pem --resolve gw.example.net:443:203.0.113.2 -u admin:adminpw -o /dev/null https://gw.example.net/api/system; }
wait_for 10 "HTTPS is verified with the CA's root" verified
check "the state and the keys are 0600" sh -c '[ -z "$(find /tmp/r/acme /tmp/r/keys -type f ! -perm 600)" ]'

section "restart and renewal"
n=$(orders); s1=$(served)
cli -c "write memory" >/dev/null
kill $pid; wait $pid 2>/dev/null; start
wait_for 15 "the same certificate after a restart" eval '[ -n "$s1" ] && [ "$(served)" = "$s1" ]'
wait_for 15 "HTTPS after the restart" verified
check "the restart ordered nothing" [ "$(orders)" = "$n" ]
webs=$(grep -c "web UI serves HTTPS" /tmp/router.log)
cfg "crypto pki trustpoint WEB" "auto-enroll" >/dev/null
changed() { local s; s=$(served); [ -n "$s" ] && [ "$s" != "$s1" ]; }
wait_for 120 "the certificate is renewed by itself" changed
check "HTTPS is verified with the new one" verified
check "by the same process, which was not restarted" kill -0 $pid
check "the web UI did not start again" [ "$(grep -c "web UI serves HTTPS" /tmp/router.log)" = "$webs" ]
check "renewed once, not in a loop" [ "$(orders)" -le $((n+2)) ]

section "a failed renewal keeps the certificate"
cfg "crypto pki trustpoint WEB" "no auto-enroll" >/dev/null
cli -c "crypto pki enroll WEB" >/dev/null; s2=$(served)
cfg "crypto pki trustpoint WEB" "subject-alt-name moved.example.net" >/dev/null
check "validation of a name that is elsewhere fails" has "validation failed" cli -c "crypto pki enroll WEB"
check "the old certificate is served" [ "$(served)" = "$s2" ]
check "the failure is shown" has "1 in a row" acme WEB
n=$(orders)
cfg "crypto pki trustpoint WEB" "auto-enroll" >/dev/null
sleep 20
check "auto-enroll waits after the failure" [ "$(orders)" = "$n" ]
cfg "crypto pki trustpoint WEB" "no subject-alt-name moved.example.net" >/dev/null
cfg "crypto pki trustpoint WEB" "no auto-enroll" >/dev/null

section "the CA is down"
cli -c "crypto pki enroll WEB" >/dev/null; s1=$(served)
kill $ca1; wait $ca1 2>/dev/null
refuse "the CA is down" pcurl https://203.0.113.80:14000/dir
registered=$(grep -c "account registered" /tmp/router.log)
cfg "crypto pki trustpoint WEB" "auto-enroll" >/dev/null
wait_for 110 "the renewal fails" has "in a row" acme WEB
check "the certificate in use stays" [ "$(served)" = "$s1" ]
refuse "port 80 stays closed" port80
ca1 # a new process: it has forgotten the account and has another root
# three retries that find no CA are 15, 30 and 60 s apart, each up to a tenth longer
wait_for 150 "renewed after the CA is back" changed || { date -u +%T; acme WEB; echo "served: $(served), before: $s1"; }
check "a new account was registered" [ "$(grep -c "account registered" /tmp/router.log)" -gt "$registered" ]
fetch_root
check "HTTPS is verified with it" verified
check "no failure is left" lacks "in a row" acme WEB

section "a configuration restored without keys and certificates"
cli -c "write memory" >/dev/null
kill $pid; wait $pid 2>/dev/null
mkdir /tmp/old && mv /tmp/r/acme /tmp/r/keys /tmp/old/
start
wait_for 60 "a new key, account and certificate, and HTTPS comes up by itself" verified
refuse "it is another certificate key" cmp -s /tmp/old/keys/WEB /tmp/r/keys/WEB
cfg "crypto pki trustpoint WEB" "no auto-enroll" >/dev/null

section "dns-01 with TSIG, a wildcard, an external account"
cfg "crypto pki trustpoint WILD" "enrollment protocol acme url https://203.0.113.80:14001/dir" "enrollment protocol acme ca-trustpoint LABCA" \
  "enrollment protocol acme terms-of-service agreed" "enrollment protocol acme authentication dns01 ZONE delay 1" \
  "subject-alt-name example.net" "subject-alt-name *.example.net" "eckeypair WILD" >/dev/null
check "the CA wants an external account" has "external account binding" cli -c "crypto pki enroll WILD"
cfg "crypto pki trustpoint WILD" "enrollment protocol acme eab kid-1 $eab" >/dev/null
cli -c "crypto pki enroll WILD" >/tmp/wild.out 2>&1
check "name and wildcard through DNS updates" grep -q "Certificate installed: example.net, \*.example.net" /tmp/wild.out || cat /tmp/wild.out
check "the TXT records are gone" sh -c '[ -z "$(ip netns exec net dig +short @203.0.113.53 TXT _acme-challenge.example.net)" ]'
check "the account's MAC key is hidden" lacks "$eab" cli -c "show running-config"
cfg "crypto pki trustpoint WILD" "subject-alt-name gw.example.net" >/dev/null
check "a refused update says so" has "REFUSED" cli -c "crypto pki enroll WILD"

section "in a VRF"
cfg "crypto pki trustpoint RED" "enrollment protocol acme url https://198.51.100.80:14000/dir" "enrollment protocol acme ca-trustpoint LABCA" \
  "enrollment protocol acme terms-of-service agreed" "subject-alt-name red.example.net" "eckeypair RED" "vrf red" >/dev/null
cli -c "crypto pki enroll RED" >/tmp/red.out 2>&1
check "http-01 through VRF red" grep -q "Certificate installed: red.example.net" /tmp/red.out || cat /tmp/red.out
cfg "crypto pki trustpoint RED" "vrf nowhere" >/dev/null
refuse "a VRF that does not exist" grep -q "Certificate installed" <(cli -c "crypto pki enroll RED" 2>&1)

section "port 80 shared with the web UI"
cfg "no ip http secure-trustpoint WEB" "no ip http secure-server" "ip http server 0.0.0.0:80" >/dev/null
cli -c "crypto pki enroll WEB" >/tmp/web80.out 2>&1
check "the web UI answers the challenge" grep -q "Certificate installed" /tmp/web80.out || cat /tmp/web80.out
cfg "ip http secure-server" >/dev/null
check "HTTPS on port 80 is refused before the CA is asked" has "port 80 with HTTPS" cli -c "crypto pki enroll WEB"

section "removal"
cfg "no crypto pki trustpoint RED" "no crypto pki trustpoint WILD" "no crypto pki trustpoint WEB" >/dev/null
check "nothing left to show" has "No trustpoint uses" cli -c "show crypto pki acme"
check "no panic in the log" lacks "panic" cat /tmp/router.log
kill $pid; wait $pid 2>/dev/null
[ "$fail" -gt 0 ] && { echo "== router log, ACME"; grep -E "svc=acme|requesting a cert" /tmp/router.log; echo "== router log, end"; tail -60 /tmp/router.log; echo "== pebble 1"; tail -20 /tmp/pebble1.log; echo "== pebble 2"; tail -10 /tmp/pebble2.log; }
summary
