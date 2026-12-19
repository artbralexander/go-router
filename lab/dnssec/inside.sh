#!/bin/bash
# Runs inside the qa-dnssec container (lab/dnssec/verify.sh). Topology:
#
#   ns    203.0.113.53  BIND, authoritative for . test. and the zones below
#   lan1  192.168.10.10 the dig client; the router listens on 192.168.10.1
#
# Zones, signed here with fresh keys:
#   .             ECDSA P-256, NSEC          test.        RSA/SHA-256 2048, NSEC
#   sec.test.     ECDSA P-256, NSEC: www (A, AAAA), v4only, *.wild, mx, cname -> www.n3.test.
#   n3.test.      Ed25519, NSEC3 opt-out: www; child.n3.test. unsigned (insecure delegation)
#   rsa.test.     RSA/SHA-256, NSEC3 (salt, no opt-out)
#   insec.test.   unsigned, no DS
#   bogus.test.   a record changed after signing
#   expired.test. signatures expired in 2020
#   mismatch.test. the DS in test. does not match the key
. /sc/lib.sh

ip link set lo up
veth wan0 ns
veth lan1 lan1
nsx ns ip addr add 203.0.113.53/24 dev eth0
nsx ns ip route add default via 203.0.113.2
nsx lan1 ip addr add 192.168.10.10/24 dev eth0
nsx lan1 ip route add default via 192.168.10.1

Z=/tmp/zones
mkdir -p $Z/keys
cd $Z
soa() { printf '$TTL 300\n@ SOA ns. host.test. 1 3600 600 86400 300\n@ NS ns.\n'; }
keys() { # zone alg [bits [keygen-args...]]
  local z=$1 a=$2 b=()
  [ -n "$3" ] && b=(-b "$3")
  shift 3 2>/dev/null || shift $#
  dnssec-keygen -q -K keys -a "$a" "${b[@]}" "$@" -f KSK "$z" >/dev/null
  dnssec-keygen -q -K keys -a "$a" "${b[@]}" "$@" "$z" >/dev/null
}
ds() { local p="keys/K$1.+"; [ "$1" = . ] && p="keys/K.+"; for k in $p*.key; do grep -q 'DNSKEY 257' "$k" && dnssec-dsfromkey -2 "$k"; done; }
sign() { # zone file extra-args...
  local z=$1 f=$2; shift 2
  dnssec-signzone -q -K keys -S -o "$z" -f "$f.signed" "$@" "$f" >/dev/null || { echo "signing $z failed"; exit 1; }
}

{ soa; echo "www A 192.0.2.10"; } >insec.zone
{ soa; echo "www A 192.0.2.10"; } >child.zone
{ soa; echo "www A 192.0.2.10"; echo "www AAAA 2001:db8::10"; echo "v4only A 198.51.100.20"; echo "*.wild A 192.0.2.77"
  echo "mx MX 10 www"; echo "cname CNAME www.n3.test."; } >sec.zone
{ soa; echo "www A 192.0.2.10"; echo "child NS ns."; } >n3.zone
{ soa; echo "www A 192.0.2.10"; echo "a TXT x"; echo "b TXT x"; } >rsa.zone
for z in bogus expired mismatch; do { soa; echo "www A 192.0.2.10"; } >$z.zone; done

keys sec.test ECDSAP256SHA256; keys n3.test ED25519; keys rsa.test RSASHA256 2048
keys bogus.test ECDSAP256SHA256; keys expired.test ECDSAP256SHA256 "" -P 20190101000000 -A 20190101000000; keys mismatch.test ECDSAP256SHA256
keys test RSASHA256 2048; keys . ECDSAP256SHA256

sign sec.test sec.zone
sign n3.test n3.zone -3 - -A
sign rsa.test rsa.zone -3 abcd -H 0
sign bogus.test bogus.zone
sed -i -E 's/^(www\.bogus\.test\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+A[[:space:]]+)192\.0\.2\.10/\1203.0.113.66/' bogus.zone.signed
sign expired.test expired.zone -P -s 20200101000000 -e 20200201000000   # -P: no post-signing check
sign mismatch.test mismatch.zone

{ soa; for c in sec n3 rsa insec bogus expired mismatch; do echo "$c NS ns."; done
  ds sec.test; ds n3.test; ds rsa.test; ds bogus.test; ds expired.test
  ds mismatch.test | awk '{ $NF = "00" substr($NF, 3); print }'; } >test.zone
sign test test.zone
{ soa; echo "ns A 203.0.113.53"; echo "test NS ns."; ds test; } >root.zone
sign . root.zone
anchor=$(ds . | awk '{print $4, $5, $6, $7}')

cat >named.conf <<EOC
options { directory "$Z"; listen-on { 203.0.113.53; }; listen-on-v6 { none; }; recursion no; dnssec-validation no; pid-file "$Z/named.pid"; };
zone "." { type primary; file "root.zone.signed"; };
zone "test" { type primary; file "test.zone.signed"; };
zone "sec.test" { type primary; file "sec.zone.signed"; };
zone "n3.test" { type primary; file "n3.zone.signed"; };
zone "child.n3.test" { type primary; file "child.zone"; };
zone "rsa.test" { type primary; file "rsa.zone.signed"; };
zone "insec.test" { type primary; file "insec.zone"; };
zone "bogus.test" { type primary; file "bogus.zone.signed"; };
zone "expired.test" { type primary; file "expired.zone.signed"; };
zone "mismatch.test" { type primary; file "mismatch.zone.signed"; };
EOC
chown -R named $Z 2>/dev/null
nsx ns named -c $Z/named.conf -u named -g >/tmp/named.log 2>&1 &

cat >/tmp/router.conf <<EOF2
hostname qa-dnssec
router-id 192.168.10.1
!
interface wan0
 ip address 203.0.113.2 255.255.255.0
!
interface lan1
 ip address 192.168.10.1 255.255.255.0
!
ip dns server
ip dns listen interface lan1
ip dns dns64 prefix 64:ff9b::/96
ip name-server 203.0.113.53
ip dns dnssec validate
ip dns dnssec trust-anchor . ds $anchor
!
EOF2
bgprouter -config /tmp/router.conf >/tmp/router.log 2>&1 &
wait_router || { echo "router did not start"; cat /tmp/router.log; exit 1; }
dump() {
  echo "---- router log"; tail -40 /tmp/router.log
  echo "---- named log"; tail -20 /tmp/named.log
  echo "---- show ip dns dnssec"; cli -c "show ip dns dnssec"
  echo "---- test www.sec.test"; cli -c "test ip dns dnssec www.sec.test"
  echo "---- direct"; nsx lan1 dig +dnssec +cd @203.0.113.53 www.sec.test | head -30
}
trap '[ "$fail" = 0 ] || dump' EXIT
q() { nsx lan1 dig +time=3 +tries=1 @192.168.10.1 "$@"; }
# has QUERY-ARGS... -- PATTERN...: every pattern is in dig's output
has() { local a=() p; while [ "$1" != "--" ]; do a+=("$1"); shift; done; shift; out=$(q "${a[@]}"); for p in "$@"; do grep -Eq -- "$p" <<<"$out" || return 1; done; }
ad='flags:[^;]* ad[ ;]'

section "Setup"
wait_for 20 "BIND serves the signed root" sh -c "dig +time=2 +tries=1 @203.0.113.53 . DNSKEY +dnssec +norec | grep -q RRSIG"
check "trust anchor is the lab root's key" sh -c 'bgprouter cli -c "show ip dns dnssec trust-anchors" | grep -q configured'

section "Secure answers"
wait_for 20 "www.sec.test: AD (ECDSA, NSEC)" has +dnssec www.sec.test -- "$ad" 'status: NOERROR' '192\.0\.2\.10' 'RRSIG'
check "AAAA secure" has +dnssec www.sec.test AAAA -- "$ad"
check "MX secure" has +adflag mx.sec.test MX -- "$ad"
check "NXDOMAIN secure (NSEC)" has +dnssec nx.sec.test -- "$ad" 'status: NXDOMAIN' 'NSEC'
check "NODATA secure (NSEC)" has +dnssec www.sec.test TXT -- "$ad" 'status: NOERROR' 'ANSWER: 0'
check "wildcard secure" has +dnssec x.wild.sec.test -- "$ad" '192\.0\.2\.77'
check "CNAME into another zone secure" has +dnssec cname.sec.test -- "$ad" 'CNAME' '192\.0\.2\.10'
check "Ed25519 zone secure (NSEC3 opt-out)" has +dnssec www.n3.test -- "$ad" '192\.0\.2\.10'
check "RSA/SHA-256 2048, NSEC3 NXDOMAIN secure" has +dnssec nx.rsa.test -- "$ad" 'status: NXDOMAIN' 'NSEC3'
check "NSEC3 NODATA secure" has +dnssec www.rsa.test MX -- "$ad" 'ANSWER: 0'

section "DO, AD and CD from clients"
check "AD client gets AD" has +adflag +nodnssec www.sec.test -- "$ad"
refuse "AD client gets no RRSIG" has +adflag +nodnssec www.sec.test -- RRSIG
refuse "plain client: no AD" has +noadflag www.sec.test -- "$ad"
check "CD client gets bogus data" has +dnssec +cd www.bogus.test -- 'status: NOERROR' '203\.0\.113\.66'
refuse "CD client: no AD" has +dnssec +cd www.sec.test -- "$ad"

section "Insecure answers"
check "unsigned delegation: answer" has www.insec.test -- '192\.0\.2\.10'
refuse "unsigned delegation: no AD" has www.insec.test -- "$ad"
check "opt-out delegation: answer" has www.child.n3.test -- '192\.0\.2\.10'
refuse "opt-out delegation: no AD" has www.child.n3.test -- "$ad"

section "Bogus answers"
check "changed record: SERVFAIL, EDE 6" has +dnssec www.bogus.test -- 'status: SERVFAIL' 'EDE: 6'
check "expired signatures: SERVFAIL, EDE 7" has +dnssec www.expired.test -- 'status: SERVFAIL' 'EDE: 7'
check "DS mismatch: SERVFAIL, EDE 9" has +dnssec www.mismatch.test -- 'status: SERVFAIL' 'EDE: 9'
check "plain client gets SERVFAIL too" has www.bogus.test -- 'status: SERVFAIL'
check "the log names the reason" grep -q 'DNSSEC validation failed.*bogus.test' /tmp/router.log

section "DNS64 (RFC 6147 5.5)"
check "DO client: synthesized" has +dnssec v4only.sec.test AAAA -- '64:ff9b::c633:6414'
refuse "DO client: synthesized without AD" has +dnssec v4only.sec.test AAAA -- "$ad"
refuse "DO+CD client: no synthesis" has +dnssec +cd v4only.sec.test AAAA -- '64:ff9b::'
check "real AAAA stays secure" has +dnssec www.sec.test AAAA -- "$ad" '2001:db8::10'

section "Live changes and tools"
cfg "ip dns dnssec negative-trust-anchor bogus.test" >/dev/null
wait_for 10 "negative trust anchor: answer without AD" has www.bogus.test -- 'status: NOERROR' '203\.0\.113\.66'
cfg "no ip dns dnssec negative-trust-anchor bogus.test" >/dev/null
wait_for 10 "negative trust anchor removed: SERVFAIL again" has www.bogus.test -- 'status: SERVFAIL'
check "test ip dns dnssec explains bogus" sh -c 'bgprouter cli -c "test ip dns dnssec www.bogus.test" | grep -q "bogus" && bgprouter cli -c "test ip dns dnssec www.bogus.test" | grep -q "does not verify"'
check "test ip dns dnssec explains insecure" sh -c 'bgprouter cli -c "test ip dns dnssec www.insec.test" | grep -q "unsigned delegation"'
check "statistics count secure and bogus" sh -c 'bgprouter cli -c "show ip dns dnssec" | grep -Eq "[1-9][0-9]* secure, .* [1-9][0-9]* bogus"'
check "running-config shows the settings" sh -c 'bgprouter cli -c "show running-config" | grep -q "ip dns dnssec validate"'
cfg "no ip dns dnssec validate" >/dev/null
wait_for 10 "validation off: bogus data passed on" has www.bogus.test -- 'status: NOERROR' '203\.0\.113\.66'

summary
