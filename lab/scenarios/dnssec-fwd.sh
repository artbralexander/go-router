#!/bin/bash
# Scenario: DNSSEC validation with conditional forwarding. The router validates
# answers from a "public" BIND (a signed root, test. and sec.test., and a bogus zone)
# and forwards the internal zone corp.test. to an internal, unsigned BIND through a
# DNS view whose answers are not validated. corp.test. does not exist in the public
# tree (test. proves it with NSEC), so validating it would fail: the view must be
# insecure, or the zone needs a negative trust anchor. Checks: public names secure (AD),
# internal names answered without AD, bogus answers SERVFAIL, no internal query ever
# reaches the public server and no public query reaches the internal one (also with the
# internal server down), and live changes of the view's validation and of the NTA.
#
# Runs in the bgplab-dnssec image (lab/scenarios/run.sh dnssec-fwd):
#   wan0 -- pub  203.0.113.53  BIND: . test. sec.test. bogus.test. (signed)
#   int0 -- corp 10.1.1.53     BIND: corp.test. (unsigned)
#   lan1 -- cl   192.168.10.10 dig client; the router answers on 192.168.10.1
cd "$(dirname "$0")" || exit 1
. ./lib.sh

ip link set lo up
veth wan0 pub
veth int0 corp
veth lan1 cl
nsx pub ip addr add 203.0.113.53/24 dev eth0; nsx pub ip route add default via 203.0.113.2
nsx corp ip addr add 10.1.1.53/24 dev eth0; nsx corp ip route add default via 10.1.1.1
nsx cl ip addr add 192.168.10.10/24 dev eth0; nsx cl ip route add default via 192.168.10.1

Z=/tmp/zones
mkdir -p $Z/keys $Z/corp
cd $Z || exit 1
soa() { printf '$TTL 60\n@ SOA ns. host.test. 1 3600 600 86400 60\n@ NS ns.\n'; }
keys() { dnssec-keygen -q -K keys -a "$2" -f KSK "$1" >/dev/null; dnssec-keygen -q -K keys -a "$2" "$1" >/dev/null; }
ds() { local p="keys/K$1.+"; [ "$1" = . ] && p="keys/K.+"; for k in $p*.key; do grep -q 'DNSKEY 257' "$k" && dnssec-dsfromkey -2 "$k"; done; }
sign() { local z=$1 f=$2; shift 2; dnssec-signzone -q -K keys -S -o "$z" -f "$f.signed" "$@" "$f" >/dev/null || { echo "signing $z failed"; exit 1; }; }

{ soa; echo "www A 192.0.2.10"; } >sec.zone
{ soa; echo "www A 192.0.2.10"; } >bogus.zone
keys sec.test ECDSAP256SHA256; keys bogus.test ECDSAP256SHA256; keys test ECDSAP256SHA256; keys . ECDSAP256SHA256
sign sec.test sec.zone
sign bogus.test bogus.zone
sed -i -E 's/^(www\.bogus\.test\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+A[[:space:]]+)192\.0\.2\.10/\1203.0.113.66/' bogus.zone.signed
{ soa; echo "sec NS ns."; echo "bogus NS ns."; ds sec.test; ds bogus.test; } >test.zone
sign test test.zone
{ soa; echo "ns A 203.0.113.53"; echo "test NS ns."; ds test; } >root.zone
sign . root.zone
anchor=$(ds . | awk '{print $4, $5, $6, $7}')
cat >named.conf <<EOC
options { directory "$Z"; listen-on { 203.0.113.53; }; listen-on-v6 { none; }; recursion no; dnssec-validation no; pid-file "$Z/named.pid"; querylog yes; };
logging { channel q { file "/qlog/pub.log"; print-time yes; }; category queries { q; }; };
zone "." { type primary; file "root.zone.signed"; };
zone "test" { type primary; file "test.zone.signed"; };
zone "sec.test" { type primary; file "sec.zone.signed"; };
zone "bogus.test" { type primary; file "bogus.zone.signed"; };
EOC
{ soa; echo "www A 10.1.1.80"; echo "mail A 10.1.1.25"; } >corp/corp.zone
cat >corp/named.conf <<EOC
options { directory "$Z/corp"; listen-on { 10.1.1.53; }; listen-on-v6 { none; }; recursion no; dnssec-validation no; pid-file "$Z/corp/named.pid"; querylog yes; };
logging { channel q { file "/qlog/corp.log"; print-time yes; }; category queries { q; }; };
zone "corp.test" { type primary; file "corp.zone"; };
EOC
mkdir -p /qlog   # not in /tmp: root may not open a file named owns in a sticky directory
chown -R named $Z /qlog 2>/dev/null
nsx pub named -c $Z/named.conf -u named -g >/tmp/named-pub.log 2>&1 &
corp_start() { nsx corp named -c $Z/corp/named.conf -u named -g >/tmp/named-corp.log 2>&1 & }
corp_start

cat >/tmp/router.conf <<EOF
hostname qa-dnsfwd
router-id 192.168.10.1
!
interface wan0
 ip address 203.0.113.2 255.255.255.0
!
interface int0
 ip address 10.1.1.1 255.255.255.0
!
interface lan1
 ip address 192.168.10.1 255.255.255.0
!
ip dns server
ip dns listen interface lan1
ip name-server 203.0.113.53
ip dns dnssec validate
ip dns dnssec trust-anchor . ds $anchor
ip dns name-list 1 permit \.corp\.test$
ip dns view corp
 dns forwarder 10.1.1.53
 dns dnssec insecure
!
ip dns view-list split
 view corp 10
  restrict name-group 1
 view default 20
!
ip dns server view-group split
!
EOF
bgprouter -config /tmp/router.conf >/tmp/router.log 2>&1 &
wait_router || { echo "router did not start"; tail -20 /tmp/router.log; exit 1; }
trap '[ "$fail" = 0 ] || { tail -30 /tmp/router.log; tail -5 /qlog/pub.log /qlog/corp.log; }' EXIT
q() { nsx cl dig +time=3 +tries=1 @192.168.10.1 "$@"; }
has() { local a=() p; while [ "$1" != "--" ]; do a+=("$1"); shift; done; shift; out=$(q "${a[@]}"); for p in "$@"; do grep -Eq -- "$p" <<<"$out" || return 1; done; }
ad='flags:[^;]* ad[ ;]'
pubsaw() { grep -q "$1" /qlog/pub.log 2>/dev/null; }
corpsaw() { grep -q "$1" /qlog/corp.log 2>/dev/null; }

section "public names are validated"
wait_for 20 "BIND serves the signed root" sh -c "dig +time=2 +tries=1 @203.0.113.53 . DNSKEY +dnssec +norec | grep -q RRSIG"
wait_for 20 "www.sec.test: secure (AD)" has +dnssec www.sec.test -- "$ad" 'status: NOERROR' '192\.0\.2\.10'
wait_for 5 "the public server logs the queries it gets" pubsaw "www.sec.test"
check "www.bogus.test: SERVFAIL (signature does not verify)" has +dnssec www.bogus.test -- 'status: SERVFAIL'
check "a plain client gets SERVFAIL for the bogus name too" has www.bogus.test -- 'status: SERVFAIL'
check "public queries never reached the internal server" sh -c '! grep -qE "sec\.test|bogus\.test" /qlog/corp.log'

section "the internal zone is forwarded, not validated"
check "www.corp.test: answered by the internal server" has www.corp.test -- 'status: NOERROR' '10\.1\.1\.80'
refuse "www.corp.test: no AD (insecure view)" has +dnssec www.corp.test -- "$ad"
check "the internal server got the query" corpsaw "www.corp.test"
check "the public server never saw corp.test" sh -c '! grep -q "corp\.test" /qlog/pub.log'
check "a missing internal name: NXDOMAIN from the internal server" has nx.corp.test -- 'status: NXDOMAIN'

section "validation of the internal view turned on live"
cfg "ip dns view corp" "no dns dnssec insecure" >/dev/null
wait_for 15 "www.corp.test: SERVFAIL (the public tree proves corp.test does not exist)" has www.corp.test -- 'status: SERVFAIL'
cfg "ip dns dnssec negative-trust-anchor corp.test" >/dev/null
wait_for 15 "negative trust anchor: www.corp.test answered again, no AD" has +dnssec www.corp.test -- 'status: NOERROR' '10\.1\.1\.80'
refuse "negative trust anchor: still no AD" has +dnssec www.corp.test -- "$ad"
check "public names stay secure meanwhile" has +dnssec www.sec.test -- "$ad"
check "bogus public names stay SERVFAIL meanwhile" has www.bogus.test -- 'status: SERVFAIL'
cfg "no ip dns dnssec negative-trust-anchor corp.test" "ip dns view corp" "dns dnssec insecure" >/dev/null
wait_for 15 "insecure view again: www.corp.test answered" has mail.corp.test -- 'status: NOERROR' '10\.1\.1\.25'

section "internal server down"
pkill -f "named -c $Z/corp/named.conf"; sleep 1
: >/qlog/pub.log
check "the public server's log is being written" sh -c 'ip netns exec cl dig +time=2 +tries=1 @192.168.10.1 nx1.sec.test >/dev/null; sleep 0.5; grep -aq nx1.sec.test /qlog/pub.log'
check "an internal name fails (SERVFAIL), it is not asked of the public server" has x1.corp.test -- 'status: SERVFAIL'
check "the public server still never saw corp.test" sh -c '! grep -aq "corp\.test" /qlog/pub.log'
check "public names still validate" has +dnssec www.sec.test -- "$ad"
corp_start
wait_for 20 "internal server back: answered again" has www.corp.test -- '10\.1\.1\.80'
check "no ERROR logged" sh -c '! grep -q "level=ERROR" /tmp/router.log'
summary
