#!/bin/sh
# Runs inside a privileged router container (see verify.sh), with the probe tool of
# lab/fwaccel at $PROBE: the SYN proxy ("synproxy" on an access-list entry) answers
# clients itself, keeps SYN floods away from the server, and its removal puts the
# connection-tracking setting back.
check() { n=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "  PASS  synproxy: $n"; else echo "  FAIL  synproxy: $n"; sed 's/^/        /' /tmp/check.out | tail -8; fi; }
no() { ! "$@"; }
ns() { _n=$1; shift; ip netns exec "$_n" "$@"; }
for h in in out; do
  ip netns add $h
  ip link add ${h}0 type veth peer name eth0 netns $h
  ip link set ${h}0 up
  ns $h ip link set lo up
  ns $h ip link set eth0 up
done
loose=/proc/sys/net/netfilter/nf_conntrack_tcp_loose
modprobe nf_conntrack 2>/dev/null; nft list tables >/dev/null
before=$(cat $loose)
cat >/tmp/r.cfg <<'CFG'
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
ip access-list extended FROM-OUT
 10 permit tcp any host 10.1.0.2 eq 80 synproxy
 20 permit tcp any host 10.1.0.2 eq 81 synproxy mss 1400 wscale 5
 30 permit tcp any host 10.1.0.2 eq 82
 40 permit icmp any any
ipv6 access-list FROM-OUT6
 permit tcp any any eq 80 synproxy
 permit ipv6 any any
interface in0
 ip address 10.1.0.1/24
 ipv6 address fd01::1/64
interface out0
 ip address 20.0.0.1/24
 ipv6 address 2a00:1::1/64
 ip access-group FROM-OUT in
 ipv6 traffic-filter FROM-OUT6 in
end
CFG
bgprouter -config /tmp/r.cfg >/tmp/router.log 2>&1 &
sleep 4
ns in ip addr add 10.1.0.2/24 dev eth0; ns in ip route add default via 10.1.0.1
ns in ip -6 addr add fd01::2/64 dev eth0 nodad; ns in ip -6 route add default via fd01::1
ns out ip addr add 20.0.0.2/24 dev eth0; ns out ip route add default via 20.0.0.1
ns out ip -6 addr add 2a00:1::2/64 dev eth0 nodad; ns out ip -6 route add default via 2a00:1::1
sleep 2
ns in $PROBE tcp-echo :80 >/dev/null 2>&1 &
sleep 1
cli() { bgprouter cli "$@" 2>&1; }

if ! nft -f - >/tmp/sptest.err 2>&1 <<'NFT'
table inet sptest {
  chain c {
    type filter hook forward priority 0
    tcp dport 1 synproxy mss 1460 wscale 7
  }
}
NFT
then
  # a kernel without nft synproxy (WSL2): the entries permit without the proxy
  echo "== SYN proxy: kernel without nft_synproxy, fallback =="
  sed 's/^/  nft: /' /tmp/sptest.err | head -5
  check "the router keeps running" sh -c 'bgprouter cli -c "show version" >/dev/null'
  check "the proxied entry still permits (no proxy)" ns out $PROBE echo 10.1.0.2:80 -w 3
  check "show access-lists says the proxy is not active" sh -c 'bgprouter cli -c "show access-lists FROM-OUT" | grep -q "SYN proxy not active"'
  check "no notrack rule without the proxy" no sh -c 'nft list table inet bgprouter | grep -q notrack'
  check "the log names the refusal" grep -q "refused the SYN proxy" /tmp/router.log
  echo "SYNPROXY DONE"
  exit 0
fi
nft delete table inet sptest
echo "== SYN proxy =="
check "the ruleset has the notrack and synproxy rules" sh -c 'nft list table inet bgprouter | grep -q "tcp flags & (fin | syn | rst | ack) == syn notrack" && nft list table inet bgprouter | grep -q "synproxy mss 1460 wscale 7 timestamp sack-perm"'
check "nf_conntrack_tcp_loose is 0 (was $before)" [ "$(cat $loose)" = 0 ]
check "data flows through the proxy" ns out $PROBE echo 10.1.0.2:80 -w 3
check "the proxy counted the handshake" sh -c 'nft list chain inet bgprouter forward | grep -E "counter packets [1-9][0-9]* bytes [0-9]+ synproxy mss 1460"'
ns out $PROBE pull 10.1.0.2:80 -t 6s >/dev/null 2>&1 &
sleep 2
check "the connection is tracked once open" sh -c 'bgprouter cli -c "show conntrack" | grep -q "10.1.0.2"'
# nothing listens on 81 and 82: the proxy completes the handshake itself, the plain entry does not
# a closed port answers a SYN with a reset; through the proxy the client gets a SYN-ACK
# with the entry's options first (the reset that follows may still fail the connect)
ns out tcpdump -U -vni eth0 -w /tmp/sa.pcap "tcp src port 81 and tcp[tcpflags] & tcp-syn != 0" >/dev/null 2>&1 & td=$!
sleep 2; ns out $PROBE connect 10.1.0.2:81 -w 3 >/dev/null 2>&1; sleep 1; kill $td; sleep 1
check "the proxy answers the client itself (SYN-ACK from closed port 81, mss 1400 wscale 5)" sh -c 'tcpdump -vnr /tmp/sa.pcap 2>/dev/null | grep -q "mss 1400.*wscale 5"'
check "without the proxy the closed port 82 refuses" no ns out $PROBE connect 10.1.0.2:82 -w 3
ns in tcpdump -U -ni eth0 -w /tmp/syn.pcap "tcp dst port 80 and tcp[tcpflags] & tcp-syn != 0" >/dev/null 2>&1 & td=$!
sleep 2
ns out $PROBE rawtcp4 10.1.0.2:80 -size 20 -n 50
sleep 2; kill $td; sleep 1
got=$(tcpdump -nr /tmp/syn.pcap 2>/dev/null | wc -l)
check "50 bare SYNs: none reaches the server ($got)" [ "$got" = 0 ]
check "IPv6 data flows through the proxy" ns out $PROBE echo [fd01::2]:80 -w 3
check "IPv6 proxy rule counted" sh -c 'nft list chain inet bgprouter forward | grep -E "counter packets [1-9][0-9]* bytes [0-9]+ synproxy mss 1440"'
check "show access-lists prints the option" sh -c 'bgprouter cli -c "show access-lists FROM-OUT" | grep -q "20 permit tcp any host 10.1.0.2 eq 81 synproxy mss 1400 wscale 5"'
check "an outbound binding is refused" sh -c 'bgprouter cli -c "configure terminal" -c "interface in0" -c "ip access-group FROM-OUT out" -c end 2>&1 | grep -q "inbound access groups only"'

echo "== removing the proxy =="
bgprouter cli -c "configure terminal" -c "ip access-list extended FROM-OUT" -c "no 10" -c "10 permit tcp any host 10.1.0.2 eq 80" -c "no 20" -c "exit" \
  -c "ipv6 access-list FROM-OUT6" -c "no permit tcp any any eq 80 synproxy" -c end >/tmp/cli.log 2>&1
check "no notrack or synproxy rule is left" sh -c '! nft list table inet bgprouter | grep -E "synproxy|notrack"'
check "nf_conntrack_tcp_loose is back to $before" [ "$(cat $loose)" = "$before" ]
check "data flows directly" ns out $PROBE echo 10.1.0.2:80 -w 3
check "router log: no errors" no grep -E "level=ERROR" /tmp/router.log
echo "SYNPROXY DONE"
