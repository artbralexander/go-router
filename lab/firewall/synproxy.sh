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
ns in nc -lk -p 80 -e /bin/cat >/dev/null 2>&1 &
ns in sh -c 'nc -lk -s :: -p 80 -e /bin/cat' >/dev/null 2>&1 &
sleep 1
cli() { bgprouter cli "$@" 2>&1; }

echo "== SYN proxy =="
check "the ruleset has the notrack and synproxy rules" sh -c 'nft list table inet bgprouter | grep -q "tcp flags & (fin | syn | rst | ack) == syn notrack" && nft list table inet bgprouter | grep -q "synproxy mss 1460 wscale 7 timestamp sack-perm"'
check "nf_conntrack_tcp_loose is 0 (was $before)" [ "$(cat $loose)" = 0 ]
check "data flows through the proxy" sh -c 'echo through-proxy | ip netns exec out nc -w 3 10.1.0.2 80 | grep -q through-proxy'
check "the proxy counted the handshake" sh -c 'nft list chain inet bgprouter forward | grep -E "counter packets [1-9][0-9]* bytes [0-9]+ synproxy mss 1460"'
check "the connection is tracked once open" sh -c 'echo x | ip netns exec out nc -w 3 10.1.0.2 80 >/dev/null; bgprouter cli -c "show conntrack ipv4 protocol tcp" | grep -q "10.1.0.2"'
# nothing listens on 81 and 82: the proxy completes the handshake itself, the plain entry does not
check "the proxy answers the client itself (closed port 81 still connects)" ns out nc -w 3 -z 10.1.0.2 81
check "without the proxy the closed port 82 refuses" no ns out nc -w 3 -z 10.1.0.2 82
ns in tcpdump -U -ni eth0 -w /tmp/syn.pcap "tcp dst port 80 and tcp[tcpflags] & tcp-syn != 0" >/dev/null 2>&1 & td=$!
sleep 2
ns out $PROBE rawtcp4 10.1.0.2:80 -size 20 -n 50
sleep 2; kill $td; sleep 1
got=$(tcpdump -nr /tmp/syn.pcap 2>/dev/null | wc -l)
check "50 bare SYNs: none reaches the server ($got)" [ "$got" = 0 ]
check "IPv6 data flows through the proxy" sh -c 'echo v6-proxy | ip netns exec out nc -w 3 fd01::2 80 | grep -q v6-proxy'
check "IPv6 proxy rule counted" sh -c 'nft list chain inet bgprouter forward | grep -E "counter packets [1-9][0-9]* bytes [0-9]+ synproxy mss 1440"'
check "show access-lists prints the option" sh -c 'bgprouter cli -c "show access-lists FROM-OUT" | grep -q "20 permit tcp any host 10.1.0.2 eq 81 synproxy mss 1400 wscale 5"'
check "an outbound binding is refused" sh -c 'bgprouter cli -c "configure terminal" -c "interface in0" -c "ip access-group FROM-OUT out" -c end 2>&1 | grep -q "inbound access groups only"'

echo "== removing the proxy =="
bgprouter cli -c "configure terminal" -c "ip access-list extended FROM-OUT" -c "no 10" -c "10 permit tcp any host 10.1.0.2 eq 80" -c "no 20" -c "exit" \
  -c "ipv6 access-list FROM-OUT6" -c "no permit tcp any any eq 80 synproxy" -c end >/tmp/cli.log 2>&1
check "no notrack or synproxy rule is left" sh -c '! nft list table inet bgprouter | grep -E "synproxy|notrack"'
check "nf_conntrack_tcp_loose is back to $before" [ "$(cat $loose)" = "$before" ]
check "data flows directly" sh -c 'echo direct | ip netns exec out nc -w 3 10.1.0.2 80 | grep -q direct'
check "router log: no errors" no grep -E "level=ERROR" /tmp/router.log
echo "SYNPROXY DONE"
