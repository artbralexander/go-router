#!/bin/sh
# UDP broadcast forwarding (ip forward-protocol udp + ip helper-address) on a real
# kernel: a broadcast is re-broadcast on another segment and sent to a server, with the
# client's source address; the server's reply reaches the client; unlisted ports and
# the router's own re-broadcasts are not forwarded. Run in an isolated router container:
#   docker run --rm -v "$PWD:/src" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
#     go build -o lab/fwaccel/probe.bin ./lab/fwaccel/probe
#   docker run --rm --privileged -v "$PWD/lab:/lab:ro" -e PROBE=/lab/fwaccel/probe.bin \
#     --entrypoint sh bgplab-gorouter /lab/udp-forward.sh
pass=0 failed=0
check() { n=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; failed=$((failed+1)); sed 's/^/        /' /tmp/check.out | tail -6; fi; }
no() { ! "$@"; }
ns() { _n=$1; shift; ip netns exec "$_n" "$@"; }
sysctl -qw net.ipv4.ip_forward=1 2>/dev/null
i=1
for h in a b s; do
  ip netns add $h
  ip link add p$h type veth peer name eth0 netns $h
  ip link set p$h up
  ns $h ip link set lo up
  ns $h ip link set eth0 up
  ns $h ip addr add 10.$i.0.2/24 dev eth0
  ns $h ip route add default via 10.$i.0.1
  i=$((i+1))
done
cat >/tmp/r.cfg <<'CFG'
router-id 192.0.2.1
ip routing
ip forward-protocol udp 9
ip forward-protocol udp 5000
interface pa
 ip address 10.1.0.1/24
 ip helper-address 10.2.0.255
 ip helper-address 10.3.0.2
interface pb
 ip address 10.2.0.1/24
 ip helper-address 10.1.0.255
interface ps
 ip address 10.3.0.1/24
end
CFG
bgprouter -config /tmp/r.cfg >/tmp/router.log 2>&1 &
sleep 4
ns s $PROBE udp-echo :5000 >/dev/null 2>&1 &
ns b tcpdump -U -lni eth0 -w /tmp/b.pcap udp >/dev/null 2>&1 &
ns s tcpdump -U -lni eth0 -w /tmp/s.pcap udp >/dev/null 2>&1 &
sleep 2

echo "== ip forward-protocol udp =="
check "a broadcast to port 5000 gets an answer from the server" ns a $PROBE bcast 255.255.255.255:5000 -w 3
ns a $PROBE bcast 10.1.0.255:9 -w 1 >/dev/null 2>&1   # directed broadcast; nobody answers on 9
ns a $PROBE bcast 255.255.255.255:10 -w 1 >/dev/null 2>&1  # not listed
sleep 2
pkill tcpdump; sleep 1
check "re-broadcast on segment b with the client's source" sh -c 'tcpdump -nr /tmp/b.pcap 2>/dev/null | grep -E "10\.1\.0\.2\.[0-9]+ > 10\.2\.0\.255\.9:"'
check "sent to the server helper with the client's source" sh -c 'tcpdump -nr /tmp/s.pcap 2>/dev/null | grep -E "10\.1\.0\.2\.[0-9]+ > 10\.3\.0\.2\.5000:"'
check "an unlisted port is not forwarded" sh -c '! tcpdump -nr /tmp/b.pcap 2>/dev/null | grep -E "\.10:"'
check "the re-broadcast on b is not sent back to a (loop)" sh -c '[ $(tcpdump -nr /tmp/b.pcap 2>/dev/null | grep -c "10.2.0.255.9:") = 1 ]'
check "show ip forward-protocol counts" sh -c 'bgprouter cli -c "show ip forward-protocol" | tee /dev/stderr | grep -E "forwarded [1-9]"'
check "show lists the helpers" sh -c 'bgprouter cli -c "show ip forward-protocol" | grep -q "pa: helpers 10.2.0.255, 10.3.0.2"'

echo "== removal =="
bgprouter cli -c "configure terminal" -c "no ip forward-protocol udp 5000" -c end >/tmp/cli.log 2>&1
sleep 1
check "a port removed live is no longer forwarded" no ns a $PROBE bcast 255.255.255.255:5000 -w 2
check "router log: no errors" sh -c '! grep -E "level=ERROR" /tmp/router.log'
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]
