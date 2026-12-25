#!/bin/bash
# L2TPv3 signalling against freeRtr (freertr.org), an independent implementation with its
# own data path, once as the end that opens the control connection and once as the end that
# answers. It needs a kernel with l2tp_eth loaded
# (Docker Desktop's WSL2 kernel has none: exit 77); it loads no module itself.
# Run it in your private Docker daemon: bash lab/l2tp-freertr.sh
#   ce1 --p1-- [r1 bgprouter] --e0-- [freeRtr: bridge 1 with bvi1, the far customer]
set -eu
export MSYS_NO_PATHCONV=1
root=$(cd "$(dirname "$0")/.." && pwd)
img=bgplab-l2tp-freertr
if ! docker run --rm --privileged alpine:3.21 sh -c \
  'apk add -q iproute2; apk add -q iproute2-l2tp 2>/dev/null; ip l2tp show tunnel >/dev/null 2>&1'; then
  echo "  SKIP  L2TPv3 against freeRtr (this kernel has no L2TPv3)"; exit 77
fi
# freeRtr is compiled from its source at a fixed commit, which git verifies
log=$(mktemp); trap 'rm -f "$log"' EXIT
docker build --progress=plain -t $img -f - "$root" <<'D' >"$log" 2>&1 || { tail -40 "$log"; exit 2; }
FROM alpine:3.21 AS freertr
RUN apk add -q git openjdk21-jdk gcc musl-dev linux-headers
RUN git init -q /f && cd /f && git remote add origin https://github.com/mc36/freeRtr \
 && git config core.sparseCheckout true && printf '/src/org/\n/misc/iface/\n/misc/forward/\n' >.git/info/sparse-checkout \
 && git fetch -q --depth 1 --filter=blob:none origin 9e392839980f8a7f57c4f563d1d981a37df1ec06 && git checkout -q FETCH_HEAD
RUN cd /f && mkdir /out && find src/org -name '*.java' >/l && javac -nowarn -encoding UTF-8 -d /out @/l \
 && gcc -O2 -o /out/rawInt misc/iface/rawInt.c -lpthread
FROM golang:1.24-alpine AS go
COPY . /src
RUN cd /src && CGO_ENABLED=0 go build -o /bgprouter .
FROM alpine:3.21
RUN apk add -q openjdk21-jre-headless iproute2 iputils nftables tcpdump tshark && (apk add -q iproute2-l2tp || true)
COPY --from=freertr /out /freertr
COPY --from=go /bgprouter /usr/local/bin/bgprouter
D
docker run --rm -i --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 $img sh -s <<'Y'
pass=0 failed=0
ok() { echo "  PASS $1"; pass=$((pass+1)); }
no() { echo "  FAIL $1"; sed 's/^/    | /' /tmp/o | tail -25; failed=$((failed+1)); }
check() { n=$1; shift; if "$@" >/tmp/o 2>&1; then ok "$n"; else no "$n"; fi; }
wait_for() { s=$1 n=$2 i=0; shift 2; while :; do "$@" >/tmp/o 2>&1 && { ok "$n ($i s)"; return; }; [ $i -ge "$s" ] && { no "$n"; return; }; i=$((i+1)); sleep 1; done; }
cli() { ip netns exec r1 bgprouter cli "$@"; }
says() { cli -c "show l2vpn atom vc detail" | tee /tmp/o2 | grep -E "$1" || { cat /tmp/o2; false; }; }
for n in r1 fr ce1; do ip netns add $n; ip -n $n link set lo up; done
ip link add e0 netns r1 type veth peer name f0 netns fr; ip -n fr link set f0 up; ip -n r1 link set e0 up
ip link add p1 netns r1 type veth peer name m1 netns ce1; ip -n ce1 link set m1 up; ip -n r1 link set p1 up
ip netns exec fr sysctl -qw net.ipv6.conf.f0.disable_ipv6=1
ip -n ce1 addr add 10.10.1.1/24 dev m1; ip -n ce1 addr add 2001:db8:1::1/64 dev m1 nodad
mkdir -p /run/bgprouter
cat >/tmp/r1.conf <<X
hostname r1
router-id 192.0.2.1
l2tp-class CORE
 hello 5
pseudowire-class FR
 encapsulation l2tpv3
 protocol l2tpv3 CORE
 ip local interface e0
interface e0
 ip address 192.0.2.1 255.255.255.0
interface p1
 xconnect 192.0.2.2 1234 encapsulation l2tpv3 pw-class FR
X
cat >/tmp/hw <<X
int eth1 eth 0000.0000.2222 127.0.0.1 26011 127.0.0.1 26021
tcp2vrf 2323 v1 23
X
common() { cat <<X
hostname fr
logging file debug /tmp/fr.log
vrf def v1
 rd 1:1
 exit
proxy-profile p1
 vrf v1
 exit
int eth1
 vrf for v1
 ipv4 addr 192.0.2.2 255.255.255.0
 exit
bridge 1
 mac-learn
 exit
int bvi1
 vrf for v1
 ipv4 addr 10.10.1.2 255.255.255.0
 ipv6 addr 2001:db8:1::2 ffff:ffff:ffff:ffff::
 exit
X
}
freertr() { # freertr SW-CONFIG
  ip netns exec fr java -Xmx256m -cp /freertr org.freertr.router routersc /tmp/hw "$1" </dev/null >/tmp/java.log 2>&1 & jv=$!
  # rawInt ends at the first packet that nobody listens for, so it starts after freeRtr
  wait_for 60 "freeRtr runs" sh -c 'ip netns exec fr ss -Hlnu | grep -E ":26011 " || ip netns exec fr ss -Hanu | grep -E ":26011 "'
  ip netns exec fr /freertr/rawInt f0 26021 127.0.0.1 26011 127.0.0.1 </dev/null >/tmp/raw.log 2>&1 & raw=$!
}
ip netns exec r1 bgprouter -config /tmp/r1.conf >/tmp/r1.log 2>&1 & bp=$!
raw= jv=
trap 'kill $bp $raw $jv 2>/dev/null' EXIT
wait_for 15 "the router runs" cli -c "show version"
[ $failed -eq 0 ] || { cat /tmp/r1.log; exit 1; }
ip netns exec r1 tcpdump -Uni e0 -w /tmp/all.pcap ip proto 115 2>/dev/null & td=$!
traffic() {
  wait_for $2 "$1: pseudowire up" says "VC status: up"
  wait_for 20 "$1: IPv4" ip netns exec ce1 ping -c3 -i0.3 -W1 10.10.1.2
  wait_for 20 "$1: IPv6" ip netns exec ce1 ping -c3 -i0.3 -W1 2001:db8:1::2
  sleep 20
  check "$1: still up after the hellos" says "VC status: up"
  check "$1: traffic still passes" ip netns exec ce1 ping -c3 -i0.3 -W1 10.10.1.2
}
echo "== bgprouter opens, freeRtr answers =="
{ common; printf 'server l2tp3 l2tp\n bridge 1\n vrf v1\n exit\n'; } >/tmp/sw1
freertr /tmp/sw1
traffic "freeRtr as server" 60
cli -c "show l2tp tunnel" -c "show l2tp session all"
echo "== the peer disappears =="
check "up before the failure" says "VC status: up"
kill $jv $raw; wait $jv $raw 2>/dev/null
wait_for 90 "a dead peer: down" says "VC status: down"
echo "== freeRtr opens as a client, too =="
{ common; printf 'vpdn l2tp\n bridge-group 1\n proxy p1\n target 192.0.2.1\n vcid 1234\n direction outgoing\n pwtype ethernet\n protocol l2tp3\n exit\n'; } >/tmp/sw2
freertr /tmp/sw2
# both ends open a connection at first; freeRtr gives its lost attempt up after 55 s
traffic "freeRtr as client" 150
cli -c "show l2tp tunnel"
echo "== removal =="
ip netns exec r1 timeout 10 tcpdump -Uni e0 -w /tmp/cdn.pcap ip proto 115 2>/dev/null & t2=$!
sleep 1; printf 'configure terminal\ninterface p1\nno xconnect\nend\n' | cli >/tmp/o 2>&1; wait $t2
# the last pseudowire takes the control connection with it, which a StopCCN (4) ends
check "freeRtr is told (StopCCN)" sh -c 'tshark -r /tmp/cdn.pcap -Y "ip.src==192.0.2.1 && l2tp.avp.message_type==4" 2>/dev/null | grep .'
kill $td; wait $td 2>/dev/null
tshark -r /tmp/all.pcap -V >/tmp/all.txt 2>/dev/null
check "Wireshark: nothing malformed" sh -c '[ -s /tmp/all.txt ] && ! grep -i malformed /tmp/all.txt'
check "no error in our log" sh -c '! grep -E "level=ERROR|panic" /tmp/r1.log'
if [ $failed -gt 0 ]; then echo "--- r1"; tail -30 /tmp/r1.log; echo "--- freeRtr"; tail -40 /tmp/java.log /tmp/fr.log 2>/dev/null; tail -3 /tmp/raw.log
  tshark -r /tmp/all.pcap -Y l2tp.Ns -T fields -e frame.time_relative -e ip.src -e l2tp.ccid -e l2tp.Ns -e l2tp.Nr -e l2tp.avp.message_type -e l2tp.result_code 2>/dev/null | head -150; fi
echo "passed: $pass  failed: $failed"
[ $failed -eq 0 ]
Y
