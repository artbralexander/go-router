#!/bin/sh
# Y.1731 performance measurement as IP SLA operations between two routers, whose link a
# switch in the middle delays and lets lose frames:
#
#   [r1] t1 -- a [sw] b -- t1 [r2]        VLAN 10, up MEP 1 on r1 c1, up MEP 2 on r2 c1
#
# Both routers have the clock of the same machine, so the one-way delays are true.
set -u
. "${LAB:-/lab}/lib.sh"
for i in r1 r2 sw h1 h2; do ns $i; done
cable r1 t1 sw a; cable sw b r2 t1; cable r1 c1 h1 eth0; cable r2 c1 h2 eth0
ip -n sw link add br0 type bridge; ip -n sw link set br0 up
ip -n sw link set a master br0; ip -n sw link set b master br0
for r in r1 r2; do
	n=${r#r}
	cat >/tmp/$r.conf <<X
hostname $r
router-id 10.255.0.$n
api socket /run/$r/api.sock
ethernet cfm global
ethernet cfm domain CUST level 5
 service S10 vlan 10
  continuity-check
  continuity-check interval 1s
vlan 10
interface t1
 switchport mode trunk
interface c1
 switchport mode access
 switchport access vlan 10
 ethernet cfm mep domain CUST mpid $n vlan 10
X
done
start r1; start r2
wait_for 20 "the MEPs hear each other" has r1 "show ethernet cfm maintenance-points remote" "^2 CUST .* up"
stat() { sh_ r1 "show ip sla statistics $1 details"; }
# field OPERATION TEXT: the average of a Min/Avg/Max in microseconds
avg() { stat "$1" | grep "$2" | grep -oE '[0-9.]+/[0-9.]+/[0-9.]+' | head -1 | awk -F/ '{printf "%d\n", $2 * 1000}'; }
between() { v=$(avg "$1" "$2"); echo "$2: $v us, want $3-$4"; [ -n "$v" ] && [ "$v" -ge "$3" ] && [ "$v" -le "$4" ]; }
result() { stat "$1" >/tmp/stat; cat /tmp/stat; grep -q "return code: OK" /tmp/stat; }

echo "== delay =="
conf r1 "ip sla 1" "ethernet y1731 delay DMM domain CUST vlan 10 mpid 2" "frame interval 20" "aggregate interval 6" "max-delay 1000" "clock sync" "ip sla schedule 1 life forever start-time now"
wait_for 20 "a result" result 1
stat 1 | grep -E "RTT Min|Latency one way|Jitter Min|Sent:" | sed 's/^ */     without delay: /'
check "the software's own part of a round trip is below 5 ms" between 1 "RTT Min/Avg/Max" 1 5000
ip netns exec sw tc qdisc add dev b root netem delay 20ms # towards r2 only
conf r1 "no ip sla 1"
conf r1 "ip sla 1" "ethernet y1731 delay DMM domain CUST vlan 10 mpid 2" "frame interval 20" "aggregate interval 6" "max-delay 1000" "clock sync" "ip sla schedule 1 life forever start-time now"
wait_for 20 "a result with 20 ms towards r2" result 1
stat 1 | grep -E "RTT Min|Latency one way|Jitter Min|Sent:" | sed 's/^ */     20 ms there: /'
check "source to destination" between 1 "Source to Destination Latency" 19500 26000
check "destination to source has none of it" between 1 "Destination to Source Latency" 1 6000
check "round trip" between 1 "RTT Min/Avg/Max" 19500 30000
ip netns exec sw tc qdisc del dev b root

echo "== loss =="
# every tenth frame of CFM towards r2 and every twentieth back; continuity checks included
ip netns exec sw tc qdisc add dev b clsact; ip netns exec sw tc qdisc add dev a clsact
ip netns exec sw tc filter add dev b egress protocol all matchall action gact ok random determ drop 10
ip netns exec sw tc filter add dev a egress protocol all matchall action gact ok random determ drop 20
conf r1 "ip sla 2" "ethernet y1731 loss SLM domain CUST vlan 10 mpid 2" "frame interval 20" "aggregate interval 11" "max-delay 1000" \
	"ip sla schedule 2 life forever start-time now" "ip sla reaction-configuration 2 react packetLossSD threshold-value 10 5 threshold-type immediate action-type trapOnly"
wait_for 25 "a result" result 2
stat 2 | grep -E "Loss|Sent" | sed 's/^ */     /'
ratio() { v=$(stat 2 | grep "Frame Loss Ratio" | sed "s/.*$1 \([0-9.]*\)%.*/\1/"); echo "$1 $v%"; echo "$v" | awk -v lo="$2" -v hi="$3" '{exit !($1 >= lo && $1 <= hi)}'; }
check "10% are lost on the way there" ratio forward 8 12
check "5% on the way back" ratio backward 3 7
wait_for 5 "the reaction is in the log" grep -q "packetLossSD" /tmp/r1.log
ip netns exec sw tc qdisc del dev b clsact; ip netns exec sw tc qdisc del dev a clsact

echo "== the frames, read by tshark =="
ip netns exec sw timeout 8 tshark -i a -f 'vlan and ether proto 0x8902' -w /tmp/pm.pcap >/dev/null 2>&1
tshark -r /tmp/pm.pcap -V 2>/dev/null >/tmp/pm.txt
check "SLM and SLR" sh -c 'grep -qi "Synthetic Loss Message" /tmp/pm.txt && grep -qi "Synthetic Loss Reply" /tmp/pm.txt || { grep -i opcode /tmp/pm.txt | sort | uniq -c; exit 1; }'
check "DMM and DMR" sh -c 'grep -qi "Delay Measurement Message" /tmp/pm.txt && grep -qi "Delay Measurement Reply" /tmp/pm.txt || { grep -i opcode /tmp/pm.txt | sort | uniq -c; exit 1; }'
check "nothing is malformed" sh -c 'test -s /tmp/pm.txt && ! grep -i malformed /tmp/pm.txt'
stop r2
wait_for 25 "without the other end: a timeout" has r1 "show ip sla statistics 2" "return code: (Timeout|No connection)"
finish
