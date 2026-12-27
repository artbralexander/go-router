#!/bin/sh
# Link OAM (802.3ah) between two routers, on a routed link and on switch ports:
#
#   [r1] p0 -- p0 [r2]            10.30.0.0/24
#   h1 -- c1 [r1] p1 -- p1 [r2] c1 -- h2     VLAN 10
set -u
. "${LAB:-/lab}/lib.sh"
for i in r1 r2 h1 h2; do ns $i; done
cable r1 p0 r2 p0; cable r1 p1 r2 p1; cable r1 c1 h1 eth0; cable r2 c1 h2 eth0
ip -n h1 addr add 10.10.0.1/24 dev eth0; ip -n h2 addr add 10.10.0.2/24 dev eth0
for r in r1 r2; do
	n=${r#r}
	cat >/tmp/$r.conf <<X
hostname $r
router-id 10.255.0.$n
api socket /run/$r/api.sock
vlan 10
interface p0
 ip address 10.30.0.$n 255.255.255.0
 ethernet oam
 ethernet oam remote-loopback supported
interface p1
 switchport mode trunk
 ethernet oam
 ethernet oam remote-loopback supported
interface c1
 switchport mode access
 switchport access vlan 10
X
done
start r1; start r2
echo "== discovery =="
wait_for 20 "a session on both links" sh -c '. /lab/lib.sh; [ $(sh_ r1 "show ethernet oam summary" | grep -c operational) = 2 ]'
check "the other end's abilities" has r1 "show ethernet oam discovery interface p0" "Remote loopback: supported"
check "settings" has r1 "show ethernet oam status interface p0" "frame 100 x 100 ms 1 none 0"
ip netns exec r2 timeout 4 tshark -i p0 -f 'ether proto 0x8809' -V >/tmp/oam.txt 2>/dev/null
check "tshark reads information OAMPDUs" grep -q "OAMPDU code: Information" /tmp/oam.txt
check "and finds nothing wrong" sh -c '! grep -i malformed /tmp/oam.txt'
ping_() { ip netns exec "$1" ping -c 3 -i 0.3 -W 1 "$2"; }
noping() { ! ping_ "$@"; }
wait_for 40 "traffic between the hosts" ping_ h1 10.10.0.2
check "the frames do not cross the switch" sh -c '! ip netns exec h2 timeout 3 tcpdump -c1 -i eth0 ether proto 0x8809 2>/dev/null | grep -q .'

for p in "p0 r1 10.30.0.2" "p1 h1 10.10.0.2"; do
	set -- $p
	echo "== remote loopback on $1 =="
	check "ping before" ping_ "$2" "$3"
	cli r1 -c "ethernet oam remote-loopback start interface $1" -c "" # the second one confirms
	wait_for 5 "the other end sends back" has r1 "show ethernet oam discovery interface $1" "the other end sends back"
	check "nothing gets through" noping "$2" "$3"
	check "all test frames come back" has r1 "ethernet oam remote-loopback test interface $1 count 200 size 512" "200 frames sent, 200 came back \(100 percent\), 0 damaged"
	sh_ r1 "ethernet oam remote-loopback stop interface $1"
	wait_for 5 "it ends" has r1 "show ethernet oam discovery interface $1" "no loopback"
	wait_for 10 "ping after" ping_ "$2" "$3"
	check "no program is left" sh -c '! ip netns exec r2 tc filter show dev '"$1"' ingress | grep lkoam'
done

echo "== a daemon that dies during a loopback =="
cli r1 -c "ethernet oam remote-loopback start interface p0" -c "" # the second one confirms
wait_for 5 "loopback" has r2 "show ethernet oam discovery interface p0" "this port sends back"
stop r2 KILL
sleep 6
check "its port carries traffic again" ping_ r2 10.30.0.1
wait_for 5 "the other end has noticed" has r1 "show ethernet oam statistics interface p0" "fell silent"
start r2
wait_for 20 "the session is back" has r1 "show ethernet oam summary" "^p0 .* operational"
check "traffic" ping_ r1 10.30.0.2
check "no program is left" sh -c '! ip netns exec r2 tc filter show dev p0 ingress | grep lkoam'

echo "== failure of the other end =="
conf r1 "interface p0" "ethernet oam timeout 3"
ip -n r2 link set p0 down
wait_for 5 "the session ends with the link" has r1 "show ethernet oam summary" "^p0 .* link down"
ip -n r2 link set p0 up
wait_for 10 "and comes back" has r1 "show ethernet oam summary" "^p0 .* operational"
conf r1 "interface p0" "no ethernet oam"
wait_for 10 "taken off: the other end is alone" has r2 "show ethernet oam summary" "^p0 .* active send local"
finish
