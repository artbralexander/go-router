#!/bin/bash
# VRRP version 2 against FRR's vrrpd: a bgprouter and an FRR router in two network
# namespaces of one FRR container, and a host. Both directions of the election, an
# unexpected and a planned failover. Needs the lab image, whose binary it uses.
# Run it in your private Docker daemon (AGENTS.md).
set -u
export MSYS_NO_PATHCONV=1
P=${LAB_PREFIX:-bgprouter-vrrp2}
FRR=${FRR_IMAGE:-quay.io/frrouting/frr:10.2.1}
bin=$(mktemp -d)
trap 'docker rm -f $P >/dev/null 2>&1; rm -rf "$bin"' EXIT
docker rm -f $P >/dev/null 2>&1
docker run --rm --entrypoint cat "${IMAGE:-bgplab-gorouter}" /usr/local/bin/bgprouter >"$bin/bgprouter" && chmod +x "$bin/bgprouter" || exit 1
docker run -d --name $P --privileged --network none --entrypoint sleep "$FRR" infinity >/dev/null || exit 1
docker cp "$bin/bgprouter" $P:/usr/local/bin/bgprouter >/dev/null
docker exec -i $P bash -s <<'EOF'
pass=0 failed=0
wait_for() {
	secs=$1 name=$2; shift 2
	for _ in $(seq $((secs * 5))); do
		if "$@" >/dev/null 2>&1; then echo "  PASS $name"; pass=$((pass + 1)); return; fi
		sleep 0.2
	done
	echo "  FAIL $name"; failed=$((failed + 1))
}
check() { wait_for 1 "$@"; }
not() { ! "$@"; }
ip link add lan type bridge; ip link set lan up
for n in h r1 r2; do
	ip netns add $n; ip -n $n link set lo up
	ip link add p-$n type veth peer name eth0 netns $n
	ip link set p-$n master lan up; ip -n $n link set eth0 up
done
ip -n h addr add 192.0.2.10/24 dev eth0
ip -n r2 addr add 192.0.2.2/24 dev eth0
# FRR's vrrpd wants the macvlan device and the virtual address prepared
ip netns exec r2 sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.eth0.rp_filter=0
ip -n r2 link add vrrp4-2-10 link eth0 addrgenmode random type macvlan mode bridge
ip -n r2 link set vrrp4-2-10 address 00:00:5e:00:01:0a
ip -n r2 addr add 192.0.2.254/32 dev vrrp4-2-10
ip -n r2 link set vrrp4-2-10 up
mkdir -p /run/bgprouter /run/r2 /var/run/frr && chown frr:frr /run/r2 /var/run/frr
printf 'hostname r2\ninterface eth0\n vrrp 10 version 2\n vrrp 10 priority 150\n vrrp 10 advertisement-interval 1000\n vrrp 10 ip 192.0.2.254\n' >/tmp/frr.conf
for d in zebra vrrpd; do ip netns exec r2 /usr/lib/frr/$d -d -f /tmp/frr.conf --vty_socket /var/run/frr -i /run/r2/$d.pid -z /run/r2/zserv.api; done
cat >/tmp/r1.conf <<C
router-id 192.0.2.1
api socket /run/r1.sock
ip routing
fhrp version vrrp v2
interface eth0
 ip address 192.0.2.1 255.255.255.0
 vrrp 10 address-family ipv4
  address 192.0.2.254 primary
  priority 100
  timers advertise 1000
C
ip netns exec r1 bgprouter -config /tmp/r1.conf >/tmp/r1.log 2>&1 &
r1cli() { ip netns exec r1 bgprouter cli -a /run/r1.sock -c "$1"; }
prio() { printf 'configure terminal\ninterface eth0\nvrrp 10 address-family ipv4\npriority %s\nend\n' $1 | ip netns exec r1 bgprouter cli -a /run/r1.sock; }
ours() { r1cli "show vrrp brief" | awk '$2 == 10 {print $8}' | grep -qx $1; }
frr() { ip netns exec r2 vtysh --vty_socket /var/run/frr -c "show vrrp" | grep -E "^ *Status \(v4\)" | grep -q "$1"; }
answers() { ip -n h neigh flush dev eth0; ip netns exec h ping -c1 -W1 192.0.2.254 && ip -n h neigh show 192.0.2.254 | grep -q "$1"; }
r1mac=$(ip -n r1 link show eth0 | awk '/link\/ether/ {print $2}')
echo "== FRR has the higher priority =="
wait_for 20 "FRR is master" frr Master
wait_for 10 "bgprouter is backup" ours BACKUP
sleep 4
check "it stays backup: FRR's advertisements are accepted" ours BACKUP
check "show vrrp names FRR as the master" sh -c "ip netns exec r1 bgprouter cli -a /run/r1.sock -c 'show vrrp' | grep -q 'Master Router is 192.0.2.2'"
check "show vrrp says version 2" sh -c "ip netns exec r1 bgprouter cli -a /run/r1.sock -c 'show vrrp' | grep -qi 'version 2'"
check "the host reaches the virtual address on FRR" answers 00:00:5e:00:01:0a
echo "== bgprouter's priority raised =="
prio 200 >/dev/null
wait_for 10 "bgprouter preempts" ours MASTER
wait_for 10 "FRR accepts it: backup" frr Backup
sleep 4
check "FRR stays backup" frr Backup
check "the host reaches the virtual address on bgprouter" answers "$r1mac"
echo "== bgprouter stops =="
kill %1; wait %1 2>/dev/null
wait_for 3 "its priority 0 makes FRR master at once" frr Master
check "the host reaches FRR" answers 00:00:5e:00:01:0a
echo "== FRR killed =="
ip netns exec r1 bgprouter -config /tmp/r1.conf >>/tmp/r1.log 2>&1 &
wait_for 10 "bgprouter is backup again" ours BACKUP
kill -9 $(cat /run/r2/vrrpd.pid); ip -n r2 link set eth0 down
wait_for 8 "bgprouter takes over after the master down interval" ours MASTER
[ $failed = 0 ] || { grep -E 'WARN|ERROR' /tmp/r1.log | head; ip netns exec r2 vtysh --vty_socket /var/run/frr -c "show vrrp" | head -40; }
echo; echo "passed: $pass  failed: $failed"
[ $failed = 0 ]
EOF
