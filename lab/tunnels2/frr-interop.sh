#!/bin/bash
# DMVPN interoperability with FRR's nhrpd: a bgprouter hub, a bgprouter spoke and an FRR
# spoke on one Docker network (the NBMA). Checks that FRR registers with our hub, that
# both spokes resolve each other through it (FRR answers our resolution requests and we
# answer FRR's) and that traffic then flows spoke to spoke. Run from the repository root
# in Git Bash or Linux; it needs the bgplab-gorouter image (or GOROUTER_IMAGE) and a
# Linux bgprouter binary in BGPROUTER_BIN (it is mounted over the image's):
#   BGPROUTER_BIN=/path/to/bgprouter bash lab/tunnels2/frr-interop.sh
set -u
export MSYS_NO_PATHCONV=1
P=${LAB_PREFIX:-bgprouter-dmvpn-interop}
IMG=${GOROUTER_IMAGE:-bgplab-gorouter}
FRR=${FRR_IMAGE:-quay.io/frrouting/frr:10.2.1}
BIN=${BGPROUTER_BIN:?set BGPROUTER_BIN to a Linux bgprouter binary}
pass=0 fail=0
check() { name=$1; shift; if "$@" >/dev/null 2>&1; then pass=$((pass + 1)); echo "  PASS $name"; else fail=$((fail + 1)); echo "  FAIL $name"; fi; }
wait_for() {
	t=$1 name=$2; shift 2
	for _ in $(seq "$t"); do
		if "$@" >/dev/null 2>&1; then pass=$((pass + 1)); echo "  PASS $name"; return; fi
		sleep 1
	done
	fail=$((fail + 1)); echo "  FAIL $name"
}
cleanup() { docker rm -f "$P-hub" "$P-spoke" "$P-frr" >/dev/null 2>&1; docker network rm "$P-nbma" >/dev/null 2>&1; }
cleanup
[ -n "${KEEP:-}" ] || trap cleanup EXIT

echo "== setup"
docker network create --subnet 198.18.42.0/24 "$P-nbma" >/dev/null
router() { # name ip
	docker run -d --name "$P-$1" --privileged --network "$P-nbma" --ip "$2" -v "$BIN:/usr/local/bin/bgprouter:ro" --entrypoint sleep "$IMG" infinity >/dev/null
}
router hub 198.18.42.11
router spoke 198.18.42.12
docker run -d --name "$P-frr" --privileged --network "$P-nbma" --ip 198.18.42.13 --entrypoint sleep "$FRR" infinity >/dev/null

docker exec -i "$P-hub" sh -c 'cat >/tmp/r.conf' <<'EOF'
hostname hub
router-id 10.255.0.1
ip routing
interface eth0
 ip address 198.18.42.11 255.255.255.0
interface Tunnel0
 tunnel mode gre multipoint
 tunnel source eth0
 tunnel key 42
 ip address 10.255.0.1 255.255.255.0
 ip nhrp network-id 1
 ip nhrp holdtime 300
 ip nhrp redirect
EOF
docker exec -i "$P-spoke" sh -c 'cat >/tmp/r.conf' <<'EOF'
hostname spoke
router-id 10.255.0.2
ip routing
interface eth0
 ip address 198.18.42.12 255.255.255.0
interface Tunnel0
 tunnel mode gre multipoint
 tunnel source eth0
 tunnel key 42
 ip address 10.255.0.2 255.255.255.0
 ip nhrp network-id 1
 ip nhrp holdtime 300
 ip nhrp nhs 10.255.0.1 nbma 198.18.42.11
 ip nhrp shortcut
EOF
for r in hub spoke; do
	docker exec -d "$P-$r" sh -c 'bgprouter -config /tmp/r.conf >/tmp/r.log 2>&1'
done

# FRR: the GRE device by hand, as FRR's documentation does; nhrpd maps the far ends
docker exec "$P-frr" sh -c '
	ip link add gre1 type gre key 42 ttl 64 local 198.18.42.13
	ip addr add 10.255.0.3/32 dev gre1
	ip link set gre1 up
	sed -i "s/^nhrpd=no/nhrpd=yes/" /etc/frr/daemons
	cat >/etc/frr/frr.conf <<EOF
frr defaults traditional
hostname frrspoke
interface gre1
 ip nhrp network-id 1
 ip nhrp holdtime 300
 ip nhrp nhs 10.255.0.1 nbma 198.18.42.11
 ip nhrp registration no-unique
 ip nhrp shortcut
 tunnel source eth0
exit
ip route 10.255.0.0/24 10.255.0.1
EOF
	/usr/lib/frr/frrinit.sh start >/tmp/frr.start 2>&1'

echo "== FRR spoke and bgprouter hub"
wait_for 40 "FRR's registration reaches the hub" docker exec "$P-hub" sh -c 'ip neigh show dev Tunnel0 | grep -q "10.255.0.3 lladdr 198.18.42.13"'
wait_for 20 "FRR sees the hub up" docker exec "$P-frr" sh -c 'vtysh -c "show ip nhrp nhs" | grep -q 198.18.42.11'
wait_for 20 "our spoke registered too" docker exec "$P-hub" sh -c 'ip neigh show dev Tunnel0 | grep -q "10.255.0.2 lladdr 198.18.42.12"'
wait_for 20 "FRR reaches the hub through the tunnel" docker exec "$P-frr" ping -c1 -W1 10.255.0.1

echo "== resolution between the spokes"
wait_for 30 "our spoke resolves FRR (FRR answers)" docker exec "$P-spoke" sh -c 'ping -c1 -W1 10.255.0.3 && ip neigh show dev Tunnel0 | grep -q "10.255.0.3 lladdr 198.18.42.13"'
wait_for 30 "FRR resolves our spoke (we answer)" docker exec "$P-frr" sh -c 'ping -c1 -W1 10.255.0.2; vtysh -c "show ip nhrp cache" | grep -q "10.255.0.2.*198.18.42.12"'
check "spoke to spoke traffic flows directly" docker exec "$P-frr" ping -c3 -W1 10.255.0.2

if [ "$fail" != 0 ]; then
	echo "== diagnostics"
	docker exec "$P-frr" vtysh -c "show ip nhrp cache" -c "show ip nhrp nhs" -c "show ip nhrp" 2>&1 | head -30
	for r in hub spoke; do docker exec "$P-$r" sh -c 'bgprouter cli -c "show ip nhrp"; ip neigh show dev Tunnel0; grep -iE "nhrp|WARN" /tmp/r.log | tail -10'; done
fi
echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]
