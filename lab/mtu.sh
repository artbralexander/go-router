#!/usr/bin/env bash
# Interface MTU against a real kernel and pppd. Run after docker build -t mtu-lab .
# (in your private Docker daemon; needs /dev/ppp).
set -eu
export MSYS_NO_PATHCONV=1
image=${IMAGE:-mtu-lab}
network=mtu-test-$$
server=$network-server
client=$network-client
# the segment between the two carries jumbo frames
docker network create --internal -o com.docker.network.driver.mtu=9000 "$network" >/dev/null
cleanup() {
  docker rm -f "$client" "$server" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null
}
trap cleanup EXIT
start() {
  docker run -d --name "$1" --network "$network" --device /dev/ppp --cap-add NET_ADMIN --cap-add SYS_ADMIN \
    --entrypoint sh "$image" -ec '
      umask 077
      echo "subscriber bgprouter lab-only *" > /etc/ppp/chap-secrets
      # start from the usual Ethernet size, as a real port would
      ip link set eth0 mtu 1500
      printf "router-id 192.0.2.1\n$1" >/tmp/router.conf
      exec bgprouter -config /tmp/router.conf
    ' sh "$2" >/dev/null
}
fail() {
  echo "FAIL $1"
  for n in "$server" "$client"; do echo "--- $n"; docker logs "$n" 2>&1 | tail -30; docker exec "$n" ip link || true; done
  exit 1
}
# wait_for NAME CONTAINER COMMAND
wait_for() {
  for _ in $(seq 40); do
    if docker exec "$2" sh -c "$3" >/dev/null 2>&1; then echo "PASS $1"; return; fi
    sleep 1
  done
  fail "$1"
}
mtu_is() { echo "[ \$(cat /sys/class/net/$1/mtu) = $2 ]"; }
configure() {
  node=$1; shift
  { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | docker exec -i "$node" bgprouter cli
}

start "$server" 'interface eth0\n mtu 1508\n!\npppoe server eth0 192.0.2.1 192.0.2.2 2\n'
start "$client" 'interface eth0\n mtu 1508\n!\ninterface dial0\n mtu 1500\n source interface eth0\n ppp chap hostname subscriber\n'

wait_for "source port is raised to 1508" "$client" "$(mtu_is eth0 1508)"
wait_for "PPPoE session negotiates 1500 (RFC 4638)" "$client" "$(mtu_is dial0 1500)"
wait_for "1500-byte packets cross the session unfragmented" "$client" "ping -M do -s 1472 -c2 -W2 192.0.2.1"

configure "$client" "interface eth0" "mtu 9000" "interface eth0.5" "encapsulation dot1q 5" "mtu 9000"
wait_for "jumbo port" "$client" "$(mtu_is eth0 9000)"
wait_for "jumbo subinterface" "$client" "$(mtu_is eth0.5 9000)"

configure "$client" "interface Tunnel1" "tunnel source 198.51.100.1" "tunnel destination 198.51.100.2" "mtu 8000" \
  "interface vlan10" "ip address 10.10.0.1 255.255.255.0" "mtu 9000"
wait_for "GRE tunnel MTU" "$client" "$(mtu_is Tunnel1 8000)"
wait_for "switched virtual interface raises the switch bridge" "$client" "$(mtu_is vlan10 9000) && $(mtu_is sw0 9000)"

configure "$client" "interface dial0" "no mtu 1500"
wait_for "without mtu the session is 1492" "$client" "$(mtu_is dial0 1492)"
wait_for "session still passes traffic" "$client" "ping -M do -s 1464 -c2 -W2 192.0.2.1"

configure "$client" "interface eth0" "no mtu 9000" "interface eth0.5" "no mtu 9000"
wait_for "removing mtu restores the port" "$client" "$(mtu_is eth0 1500)"

configure "$client" "interface eth0" "mtu 1400"
wait_for "a small port lowers the session MTU" "$client" "$(mtu_is dial0 1392)"
echo "MTU lab passed"
