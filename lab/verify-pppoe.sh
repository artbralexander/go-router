#!/usr/bin/env bash
# Run after docker build -t pppoe-codex-lab .
set -eu
export MSYS_NO_PATHCONV=1
network=pppoe-test-$$
server=$network-server
client=$network-client
second=$network-second
docker network create --internal "$network" >/dev/null
cleanup() {
  docker rm -f "$client" "$second" "$server" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null
}
trap cleanup EXIT
start() {
  docker run -d --name "$1" --network "$network" --device /dev/ppp --cap-add NET_ADMIN \
    --entrypoint sh pppoe-codex-lab -ec '
      syslogd -O /tmp/messages
      umask 077
      echo "subscriber bgprouter lab-only *" > /etc/ppp/chap-secrets
      echo "second bgprouter second-lab-only *" >> /etc/ppp/chap-secrets
      printf "router-id %s\npppoe %s\n" "$1" "$2" >/tmp/router.conf
      exec bgprouter -config /tmp/router.conf
    ' sh "$2" "$3" >/dev/null
}
start "$server" 192.0.2.1 'server eth0 192.0.2.1 192.0.2.2 2'
start "$client" 192.0.2.2 'client eth0 dial0 subscriber default-route'
wait_session() {
  for i in {1..30}; do
    if docker exec "$1" ping -I dial0 -c1 -W1 192.0.2.1 >/dev/null 2>&1 &&
       docker exec "$server" bgprouter cli -c "show pppoe" | grep "sessions=$2"; then
      return 0
    fi
    sleep 1
  done
  for node in "$server" "$1"; do
    docker logs "$node"
    docker exec "$node" cat /tmp/messages || true
    docker exec "$node" ip addr || true
  done
  return 1
}
wait_session "$client" 1
docker exec "$client" ip route show default | grep dial0
docker exec "$server" ping -c2 -W1 192.0.2.2
start "$second" 192.0.2.3 'client eth0 dial0 second'
wait_session "$second" 2
docker exec "$server" ping -c2 -W1 192.0.2.3
# A full reload should terminate both sessions and permit both to redial.
docker kill --signal HUP "$server" >/dev/null
sleep 2
wait_session "$client" 2
wait_session "$second" 2
