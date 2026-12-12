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
  docker run -d --name "$1" --network "$network" --device /dev/ppp --cap-add NET_ADMIN --cap-add SYS_ADMIN \
    --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --sysctl net.ipv6.conf.default.disable_ipv6=0 \
    --sysctl net.ipv6.conf.default.accept_ra=2 \
    --sysctl net.ipv6.conf.default.accept_ra_defrtr=0 \
    --entrypoint sh pppoe-codex-lab -ec '
      syslogd -O /tmp/messages
      umask 077
      echo "subscriber bgprouter lab-only *" > /etc/ppp/chap-secrets
      echo "second bgprouter second-lab-only *" >> /etc/ppp/chap-secrets
      printf "router-id %s\npppoe %s\n" "$1" "$2" >/tmp/router.conf
      if [ "$1" != "192.0.2.1" ]; then
        ip netns add host
        ip link add lan0 type veth peer name eth0 netns host
        ip link set lan0 up
        ip netns exec host ip link set lo up
        ip netns exec host ip link set eth0 up
        # Let duplicate address detection finish before the RA socket binds.
        for i in 1 2 3 4 5; do
          ip -6 addr show dev lan0 scope link | grep -v tentative | grep -q inet6 && break
          sleep 1
        done
        printf "ipv6 dhcp pool lan0\n address delegated ::100 ::1ff\n!\n" >>/tmp/router.conf
        cat >/tmp/lease <<\HOOK
#!/bin/sh
if [ "$1" = bound ]; then ip -6 addr replace "$ipv6/64" dev eth0 nodad; fi
HOOK
        chmod +x /tmp/lease
        printf "interface dial0\n ipv6 dhcp client pd hint ::/56\n!\ninterface lan0\n ipv6 address dhcp-pd subnet-id 7\n ipv6 nd ra\n ipv6 nd ra interval 5\n" >>/tmp/router.conf
      fi
      exec bgprouter -config /tmp/router.conf
    ' sh "$2" "$3" >/dev/null
}
start "$server" 192.0.2.1 'server eth0 192.0.2.1 192.0.2.2 2 ipv6 2001:db8:42::/56 pd 2001:db8:100::/48 56'
docker exec "$server" ip -6 addr add 2001:db8:ff::1/128 dev lo
start "$client" 192.0.2.2 'client eth0 dial0 subscriber ipv6 default-route'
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
check_ipv6() {
  local node addr gw subnet host lease
  for node in "$client" "$second"; do
    # The order of redial may swap subscriber slots.
    case $(docker exec "$node" ip -4 -o addr show dev dial0) in
      *"inet 192.0.2.2 "*) gw=2001:db8:42::1; subnet=2001:db8:100:7 ;;
      *"inet 192.0.2.3 "*) gw=2001:db8:42:1::1; subnet=2001:db8:100:107 ;;
      *) return 1 ;;
    esac
    for i in {1..20}; do
      addr=$(docker exec "$node" ip -6 -o addr show dev dial0 scope global | awk '/2001:db8:42:/ {split($4,a,"/");print a[1];exit}')
      if [[ -n "$addr" ]] && docker exec "$node" ping -6 -c1 -W1 "$gw"; then break; fi
      sleep 1
    done
    test -n "$addr"
    docker exec "$node" ping -6 -c1 -W1 "$gw"
    docker exec "$server" ping -6 -c1 -W1 "$addr"
    for i in {1..25}; do
      host=$(docker exec "$node" ip netns exec host ip -6 -o addr show dev eth0 scope global | awk -v p="$subnet:" 'index($4,p)==1 && !/tentative|deprecated/ {split($4,a,"/");print a[1];exit}')
      if [[ -n "$host" ]] && docker exec "$server" ping -6 -I "$gw" -c1 -W1 "$host"; then break; fi
      sleep 1
    done
    if [[ -z "$host" ]]; then
      docker logs "$node"
      docker logs "$server"
      docker exec "$node" ip -6 addr
      docker exec "$node" ip netns exec host ip -6 addr
      return 1
    fi
    docker exec "$server" ping -6 -I "$gw" -c1 -W1 "$host"
    docker exec "$node" ip -6 route | grep 'unreachable 2001:db8:100:'
    docker exec "$node" bgprouter cli -c "show wan" | grep -i bound
    docker exec "$node" ip netns exec host udhcpc6 -i eth0 -f -n -q -t 4 -T 2 -s /tmp/lease
    lease=$(docker exec "$node" bgprouter cli -c "show ipv6 dhcp binding" | awk -v p="$subnet:" 'index($1,p)==1 && /bound/ {print $1;exit}')
    test -n "$lease"
    docker exec "$server" ping -6 -I "$gw" -c1 -W1 "$lease"
    if [[ "$node" == "$client" ]]; then
      docker exec "$node" ip netns exec host ping -6 -c1 -W1 2001:db8:ff::1
    fi
  done
  docker exec "$client" ip -6 route show default | grep dial0
  docker exec "$client" ping -6 -c1 -W1 2001:db8:ff::1
  test -z "$(docker exec "$second" ip -6 route show default)"
}
wait_session "$client" 1
docker exec "$client" ip route show default | grep dial0
docker exec "$server" ping -c2 -W1 192.0.2.2
start "$second" 192.0.2.3 'client eth0 dial0 second ipv6'
wait_session "$second" 2
docker exec "$server" ping -c2 -W1 192.0.2.3
check_ipv6
# A full reload should terminate both sessions and permit both to redial.
docker kill --signal HUP "$server" >/dev/null
sleep 2
wait_session "$client" 2
wait_session "$second" 2
check_ipv6
