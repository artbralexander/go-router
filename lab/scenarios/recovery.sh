#!/bin/bash
# Scenario D: configuration recovery. A disruptive change made through the CLI and the
# API applies at once; it survives a "reboot" (the container is recreated, keeping the
# volume that holds the configuration) only once saved; invalid configurations are
# refused without touching the running one; commit-confirm rolls back by itself.
# Run on the Docker host through lab/scenarios/run.sh recovery.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
. "$dir/lib.sh"
image=${QA_IMAGE:-bgplab-qa}
c=qa-recovery vol=qa-recovery-cfg
d() { docker exec $c "$@"; }
cli() { docker exec $c bgprouter cli "$@"; }
cfg() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; cli "${a[@]}" -c end; }
up() {
  docker rm -f $c >/dev/null 2>&1
  docker run -d --name $c --privileged --network none -v "$vol:/var/lib/bgprouter" -v "$dir:/sc:ro" \
    "$image" sh /sc/recovery-start.sh >/dev/null
  local i; for i in $(seq 1 40); do cli -c "show version" >/dev/null 2>&1 && return 0; sleep 0.5; done
  return 1
}
reach() { d ip netns exec host ping -c1 -W2 "$1"; }
docker volume rm -f $vol >/dev/null 2>&1
trap 'docker rm -f $c >/dev/null 2>&1; docker volume rm -f $vol >/dev/null 2>&1' EXIT

section "first boot"
check "the router starts from the saved configuration" up
check "lan0 has 10.77.0.1" reach 10.77.0.1
check "the static route is in the kernel" sh -c "docker exec $c ip route show 10.99.0.0/16 | grep -q 'via 10.77.0.10'"

section "a disruptive change through the CLI"
cfg "interface lan0" "no ip address 10.77.0.1 255.255.255.0" "ip address 10.77.1.1 255.255.255.0" \
    "no ip route 10.99.0.0 255.255.0.0 10.77.0.10" "ip route 10.98.0.0 255.255.0.0 10.77.1.10" >/dev/null
check "the new address answers" reach 10.77.1.1
refuse "the old address is gone" reach 10.77.0.1
check "the new static route is in the kernel" sh -c "docker exec $c ip route show 10.98.0.0/16 | grep -q 'via 10.77.1.10'"
refuse "the old static route is gone" sh -c "docker exec $c ip route show 10.99.0.0/16 | grep -q via"
check "show running-config has the change" sh -c "docker exec $c bgprouter cli -c 'show running-config' | grep -q '10.77.1.1 255.255.255.0'"
check "the router warns that it is not saved" sh -c "docker exec $c bgprouter cli -c 'configure terminal' -c end 2>&1 | grep -qi 'write memory'"

section "reboot without saving: the saved configuration comes back"
check "the router restarts" up
check "the saved address is back" reach 10.77.0.1
refuse "the unsaved address is gone" reach 10.77.1.1

section "change, save, reboot: the change persists"
cfg "interface lan0" "no ip address 10.77.0.1 255.255.255.0" "ip address 10.77.1.1 255.255.255.0" \
    "no ip route 10.99.0.0 255.255.0.0 10.77.0.10" "ip route 10.98.0.0 255.255.0.0 10.77.1.10" >/dev/null
check "write memory" sh -c "docker exec $c bgprouter cli -c 'write memory' | grep -qiE 'ok|saved|building'"
check "the saved file is private (mode 600)" sh -c "[ \"\$(docker exec $c stat -c %a /var/lib/bgprouter/router.conf)\" = 600 ]"
check "the previous file is kept as .bak" docker exec $c test -f /var/lib/bgprouter/router.conf.bak
refuse "no temporary file is left behind" docker exec $c test -e /var/lib/bgprouter/router.conf.tmp
check "the router restarts" up
check "the saved change is applied after the reboot" reach 10.77.1.1
check "the saved static route is applied after the reboot" sh -c "docker exec $c ip route show 10.98.0.0/16 | grep -q 'via 10.77.1.10'"
refuse "the replaced address stays gone" reach 10.77.0.1

section "the API: a whole configuration posted and saved"
d sh -c "bgprouter api /api/config/ios | sed 's/10.77.1.1 255.255.255.0/10.77.0.1 255.255.255.0/' > /tmp/new.conf"
out=$(docker exec $c bgprouter api -X POST -d @/tmp/new.conf /api/config 2>&1); echo "  (POST: $(echo $out | head -c 200))"
wait_for 10 "POST /api/config applies it" reach 10.77.0.1
check "the router restarts" up
check "a posted configuration is saved by default" reach 10.77.0.1

section "invalid changes are refused and change nothing"
before=$(cli -c "show running-config" | md5sum)
out=$(cfg "interface lan0" "ip address 10.77.0.300 255.255.255.0" 2>&1)
check "an invalid address is refused" sh -c "echo '$out' | grep -q '%'"
check "the running configuration is unchanged" [ "$before" = "$(cli -c 'show running-config' | md5sum)" ]
echo "interface lan0
 ip address 10.77.5.1 255.255.255.0
firewall
 input-policy sideways" > /tmp/qa-bad.conf
docker cp /tmp/qa-bad.conf $c:/tmp/bad.conf
out=$(docker exec $c bgprouter api -X POST -d @/tmp/bad.conf /api/config 2>&1); echo "  (POST: $(echo $out | head -c 200))"
check "POST of an invalid configuration is refused with the reason" sh -c "echo '$out' | grep -qi sideways"
check "the running configuration is still unchanged" [ "$before" = "$(cli -c 'show running-config' | md5sum)" ]
refuse "the refused address was not configured" sh -c "docker exec $c ip addr show lan0 | grep -q 10.77.5.1"

section "commit-confirm: an unconfirmed change rolls back by itself"
probe=$(cli -c "configure terminal" -c "service commit-mode" -c "commit confirmed ?" -c "abort" 2>&1)
if echo "$probe" | grep -qiE 'invalid|unknown|incomplete|not a command|%'; then
  skip "commit confirmed: unconfirmed change rolls back" "commit confirmed / configure terminal revert timer (vp-config)"
  skip "commit confirmed: confirmed change stays" "commit confirmed (vp-config)"
  skip "commit confirmed: lock-out change (input-policy drop) rolls back" "commit confirmed (vp-config)"
else
  # IOS XR: "commit confirmed N" is in seconds (30-65535), "minutes N" in minutes
  cli -c "configure terminal" -c "service commit-mode" -c "commit" -c "end" >/dev/null
  cli -c "configure terminal" -c "interface lan0" -c "ip address 10.77.2.1 255.255.255.0 secondary" -c "exit" -c "commit confirmed minutes 1" -c "end" >/dev/null
  check "commit confirmed applies the change" reach 10.77.2.1
  wait_for 150 "commit confirmed: unconfirmed change rolls back" sh -c "! docker exec $c ip netns exec host ping -c1 -W1 10.77.2.1"
  cli -c "configure terminal" -c "interface lan0" -c "ip address 10.77.2.1 255.255.255.0 secondary" -c "exit" -c "commit confirmed minutes 1" -c "end" >/dev/null
  cli -c "configure terminal" -c "commit" -c "end" >/dev/null
  sleep 75
  check "commit confirmed: confirmed change stays" reach 10.77.2.1
  skip "commit confirmed: lock-out change (input-policy drop) rolls back" "a management path outside the API socket to lose"
fi
feature "configure replace with the saved configuration" "configure replace (vp-config)" \
  sh -c "docker exec $c bgprouter cli -c 'configure replace nvram:startup-config force' 2>&1 | ! grep -qiE 'invalid|unknown|%'"

section "startup recovery"
d sh -c 'printf "interface lan0\n ip address 10.77.1.1 255.255.255.0\nthis is not a command\n" > /var/lib/bgprouter/router.conf'
up >/dev/null
feature "a corrupt saved configuration falls back to the last good one" "startup recovery from router.conf.bak (vp-config)" reach 10.77.0.1
d sh -c ': > /var/lib/bgprouter/router.conf' 2>/dev/null
up >/dev/null
feature "an empty saved configuration (power cut while saving) still boots" "startup recovery; fsync before rename in saveConfig (vp-config)" \
  sh -c "docker exec $c bgprouter cli -c 'show version'"
summary
