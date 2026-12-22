#!/bin/bash
# Configuration management against a running router (docs/config-management.md):
# a confirmed change that cuts the management path (the web UI, from a host in a network
# namespace) is rolled back by the router itself; a restart during a trial starts the
# saved configuration; the lock and "clear configuration lock"; secrets are hidden from
# the web listener; configure replace, rollback and a reboot leave the same kernel state
# as the configuration they go back to; a broken or empty startup file boots the last
# good configuration; the archive survives a reboot; erase startup-config.
#
# Run from the repo root, in your private Docker daemon (AGENTS.md), after
#   docker compose build gorouter
#   bash lab/cfgmgmt/verify.sh
# About 4 minutes. One router container (qa-cfgmgmt) and its volume, removed at the end.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
. "$dir/../scenarios/lib.sh"
# as lib.sh's check, but a failure shows the end of what the command printed
check() {
  local n=$1 out; shift
  if out=$("$@" 2>&1); then echo "  PASS  $n"; pass=$((pass+1))
  else echo "  FAIL  $n"; echo "$out" | tail -5 | sed 's/^/        /'; fail=$((fail+1)); failed+=("$n"); fi
}
image=${QA_IMAGE:-bgplab-qa}
docker build -q $(bash "$dir/../images.sh" arg tools) -t "$image" "$dir/../scenarios" >/dev/null || { echo "cannot build $image (is bgplab-gorouter built?)"; exit 2; }
c=qa-cfgmgmt vol=qa-cfgmgmt-cfg
conf=/var/lib/bgprouter/router.conf
d() { docker exec $c "$@"; }
cli() { docker exec $c bgprouter cli "$@"; }
up() {
  docker rm -f $c >/dev/null 2>&1
  docker run -d --name $c --privileged --network none -v "$vol:/var/lib/bgprouter" -v "$dir:/cm:ro" \
    "$image" sh /cm/start.sh >/dev/null
  local i; for i in $(seq 1 60); do cli -c "show version" >/dev/null 2>&1 && return 0; sleep 0.5; done
  return 1
}
# web PATH [curl args]: the web UI's API from the management host
web() { local p=$1; shift; d ip netns exec mgmt curl -sf -m 3 -u admin:labpass -H 'X-Requested-With: bgprouter' "$@" "http://10.88.0.1:8080$p"; }
reachable() { web /api/system >/dev/null; }
# state: what the kernel runs, without counters and handles
state() {
  d sh -c 'ip -4 addr show dev lan0 | grep inet; ip -4 route show; nft list ruleset 2>/dev/null' |
    sed -E 's/ (packets|bytes) [0-9]+//g; s/ # handle [0-9]+//; s/ expires [0-9]+sec//' | sort
}
# ok CMD...: CMD succeeds and prints no "%" error line (shown on failure)
ok() { local out; out=$("$@" 2>&1); local rc=$?; echo "$out"; [ $rc = 0 ] && ! echo "$out" | grep '^%' | grep -vq 'write memory'; }
rev() { d sh -c "bgprouter api /api/config/archive | jq '[.revisions[] | select($1)] | last | .id'"; }
same() { [ "$1" = "$2" ] || { diff <(echo "$1") <(echo "$2") | head -20 >&2; return 1; }; }
docker volume rm -f $vol >/dev/null 2>&1
trap 'docker rm -f $c >/dev/null 2>&1; docker volume rm -f $vol >/dev/null 2>&1' EXIT

section "boot"
check "the router starts" up
check "the web UI answers from the management host" reachable
check "the boot is recorded in the archive" sh -c "docker exec $c bgprouter cli -c 'show archive' | grep -q boot"
check "the archive directory is private" sh -c "[ \"\$(docker exec $c stat -c %a /var/lib/bgprouter/archive)\" = 700 ]"

section "secrets"
check "the web listener gets the configuration with the OSPF key hidden" sh -c "docker exec $c ip netns exec mgmt curl -sf -m3 -u admin:labpass http://10.88.0.1:8080/api/config/ios | grep -q 'authentication-key \*\*\*\*\*\*\*\*'"
refuse "the web listener cannot ask for the secrets" sh -c "docker exec $c ip netns exec mgmt curl -s -m3 -u admin:labpass 'http://10.88.0.1:8080/api/config/ios?secrets=1' | grep -q ospfkey1"
refuse "show running-config hides it" sh -c "docker exec $c bgprouter cli -c 'show running-config' | grep -q ospfkey1"
check "the local socket gives it for a backup" sh -c "docker exec $c bgprouter cli -c 'more system:running-config' | grep -q ospfkey1"
# the hidden text posted back keeps the key
d sh -c "bgprouter api /api/config/ios | sed 's/^hostname cm$/hostname cm2/' > /tmp/hidden.conf"
d bgprouter api -X POST -d @/tmp/hidden.conf '/api/config?save=0' >/dev/null 2>&1
check "posting the hidden text back keeps the key" sh -c "docker exec $c bgprouter cli -c 'more system:running-config' | grep -q 'hostname cm2' && docker exec $c bgprouter cli -c 'more system:running-config' | grep -q ospfkey1"
cli -c "rollback configuration last 1" >/dev/null 2>&1

section "a confirmed change that locks the operator out is rolled back"
web /api/config/ios > /dev/null
d sh -c "bgprouter api /api/config/ios > /tmp/run.conf; printf 'firewall\n input-policy drop\n' >> /tmp/run.conf"
d sh -c "ip netns exec mgmt curl -s -m5 -u admin:labpass -H 'X-Requested-With: bgprouter' --data-binary @/tmp/run.conf 'http://10.88.0.1:8080/api/config?confirm=30&comment=lockout'" >/dev/null 2>&1
check "the change runs (input-policy drop)" sh -c "docker exec $c nft list ruleset | grep -q 'policy drop'"
refuse "the web UI no longer answers: the operator is locked out" reachable
check "show archive shows the trial" sh -c "docker exec $c bgprouter cli -c 'show archive' | grep -qi trial"
refuse "nobody can save the trial" sh -c "docker exec $c bgprouter cli -c 'write memory' 2>&1 | grep -qi '\[OK\]'"
wait_for 60 "the router rolls back by itself and the web UI answers again" reachable
check "the rollback is recorded (source revert)" sh -c "docker exec $c bgprouter cli -c 'show archive' | grep -q revert"
refuse "the firewall policy is gone" sh -c "docker exec $c nft list ruleset | grep -q 'policy drop'"

section "a confirmed change that is confirmed stays; rollback undoes it"
d ip netns exec mgmt curl -s -m5 -u admin:labpass -H 'X-Requested-With: bgprouter' --data-binary @/tmp/run.conf 'http://10.88.0.1:8080/api/config?confirm=30' >/dev/null 2>&1
check "configure confirm from the console" sh -c "docker exec $c bgprouter cli -c 'configure confirm' | grep -q confirmed"
sleep 35
refuse "still locked out after the deadline: it was confirmed" reachable
check "rollback configuration last 1" ok cli -c "rollback configuration last 1"
wait_for 10 "the web UI answers after the rollback" reachable

section "a restart during a trial starts the saved configuration"
check "write memory" sh -c "docker exec $c bgprouter cli -c 'write memory' | grep -q OK"
cli -c "configure terminal revert timer 5" -c "hostname trial" -c "end" >/dev/null 2>&1
check "the trial runs" sh -c "docker exec $c bgprouter cli -c 'show running-config' | grep -q 'hostname trial'"
check "a marker records it" docker exec $c test -f $conf.confirm-pending
check "the router restarts" up
check "the saved configuration runs, not the trial" sh -c "docker exec $c bgprouter cli -c 'show running-config' | grep -q '^hostname cm$'"
check "show archive says the trial was rolled back by the restart" sh -c "docker exec $c bgprouter cli -c 'show archive' | grep -q 'not confirmed before the router restarted'"
check "/api/system says so" sh -c "docker exec $c bgprouter api /api/system | grep -q unconfirmed"
check "the log says so" sh -c "docker logs $c 2>&1 | grep -q 'UNCONFIRMED CONFIGURATION ROLLED BACK BY RESTART'"
check "the archive survived the restart" sh -c "docker exec $c bgprouter cli -c 'show archive' | grep -q lockout"

section "the lock"
docker exec -d $c sh -c '(echo "configure terminal lock"; sleep 25; echo end) | bgprouter cli > /tmp/holder.out 2>&1'
wait_for 10 "show configuration lock names the holder" sh -c "docker exec $c bgprouter cli -c 'show configuration lock' | grep -q LOCKED"
check "another CLI session is refused" sh -c "docker exec $c bgprouter cli -c 'configure terminal' -c 'hostname other' -c end 2>&1 | grep -qi locked"
refuse "the web UI is refused" sh -c "docker exec $c ip netns exec mgmt curl -sf -m3 -u admin:labpass -H 'X-Requested-With: bgprouter' --data-binary @/tmp/run.conf 'http://10.88.0.1:8080/api/config?save=0'"
refuse "nothing changed" sh -c "docker exec $c bgprouter cli -c 'show running-config' | grep -q 'hostname other'"
check "clear configuration lock" sh -c "docker exec $c bgprouter cli -c 'clear configuration lock' | grep -q released"
check "another session can change it now" ok cli -c "configure terminal" -c "hostname other" -c end
wait_for 30 "the holder is told when it types its next line" sh -c "docker exec $c cat /tmp/holder.out | grep -q 'lock of this session was cleared'"
cli -c "configure terminal" -c "hostname cm" -c end >/dev/null 2>&1

section "replace, rollback and reboot leave the kernel as a fresh start does"
base=$(state)
cli -c "configure terminal" -c "interface lan0" -c "ip address 10.88.7.1 255.255.255.0 secondary" -c "exit" \
  -c "ip route 10.98.0.0 255.255.0.0 10.88.0.10" -c "no ip route 10.99.0.0 255.255.0.0 10.88.0.10" \
  -c "firewall" -c "rule input drop src 198.51.100.0/24" -c "end" >/dev/null 2>&1
changed=$(state)
refuse "the changes reached the kernel" same "$base" "$changed"
check "configure replace startup-config force" ok cli -c "configure replace startup-config force"
check "the kernel is as before the changes" same "$base" "$(state)"
check "rollback configuration to the changed revision" ok cli -c "rollback configuration to $(rev '.source=="cli"')"
check "the kernel is as after the changes" same "$changed" "$(state)"
check "write memory" sh -c "docker exec $c bgprouter cli -c 'write memory' | grep -q OK"
check "the router restarts" up
check "a fresh start of that configuration gives the same kernel state" same "$changed" "$(state)"

section "startup recovery"
d sh -c "printf 'hostname cm\ninterface lan0\nthis is not a command\n' > $conf"
check "the router starts with a broken startup file" up
check "it runs the last good configuration" reachable
check "it says so in the log" sh -c "docker logs $c 2>&1 | grep -q 'STARTUP CONFIGURATION FAILED TO LOAD'"
check "show archive warns" sh -c "docker exec $c bgprouter cli -c 'show archive' | grep -q WARNING"
check "the broken file is kept" sh -c "docker exec $c grep -q 'not a command' $conf.failed"
check "write memory repairs the startup file" sh -c "docker exec $c bgprouter cli -c 'write memory' | grep -q OK"
d sh -c ": > $conf"
check "the router starts with an empty startup file" up
check "it runs the last good configuration" reachable
check "no temporary file is left behind" sh -c "! docker exec $c sh -c 'ls -a /var/lib/bgprouter /var/lib/bgprouter/archive' | grep -q tmp"

section "erase startup-config"
cli -c "write memory" >/dev/null
check "erase startup-config" sh -c "docker exec $c bgprouter cli -c 'erase startup-config' -c y | grep -q complete"
check "the running configuration is unchanged" reachable
check "the router restarts" up
check "it runs the factory default" sh -c "docker exec $c bgprouter cli -c 'show running-config' | grep -q '^hostname bgprouter'"
check "the erased configuration is in the archive" sh -c "docker exec $c bgprouter cli -c 'show archive' | grep -q erase"
erased=$(rev '.source=="erase"')
check "configure replace from the archive restores it" ok cli -c "configure replace $(rev ".saved and .id < $erased") force"
wait_for 10 "the web UI answers again" reachable
summary
