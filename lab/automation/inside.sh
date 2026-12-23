#!/bin/sh
# Run by lab/automation/verify.sh.
#   netns mgr: 10.8.0.2, the control node with Ansible; the router is 10.8.0.1 on d0
set -u
pass=0
failed=0
ok() { echo "  PASS  $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL  $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then ok "$name"; else bad "$name"; sed 's/^/        /' /tmp/check.out | head -20; fi; }
wait_for() {
	secs=$1; name=$2; shift 2
	i=0
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/dev/null 2>&1; then ok "$name"; return; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"
}
cli() { bgprouter cli -c "$1"; }

ip netns add mgr
ip link add d0 type veth peer name d1 netns mgr
ip link add lan0 type dummy
ip -n mgr link set lo up
ip -n mgr addr add 10.8.0.2/24 dev d1
ip -n mgr link set d1 up
ip link set d0 up
mkdir -p /tmp/k /work/templates
ssh-keygen -q -t ed25519 -N '' -f /tmp/k/ops
ssh-keygen -q -t ed25519 -N '' -f /tmp/k/viewer

cat >/work/router.conf <<EOC
hostname lab1
router-id 10.8.0.1
interface d0
 ip address 10.8.0.1 255.255.255.0
ip http server 10.8.0.1:443
ip http secure-server
username admin secret adminpass
username viewer privilege 1 secret viewerpass
ip ssh server
username ops ssh public-key $(cat /tmp/k/ops.pub)
username viewer ssh public-key $(cat /tmp/k/viewer.pub)
username viewer ssh privilege 1
router bgp 65001
 neighbor 198.51.100.9 remote-as 65009
EOC
bgprouter -config /work/router.conf >/tmp/router.log 2>&1 &
pid=$!
wait_for 40 "router API up" cli "show version"
wait_for 30 "sshd listens" sh -c 'ss -ltnH | grep -q ":22 "'
wait_for 30 "HTTPS listens" sh -c 'ss -ltnH | grep -q ":443 "'
[ "$failed" = 0 ] || { echo "the router did not start:"; tail -20 /tmp/router.log; echo "passed: $pass  failed: $failed"; exit 1; }
cp "$(find / -name web.crt -not -path '/proc/*' 2>/dev/null | head -1)" /tmp/router.crt

export ANSIBLE_COLLECTIONS_PATH=/collections ANSIBLE_HOST_KEY_CHECKING=False ANSIBLE_NOCOLOR=1 \
	ANSIBLE_LOCALHOST_WARNING=False ANSIBLE_DEPRECATION_WARNINGS=False HOME=/work ANSIBLE_LOCAL_TEMP=/tmp/ans
cat >/work/inventory.ini <<'EOC'
[all]
ssh ansible_host=10.8.0.1 ansible_user=ops ansible_ssh_private_key_file=/tmp/k/ops
sshview ansible_host=10.8.0.1 ansible_user=viewer ansible_ssh_private_key_file=/tmp/k/viewer
api ansible_host=10.8.0.1 ansible_connection=bgprouter.router.https ansible_user=admin ansible_password=adminpass ansible_https_ca_path=/tmp/router.crt
apiview ansible_host=10.8.0.1 ansible_connection=bgprouter.router.https ansible_user=viewer ansible_password=viewerpass ansible_https_ca_path=/tmp/router.crt
apinoca ansible_host=10.8.0.1 ansible_connection=bgprouter.router.https ansible_user=admin ansible_password=adminpass
apibad ansible_host=10.8.0.1 ansible_connection=bgprouter.router.https ansible_user=admin ansible_password=wrong ansible_https_ca_path=/tmp/router.crt
wrapped ansible_connection=local bgprouter_cli="bgprouter cli -c"
EOC
cd /work || exit 1
# run HOST MODULE JSON [options]: one task; its result is in /tmp/res
run() { h=$1; m=$2; a=$3; shift 3; ip netns exec mgr ansible "$h" -i inventory.ini -m "bgprouter.router.$m" -a "$a" "$@" >/tmp/res 2>&1; }
is() { grep -q "| $1" /tmp/res; }                     # CHANGED, SUCCESS, FAILED
res() { is "$1" || { cat /tmp/res; return 1; }; shift; for w in "$@"; do grep -qF -- "$w" /tmp/res || { echo "no \"$w\" in:"; cat /tmp/res; return 1; }; done; }
runs() { cli "show running-config" | grep -qF -- "$1"; }
runsnot() { cli "show running-config" >/tmp/rc && ! grep -qF -- "$1" /tmp/rc; }
saved() { cli "show startup-config" | grep -qF -- "$1"; }
savednot() { cli "show startup-config" >/tmp/rc && ! grep -qF -- "$1" /tmp/rc; }

echo "== documentation =="
for m in config command facts; do check "ansible-doc $m" ansible-doc "bgprouter.router.$m"; done
check "ansible-doc of the connection" ansible-doc -t connection bgprouter.router.https

for h in ${HOSTS:-ssh api}; do
	echo "== config over $h =="
	L='{"parents":["interface lan0"],"lines":["description from '$h'","ip address 192.0.2.1 255.255.255.0"]}'
	run $h config "$L" --check --diff
	check "check mode says changed and shows the difference" res CHANGED "+ description from $h"
	check "and changes nothing" runsnot "description from $h"
	run $h config "$L" --diff
	check "the change is made" res CHANGED '"saved": false' "+ description from $h"
	check "it runs" runs "description from $h"
	check "in the kernel too" sh -c "ip addr show lan0 | grep -q 192.0.2.1/24"
	check "it is not saved by itself" savednot "description from $h"
	run $h config "$L"
	check "the second run changes nothing" res SUCCESS '"changed": false'
	run $h config '{"save_when":"modified"}'
	check "save_when modified saves" res CHANGED '"saved": true'
	check "the startup configuration has it" saved "description from $h"
	run $h config '{"save_when":"modified"}'
	check "once" res SUCCESS '"changed": false'
	S='{"lines":["router bgp 65001"," neighbor 198.51.100.9 password bgp-'$h'","username tool-'$h' secret tool-pass-'$h'"]}'
	run $h config "$S" --diff
	check "secrets are set" res CHANGED "username tool-$h"
	check "the difference hides them" sh -c '! grep -q "+.*tool-pass\|+.*bgp-'$h' *$\|6\\$" /tmp/res'
	run $h config "$S"
	check "the same secrets change nothing" res SUCCESS '"changed": false'
	run $h config '{"lines":["hostname nothalf","interface lan0"," descriptoin x"]}'
	check "a refused line fails the task and is named" res FAILED refused_lines "descriptoin x"
	check "nothing of it was applied" runsnot nothalf
	run $h config '{"parents":["interface lan0"],"lines":["no ip address","no description"],"save_when":"changed","comment":"cleanup by '$h'"}'
	check "no lines remove, save_when changed saves" res CHANGED '"saved": true'
	check "gone from the kernel" sh -c '! ip addr show lan0 | grep -q 192.0.2.1'
	check "the archive has the comment" sh -c "bgprouter cli -c 'show archive' | grep -q 'cleanup by $h'"

	echo "== whole configuration over $h =="
	bgprouter cli -c "more system:running-config" | sed "s/^hostname .*/hostname {{ inventory_hostname }}-whole/" >templates/whole.j2
	run $h config '{"src":"whole.j2","replace":true}' --check
	check "check mode" res CHANGED "+ hostname $h-whole"
	run $h config '{"src":"whole.j2","replace":true}'
	check "a template replaces the configuration" res CHANGED "+ hostname $h-whole"
	run $h config '{"src":"whole.j2","replace":true}'
	check "again: no change" res SUCCESS '"changed": false'

	echo "== confirmed change over $h =="
	run $h config '{"lines":["hostname confirmed-'$h'"],"confirm":60,"save_when":"changed"}'
	check "a good change is confirmed and saved" res CHANGED '"saved": true'
	check "nothing is on trial" sh -c '! bgprouter cli -c "show archive" | grep -qi "on trial"'
	run $h config '{"lines":["interface d0"," ip address 10.8.7.1 255.255.255.0"],"confirm":12}'
	check "a change that cuts the control node off fails the task" res FAILED "rolls it back"
	wait_for 30 "the router goes back by itself" sh -c 'ip addr show d0 | grep -q 10.8.0.1/24'
	run $h config '{"lines":["hostname confirmed-'$h'"]}'
	check "and can be reached again, unchanged" res SUCCESS '"changed": false'

	echo "== reading over $h =="
	run $h facts '{"gather_subset":["min","interfaces","bgp","config"]}'
	check "facts" res SUCCESS '"ansible_net_hostname": "confirmed-'$h'"' '"remote_as": 65009' '"name": "lan0"'
	run $h command '{"commands":["/api/bgp/neighbors"]}'
	check "an API path gives JSON" res SUCCESS '"changed": false' '"remote_as": 65009'
	run $h command '{"commands":["/api/nosuch"]}'
	check "an unknown path fails" res FAILED
done

echo "== limits =="
run ssh command '{"commands":["show version","clear logging"]}' --check
check "check mode runs show commands only" res SUCCESS "not run in check mode: clear logging" "bgprouter"
run ssh command '{"commands":["show nonsense"]}'
check "a wrong command fails" res FAILED
run api command '{"commands":["show version"]}'
check "a show command over HTTPS says what to use" res FAILED "SSH"
for h in sshview apiview; do
	run $h facts '{"gather_subset":["min"]}'
	check "$h (privilege 1) reads" res SUCCESS confirmed-
	run $h config '{"lines":["hostname taken"]}'
	check "$h may not change" res FAILED
	run $h config '{"lines":["hostname taken"]}' --check
	check "$h may not ask for a check" res FAILED
done
check "nothing was changed by them" runsnot "hostname taken"
run apinoca facts '{"gather_subset":["min"]}'
check "an unknown certificate is refused" sh -c 'cat /tmp/res; grep -qi "certificate" /tmp/res && ! grep -q SUCCESS /tmp/res'
run apibad facts '{"gather_subset":["min"]}'
check "a wrong password is refused" sh -c 'cat /tmp/res; grep -q "refused the login" /tmp/res'
run wrapped config '{"lines":["hostname wrapped"]}'
check "bgprouter_cli: a login shell that is not the CLI" res CHANGED "+ hostname wrapped"
(printf 'configure terminal lock\n'; sleep 25) | bgprouter cli >/dev/null 2>&1 &
lock=$!
wait_for 10 "somebody locks the configuration" sh -c 'bgprouter cli -c "show configuration lock" | grep -q LOCKED'
run api config '{"lines":["hostname locked"]}' --check
check "check mode says that it is locked" res CHANGED "would refuse this change now"
run ssh config '{"lines":["hostname locked"]}'
check "a change is refused while it is locked" res FAILED "locked by"
kill $lock 2>/dev/null; wait $lock 2>/dev/null

echo "== a play =="
cat >play.yml <<'EOC'
- hosts: ssh:api
  gather_facts: false
  serial: 1
  tasks:
    - bgprouter.router.facts:
        gather_subset: [min]
    - bgprouter.router.config:
        lines: ["interface lan0", " description {{ bgprouter.system.version is defined }}"]
        save_when: modified
EOC
wait_for 30 "the lock is gone" sh -c '! bgprouter cli -c "show configuration lock" | grep -q LOCKED'
ip netns exec mgr ansible-playbook -i inventory.ini play.yml >/tmp/res 2>&1
check "facts used in a change; the second host has nothing to do" sh -c 'cat /tmp/res; grep -q "^ssh .*changed=1 .*failed=0" /tmp/res && grep -q "^api .*changed=0 .*failed=0" /tmp/res'
check "the router's log holds no password" sh -c '! grep -E "tool-pass|adminpass|viewerpass" /tmp/router.log'
check "the API description is served" sh -c 'bgprouter cli -c "api get /api/openapi.json" | python3 -c "import json,sys; d=json.load(sys.stdin); assert len(d[\"paths\"])>150"'

kill $pid; wait $pid 2>/dev/null
echo
[ "$failed" = 0 ] || { echo "--- router log"; grep -E 'configur|WARN|ERROR|confirm' /tmp/router.log | tail -60; }
echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ]
