#!/usr/bin/env bash
# PPPoE server completeness with bgprouter PPPoE clients as subscribers: users from the
# configuration (no hand-written chap-secrets on either side), an ip local pool that
# limits the sessions, CHAP after a refused PAP offer, show pppoe server sessions,
# clear pppoe session, live user changes, redaction, the idle timeout.
# Run where the lab image exists (in the private daemon): bash lab/pppoe-server.sh
set -u
export MSYS_NO_PATHCONV=1
image=${IMAGE:-bgplab-gorouter}
net=pppoesrv-$$
srv=$net-bras
docker network create --internal "$net" >/dev/null
names=("$srv")
cleanup() {
	docker rm -f "${names[@]}" >/dev/null 2>&1 || true
	docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT
pass=0
failed=0
ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
wait_for() { local t=$1 name=$2; shift 2; for ((i = 0; i < t; i++)); do "$@" >/dev/null 2>&1 && { ok "$name"; return; }; sleep 1; done; bad "$name"; }

# start NAME CONFIG [PRE]: a router container; PRE runs before bgprouter
start() {
	docker run -d --name "$1" --network "$net" --device /dev/ppp --cap-add NET_ADMIN --cap-add SYS_ADMIN \
		--entrypoint sh "$image" -ec "syslogd -O /tmp/messages; ${3:-true}; printf '%s' \"\$1\" >/tmp/r.conf; exec bgprouter -config /tmp/r.conf" sh "$2" >/dev/null
	names+=("$1")
}
cli() { docker exec "$1" bgprouter cli -c "$2"; }
conf() { local n=$1; shift; local a=(-c "configure terminal"); for l in "$@"; do a+=(-c "$l"); done; docker exec "$n" bgprouter cli "${a[@]}" -c end; }

start "$srv" 'hostname bras
router-id 192.0.2.1
ip local pool SUBS 10.8.0.10 10.8.0.11
username alice password 0 alice-pw
username bob password 0 bob-pw
username carol password 0 carol-pw
pppoe server eth0 10.8.0.1 pool SUBS
pppoe server eth0 ppp authentication pap chap
pppoe server eth0 sessions per-mac limit 1
pppoe server eth0 ac name BRAS-LAB
' 'mkdir -p /etc/ppp; printf "# operator line\nsomeone * \"hand-written\" *\n" >/etc/ppp/chap-secrets; chmod 600 /etc/ppp/chap-secrets'
client() { # NAME USER PASSWORD
	start "$net-$1" "router-id 192.0.2.$((10 + ${#names[@]}))
interface dial0
 source interface eth0
 ppp chap hostname $2
 ppp chap password 0 $3
" 'rm -f /etc/ppp/chap-secrets /etc/ppp/pap-secrets'
}
client alice alice alice-pw
client bob bob wrong-pw
sessions() { cli "$srv" "show pppoe server sessions"; }
up() { docker exec "$1" ip -4 -o addr show dev dial0 | grep -q "inet 10.8.0.1[01] "; }

wait_for 40 "alice dials with the password from her configuration" up "$net-alice"
check "alice reaches the concentrator" docker exec "$net-alice" ping -c1 -W2 10.8.0.1
wait_for 10 "show pppoe server sessions lists alice with her pool address" sh -c "docker exec $srv bgprouter cli -c 'show pppoe server sessions' | grep -E 'alice +10\.8\.0\.1[01]'"
sessions
check "the session's peer MAC is listed" sh -c "docker exec $srv bgprouter cli -c 'show pppoe server sessions' | grep alice | grep -Eq '([0-9a-fA-F]{2}:){5}'"
check "API: /api/pppoe/sessions" sh -c "docker exec $srv bgprouter api /api/pppoe/sessions | grep -q '\"user\":\"alice\"'"
sleep 8
check "bob with a wrong password gets no session" sh -c "! docker exec $net-bob ip -4 -o addr show dev dial0 2>/dev/null | grep -q 'inet 10.8.0'"
check "the server's messages show the failed authentication" sh -c "docker exec $srv grep -Eiq 'failed CHAP|fail.*auth|auth.*fail' /tmp/messages"
conf "$net-bob" "interface dial0" "ppp chap password 0 bob-pw" >/dev/null
wait_for 40 "bob dials after his password is corrected live" up "$net-bob"

# the pool has two addresses: a third subscriber gets no session
client carol carol carol-pw
sleep 15
check "pool exhausted: carol gets no session" sh -c "! docker exec $net-carol ip -4 -o addr show dev dial0 2>/dev/null | grep -q 'inet 10.8.0'"
check "two sessions listed" sh -c "[ \$(docker exec $srv bgprouter cli -c 'show pppoe server sessions' | grep -c '10\.8\.0\.') = 2 ]"

# the secrets files: the router's block plus the operator's lines, 0600
check "chap-secrets keeps the operator's line" docker exec "$srv" grep -q 'someone \* "hand-written"' /etc/ppp/chap-secrets
check "chap-secrets has the router's users" docker exec "$srv" grep -q '^alice \* "alice-pw" \*' /etc/ppp/chap-secrets
check "pap-secrets has them too" docker exec "$srv" grep -q '^bob \* "bob-pw" \*' /etc/ppp/pap-secrets
check "secrets files are 0600" sh -c "[ \"\$(docker exec $srv stat -c %a /etc/ppp/chap-secrets /etc/ppp/pap-secrets | sort -u)\" = 600 ]"
check "show running-config hides the passwords" sh -c "docker exec $srv bgprouter cli -c 'show running-config' | grep -q 'username alice password 0 \*\*\*\*\*\*\*\*' && ! docker exec $srv bgprouter cli -c 'show running-config' | grep -q alice-pw"
check "the client's password is hidden too" sh -c "docker exec $net-alice bgprouter cli -c 'show running-config' | grep -q 'ppp chap password 0 \*\*\*\*\*\*\*\*'"
check "the client needed no chap-secrets entry" sh -c "! docker exec $net-alice grep -q alice /etc/ppp/chap-secrets"

# clear a session: alice's pppd ends; her client redials (and may lose the slot to carol)
old=$(docker exec "$srv" bgprouter api /api/pppoe/sessions | tr '{' '\n' | grep '"user":"alice"' | sed 's/.*"pid":\([0-9]*\).*/\1/')
check "clear pppoe session username alice" sh -c "docker exec $srv bgprouter cli -c 'clear pppoe session username alice' | grep -q 'Cleared 1'"
wait_for 15 "alice's old session is gone" sh -c "! docker exec $srv bgprouter api /api/pppoe/sessions | grep -q '\"pid\":$old[,}]'"
wait_for 40 "the freed slot is used again" sh -c "[ \$(docker exec $srv bgprouter cli -c 'show pppoe server sessions' | grep -c '10\.8\.0\.') = 2 ]"

# removing a user takes effect for the next authentication, without a restart
conf "$srv" "no username carol" >/dev/null
check "carol's line left the secrets files" sh -c "! docker exec $srv grep -q '^carol ' /etc/ppp/chap-secrets && ! docker exec $srv grep -q '^carol ' /etc/ppp/pap-secrets"
check "the operator's line is still there" docker exec "$srv" grep -q 'someone' /etc/ppp/chap-secrets

# idle timeout: sessions without traffic are hung up
conf "$srv" "pppoe server eth0 ppp timeout idle 10" >/dev/null
wait_for 60 "sessions come back after the concentrator restart" sh -c "[ \$(docker exec $srv bgprouter cli -c 'show pppoe server sessions' | grep -c '10\.8\.0\.') -ge 1 ]"
wait_for 60 "pppd hangs up an idle session" docker exec "$srv" grep -q 'lack of activity' /tmp/messages

# removing every user removes the block
conf "$srv" "no username alice" "no username bob" >/dev/null
check "no router block left" sh -c "! docker exec $srv grep -q 'BEGIN bgprouter' /etc/ppp/chap-secrets && docker exec $srv grep -q someone /etc/ppp/chap-secrets"
check "no errors in the server log" sh -c "! docker logs $srv 2>&1 | grep -E ' ERROR '"
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]
