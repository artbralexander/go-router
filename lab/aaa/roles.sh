# Role-based CLI (docs/roles.md) with real logins: sourced by lab/aaa/inside.sh, which has the
# router, FreeRADIUS and the TACACS+ server running. Users: olga (SSH, view OPERATOR by her own
# line), seven (SSH, level 7), tacview (SSH, the view from TACACS+), lost (a view that does not
# exist), alice (web, level 15 from RADIUS), radview (web, the view from RADIUS).
#
# as USER LINE...: the lines as input of that user's SSH session
as() {
	u=$1; shift
	for l in "$@"; do echo "$l"; done | ip netns exec mgr ssh $SSHOPT -i /tmp/k/ops $u@10.9.0.1 2>&1
}
# says NAME USER TEXT LINE... / hides NAME USER TEXT LINE...
says() { n=$1 u=$2 x=$3; shift 3; as "$u" "$@" >/tmp/as.out; if grep -Eq -- "$x" /tmp/as.out; then ok "$n"; else bad "$n"; head -30 /tmp/as.out; fi; }
hides() { n=$1 u=$2 x=$3; shift 3; as "$u" "$@" >/tmp/as.out; if ! grep -Eq -- "$x" /tmp/as.out && [ -s /tmp/as.out ]; then ok "$n"; else bad "$n"; head -30 /tmp/as.out; fi; }
# sock USER CURLARGS...: a request to the API socket by a process of that user, past the CLI program
sock() { u=$1; shift; su -s /bin/sh "$u" -c "curl -s -o /tmp/sock.$u -w '%{http_code}' -H 'X-Requested-With: bgprouter' --unix-socket /run/bgprouter/api.sock $*"; }
denied() { n=$1; shift; c=$(sock "$@"); if [ "$c" = 403 ] && grep -Eq "limited to the commands of|does not belong to an authorized CLI session" /tmp/sock.$1; then ok "$n"; else bad "$n (HTTP $c)"; head -c 300 /tmp/sock.$1; fi; }

echo "== views and levels over SSH =="
{
	cat <<EOC
configure terminal
enable secret enablepw1
parser view OPERATOR
 commands exec include show version
 commands exec include show running-config
 commands exec include configure terminal
 commands exec include all ping
 commands configure include interface
 commands interface include description
exit
privilege exec level 7 write memory
privilege exec level 10 show logging
EOC
	for u in olga seven tacview lost; do echo "username $u ssh public-key $(cat /tmp/k/ops.pub)"; done
	echo "username olga ssh view OPERATOR"
	echo "username seven ssh privilege 7"
	echo end
} | bgprouter cli >/tmp/as.out 2>&1
check "views, levels and users are configured" sh -c 'bgprouter cli -c "show parser view all" | grep -q "users: olga"'
grep '%' /tmp/as.out
wait_for 10 "olga's account exists" id olga
says "olga is in her view" olga "Current view is 'OPERATOR'" "show parser view"
says "a command of the view" olga "bgprouter" "show version"
hides "help does not show the others" olga "^ +(reload|copy|write|clear) " "?"
says "a command outside is refused" olga "Invalid input" "clear counters"
hides "configuration: a permitted line" olga "Invalid|denied|rejected" "configure terminal" "interface d0" "description set-by-olga" "end"
check "it is in the configuration" sh -c 'bgprouter cli -c "show running-config" | grep -q "description set-by-olga"'
says "configuration: another line is refused" olga "Invalid input" "configure terminal" "interface d0" "ip address 10.7.0.1 255.255.255.0" "end"
says "configuration: another block is refused" olga "Invalid input" "configure terminal" "username evil secret evil1234" "end"
check "nothing of it is in the configuration" sh -c '! bgprouter cli -c "show running-config" | grep -Eq "evil|10\.7\.0\.1"'
hides "her show running-config has her lines only" olga "username|radius|hostname|ip address" "show running-config"
says "enable with a wrong password" olga "% (aborted|Bad secrets)" "enable" "wrong-password"
says "and leaves the view with it" olga "Current view is 'root'" "enable" "enablepw1" "show parser view"
says "level 7: a command given to it" seven "\[OK\]" "write memory"
says "level 7: and no more" seven "Invalid input" "clear counters"
says "level 7: one that was taken away" seven "Invalid input" "show logging"
says "level 7: configuration is refused" seven "Invalid input" "configure terminal"
says "TACACS+ names the view" tacview "Current view is 'OPERATOR'" "show parser view"
says "a view that does not exist: no session" lost "authorization failed" "show version"

echo "== at a terminal =="
# type TEXT...: what somebody types, a second apart, into olga's session with a terminal
type_in() { { sleep 3; for t in "$@"; do printf "$t"; sleep 2; done; } | ip netns exec mgr timeout 60 ssh -tt $SSHOPT -i /tmp/k/ops olga@10.9.0.1 >/tmp/tty.out 2>&1; }
type_in 'sh par vi\r' 'ping vrf mgmt 10.9.0.2 repeat 100000\r' '\003' 'show parser view\r' 'show ver\t\r' 'conf\t t\t\r' 'int?' '\025end\r' 'exit\r'
check "prompt and commands" grep -q 'aaalab#' /tmp/tty.out
check "Ctrl-C ends the ping, not the session" sh -c '[ "$(grep -c "Current view is .OPERATOR" /tmp/tty.out)" = 2 ]'
check "Tab completes" grep -q 'show version' /tmp/tty.out
check "configuration mode and its help" sh -c 'grep -q "(config)#" /tmp/tty.out && grep -q "^ *interface " /tmp/tty.out'
type_in 'enable\r' 'enablepw1\r' 'show parser view\r' 'exit\r'
check "enable at a terminal" grep -q "Current view is 'root'" /tmp/tty.out
check "the password is not shown" sh -c '! grep -q enablepw1 /tmp/tty.out'

echo "== past the CLI program: the socket =="
check "curl is here" command -v curl
denied "the running configuration" olga http://x/api/config/ios
denied "with secrets" olga "'http://x/api/config/ios?secrets=1'"
denied "as JSON" olga http://x/api/config
denied "a file" olga "'http://x/api/config/file?path=/etc/shadow'"
denied "a change" olga "--data-binary 'hostname pwned' http://x/api/config"
denied "clearing the log" olga "-d x http://x/api/logs/clear"
denied "the metrics" olga http://x/metrics
denied "a made-up session" olga "-H 'X-BGPRouter-Session: 1' http://x/api/config/ios"
denied "level 7 has no API either, a privilege line hides something from it" seven http://x/api/logging
check "root still has everything" sh -c 'bgprouter cli -c "show running-config" | grep -q "^hostname aaalab"'
check "the socket is not forwarded over SSH" sh -c "! (ip netns exec mgr timeout 5 ssh $SSHOPT -N -L /tmp/fwd.sock:/run/bgprouter/api.sock -i /tmp/k/ops olga@10.9.0.1 & sleep 3; ip netns exec mgr curl -s -m 2 --unix-socket /tmp/fwd.sock http://x/api/system | grep -q hostname)"

echo "== the web API in a view =="
run() { # run USER:PW LINES-JSON
	ip netns exec out curl -s -m 20 -u "$1" -H 'X-Requested-With: bgprouter' -d "{\"lines\":[$2]}" http://10.8.0.1:8080/api/cli/run
}
code() { ip netns exec out curl -s -m 20 -o /dev/null -w '%{http_code}' -u "$1" -H 'X-Requested-With: bgprouter' "http://10.8.0.1:8080$2"; }
run radview:viewpw '"show version"' >/tmp/run.out
check "RADIUS names the view: a permitted command" grep -q bgprouter /tmp/run.out
run radview:viewpw '"show parser view","clear logging","configure terminal","hostname pwned"' >/tmp/run.out
cat /tmp/run.out
check "the lines are decided on" sh -c 'grep -q OPERATOR /tmp/run.out && grep -q "Invalid input" /tmp/run.out && grep -q "\"failed\": *true" /tmp/run.out'
for p in /api/config/ios /api/config /api/system /api/logging /metrics; do
	c=$(code radview:viewpw $p)
	if [ "$c" = 403 ]; then ok "web: $p refused"; else bad "web: $p (HTTP $c)"; fi
done
[ "$(code alice:wonderland /api/config/ios)" = 200 ] && ok "level 15 without a view has the API" || bad "level 15 without a view has the API"
[ "$(code radlost:viewpw /api/system)" = 401 ] && ok "RADIUS names a view that does not exist: no login" || bad "RADIUS names a view that does not exist: no login (HTTP $(code radlost:viewpw /api/system))"
check "the host name is what it was" sh -c 'bgprouter cli -c "show running-config" | grep -q "^hostname aaalab"'
check "show users shows the view" sh -c 'bgprouter cli -c "show users" | grep -q OPERATOR'

echo "== changes while it runs =="
printf 'configure terminal\nno privilege exec level 10 show logging\nend\n' | bgprouter cli >/dev/null
says "level 7 has show logging again" seven "[Ll]og" "show logging"
printf 'configure terminal\nno parser view OPERATOR\nend\n' | bgprouter cli >/tmp/as.out 2>&1
check "a view in use cannot be removed" sh -c 'bgprouter cli -c "show parser view all" | grep -q OPERATOR'
check "failed passwords are logged" grep -q 'cli: enable failed, wrong password' /tmp/router.log
# the rest of the lab is without them
printf 'configure terminal\nno privilege exec level 7 write memory\nno username olga ssh view OPERATOR\nno parser view OPERATOR\nno enable secret\nend\n' | bgprouter cli >/tmp/as.out 2>&1
check "views and levels are gone" sh -c 'bgprouter cli -c "show parser view all" | grep -q "^No parser views"'
