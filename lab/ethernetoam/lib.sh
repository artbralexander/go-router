# Helpers of the Ethernet OAM lab. Routers live in the namespaces of their names.
LAB=${LAB:-/lab}
pass=0
failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then ok "$name"; else bad "$name"; sed 's/^/       /' /tmp/check.out | tail -30; fi; }
wait_for() {
	secs=$1 name=$2; shift 2
	i=0
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/tmp/check.out 2>&1; then ok "$name"; return 0; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"; sed 's/^/       /' /tmp/check.out | tail -30
	return 1
}
cli() { r=$1; shift; ip netns exec "$r" bgprouter cli -a "/run/$r/api.sock" "$@"; }
sh_() { cli "$1" -c "$2"; } # ROUTER COMMAND
has() { sh_ "$1" "$2" >/tmp/has.out 2>&1; tr -s ' ' </tmp/has.out | grep -Eq -- "$3" || { cat /tmp/has.out; return 1; }; } # ROUTER COMMAND REGEX
hasnt() { ! has "$@"; }
conf() { # ROUTER LINE...
	r=$1; shift
	{ echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | cli "$r" >/tmp/conf.out 2>&1
	if grep '^% ' /tmp/conf.out | grep -qv 'running configuration differs'; then bad "configuration: $*"; cat /tmp/conf.out; fi
	if grep -q 'did not answer within' /tmp/conf.out; then # what is it waiting for?
		eval "kill -QUIT \$pid_$r"; sleep 1
		awk 'BEGIN { RS = "" } /^goroutine/ && /minutes|Mutex|erps|cfm|linkoam|reconcil/' "/tmp/$r.log" | grep -v '^	/usr' | head -150
	fi
}
ns() { ip netns add "$1"; ip -n "$1" link set lo up; }
cable() { # NS1 PORT1 NS2 PORT2
	ip -n "$1" link add "$2" type veth peer name "$4" netns "$3"
	ip -n "$1" link set "$2" up; ip -n "$3" link set "$4" up
}
start() { # ROUTER: /tmp/ROUTER.conf
	mkdir -p "/run/$1"
	ip netns exec "$1" bgprouter -config "/tmp/$1.conf" >>"/tmp/$1.log" 2>&1 &
	eval "pid_$1=$!"
	wait_for 30 "$1 runs" has "$1" "show version" bgprouter || { tail -20 "/tmp/$1.log"; exit 2; }
}
stop() { # ROUTER [SIGNAL]
	eval "kill -${2:-TERM} \$pid_$1; wait \$pid_$1" 2>/dev/null
}
# sound FILE: what tshark -V wrote has frames, and none is malformed. A sender ID TLV does not
# count: tshark 4.4 takes the subtype for a part of the chassis ID's length (802.1Q
# 21.5.3.2 does not) and then reads past the end. The TLVs in front of it must be there.
sound() {
	awk 'BEGIN { RS = "" } { n++ } tolower($0) ~ /malformed/ && !(/Sender ID TLV/ && /Interface Status value/) { print; bad = 1 } END { exit bad || !n }' "$1"
}
finish() {
	if [ "$failed" -gt 0 ]; then
		for f in /tmp/r[0-9]*.log; do echo "--- $f"; grep -E 'WARN|ERROR|panic' "$f" | tail -15; done
	fi
	echo "passed: $pass  failed: $failed"
	[ "$failed" = 0 ]
	exit
}
