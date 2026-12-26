#!/usr/bin/env bash
# Shared helpers for the lab scripts: checks that keep the evidence of a failure,
# selectable sections, diagnostics, and machine-readable results.
#
#   . "$(dirname "$0")/lib.sh"       (from lab/*.sh; lab/X/*.sh use ../lib.sh)
#   lab_begin SUITE "$@"             parses --list, --section, --verbose, --out
#   section ID "title" && { ...checks... }
#   lab_end                          prints the totals and exits
#
# A script that sources this prints the same lines as before ("  PASS  name",
# "passed: N  failed: M"), so anything that greps its output keeps working.
#
# Environment:
#   LAB_OUT       directory for results and failure artefacts (default lab/out/SUITE-TIME)
#   LAB_VERBOSE   1: print every command and its output
#   LAB_SECTIONS  comma-separated section ids or groups to run (same as --section)
#   LAB_COMMIT    commit under test, when the source copy has no .git
#   LAB_REPRO     the command that reproduces this run (set by lab/test.sh)
#   LAB_DIAG      0: do not collect diagnostics on failure
#   LAB_TIMEOUT_SCALE  multiplies every wait_for timeout (a loaded machine), default 1
export MSYS_NO_PATHCONV=1
pass=0; fail=0; skipped=0
LAB_SUITE=${LAB_SUITE:-lab}
LAB_SECTION=
LAB_T0=$SECONDS
_lab_nfail=0
_lab_list=
_lab_seen=" "
_lab_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# ---- output directory, metadata, results ----------------------------------------
_json() { # STRING -> JSON string literal
  local s=$1
  s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\r'/}; s=${s//$'\t'/\\t}
  printf '"%s"' "$s"
}
_slug() { printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '-' | cut -c1-60; }
# redact: hide credentials in whatever passes through (configuration, logs, nft sets)
redact() {
  sed -E \
    -e 's/((password|secret|psk|pre-shared-key|preshared-key|private-key|signing-key|shared-secret|key-string|md5 key|authentication-key|community) +)[^ ]+.*$/\1<redacted>/I' \
    -e 's/("(password|secret|psk|private_key|preshared_key|signing_key|shared_secret|key|auth_key)" *: *)"[^"]*"/\1"<redacted>"/I' \
    -e 's/(PrivateKey|PresharedKey) *=.*/\1 = <redacted>/I' \
    -e '/-----BEGIN [A-Z ]*PRIVATE KEY-----/,/-----END [A-Z ]*PRIVATE KEY-----/c\<redacted private key>'
}
lab_commit() {
  if [ -n "${LAB_COMMIT:-}" ]; then echo "$LAB_COMMIT"; return; fi
  git -C "$_lab_root" rev-parse --short HEAD 2>/dev/null || echo unknown
}
_lab_result() { # status name seconds [detail]
  [ -n "${LAB_OUT:-}" ] || return 0
  printf '{"suite":%s,"section":%s,"name":%s,"status":"%s","seconds":%s%s}\n' \
    "$(_json "$LAB_SUITE")" "$(_json "$LAB_SECTION")" "$(_json "$2")" "$1" "$3" \
    "${4:+,\"detail\":$(_json "$4")}" >> "$LAB_OUT/results.jsonl"
}
_lab_meta() {
  mkdir -p "$LAB_OUT"
  {
    echo "suite: $LAB_SUITE"
    echo "commit: $(lab_commit)"
    echo "started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "reproduce: ${LAB_REPRO:-bash $0 $*}"
    echo "sections: ${LAB_SECTIONS:-all}"
    echo "seed: ${LAB_SEED:-}"
    echo "kernel: $(uname -srm)"
    echo "docker: $(docker version --format '{{.Server.Version}} ({{.Server.Os}}/{{.Server.Arch}})' 2>/dev/null || echo unavailable)"
    echo "docker host: $(docker info --format '{{.Name}}, kernel {{.KernelVersion}}, {{.NCPU}} cpus' 2>/dev/null)"
  } > "$LAB_OUT/meta.txt"
}

# await SECONDS PID...: wait for background jobs of the lab, but not for ever: what has not
# ended by then is killed, and the check that needs its result fails
await() {
  local end=$((SECONDS + $1)); shift
  while kill -0 "$@" 2>/dev/null; do
    if [ $SECONDS -ge $end ]; then
      echo "  ----  a background job of the lab did not end in time: killed"
      kill -KILL "$@" 2>/dev/null; break
    fi
    sleep 0.1
  done
  wait "$@" 2>/dev/null || true
}

# ---- checks ---------------------------------------------------------------------
# Every check runs its command with the output captured. A failure prints the command,
# the exit status and the first lines of what it printed, and stores all of it with
# the diagnostics of the section under $LAB_OUT/failures/.
_lab_cap=$(mktemp 2>/dev/null || echo /tmp/lab-cap.$$)
trap 'rm -f "$_lab_cap"; stall_stop' EXIT
. "$(dirname "${BASH_SOURCE[0]}")/watch.sh"
_run() { "$@" >"$_lab_cap" 2>&1 </dev/null; }
_cmdline() { local a s=; for a in "$@"; do case $a in *[!A-Za-z0-9_./:=@%+,-]*|'') s="$s '${a//\'/\'\\\'\'}'" ;; *) s="$s $a" ;; esac; done; printf '%s' "${s# }"; }
ok() { echo "  PASS  $1${2:+ ($2)}"; pass=$((pass+1)); _lab_result PASS "$1" "${3:-0}"; }
no() { echo "  FAIL  $1${2:+ ($2)}"; fail=$((fail+1)); _lab_result FAIL "$1" "${3:-0}" "${4:-}"; }
skip() { # name, reason: a check that could not run here; never silent
  echo "  SKIP  $1 ($2)"; skipped=$((skipped+1)); _lab_result SKIP "$1" 0 "$2"
}
_lab_failed() { # name rc elapsed waited cmd...
  local name=$1 rc=$2 el=$3 waited=$4; shift 4
  local cmd; cmd=$(_cmdline "$@")
  no "$name" "${waited:+after ${el}s, }exit $rc" "$el" "$cmd"
  {
    echo "        command:  $cmd"
    echo "        expected: exit status 0${waited:+ within ${waited}s}"
    echo "        actual:   exit status $rc after ${el}s; output:"
    if [ -s "$_lab_cap" ]; then redact < "$_lab_cap" | head -n 12 | sed 's/^/          | /'; else echo "          | (none)"; fi
  }
  stall_report
  [ -n "${LAB_OUT:-}" ] || return 0
  _lab_nfail=$((_lab_nfail+1))
  local d; d=$LAB_OUT/failures/$(printf '%03d' $_lab_nfail)-$(_slug "$name")
  mkdir -p "$d"
  {
    echo "check: $name"; echo "suite: $LAB_SUITE"; echo "section: $LAB_SECTION"
    echo "commit: $(lab_commit)"
    echo "command: $cmd"
    echo "expected: exit status 0${waited:+ within ${waited}s}"
    echo "actual: exit status $rc"
    echo "elapsed: ${el}s"
    [ -z "$_stall_c" ] || { echo "machine stalls in the section before it:"; stalls | sed 's/^/  /'; }
    echo "reproduce: ${LAB_REPRO:-bash $0}${LAB_SECTION:+ --section $LAB_SECTION}"
    echo "---- output ----"; redact < "$_lab_cap"
  } > "$d/check.txt"
  [ "${LAB_DIAG:-1}" = 0 ] && return 0
  # the section's state is collected once: later failures of the section point at it
  local sd=$LAB_OUT/diag/$(_slug "${LAB_SECTION:-all}")
  if [ ! -d "$sd" ]; then
    mkdir -p "$sd"
    if declare -F diag >/dev/null; then diag "$sd" "$LAB_SECTION" >/dev/null 2>&1; fi
    echo "        diagnostics: $sd"
  fi
  echo "diagnostics: $sd" >> "$d/check.txt"
}
check() { # name, command...
  local name=$1 t0=$SECONDS rc; shift
  [ "${LAB_VERBOSE:-0}" = 1 ] && echo "        \$ $(_cmdline "$@")"
  _run "$@"; rc=$?
  [ "${LAB_VERBOSE:-0}" = 1 ] && redact < "$_lab_cap" | sed 's/^/        | /'
  if [ $rc -eq 0 ]; then ok "$name" "" $((SECONDS-t0)); else _lab_failed "$name" $rc $((SECONDS-t0)) "" "$@"; fi
  return $rc
}
# wait_for SECONDS name command...: retries once a second until the command succeeds.
# The limit is wall-clock time, so a slow command does not stretch it.
wait_for() {
  local t=$1 name=$2 t0=$SECONDS rc; shift 2
  t=$(( t * ${LAB_TIMEOUT_SCALE:-1} ))
  [ "${LAB_VERBOSE:-0}" = 1 ] && echo "        \$ $(_cmdline "$@")   (up to ${t}s)"
  while :; do
    _run "$@"; rc=$?
    [ $rc -eq 0 ] && break
    [ $((SECONDS-t0)) -ge "$t" ] && break
    sleep 1
  done
  [ "${LAB_VERBOSE:-0}" = 1 ] && redact < "$_lab_cap" | sed 's/^/        | /'
  if [ $rc -eq 0 ]; then
    local el=$((SECONDS-t0)); if [ $el -gt 2 ]; then ok "$name" "${el}s" $el; else ok "$name" "" $el; fi
  else _lab_failed "$name" $rc $((SECONDS-t0)) "$t" "$@"; fi
  return $rc
}
# quiet_wait SECONDS command...: wait without counting a check (a prerequisite)
quiet_wait() {
  local t=$(( $1 * ${LAB_TIMEOUT_SCALE:-1} )) t0=$SECONDS; shift
  while ! _run "$@"; do [ $((SECONDS-t0)) -ge "$t" ] && return 1; sleep 1; done
}
# same name expected actual: compares two values and shows the difference
same() {
  if [ "$2" = "$3" ]; then ok "$1"; return 0; fi
  diff <(echo "$2") <(echo "$3") > "$_lab_cap" 2>&1
  _lab_failed "$1" 1 0 "" diff expected actual
  return 1
}
# timed name seconds command...: wait_for that always reports how long it took
timed() {
  local name=$1 t=$2 t0=$SECONDS rc; shift 2
  t=$(( t * ${LAB_TIMEOUT_SCALE:-1} ))
  while :; do _run "$@"; rc=$?; [ $rc -eq 0 ] && break; [ $((SECONDS-t0)) -ge "$t" ] && break; sleep 1; done
  if [ $rc -eq 0 ]; then ok "$name" "$((SECONDS-t0))s" $((SECONDS-t0)); else _lab_failed "$name" $rc $((SECONDS-t0)) "$t" "$@"; fi
  return $rc
}
# measure NAME VALUE UNIT: a measurement for the results file (never a pass or fail)
measure() {
  echo "  ----  $1: $2 $3"
  [ -n "${LAB_OUT:-}" ] && printf '{"suite":%s,"section":%s,"name":%s,"status":"MEASURE","value":%s,"unit":%s}\n' \
    "$(_json "$LAB_SUITE")" "$(_json "$LAB_SECTION")" "$(_json "$1")" "$(_json "$2")" "$(_json "$3")" >> "$LAB_OUT/results.jsonl"
  return 0
}

# ---- sections -------------------------------------------------------------------
# lab_groups maps a group name to section ids: lab_groups="bgp:control,policy vrf:red,blue"
lab_groups=${lab_groups:-}
_lab_wanted() { # id
  [ -z "${LAB_SECTIONS:-}" ] && return 0
  local want g ids
  for want in ${LAB_SECTIONS//,/ }; do
    [ "$want" = "$1" ] && return 0
    for g in $lab_groups; do
      [ "${g%%:*}" = "$want" ] || continue
      ids=",${g#*:},"
      [[ "$ids" == *",$1,"* ]] && return 0
    done
  done
  return 1
}
# section ID "title": true when the section is to run. With --list it only prints.
section() {
  _lab_seen="$_lab_seen$1 "
  if [ -n "$_lab_list" ]; then printf '  %-14s %s\n' "$1" "$2"; return 1; fi
  _lab_wanted "$1" || return 1
  LAB_SECTION=$1
  echo "== $2 =="
  stall_mark
  return 0
}
lab_usage() {
  cat <<X
usage: bash $0 [--list] [--section ID[,ID...]]... [--verbose] [--out DIR]
  --list      print the sections and groups, run nothing
  --section   run only these sections or groups (repeatable); each establishes its own prerequisites
  --verbose   print every command and its output
  --out DIR   where results.jsonl and failure diagnostics go (default lab/out/SUITE-TIME)
X
}
lab_begin() { # suite, script arguments...
  LAB_SUITE=$1; shift
  while [ $# -gt 0 ]; do
    case $1 in
      --list) _lab_list=1 ;;
      --section|-s) LAB_SECTIONS=${LAB_SECTIONS:+$LAB_SECTIONS,}$2; shift ;;
      --section=*) LAB_SECTIONS=${LAB_SECTIONS:+$LAB_SECTIONS,}${1#*=} ;;
      --verbose|-v) LAB_VERBOSE=1 ;;
      --out) LAB_OUT=$2; shift ;;
      -h|--help) lab_usage; exit 0 ;;
      *) echo "unknown argument: $1" >&2; lab_usage >&2; exit 2 ;;
    esac
    shift
  done
  [ -n "$_lab_list" ] && { echo "sections of $LAB_SUITE:"; return 0; }
  LAB_OUT=${LAB_OUT:-$_lab_root/lab/out/$LAB_SUITE-$(date +%Y%m%d-%H%M%S)}
  _lab_meta "$@"
}
# lab_require NAME...: containers that must be running; exits 2 (infrastructure) if not
lab_require() {
  [ -n "$_lab_list" ] && return 0
  local c missing="" names
  names=$(docker ps --format '{{.Names}}' 2>/dev/null)
  for c in "$@"; do grep -qx "$c" <<<"$names" || missing="$missing $c"; done
  [ -z "$missing" ] && return 0
  echo "ERROR: lab containers not running or docker not reachable from this shell:$missing" >&2
  echo "  - start the lab in your private daemon (AGENTS.md), or use: bash lab/test.sh <suite>" >&2
  echo "  - on Windows run this with Git Bash, not the WSL 'bash' (see AGENTS.md)" >&2
  [ -n "${LAB_OUT:-}" ] && { docker ps -a > "$LAB_OUT/containers.txt" 2>&1; _lab_result ERROR "lab containers running" 0 "missing:$missing"; }
  exit 2
}
lab_end() {
  if [ -n "$_lab_list" ]; then
    local g; for g in $lab_groups; do printf '  %-14s group: %s\n' "${g%%:*}" "${g#*:}"; done
    exit 0
  fi
  local want g known
  for want in ${LAB_SECTIONS//,/ }; do
    known=; [[ "$_lab_seen" == *" $want "* ]] && known=1
    for g in $lab_groups; do [ "${g%%:*}" = "$want" ] && known=1; done
    [ -n "$known" ] || { echo "ERROR: no section or group named '$want' (see --list)" >&2; exit 2; }
  done
  echo
  if [ "$skipped" -gt 0 ]; then echo "passed: $pass  failed: $fail  skipped: $skipped"; else echo "passed: $pass  failed: $fail"; fi
  stall_end
  [ "$fail" -gt 0 ] && [ -n "${LAB_OUT:-}" ] && echo "failure details: $LAB_OUT"
  printf '{"suite":%s,"status":"SUMMARY","passed":%d,"failed":%d,"skipped":%d,"seconds":%d,"commit":%s}\n' \
    "$(_json "$LAB_SUITE")" $pass $fail $skipped $((SECONDS-LAB_T0)) "$(_json "$(lab_commit)")" >> "$LAB_OUT/results.jsonl"
  [ "$fail" -eq 0 ]
  exit
}

# ---- diagnostics ----------------------------------------------------------------
# dump FILE command...: the command and its (redacted) output, never fails
dump() {
  local f=$1; shift
  { echo "\$ $(_cmdline "$@")"; timeout 20 "$@" 2>&1 | redact; echo; } >> "$f" 2>&1
  return 0
}
# diag_gorouter DIR CONTAINER [TOPIC...]: state of a bgprouter container. Topics:
# bgp ospf isis rib kernel mpls l2 evpn vrf nft bpf bfd pim wg l2vpn. Logs, the
# running configuration and the component list are always included.
diag_gorouter() {
  local d=$1 c=$2 t; shift 2
  local f=$d/$c
  mkdir -p "$d"
  docker logs --tail 400 "$c" 2>&1 | redact > "$f.log"
  docker logs "$c" 2>&1 | grep -E 'level=(WARN|ERROR)|^panic:|^goroutine ' | redact | tail -n 200 > "$f.warnings.log"
  local x="docker exec $c"
  dump "$f.config.txt" $x bgprouter cli -c "show running-config"
  dump "$f.state.txt" $x bgprouter cli -c "show version" -c "show processes"
  dump "$f.state.txt" $x ip -br addr
  for t in "$@"; do case $t in
    bgp) dump "$f.bgp.txt" $x bgprouter cli -c "show bgp summary" -c "show bgp neighbors" -c "show ip bgp" -c "show bgp ipv6 unicast" ;;
    ospf) dump "$f.igp.txt" $x bgprouter cli -c "show ip ospf neighbor" -c "show ip ospf interface" -c "show ipv6 ospf neighbor" ;;
    isis) dump "$f.igp.txt" $x bgprouter cli -c "show isis neighbors" -c "show isis interface" -c "show isis database" ;;
    bfd) dump "$f.bfd.txt" $x bgprouter cli -c "show bfd peers" ;;
    pim) dump "$f.pim.txt" $x bgprouter cli -c "show ip pim neighbor" -c "show ip mroute"; dump "$f.pim.txt" $x cat /proc/net/ip_mr_cache /proc/net/ip_mr_vif ;;
    rib) dump "$f.rib.txt" $x bgprouter cli -c "show ip route" -c "show ipv6 route" ;;
    vrf) dump "$f.vrf.txt" $x bgprouter cli -c "show vrf" -c "show bgp ipv4 vpn" -c "show bgp ipv6 vpn"
         dump "$f.vrf.txt" $x ip -d link show type vrf
         for v in $($x ip -br link show type vrf 2>/dev/null | awk '{print $1}'); do
           dump "$f.vrf.txt" $x bgprouter cli -c "show ip route vrf $v" -c "show ipv6 route vrf $v"
           dump "$f.vrf.txt" $x ip route show vrf "$v"; dump "$f.vrf.txt" $x ip -6 route show vrf "$v"
         done ;;
    kernel) dump "$f.kernel.txt" $x ip route show table all; dump "$f.kernel.txt" $x ip -6 route show table all
            dump "$f.kernel.txt" $x ip rule; dump "$f.kernel.txt" $x ip -6 rule; dump "$f.kernel.txt" $x ip neigh ;;
    mpls) dump "$f.mpls.txt" $x bgprouter cli -c "show mpls ldp neighbor" -c "show mpls ldp bindings" -c "show mpls forwarding-table" -c "show mpls interfaces"
          dump "$f.mpls.txt" $x ip -f mpls route; dump "$f.mpls.txt" $x bgprouter api /api/mpls/forwarding ;;
    l2|evpn) dump "$f.l2.txt" $x bgprouter cli -c "show evpn vni" -c "show evpn mac"
             dump "$f.l2.txt" $x ip -d link show type bridge; dump "$f.l2.txt" $x ip -d link show type vxlan
             dump "$f.l2.txt" $x bridge link; dump "$f.l2.txt" $x bridge vlan; dump "$f.l2.txt" $x bridge fdb ;;
    l2vpn) dump "$f.l2vpn.txt" $x bgprouter cli -c "show l2vpn atom vc" -c "show l2vpn vfi" -c "show bgp l2vpn vpls"
           dump "$f.l2vpn.txt" $x bgprouter api /api/l2vpn; dump "$f.l2vpn.txt" $x bridge fdb ;;
    nft) dump "$f.nft.txt" $x nft list ruleset; dump "$f.nft.txt" $x bgprouter api /api/firewall ;;
    bpf) dump "$f.bpf.txt" $x sh -c 'ip -d link | grep -B2 -E "xdp|prog"; for i in $(ls /sys/class/net); do echo "== tc $i"; tc filter show dev $i ingress; tc filter show dev $i egress; done'
         dump "$f.bpf.txt" $x sh -c 'command -v bpftool >/dev/null && { bpftool prog; bpftool map; } || echo "bpftool not installed"'
         dump "$f.bpf.txt" $x bgprouter api /api/firewall/acceleration ;;
    wg) dump "$f.wg.txt" $x bgprouter cli -c "show wireguard"; dump "$f.wg.txt" $x ip -d link show type wireguard ;;
    iface) dump "$f.iface.txt" $x ip -d -s link; dump "$f.iface.txt" $x ip addr ;;
  esac; done
}
# diag_frr DIR CONTAINER: FRR's view
diag_frr() {
  local d=$1 c=$2; mkdir -p "$d"
  docker logs --tail 200 "$c" > "$d/$c.log" 2>&1
  local f=$d/$c.frr.txt q
  for q in "show bgp summary" "show ip route" "show ipv6 route" "show ip ospf neighbor" "show ip ospf database" "show ip ospf database summary" "show isis neighbor" "show isis database" "show bfd peers brief" "show mpls ldp neighbor"; do
    dump "$f" docker exec "$c" vtysh -c "$q"
  done
  dump "$f" docker exec "$c" ip route; dump "$f" docker exec "$c" ip -6 route
}
diag_containers() { mkdir -p "$1"; docker ps -a --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}' > "$1/containers.txt" 2>&1; }
# capture_start CONTAINER IFACE FILE [FILTER...]: packet capture in the background
# (tcpdump in the container); capture_stop CONTAINER FILE copies it to $LAB_OUT/pcap/.
capture_start() {
  local c=$1 i=$2 f=$3; shift 3
  docker exec -d "$c" sh -c "exec tcpdump -U -n -i $i -w /tmp/$f.pcap $* 2>/tmp/$f.err"
}
capture_stop() {
  docker exec "$1" sh -c "pkill -INT -f '/tmp/$2.pcap' ; sleep 1" >/dev/null 2>&1
  [ -n "${LAB_OUT:-}" ] || return 0
  mkdir -p "$LAB_OUT/pcap"; docker cp "$1:/tmp/$2.pcap" "$LAB_OUT/pcap/$2.pcap" >/dev/null 2>&1
}
