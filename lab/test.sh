#!/usr/bin/env bash
# One entry point for every test suite of the repository. See docs/operations.md ("Running the test suites").
#
#   bash lab/test.sh list                      the suites, their tier and what they need
#   bash lab/test.sh quick                     tier 1: after every change
#   bash lab/test.sh unit race                 several suites in a row
#   bash lab/test.sh routing:bgp               one scenario of a suite (here a verify.sh group)
#   bash lab/test.sh --tier 3                  every suite up to that tier
#   bash lab/test.sh --repeat 5 --seed 7 stateful
#   bash lab/test.sh all                       tiers 1 to 4
#
# Go suites run where you are. Lab suites run in the worktree's private Docker daemon
# (AGENTS.md): this script creates it when missing, copies the source (uncommitted files
# too) into a new directory there and runs itself inside. Nothing is started on the
# shared daemon, and a lock keeps two runs out of the same lab.
#
# Results: lab/out/run-TIME/ with summary.txt, summary.json, one directory per suite
# (output.log, results.jsonl, failure diagnostics). Exit status: 0 all passed (skips
# allowed), 1 a test failed, 2 infrastructure error (nothing can be said about the code),
# 3 usage.
set -u
export MSYS_NO_PATHCONV=1
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root" || exit 2

# name|tier|kind|default timeout (s)|what it tests
#   kind: go (toolchain only), lab (Docker), vm (Docker and QEMU; much faster with /dev/kvm)
suites='
quick|1|go|300|gofmt, go vet for Linux and Windows, cross-builds, configuration and CLI tests
unit|2|go|900|the whole Go suite (go test -count=1 .); unit:REGEX runs a subset
race|2|lab|1800|the Go suite under the race detector on Linux with Go 1.24
cli|2|go|600|CLI: transcripts, completion, help, commit mode, show output
config|2|go|600|configuration: differential, lifecycle, round trip, validation, reconciler
sweep|3|go|1800|every configuration command typed, saved, loaded and removed, and every pair of lines that could replace each other; reports only what no rule explains (LAB_SWEEP_JOBS processes)
stateful|2|go|900|randomised configuration sequences with invariants (--seed, LAB_ITER)
root|2|lab|1800|Go tests that need root and a kernel (netlink, eBPF, WireGuard), privileged container
kernel|3|lab|1800|kernel truth (lab/kernel): the kernel after changes, reverts and rollbacks equals a fresh boot; kernel:SEQUENCE runs one, LAB_ITER=N random sequences (--seed)
routing|3|lab|1500|FRR interoperability lab (lab/verify.sh); routing:SECTION runs a section or group
reconfig|3|lab|3000|live configuration changes on the converged lab (lab/reconfig.sh)
scenarios|3|lab|4800|whole-router QA scenarios with real packets (lab/scenarios); scenarios:NAME runs one
firewall|3|lab|3600|firewall labs: IPv4, IPv6, VRF zones, acceleration (XDP), features next to the flowtable (firewall:hooks runs that one)
nat|3|lab|2400|NAT44/NAT66 (nat and firewall labs), NAT between VRFs, carrier-grade NAT, stateful NAT64
portmap|3|lab|3600|port mapping: UPnP, NAT-PMP and PCP with miniupnpc and libnatpmp, traffic, refusals, restarts
wireguard|3|lab|2400|plain WireGuard interfaces through the CLI
wgmesh|3|lab|9000|WireGuard mesh; wgmesh:V6|SHARED|UNDERLAY|DUAL|CACHE|DIRECT|ONLY|ROTATE|ANCHOR|RESTART|NAT|HOSTILE|CERTS picks a variant, wgmesh:SHARED+DIRECT joins them, wgmesh:all runs all, wgmesh:relay two sites behind NAT with their configuration only, wgmesh:punch the engines through every kind of NAT
anchor|3|lab|2400|the small anchor of a mesh: its image with one capability, sites that join through it, a new container, small and full anchors together, the relay for sites behind NAT through published ports, systemd, what it leaves alone on its host; anchor:SECTION runs one (image join source replace pair issuer relay systemd hostnet redirects)
ha|3|lab|2400|HA pairs: VRRP, conntrack and configuration synchronisation; ha:config runs the last one
l2|3|lab|2400|VLANs, trunks, SVIs, LACP, LLDP in one container
services|3|lab|3600|loopback, GRE, VRF access, MTU, PPPoE, DHCPv6 labs
containers|3|lab|7200|labs in one router container: interfaces, VRF membership, own addresses over an MPLS VPN, static routes and policy routing, monitoring, services in VRFs, address lists from URLs, application recognition, the LAN guard, switching (mirroring, storm control, private VLANs, CDP, UDLD), Ethernet OAM, MACsec, alerts, history graphs, IP SLA, TWAMP (perfSONAR), PTP (linuxptp), intrusion detection (Suricata); containers:NAME runs one (interfaces vrf vpnlocal routing monitoring svcvrf addrlist nbar languard switching macsec alerts history sla twamp ptp utd)
network|3|lab|7200|router services with real peers: multi-WAN, VRRP, HSRP, HA, graceful restart, PPPoE, DHCP, prefix delegation, DNS, DNSSEC, DNS blocklists, tunnels, DMVPN, fast reroute (LFA), WireGuard in VRFs, QoS; network:NAME[,NAME] runs some (names in lab/test.sh)
management|3|lab|9000|AAA, port access control (802.1X, MAB), automation (Ansible), configuration management, diagnostics, PKI, ACME, RESTCONF, NETCONF, gNMI, subscriber sessions, system services, sFlow; management:NAME runs one (aaa acme dot1x automation cfgmgmt diag gnmi netconf pki restconf subscriber system sflow)
interop|3|lab|10800|small FRR labs: addpath aspa babel bfdecho bfdvrf bgpextras bgpls bgp-keys bgp-lu bgp-unnumbered bgpsid condadv confed eigrp eigrpfreertr evpngw evpnirb evpnmcast evpnmh evpnrtr evpnsites flexalgo igpgoodbye igpinterop igpsecondary igpvrf isisopts ldplive lisp livedv mlag multicast mvpnrtr nhlinklocal ospf6af ospf6auth ospf6nssa ospf6parity ospf6sr ospf6stub ospf2opts ospfareas ospfauth ospfgr ospfunnum ospfvl parity peersource protocols4 rip rtrtr shamlink sr sr-forward srpolicy stayrtr te tertr vpnexport vrfgroup; interop:NAME runs one
labnet|4|lab|2400|12-node Go+FRR network with route reflectors and failure scenarios
mpls|4|vm|3600|MPLS/LDP/L3VPN against FRR on a kernel with MPLS; mpls:BACKEND, mpls:all runs every backend
ipsec-vpn|4|vm|5400|IPsec: protected GRE and DMVPN (strongSwan, FRR nhrpd, NAT, VRFs), CRL and OCSP, remote access with EAP and RADIUS, in the VM (lab/ipsec/vpn.sh); ipsec-vpn:SECTION runs one
l2tp|4|vm|5400|L2TP version 2: LNS and LAC with xl2tpd, PPPoE sessions forwarded, over IPsec with strongSwan, NAT, VRFs, in the VM (lab/ipsec/l2tp.sh); l2tp:SECTION runs one
ppp-radius|4|vm|3600|RADIUS for PPP users: the PPPoE server and the L2TP network server with FreeRADIUS, in the VM (lab/ipsec/ppp.sh); ppp-radius:SECTION runs one
ipsec-maps|4|vm|5400|IPsec crypto maps against strongSwan and between two routers, in the VM (lab/ipsec/cmap.sh); ipsec-maps:SECTION runs one
getvpn|4|vm|5400|GETVPN: a key server, a second one and three members with traffic over rekeys, restarts and the loss of the server, in the VM (lab/ipsec/gkm.sh); getvpn:SECTION runs one
ipsec|4|vm|5400|IPsec against strongSwan and between two routers in the VM (lab/ipsec); ipsec:SECTION runs one
languard-vm|4|vm|2400|the LAN guard lab (rogue DHCP, ARP and RA, address theft) on the VM kernel
switching-vm|4|vm|2400|the switching lab (mirroring, storm control, private VLANs, CDP, UDLD) on the VM kernel
rstp|4|vm|6000|spanning tree on a real kernel: RSTP (single VM and a pair), MSTP and Rapid PVST+ (a pair, and against mstpd), and with a vPC domain (rstp:vpc runs only that)
srv6|4|vm|3000|segment routing over IPv6 on the VM kernel: L3VPN and IS-IS with FRR, micro-SIDs, the border of the SR domain, policies, and the kernel tests
fwaccel-vm|4|vm|2400|firewall acceleration with the flowtable on the VM kernel
vmkernel|4|vm|10800|labs that need the kernel of the VM image: QoS with cake, port security, bridge firewall, port access control, MACsec, second QoS lab, NAT outside source, MPLS with BGP labels, EVPN over MPLS, VXLAN joined to MPLS and VPLS, multicast VPN, OSPF sham links over MPLS, segment routing, TI-LFA, flexible algorithms, traffic engineering, L2TPv3 pseudowires, ring protection beside spanning tree, PTP, the Go tests that need a kernel; vmkernel:NAME runs one (go qos qos-more qos-ingress qos-tunnel nat-outside portsec firewall dot1x macsec mpls-bgp evpn-mpls evpn-interwork mvpn shamlink-vm sr-vm tilfa flexalgo-vm te-vm l2tp ptp erps-stp)
vpp|4|lab|5400|the VPP dataplane lab, router services, home router services, Ethernet over MPLS, MAP, fast reroute, traffic engineering and segment routing on VPP (builds a VPP image)
vmimage|4|vm|3600|builds the VM images and the ISO, boots the image, installs from the ISO
upgrade|4|vm|5400|upgrades of the VM image (lab/upgrade): signed, refused and broken packages, going back; OLD_RAW=FILE starts from the image of an older release
liveupgrade|4|vm|5400|updates of the VM image while hosts ping through it (lab/liveupgrade): kernel live patch, reload live, reload fast, reload, and versions and kernels that crash
soak|5|lab|7200|lifecycle soak: churn while memory, goroutines and kernel objects are sampled (lab/soak)
scale|5|go|3600|a full BGP table in process (BGPSCALE routes, default 1000000)
bench|5|go|1800|Go benchmarks with allocations; bench:save stores a baseline, bench:compare compares with it
bench-vm|5|vm|7200|MPLS and firewall forwarding benchmarks in the VM (virtual throughput, not hardware)
'
suite_field() { echo "$suites" | awk -F'|' -v s="$1" -v f="$2" '$1==s {print $f}'; }
suite_names() { echo "$suites" | awk -F'|' 'NF>1 {print $1}'; }

usage() {
  sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  cat <<X

options:
  --tier N        run every suite of tiers 1..N
  --repeat N      run each suite N times (stops a suite at its first failure unless --keep-going)
  --keep-going    with --repeat: run all repetitions even after a failure
  --seed N        seed for the randomised suites (printed with every run; default: from the clock)
  --timeout SEC   limit for each suite instead of its default
  --verbose       show all output, not only what did not pass
  --out DIR       results directory (default lab/out/run-TIME)
  --keep          reuse the last source copy and images in the private daemon (no rebuild)
  --here          run lab suites against the Docker daemon of this shell (you are inside the
                  private daemon already, or you really mean the host daemon)
  --json          print summary.json at the end
  unlock          remove a stale lock left by a killed run
X
}

# ---- arguments ------------------------------------------------------------------
tier= repeat=1 keepgoing= verbose= out= keep= here= json= timeout_all= want=()
seed=${LAB_SEED:-} args=("$@")
[ -f /.dockerenv ] && here=1 # inside a container the daemon in reach is the private one
while [ $# -gt 0 ]; do
  case $1 in
    --tier) tier=$2; shift ;;
    --repeat) repeat=$2; shift ;;
    --keep-going) keepgoing=1 ;;
    --seed) seed=$2; shift ;;
    --timeout) timeout_all=$2; shift ;;
    --verbose|-v) verbose=1 ;;
    --out) out=$2; shift ;;
    --keep) keep=1 ;;
    --here) here=1 ;;
    --json) json=1 ;;
    -h|--help|help) usage; exit 0 ;;
    -*) echo "unknown option: $1" >&2; usage >&2; exit 3 ;;
    *) want+=("$1") ;;
  esac
  shift
done
# Heavy runs of all worktrees share the CPU: one of the machine's slots per run (lab/slot.sh).
if [ -z "${LAB_INNER:-}${LAB_SLOT_HELD:-}" ] && [ ! -f /.dockerenv ]; then
  case "${want[*]:-}" in "" | list | unlock | quick | cli) [ -z "$tier" ] || [ "$tier" = 1 ] || queue=1 ;; *) queue=1 ;; esac
  # a stall of a second fails the live-change lab: it takes four slots, so less runs beside it
  case " ${want[*]:-} " in *" reconfig"*) export LAB_WEIGHT=${LAB_WEIGHT:-4} ;; esac
  [ -n "${queue:-}" ] && exec bash "$root/lab/slot.sh" bash "$root/lab/test.sh" "${args[@]}"
fi
[ -n "$tier" ] && for s in $(echo "$suites" | awk -F'|' -v t="$tier" 'NF>1 && $2<=t && $3!="manual" {print $1}'); do want+=("$s"); done
[ ${#want[@]} -eq 0 ] && { usage; exit 3; }

if [ "${want[0]}" = list ]; then
  printf '%-11s %-4s %-6s %-7s %s\n' SUITE TIER NEEDS LIMIT DESCRIPTION
  echo "$suites" | awk -F'|' 'NF>1 {printf "%-11s %-4s %-6s %-7s %s\n", $1, $2, $3, $4 "s", $5}'
  echo
  echo "tiers: 1 after every change; 2 before a commit; 3 before a merge when protocol, dataplane or"
  echo "       configuration code changed; 4 VM and multi-node; 5 scale, endurance, benchmarks, hardware"
  echo "groups: all = tiers 1-4. AGENTS.md says which checks a change needs."
  exit 0
fi
expanded=()
for w in "${want[@]}"; do
  if [ "$w" = all ]; then
    for s in $(echo "$suites" | awk -F'|' 'NF>1 && $2<=4 {print $1}'); do expanded+=("$s"); done
  else expanded+=("$w"); fi
done
want=("${expanded[@]}")
for w in "${want[@]}"; do
  [ "$w" = unlock ] && continue
  [ -n "$(suite_field "${w%%:*}" 1)" ] || { echo "unknown suite: ${w%%:*} (bash lab/test.sh list)" >&2; exit 3; }
done

[ -n "$seed" ] || seed=$(( $(date +%s) % 1000000 ))
export LAB_SEED=$seed
commit=${LAB_COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo unknown)}
[ -n "$(git status --porcelain 2>/dev/null)" ] && case $commit in *+dirty) ;; *) commit=$commit+dirty ;; esac
export LAB_COMMIT=$commit
stamp=$(date +%Y%m%d-%H%M%S)
out=${out:-$root/lab/out/run-$stamp}
mkdir -p "$out"
[ "${verbose:-}" = 1 ] && export LAB_VERBOSE=1

# ---- the private Docker daemon ---------------------------------------------------
dind=$(basename "$root")-dind
have() { command -v "$1" >/dev/null 2>&1; }
infra() { echo "INFRASTRUCTURE: $*" >&2; }
ensure_dind() { # creates the private daemon and copies the source; sets $src
  [ -n "${src:-}" ] && return 0
  have docker || { infra "docker not found in PATH"; return 2; }
  docker info >/dev/null 2>&1 || { infra "the Docker daemon does not answer (on Windows use Git Bash, not the WSL bash)"; return 2; }
  if ! docker ps --format '{{.Names}}' | grep -qx "$dind"; then
    if docker ps -a --format '{{.Names}}' | grep -qx "$dind"; then docker start "$dind" >/dev/null || return 2
    else
      echo "creating the private Docker daemon $dind"
      # FRR reserves memory for as many files as it may open: without a limit it does not start
      docker run -d --name "$dind" --privileged --ulimit nofile=1048576:1048576 -e DOCKER_TLS_CERTDIR= docker:dind >/dev/null || { infra "cannot start $dind"; return 2; }
    fi
  fi
  local i; for i in $(seq 60); do docker exec "$dind" docker info >/dev/null 2>&1 && break; sleep 2; done
  docker exec "$dind" docker info >/dev/null 2>&1 || { infra "the daemon in $dind did not start"; return 2; }
  docker exec "$dind" sh -c 'command -v bash >/dev/null && command -v python3 >/dev/null || apk add -q bash python3' || { infra "cannot install bash in $dind"; return 2; }
  # the images kept on this host, then those its daemon has: saves downloads
  bash lab/images.sh load "$dind" || return 2
  local img miss=
  for img in quay.io/frrouting/frr:10.2.1 golang:1.24-alpine alpine:3.25 golang:1.24; do
    docker exec "$dind" docker image inspect "$img" >/dev/null 2>&1 && continue
    docker image inspect "$img" >/dev/null 2>&1 && miss="$miss $img"
  done
  [ -n "$miss" ] && docker save $miss | docker exec -i "$dind" docker load >/dev/null
  if ! docker exec "$dind" mkdir /lab.lock 2>/dev/null; then
    infra "another run holds the lab in $dind: $(docker exec "$dind" cat /lab.lock/owner 2>/dev/null)"
    infra "wait for it, or if it was killed: bash lab/test.sh unlock"
    return 2
  fi
  locked=1
  docker exec "$dind" sh -c "echo 'started $(date) for $commit' > /lab.lock/owner"
  if [ -n "$keep" ] && src=$(docker exec "$dind" cat /last-src 2>/dev/null) && [ -n "$src" ]; then
    echo "reusing the source copy $src in $dind"
  else
    src=/src-$(date +%s)
    docker exec "$dind" mkdir "$src" || return 2
    git ls-files -co --exclude-standard -z | tar --null -T - -c | docker exec -i "$dind" tar x -C "$src" || { infra "cannot copy the source into $dind"; return 2; }
    docker exec "$dind" sh -c "echo $src > /last-src"
    # older copies only take space
    docker exec "$dind" sh -c "for d in /src-*; do [ \$d = $src ] || rm -rf \$d; done"
  fi
}
unlock() { [ -n "${locked:-}" ] && docker exec "$dind" rm -rf /lab.lock >/dev/null 2>&1; locked=; }
trap unlock EXIT
trap 'echo interrupted >&2; exit 2' INT TERM
if [ "${want[0]}" = unlock ]; then docker exec "$dind" rm -rf /lab.lock && echo "lock removed from $dind"; exit 0; fi

# ---- Go suites -------------------------------------------------------------------
# go test never runs on Windows itself: see lab/gotest.sh
go() { if [ "$1" = test ]; then shift; bash lab/gotest.sh "$@"; else command go "$@"; fi; }
# gotest LOGDIR ARGS...: go test -json, with a readable log and the failures' output
gotest() {
  local d=$1; shift
  have go || { infra "go not found in PATH"; return 2; }
  go test -json "$@" . > "$d/gotest.json" 2> "$d/gotest.err"
  local rc=$?
  golog "$d"
  # a build failure or a panic outside a test leaves no test events
  if [ $rc -ne 0 ] && ! grep -q '"Action":"fail".*"Test":' "$d/gotest.json"; then
    cat "$d/gotest.err"; grep -h '"Action":"output"' "$d/gotest.json" | sed -E 's/.*"Output":"(.*)"\}$/\1/; s/\\n$//; s/\\t/\t/g; s/\\"/"/g' | tail -n 60
  fi
  return $rc
}
golog() { # turns gotest.json into PASS/FAIL/SKIP lines and results.jsonl
  local d=$1
  awk -v suite="$LAB_SUITE" -v res="$d/results.jsonl" '
    function field(k,   m) { if (match($0, "\"" k "\":\"([^\"\\\\]|\\\\.)*\"")) { m = substr($0, RSTART, RLENGTH); sub("^\"" k "\":\"", "", m); sub("\"$", "", m); return m } return "" }
    function num(k,   m) { if (match($0, "\"" k "\":[0-9.]+")) { m = substr($0, RSTART, RLENGTH); sub(".*:", "", m); return m } return 0 }
    { a = field("Action"); t = field("Test") }
    t != "" && a == "output" { o = field("Output"); gsub(/\\n/, "", o); gsub(/\\t/, "    ", o); gsub(/\\"/, "\"", o); gsub(/\\u003e/, ">", o); gsub(/\\u003c/, "<", o); gsub(/\\u0026/, "\\&", o); log_[t] = log_[t] "          | " o "\n" }
    t != "" && (a == "pass" || a == "fail" || a == "skip") {
      st = toupper(a); printf "  %s  %s (%ss)\n", st, t, num("Elapsed")
      if (a == "fail") { printf "%s", log_[t] }
      if (a == "skip") { printf "%s", log_[t] }
      printf "{\"suite\":\"%s\",\"section\":\"go\",\"name\":\"%s\",\"status\":\"%s\",\"seconds\":%s}\n", suite, t, st, num("Elapsed") >> res
      delete log_[t]
    }' "$d/gotest.json"
}
s_quick() {
  local d=$1 rc=0 f
  have go || { infra "go not found in PATH"; return 2; }
  f=$(gofmt -l . 2>&1); if [ -z "$f" ]; then echo "  PASS  gofmt"; else echo "  FAIL  gofmt: $f"; rc=1; fi
  for os in "" linux; do
    if GOOS=$os go vet . > "$d/vet-${os:-host}.log" 2>&1; then echo "  PASS  go vet (${os:-host})"; else echo "  FAIL  go vet (${os:-host})"; sed 's/^/          | /' "$d/vet-${os:-host}.log" | head -30; rc=1; fi
  done
  for os in linux windows darwin; do
    if GOOS=$os go build -o "$d/build.out" . > "$d/build-$os.log" 2>&1; then echo "  PASS  go build ($os)"; else echo "  FAIL  go build ($os)"; sed 's/^/          | /' "$d/build-$os.log" | head -30; rc=1; fi
    rm -f "$d/build.out"
  done
  for f in $(git ls-files 'lab/*.sh' 'lab/**/*.sh' 'labnet/*.sh' 'vm/*.sh'); do
    case $(head -c 120 "$f" | head -1) in *bash*) bash -n "$f" 2> "$d/sh.log" || { echo "  FAIL  bash -n $f"; sed 's/^/          | /' "$d/sh.log"; rc=1; } ;; esac
    if grep -qU $'\r' "$f"; then echo "  FAIL  $f has CRLF line endings"; rc=1; fi
  done
  [ $rc -eq 0 ] && echo "  PASS  shell scripts parse and have LF line endings"
  bash lab/watch-test.sh || rc=1
  gotest "$d" -count=1 -run "${2:-IOS|CLI|Config|Diff|Sweep|Scenario|Stateful|Reconcile|Docs|Operator}" || rc=1
  # every benchmark once, so that none rots between the runs that measure them
  if go test -run '^$' -bench . -benchtime 1x . > "$d/bench-smoke.log" 2>&1; then echo "  PASS  benchmarks run"; else echo "  FAIL  benchmarks run"; tail -n 20 "$d/bench-smoke.log" | sed 's/^/          | /'; rc=1; fi
  return $rc
}
s_unit() { gotest "$1" -count=1 ${2:+-run "$2"}; }
s_cli() { gotest "$1" -count=1 -run "${2:-CLI|LineEditor|Complete|Scenario|Help|CommitMode}"; }
# every configuration compared (LAB_FULL), not a share of them as in the unit suite; every command: the sweep suite
s_config() { LAB_FULL=1 gotest "$1" -count=1 -run "${2:-Diff|Sweep|Scenario|IOS|Config|Reconcile|Reload|Commit|Validation|RoundTrip}"; }
s_sweep() { LAB_SWEEP=all gotest "$1" -count=1 -timeout 28m -run "${2:-^Test(Sweep|CLITypedLine|NoOverwrite)}"; }
s_stateful() {
  local iter=${LAB_ITER:-40} steps=${LAB_STEPS:-400}
  echo "  ----  $iter sequences of $steps operations, the first from seed $LAB_SEED; reproduce one: LAB_SEED=<seed> LAB_STEPS=$steps go test -count=1 -run TestStatefulConfig ."
  LAB_ITER=$iter LAB_STEPS=$steps gotest "$1" -count=1 -timeout 60m -run "${2:-Stateful}"
}
s_scale() { BGPSCALE=${BGPSCALE:-1000000} gotest "$1" -count=1 -timeout 60m -run "${2:-TestBGPFullTable}" -v; }
s_bench() {
  local d=$1 mode=${2:-run} store=$root/lab/out/bench
  have go || { infra "go not found in PATH"; return 2; }
  mkdir -p "$store"
  go test -run '^$' -bench "${BENCH:-.}" -benchmem -count "${BENCH_COUNT:-5}" -timeout 60m . > "$d/bench.txt" 2> "$d/bench.err" || { cat "$d/bench.err"; tail -n 30 "$d/bench.txt"; return 1; }
  cp "$d/bench.txt" "$store/$stamp-${commit}.txt"
  benchsum "$d/bench.txt" > "$d/bench.sum"
  awk '{printf "  ----  %-46s %14.1f ns/op %12.0f B/op %9.0f allocs/op  (n=%d, spread %.0f%%)\n", $1, $2, $3, $4, $5, $6}' "$d/bench.sum"
  case $mode in
    save) cp "$d/bench.txt" "$store/baseline.txt"; echo "  PASS  baseline saved: lab/out/bench/baseline.txt ($commit)" ;;
    compare)
      [ -f "$store/baseline.txt" ] || { echo "  SKIP  comparison (no baseline: run bench:save on the same machine first)"; return 0; }
      benchsum "$store/baseline.txt" > "$d/base.sum"
      echo "  ----  against the baseline (same machine only; a difference inside the spread means nothing):"
      awk 'NR==FNR {ns[$1]=$2; al[$1]=$4; sp[$1]=$6; next} ($1 in ns) {
        dn = ns[$1] ? ($2-ns[$1])*100/ns[$1] : 0; da = $4-al[$1]; noise = (sp[$1] > $6 ? sp[$1] : $6)
        flag = ""; if (da > 0) flag = "  more allocations"; if (dn > noise && dn > 10) flag = flag "  slower than the spread explains"
        printf "  ----  %-46s time %+7.1f%%  allocs %+5d  (spread %.0f%%)%s\n", $1, dn, da, noise, flag }' "$d/base.sum" "$d/bench.sum" ;;
  esac
  echo "  PASS  benchmarks ran ($(wc -l < "$d/bench.sum") benchmarks, results in lab/out/bench/$stamp-${commit}.txt)"
}
benchsum() { # name mean-ns mean-B mean-allocs n spread%
  awk '/^Benchmark/ { n=$1; sub(/-[0-9]+$/, "", n); for (i=3;i<=NF;i++) { if ($i=="ns/op") v=$(i-1); if ($i=="B/op") b=$(i-1); if ($i=="allocs/op") a=$(i-1) }
      c[n]++; s[n]+=v; sb[n]+=b; sa[n]+=a; if (!(n in mn) || v<mn[n]) mn[n]=v; if (v>mx[n]) mx[n]=v }
    END { for (n in c) printf "%s %.1f %.0f %.0f %d %.0f\n", n, s[n]/c[n], sb[n]/c[n], sa[n]/c[n], c[n], (s[n] ? (mx[n]-mn[n])*100/(s[n]/c[n]) : 0) }' "$1" | sort
}

# ---- lab suites (run with the private daemon as the Docker in reach) -------------
clean_lab() { # everything in a private daemon is ours: start each suite from nothing
  local ids; ids=$(docker ps -aq); [ -n "$ids" ] && docker rm -f -v $ids >/dev/null 2>&1
  docker network prune -f >/dev/null 2>&1
  return 0
}
# a failed go vet, go build or go test in a build's log is about the code; a failed download, or a
# compiler that was killed because the machine ran out of memory, is not
go_failure() {
  grep -qE 'signal: killed|cannot allocate memory' "$1" && ! grep -qE -- '--- FAIL: |panic:|[.]go:[0-9]+:[0-9]+: ' "$1" && return 1
  grep -qE -- '--- FAIL: |^#[0-9]+ [0-9.]+ (FAIL|panic:|vet:)|[.]go:[0-9]+:[0-9]+: ' "$1"
}
image_tests() { # starts the tests of the image's source beside the suite, once per source copy
  [ -z "${tests_pid:-}" ] && [ ! -f .image-tested ] || return 0
  echo "  ----  go vet and go test run beside the lab"
  docker build --progress=plain --target tests . > "$1/image-tests.log" 2>&1 &
  tests_pid=$!
}
# wait_tests DIR RC: the suite's exit status, with that of the tests started beside it
wait_tests() {
  [ -n "${tests_pid:-}" ] || return "$2"
  local r
  wait "$tests_pid"; r=$?
  if [ $r -eq 0 ]; then
    echo "  PASS  go vet and go test"
    [ -f /.dockerenv ] && : > .image-tested
    return "$2"
  fi
  grep -E -A12 -- "--- FAIL|^[0-9.# ]*(panic|DATA RACE)" "$1/image-tests.log" | head -n 80
  tail -n 30 "$1/image-tests.log"
  # every one of them, and last: whoever keeps only the end of this output keeps the names
  sed -nE 's/^#[0-9]+ [0-9.]+ ( *--- FAIL: .*)/\1/p' "$1/image-tests.log" | sort -u
  if go_failure "$1/image-tests.log"; then echo "  FAIL  go vet or go test; see image-tests.log"; return 1; fi
  infra "go vet and go test did not run; see image-tests.log"
  [ "$2" -eq 0 ] && return 2 || return "$2"
}
ensure_image() {
  [ -n "${_image:-}" ] && return 0
  # one build per source copy: the copy never changes
  if { [ -f .image-built ] || [ -n "$keep" ]; } && docker image inspect bgplab-gorouter >/dev/null 2>&1; then
    _image=1; image_tests "$1"; return 0
  fi
  echo "  ----  building the router image"
  # go vet and go test run beside the lab (image_tests) and count as part of the suite. They
  # run first where the load would disturb the lab's timing.
  local tested=(--build-arg TESTED=code)
  case $LAB_SUITE in reconfig) tested=() ;; esac
  if ! docker compose build "${tested[@]}" $(bash lab/images.sh arg runtime) > "$1/image-build.log" 2>&1; then
    tail -n 40 "$1/image-build.log"
    if go_failure "$1/image-build.log"; then
      echo "  FAIL  the router image does not build: go vet, go build or go test failed in it"; return 1
    fi
    infra "the router image does not build; see image-build.log"; return 2
  fi
  if [ ${#tested[@]} -gt 0 ]; then
    image_tests "$1" # not earlier: two compilers at once need 6 GB
  elif [ -f /.dockerenv ]; then : > .image-tested; fi
  local t; for t in pppoe-codex-lab mtu-lab vrf-access-test; do docker tag bgplab-gorouter $t; done
  [ -f /.dockerenv ] && : > .image-built
  _image=1
}
compose_lab() { clean_lab; docker compose up -d --force-recreate > "$1/compose.log" 2>&1 || { infra "docker compose up failed"; tail -n 20 "$1/compose.log"; return 2; }; }
s_routing() {
  ensure_image "$1" || return 2; compose_lab "$1" || return 2
  LAB_OUT=$1 bash lab/verify.sh ${2:+--section "$2"}
}
s_kernel() {
  local rc lines='s/^ *--- (PASS|FAIL|SKIP): /  \1  /'
  bash lab/kernel/run.sh ${2:+--sequence "$2"} | sed -E "$lines"; rc=${PIPESTATUS[0]}
  [ "$rc" = 0 ] && [ -z "$2" ] || return "$rc"
  bash lab/kernel/run.sh --iter "${LAB_ITER:-6}" --seed "$LAB_SEED" | sed -E "$lines"; return "${PIPESTATUS[0]}"
}
s_reconfig() { ensure_image "$1" || return 2; compose_lab "$1" || return 2; LAB_OUT=$1 bash lab/reconfig.sh; }
s_scenarios() { ensure_image "$1" || return 2; clean_lab; bash lab/scenarios/run.sh ${2:-all}; }
s_soak() { ensure_image "$1" || return 2; clean_lab; bash lab/soak/run.sh ${2:-}; }
# several scripts in a row; each failure counts, an infrastructure error wins
run_each() {
  local rc=0 r s
  for s in "$@"; do
    echo "== $s =="
    clean_lab
    ( eval "$s" ); r=$?
    [ $r -eq 77 ] && continue # the lab said SKIP, and why
    [ $r -ne 0 ] && echo "  FAIL  $s (exit $r)"
    [ $r -ne 0 ] && [ $rc -ne 2 ] && rc=1
  done
  return $rc
}
one_container() { # script: runs it in a disposable privileged router container
  docker run --rm --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter "/lab/$1"
}
s_firewall() {
  ensure_image "$1" || return 2
  case ${2:-} in hooks) run_each "bash lab/fwaccel/verify.sh --hooks"; return ;; esac
  run_each ${2:-"bash lab/firewall/verify.sh" "bash lab/firewall/verify6.sh" "bash lab/fwaccel/verify.sh" "bash lab/fwaccel/verify.sh --hooks"}
}
s_nat() { ensure_image "$1" || return 2; run_each "bash lab/nat64/verify.sh" "bash lab/nat/verify.sh" "bash lab/nat/outside.sh" "bash lab/nat/vrf-return.sh" "bash lab/cgnat/verify.sh" "bash lab/firewall/verify.sh"; }
s_portmap() { ensure_image "$1" || return 2; run_each "SKIP_BUILD=1 bash lab/portmap/verify.sh"; }
s_wireguard() { ensure_image "$1" || return 2; clean_lab; one_container wireguard.sh; }
s_anchor() { ensure_image "$1" || return 2; run_each "bash lab/anchor/verify.sh ${2:+--section $2}"; }
s_wgmesh() {
  ensure_image "$1" || return 2
  local v=lab/wgmesh/verify.sh x s=
  case ${2:-base} in
    base) run_each "bash $v" ;;
    punch) run_each "bash lab/wgmesh/nat.sh" ;;
    relay) run_each "bash lab/wgmesh/relay.sh" ;;
    all) run_each "bash $v" "V6=1 bash $v" "SHARED=1 bash $v" "DUAL=1 bash $v" "CACHE=1 bash $v" "DIRECT=1 bash $v" \
      "DIRECT=1 DROP=1 bash $v" "ROTATE=1 bash $v" "ANCHOR=1 bash $v" "ANCHOR=before DIRECT=1 bash $v" "UNDERLAY=1 bash $v" \
      "ONLY=1 bash $v" "RESTART=1 bash $v" "RESTART=1 DIRECT=1 bash $v" "NAT=1 bash $v" "HOSTILE=1 bash $v" "CERTS=1 bash $v" \
      "V6=1 RESTART=1 bash $v" "V6=1 NAT=1 bash $v" "V6=1 HOSTILE=1 bash $v" "V6=1 CERTS=1 bash $v" \
      "UNDERLAY=1 RESTART=1 bash $v" "UNDERLAY=1 NAT=1 bash $v" "UNDERLAY=1 HOSTILE=1 bash $v" "UNDERLAY=1 V6=1 DIRECT=1 bash $v" "bash lab/wgmesh/relay.sh" \
      "SHARED=1 CACHE=1 bash $v" "SHARED=1 DIRECT=1 bash $v" "SHARED=1 ROTATE=1 bash $v" "V6=1 DIRECT=1 bash $v" "V6=1 ROTATE=1 bash $v" ;;
    *) for x in ${2//+/ }; do s="$s$x=1 "; done; run_each "${s}bash $v" ;;
  esac
}
s_ha() {
  ensure_image "$1" || return 2
  case ${2:-} in
    config) run_each "VRFS=none bash lab/ha/verify.sh" ;;
    *) run_each "bash lab/vrrp/verify.sh" "bash lab/ha/verify.sh" ;;
  esac
}
s_l2() { ensure_image "$1" || return 2; run_each "bash lab/l2/verify.sh"; }
s_services() {
  ensure_image "$1" || return 2
  run_each "one_container loopback.sh" "one_container gre.sh" "one_container vrf-access.sh" \
    "IMAGE=bgplab-gorouter bash lab/mtu.sh" "bash lab/verify-pppoe.sh" "IMAGE=bgplab-gorouter bash lab/verify-dhcp6.sh"
}
s_containers() {
  ensure_image "$1" || return 2
  local l list=()
  set -- "$1" "${2//,/ }" # NAME,NAME runs several
  for l in ${2:-interfaces vrf vpnlocal routing monitoring svcvrf addrlist nbar languard switching ethernetoam macsec alerts history sla twamp ptp utd}; do
    case $l in
      interfaces) list+=("one_container interfaces/verify.sh") ;;
      vrf) list+=("one_container interfaces/vrf.sh") ;;
      vpnlocal) list+=("one_container vpnlocal/inside.sh") ;;
      routing) list+=("docker run --rm --privileged -v '$PWD/lab:/lab:ro' --entrypoint sh bgplab-gorouter /lab/routing.sh") ;;
      # it installs net-snmp-tools, so it needs a network
      monitoring) list+=("docker run --rm -v '$PWD/lab/monitoring:/m' -w /m -e CGO_ENABLED=0 golang:1.24-alpine go build -o collector collector.go && docker run --rm --privileged -v '$PWD/lab:/lab:ro' --entrypoint sh bgplab-gorouter /lab/monitoring.sh") ;;
      svcvrf) list+=("SKIP_BUILD=1 bash lab/svcvrf/verify.sh") ;;
      addrlist) list+=("bash lab/addrlist/verify.sh") ;;
      nbar) list+=("SKIP_BUILD=1 bash lab/nbar/verify.sh") ;;
      languard) list+=("bash lab/languard/verify.sh") ;;
      switching) list+=("bash lab/switching/verify.sh") ;;
      ethernetoam) list+=("bash lab/ethernetoam/verify.sh") ;;
      macsec) list+=("bash lab/macsec/verify.sh") ;;
      alerts) list+=("SKIP_BUILD=1 bash lab/alerts/verify.sh") ;;
      history) list+=("SKIP_BUILD=1 bash lab/history/verify.sh") ;;
      sla) list+=("SKIP_BUILD=1 bash lab/sla/verify.sh") ;;
      twamp) list+=("SKIP_BUILD=1 bash lab/twamp/verify.sh") ;;
      ptp) list+=("SKIP_BUILD=1 bash lab/ptp/verify.sh") ;;
      utd) list+=("SKIP_BUILD=1 bash lab/utd/verify.sh") ;;
      *) echo "unknown container lab: $l"; return 3 ;;
    esac
  done
  run_each "${list[@]}"
}
qa_image() { docker build -q $(bash lab/images.sh arg tools) -t bgplab-qa lab/scenarios >/dev/null || { infra "cannot build bgplab-qa"; return 2; }; }
go_tool() { docker run --rm -v "$PWD:/src" -w /src -e CGO_ENABLED=0 golang:1.24-alpine go build -trimpath -o "$1" "$2"; } # output, package or file
s_network() {
  ensure_image "$1" || return 2; qa_image || return 2
  local l list=() box='docker run --rm --privileged --network none' router='-v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter'
  set -- "$1" "${2//,/ }" # NAME,NAME runs several
  for l in ${2:-mwan vrrp hsrp vrrp2 ha gr gr-igp pppoe-default pppoe-server dhcp dhcp-dns pd pd-renumber dns dnssec dnsblock tunnels tunnels-l2 v4overv6 fastreroute dmvpn dmvpn-frr udp-forward wg-vrf secondary-addr qos qos-more qos-ingress qos-tunnel}; do
    case $l in
      mwan|vrrp|hsrp|ha|gr|dns|dnssec|dnsblock|v4overv6|fastreroute) list+=("bash lab/$l/verify.sh") ;;
      gr-igp) list+=("bash lab/gr/igp.sh") ;;
      vrrp2) list+=("bash lab/vrrp/v2-frr.sh") ;;
      pppoe-server) list+=("bash lab/pppoe-server.sh") ;;
      pppoe-default|dhcp-dns) list+=("$box $router /lab/$l.sh") ;;
      dhcp) list+=("$box $router /lab/dhcp/verify.sh") ;;
      pd|pd-renumber) list+=("$box -v \"\$PWD/lab:/lab:ro\" bgplab-qa bash /lab/dhcp/$l.sh") ;;
      tunnels) list+=("docker run --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN --sysctl net.ipv6.conf.all.forwarding=1 $router /lab/tunnels.sh") ;;
      tunnels-l2) list+=("$box $router /lab/tunnels2/l2.sh") ;;
      dmvpn) list+=("$box $router /lab/tunnels2/dmvpn.sh") ;;
      # it mounts the binary into two routers: the one of the image
      dmvpn-frr) list+=("docker run --rm --entrypoint cat bgplab-gorouter /usr/local/bin/bgprouter > /tmp/bgprouter && chmod +x /tmp/bgprouter && BGPROUTER_BIN=/tmp/bgprouter bash lab/tunnels2/frr-interop.sh") ;;
      udp-forward) list+=("go_tool lab/fwaccel/probe.bin ./lab/fwaccel/probe && docker run --rm --privileged -e PROBE=/lab/fwaccel/probe.bin $router /lab/udp-forward.sh") ;;
      wg-vrf) list+=("docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv4.udp_l3mdev_accept=1 $router /lab/wg-vrf.sh") ;;
      secondary-addr) list+=("docker run --rm --privileged $router /lab/secondary-addr.sh") ;;
      qos) list+=("docker run --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.all.forwarding=1 $router /lab/qos.sh") ;;
      qos-more) list+=("docker run --rm --network none --privileged $router /lab/qos-more.sh") ;;
      qos-tunnel) list+=("docker run --rm --network none --privileged $router /lab/qos-tunnel.sh") ;;
      qos-ingress) list+=("docker run --rm --network none --privileged $router /lab/qos-ingress.sh" "docker run --rm --network none --privileged -e FWD=no $router /lab/qos-ingress.sh") ;;
      *) echo "unknown network lab: $l"; return 3 ;;
    esac
  done
  run_each "${list[@]}"
}
s_management() {
  ensure_image "$1" || return 2
  local l list=() router='-v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter'
  set -- "$1" "${2//,/ }" # NAME,NAME runs several
  for l in ${2:-aaa acme dot1x automation cfgmgmt diag gnmi netconf pki restconf subscriber system sflow}; do
    case $l in
      aaa|acme|dot1x|automation|cfgmgmt|gnmi|netconf|restconf|subscriber) list+=("bash lab/$l/verify.sh") ;;
      diag) list+=("docker run --rm --privileged --network none $router /lab/diag/verify.sh") ;;
      pki) list+=("go_tool lab/pki/pkitool lab/pki/pkitool.go && docker run --rm --privileged $router /lab/pki.sh") ;;
      system) list+=("go_tool lab/system/recv lab/system/recv.go && docker run --rm --privileged $router /lab/system.sh") ;;
      sflow) list+=("docker run --rm --network none --privileged $router /lab/sflow.sh") ;;
      *) echo "unknown management lab: $l"; return 3 ;;
    esac
  done
  run_each "${list[@]}"
}
s_vmkernel() {
  kvm_note; ensure_image "$1" || return 2
  local l list=()
  set -- "$1" "${2//,/ }" # NAME,NAME runs several
  for l in ${2:-go qos qos-more qos-ingress qos-tunnel nat-outside portsec firewall dot1x macsec mpls-bgp evpn-mpls evpn-interwork mvpn shamlink-vm sr-vm tilfa flexalgo-vm te-vm l2tp ptp erps-stp}; do
    case $l in
      go) list+=("SCRIPT=kernel/gotests.sh bash lab/qos-vm.sh") ;;
      qos) list+=("bash lab/qos-vm.sh") ;;
      qos-more) list+=("SCRIPT=qos-more.sh bash lab/qos-vm.sh") ;;
      qos-ingress) list+=("SCRIPT=qos-ingress.sh bash lab/qos-vm.sh") ;;
      qos-tunnel) list+=("SCRIPT=qos-tunnel.sh bash lab/qos-vm.sh") ;;
      nat-outside) list+=("SCRIPT=nat/outside-inside.sh bash lab/qos-vm.sh") ;;
      portsec) list+=("SCRIPT=portsec.sh bash lab/qos-vm.sh") ;;
      firewall) list+=("bash lab/firewall/vm.sh") ;;
      dot1x) list+=("bash lab/dot1x/vm.sh") ;;
      macsec) list+=("bash lab/macsec/vm.sh") ;;
      mpls-bgp) list+=("bash lab/mpls-bgp/run.sh") ;;
      evpn-mpls) list+=("bash lab/evpn-mpls/run.sh") ;;
      evpn-interwork) list+=("bash lab/evpn-interwork/run.sh") ;;
      mvpn) list+=("bash lab/mvpn/run.sh") ;;
      shamlink-vm) list+=("bash lab/shamlink/vm.sh") ;;
      sr-vm) list+=("bash lab/sr/run.sh") ;;
      tilfa) list+=("bash lab/tilfa/run.sh") ;;
      flexalgo-vm) list+=("bash lab/flexalgo/run.sh") ;;
      te-vm) list+=("bash lab/te/run.sh") ;;
      ptp) list+=("bash lab/ptp/vm.sh") ;;
      l2tp) list+=("bash lab/l2tp-decode.sh" "bash lab/l2tp-freertr.sh" "SCRIPT=l2tp.sh bash lab/qos-vm.sh") ;;
      erps-stp) list+=("SCRIPT=ethernetoam/erps-stp.sh bash lab/qos-vm.sh") ;;
      *) echo "unknown VM lab: $l"; return 3 ;;
    esac
  done
  run_each "${list[@]}"
}
s_interop() {
  ensure_image "$1" || return 2
  local l list=()
  set -- "$1" "${2//,/ }" # NAME,NAME runs several
  for l in ${2:-addpath aspa babel bfdecho bfdvrf bgpextras bgpls bgp-keys bgp-lu bgp-unnumbered bgpsid condadv confed eigrp eigrpfreertr evpngw evpnirb evpnmcast evpnmh evpnrtr evpnsites flexalgo igpgoodbye igpinterop igpsecondary igpvrf isisopts ldplive lisp livedv mlag multicast mvpnrtr nhlinklocal ospf6af ospf6auth ospf6nssa ospf6parity ospf6sr ospf6stub ospf2opts ospfareas ospfauth ospfgr ospfunnum ospfvl parity peersource protocols4 rip rtrtr shamlink sr sr-forward srpolicy stayrtr te tertr vpnexport vrfgroup}; do
    # its routers find each other with router advertisements, which the daemon's bridge filter would drop
    [ "$l" = bgp-unnumbered ] && sysctl -qw net.bridge.bridge-nf-call-ip6tables=0 2>/dev/null
    list+=("bash lab/$l/verify.sh")
  done
  run_each "${list[@]}"
}
s_labnet() {
  ensure_image "$1" || return 2; clean_lab
  # Docker's rules for direct access drop bridged packets to an address of another network of the
  # lab, which is what a detour sends
  sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0 2>/dev/null
  ( cd labnet && python3 gen.py "${LABNET_ROUTES:-2000}" >/dev/null && docker compose up -d --force-recreate > "$1/compose.log" 2>&1 ) || { infra "labnet did not start"; tail -n 20 "$1/compose.log"; return 2; }
  ( cd labnet && LAB_OUT=$1 bash verify.sh )
}
s_vpp() { ensure_image "$1" || return 2; run_each "bash lab/vpp/verify.sh" "bash lab/vpp/verify.sh services" "bash lab/vpp/verify.sh home" "bash lab/vpp/verify.sh l2" "bash lab/vpp/verify.sh map" "bash lab/vpp/verify.sh lfa" "bash lab/vpp/verify.sh te" "bash lab/vpp/verify.sh sr" "bash lab/vpp/verify.sh bgpsid" "bash lab/vpp/verify.sh srv6"; }
s_race() { docker run --rm -v "$PWD:/src" -w /src golang:1.24 go test -race -count=1 -timeout 60m ${2:+-run "$2"} . ; }
s_root() {
  # the tests that skip without root or a kernel feature say so; a skip is reported, never hidden
  docker run --rm --privileged -v "$PWD:/src" -w /src golang:1.24 bash -c \
    "apt-get -qq update >/dev/null 2>&1; apt-get -qq install -y iproute2 nftables >/dev/null 2>&1; go test -count=1 -v -run '${2:-Kernel|Linux|Root|BPF|LANGuard|XDP|WG|FIBWatch|Sockopt|AO|FlowSpec|SockFD|NAT64|L2VPN}' . 2>&1 | grep -E '^(=== RUN|--- |PASS|FAIL|ok|panic|\s+\S+_test.go)' | sed -E 's/^--- PASS: /  PASS  /; s/^--- FAIL: /  FAIL  /; s/^--- SKIP: /  SKIP  /' | grep -v '^=== RUN'; exit \${PIPESTATUS[0]}"
}
# VM suites
kvm_note() { [ -e /dev/kvm ] || echo "  ----  no /dev/kvm here: QEMU emulates, expect this to take several times longer"; }
s_mpls() {
  kvm_note
  case ${2:-linux} in
    all) run_each "bash lab/mpls/run.sh" "bash lab/mpls/run.sh --keep --backend ebpf-tc" "bash lab/mpls/run.sh --keep --backend ebpf-xdp" "bash lab/mpls/run.sh --keep --backend hybrid" ;;
    *) bash lab/mpls/run.sh ${keep:+--keep} --backend "${2:-linux}" ;;
  esac
}
s_ipsec-vpn() { kvm_note; bash lab/ipsec/run.sh --vpn ${keep:+--keep} ${2:-}; }
s_l2tp() { kvm_note; bash lab/ipsec/run.sh --l2tp ${keep:+--keep} ${2:-}; }
s_getvpn() { kvm_note; bash lab/ipsec/run.sh --gkm ${keep:+--keep} ${2:-}; }
s_ppp-radius() { kvm_note; bash lab/ipsec/run.sh --ppp ${keep:+--keep} ${2:-}; }
s_ipsec-maps() { kvm_note; bash lab/ipsec/run.sh --maps ${keep:+--keep} ${2:-}; }
s_ipsec() { kvm_note; bash lab/ipsec/run.sh ${keep:+--keep} ${2:-}; }
s_languard-vm() { kvm_note; bash lab/languard/vm.sh ${keep:+--keep}; }
s_switching-vm() { kvm_note; bash lab/switching/vm.sh ${keep:+--keep}; }
s_rstp() { # rstp:vpc is only the part with a vPC domain
  kvm_note; vm_images "$1" || return 2
  [ "${2:-}" = vpc ] && { run_each "bash lab/mlag/vm.sh"; return; }
  run_each "bash lab/rstp/run.sh" "bash lab/rstp/run-pair.sh" "bash lab/rstp/run-trees.sh" "bash lab/mlag/vm.sh"
}
s_srv6() { kvm_note; run_each "bash lab/srv6/vm.sh ${keep:+--keep}" "bash lab/srv6/vm.sh --keep flex.sh" "bash lab/srv6/vm.sh --keep flex.sh ospf" "bash lab/srv6/vm.sh --keep evpn.sh" "bash lab/srv6/vm.sh --keep ospf6.sh" "bash lab/srv6/vm.sh --keep policy.sh" "bash lab/srv6/vm.sh --keep --test TestSRv6.*Kernel"; }
s_fwaccel-vm() { kvm_note; bash lab/fwaccel/vm.sh ${keep:+--keep}; }
s_bench-vm() { kvm_note; run_each "bash lab/mpls/run.sh --bench" "bash lab/fwaccel/vm.sh --bench"; echo "  ----  virtual machine throughput: compare runs on this machine only, never with hardware"; }
vm_images() {
  [ -f vm/out/bgprouter.raw ] && [ -n "$keep" ] && return 0
  ensure_image "$1" || return 2
  echo "  ----  building the VM images (vm/build.sh)"
  VERSION="${VERSION:-test}-${commit%+dirty}-$(date +%Y%m%d%H%M)" bash vm/build.sh > "$1/vm-build.log" 2>&1 || { infra "vm/build.sh failed; see vm-build.log"; tail -n 30 "$1/vm-build.log"; return 2; }
}
s_vmimage() {
  kvm_note; vm_images "$1" || return 2
  run_each "bash lab/wgmesh/vm-boot.sh" "EXPECT=${commit%+dirty} bash lab/install/vm.sh vm/out/bgprouter.iso ${2:-}"
}

s_liveupgrade() {
  kvm_note; ensure_image "$1" || return 2
  bash vm/build.sh > "$1/vm-build.log" 2>&1 || { infra "vm/build.sh failed; see vm-build.log"; tail -n 30 "$1/vm-build.log"; return 2; }
  bash vm/livepatch.sh version lab/liveupgrade/patch "a test" && bash lab/liveupgrade/vm.sh vm/out/bgprouter.raw vm/out/bgprouter.upg vm/out/version.klp
}
s_upgrade() {
  kvm_note; ensure_image "$1" || return 2
  local old=${OLD_RAW:-vm/stage/old.raw} v
  for v in test-1 test-2; do
    [ "$v" = test-1 ] && [ -n "${OLD_RAW:-}" ] && continue
    echo "  ----  building $v (vm/build.sh)"
    VERSION=$v bash vm/build.sh > "$1/vm-build-$v.log" 2>&1 || { infra "vm/build.sh failed; see vm-build-$v.log"; tail -n 30 "$1/vm-build-$v.log"; return 2; }
    [ "$v" = test-2 ] || cp vm/out/bgprouter.raw "$old"
  done
  bash lab/upgrade/vm.sh "$old" vm/out/bgprouter.upg
}

# ---- running a suite -------------------------------------------------------------
# status of a finished suite from its exit code and what it printed
classify() { # rc log
  local rc=$1 log=$2 f p
  f=$(grep -cE '^ *FAIL( |:)' "$log"); p=$(grep -cE '^ *PASS( |:)' "$log")
  case $rc in
    0) if [ "$p" -eq 0 ] && grep -qE '^ *SKIP( |:)' "$log"; then echo SKIP; else echo PASS; fi ;;
    77) echo SKIP ;;
    2|125|126|127) if [ "$f" -gt 0 ]; then echo FAIL; else echo ERROR; fi ;;
    124|137) echo TIMEOUT ;;
    *) echo FAIL ;;
  esac
}
run_inner() { # suite scenario dir: runs the suite function here, with a time limit
  local s=$1 sc=$2 d=$3 limit
  limit=${timeout_all:-$(suite_field "$s" 4)}
  export LAB_SUITE=$s LAB_REPRO="bash lab/test.sh --seed $LAB_SEED $s${sc:+:$sc}"
  # the function runs in a subshell under a watchdog: timeout(1) cannot run a function
  ( "s_$s" "$d" "$sc"; wait_tests "$d" $? ) &
  local pid=$! t0=$SECONDS
  while kill -0 $pid 2>/dev/null; do
    if [ "$limit" -gt 0 ] && [ $((SECONDS-t0)) -ge "$limit" ]; then
      echo "  FAIL  $s: no result after ${limit}s (limit; --timeout changes it)"
      pkill -TERM -P $pid 2>/dev/null; kill -TERM $pid 2>/dev/null; sleep 2; pkill -KILL -P $pid 2>/dev/null; kill -KILL $pid 2>/dev/null
      wait $pid 2>/dev/null; return 124
    fi
    sleep 1
  done
  wait $pid
}
if [ -n "${LAB_INNER:-}" ]; then # inside the private daemon: one suite, results in $out
  run_inner "${want[0]%%:*}" "$([[ "${want[0]}" == *:* ]] && echo "${want[0]#*:}")" "$out"
  exit
fi

summary=$out/summary.jsonl; : > "$summary"
{
  echo "commit: $commit"; echo "seed: $LAB_SEED"; echo "started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "host: $(uname -srm)"; echo "go: $(go version 2>/dev/null || echo none)"
  echo "command: bash lab/test.sh --seed $LAB_SEED ${want[*]}"
} > "$out/meta.txt"
echo "run $out  commit $commit  seed $LAB_SEED"
worst=0
for w in "${want[@]}"; do
  s=${w%%:*}; sc=; [[ "$w" == *:* ]] && sc=${w#*:}
  kind=$(suite_field "$s" 3)
  for ((it=1; it<=repeat; it++)); do
    d=$out/$(echo "$w" | tr ':/|' '---')${repeat:+$([ "$repeat" -gt 1 ] && echo "-$it")}
    mkdir -p "$d"; log=$d/output.log; t0=$SECONDS
    echo
    echo "### $w$([ "$repeat" -gt 1 ] && echo " (run $it of $repeat)")  [tier $(suite_field "$s" 2), $kind]"
    if [ "$kind" = go ] || [ "$kind" = manual ] || [ -n "$here" ]; then
      if [ "$kind" != go ] && [ "$kind" != manual ] && ! docker info >/dev/null 2>&1; then
        infra "the Docker daemon does not answer" 2>&1 | tee "$log"; rc=2
      else
        run_inner "$s" "$sc" "$d" 2>&1 | tee "$log" | { if [ -n "$verbose" ]; then cat; else grep --line-buffered -vE '^ *PASS( |:)'; fi; }
        rc=${PIPESTATUS[0]}
      fi
    else
      ensure_dind; rc=$?
      if [ $rc -eq 0 ]; then
        docker exec "$dind" mkdir -p "$src/lab/out/inner"
        docker exec -w "$src" -e LAB_INNER=1 -e LAB_SEED="$LAB_SEED" -e LAB_COMMIT="$commit" -e LAB_VERBOSE="${LAB_VERBOSE:-0}" \
          -e LAB_ITER="${LAB_ITER:-}" -e LAB_DURATION="${LAB_DURATION:-}" -e LAB_TIMEOUT_SCALE="${LAB_TIMEOUT_SCALE:-1}" \
          "$dind" bash lab/test.sh --here --out "$src/lab/out/inner" ${keep:+--keep} ${timeout_all:+--timeout "$timeout_all"} "$w" 2>&1 |
          tee "$log" | { if [ -n "$verbose" ]; then cat; else grep --line-buffered -vE '^ *PASS( |:)'; fi; }
        rc=${PIPESTATUS[0]}
        docker cp "$dind:$src/lab/out/inner/." "$(cygpath -m "$d" 2>/dev/null || echo "$d")/" >/dev/null 2>&1
        docker exec "$dind" rm -rf "$src/lab/out/inner"
      else infra "the private Docker daemon is not usable" 2>&1 | tee "$log"
      fi
    fi
    st=$(classify $rc "$log")
    np=$(grep -cE '^ *PASS( |:)' "$log"); nf=$(grep -cE '^ *FAIL( |:)' "$log"); ns=$(grep -cE '^ *SKIP( |:)' "$log")
    el=$((SECONDS-t0))
    printf '%s\n' "--> $w: $st  (passed $np, failed $nf, skipped $ns, ${el}s)$([ "$st" != PASS ] && [ "$st" != SKIP ] && echo "  details: $d")"
    note=$(grep -hm1 '^RERUN NEEDED' "$log") && echo "    $note"
    printf '{"suite":"%s","scenario":"%s","iteration":%d,"status":"%s","passed":%d,"failed":%d,"skipped":%d,"seconds":%d,"exit":%d,"dir":"%s"}\n' \
      "$s" "$sc" "$it" "$st" "$np" "$nf" "$ns" "$el" "$rc" "${d#"$root"/}" >> "$summary"
    case $st in FAIL|TIMEOUT) worst=1 ;; ERROR) [ $worst -eq 0 ] && worst=2 ;; esac
    if [ "$st" != PASS ] && [ "$st" != SKIP ] && [ -z "$keepgoing" ]; then break; fi
  done
done
unlock

{
  echo "commit $commit  seed $LAB_SEED  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '%-22s %-8s %7s %7s %7s %8s\n' SUITE STATUS PASSED FAILED SKIPPED SECONDS
  sed -E 's/.*"suite":"([^"]*)","scenario":"([^"]*)","iteration":([0-9]+),"status":"([^"]*)","passed":([0-9]+),"failed":([0-9]+),"skipped":([0-9]+),"seconds":([0-9]+).*/\1 \2 \3 \4 \5 \6 \7 \8/' "$summary" |
    while read -r s sc it st np nf ns el; do
      [ -z "${el:-}" ] && { el=$ns; ns=$nf; nf=$np; np=$st; st=$it; it=$sc; sc=; }
      printf '%-22s %-8s %7s %7s %7s %8s\n' "$s${sc:+:$sc}$([ "$repeat" -gt 1 ] && echo "#$it")" "$st" "$np" "$nf" "$ns" "$el"
    done
  echo "result: $(case $worst in 0) echo PASS ;; 1) echo FAIL ;; 2) echo "INFRASTRUCTURE ERROR (no verdict on the code)" ;; esac)"
} | tee "$out/summary.txt" | sed '1{x;p;x;}'
{
  printf '{"commit":"%s","seed":%s,"result":"%s","suites":[' "$commit" "$LAB_SEED" "$(case $worst in 0) echo PASS ;; 1) echo FAIL ;; 2) echo ERROR ;; esac)"
  paste -sd, "$summary"
  echo ']}'
} > "$out/summary.json"
[ -n "$json" ] && cat "$out/summary.json"
echo "results: $out"
exit $worst
