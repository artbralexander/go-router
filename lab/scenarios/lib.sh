# Shared helpers of the QA scenarios (lab/scenarios). Source it from bash.
# check NAME CMD...      PASS if CMD succeeds now, else FAIL
# wait_for SECS NAME CMD...  PASS as soon as CMD succeeds, FAIL after SECS
# refuse NAME CMD...     PASS if CMD fails (a negative check: something must NOT work)
# skip NAME WHY          SKIP, naming the missing feature
# feature NAME WHY CMD... PASS if CMD succeeds, else SKIP naming the missing feature:
#                        for behaviour the router does not have yet
# summary                prints the counts and exits non-zero on any FAIL
pass=0; fail=0; skips=0; failed=()
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); failed+=("$n"); fi; }
refuse() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  FAIL  $n"; fail=$((fail+1)); failed+=("$n"); else echo "  PASS  $n"; pass=$((pass+1)); fi; }
wait_for() {
  local t=$1 n=$2; shift 2; local end=$((SECONDS+t))
  while :; do
    if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); return 0; fi
    [ $SECONDS -ge $end ] && break; sleep 1
  done
  echo "  FAIL  $n"; fail=$((fail+1)); failed+=("$n"); return 1
}
skip() { echo "  SKIP  $1 (missing: $2)"; skips=$((skips+1)); }
feature() { local n=$1 why=$2; shift 2; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else skip "$n" "$why"; fi; }
section() { echo "== $* =="; }
summary() {
  echo
  [ ${#failed[@]} -gt 0 ] && { echo "failed checks:"; printf '  - %s\n' "${failed[@]}"; }
  echo "passed: $pass  failed: $fail  skipped: $skips"
  [ "$fail" = 0 ]
}
cli() { bgprouter cli "$@"; }
# cfg LINE...: one configure terminal session with the given lines
cfg() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; bgprouter cli "${a[@]}" -c end; }
# nsx NS CMD...: run in a network namespace
nsx() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
# veth ROUTER-IF NS: a host namespace NS behind ROUTER-IF (the host side is eth0)
veth() {
  ip netns add "$2"
  ip link add "$1" type veth peer name eth0 netns "$2"
  ip link set "$1" up
  nsx "$2" ip link set lo up
  nsx "$2" ip link set eth0 up
}
# wait_router: the daemon's API answers
wait_router() { local i; for i in $(seq 1 60); do bgprouter cli -c "show version" >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }
# kstate NS: the kernel state of namespace NS, normalised for comparison (no counters,
# indexes, MACs, link-local addresses or lifetimes; route tables named by their VRF)
kstate() {
  local R="ip netns exec $1" map
  map=$($R ip -d -j link show | jq -r '.[] | select(.linkinfo.info_kind == "vrf") | "s/table \(.linkinfo.info_data.table)\\b/table vrf:\(.ifname)/"' | tr '\n' ';')
  echo "## links"
  $R ip -d -j link show | jq -S -c '.[] | {ifname, mtu, flags: (.flags | sort), master, kind: .linkinfo.info_kind, slave: .linkinfo.info_slave_kind, vlan: .linkinfo.info_data.id}' | sort
  echo "## addresses"
  $R ip -j addr show | jq -r '.[] | .ifname as $i | .addr_info[] | select(.scope != "link") | "\($i) \(.local)/\(.prefixlen)"' | sort
  echo "## routes"
  # (an uplink's table, 1000301 to 1000307, has its gateway on-link when it was written before
  # the interface had its address; it is written again within 30 s)
  { $R ip route show table all; $R ip -6 route show table all; } | grep -vE 'fe80|^multicast|ff00::/8' |
    sed -E 's/ expires [0-9]+sec//; s/ linkdown//; s/ +$//; / table 100030[1-7] /s/ onlink//' | sed -E "${map:-s/x/x/}" | sort
  echo "## rules"
  # the kernel adds the l3mdev rule with the first VRF device and never removes it
  { $R ip rule; $R ip -6 rule; } | grep -v 'l3mdev-table' | sed -E "${map:-s/x/x/}" | sort
  echo "## nftables"
  # table by table in name order: the ruleset lists them in creation order
  # (and the chains, sets and maps of a table in name order too, for the same reason)
  $R nft list tables | sort | while read -r _ fam name; do $R nft list table "$fam" "$name"; done |
    sed -E 's/packets [0-9]+ bytes [0-9]+/packets N bytes N/g; s/ expires [0-9a-z.]+//g' |
    awk '/^table / {t++; key=""} /^\t[a-z]/ {key=$0} /^}/ {key="~"} {printf "%04d|%s|%06d|%s\n", t, key, NR, $0}' |
    LC_ALL=C sort -t'|' -k1,1 -k2,2 -k3,3n | cut -d'|' -f4- | grep -v '^$'
  echo "## sysctls"
  $R sysctl -a 2>/dev/null | grep -E '^net\.ipv4\.ip_forward|^net\.ipv[46]\.conf\.[^.]+\.(forwarding|proxy_arp|accept_ra|disable_ipv6|rp_filter) ' | sort
  echo "## listening"
  { $R ss -H -lnu; $R ss -H -lnt; } | awk '{print $1, $4}' | sort
}
