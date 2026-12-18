#!/bin/bash
# Incremental equivalence: a configuration built up block by block on the running router
# must leave the kernel exactly as a fresh boot of it does, and taking it down again
# block by block must leave the kernel as a fresh boot of the base configuration does.
#
#   equiv.sh CONF   (a file under lab/scenarios, e.g. home-zones.conf)
#
# The router runs in network namespace rtr; every top-level physical interface the
# configuration names is a veth to a namespace of its own (no traffic is needed: only
# the router's own state is compared). The blocks are those of the configuration as the
# router renders it (show running-config order), applied one configure-terminal session
# each; removal goes in reverse, "no" of the block's first line, or of each line under
# an interface. Runs inside a bgplab-qa container: lab/scenarios/run.sh equiv-home.
cd "$(dirname "$0")" || exit 1
. ./lib.sh
cp "${1:?configuration file}" /tmp/final.conf; conf=/tmp/final.conf   # writable: the archive goes next to it
R="ip netns exec rtr"

ifaces=$(awk '/^interface / && $2 !~ /\./ && $2 !~ /^(Loopback|Tunnel|lo|vlan|pw-ether|wg)/ {print $2}' "$conf" | sort -u)
topo() {
  local n i=0
  ip netns add rtr; $R ip link set lo up
  $R sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  for n in $ifaces; do
    i=$((i+1)); ip netns add p$i; ip netns exec p$i ip link set lo up
    ip link add "$n" netns rtr type veth peer name eth0 netns p$i
    $R ip link set "$n" up; ip netns exec p$i ip link set eth0 up
  done
}
teardown() {
  pkill -x bgprouter; sleep 1; pkill -9 -x bgprouter 2>/dev/null
  local n; for n in $(ip netns list | awk '{print $1}'); do ip netns del "$n"; done
  sleep 1
}
boot() { $R bgprouter -config "$1" >"$2" 2>&1 & wait_router; }
settle() { sleep 6; }   # DNS rescans its listeners every 5 s

# base: what the steps start from and end at
# (the web UI's user and listener are part of it: each is refused without the other
# when applied in a session of its own)
grep -E '^(hostname|router-id|username [^ ]+ secret|ip http server) ' "$conf" >/tmp/base.conf
trap '[ "$fail" = 0 ] || { echo "---- router log"; grep -E "level=(WARN|ERROR)" /tmp/router.steps.log | tail -20; }' EXIT

section "fresh boots of the base and the final configuration"
topo
check "the base configuration boots" boot /tmp/base.conf /tmp/router.base.log
settle; kstate rtr >/tmp/state.base
teardown; topo
check "the final configuration boots" boot "$conf" /tmp/router.fresh.log
settle; kstate rtr >/tmp/state.fresh
bgprouter api /api/config/ios >/tmp/final.rendered
teardown

# blocks of the configuration file, one file each, in its order (the rendered order is
# not replayable block by block: secrets are hidden, and some definitions come after
# their users)
rm -rf /tmp/blocks; mkdir /tmp/blocks
awk 'BEGIN {n=0}
  /^ *!/ || /^end$/ || /^$/ {next}
  /^[^ ]/ {n++; f=sprintf("/tmp/blocks/%03d", n)}
  {sub(/ +!.*$/, ""); print > f}' "$conf"
nblocks=$(ls /tmp/blocks | wc -l)

section "build up: $nblocks blocks applied one at a time"
topo
boot /tmp/base.conf /tmp/router.steps.log
pid=$(pgrep -x bgprouter)
refused=0
for f in /tmp/blocks/*; do
  head1=$(head -1 "$f")
  grep -qxF "$head1" /tmp/base.conf && continue
  mapfile -t lines <"$f"
  out=$(cfg "${lines[@]}" 2>&1)
  if echo "$out" | grep '^%' | grep -vq 'differs from the saved one'; then
    refused=$((refused+1)); echo "  ....  refused: $head1: $(echo "$out" | grep '^%' | grep -v 'differs from the saved' | head -1)"
  fi
done
check "every block was accepted on its own ($refused refused)" [ "$refused" = 0 ]
check "the daemon did not restart" [ "$(pgrep -x bgprouter)" = "$pid" ]
bgprouter api /api/config/ios >/tmp/steps.rendered
if diff -u /tmp/final.rendered /tmp/steps.rendered >/tmp/rendered.diff; then
  check "the running configuration equals the final one" true
else
  check "the running configuration equals the final one (- fresh boot, + steps)" false
  grep -E '^[-+][^-+]' /tmp/rendered.diff | head -20 | sed 's/^/        /'
fi
settle; kstate rtr >/tmp/state.steps
if diff -u /tmp/state.fresh /tmp/state.steps >/tmp/state.diff; then
  check "kernel state after the build-up equals a fresh boot" true
else
  check "kernel state after the build-up equals a fresh boot (- fresh, + steps)" false
  grep -E '^[-+]' /tmp/state.diff | grep -vE '^(---|[+][+][+]) ' | head -60 | sed 's/^/        /'
fi

section "take down: the blocks removed in reverse order"
refused=0
for f in $(ls -r /tmp/blocks/*); do
  head1=$(head -1 "$f")
  grep -qxF "$head1" /tmp/base.conf && continue
  if [[ $head1 == interface\ * ]]; then
    args=("$head1")
    # the interface's own lines; deeper ones (a vrrp group's) go with theirs
    while IFS= read -r l; do args+=("no ${l# }"); done < <(tail -n +2 "$f" | grep -v '^  ' | tac)
    # subinterfaces and virtual interfaces go away entirely
    [[ $head1 == *.* || $head1 =~ ^interface\ (Tunnel|Loopback|wg|vlan|pw-ether|Port-channel) ]] && args=("no $head1")
  else
    args=("no $head1")
  fi
  out=$(cfg "${args[@]}" 2>&1)
  if echo "$out" | grep '^%' | grep -vq 'differs from the saved one'; then
    refused=$((refused+1)); echo "  ....  refused: no $head1: $(echo "$out" | grep '^%' | grep -v 'differs from the saved' | head -1)"
  fi
done
check "every removal was accepted ($refused refused)" [ "$refused" = 0 ]
check "the daemon did not restart" [ "$(pgrep -x bgprouter)" = "$pid" ]
settle; kstate rtr >/tmp/state.down
if diff -u /tmp/state.base /tmp/state.down >/tmp/state.diff2; then
  check "kernel state after the take-down equals a fresh boot of the base" true
else
  check "kernel state after the take-down equals a fresh boot of the base (- base, + after removal)" false
  grep -E '^[-+]' /tmp/state.diff2 | grep -vE '^(---|[+][+][+]) ' | head -60 | sed 's/^/        /'
fi
check "no ERROR logged during the steps" sh -c '! grep -q "level=ERROR" /tmp/router.steps.log'
teardown
summary
