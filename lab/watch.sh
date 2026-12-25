#!/usr/bin/env bash
# Two causes of lab failures that say nothing about bgprouter, recognised so that a failure
# can be attributed. Neither turns a failure into a pass. Sourced by lib.sh and reconfig.sh.
#
#   stall_start CONTAINER   watch for machine stalls, with bash from that container's image
#   stall_mark              a new phase: failures are compared with the stalls from here on
#   stall_report            after a failure: prints the stalls of the phase
#   stall_end               the verdict after the totals; removes the watcher
#   frr_race_check          recreates an frr-bgp that came up unusable, at most once
#
# A stall: BFD at 3x300 ms takes a session down when the machine gives nobody the CPU for a
# second. The watcher only sleeps 50 ms at a time and reports each sleep that took over
# STALL_MS (350) ms.
_stall_c= _stall_from=0 _stall_hits=0 _stall_all=0
stall_start() {
  local img
  img=$(docker inspect -f '{{.Image}}' "$1" 2>/dev/null)
  _stall_c=lab-stall-$(docker inspect -f '{{.Id}}' "$1" 2>/dev/null | cut -c1-12)
  docker rm -f "$_stall_c" >/dev/null 2>&1
  if ! docker run -d --name "$_stall_c" --network none --entrypoint bash "$img" -c '
    mkfifo /tmp/never; exec 3<>/tmp/never
    last=${EPOCHREALTIME/./}
    while :; do
      read -r -t 0.05 _ <&3
      now=${EPOCHREALTIME/./}; ms=$(( (now - last) / 1000 )); last=$now
      if [ $ms -gt '"${STALL_MS:-350}"' ]; then
        read -r load _ < /proc/loadavg
        TZ=UTC printf "%d %(%H:%M:%S)T UTC: nothing ran for %d ms (load %s)\n" $((now / 1000000)) $((now / 1000000)) $ms "$load"
      fi
    done' >/dev/null 2>&1; then
    echo "  ----  machine stalls are not watched: the watcher did not start"; _stall_c=; return 0
  fi
  stall_mark
}
stall_mark() { [ -n "$_stall_c" ] && _stall_from=$(docker exec "$_stall_c" date +%s 2>/dev/null || echo "$_stall_from"); return 0; }
# the stalls since the mark, one per line; the mark itself may be a second late
stalls() { [ -n "$_stall_c" ] && docker logs "$_stall_c" 2>/dev/null | awk -v from="$_stall_from" '$1 >= from - 1 { $1 = ""; print substr($0, 2) }'; }
stall_report() {
  [ -n "$_stall_c" ] || return 0
  _stall_all=$((_stall_all+1))
  local s; s=$(stalls)
  [ -n "$s" ] || return 0
  _stall_hits=$((_stall_hits+1))
  echo "        machine stalls in this phase, before the failure:"
  tail -n 5 <<<"$s" | sed 's/^/          ! /'
}
stall_end() {
  [ -n "$_stall_c" ] || return 0
  local n; n=$(docker logs "$_stall_c" 2>/dev/null | wc -l)
  echo "machine stalls: $n"
  [ "$_stall_hits" -gt 0 ] && echo "RERUN NEEDED: $_stall_hits of $_stall_all failures came after a machine stall in their phase; the other $((_stall_all-_stall_hits)) have no such excuse"
  stall_stop
}
stall_stop() { [ -n "$_stall_c" ] && docker rm -f "$_stall_c" >/dev/null 2>&1; _stall_c=; return 0; }

# FRR 10.2.1 can lose a race at startup: bgpd knows the neighbor, but never registered it
# with the next hop tracking (nor, therefore, with BFD). The neighbor then stays Idle for
# ever and every connection is reset; shutdown/no shutdown does not help, a new container
# does. The three signs together mean exactly this, and all are on FRR's side: a neighbor
# that is down for bgprouter's fault has an entry in the next hop cache.
frr_race() { # container neighbor: true while the container is in that state
  local o
  o=$(docker exec "$1" vtysh -c "show bgp neighbor $2 json" 2>/dev/null) || return 1
  grep -q '"bgpState":"Idle"' <<<"$o" || return 1
  grep -q '"adminShutDown":true' <<<"$o" && return 1
  o=$(docker exec "$1" vtysh -c "show bgp nexthop" 2>/dev/null) || return 1
  grep -q 'nexthop cache' <<<"$o" || return 1
  grep -qF " $2 " <<<"$o" && return 1
  o=$(docker exec "$1" vtysh -c "show bfd peers" 2>/dev/null) || return 1
  grep -q 'BFD Peers' <<<"$o" || return 1
  ! grep -q 'peer ' <<<"$o"
}
# frr_answers CONTAINER NEIGHBOR: true once every daemon that frr_race asks answers. Right after
# the container's start none does, which frr_race must not take for a healthy one.
frr_answers() {
  docker exec "$1" vtysh -c "show bgp neighbor $2 json" 2>/dev/null | grep -q '"bgpState"' &&
    docker exec "$1" vtysh -c "show bgp nexthop" 2>/dev/null | grep -q 'nexthop cache' &&
    docker exec "$1" vtysh -c "show bfd peers" 2>/dev/null | grep -q 'BFD Peers'
}
_frr_recreated=
# frr_race_check CONTAINER NEIGHBOR: call it before the first check that needs the session.
# It recreates the container once. Status 2: the race was lost again, so the lab cannot
# say anything about bgprouter; the caller must stop with that status.
frr_race_check() {
  local i
  for ((i = 0; i < 60; i++)); do frr_answers "$1" "$2" && break; sleep 1; done
  # a healthy bgpd is in this state for a moment at startup: it must last
  for ((i = 0; i < ${FRR_RACE_SECONDS:-20}; i++)); do frr_race "$1" "$2" || return 0; sleep 1; done
  if [ -n "$_frr_recreated" ]; then
    echo "INFRASTRUCTURE: $1 has lost the FRR 10.2.1 startup race again; it is not recreated twice: rerun the lab"
    return 2
  fi
  _frr_recreated=1
  echo "  ----  lab: $1 lost the FRR 10.2.1 startup race (neighbor $2 Idle, not in bgpd's next hop cache, no BFD peers, for $i s): recreating this container, once"
  local p='com.docker.compose' dir files svc f args=()
  dir=$(docker inspect -f "{{index .Config.Labels \"$p.project.working_dir\"}}" "$1")
  files=$(docker inspect -f "{{index .Config.Labels \"$p.project.config_files\"}}" "$1")
  svc=$(docker inspect -f "{{index .Config.Labels \"$p.service\"}}" "$1")
  for f in ${files//,/ }; do args+=(-f "$f"); done
  docker compose --project-directory "$dir" "${args[@]}" up -d --no-deps --force-recreate "$svc" >/dev/null 2>&1 ||
    { echo "INFRASTRUCTURE: $1 could not be recreated"; return 2; }
  frr_race_check "$1" "$2"
}
