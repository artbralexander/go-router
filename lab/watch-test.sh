#!/usr/bin/env bash
# Tests lab/watch.sh without a lab: `docker` is a function that answers from a file per
# question. Run by `lab/test.sh quick`.
. "$(dirname "$0")/watch.sh"
tdir=$(mktemp -d); trap 'rm -rf "$tdir"' EXIT
bad=0
is() { if [ "$2" = "$3" ]; then echo "  PASS  watch.sh: $1"; else echo "  FAIL  watch.sh: $1: got '$2', want '$3'"; bad=1; fi; }
# starting: how many more seconds the daemons take to answer
starting=0
sleep() { starting=$((starting > 0 ? starting - 1 : 0)); }
docker() {
  case "$*" in
    *vtysh*) [ "$starting" -gt 0 ] && return 1 ;;
  esac
  case "$*" in
    *"show bgp neighbor"*) cat "$tdir/neighbor" ;;
    *"show bgp nexthop"*) cat "$tdir/nexthop" ;;
    *"show bfd peers"*) cat "$tdir/bfd" ;;
    "compose "*) echo "$*" >> "$tdir/recreated"; [ -n "$heals" ] && echo '{"10.91.1.2":{"bgpState":"Established"}}' > "$tdir/neighbor"; return 0 ;;
    inspect*working_dir*) echo /lab ;;
    inspect*config_files*) echo /lab/docker-compose.yml ;;
    inspect*service*) echo frr-bgp ;;
    logs*) printf '%s\n' '100 10:00:00 UTC: nothing ran for 900 ms (load 9)' '200 10:01:40 UTC: nothing ran for 2140 ms (load 12)' ;;
    *) return 0 ;;
  esac
}
# the state seen when the race was lost
lost() {
  echo '{"10.91.1.2":{"remoteAs":65001,"bgpState":"Idle","connectionsDropped":0}}' > "$tdir/neighbor"
  printf 'Current BGP nexthop cache:\n 10.91.4.2 valid [IGP metric 0], #paths 0, peer 10.91.4.2\n' > "$tdir/nexthop"
  printf 'BFD Peers:\n' > "$tdir/bfd"
}
state() { if frr_race frr-bgp 10.91.1.2; then echo race; else echo no; fi; }
lost; is "the lost race is recognised" "$(state)" race
lost; sed -i 's/Idle/Active/' "$tdir/neighbor"; is "a neighbor that keeps trying is another failure" "$(state)" no
lost; sed -i 's/"bgpState"/"adminShutDown":true,"bgpState"/' "$tdir/neighbor"; is "a neighbor shut down by configuration is another failure" "$(state)" no
lost; echo ' 10.91.1.2 invalid, #paths 0, peer 10.91.1.2' >> "$tdir/nexthop"; is "a neighbor with a next hop entry is another failure" "$(state)" no
lost; echo '    peer 10.91.1.2 local-address 10.91.1.3' >> "$tdir/bfd"; is "a neighbor with a BFD peer is another failure" "$(state)" no
lost; : > "$tdir/nexthop"; is "a daemon that does not answer is another failure" "$(state)" no

lost; heals=1; frr_race_check frr-bgp 10.91.1.2 >/dev/null; is "a race lost once is repaired" $? 0
is "the container is recreated once, alone" "$(cat "$tdir/recreated")" "compose --project-directory /lab -f /lab/docker-compose.yml up -d --no-deps --force-recreate frr-bgp"
lost; heals=1; _frr_recreated=; starting=7; : > "$tdir/recreated"; frr_race_check frr-bgp 10.91.1.2 >/dev/null
is "daemons that do not answer yet are waited for" "$(wc -l < "$tdir/recreated" | tr -d ' ')" 1
lost; heals=; _frr_recreated=; : > "$tdir/recreated"; frr_race_check frr-bgp 10.91.1.2 > "$tdir/second"; is "a race lost twice stops the lab" $? 2
is "with the reason, after one attempt" "$(grep -c 'INFRASTRUCTURE.*not recreated twice' "$tdir/second") $(wc -l < "$tdir/recreated" | tr -d ' ')" "1 1"

_stall_c=x _stall_from=150
is "a failure is shown with the stalls of its phase only" "$(stall_report | grep '!')" "          ! 10:01:40 UTC: nothing ran for 2140 ms (load 12)"
stall_report >/dev/null; _stall_from=300; stall_report > "$tdir/none"
is "a failure without a stall says nothing" "$(cat "$tdir/none")" ""
is "the verdict counts both" "$(stall_end | grep RERUN)" "RERUN NEEDED: 1 of 2 failures came after a machine stall in their phase; the other 1 have no such excuse"
exit $bad
