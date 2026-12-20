#!/bin/bash
# Run on the private daemon after docker compose build in the repository root.
# FRR (AS 65002) - bgprouter (AS 65001) - FRR2 (AS 65003): labeled unicast both ways, and
# routes passed on to FRR2 with bgprouter's own labels (LU transit, inter-AS option B for
# VPNv4 and VPNv6, IPv4-mapped next hops for IPv6 over the IPv4 session). FRR prints
# IPv4-mapped next hops in hex: ::ffff:a62:2902 is ::ffff:10.98.41.2.
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
docker compose up -d --force-recreate
trap 'docker compose down' EXIT
go_cli() { docker compose exec -T go bgprouter cli -c "$1"; }
frr_cli() { docker compose exec -T frr vtysh -c "$1"; }
frr2_cli() { docker compose exec -T frr2 vtysh -c "$1"; }
pass=0 fail=0
wait_for() { # SECONDS NAME CMD
  local end=$((SECONDS + $1))
  while ((SECONDS < end)); do
    if eval "$3" >/dev/null 2>&1; then echo "PASS $2"; pass=$((pass+1)); return; fi
    sleep 1
  done
  echo "FAIL $2"; echo "    $3"; fail=$((fail+1))
}
# go_in PREFIX FAMILY-COMMAND: bgprouter's own (In) label for PREFIX
go_in() { go_cli "$1" | awk -v p="$2" '$1 == p {split($3, a, "/"); print a[1]; exit}'; }
wait_for 60 "IPv4 and IPv6 labeled unicast in both directions" "go_cli 'show ip bgp 198.51.100.0/24' | grep -q 'Label: 3' && go_cli 'show bgp ipv6 unicast 2001:db8:2::/48' | grep -q 'Label: 3' && frr_cli 'show bgp ipv4 labeled-unicast' | grep -Fq '192.0.2.0/24' && frr_cli 'show bgp ipv6 labeled-unicast' | grep -Fq '2001:db8:1::/48'"
wait_for 30 "FRR gets explicit null for our own IPv4 route" "frr_cli 'show bgp ipv4 labeled-unicast 192.0.2.0/24' | grep -q 'Remote label: 0'"
wait_for 30 "FRR2 gets implicit null for our own IPv4 route" "frr2_cli 'show bgp ipv4 labeled-unicast 192.0.2.0/24' | grep -q 'Remote label: 3'"
wait_for 30 "LU transit: FRR's route reaches FRR2" "frr2_cli 'show bgp ipv4 labeled-unicast' | grep -Fq '198.51.100.0/24'"
L=$(go_in 'show bgp ipv4 unicast labels' 198.51.100.0/24)
wait_for 1 "LU transit: a label of our own for 198.51.100.0/24 ($L)" "[[ \$L =~ ^[0-9]+\$ ]] && ((L >= 16))"
wait_for 30 "LU transit: FRR2 has it with our label and next hop" "frr2_cli 'show bgp ipv4 labeled-unicast 198.51.100.0/24' | grep -q 'Remote label: $L' && frr2_cli 'show bgp ipv4 labeled-unicast 198.51.100.0/24' | grep -q '10.98.41.2 from'"
wait_for 5 "the label table lists the swap (not installed: no kernel MPLS here)" "go_cli 'show mpls forwarding-table' | grep -E '^$L ' | grep -q '198.51.100.0/24'"
wait_for 30 "6PE: FRR2 gets FRR's IPv6 route with an IPv4-mapped next hop and our label" "frr2_cli 'show bgp ipv6 labeled-unicast 2001:db8:2::/48' | grep -q '::ffff:a62:2902' && ! frr2_cli 'show bgp ipv6 labeled-unicast 2001:db8:2::/48' | grep -q 'Remote label: 3$'"
wait_for 30 "option B: FRR2 gets the VPNv4 route with our label, not 2000" "frr2_cli 'show bgp ipv4 vpn 203.0.113.0/24' | grep -E 'Remote label: [0-9]+' | grep -vq 'Remote label: 2000'"
V=$(go_in 'show bgp vpnv4 unicast all labels' 203.0.113.0/24)
wait_for 5 "option B: In $V / Out 2000 in show bgp vpnv4 unicast all labels" "go_cli 'show bgp vpnv4 unicast all labels' | grep -E '^ *203.0.113.0/24' | grep -q '$V/2000' && frr2_cli 'show bgp ipv4 vpn 203.0.113.0/24' | grep -q 'Remote label: $V'"
wait_for 30 "option B: FRR2 gets the VPNv6 route with our label and an IPv4-mapped next hop" "frr2_cli 'show bgp ipv6 vpn 2001:db8:77::/48' | grep -q '::ffff:a62:2902' && frr2_cli 'show bgp ipv6 vpn 2001:db8:77::/48' | grep -E 'Remote label: [0-9]+' | grep -vq 'Remote label: 2001'"
docker compose exec -T frr vtysh -c 'configure terminal' -c 'router bgp 65002' -c 'neighbor 10.98.41.2 shutdown' >/dev/null 2>&1
wait_for 30 "FRR's session down: FRR2 loses the routes, our labels $V and $L are released" "! frr2_cli 'show bgp ipv4 vpn' | grep -q 203.0.113.0 && ! frr2_cli 'show bgp ipv4 labeled-unicast' | grep -q 198.51.100.0 && ! go_cli 'show mpls label table' | grep -qE '^ *($V|$L) '"
echo "passed: $pass  failed: $fail"
((fail == 0)) || { docker compose logs --tail 20 go; exit 1; }
