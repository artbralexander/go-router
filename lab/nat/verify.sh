#!/bin/bash
# NAT and connection tracking with real endpoints: overload, multi-WAN, extended
# lists with object groups, VyOS-style source rules, port forwards and ranges, hairpin, NAT66, two VRFs
# with the same inside subnet behind one WAN, a TCP connection that survives
# unrelated reconfiguration, show and clear commands,
# conntrack timeouts, route-map NAT, active FTP with the helper, checksum-neutral
# NPTv6, pool allocation options, conntrack exclusion and the TFTP server. Needs the lab image: docker compose build gorouter.
# Run it in your private Docker daemon (AGENTS.md).
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
out=$(docker run -i --rm --network none --privileged --sysctl net.ipv4.ip_forward=1 \
  --sysctl net.ipv6.conf.all.forwarding=1 --entrypoint sh bgplab-gorouter -s < inside.sh 2>&1)
echo "$out"
pass=$(echo "$out" | grep -c '  PASS'); fail=$(echo "$out" | grep -c '  FAIL')
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
