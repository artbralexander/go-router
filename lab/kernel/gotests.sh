#!/bin/sh
# The Go tests that need root and a kernel (netlink, nftables, and above all the eBPF programs:
# each release of Linux has another verifier), run on the kernel of the VM image:
#   bash lab/test.sh vmkernel:go        (SCRIPT=kernel/gotests.sh bash lab/qos-vm.sh)
# lab/qos-vm.sh puts the compiled tests beside this file.
echo "kernel $(uname -r)"
for m in mpls_router mpls_iptunnel vrf vxlan veth dummy ifb bridge bonding macvlan ip_gre ip6_gre sit xfrm_interface wireguard macsec l2tp_eth l2tp_ip l2tp_ip6 l2tp_ppp nf_conntrack nf_tables sch_ingress cls_bpf tcp_md5 ip6_tunnel tunnel6 nft_ct; do modprobe -q $m; done
mount | grep -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
mkdir -p /tmp/t && cd /tmp/t
export FLOW_KERNEL=1 GRE_KERNEL=1 KEYS_KERNEL=1 SRV6_KERNEL=1 FHRP_KERNEL=1 MPLS_DATAPLANE=1
run=$(cat /mnt/run.txt 2>/dev/null) # RUN=PATTERN of qos-vm.sh
# the LabConfigs tests read the source tree, which is not here
/mnt/bgprouter.test -test.count=1 -test.v -test.timeout 25m -test.skip 'LabConfigs' \
  -test.run "${run:-Kernel|Linux|Root|BPF|LANGuard|XDP|WG|FIBWatch|Sockopt|FlowSpec|SockFD|NAT64|L2VPN|MPLSDataplane}" >/tmp/go.out 2>&1
rc=$?
sed -n 's/^--- PASS: /  PASS /p; s/^--- FAIL: /  FAIL /p; s/^--- SKIP: /  SKIP /p' /tmp/go.out
if [ $rc -ne 0 ]; then
  bad=$(sed -n 's/^--- FAIL: \([A-Za-z0-9_]*\).*/\1/p' /tmp/go.out)
  [ -n "$bad" ] || { echo "  FAIL the tests ended early"; tail -n 100 /tmp/go.out | cut -c1-600; }
  for t in $bad; do
    echo "-- $t failed; three more times, alone:"
    /mnt/bgprouter.test -test.count=3 -test.v -test.run "^$t\$" 2>&1 | grep -v ' INFO ' | cut -c1-600 | tail -n 60
    echo "-- the first time:"
    grep -B 40 "^--- FAIL: $t " /tmp/go.out | grep -v ' INFO ' | cut -c1-600
  done
fi
