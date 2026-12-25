#!/bin/sh
# The Go tests that need root and a kernel (netlink, nftables, and above all the eBPF programs:
# each release of Linux has another verifier), run on the kernel of the VM image:
#   bash lab/test.sh vmkernel:go        (SCRIPT=kernel/gotests.sh bash lab/qos-vm.sh)
# lab/qos-vm.sh puts the compiled tests beside this file.
echo "kernel $(uname -r)"
for m in mpls_router mpls_iptunnel vrf vxlan veth dummy ifb bridge bonding macvlan ip_gre ip6_gre sit xfrm_interface wireguard macsec l2tp_eth l2tp_ip l2tp_ip6 l2tp_ppp nf_conntrack nf_tables sch_ingress cls_bpf tcp_md5; do modprobe -q $m; done
mount | grep -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
mkdir -p /tmp/t && cd /tmp/t
FLOW_KERNEL=1 GRE_KERNEL=1 KEYS_KERNEL=1 FHRP_KERNEL=1 MPLS_DATAPLANE=1 /mnt/bgprouter.test -test.count=1 -test.v -test.timeout 25m \
  -test.run 'Kernel|Linux|Root|BPF|LANGuard|XDP|WG|FIBWatch|Sockopt|FlowSpec|SockFD|NAT64|L2VPN|MPLSDataplane' >/tmp/go.out 2>&1
rc=$?
sed -n 's/^--- PASS: /  PASS /p; s/^--- FAIL: /  FAIL /p; s/^--- SKIP: /  SKIP /p' /tmp/go.out
if [ $rc -ne 0 ]; then
  grep -q '^--- FAIL' /tmp/go.out || echo "  FAIL the tests ended early"
  grep -vE '^(=== |--- PASS|--- SKIP|time=)' /tmp/go.out | cut -c1-600 | tail -n 150
fi
