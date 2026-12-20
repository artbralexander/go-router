#!/bin/sh
# For debugging in the VM (run.sh --shell): build one scenario's topology and start its
# routers, without running checks. ". /mnt/up.sh optionB@asbr2=frr" in a root shell
# leaves the helpers (gcli, vty, ns, ...) defined.
cd /mnt
. ./lib.sh; . ./topo.sh; . ./cfg.sh; . ./routers.sh; . ./common.sh
[ -x /mnt/bgprouter ] && cp /mnt/bgprouter "$(command -v bgprouter)"
for m in mpls_router mpls_iptunnel mpls_gso vrf dummy veth 8021q; do modprobe $m 2>/dev/null; done
spec=${1:-optionA}; name=${spec%%@*}; SCEN=$spec
case $name in optionA) SC=A ;; optionB) SC=B ;; optionC) SC=C ;; bgponly) SC=O ;; esac
for r in $ROUTERS; do eval IMPL_$r=go; done
case $spec in *@*) for kv in $(echo ${spec#*@} | tr , ' '); do eval IMPL_${kv%=*}=${kv#*=}; done ;; esac
teardown_topo 2>/dev/null
build_topo
start_all
