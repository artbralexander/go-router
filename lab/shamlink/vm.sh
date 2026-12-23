#!/bin/bash
# The sham link lab over MPLS (LDP transport, VPNv4 and VPNv6) in the VM image, whose kernel
# forwards MPLS. It uses the VM of lab/interas/run.sh and takes its options (--keep, --src
# DIR, --shell). Run it in your private Docker daemon, from a copy of this repository:
#   bash lab/shamlink/vm.sh
here=$(cd "$(dirname "$0")" && pwd)
SCRIPTS="$here/vm" WORK=${WORK:-$here/../../vm/stage/interas} exec bash "$here/../interas/run.sh" "$@" mpls
