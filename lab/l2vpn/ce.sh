#!/bin/sh
# ce.sh NAME ADDR4 ADDR6 [vlan PARENT VID]: a CE host in netns NAME.
# Without vlan: a veth pair, "ac-NAME" in the root namespace (the attachment
# circuit), "ce" inside. With vlan: a VLAN subinterface of PARENT moved inside.
set -e
n=$1; a4=$2; a6=$3
ip netns del $n 2>/dev/null || true
ip netns add $n
if [ "$4" = vlan ]; then
	ip link del ce-$n 2>/dev/null || true
	ip link add link $5 name ce-$n type vlan id $6
	ip link set ce-$n netns $n
	ip -n $n link set ce-$n name ce
else
	ip link del ac-$n 2>/dev/null || true
	ip link add ac-$n type veth peer name ce netns $n
	ip link set ac-$n up
fi
ip -n $n link set lo up
ip -n $n link set ce up
ip -n $n addr add $a4 dev ce
ip -n $n addr add $a6 dev ce nodad
