#!/bin/sh
# VRF "blue" for the MPLS VPNv4/VPNv6 scenario: a dummy interface in the VRF
# carries the customer prefixes FRR exports as VPN routes (control plane only:
# the lab kernel has no MPLS forwarding).
set -e
ip link add blue type vrf table 1002
ip link set blue up
ip link add blue0 type dummy
ip link set blue0 master blue
ip addr add 10.210.2.1/24 dev blue0
ip -6 addr add 2001:db8:210:2::1/64 dev blue0 nodad
ip link set blue0 up
exec /sbin/tini -- /usr/lib/frr/docker-start
