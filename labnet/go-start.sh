#!/bin/sh
# Loopback addresses, then run the router from a writable copy of its configuration.
for a in $LO_ADDRS; do ip addr add "$a" dev lo 2>/dev/null; done
mkdir -p /var/lib/bgprouter
cp /etc/bgprouter/config.json /var/lib/bgprouter/config.json
exec bgprouter -config /var/lib/bgprouter/config.json "$@"
