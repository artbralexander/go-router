# The MACsec lab's image: Debian, whose wpa_supplicant speaks MKA and drives the kernel's
# MACsec devices (Alpine's is built without), FreeRADIUS, and the router's program.
FROM debian:13-slim
RUN apt-get -qq update && apt-get -qqy install --no-install-recommends iproute2 iputils-ping nftables tcpdump wpasupplicant freeradius openssl python3-minimal procps >/dev/null && rm -rf /var/lib/apt/lists/*
COPY --from=bgplab-gorouter /usr/local/bin/bgprouter /usr/local/bin/bgprouter
