# The QA image: the router with the endpoints' tools (an ISP's DHCPv4, DHCPv6-PD, RA and
# DNS servers, and clients). Build the lab image first:
#   docker compose build gorouter && docker build -t bgplab-qa lab/scenarios
# The packages come before the router, so that a new router does not download them again;
# lab/images.sh keeps the image of the tools stage for daemons that have no network.
# The first line of packages is the router's own (the Dockerfile at the top;
# TestLabImagePackages compares them).
ARG TOOLS=tools
FROM bgplab-gorouter AS router

FROM alpine:3.21 AS tools
RUN apk add --no-cache iproute2 iputils tcpdump nftables ppp-pppoe ppp-l2tp ppp-radius rp-pppoe openssh-client-default busybox-extras \
  bash dnsmasq kea-dhcp4 kea-dhcp6 socat bind-tools ndisc6 netcat-openbsd curl conntrack-tools jq net-snmp-tools

FROM ${TOOLS}
COPY --from=router /usr/local/bin/ /usr/local/bin/
ENTRYPOINT []
