# The QA scenario image: the lab router image plus the endpoints' tools (an ISP's
# DHCPv4, DHCPv6-PD, RA and DNS servers, and clients). Build the lab image first:
#   docker compose build gorouter && docker build -t bgplab-qa lab/scenarios
FROM bgplab-gorouter
RUN apk add --no-cache bash dnsmasq kea-dhcp4 kea-dhcp6 socat bind-tools ndisc6 netcat-openbsd curl conntrack-tools tcpdump jq net-snmp-tools
ENTRYPOINT []
