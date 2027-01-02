# The router image with Suricata as the VM image has it (vm/suricata.sh: no package, no
# Python), and clients. Built with the directory vm as its context.
FROM bgplab-gorouter
RUN apk add --no-cache bash curl iperf3 conntrack-tools
COPY suricata.sh /tmp/suricata.sh
RUN sh /tmp/suricata.sh / && rm /tmp/suricata.sh
ENTRYPOINT []
