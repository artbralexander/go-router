# FRR, bgprouter and Wireshark's dissector in one image, for the namespaces of vm/test.sh.
FROM quay.io/frrouting/frr:10.2.1
RUN apk add --no-cache iproute2 iputils tcpdump jq nftables tshark
COPY --from=bgplab-gorouter /usr/local/bin/bgprouter /usr/local/bin/bgprouter
COPY vm/test.sh /fa/test.sh
ENTRYPOINT ["/bin/sh", "/fa/test.sh", "control"]
