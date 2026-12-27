# FRR and bgprouter in one image, for the namespaces of vm/test.sh. verify.sh builds it.
FROM quay.io/frrouting/frr:10.2.1
RUN apk add --no-cache iproute2 iputils tcpdump jq nftables ethtool bash procps
COPY --from=bgplab-gorouter /usr/local/bin/bgprouter /usr/local/bin/bgprouter
COPY vm/test.sh /sr/test.sh
ENTRYPOINT ["/bin/sh", "/sr/test.sh", "control"]
