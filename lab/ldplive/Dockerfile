# FRR and bgprouter in one image, for the namespaces of inside.sh. verify.sh builds it.
FROM quay.io/frrouting/frr:10.2.1
RUN apk add --no-cache bash iproute2 iputils tcpdump jq nftables
COPY --from=bgplab-gorouter /usr/local/bin/bgprouter /usr/local/bin/bgprouter
COPY inside.sh /lab/inside.sh
ENTRYPOINT ["/bin/bash", "/lab/inside.sh"]
