# bgprouter, FRR, babeld and BIRD in one image, for the namespaces of inside.sh. verify.sh builds it.
FROM quay.io/frrouting/frr:10.2.1
RUN apk add --no-cache iproute2 iputils nftables babeld bird netcat-openbsd
COPY --from=bgplab-gorouter /usr/local/bin/bgprouter /usr/local/bin/bgprouter
COPY inside.sh /lab/
ENTRYPOINT ["/bin/bash", "/lab/inside.sh"]
