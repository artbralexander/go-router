# FRR (the customers' routers) and bgprouter (the provider's) in one image, for the
# namespaces of vm/test.sh. verify.sh builds it.
FROM quay.io/frrouting/frr:10.2.1
RUN apk add --no-cache iproute2 iputils tcpdump jq nftables
COPY --from=bgplab-gorouter /usr/local/bin/bgprouter /usr/local/bin/bgprouter
COPY vm/test.sh /shamlink/test.sh
ENTRYPOINT ["/bin/sh", "/shamlink/test.sh", "evpn"]
