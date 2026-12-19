# BGP graceful restart lab: FRR 10.2.1 (the helper) and bgprouter (the restarting
# speaker) in one container, bgprouter in a network namespace. Build the lab image
# first: docker compose build gorouter
FROM bgplab-gorouter AS router
FROM quay.io/frrouting/frr:10.2.1
COPY --from=router /usr/local/bin/bgprouter /usr/local/bin/bgprouter
RUN apk add --no-cache bash iproute2 iputils jq
ENTRYPOINT []
