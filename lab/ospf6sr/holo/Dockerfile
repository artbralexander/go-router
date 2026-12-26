# Holo v0.9.0 (holod and holo-cli) with bgprouter and the tools of inside.sh.
FROM bgplab-gorouter AS go
FROM ghcr.io/holo-routing/holo-bundle@sha256:5c1f61475b1623b3eab611921f8319fb0a10492ced3f7da05e656418abb5ca4a
RUN apt-get update -qq && apt-get install -qqy --no-install-recommends iproute2 iputils-ping tcpdump jq procps nftables ethtool >/dev/null
COPY --from=go /usr/local/bin/bgprouter /usr/local/bin/bgprouter
COPY holo/holo.conf inside.sh /lab/
ENTRYPOINT ["sh", "/lab/inside.sh", "holo"]
