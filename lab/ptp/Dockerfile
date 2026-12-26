# The PTP lab's image: linuxptp (ptp4l, pmc; Ubuntu 24.04's 4.0) and Wireshark's dissector,
# beside bgprouter.
FROM bgplab-gorouter AS router

FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      ca-certificates iproute2 iputils-ping nftables procps kmod ethtool util-linux linuxptp tshark >/dev/null && rm -rf /var/lib/apt/lists/*
COPY --from=router /usr/local/bin/bgprouter /usr/local/bin/bgprouter
