# The VPP dataplane lab image: Ubuntu with FD.io VPP, FRR for the OSPF peer, and
# bgprouter. Built from the repo root: docker build -f lab/vpp/Dockerfile -t bgplab-vpp .
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY webui ./webui
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /bgprouter . \
 && CGO_ENABLED=0 go test -c -o /vpptest .

# the ACME test server for services.sh
FROM ghcr.io/letsencrypt/pebble:latest AS pebble

FROM ubuntu:24.04
ARG VPP_VERSION=26.10-release
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      ca-certificates curl gpg iproute2 iputils-ping ethtool frr bird2 procps wireguard-tools \
      busybox dnsutils nftables netbase conntrack isc-dhcp-client socat netcat-openbsd \
      openssh-server openssh-client openssl tcpdump >/dev/null \
 && mkdir -p /etc/apt/keyrings \
 && curl -fsSL https://packagecloud.io/fdio/release/gpgkey | gpg --dearmor >/etc/apt/keyrings/fdio.gpg \
 && echo "deb [signed-by=/etc/apt/keyrings/fdio.gpg] https://packagecloud.io/fdio/release/ubuntu/ noble main" >/etc/apt/sources.list.d/fdio.list \
 && apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      vpp=$VPP_VERSION vpp-plugin-core=$VPP_VERSION vpp-crypto-engines=$VPP_VERSION libvppinfra=$VPP_VERSION >/dev/null \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /bgprouter /usr/local/bin/bgprouter
COPY --from=build /vpptest /usr/local/bin/vpptest
COPY --from=pebble /app /usr/local/bin/pebble
COPY lab/vpp/inside.sh /usr/local/bin/vpp-lab
COPY lab/vpp/home.sh /usr/local/bin/vpp-home
COPY lab/vpp/services.sh /usr/local/bin/vpp-services
COPY lab/vpp/l2.sh /usr/local/bin/vpp-l2
COPY lab/vpp/te.sh /usr/local/bin/vpp-te
COPY lab/vpp/srv6.sh /usr/local/bin/vpp-srv6
COPY lab/vpp/map.sh /usr/local/bin/vpp-map
ENTRYPOINT ["sh", "/usr/local/bin/vpp-lab"]
