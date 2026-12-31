# a small server as one rents it: Debian with systemd, for the systemd section
FROM debian:13-slim
RUN apt-get update -q && apt-get install -qy --no-install-recommends systemd systemd-sysv iproute2 nftables procps && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
