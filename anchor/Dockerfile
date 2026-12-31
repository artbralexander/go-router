# The small anchor of a WireGuard mesh (docs/wg-anchor.md): the static program, ip and nft, and
# no shell (the package nftables brings one for a start script that is not used here). The build context is anchor/out, which anchor/build.sh fills. Nothing of the
# target platform runs here, so an ARM64 image needs no emulation.
FROM --platform=$BUILDPLATFORM alpine:3.25 AS files
ARG TARGETARCH
RUN case $TARGETARCH in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) echo "no $TARGETARCH"; exit 1 ;; esac && \
  mkdir -p /root-fs/etc/apk && cp /etc/apk/repositories /root-fs/etc/apk/ && \
  apk --arch $arch --root /root-fs --keys-dir /usr/share/apk/keys/$arch --initdb --no-cache --no-scripts add \
    alpine-baselayout-data ca-certificates-bundle iproute2-minimal nftables && \
  rm /root-fs/bin/busybox /root-fs/bin/sh && \
  rm -rf /root-fs/var/cache /root-fs/etc/apk/cache && \
  mkdir -p /root-fs/run /root-fs/proc /root-fs/sys /root-fs/dev && install -d -m 1777 /root-fs/tmp && install -d -m 755 /root-fs/etc/bgprouter
COPY bgprouter-linux-$TARGETARCH /root-fs/usr/local/bin/bgprouter
RUN chmod 755 /root-fs/usr/local/bin/bgprouter

FROM scratch
COPY --from=files /root-fs/ /
ENV PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
VOLUME /etc/bgprouter
# 52000-52063 only with "relay" in its configuration
EXPOSE 51819/udp 51820/udp 52000-52063/udp
# fails when no site can enroll: certificate, ports, tunnel. Not when no site is there.
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 CMD ["bgprouter", "anchor", "health"]
ENTRYPOINT ["bgprouter"]
CMD ["anchor"]
