# pimbd (github.com/Oryon/pimbd), a PIM BIDIR implementation, built for the FRR image that
# lab/multicast runs in. /out has what goes there.
ARG FRR=quay.io/frrouting/frr:10.2.1
FROM ${FRR}
RUN apk add -q --no-cache cmake make gcc musl-dev linux-headers json-c-dev curl
ARG PIMBD=dbf4e5913b06e3160f506df15e6a047a403a5f21 PIMBD_SUM=9ab30c50682aeb77bba58675b4dc6b4bd867f1321034f9b1a85f76b32ef5352d
ARG UBOX=e88d816d6e462180f0337565e04e36be58a63309 UBOX_SUM=1b20298600a77cf6ea39eebf69862512e27248b473cd8e3c6ff76465bbb09448
RUN curl -fsSL -o /p.tgz https://codeload.github.com/Oryon/pimbd/tar.gz/$PIMBD && curl -fsSL -o /u.tgz https://codeload.github.com/openwrt/libubox/tar.gz/$UBOX && \
    echo "$PIMBD_SUM  /p.tgz" | sha256sum -c - && echo "$UBOX_SUM  /u.tgz" | sha256sum -c - && \
    mkdir -p /src/libubox && tar xzf /p.tgz -C /src --strip-components=1 && tar xzf /u.tgz -C /src/libubox --strip-components=1
# pimbd drops a Hello with an option it does not know, and it does not know LAN Prune Delay, which
# bgprouter sends as RFC 7761 says. The RFC wants unknown options skipped: so does this build.
RUN sed -i '/PIM_DROP(i, src, "Unknown option %d"/d' /src/src/pim_neigh.c && ! grep -q 'Unknown option' /src/src/pim_neigh.c
RUN cd /src && cmake . -DL_LEVEL=7 -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DCMAKE_C_FLAGS="-fcommon -w -DJSONC -I/usr/include/json-c" >/dev/null && make && \
    mkdir -p /out/usr/sbin /out/usr/lib && cp pimbd /out/usr/sbin/ && cp generic/pimbc.sh /out/usr/sbin/pimbc && chmod +x /out/usr/sbin/pimbc && \
    ln -s pimbd /out/usr/sbin/pimb-ipc && cp -L /usr/lib/libjson-c.so.5 /out/usr/lib/
