# dot1ag-utils is the other implementation of IEEE 802.1ag: loopback, linktrace and
# continuity checks from a host. No distribution has a package of it.
FROM alpine:3.21 AS dot1ag
RUN apk add --no-cache git build-base autoconf automake libpcap-dev linux-headers
RUN git clone -q https://github.com/vnrick/dot1ag-utils.git /src && cd /src \
 && git checkout -q 01a24e5de960318c4cc8a97212cc33b38d19e3e2 \
 && autoreconf -fi && ./configure && make CFLAGS=-O2 LIBS=-lpcap

FROM bgplab-gorouter
RUN apk add --no-cache tshark python3 libpcap iproute2-tc
COPY --from=dot1ag /src/src/ethping /src/src/ethtrace /src/src/dot1agd /src/src/dot1ag_ccd /usr/local/bin/
