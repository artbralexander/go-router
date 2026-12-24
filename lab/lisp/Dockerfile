# The peers of lab/lisp: Open Overlay Router and lispers.net, both Apache-2.0, built from
# pinned source beside bgprouter.
FROM bgplab-gorouter AS router

FROM ubuntu:24.04 AS oor
ARG OOR=16cb944b8779408a4c1f57de1dff10bdcd5a1b13
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      ca-certificates curl build-essential libconfuse-dev gengetopt libcap2-bin libzmq3-dev libxml2-dev >/dev/null
RUN curl -fsSL -o /oor.tgz https://github.com/OpenOverlayRouter/oor/archive/$OOR.tar.gz \
 && echo "5ec3232d2842e29dfa2c992ec7e2fb7a906fb630be7914d00badde6e89912879  /oor.tgz" | sha256sum -c - \
 && mkdir /src && tar xzf /oor.tgz -C /src --strip-components=1 \
 && make -C /src/oor CFLAGS="-O1 -w -fcommon -std=gnu89 -I/usr/include/libxml2 -D_GNU_SOURCE" >/tmp/make.log 2>&1 || { tail -40 /tmp/make.log; exit 1; }

FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      ca-certificates curl iproute2 iputils-ping iptables nftables tcpdump tcsh sudo procps net-tools netcat-openbsd iperf3 ethtool \
      libconfuse2 libzmq5 libxml2 libcap2 gcc libc-dev python3 python3-dev python3-pip libpcap-dev libffi-dev >/dev/null \
 && ln -s /usr/bin/python3 /usr/bin/python \
 && CFLAGS="-Wno-error=int-conversion" pip3 install -q --break-system-packages cheroot==10.0.1 bottle==0.13.2 netifaces==0.11.0 pcapy-ng==1.0.9 \
      requests==2.32.3 setuptools==75.6.0 geopy==2.4.1 ecdsa==0.19.0 pycryptodome==3.21.0 future==1.0.0 distro==1.9.0 curve25519-donna==1.3 \
 && rm -rf /var/lib/apt/lists/*
ARG LISPERS=72e5cdda0c66801324fd86f777e23cd17fe3b252
COPY lispers.sums /lispers/
RUN cd /lispers && while read -r _ f; do curl -fsSL -o "$f" "https://raw.githubusercontent.com/farinacci/lispers.net/$LISPERS/lisp/$f" || exit 1; done <lispers.sums \
 && sha256sum -c --quiet lispers.sums && python3 -m compileall -b -q . && rm -f ./*.py && cp lisp-cert.pem.default lisp-cert.pem
COPY --from=oor /src/oor/oor /usr/local/bin/oor
COPY --from=router /usr/local/bin/bgprouter /usr/local/bin/bgprouter
