# The TWAMP lab's image: perfSONAR's twping and twampd (Apache-2.0, built from pinned
# sources) and Wireshark's dissector, beside bgprouter.
FROM bgplab-gorouter AS router

FROM ubuntu:24.04 AS owamp
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      ca-certificates curl build-essential autoconf automake libtool libssl-dev libcap-dev >/dev/null
ARG I2UTIL=6c24bfe21b2fdae14c6eaa8c82b062d85514dab2
ARG OWAMP=eb28e53936b6ace2dc8be513bf58813d6a1993da
RUN curl -fsSL -o /i2util.tgz https://codeload.github.com/perfsonar/i2util/tar.gz/$I2UTIL \
 && curl -fsSL -o /owamp.tgz https://codeload.github.com/perfsonar/owamp/tar.gz/$OWAMP \
 && printf '%s\n' "3462107cdf88aa6da8642a3b15d2ba85d2d21bc02a4837ab5e062af0fae99f8a  /i2util.tgz" \
      "2e2f99c3a5b9e15febe33e47483ef622943b3f8aacd8344be055ce5d99c70b5e  /owamp.tgz" | sha256sum -c - \
 && mkdir /i /o && tar xzf /i2util.tgz -C /i --strip-components=1 && tar xzf /owamp.tgz -C /o --strip-components=1
RUN { cd /i/I2util/I2util && sh ./bootstrap && ./configure --prefix=/opt/owamp CFLAGS="-O2 -fcommon" && make && make install \
      && cd /o/owamp/owamp && sh ./bootstrap && ./configure --prefix=/opt/owamp --with-I2util=/opt/owamp CFLAGS="-O2 -fcommon" \
      && make SUBDIRS="owamp owampd owping" && make SUBDIRS="owamp owampd owping" install && ls /opt/owamp/bin/twping /opt/owamp/*bin/twampd; } >/tmp/make.log 2>&1 \
      || { tail -60 /tmp/make.log; exit 1; }

FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      ca-certificates iproute2 iputils-ping nftables netcat-openbsd procps kmod libssl3t64 libcap2 tshark >/dev/null && rm -rf /var/lib/apt/lists/*
COPY --from=owamp /opt/owamp /opt/owamp
COPY --from=router /usr/local/bin/bgprouter /usr/local/bin/bgprouter
