# freeRtr (github.com/mc36/freeRtr), a router written in Java, built from one commit: the
# published rtr.jar changes every few days, so no checksum could be pinned for it.
FROM debian:13-slim AS build
RUN apt-get update -qq && apt-get install -qq -y --no-install-recommends ca-certificates curl gcc libc6-dev openjdk-21-jdk-headless >/dev/null
ARG COMMIT=9e392839980f8a7f57c4f563d1d981a37df1ec06
ARG SUM=8ef0bbe916717f3007d3504e7d011955d4481e60607f51befb9c32cf13faa48f
RUN curl -fsSL -o /src.tgz https://codeload.github.com/mc36/freeRtr/tar.gz/$COMMIT && echo "$SUM  /src.tgz" | sha256sum -c - && mkdir /src && tar xzf /src.tgz -C /src --strip-components=1
RUN cd /src/src && mkdir -p ../binOut && javac -nowarn -d ../binOut -sourcepath ./ org/freertr/router.java >/dev/null 2>&1 && \
    jar cfm /rtr.jar manifest.txt -C ../binOut . && gcc -O2 -pthread -o /rawInt ../misc/iface/rawInt.c

FROM debian:13-slim
RUN apt-get update -qq && apt-get install -qq -y --no-install-recommends openjdk-21-jre-headless iproute2 netcat-openbsd tcpdump >/dev/null
COPY --from=build /rtr.jar /rawInt /
