# freeRtr, compiled from its source at a fixed commit, on top of the lab image.
# Its OSPFv3 sends the segment routing sub-TLVs of OSPFv2 (RFC 8665) inside the extended
# LSAs. RFC 8666 has other numbers for them, and the algorithm in another place, which is 0
# here. patch.sh gives it the RFC's numbers; everything else is freeRtr's.
FROM alpine:3.21 AS jar
RUN apk add -q --no-cache openjdk21-jdk git
RUN git init -q /f && cd /f && git remote add o https://github.com/mc36/freeRtr && \
  git fetch -q --depth 1 o 9e392839980f8a7f57c4f563d1d981a37df1ec06 && git checkout -q FETCH_HEAD
COPY freertr/patch.sh /patch.sh
RUN sh /patch.sh /f/src/org/freertr/rtr/rtrOspf6area.java
RUN cd /f/src && javac -nowarn --release 21 -encoding UTF-8 -d /out -sourcepath . module-info.java org/freertr/router.java && \
  jar -c -f /rtr.jar -e org.freertr.router -C /out .

FROM bgplab-gorouter
RUN apk add -q --no-cache openjdk21-jre-headless python3 ethtool tcpdump iputils jq iproute2
COPY --from=jar /rtr.jar /rtr.jar
COPY freertr/rtr-hw.txt freertr/rtr-sw.txt inside.sh udpif.py /lab/
ENTRYPOINT ["sh", "/lab/inside.sh", "freertr"]
