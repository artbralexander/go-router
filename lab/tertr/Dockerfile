# freeRtr, compiled from its source at a fixed commit (git checks the content against the
# hash; its download page has only the version of the day), on top of the lab image.
FROM alpine:3.21 AS jar
RUN apk add -q --no-cache openjdk21-jdk git
RUN git init -q /f && cd /f && git remote add o https://github.com/mc36/freeRtr && \
  git fetch -q --depth 1 o 9e392839980f8a7f57c4f563d1d981a37df1ec06 && git checkout -q FETCH_HEAD
RUN cd /f/src && javac -nowarn --release 21 -encoding UTF-8 -d /out -sourcepath . module-info.java org/freertr/router.java && \
  jar -c -f /rtr.jar -e org.freertr.router -C /out .

FROM bgplab-gorouter
RUN apk add -q --no-cache openjdk21-jre-headless python3 ethtool tcpdump iputils jq
COPY --from=jar /rtr.jar /rtr.jar
COPY rtr-hw.txt rtr-sw.txt inside.sh udpif.py /lab/
ENTRYPOINT ["sh", "/lab/inside.sh"]
