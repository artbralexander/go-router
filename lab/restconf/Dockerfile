# The RESTCONF lab's image: the router image plus clients that share no code with it.
# libyang and pyang check YANG, Telegraf's cisco_telemetry_mdt receives gRPC dial-out. The published modules come
# from the IETF's repository; the router does not have their texts.
FROM telegraf:1.32-alpine AS telegraf

FROM bgplab-gorouter
RUN apk add --no-cache curl python3 py3-pip libyang openssl
RUN pip install --break-system-packages -q pyang
COPY --from=telegraf /usr/bin/telegraf /usr/bin/telegraf
RUN mkdir -p /yang && cd /yang && \
	for m in ietf-interfaces@2018-02-20 ietf-ip@2018-02-22 ietf-routing@2018-03-13 \
		ietf-ipv4-unicast-routing@2018-03-13 ietf-ipv6-unicast-routing@2018-03-13 \
		ietf-ipv6-router-advertisements@2018-03-13 ietf-system@2014-08-06 iana-crypt-hash@2014-08-06 \
		ietf-netconf-acm@2018-02-14 ietf-yang-types@2013-07-15 ietf-inet-types@2013-07-15 \
		ietf-restconf-monitoring@2017-01-26 ietf-yang-library@2019-01-04 ietf-datastores@2018-02-14 \
		iana-if-type@2014-05-08 ietf-restconf@2017-01-26; do \
		curl -fsSL -o $m.yang https://raw.githubusercontent.com/YangModels/yang/main/standard/ietf/RFC/$m.yang || \
		curl -fsSL -o $m.yang https://raw.githubusercontent.com/YangModels/yang/main/standard/iana/$m.yang || exit 1; \
	done
