# The NETCONF lab's image: the RESTCONF lab's (router, libyang, published modules) plus
# ncclient, the usual Python client, and the published modules only NETCONF needs.
FROM bgplab-restconf
RUN apk add --no-cache openssh-server openssh-client py3-lxml py3-paramiko
RUN pip install --break-system-packages -q ncclient
RUN cd /yang && \
	for m in ietf-netconf@2011-06-01 ietf-netconf-monitoring@2010-10-04 ietf-netconf-notifications@2012-02-06 \
		ietf-netconf-with-defaults@2011-06-01 notifications@2008-07-14; do \
		curl -fsSL -o $m.yang https://raw.githubusercontent.com/YangModels/yang/main/standard/ietf/RFC/$m.yang || \
		echo "$m is not there"; \
	done; ls ietf-netconf@*.yang ietf-netconf-monitoring@*.yang ietf-netconf-notifications@*.yang
