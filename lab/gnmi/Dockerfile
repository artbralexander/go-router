# The gNMI lab's image: the RESTCONF lab's (router, libyang, published modules) plus gnmic,
# OpenConfig's command line client.
FROM bgplab-restconf
RUN mkdir /tmp/g && cd /tmp/g && \
	curl -fsSL -o g.tgz https://github.com/openconfig/gnmic/releases/download/v0.50.0/gnmic_0.50.0_Linux_x86_64.tar.gz && \
	echo "86b39675a0677f5a7ff6ed235630bd0f914c47d6181f0c0802f174134e44319e  g.tgz" | sha256sum -c && \
	tar xzf g.tgz gnmic && install -m 755 gnmic /usr/local/bin/gnmic && rm -r /tmp/g
