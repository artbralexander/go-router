# GoBGP's release: the CLI of the version Debian packages (3.36) panics when it prints a prefix
FROM alpine:3.21
ADD --checksum=sha256:d8c13378acab82f2c962b1dc865b431f0c3f111cd027099f3b8da3f0a5ec6e8c https://github.com/osrg/gobgp/releases/download/v4.12.0/gobgp_4.12.0_linux_amd64.tar.gz /gobgp.tar.gz
RUN tar xzf /gobgp.tar.gz -C /usr/local/bin gobgp gobgpd && rm /gobgp.tar.gz
