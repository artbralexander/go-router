# GoBGP from Debian's package, on an image the labs keep anyway (lab/images.sh)
FROM golang:1.24
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends gobgpd >/dev/null && rm -rf /var/lib/apt/lists/*
