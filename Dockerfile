# RUNTIME and the runtime stage: lab/images.sh keeps the image of that stage, packages
# installed, and passes it here, so that a lab build needs no download.
ARG RUNTIME=runtime

# ---- build & unit test ----
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY webui ./webui
COPY lab ./lab
COPY vm/config.json ./vm/config.json
COPY testdata ./testdata
RUN go vet ./... && CGO_ENABLED=0 go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /bgprouter .

# ---- runtime ----
FROM alpine:3.21 AS runtime
RUN apk add --no-cache iproute2 iputils tcpdump nftables ppp-pppoe rp-pppoe openssh-client-default busybox-extras

FROM ${RUNTIME}
COPY --from=build /bgprouter /usr/local/bin/bgprouter
COPY lab/gorouter-start.sh /usr/local/bin/gorouter-start
RUN chmod +x /usr/local/bin/gorouter-start
ENTRYPOINT ["/usr/local/bin/gorouter-start"]
