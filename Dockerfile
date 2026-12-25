# RUNTIME and the runtime stage: lab/images.sh keeps the image of that stage, packages
# installed, and passes it here, so that a lab build needs no download.
ARG RUNTIME=runtime
# The stage that must succeed before there is an image: go vet and go test. Only lab/test.sh
# passes another one (code): it runs the tests itself, beside the lab, and fails with them.
ARG TESTED=tests

# ---- build and unit tests, side by side ----
FROM golang:1.24-alpine AS code
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY webui ./webui

FROM code AS build
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /bgprouter .

FROM code AS tests
COPY lab ./lab
COPY vm/config.json ./vm/config.json
COPY testdata ./testdata
RUN go vet ./... && CGO_ENABLED=0 go test -timeout 30m ./...

FROM ${TESTED} AS checked

FROM build AS binary
COPY --from=checked /src/go.mod /checked

# ---- runtime ----
FROM alpine:3.21 AS runtime
RUN apk add --no-cache iproute2 iputils tcpdump nftables ppp-pppoe ppp-l2tp ppp-radius rp-pppoe openssh-client-default busybox-extras

FROM ${RUNTIME}
COPY --from=binary /bgprouter /usr/local/bin/bgprouter
COPY lab/gorouter-start.sh /usr/local/bin/gorouter-start
RUN chmod +x /usr/local/bin/gorouter-start
ENTRYPOINT ["/usr/local/bin/gorouter-start"]
