# The router image plus clients: curl, OpenSSL (whose s_client speaks QUIC), and the
# lab's own servers and special clients (tool.go).
FROM golang:1.24-alpine AS tool
COPY tool.go /src/tool.go
RUN CGO_ENABLED=0 go build -trimpath -o /tool /src/tool.go

FROM bgplab-gorouter
RUN apk add --no-cache bash curl openssl conntrack-tools
COPY --from=tool /tool /usr/local/bin/tool
ENTRYPOINT []
