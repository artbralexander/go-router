# The AAA lab's image: the router image plus OpenSSH, FreeRADIUS (a real RADIUS server)
# and the package's test binary, whose TestAAALabServer is the TACACS+ server.
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY webui ./webui
COPY lab ./lab
COPY vm/config.json ./vm/config.json
COPY testdata ./testdata
RUN CGO_ENABLED=0 go test -c -o /aaatest .

FROM bgplab-gorouter
RUN apk add --no-cache openssh-server openssh-client freeradius freeradius-utils curl
COPY --from=build /aaatest /usr/local/bin/aaatest
