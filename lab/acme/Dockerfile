# The ACME lab image: the QA scenario image plus Pebble (Let's Encrypt's test server for
# ACME clients) and BIND 9, both only as test servers.
#   docker compose build gorouter && docker build -t bgplab-qa lab/scenarios
FROM ghcr.io/letsencrypt/pebble:latest AS pebble
FROM bgplab-qa
RUN apk add --no-cache bind openssl
COPY --from=pebble /app /usr/local/bin/pebble
