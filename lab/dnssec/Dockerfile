# The DNSSEC lab image: the QA scenario image plus BIND 9, used only as a test
# authoritative server and zone signer (dnssec-keygen, dnssec-signzone).
#   docker compose build gorouter && docker build -t bgplab-qa lab/scenarios
FROM bgplab-qa
RUN apk add --no-cache bind bind-dnssec-tools
