# The QA scenario image plus TAYGA, an independent NAT64 as the provider's side of 464XLAT.
# Alpine has no package of it, so Debian's runs in a chroot.
#   docker compose build gorouter && docker build -t bgplab-qa lab/scenarios
FROM debian:bookworm-slim AS tayga
RUN apt-get update && apt-get install -y --no-install-recommends tayga && rm -rf /var/lib/apt/lists/*

FROM bgplab-qa
COPY --from=tayga / /tayga
