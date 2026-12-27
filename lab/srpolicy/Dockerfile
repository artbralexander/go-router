# ExaBGP's development branch: no release has the RFC 9830 form of SR policies yet
FROM alpine:3.25
RUN apk add -q --no-cache python3
ADD https://github.com/Exa-Networks/exabgp.git#0c8883e95c34128396e9781e57022ad9c18889fb /exabgp
RUN printf '#!/bin/sh\nexec cat >> /tmp/received\n' > /reader.sh && chmod +x /reader.sh
ENV PYTHONPATH=/exabgp/src exabgp_daemon_user=root
ENTRYPOINT ["python3", "-m", "exabgp"]
