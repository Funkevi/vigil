# Vigil detonation image. Run it ONLY through Vigil (gVisor runtime, no network,
# dropped capabilities). It contains Node.js, Python, strace and the in-sandbox
# monitor (honeytokens, fake DNS/HTTP/TLS internet, syscall tracing, filesystem diff).
FROM node:22-bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-pip python3-venv python3-cryptography strace ca-certificates curl wget \
 && rm -rf /var/lib/apt/lists/* \
 && userdel -r node \
 && useradd -m -u 1000 -s /bin/bash runner \
 && mkdir -p /work /opt/vigil

ENV NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_INPUT=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY detonate.py /opt/vigil/detonate.py
RUN chmod 0755 /opt/vigil/detonate.py
WORKDIR /work
ENTRYPOINT ["python3", "/opt/vigil/detonate.py"]
