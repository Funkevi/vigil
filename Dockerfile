# syntax=docker/dockerfile:1.7
# Vigil web app + API.   docker compose up -d   (see README → Deploy)

# ---- 1. build the web UI -------------------------------------------------------------------
FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
# --ignore-scripts: never run dependency install hooks in the build (Vigil practises what it preaches)
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web/ ./
RUN npm run build

# ---- 2. runtime ----------------------------------------------------------------------------
FROM python:3.12-slim-bookworm
ARG TARGETARCH
ARG DOCKER_CLI_VERSION=27.5.1
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    VIGIL_DATA_DIR=/data VIGIL_SANDBOX_IMAGE=vigil-sandbox:latest \
    HOME=/data/home XDG_CACHE_HOME=/data/cache XDG_DATA_HOME=/data/xdg

# docker CLI only (no daemon): used for sandbox detonation when the host's Docker socket is mounted
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl tini \
 && arch="$( [ "$TARGETARCH" = "arm64" ] && echo aarch64 || echo x86_64 )" \
 && curl -fsSL "https://download.docker.com/linux/static/stable/${arch}/docker-${DOCKER_CLI_VERSION}.tgz" \
    | tar -xz -C /usr/local/bin --strip-components=1 docker/docker \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY vigil/ vigil/
COPY sandbox/ sandbox/
COPY eval/ eval/
RUN pip install -e . && useradd --create-home --uid 10001 vigil && mkdir -p /data && chown vigil /data
COPY --from=web /web/dist web/dist

USER vigil
EXPOSE 8000
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)"
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["vigil", "serve", "--host", "0.0.0.0", "--port", "8000"]
