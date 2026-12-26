# Blurex hardened runtime image.
#
# Blurex is Python standard-library only: no pip install, no network
# access at build or run time beyond pulling the base image, which
# keeps the image small and reproducible in air-gapped mirrors.
# Build from the repository root:
#   docker build -f deploy/Dockerfile -t blurex:1.0.0 .
# In production, pin the base image by digest (python:3.12-slim@sha256:...)
# from your own registry mirror and sign the resulting image.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    PIP_NO_CACHE_DIR=1

# Dedicated non-root identity; the process never needs privileges
# (it listens on 8080, above the privileged range).
RUN groupadd --gid 10001 blurex \
    && useradd --uid 10001 --gid 10001 --no-create-home \
        --shell /usr/sbin/nologin blurex \
    && mkdir -p /app /data \
    && chown -R 10001:10001 /app /data

WORKDIR /app
COPY --chown=10001:10001 src/blurex /app/src/blurex

USER 10001:10001
EXPOSE 8080
# Only the ban store is writable state; mount a volume here and run
# the root filesystem read-only (see docker-compose.yml / k8s).
VOLUME ["/data"]

# TCP liveness only: Blurex has no dedicated health endpoint, and an
# HTTP probe would be proxied to the origin, conflating origin health
# with shield health. This proves the listener accepts connections.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python3", "-c", "import socket; socket.create_connection(('127.0.0.1', 8080), 2).close()"]

ENTRYPOINT ["python3", "-m", "blurex", "waf", \
            "--listen", "0.0.0.0:8080", \
            "--ban-file", "/data/blurex-bans.json"]
# Override --upstream (and optionally --mode) per deployment. The
# deterministic WAF core needs no model endpoint or API key.
CMD ["--upstream", "origin:8000", "--mode", "enforcement"]
