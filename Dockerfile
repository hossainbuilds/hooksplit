# syntax=docker/dockerfile:1.7
# Stage 1: Isolated wheel builder
FROM python:3.12-slim-bookworm AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build
RUN pip install --no-cache-dir "build>=1.2" "hatchling>=1.24"

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN python -m build --wheel --no-isolation --outdir /wheels

# Stage 2: Minimal non-root production runtime
FROM python:3.12-slim-bookworm AS runtime

LABEL org.opencontainers.image.title="HookSplit" \
      org.opencontainers.image.description="Self-hosted inbound webhook gateway backed by SQLite WAL" \
      org.opencontainers.image.source="https://github.com/hossainbuilds/hooksplit" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOOKSPLIT_HOST=0.0.0.0 \
    HOOKSPLIT_PORT=8787 \
    HOOKSPLIT_DB_PATH=/data/hooksplit.db

RUN groupadd --gid 10001 hooksplit \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin hooksplit \
    && mkdir -p /data \
    && chown -R hooksplit:hooksplit /data

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl \
    && rm -rf /wheels

USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8787

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8787/readyz', timeout=2); sys.exit(0 if r.status == 200 else 1)"]

ENTRYPOINT ["hooksplit"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8787", "--db", "/data/hooksplit.db"]
