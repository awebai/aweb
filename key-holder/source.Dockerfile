# syntax=docker/dockerfile:1
# The key holder built from this checkout's source and lock, as the own-servers
# compose file builds it (server/docker-compose.people.yml). Context: the
# repository root. Dockerfile beside it is the one-container image from a
# wheelhouse.

ARG UV_VERSION=0.9.22

FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv

FROM python:3.12-slim AS builder

COPY --from=uv /uv /usr/local/bin/uv

# The approval library is pinned to a public Git commit (key-holder/pyproject.toml).
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENV UV_HTTP_TIMEOUT=300 UV_CONCURRENT_DOWNLOADS=4

WORKDIR /app

COPY awid/pyproject.toml awid/uv.lock awid/README.md ./awid/
COPY key-holder/pyproject.toml key-holder/uv.lock key-holder/README.md ./key-holder/
COPY awid/src ./awid/src
COPY key-holder/src ./key-holder/src
RUN cd key-holder && uv sync --frozen --no-dev

FROM python:3.12-slim AS runtime

RUN groupadd --system --gid 1001 keyholder \
    && useradd --system --uid 1001 --gid 1001 --create-home keyholder \
    && mkdir -p /var/lib/aweb-key-holder \
    && chown 1001:1001 /var/lib/aweb-key-holder \
    && chmod 0700 /var/lib/aweb-key-holder

WORKDIR /app

COPY --from=builder --chown=1001:1001 /app/awid /app/awid
COPY --from=builder --chown=1001:1001 /app/key-holder /app/key-holder

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

USER 1001:1001

# The organisation's keys: mount a private volume here, and only into this service.
VOLUME ["/var/lib/aweb-key-holder"]
EXPOSE 8081

ENTRYPOINT ["/app/key-holder/.venv/bin/aweb-key-holder", "--state", "/var/lib/aweb-key-holder/state"]
