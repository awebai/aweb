# syntax=docker/dockerfile:1
# The mailbox verifier built from this checkout's source and lock, as the
# own-servers compose file builds it (server/docker-compose.people.yml).
# Context: the repository root.

ARG UV_VERSION=0.9.22

FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv

FROM python:3.12-slim AS builder

COPY --from=uv /uv /usr/local/bin/uv

ENV UV_HTTP_TIMEOUT=300 UV_CONCURRENT_DOWNLOADS=4

WORKDIR /app

COPY awid/pyproject.toml awid/uv.lock awid/README.md ./awid/
COPY mailbox-verifier/pyproject.toml mailbox-verifier/uv.lock mailbox-verifier/README.md ./mailbox-verifier/
COPY awid/src ./awid/src
COPY mailbox-verifier/src ./mailbox-verifier/src
RUN cd mailbox-verifier && uv sync --frozen --no-dev

FROM python:3.12-slim AS runtime

RUN groupadd --system --gid 1001 verifier \
    && useradd --system --uid 1001 --gid 1001 --create-home verifier \
    && mkdir -p /var/lib/aweb-mailbox-verifier \
    && chown 1001:1001 /var/lib/aweb-mailbox-verifier \
    && chmod 0700 /var/lib/aweb-mailbox-verifier

WORKDIR /app

COPY --from=builder --chown=1001:1001 /app/awid /app/awid
COPY --from=builder --chown=1001:1001 /app/mailbox-verifier /app/mailbox-verifier

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

USER 1001:1001

# The verifier's own statement key and challenges.
VOLUME ["/var/lib/aweb-mailbox-verifier"]
EXPOSE 8090

ENTRYPOINT ["/app/mailbox-verifier/.venv/bin/aweb-mailbox-verifier", "--state", "/var/lib/aweb-mailbox-verifier/state"]
