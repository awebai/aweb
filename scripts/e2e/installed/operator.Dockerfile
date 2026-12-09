# The operator's machine for the self-hosted key holder and mailbox verifier: the candidate's own source for
# key-holder/, mailbox-verifier/ and the adjacent awid/ (a git archive of one commit), each project synced from its
# own uv.lock while building, then run offline from that environment. Base images as registry/build-image.sh pins
# them, by their linux/amd64 digests.
ARG PYTHON_IMAGE=docker.io/library/python:3.12.10-slim-bookworm@sha256:97983fa8cc88343512862c62307159a82261c3528dc025f79e5a3f7af43e50b4
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.9.22@sha256:1ffe3dc06d4a9a2116279620f21dd1fdb7e3c2b2ca80095010bde524c61dfabd
FROM ${UV_IMAGE} AS uv
FROM ${PYTHON_IMAGE}
# git: key-holder locks aweb-approval-service to one public commit, which uv fetches while syncing.
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=uv /uv /usr/local/bin/uv
# Debian's base passwd already has a group named operator; this user has its own name.
RUN useradd --uid 1000 --user-group --create-home aweb-operator
COPY --chown=1000:1000 source/ /src/
USER 1000:1000
ENV UV_CACHE_DIR=/home/aweb-operator/.cache/uv UV_PYTHON_DOWNLOADS=never
RUN uv sync --frozen --project /src/key-holder && uv sync --frozen --project /src/mailbox-verifier
ENV UV_OFFLINE=1 UV_FROZEN=1
RUN uv run --no-sync --project /src/key-holder aweb-key-holder --help > /dev/null \
    && uv run --no-sync --project /src/mailbox-verifier aweb-mailbox-verifier --help > /dev/null
WORKDIR /home/aweb-operator
