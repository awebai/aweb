# The machine role of the installed journeys: the computer a person adds, which runs that person's team agents. A
# non-root user whose own home receives the candidate's release pair through its installer at run time; node for
# the pair's framework and the client's channel runner; Hermes at the Makefile's HERMES_SOURCE_SHA, installed as
# the user-paths Hermes stage installs it, as the runtime that answers the agent's mail. Nothing here holds an
# identity; the container is removed with its world. Bases are pinned by digest; Hermes's packages are uv.lock's.
ARG NODE_IMAGE=node:22-bookworm-slim@sha256:5ec23b7c622b00547753bc6ffd78085dd868a68aeb41c8e0a1418f033e13d96d
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.11.32@sha256:df4cae8f3a96d175e2e5f992e597550000edbe78fdc2594d5cd8de1a217f504c
FROM ${UV_IMAGE} AS uv
FROM ${NODE_IMAGE}
ARG HERMES_SOURCE_SHA
ARG HERMES_PYTHON
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PYTHON_INSTALL_DIR=/opt/hermes-python UV_CACHE_DIR=/tmp/uv-cache
RUN test -n "$HERMES_SOURCE_SHA" && test -n "$HERMES_PYTHON" \
 && uv python install "$HERMES_PYTHON" \
 && git init -q /opt/hermes \
 && git -C /opt/hermes fetch -q --depth 1 https://github.com/NousResearch/hermes-agent.git "$HERMES_SOURCE_SHA" \
 && git -C /opt/hermes checkout -q --detach FETCH_HEAD \
 && test "$(git -C /opt/hermes rev-parse HEAD)" = "$HERMES_SOURCE_SHA" \
 && cd /opt/hermes && uv sync --frozen --python "$HERMES_PYTHON" \
 && test "$(/opt/hermes/.venv/bin/python -c 'import platform; print(platform.python_version())')" = "$HERMES_PYTHON" \
 && rm -rf /tmp/uv-cache \
 && chmod -R a+rX /opt/hermes /opt/hermes-python \
 && git config --system --add safe.directory /opt/hermes
RUN useradd --create-home --shell /bin/bash machine
USER machine
WORKDIR /home/machine
LABEL aweb.installed-machine-hermes-source="${HERMES_SOURCE_SHA}" aweb.installed-machine-hermes-python="${HERMES_PYTHON}"
