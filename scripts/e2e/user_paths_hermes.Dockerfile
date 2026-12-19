# The Hermes service of the user-paths stack: the tree-labelled runtime image
# (its aweb build, CoreDNS and the server environment that server_row reads
# the store with) plus Hermes at the revision the Makefile pins.
# Built before the run, never by it: the test stage pulls and installs nothing.
ARG RUNTIME_IMAGE
FROM ${RUNTIME_IMAGE}

# The Makefile's HERMES_SOURCE_SHA (make user-paths-hermes-image).
ARG HERMES_SOURCE_SHA
# The newest 3.14 the gate image's uv (0.11.32) can install; Hermes asks for 3.14.
ARG HERMES_PYTHON=3.14.6
# uv verifies the managed interpreter against its own download manifest, and
# `uv sync --frozen` installs exactly the hashes in Hermes's uv.lock.
ENV UV_PYTHON_INSTALL_DIR=/opt/hermes-python UV_CACHE_DIR=/tmp/uv-cache
RUN test -n "$HERMES_SOURCE_SHA" \
    && uv python install "$HERMES_PYTHON" \
    && git init -q /opt/hermes \
    && git -C /opt/hermes fetch -q --depth 1 https://github.com/NousResearch/hermes-agent.git "$HERMES_SOURCE_SHA" \
    && git -C /opt/hermes checkout -q --detach FETCH_HEAD \
    && test "$(git -C /opt/hermes rev-parse HEAD)" = "$HERMES_SOURCE_SHA" \
    && cd /opt/hermes && uv sync --frozen --python "$HERMES_PYTHON" \
    && test "$(/opt/hermes/.venv/bin/python -c 'import platform; print(platform.python_version())')" = "$HERMES_PYTHON" \
    && rm -rf /tmp/uv-cache \
    && chmod -R a+rX /opt/hermes /opt/hermes-python
# The probes check this root-owned source as the run's uid.
RUN git config --system --add safe.directory /opt/hermes
LABEL aweb.user-paths-hermes-source="${HERMES_SOURCE_SHA}" aweb.user-paths-hermes-python="${HERMES_PYTHON}"
