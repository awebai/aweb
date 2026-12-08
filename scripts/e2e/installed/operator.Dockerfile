# The operator's machine for the self-hosted key holder and mailbox verifier: the candidate's own source for
# key-holder/, mailbox-verifier/ and the adjacent awid/ (a git archive of one commit), each project synced from its
# own uv.lock while building, then run offline from that environment. Base images as registry/build-image.sh pins
# them, by their linux/amd64 digests.
ARG PYTHON_IMAGE
ARG UV_IMAGE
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
