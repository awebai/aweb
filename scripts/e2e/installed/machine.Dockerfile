# The machine role of the installed journeys: the computer a person adds, which runs that person's team agents. A
# non-root user whose own home receives the candidate's release pair through its installer at run time; node for
# the pair's framework and the client's channel runner; Hermes at the Makefile's HERMES_SOURCE_SHA, as the runtime
# that answers the agent's mail. Hermes is installed in the user's home by its own installer, as a person installs
# it: that also prepares the Python and packages its `plugins install` needs, so a journey needs no network for
# them. Nothing here holds an identity; the container is removed with its world. The base is pinned by digest;
# Hermes's downloads are the ones its lock files pin.
ARG NODE_IMAGE=node:22-bookworm-slim@sha256:5ec23b7c622b00547753bc6ffd78085dd868a68aeb41c8e0a1418f033e13d96d
FROM ${NODE_IMAGE}
ARG HERMES_SOURCE_SHA
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl libatomic1 \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --shell /bin/bash machine
USER machine
WORKDIR /home/machine
ENV HERMES_HOME=/home/machine/.hermes
RUN test -n "$HERMES_SOURCE_SHA" \
 && mkdir -m 700 "$HERMES_HOME" \
 && git init -q "$HERMES_HOME/hermes-agent" \
 && cd "$HERMES_HOME/hermes-agent" \
 && git remote add origin https://github.com/NousResearch/hermes-agent.git \
 && git fetch -q --depth 1 origin "$HERMES_SOURCE_SHA" \
 && git checkout -q --detach FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "$HERMES_SOURCE_SHA" \
 && for stage in prerequisites python-deps config products; do \
      bash scripts/install.sh --stage "$stage" --non-interactive --skip-browser --skip-computer-use \
        --dir "$HERMES_HOME/hermes-agent" --hermes-home "$HERMES_HOME" || exit 1; \
    done \
 && HERMES_SKIP_UPDATE_CHECK=1 .hermes/bin/hermes --version
LABEL aweb.installed-machine-hermes-source="${HERMES_SOURCE_SHA}"
