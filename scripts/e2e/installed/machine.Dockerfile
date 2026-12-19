# The machine role of the installed journeys: the computer a person adds, which runs that person's team agents. A
# non-root user whose own home receives the candidate's release pair through its installer at run time; node for
# the pair's framework, and git, which it reads repositories with. Nothing here holds an identity; the container is
# removed with its world. The base is pinned by digest.
ARG NODE_IMAGE=node:22-bookworm-slim@sha256:5ec23b7c622b00547753bc6ffd78085dd868a68aeb41c8e0a1418f033e13d96d
FROM ${NODE_IMAGE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --shell /bin/bash machine
USER machine
WORKDIR /home/machine
