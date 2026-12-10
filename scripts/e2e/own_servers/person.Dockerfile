# The person's computer: what docs/native-aweb-install.md asks for, and a Secret Service for their key.
FROM node:24-bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends git tmux curl ca-certificates dbus gnome-keyring \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --shell /bin/bash person
USER person
WORKDIR /home/person
