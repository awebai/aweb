# The person's computer: what docs/native-aweb-install.md asks for, and a Secret Service for their key.
# It has no systemd running, so no systemctl either: aweb machine add adds it, says aweb cannot run
# in the background, and exits 1 (walk.py added_without_service).
FROM node:24-bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends git tmux curl ca-certificates dbus gnome-keyring \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /usr/bin/systemctl /bin/systemctl \
 && useradd --create-home --shell /bin/bash person
USER person
WORKDIR /home/person
