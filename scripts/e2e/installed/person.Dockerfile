# The person role of the installed journeys: a real Secret Service (gnome-keyring) on a session D-Bus, and a
# non-root user whose own home receives the candidate's release pair through its installer at run time. Nothing
# here holds an identity or a client; the container is removed with its world. The base is pinned by digest and apt
# resolves the packages from its archive; /etc/person-packages.tsv records every installed package with its version
# and architecture, which the lane copies out of the image into images.json.
FROM docker.io/library/ubuntu@sha256:b7521181b30c566b297c6b60a0a59124213353c05552c67c76285ffef2866486
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      gnome-keyring \
      libsecret-tools \
      dbus-user-session \
      dbus \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\n' > /etc/person-packages.tsv \
 && useradd --create-home --shell /bin/bash person
USER person
WORKDIR /home/person
