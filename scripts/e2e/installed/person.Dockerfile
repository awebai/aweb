# The person role of the installed journeys: a real Secret Service (gnome-keyring) on a session D-Bus, and a
# non-root user whose own home receives the candidate's release pair through its installer at run time. Nothing
# here holds an identity or a client; the container is removed with its world.
FROM docker.io/library/ubuntu@sha256:b7521181b30c566b297c6b60a0a59124213353c05552c67c76285ffef2866486
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      gnome-keyring=46.1-2ubuntu0.2 \
      libsecret-tools=0.21.4-1build3 \
      dbus-user-session=1.14.10-4ubuntu4.1 \
      dbus=1.14.10-4ubuntu4.1 \
      ca-certificates=20261130ubuntu0.24.04.1 \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg-query -W gnome-keyring libsecret-tools libsecret-1-0 dbus-user-session dbus ca-certificates > /etc/person-packages.txt \
 && useradd --create-home --shell /bin/bash person
USER person
WORKDIR /home/person
