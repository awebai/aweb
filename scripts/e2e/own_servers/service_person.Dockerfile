# The person's computer as most are: systemd runs it, a login starts the person's own service
# manager, and the test CA is trusted by the whole system, as a company's own is. Node.js does not read
# the system's CAs, so each person's services are told of this one (walk.crt: service_computer.py).
FROM node:24-bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus dbus-user-session libpam-systemd \
      git tmux procps curl ca-certificates gnome-keyring \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /etc/environment.d \
 && echo NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/walk.crt > /etc/environment.d/walk.conf \
 && useradd --create-home --shell /bin/bash person
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
