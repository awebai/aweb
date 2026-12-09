# The client of the attended user-path run: the tree-labelled runtime image
# (its aweb build, CoreDNS and the server environment server_row reads the
# store with) plus what a person's native commands need on Linux. aweb keeps a
# person's key through the freedesktop Secret Service on a D-Bus session bus
# (awconfig/human_keychain.go) and reads their passphrase from the controlling
# terminal (awid/human_signer.go). The attended entry starts one session bus
# and disposable keyring for the run; the person types their own passphrase.
# The installed pair's framework reads its workspace and package repositories
# through git. Built before the run, never by it: the run pulls and installs
# nothing.
ARG RUNTIME_IMAGE
FROM ${RUNTIME_IMAGE}

RUN apt-get update \
    && apt-get install -y --no-install-recommends dbus gnome-keyring git \
    && rm -rf /var/lib/apt/lists/* \
    && command -v git \
    && command -v dbus-run-session \
    && command -v gnome-keyring-daemon \
    && command -v script
