#!/bin/sh
# The lane's app internal network as the team server's operator lists it:
# the server's own address, which folio-wakes.test names through the lane's
# resolver, as one /32 (AWEB_APP_INTERNAL_CIDR), beside the service's
# AWEB_APP_INTERNAL_ORIGINS. The server starts through this script, and the
# runner runs the server's operator CLI through it, so both load the same
# pair. It reports that pair on stderr, then runs its arguments.
set -eu
address="$(getent hosts folio-wakes.test | cut -d' ' -f1)"
if [ -z "$address" ]; then
  echo "folio-wakes.test does not resolve; no app internal network" >&2
  exit 1
fi
export AWEB_APP_INTERNAL_CIDR="$address/32"
echo "app internal network: AWEB_APP_INTERNAL_ORIGINS=$AWEB_APP_INTERNAL_ORIGINS AWEB_APP_INTERNAL_CIDR=$AWEB_APP_INTERNAL_CIDR" >&2
exec "$@"
