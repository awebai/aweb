# The mixed federation probe's client: the released aw, from its published
# npm tarball, checked by digest. Nothing is built from this checkout.
FROM alpine:3.22
ARG AW_TARBALL=https://registry.npmjs.org/@awebai/aw-linux-x64/-/aw-linux-x64-1.36.60.tgz
ARG AW_SHA256=3d0eb42070c13798c697c77ffb39986803e6a4bb264b2a7acb9d251f39048f3a
RUN wget -q -O /tmp/aw.tgz "$AW_TARBALL" \
 && echo "$AW_SHA256  /tmp/aw.tgz" | sha256sum -c - \
 && tar -xzf /tmp/aw.tgz -C /tmp package/bin/aw \
 && install -m 0755 /tmp/package/bin/aw /usr/local/bin/aw \
 && rm -rf /tmp/aw.tgz /tmp/package
RUN aw version
ENTRYPOINT ["sleep", "infinity"]
