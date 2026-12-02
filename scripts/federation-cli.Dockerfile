# syntax=docker/dockerfile:1

ARG GO_IMAGE=golang:1.26.11-alpine
ARG RUNTIME_IMAGE=alpine:3.22

FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY cli/go/go.mod cli/go/go.sum ./
RUN go mod download
COPY cli/go/ ./
RUN CGO_ENABLED=0 go build -trimpath -o /out/aw ./cmd/aw
ARG AWEB_SOURCE_SHA=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X main.commit=${AWEB_SOURCE_SHA}" -o /out/aweb ./aweb/cmd/aweb
COPY scripts/cross-registry-id-verifier.go /tmp/cross-registry-id-verifier.go
RUN CGO_ENABLED=0 go build -trimpath -o /out/id-tree-verifier /tmp/cross-registry-id-verifier.go

FROM node:22-alpine AS channel-build
WORKDIR /journey/channel-core
COPY packages/channel-core/package.json packages/channel-core/package-lock.json ./
RUN npm ci
COPY packages/channel-core/tsconfig.json ./
COPY packages/channel-core/src ./src
RUN npm run build

FROM ${RUNTIME_IMAGE}
RUN apk add --no-cache ca-certificates dbus gnome-keyring py3-pexpect py3-yaml nodejs
ARG FIXTURE_UID=0
ARG FIXTURE_GID=0
# D-Bus needs passwd metadata even when Compose supplies a numeric --user.
COPY scripts/federation-cli-user.py /tmp/federation-cli-user.py
RUN python3 /tmp/federation-cli-user.py "$FIXTURE_UID" "$FIXTURE_GID" && rm /tmp/federation-cli-user.py
COPY --from=build /out/aw /usr/local/bin/aw
COPY --from=build /out/aweb /usr/local/bin/aweb
COPY --from=build /out/id-tree-verifier /usr/local/bin/id-tree-verifier
COPY --chmod=0644 scripts/cross-registry-human-journey.py /usr/local/bin/cross-registry-human-journey.py
COPY --chmod=0644 scripts/cross-registry-offline-verifier.py /usr/local/bin/cross-registry-offline-verifier.py
COPY --from=channel-build /journey/channel-core/dist /journey/packages/channel-core/dist
COPY --from=channel-build /journey/channel-core/node_modules /journey/packages/channel-core/node_modules
COPY --chmod=0644 packages/channel-core/package.json /journey/packages/channel-core/package.json
COPY --chmod=0644 scripts/cross-registry-inbound-verifier.mjs /journey/scripts/cross-registry-inbound-verifier.mjs
RUN chmod 0755 /journey/scripts
ENTRYPOINT ["/usr/local/bin/aw"]
