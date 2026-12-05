# The native aweb client of the federation probe, built from this exact
# checkout as the candidate gate builds it: its version names the source.
FROM golang:1.26.11-alpine AS cli
WORKDIR /src
COPY cli/go/go.mod cli/go/go.sum ./
RUN go mod download
COPY cli/go/ ./
ARG SOURCE_SHA
RUN test -n "$SOURCE_SHA" && CGO_ENABLED=0 go build -trimpath \
       -ldflags "-X main.commit=${SOURCE_SHA} -X main.commitRepo=github.com/awebai/aweb" \
       -o /out/aweb ./aweb/cmd/aweb

FROM alpine:3.22
COPY --from=cli /out/aweb /usr/local/bin/aweb
RUN aweb --help >/dev/null
ENTRYPOINT ["sleep", "infinity"]
