# The native aweb client beside the services, built from this exact checkout.
FROM golang:1.26.11-bookworm AS cli
ENV GOMAXPROCS=2 CGO_ENABLED=0
WORKDIR /src
COPY cli/go/go.mod cli/go/go.sum ./
RUN go mod download
COPY cli/go/ ./
RUN go build -p=2 -trimpath -o /out/aweb ./aweb/cmd/aweb

FROM docker:28-cli AS docker-cli

FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=cli /out/aweb /usr/local/bin/aweb
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
COPY scripts/e2e/ /workspace/scripts/e2e/
RUN chmod -R a+rX /workspace/scripts/e2e
RUN aweb --help >/dev/null && docker compose version && python3 --version
ENV PYTHONUNBUFFERED=1
WORKDIR /workspace
CMD ["python3", "/workspace/scripts/e2e/folio_wakes_aweb.py"]
