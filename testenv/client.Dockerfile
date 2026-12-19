FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY gen ./gen
RUN CGO_ENABLED=0 go build -trimpath -o /out/mica-mcp ./cmd/mica-mcp

FROM python:3.12.16-slim-bookworm
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client tar gzip zstd \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/mica-mcp /usr/local/bin/mica-mcp
WORKDIR /workspace
CMD ["sleep", "infinity"]
