FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY gen ./gen
RUN CGO_ENABLED=0 go build -trimpath -o /out/mica-mcp ./cmd/mica-mcp

FROM node:24.13.0-bookworm-slim
ARG PI_VERSION=1.10.0
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash ca-certificates git openssh-client tar gzip zstd python3 ripgrep \
    && rm -rf /var/lib/apt/lists/*
RUN npm install -g --ignore-scripts @earendil-works/pi-coding-agent@${PI_VERSION}
COPY --from=build /out/mica-mcp /usr/local/bin/mica-mcp
COPY testenv/config/pi/mcp.json /root/.pi/agent/mcp.json
COPY testenv/config/pi/auth-config.yaml /etc/mica/auth-config.yaml
WORKDIR /workspace
CMD ["sleep", "infinity"]
