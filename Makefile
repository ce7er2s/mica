GO ?= go
PROTOC ?= protoc
BIN := bin/mica-mcp
COMPOSE_TESTENV := docker compose -f testenv/docker-compose.yml
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
VERSION_PKG := github.com/ce7er2s/mica/internal/version
LDFLAGS := -X $(VERSION_PKG).Version=$(VERSION) -X $(VERSION_PKG).Commit=$(COMMIT) -X $(VERSION_PKG).Date=$(BUILD_DATE)

.PHONY: build test vet fmt generate clean run testenv-up testenv-down testenv-smoke testenv-pi

build:
	$(GO) build -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/mica-mcp

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal

generate:
	PATH="$$($(GO) env GOPATH)/bin:$$PATH" $(PROTOC) -I proto \
		--go_out=gen --go_opt=paths=source_relative \
		proto/remote_mcp/v1/*.proto

run:
	$(GO) run -ldflags "$(LDFLAGS)" ./cmd/mica-mcp

clean:
	rm -rf bin

testenv-up:
	$(COMPOSE_TESTENV) up -d --build --wait

testenv-down:
	$(COMPOSE_TESTENV) down -v --remove-orphans
	-rm -rf testenv/.runtime

testenv-smoke: testenv-up
	$(COMPOSE_TESTENV) exec -T client python3 /workspace/testenv/smoke/smoke.py

testenv-pi:
	$(COMPOSE_TESTENV) exec -it client pi
