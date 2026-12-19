GO ?= go
PROTOC ?= protoc
BIN := bin/mica-mcp

.PHONY: build test vet fmt generate clean run

build:
	$(GO) build -o $(BIN) ./cmd/mica-mcp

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
	$(GO) run ./cmd/mica-mcp

clean:
	rm -rf bin
