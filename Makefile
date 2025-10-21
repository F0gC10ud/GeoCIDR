PKG=./...

.PHONY: all build test lint cover tidy e2e

all: build

build:
	go build $(PKG)

test:
	go test -race -cover $(PKG)

# CI-friendly test run: skips server-based tests that require loopback
# networking using either -short or explicit env flag.
test-ci:
	SKIP_SERVER_TESTS=1 go test -race -cover $(PKG)

e2e:
	go test -v ./e2e

lint:
	golangci-lint run || true

cover:
	go test -coverprofile=coverage.out $(PKG)
	go tool cover -func=coverage.out | tail -n 1

tidy:
	go mod tidy
