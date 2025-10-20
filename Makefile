PKG=./...

.PHONY: all build test lint cover tidy e2e

all: build

build:
	go build $(PKG)

test:
	go test -race -cover $(PKG)

e2e:
	go test -v ./e2e

lint:
	golangci-lint run || true

cover:
	go test -coverprofile=coverage.out $(PKG)
	go tool cover -func=coverage.out | tail -n 1

tidy:
	go mod tidy
