BIN := provaud
PREFIX ?= $(HOME)/.local/bin
PKG := ./...
# Where `go install` puts tools; not always on the PATH that make sees.
GOTOOLS := $(shell go env GOPATH)/bin

.DEFAULT_GOAL := help

.PHONY: help build run install clean test vet fmt fmt-check tidy lint vuln check

help: ## list targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-z-]+:.*## / {printf "  %-10s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## build ./provaud (needs cgo)
	go build -o $(BIN) ./cmd/provaud

run: build ## run an audit (ARGS="openrouter --json")
	./$(BIN) audit $(ARGS)

install: build ## install to PREFIX (default ~/.local/bin)
	install -d $(PREFIX)
	install -m 0755 $(BIN) $(PREFIX)/$(BIN)

clean: ## remove the built binary
	rm -f $(BIN)

test: ## run tests (the race detector runs in CI)
	go test $(PKG)

vet: ## go vet
	go vet $(PKG)

fmt: ## gofmt all files
	gofmt -w .

fmt-check: ## fail if any file needs gofmt
	@out="$$(gofmt -l .)" || exit 1; if [ -n "$$out" ]; then echo "needs gofmt:"; echo "$$out"; exit 1; fi

tidy: ## go mod tidy
	go mod tidy

lint: ## golangci-lint (must be installed)
	PATH="$$PATH:$(GOTOOLS)" golangci-lint run

vuln: ## govulncheck (must be installed)
	PATH="$$PATH:$(GOTOOLS)" govulncheck $(PKG)

check: fmt-check vet test ## everything the definition of done requires
