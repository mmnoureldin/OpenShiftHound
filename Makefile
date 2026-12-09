# Makefile: shortcuts for common tasks. Run `make help` to list them.
#
# VERSION comes from the latest git tag (e.g. v0.1.0), or "dev" without tags.
# It is baked into the binary with -ldflags "-X main.version=...".
# -s -w strip debug symbols to make the binary smaller.

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN     := bin/openshifthound

# Targets for `make release`: OS/architecture pairs Go can cross-compile to.
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.PHONY: help build test vet tidy release clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-10s %s\n", $$1, $$2}'

build: ## Build bin/openshifthound for this machine
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/openshifthound

test: ## Run unit tests (no cluster needed)
	go test ./...

vet: ## Static checks
	go vet ./...

tidy: ## Download dependencies and update go.sum
	go mod tidy

release: ## Cross-compile for all platforms into dist/
	@mkdir -p dist
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=""; [ $$os = windows ] && ext=".exe"; \
		echo "building $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
			-o dist/openshifthound-$$os-$$arch$$ext ./cmd/openshifthound || exit 1; \
	done

clean: ## Remove build output
	rm -rf bin dist
