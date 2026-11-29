# Build and check targets. `make check` is the gate for every milestone (SPEC section 17).
GO      ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build build-arm64 fmt fmt-check vet lint tidy-check test check clean

all: build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/lfa ./cmd/lfa

# Release target for the Pi (SPEC section 4): static, no cgo.
build-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/lfa-linux-arm64 ./cmd/lfa

fmt:
	gofmt -w .

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi

vet:
	$(GO) vet ./...

lint:
	$(GO) tool staticcheck ./...

tidy-check:
	$(GO) mod tidy -diff

# Tests run with the race detector (SPEC section 16). It needs cgo, a C compiler,
# and a 48-bit virtual address space. Raspberry Pi OS arm64 kernels use 39 bits,
# so on the Pi itself the probe fails and tests run without -race, with a warning.
# CI sets REQUIRE_RACE=1, which turns that fallback into a failure.
test:
	@if CGO_ENABLED=1 $(GO) test -race -count=1 -run '^$$' ./internal/config >/dev/null 2>&1; then \
		echo "CGO_ENABLED=1 $(GO) test -race -count=1 ./..."; \
		CGO_ENABLED=1 $(GO) test -race -count=1 ./...; \
	elif [ -n "$(REQUIRE_RACE)" ]; then \
		echo "ERROR: race detector unavailable and REQUIRE_RACE is set"; exit 1; \
	else \
		echo "WARNING: race detector unavailable here (e.g. 39-bit VA arm64 kernel); running tests WITHOUT -race. CI runs them with -race."; \
		$(GO) test -count=1 ./...; \
	fi

check: fmt-check vet lint tidy-check test build-arm64
	@echo "make check: OK"

clean:
	rm -rf ./bin
