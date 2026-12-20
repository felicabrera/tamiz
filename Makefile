VERSION ?= $(shell git describe --tags --match 'v[0-9]*' --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse HEAD 2>/dev/null)
LDFLAGS := -s -w -X github.com/felicabrera/tamiz/internal/buildinfo.Version=$(VERSION) -X github.com/felicabrera/tamiz/internal/buildinfo.Commit=$(COMMIT)

.PHONY: build test test-go test-python test-integration lint fmt harness-crs harness-up harness-down

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/tamiz ./cmd/tamiz

test: test-go test-python

test-go:
	go test -race ./...

test-python:
	uv run pytest

test-integration:
	go test -tags integration -count=1 -p 1 -timeout 30m ./...

lint:
	@test -z "$$(gofmt -l . | tee /dev/stderr)" || (echo "gofmt needed" && exit 1)
	go vet ./...
	uv run ruff check .
	uv run ruff format --check .
	uv run pyright

fmt:
	gofmt -w .
	uv run ruff format .

harness-crs:
	go run ./cmd/tamiz crs fetch --harness harness

harness-up: harness-crs
	mkdir -p harness/run
	docker compose -f harness/compose.yaml --env-file harness/versions.env up -d --build --wait

harness-down:
	docker compose -f harness/compose.yaml --env-file harness/versions.env down
