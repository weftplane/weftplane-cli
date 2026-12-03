BINARY := wftctl
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)

.PHONY: build test vet fmt goldens update-goldens contract-page clean

build:
	go build -ldflags "-X github.com/weftplane/weftplane-cli/internal/cli.Version=$(VERSION) -X github.com/weftplane/weftplane-cli/internal/cli.Commit=$(COMMIT)" -o $(BINARY) ./cmd/wftctl

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l . && test -z "$$(gofmt -l .)"

# Regenerate golden files: make update-goldens (writes tests/golden/).
update-goldens:
	go test ./internal/cli -run 'TestGolden.*' -update

# Regenerate the C10 contract page (docs/contract.md) from the cobra tree
# (design-cli §5.8). CI fails on a stale page.
contract-page:
	go run ./cmd/gencontract > docs/contract.md

goldens:
	go test ./internal/cli -run 'TestGolden.*' -count=1

clean:
	rm -rf dist $(BINARY)
