.PHONY: help image test cover lint lint-guards fmt tidy vuln check build cross notices notices-check notices-verify notices-test release-check-test rehearse-test rehearse-local prepublish prepublish-test test-darwin perf verify-offline shell

COMPOSE := docker compose
DEV := $(COMPOSE) run --rm dev
PKG ?= ./...
RUN ?=
# Race test binaries are memory-hungry and share the Docker VM with everything else running in it.
# Two packages at a time and an earlier garbage collection keep them small; the two slowest
# packages still run side by side. Raise either on a machine with memory to spare.
TEST_P ?= 2
TEST_GOGC ?= 50
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
HOST_OS := $(shell uname -s | tr '[:upper:]' '[:lower:]')
HOST_ARCH := $(shell uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')
LDFLAGS := -s -w -X main.version=$(VERSION)

help:
	@echo "Go toolchain (runs in the dev container; no host Go needed):"
	@echo "  make image                         Build the dev image (Go, golangci-lint, govulncheck)"
	@echo "  make test [PKG=./internal/x] [RUN=TestName]   go test -race (TEST_P=2 TEST_GOGC=50)"
	@echo "  make cover [PKG=...]               Tests with a coverage summary (coverage/)"
	@echo "  make lint                          golangci-lint run for Linux and macOS + fmt --diff + go mod tidy -diff"
	@echo "  make lint-guards                   Prove the offline and passive lint rules fail on planted code"
	@echo "  make fmt                           golangci-lint fmt (writes)"
	@echo "  make tidy                          go mod tidy (writes)"
	@echo "  make vuln                          govulncheck (needs network for the database)"
	@echo "  make check                         lint + test"
	@echo "  make build                         Cross-compile abri for this host into bin/"
	@echo "  make cross                         Static darwin and linux binaries (arm64, amd64) in bin/"
	@echo "  make notices                       Write THIRD_PARTY_NOTICES from the modules the release binary links"
	@echo "  make notices-check                 Fail unless THIRD_PARTY_NOTICES matches every release binary"
	@echo "  make notices-test                  Test the notices script on fixture programs"
	@echo "  make release-check-test            Test the release tag check"
	@echo "  make rehearse-test                 Test the rehearsal's extraction of the documentation blocks"
	@echo "  make rehearse-local                Rehearse install, scan and removal from docs/user on this computer (macOS or Linux host)"
	@echo "  make prepublish                    Search the repository's refs, history and paths for secrets and personal data (before making it public)"
	@echo "  make prepublish-test               Test the pre-publication check on throwaway repositories"
	@echo "  make test-darwin                   Tests built in the container, run natively on this Mac"
	@echo "  make perf                          Time abri scan on a generated large home (macOS host)"
	@echo "  make verify-offline                Run Abri under a sandbox denying network and new processes (macOS host)"
	@echo "  make shell                         Shell inside the dev container"

image:
	$(COMPOSE) build dev

test:
	$(DEV) env GOGC=$(TEST_GOGC) go test -race -p $(TEST_P) -timeout 20m $(if $(RUN),-run '$(RUN)') $(PKG)

cover:
	mkdir -p coverage
	$(DEV) sh -c "go test -race -covermode=atomic -coverprofile=coverage/cover.out $(PKG) \
		&& go tool cover -func=coverage/cover.out | tail -1"

lint:
	$(DEV) sh -c "sh scripts/lint.sh $(PKG) && golangci-lint fmt --diff && go mod tidy -diff"

lint-guards:
	$(DEV) sh scripts/lint-guards.sh

fmt:
	$(DEV) golangci-lint fmt

tidy:
	$(DEV) go mod tidy

vuln:
	$(DEV) govulncheck ./...

check: lint test

# A static binary for the host, built in the container. The only thing meant to run outside it.
build:
	mkdir -p bin
	$(DEV) env CGO_ENABLED=0 GOOS=$(HOST_OS) GOARCH=$(HOST_ARCH) \
		go build -trimpath -ldflags '$(LDFLAGS)' -o bin/abri ./cmd/abri

# Release-shaped binaries for every release target (NFR-005); CGO_ENABLED=0 must show in the build info.
RELEASE_TARGETS := darwin-arm64 darwin-amd64 linux-arm64 linux-amd64
cross:
	mkdir -p bin
	$(DEV) sh -c 'for target in $(RELEASE_TARGETS); do \
		CGO_ENABLED=0 GOOS=$${target%-*} GOARCH=$${target#*-} go build -trimpath -ldflags "$(LDFLAGS)" \
			-o bin/abri-$$target ./cmd/abri \
		&& go version -m bin/abri-$$target | grep -q "CGO_ENABLED=0" || exit 1; done'

# Licence notices for the modules a release binary links (spec FR-706). The file is written through
# a temporary name so a failed run leaves the old one; the check reads every release binary, so a
# module linked on one target only is caught.
notices: cross
	$(DEV) sh -c 'sh scripts/notices.sh --release generate bin/abri-darwin-arm64 > THIRD_PARTY_NOTICES.tmp \
		&& mv THIRD_PARTY_NOTICES.tmp THIRD_PARTY_NOTICES'

notices-check: cross notices-verify

# The check alone, on the binaries already in bin/ (the release workflow uses it after its own build).
notices-verify:
	$(DEV) sh -c 'for target in $(RELEASE_TARGETS); do \
		sh scripts/notices.sh --release check bin/abri-$$target THIRD_PARTY_NOTICES || exit 1; done'

notices-test:
	$(DEV) sh scripts/notices_test.sh

release-check-test:
	$(DEV) sh scripts/release-check_test.sh

rehearse-test:
	$(DEV) python3 scripts/rehearse_test.py

# Host-only: the steps of docs/user on the binary just built, in a clean temporary home. It skips the
# steps that need a release (checksum, attestation, Gatekeeper); the release workflow runs all of them.
# On a Mac or a Linux host.
rehearse-local: cross
	@case "$(HOST_OS)" in darwin|linux) ;; *) echo "rehearse-local runs on a macOS or Linux host"; exit 1 ;; esac
	python3 scripts/rehearse.py run --assets bin --local

# Pre-publication check (spec FR-710, FR-717): run it on the public snapshot, a git repository of one
# commit (see publish/snapshot.mk). REPO_DIR is the repository to check (inside this checkout, since
# the container mounts only it); ARGS passes options, for example ARGS="--expect-commit <sha>".
prepublish:
	$(DEV) python3 scripts/prepublish.py scan $(if $(REPO_DIR),--repo "$(REPO_DIR)") $(ARGS)

prepublish-test:
	$(DEV) python3 scripts/prepublish_test.py

# Test binaries cross-compiled in the container and run on the macOS host, so no host Go is
# needed. No race detector here (it needs cgo); the native macOS CI job runs with -race.
test-darwin:
	@test "$(HOST_OS)" = darwin || { echo "test-darwin runs on a macOS host"; exit 1; }
	mkdir -p bin/test-darwin
	$(DEV) sh -c 'set -e; : > bin/test-darwin/manifest; \
		go list -f "{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}} {{.Dir}}{{end}}" $(PKG) | \
		while read -r pkg dir; do \
			name=$$(echo "$$pkg" | tr / _); \
			CGO_ENABLED=0 GOOS=darwin GOARCH=$(HOST_ARCH) go test -c -o bin/test-darwin/$$name.test "$$pkg"; \
			echo "$$name $${dir#/work/}" >> bin/test-darwin/manifest; \
		done'
	sh scripts/test-darwin.sh bin/test-darwin

# The fixture of FR-605, generated in the container into a fresh folder under bin/ (gitignored);
# PERF_FIXTURE holds its path relative to the checkout. The folder is left for the Trash.
define perf_fixture
	PERF_FIXTURE=$$(mktemp -d bin/perf.XXXXXX) && \
	$(DEV) env ABRI_PERF_FIXTURE=/work/$$PERF_FIXTURE ABRI_PERF_ROOT=$(CURDIR)/$$PERF_FIXTURE \
		go test -count=1 -run '^TestWritePerfFixture$$' ./internal/app
endef

# Host-only: time the host binary on the generated fixture (SC-605).
perf:
	@test "$(HOST_OS)" = darwin || { echo "perf runs on a macOS host"; exit 1; }
	$(MAKE) build
	$(perf_fixture) && sh scripts/perf.sh bin/abri "$$PERF_FIXTURE"

# Host-only: the same scan unrestricted and under scripts/offline.sb, which denies the network and
# new processes; the reports must match (SC-606), and only `scan --check-latest` answered yes may
# be killed.
verify-offline:
	@test "$(HOST_OS)" = darwin || { echo "verify-offline runs on a macOS host"; exit 1; }
	$(MAKE) build
	$(perf_fixture) && sh scripts/verify-offline.sh bin/abri "$$PERF_FIXTURE"

shell:
	$(DEV) bash

# Private tooling for the public snapshot (publish/ is not published, so the targets exist only here).
-include publish/snapshot.mk
