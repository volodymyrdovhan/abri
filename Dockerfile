# Go toolchain for tests, lint, vulnerability checks and cross-builds. Nothing runs on the host
# except the binary `make build` writes to bin/.
FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50

# Never download another toolchain; the image is the pinned one.
ENV GOTOOLCHAIN=local \
    GOFLAGS=-buildvcs=false \
    GOPATH=/home/dev/go \
    GOMODCACHE=/home/dev/go/pkg/mod \
    GOCACHE=/home/dev/.cache/go-build \
    GOLANGCI_LINT_CACHE=/home/dev/.cache/golangci-lint \
    PATH=/home/dev/go/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN useradd --create-home --uid 1000 dev
USER dev

# Pinned tools, built with the image's Go and checked against the Go checksum database. The cache
# directories are created after the clean, which deletes the module cache, so the named volumes
# mounted over them start owned by dev.
ARG GOLANGCI_LINT_VERSION=v2.14.0
ARG GOVULNCHECK_VERSION=v1.8.0
RUN go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${GOLANGCI_LINT_VERSION} \
    && go install golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION} \
    && go clean -cache -modcache \
    && mkdir -p "$GOMODCACHE" "$GOCACHE" "$GOLANGCI_LINT_CACHE"

WORKDIR /work
