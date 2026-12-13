# Build stage
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS builder

# Commit hash for -X main.commit=. Not read from `git rev-parse` here: .git is
# excluded from the build context by .dockerignore (so git would always
# resolve to "unknown"), and ADR-0003 keeps this image git-free otherwise.
# Pass the real short SHA explicitly, e.g.:
#   docker build --build-arg COMMIT=$(git rev-parse --short HEAD) .
ARG COMMIT=unknown

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

# Copy only what is needed to build, governed by .dockerignore.
COPY . .
RUN CGO_ENABLED=0 go build \
    -ldflags="-s -w -X main.version=docker -X main.commit=${COMMIT} -X main.date=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    -o /leakwatch .

# Runtime stage
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

# ADR-0003: Leakwatch uses go-git (pure Go), so the runtime image never shells
# out to a git binary; only ca-certificates is needed for outbound TLS (e.g.
# verifier API calls).
RUN apk add --no-cache ca-certificates && \
    adduser -D -h /home/leakwatch leakwatch

COPY --from=builder /leakwatch /usr/local/bin/leakwatch

USER leakwatch
WORKDIR /scan

ENTRYPOINT ["leakwatch"]
CMD ["--help"]
