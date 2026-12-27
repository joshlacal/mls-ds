# syntax=docker/dockerfile:1.19

# ---------- builder ----------
FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder

WORKDIR /build

COPY --from=petrel --exclude=target / /Petrel/rust
COPY --from=petrel-catbird --exclude=target / /PetrelCatbird/rust/petrel-catbird
# server/Cargo.toml: labyrinth-protocol = { path = "../../labyrinth/labyrinth-protocol" }
COPY --from=labyrinth-protocol / /labyrinth/labyrinth-protocol

# Cache dependencies by copying manifests first
COPY Cargo.toml Cargo.lock* ./
COPY server/Cargo.toml server/Cargo.toml
COPY codegen/Cargo.toml codegen/Cargo.toml
COPY vendor vendor
RUN mkdir -p server/src codegen/src \
    && echo "fn main() {}" > server/src/main.rs \
    && echo "" > server/src/lib.rs \
    && echo "fn main() {}" > codegen/src/main.rs \
    && (cargo build --locked --release -p catbird-server 2>/dev/null || true) \
    && cargo clean --release -p catbird-server \
    && rm -rf server/src codegen/src

# Copy source and build for real
COPY server server
COPY codegen codegen
COPY lexicon lexicon
# server/Cargo.toml declares the encrypted-request fixture bin at
# ../e2e-tests/support/encrypted_request_server_fixture.rs; cargo resolves every
# declared target path even when it is not built.
COPY e2e-tests e2e-tests
RUN cargo build --locked --release -p catbird-server

# ---------- federation-builder (test-only builder) ----------
FROM builder AS federation-builder

RUN cargo build --locked --release -p catbird-server --features test-support --bin federation_fixture --bin provision_recovery_journal --bin catbird-server

# ---------- runtime-base ----------
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime-base

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/catbird-server /usr/local/bin/catbird-server
COPY --from=builder /build/server/migrations /app/migrations

RUN groupadd --system catbird && useradd --system --gid catbird --home-dir /app --shell /usr/sbin/nologin catbird \
    && chown -R catbird:catbird /app

WORKDIR /app
EXPOSE 3001

ENV SERVER_PORT=3001
USER catbird
CMD ["catbird-server"]

# ---------- federation-test (test-only stage with deterministic test fixtures) ----------
FROM runtime-base AS federation-test

USER root
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=federation-builder /build/target/release/catbird-server /usr/local/bin/catbird-server
COPY --from=federation-builder /build/target/release/federation_fixture /usr/local/bin/federation_fixture
COPY --from=federation-builder /build/target/release/provision_recovery_journal /usr/local/bin/provision_recovery_journal
COPY e2e-tests/fixtures /app/fixtures
RUN chown -R catbird:catbird /app/fixtures /usr/local/bin/federation_fixture

USER catbird

# ---------- runtime (production default final stage) ----------
FROM runtime-base AS runtime
