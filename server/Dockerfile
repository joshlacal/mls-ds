# syntax=docker/dockerfile:1.19

# ---------- chef ----------
FROM rust:1.97.1-bookworm@sha256:0e2bcaef56d041a486784e54104a81aebe0da44bd03019bd70bc0401e42e4a97 AS chef

WORKDIR /build

RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo install cargo-chef --locked --version 0.1.79

# ---------- planner ----------
FROM chef AS planner

COPY --from=petrel --exclude=target / /Petrel/rust
COPY --from=petrel-catbird --exclude=target /rust/petrel-catbird /PetrelCatbird/rust/petrel-catbird
COPY --from=petrel-catbird --exclude=target /rust/catbird-chat-protocol /PetrelCatbird/rust/catbird-chat-protocol
COPY --from=petrel-catbird /lexicons/blue/catbird/chat/blue.catbird.chat.defs.json /PetrelCatbird/lexicons/blue/catbird/chat/blue.catbird.chat.defs.json
# server/Cargo.toml: labyrinth-protocol = { path = "../../labyrinth/labyrinth-protocol" }
COPY --from=labyrinth --exclude=target --exclude=.git / /labyrinth

COPY Cargo.toml Cargo.lock ./
COPY .cargo .cargo
COPY server server
COPY e2e-tests/support e2e-tests/support
RUN cargo chef prepare --recipe-path recipe.json

# ---------- cacher ----------
FROM chef AS cacher

COPY --from=petrel --exclude=target / /Petrel/rust
COPY --from=petrel-catbird --exclude=target /rust/petrel-catbird /PetrelCatbird/rust/petrel-catbird
COPY --from=petrel-catbird --exclude=target /rust/catbird-chat-protocol /PetrelCatbird/rust/catbird-chat-protocol
COPY --from=petrel-catbird /lexicons/blue/catbird/chat/blue.catbird.chat.defs.json /PetrelCatbird/lexicons/blue/catbird/chat/blue.catbird.chat.defs.json
COPY --from=labyrinth --exclude=target --exclude=.git / /labyrinth

COPY --from=planner /build/recipe.json recipe.json
COPY .cargo .cargo
ARG CARGO_LOCKED=--locked
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo chef cook --release ${CARGO_LOCKED} --package catbird-server --recipe-path recipe.json

# ---------- builder ----------
FROM cacher AS builder

COPY Cargo.toml Cargo.lock ./
COPY server server
COPY lexicon lexicon
# server/Cargo.toml declares fixture bins under ../e2e-tests/support/;
# cargo resolves every declared target path even when it is not built.
COPY e2e-tests e2e-tests
ARG CARGO_LOCKED=--locked
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=mls-ds-builder-target,target=/build/target,from=cacher,source=/build/target,sharing=locked \
    cargo build ${CARGO_LOCKED} --release -p catbird-server \
    && mkdir -p /build/out \
    && cp /build/target/release/catbird-server /build/out/catbird-server

# ---------- minimal-builder (optional smaller build without compat-servers) ----------
FROM cacher AS minimal-builder

COPY Cargo.toml Cargo.lock ./
COPY server server
COPY lexicon lexicon
COPY e2e-tests e2e-tests
ARG CARGO_LOCKED=--locked
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=mls-ds-minimal-target,target=/build/target,from=cacher,source=/build/target,sharing=locked \
    cargo build ${CARGO_LOCKED} --release -p catbird-server --no-default-features --features namespace-bluecatbird,server-bin --bin catbird-server \
    && mkdir -p /build/out \
    && cp /build/target/release/catbird-server /build/out/catbird-server

# ---------- federation-builder (test-only builder) ----------
FROM cacher AS federation-builder

COPY Cargo.toml Cargo.lock ./
COPY server server
COPY lexicon lexicon
COPY e2e-tests e2e-tests
ARG CARGO_LOCKED=--locked
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=mls-ds-federation-target,target=/build/target,from=cacher,source=/build/target,sharing=locked \
    cargo build ${CARGO_LOCKED} --release -p catbird-server --features test-support,compat-servers --bin federation_fixture --bin provision_recovery_journal --bin catbird-server \
    && mkdir -p /build/out \
    && cp /build/target/release/catbird-server /build/out/catbird-server \
    && cp /build/target/release/federation_fixture /build/out/federation_fixture \
    && cp /build/target/release/provision_recovery_journal /build/out/provision_recovery_journal

# ---------- runtime-base ----------
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime-base

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*

COPY server/migrations /app/migrations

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
COPY --from=federation-builder /build/out/catbird-server /usr/local/bin/catbird-server
COPY --from=federation-builder /build/out/federation_fixture /usr/local/bin/federation_fixture
COPY --from=federation-builder /build/out/provision_recovery_journal /usr/local/bin/provision_recovery_journal
COPY e2e-tests/fixtures /app/fixtures
RUN chown -R catbird:catbird /app/fixtures /usr/local/bin/federation_fixture

USER catbird

# ---------- runtime-minimal (optional smaller production stage without compat-servers) ----------
FROM runtime-base AS runtime-minimal

COPY --from=minimal-builder /build/out/catbird-server /usr/local/bin/catbird-server

# ---------- runtime (production default final stage) ----------
FROM runtime-base AS runtime

COPY --from=builder /build/out/catbird-server /usr/local/bin/catbird-server
