# Build the MLS delivery service

Use the Rust package `catbird-server` (`server/`) to build the delivery service or verify its client and federation routes. `catbird-server` enforces `#![forbid(unsafe_code)]`. You can run the route inventory test without starting PostgreSQL or configuring a service identity.

## Build and check the router

1. Place the pinned sibling repositories beside `mls-ds` using the exact revisions and Rust toolchain (`1.97.1`) recorded in [`.github/workflows/mls-deploy.yml`](.github/workflows/mls-deploy.yml):
   - `Petrel` and `PetrelCatbird` (AT Protocol runtime, `at:space/` primitives, and generated `blue.catbird.*` bindings).
   - `labyrinth` (the current server imports `labyrinth-protocol` from that checkout).
   - `catbird-mls` and `catbird-atproto` when building `e2e-tests/`.
2. From the `mls-ds` root, run:

   ```sh
   cargo build --locked --package catbird-server --bin catbird-server
   cargo test --locked --package catbird-server --test chat_protocol_route_inventory
   ```

   `chat_protocol_route_inventory` instantiates the Axum router and verifies all **45 authenticated `blue.catbird.chat.*` HTTP XRPC endpoints** (plus public `getInviteLinkPreview` and WebSocket `subscribeEvents`), their HTTP verbs and their individual responses with chat disabled. Check [the route reference](server/README.md#routes) for request body limits.

## Enable pre-commit hooks

Install [`lefthook`](https://github.com/evilmartians/lefthook) and register the repository's pre-commit hooks (`lefthook.yml`) to catch merge conflicts, formatting drift, and `clippy` warnings locally before pushing:

```sh
brew install lefthook
# or: go install github.com/evilmartians/lefthook@latest

make setup-hooks   # or: lefthook install
```

## Exercise a running service

For a disposable two-home federation test, run [`e2e-tests/federation-two-node-e2e.sh`](e2e-tests/federation-two-node-e2e.sh) from the repository root. It uses the [Compose stack with per-home recovery keys and deletion journals](SELF_HOSTING.md#9-local-stacks). For PostgreSQL 16 integration suites (`--features test-support` and `--features sim`, including `workstream_c_resilience`), follow the [server test instructions](server/README.md#tests).

On a running server, use `GET /health/live` to check liveness and `GET /health/ready` to check database connectivity. [Signer validation](server/src/main.rs) happens at startup. The [client runtime gateway guide](e2e-tests/CLIENT_RUNTIME_GATEWAY.md) describes the local fixture for authenticated client traffic.

The [server reference](server/README.md#routes) lists the client, federation, pairing, Partridge and Space routes. Dedicated services can host archives, witness epoch heads and hold recovery shares. The built-in compatibility routes still serve clients that use the delivery service as a fallback. Check the [migration catalog](server/migrations/README.md) and [cutover steps](scripts/pq0010-cutover/README.md) before running startup or migration commands.
