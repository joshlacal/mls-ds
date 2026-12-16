# Build the MLS delivery service

Use the Rust package `catbird-server` (`server/`) to build the delivery service or verify its client and federation routes. Both `catbird-server` and `mls-codegen` enforce `#![forbid(unsafe_code)]`. You can run the route inventory test without starting PostgreSQL or configuring a service identity.

## Build and check the router

1. Place the pinned sibling repositories beside `mls-ds` using the exact revisions and Rust toolchain (`1.97.1`) recorded in [`.github/workflows/mls-deploy.yml`](.github/workflows/mls-deploy.yml):
   - `Petrel` and `PetrelCatbird` (AT Protocol runtime, `at:space/` primitives, and generated `blue.catbird.*` bindings).
   - `labyrinth` (`labyrinth-protocol` path dependency until `feat/decouple-labyrinth-mls-ds` finishes removing transitional Partridge compatibility modules under `CB-44`–`CB-48`).
   - `catbird-mls` and `catbird-atproto` when building `e2e-tests/`.
2. From the `mls-ds` root, run:

   ```sh
   cargo build --locked --package catbird-server --bin catbird-server
   cargo test --locked --package catbird-server --test chat_protocol_route_inventory
   ```

   `chat_protocol_route_inventory` instantiates the Axum router and verifies all **44 authenticated `blue.catbird.chat.*` HTTP XRPC endpoints** (plus public `getInviteLinkPreview` and WebSocket `subscribeEvents`), their HTTP verbs, per-route body limits, and `CutoverRequired` gating when `CHAT_CUTOVER_ENABLED` is unset.

## Exercise a running service

For a local two-home federation stack (`ds1` `did:web` + `ds2` `did:plc`), use the Docker Compose setup and loopback DID fixtures in the [self-hosting guide](SELF_HOSTING.md#9-local-stacks). For PostgreSQL 16 integration suites (`--features test-support` and `--features sim`, including `workstream_c_resilience`), follow the [server test instructions](server/README.md#tests).

On a running server, use `GET /health/live` to check liveness and `GET /health/ready` to check database and signer readiness. The [client runtime gateway guide](e2e-tests/CLIENT_RUNTIME_GATEWAY.md) describes the local fixture for authenticated client traffic.

The [server reference](server/README.md#routes) covers client `blue.catbird.chat.*`, server-to-server `blue.catbird.mlsDS.*`, and ephemeral `/rendezvous` routes. Under the `CB-44`–`CB-48` decoupling architecture, `mls-ds` is strictly the live RFC 9420 sequencing relay and `I13` (`#mls-receipt-1`) receipt issuer; history backup witness chains, recovery-share custody, and fallback Space hosting live in `labyrinth-witness`, `labyrinth-recovery`, and `atproto-spacesd`. For schema changes, check `server/migrations/README.md` and [`scripts/pq0010-cutover/README.md`](scripts/pq0010-cutover/README.md) before running startup or migration commands.
