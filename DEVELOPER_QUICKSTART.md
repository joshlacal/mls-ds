# Build the MLS delivery service

Use the Rust target `catbird-server` to build the delivery service or check a change to its chat routes. You can run the route inventory without starting a database or configuring a service identity.

## Build and check the router

1. Place the `Petrel`, `PetrelCatbird` and `labyrinth` repositories beside `mls-ds`. Use the sibling revisions and Rust toolchain recorded in the [CI workflow](.github/workflows/mls-deploy.yml).
2. From the `mls-ds` root, run:

   ```sh
   cargo build --locked --package catbird-server --bin catbird-server
   cargo test --locked --package catbird-server --test chat_protocol_route_inventory
   ```

   The test instantiates the chat router and checks that it recognizes each client method, including its HTTP verb and behavior when chat cutover is disabled.

## Exercise a running service

For a local two-home federation stack, use the Compose setup and identity fixtures in the [self-hosting guide](SELF_HOSTING.md#10-local-stacks). For PostgreSQL-backed Rust tests, follow the [server test instructions](server/README.md#tests). They specify the disposable database, role permissions, environment and Cargo feature each suite needs.

On a running server, use `GET /health/live` to check the process and `GET /health/ready` to check readiness. A live process alone does not demonstrate that authenticated clients can send a message. The [client runtime gateway guide](e2e-tests/CLIENT_RUNTIME_GATEWAY.md) describes the fixture for local authenticated client traffic.

The [server reference](server/README.md#routes) covers client, federation, Space and recovery routes. For schema changes, check the [migration catalog and generated preflight](server/migrations/README.md) before running startup or migration commands.
