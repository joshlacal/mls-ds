# Working on `catbird-server`

The `catbird-server` crate (`server/`) is Catbird's stateless RFC 9420 MLS sequencing relay and `I13` (`#mls-receipt-1`) receipt issuer: it sequences encrypted chat entries, validates OpenMLS `0.10.0-rc.1` (`0x0010` `MLKEM768X25519`) public structures and bounded `0xFF02` (`partridge_epoch_floor`) `LeafNode` extensions (`#110`), and federates delivery across home servers. Clients own group secrets, while history backup witness chains, v3 recovery-share custody, and fallback Space hosting are decoupled into `labyrinth-witness`, `labyrinth-recovery`, and `atproto-spacesd` (`CB-44`–`CB-48`).

Read the root [../AGENTS.md](../AGENTS.md) for Jujutsu (`jj`) VCS discipline, the `D10_CONFIDENTIALITY` gate, and `#![forbid(unsafe_code)]` rules. For a first build, follow [../DEVELOPER_QUICKSTART.md](../DEVELOPER_QUICKSTART.md).

## Change a route

Start with the relevant handler module: [client chat](src/handlers/chat/mod.rs) (44 authenticated HTTP XRPC endpoints + public `getInviteLinkPreview` + WebSocket `subscribeEvents`), [S2S federation](src/handlers/ds/mod.rs) (`blue.catbird.mlsDS.*` and group/direct-request relays in `src/main.rs`), or the stateless [`/rendezvous` relay](src/rendezvous.rs). Do not add new history-backup witness, recovery-share, or Space-ACL endpoints to `catbird-server` (`CB-44`–`CB-48`; transitional `handlers/labyrinth` and `space_host` modules on `main` are slated for removal in `feat/decouple-labyrinth-mls-ds`).

Check the canonical `PetrelCatbird` lexicon, body limit (`src/lib.rs::request_body_limit`), and device-signature or service-auth contract before changing a handler. The server imports generated types through the [`PetrelCatbird` facade](src/blue_catbird.rs).

Run `cargo test --locked --package catbird-server --test chat_protocol_route_inventory` after any client route change. Run `./scripts/log_redaction_lint.sh` and the PostgreSQL-backed `--features test-support` suites (including `workstream_c_resilience` and `federation_group_and_space_relay`) when modifying signatures, permissions, state transitions, Pair coordinator pinning, sequencer migration (`P2-5a`), retention, or federation. Never log tokens, keys, nonces, or message payloads.

## Change a migration

SQLx orders files in `migrations/` by the integer before the first underscore. Give every migration a unique numeric version (`YYYYMMDDNNNNNN_description.sql`); never use `YYYYMMDD_02_description.sql`, which collides with other files from the same date.

Add a forward migration when changing an existing schema, and add a corresponding guarded hand-run step under [`../scripts/pq0010-cutover/`](../scripts/pq0010-cutover/README.md) when deploying ahead of a full catalog reseal. Test on both a fresh disposable database and one at the prior schema version. From `server/`, `sqlx migrate info` inspects migration state, and `openssl dgst -sha384 <migration-file>` computes the exact SQLx checksum.

Read `migrations/README.md` before changing the generated preflight. Server startup applies pending migrations unless `SKIP_MIGRATIONS` is set; production migrations, deployments, and restarts always require explicit authorization.

## Diagnose an instance

Use `/health/live` and `/health/ready` for liveness and readiness checks. On a systemd host, `systemctl status catbird-mls-server` and `journalctl -u catbird-mls-server --since "1 hour ago"` show unit status and recent logs. For environment defaults, rate limits (`TRUSTED_PROXY_CIDRS`), and required `#atproto` / `#mls-receipt-1` keys, see [README.md](README.md#configuration) and [../SELF_HOSTING.md](../SELF_HOSTING.md).
