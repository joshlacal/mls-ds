# Working on the MLS delivery service

The `catbird-server` crate sequences encrypted chat entries, verifies public MLS structures and federates delivery between accounts’ home servers. Clients own group secrets. For a first build, follow the [developer quickstart](../DEVELOPER_QUICKSTART.md).

## Change a route

Start with the relevant router: [client chat](src/handlers/chat/mod.rs), [federation](src/main.rs), [Labyrinth directory and recovery](src/handlers/labyrinth/mod.rs) or [Space host](src/space_host). Check the lexicon and the signed-request or service-auth contract before changing the handler. The server imports generated types through the [PetrelCatbird facade](src/blue_catbird.rs).

Run the route inventory for a client method change. Use the database-backed suites when you change signatures, permissions, state transitions, retention or federation. The [server test guide](README.md#tests) lists Cargo features, disposable database guards and fixture binaries. Log server errors and keep tokens, keys and message bodies out of logs.

## Change a migration

SQLx orders the files in `migrations/` by the integer before the first underscore. Give every migration a unique numeric version. For multiple migrations on one day, use `YYYYMMDDNNNNNN_description.sql`. A version such as `YYYYMMDD_02_description.sql` would collide with other files from that date.

Add a forward migration when changing a schema already applied to a database. Test on both a fresh disposable database and one at the prior schema version. From `server/`, `sqlx migrate info` reads this crate’s migrations. To check a file’s SQLx checksum, run `openssl dgst -sha384 <migration-file>` on its original bytes.

Read the [migration guide](migrations/README.md) before changing the generated preflight. Server startup can apply pending migrations. Production migrations, deployments and service restarts require separate authorization. The [operations scripts](scripts/README.md) describe the local database reset guard and backup tools.

## Diagnose an instance

Use `/health/live` and `/health/ready` for process and readiness checks. On a systemd host, `systemctl status catbird-mls-server` and `journalctl -u catbird-mls-server --since "1 hour ago"` show unit status and recent logs. For environment defaults, rate limits and required identity keys, see the [runtime reference](README.md#configuration) and [self-hosting guide](../SELF_HOSTING.md).
