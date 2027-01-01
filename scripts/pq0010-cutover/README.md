# OpenMLS `0.10` (`0x0010`) Clean-Slate Cutover Scripts

Catbird Chat is cutting over from the interim OpenMLS 0.9 post-quantum cipher suite (`0x004D`) to the IETF MLS draft-08 post-quantum cipher suite **`0x0010`** (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`, OpenMLS `0.10.0-rc.1`). Because `0x004D` and `0x0010` wire bytes and persisted group states are incompatible, this directory provides the reviewed, transactional server-side cutover and clean-slate wipe suite for `catbird_mls` (`mls-ds`), `circle_appview` (`nest/circle-appview`), and `catbird_push_prod` (`nest` D2 MLS push gateway keys only).

## Non-Negotiable Safety Invariants

1. **Zero Catbird `nest` user sessions wiped or invalidated**:
   - Active Catbird user OAuth sessions, refresh tokens, and DPoP keys live in **Valkey DB `1`** (`valkey-server.service`, `catbird:v2:session:*` and `catbird:v3:ps:*`). `run_pq0010_cutover.py` uses a strict read-only + `BGSAVE` command allowlist (`PING`, `DBSIZE`, `SCAN`, `INFO`, `BGSAVE`, `LASTSAVE`), refuses to run if `valkey-server.service` or `catbird-nest-prod.service` is not `active`, and compares pre/post counts and checks that observed session keys still exist. Session key names stay in memory. Nest remains active during the observations, so normal session churn can fail the gate and a passing receipt cannot prove that no intermediate churn occurred.
   - Bluesky DM (`chat.bsky.convo`) notification tables in `catbird_push_prod` (`chat_muted_convos`, `chat_notified_watermarks`, `chat_poll_state`, `chat_mute_sync_generations`) and social push / account tables (`push_accounts`, `user_devices`, `push_preferences`, `notification_preferences`, `activity_subscriptions`, `push_event_*`, `witness_*`, `_sqlx_migrations`) are **never** modified. `03-nest-push-clean-slate-wipe.sql` runs inside `REPEATABLE READ` and `ASSERT`s identical pre/post row counts on every table in `catbird_push_prod` outside `public.push_gateway_keys`.
   - Standalone Circle AppView `oauth_sessions` in `circle_appview` are also preserved (`post_count == pre_count`).
2. **Dry-run `ROLLBACK` by default**:
   - The four change scripts default to read-only preflight (`pq0010_commit = 0`) and roll back. They take ordinary PostgreSQL read locks with a bounded timeout and skip migration DDL and wipe statements. The post-cutover assertion script is always read-only.
   - `run-pq0010-cutover.sh` defaults to `--dry-run` (`ROLLBACK`). Committing requires `--execute-pq0010-cutover --backup-dir <dir>`.

## Inventory & Five Audit Fixes Included

| File | Target | Purpose |
|---|---|---|
| `00-apply-pq0010-migration.sql` | `catbird_mls` | Applies `server/migrations/20261201000001_pq0010_protocol_capabilities.sql` and records its verified sqlx SHA-384 checksum (`faec94be...`) in `_sqlx_migrations` without requiring `sqlx-cli` on `netcup` (`SKIP_MIGRATIONS=1`). |
| `01-mlsds-clean-slate-wipe.sql` | `catbird_mls` | Truncates all 94 semantic `chat.*` tables + 6 `labyrinth.*` tables with `RESTART IDENTITY`, restarts standalone `chat.relationship_projection_revision_seq` (**Gap 2**), zeroes `chat.direct_request_budget` `pending_bytes`/`retained_bytes` (**Gap 1**), deletes lowercase UUIDv4 Clean Chat rows in `public.{federation_outbox,outbound_queue,federation_sync_state}` (**Gap 3**), and preserves singletons + `direct_request_receipt_keys` + `service_auth_admissions`. |
| `02-circle-appview-clean-slate-wipe.sql` | `circle_appview` | Truncates the 15 Circle index/state tables (`RESTART IDENTITY`) while asserting exact preservation of `oauth_sessions`, `_sqlx_migrations`, `circle_account_status`, `circle_identity_cursor`, `auth_jti_nonce`, and `moderation_account_labels`. |
| `03-nest-push-clean-slate-wipe.sql` | `catbird_push_prod` | Deletes **only** `public.push_gateway_keys WHERE allowed_mls_service_did = 'did:web:chat.catbird.blue'` (**Gap 4**) with `DO $$ ASSERT ... $$` guards refusing if any FK/trigger exists on `push_gateway_keys` or if any other table changes count. |
| `04-assert-pq0010-post-cutover.sql` | `catbird_mls` | Read-only post-cutover verification gate checking 159 clean migrations, `0x0010` `cipherSuite`, zeroed singletons, 0 rows across all 100 semantic `chat`/`labyrinth` tables, reset sequences, and 0 UUIDv4 rows in `public` federation tables. |
| `05-apply-invite-link-migrations.sql` | `catbird_mls` | Run by hand after the runner, not by it. Applies `20261202000001_invite_links_and_join_requests.sql` and `20261202000003_preserve_invite_delivery_receipts.sql` in one transaction and records their sqlx SHA-384 checksums, taking the database from 159 to 161 migrations so `catbird-deploy`'s `migration_gate` accepts an image built from main. Read-only preflight by default. |
| `06-apply-security-hardening-migrations.sql` | `catbird_mls` | Run by hand after step 05, and only before deploying an image that contains the authorization and transport hardening. Applies `20261203000001_space_grants.sql`, `20261203000002_chat_device_origin.sql` and `20261203000003_push_recipient_settlement.sql` in one transaction and records their sqlx SHA-384 checksums, taking the database from 161 to 164 migrations. Read-only preflight by default. |
| `07-apply-pending-device-expiry-migration.sql` | `catbird_mls` | Run by hand after step 06, and only before deploying an image that expires abandoned pending devices. Applies `20261210000001_pending_device_expiry.sql` and records its sqlx SHA-384 checksum, taking the database from 164 to 165 migrations. Read-only preflight by default. |
| `08-apply-partridge-cutover-migration.sql` | `catbird_mls` | Run by hand after step 07, and only before deploying an image containing the Partridge cutover (`labyrinth` -> `partridge` schema rename, split device trust tiers, and dual-proof leaf-recovery admission proof). Applies `20261214000001_partridge_cutover_and_trust_tiers.sql` and records its sqlx SHA-384 checksum, taking the database from 165 to 166 migrations. Read-only preflight by default. |
| `09-apply-pair-coordinator-pinning-migration.sql` | `catbird_mls` | Run by hand after step 08, and only before deploying an image containing Workstream C P0-2/P1-3 (generation-pinned 1:1 pair coordinator & peer home DS columns on `chat.generations`/`chat.direct_request_attempts` plus `activateReset` rate-limit indexes). Applies `20261215000001_pin_pair_coordinator_per_generation.sql` and records its sqlx SHA-384 checksum, taking the database from 166 to 167 migrations. Read-only preflight by default. |
| `10-apply-reset-sequencer-migration.sql` | `catbird_mls` | Run by hand after step 09, and only before deploying an image containing Workstream C P2-5a (optional immutable `new_sequencer_did` column on `chat.reset_requests` and local-takeover preservation of `historical_bootstrap_last_seq`). Applies `20261215000002_reset_request_sequencer_migration.sql` and records its sqlx SHA-384 checksum, taking the database from 167 to 168 migrations. Read-only preflight by default. |
| `11-apply-import-invitation-quota-migration.sql` | `catbird_mls` | Run by hand after step 10, and only before deploying an image that contains the import invitation-limit repair. Applies `20261224000001_restore_historical_bootstrap_invitation_quota.sql` (replaces one function; no table or row changes) and records its sqlx SHA-384 checksum, taking the database from 168 to 169 migrations. Read-only preflight by default. |
| `11b-apply-account-deletion-records-migration.sql` | `catbird_mls` | Run by hand after step 11, and only before deploying an image that serves `blue.catbird.chat.deleteAccountData`. Applies `20261225000001_chat_account_deletion_records.sql` (adds two chat tables and copies the run-once deletion guards into one of them; existing tables are unchanged) and records its sqlx SHA-384 checksum, taking the database from 169 to 170 migrations. Read-only preflight by default. |
| `13-apply-channel-migrations.sql` | `catbird_mls` | Run by hand after step 12 with `catbird-mls-server.service` stopped, and only before deploying an image that serves channels. Applies the five channel migrations (`20261231000001` through `20261231000005`), one transaction each, and records their sqlx SHA-384 checksums, taking the database from 171 to 176 migrations. Resumes after a failure. Read-only preflight by default. |
| `14-apply-drop-labyrinth-and-space-host-migration.sql` | `catbird_mls` | **Irreversible.** Run by hand after step 13, once backups, epoch heads and conversation Spaces live on their standalone services. Applies `20261231000006_drop_labyrinth_and_space_host.sql` (drops the `partridge` schema and the Space-host tables) and records its sqlx SHA-384 checksum, taking the database from 176 to 177 migrations. Read-only preflight by default. |
| `run_pq0010_cutover.py` / `run-pq0010-cutover.sh` | All 3 DBs + Valkey DB 1 | Orchestrates `--dry-run` (`ROLLBACK`) or `--execute-pq0010-cutover` (`BGSAVE`, `pg_dump -Fc` + `pg_restore --list`, systemd quiesce check, `COMMIT`, post-cutover gate, and pre/post `nest` Valkey + Postgres session assertions). |
| `purge_test_pds_spaces.py` | Swan / PDSes | **Gap 5** allowlist-gated read-only inventory (`--dry-run`) and authenticated XRPC cleanup (`--execute`) of test `blue.catbird.circle*` / `blue.catbird.labyrinth.*` Spaces and `blue.catbird.labyrinth.mailboxKeys` records (never touching non-Catbird Spaces or logging out `nest` sessions). |

## Production Usage on `netcup`

### 1. Read-Only Preflight
```bash
sudo ./scripts/pq0010-cutover/run-pq0010-cutover.sh --dry-run
```

### 2. Gap 5 Test Space Inventory (Read-Only)
```bash
sudo python3 ./scripts/pq0010-cutover/purge_test_pds_spaces.py \
  --dry-run \
  --swan-data-dir /srv/swan/data \
  --allow-did did:plc:6u6rzv6fk3ga37kgs3tybgdk \
  --allow-did did:plc:6x2t6llidn5hj56zhrtd7qnv \
  --allow-did did:plc:7wr3tbi7gg5nyuocq64qietz
```

### 3. Coordinated Stage 2 Cutover Window
```bash
# 1. Stop write-accepting MLS & Circle services ONLY (NEVER stop catbird-nest-prod or valkey-server!):
sudo systemctl stop catbird-mls-server.service catbird-circle-appview.service

# 2. Execute backed-up, session-fenced cutover:
sudo ./scripts/pq0010-cutover/run-pq0010-cutover.sh \
  --execute-pq0010-cutover \
  --backup-dir "/root/catbird-deploy/pq0010-cutover-$(date -u +%Y%m%dT%H%M%SZ)"

# 3. Clear test accounts' Swan / PDS Circle & Labyrinth Spaces + mailboxKeys before restarting circle-appview
#    (purge_test_pds_spaces.py --execute; see its --help for the per-account session bearer).
#    Each account takes two runs, because no single session can delete both:
#      --targets spaces        a Catbird nest session bearer, --nest-url https://api.catbird.blue.
#                              Swan lists Spaces per type for the session's own DID under its
#                              space: scopes and deletes with com.atproto.space.deleteSpace, which
#                              needs manage=delete on that type. Narrow with --space-type when the
#                              session lacks a type's scope.
#                              Conversation Spaces are skipped (the conversation scope has no
#                              manage, so deleting one fails and would stop the run before the
#                              mailbox Space); --include-conversation-spaces opts them in.
#      --targets mailbox-keys  a password (createSession) access token, --nest-url set to the
#                              account's PDS. nest refuses deleteRecord on mailboxKeys, and Swan
#                              refuses password sessions at Space listing and deletion.

# 4. Apply the invite-link migrations (159 -> 161). Only after step 2 wrote cutover-receipt.json,
#    with catbird-mls-server.service still stopped. Preflight first, then commit:
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/05-apply-invite-link-migrations.sql
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/05-apply-invite-link-migrations.sql

# 5. Deploy mls-ds (0x0010 + invite links) via catbird-deploy, then start catbird-circle-appview.
```

### 4. Why step 05 is separate

`04-assert-pq0010-post-cutover.sql` pins exactly 159 migrations and 100 `chat` tables, and the runner ends with it. The two invite-link migrations landed on main afterwards and add four tables, so they are applied by `05-apply-invite-link-migrations.sql` once the runner has passed. After step 05 commits, do not run `04` or the runner again: both refuse the 161-migration schema. Step 05 is idempotent and accepts only two states, 159 migrations at `20261201000001` or 161 at `20261202000003`, each with verified checksums. A deploy of the earlier `a71b2d3a` image does not need it.

The pre-cutover `catbird_mls.dump` in the backup directory is still the rollback point for this step: restoring it (see below) returns the database to the 158-migration state.

### 5. Step 06: the security-hardening migrations

Steps 05 and 06 run as `postgres`, not as the application role that sqlx migrates with. Both therefore end their commit transaction with `handoff-migration-object-ownership.inc.psql`, which reassigns every table, view, sequence, routine, enum and domain the running role owns in the application's schemas to the owner of `public._sqlx_migrations`, and fails the transaction if anything is left behind. Without it the server gets `42501 permission denied` on the new tables (this happened in the 2026-12-04 production cutover). Re-running a step that is already applied repeats the handoff, so it also repairs a database migrated by an older copy of these scripts.

`06-apply-security-hardening-migrations.sql` is not part of the cutover itself. Run it only when an image that contains the authorization and transport hardening is about to be deployed, after step 05 has committed and with `catbird-mls-server.service` stopped. It applies `20261203000001_space_grants.sql`, `20261203000002_chat_device_origin.sql` and `20261203000003_push_recipient_settlement.sql` in one transaction and records their sqlx SHA-384 checksums, taking the database from 161 to 164 migrations. It accepts only those two states. Preflight first, then commit:

```bash
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/06-apply-security-hardening-migrations.sql
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/06-apply-security-hardening-migrations.sql
```

The same image also stops trusting forwarded client addresses by default. Before deploying it, set `TRUSTED_PROXY_CIDRS=127.0.0.0/8,::1/128` for the mls-ds container (add the key to `pass_keys` in `/usr/local/lib/catbird-deploy/apply.py` and the value to Doppler `catbird-mls` `prd`), or every client shares one rate-limit bucket: the container uses host networking and Caddy connects from loopback. See `server/RATE_LIMITING.md`.

### 6. Step 07: pending-device expiry

`07-apply-pending-device-expiry-migration.sql` follows the same rules as step 06. Run it only when an image that expires abandoned `pending_approval` devices is about to be deployed, after step 06 has committed and with `catbird-mls-server.service` stopped. It applies `20261210000001_pending_device_expiry.sql` in one transaction and records its sqlx SHA-384 checksum, taking the database from 164 to 165 migrations. It accepts only those two states. Preflight first, then commit:

```bash
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/07-apply-pending-device-expiry-migration.sql
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/07-apply-pending-device-expiry-migration.sql
```

### 7. Step 08: Partridge cutover and trust tiers

`08-apply-partridge-cutover-migration.sql` follows the same rules as steps 06 and 07. Run it only when an image containing the Partridge cutover (`labyrinth` -> `partridge` schema rename, split device trust tiers, and dual-proof leaf-recovery admission proof) is about to be deployed, after step 07 has committed and with `catbird-mls-server.service` stopped. It applies `20261214000001_partridge_cutover_and_trust_tiers.sql` in one transaction and records its sqlx SHA-384 checksum, taking the database from 165 to 166 migrations. It accepts only those two states. Preflight first, then commit:

```bash
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/08-apply-partridge-cutover-migration.sql
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/08-apply-partridge-cutover-migration.sql
```

### 8. Step 09: Pair coordinator pinning & `activateReset` rate-limit indexes

`09-apply-pair-coordinator-pinning-migration.sql` follows the same rules as steps 06..08. Run it only when an image containing Workstream C P0-2/P1-3 (immutable per-generation 1:1 pair coordinator & peer home DS pinning plus `activateReset` rate-limit indexes) is about to be deployed, after step 08 has committed and with `catbird-mls-server.service` stopped. It applies `20261215000001_pin_pair_coordinator_per_generation.sql` in one transaction and records its sqlx SHA-384 checksum, taking the database from 166 to 167 migrations. It accepts only those two states. Preflight first, then commit:

```bash
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/09-apply-pair-coordinator-pinning-migration.sql
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/09-apply-pair-coordinator-pinning-migration.sql
```

### 9. Step 10: Admin-signed sequencer migration (`new_sequencer_did` on `chat.reset_requests`)

`10-apply-reset-sequencer-migration.sql` follows the same rules as steps 06..09. Run it only when an image containing Workstream C P2-5a (admin-signed `generation + 1` sequencer migration via `newSequencerDid` / `newSequencerTerm`) is about to be deployed, after step 09 has committed and with `catbird-mls-server.service` stopped. It applies `20261215000002_reset_request_sequencer_migration.sql` in one transaction and records its sqlx SHA-384 checksum, taking the database from 167 to 168 migrations. It accepts only those two states. Preflight first, then commit:

```bash
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/10-apply-reset-sequencer-migration.sql
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/10-apply-reset-sequencer-migration.sql
```

### 10. Step 11: Import invitation-limit repair (`chat.enforce_invitation_quota()`)

`11-apply-import-invitation-quota-migration.sql` follows the same rules as steps 06..10. Run it only when an image containing the repair is about to be deployed, after step 10 has committed. It applies `20261224000001_restore_historical_bootstrap_invitation_quota.sql` in one transaction and records its sqlx SHA-384 checksum, taking the database from 168 to 169 migrations. It accepts only those two states. Preflight first, then commit:

```bash
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/11-apply-import-invitation-quota-migration.sql
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/11-apply-import-invitation-quota-migration.sql
```

### 11. Step 11b: Account deletion records in the chat schema

`11b-apply-account-deletion-records-migration.sql` follows the same rules as steps 06..11. Run it only when an image that serves `blue.catbird.chat.deleteAccountData` is about to be deployed, after step 11 has committed. It applies `20261225000001_chat_account_deletion_records.sql` in one transaction and records its sqlx SHA-384 checksum, taking the database from 169 to 170 migrations. It accepts only those two states. The image that is already running keeps working, because it never reads the new tables. Preflight first, then commit:

```bash
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/11b-apply-account-deletion-records-migration.sql
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/11b-apply-account-deletion-records-migration.sql
```

### 12. Step 12: Space write-grant advisory lock triggers (`can_write`)

`12-apply-space-write-grant-locks-migration.sql` follows the same rules as steps 06..11b. Run it only when an image that serializes SpaceHost writes with write-grant advisory locks is about to be deployed, after step 11b has committed. It applies `20261229000001_space_write_grant_locks.sql` in one transaction and records its sqlx SHA-384 checksum, taking the database from 170 to 171 migrations. It accepts only those two states. Preflight first, then commit:

```bash
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/12-apply-space-write-grant-locks-migration.sql
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/12-apply-space-write-grant-locks-migration.sql
```

### 13. Step 13: Encrypted channels (`chat.channel_events`)

`13-apply-channel-migrations.sql` applies the five channel migrations, `20261231000001` through `20261231000005`, and records their sqlx SHA-384 checksums, taking the database from 171 to 176 migrations. Run it only when an image that serves channels is about to be deployed, after step 12 has committed, and keep `catbird-mls-server.service` stopped until it finishes. Rehearse it on a restored copy of the current `catbird_mls` backup first: the migrations fill new columns and validate constraints against every existing row.

Unlike the earlier steps, each migration commits in its own transaction. If one fails, the migrations before it stay committed. Fix the cause and run the file again; it continues with the first migration that is not recorded. Preflight first, then commit:

```bash
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/13-apply-channel-migrations.sql
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/13-apply-channel-migrations.sql
```

### 14. Step 14: Drop the Partridge and Space-host tables

`14-apply-drop-labyrinth-and-space-host-migration.sql` deletes tables and their rows. An mls-ds image built before the decoupling needs those tables, so once this step commits, going back to an older image also needs the database dump.

Run it only when all of these hold:

- step 13 has committed;
- the image without the Partridge handlers and Space host has run in production without trouble;
- `labyrinth-witness`, `labyrinth-recovery` and `atproto-spacesd` are running, and the data they take over has been moved and checked;
- every client build still in use reads and writes backups through those services;
- a fresh `pg_dump -Fc` of `catbird_mls` has been restored into a scratch database and checked;
- `catbird-mls-server.service` is stopped.

It applies `20261231000006_drop_labyrinth_and_space_host.sql` in one transaction and records its sqlx SHA-384 checksum, taking the database from 176 to 177 migrations. It accepts only those two states. Both modes print how many rows each table would lose. A commit is refused while any rows remain unless you pass `pq0010_data_moved=1`, which states that the rows have been moved and checked, or that you have decided to discard them. Preflight first, then commit:

```bash
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/14-apply-drop-labyrinth-and-space-host-migration.sql
sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -v pq0010_data_moved=1 -d catbird_mls \
  -f ./scripts/pq0010-cutover/14-apply-drop-labyrinth-and-space-host-migration.sql
```

**Rolling back step 14.** Until it commits, going back only means running the previous image, because its tables are untouched. After it commits, `14-restore-dropped-tables.sh` puts back just the dropped tables, their rows and the older close-wipe function from the dump, and keeps every message sent since. List first, then commit, with `catbird-mls-server.service` stopped:

```bash
./scripts/pq0010-cutover/14-restore-dropped-tables.sh <backup-dir>/catbird_mls.dump catbird_mls
./scripts/pq0010-cutover/14-restore-dropped-tables.sh <backup-dir>/catbird_mls.dump catbird_mls --commit
```

It runs in one transaction. It stops without changes if the dump lacks one of the tables, if a newer migration has been applied, or if a restored row refers to a conversation that was closed after the dump. Backups that clients wrote to the standalone services after the switch are not copied back. If anyone deleted their account after the dump, the restore brings their old rows back, so clear those accounts again before the server starts.

## Partial Cutover Recovery

The runner completes read-only preflight on all three databases before committing any change. The databases commit independently. The backup directory contains an append-only `cutover-progress.jsonl`, which records each step before submission and again after PostgreSQL returns success. If a step has only a `started` record, inspect that database to determine whether it committed. A timeout or interruption can occur after the database commits and before the completion record is written.

Keep MLS and Circle writers stopped if the cutover is interrupted. Preserve the original backup directory and inspect the journal and the read-only verification results before deciding whether to restore. Never use a fresh backup directory to retry blindly. A fresh backup of a partially changed database would not recover its original state. Avoid restoring the live Nest database or Valkey as part of recovering the MLS and Circle databases.

The runner writes `cutover-receipt.json` only after verification succeeds. A dry run can write a separate `dry-run-receipt.json` and leaves the execution receipts untouched. The Space inventory expects the `space` field from `listSpaces` and lists write-only entries separately when `spaceRev` is absent.

## Emergency Database Rollback Notes

- **`catbird_mls`**: Do **not** use `pg_restore --clean` (PostgreSQL partitioned table `outbound_queue_default` fails under `--clean`). Instead, with `catbird-mls-server.service` stopped, recreate `catbird_mls` and restore from `<backup-dir>/catbird_mls.dump`:
  ```bash
  sudo /usr/sbin/runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d postgres \
    -c "DROP DATABASE catbird_mls;" \
    -c "CREATE DATABASE catbird_mls;"
  sudo /usr/sbin/runuser -u postgres -- pg_restore --no-password --exit-on-error -d catbird_mls "<backup-dir>/catbird_mls.dump"
  ```
- **`circle_appview`**: Restore `<backup-dir>/circle_appview.dump` into a freshly recreated `circle_appview` database while `catbird-circle-appview.service` is stopped.
- **`catbird_push_prod` (`push_gateway_keys` only)**: Do **not** drop `catbird_push_prod`; if needed, re-import rows from `<backup-dir>/catbird_push_prod_push_gateway_keys.dump` (`pg_restore --data-only --table=push_gateway_keys`).
