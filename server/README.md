# Catbird MLS server (`catbird-server`)

The Rust/Axum delivery service and per-group RFC 9420 MLS sequencer behind `blue.catbird.chat`. `catbird-server` enforces `#![forbid(unsafe_code)]`, validates OpenMLS `0.10.0-rc.1` (`0x0010` `MLKEM768X25519`) public structures and bounded `0xFF02` (`partridge_epoch_floor`) `LeafNode` extensions (`#110`), and consumes canonical AT Protocol / Catbird bindings from `Petrel` and `PetrelCatbird`. Operators start with [../SELF_HOSTING.md](../SELF_HOSTING.md).

**Migrations are held.** Startup applies pending migrations to `DATABASE_URL` unless `SKIP_MIGRATIONS` is set. Never start this tree, `make deploy` or `make migrate` against a production database until the production migration is authorized. See `migrations/README.md` and [`../scripts/pq0010-cutover/README.md`](../scripts/pq0010-cutover/README.md) (steps `00`–`10`).

## Build and run

Place the pinned `Petrel` and `PetrelCatbird` checkouts (plus `labyrinth` until `feat/decouple-labyrinth-mls-ds` drops the transitional `labyrinth-protocol` dependency under `CB-44`–`CB-48`) beside this repository. Configure a development PostgreSQL 16 database before running the binary. See the [developer quickstart](../DEVELOPER_QUICKSTART.md).

From `server/` (default features `namespace-bluecatbird` and `server-bin`):

```sh
cargo build --locked --bin catbird-server
cargo run --locked --bin catbird-server
```

`CMAKE_POLICY_VERSION_MINIMUM=3.5` is set in `.cargo/config.toml`. For the reproducible release toolchain (`1.97.1`) and sibling revisions, see [../.github/workflows/mls-deploy.yml](../.github/workflows/mls-deploy.yml).

## Routes

`src/main.rs` mounts the surfaces below. Request bodies are limited to 4 MiB by default, 12 MiB on KeyPackage batch routes (`enrollDevice`, `replenishKeyPackages`), 15 MiB on single-artifact MLS paths, and 16 MiB on direct-request publication paths (`server/src/lib.rs::request_body_limit`).

| Prefix | Mounted when | Notes |
|---|---|---|
| `/health`, `/health/live`, `/health/ready` | always | Liveness and readiness probes |
| `/metrics` | `ENABLE_METRICS` is truthy | `METRICS_TOKEN`, if set, is a required bearer token |
| `blue.catbird.chat.*` | always | **44 authenticated HTTP XRPC endpoints** (matching `blue.catbird.chat.authFull`), plus public `getInviteLinkPreview` and WebSocket `subscribeEvents` (46 routes total); answers `CutoverRequired` until `CHAT_CUTOVER_ENABLED` is set |
| `blue.catbird.mlsDS.*` | always | S2S federation transport, group invite-link / join-request relays, and peer administration |
| `/rendezvous`, `/rendezvous/{id}` | always | Unauthenticated, identity-free ephemeral pairing relay (`POST`, `GET`, `PUT` with strong `If-Match`, `DELETE`; ≤ 16 KiB opaque bytes, 180 s TTL, `ETag` `1..=3`, per-IP rate-limited) |
| `did:web` document path | `RECEIPT_ISSUANCE_MODE=issue` | Serves `RECEIPT_DID_DOCUMENT_JSON` (`/.well-known/did.json` or `/<path>/did.json`) |

> **Decoupling note (`CB-44`–`CB-48`):** `mls-ds` is strictly the live RFC 9420 MLS sequencing relay and `I13` (`#mls-receipt-1`) receipt issuer. History backup epoch-witness chains, v3 recovery-share custody, and fallback Space hosting are decoupled into `labyrinth-witness`, `labyrinth-recovery`, and `atproto-spacesd` (and member PDSes advertising `#atproto_spaces` under `blue.catbird.partridge.*`). Any transitional `blue.catbird.partridge.*` (`1.5 MiB` body cap) or `com.atproto.space.*` compatibility mounts still compiled on `main` (`b5b2de074e46` from `#108`) are retired by `feat/decouple-labyrinth-mls-ds` (`blue.catbird.labyrinth.*` is already retired).

### Client: `blue.catbird.chat.*`

Clients call only their home DS. Calls authenticate with an ATProto service-auth JWT for `{SERVICE_DID}#atproto_mls`: at most 60 s lifetime, exact `lxm`, unique `jti`. The public `getInviteLinkPreview` query accepts unauthenticated requests (and `OPTIONS`). The `subscribeEvents` WebSocket presents a one-use ticket from `getSubscriptionTicket`. Mutations carry the device's Ed25519 signed request; `approveDevice` enforces verified actor identity (`7515ec335989`). Device-scoped chat GETs also require the enrolled device's Ed25519 signature over the endpoint, canonical query, account DID, device ID and issuance time.

Enabling chat cutover **or federation** requires a valid service signer: federation requires `SIGNING_KEY_PEM`, while chat additionally requires `RECEIPT_ISSUANCE_MODE=issue` with valid `RECEIPT_SIGNING_KEY_PEM`, `RECEIPT_VERIFICATION_METHOD`, and `RECEIPT_DID_DOCUMENT_JSON`, with the two signing keys distinct. A signer-enabled server rejects an application send without `archiveCommitment` before sequencing it, so every accepted application entry receives an `I13` receipt.

| Method (body limit) | Endpoints |
|---|---|
| GET | `getDirectRequestOutcome`, `getDeviceKey`, `getDevices`, `getOwnDevices`, `getConversationState`, `getEntries`, `getConversations`, `getPendingWelcomes`, `getLeafRecoveryInbox`, `listInviteLinks`, `listJoinRequests`, `listOwnJoinRequests`, plus public `getInviteLinkPreview` (unauthenticated, also `OPTIONS`) and `subscribeEvents` (WebSocket) |
| POST (16 MiB) | `publishDirectRequestKeys`, `publishDirectRequest` |
| POST (15 MiB) | `createConversation`, `submitTransition`, `sendMessage` |
| POST (12 MiB) | `enrollDevice`, `replenishKeyPackages` |
| POST (256 KiB) | `createInviteLink`, `redeemInviteLink` |
| POST (64 KiB) | `revokeInviteLink`, `resolveJoinRequest`, `withdrawJoinRequest`, `prepareDirectRequest`, `cancelDirectRequestPreparation`, `registerPushGateway`, `relaySpaceCredential`, `relaySpaceRead`, `acknowledgeEntries` |
| POST (4 MiB) | `approveDevice`, `requestReset`, `activateReset`, `revokeDevice`, `acknowledgeWelcome`, `rejectWelcome`, `requestLeafRecovery`, `cancelLeafRecovery`, `requestLeave`, `cancelLeave`, `closeConversation`, `publishTyping`, `acceptConversation`, `getSubscriptionTicket` |

The 12 authenticated GET queries + 32 POST procedures = **44 authenticated HTTP XRPC endpoints** (matching `blue.catbird.chat.authFull` and `nest`'s `CHAT_ENDPOINTS` allowlist), pinned alongside `getInviteLinkPreview` and `subscribeEvents` by `chat_protocol_route_inventory`. Pre-clean-slate `blue.catbird.mlsChat.*` and `blue.catbird.mls.*` routes return `404`.

Workstream C (`#109`) adds per-generation 1:1 Pair coordinator pinning (`20261215000001`), dedicated `activateReset` rate-limit enforcement, admin-signed `generation + 1` sequencer migration via optional immutable `newSequencerDid` on `requestReset` / `activateReset` (`P2-5a`, `20261215000002`), and `P2-6` control-seq continuity markers across generation transitions. Workstream D (`#110`) admits bounded `0xFF02` (`partridge_epoch_floor`) `LeafNode` extensions on device enrollment, KeyPackage replenishment, and transitions.

### Server to server: `blue.catbird.mlsDS.*`

[../SELF_HOSTING.md](../SELF_HOSTING.md#3-federation-and-peer-policy) describes ES256 `#atproto` authentication, peer policy, and the emergency kill switch.

| Group | Routes |
|---|---|
| Original DS routes | POST `deliverMessage`, `deliverWelcome`, `submitCommit` (15 MiB each), `transferSequencer`; GET `fetchKeyPackage` (reserves a recovery KeyPackage for the calling DS), `getConvoDigest`, `getConvoEvents`, `healthCheck` (unauthenticated) |
| Peer administration | GET `getFederationPeers`, `getFederationMode`; POST `upsertFederationPeer`, `deleteFederationPeer`, `setFederationMode` (callers in `FEDERATION_ADMIN_DIDS`). GET `resolveDeliveryService` (any authenticated user). |
| Groups and cross-home effects | POST `relayGroupMutation`, `deliverGroupEntry`, `deliverTransportControlEntry` (15 MiB each); `resolveGroupDevices`; `fetchKeyPackage` (pending participant's signed acceptance or active member's signed leaf-recovery request); `getGroupConversationState`, `getGroupPendingWelcomes`, `notifyEntriesPruned` (64 KiB each); `getGroupRecoveryReadWindow` (8 KiB); `relayEntryAck`, `relayAccountDeletion` (16 KiB each) |
| Group invite links and join requests | POST `relayInviteLinkMutation`, `getGroupInviteLinks`, `getGroupJoinRequests`, `deliverJoinRequestEvent` |
| C33 direct requests | POST `reserveRecipientBootstrap`, `releaseRecipientBootstrap`, `prepareDirectRequest`, `deliverAcceptance`, `deliverAcceptanceEntry` (64 KiB each); `publishDirectRequest`, `deliverDirectRequest` (16 MiB each); `relaySendMessage`, `deliverMessageEntry` (15 MiB each); GET `getDirectRequestOutcome` |

## Background workers

| Worker | Runs when |
|---|---|
| Federation outbox handoff | always |
| Outbound S2S queue and reconciliation | federation enabled and `SIGNING_KEY_PEM` set |
| Expiry sweeper (active-device receipt cleanup, **72-hour** application ciphertext ceiling, request expiry, 7-day abandoned `pending_approval` device expiry) and **48-hour** device dormancy | `CHAT_CUTOVER_ENABLED` |
| Direct-request push wakes | `CHAT_REQUEST_PUSH_ENABLED` |
| Rate-limiter, rendezvous TTL, and JTI-replay cleanup | always, periodic in-process sweep |

## Configuration

[../SELF_HOSTING.md](../SELF_HOSTING.md#2-identity-and-keys) lists identity, key, chat, federation and push variables. Other server settings:

| Variable | Default | Notes |
|---|---|---|
| `SERVER_HOST`, `SERVER_PORT` | `0.0.0.0`, `8080` | `SERVER_HOST` must be an IP literal |
| `RUST_LOG` | `debug` (debug build), `warn` (release) | |
| `ENFORCE_LXM`, `ENFORCE_JTI` | `true` | Disabling either needs `ALLOW_UNSAFE_AUTH`, which production refuses |
| `JTI_TTL_SECONDS` | `360` | JTI replay window |
| `DEVICE_AUTH_MODE` | `observe` | `observe`, `enroll` or `require` |
| `TRUSTED_PROXY_CIDRS` | empty | Ingress proxy CIDRs trusted for forwarded client IP headers |
| `SSE_BUFFER_SIZE` | `5000` | |
| `REQUEST_BODY_READ_IDLE_TIMEOUT_MS`, `REQUEST_BODY_READ_TOTAL_TIMEOUT_MS`, `LARGE_BODY_READ_TOTAL_TIMEOUT_MS` | `15000`, `120000`, `300000` | Capped at 60 000, 600 000 and 600 000 |
| `RATE_LIMIT_*`, `FEDERATION_RATE_LIMIT_*` | see [RATE_LIMITING.md](RATE_LIMITING.md) | |
| `FEDERATION_SEQUENCER_FAILOVER_MIN_STALE_SECS`, `FEDERATION_SEQUENCER_TRANSFER_MAX_TERM_JUMP` | `30`, `8` | Original `transferSequencer` path |
| `CHAT_DIRECT_REQUEST_MAX_RETAINED_ACCOUNT_BYTES` | `268435456` | Allowed range 64 MiB to 8 GiB |

## Tests

PostgreSQL 16 on `127.0.0.1:5432`, with a role that can create databases. Each test mints and drops its own database; the guarded URLs below name only the maintenance database and must match exactly.

| Suite | Environment |
|---|---|
| Disposable full-catalog tests (lib and most integration targets) | `TEST_DATABASE_URL=postgresql://127.0.0.1:5432/catbird_chat_protocol_test_20260722` and `CHAT_OPERATION_CLAIM_ACTIVATION_APPROVED=handlers-and-legacy-apis-sealed` |
| Direct-request suites sharing `tests/common/direct_request_migrations.rs` | `REQUEST_TEST_DATABASE_URL=postgresql://127.0.0.1:5432/catbird_direct_requests_test_20260919` |

Feature gates: `test-support` is required by the fixture binaries (`federation_fixture`, `encrypted_request_server_fixture`, `clean_slate_federation_fixture`) and by integration targets including `workstream_c_resilience`, `federation_group_and_space_relay`, `chat_protocol_federation_routing`, `chat_protocol_federation_router`, `chat_protocol_federation_outbox_retry`, `chat_protocol_remote_prefix_bootstrap`, `federation_fixture_cli`, `federation_fixture_auth_profile`, `w2d_multidevice_pruning_and_spaces_nov12`, `entry_payload_pruning_and_contiguity`, `c33_expiry_and_space_roster`, `gate8_security_suite`, and `push_gateway_and_ssrf`. `deterministic_server_clock_test` requires `sim`.

```sh
cargo fmt --check
cargo clippy --lib --bins --features namespace-bluecatbird,server-bin -- -D warnings
cargo clippy --all-targets --features sim,test-support -- -D warnings
cargo test --features test-support --test workstream_c_resilience
cargo test --features test-support --test federation_group_and_space_relay
cargo test --features sim --test deterministic_server_clock_test
cargo test --test clean_chat_empty_preflight
```

`clean_chat_empty_preflight` runs `scripts/assert_clean_chat_empty.sql`, which accepts only a sealed migration catalog. The generated catalog covers 159 migrations through `20261201000001`. Nine later migrations (`20261202000001` through `20261215000002`, bringing the total to 168; see steps `05`–`10` in [`../scripts/pq0010-cutover/README.md`](../scripts/pq0010-cutover/README.md)) are outside that generated seal. See `migrations/README.md` for exact versions and resealing commands. Never hand-edit the generated relation or checksum arrays.

`../scripts/federation-hostile-test-gate.sh` runs the hostile-peer regressions (group relay security, peer policy, untrusted JWT issuers, hostile bootstrap admission, forged or mismatched receipts, untrusted-peer routing).

Two-home end-to-end suites, from the repository root (`e2e-tests` and `e2e-birdaemon` are outside the workspace; `e2e-birdaemon` also needs `../BIRDaemon`):

```sh
cargo build --locked --manifest-path server/Cargo.toml --features test-support --bin clean_slate_federation_fixture
cargo test --manifest-path e2e-birdaemon/Cargo.toml --features labyrinth --test federation_spaces_full_cutover
CMAKE_POLICY_VERSION_MINIMUM=3.5 cargo test --locked --manifest-path e2e-tests/Cargo.toml --test federation_two_node -- --ignored --test-threads=1
```

`e2e-tests/federation-two-node-e2e.sh` runs the shorter Compose readiness, peer-authentication and receipt-configuration smoke. The local client gateway is documented in [../e2e-tests/CLIENT_RUNTIME_GATEWAY.md](../e2e-tests/CLIENT_RUNTIME_GATEWAY.md).

## Make targets

`make build`, `make run`, `make test`, `make logs`, `make status`, and systemd `start`, `stop` and `restart`. `make migrate` runs `scripts/run-migrations.sh` without logging credentials. `make reset-dev-db URL=...` resets only a verified local Compose federation container (`localhost` / `127.0.0.1` on `:5433` or `:5434`) via `scripts/reset-dev-db.sh`. There is no production wipe target.

## Other documents

- `migrations/README.md`: migration chain, gates, and per-migration contracts.
- [../scripts/pq0010-cutover/README.md](../scripts/pq0010-cutover/README.md): `0x0010` clean-slate cutover and incremental production SQL steps `05`–`10`.
- [RATE_LIMITING.md](RATE_LIMITING.md): per-IP, per-DID and per-peer limits.
- [scripts/README.md](scripts/README.md): operational scripts.
- [../docs/SPACE_CONVERSATION_STORAGE.md](../docs/SPACE_CONVERSATION_STORAGE.md): close, account deletion, and decoupled conversation Spaces.
- `DATABASE_SCHEMA.md`, `DB_*.md`, `DEPLOYMENT*.md`, `QUICK_REFERENCE.md` and `CLIENT_INTEGRATION_GUIDE.md` describe the pre-clean-slate `public` schema and `blue.catbird.mls*` APIs that migration `20261031200001` removed; they are retained solely as historical records.
