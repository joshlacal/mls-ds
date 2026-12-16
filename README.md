# mls-ds

Stateless federated Messaging Layer Security (MLS, RFC 9420) delivery service and per-group sequencer for Catbird encrypted chat on the AT Protocol.

## Overview

Each AT Protocol account declares a home delivery service in `blue.catbird.chat.declaration/self` on its Personal Data Server (PDS). Clients connect exclusively to their home `mls-ds` using AT Protocol service-auth JWTs (`#atproto_mls`) and Ed25519 device-signed requests, while home servers federate over ES256-authenticated server-to-server (`blue.catbird.mlsDS.*`) RPCs.

- **Post-quantum MLS (`0x0010`) & `0xFF02` leaf capability floor (`#110`):** Validates OpenMLS `0.10.0-rc.1` public structures for hybrid ciphersuite `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (`0x0010`) and enforces bounded `0xFF02` (`partridge_epoch_floor`) `LeafNode` extensions while holding zero MLS group secrets, zero message plaintext, and zero media blobs.
- **Pure sequencing & `I13` receipts (`CB-44`–`CB-48` decoupling):** `mls-ds` acts strictly as a per-group RFC 9420 sequencing relay (`I2` gap-free `seq`) and `I13` (`#mls-receipt-1`) receipt issuer. Encrypted history archives live in AT Protocol Spaces (`blue.catbird.partridge.*`), while history backup epoch-witness chains, v3 recovery-share custody, and non-Spaces PDS fallback hosting are decoupled into `labyrinth-witness`, `labyrinth-recovery`, and `atproto-spacesd`.
- **44 authenticated `blue.catbird.chat.*` HTTP XRPC endpoints:** Serves the 44 authenticated client HTTP procedures and queries in `blue.catbird.chat.authFull` (plus public unauthenticated `getInviteLinkPreview` and ticket-authenticated WebSocket `subscribeEvents`), including zero-trust encrypted group invite links and join requests (`#85`), leaf-per-device enrollment (up to 10 devices per account, automatic `External Commit` forbidden per `I3`), and encrypted 1:1 direct requests.
- **Deterministic Pair coordinator & sequencer migration (`#109`):** Pins the deterministic 1:1 Pair coordinator (lowest-sorting normalized `mls-ds` DID) and peer home DS immutably per generation (`20261215000001`), rate-limits `activateReset`, supports admin-signed `generation + 1` sequencer migration via `newSequencerDid` (`P2-5a`, `20261215000002`), and emits control-seq continuity markers (`P2-6`) across generation resets.
- **72-hour ephemeral retention & 48-hour dormancy (`I14`):** Deletes encrypted application payloads once active non-sender devices acknowledge receipt or at a hard **72-hour** ceiling (retaining only sequence coordinates, digests, signatures, and `I13` receipts). Devices inactive for more than **48 hours** become dormant so offline devices never block active-device cleanup, and abandoned `pending_approval` devices expire after 7 days (`#105`).
- **Blind push wakes (`SealedWake` v2):** Dispatches ES256-signed wake metadata to the account's registered push gateway (`nest`), which seals and pads the APNs or FCM payload without exposing plaintext or raw push tokens to `mls-ds`.
- **Petrel Rust SDK & memory safety:** Built on Axum 0.8, PostgreSQL 16 (`sslmode=verify-full` on remote hosts; no Redis), and the `Petrel` / `PetrelCatbird` Rust crates (`petrel-core`, `petrel-crypto`, `petrel-lexicon`, `petrel-spaces`, `petrel-catbird`), enforcing `#![forbid(unsafe_code)]` across `server` and `codegen`.

## Workspace Layout

- [`server/`](server/README.md) (`catbird-server`): Production Rust/Axum MLS delivery service and sequencer.
- [`codegen/`](codegen/README.md) (`mls-codegen`): Standalone CLI (`gen-lexicons`) retained for explicit local lexicon generation (`catbird-server` consumes canonical generated types from `petrel-catbird`).
- `e2e-tests/` (`mls-e2e-tests`) & `e2e-birdaemon/`: Standalone multi-home federation and end-to-end encrypted chat integration suites.

## Documentation

- Contributor & coding-agent guide: [AGENTS.md](AGENTS.md) · [server/AGENTS.md](server/AGENTS.md)
- Self-hosting & production environment variables: [SELF_HOSTING.md](SELF_HOSTING.md)
- Deployment quickstart & cutover steps: [DEPLOYMENT_QUICK_START.md](DEPLOYMENT_QUICK_START.md) · [scripts/pq0010-cutover/README.md](scripts/pq0010-cutover/README.md)
- Build and test the service: [DEVELOPER_QUICKSTART.md](DEVELOPER_QUICKSTART.md)
- Current routes and runtime settings: [server/README.md](server/README.md)
- Lexicon codegen tool: [codegen/README.md](codegen/README.md)
- Current migration catalog: `server/migrations/README.md`
- Security policy & coordinated disclosure: [SECURITY.md](SECURITY.md)
