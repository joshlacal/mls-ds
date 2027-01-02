# mls-ds

Federated Messaging Layer Security (MLS, RFC 9420) delivery service and per-group sequencer for Catbird encrypted chat on the AT Protocol.

## Overview

This server sequences messages and signs receipts. Encrypted history Spaces, the directory witness and recovery shares run in the separate `atproto-spacesd`, `labyrinth-witness` and `labyrinth-recovery` services. Move clients and data to those services first: see the [cutover guide](scripts/pq0010-cutover/README.md).

Each AT Protocol account declares a home delivery service in `blue.catbird.chat.declaration/self` on its Personal Data Server (PDS). Clients connect exclusively to their home `mls-ds` using AT Protocol service-auth JWTs (`#atproto_mls`) and Ed25519 device-signed requests, while home servers federate over ES256-authenticated server-to-server (`blue.catbird.mlsDS.*`) RPCs.

- **Post-quantum MLS (`0x0010`) & `0xFF02` leaf capability floor (`#110`):** Validates OpenMLS `0.10.0-rc.1` public structures for hybrid ciphersuite `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (`0x0010`) and enforces bounded `0xFF02` (`partridge_epoch_floor`) `LeafNode` extensions while holding zero MLS group secrets, zero message plaintext, and zero media blobs.
- **Sequencing & `I13` receipts (`CB-44`–`CB-48` decoupling):** `mls-ds` acts as a per-group RFC 9420 sequencing relay (`I2` gap-free `seq`) and `I13` (`#mls-receipt-1`) receipt issuer. Encrypted history archives live in AT Protocol Spaces (`blue.catbird.partridge.*`), while history backup epoch-witness chains, v3 recovery-share custody, and non-Spaces PDS fallback hosting run separately in `labyrinth-witness`, `labyrinth-recovery`, and `atproto-spacesd`.
- **43 authenticated `blue.catbird.chat.*` HTTP XRPC endpoints:** Serves every authenticated client HTTP procedure and query in `blue.catbird.chat.authFull` except the retired `relaySpaceCredential` and `relaySpaceRead` (plus public unauthenticated `getInviteLinkPreview` and ticket-authenticated WebSocket `subscribeEvents`), including zero-trust encrypted group invite links and join requests (`#85`), leaf-per-device enrollment (up to 10 devices per account, automatic `External Commit` forbidden per `I3`), and encrypted 1:1 direct requests.
- **Deterministic Pair coordinator & sequencer migration (`#109`):** Pins the deterministic 1:1 Pair coordinator (lowest-sorting normalized `mls-ds` DID) and peer home DS immutably per generation (`20261215000001`), rate-limits `activateReset`, supports admin-signed `generation + 1` sequencer migration via `newSequencerDid` (`P2-5a`, `20261215000002`), and emits control-seq continuity markers (`P2-6`) across generation resets.
- **Application payload retention (`I14`).** Routine cleanup requires both the recipient acknowledgements and a 72-hour minimum age. The expiry sweep prunes remaining application ciphertext at 30 days and preserves sequence numbers, digests and receipts. Device dormancy uses 60 days of inactivity plus one day to account for timestamps rounded to UTC days. Abandoned pending approvals expire after seven days by default. See [retention and dormancy](SELF_HOSTING.md#6-retention-active-device-cleanup-and-dormancy-g6-i14).
- **Blind push wakes (`SealedWake` v2):** Dispatches ES256-signed wake metadata to the account's registered push gateway (`nest`), which seals and pads the APNs or FCM payload without exposing plaintext or raw push tokens to `mls-ds`.
- **Petrel Rust SDK & memory safety:** Built on Axum 0.8, PostgreSQL 16 (`sslmode=verify-full` on remote hosts; no Redis), and the `Petrel` / `PetrelCatbird` Rust crates (`petrel-core`, `petrel-crypto`, `petrel-lexicon`, `petrel-spaces`, `petrel-catbird`), enforcing `#![forbid(unsafe_code)]` in `server`.

## Workspace Layout

- [`server/`](server/README.md) (`catbird-server`): Production Rust/Axum MLS delivery service and sequencer (`catbird-server` consumes canonical generated types from `petrel-catbird`).
- `e2e-tests/` (`mls-e2e-tests`) & `e2e-birdaemon/`: Standalone multi-home federation and end-to-end encrypted chat integration suites.

## Pre-commit Hooks

Install [`lefthook`](https://github.com/evilmartians/lefthook) and enable the repository hooks so formatting (`cargo fmt`) and strict `cargo clippy --all-targets -- -D warnings` checks run automatically on staged Rust changes before pushing:

```bash
brew install lefthook
# or: go install github.com/evilmartians/lefthook@latest

make setup-hooks   # or: lefthook install
```

## Documentation

- Contributor & coding-agent guide: [AGENTS.md](AGENTS.md) · [server/AGENTS.md](server/AGENTS.md)
- Self-hosting & production environment variables: [SELF_HOSTING.md](SELF_HOSTING.md)
- Deployment quickstart & cutover steps: [DEPLOYMENT_QUICK_START.md](DEPLOYMENT_QUICK_START.md) · [scripts/pq0010-cutover/README.md](scripts/pq0010-cutover/README.md)
- Build and test the service: [DEVELOPER_QUICKSTART.md](DEVELOPER_QUICKSTART.md)
- Current routes and runtime settings: [server/README.md](server/README.md)
- Current migration catalog: `server/migrations/README.md`
- Security policy & coordinated disclosure: [SECURITY.md](SECURITY.md)
