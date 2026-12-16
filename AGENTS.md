# `mls-ds` Contributor & Agent Guide

`mls-ds` is Catbird's stateless federated RFC 9420 MLS delivery service and per-group sequencer on the AT Protocol.

## Version Control & Confidentiality Rules

- **Jujutsu (`jj`) only:** `jj` is the sole VCS writer in colocated checkouts. A detached Git `HEAD` is normal. Never run mutating `git` commands (`git commit`, `git checkout`, `git reset`, `git rebase`, `git push`). Scope commits cleanly and run `jj new` after committing.
- **Confidentiality gate (`D10_CONFIDENTIALITY`):** Never write internal review-tracker tokens in documentation, comments, commit messages, or tests. Always use public specification identifiers (`CB-44`–`CB-48`, `I1`–`I16`, `D-1`–`D-10`, `O1`–`O13`).
- **Memory safety:** Both workspace crates (`server/` and `codegen/`) enforce `#![forbid(unsafe_code)]` (`66802fdf3d16`). Do not remove or weaken this attribute.

## Workspace Layout

| Path | Crate / Binary | Role |
|---|---|---|
| `server/` | `catbird-server` (default workspace member) | Axum 0.8 MLS delivery service, per-group sequencer, `I13` (`#mls-receipt-1`) receipt issuer, S2S federation engine, and stateless `/rendezvous` relay. |
| `codegen/` | `mls-codegen` (`gen-lexicons`) | Standalone lexicon codegen tool retained for explicit local schema generation. `catbird-server` imports generated types from `petrel-catbird` (`server/src/blue_catbird.rs`). |
| `e2e-tests/` | `mls-e2e-tests` (excluded from workspace) | Multi-device, direct-request, reset/failover, and two-node Docker federation integration tests. |
| `e2e-birdaemon/` | `e2e-birdaemon` (excluded from workspace) | Two-home full-cutover suite exercising `BIRDaemon` against `clean_slate_federation_fixture`. |
| `scripts/pq0010-cutover/` | SQL & Python ops runners | Transactional `0x0010` clean-slate cutover scripts plus hand-run incremental migration steps `05`–`10` (`159` -> `168` migrations). |

## Architecture & Protocol Boundaries

1. **Decoupled MLS Sequencing Plane (`CB-44`–`CB-48`):**
   - `mls-ds` is strictly a live RFC 9420 sequencing relay (`I2` gap-free `seq`) and `I13` (`#mls-receipt-1`) receipt issuer. It holds zero MLS group secrets, zero message plaintext, and zero media blobs.
   - Long-term encrypted history archives (`blue.catbird.partridge.*`) live in AT Protocol Spaces (`#atproto_spaces`). Under `CB-44`–`CB-48`, history backup epoch-witness chains, v3 recovery-share custody, and non-Spaces PDS fallback hosting belong to `labyrinth-witness`, `labyrinth-recovery`, and `atproto-spacesd` rather than `mls-ds` (any transitional `partridge` / `space_host` handlers remaining on `main` from `#108` are slated for removal when `feat/decouple-labyrinth-mls-ds` merges; do not add new backup, Space ACL, or recovery-share state to `mls-ds`).
2. **Cryptographic Profile (`#108`, `#110`):**
   - OpenMLS `=0.10.0-rc.1` (`openmls_libcrux_crypto =0.5.0-rc.1`, `libcrux-kem =0.0.11`) with hybrid PQ ciphersuite `0x0010` (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`).
   - Bounded `0xFF02` (`partridge_epoch_floor`) `LeafNode` capability floor extension (`6d157280e87a`, Workstream D §1a).
   - Leaf-per-device (`{did}#{device_uuid}`, up to 10 devices per account); automatic `External Commit` is forbidden (`I3`).
3. **Client & Federation Surfaces:**
   - **44 authenticated `blue.catbird.chat.*` HTTP XRPC endpoints** (matching `blue.catbird.chat.authFull` and `nest`'s `CHAT_ENDPOINTS` allowlist), plus public unauthenticated `getInviteLinkPreview` and ticket-authenticated WebSocket `subscribeEvents` (46 mounted `blue.catbird.chat.*` routes total, pinned by `chat_protocol_route_inventory`).
   - **Workstream C resilience (`#109`):** 1:1 Pair coordinator (lowest-sorting normalized `mls-ds` DID) and peer home DS are pinned immutably per generation (`20261215000001`); `activateReset` is rate-limited; `P2-5a` supports admin-signed `generation + 1` sequencer migration via `newSequencerDid` (`20261215000002`); `P2-6` records control-seq continuity markers across generation resets.
   - **Retention & dormancy (`I14`):** Application ciphertexts are pruned once active non-sender devices acknowledge receipt or at a **72-hour** maximum ceiling. Devices inactive > **48 hours** transition to dormant so offline devices never stall active-device receipt cleanup; abandoned `pending_approval` devices expire after 7 days (`#105`).

## Build, Lint & Test

Check out pinned sibling repositories (`Petrel`, `PetrelCatbird`, and—until `feat/decouple-labyrinth-mls-ds` drops `labyrinth-protocol` from `server/Cargo.toml`—`labyrinth`; plus `catbird-mls` and `catbird-atproto` for `e2e-tests/`) at the commits listed in `.github/workflows/mls-deploy.yml`:

```bash
# Build server binary and verify route inventory (no PostgreSQL needed)
cargo build --locked --package catbird-server --bin catbird-server
cargo test --locked --package catbird-server --test chat_protocol_route_inventory

# Format, Clippy, and static policy / log-redaction lints
(cd server && cargo fmt -- --check)
(cd server && cargo clippy --lib --bins --features namespace-bluecatbird,server-bin -- -D warnings)
(cd server && ./scripts/log_redaction_lint.sh)
./server/scripts/did_web_builder_lint.sh
./server/scripts/check_idempotency_schema.sh
./server/scripts/check_deploy_policy.sh
./server/scripts/check_chat_production_proof_policy.sh
python3 server/scripts/test_ops_safety.py
```

For PostgreSQL 16 integration suites (`--features test-support` and `--features sim`), migration rules (`YYYYMMDDNNNNNN_description.sql`), and two-node federation tests, see [`server/AGENTS.md`](server/AGENTS.md) and [`server/README.md`](server/README.md#tests).
