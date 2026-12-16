# Quick Start: `mls-ds` Production Deployment

Concise production deployment reference for `catbird-server` (`mls-ds`). For complete configuration variables, federation peer policy, and retention contracts, see [SELF_HOSTING.md](SELF_HOSTING.md) and [server/README.md](server/README.md).

## Production Architecture

```text
Internet (HTTPS / WSS, TLS 1.3)
  -> Reverse Proxy (Caddy, loopback forwarding with TRUSTED_PROXY_CIDRS=127.0.0.0/8,::1/128)
     -> catbird-mls-server.service (Rust / Axum 0.8, #![forbid(unsafe_code)])
        -> PostgreSQL 16 (remote connections enforce sslmode=verify-full; no Redis or S3 used)
```

- **Protocol profile:** OpenMLS `0.10.0-rc.1` with hybrid post-quantum suite `0x0010` (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`) and bounded `0xFF02` (`partridge_epoch_floor`) `LeafNode` capability floor extension (`#110`).
- **Scope (`CB-44`–`CB-48`):** `mls-ds` is a per-group RFC 9420 MLS sequencing relay (`I2`) and `I13` (`#mls-receipt-1`) receipt issuer with a 72-hour minimum age for acknowledgement-based pruning, a 30-day ciphertext ceiling and a 60-day dormancy threshold plus one day for timestamp rounding. Encrypted history archives live in AT Protocol Spaces (`blue.catbird.partridge.*`), while history backup witness chains, v3 recovery-share custody, and fallback Space hosting can run separately in `labyrinth-witness`, `labyrinth-recovery`, and `atproto-spacesd`.

## Required Production Settings

Production release builds fail closed at startup if any of the following invariants are violated:

1. **Identity & distinct P-256 keys:**
   - `SERVICE_DID`: Public `did:web` or `did:plc` of this delivery service (advertising `#atproto_mls` of type `AtprotoMLSDeliveryService`, `#atproto`, and `#mls-receipt-1`).
   - `SIGNING_KEY_PEM`: PKCS#8 P-256 private key for `#atproto` (S2S service-auth JWTs, ACK/prune/deletion relays, and `blue.catbird.push.deliver` wakes).
   - `RECEIPT_ISSUANCE_MODE=issue`, `RECEIPT_SIGNING_KEY_PEM`, `RECEIPT_VERIFICATION_METHOD={SERVICE_DID}#mls-receipt-1`, and `RECEIPT_DID_DOCUMENT_JSON`: Dedicated P-256 `I13` receipt signer (must be distinct from `SIGNING_KEY_PEM`).
   - `CHAT_CUTOVER_ENABLED=1`, `CHAT_CURSOR_KEY_ID`, `CHAT_CURSOR_SEALING_SECRET` (32-byte base64url), and `CHAT_SUBSCRIPTION_ENDPOINT`.
2. **Forbidden flags in production:** `ALLOW_UNSAFE_AUTH` and `FEDERATION_ALLOW_INSECURE_HTTP` must remain unset.
3. **Reverse proxy & rate limiting:** Set `TRUSTED_PROXY_CIDRS` strictly to your local ingress proxy CIDRs (e.g., `127.0.0.0/8,::1/128`) so per-IP token buckets (`server/RATE_LIMITING.md`) do not collapse behind loopback forwarding.
4. **PostgreSQL 16 & migrations:** `DATABASE_URL` (remote hosts automatically require `sslmode=verify-full`). Startup applies pending `server/migrations/` unless `SKIP_MIGRATIONS=1` is set. Review `server/migrations/README.md` and the transactional cutover / incremental SQL scripts (`00` through `10`, covering migrations through `20261215000002_reset_request_sequencer_migration.sql`) in [`scripts/pq0010-cutover/README.md`](scripts/pq0010-cutover/README.md) before starting a new binary against production PostgreSQL.

## CI Image & Service Verification

CI (`.github/workflows/mls-deploy.yml`) runs format, Clippy, log-redaction, federation/deploy policy lints, and PostgreSQL 16 integration suites before building `ghcr.io/joshlacal/mls-ds/mls-server`.

```bash
# Liveness & readiness
curl -fsS https://<your-ds-host>/health/live
curl -fsS https://<your-ds-host>/health/ready

# Published did:web document (#atproto, #mls-receipt-1, #atproto_mls)
curl -fsS https://<your-ds-host>/.well-known/did.json

# systemd unit inspection
systemctl status catbird-mls-server.service
journalctl -u catbird-mls-server.service --since "1 hour ago"
```

## Database Backup Note

Because `outbound_queue` and `federation_outbox` use PostgreSQL partitioned tables, never restore dumps over a live database with `pg_restore --clean`; drop and recreate the target database while `catbird-mls-server.service` is stopped, then run `pg_restore --exit-on-error` (see [`scripts/pq0010-cutover/README.md`](scripts/pq0010-cutover/README.md#emergency-database-rollback-notes)).
