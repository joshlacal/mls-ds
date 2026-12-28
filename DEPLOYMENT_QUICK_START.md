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

## Before starting the service

Production startup requires `SERVICE_DID` and `REDIS_ENCRYPTION_KEY` even though the service does not connect to Redis. Leave `ALLOW_UNSAFE_AUTH` and `FEDERATION_ALLOW_INSECURE_HTTP` unset. Supply secrets through your secret manager. The [self-hosting guide](SELF_HOSTING.md#2-identity-and-keys) covers the full configuration.

1. **Database.** Point `DATABASE_URL` at PostgreSQL 16. Remote hosts require `sslmode=verify-full`. Startup applies pending migrations unless `SKIP_MIGRATIONS` is set. Before an authorized production start, review the [migration catalog](server/migrations/README.md) and [cutover and incremental SQL steps](scripts/pq0010-cutover/README.md), then verify the backup.
2. **Identity.** Publish the service’s `did:web` or `did:plc` document with the `#atproto_mls` service of type `AtprotoMLSDeliveryService`, the `#atproto` service-auth key and the receipt verification method.
3. **Chat or federation.** Configure `SIGNING_KEY_PEM` for the P-256 service key and a separate P-256 receipt key. Set `RECEIPT_ISSUANCE_MODE=issue`, `RECEIPT_SIGNING_KEY_PEM`, `RECEIPT_VERIFICATION_METHOD` (initially `{SERVICE_DID}#mls-receipt-1`) and `RECEIPT_DID_DOCUMENT_JSON` to match the published document.
4. **Chat cutover.** With `CHAT_CUTOVER_ENABLED=1`, supply `CHAT_CURSOR_KEY_ID` and `CHAT_CURSOR_SEALING_SECRET` (32 bytes each, encoded as canonical base64url), plus the WebSocket URL in `CHAT_SUBSCRIPTION_ENDPOINT`. Set `LABYRINTH_RECOVERY_SHARE_KEK_FILE`, `LABYRINTH_RECOVERY_SHARE_KEK_ID` and `LABYRINTH_RECOVERY_SHARE_TOMBSTONE_FILE` using the [required recovery mounts](server/docs/recovery-shares.md#required-mounts). Startup must read the key and replay the deletion journal before serving traffic.
5. **Reverse proxy.** Set `TRUSTED_PROXY_CIDRS` to the ingress proxy addresses so [per-IP limits](server/RATE_LIMITING.md) distinguish clients. For a loopback Caddy proxy, use `127.0.0.0/8,::1/128`; `mls-ds` defaults to reading only the rightmost untrusted `X-Forwarded-For` hop (`TRUSTED_PROXY_CLIENT_IP_HEADER=x-forwarded-for`) and ignores `CF-Connecting-IP` and `X-Real-IP` unless explicitly opted in (`cf-connecting-ip` or `x-real-ip`). As defense-in-depth in Caddy's `reverse_proxy` block, strip client-supplied single-value proxy headers (`header_up -CF-Connecting-IP` and `header_up -X-Real-IP`).

## CI Image & Service Verification

[Continuous integration](.github/workflows/mls-deploy.yml) checks formatting, Clippy, log redaction, federation and deployment policy, and PostgreSQL 16 integration. A qualifying push to `main` also publishes a container image to `ghcr.io/joshlacal/mls-ds/mls-server`.

Set `DS_ORIGIN` to the public HTTPS origin without a trailing slash. Readiness checks database connectivity. Verify the service document separately. For a path-based `did:web`, use `/<path>/did.json`. For `did:plc`, check the PLC directory.

```bash
curl -fsS "${DS_ORIGIN:?Set the public HTTPS origin}/health/live"
curl -fsS "${DS_ORIGIN:?Set the public HTTPS origin}/health/ready"

# Host-only did:web
curl -fsS "${DS_ORIGIN:?Set the public HTTPS origin}/.well-known/did.json"

# systemd unit inspection
systemctl status catbird-mls-server.service
journalctl -u catbird-mls-server.service --since "1 hour ago"
```

## Database Backup Note

Stop every serving process before restoring PostgreSQL into a fresh database. A `pg_restore --clean` over the live partitioned queue tables can fail. Preserve the original recovery key, deletion journal and its segments across the restore. Never provision a replacement for a lost journal. Follow the [restore procedure](server/docs/recovery-shares.md#database-restore) and [rollback notes](scripts/pq0010-cutover/README.md#emergency-database-rollback-notes) so startup can replay deletions before traffic resumes.
