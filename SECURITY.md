# Security Policy (`mls-ds`)

## Security Architecture Highlights

- **Memory safety:** `#![forbid(unsafe_code)]` is enforced across both workspace crates (`server/` and `codegen/`).
- **Zero plaintext / zero group secrets:** `mls-ds` is a per-group RFC 9420 sequencing relay and `I13` (`#mls-receipt-1`) receipt issuer (`CB-44`–`CB-48`), holding zero MLS epoch secrets, zero message plaintext, and zero raw APNs/FCM tokens.
- **Post-quantum ciphersuite & leaf capability floor:** OpenMLS `0.10.0-rc.1` hybrid suite `0x0010` (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`) with bounded `0xFF02` (`partridge_epoch_floor`) `LeafNode` capability floor extensions (`#110`) and 72-hour minimum age for acknowledgement-based pruning and a 30-day application ciphertext ceiling (`I14`).

## Reporting a Vulnerability

**Do not open a public GitHub issue or pull request for security vulnerabilities.**

1. **GitHub Private Vulnerability Reporting (Preferred):** Report privately at `https://github.com/joshlacal/mls-ds/security/advisories/new`.
2. **Email Fallback:** Email **`security@catbird.blue`** with the repository name, commit SHA, affected invariant (`I1`–`I16`, `CB-44`–`CB-48`), and minimal reproduction steps.

## Coordinated Disclosure Policy

- **Acknowledgement:** Within 48 hours.
- **Triage:** Within 5 business days.
- **Coordinated Embargo:** Up to 90 days for cryptographic (`MLS 0x0010 ML-KEM-768 + X25519 hybrid`, `0xFF02` leaf floor, `Partridge LBYS v2 Hawk HPKE / DNDK-GCM / CPace+ML-KEM-768`, `I13` receipts, `atproto-spaces` RFC 9421 / HPKE Export MACs), client-storage (`SQLCipher` / `sqlite3mc` OPFS), or federation vulnerabilities so client app-store updates and self-hosted server operators can upgrade safely before proof-of-concept details are published.

## Licensing

Dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT` and `LICENSE-APACHE`), at your option.
