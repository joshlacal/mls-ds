# mls-ds

Federated Messaging Layer Security (MLS) delivery service and sequencer for Catbird encrypted chat on the AT Protocol.

## Overview

Each AT Protocol account declares a home delivery service on its PDS. Clients connect exclusively to their home `mls-ds` using AT Protocol service auth / `chat-dpop` and Ed25519 device-signed requests, while home servers federate over authenticated server-to-server RPCs.

- **Post-quantum MLS (`0x0010`):** Validates OpenMLS `0.10.0-rc.1` public structures for hybrid ciphersuite `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (`0x0010`) while holding zero MLS group secrets, zero message plaintext, and zero media blobs.
- **Sequencing & `I13` receipts:** Assigns a strict per-conversation sequence number (`seq`) to every staged Commit, application message, and policy transition, signing an immutable `I13` sequencer receipt verified by all clients and Labyrinth archives.
- **Zero-trust encrypted group invite links (`#85`):** Serves `createInviteLink`, `revokeInviteLink`, public rate-limited `getInviteLinkPreview`, `listInviteLinks`, `redeemInviteLink`, `resolveJoinRequest`, `withdrawJoinRequest`, `listJoinRequests`, and `listOwnJoinRequests` across single-home and federated conversations without ever seeing the URL-fragment `inviteSecret` or group plaintext.
- **Blind push wakes (`SealedWake` v2):** Relays fixed-size 2,560-byte encrypted push wake envelopes to registered push gateways without exposing conversation titles or plaintext.
- **Storage & transport:** PostgreSQL 16 with strict TLS verification on cutover/production connections; long-term encrypted chat history and encrypted attachments live in each user's AT Protocol Space on their PDS.

## Documentation

- Self-hosting & production environment variables: [SELF_HOSTING.md](SELF_HOSTING.md)
- Developer quickstart & client migration guides: [DEVELOPER_QUICKSTART.md](DEVELOPER_QUICKSTART.md) and [MLS_CLIENT_MIGRATION_GUIDE.md](MLS_CLIENT_MIGRATION_GUIDE.md)
- Security policy & coordinated disclosure: [SECURITY.md](SECURITY.md)
