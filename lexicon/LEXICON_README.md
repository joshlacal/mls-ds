# Delivery service lexicons

This directory contains local AT Protocol lexicon JSON grouped by namespace. Canonical schema authority lives in `PetrelCatbird`: to change an API type, update the `PetrelCatbird` lexicon schemas first, regenerate `petrel-catbird`, and repin `PETREL_CATBIRD_REV` in [../.github/workflows/mls-deploy.yml](../.github/workflows/mls-deploy.yml). `catbird-server` imports generated Rust types from `petrel_catbird::generated::blue::catbird` through [`server/src/blue_catbird.rs`](../server/src/blue_catbird.rs) (see [`../codegen/README.md`](../codegen/README.md) for the standalone `mls-codegen` tool).

| Directory | What it describes |
| --- | --- |
| `chat` (`blue/catbird/chat`) | The 45 authenticated client HTTP queries and procedures in `blue.catbird.chat.authFull`, public `getInviteLinkPreview`, WebSocket `subscribeEvents`, and PDS transparency/declaration records (`declaration`, `device`, `deviceRevocation`). |
| `mlsDS` (`blue/catbird/mlsDS`) | Server-to-server federation lexicons covering group/direct-request delivery, sequencer migration, invite-link relays, and peer administration. |
| `bskychat` (`blue/catbird/bskychat`) | Bluesky DM polling methods used by `nest`. |

`blue.catbird.partridge.*` schemas live exclusively in `PetrelCatbird` (`PetrelCatbird/lexicons/blue/catbird/partridge/`); there is no local Partridge mirror in `mls-ds/lexicon/`. History backup witness chains, recovery-share custody, and fallback Space hosting live in `labyrinth-witness`, `labyrinth-recovery`, and `atproto-spacesd`.

For the exact HTTP and WebSocket surfaces `catbird-server` mounts, use the [server route reference](../server/README.md#routes).
