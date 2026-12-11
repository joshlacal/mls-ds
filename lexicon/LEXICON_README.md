# Delivery service lexicons

This directory contains local AT Protocol lexicon JSON grouped by namespace. To change an API type, start with the canonical PetrelCatbird schemas and reconcile the generated PetrelCatbird bindings and their consumers. The server imports Rust types from `petrel_catbird::generated::blue::catbird` through its [namespace facade](../server/src/blue_catbird.rs). The [CI workflow](../.github/workflows/mls-deploy.yml) pins the sibling revisions.

| Directory | What it describes |
| --- | --- |
| [chat](blue/catbird/chat) | Client queries, procedures and the WebSocket subscription, the `authFull` permission set, plus declaration, device and device-revocation records. |
| [labyrinth](blue/catbird/labyrinth) | Labyrinth records, Space types and service methods. The directory and recovery handlers run on the delivery service. |
| [mlsDS](blue/catbird/mlsDS) | Federation lexicons including delivery, sequencer and peer administration methods. Additional internal federation routes are defined in the server. |
| [bskychat](blue/catbird/bskychat) | Bluesky chat polling methods used by Nest. |

For the methods the delivery service actually mounts, use the [server route reference](../server/README.md#routes).
