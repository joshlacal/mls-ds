# Conversation Spaces, close, and account deletion

Encrypted history archive records (`blue.catbird.partridge.batch`, `.mek`, `.authorRedaction`, and `.attachmentManifest`, cut over from `blue.catbird.labyrinth.*` in `#108`) live in each member's own repository inside the conversation's AT Protocol Space (`#atproto_spaces` PDS or `atproto-spacesd`). In that configuration, the delivery role forwards requests without storing the archive. A deployment may also run the built-in Space host. Check its storage separately.

**Separate service roles (`CB-44`–`CB-48`).** The delivery role sequences live messages per group and issues signed receipts. The following responsibilities can run on separate hosts.
- Encrypted archive hosting and capability enforcement live on member `#atproto_spaces` PDSes (with fallback hosting on `atproto-spacesd`).
- The account’s personal data server publishes `mailboxKeys`. The independent `labyrinth-witness` service provides the second source for checking the directory.
- v3 hybrid post-quantum recovery-share custody lives in `labyrinth-recovery`.
- Earlier pre-clean-slate DS-retained batch tables (`thread_storage`, `batches`) were dropped in `20261031200001_clean_slate_spaces_only.sql` (historical notes remain in [SPACE_CONVERSATION_STORAGE_VERIFICATION.md](SPACE_CONVERSATION_STORAGE_VERIFICATION.md)), and transitional `partridge` / `space_host` compatibility mounts remaining on `mls-ds` `main` from `#108` are still used by compatible clients.

## Conversation Spaces & Home Relays

- **Space URI format.** Conversation Spaces use canonical `at:space/{authority_did}/blue.catbird.partridge.conversation/{conversation_id}-{generation}` URIs (the older `at://.../space/...` alpha syntax and `blue.catbird.labyrinth.*` namespace are rejected).
- **Writes & reads.** Members write archive batches directly to their own repository in the Space on their `#atproto_spaces` PDS (or `atproto-spacesd`). Readers authenticate with short-lived, read-only `atproto-space-credential+jwt` tokens bound via `cnf.kid` (P-256 `did:key`) and RFC 9421 proof-of-possession signatures, verifying STAR v0.2 (`application/vnd.dasl.star`) commits, LtHash16 commitments, and HPKE `0xFFFF` Export MACs (`Atproto-Space-Commit` / `Atproto-Space-Record`).
- **Stateless client Space relays on `mls-ds`.** When an active enrolled device reaches a remote Space authority through its home `mls-ds`, `blue.catbird.chat.relaySpaceCredential` and `blue.catbird.chat.relaySpaceRead` (64 KiB request cap, DNS-pinned HTTPS, no redirects) forward the single-use `atproto-space-delegation+jwt` exchange and bounded GET reads (`listWriters`, `getSpace`, `listRecords`, `getRecord`, `listRepoOps`, `getLatestCommit`, `getRepo`, `getBlob`), preserving `Atproto-Space-Commit`, `Atproto-Space-Record`, `Signature-Input`, `Signature`, `Vary`, and `Atproto-Space-Mac` headers byte-for-byte while writing zero Space or conversation rows on `mls-ds`.

## Conversation close and operational wipe

`CatbirdMlsClient::close_conversation` signs the canonical close request and calls `blue.catbird.chat.closeConversation`. A direct participant can close a direct conversation; a group can close only when its final participant is an active administrator.

The sequencer authorizes the close, records its immutable completion and signed terminal entry, and calls `chat.wipe_closed_conversation_operational_rows` in the same transaction. The wipe removes operational conversation history, ciphertext, membership, and request deliveries, releasing remaining retained request charges while leaving permanent request-attempt receipts, immutable events, and operation completions as terminal evidence.

In the same transaction, the sequencer queues the close to every remote home: a group close carries a `closeAuthority` signed with the sequencer's `#mls-receipt-1` key, and a C33 Pair coordinator queues the close to the peer's transport-only home on the same stream. Each recipient home verifies the `#mls-receipt-1` signature and wipes its mirrored or transport-only rows. `getEntries` exposes only the signed terminal close attachment to devices in the frozen audience so offline peers learn of the close without retaining application ciphertext. Replaying the exact signed close and idempotency key returns the original response bytes without recreating operational rows; a fresh close against a wiped conversation returns `ConversationNotFound`.

## Account deletion evidence on the sequencing plane

`mls-ds` holds no Space archive batches, so account deletion on the MLS sequencing plane performs three deterministic operations:

- **Sequenced `accountDeletedEntry` (`I13` `#mls-receipt-1`).** In every active conversation this DS sequences where the deleted account was an active member, it sequences one `accountDeletedEntry` carrying `sequencerAuthority` — a low-S ES256 signature under the dedicated `#mls-receipt-1` key (never `#atproto`) over `catbird-mls-account-deletion-v1\0` and the length-prefixed `sequencerDid`, `conversationId`, `deletedDid`, `seq`, `entryId`, and `receivedAt`. The entry fans out over `deliverGroupEntry` (or `deliverTransportControlEntry` from a C33 Pair coordinator to the counterparty's transport-only home).
- **Ciphertext prune.** Across every conversation this DS sequences (including ones the deleted account previously left), it prunes held application ciphertexts sent by that account while retaining `seq`, digests, and `I13` receipts, queueing signed `notifyEntriesPruned` notices to remote homes.
- **Relay to remote sequencers.** For group mirrors and C33 transport-only conversations sequenced elsewhere, the home queues an `#atproto`-signed `relayAccountDeletion` to the recorded sequencer, which verifies participant-home authority and sequences the `accountDeletedEntry` and prune notices identically.

`getConversationState` returns `accountDeletions` from the sequencer, group mirror, or C33 transport home to any authenticated device of a current member DID so newly restored devices hide the deleted account's historical messages even after operational ciphertexts have been pruned.

## Verification

- `server/tests/workstream_c_resilience.rs` (`--features test-support`): per-generation Pair coordinator pinning, `activateReset` rate limits, and `P2-5a` `newSequencerDid` sequencer migration.
- `server/tests/federation_group_and_space_relay.rs` (`--features test-support`): group relay sequencing with `I13` receipts, remote-group inventory session rotation, and stateless Space relay header preservation / SSRF guards.
- `server/tests/entry_payload_pruning_and_contiguity.rs` & `w2d_multidevice_pruning_and_spaces_nov12.rs` (`--features test-support`): active-device receipt pruning, 72-hour acknowledgement floor, 30-day ceiling, device dormancy, and `seq` contiguity.
- `e2e-tests/tests/ipados_ios_second_device.rs`: operational close wipe, peer retrieval of signed close evidence, and byte-identical idempotent replay.
