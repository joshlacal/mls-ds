# Moving backups and conversation Spaces off mls-ds

mls-ds no longer contains the Partridge handlers (`blue.catbird.partridge.*`), the Space host (`com.atproto.space.*`) or the two Space relays (`relaySpaceCredential`, `relaySpaceRead`). Three services take that work over:

| Service | Source | Takes over |
| --- | --- | --- |
| `labyrinth-witness` | `labyrinth` | Mailbox epoch heads and their countersignatures |
| `labyrinth-recovery` | `labyrinth` | Recovery shares and the record of erased shares |
| `atproto-spacesd` | `catbird-atproto` | Conversation Spaces, stored with each writer |

Merging publishes an image. It does not deploy it, and production does not run migrations at startup (`SKIP_MIGRATIONS=1`). A self-hosted or development server without that setting runs `20261226000001_drop_labyrinth_and_space_host.sql`, and so deletes the old tables, the first time it starts this image. Take a dump first.

The production deploy check refuses an image whose newest migration has not been applied. After the merge, every later mls-ds image therefore waits for step 12, including unrelated fixes. Do not merge until the order below is ready to run through.

## Before the merge

1. **Services.** Each one has a permanent address, a published DID document, its own signing key, a deploy entry, monitoring and a backup. Run exactly one instance of the witness and of the recovery service.
2. **Gateway and sign-in.** nest forwards signed service requests to all three services. The sign-in scopes name them in `did:web:...#service` form, and accounts have signed in again to grant them.
3. **Client library.** `catbird-mls` finds the witness and recovery service by configured DID instead of a fixed name, sends recovery shares to the recovery service, reads Spaces from the Space host directly instead of through mls-ds, and handles `StaleEpoch`.
4. **Apps.** The iOS outbound request list allows `com.atproto.server.getServiceAuth`. Every build still in use contains the new library. Older builds lose backup and restore as soon as this image is deployed.
5. **Adding a device with only a passkey or recovery code.** Today, publishing a chained epoch head to mls-ds approves the waiting device at once (see the November 26 entry in `DECISIONS.md`). mls-ds no longer sees that publication, so it needs a replacement, such as proof from the witness that mls-ds checks. Without one, a person with no other device stays pending until the request expires.
6. **Deleting an account's chat data.** This image has no endpoint that starts a deletion. `blue.catbird.partridge.deleteAccountData` went with the Partridge handlers. The code behind it stays in `federation/account_deletion.rs`, but only tests and deletions relayed from other servers reach it. `catbird-mls` still calls the old endpoint, and the apps stop the whole account deletion when that call fails. Before this image is deployed:
   - mls-ds needs a `blue.catbird.chat.*` procedure that takes the same signed request and the same device and revocation proofs, returns the stored result on a retry, keeps the `Catbird-Require-Erasure-Completion` check, and still works for an account that has been taken down. Peers verify the signed request against the old endpoint name, so the receipt and evidence checks have to accept the new one too.
   - The client has to delete its epoch heads at the witness, its recovery shares at the recovery service and its records at the Space host as well. The old endpoint cleared the backup data held here in one transaction.
   - The lexicon, nest's chat endpoint list, `authFull`, `catbird-mls` and the apps have to carry the new name.
7. **Looking up device keys.** `getChatDeviceKeys` and `getMemberDevices` are gone too, and `catbird-mls` still calls both. It uses them to check who signed a mailbox epoch or an archived message. `blue.catbird.chat.getDevices` is not a substitute: it lists only active devices, with no revocation times and no record of when a device joined or left a conversation. Either mls-ds serves both lists under `blue.catbird.chat.*`, or the client reads `blue.catbird.chat.device` and `blue.catbird.chat.deviceRevocation` from each account's repository and takes the join and leave positions from mls-ds. The witness does not serve either list.

## Moving the data

Run the read-only form of step 12 first. It prints the number of rows in each table.

- **Recovery shares** (`partridge.recovery_shares`). The recovery service uses the same storage encryption, so rows can be copied if it is given the same key file, the same key ID and the erasure journal. Copy the journal first, so that an erased share can't return. No import tool exists yet.
- **Epoch heads.** The witness checks each head and signs it with its own key. Heads have to be published to it again, in order, from the first epoch. No import tool exists yet.
- **Conversation Spaces.** Existing Spaces belong to mls-ds, and the new ones belong to each writer. Rows can't be copied across. Clients have to archive their history again.

If the old backups are not worth keeping, clearing them replaces all three moves. Clients then set up backup again.

## Order on the day

1. Take a `pg_dump -Fc` of `catbird_mls` and copy the recovery key file and erasure journal. Restore the dump into a scratch database and compare row counts.
2. Stop `catbird-mls-server.service`, so no backup is written during the move.
3. Move or clear the data, then compare counts and restore one test account from each service.
4. Apply [step 12](../scripts/pq0010-cutover/README.md#11-step-12-drop-the-partridge-and-space-host-tables), read-only first.
5. Deploy the new image. Check sending, receiving, adding a device, setting up backup, restoring on a fresh device, and deleting a test account's chat data.
6. Keep the dump until every test account has restored successfully.

## Going back

- **Before step 12 commits:** start the previous image. Its tables are untouched.
- **After step 12 commits:** stop the server, run `12-restore-dropped-tables.sh` with the dump, and start the previous image. Messages sent in the meantime stay. Backups written only to the new services are not copied back.

## A smaller first step

The code removal and the table drop do not have to ship together. Moving `20261226000001_drop_labyrinth_and_space_host.sql` and step 12 to a later change lets the server switch over with its old tables still in place, so going back needs only the previous image. The tables can then be dropped after a trouble-free period. Everything under [Before the merge](#before-the-merge) still has to be ready before that first change is deployed.
