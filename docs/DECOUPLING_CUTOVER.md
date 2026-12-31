# Moving backups and conversation Spaces off mls-ds

mls-ds no longer contains the Partridge handlers (`blue.catbird.partridge.*`), the Space host (`com.atproto.space.*`) or the two Space relays (`relaySpaceCredential`, `relaySpaceRead`). Three services take that work over:

| Service | Source | Takes over |
| --- | --- | --- |
| `labyrinth-witness` | `labyrinth` | Mailbox epoch heads and their countersignatures |
| `labyrinth-recovery` | `labyrinth` | Recovery shares and the record of erased shares |
| `atproto-spacesd` | `catbird-atproto` | Conversation Spaces, stored with each writer |

The change comes in two parts, so that the server can switch over while its old tables are still in place:

1. **[Pull request 107](https://github.com/joshlacal/mls-ds/pull/107)** removes the code. It adds no migration and leaves the `partridge` schema and the Space tables as they are, unused.
2. **`20261231000001_drop_labyrinth_and_space_host.sql`** drops those tables. See [Dropping the old tables](#dropping-the-old-tables).

Merging publishes an image and does not deploy it. The production deploy check compares only migrations, so it would let an image with only the first part through as soon as production has every migration that part contains. The newest is `20261229000001_space_write_grant_locks.sql`, applied by `scripts/pq0010-cutover/12-apply-space-write-grant-locks-migration.sql`. Once that part is on main, every later mls-ds image leaves out backups and Spaces too, including one built for an unrelated fix. Do not merge it until the list below is done.

## Before the merge

1. **Services.** Each one has a permanent address, a published DID document, its own signing key, a deploy entry, monitoring and a backup. Run exactly one instance of the witness and of the recovery service.
2. **Gateway and sign-in.** nest forwards signed service requests to all three services. The sign-in scopes name them in `did:web:...#service` form, and accounts have signed in again to grant them.
3. **Client library.** `catbird-mls` finds the witness and recovery service by configured DID instead of a fixed name, sends recovery shares to the recovery service, reads Spaces from the Space host directly instead of through mls-ds, and handles `StaleEpoch`.
4. **Apps.** The iOS outbound request list allows `com.atproto.server.getServiceAuth`. Every build still in use contains the new library. Older builds lose backup and restore as soon as this image is deployed.
5. **Adding a device with only a passkey or recovery code.** Today, publishing a chained epoch head to mls-ds approves the waiting device at once (see the November 26 entry in `DECISIONS.md`). mls-ds no longer sees that publication, so it needs a replacement, such as proof from the witness that mls-ds checks. Without one, a person with no other device stays pending until the request expires.
6. **Deleting an account's chat data.** `blue.catbird.chat.deleteAccountData` does this now, and `blue.catbird.partridge.deleteAccountData` is gone with the Partridge handlers. Until the old tables are dropped, the server from the first part also clears the account's rows in them: the `partridge` mailbox, the recovery shares, and the account's rows in `chat.conversation_space_records`, `chat.managed_space_members`, `chat.conversation_space_writers` and `chat.space_credential_jtis`. Before this image is deployed:
   - Production needs the database step for `20261225000001_chat_account_deletion_records.sql` (`scripts/pq0010-cutover/11b-apply-account-deletion-records-migration.sql`), and nest needs the version that forwards the new endpoint and its signed headers.
   - `catbird-mls` and the apps have to call the new name. They still call the old one, and the apps stop the whole account deletion when that call fails.
   - The client also has to delete its epoch heads at the witness, its recovery shares at the recovery service and its records at the Space host. The old endpoint cleared the backup data held here in one transaction.
7. **Looking up device keys.** `getChatDeviceKeys` and `getMemberDevices` are gone too, and `catbird-mls` still calls both. It uses them to check who signed a mailbox epoch or an archived message. `blue.catbird.chat.getDevices` is not a substitute: it lists only active devices, with no revocation times and no record of when a device joined or left a conversation. Either mls-ds serves both lists under `blue.catbird.chat.*`, or the client reads `blue.catbird.chat.device` and `blue.catbird.chat.deviceRevocation` from each account's repository and takes the join and leave positions from mls-ds. The witness does not serve either list.

## Moving the data

Run the read-only form of [step 13](../scripts/pq0010-cutover/README.md#13-step-13-drop-the-partridge-and-space-host-tables) first. It prints the number of rows in each old table, so the copies can be compared.

- **Recovery shares** (`partridge.recovery_shares`). The recovery service uses the same storage encryption, so rows can be copied if it is given the same key file, the same key ID and the erasure journal. Copy the journal first, so that an erased share can't return. No import tool exists yet.
- **Epoch heads.** The witness checks each head and signs it with its own key. Heads have to be published to it again, in order, from the first epoch. No import tool exists yet.
- **Conversation Spaces.** Existing Spaces belong to mls-ds, and the new ones belong to each writer. Rows can't be copied across. Clients have to archive their history again.

If the old backups are not worth keeping, clearing them replaces all three moves. Clients then set up backup again.

## Order on the day

1. Take a `pg_dump -Fc` of `catbird_mls` and copy the recovery key file and erasure journal. Restore the dump into a scratch database and compare row counts.
2. Stop `catbird-mls-server.service`, so no backup is written during the move.
3. Move or clear the data, then compare counts and restore one test account from each service.
4. Deploy the new image. Check sending, receiving, adding a device, setting up backup, restoring on a fresh device, and deleting a test account's chat data.
5. Keep the dump, the recovery key file and the erasure journal until the old tables have been dropped and the services have run without trouble.

The old server's cleanup of expired recovery shares and Space credentials stops with it. The rows left behind are not used, but they stay until the tables are dropped, so do not leave that step open for long.

## Going back

These steps apply until step 13 commits. After that, follow [Going back after the drop](#going-back-after-the-drop) first.

Start the previous image. Its tables are still there. Messages sent in the meantime stay. Backups written only to the new services are not copied back.

One thing can block the way back. This image has no erasure journal, so when it deletes an account that had a recovery share, it marks the share as erased only in the database. The previous image refuses to start while the database holds an erased share that its journal lacks (`recovery tombstone journal omits a database tombstone`). Check before stopping this image, with the time it was deployed:

```sql
-- psql -v deployed_at='2000-01-01T00:00:00Z'
SELECT count(*) FROM partridge.recovery_shares WHERE deleted_at >= :'deployed_at';
```

If the count is not zero, those shares have to be added to the journal first, and no tool for that exists yet. Do not remove the marks instead: they are what keeps an erased share from coming back. A dump restored from before the deletion has the opposite problem: it brings the share back, so delete that account's data again.

Another gap needs a repair. The previous image records a Space for each conversation when the conversation starts, and this one does not. Conversations started, or reset, on the new image can still send and receive on the previous one, but it answers `SpaceNotFound` when a client archives them. Add the missing rows before starting it, with the server stopped and `service_did` set to the server's own DID without a fragment:

```sql
-- psql -v ON_ERROR_STOP=1 -v service_did=did:web:chat.example.com
INSERT INTO chat.conversation_spaces
  (conversation_id, generation, space_uri, authority_did, created_at)
SELECT g.conversation_id, g.generation,
       'at:space/' || a.did || '/blue.catbird.partridge.conversation/'
         || g.conversation_id || '-' || g.generation,
       a.did, g.activated_at
FROM chat.generations g
JOIN chat.conversations c USING (conversation_id)
CROSS JOIN LATERAL (
  SELECT rtrim(split_part(
    CASE WHEN c.is_remote THEN c.sequencer_ds ELSE :'service_did' END, '#', 1), '/') AS did
) a
WHERE a.did <> ''
ON CONFLICT (conversation_id, generation) DO NOTHING;
```

## Dropping the old tables

Merge this part only when all of these hold:

- The first part has run in production without trouble, and going back to the previous image is no longer expected.
- The data has been moved and checked, or you have decided to clear it.
- A fresh `pg_dump -Fc` of `catbird_mls` has been restored into a scratch database and checked.

The production deploy check refuses an image whose newest migration has not been applied. After this part is merged, every later mls-ds image waits for step 13, including unrelated fixes, so plan to run step 13 soon after the merge. A self-hosted or development server without `SKIP_MIGRATIONS=1` runs the migration, and so deletes the old tables, the first time it starts the new image. Take a dump first.

1. Stop `catbird-mls-server.service` and take the dump.
2. Apply [step 13](../scripts/pq0010-cutover/README.md#13-step-13-drop-the-partridge-and-space-host-tables), read-only first. It prints how many rows each table would lose.
3. Start the server again. Either image works: the one from the first part skips these tables once they are gone.

### Going back after the drop

Stop the server, run `13-restore-dropped-tables.sh` with the dump, add the missing Space rows as described in [Going back](#going-back), and start the previous image. Messages sent in the meantime stay. Backups written only to the new services are not copied back. The old rows of anyone who deleted their account after the dump come back too, so clear those accounts again before starting the server.
