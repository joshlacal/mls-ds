//! Clean-slate Partridge retention suite (`G6`, `I14`, `2A`, `L-F01`, `S2a`):
//! - `purgeMailbox` & `deleteAccountData` purge `partridge.epoch_heads` while advancing
//!   `partridge.epoch_head_floors`, leaving other accounts untouched;
//! - `partridge.operations` idempotency records survive `deleteAccountData` so replays answer
//!   from cached response bytes without recreating purged rows, then expire after 7 days via `run_gc`;
//! - `partridge.open_retention_scope()` guards all rows against ordinary SQL `DELETE`/`UPDATE`;
//! - "Start fresh" from a pending device enforces the 24-hour active-sibling deny window vs
//!   1-hour dormant-sibling deny window on `purgeMailbox` itself, deleting nothing on refusal,
//!   and on the unproven genesis head, which promotes to `verification_tier = 'unattested'`;
//! - all retired server-batch, MEK, redaction, attachment-ref, ORF, and virtual-device endpoints
//!   return `404 Not Found`.

mod common;

#[path = "common/labyrinth_harness.rs"]
mod harness;

#[path = "common/labyrinth_chain.rs"]
mod chain;

use axum::http::StatusCode;
use catbird_server::labyrinth::repo::retention::run_gc;
use chrono::Duration;
use harness::*;
use serde_json::json;

const VECTOR_SEEDS: [[u8; 32]; 3] = [[0x10; 32], [0x11; 32], [0x12; 32]];

async fn count(env: &Env, table: &str, column: &str, did: &str) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT count(*) FROM partridge.{table} WHERE {column} = $1"
    ))
    .bind(did)
    .fetch_one(&env.pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn purge_mailbox_resets_the_account_advances_floor_and_leaves_others_untouched() {
    let env = Env::new().await;
    let v = vectors();
    let d0 = env.device_for(&v.did, v.seeds[0]).await;
    let d1 = env.device_for(&v.did, v.seeds[1]).await;
    let bob = env.account().await;

    d0.call(
        "publishEpochHead",
        &chain::publish_with_seed(&d0, &v.chain[0], VECTOR_SEEDS[0]),
    )
    .await
    .ok();
    d0.call(
        "publishEpochHead",
        &chain::publish_with_seed(&d0, &v.chain[1], VECTOR_SEEDS[0]),
    )
    .await
    .ok();
    d1.call(
        "publishEpochHead",
        &chain::publish_with_seed(&d1, &v.chain[2], VECTOR_SEEDS[1]),
    )
    .await
    .ok();

    let (bob_e0, bob_l0) = chain::epoch_public(&bob, 0, [0xB1; 32], None, None);
    bob.call(
        "publishEpochHead",
        &chain::publish_input(&bob, &bob_e0, &bob_l0, None),
    )
    .await
    .ok();

    let purged = d0.call("purgeMailbox", &json!({})).await;
    assert_eq!(
        purged.ok()["restartEpochNumber"],
        json!(3),
        "the next chain must start at floor + 1"
    );
    assert_eq!(count(&env, "epoch_heads", "did", &v.did).await, 0);
    assert_eq!(
        count(&env, "epoch_heads", "did", &bob.did).await,
        1,
        "other accounts must remain untouched"
    );

    let floor: i64 = sqlx::query_scalar(
        "SELECT max_epoch_number FROM partridge.epoch_head_floors WHERE did = $1",
    )
    .bind(&v.did)
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(floor, 2, "high-water floor must advance to prior max epoch");

    d0.query("getEpochHead", &[("did", v.did.clone())])
        .await
        .fails(404, "EpochNotFound");

    // Epoch <= floor is blocked; restarting strictly at floor + 1 (3) succeeds.
    d0.call(
        "publishEpochHead",
        &chain::publish_with_seed(&d0, &v.chain[0], VECTOR_SEEDS[0]),
    )
    .await
    .fails(400, "InvalidEpochChain");
    let (restarted, restarted_link) = chain::epoch_public(&d0, 3, [0x99; 32], None, None);
    d0.call(
        "publishEpochHead",
        &chain::publish_input(&d0, &restarted, &restarted_link, None),
    )
    .await
    .ok();

    // Idempotent replay and empty-chain no-op purge both succeed.
    d0.call_op("purgeMailbox", &json!({}), [0x77; 16])
        .await
        .ok();
    d0.call_op("purgeMailbox", &json!({}), [0x77; 16])
        .await
        .ok();
    let again = d0.call("purgeMailbox", &json!({})).await;
    assert_eq!(
        again.ok()["restartEpochNumber"],
        json!(4),
        "a purge after the restarted epoch 3 moves the floor to 3"
    );
}

#[tokio::test]
async fn purge_mailbox_reports_epoch_zero_for_an_account_that_never_had_a_chain() {
    let env = Env::new().await;
    let alice = env.account().await;
    let reply = alice.call("purgeMailbox", &json!({})).await;
    assert_eq!(reply.ok()["restartEpochNumber"], json!(0));
    let (genesis, g_link) = chain::epoch_public(&alice, 0, [0x31; 32], None, None);
    alice
        .call(
            "publishEpochHead",
            &chain::publish_input(&alice, &genesis, &g_link, None),
        )
        .await
        .ok();
}

/// Backdate `device`'s sibling-visible pending notice by `minutes` minutes.
async fn age_pending_notice(env: &Env, device: &Device, minutes: i64) {
    let mut tx = env.pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    let updated = sqlx::query(
        "UPDATE chat.device_promotion_audit \
            SET recorded_at = clock_timestamp() - make_interval(mins => $3) \
          WHERE user_did = $1 AND device_id = $2 AND event_kind = 'pending_notice'",
    )
    .bind(&device.did)
    .bind(device.device_id)
    .bind(minutes as i32)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(updated.rows_affected(), 1, "pending notice row");
    tx.commit().await.unwrap();
}

async fn device_status_and_tier(env: &Env, device: &Device) -> (String, String) {
    sqlx::query_as(
        "SELECT status, verification_tier FROM chat.devices WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&device.did)
    .bind(device.device_id)
    .fetch_one(&env.pool)
    .await
    .unwrap()
}

/// Everything `purgeMailbox` can change for one account.
#[derive(Debug, PartialEq, Eq)]
struct BackupState {
    heads: Vec<(i64, String)>,
    floor: Option<i64>,
    purges: i64,
}

async fn backup_state(env: &Env, did: &str) -> BackupState {
    let heads = sqlx::query_as(
        "SELECT epoch_number, md5(h::text) FROM partridge.epoch_heads h \
          WHERE did = $1 ORDER BY epoch_number",
    )
    .bind(did)
    .fetch_all(&env.pool)
    .await
    .unwrap();
    let floor = sqlx::query_scalar(
        "SELECT max_epoch_number FROM partridge.epoch_head_floors WHERE did = $1",
    )
    .bind(did)
    .fetch_optional(&env.pool)
    .await
    .unwrap();
    let purges = sqlx::query_scalar(
        "SELECT count(*) FROM partridge.operations \
          WHERE owner_did = $1 AND endpoint_nsid = 'blue.catbird.partridge.purgeMailbox'",
    )
    .bind(did)
    .fetch_one(&env.pool)
    .await
    .unwrap();
    BackupState {
        heads,
        floor,
        purges,
    }
}

async fn assert_start_fresh_refused_intact(env: &Env, device: &Device, before: &BackupState) {
    device
        .call("purgeMailbox", &json!({}))
        .await
        .fails(401, "NotAuthorized");
    assert_eq!(&backup_state(env, &device.did).await, before);
    assert_eq!(
        device_status_and_tier(env, device).await,
        ("pending_approval".into(), "unattested".into())
    );
}

#[tokio::test]
async fn pending_device_start_fresh_enforces_24h_active_sibling_hold_and_unattested_tier() {
    let env = Env::new().await;
    let lost = env.account().await;
    let (e0, l0) = chain::epoch_public(&lost, 0, [0x41; 32], None, None);
    let (e1, l1) = chain::epoch_public(&lost, 1, [0x42; 32], Some(l0), None);
    lost.call(
        "publishEpochHead",
        &chain::publish_input(&lost, &e0, &l0, None),
    )
    .await
    .ok();
    lost.call(
        "publishEpochHead",
        &chain::publish_input(&lost, &e1, &l1, Some(l0)),
    )
    .await
    .ok();

    // The replacement phone holds no recovery secret, so it enrolls pending.
    let fresh = env.pending_device_for(&lost.did, random_seed()).await;

    // Start fresh waits out the same deny window as the head it makes room for: while the
    // other device is active and awake, nothing is deleted at 0m, 61m, or 23h59m.
    let before = backup_state(&env, &lost.did).await;
    assert_eq!(before.heads.len(), 2);
    assert_start_fresh_refused_intact(&env, &fresh, &before).await;
    age_pending_notice(&env, &fresh, 61).await;
    assert_start_fresh_refused_intact(&env, &fresh, &before).await;
    age_pending_notice(&env, &fresh, 24 * 60 - 1).await;
    assert_start_fresh_refused_intact(&env, &fresh, &before).await;

    // The account's own devices still use the untouched chain.
    lost.query("getEpochHead", &[("did", lost.did.clone())])
        .await
        .ok();

    // After the 24-hour window the same request is allowed.
    age_pending_notice(&env, &fresh, 24 * 60 + 1).await;
    let purged = fresh.call("purgeMailbox", &json!({})).await;
    assert_eq!(purged.ok()["restartEpochNumber"], json!(2));
    assert_eq!(count(&env, "epoch_heads", "did", &lost.did).await, 0);
    assert_eq!(
        device_status_and_tier(&env, &fresh).await,
        ("pending_approval".into(), "unattested".into())
    );

    // On an emptied chain the new unchained head keeps its own hold, and a repeated
    // purge inside it is refused too.
    let (restart, restart_link) = chain::epoch_public(&fresh, 2, [0x51; 32], None, None);
    let restart_req = chain::publish_input(&fresh, &restart, &restart_link, None);
    age_pending_notice(&env, &fresh, 24 * 60 - 1).await;
    let emptied = backup_state(&env, &lost.did).await;
    assert_start_fresh_refused_intact(&env, &fresh, &emptied).await;
    fresh
        .call("publishEpochHead", &restart_req)
        .await
        .fails(401, "NotAuthorized");
    assert_eq!(count(&env, "epoch_heads", "did", &lost.did).await, 0);
    assert_eq!(
        device_status_and_tier(&env, &fresh).await,
        ("pending_approval".into(), "unattested".into())
    );

    // After the 24-hour window, the same head promotes to `active` + `unattested`.
    age_pending_notice(&env, &fresh, 24 * 60 + 1).await;
    fresh.call("publishEpochHead", &restart_req).await.ok();
    assert_eq!(
        device_status_and_tier(&env, &fresh).await,
        ("active".into(), "unattested".into())
    );
}

#[tokio::test]
async fn pending_device_start_fresh_with_all_siblings_dormant_joins_after_one_hour() {
    let env = Env::new().await;
    let lost = env.account().await;
    let (e0, l0) = chain::epoch_public(&lost, 0, [0x41; 32], None, None);
    lost.call(
        "publishEpochHead",
        &chain::publish_input(&lost, &e0, &l0, None),
    )
    .await
    .ok();

    let fresh = env.pending_device_for(&lost.did, random_seed()).await;

    // Mark the only active sibling dormant so the 1-hour lockout floor applies.
    sqlx::query(
        "UPDATE chat.devices SET dormant_at = clock_timestamp() - interval '1 day' \
          WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&lost.did)
    .bind(lost.device_id)
    .execute(&env.pool)
    .await
    .unwrap();

    // Refused inside 1 hour with nothing deleted.
    let before = backup_state(&env, &lost.did).await;
    assert_eq!(before.heads.len(), 1);
    assert_start_fresh_refused_intact(&env, &fresh, &before).await;
    age_pending_notice(&env, &fresh, 59).await;
    assert_start_fresh_refused_intact(&env, &fresh, &before).await;

    // Allowed after 61 minutes, then promoted with `verification_tier = 'unattested'`.
    age_pending_notice(&env, &fresh, 61).await;
    let purged = fresh.call("purgeMailbox", &json!({})).await;
    assert_eq!(purged.ok()["restartEpochNumber"], json!(1));
    let (restart, restart_link) = chain::epoch_public(&fresh, 1, [0x52; 32], None, None);
    let restart_req = chain::publish_input(&fresh, &restart, &restart_link, None);
    fresh.call("publishEpochHead", &restart_req).await.ok();
    assert_eq!(
        device_status_and_tier(&env, &fresh).await,
        ("active".into(), "unattested".into())
    );
}

#[tokio::test]
async fn pending_device_start_fresh_on_an_account_without_a_chain_waits_too() {
    let env = Env::new().await;
    let old = env.account().await;
    let fresh = env.pending_device_for(&old.did, random_seed()).await;

    // The mailbox Space can hold a backup this server has no head for, and clients delete
    // that Space once this call succeeds.
    let before = backup_state(&env, &old.did).await;
    assert_start_fresh_refused_intact(&env, &fresh, &before).await;

    age_pending_notice(&env, &fresh, 24 * 60 + 1).await;
    let reply = fresh.call("purgeMailbox", &json!({})).await;
    assert_eq!(reply.ok()["restartEpochNumber"], json!(0));
    assert_eq!(
        device_status_and_tier(&env, &fresh).await,
        ("pending_approval".into(), "unattested".into())
    );
}

#[tokio::test]
async fn delete_account_data_purges_heads_and_preserves_idempotency_operations() {
    let env = Env::new().await;
    let alice = env.account().await;
    let (genesis, g_link) = chain::epoch_public(&alice, 0, [0x11; 32], None, None);
    let (epoch1, l1) = chain::epoch_public(&alice, 1, [0x22; 32], Some(g_link), None);
    let genesis_req = chain::publish_input(&alice, &genesis, &g_link, None);
    let epoch1_req = chain::publish_input(&alice, &epoch1, &l1, Some(g_link));

    let op_id = [0x0B; 16];
    let before = alice.call_op("publishEpochHead", &genesis_req, op_id).await;
    before.ok();
    alice.call("publishEpochHead", &epoch1_req).await.ok();

    alice.call("deleteAccountData", &json!({})).await.ok();
    assert_eq!(count(&env, "epoch_heads", "did", &alice.did).await, 0);

    // Pre-deletion operation idempotency records survive deletion so a replayed pre-deletion
    // write returns its cached response and does NOT recreate purged rows.
    let ops = count(&env, "operations", "owner_did", &alice.did).await;
    assert!(ops >= 3, "operations kept across deleteAccountData: {ops}");

    let replay = alice.call_op("publishEpochHead", &genesis_req, op_id).await;
    assert_eq!(replay.status, StatusCode::OK);
    assert_eq!(replay.bytes, before.bytes);
    assert_eq!(
        count(&env, "epoch_heads", "did", &alice.did).await,
        0,
        "idempotency replay must not recreate purged epoch_heads"
    );
}

#[tokio::test]
async fn retention_scope_blocks_raw_sql_mutations_and_gc_expires_operations_after_7_days() {
    let env = Env::new().await;
    let alice = env.account().await;
    let (genesis, g_link) = chain::epoch_public(&alice, 0, [0x44; 32], None, None);
    alice
        .call(
            "publishEpochHead",
            &chain::publish_input(&alice, &genesis, &g_link, None),
        )
        .await
        .ok();

    // Ordinary SQL outside `partridge.open_retention_scope()` cannot DELETE or UPDATE rows.
    assert!(
        sqlx::query("DELETE FROM partridge.epoch_heads")
            .execute(&env.pool)
            .await
            .is_err(),
        "raw DELETE on partridge.epoch_heads must be rejected by retention scope trigger"
    );
    assert!(
        sqlx::query("UPDATE partridge.epoch_heads SET received_at = now()")
            .execute(&env.pool)
            .await
            .is_err(),
        "raw UPDATE on partridge.epoch_heads must be rejected by immutability trigger"
    );
    assert!(
        sqlx::query("DELETE FROM partridge.operations")
            .execute(&env.pool)
            .await
            .is_err(),
        "raw DELETE on partridge.operations must be rejected outside retention scope"
    );

    let now = env.now().await;
    // Before 7 days, GC removes 0 operations.
    let early = run_gc(&env.pool, now + Duration::days(6), 500)
        .await
        .unwrap();
    assert_eq!(early.operations, 0);
    assert_eq!(count(&env, "operations", "owner_did", &alice.did).await, 1);

    // Past 7 days, GC reclaims expired operation idempotency records.
    let expired = run_gc(&env.pool, now + Duration::days(8), 500)
        .await
        .unwrap();
    assert_eq!(expired.operations, 1);
    assert_eq!(count(&env, "operations", "owner_did", &alice.did).await, 0);
}

#[tokio::test]
async fn retired_content_redaction_attachment_and_bundle_routes_return_404() {
    let env = Env::new().await;
    let alice = env.account().await;

    for proc_name in [
        "createMek",
        "appendBatch",
        "appendOwnerBatch",
        "redactMessage",
        "putAttachmentRef",
        "createVirtualDevice",
        "touchVirtualDevice",
        "deleteVirtualDevice",
        "registerOrfState",
        "deleteOrfState",
        "purgeAuthor",
    ] {
        let reply = alice.call(proc_name, &json!({})).await;
        assert_eq!(
            reply.status,
            StatusCode::NOT_FOUND,
            "retired procedure {proc_name} must return 404"
        );
    }

    for query_name in [
        "listBatches",
        "listMeks",
        "listOwnerBatches",
        "getAttachmentBlob",
        "getVirtualDevice",
        "listVirtualDevices",
        "evaluateOrf",
    ] {
        let reply = alice.query(query_name, &[]).await;
        assert_eq!(
            reply.status,
            StatusCode::NOT_FOUND,
            "retired query {query_name} must return 404"
        );
    }
}
