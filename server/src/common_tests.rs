#[path = "../tests/common/mod.rs"]
mod common_impl;
pub use common_impl::*;

#[allow(clippy::duplicate_mod)]
#[path = "../tests/common/executor_seed.rs"]
pub(crate) mod executor_seed;

#[allow(clippy::duplicate_mod)]
#[path = "../tests/common/frozen_public_state.rs"]
pub(crate) mod frozen_public_state;

#[tokio::test]
async fn fresh_clean_protocol_db_reproduces_exact_empty_catalog_and_reviewed_ledger() {
    let (pool, _disposable) = fresh_db::fresh_clean_protocol_db("chat_freshdb_", 2).await;

    let tables_exist: bool = sqlx::query_scalar(
        "SELECT (to_regclass('chat.conversations') IS NOT NULL) \
         AND (to_regclass('chat.entries') IS NOT NULL) \
         AND (to_regclass('chat.devices') IS NOT NULL) \
         AND (to_regclass('chat.operation_claims') IS NOT NULL) \
         AND (to_regclass('public.federation_outbox') IS NOT NULL)",
    )
    .fetch_one(&pool)
    .await
    .expect("check tables exist");
    assert!(tables_exist, "required clean-protocol tables must exist");

    let ledger_rows: Vec<(i64, String, bool, Vec<u8>)> = sqlx::query_as(
        "SELECT version, description, success, checksum \
         FROM public._sqlx_migrations ORDER BY version",
    )
    .fetch_all(&pool)
    .await
    .expect("read migration ledger");
    assert_eq!(
        ledger_rows.len(),
        chat_protocol::CLEAN_PROTOCOL_13_MANIFEST.len(),
        "migration ledger must contain exact reviewed manifest entries"
    );
    for (entry, row) in chat_protocol::CLEAN_PROTOCOL_13_MANIFEST
        .iter()
        .zip(ledger_rows.iter())
    {
        assert_eq!(row.0, entry.migration.version, "version matches");
        assert_eq!(
            &row.1,
            entry.migration.description.as_ref(),
            "description matches"
        );
        assert!(row.2, "migration succeeded");
        assert_eq!(
            &row.3,
            entry.migration.checksum.as_ref(),
            "checksum matches"
        );
    }

    for table in [
        "chat.conversations",
        "chat.entries",
        "chat.transitions",
        "chat.devices",
        "chat.device_keys",
        "chat.principals",
        "chat.operation_claims",
        "chat.welcome_bundles",
    ] {
        let count: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(&pool)
            .await
            .unwrap_or_else(|err| panic!("count on {table}: {err}"));
        assert_eq!(count, 0, "semantic table {table} must be empty");
    }
}

#[tokio::test]
async fn concurrent_disposable_database_mint_and_migration_does_not_race() {
    let handles = (0..6)
        .map(|i| {
            tokio::spawn(async move {
                let prefix = if i % 2 == 0 {
                    "chat_fedoutbox_"
                } else {
                    "chat_freshdb_"
                };
                let (pool, _disposable) = fresh_db::fresh_clean_protocol_db(prefix, 2).await;
                let count: i64 = sqlx::query_scalar("SELECT count(*) FROM public._sqlx_migrations")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                assert_eq!(
                    count as usize,
                    chat_protocol::CLEAN_PROTOCOL_13_MANIFEST.len()
                );
            })
        })
        .collect::<Vec<_>>();
    for handle in handles {
        handle.await.expect("task completed without panic");
    }
}

#[tokio::test]
async fn genuine_creation_graph_rebinds_metadata_author_and_preserves_the_preexisting_durable_protocol_instance(
) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use uuid::Uuid;

    let (pool, _guard) = executor_seed::setup().await;
    let expected_protocol_instance_id = Uuid::new_v4();
    let expected_cursor_key: String = sqlx::query_scalar("SELECT chat.ed25519_key_id($1)")
        .bind(vec![0xa7_u8; 32])
        .fetch_one(&pool)
        .await
        .expect("derive preexisting cursor key");
    sqlx::query(
        "INSERT INTO chat.protocol_instances(\
             singleton,protocol_version,protocol_instance_id,cursor_key_id\
         ) VALUES(TRUE,'1',$1,$2)",
    )
    .bind(expected_protocol_instance_id)
    .bind(&expected_cursor_key)
    .execute(&pool)
    .await
    .expect("seed a distinct preexisting protocol singleton");

    let conversation_id = Uuid::new_v4();
    let entry = executor_seed::build_real_creation_entry(*conversation_id.as_bytes());
    let wrapper: serde_json::Value =
        serde_json::from_slice(&entry.raw_wrapper).expect("parse structural Creation wrapper");
    let metadata = &wrapper["body"]["metadataSnapshot"];
    let author = &metadata["authorProof"];
    assert_eq!(author["authorDid"].as_str(), Some(entry.actor_did.as_str()));
    assert_eq!(
        author["authorDeviceId"].as_str(),
        Some(entry.actor_device_id.hyphenated().to_string().as_str())
    );
    assert_eq!(
        author["authorKeyId"].as_str(),
        Some(entry.actor_key_id.as_str())
    );
    assert_eq!(
        STANDARD
            .decode(
                author["signaturePublicKey"]
                    .as_str()
                    .expect("metadata author signature key"),
            )
            .expect("decode metadata author signature key"),
        entry.public_key
    );
    assert_eq!(
        metadata["originTransitionId"],
        wrapper["body"]["transitionId"]
    );
    assert_eq!(
        author["originTransitionId"],
        wrapper["body"]["transitionId"]
    );
    crate::chat_protocol::transcript::decode_and_verify_signed_mutation(
        &entry.raw_wrapper,
        &entry.public_key,
    )
    .expect("metadata-author-rebound structural Creation remains genuinely signed");

    let graph = executor_seed::seed_genuine_creation_graph(&pool, &entry, None, None).await;

    assert_eq!(graph.protocol_instance_id, expected_protocol_instance_id);
    let durable: (Uuid, String) = sqlx::query_as(
        "SELECT protocol_instance_id,cursor_key_id \
         FROM chat.protocol_instances WHERE singleton",
    )
    .fetch_one(&pool)
    .await
    .expect("read durable singleton after graph seed");
    assert_eq!(
        durable,
        (expected_protocol_instance_id, expected_cursor_key),
        "fixture must report and preserve the preexisting durable singleton"
    );
}
