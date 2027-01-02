//! Retention endpoints (`purgeMailbox`, `deleteAccountData`).

use std::sync::Arc;

use axum::{body::Bytes, extract::State, http::HeaderMap, response::Response};
use serde::Deserialize;
use serde_json::json;

use super::params::{admit_procedure_allowing_pending, begin_write_allowing_pending};
use super::respond;
use crate::account_erasure::delete_account_data_as;
use crate::federation::receipt::DELETE_ACCOUNT_DATA_NSID;
use crate::handlers::chat::ChatRuntime;
use crate::labyrinth::repo::{directory, retention as repo};
use crate::labyrinth::wire::io::{body, to_bytes};
use crate::storage::DbPool;

type Pool = State<DbPool>;
type Runtime = State<Arc<ChatRuntime>>;

/// An input object with no fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyIn {}

pub async fn purge_mailbox(
    State(pool): Pool,
    State(rt): Runtime,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let adm =
                admit_procedure_allowing_pending(&pool, &rt, "purgeMailbox", &headers, &bytes)
                    .await?;
            let EmptyIn {} = body(&bytes)?;
            let mut w = begin_write_allowing_pending!(&pool, adm);
            let caller = w.caller.clone();
            // A pending device has proved no recovery secret, so "Start fresh" waits out the
            // same hold as its genesis head. Clients delete the mailbox Space only after this
            // call succeeds, so refusing here keeps the whole backup.
            if caller.status == "pending_approval" {
                directory::require_pending_start_fresh_hold(
                    &mut w.tx,
                    &caller.did,
                    caller.device_id,
                    w.instant,
                )
                .await?;
            }
            let restart_epoch_number = repo::purge_mailbox(&mut w.tx, &caller.did).await?;
            w.finish_write(to_bytes(&json!({
                "restartEpochNumber": restart_epoch_number,
            }))?)
            .await
        }
        .await,
    )
}

/// `blue.catbird.partridge.deleteAccountData`, the name released clients call.
pub async fn delete_account_data(
    State(pool): Pool,
    State(rt): Runtime,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    delete_account_data_as(DELETE_ACCOUNT_DATA_NSID, pool, rt, headers, bytes).await
}
