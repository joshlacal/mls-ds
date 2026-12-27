//! `blue.catbird.chat.deleteAccountData`: delete the caller's account data here.
//!
//! It takes the same signed request, device proof and revocation proof as
//! `blue.catbird.partridge.deleteAccountData` and runs the same deletion. Its
//! retry records and its run-once guard live in the `chat` schema.

use std::sync::Arc;

use axum::{body::Bytes, extract::State, http::HeaderMap, response::Response};

use super::ChatRuntime;
use crate::federation::receipt::CHAT_DELETE_ACCOUNT_DATA_NSID;
use crate::handlers::labyrinth::retention::delete_account_data_as;
use crate::storage::DbPool;

pub(super) async fn handle(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    delete_account_data_as(CHAT_DELETE_ACCOUNT_DATA_NSID, pool, runtime, headers, bytes).await
}
