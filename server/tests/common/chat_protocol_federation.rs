//! Mount the server's federation surface alongside the chat repository harness.
//!
//! `repository/invite_links.rs`, mounted by `chat_protocol_harness.rs`, reaches one
//! crate-private function through `crate::federation::group_relay`. A test crate
//! cannot name it, and it takes the server's own copy of the notification type, so
//! this module supplies a stand-in with the same shape.
pub use catbird_server::federation::*;

pub mod group_relay {
    pub use catbird_server::federation::group_relay::*;

    /// Stand-in for the server's crate-private join-request outbox writer.
    ///
    /// The harness has no federation outbox. A suite that produces join-request
    /// events must run against the server crate itself (`chat_protocol_invite_links`),
    /// so this refuses to drop them silently.
    pub async fn enqueue_join_request_events<N>(
        _tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        _self_did: &str,
        notifications: &[N],
        _approval_entry: Option<(i64, uuid::Uuid)>,
        _now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), sqlx::Error> {
        assert!(
            notifications.is_empty(),
            "the chat repository harness cannot enqueue join-request events; \
             exercise this path through the catbird_server crate"
        );
        Ok(())
    }
}
