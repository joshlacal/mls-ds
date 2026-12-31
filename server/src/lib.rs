// Strict lint enforcement: do not add crate-level `#![allow(...)]`
// suppressions here or blanket `[lints.rust]` / `[lints.clippy]` allows in
// `server/Cargo.toml`. Fix violations directly or add the narrowest
// item-level allow with an inline justification comment.
#![forbid(unsafe_code)]

#[cfg(all(feature = "server-bin", feature = "chat-protocol-production-proof"))]
compile_error!(
    "`chat-protocol-production-proof` is a non-shipping test surface and cannot coexist with `server-bin`"
);
#[cfg(all(feature = "subscription-production-proof", feature = "server-bin"))]
compile_error!(
    "`subscription-production-proof` is a non-shipping test surface and cannot coexist with `server-bin`"
);

extern crate self as catbird_server;
#[cfg(test)]
#[path = "common_tests.rs"]
pub mod common;

pub mod account_erasure;
pub use labyrinth_protocol::atproto_bytes;
pub mod auth;
pub mod chat_protocol;
pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod federation;
pub mod handlers;
pub mod health;
pub mod identity;
#[cfg(feature = "compat-servers")]
pub mod labyrinth;
pub mod metrics;
pub mod middleware;
pub mod moderation;
pub mod net;
pub mod push_gateway;
pub mod realtime;
pub mod rendezvous;
pub mod sim_hooks;
#[cfg(feature = "compat-servers")]
pub mod space_host;
pub mod space_primitives;
pub mod storage;
pub mod util;
pub mod workers;
// Re-export the Petrel-generated Catbird overlay. `generated` is the raw
// generator layout; `blue_catbird` is the stable per-namespace path that also
// flattens each namespace's `defs` (see `blue_catbird.rs`).
pub use petrel_catbird::generated;
pub mod blue_catbird;

// Conversions between storage types (chrono, String) and Petrel ATProto types.
pub mod atproto_conv;

/// Default HTTP body limit for ordinary XRPC routes (`4 MiB`).
pub const DEFAULT_REQUEST_BODY_LIMIT_BYTES: usize = 4 * 1024 * 1024;
/// KeyPackage batch body limit (`12 MiB`) for `enrollDevice` and `replenishKeyPackages`.
pub const CHAT_KEY_PACKAGE_BATCH_BODY_LIMIT_BYTES: usize = 12 * 1024 * 1024;
/// Symmetric single-MLS-artifact body limit (`15 MiB`) across client and S2S routes (`M-F11`).
pub const SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES: usize = 15 * 1024 * 1024;
/// Symmetric direct-request bootstrap/keys body limit (`16 MiB`) across client and S2S routes (`M-F11`).
pub const CHAT_DIRECT_REQUEST_BODY_LIMIT_BYTES: usize = 16 * 1024 * 1024;

/// Authoritative per-route HTTP body limit shared symmetrically across client and S2S surfaces (`M-F11`).
pub fn request_body_limit(path: &str) -> usize {
    match path {
        "/xrpc/blue.catbird.chat.enrollDevice" | "/xrpc/blue.catbird.chat.replenishKeyPackages" => {
            CHAT_KEY_PACKAGE_BATCH_BODY_LIMIT_BYTES
        }
        "/xrpc/blue.catbird.chat.publishDirectRequest"
        | "/xrpc/blue.catbird.chat.publishDirectRequestKeys"
        | "/xrpc/blue.catbird.mlsDS.publishDirectRequest"
        | "/xrpc/blue.catbird.mlsDS.deliverDirectRequest" => CHAT_DIRECT_REQUEST_BODY_LIMIT_BYTES,
        "/xrpc/blue.catbird.chat.createConversation"
        | "/xrpc/blue.catbird.chat.submitTransition"
        | "/xrpc/blue.catbird.chat.sendMessage"
        | "/xrpc/blue.catbird.mlsDS.deliverMessage"
        | "/xrpc/blue.catbird.mlsDS.deliverWelcome"
        | "/xrpc/blue.catbird.mlsDS.submitCommit"
        | "/xrpc/blue.catbird.mlsDS.relaySendMessage"
        | "/xrpc/blue.catbird.mlsDS.deliverMessageEntry"
        | "/xrpc/blue.catbird.mlsDS.relayGroupMutation"
        | "/xrpc/blue.catbird.mlsDS.deliverGroupEntry"
        | "/xrpc/blue.catbird.mlsDS.deliverTransportControlEntry" => {
            SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES
        }
        p if p.starts_with("/xrpc/blue.catbird.partridge.") => 1_572_864,
        p if p == "/rendezvous" || p.starts_with("/rendezvous/") => rendezvous::MAX_PAYLOAD_BYTES,
        _ => DEFAULT_REQUEST_BODY_LIMIT_BYTES,
    }
}

#[cfg(all(test, feature = "test-support"))]
#[path = "../tests/common/chat_protocol_heartbeat_transport.rs"]
mod heartbeat_transport_tests;
