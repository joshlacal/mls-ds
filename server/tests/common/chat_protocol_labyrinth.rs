//! Mount the private Labyrinth write-body wire alongside the chat repository harness.
#[cfg(feature = "compat-servers")]
pub use catbird_server::labyrinth::*;

pub mod auth {
    pub use catbird_server::account_erasure::*;
}
