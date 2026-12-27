//! Wire error type for the Labyrinth endpoints, aliased to [`crate::account_erasure::ErasureError`].

pub(crate) use crate::account_erasure::{is_unique_violation, violated_constraint};
pub use crate::account_erasure::{
    ErasureError as LabyrinthError, ErasureResult as LabyrinthResult,
};
