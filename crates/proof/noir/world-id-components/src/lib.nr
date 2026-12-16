//! World ID circuit components (WIP-100 §6): World ID Authentication, Credential
//! Verification, Session Commitment, OPRF Query and OPRF Nullifier, plus the variable-length hash `H_var` (§3.3.3),
//! shared by the World ID circuits, and circuit `utils`.
pub mod authentication;
pub mod constants;
pub mod credential;
pub mod session;
pub mod types;
pub mod var_hash;
pub mod merkle;
pub mod utils;
pub mod oprf;

mod tests;
