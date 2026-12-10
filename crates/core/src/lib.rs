//! The core library for the World ID Protocol.
//!
//! Read more in: <https://docs.world.org/world-id>

#![cfg_attr(not(test), warn(unused_crate_dependencies))]
#![deny(clippy::all, clippy::nursery, missing_docs)]
#![allow(clippy::option_if_let_else)]

pub use eddsa_babyjubjub::{EdDSAPrivateKey, EdDSAPublicKey, EdDSASignature};

#[cfg(feature = "authenticator")]
pub use world_id_authenticator::{
    AccountAuthenticators, Authenticator, AuthenticatorError, CredentialInput,
    EmbeddingSimilarityImages, FlamingoAttempt, FlamingoResult, InitializingAuthenticator,
    LabeledInput, OhttpClientConfig, OnchainKeyRepresentable, ProofResult, ROLE_LIVE_CAPTURE,
    ROLE_LIVE_CAPTURE_EVIDENCE, flamingo_pipelines, flamingo_request, registration,
};

/// Re-export registry contract bindings for convenience
pub mod world_id_registry {
    pub use world_id_registries::world_id::*;
}

pub use world_id_primitives::{Credential, CredentialVersion};

#[cfg(feature = "issuer")]
pub use world_id_issuer::Issuer;

#[cfg(any(feature = "authenticator", feature = "issuer"))]
pub use world_id_primitives::Signer;

#[cfg(feature = "authenticator")]
pub use world_id_proof::{
    circuit_inputs::CredentialBinding, face_binding, nullifier_proof, oprf_query_proof,
};

/// Which OPRF routes an [`Authenticator`] queries, set with
/// `with_oprf_query_mode`. V2 is not for production; see [`OprfQueryMode::V2`].
#[cfg(feature = "authenticator")]
pub use world_id_proof::OprfQueryMode;

#[cfg(any(feature = "authenticator", feature = "rp"))]
pub use world_id_proof::{artifacts, error};

#[cfg(feature = "rp")]
pub use world_id_rp::embedding_similarity;

#[cfg(any(feature = "authenticator", feature = "rp"))]
pub use world_id_primitives::request as requests;

pub use world_id_primitives::FieldElement;

/// Re-export of all the World ID primitives
pub mod primitives {
    pub use world_id_primitives::*;
}

/// Re-export api_types for convenience
pub mod api_types {
    pub use world_id_primitives::api_types::*;
}
