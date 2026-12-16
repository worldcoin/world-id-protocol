mod authenticator;
pub use authenticator::*;

mod error;
pub use error::AuthenticatorError;

mod account;
pub use account::AccountAuthenticators;
mod embedding_similarity;
pub use embedding_similarity::{
    EmbeddingSimilarityImages, FlamingoAttempt, FlamingoResult, LabeledInput, ROLE_LIVE_CAPTURE,
    ROLE_LIVE_CAPTURE_EVIDENCE, flamingo_pipelines, flamingo_request,
};
mod init;
mod prove;
mod recovery;
pub mod registration;
mod traits;
pub use init::InitializingAuthenticator;
pub use traits::OnchainKeyRepresentable;

pub mod api_types {
    pub use world_id_primitives::api_types::*;
}

mod service_client;

pub mod ohttp;

pub mod proof {
    pub use world_id_proof::*;
}

/// Re-export of all the World ID primitives
pub mod primitives {
    pub use world_id_primitives::*;
}
