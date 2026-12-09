//! Request and response types of the WIP-202 Proof of Embedding Similarity.
//!
//! WIP-202 leaves the encoding of the proof request and response outside the WIP; this module is
//! that encoding on top of the existing request format.

use crate::{
    EmbeddingSimilarityProof, FieldElement, OprfPrefix, OprfPrefixedFieldElement as _,
    PrimitiveError, authenticator_assertion::AatRequirements,
};
use alloy_primitives::Bytes;
use serde::{Deserialize, Serialize};

/// The strictness levels of `WIP202_TYPE`: a request's `strictness` is one of `1..=STRICTNESS_LEVELS`
/// (WIP-202 §4.2).
pub const STRICTNESS_LEVELS: u8 = 3;

/// The parameters only a Proof of Embedding Similarity request takes (WIP-202 §4.4).
///
/// The Credential policy and the `signal` are the request's single [`RequestItem`], and the
/// request's `session_id` is the optional session.
///
/// [`RequestItem`]: super::RequestItem
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddingSimilarityParams {
    /// An RP-chosen action whose most significant byte is [`OprfPrefix::EmbeddingSimilarity`].
    ///
    /// The proof does not use it. The RP's signature over it authorizes the registration of the
    /// user's World ID under WIP-107 (§4.5).
    pub action: FieldElement,
    /// `R(SHA-256(challenge))` of the RP's challenge image, which the RP computes itself, or
    /// `None` for a proof without a challenge (WIP-202 §4.4).
    pub challenge_hash: Option<FieldElement>,
    /// The strictness level the match must meet, from `1` to [`STRICTNESS_LEVELS`] (WIP-202 §4.4).
    pub strictness: u8,
    /// Whether the Authenticator sends the RP the live capture with the proof and discloses its
    /// hash (WIP-202 §4.4).
    pub return_live_capture: bool,
    /// The AAT requirements, if the RP states any.
    pub aat: Option<AatRequirements>,
}

impl EmbeddingSimilarityParams {
    /// Checks what the type does not enforce itself.
    ///
    /// # Errors
    /// Returns [`PrimitiveError::InvalidInput`] if the `action` does not carry
    /// [`OprfPrefix::EmbeddingSimilarity`], a `challenge_hash` is zero, which marks an unused
    /// position of the Flamingo Token, or `strictness` is not a level of `WIP202_TYPE`.
    pub fn validate(&self) -> Result<(), PrimitiveError> {
        if !self.action.has_prefix(OprfPrefix::EmbeddingSimilarity) {
            return Err(PrimitiveError::InvalidInput {
                attribute: "action".to_string(),
                reason: format!(
                    "MSB must be 0x{:02x}",
                    OprfPrefix::EmbeddingSimilarity as u8
                ),
            });
        }
        if self.challenge_hash == Some(FieldElement::ZERO) {
            return Err(PrimitiveError::InvalidInput {
                attribute: "challenge_hash".to_string(),
                reason: "must not be zero; omit it for no challenge".to_string(),
            });
        }
        if !(1..=STRICTNESS_LEVELS).contains(&self.strictness) {
            return Err(PrimitiveError::InvalidInput {
                attribute: "strictness".to_string(),
                reason: format!("must be in 1..={STRICTNESS_LEVELS}"),
            });
        }
        Ok(())
    }
}

/// The result of a Proof of Embedding Similarity (WIP-202), carried in
/// [`ProofResponse::embedding_similarity`](super::ProofResponse::embedding_similarity).
///
/// Unknown JSON fields are ignored during deserialization; see [`super::ProofResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbeddingSimilarityResponseItem {
    /// The `identifier` of the request's single [`RequestItem`](super::RequestItem).
    pub identifier: String,
    /// The `issuer_schema_id` of the proven Credential, equal to the request item's.
    pub issuer_schema_id: u64,
    /// The proof and the public inputs the prover chose. Nested rather than flattened: ProveKit
    /// encodes the proof by whether the format is human-readable, which flattening hides.
    pub proof: EmbeddingSimilarityProof,
    /// The Flamingo Verifier's attestation of `flamingo_verifier_key` (WIP-201 §4.8 check 1).
    pub signing_key_attestation: Bytes,
}
