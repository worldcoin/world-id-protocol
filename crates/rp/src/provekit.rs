//! RP verification of Uniqueness and Session Proofs under the `provekit` proof scheme
//! (WIP-118 §3.3). UNAUDITED.
//!
//! A `provekit` proof has no on-chain verifier, so the RP makes the checks of WIP-100 §6.7
//! itself: [`check_provekit_response`] reads the World Chain state through a [`ChainState`], and
//! [`ProveKitProofCheck::verify_proof`] runs the `ProveKit` verifier.

use std::{
    future::Future,
    time::{SystemTime, SystemTimeError, UNIX_EPOCH},
};

use ark_babyjubjub::EdwardsAffine;
use eddsa_babyjubjub::EdDSAPublicKey;
use world_id_primitives::{
    FieldElement, PrimitiveError, ProofPayload, ProofRequest, ProofResponse, ProofScheme,
    ProofType, RequestItem, RequestedProofScheme, ResponseItem, SessionRef, ValidationError,
    rp::RpId,
};
use world_id_proof::{
    ProofError,
    artifacts::ZkArtifactSource,
    circuit_inputs::NoirNullifierProofPublicInputs,
    noir_oprf_nullifier_proof::{OprfNullifierProof, verify_oprf_nullifier_proof},
};

/// The longest `proof_envelope.data` the verifier decodes, in characters. A proof is about
/// 400,000 characters; the cap bounds the work an oversized response can cause.
pub const MAX_PROOF_DATA_LEN: usize = 1 << 20;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The World Chain state a `provekit` proof is checked against (WIP-100 §6.7).
///
/// The values MUST come from World Chain, e.g. through an RPC node the RP trusts, and never from
/// the response. An error rejects the response.
pub trait ChainState {
    /// The error of a failed read.
    type Error: Into<BoxError>;

    /// Whether `root` is a root the `WorldIDRegistry` accepts and has not expired
    /// (`WorldIDRegistry.isValidRoot`).
    fn is_valid_root(
        &self,
        root: FieldElement,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send;

    /// The current key of the Issuer registered for `issuer_schema_id`, or `None` if there is
    /// none (`CredentialSchemaIssuerRegistry.issuerSchemaIdToPubkey`).
    fn issuer_public_key(
        &self,
        issuer_schema_id: u64,
    ) -> impl Future<Output = Result<Option<EdDSAPublicKey>, Self::Error>> + Send;

    /// The current OPRF public key of the RP `rp_id`, or `None` if there is none
    /// (`OprfKeyRegistry.getOprfPublicKey` of the key ID the `RpRegistry` holds for `rp_id`).
    /// The key is looked up by `rp_id` because the request's `oprf_key_id` is not signed.
    fn oprf_public_key(
        &self,
        rp_id: RpId,
    ) -> impl Future<Output = Result<Option<EdwardsAffine>, Self::Error>> + Send;
}

/// Why a `provekit` response was rejected.
#[derive(Debug, thiserror::Error)]
pub enum ProveKitVerificationError {
    /// The request does not name the `provekit` proof scheme, so its response must not be
    /// verified with it.
    #[error("the request does not name the provekit proof scheme")]
    SchemeNotRequested,
    /// The request is not for a Uniqueness or Session Proof.
    #[error("the provekit proof scheme has no proof for this proof type")]
    UnsupportedProofType,
    /// The response does not answer the request.
    #[error(transparent)]
    Response(#[from] ValidationError),
    /// The response carries no proof, so there is nothing to verify.
    #[error("the response carries no proof")]
    NoProofs,
    /// The system clock is before the Unix epoch.
    #[error("system clock error: {0}")]
    Clock(#[from] SystemTimeError),
    /// The request expired before its response was verified.
    #[error("the request expired at {expires_at}, now is {now}")]
    RequestExpired {
        /// The request's `expires_at`.
        expires_at: u64,
        /// The time of the check.
        now: u64,
    },
    /// An item proves another Credential than the request item it answers.
    #[error("item '{identifier}' is for issuer_schema_id {got}, the request asks for {expected}")]
    IssuerSchemaIdMismatch {
        /// The identifier of the item.
        identifier: String,
        /// The request item's `issuer_schema_id`.
        expected: u64,
        /// The response item's `issuer_schema_id`.
        got: u64,
    },
    /// An item's `proof_envelope.data` is longer than [`MAX_PROOF_DATA_LEN`].
    #[error("the proof of item '{identifier}' is {len} characters long, over the limit")]
    ProofTooLong {
        /// The identifier of the item.
        identifier: String,
        /// The length of `data`.
        len: usize,
    },
    /// An item's `proof_envelope.data` is not a `ProveKit` proof with a Merkle root.
    #[error("the proof of item '{identifier}' does not decode: {source}")]
    Envelope {
        /// The identifier of the item.
        identifier: String,
        /// The decoding error.
        source: PrimitiveError,
    },
    /// A session is involved, but its commitment is missing or zero. A zero commitment passes
    /// the circuit for any World ID.
    #[error("the session commitment is missing or zero")]
    MissingSessionCommitment,
    /// A read of the World Chain state failed.
    #[error("reading {what} failed: {source}")]
    ChainState {
        /// What was read.
        what: &'static str,
        /// The read error.
        source: BoxError,
    },
    /// The proof's Merkle root is not one the `WorldIDRegistry` accepts, or it expired.
    #[error("the Merkle root of item '{0}' is not valid")]
    InvalidRoot(String),
    /// No Issuer is registered for the item's `issuer_schema_id`.
    #[error("no issuer is registered for issuer_schema_id {0}")]
    UnknownIssuer(u64),
    /// No OPRF public key is registered for the request's `rp_id`.
    #[error("no OPRF public key is registered for the request's rp_id")]
    UnknownOprfKey,
    /// The `ProveKit` verifier panicked on the proof. Debug builds panic on every proof read
    /// from the wire, so an RP MUST verify in a release build.
    #[error("the ProveKit verifier panicked on the proof of item '{0}'")]
    VerifierPanicked(String),
    /// The proof does not verify.
    #[error("the proof of item '{identifier}' does not verify: {source}")]
    Proof {
        /// The identifier of the item.
        identifier: String,
        /// The verifier's error.
        source: ProofError,
    },
}

/// Verifies the response to a `provekit` request under WIP-118 §3.3:
/// [`check_provekit_response`], then [`ProveKitProofCheck::verify_proof`] for every item.
///
/// # Errors
/// The first failing check, see [`ProveKitVerificationError`].
pub async fn verify_provekit_response<C: ChainState + Sync>(
    request: &ProofRequest,
    response: &ProofResponse,
    chain: &C,
    artifacts: &dyn ZkArtifactSource,
) -> Result<(), ProveKitVerificationError> {
    for check in check_provekit_response(request, response, chain).await? {
        check.verify_proof(artifacts)?;
    }
    Ok(())
}

/// Makes every check of WIP-118 §3.3 but the proof itself, and returns one proof check per
/// response item, which the RP MUST still run.
///
/// `request` MUST be the RP's own request, not one echoed by the Authenticator. The request's
/// expiry is checked against the system clock.
///
/// # Errors
/// The first failing check, see [`ProveKitVerificationError`].
pub async fn check_provekit_response<C: ChainState + Sync>(
    request: &ProofRequest,
    response: &ProofResponse,
    chain: &C,
) -> Result<Vec<ProveKitProofCheck>, ProveKitVerificationError> {
    use ProveKitVerificationError as Error;

    if request.proof_scheme != Some(RequestedProofScheme::from(ProofScheme::ProveKit)) {
        return Err(Error::SchemeNotRequested);
    }
    if request.proof_type.is_embedding_similarity() {
        return Err(Error::UnsupportedProofType);
    }
    request.validate_response(response)?;
    if response.responses.is_empty() {
        return Err(Error::NoProofs);
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    if request.is_expired(now) {
        return Err(Error::RequestExpired {
            expires_at: request.expires_at,
            now,
        });
    }

    let id_commitment = session_commitment(request, response)?;
    let oprf_pk = chain
        .oprf_public_key(request.rp_id)
        .await
        .map_err(|err| chain_error("the OPRF public key", err))?
        .ok_or(Error::UnknownOprfKey)?;

    let mut checks = Vec::with_capacity(response.responses.len());
    for item in &response.responses {
        // `validate_response` matched every item to a request item by identifier.
        let request_item = request
            .requests
            .iter()
            .find(|request_item| request_item.identifier == item.identifier)
            .ok_or_else(|| ValidationError::UnexpectedCredential(item.identifier.clone()))?;
        checks.push(check_item(request, request_item, item, id_commitment, oprf_pk, chain).await?);
    }
    Ok(checks)
}

/// The session commitment the proofs of this response are bound to, or `0` without a session.
fn session_commitment(
    request: &ProofRequest,
    response: &ProofResponse,
) -> Result<FieldElement, ProveKitVerificationError> {
    let session_id = match request.session_id {
        SessionRef::None => return Ok(FieldElement::ZERO),
        // The Authenticator mints the session; `validate_response` checked it is present.
        SessionRef::Create => response.session_id,
        SessionRef::Existing(session_id) => Some(session_id),
    };
    session_id
        .map(|session_id| session_id.commitment)
        .filter(|commitment| *commitment != FieldElement::ZERO)
        .ok_or(ProveKitVerificationError::MissingSessionCommitment)
}

async fn check_item<C: ChainState + Sync>(
    request: &ProofRequest,
    request_item: &RequestItem,
    item: &ResponseItem,
    id_commitment: FieldElement,
    oprf_pk: EdwardsAffine,
    chain: &C,
) -> Result<ProveKitProofCheck, ProveKitVerificationError> {
    use ProveKitVerificationError as Error;
    let identifier = || item.identifier.clone();

    if item.issuer_schema_id != request_item.issuer_schema_id {
        return Err(Error::IssuerSchemaIdMismatch {
            identifier: identifier(),
            expected: request_item.issuer_schema_id,
            got: item.issuer_schema_id,
        });
    }

    // `validate_response` checked the item carries an envelope naming the requested scheme.
    let ProofPayload::Envelope(envelope) = &item.proof else {
        return Err(ValidationError::MissingProofEnvelope(identifier()).into());
    };
    if envelope.data.len() > MAX_PROOF_DATA_LEN {
        return Err(Error::ProofTooLong {
            identifier: identifier(),
            len: envelope.data.len(),
        });
    }
    let proof = envelope.to_provekit().map_err(|source| Error::Envelope {
        identifier: identifier(),
        source,
    })?;

    let root_is_valid = chain
        .is_valid_root(proof.merkle_root)
        .await
        .map_err(|err| chain_error("the Merkle root's validity", err))?;
    if !root_is_valid {
        return Err(Error::InvalidRoot(identifier()));
    }
    let cred_pk = chain
        .issuer_public_key(request_item.issuer_schema_id)
        .await
        .map_err(|err| chain_error("the issuer public key", err))?
        .ok_or(Error::UnknownIssuer(request_item.issuer_schema_id))?;

    let (nullifier, action) = nullifier_and_action(request, item)?;
    Ok(ProveKitProofCheck {
        identifier: identifier(),
        proof: OprfNullifierProof {
            proof: proof.proof,
            nullifier,
        },
        public: NoirNullifierProofPublicInputs {
            issuer_schema_id: request_item.issuer_schema_id.into(),
            cred_pk: cred_pk.pk,
            // The Credential must not have expired at the minimum the request sets.
            current_timestamp: request_item
                .effective_expires_at_min(request.created_at)
                .into(),
            cred_genesis_issued_at_min: request_item.genesis_issued_at_min.unwrap_or(0).into(),
            merkle_root: proof.merkle_root,
            rp_id: request.rp_id.into(),
            action,
            oprf_pk,
            signal_hash: request_item.signal_hash(),
            nonce: request.nonce,
            id_commitment,
        },
    })
}

/// The nullifier the proof outputs and the action it is for. A Session Proof's action is the
/// Authenticator's random one, which the item's session nullifier carries.
fn nullifier_and_action(
    request: &ProofRequest,
    item: &ResponseItem,
) -> Result<(FieldElement, FieldElement), ProveKitVerificationError> {
    match &request.proof_type {
        ProofType::Uniqueness { action } => {
            let nullifier = item
                .nullifier
                .ok_or_else(|| ValidationError::MissingNullifier(item.identifier.clone()))?;
            Ok((nullifier.into(), *action))
        }
        ProofType::Session => {
            let session_nullifier = item
                .session_nullifier
                .as_ref()
                .ok_or_else(|| ValidationError::MissingSessionNullifier(item.identifier.clone()))?;
            Ok((session_nullifier.nullifier(), session_nullifier.action()))
        }
        ProofType::EmbeddingSimilarity(_) => Err(ProveKitVerificationError::UnsupportedProofType),
    }
}

fn chain_error(what: &'static str, source: impl Into<BoxError>) -> ProveKitVerificationError {
    ProveKitVerificationError::ChainState {
        what,
        source: source.into(),
    }
}

/// The proof of one response item with the public inputs it must verify against, built from the
/// RP's request, the item and the World Chain state.
#[derive(Debug, Clone)]
#[must_use = "the proof is not verified until `verify_proof` returns `Ok`"]
pub struct ProveKitProofCheck {
    identifier: String,
    proof: OprfNullifierProof,
    public: NoirNullifierProofPublicInputs,
}

impl ProveKitProofCheck {
    /// The identifier of the response item this check is for.
    #[must_use]
    pub fn identifier(&self) -> &str {
        &self.identifier
    }

    /// The public inputs the proof is verified against.
    #[must_use]
    pub const fn public_inputs(&self) -> &NoirNullifierProofPublicInputs {
        &self.public
    }

    /// Runs the `ProveKit` verifier. The verification key comes from `artifacts`, never from the
    /// response.
    ///
    /// # Errors
    /// Returns [`ProveKitVerificationError::Proof`] if the verifier cannot be loaded or the proof
    /// does not verify, and [`ProveKitVerificationError::VerifierPanicked`] if the verifier
    /// panics.
    pub fn verify_proof(
        &self,
        artifacts: &dyn ZkArtifactSource,
    ) -> Result<(), ProveKitVerificationError> {
        // The verifier asserts on some malformed proofs; a response must not abort the RP.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            verify_oprf_nullifier_proof(&self.proof, &self.public, artifacts)
        }))
        .map_err(|_| ProveKitVerificationError::VerifierPanicked(self.identifier.clone()))?
        .map_err(|source| ProveKitVerificationError::Proof {
            identifier: self.identifier.clone(),
            source,
        })
    }
}

#[cfg(test)]
mod tests;
