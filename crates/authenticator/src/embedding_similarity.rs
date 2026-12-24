//! The Authenticator's side of the WIP-202 Proof of Embedding Similarity: from the request it
//! sends the Flamingo Verifier to the [`ProofResponse`] for the RP.

use std::collections::HashMap;

use alloy::primitives::Bytes;
use eddsa_babyjubjub::EdDSAPublicKey;
use rand::rngs::OsRng;
use secrecy::ExposeSecret as _;
use sha2::{Digest as _, Sha256};
use world_id_flamingo::{
    FlamingoAatClaims, FlamingoClaims, FlamingoToken, MAX_REQUEST_LIFETIME, Payload,
    PayloadCommitments, ReleaseManifest, Request, RequestError, release_manifest::Pipeline,
};
use world_id_primitives::{
    Credential, EmbeddingSimilarityParams, EmbeddingSimilarityResponseItem, FieldElement,
    PrimitiveError, ProofRequest, ProofResponse, ProofType, SessionRef, TREE_DEPTH,
    authenticator_assertion::AatPublicValues, billing::BillingWitness,
};
use world_id_proof::{
    ProofError,
    circuit_inputs::{
        CredentialBinding, EmbeddingSimilarityCircuitInput, EmbeddingSimilarityRequestInputs,
    },
    embedding_similarity_proof::{
        authorization_message, flamingo_nonce, generate_embedding_similarity_proof,
        pipeline_type_for,
    },
};

use crate::{
    api_types::AccountInclusionProof,
    authenticator::{Authenticator, CredentialInput, ProofResult},
    error::AuthenticatorError,
};

/// What the Flamingo Verifier returned for a Proof of Embedding Similarity request (WIP-201
/// §4.5.1), after the Authenticator checked its attestation (WIP-201 §4.7).
#[derive(Debug, Clone)]
pub struct FlamingoResult {
    /// The Flamingo Token the Verifier signed.
    pub token: FlamingoToken,
    /// The Verifier's signing key, as `signing_key_attestation` attests it.
    pub verifier_key: EdDSAPublicKey,
    /// The attestation of `verifier_key`, forwarded to the RP (WIP-201 §4.8 check 1).
    pub signing_key_attestation: Bytes,
    /// The salt the request's `nonce` was derived with, from [`FlamingoAttempt::nonce_salt`].
    pub nonce_salt: FieldElement,
    /// What the request commits the token to, from [`FlamingoAttempt::commitments`].
    pub commitments: PayloadCommitments,
}

/// The entries of a Proof of Embedding Similarity, matching the roles of the request Credential's
/// pipeline type, which [`flamingo_request`] places in the pipeline's input order (WIP-202 §4.2,
/// §4.5.1).
#[derive(Clone)]
pub struct EmbeddingSimilarityImages {
    /// The Credential image: the PoH PCP thumbnail (`credential_thumbnail`) that its `hashes.json`
    /// lists, or the Selfie Check face image (`credential_image`).
    pub credential_image: Vec<u8>,
    /// The live capture (`live_capture`) the pipeline matches and commits to.
    pub live_capture: LabeledInput,
    /// The RP's challenge image (`challenge`), whose `R(SHA-256)` is the request's
    /// `challenge_hash`, or `None` for a request without a challenge.
    pub challenge: Option<Vec<u8>>,
    /// Further captures (`live_capture_evidence`) that support the liveness of `live_capture`,
    /// e.g. the unlit frame of a `LightGuard` capture; empty for a single-frame pipeline.
    pub evidence: Vec<LabeledInput>,
}

/// Omits the images, which are biometric data.
impl std::fmt::Debug for EmbeddingSimilarityImages {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddingSimilarityImages")
            .finish_non_exhaustive()
    }
}

/// One labeled Engine input: its manifest `label` and encoded bytes.
#[derive(Clone)]
pub struct LabeledInput {
    /// The pipeline input's Engine `label`, e.g. `unlit_frame`.
    pub label: String,
    /// The encoded image or evidence bytes.
    pub data: Vec<u8>,
}

/// Omits the bytes, which are biometric data.
impl std::fmt::Debug for LabeledInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LabeledInput")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

/// The role of the PoH PCP thumbnail in the PoH pipeline type.
const ROLE_CREDENTIAL_THUMBNAIL: &str = "credential_thumbnail";
/// The role of the Selfie Check face image in the Selfie Check pipeline type.
const ROLE_CREDENTIAL_IMAGE: &str = "credential_image";
/// The role of the RP's challenge image in both WIP-202 pipeline types.
const ROLE_CHALLENGE: &str = "challenge";
/// The role of the matched live capture in both WIP-202 pipeline types.
pub const ROLE_LIVE_CAPTURE: &str = "live_capture";
/// The role of a live capture the pipeline only checks, in both WIP-202 pipeline types.
pub const ROLE_LIVE_CAPTURE_EVIDENCE: &str = "live_capture_evidence";

/// Most response release times a chosen pipeline may list, so a response's timing reveals at most
/// 3 bits (WIP-201 §4.7).
const MAX_RESPONSE_SLOTS: usize = 8;

/// How long after the device's `now` a request may expire. The Verifier rejects one expiring more
/// than `MAX_REQUEST_LIFETIME` after its own clock, so the other half absorbs a device clock that
/// runs ahead of it.
const REQUEST_LIFETIME: u64 = MAX_REQUEST_LIFETIME / 2;

/// The WIP-202 pipelines in `release` for the Credential `issuer_schema_id` that offer
/// `strictness` and stay within `MAX_RESPONSE_SLOTS` (WIP-201 §4.7 items 2–3); none for a
/// Credential WIP-202 does not prove.
///
/// The Authenticator selects one per its own policy (e.g. device capabilities or media types),
/// captures its inputs, and passes its `pipeline_id` to [`flamingo_request`].
pub fn flamingo_pipelines(
    release: &ReleaseManifest,
    issuer_schema_id: u64,
    strictness: u8,
) -> impl Iterator<Item = &Pipeline> {
    let pipeline_type = pipeline_type_for(issuer_schema_id);
    release.payload().pipelines.iter().filter(move |pipeline| {
        pipeline_type.is_some_and(|pipeline_type| is_usable_pipeline(pipeline, pipeline_type))
            && pipeline.has_strictness(strictness)
    })
}

/// Builds a Flamingo request (WIP-201 §4.5.1) for a Proof of Embedding Similarity request, with a
/// `nonce` derived from a fresh salt.
///
/// Each call samples a new `nonce_salt` with a CSPRNG and sets the request's `nonce` to
/// [`flamingo_nonce`]`(proof_request.nonce, nonce_salt)` (WIP-202 constraint 1.1), so a retry after
/// a failed capture or a billing rejection is a new request within the same RP request (WIP-201
/// §4.7). Keep the returned salt for the [`FlamingoResult`].
///
/// The caller chooses `pipeline_id` (e.g. from [`flamingo_pipelines`]) per its own policy (WIP-201
/// §4.7 item 2) and supplies `images.live_capture` and `images.evidence` matching that pipeline's
/// `live_capture` and `live_capture_evidence` inputs by label, in any order. The result carries no
/// `aat_inputs`: an AAT signs the request's [`Request::cdh`], so the caller obtains one for this
/// request and sets it afterwards.
///
/// # Arguments
/// - `proof_request`: the RP's [`ProofType::EmbeddingSimilarity`] request.
/// - `credential` and `binding`: the requested Credential and what it commits to, checked before
///   the request is built (WIP-202 §4.5 step 3).
/// - `release`: the release manifest the Verifier's attestation binds (WIP-201 §4.7). Per WIP-201
///   §4.4.3 item 4, Authenticators do not need to verify the manifest signature to send a request
///   (the Verifier PCRs isolate the Engine), unless forwarding a `debug_report` (§4.4.6 item 4).
/// - `pipeline_id`: the chosen pipeline in `release` (WIP-201 §4.7 item 2).
/// - `images`: the entries to compare; the challenge must be present exactly when the request
///   has a `challenge_hash`, and hash to it.
/// - `billing_nullifier`: the WIP-107 `billingNullifier` registered for the RP, or `0`.
/// - `now`: the device's time, in Unix seconds. `expires_at` is the request's expiry capped at
///   `now + MAX_REQUEST_LIFETIME / 2`, so a device clock up to `MAX_REQUEST_LIFETIME / 2` ahead of
///   the Verifier's does not get the request rejected.
///
/// # Errors
/// - [`AuthenticatorError::UnfullfilableRequest`] if `credential` is not of the requested schema.
/// - [`AuthenticatorError::ProofError`] if `credential` does not commit to `binding`.
/// - [`AuthenticatorError::PrimitiveError`] if the request is not a valid Proof of Embedding
///   Similarity request, the challenge does not match its `challenge_hash`, or `images.live_capture`
///   / `images.evidence` do not match the chosen pipeline's inputs.
/// - [`AuthenticatorError::InvalidFlamingoPipeline`] if `pipeline_id` is missing from `release`,
///   does not have the pipeline type of the request's Credential, or lists more than
///   `MAX_RESPONSE_SLOTS` response slots.
/// - [`AuthenticatorError::StrictnessNotOffered`] if the chosen pipeline does not list the
///   request's `strictness`.
/// - [`AuthenticatorError::FlamingoRequest`] if the request has expired at `now`, or an entry is
///   out of bounds.
#[expect(clippy::too_many_arguments)]
pub fn flamingo_request(
    proof_request: &ProofRequest,
    credential: &Credential,
    binding: &CredentialBinding,
    release: &ReleaseManifest,
    pipeline_id: u16,
    images: EmbeddingSimilarityImages,
    billing_nullifier: FieldElement,
    now: u64,
) -> Result<FlamingoAttempt, AuthenticatorError> {
    embedding_similarity_params(proof_request)?;
    if proof_request
        .find_request_by_issuer_schema_id(credential.issuer_schema_id)
        .is_none()
    {
        return Err(AuthenticatorError::UnfullfilableRequest);
    }
    binding
        .check_credential(credential)
        .map_err(ProofError::from)?;
    let nonce_salt = FieldElement::random(&mut OsRng);
    let request = flamingo_request_with_salt(
        proof_request,
        credential.issuer_schema_id,
        release,
        pipeline_id,
        images,
        billing_nullifier,
        nonce_salt,
        now,
    )?;
    let commitments = request.payload()?.fit(release)?;
    Ok(FlamingoAttempt {
        commitments,
        request,
        nonce_salt,
    })
}

/// A Flamingo request and the salt its `nonce` was derived with.
#[derive(Clone)]
pub struct FlamingoAttempt {
    /// The request to seal to the Flamingo Verifier.
    pub request: Request,
    /// The salt of the request's `nonce`, for [`FlamingoResult::nonce_salt`].
    pub nonce_salt: FieldElement,
    /// What the request commits the token to, for [`FlamingoResult::commitments`].
    pub commitments: PayloadCommitments,
}

/// Omits the request, which carries biometric data.
impl std::fmt::Debug for FlamingoAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlamingoAttempt").finish_non_exhaustive()
    }
}

/// [`flamingo_request`] with a given `nonce_salt`, for the Credential `issuer_schema_id`.
#[expect(clippy::too_many_arguments)]
fn flamingo_request_with_salt(
    proof_request: &ProofRequest,
    issuer_schema_id: u64,
    release: &ReleaseManifest,
    pipeline_id: u16,
    images: EmbeddingSimilarityImages,
    billing_nullifier: FieldElement,
    nonce_salt: FieldElement,
    now: u64,
) -> Result<Request, AuthenticatorError> {
    let params = embedding_similarity_params(proof_request)?;
    let challenge_hash = images
        .challenge
        .as_ref()
        .map(|challenge| FieldElement::from_digest(&Sha256::digest(challenge).into()));
    if challenge_hash != params.challenge_hash {
        return Err(PrimitiveError::InvalidInput {
            attribute: "challenge".to_string(),
            reason: "must be present exactly when the request has a challenge_hash, and hash to it"
                .to_string(),
        }
        .into());
    }
    let strictness = params.strictness;
    let pipeline = pipeline_for(
        release,
        pipeline_id,
        credential_pipeline_type(issuer_schema_id)?,
        strictness,
    )?;
    let live_matches = pipeline
        .inputs
        .iter()
        .find(|input| input.role == ROLE_LIVE_CAPTURE)
        .is_some_and(|input| input.label == images.live_capture.label);
    if !live_matches {
        return Err(PrimitiveError::InvalidInput {
            attribute: "live_capture".to_string(),
            reason: "label must match the pipeline's live_capture input".to_string(),
        }
        .into());
    }
    if !matches_evidence(pipeline, &images.evidence) {
        return Err(PrimitiveError::InvalidInput {
            attribute: "evidence".to_string(),
            reason: "must match the pipeline's live_capture_evidence inputs by label".to_string(),
        }
        .into());
    }
    let expires_at = proof_request
        .expires_at
        .min(now.saturating_add(REQUEST_LIFETIME));
    if expires_at <= now {
        return Err(RequestError::OutOfBounds("expires_at").into());
    }

    // One entry per input, in input order; `live_capture` and `evidence` were matched to the
    // pipeline's inputs by role and label above.
    let mut credential = Some(images.credential_image);
    let mut live_capture = Some(images.live_capture.data);
    let mut challenge = images.challenge;
    let mut evidence: HashMap<String, Vec<u8>> = images
        .evidence
        .into_iter()
        .map(|input| (input.label, input.data))
        .collect();
    let entries = pipeline
        .inputs
        .iter()
        .map(|input| match input.role.as_str() {
            ROLE_CREDENTIAL_THUMBNAIL | ROLE_CREDENTIAL_IMAGE => credential.take(),
            ROLE_LIVE_CAPTURE => live_capture.take(),
            ROLE_CHALLENGE => challenge.take(),
            ROLE_LIVE_CAPTURE_EVIDENCE => evidence.remove(&input.label),
            _ => None,
        })
        .collect();
    let payload = Payload {
        pipeline_id: pipeline.pipeline_id,
        strictness,
        entries,
    };
    Ok(Request::new(
        proof_request.rp_id.into(),
        flamingo_nonce(proof_request.nonce, nonce_salt),
        expires_at,
        billing_nullifier,
        &payload,
        None,
    )?)
}

/// Validates that `pipeline_id` names a usable pipeline of `pipeline_type` in `release` that lists
/// `strictness` (WIP-201 §4.7 items 2–3).
fn pipeline_for<'a>(
    release: &'a ReleaseManifest,
    pipeline_id: u16,
    pipeline_type: &str,
    strictness: u8,
) -> Result<&'a Pipeline, AuthenticatorError> {
    let pipeline =
        release
            .pipeline(pipeline_id)
            .ok_or(AuthenticatorError::InvalidFlamingoPipeline {
                pipeline_id,
                reason: "not found in release",
            })?;
    if pipeline.type_string != pipeline_type {
        return Err(AuthenticatorError::InvalidFlamingoPipeline {
            pipeline_id,
            reason: "not a WIP-202 pipeline for the request's Credential",
        });
    }
    if pipeline.response_slots.0.len() > MAX_RESPONSE_SLOTS {
        return Err(AuthenticatorError::InvalidFlamingoPipeline {
            pipeline_id,
            reason: "exceeds maximum response slots",
        });
    }
    if !pipeline.has_strictness(strictness) {
        return Err(AuthenticatorError::StrictnessNotOffered(strictness));
    }
    Ok(pipeline)
}

/// Whether `pipeline` has `pipeline_type` and response timing within `MAX_RESPONSE_SLOTS`
/// (WIP-201 §4.7 items 2–3).
fn is_usable_pipeline(pipeline: &Pipeline, pipeline_type: &str) -> bool {
    pipeline.type_string == pipeline_type && pipeline.response_slots.0.len() <= MAX_RESPONSE_SLOTS
}

/// The pipeline type of the Credential `issuer_schema_id`.
fn credential_pipeline_type(issuer_schema_id: u64) -> Result<&'static str, AuthenticatorError> {
    pipeline_type_for(issuer_schema_id).ok_or_else(|| {
        PrimitiveError::InvalidInput {
            attribute: "issuer_schema_id".to_string(),
            reason: format!("{issuer_schema_id} is not a Credential WIP-202 proves"),
        }
        .into()
    })
}

/// Whether `evidence` fills `pipeline`'s `live_capture_evidence` inputs, one per label in any
/// order.
// TODO: also check `media_types` against the entries' formats once images carry a media type;
// until then a pipeline that cannot read one fails at the Engine, closed.
fn matches_evidence(pipeline: &Pipeline, evidence: &[LabeledInput]) -> bool {
    let evidence_inputs: Vec<_> = pipeline
        .inputs
        .iter()
        .filter(|input| input.role == ROLE_LIVE_CAPTURE_EVIDENCE)
        .collect();
    // A release names each input by role and label (WIP-201 §4.4.3), so with equal counts every
    // input matched means every evidence item is used exactly once.
    evidence_inputs.len() == evidence.len()
        && evidence_inputs
            .iter()
            .all(|input| evidence.iter().any(|item| item.label == input.label))
}

/// The parameters of a valid Proof of Embedding Similarity request.
fn embedding_similarity_params(
    proof_request: &ProofRequest,
) -> Result<&EmbeddingSimilarityParams, AuthenticatorError> {
    proof_request.validate_proof_type()?;
    // No proof scheme is defined for a Proof of Embedding Similarity.
    if proof_request.proof_scheme.is_some() {
        return Err(AuthenticatorError::UnsupportedProofScheme);
    }
    let ProofType::EmbeddingSimilarity(params) = &proof_request.proof_type else {
        return Err(PrimitiveError::InvalidInput {
            attribute: "proof_type".to_string(),
            reason: "must be embedding_similarity".to_string(),
        }
        .into());
    };
    Ok(params)
}

/// Rejects a token that does not answer the Flamingo request sent for `proof_request`, so a
/// mismatch surfaces before proving rather than as an invalid
/// token signature or, for a delivered live capture, at the RP (WIP-202 §4.5 step 5).
fn check_token_answers_request(
    claims: &FlamingoClaims,
    pipeline_type: &str,
    rp_id: FieldElement,
    rp_nonce: FieldElement,
    nonce_salt: FieldElement,
    sent: &PayloadCommitments,
    params: &EmbeddingSimilarityParams,
) -> Result<(), AuthenticatorError> {
    let mismatch = |attribute| Err(AuthenticatorError::FlamingoTokenMismatch(attribute));
    if claims.aud != rp_id {
        return mismatch("aud");
    }
    if claims.nonce != flamingo_nonce(rp_nonce, nonce_salt) {
        return mismatch("nonce");
    }
    if claims.entry_hashes[0] != sent.entry_hashes[0] {
        return mismatch("entry_hash_0");
    }
    if claims.entry_hashes[1] != sent.entry_hashes[1] {
        return mismatch("entry_hash_1");
    }
    if claims.pipeline_type != world_id_flamingo::pipeline_type_hash(pipeline_type) {
        return mismatch("pipeline_type");
    }
    if claims.strictness != params.strictness {
        return mismatch("strictness");
    }
    if claims.engine_config_hash != sent.engine_config_hash {
        return mismatch("engine_config_hash");
    }
    if claims.entry_hashes[2] != params.challenge_hash.unwrap_or(FieldElement::ZERO) {
        return mismatch("entry_hash_2");
    }
    if claims.entry_hashes[3] != FieldElement::ZERO {
        return mismatch("entry_hash_3");
    }
    if claims.aat.is_none() && params.aat.as_ref().is_some_and(|aat| aat.required) {
        return mismatch("aat");
    }
    Ok(())
}

/// Maps the token's AAT claims to the values the proof reveals. WIP-202 fixes
/// `min_build_version` to `0` (§4.5.1).
fn aat_public_values(aat: &FlamingoAatClaims) -> Result<AatPublicValues, AuthenticatorError> {
    let flags = aat.flags();
    if flags.min_build_version != 0 {
        return Err(AuthenticatorError::FlamingoTokenMismatch(
            "min_build_version",
        ));
    }
    Ok(AatPublicValues {
        trust_anchor_key_hash: aat.trust_anchor_key_hash,
        platform: flags.platform,
        sec_level: flags.sec_level,
        sec_meta: flags.sec_meta,
        authenticator_meta: flags.authenticator_meta,
    })
}

/// The billing witness the token's `billing_nullifier` needs: zeros for an RP that is not billed
/// (WIP-202 §4.7 constraint 7), the cached one otherwise.
fn billing_inputs(
    claims: &FlamingoClaims,
    billing: Option<&BillingWitness>,
) -> Result<(FieldElement, [FieldElement; 2]), AuthenticatorError> {
    if claims.billing_nullifier == FieldElement::ZERO {
        return Ok((FieldElement::ZERO, [FieldElement::ZERO; 2]));
    }
    match billing {
        Some(witness) if witness.billing_nullifier == claims.billing_nullifier => {
            Ok((witness.billing_action, witness.billing_oprf_output))
        }
        Some(_) => Err(AuthenticatorError::FlamingoTokenMismatch(
            "billing_nullifier",
        )),
        None => Err(AuthenticatorError::BillingWitnessRequired),
    }
}

impl Authenticator {
    /// Generates the [`ProofResponse`] to a Proof of Embedding Similarity request (WIP-202) from
    /// the Flamingo Verifier's result.
    ///
    /// # Typical flow
    /// ```rust,ignore
    /// // <- registration: the cached billing witness for the RP, or a billing query and
    /// //    `generate_billing_registration` without one (WIP-107 §4.6)
    /// // <- Flamingo: the thumbnail, live capture and challenge to an attested Verifier
    /// let result = authenticator
    ///     .generate_embedding_similarity_proof(&request, &flamingo, &credential, &binding,
    ///         Some(&billing_witness), None, cached_seed)
    ///     .await?;
    /// // <- cache `session_id_r_seed` for a session request
    /// ```
    ///
    /// # Arguments
    /// - `proof_request`: the RP's [`ProofType::EmbeddingSimilarity`] request.
    /// - `flamingo`: the Flamingo Verifier's result for this request. Its token must answer the
    ///   request under the WIP-202 entry layout (§4.5.1).
    /// - `credential`: the Credential for one of the request's items, which commits to `binding`.
    /// - `binding`: the PoH PCP's Orb-signed `hashes.json` (WIP-202 §4.1), or the Selfie Check
    ///   Credential's face associated data.
    /// - `billing`: the cached billing witness of the context the token's `billing_nullifier` is
    ///   registered under. Required when the token carries one, ignored otherwise.
    /// - `account_inclusion_proof`: a cached inclusion proof if available (a fresh one will be
    ///   fetched otherwise).
    /// - `session_id_r_seed`: a cached session `r` seed for a request with an existing session.
    ///   It is re-derived through the OPRF nodes if absent.
    ///
    /// # Errors
    /// - [`AuthenticatorError::PrimitiveError`] if the request is not a valid Proof of Embedding
    ///   Similarity request.
    /// - [`AuthenticatorError::UnfullfilableRequest`] if `credential` is not for a request item.
    /// - [`AuthenticatorError::FlamingoToken`] if the token does not verify under `verifier_key`,
    ///   and [`AuthenticatorError::FlamingoTokenMismatch`] if it does not answer the request.
    /// - [`AuthenticatorError::BillingWitnessRequired`] if the token is billed and `billing` is
    ///   absent.
    /// - [`AuthenticatorError::ProofError`] if the inputs fail the circuit's checks or proving
    ///   fails.
    #[expect(clippy::too_many_arguments)]
    pub async fn generate_embedding_similarity_proof(
        &self,
        proof_request: &ProofRequest,
        flamingo: &FlamingoResult,
        credential: &CredentialInput,
        binding: &CredentialBinding,
        billing: Option<&BillingWitness>,
        account_inclusion_proof: Option<AccountInclusionProof<TREE_DEPTH>>,
        session_id_r_seed: Option<FieldElement>,
    ) -> Result<ProofResult, AuthenticatorError> {
        let params = embedding_similarity_params(proof_request)?;
        let cred = &credential.credential;
        let item = proof_request
            .find_request_by_issuer_schema_id(cred.issuer_schema_id)
            .ok_or(AuthenticatorError::UnfullfilableRequest)?;

        let claims = *flamingo.token.verify(&flamingo.verifier_key)?;
        check_token_answers_request(
            &claims,
            credential_pipeline_type(cred.issuer_schema_id)?,
            proof_request.rp_id.into(),
            proof_request.nonce,
            flamingo.nonce_salt,
            &flamingo.commitments,
            params,
        )?;
        let aat = claims.aat.as_ref().map(aat_public_values).transpose()?;
        let (billing_action, billing_oprf_output) = billing_inputs(&claims, billing)?;

        let (session_id, session_id_r_seed) = match proof_request.session_id {
            SessionRef::Existing(session_id) => {
                let seed = if let Some(seed) = session_id_r_seed {
                    session_id.verify_commitment(self.leaf_index(), seed)?;
                    seed
                } else {
                    self.build_session_id(proof_request, None, account_inclusion_proof.clone())
                        .await?
                        .1
                };
                (Some(session_id), Some(seed))
            }
            // Rejected by `validate_proof_type`.
            SessionRef::Create | SessionRef::None => (None, None),
        };

        let account = self
            .prepare_authenticator_input(account_inclusion_proof)
            .await?;
        let signal_hash = item.signal_hash();
        let message = authorization_message(claims.digest(), &flamingo.verifier_key, signal_hash);
        let signature = self
            .signer
            .offchain_signer_private_key()
            .expose_secret()
            .sign(*message);

        let input = EmbeddingSimilarityCircuitInput {
            request: EmbeddingSimilarityRequestInputs::from_request(
                proof_request,
                cred.issuer_schema_id,
            )
            .map_err(ProofError::from)?,
            now: claims.now,
            flamingo_verifier_key: flamingo.verifier_key.clone(),
            engine_config_hash: claims.engine_config_hash,
            aat,
            cred_pk: cred.issuer.clone(),
            disclose_live_capture: params.return_live_capture,
            live_capture_hash: claims.entry_hashes[1],
            strictness: claims.strictness,
            billing_nullifier: claims.billing_nullifier,
            nonce_salt: flamingo.nonce_salt,
            token_signature: flamingo.token.signature()?,
            key_index: account.key_index,
            key_set: account.key_set.clone(),
            inclusion_proof: account.inclusion_proof.clone(),
            signature,
            claims: credential_claims(cred)?,
            associated_data_hash: cred.associated_data_commitment,
            genesis_issued_at: cred.genesis_issued_at,
            expires_at: cred.expires_at,
            sub_blinding_factor: credential.blinding_factor,
            credential_id: cred.id,
            issuer_version: cred.issuer_version,
            credential_signature: cred
                .signature
                .clone()
                .ok_or(AuthenticatorError::InvalidCredentialForProofRequest)?,
            binding: binding.clone(),
            session_id_r: session_id_r_seed.unwrap_or(FieldElement::ZERO),
            billing_action,
            billing_oprf_output,
        };
        let proof = generate_embedding_similarity_proof(input, self.zk_artifact_source.as_ref())?;

        let proof_response = ProofResponse {
            id: proof_request.id.clone(),
            version: proof_request.version,
            session_id,
            error: None,
            responses: Vec::new(),
            embedding_similarity: Some(EmbeddingSimilarityResponseItem {
                identifier: item.identifier.clone(),
                issuer_schema_id: item.issuer_schema_id,
                proof,
                signing_key_attestation: flamingo.signing_key_attestation.clone(),
            }),
        };
        proof_request.validate_response(&proof_response)?;
        Ok(ProofResult {
            session_id_r_seed,
            proof_response,
        })
    }
}

/// The Credential's claims as the circuit's fixed-size array.
fn credential_claims(
    credential: &Credential,
) -> Result<[FieldElement; Credential::MAX_CLAIMS], AuthenticatorError> {
    credential
        .claims
        .clone()
        .try_into()
        .map_err(|_| AuthenticatorError::InvalidCredentialForProofRequest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{Signature, U160, U256};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use world_id_flamingo::{
        MAX_COMMITTED,
        release_manifest::{Input, ManifestPayload, ResponseSlots},
    };
    use world_id_primitives::{
        OprfKeyId, POH_ISSUER_SCHEMA_ID, RequestItem, RequestVersion,
        SELFIE_CHECK_ISSUER_SCHEMA_ID, authenticator_assertion::AatRequirements, oprf::OprfPrefix,
        rp::RpId,
    };
    use world_id_proof::{
        ProofInputError,
        embedding_similarity_proof::{FACE_PIPELINE_TYPE, PIPELINE_TYPE},
    };

    fn claims() -> FlamingoClaims {
        FlamingoClaims {
            now: 1_700_000_000,
            entry_hashes: [
                FieldElement::from(1u64),
                FieldElement::from(2u64),
                FieldElement::from(3u64),
                FieldElement::ZERO,
            ],
            aud: FieldElement::from(9u64),
            nonce: flamingo_nonce(FieldElement::from(5u64), FieldElement::from(NONCE_SALT)),
            aat: None,
            engine_config_hash: FieldElement::from(4u64),
            pipeline_type: world_id_flamingo::pipeline_type_hash(PIPELINE_TYPE),
            strictness: 2,
            billing_nullifier: FieldElement::ZERO,
        }
    }

    fn sent(claims: &FlamingoClaims) -> PayloadCommitments {
        PayloadCommitments {
            entry_hashes: claims.entry_hashes,
            pipeline_type: claims.pipeline_type,
            strictness: claims.strictness,
            engine_config_hash: claims.engine_config_hash,
        }
    }

    #[test]
    fn aat_flags_unpack_into_the_public_values() {
        let aat = FlamingoAatClaims {
            trust_anchor_key_hash: FieldElement::from(7u64),
            aat_flags: 2 + (3 << 8) + (0xA << 48) + (0x13 << 52),
        };
        assert_eq!(
            aat_public_values(&aat).unwrap(),
            AatPublicValues {
                trust_anchor_key_hash: FieldElement::from(7u64),
                platform: 2,
                sec_level: 3,
                sec_meta: 0xA,
                authenticator_meta: 0x13,
            }
        );
    }

    #[test]
    fn a_min_build_version_is_rejected() {
        let aat = FlamingoAatClaims {
            trust_anchor_key_hash: FieldElement::ZERO,
            aat_flags: 1 << 16,
        };
        assert!(matches!(
            aat_public_values(&aat),
            Err(AuthenticatorError::FlamingoTokenMismatch(
                "min_build_version"
            ))
        ));
    }

    #[test]
    fn an_unbilled_token_needs_no_witness() {
        assert_eq!(
            billing_inputs(&claims(), None).unwrap(),
            (FieldElement::ZERO, [FieldElement::ZERO; 2])
        );
    }

    #[test]
    fn a_billed_token_needs_its_own_witness() {
        let mut claims = claims();
        claims.billing_nullifier = FieldElement::from(11u64);
        let witness = BillingWitness {
            billing_action: FieldElement::from(12u64),
            billing_nullifier: FieldElement::from(11u64),
            billing_oprf_output: [FieldElement::from(13u64), FieldElement::from(14u64)],
        };
        assert_eq!(
            billing_inputs(&claims, Some(&witness)).unwrap(),
            (witness.billing_action, witness.billing_oprf_output)
        );
        assert!(matches!(
            billing_inputs(&claims, None),
            Err(AuthenticatorError::BillingWitnessRequired)
        ));
        let other = BillingWitness {
            billing_nullifier: FieldElement::from(99u64),
            ..witness
        };
        assert!(matches!(
            billing_inputs(&claims, Some(&other)),
            Err(AuthenticatorError::FlamingoTokenMismatch(
                "billing_nullifier"
            ))
        ));
    }

    fn params(aat: Option<AatRequirements>) -> EmbeddingSimilarityParams {
        EmbeddingSimilarityParams {
            action: FieldElement::ZERO,
            challenge_hash: Some(FieldElement::from(3u64)),
            strictness: 2,
            return_live_capture: false,
            aat,
        }
    }

    fn check(
        claims: &FlamingoClaims,
        params: &EmbeddingSimilarityParams,
    ) -> Result<(), &'static str> {
        check_token_answers_request(
            claims,
            PIPELINE_TYPE,
            FieldElement::from(9u64),
            FieldElement::from(5u64),
            FieldElement::from(NONCE_SALT),
            &sent(&self::claims()),
            params,
        )
        .map_err(|err| match err {
            AuthenticatorError::FlamingoTokenMismatch(attribute) => attribute,
            other => panic!("unexpected error: {other}"),
        })
    }

    #[test]
    fn a_token_for_the_request_is_accepted() {
        assert_eq!(check(&claims(), &params(None)), Ok(()));
    }

    #[test]
    fn a_token_of_another_credential_s_pipeline_type_is_rejected() {
        let mut face = claims();
        face.pipeline_type = world_id_flamingo::pipeline_type_hash(FACE_PIPELINE_TYPE);
        assert_eq!(check(&face, &params(None)), Err("pipeline_type"));
    }

    /// [`pipeline`] as a Selfie Check pipeline, whose credential input has its own role.
    fn face_pipeline(pipeline_id: u16) -> Pipeline {
        let mut pipeline = front_frame(pipeline_id);
        pipeline.type_string = FACE_PIPELINE_TYPE.into();
        pipeline.inputs[0] = input(ROLE_CREDENTIAL_IMAGE, "face_image");
        pipeline
    }

    fn selfie_request() -> ProofRequest {
        let mut request = proof_request();
        request.requests[0].issuer_schema_id = SELFIE_CHECK_ISSUER_SCHEMA_ID;
        request
    }

    #[test]
    fn flamingo_pipelines_lists_only_the_credential_s_pipelines() {
        let release = release(vec![front_frame(1), face_pipeline(2)]);
        let ids = |issuer_schema_id| -> Vec<u16> {
            flamingo_pipelines(&release, issuer_schema_id, 2)
                .map(|pipeline| pipeline.pipeline_id)
                .collect()
        };
        assert_eq!(ids(POH_ISSUER_SCHEMA_ID), vec![1]);
        assert_eq!(ids(SELFIE_CHECK_ISSUER_SCHEMA_ID), vec![2]);
        assert_eq!(ids(2), Vec::<u16>::new());
    }

    #[test]
    fn a_selfie_check_request_fills_the_face_image() {
        let release = release(vec![front_frame(1), face_pipeline(2)]);
        let request = build_with(&selfie_request(), &release, 2, 2, images()).unwrap();
        assert_eq!(
            request.payload().unwrap().entries[0],
            Some(b"credential image".to_vec())
        );
    }

    #[test]
    fn a_request_rejects_a_pipeline_of_another_credential() {
        let release = release(vec![front_frame(1), face_pipeline(2)]);
        for (request, pipeline_id) in [(proof_request(), 2), (selfie_request(), 1)] {
            assert!(matches!(
                build_with(&request, &release, pipeline_id, 2, images()),
                Err(AuthenticatorError::InvalidFlamingoPipeline { .. })
            ));
        }
    }

    #[test]
    fn a_token_at_another_level_than_requested_is_rejected() {
        let mut stricter = params(None);
        stricter.strictness = 3;
        assert_eq!(check(&claims(), &stricter), Err("strictness"));
    }

    #[test]
    fn a_request_without_a_challenge_takes_a_token_without_one() {
        let mut no_challenge = params(None);
        no_challenge.challenge_hash = None;
        assert_eq!(check(&claims(), &no_challenge), Err("entry_hash_2"));
        let mut claims = claims();
        claims.entry_hashes[2] = FieldElement::ZERO;
        assert_eq!(check(&claims, &no_challenge), Ok(()));
    }

    #[test]
    fn a_token_for_another_request_is_rejected() {
        type Tamper = fn(&mut FlamingoClaims);
        let cases: [(&str, Tamper); 9] = [
            ("aud", |c| c.aud = FieldElement::from(10u64)),
            // A token over the RP's own nonce rather than the derived one.
            ("nonce", |c| c.nonce = FieldElement::from(5u64)),
            ("pipeline_type", |c| {
                c.pipeline_type = FieldElement::from(8u64);
            }),
            ("strictness", |c| c.strictness = 1),
            ("engine_config_hash", |c| {
                c.engine_config_hash = FieldElement::from(8u64);
            }),
            ("entry_hash_0", |c| {
                c.entry_hashes[0] = FieldElement::from(8u64);
            }),
            ("entry_hash_1", |c| {
                c.entry_hashes[1] = FieldElement::from(8u64);
            }),
            ("entry_hash_2", |c| {
                c.entry_hashes[2] = FieldElement::from(8u64);
            }),
            ("entry_hash_3", |c| {
                c.entry_hashes[3] = FieldElement::from(8u64);
            }),
        ];
        for (attribute, tamper) in cases {
            let mut claims = claims();
            tamper(&mut claims);
            assert_eq!(check(&claims, &params(None)), Err(attribute));
        }
    }

    #[test]
    fn a_required_aat_must_be_present() {
        let required = params(Some(AatRequirements { required: true }));
        assert_eq!(check(&claims(), &required), Err("aat"));
        let mut claims = claims();
        claims.aat = Some(FlamingoAatClaims {
            trust_anchor_key_hash: FieldElement::from(7u64),
            aat_flags: 0,
        });
        assert_eq!(check(&claims, &required), Ok(()));
    }

    const NOW: u64 = 1_783_446_000;
    const NONCE_SALT: u64 = 13;

    fn image_hash(bytes: &[u8]) -> FieldElement {
        FieldElement::from_digest(&Sha256::digest(bytes).into())
    }

    fn labeled(label: &str, data: &[u8]) -> LabeledInput {
        LabeledInput {
            label: label.into(),
            data: data.to_vec(),
        }
    }

    fn images() -> EmbeddingSimilarityImages {
        EmbeddingSimilarityImages {
            credential_image: b"credential image".to_vec(),
            live_capture: labeled("front_frame", b"live image"),
            challenge: Some(b"challenge image".to_vec()),
            evidence: Vec::new(),
        }
    }

    /// The images of a two-frame `LightGuard` capture: the lit frame is matched, the unlit one
    /// only checked.
    fn light_guard_images() -> EmbeddingSimilarityImages {
        EmbeddingSimilarityImages {
            live_capture: labeled("lit_frame", b"live image"),
            evidence: vec![labeled("unlit_frame", b"unlit frame")],
            ..images()
        }
    }

    fn proof_request() -> ProofRequest {
        let action = FieldElement::try_from(
            U256::from(7u64) | (U256::from(OprfPrefix::EmbeddingSimilarity as u8) << 248),
        )
        .unwrap();
        ProofRequest {
            id: "req_es".into(),
            version: RequestVersion::V1,
            proof_type: ProofType::EmbeddingSimilarity(EmbeddingSimilarityParams {
                action,
                challenge_hash: Some(image_hash(b"challenge image")),
                strictness: 2,
                return_live_capture: false,
                aat: None,
            }),
            created_at: NOW - 60,
            expires_at: NOW + 240,
            rp_id: RpId::new(1_928_118),
            oprf_key_id: OprfKeyId::new(U160::from(1u64)),
            session_id: SessionRef::None,
            signature: Signature::new(U256::ZERO, U256::ZERO, false),
            nonce: FieldElement::from(42u64),
            requests: vec![RequestItem::embedding_similarity(
                "poh".into(),
                None,
                None,
                None,
            )],
            constraints: None,
            proof_scheme: None,
        }
    }

    #[test]
    fn a_request_naming_a_proof_scheme_is_unsupported() {
        let request = ProofRequest {
            proof_scheme: Some(world_id_primitives::ProofScheme::Groth16.into()),
            ..proof_request()
        };

        assert!(matches!(
            embedding_similarity_params(&request),
            Err(AuthenticatorError::UnsupportedProofScheme)
        ));
    }

    fn proof_request_without_a_challenge() -> ProofRequest {
        let mut request = proof_request();
        let ProofType::EmbeddingSimilarity(params) = &mut request.proof_type else {
            unreachable!()
        };
        params.challenge_hash = None;
        request
    }

    fn input(role: &str, label: &str) -> Input {
        Input {
            role: role.into(),
            label: label.into(),
            media_types: vec!["image/jpeg".into()],
        }
    }

    /// A WIP-202 pipeline with the credential first, then `captures` as `(role, label)`, then the
    /// challenge.
    fn pipeline(pipeline_id: u16, captures: &[(&str, &str)]) -> Pipeline {
        let mut inputs = vec![input(ROLE_CREDENTIAL_THUMBNAIL, "orb_thumbnail")];
        inputs.extend(captures.iter().map(|(role, label)| input(role, label)));
        inputs.push(input(ROLE_CHALLENGE, "stream_frame"));
        Pipeline {
            pipeline_id,
            type_string: PIPELINE_TYPE.into(),
            strictness_levels: vec![1, 2],
            inputs,
            response_slots: ResponseSlots(vec![500, 1587, 5039, 16_000]),
        }
    }

    fn front_frame(pipeline_id: u16) -> Pipeline {
        pipeline(pipeline_id, &[(ROLE_LIVE_CAPTURE, "front_frame")])
    }

    fn light_guard(pipeline_id: u16) -> Pipeline {
        pipeline(
            pipeline_id,
            &[
                (ROLE_LIVE_CAPTURE, "lit_frame"),
                (ROLE_LIVE_CAPTURE_EVIDENCE, "unlit_frame"),
            ],
        )
    }

    /// A manifest with `pipelines`. Authenticators do not verify its signature, so it has none.
    fn release(pipelines: Vec<Pipeline>) -> ReleaseManifest {
        let payload = ManifestPayload {
            iss: "https://engines.example.com".into(),
            engine_hash: [0x2a; 48],
            version: 1,
            pipelines,
            errors: std::collections::BTreeMap::new(),
        };
        let header = r#"{"alg":"ES256","kid":"release-1","typ":"world-id-engine-manifest"}"#;
        let jws = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
        );
        ReleaseManifest::from_jws(&jws).unwrap()
    }

    fn build_with(
        proof_request: &ProofRequest,
        release: &ReleaseManifest,
        pipeline_id: u16,
        strictness: u8,
        images: EmbeddingSimilarityImages,
    ) -> Result<Request, AuthenticatorError> {
        flamingo_request_with_salt(
            &at_strictness(proof_request.clone(), strictness),
            proof_request.requests[0].issuer_schema_id,
            release,
            pipeline_id,
            images,
            FieldElement::from(11u64),
            FieldElement::from(NONCE_SALT),
            NOW,
        )
    }

    fn at_strictness(mut proof_request: ProofRequest, strictness: u8) -> ProofRequest {
        if let ProofType::EmbeddingSimilarity(params) = &mut proof_request.proof_type {
            params.strictness = strictness;
        }
        proof_request
    }

    fn build(
        release: &ReleaseManifest,
        pipeline_id: u16,
        strictness: u8,
    ) -> Result<Request, AuthenticatorError> {
        build_with(&proof_request(), release, pipeline_id, strictness, images())
    }

    fn entry_hashes(request: &Request, release: &ReleaseManifest) -> [FieldElement; MAX_COMMITTED] {
        request
            .payload()
            .unwrap()
            .fit(release)
            .unwrap()
            .entry_hashes
    }

    #[test]
    fn flamingo_pipelines_lists_usable_wip202_pipelines_for_strictness() {
        let mut slow = front_frame(1);
        slow.response_slots = ResponseSlots((1..=9).map(|i| i * 1000).collect());
        let mut other_type = front_frame(2);
        other_type.type_string =
            "OTHER<3>(credential_thumbnail#sha256,live_capture#sha256,challenge#sha256?,live_capture_evidence*)"
                .into();
        let mut strict_only = front_frame(3);
        strict_only.strictness_levels = vec![2];
        let release = release(vec![
            slow,
            other_type,
            strict_only,
            front_frame(4),
            light_guard(5),
        ]);

        let ids = |strictness| -> Vec<u16> {
            flamingo_pipelines(&release, POH_ISSUER_SCHEMA_ID, strictness)
                .map(|pipeline| pipeline.pipeline_id)
                .collect()
        };
        assert_eq!(ids(1), vec![4, 5]);
        assert_eq!(ids(2), vec![3, 4, 5]);
        assert_eq!(ids(3), Vec::<u16>::new());
    }

    #[test]
    fn the_request_fills_entries_in_input_order() {
        let release = release(vec![light_guard(1), front_frame(2)]);
        let request = build(&release, 2, 2).unwrap();
        let payload = request.payload().unwrap();
        assert_eq!((payload.pipeline_id, payload.strictness), (2, 2));
        assert_eq!(
            payload.entries,
            [
                Some(b"credential image".to_vec()),
                Some(b"live image".to_vec()),
                Some(b"challenge image".to_vec()),
            ]
        );
        assert_eq!(
            entry_hashes(&request, &release),
            [
                image_hash(b"credential image"),
                image_hash(b"live image"),
                image_hash(b"challenge image"),
                FieldElement::ZERO,
            ]
        );
        assert_eq!(request.billing_nullifier, FieldElement::from(11u64));
        assert!(request.aat_inputs.is_none());
    }

    #[test]
    fn caller_can_select_among_pipelines_with_the_same_inputs() {
        let release = release(vec![front_frame(1), front_frame(2)]);
        for pipeline_id in [1, 2] {
            let request = build(&release, pipeline_id, 1).unwrap();
            assert_eq!(request.payload().unwrap().pipeline_id, pipeline_id);
        }
    }

    #[test]
    fn aud_nonce_and_expiry_come_from_the_proof_request() {
        let request = build(&release(vec![front_frame(1)]), 1, 1).unwrap();
        assert_eq!(request.aud, FieldElement::from(1_928_118u64));
        assert_eq!(
            request.nonce,
            flamingo_nonce(FieldElement::from(42u64), FieldElement::from(NONCE_SALT))
        );
        assert_eq!(request.expires_at, NOW + 240);
        assert_eq!(request.check_expiry(NOW), Ok(()));
    }

    #[test]
    fn each_attempt_derives_its_nonce_from_a_fresh_salt() {
        let release = release(vec![front_frame(1)]);
        let attempt = || {
            flamingo_request(
                &at_strictness(proof_request(), 1),
                &orb_credential(),
                &orb_binding(),
                &release,
                1,
                images(),
                FieldElement::from(11u64),
                NOW,
            )
            .unwrap()
        };
        let (first, retry) = (attempt(), attempt());
        assert_ne!(first.nonce_salt, retry.nonce_salt);
        for attempt in [&first, &retry] {
            assert_eq!(
                attempt.request.nonce,
                flamingo_nonce(FieldElement::from(42u64), attempt.nonce_salt)
            );
            assert_eq!(
                attempt.commitments,
                attempt.request.payload().unwrap().fit(&release).unwrap()
            );
            assert_eq!(attempt.commitments.strictness, 1);
        }
    }

    fn orb_binding() -> CredentialBinding {
        CredentialBinding::Orb {
            hashes_json: br#"{"thumbnail.png":"00"}"#.to_vec(),
        }
    }

    fn orb_credential() -> Credential {
        let CredentialBinding::Orb { hashes_json } = orb_binding() else {
            unreachable!("an Orb binding")
        };
        Credential::new()
            .issuer_schema_id(POH_ISSUER_SCHEMA_ID)
            .claim(0, &hashes_json)
            .unwrap()
    }

    fn selfie_binding() -> CredentialBinding {
        let share = |data: &str| world_id_proof::face_binding::FaceAmpcShare {
            version: "1.0".into(),
            share_data: data.into(),
        };
        CredentialBinding::SelfieCheck(world_id_proof::face_binding::FaceAssociatedData {
            embeddings: vec![world_id_proof::face_binding::FaceEmbedding {
                embedding: "AAECAw==".into(),
                embedding_type: "facenet".into(),
                embedding_version: "1.0".into(),
                embedding_inference_backend: "onnx".into(),
            }],
            face_image_png: b"face".to_vec(),
            capture_id: "capture".into(),
            captured_at: NOW,
            shares: [share("MA=="), share("MQ=="), share("Mg==")],
        })
    }

    fn selfie_credential(associated_data_hash: FieldElement) -> Credential {
        Credential {
            associated_data_commitment: associated_data_hash,
            ..Credential::new().issuer_schema_id(SELFIE_CHECK_ISSUER_SCHEMA_ID)
        }
    }

    /// WIP-202 §4.5 step 3: a Credential that does not commit to its binding fails before any
    /// Flamingo request is built.
    #[test]
    fn a_credential_not_committing_to_its_binding_fails_before_the_request() {
        let release = release(vec![front_frame(1)]);
        let mut selfie_request = at_strictness(proof_request(), 1);
        selfie_request.requests[0].issuer_schema_id = SELFIE_CHECK_ISSUER_SCHEMA_ID;
        let attempt =
            |proof_request: &ProofRequest, credential: &Credential, binding: &CredentialBinding| {
                flamingo_request(
                    proof_request,
                    credential,
                    binding,
                    &release,
                    1,
                    images(),
                    FieldElement::ZERO,
                    NOW,
                )
            };
        let CredentialBinding::SelfieCheck(face) = selfie_binding() else {
            unreachable!("a Selfie Check binding")
        };
        let committed = face.associated_data_hash().unwrap();

        // An earlier Credential over other face data.
        let stale = selfie_credential(FieldElement::from(*committed + *FieldElement::ONE));
        assert!(matches!(
            attempt(&selfie_request, &stale, &selfie_binding()),
            Err(AuthenticatorError::ProofError(ProofError::ProofInputError(
                ProofInputError::InvalidFaceAssociatedDataHash
            )))
        ));
        // The Orb binding for a Selfie Check Credential.
        assert!(matches!(
            attempt(
                &selfie_request,
                &selfie_credential(committed),
                &orb_binding()
            ),
            Err(AuthenticatorError::ProofError(ProofError::ProofInputError(
                ProofInputError::CredentialBindingMismatch { .. }
            )))
        ));
        // A PoH Credential over other `hashes.json`.
        let other_json = CredentialBinding::Orb {
            hashes_json: br#"{"thumbnail.png":"01"}"#.to_vec(),
        };
        assert!(matches!(
            attempt(
                &at_strictness(proof_request(), 1),
                &orb_credential(),
                &other_json
            ),
            Err(AuthenticatorError::ProofError(ProofError::ProofInputError(
                ProofInputError::InvalidHashesJsonClaim
            )))
        ));
        // A Credential of another schema than the request's.
        assert!(matches!(
            attempt(&selfie_request, &orb_credential(), &orb_binding()),
            Err(AuthenticatorError::UnfullfilableRequest)
        ));
        // A committing Credential passes the check; the selfie pipeline is not in `release`.
        assert!(matches!(
            attempt(
                &selfie_request,
                &selfie_credential(committed),
                &selfie_binding()
            ),
            Err(AuthenticatorError::InvalidFlamingoPipeline { .. })
        ));
    }

    #[test]
    fn the_expiry_leaves_room_for_a_device_clock_ahead_of_the_verifier() {
        let release = release(vec![front_frame(1)]);
        let mut proof_request = proof_request();
        proof_request.expires_at = NOW + 3600;
        let request = build_with(&proof_request, &release, 1, 1, images()).unwrap();
        assert_eq!(request.expires_at, NOW + REQUEST_LIFETIME);
        let verifier_behind = NOW - (MAX_REQUEST_LIFETIME - REQUEST_LIFETIME);
        assert_eq!(request.check_expiry(verifier_behind), Ok(()));
        assert!(request.check_expiry(verifier_behind - 1).is_err());

        proof_request.expires_at = NOW;
        assert!(matches!(
            build_with(&proof_request, &release, 1, 1, images()),
            Err(AuthenticatorError::FlamingoRequest(
                RequestError::OutOfBounds("expires_at")
            ))
        ));
    }

    #[test]
    fn an_unusable_or_missing_pipeline_is_rejected() {
        let mut slow = front_frame(1);
        slow.response_slots = ResponseSlots((1..=9).map(|i| i * 1000).collect());
        let mut other_type = front_frame(2);
        other_type.type_string =
            "OTHER<3>(credential_thumbnail#sha256,live_capture#sha256,challenge#sha256?,live_capture_evidence*)"
                .into();
        let release = release(vec![slow, other_type, front_frame(3)]);
        for (pipeline_id, expected_reason) in [
            (99, "not found in release"),
            (1, "exceeds maximum response slots"),
            (2, "not a WIP-202 pipeline for the request's Credential"),
        ] {
            assert!(matches!(
                build(&release, pipeline_id, 1),
                Err(AuthenticatorError::InvalidFlamingoPipeline {
                    pipeline_id: id,
                    reason,
                }) if id == pipeline_id && reason == expected_reason
            ));
        }
    }

    #[test]
    fn an_unlisted_strictness_on_the_chosen_pipeline_is_rejected() {
        let mut strict_only = front_frame(1);
        strict_only.strictness_levels = vec![2];
        // Even though pipeline 2 offers strictness 1, asking for pipeline 1 rejects it.
        let release = release(vec![strict_only, front_frame(2)]);
        assert!(matches!(
            build(&release, 1, 1),
            Err(AuthenticatorError::StrictnessNotOffered(1))
        ));
        assert_eq!(
            build(&release, 1, 2)
                .unwrap()
                .payload()
                .unwrap()
                .pipeline_id,
            1
        );
        assert_eq!(
            build(&release, 2, 1)
                .unwrap()
                .payload()
                .unwrap()
                .pipeline_id,
            2
        );
        assert!(matches!(
            build(&release, 2, 3),
            Err(AuthenticatorError::StrictnessNotOffered(3))
        ));
    }

    #[test]
    fn a_request_without_a_challenge_leaves_its_entry_absent() {
        let release = release(vec![front_frame(1)]);
        let mut images = images();
        images.challenge = None;
        let request =
            build_with(&proof_request_without_a_challenge(), &release, 1, 1, images).unwrap();
        assert_eq!(request.payload().unwrap().entries[2], None);
        assert_eq!(
            entry_hashes(&request, &release),
            [
                image_hash(b"credential image"),
                image_hash(b"live image"),
                FieldElement::ZERO,
                FieldElement::ZERO,
            ]
        );
    }

    #[test]
    fn a_challenge_that_does_not_match_the_request_is_rejected() {
        let mut other = images();
        other.challenge = Some(b"other image".to_vec());
        let mut missing = images();
        missing.challenge = None;
        let cases = [
            (proof_request(), other),
            (proof_request(), missing),
            (proof_request_without_a_challenge(), images()),
        ];
        for (proof_request, images) in cases {
            assert!(matches!(
                build_with(&proof_request, &release(vec![front_frame(1)]), 1, 1, images),
                Err(AuthenticatorError::PrimitiveError(PrimitiveError::InvalidInput { attribute, .. }))
                    if attribute == "challenge"
            ));
        }
    }

    #[test]
    fn a_light_guard_capture_fills_its_pipeline_and_commits_only_the_lit_frame() {
        let release = release(vec![front_frame(1), light_guard(2)]);
        for (proof_request, challenge) in [
            (proof_request(), Some(b"challenge image".to_vec())),
            (proof_request_without_a_challenge(), None),
        ] {
            let images = EmbeddingSimilarityImages {
                challenge: challenge.clone(),
                ..light_guard_images()
            };
            let request = build_with(&proof_request, &release, 2, 1, images).unwrap();
            let payload = request.payload().unwrap();
            assert_eq!(payload.pipeline_id, 2);
            assert_eq!(
                payload.entries,
                [
                    Some(b"credential image".to_vec()),
                    Some(b"live image".to_vec()),
                    Some(b"unlit frame".to_vec()),
                    challenge.clone(),
                ]
            );
            assert_eq!(
                entry_hashes(&request, &release),
                [
                    image_hash(b"credential image"),
                    image_hash(b"live image"),
                    challenge.map_or(FieldElement::ZERO, |challenge| image_hash(&challenge)),
                    FieldElement::ZERO,
                ]
            );
        }
    }

    #[test]
    fn the_live_role_is_committed_wherever_its_input_is() {
        let release = release(vec![pipeline(
            1,
            &[
                (ROLE_LIVE_CAPTURE_EVIDENCE, "depth_map"),
                (ROLE_LIVE_CAPTURE, "lit_frame"),
                (ROLE_LIVE_CAPTURE_EVIDENCE, "unlit_frame"),
            ],
        )]);
        let mut images = light_guard_images();
        images.evidence.push(labeled("depth_map", b"depth"));
        let mut reversed = images.clone();
        reversed.evidence.reverse();
        // `live_capture` and `evidence` fill the inputs by role and label, whatever their order.
        for images in [images, reversed] {
            let request = build_with(&proof_request(), &release, 1, 1, images).unwrap();
            let payload = request.payload().unwrap();
            assert_eq!(payload.entries[1].as_deref(), Some(&b"depth"[..]));
            assert_eq!(payload.entries[2].as_deref(), Some(&b"live image"[..]));
            assert_eq!(payload.entries[3].as_deref(), Some(&b"unlit frame"[..]));
            assert_eq!(
                entry_hashes(&request, &release)[1],
                image_hash(b"live image")
            );
        }
    }

    #[test]
    fn inputs_that_do_not_match_the_chosen_pipeline_are_rejected() {
        let release = release(vec![light_guard(1), front_frame(2)]);

        let mut wrong_live_label = light_guard_images();
        wrong_live_label.live_capture.label = "front_frame".into();
        assert!(matches!(
            build_with(&proof_request(), &release, 1, 1, wrong_live_label),
            Err(AuthenticatorError::PrimitiveError(PrimitiveError::InvalidInput { attribute, .. }))
                if attribute == "live_capture"
        ));

        let mut missing_evidence = light_guard_images();
        missing_evidence.evidence.clear();
        let mut extra = light_guard_images();
        extra.evidence.push(labeled("depth_map", b"depth"));
        let mut relabeled = light_guard_images();
        relabeled.evidence[0].label = "depth_map".into();
        for images in [missing_evidence, extra, relabeled] {
            assert!(matches!(
                build_with(&proof_request(), &release, 1, 1, images),
                Err(AuthenticatorError::PrimitiveError(PrimitiveError::InvalidInput { attribute, .. }))
                    if attribute == "evidence"
            ));
        }

        // Duplicate evidence labels do not match two distinct pipeline evidence inputs.
        let two_evidence = self::release(vec![pipeline(
            1,
            &[
                (ROLE_LIVE_CAPTURE, "lit_frame"),
                (ROLE_LIVE_CAPTURE_EVIDENCE, "unlit_frame"),
                (ROLE_LIVE_CAPTURE_EVIDENCE, "depth_map"),
            ],
        )]);
        let mut duplicate = light_guard_images();
        duplicate
            .evidence
            .push(labeled("unlit_frame", b"other unlit"));
        assert!(matches!(
            build_with(&proof_request(), &two_evidence, 1, 1, duplicate),
            Err(AuthenticatorError::PrimitiveError(PrimitiveError::InvalidInput { attribute, .. }))
                if attribute == "evidence"
        ));
    }
}
