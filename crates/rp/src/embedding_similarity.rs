//! RP verification of the WIP-202 Proof of Embedding Similarity (§4.9).
//!
//! [`verify_embedding_similarity`] checks a [`ProofResponse`] against the RP's own
//! [`ProofRequest`] and [`EmbeddingSimilarityPolicy`]: §4.9 items 2–8 first, then the proof
//! (item 1), as the spec requires. It verifies the proof inline, which is CPU-bound; an RP
//! serving requests on an async runtime calls [`check_embedding_similarity`] instead and runs
//! [`EmbeddingSimilarityProofCheck::verify_proof`] on a blocking thread.
//!
//! The RP remains responsible for the request itself: it MUST be the RP's own, and its `nonce`
//! one the RP issued and has not seen used before (WIP-201 §4.8 check 4). The challenge image
//! behind `challenge_hash` MUST be one the RP checked against the party it interacts with.
//!
//! An RP that set `return_live_capture` passes the live capture it received next to the proof; the
//! checks bind it to the proof (§4.9 item 8). It MUST NOT use the image before the proof verifies.
//!
//! The request names the Credential: the `PoH` Credential or the Selfie Check Credential. The proof's
//! `issuer_schema_id` is the request's, and the circuit fixes the token's pipeline type by it, so a
//! token of the Selfie Check pipeline type verifies only for a request that asks for schema 11.

use std::{
    collections::HashSet,
    time::{SystemTime, SystemTimeError, UNIX_EPOCH},
};

use eddsa_babyjubjub::EdDSAPublicKey;
use sha2::{Digest as _, Sha256};
use world_id_flamingo::{MAX_ATTESTATION_AGE, ReleaseManifest, engine_config_hash};
use world_id_primitives::{
    EmbeddingSimilarityProof, FieldElement, ProofRequest, ProofResponse, ProofType,
    ValidationError, authenticator_assertion::AatPublicValues,
};
use world_id_proof::{
    ProofError,
    artifacts::ZkArtifactSource,
    circuit_inputs::EmbeddingSimilarityRequestInputs,
    embedding_similarity_proof::{pipeline_type_for, verify_embedding_similarity_proof},
};

/// How far the proof's `now` may be from the RP's clock, in seconds (WIP-202 §4.9 item 3).
pub const MAX_CLOCK_SKEW: u64 = 300;

/// Checks a Flamingo Verifier's `signing_key_attestation` (WIP-201 §4.8 check 1).
pub trait FlamingoAttestationVerifier {
    /// Verifies `attestation` and returns the signing key it attests.
    ///
    /// # Errors
    /// A description of why the attestation is not accepted.
    fn attested_key(&self, attestation: &[u8]) -> Result<EdDSAPublicKey, String>;
}

/// The AWS Nitro check: the certificate chain to the AWS Nitro Root G1, non-debug PCR0–2 the
/// RP accepts, and the document's age. Build it with the RP's accepted PCRs and a `max_age` of
/// at most [`MAX_ATTESTATION_AGE`], e.g. [`nitro_attestation_verifier`].
impl FlamingoAttestationVerifier for pontifex::attestation::Verifier {
    fn attested_key(&self, attestation: &[u8]) -> Result<EdDSAPublicKey, String> {
        let verified = self
            .verify_attestation_document(attestation)
            .map_err(|err| err.to_string())?;
        let key: [u8; 32] = verified
            .document()
            .public_key
            .as_ref()
            .ok_or("the attestation attests no public key")?
            .as_slice()
            .try_into()
            .map_err(|_| "the attested public key is not a compressed EdDSA key")?;
        EdDSAPublicKey::from_compressed_bytes(key)
            .map_err(|_| "the attested public key is not a valid EdDSA key".to_string())
    }
}

/// A Nitro attestation verifier accepting `pcrs`, with WIP-201's [`MAX_ATTESTATION_AGE`].
///
/// pontifex checks the document's age against the system clock, as [`verify_embedding_similarity`]
/// does its own time checks.
#[must_use]
pub fn nitro_attestation_verifier(
    pcrs: Vec<pontifex::attestation::PcrConfig>,
) -> pontifex::attestation::Verifier {
    pontifex::attestation::Verifier::new(pcrs, std::time::Duration::from_secs(MAX_ATTESTATION_AGE))
}

/// The AAT flags an RP allowlists (WIP-106 §4 item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AcceptedAatFlags {
    /// The platform.
    pub platform: u8,
    /// The security level.
    pub sec_level: u8,
    /// The security metadata.
    pub sec_meta: u8,
    /// The Authenticator metadata.
    pub authenticator_meta: u8,
}

impl From<&AatPublicValues> for AcceptedAatFlags {
    fn from(aat: &AatPublicValues) -> Self {
        Self {
            platform: aat.platform,
            sec_level: aat.sec_level,
            sec_meta: aat.sec_meta,
            authenticator_meta: aat.authenticator_meta,
        }
    }
}

/// The RP's policy for the AAT values a proof reveals (WIP-202 §4.9 item 7).
#[derive(Debug, Clone, Default)]
pub struct AatPolicy {
    /// Whether proofs without an AAT are rejected.
    pub required: bool,
    /// The WIP-106 hashes of the trust anchor keys the RP accepts: keys of allowlisted
    /// Authenticator Providers that are active or retired, never revoked.
    pub trust_anchor_key_hashes: HashSet<FieldElement>,
    /// The flag combinations the RP accepts.
    pub accepted_flags: HashSet<AcceptedAatFlags>,
}

/// What an RP accepts in a Proof of Embedding Similarity, beyond its own request.
#[derive(Debug, Clone)]
pub struct EmbeddingSimilarityPolicy<A> {
    /// Checks the Flamingo Verifier's attestation, e.g. [`nitro_attestation_verifier`].
    pub attestation: A,
    /// The Engine configurations the RP accepts (WIP-201 §4.8 check 6), e.g. from
    /// [`accepted_engine_configs`].
    pub engine_config_hashes: HashSet<FieldElement>,
    /// The AAT policy.
    pub aat: AatPolicy,
}

/// The `engine_config_hash`es of the WIP-202 `pipelines` for the Credential `issuer_schema_id`.
///
/// Those are the `pipeline_id`s every manifest at or above `min_version` defines with the
/// Credential's pipeline type; none for a Credential WIP-202 does not prove.
///
/// Pass only manifests verified under an active key of their `iss`, e.g.
/// [`EngineProviderMetadata::verified_manifests`](world_id_flamingo::EngineProviderMetadata::verified_manifests),
/// and one `min_version` per `iss` (WIP-201 §4.8 check 6).
#[must_use]
pub fn accepted_engine_configs(
    manifests: &[ReleaseManifest],
    min_version: u64,
    pipelines: &[u16],
    issuer_schema_id: u64,
) -> HashSet<FieldElement> {
    let Some(pipeline_type) = pipeline_type_for(issuer_schema_id) else {
        return HashSet::new();
    };
    manifests
        .iter()
        .filter(|manifest| manifest.payload().version >= min_version)
        .flat_map(|manifest| {
            pipelines
                .iter()
                .filter(|pipeline_id| {
                    manifest
                        .pipeline(**pipeline_id)
                        .is_some_and(|pipeline| pipeline.type_string == pipeline_type)
                })
                .map(|pipeline_id| engine_config_hash(&manifest.release_hash(), *pipeline_id))
        })
        .collect()
}

/// Why a Proof of Embedding Similarity was rejected.
#[derive(Debug, thiserror::Error)]
pub enum EmbeddingSimilarityVerificationError {
    /// The request is not a Proof of Embedding Similarity request.
    #[error("the request is not an embedding_similarity request")]
    NotEmbeddingSimilarity,
    /// The request names a Credential WIP-202 does not prove.
    #[error("issuer_schema_id {0} is not a Credential WIP-202 proves")]
    UnsupportedCredential(u64),
    /// The response does not answer the request.
    #[error(transparent)]
    Response(#[from] ValidationError),
    /// The system clock is before the Unix epoch.
    #[error("the system clock is before the Unix epoch: {0}")]
    Clock(#[from] SystemTimeError),
    /// The request expired before verification.
    #[error("the request expired at {expires_at}")]
    RequestExpired {
        /// The request's `expires_at`.
        expires_at: u64,
    },
    /// The Flamingo Verifier's attestation is not accepted.
    #[error("the Flamingo Verifier attestation is not accepted: {0}")]
    Attestation(String),
    /// The attestation attests another key than the one that signed the token.
    #[error("the attestation does not attest the proof's flamingo_verifier_key")]
    AttestedKeyMismatch,
    /// The proof's strictness is not the level the request asks for.
    #[error("the proof's strictness {proof} is not the requested {requested}")]
    StrictnessMismatch {
        /// The request's `strictness`.
        requested: u8,
        /// The proof's `strictness`.
        proof: u8,
    },
    /// The Engine configuration is not one the RP accepts.
    #[error("engine_config_hash {0} is not accepted")]
    EngineNotAccepted(FieldElement),
    /// The proof's time is not within [`MAX_CLOCK_SKEW`] of the RP's clock.
    #[error("the proof's time {proof_now} is not within {MAX_CLOCK_SKEW}s of {now}")]
    Stale {
        /// The RP's time.
        now: u64,
        /// The proof's `now`.
        proof_now: u32,
    },
    /// The root check itself failed, e.g. the registry was unreachable.
    #[error("could not check merkle_root: {0}")]
    RootCheck(Box<dyn std::error::Error + Send + Sync>),
    /// The root is not a valid, unexpired root of the `WorldIDRegistry`.
    #[error("merkle_root {0} is not a valid root")]
    InvalidRoot(FieldElement),
    /// The Issuer key check itself failed, e.g. the registry was unreachable.
    #[error("could not check cred_pk: {0}")]
    IssuerCheck(Box<dyn std::error::Error + Send + Sync>),
    /// The Issuer key is not one the RP trusts.
    #[error("cred_pk is not a trusted Issuer key of the requested Credential")]
    UntrustedIssuerKey,
    /// The RP requires an AAT and the proof carries none.
    #[error("the proof carries no AAT")]
    AatRequired,
    /// An AAT value is outside the RP's policy.
    #[error("the AAT's {0} is not accepted")]
    AatNotAccepted(&'static str),
    /// The request set `return_live_capture`, but no live capture was received.
    #[error("the request asks for the live capture, but none was received")]
    LiveCaptureMissing,
    /// A live capture was received for a request that did not ask for one.
    #[error("a live capture was received, but the request does not ask for one")]
    LiveCaptureNotRequested,
    /// The received live capture is not the one the proof discloses.
    #[error("the live capture does not hash to disclosed_live_capture_hash")]
    LiveCaptureMismatch,
    /// The proof discloses a live capture hash the request did not ask for.
    #[error(
        "disclosed_live_capture_hash is not 0, but the request does not ask for the live capture"
    )]
    LiveCaptureDisclosedUnrequested,
    /// The proof does not verify.
    #[error(transparent)]
    Proof(#[from] ProofError),
}

/// Verifies a Proof of Embedding Similarity under WIP-202 §4.9: [`check_embedding_similarity`],
/// then [`EmbeddingSimilarityProofCheck::verify_proof`] inline.
///
/// # Errors
/// The first failing check, see [`EmbeddingSimilarityVerificationError`].
pub async fn verify_embedding_similarity<A, F, Fut, E, G, GFut, GE>(
    request: &ProofRequest,
    response: &ProofResponse,
    live_capture: Option<&[u8]>,
    policy: &EmbeddingSimilarityPolicy<A>,
    is_valid_root: F,
    is_trusted_issuer: G,
    artifacts: &dyn ZkArtifactSource,
) -> Result<(), EmbeddingSimilarityVerificationError>
where
    A: FlamingoAttestationVerifier + Sync,
    F: FnOnce(FieldElement) -> Fut + Send,
    Fut: Future<Output = Result<bool, E>> + Send,
    E: Into<Box<dyn std::error::Error + Send + Sync>>,
    G: FnOnce(EdDSAPublicKey) -> GFut + Send,
    GFut: Future<Output = Result<bool, GE>> + Send,
    GE: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    check_embedding_similarity(
        request,
        response,
        live_capture,
        policy,
        is_valid_root,
        is_trusted_issuer,
    )
    .await?
    .verify_proof(artifacts)
}

/// Checks WIP-202 §4.9 items 2–8 of a Proof of Embedding Similarity, and returns the check of
/// item 1, the proof itself, which the RP MUST still run.
///
/// Time checks use the system clock. `live_capture` is the image the RP received next to the
/// proof, required exactly when the request sets `return_live_capture`.
///
/// `is_valid_root` checks Root Freshness (WIP-202 §4.8) at verification time, e.g. through
/// `WorldIDRegistry.isValidRoot` or a cache bounded by the root's expiration. An error rejects the
/// proof, as an invalid root does.
///
/// `is_trusted_issuer` checks `cred_pk` is the current key of the Issuer of the request's Credential,
/// e.g. against `CredentialSchemaIssuerRegistry.issuerSchemaIdToPubkey(issuer_schema_id)` as
/// `WorldIDVerifier` does. An error rejects the proof.
///
/// # Errors
/// The first failing check, see [`EmbeddingSimilarityVerificationError`].
pub async fn check_embedding_similarity<A, F, Fut, E, G, GFut, GE>(
    request: &ProofRequest,
    response: &ProofResponse,
    live_capture: Option<&[u8]>,
    policy: &EmbeddingSimilarityPolicy<A>,
    is_valid_root: F,
    is_trusted_issuer: G,
) -> Result<EmbeddingSimilarityProofCheck, EmbeddingSimilarityVerificationError>
where
    A: FlamingoAttestationVerifier + Sync,
    F: FnOnce(FieldElement) -> Fut + Send,
    Fut: Future<Output = Result<bool, E>> + Send,
    E: Into<Box<dyn std::error::Error + Send + Sync>>,
    G: FnOnce(EdDSAPublicKey) -> GFut + Send,
    GFut: Future<Output = Result<bool, GE>> + Send,
    GE: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    use EmbeddingSimilarityVerificationError as Error;

    let ProofType::EmbeddingSimilarity(params) = &request.proof_type else {
        return Err(Error::NotEmbeddingSimilarity);
    };
    request.validate_response(response)?;
    // `validate_response` guarantees the request's single item.
    let issuer_schema_id = request.requests[0].issuer_schema_id;
    if pipeline_type_for(issuer_schema_id).is_none() {
        return Err(Error::UnsupportedCredential(issuer_schema_id));
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    check_unexpired(request.expires_at, now)?;
    // `validate_response` guarantees the item for the request's single item.
    let item = response.embedding_similarity.as_ref().ok_or_else(|| {
        ValidationError::MissingCredential(request.requests[0].identifier.clone())
    })?;
    let proof = &item.proof;

    // 2. The Flamingo Token values: WIP-201 checks 1, 4 (through 3 and 5), 5 (through 7), 6 and 8.
    let attested = policy
        .attestation
        .attested_key(&item.signing_key_attestation)
        .map_err(Error::Attestation)?;
    if attested.pk != proof.flamingo_verifier_key.pk {
        return Err(Error::AttestedKeyMismatch);
    }
    check_engine(
        proof.strictness,
        proof.engine_config_hash,
        params.strictness,
        &policy.engine_config_hashes,
    )?;

    // 3. The proof is recent.
    check_recent(proof.now, now)?;

    // 4. The World ID and the Credential are trusted.
    if !is_valid_root(proof.merkle_root)
        .await
        .map_err(|err| Error::RootCheck(err.into()))?
    {
        return Err(Error::InvalidRoot(proof.merkle_root));
    }
    if !is_trusted_issuer(proof.cred_pk.clone())
        .await
        .map_err(|err| Error::IssuerCheck(err.into()))?
    {
        return Err(Error::UntrustedIssuerKey);
    }

    // 7. The AAT values are within the RP's policy.
    check_aat(proof.aat.as_ref(), &policy.aat)?;

    // 8. A requested live capture is the one the proof discloses.
    check_live_capture(
        params.return_live_capture,
        live_capture,
        proof.disclosed_live_capture_hash,
    )?;

    // 5 and 6. The request matches: every public input the RP chooses comes from its own request.
    let public =
        EmbeddingSimilarityRequestInputs::from_request(request).map_err(ProofError::from)?;

    Ok(EmbeddingSimilarityProofCheck {
        proof: proof.clone(),
        public,
    })
}

/// The remaining check of WIP-202 §4.9 item 1, that the proof verifies, after
/// [`check_embedding_similarity`] passed. It owns its values, so it can move to a blocking thread.
#[must_use = "the proof is not verified until `verify_proof` returns `Ok`"]
#[derive(Debug, Clone)]
pub struct EmbeddingSimilarityProofCheck {
    proof: EmbeddingSimilarityProof,
    public: EmbeddingSimilarityRequestInputs,
}

impl EmbeddingSimilarityProofCheck {
    /// Verifies the proof. CPU-bound and blocking; on an async runtime, run it on a blocking
    /// thread (e.g. `tokio::task::spawn_blocking`).
    ///
    /// # Errors
    /// [`EmbeddingSimilarityVerificationError::Proof`] if the proof does not verify.
    pub fn verify_proof(
        &self,
        artifacts: &dyn ZkArtifactSource,
    ) -> Result<(), EmbeddingSimilarityVerificationError> {
        verify_embedding_similarity_proof(&self.proof, &self.public, artifacts)?;
        Ok(())
    }
}

/// WIP-201 checks 6 and 8: the proof runs at the requested strictness, under an Engine
/// configuration the RP accepts.
fn check_engine(
    strictness: u8,
    engine_config_hash: FieldElement,
    requested: u8,
    engine_config_hashes: &HashSet<FieldElement>,
) -> Result<(), EmbeddingSimilarityVerificationError> {
    if strictness != requested {
        return Err(EmbeddingSimilarityVerificationError::StrictnessMismatch {
            requested,
            proof: strictness,
        });
    }
    if !engine_config_hashes.contains(&engine_config_hash) {
        return Err(EmbeddingSimilarityVerificationError::EngineNotAccepted(
            engine_config_hash,
        ));
    }
    Ok(())
}

const fn check_unexpired(
    expires_at: u64,
    now: u64,
) -> Result<(), EmbeddingSimilarityVerificationError> {
    if now > expires_at {
        return Err(EmbeddingSimilarityVerificationError::RequestExpired { expires_at });
    }
    Ok(())
}

fn check_recent(proof_now: u32, now: u64) -> Result<(), EmbeddingSimilarityVerificationError> {
    if now.abs_diff(u64::from(proof_now)) > MAX_CLOCK_SKEW {
        return Err(EmbeddingSimilarityVerificationError::Stale { now, proof_now });
    }
    Ok(())
}

fn check_aat(
    aat: Option<&AatPublicValues>,
    policy: &AatPolicy,
) -> Result<(), EmbeddingSimilarityVerificationError> {
    use EmbeddingSimilarityVerificationError as Error;
    let Some(aat) = aat else {
        return if policy.required {
            Err(Error::AatRequired)
        } else {
            Ok(())
        };
    };
    if !policy
        .trust_anchor_key_hashes
        .contains(&aat.trust_anchor_key_hash)
    {
        return Err(Error::AatNotAccepted("trust_anchor_key_hash"));
    }
    if !policy.accepted_flags.contains(&AcceptedAatFlags::from(aat)) {
        return Err(Error::AatNotAccepted("flags"));
    }
    Ok(())
}

fn check_live_capture(
    requested: bool,
    live_capture: Option<&[u8]>,
    disclosed_live_capture_hash: FieldElement,
) -> Result<(), EmbeddingSimilarityVerificationError> {
    use EmbeddingSimilarityVerificationError as Error;
    match (requested, live_capture) {
        (false, None) if disclosed_live_capture_hash == FieldElement::ZERO => Ok(()),
        (false, None) => Err(Error::LiveCaptureDisclosedUnrequested),
        (false, Some(_)) => Err(Error::LiveCaptureNotRequested),
        (true, None) => Err(Error::LiveCaptureMissing),
        // No image hashes to `0`, so this also rejects a proof that withholds the hash.
        (true, Some(image)) => {
            if FieldElement::from_digest(&Sha256::digest(image).into())
                == disclosed_live_capture_hash
            {
                Ok(())
            } else {
                Err(Error::LiveCaptureMismatch)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use world_id_flamingo::{
        ResponseSlots,
        release_manifest::{Input, ManifestPayload, Pipeline},
    };
    use world_id_primitives::{POH_ISSUER_SCHEMA_ID, SELFIE_CHECK_ISSUER_SCHEMA_ID};
    use world_id_proof::embedding_similarity_proof::{FACE_PIPELINE_TYPE, PIPELINE_TYPE};

    use super::*;

    #[test]
    fn a_live_capture_is_checked_exactly_when_requested() {
        use EmbeddingSimilarityVerificationError as Error;
        let image = b"live image".as_slice();
        let hash = FieldElement::from_digest(&Sha256::digest(image).into());
        assert!(check_live_capture(false, None, FieldElement::ZERO).is_ok());
        assert!(check_live_capture(true, Some(image), hash).is_ok());
        assert!(matches!(
            check_live_capture(false, None, hash),
            Err(Error::LiveCaptureDisclosedUnrequested)
        ));
        assert!(matches!(
            check_live_capture(false, Some(image), hash),
            Err(Error::LiveCaptureNotRequested)
        ));
        assert!(matches!(
            check_live_capture(true, None, hash),
            Err(Error::LiveCaptureMissing)
        ));
        for disclosed in [FieldElement::ZERO, FieldElement::from(1_u64)] {
            assert!(matches!(
                check_live_capture(true, Some(image), disclosed),
                Err(Error::LiveCaptureMismatch)
            ));
        }
    }

    /// A manifest of `version` defining WIP-202 pipelines 1 and 2 at strictness levels 1 and 2,
    /// and pipeline 3 of another type. The signature is not checked by
    /// [`ReleaseManifest::from_jws`].
    fn manifest(version: u64) -> ReleaseManifest {
        let input = |role: &str, label: &str| Input {
            role: role.into(),
            label: label.into(),
            media_types: vec!["image/jpeg".into()],
        };
        let pipeline = |pipeline_id, type_string: &str| Pipeline {
            pipeline_id,
            type_string: type_string.into(),
            strictness_levels: vec![1, 2],
            inputs: vec![
                input("credential_thumbnail", "orb_thumbnail"),
                input("live_capture", "front_frame"),
                input("challenge", "stream_frame"),
            ],
            response_slots: ResponseSlots(vec![500, 1587]),
        };
        let payload = ManifestPayload {
            iss: "https://engines.example.com".into(),
            engine_hash: [u8::try_from(version).unwrap(); 48],
            version,
            pipelines: vec![
                pipeline(1, PIPELINE_TYPE),
                pipeline(2, PIPELINE_TYPE),
                pipeline(
                    3,
                    "OTHER<3>(credential_thumbnail#sha256,live_capture#sha256,challenge#sha256?,live_capture_evidence*)",
                ),
                Pipeline {
                    inputs: vec![
                        input("credential_image", "face_image"),
                        input("live_capture", "front_frame"),
                        input("challenge", "stream_frame"),
                    ],
                    ..pipeline(5, FACE_PIPELINE_TYPE)
                },
            ],
            errors: std::collections::BTreeMap::new(),
        };
        let header = r#"{"alg":"ES256","kid":"release-1","typ":"world-id-engine-manifest"}"#;
        let jws = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap()),
            URL_SAFE_NO_PAD.encode([0u8; 64]),
        );
        ReleaseManifest::from_jws(&jws).unwrap()
    }

    #[test]
    fn engine_configs_come_from_accepted_releases_and_pipelines() {
        let (old, new) = (manifest(1), manifest(2));
        let accepted = accepted_engine_configs(
            &[old.clone(), new.clone()],
            2,
            &[1, 3, 4, 5],
            POH_ISSUER_SCHEMA_ID,
        );
        // Only the release at or above the minimum, and only a WIP-202 pipeline defined in it.
        assert_eq!(
            accepted,
            HashSet::from([engine_config_hash(&new.release_hash(), 1)])
        );
        assert!(!accepted.contains(&engine_config_hash(&old.release_hash(), 1)));
    }

    #[test]
    fn engine_configs_are_those_of_the_requested_credential() {
        let manifest = manifest(1);
        let accepted = |issuer_schema_id| {
            accepted_engine_configs(
                std::slice::from_ref(&manifest),
                1,
                &[1, 2, 3, 5],
                issuer_schema_id,
            )
        };
        assert_eq!(
            accepted(SELFIE_CHECK_ISSUER_SCHEMA_ID),
            HashSet::from([engine_config_hash(&manifest.release_hash(), 5)])
        );
        assert_eq!(accepted(POH_ISSUER_SCHEMA_ID).len(), 2);
        assert!(accepted(2).is_empty());
    }

    #[test]
    fn proofs_must_run_at_the_requested_strictness_under_an_accepted_engine() {
        let engine = FieldElement::from(2u64);
        let accepted = HashSet::from([engine]);
        assert!(check_engine(2, engine, 2, &accepted).is_ok());
        assert!(matches!(
            check_engine(2, engine, 3, &accepted),
            Err(EmbeddingSimilarityVerificationError::StrictnessMismatch {
                requested: 3,
                proof: 2,
            })
        ));
        assert!(matches!(
            check_engine(2, FieldElement::from(4u64), 2, &accepted),
            Err(EmbeddingSimilarityVerificationError::EngineNotAccepted(_))
        ));
    }

    #[test]
    fn requests_expire_after_expires_at() {
        assert!(check_unexpired(100, 100).is_ok());
        assert!(matches!(
            check_unexpired(100, 101),
            Err(EmbeddingSimilarityVerificationError::RequestExpired { expires_at: 100 })
        ));
    }

    #[test]
    fn proofs_must_be_within_the_clock_skew() {
        let proof_now = 1_000_000;
        let now = u64::from(proof_now);
        assert!(check_recent(proof_now, now - MAX_CLOCK_SKEW).is_ok());
        assert!(check_recent(proof_now, now + MAX_CLOCK_SKEW).is_ok());
        for now in [now - MAX_CLOCK_SKEW - 1, now + MAX_CLOCK_SKEW + 1] {
            assert!(matches!(
                check_recent(proof_now, now),
                Err(EmbeddingSimilarityVerificationError::Stale { .. })
            ));
        }
    }

    fn aat() -> AatPublicValues {
        AatPublicValues {
            trust_anchor_key_hash: FieldElement::from(7u64),
            platform: 1,
            sec_level: 2,
            sec_meta: 3,
            authenticator_meta: 4,
        }
    }

    fn accepting(aat: &AatPublicValues) -> AatPolicy {
        AatPolicy {
            required: false,
            trust_anchor_key_hashes: HashSet::from([aat.trust_anchor_key_hash]),
            accepted_flags: HashSet::from([AcceptedAatFlags::from(aat)]),
        }
    }

    #[test]
    fn proofs_without_an_aat_pass_unless_one_is_required() {
        let mut policy = AatPolicy::default();
        assert!(check_aat(None, &policy).is_ok());
        policy.required = true;
        assert!(matches!(
            check_aat(None, &policy),
            Err(EmbeddingSimilarityVerificationError::AatRequired)
        ));
    }

    #[test]
    fn an_aat_must_match_the_allowlists() {
        let aat = aat();
        let policy = accepting(&aat);
        assert!(check_aat(Some(&aat), &policy).is_ok());

        let other_anchor = AatPublicValues {
            trust_anchor_key_hash: FieldElement::from(8u64),
            ..aat
        };
        assert!(matches!(
            check_aat(Some(&other_anchor), &policy),
            Err(EmbeddingSimilarityVerificationError::AatNotAccepted(
                "trust_anchor_key_hash"
            ))
        ));
        let other_flags = AatPublicValues {
            sec_level: 9,
            ..aat
        };
        assert!(matches!(
            check_aat(Some(&other_flags), &policy),
            Err(EmbeddingSimilarityVerificationError::AatNotAccepted(
                "flags"
            ))
        ));
    }
}
