//! `POST /v1/embedding-similarity/verify`.

use std::sync::Arc;

use alloy::primitives::Bytes;
use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use tokio::{runtime::Handle, time::Instant};
use world_id_primitives::{ProofRequest, ProofResponse};
use world_id_rp::embedding_similarity::{FlamingoAttestationVerifier, check_embedding_similarity};

use crate::{
    error::{ApiError, Code, Failure},
    metrics::{
        METRICS_EMBEDDING_SIMILARITY_PROOF_VERIFICATION_MS,
        METRICS_EMBEDDING_SIMILARITY_VERIFICATIONS,
    },
    registries::Registries,
    server::AppState,
};

/// The `result`, and the metric's `code`, of an accepted proof.
const ACCEPTED: &str = "accepted";
/// The metric's `result` and `code` of a verification whose caller hung up.
const ABANDONED: &str = "abandoned";

/// A verification: the request the RP issued, from the RP's own store, the response to it, and
/// the live capture received with it if the request set `return_live_capture`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct VerifyRequest {
    request: ProofRequest,
    response: ProofResponse,
    #[serde(default)]
    live_capture: Option<Bytes>,
}

/// Verifies a Proof of Embedding Similarity under WIP-202 §4.9 and answers `200` only if it is
/// accepted.
///
/// The caller MUST send the request from its own store, and consume the stored request on `200`
/// so that it accepts at most one proof (WIP-201 §4.8 check 4).
pub(super) async fn verify<A, R>(
    State(state): State<Arc<AppState<A, R>>>,
    body: Result<Json<VerifyRequest>, JsonRejection>,
) -> Response
where
    A: FlamingoAttestationVerifier + Send + Sync + 'static,
    R: Registries,
{
    let abandon_guard = AbandonGuard::new();
    let result = match body {
        Ok(Json(body)) => verify_in_slot(state, body).await,
        Err(rejection) => Err(ApiError::from(rejection)),
    };
    abandon_guard.disarm();
    report(result.as_ref().err());
    match result {
        Ok(()) => Json(json!({ "result": ACCEPTED })).into_response(),
        Err(error) => error.into_response(),
    }
}

/// Runs the whole verification on a blocking thread, in one of the verification slots.
///
/// The Flamingo attestation check and the proof verification are both CPU-bound, so neither runs
/// on the async runtime. A request that arrives when every slot is busy is shed before any of
/// that work. At the deadline the registry reads are cancelled and the request is answered
/// `503 timeout`; CPU-bound work in progress still finishes in its slot.
async fn verify_in_slot<A, R>(
    state: Arc<AppState<A, R>>,
    body: VerifyRequest,
) -> Result<(), ApiError>
where
    A: FlamingoAttestationVerifier + Send + Sync + 'static,
    R: Registries,
{
    let slot = Arc::clone(&state.verification_slots)
        .try_acquire_owned()
        .map_err(|_| ApiError::overloaded())?;
    let timeout = state.request_timeout;
    let deadline = Instant::now() + timeout;
    let runtime = Handle::current();
    let verification = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        runtime.block_on(async {
            tokio::time::timeout_at(deadline, check_and_verify(&state, &body))
                .await
                .unwrap_or_else(|_| Err(ApiError::timeout(timeout)))
        })
    });
    match tokio::time::timeout_at(deadline, verification).await {
        Err(_elapsed) => Err(ApiError::timeout(timeout)),
        Ok(Err(panic)) => Err(ApiError::verification_panicked(&panic)),
        Ok(Ok(result)) => result,
    }
}

/// The library's `verify_embedding_similarity`, with the proof verification timed.
async fn check_and_verify<A, R>(
    state: &AppState<A, R>,
    body: &VerifyRequest,
) -> Result<(), ApiError>
where
    A: FlamingoAttestationVerifier + Sync,
    R: Registries,
{
    let check = check_embedding_similarity(
        &body.request,
        &body.response,
        body.live_capture.as_ref().map(AsRef::as_ref),
        &state.policy,
        |root| state.registries.is_valid_root(root),
        |issuer_schema_id, key| state.registries.is_trusted_issuer(issuer_schema_id, key),
    )
    .await?;
    let started = std::time::Instant::now();
    let verified = check.verify_proof(state.artifacts.as_ref());
    metrics::histogram!(METRICS_EMBEDDING_SIMILARITY_PROOF_VERIFICATION_MS)
        .record(started.elapsed().as_secs_f64() * 1_000.0);
    Ok(verified?)
}

/// Counts every answered verification, and logs those that reached no verdict because a
/// dependency or the sidecar failed. Rejections and shed requests are only counted: rejections
/// reach the caller with their reason, and logging every shed request would add load when
/// overloaded.
fn report(error: Option<&ApiError>) {
    let Some(error) = error else {
        count(ACCEPTED, ACCEPTED);
        return;
    };
    let code = error.code();
    count(code.failure().as_str(), code.as_str());
    match code.failure() {
        Failure::Unavailable if code != Code::Overloaded => {
            tracing::warn!(
                code = code.as_str(),
                message = error.message(),
                "no verdict on the proof"
            );
        }
        Failure::Internal => {
            tracing::error!(
                code = code.as_str(),
                message = error.message(),
                "proof verification failed"
            );
        }
        Failure::Invalid | Failure::Rejected | Failure::Unavailable => {}
    }
}

/// Counts a verification as `abandoned` when its caller hangs up before the answer, which drops
/// the handler before [`report`] runs.
struct AbandonGuard {
    armed: bool,
}

impl AbandonGuard {
    const fn new() -> Self {
        Self { armed: true }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for AbandonGuard {
    fn drop(&mut self) {
        if self.armed {
            count(ABANDONED, ABANDONED);
        }
    }
}

fn count(result: &'static str, code: &'static str) {
    metrics::counter!(
        METRICS_EMBEDDING_SIMILARITY_VERIFICATIONS,
        "result" => result,
        "code" => code,
    )
    .increment(1);
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashSet,
        num::NonZeroUsize,
        sync::Arc,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use alloy::primitives::{Signature, U160, U256};
    use axum::{Router, body::Body, http::StatusCode};
    use sha2::{Digest as _, Sha256};
    use test_case::test_case;
    use tokio::sync::Semaphore;
    use world_id_primitives::{
        EdDSAPrivateKey, EdDSAPublicKey, EmbeddingSimilarityParams, EmbeddingSimilarityProof,
        EmbeddingSimilarityResponseItem, FieldElement, OprfKeyId, OprfPrefix,
        OprfPrefixedFieldElement as _, POH_ISSUER_SCHEMA_ID, ProofRequest, ProofResponse,
        ProofType, RequestItem, RequestVersion, SessionRef, rp::RpId,
    };
    use world_id_proof::artifacts::embedded::EmbeddedZkArtifacts;
    use world_id_rp::embedding_similarity::{AatPolicy, EmbeddingSimilarityPolicy};

    use crate::{
        config::defaults::MAX_BODY_BYTES,
        registries::{Registries, RegistryError},
        routes::router,
        server::AppState,
        test_support::{
            Answer, KeyAsAttestation, post_body, post_verification,
            post_verification_with_live_capture,
        },
    };

    const ENGINE_CONFIG_HASH: u64 = 10;
    const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

    /// Registries that answer every check the same way.
    enum FixedRegistries {
        Trusting,
        Distrusting,
        Failing,
        /// Answers once the gate has a permit.
        Stalled(Arc<Semaphore>),
        /// Fails the test if it is asked.
        NeverAsked,
    }

    impl Registries for FixedRegistries {
        async fn is_valid_root(&self, _root: FieldElement) -> Result<bool, RegistryError> {
            self.answer().await
        }

        async fn is_trusted_issuer(
            &self,
            _issuer_schema_id: u64,
            _key: EdDSAPublicKey,
        ) -> Result<bool, RegistryError> {
            self.answer().await
        }
    }

    impl FixedRegistries {
        async fn answer(&self) -> Result<bool, RegistryError> {
            match self {
                Self::Trusting => Ok(true),
                Self::Distrusting => Ok(false),
                Self::Failing => Err(RegistryError::new(
                    "WorldIDRegistry.isValidRoot",
                    "connection refused".to_owned(),
                )),
                Self::Stalled(gate) => {
                    drop(gate.acquire().await);
                    Ok(true)
                }
                Self::NeverAsked => panic!("the registries were asked"),
            }
        }
    }

    /// A sidecar with one verification slot, so a second request is shed unless the first freed
    /// it.
    fn state(
        registries: FixedRegistries,
        timeout: Duration,
    ) -> AppState<KeyAsAttestation, FixedRegistries> {
        let policy = EmbeddingSimilarityPolicy {
            attestation: KeyAsAttestation,
            engine_config_hashes: HashSet::from([FieldElement::from(ENGINE_CONFIG_HASH)]),
            aat: AatPolicy::default(),
        };
        AppState::new(
            policy,
            registries,
            Arc::new(EmbeddedZkArtifacts),
            NonZeroUsize::MIN,
            timeout,
        )
    }

    fn app(registries: FixedRegistries) -> Router {
        router(state(registries, REQUEST_TIMEOUT), MAX_BODY_BYTES)
    }

    struct Fixture {
        request: ProofRequest,
        response: ProofResponse,
    }

    /// A Proof of Embedding Similarity request, and a response that passes every check before
    /// the registries but carries no valid proof.
    fn fixture() -> Fixture {
        let mut rng = rand::thread_rng();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let verifier_key = EdDSAPrivateKey::random(&mut rng).public();
        let request = ProofRequest {
            id: "req".into(),
            version: RequestVersion::V1,
            proof_type: ProofType::EmbeddingSimilarity(EmbeddingSimilarityParams {
                action: FieldElement::random_with_prefix(&mut rng, OprfPrefix::EmbeddingSimilarity),
                challenge_hash: Some(FieldElement::from(0x00c0_ffee_u64)),
                strictness: 2,
                return_live_capture: false,
                aat: None,
            }),
            session_id: SessionRef::None,
            created_at: now,
            expires_at: now + 300,
            rp_id: RpId::new(1),
            oprf_key_id: OprfKeyId::new(U160::from(1)),
            signature: Signature::new(U256::from(1), U256::from(1), false),
            nonce: FieldElement::from(1u64),
            requests: vec![RequestItem::embedding_similarity(
                "poh".into(),
                None,
                None,
                None,
            )],
            constraints: None,
            proof_scheme: None,
        };
        let response = ProofResponse {
            id: "req".into(),
            version: RequestVersion::V1,
            session_id: None,
            error: None,
            responses: vec![],
            embedding_similarity: Some(EmbeddingSimilarityResponseItem {
                identifier: "poh".into(),
                issuer_schema_id: POH_ISSUER_SCHEMA_ID,
                proof: EmbeddingSimilarityProof {
                    proof: provekit_common::WhirR1CSProof {
                        narg_string: vec![1, 2, 3],
                        hints: vec![4, 5],
                        #[cfg(debug_assertions)]
                        pattern: vec![],
                    },
                    now: u32::try_from(now).unwrap(),
                    disclosed_live_capture_hash: FieldElement::ZERO,
                    flamingo_verifier_key: verifier_key.clone(),
                    engine_config_hash: FieldElement::from(ENGINE_CONFIG_HASH),
                    strictness: 2,
                    aat: None,
                    merkle_root: FieldElement::from(11u64),
                    cred_pk: EdDSAPrivateKey::random(&mut rng).public(),
                },
                signing_key_attestation: verifier_key
                    .to_compressed_bytes()
                    .unwrap()
                    .to_vec()
                    .into(),
            }),
        };
        Fixture { request, response }
    }

    async fn post_fixture(app: Router, fixture: &Fixture) -> Answer {
        post_verification(app, &fixture.request, &fixture.response).await
    }

    /// `ProveKit` checks the prover's transcript pattern in debug builds and panics on any proof
    /// that lacks it, as every proof does after serialization; release builds reject the proof.
    #[tokio::test]
    async fn an_invalid_proof_is_not_accepted_and_frees_its_slot() {
        let app = app(FixedRegistries::Trusting);

        let first = post_fixture(app.clone(), &fixture()).await;
        let second = post_fixture(app, &fixture()).await;

        if cfg!(debug_assertions) {
            assert_eq!(first.status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(first.body["code"], "verification_panicked");
        } else {
            assert_eq!(first.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(first.body["result"], "rejected");
            assert_eq!(first.body["code"], "invalid_proof");
        }
        assert_eq!(second.body["code"], first.body["code"]);
    }

    fn expire(fixture: &mut Fixture) {
        fixture.request.created_at = 1;
        fixture.request.expires_at = 2;
    }

    fn ask_for_uniqueness(fixture: &mut Fixture) {
        fixture.request.proof_type = ProofType::Uniqueness {
            action: FieldElement::from(7u64),
        };
    }

    fn ask_for_another_level(fixture: &mut Fixture) {
        let ProofType::EmbeddingSimilarity(params) = &mut fixture.request.proof_type else {
            unreachable!("the fixture requests a Proof of Embedding Similarity");
        };
        params.strictness = 3;
    }

    fn use_an_unlisted_engine(fixture: &mut Fixture) {
        fixture
            .response
            .embedding_similarity
            .as_mut()
            .unwrap()
            .proof
            .engine_config_hash = FieldElement::from(ENGINE_CONFIG_HASH + 1);
    }

    fn clear_challenge(fixture: &mut Fixture) {
        let ProofType::EmbeddingSimilarity(params) = &mut fixture.request.proof_type else {
            unreachable!("the fixture requests a Proof of Embedding Similarity");
        };
        params.challenge_hash = Some(FieldElement::ZERO);
    }

    const fn keep(_: &mut Fixture) {}

    const LIVE_CAPTURE: &[u8] = b"live capture";

    fn ask_for_live_capture(fixture: &mut Fixture) {
        let ProofType::EmbeddingSimilarity(params) = &mut fixture.request.proof_type else {
            unreachable!("the fixture requests a Proof of Embedding Similarity");
        };
        params.return_live_capture = true;
        fixture
            .response
            .embedding_similarity
            .as_mut()
            .unwrap()
            .proof
            .disclosed_live_capture_hash = image_hash(LIVE_CAPTURE);
    }

    fn disclose_unrequested_live_capture(fixture: &mut Fixture) {
        fixture
            .response
            .embedding_similarity
            .as_mut()
            .unwrap()
            .proof
            .disclosed_live_capture_hash = image_hash(LIVE_CAPTURE);
    }

    fn image_hash(image: &[u8]) -> FieldElement {
        FieldElement::from_digest(&Sha256::digest(image).into())
    }

    #[test_case(expire, FixedRegistries::Trusting, StatusCode::UNPROCESSABLE_ENTITY, "request_expired" ; "an expired request is rejected")]
    #[test_case(keep, FixedRegistries::Distrusting, StatusCode::UNPROCESSABLE_ENTITY, "invalid_root" ; "an untrusted root is rejected")]
    #[test_case(ask_for_uniqueness, FixedRegistries::Trusting, StatusCode::BAD_REQUEST, "not_embedding_similarity" ; "a request for another proof type is invalid")]
    #[test_case(ask_for_another_level, FixedRegistries::Trusting, StatusCode::UNPROCESSABLE_ENTITY, "strictness_mismatch" ; "a proof at another level than requested is rejected")]
    #[test_case(use_an_unlisted_engine, FixedRegistries::Trusting, StatusCode::UNPROCESSABLE_ENTITY, "engine_not_accepted" ; "an unlisted engine configuration is rejected")]
    #[test_case(clear_challenge, FixedRegistries::Trusting, StatusCode::BAD_REQUEST, "invalid_request" ; "a malformed stored request is invalid, not a rejected proof")]
    #[test_case(ask_for_live_capture, FixedRegistries::Trusting, StatusCode::BAD_REQUEST, "live_capture_missing" ; "a requested live capture that is absent is invalid")]
    #[test_case(disclose_unrequested_live_capture, FixedRegistries::Trusting, StatusCode::UNPROCESSABLE_ENTITY, "live_capture_disclosed_unrequested" ; "an unrequested disclosed live capture is rejected")]
    #[test_case(keep, FixedRegistries::Failing, StatusCode::SERVICE_UNAVAILABLE, "root_check_failed" ; "a failing registry is retryable, not a rejection")]
    #[tokio::test]
    async fn verification_outcomes(
        change: fn(&mut Fixture),
        registries: FixedRegistries,
        status: StatusCode,
        code: &str,
    ) {
        let mut fixture = fixture();
        change(&mut fixture);

        let answer = post_fixture(app(registries), &fixture).await;

        assert_eq!(answer.status, status);
        assert_eq!(answer.body["code"], code);
        let retryable = status == StatusCode::SERVICE_UNAVAILABLE;
        assert_eq!(answer.retry_after.is_some(), retryable);
    }

    #[tokio::test]
    async fn a_live_capture_is_checked_exactly_when_requested() {
        let mut asked = fixture();
        ask_for_live_capture(&mut asked);
        let missing = post_fixture(app(FixedRegistries::Trusting), &asked).await;
        let mismatch = post_verification_with_live_capture(
            app(FixedRegistries::Trusting),
            &asked.request,
            &asked.response,
            Some(b"another capture"),
        )
        .await;
        let matched = post_verification_with_live_capture(
            app(FixedRegistries::Trusting),
            &asked.request,
            &asked.response,
            Some(LIVE_CAPTURE),
        )
        .await;

        let mut unasked = fixture();
        let not_requested = post_verification_with_live_capture(
            app(FixedRegistries::Trusting),
            &unasked.request,
            &unasked.response,
            Some(LIVE_CAPTURE),
        )
        .await;
        disclose_unrequested_live_capture(&mut unasked);
        let disclosed_unrequested = post_fixture(app(FixedRegistries::Trusting), &unasked).await;

        assert_eq!(missing.body["code"], "live_capture_missing");
        assert_eq!(missing.status, StatusCode::BAD_REQUEST);
        assert_eq!(mismatch.body["code"], "live_capture_mismatch");
        assert_eq!(mismatch.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(not_requested.body["code"], "live_capture_not_requested");
        assert_eq!(not_requested.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            disclosed_unrequested.body["code"],
            "live_capture_disclosed_unrequested"
        );
        assert_eq!(
            disclosed_unrequested.status,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        // The live capture matched, so verification reached the (invalid) proof.
        assert_ne!(matched.body["code"], "live_capture_mismatch");
        assert_ne!(matched.body["code"], "live_capture_missing");
    }

    #[tokio::test]
    async fn a_verification_past_the_deadline_is_retryable_and_frees_its_slot() {
        let never_opened = Arc::new(Semaphore::new(0));
        let state = state(
            FixedRegistries::Stalled(never_opened),
            Duration::from_millis(50),
        );
        let slots = Arc::clone(&state.verification_slots);

        let answer = post_fixture(router(state, MAX_BODY_BYTES), &fixture()).await;

        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(answer.retry_after.as_deref(), Some("1"));
        assert_eq!(answer.body["code"], "timeout");
        let freed = tokio::time::timeout(Duration::from_secs(5), slots.acquire_owned())
            .await
            .is_ok();
        assert!(freed, "the cancelled registry read frees the slot");
    }

    #[tokio::test]
    async fn requests_beyond_capacity_are_shed_before_the_registries_are_asked() {
        let state = state(FixedRegistries::NeverAsked, REQUEST_TIMEOUT);
        let _busy = Arc::clone(&state.verification_slots)
            .try_acquire_owned()
            .unwrap();

        let answer = post_fixture(router(state, MAX_BODY_BYTES), &fixture()).await;

        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(answer.retry_after.as_deref(), Some("1"));
        assert_eq!(answer.body["code"], "overloaded");
    }

    #[tokio::test]
    async fn malformed_and_oversized_bodies_are_invalid() {
        let malformed = post_body(app(FixedRegistries::Trusting), r#"{"request": {}}"#).await;
        let oversized = post_body(
            app(FixedRegistries::Trusting),
            Body::from(vec![b' '; MAX_BODY_BYTES.get() + 1]),
        )
        .await;

        assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
        assert_eq!(malformed.body["code"], "invalid_body");
        assert_eq!(oversized.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(oversized.body["code"], "body_too_large");
    }
}
