use std::{collections::HashMap, convert::Infallible};

use alloy_primitives::{Signature, U160, U256};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use eddsa_babyjubjub::EdDSAPrivateKey;
use serde_json::json;
use world_id_primitives::{
    EmbeddingSimilarityParams, Nullifier, OprfKeyId, ProofEnvelope, ProveKitNullifierProof,
    RequestVersion, SessionId, SessionNullifier, ZeroKnowledgeProof,
    oprf::{OprfPrefix, OprfPrefixedFieldElement as _},
};
use world_id_proof::artifacts::dummy::DummyZkArtifactSource;

use super::*;
use ProveKitVerificationError as Error;

const ISSUER_SCHEMA_ID: u64 = 7;
const ROOT: u64 = 4242;
const NULLIFIER: u64 = 1001;
const RP_ID: u64 = 99;

struct Chain {
    valid_roots: Vec<FieldElement>,
    issuer_keys: HashMap<u64, EdDSAPublicKey>,
    oprf_key: Option<(RpId, EdwardsAffine)>,
}

impl ChainState for Chain {
    type Error = Infallible;

    fn is_valid_root(
        &self,
        root: FieldElement,
    ) -> impl Future<Output = Result<bool, Infallible>> + Send {
        std::future::ready(Ok(self.valid_roots.contains(&root)))
    }

    fn issuer_public_key(
        &self,
        issuer_schema_id: u64,
    ) -> impl Future<Output = Result<Option<EdDSAPublicKey>, Infallible>> + Send {
        std::future::ready(Ok(self.issuer_keys.get(&issuer_schema_id).cloned()))
    }

    fn oprf_public_key(
        &self,
        rp_id: RpId,
    ) -> impl Future<Output = Result<Option<EdwardsAffine>, Infallible>> + Send {
        let key = self.oprf_key.filter(|(owner, _)| *owner == rp_id);
        std::future::ready(Ok(key.map(|(_, key)| key)))
    }
}

struct FailingChain;

impl ChainState for FailingChain {
    type Error = std::io::Error;

    fn is_valid_root(
        &self,
        _: FieldElement,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        std::future::ready(Err(std::io::Error::other("rpc down")))
    }

    fn issuer_public_key(
        &self,
        _: u64,
    ) -> impl Future<Output = Result<Option<EdDSAPublicKey>, Self::Error>> + Send {
        std::future::ready(Err(std::io::Error::other("rpc down")))
    }

    fn oprf_public_key(
        &self,
        _: RpId,
    ) -> impl Future<Output = Result<Option<EdwardsAffine>, Self::Error>> + Send {
        std::future::ready(Err(std::io::Error::other("rpc down")))
    }
}

fn issuer_key() -> EdDSAPublicKey {
    EdDSAPrivateKey::from_bytes([7u8; 32]).public()
}

fn oprf_key() -> EdwardsAffine {
    EdDSAPrivateKey::from_bytes([9u8; 32]).public().pk
}

fn chain() -> Chain {
    Chain {
        valid_roots: vec![FieldElement::from(ROOT)],
        issuer_keys: HashMap::from([(ISSUER_SCHEMA_ID, issuer_key())]),
        oprf_key: Some((RpId::new(RP_ID), oprf_key())),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn request() -> ProofRequest {
    ProofRequest {
        id: "req_1".into(),
        version: RequestVersion::V1,
        proof_type: ProofType::Uniqueness {
            action: FieldElement::from(5u64),
        },
        session_id: SessionRef::None,
        created_at: now() - 60,
        expires_at: now() + 300,
        rp_id: RpId::new(RP_ID),
        oprf_key_id: OprfKeyId::new(U160::from(99u64)),
        signature: Signature::new(U256::ZERO, U256::ZERO, false),
        nonce: FieldElement::from(12u64),
        requests: vec![RequestItem {
            identifier: "orb".into(),
            issuer_schema_id: ISSUER_SCHEMA_ID,
            signal: Some(b"signal".to_vec()),
            genesis_issued_at_min: Some(1_600_000_000),
            expires_at_min: None,
        }],
        constraints: None,
        proof_scheme: Some(ProofScheme::ProveKit.into()),
    }
}

fn provekit_envelope() -> ProofEnvelope {
    let proof = serde_json::from_value(json!({
        "narg_string": STANDARD.encode([1, 2, 3]),
        "hints": STANDARD.encode([4, 5]),
    }))
    .unwrap();
    ProofEnvelope::provekit(&ProveKitNullifierProof {
        proof,
        merkle_root: FieldElement::from(ROOT),
    })
    .unwrap()
}

fn response_with(request: &ProofRequest, proof: impl Into<ProofPayload>) -> ProofResponse {
    ProofResponse {
        id: request.id.clone(),
        version: request.version,
        session_id: None,
        error: None,
        responses: vec![ResponseItem::new_uniqueness(
            "orb".into(),
            ISSUER_SCHEMA_ID,
            proof,
            Nullifier::from(FieldElement::from(NULLIFIER)),
            request.created_at,
        )],
        embedding_similarity: None,
    }
}

fn response(request: &ProofRequest) -> ProofResponse {
    response_with(request, provekit_envelope())
}

async fn check(
    request: &ProofRequest,
    response: &ProofResponse,
) -> Result<Vec<ProveKitProofCheck>, Error> {
    check_provekit_response(request, response, &chain()).await
}

#[tokio::test]
async fn a_valid_response_gives_the_public_inputs_of_the_request() {
    let request = request();

    let checks = check(&request, &response(&request)).await.unwrap();

    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].identifier(), "orb");
    assert_eq!(
        checks[0].proof.nullifier,
        FieldElement::from(NULLIFIER),
        "the nullifier is the item's"
    );
    assert_eq!(
        checks[0].public_inputs(),
        &NoirNullifierProofPublicInputs {
            issuer_schema_id: ISSUER_SCHEMA_ID.into(),
            cred_pk: issuer_key().pk,
            current_timestamp: request.created_at.into(),
            cred_genesis_issued_at_min: 1_600_000_000u64.into(),
            merkle_root: ROOT.into(),
            rp_id: request.rp_id.into(),
            action: FieldElement::from(5u64),
            oprf_pk: oprf_key(),
            signal_hash: request.requests[0].signal_hash(),
            nonce: request.nonce,
            id_commitment: FieldElement::ZERO,
        }
    );
}

#[tokio::test]
async fn a_response_is_rejected_when_the_verifier_cannot_be_loaded() {
    let request = request();

    let result = verify_provekit_response(
        &request,
        &response(&request),
        &chain(),
        &DummyZkArtifactSource,
    )
    .await;

    assert!(matches!(result, Err(Error::Proof { identifier, .. }) if identifier == "orb"));
}

#[tokio::test]
async fn an_embedding_similarity_request_is_rejected() {
    let request = ProofRequest {
        proof_type: ProofType::EmbeddingSimilarity(EmbeddingSimilarityParams {
            action: FieldElement::from(5u64),
            challenge_hash: None,
            strictness: 2,
            return_live_capture: false,
            aat: None,
        }),
        ..request()
    };
    let response = ProofResponse {
        responses: vec![],
        ..response(&request)
    };

    let result = check(&request, &response).await;

    assert!(matches!(result, Err(Error::UnsupportedProofType)));
}

#[tokio::test]
async fn a_response_without_proofs_is_rejected() {
    let request = ProofRequest {
        requests: vec![],
        ..request()
    };
    let response = ProofResponse {
        responses: vec![],
        ..response(&request)
    };

    let result = check(&request, &response).await;

    assert!(matches!(result, Err(Error::NoProofs)));
}

#[tokio::test]
async fn the_oprf_key_is_looked_up_by_rp_id() {
    let request = request();
    let key_of_another_rp = Chain {
        oprf_key: Some((RpId::new(RP_ID + 1), oprf_key())),
        ..chain()
    };

    let result = check_provekit_response(&request, &response(&request), &key_of_another_rp).await;

    assert!(matches!(result, Err(Error::UnknownOprfKey)));
}

#[tokio::test]
async fn a_request_for_another_scheme_is_not_verified_with_provekit() {
    for proof_scheme in [None, Some(ProofScheme::Groth16.into())] {
        let request = ProofRequest {
            proof_scheme,
            ..request()
        };

        let result = check(&request, &response(&request)).await;

        assert!(matches!(result, Err(Error::SchemeNotRequested)));
    }
}

#[tokio::test]
async fn a_groth16_answer_is_rejected() {
    let request = request();
    let groth16 = ZeroKnowledgeProof::default();

    let enveloped = response_with(&request, ProofEnvelope::groth16(&groth16));
    assert!(matches!(
        check(&request, &enveloped).await,
        Err(Error::Response(ValidationError::ProofSchemeMismatch { .. }))
    ));

    let plain = response_with(&request, groth16);
    assert!(matches!(
        check(&request, &plain).await,
        Err(Error::Response(ValidationError::MissingProofEnvelope(_)))
    ));
}

#[tokio::test]
async fn an_error_response_is_rejected() {
    let request = request();

    let result = check(&request, &ProofResponse::unsupported_proof_scheme(&request)).await;

    assert!(matches!(
        result,
        Err(Error::Response(ValidationError::ProofGenerationFailed(error)))
            if error == "unsupported_proof_scheme"
    ));
}

#[tokio::test]
async fn an_expired_request_is_rejected() {
    let request = ProofRequest {
        expires_at: now() - 1,
        ..request()
    };

    let result = check(&request, &response(&request)).await;

    assert!(matches!(result, Err(Error::RequestExpired { .. })));
}

#[tokio::test]
async fn an_item_for_another_credential_is_rejected() {
    let request = request();
    let mut response = response(&request);
    response.responses[0].issuer_schema_id = ISSUER_SCHEMA_ID + 1;

    let result = check(&request, &response).await;

    assert!(matches!(result, Err(Error::IssuerSchemaIdMismatch { .. })));
}

#[tokio::test]
async fn data_that_is_not_a_rooted_provekit_proof_is_rejected() {
    let request = request();
    let malformed = ProofEnvelope {
        proof_scheme: "provekit".into(),
        data: "prvk1_AQID".into(),
    };
    assert!(matches!(
        check(&request, &response_with(&request, malformed)).await,
        Err(Error::Envelope { .. })
    ));

    let oversized = ProofEnvelope {
        proof_scheme: "provekit".into(),
        data: "A".repeat(MAX_PROOF_DATA_LEN + 1),
    };
    assert!(matches!(
        check(&request, &response_with(&request, oversized)).await,
        Err(Error::ProofTooLong { .. })
    ));
}

#[tokio::test]
async fn chain_state_that_does_not_back_the_proof_is_rejected() {
    let request = request();
    let response = response(&request);

    let stale_root = Chain {
        valid_roots: vec![],
        ..chain()
    };
    assert!(matches!(
        check_provekit_response(&request, &response, &stale_root).await,
        Err(Error::InvalidRoot(_))
    ));

    let no_issuer = Chain {
        issuer_keys: HashMap::new(),
        ..chain()
    };
    assert!(matches!(
        check_provekit_response(&request, &response, &no_issuer).await,
        Err(Error::UnknownIssuer(ISSUER_SCHEMA_ID))
    ));

    let no_oprf_key = Chain {
        oprf_key: None,
        ..chain()
    };
    assert!(matches!(
        check_provekit_response(&request, &response, &no_oprf_key).await,
        Err(Error::UnknownOprfKey)
    ));

    assert!(matches!(
        check_provekit_response(&request, &response, &FailingChain).await,
        Err(Error::ChainState { .. })
    ));
}

#[tokio::test]
async fn a_session_proof_takes_its_action_and_commitment_from_the_session() {
    let mut rng = rand::rngs::OsRng;
    let session_id = SessionId::from_r_seed(
        1,
        FieldElement::from(3u64),
        SessionId::generate_oprf_seed(&mut rng),
    )
    .unwrap();
    let action = FieldElement::random_with_prefix(&mut rng, OprfPrefix::SessionAction);
    let request = ProofRequest {
        proof_type: ProofType::Session,
        session_id: SessionRef::Existing(session_id),
        ..request()
    };
    let response = ProofResponse {
        session_id: Some(session_id),
        responses: vec![ResponseItem::new_session(
            "orb".into(),
            ISSUER_SCHEMA_ID,
            provekit_envelope(),
            SessionNullifier::new(FieldElement::from(NULLIFIER), action).unwrap(),
            request.created_at,
        )],
        ..response(&request)
    };

    let checks = check(&request, &response).await.unwrap();

    assert_eq!(checks[0].proof.nullifier, FieldElement::from(NULLIFIER));
    assert_eq!(checks[0].public_inputs().action, action);
    assert_eq!(
        checks[0].public_inputs().id_commitment,
        session_id.commitment
    );
}
