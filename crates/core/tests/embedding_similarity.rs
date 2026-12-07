#![cfg(feature = "authenticator")]
#![recursion_limit = "256"]

//! WIP-202 end to end: generate a Proof of Embedding Similarity from a Flamingo Verifier result,
//! unbilled and after a WIP-107 registration for a billed RP, and for a Selfie Check Credential,
//! and verify it as an RP (§4.9).

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use alloy::primitives::Bytes;
use eyre::{Result, eyre};
use tracing::info;
use tracing_subscriber::EnvFilter;
use world_id_core::{
    AuthenticatorError, EdDSAPrivateKey, FlamingoResult,
    artifacts::{ZkArtifactSource, ZkArtifactSourceExt as _},
    embedding_similarity::{
        EmbeddingSimilarityVerificationError as VerifyError, FlamingoAttestationVerifier,
        check_embedding_similarity, verify_embedding_similarity,
    },
    requests::{ProofRequest, ProofType},
};
use world_id_flamingo::{
    FlamingoClaims, FlamingoToken, PayloadCommitments, engine_config_hash, pipeline_type_hash,
};
use world_id_primitives::{
    EmbeddingSimilarityParams, FieldElement, POH_ISSUER_SCHEMA_ID, SELFIE_CHECK_ISSUER_SCHEMA_ID,
    request::ValidationError, sponge::hash_bytes_unlabeled,
};
use world_id_proof::embedding_similarity_proof::{
    FACE_PIPELINE_TYPE, PIPELINE_TYPE, flamingo_nonce,
};
use world_id_test_utils::embedding_similarity::{EmbeddingSimilarityFixture, image_hash};

fn zk_artifact_source() -> Arc<dyn ZkArtifactSource> {
    Arc::new(world_id_core::artifacts::embedded::EmbeddedZkArtifacts.cached())
}

fn init_test_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time after epoch")
        .as_secs()
}

/// The Flamingo Verifier's result for one attempt at `proof_request`, comparing the Credential
/// image of `credential_image_hash`, a live capture and the challenge under the WIP-202 entry
/// layout (§4.5.1), in a pipeline of `pipeline_type`.
fn flamingo_result(
    proof_request: &ProofRequest,
    credential_image_hash: FieldElement,
    pipeline_type: &str,
    challenge_hash: FieldElement,
    billing_nullifier: FieldElement,
) -> Result<FlamingoResult> {
    let verifier_sk = EdDSAPrivateKey::random(&mut rand::thread_rng());
    let nonce_salt = FieldElement::random(&mut rand::thread_rng());
    let claims = FlamingoClaims {
        now: u32::try_from(now_secs())?,
        entry_hashes: [
            credential_image_hash,
            image_hash(b"live capture"),
            challenge_hash,
            FieldElement::ZERO,
        ],
        aud: proof_request.rp_id.into(),
        nonce: flamingo_nonce(proof_request.nonce, nonce_salt),
        aat: None,
        engine_config_hash: engine_config_hash(&[0xE7; 32], 1),
        pipeline_type: pipeline_type_hash(pipeline_type),
        strictness: 2,
        billing_nullifier,
    };
    // Through the CWT encoding, as the token reaches the Authenticator.
    let token = FlamingoToken::sign(claims, &verifier_sk)?.to_cwt()?;
    Ok(FlamingoResult {
        token: FlamingoToken::from_cwt(&token)?,
        verifier_key: verifier_sk.public(),
        signing_key_attestation: Bytes::from(verifier_sk.public().to_compressed_bytes()?.to_vec()),
        nonce_salt,
        commitments: PayloadCommitments {
            entry_hashes: claims.entry_hashes,
            pipeline_type: claims.pipeline_type,
            strictness: claims.strictness,
            engine_config_hash: claims.engine_config_hash,
        },
    })
}

/// Stands in for the Nitro check: the attestation is the attested key itself.
#[derive(Clone)]
struct StubAttestation;

impl FlamingoAttestationVerifier for StubAttestation {
    fn attested_key(&self, attestation: &[u8]) -> Result<world_id_core::EdDSAPublicKey, String> {
        let key: [u8; 32] = attestation
            .try_into()
            .map_err(|_| "not a key".to_string())?;
        world_id_core::EdDSAPublicKey::from_compressed_bytes(key).map_err(|e| e.to_string())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn e2e_embedding_similarity_proof() -> Result<()> {
    init_test_tracing();
    info!("starting e2e_embedding_similarity_proof");
    let mut rng = rand::thread_rng();
    let fixture = EmbeddingSimilarityFixture::spawn_billed(zk_artifact_source()).await?;
    let EmbeddingSimilarityFixture {
        proof_request,
        credential_image,
        challenge,
        artifacts,
        ..
    } = &fixture;
    let challenge_hash = image_hash(challenge);

    // Unbilled Flamingo result: prove.
    let unbilled = flamingo_result(
        proof_request,
        image_hash(credential_image),
        PIPELINE_TYPE,
        challenge_hash,
        FieldElement::ZERO,
    )?;
    let response = fixture.prove(&unbilled, None).await?;

    // The RP verifies it under WIP-202 §4.9.
    let policy = fixture.policy(StubAttestation, [engine_config_hash(&[0xE7; 32], 1)].into());
    fixture
        .verify(proof_request, &response, None, &policy)
        .await?;

    // Each policy check rejects on its own, before the proof is verified.
    let mut other_engine = policy.clone();
    other_engine.engine_config_hashes = [FieldElement::from(1u64)].into();
    let mut aat_required = policy.clone();
    aat_required.aat.required = true;
    for (policy, expected) in [
        (&other_engine, "EngineNotAccepted"),
        (&aat_required, "AatRequired"),
    ] {
        let err = fixture
            .verify(proof_request, &response, None, policy)
            .await
            .expect_err(expected);
        assert!(format!("{err:?}").starts_with(expected), "{err:?}");
    }
    let mut other_attestation = response.clone();
    other_attestation
        .embedding_similarity
        .as_mut()
        .ok_or_else(|| eyre!("no embedding similarity item"))?
        .signing_key_attestation = Bytes::from(
        EdDSAPrivateKey::random(&mut rng)
            .public()
            .to_compressed_bytes()?
            .to_vec(),
    );
    assert!(matches!(
        fixture
            .verify(proof_request, &other_attestation, None, &policy)
            .await,
        Err(VerifyError::AttestedKeyMismatch)
    ));
    let merkle_root = fixture.merkle_root;
    let valid_root = move |root| async move { Ok::<_, std::io::Error>(root == merkle_root) };
    let issuer_pk = fixture.issuer_key.pk;
    let issuer_schema_id = proof_request.requests[0].issuer_schema_id;
    let trusted_issuer = move |schema, key: world_id_core::EdDSAPublicKey| async move {
        Ok::<_, std::io::Error>(schema == issuer_schema_id && key.pk == issuer_pk)
    };
    let unknown_root = |_| async { Ok::<_, std::io::Error>(false) };
    assert!(matches!(
        verify_embedding_similarity(
            proof_request,
            &response,
            None,
            &policy,
            unknown_root,
            trusted_issuer,
            artifacts.as_ref(),
        )
        .await,
        Err(VerifyError::InvalidRoot(_))
    ));
    let unreachable_registry = |_| async { Err::<bool, _>(std::io::Error::other("registry down")) };
    assert!(matches!(
        verify_embedding_similarity(
            proof_request,
            &response,
            None,
            &policy,
            unreachable_registry,
            trusted_issuer,
            artifacts.as_ref(),
        )
        .await,
        Err(VerifyError::RootCheck(_))
    ));
    let untrusted_issuer = |_, _| async { Ok::<_, std::io::Error>(false) };
    assert!(matches!(
        verify_embedding_similarity(
            proof_request,
            &response,
            None,
            &policy,
            valid_root,
            untrusted_issuer,
            artifacts.as_ref(),
        )
        .await,
        Err(VerifyError::UntrustedIssuerKey)
    ));
    let unreachable_issuer_registry =
        |_, _| async { Err::<bool, _>(std::io::Error::other("registry down")) };
    assert!(matches!(
        verify_embedding_similarity(
            proof_request,
            &response,
            None,
            &policy,
            valid_root,
            unreachable_issuer_registry,
            artifacts.as_ref(),
        )
        .await,
        Err(VerifyError::IssuerCheck(_))
    ));

    // An RP on an async runtime checks items 2-8, then verifies the proof on a blocking thread.
    let check = check_embedding_similarity(
        proof_request,
        &response,
        None,
        &policy,
        valid_root,
        trusted_issuer,
    )
    .await?;
    let blocking_artifacts = Arc::clone(artifacts);
    tokio::task::spawn_blocking(move || check.verify_proof(blocking_artifacts.as_ref())).await??;

    // The proof binds the RP's request: another challenge fails the proof itself.
    let ProofType::EmbeddingSimilarity(params) = &proof_request.proof_type else {
        return Err(eyre!("not an embedding similarity request"));
    };
    let mut other_challenge = proof_request.clone();
    other_challenge.proof_type = ProofType::EmbeddingSimilarity(EmbeddingSimilarityParams {
        challenge_hash: Some(image_hash(b"another frame")),
        return_live_capture: false,
        ..params.clone()
    });
    assert!(matches!(
        fixture
            .verify(&other_challenge, &response, None, &policy)
            .await,
        Err(VerifyError::Proof(_))
    ));

    // After registering, a token carrying the registered `billing_nullifier` proves with the
    // registration's witness (constraint 7).
    let witness = fixture.register_billing().await?;
    let billed = flamingo_result(
        proof_request,
        image_hash(credential_image),
        PIPELINE_TYPE,
        challenge_hash,
        witness.billing_nullifier,
    )?;
    let err = fixture
        .prove(&billed, None)
        .await
        .expect_err("a billed token needs the billing witness");
    assert!(
        matches!(err, AuthenticatorError::BillingWitnessRequired),
        "{err}"
    );
    let response = fixture.prove(&billed, Some(&witness)).await?;
    fixture
        .verify(proof_request, &response, None, &policy)
        .await?;

    info!("e2e_embedding_similarity_proof finished successfully");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn e2e_embedding_similarity_proof_returns_the_live_capture() -> Result<()> {
    init_test_tracing();
    let mut fixture = EmbeddingSimilarityFixture::spawn(zk_artifact_source()).await?;
    let ProofType::EmbeddingSimilarity(params) = &mut fixture.proof_request.proof_type else {
        return Err(eyre!("not an embedding similarity request"));
    };
    params.challenge_hash = None;
    params.return_live_capture = true;
    let proof_request = fixture.proof_request.clone();

    // Without a challenge, the token compares only the thumbnail and the live capture.
    let flamingo = flamingo_result(
        &proof_request,
        image_hash(&fixture.credential_image),
        PIPELINE_TYPE,
        FieldElement::ZERO,
        FieldElement::ZERO,
    )?;
    let response = fixture.prove(&flamingo, None).await?;
    let disclosed = response
        .embedding_similarity
        .as_ref()
        .ok_or_else(|| eyre!("no embedding similarity item"))?
        .proof
        .disclosed_live_capture_hash;
    assert_eq!(disclosed, image_hash(b"live capture"));

    let policy = fixture.policy(StubAttestation, [engine_config_hash(&[0xE7; 32], 1)].into());
    fixture
        .verify(&proof_request, &response, Some(b"live capture"), &policy)
        .await?;
    assert!(matches!(
        fixture
            .verify(&proof_request, &response, None, &policy)
            .await,
        Err(VerifyError::LiveCaptureMissing)
    ));
    assert!(matches!(
        fixture
            .verify(&proof_request, &response, Some(b"another capture"), &policy)
            .await,
        Err(VerifyError::LiveCaptureMismatch)
    ));

    // The disclosed hash is a public input: a proof claiming another one fails.
    let mut other_hash = response.clone();
    other_hash
        .embedding_similarity
        .as_mut()
        .ok_or_else(|| eyre!("no embedding similarity item"))?
        .proof
        .disclosed_live_capture_hash = image_hash(b"another capture");
    assert!(matches!(
        fixture
            .verify(
                &proof_request,
                &other_hash,
                Some(b"another capture"),
                &policy
            )
            .await,
        Err(VerifyError::Proof(_))
    ));
    Ok(())
}

/// A Selfie Check Credential proves against a token of its own pipeline type over the `#hvar` of
/// its face image, and verifies only for a request that names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn e2e_selfie_check_embedding_similarity_proof() -> Result<()> {
    init_test_tracing();
    let fixture = EmbeddingSimilarityFixture::spawn_selfie_check(zk_artifact_source()).await?;
    let proof_request = &fixture.proof_request;
    let challenge_hash = image_hash(&fixture.challenge);
    let face_image_hash = hash_bytes_unlabeled(&fixture.credential_image)?;
    let policy = fixture.policy(StubAttestation, [engine_config_hash(&[0xE7; 32], 1)].into());

    // A token of the PoH pipeline type does not answer a Selfie Check request.
    let poh_type = flamingo_result(
        proof_request,
        face_image_hash,
        PIPELINE_TYPE,
        challenge_hash,
        FieldElement::ZERO,
    )?;
    assert!(matches!(
        fixture.prove(&poh_type, None).await,
        Err(AuthenticatorError::FlamingoTokenMismatch("pipeline_type"))
    ));

    let flamingo = flamingo_result(
        proof_request,
        face_image_hash,
        FACE_PIPELINE_TYPE,
        challenge_hash,
        FieldElement::ZERO,
    )?;
    let response = fixture.prove(&flamingo, None).await?;
    fixture
        .verify(proof_request, &response, None, &policy)
        .await?;

    // The same proof does not answer a request that names the PoH Credential.
    let mut poh_request = proof_request.clone();
    poh_request.requests[0].issuer_schema_id = POH_ISSUER_SCHEMA_ID;
    assert!(matches!(
        fixture.verify(&poh_request, &response, None, &policy).await,
        Err(VerifyError::Response(
            ValidationError::IssuerSchemaIdMismatch {
                expected: POH_ISSUER_SCHEMA_ID,
                got: SELFIE_CHECK_ISSUER_SCHEMA_ID,
            }
        ))
    ));

    // Relabeling the result as PoH does not help: the proof is bound to its schema.
    let mut relabeled = response.clone();
    relabeled
        .embedding_similarity
        .as_mut()
        .ok_or_else(|| eyre!("no embedding similarity item"))?
        .issuer_schema_id = POH_ISSUER_SCHEMA_ID;
    let err = fixture
        .verify(&poh_request, &relabeled, None, &policy)
        .await
        .expect_err("a relabeled Selfie Check proof must not verify");
    assert!(
        matches!(err, VerifyError::Proof(_) | VerifyError::UntrustedIssuerKey),
        "{err:?}"
    );
    Ok(())
}
