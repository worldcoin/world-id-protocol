#![allow(clippy::large_futures, reason = "Is ok in tests")]
#![allow(clippy::cast_sign_loss, reason = "Is ok in tests")]

use std::{sync::Arc, time::Duration};

use alloy::{
    primitives::{Address, Bytes, U256},
    providers::mock::Asserter,
    signers::{SignerSync as _, local::LocalSigner},
};
use ark_ff::PrimeField as _;
use taceo_oprf::types::api::{OprfRequest, OprfRequestAuthenticator};
use tokio::sync::Semaphore;
use uuid::Uuid;
use world_id_primitives::{
    FieldElement, OprfPrefix, OprfPrefixedFieldElement as _,
    billing::{self, BillingContext},
    oprf::{
        BillingOprfRequestAuthProveKit, NullifierOprfRequestAuthProveKit,
        NullifierOprfRequestAuthV1, RpAuth, RpSignatureVerification,
        SessionOprfRequestAuthProveKit, SessionSignedAction, error_codes,
    },
    rp::RpId,
};

use crate::{
    auth::{
        merkle_watcher::MerkleWatcher,
        nonce_history::NonceHistory,
        rp_module::{
            BillingRpModuleAuthProveKit, NullifierRpModuleAuthProveKit, RpAccountType,
            RpModuleAuth, RpModuleAuthArgs, RpModuleError, SessionRpModuleAuthProveKit, wip101,
            wip101::Wip101Error,
        },
        rp_registry_watcher::RpRegistryWatcher,
        tests::{
            AuthModulesTestSetup, OprfRequestAuthTestSetup, SetupKind, TEST_BILLING_CHAIN_ID,
            TEST_BILLING_CONTRACT, query_proof_verifier,
        },
    },
    config::{BillingContractConfig, WatcherCacheConfig},
};

pub(crate) struct RpModuleTestSetup {
    pub(crate) setup: OprfRequestAuthTestSetup,
    pub(crate) request_authenticator: RpModuleAuth,
    pub(crate) request: OprfRequest<NullifierOprfRequestAuthV1>,
}

impl RpModuleTestSetup {
    pub(crate) async fn new_session() -> eyre::Result<Self> {
        Self::new_unbound_session_with_fe_type(OprfPrefix::SessionOprfSeed).await
    }

    /// Constructs a valid session test setup with the given session type.
    pub(crate) async fn new_unbound_session_with_fe_type(
        session_type: OprfPrefix,
    ) -> eyre::Result<Self> {
        let mut rng = rand::thread_rng();
        let infra = AuthModulesTestSetup::new(SetupKind::RpModule).await?;

        let request_authenticator = RpModuleAuth::new_session(infra.rp_module_args());

        // Session action must have the correct prefix byte (0x01 or 0x02)
        let session_action = FieldElement::random_with_prefix(&mut rng, session_type);
        let bundle = infra
            .setup
            .generate_query_proof(session_action, infra.setup.rp_fixture.world_rp_id.into())?;

        // Session RP signature does NOT include the action therefore we cannot use the rp_fixture
        let rp_signer = LocalSigner::from_signing_key(infra.setup.rp_fixture.signing_key.clone());
        let msg = world_id_primitives::rp::compute_rp_signature_msg(
            infra.setup.rp_fixture.nonce,
            infra.setup.rp_fixture.current_timestamp,
            infra.setup.rp_fixture.expiration_timestamp,
            None,
        );
        let signature = rp_signer.sign_message_sync(&msg).expect("can sign");

        let auth = NullifierOprfRequestAuthV1 {
            proof: bundle.proof,
            action: *session_action,
            nonce: bundle.nonce,
            merkle_root: *infra.setup.merkle_inclusion_proof.root,
            created_at: infra.setup.rp_fixture.current_timestamp,
            expires_at: infra.setup.rp_fixture.expiration_timestamp,
            signature: Some(signature),
            rp_id: infra.setup.rp_fixture.world_rp_id,
            wip101_data: None,
            rp_signature_verification: None,
        };

        Ok(Self {
            setup: infra.setup,
            request_authenticator,
            request: OprfRequest {
                request_id: Uuid::new_v4(),
                blinded_query: bundle.blinded_query,
                auth,
            },
        })
    }

    /// Constructs a valid session-seed test setup whose RP signature covers the
    /// fixture's uniqueness action, carried as RP signature verification data
    /// (create-and-bind).
    pub(crate) async fn new_bound_session_seed() -> eyre::Result<Self> {
        let mut rng = rand::thread_rng();
        let infra = AuthModulesTestSetup::new(SetupKind::RpModule).await?;

        let request_authenticator = RpModuleAuth::new_session(infra.rp_module_args());

        let session_action =
            FieldElement::random_with_prefix(&mut rng, OprfPrefix::SessionOprfSeed);
        let bundle = infra
            .setup
            .generate_query_proof(session_action, infra.setup.rp_fixture.world_rp_id.into())?;

        // The fixture signature is computed over the action-inclusive message, matching
        // the verification data below.
        let auth = NullifierOprfRequestAuthV1 {
            proof: bundle.proof,
            action: *session_action,
            nonce: bundle.nonce,
            merkle_root: *infra.setup.merkle_inclusion_proof.root,
            created_at: infra.setup.rp_fixture.current_timestamp,
            expires_at: infra.setup.rp_fixture.expiration_timestamp,
            signature: Some(infra.setup.rp_fixture.signature),
            rp_id: infra.setup.rp_fixture.world_rp_id,
            wip101_data: None,
            rp_signature_verification: Some(RpSignatureVerification::UniquenessAction {
                action: infra.setup.rp_fixture.action.into(),
            }),
        };

        Ok(Self {
            setup: infra.setup,
            request_authenticator,
            request: OprfRequest {
                request_id: Uuid::new_v4(),
                blinded_query: bundle.blinded_query,
                auth,
            },
        })
    }

    async fn new_uniqueness() -> eyre::Result<Self> {
        let infra = AuthModulesTestSetup::new(SetupKind::RpModule).await?;
        let request_authenticator = RpModuleAuth::new_uniqueness(infra.rp_module_args());
        let request = uniqueness_request(&infra)?;
        Ok(Self {
            setup: infra.setup,
            request_authenticator,
            request,
        })
    }

    /// Constructs a valid billing query (WIP-107 §4.5): a uniqueness-module query for the
    /// `billingAction` of the current period, whose RP signature covers an action with MSB `0x03`
    /// carried as verification data.
    async fn new_billing() -> eyre::Result<Self> {
        let infra = AuthModulesTestSetup::new(SetupKind::RpModule).await?;
        let request_authenticator = RpModuleAuth::new_uniqueness(infra.rp_module_args());
        let request = billing_request(&infra)?;
        Ok(Self {
            setup: infra.setup,
            request_authenticator,
            request,
        })
    }

    /// Replaces the billing verification data with `f` applied to its signed action and scope.
    fn edit_billing(&mut self, f: impl FnOnce(&mut FieldElement, &mut BillingContext)) {
        let Some(RpSignatureVerification::Billing { action, scope }) =
            &mut self.request.auth.rp_signature_verification
        else {
            panic!("not a billing query");
        };
        f(action, scope);
    }

    /// Authenticates the request and asserts it succeeds with the fixture's OPRF key id.
    async fn assert_auth_ok(&self) -> eyre::Result<()> {
        let oprf_key_id = self
            .request_authenticator
            .authenticate(&self.request)
            .await
            .expect("should succeed");
        assert_eq!(self.setup.rp_fixture.oprf_key_id, oprf_key_id);
        Ok(())
    }

    /// Authenticates the request and asserts it fails with the given code and message.
    async fn assert_auth_err(&self, code: u16, msg: &str) -> eyre::Result<()> {
        let auth_error = self
            .request_authenticator
            .authenticate(&self.request)
            .await
            .expect_err("should fail");
        assert_eq!(auth_error.code(), code);
        assert_eq!(auth_error.message(), msg);
        Ok(())
    }
}

// ── Local test helpers ───────────────────────────────────────────────────

/// Random field element whose big-endian MSB is forced to `msb`
/// (used to build actions with a specific prefix byte).
fn action_with_msb(msb: u8) -> ark_babyjubjub::Fq {
    let mut bytes = rand::random::<[u8; 32]>();
    bytes[0] = msb;
    ark_babyjubjub::Fq::from_be_bytes_mod_order(&bytes)
}

/// The fixture RP's signature over a uniqueness query for `action`.
fn rp_signature_over_action(
    setup: &OprfRequestAuthTestSetup,
    nonce: ark_babyjubjub::Fq,
    created_at: u64,
    expires_at: u64,
    action: ark_babyjubjub::Fq,
) -> alloy::signers::Signature {
    let rp_signer = LocalSigner::from_signing_key(setup.rp_fixture.signing_key.clone());
    let msg = world_id_primitives::rp::compute_rp_signature_msg(
        nonce,
        created_at,
        expires_at,
        Some(action),
    );
    rp_signer.sign_message_sync(&msg).expect("can sign")
}

/// A valid uniqueness query for the fixture's action (MSB `0x00`), signed over that action.
fn uniqueness_request(
    infra: &AuthModulesTestSetup,
) -> eyre::Result<OprfRequest<NullifierOprfRequestAuthV1>> {
    let bundle = infra.setup.generate_query_proof(
        infra.setup.rp_fixture.action.into(),
        infra.setup.rp_fixture.world_rp_id.into(),
    )?;
    Ok(OprfRequest {
        request_id: Uuid::new_v4(),
        blinded_query: bundle.blinded_query,
        auth: NullifierOprfRequestAuthV1 {
            proof: bundle.proof,
            action: infra.setup.rp_fixture.action,
            nonce: bundle.nonce,
            merkle_root: *infra.setup.merkle_inclusion_proof.root,
            created_at: infra.setup.rp_fixture.current_timestamp,
            expires_at: infra.setup.rp_fixture.expiration_timestamp,
            signature: Some(infra.setup.rp_fixture.signature),
            rp_id: infra.setup.rp_fixture.world_rp_id,
            wip101_data: None,
            rp_signature_verification: None,
        },
    })
}

/// A valid billing query for the current period, signed by the fixture RP over an action with
/// MSB `0x03` and the fixture nonce.
fn billing_request(
    infra: &AuthModulesTestSetup,
) -> eyre::Result<OprfRequest<NullifierOprfRequestAuthV1>> {
    let rp_id = infra.setup.rp_fixture.world_rp_id;
    let scope = BillingContext {
        chain_id: U256::from(TEST_BILLING_CHAIN_ID),
        billing_contract: TEST_BILLING_CONTRACT,
        rp_id,
        period_start: billing::period_start(chrono::Utc::now().timestamp().try_into()?)?,
    };
    let billing_action = scope.billing_action();
    let bundle = infra
        .setup
        .generate_query_proof(billing_action, rp_id.into())?;

    let signed_action = action_with_msb(OprfPrefix::EmbeddingSimilarity as u8);
    let created_at = infra.setup.rp_fixture.current_timestamp;
    let expires_at = infra.setup.rp_fixture.expiration_timestamp;
    let rp_signer = LocalSigner::from_signing_key(infra.setup.rp_fixture.signing_key.clone());
    let msg = world_id_primitives::rp::compute_rp_signature_msg(
        bundle.nonce,
        created_at,
        expires_at,
        Some(signed_action),
    );
    let signature = rp_signer.sign_message_sync(&msg).expect("can sign");

    let auth = NullifierOprfRequestAuthV1 {
        proof: bundle.proof,
        action: *billing_action,
        nonce: bundle.nonce,
        merkle_root: *infra.setup.merkle_inclusion_proof.root,
        created_at,
        expires_at,
        signature: Some(signature),
        rp_id,
        wip101_data: None,
        rp_signature_verification: Some(RpSignatureVerification::Billing {
            action: signed_action.into(),
            scope,
        }),
    };

    Ok(OprfRequest {
        request_id: Uuid::new_v4(),
        blinded_query: bundle.blinded_query,
        auth,
    })
}

// ── Shared test helpers ──────────────────────────────────────────────────

async fn check_success(setup: RpModuleTestSetup) -> eyre::Result<()> {
    setup.assert_auth_ok().await
}

// ── Session tests ────────────────────────────────────────────────────────
//
// Each check below is run once against a session authenticator. The checked
// code paths are variant-agnostic; the uniqueness happy path and the
// variant-specific action rules are covered by the standalone tests below.

#[tokio::test]
async fn test_session_success() -> eyre::Result<()> {
    check_success(RpModuleTestSetup::new_session().await?).await
}

#[tokio::test]
async fn test_session_expired_timestamp() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.created_at -= setup
        .request_authenticator
        .created_at_max_difference
        .num_seconds() as u64
        + 100;
    setup
        .assert_auth_err(error_codes::CREATED_AT_TOO_OLD, "created_at too old")
        .await
}

#[tokio::test]
async fn test_session_future_timestamp() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.created_at += setup
        .request_authenticator
        .created_at_max_difference
        .num_seconds() as u64
        + 100;
    setup
        .assert_auth_err(
            error_codes::CREATED_AT_TOO_FAR_IN_FUTURE,
            "created_at too far in future",
        )
        .await
}

#[tokio::test]
async fn test_session_expires_at_too_far() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.expires_at += setup
        .request_authenticator
        .expires_at_max_difference
        .num_seconds() as u64;
    setup
        .assert_auth_err(
            error_codes::EXPIRES_AT_TOO_FAR_IN_FUTURE,
            "expires_at too far in the future",
        )
        .await
}

#[tokio::test]
async fn test_session_timestamp_zero() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.created_at = 0;
    setup
        .assert_auth_err(error_codes::CREATED_AT_TOO_OLD, "created_at too old")
        .await
}

#[tokio::test]
async fn test_session_invalid_timestamp() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.created_at = u64::MAX;
    setup
        .assert_auth_err(
            error_codes::INVALID_TIMESTAMP,
            "cannot parse timestamp on request",
        )
        .await
}

#[tokio::test]
async fn test_session_invalid_query_proof() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.proof.pi_a = rand::random();
    setup
        .assert_auth_err(
            error_codes::INVALID_QUERY_PROOF,
            "cannot verify query proof",
        )
        .await
}

#[tokio::test]
async fn test_session_tampered_blinded_query() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.blinded_query = rand::random();
    setup
        .assert_auth_err(
            error_codes::INVALID_QUERY_PROOF,
            "cannot verify query proof",
        )
        .await
}

/// The RP signs another uniqueness action, so only the query proof can reject the request.
#[tokio::test]
async fn test_uniqueness_tampered_action() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_uniqueness().await?;
    let auth = &setup.request.auth;
    let action = action_with_msb(OprfPrefix::Uniqueness as u8);
    let signature = rp_signature_over_action(
        &setup.setup,
        auth.nonce,
        auth.created_at,
        auth.expires_at,
        action,
    );
    setup.request.auth.action = action;
    setup.request.auth.signature = Some(signature);
    setup
        .assert_auth_err(
            error_codes::INVALID_QUERY_PROOF,
            "cannot verify query proof",
        )
        .await
}

#[tokio::test]
async fn test_session_invalid_merkle_root() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.merkle_root = rand::random();
    setup
        .assert_auth_err(error_codes::INVALID_MERKLE_ROOT, "invalid merkle root")
        .await
}

#[tokio::test]
async fn test_session_invalid_rp_id() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.rp_id = RpId::new(rand::random());
    setup
        .assert_auth_err(error_codes::UNKNOWN_RP, "unknown RP")
        .await
}

#[tokio::test]
async fn test_session_invalid_signer() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.nonce = rand::random();
    setup
        .assert_auth_err(
            error_codes::INVALID_RP_SIGNATURE,
            "signature from RP cannot be verified",
        )
        .await
}

#[tokio::test]
async fn test_session_corrupt_signature() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    // r=0, s=0 produces an unrecoverable signature, triggering CorruptSignature (not InvalidSignature)
    setup.request.auth.signature = Some(alloy::primitives::Signature::new(
        alloy::primitives::U256::ZERO,
        alloy::primitives::U256::ZERO,
        false,
    ));
    setup
        .assert_auth_err(
            error_codes::INVALID_RP_SIGNATURE,
            "signature from RP cannot be verified",
        )
        .await
}

#[tokio::test]
async fn test_session_tampered_expiration_timestamp() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.expires_at += 1;
    setup
        .assert_auth_err(
            error_codes::INVALID_RP_SIGNATURE,
            "signature from RP cannot be verified",
        )
        .await
}

#[tokio::test]
async fn test_session_expired_rp_signature() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.expires_at = 0;
    setup
        .assert_auth_err(error_codes::RP_SIGNATURE_EXPIRED, "RP signature expired")
        .await
}

#[tokio::test]
async fn test_session_missing_signature_eoa() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    // The signer is an EOA (default setup). Setting signature to None should fail.
    setup.request.auth.signature = None;
    setup
        .assert_auth_err(
            error_codes::RP_SIGNATURE_MISSING,
            "RP signature missing but signer is an EOA",
        )
        .await
}

#[tokio::test]
async fn test_session_replay() -> eyre::Result<()> {
    let setup = RpModuleTestSetup::new_session().await?;
    setup
        .request_authenticator
        .authenticate(&setup.request)
        .await?;
    setup
        .assert_auth_err(error_codes::DUPLICATE_NONCE, "signature nonce already used")
        .await
}

#[tokio::test]
async fn test_session_inactive_rp() -> eyre::Result<()> {
    let setup = RpModuleTestSetup::new_session().await?;
    let rp_fixture = setup.setup.rp_fixture.clone();
    let deployer = setup.setup.anvil.signer(0)?;
    let rp_signer = LocalSigner::from_signing_key(rp_fixture.signing_key.clone());
    setup
        .setup
        .anvil
        .update_rp(
            setup.setup.rp_registry,
            deployer,
            rp_signer.clone(),
            rp_fixture.world_rp_id,
            true,
            rp_signer.address(),
            rp_signer.address(),
            "taceo.oprf".to_string(),
        )
        .await?;
    setup
        .assert_auth_err(error_codes::INACTIVE_RP, "inactive RP")
        .await
}

#[tokio::test]
async fn test_session_wip101_aux_data_on_eoa() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    // EOA signer (default). Setting aux data should be rejected before any contract call.
    setup.request.auth.wip101_data = Some(vec![0x01, 0x02, 0x03]);
    setup
        .assert_auth_err(
            error_codes::WIP101_AUX_DATA_ON_EOA,
            "Auxiliary data must be empty with EOA backed signer",
        )
        .await
}

// ── Session-specific tests ───────────────────────────────────────────────

#[tokio::test]
async fn test_session_success_action() -> eyre::Result<()> {
    let setup =
        RpModuleTestSetup::new_unbound_session_with_fe_type(OprfPrefix::SessionAction).await?;
    setup.assert_auth_ok().await
}

#[tokio::test]
async fn test_session_invalid_action_nullifier_prefix() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    // rp_fixture.action has 0x00 prefix, which is valid for uniqueness but NOT for session
    setup.request.auth.action = setup.setup.rp_fixture.action;
    setup
        .assert_auth_err(
            error_codes::INVALID_ACTION_SESSION,
            "invalid action for session proofs",
        )
        .await
}

#[tokio::test]
async fn test_session_invalid_action_random_prefix() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    // MSB = 0x03 is not a valid session prefix
    setup.request.auth.action = action_with_msb(0x03);
    setup
        .assert_auth_err(
            error_codes::INVALID_ACTION_SESSION,
            "invalid action for session proofs",
        )
        .await
}

// ── RP signature verification (create-and-bind) tests ───────────────────
//
// Session-seed queries may carry the RP-signed uniqueness action in
// `rp_signature_verification`. Keep coverage minimal: happy path, one
// signature/field mismatch, prefix validation, and one wrong-context rejection.

#[tokio::test]
async fn test_session_seed_rp_signature_verification_success() -> eyre::Result<()> {
    check_success(RpModuleTestSetup::new_bound_session_seed().await?).await
}

#[tokio::test]
async fn test_session_seed_rp_signature_verification_missing_field() -> eyre::Result<()> {
    // Old-node simulation: the signature covers the action, but the field is absent,
    // so the node reconstructs the action-less message. Must fail closed.
    let mut setup = RpModuleTestSetup::new_bound_session_seed().await?;
    setup.request.auth.rp_signature_verification = None;
    setup
        .assert_auth_err(
            error_codes::INVALID_RP_SIGNATURE,
            "signature from RP cannot be verified",
        )
        .await
}

/// A session-seed query of an embedding similarity request: the RP signed an action with
/// MSB 0x03, which the query carries as verification data.
async fn embedding_similarity_session_seed() -> eyre::Result<(RpModuleTestSetup, ark_babyjubjub::Fq)>
{
    let mut setup = RpModuleTestSetup::new_bound_session_seed().await?;
    let action = action_with_msb(OprfPrefix::EmbeddingSimilarity as u8);
    let rp_signer = LocalSigner::from_signing_key(setup.setup.rp_fixture.signing_key.clone());
    let msg = world_id_primitives::rp::compute_rp_signature_msg(
        setup.request.auth.nonce,
        setup.request.auth.created_at,
        setup.request.auth.expires_at,
        Some(action),
    );
    setup.request.auth.signature = Some(rp_signer.sign_message_sync(&msg).expect("can sign"));
    setup.request.auth.rp_signature_verification =
        Some(RpSignatureVerification::EmbeddingSimilarityAction {
            action: action.into(),
        });
    Ok((setup, action))
}

#[tokio::test]
async fn test_session_seed_embedding_similarity_action_success() -> eyre::Result<()> {
    check_success(embedding_similarity_session_seed().await?.0).await
}

#[tokio::test]
async fn test_session_seed_embedding_similarity_action_must_carry_its_prefix() -> eyre::Result<()> {
    // A uniqueness action cannot be passed off as an embedding similarity one, nor the reverse.
    let (mut setup, _) = embedding_similarity_session_seed().await?;
    setup.request.auth.rp_signature_verification =
        Some(RpSignatureVerification::EmbeddingSimilarityAction {
            action: action_with_msb(0x00).into(),
        });
    setup
        .assert_auth_err(
            error_codes::INVALID_RP_SIGNATURE_VERIFICATION,
            "Invalid RP signature verification data",
        )
        .await?;

    let (mut setup, action) = embedding_similarity_session_seed().await?;
    setup.request.auth.rp_signature_verification =
        Some(RpSignatureVerification::UniquenessAction {
            action: action.into(),
        });
    setup
        .assert_auth_err(
            error_codes::INVALID_RP_SIGNATURE_VERIFICATION,
            "Invalid RP signature verification data",
        )
        .await
}

#[tokio::test]
async fn test_uniqueness_rejects_embedding_similarity_action() -> eyre::Result<()> {
    // The nullifier module takes only uniqueness actions, so an action with MSB 0x03 cannot
    // authorize a Uniqueness Proof.
    let mut setup = RpModuleTestSetup::new_uniqueness().await?;
    setup.request.auth.action = action_with_msb(OprfPrefix::EmbeddingSimilarity as u8);
    setup
        .assert_auth_err(
            error_codes::INVALID_ACTION_NULLIFIER,
            "invalid action for nullifier",
        )
        .await
}

#[tokio::test]
async fn test_session_seed_rp_signature_verification_invalid_prefix() -> eyre::Result<()> {
    // A signed action must be a nullifier action (MSB 0x00); session prefixes are invalid.
    let mut setup = RpModuleTestSetup::new_bound_session_seed().await?;
    setup.request.auth.rp_signature_verification =
        Some(RpSignatureVerification::UniquenessAction {
            action: action_with_msb(0x01).into(),
        });
    setup
        .assert_auth_err(
            error_codes::INVALID_RP_SIGNATURE_VERIFICATION,
            "Invalid RP signature verification data",
        )
        .await
}

#[tokio::test]
async fn test_uniqueness_rejects_rp_signature_verification() -> eyre::Result<()> {
    // Verification data is only valid on the session module.
    let mut setup = RpModuleTestSetup::new_uniqueness().await?;
    setup.request.auth.rp_signature_verification =
        Some(RpSignatureVerification::UniquenessAction {
            action: setup.setup.rp_fixture.action.into(),
        });
    setup
        .assert_auth_err(
            error_codes::INVALID_RP_SIGNATURE_VERIFICATION,
            "Invalid RP signature verification data",
        )
        .await
}

// ── Uniqueness-specific tests ────────────────────────────────────────────

#[tokio::test]
async fn test_uniqueness_success() -> eyre::Result<()> {
    check_success(RpModuleTestSetup::new_uniqueness().await?).await
}

#[tokio::test]
async fn test_uniqueness_invalid_action() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_uniqueness().await?;
    // MSB = 0x01 is a session prefix, which is invalid for uniqueness
    setup.request.auth.action = action_with_msb(0x01);
    setup
        .assert_auth_err(
            error_codes::INVALID_ACTION_NULLIFIER,
            "invalid action for nullifier",
        )
        .await
}

#[tokio::test]
async fn test_uniqueness_invalid_action_session_prefix() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_uniqueness().await?;
    // MSB = 0x02 is the session Action prefix, invalid for uniqueness
    setup.request.auth.action = action_with_msb(0x02);
    setup
        .assert_auth_err(
            error_codes::INVALID_ACTION_NULLIFIER,
            "invalid action for nullifier",
        )
        .await
}

// ── Billing query tests (WIP-107 §4.5) ───────────────────────────────────

const INVALID_BILLING_QUERY: &str = "invalid billing query";

#[tokio::test]
async fn test_billing_success() -> eyre::Result<()> {
    check_success(RpModuleTestSetup::new_billing().await?).await
}

#[tokio::test]
async fn test_billing_replay() -> eyre::Result<()> {
    let setup = RpModuleTestSetup::new_billing().await?;
    setup.assert_auth_ok().await?;
    setup
        .assert_auth_err(error_codes::DUPLICATE_NONCE, "signature nonce already used")
        .await
}

#[tokio::test]
async fn test_billing_nonce_scope_is_separate_from_uniqueness() -> eyre::Result<()> {
    // One RP request authorizes one application query and one billing query, each once.
    let infra = AuthModulesTestSetup::new(SetupKind::RpModule).await?;
    let authenticator = RpModuleAuth::new_uniqueness(infra.rp_module_args());
    let uniqueness = uniqueness_request(&infra)?;
    let billing = billing_request(&infra)?;
    assert_eq!(uniqueness.auth.nonce, billing.auth.nonce);

    authenticator
        .authenticate(&uniqueness)
        .await
        .expect("uniqueness query");
    authenticator
        .authenticate(&billing)
        .await
        .expect("billing query");
    for request in [&uniqueness, &billing] {
        let error = authenticator
            .authenticate(request)
            .await
            .expect_err("replay");
        assert_eq!(error.code(), error_codes::DUPLICATE_NONCE);
    }
    Ok(())
}

#[tokio::test]
async fn test_billing_disabled_without_billing_contract() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_billing().await?;
    setup.request_authenticator.billing = None;
    setup
        .assert_auth_err(
            error_codes::BILLING_QUERIES_DISABLED,
            "billing queries are disabled on this node",
        )
        .await
}

#[tokio::test]
async fn test_billing_signed_action_must_be_embedding_similarity() -> eyre::Result<()> {
    // A Uniqueness Proof request's signature cannot authorize a billing query.
    let mut setup = RpModuleTestSetup::new_billing().await?;
    setup.edit_billing(|action, _| *action = action_with_msb(0x00).into());
    setup
        .assert_auth_err(error_codes::INVALID_BILLING_QUERY, INVALID_BILLING_QUERY)
        .await
}

#[tokio::test]
async fn test_billing_action_must_be_the_billing_action_of_scope() -> eyre::Result<()> {
    // A billing signature must not authorize any other uniqueness action.
    let mut setup = RpModuleTestSetup::new_billing().await?;
    setup.request.auth.action = action_with_msb(0x00);
    setup
        .assert_auth_err(error_codes::INVALID_BILLING_QUERY, INVALID_BILLING_QUERY)
        .await
}

#[tokio::test]
async fn test_billing_signature_covers_the_signed_action() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_billing().await?;
    setup.edit_billing(|action, _| {
        *action = action_with_msb(OprfPrefix::EmbeddingSimilarity as u8).into();
    });
    setup
        .assert_auth_err(
            error_codes::INVALID_RP_SIGNATURE,
            "signature from RP cannot be verified",
        )
        .await
}

#[tokio::test]
async fn test_session_seed_rejects_billing_verification() -> eyre::Result<()> {
    let (mut setup, action) = embedding_similarity_session_seed().await?;
    setup.request.auth.rp_signature_verification = Some(RpSignatureVerification::Billing {
        action: action.into(),
        scope: BillingContext {
            chain_id: U256::from(TEST_BILLING_CHAIN_ID),
            billing_contract: TEST_BILLING_CONTRACT,
            rp_id: setup.request.auth.rp_id,
            period_start: billing::period_start(chrono::Utc::now().timestamp().try_into()?)?,
        },
    });
    setup
        .assert_auth_err(
            error_codes::INVALID_RP_SIGNATURE_VERIFICATION,
            "Invalid RP signature verification data",
        )
        .await
}

// ── Billing query checks at a fixed time ─────────────────────────────────

/// Midnight Anywhere on Earth on 1 November 2026, a canonical period start.
const NOVEMBER_2026: u64 = 1_793_534_400;
/// Midnight Anywhere on Earth on 1 December 2026, the next period start.
const DECEMBER_2026: u64 = NOVEMBER_2026 + 30 * 24 * 60 * 60;
const BILLED_RP: u64 = 7;

fn billing_auth() -> RpModuleAuth {
    let mut auth = mock_session_auth(Asserter::new().into());
    auth.billing = Some(BillingContractConfig::new(
        TEST_BILLING_CHAIN_ID,
        TEST_BILLING_CONTRACT,
    ));
    auth
}

fn billing_scope(period_start: u64) -> BillingContext {
    BillingContext {
        chain_id: U256::from(TEST_BILLING_CHAIN_ID),
        billing_contract: TEST_BILLING_CONTRACT,
        rp_id: RpId::new(BILLED_RP),
        period_start,
    }
}

/// Checks a billing query for `scope` at `now`, for its own `billingAction`, so that only the
/// check under test can fail.
fn check_billing(
    auth: &RpModuleAuth,
    scope: &BillingContext,
    now: u64,
) -> Result<(), RpModuleError> {
    auth.check_billing_query(
        scope.billing_action(),
        action_with_msb(OprfPrefix::EmbeddingSimilarity as u8).into(),
        scope,
        RpId::new(BILLED_RP),
        now,
    )
}

#[track_caller]
fn assert_invalid_billing(result: Result<(), RpModuleError>, expected: &str) {
    match result {
        Err(RpModuleError::InvalidBillingQuery { context }) => assert_eq!(context, expected),
        other => panic!("expected InvalidBillingQuery({expected}), got {other:?}"),
    }
}

const INACTIVE_PERIOD: &str = "period_start is not a canonical period active now";

#[tokio::test]
async fn test_billing_check_accepts_the_current_period() {
    let scope = billing_scope(NOVEMBER_2026);
    for now in [
        NOVEMBER_2026,
        NOVEMBER_2026 + 10 * 24 * 60 * 60,
        DECEMBER_2026 - 1,
    ] {
        check_billing(&billing_auth(), &scope, now).expect("current period is active");
    }
}

#[tokio::test]
async fn test_billing_check_accepts_the_next_period_during_the_overlap() {
    let scope = billing_scope(DECEMBER_2026);
    for now in [DECEMBER_2026 - billing::PERIOD_OVERLAP, DECEMBER_2026 - 1] {
        check_billing(&billing_auth(), &scope, now).expect("next period is active");
    }
    let before_overlap = DECEMBER_2026 - billing::PERIOD_OVERLAP - 1;
    assert_invalid_billing(
        check_billing(&billing_auth(), &scope, before_overlap),
        INACTIVE_PERIOD,
    );
}

#[tokio::test]
async fn test_billing_check_rejects_an_ended_period() {
    assert_invalid_billing(
        check_billing(
            &billing_auth(),
            &billing_scope(NOVEMBER_2026),
            DECEMBER_2026,
        ),
        INACTIVE_PERIOD,
    );
}

#[tokio::test]
async fn test_billing_check_rejects_a_noncanonical_period() {
    assert_invalid_billing(
        check_billing(
            &billing_auth(),
            &billing_scope(NOVEMBER_2026 + 1),
            NOVEMBER_2026 + 60,
        ),
        INACTIVE_PERIOD,
    );
}

#[tokio::test]
async fn test_billing_check_rejects_another_billing_contract() {
    let now = NOVEMBER_2026 + 60;
    let mut scope = billing_scope(NOVEMBER_2026);
    scope.billing_contract = Address::repeat_byte(0xb2);
    assert_invalid_billing(
        check_billing(&billing_auth(), &scope, now),
        "scope names another Billing Contract",
    );

    let mut scope = billing_scope(NOVEMBER_2026);
    scope.chain_id = U256::from(TEST_BILLING_CHAIN_ID + 1);
    assert_invalid_billing(
        check_billing(&billing_auth(), &scope, now),
        "scope names another Billing Contract",
    );
}

#[tokio::test]
async fn test_billing_check_rejects_another_rp() {
    let mut scope = billing_scope(NOVEMBER_2026);
    scope.rp_id = RpId::new(BILLED_RP + 1);
    assert_invalid_billing(
        check_billing(&billing_auth(), &scope, NOVEMBER_2026 + 60),
        "scope names another RP",
    );
}

#[tokio::test]
async fn test_billing_check_rejects_a_signed_uniqueness_action() {
    let scope = billing_scope(NOVEMBER_2026);
    assert_invalid_billing(
        billing_auth().check_billing_query(
            scope.billing_action(),
            action_with_msb(0x00).into(),
            &scope,
            RpId::new(BILLED_RP),
            NOVEMBER_2026 + 60,
        ),
        "signed action MSB must be 0x03",
    );
}

#[tokio::test]
async fn test_billing_check_rejects_another_action() {
    let scope = billing_scope(NOVEMBER_2026);
    assert_invalid_billing(
        billing_auth().check_billing_query(
            action_with_msb(0x00).into(),
            action_with_msb(OprfPrefix::EmbeddingSimilarity as u8).into(),
            &scope,
            RpId::new(BILLED_RP),
            NOVEMBER_2026 + 60,
        ),
        "action is not the billing action of scope",
    );
}

#[tokio::test]
async fn test_billing_check_requires_a_billing_contract() {
    let mut auth = billing_auth();
    auth.billing = None;
    assert!(matches!(
        check_billing(&auth, &billing_scope(NOVEMBER_2026), NOVEMBER_2026 + 60),
        Err(RpModuleError::BillingQueriesDisabled)
    ));
}

#[test]
fn test_billing_config_rejects_zero_values() {
    BillingContractConfig::new(TEST_BILLING_CHAIN_ID, TEST_BILLING_CONTRACT)
        .validate()
        .expect("nonzero config is valid");
    assert!(
        BillingContractConfig::new(0, TEST_BILLING_CONTRACT)
            .validate()
            .is_err()
    );
    assert!(
        BillingContractConfig::new(TEST_BILLING_CHAIN_ID, Address::ZERO)
            .validate()
            .is_err()
    );
}

const DISPATCH_TIMEOUT: Duration = Duration::from_secs(1);

fn mock_session_auth(rpc_provider: taceo_nodes_common::web3::HttpRpcProvider) -> RpModuleAuth {
    RpModuleAuth::new_session(RpModuleAuthArgs {
        merkle_watcher: MerkleWatcher::init(
            Address::ZERO,
            &rpc_provider,
            WatcherCacheConfig::default(),
        ),
        rp_registry_watcher: RpRegistryWatcher::init(
            Address::ZERO,
            rpc_provider.clone(),
            DISPATCH_TIMEOUT,
            WatcherCacheConfig::default(),
        ),
        nonce_history: NonceHistory::init(Duration::from_secs(60)),
        created_at_max_difference: chrono::Duration::minutes(5),
        expires_at_max_difference: chrono::Duration::minutes(5),
        timeout_external_eth_call: DISPATCH_TIMEOUT,
        wip101_gas_limit: crate::config::WorldOprfNodeConfig::default_wip101_gas_limit(),
        rpc_provider,
        query_proof_verifier: query_proof_verifier(),
        billing: None,
    })
}

fn dispatch_request() -> OprfRequest<NullifierOprfRequestAuthV1> {
    OprfRequest {
        request_id: Uuid::new_v4(),
        blinded_query: ark_babyjubjub::EdwardsAffine::default(),
        auth: wip101::tests::dummy_auth(),
    }
}

#[tokio::test]
async fn test_dispatch_contract_signer_verifies_wip101() {
    let authenticator = mock_session_auth(wip101::tests::provider_with_success(
        &wip101::tests::success_magic_response(),
    ));
    let request = dispatch_request();
    let rp = wip101::tests::relying_party(RpAccountType::Contract);
    authenticator
        .ensure_signature_valid(&rp, request.auth.action, &request)
        .await
        .expect("contract RP with valid WIP101 response should pass");
}

#[tokio::test]
async fn test_dispatch_enforces_wip101_gas_limit() -> eyre::Result<()> {
    use alloy::{primitives::bytes, providers::ext::AnvilApi as _};
    use world_id_test_utils::anvil::TestAnvil;

    let anvil = TestAnvil::spawn()?;
    let mut rp = wip101::tests::relying_party(RpAccountType::Contract);
    rp.signer = Address::repeat_byte(0x42);
    // Return the ABI-encoded WIP-101 magic value (0x35dbc8de) for any input.
    anvil
        .provider()?
        .anvil_set_code(rp.signer, bytes!("6335dbc8de60e01b60005260206000f3"))
        .await?;
    let mut authenticator =
        mock_session_auth(crate::auth::tests::build_http_provider(&anvil.instance));
    let mut request = dispatch_request();
    request.auth.wip101_data = Some(vec![0xab; 1024]);
    authenticator
        .ensure_signature_valid(&rp, request.auth.action, &request)
        .await?;

    // This limit cannot cover the calldata, even for a signer that always succeeds.
    authenticator.wip101_gas_limit = std::num::NonZeroU64::new(30_000).expect("nonzero limit");
    let error = authenticator
        .ensure_signature_valid(&rp, request.auth.action, &request)
        .await
        .expect_err("an over-budget callback must fail without an uncapped retry");
    assert!(
        matches!(error, RpModuleError::Wip101(Wip101Error::Internal(_))),
        "expected Anvil to reject insufficient gas, got {error:?}"
    );
    Ok(())
}

#[tokio::test]
async fn test_dispatch_contract_signer_rejects_rp_signature_verification() {
    let authenticator = mock_session_auth(Asserter::new().into());
    let mut request = dispatch_request();
    request.auth.rp_signature_verification = Some(RpSignatureVerification::UniquenessAction {
        action: action_with_msb(0x00).into(),
    });
    let rp = wip101::tests::relying_party(RpAccountType::Contract);
    let error = authenticator
        .ensure_signature_valid(&rp, request.auth.action, &request)
        .await
        .expect_err("verification data on contract RP must fail");
    assert!(matches!(
        error,
        RpModuleError::InvalidRpSignatureVerification { .. }
    ));
}

#[tokio::test]
async fn test_dispatch_incompatible_wip101_signer() {
    let authenticator = mock_session_auth(Asserter::new().into());
    let request = dispatch_request();
    let rp = wip101::tests::relying_party(RpAccountType::IncompatibleWip101);
    let error = authenticator
        .ensure_signature_valid(&rp, request.auth.action, &request)
        .await
        .expect_err("incompatible WIP101 signer must fail");
    assert!(matches!(
        error,
        RpModuleError::Wip101(Wip101Error::IncompatibleRpSigner)
    ));
}
// ── Cross-module nonce scoping ───────────────────────────────────────────
//
// One RP request can drive queries on both modules under its single nonce. Both
// modules share one node-local nonce history, as node startup wires them, so these
// pass only because each query consumes the nonce in its own scope.

/// A session-seed query under the fixture nonce, carrying `signature` and `verification`.
fn session_seed_request(
    infra: &AuthModulesTestSetup,
    signature: alloy::signers::Signature,
    verification: RpSignatureVerification,
) -> eyre::Result<OprfRequest<NullifierOprfRequestAuthV1>> {
    let seed_action =
        FieldElement::random_with_prefix(&mut rand::thread_rng(), OprfPrefix::SessionOprfSeed);
    let bundle = infra
        .setup
        .generate_query_proof(seed_action, infra.setup.rp_fixture.world_rp_id.into())?;
    Ok(OprfRequest {
        request_id: Uuid::new_v4(),
        blinded_query: bundle.blinded_query,
        auth: NullifierOprfRequestAuthV1 {
            proof: bundle.proof,
            action: *seed_action,
            nonce: bundle.nonce,
            merkle_root: *infra.setup.merkle_inclusion_proof.root,
            created_at: infra.setup.rp_fixture.current_timestamp,
            expires_at: infra.setup.rp_fixture.expiration_timestamp,
            signature: Some(signature),
            rp_id: infra.setup.rp_fixture.world_rp_id,
            wip101_data: None,
            rp_signature_verification: Some(verification),
        },
    })
}

/// Accepts a nullifier-module query and a session-seed query under one nonce, then
/// rejects a replay of each, so the test cannot pass with replay protection off.
async fn assert_one_nonce_across_modules(
    infra: &AuthModulesTestSetup,
    nullifier_query: &OprfRequest<NullifierOprfRequestAuthV1>,
    seed_query: &OprfRequest<NullifierOprfRequestAuthV1>,
) {
    assert_eq!(nullifier_query.auth.nonce, seed_query.auth.nonce);
    // Cloned args hand both modules the same `NonceHistory`.
    let nullifier_auth = RpModuleAuth::new_uniqueness(infra.rp_module_args());
    let session_auth = RpModuleAuth::new_session(infra.rp_module_args());
    let queries = [
        (&nullifier_auth, nullifier_query),
        (&session_auth, seed_query),
    ];

    for (authenticator, request) in queries {
        authenticator
            .authenticate(request)
            .await
            .expect("first use of the nonce in this scope");
    }
    for (authenticator, request) in queries {
        let error = authenticator
            .authenticate(request)
            .await
            .expect_err("replay within the same scope");
        assert_eq!(error.code(), error_codes::DUPLICATE_NONCE);
    }
}

#[tokio::test]
async fn test_create_and_bind_shares_one_nonce_across_modules() -> eyre::Result<()> {
    // Uniqueness nullifier plus session seed, both signed over the uniqueness action.
    let infra = AuthModulesTestSetup::new(SetupKind::RpModule).await?;
    let uniqueness = uniqueness_request(&infra)?;
    let seed = session_seed_request(
        &infra,
        infra.setup.rp_fixture.signature,
        RpSignatureVerification::UniquenessAction {
            action: infra.setup.rp_fixture.action.into(),
        },
    )?;
    assert_one_nonce_across_modules(&infra, &uniqueness, &seed).await;
    Ok(())
}

#[tokio::test]
async fn test_billed_embedding_similarity_shares_one_nonce_across_modules() -> eyre::Result<()> {
    // WIP-107 billing query plus session seed, both signed over one action with MSB 0x03.
    let infra = AuthModulesTestSetup::new(SetupKind::RpModule).await?;
    let billing = billing_request(&infra)?;
    let Some(RpSignatureVerification::Billing { action, .. }) =
        billing.auth.rp_signature_verification
    else {
        panic!("not a billing query");
    };
    let seed = session_seed_request(
        &infra,
        billing.auth.signature.expect("billing query is signed"),
        RpSignatureVerification::EmbeddingSimilarityAction { action },
    )?;
    assert_one_nonce_across_modules(&infra, &billing, &seed).await;
    Ok(())
}

// ── ProveKit modules (ProveKit query proof) ───────────────────────

/// The query of an [`RpModuleTestSetup`] with a `ProveKit` query proof, for the `ProveKit` counterpart `M` of its
/// module.
struct RpModuleTestSetupProveKit<M: OprfRequestAuthenticator> {
    setup: OprfRequestAuthTestSetup,
    request_authenticator: M,
    request: OprfRequest<M::RequestAuth>,
    /// The query of the [`RpModuleTestSetup`], for the module the `ProveKit` one wraps.
    v1_request: OprfRequest<NullifierOprfRequestAuthV1>,
}

impl RpModuleTestSetupProveKit<NullifierRpModuleAuthProveKit> {
    fn nullifier(v1: RpModuleTestSetup) -> eyre::Result<Self> {
        let RpModuleTestSetup {
            setup,
            request_authenticator,
            request: v1_request,
        } = v1;
        let auth = &v1_request.auth;
        let proofs = setup.generate_provekit_query_proof(
            FieldElement::from(auth.action),
            FieldElement::from(auth.rp_id),
        )?;
        assert!(
            auth.rp_signature_verification.is_none(),
            "a `ProveKit` nullifier request carries no RP signature verification data"
        );
        let request = OprfRequest {
            request_id: Uuid::new_v4(),
            blinded_query: proofs.blinded_query,
            auth: NullifierOprfRequestAuthProveKit {
                proof: proofs.proof,
                action: auth.action,
                nonce: auth.nonce,
                merkle_root: auth.merkle_root,
                created_at: auth.created_at,
                expires_at: auth.expires_at,
                rp_id: auth.rp_id,
                rp_auth: rp_auth_provekit(auth),
            },
        };
        Ok(Self {
            setup,
            request_authenticator: NullifierRpModuleAuthProveKit(Arc::new(request_authenticator)),
            request,
            v1_request,
        })
    }
}

impl RpModuleTestSetupProveKit<BillingRpModuleAuthProveKit> {
    fn billing(v1: RpModuleTestSetup) -> eyre::Result<Self> {
        let RpModuleTestSetup {
            setup,
            request_authenticator,
            request: v1_request,
        } = v1;
        let auth = &v1_request.auth;
        let proofs = setup.generate_provekit_query_proof(
            FieldElement::from(auth.action),
            FieldElement::from(auth.rp_id),
        )?;
        let Some(RpSignatureVerification::Billing {
            action: signed_action,
            scope,
        }) = auth.rp_signature_verification
        else {
            panic!("a `ProveKit` billing query needs the V1 billing verification data");
        };
        let request = OprfRequest {
            request_id: Uuid::new_v4(),
            blinded_query: proofs.blinded_query,
            auth: BillingOprfRequestAuthProveKit {
                proof: proofs.proof,
                action: auth.action,
                nonce: auth.nonce,
                merkle_root: auth.merkle_root,
                created_at: auth.created_at,
                expires_at: auth.expires_at,
                rp_id: auth.rp_id,
                rp_auth: rp_auth_provekit(auth),
                signed_action,
                scope,
            },
        };
        Ok(Self {
            setup,
            request_authenticator: BillingRpModuleAuthProveKit(Arc::new(request_authenticator)),
            request,
            v1_request,
        })
    }
}

impl RpModuleTestSetupProveKit<SessionRpModuleAuthProveKit> {
    fn session(v1: RpModuleTestSetup) -> eyre::Result<Self> {
        let RpModuleTestSetup {
            setup,
            request_authenticator,
            request: v1_request,
        } = v1;
        let auth = &v1_request.auth;
        let proofs = setup.generate_provekit_query_proof(
            FieldElement::from(auth.action),
            FieldElement::from(auth.rp_id),
        )?;
        let signed_action = auth
            .rp_signature_verification
            .map(|verification| match verification {
                RpSignatureVerification::UniquenessAction { action } => {
                    SessionSignedAction::Uniqueness(action)
                }
                RpSignatureVerification::EmbeddingSimilarityAction { action } => {
                    SessionSignedAction::EmbeddingSimilarity(action)
                }
                RpSignatureVerification::Billing { .. } => {
                    panic!("billing verification has no ProveKit session counterpart")
                }
            });
        let request = OprfRequest {
            request_id: Uuid::new_v4(),
            blinded_query: proofs.blinded_query,
            auth: SessionOprfRequestAuthProveKit {
                proof: proofs.proof,
                action: auth.action,
                nonce: auth.nonce,
                merkle_root: auth.merkle_root,
                created_at: auth.created_at,
                expires_at: auth.expires_at,
                rp_id: auth.rp_id,
                rp_auth: rp_auth_provekit(auth),
                signed_action,
            },
        };
        Ok(Self {
            setup,
            request_authenticator: SessionRpModuleAuthProveKit(Arc::new(request_authenticator)),
            request,
            v1_request,
        })
    }
}

impl<M: OprfRequestAuthenticator> RpModuleTestSetupProveKit<M> {
    async fn assert_auth_ok(&self) -> eyre::Result<()> {
        let oprf_key_id = self
            .request_authenticator
            .authenticate(&self.request)
            .await?;
        assert_eq!(self.setup.rp_fixture.oprf_key_id, oprf_key_id);
        Ok(())
    }

    async fn assert_invalid_query_proof(&self) {
        let auth_error = self
            .request_authenticator
            .authenticate(&self.request)
            .await
            .expect_err("should fail");
        assert_eq!(auth_error.code(), error_codes::INVALID_QUERY_PROOF);
        assert_eq!(auth_error.message(), "cannot verify query proof");
    }
}

/// The `ProveKit` `rp_auth` of a V1 auth: its signature if it has one, its WIP-101 data otherwise.
fn rp_auth_provekit(auth: &NullifierOprfRequestAuthV1) -> RpAuth {
    match auth.signature {
        Some(signature) => RpAuth::Eoa { signature },
        None => RpAuth::Wip101 {
            data: Bytes::from(auth.wip101_data.clone().unwrap_or_default()),
        },
    }
}

#[tokio::test]
async fn test_session_provekit_success() -> eyre::Result<()> {
    RpModuleTestSetupProveKit::session(RpModuleTestSetup::new_session().await?)?
        .assert_auth_ok()
        .await
}

#[tokio::test]
async fn test_session_seed_provekit_success() -> eyre::Result<()> {
    RpModuleTestSetupProveKit::session(RpModuleTestSetup::new_bound_session_seed().await?)?
        .assert_auth_ok()
        .await
}

#[tokio::test]
async fn test_uniqueness_provekit_success() -> eyre::Result<()> {
    RpModuleTestSetupProveKit::nullifier(RpModuleTestSetup::new_uniqueness().await?)?
        .assert_auth_ok()
        .await
}

#[tokio::test]
async fn test_billing_provekit_success() -> eyre::Result<()> {
    RpModuleTestSetupProveKit::billing(RpModuleTestSetup::new_billing().await?)?
        .assert_auth_ok()
        .await
}

/// V1 and `ProveKit` billing queries share the billing nonce scope, so one RP request authorizes one.
#[tokio::test]
async fn test_billing_replay_provekit_on_v1() -> eyre::Result<()> {
    let setup = RpModuleTestSetupProveKit::billing(RpModuleTestSetup::new_billing().await?)?;
    setup.assert_auth_ok().await?;
    let auth_error = setup
        .request_authenticator
        .0
        .authenticate(&setup.v1_request)
        .await
        .expect_err("should fail");
    assert_eq!(auth_error.code(), error_codes::DUPLICATE_NONCE);
    Ok(())
}

#[tokio::test]
async fn test_session_provekit_invalid_provekit_proof() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetupProveKit::session(RpModuleTestSetup::new_session().await?)?;
    setup.request.auth.proof.narg_string[0] ^= 1;
    setup.assert_invalid_query_proof().await;
    Ok(())
}

#[tokio::test]
async fn test_session_provekit_tampered_blinded_query() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetupProveKit::session(RpModuleTestSetup::new_session().await?)?;
    setup.request.blinded_query = rand::random();
    setup.assert_invalid_query_proof().await;
    Ok(())
}

/// The RP signs another uniqueness action, so only the query proofs can reject the request.
#[tokio::test]
async fn test_uniqueness_provekit_tampered_action() -> eyre::Result<()> {
    let mut setup =
        RpModuleTestSetupProveKit::nullifier(RpModuleTestSetup::new_uniqueness().await?)?;
    let auth = &setup.request.auth;
    let action = action_with_msb(OprfPrefix::Uniqueness as u8);
    let signature = rp_signature_over_action(
        &setup.setup,
        auth.nonce,
        auth.created_at,
        auth.expires_at,
        action,
    );
    setup.request.auth.action = action;
    setup.request.auth.rp_auth = RpAuth::Eoa { signature };
    setup.assert_invalid_query_proof().await;
    Ok(())
}

/// A `ProveKit` request that arrives while every `ProveKit` verification slot is taken is rejected without
/// consuming its nonce, so it succeeds once a slot is free.
#[tokio::test]
async fn test_session_provekit_overloaded() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetupProveKit::session(RpModuleTestSetup::new_session().await?)?;
    let slots = Arc::new(Semaphore::new(0));
    Arc::get_mut(&mut setup.request_authenticator.0)
        .expect("the test holds the only reference")
        .query_proof_verifier
        .provekit_slots = Arc::clone(&slots);
    let auth_error = setup
        .request_authenticator
        .authenticate(&setup.request)
        .await
        .expect_err("should fail");
    assert_eq!(auth_error.code(), error_codes::OVERLOADED);
    slots.add_permits(1);
    setup.assert_auth_ok().await
}

/// Reject a valid proof generated for a different blinded query.
#[tokio::test]
async fn test_session_provekit_wrong_query() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetupProveKit::session(RpModuleTestSetup::new_session().await?)?;
    let auth = &setup.request.auth;
    let other = setup.setup.generate_provekit_query_proof(
        FieldElement::from(auth.action),
        FieldElement::from(auth.rp_id),
    )?;
    setup.request.auth.proof = other.proof;
    setup.assert_invalid_query_proof().await;
    Ok(())
}

/// A nonce consumed through the `ProveKit` module cannot be replayed through the module it wraps.
#[tokio::test]
async fn test_session_replay_provekit_on_v1() -> eyre::Result<()> {
    let setup = RpModuleTestSetupProveKit::session(RpModuleTestSetup::new_session().await?)?;
    setup.assert_auth_ok().await?;
    let auth_error = setup
        .request_authenticator
        .0
        .authenticate(&setup.v1_request)
        .await
        .expect_err("should fail");
    assert_eq!(auth_error.code(), error_codes::DUPLICATE_NONCE);
    Ok(())
}

/// A nonce consumed through the wrapped module cannot be replayed through the `ProveKit` module.
#[tokio::test]
async fn test_session_replay_v1_on_provekit() -> eyre::Result<()> {
    let setup = RpModuleTestSetupProveKit::session(RpModuleTestSetup::new_session().await?)?;
    setup
        .request_authenticator
        .0
        .authenticate(&setup.v1_request)
        .await?;
    let auth_error = setup
        .request_authenticator
        .authenticate(&setup.request)
        .await
        .expect_err("should fail");
    assert_eq!(auth_error.code(), error_codes::DUPLICATE_NONCE);
    Ok(())
}

// ── ProveKit request checks before the RP signature and the query proofs ──────
//
// These requests fail before the node fetches their RP or verifies their query proofs, so they
// need neither a registry nor valid proofs.

#[tokio::test]
async fn test_uniqueness_provekit_invalid_action() {
    let mut auth = dummy_nullifier_auth_provekit(dummy_eoa_auth());
    auth.action = action_with_msb(OprfPrefix::SessionOprfSeed as u8);
    let authenticator =
        NullifierRpModuleAuthProveKit(Arc::new(mock_session_auth(Asserter::new().into())));
    assert_provekit_auth_err(&authenticator, auth, error_codes::INVALID_ACTION_NULLIFIER).await;
}

#[tokio::test]
async fn test_session_provekit_invalid_action() {
    let auth = dummy_session_auth_provekit(action_with_msb(OprfPrefix::Uniqueness as u8), None);
    assert_provekit_auth_err(
        &mock_session_auth_provekit(),
        auth,
        error_codes::INVALID_ACTION_SESSION,
    )
    .await;
}

#[tokio::test]
async fn test_session_provekit_signed_action_only_on_session_seed() {
    let auth = dummy_session_auth_provekit(
        action_with_msb(OprfPrefix::SessionAction as u8),
        Some(SessionSignedAction::Uniqueness(
            action_with_msb(OprfPrefix::Uniqueness as u8).into(),
        )),
    );
    assert_provekit_auth_err(
        &mock_session_auth_provekit(),
        auth,
        error_codes::INVALID_RP_SIGNATURE_VERIFICATION,
    )
    .await;
}

#[tokio::test]
async fn test_session_seed_provekit_signed_action_must_carry_its_prefix() {
    // A uniqueness action cannot be passed off as an embedding similarity one, nor the reverse,
    // and a session action is neither.
    let mislabeled = [
        SessionSignedAction::Uniqueness(
            action_with_msb(OprfPrefix::EmbeddingSimilarity as u8).into(),
        ),
        SessionSignedAction::Uniqueness(action_with_msb(OprfPrefix::SessionOprfSeed as u8).into()),
        SessionSignedAction::EmbeddingSimilarity(
            action_with_msb(OprfPrefix::Uniqueness as u8).into(),
        ),
    ];
    for signed_action in mislabeled {
        let auth = dummy_session_auth_provekit(
            action_with_msb(OprfPrefix::SessionOprfSeed as u8),
            Some(signed_action),
        );
        assert_provekit_auth_err(
            &mock_session_auth_provekit(),
            auth,
            error_codes::INVALID_RP_SIGNATURE_VERIFICATION,
        )
        .await;
    }
}

#[tokio::test]
async fn test_billing_provekit_disabled_without_billing_contract() {
    let authenticator =
        BillingRpModuleAuthProveKit(Arc::new(mock_session_auth(Asserter::new().into())));
    assert_provekit_auth_err(
        &authenticator,
        dummy_billing_auth_provekit(dummy_eoa_auth()),
        error_codes::BILLING_QUERIES_DISABLED,
    )
    .await;
}

#[tokio::test]
async fn test_billing_provekit_signed_action_must_be_embedding_similarity() {
    let mut auth = dummy_billing_auth_provekit(dummy_eoa_auth());
    auth.signed_action = action_with_msb(OprfPrefix::Uniqueness as u8).into();
    assert_provekit_auth_err(
        &BillingRpModuleAuthProveKit(Arc::new(billing_auth())),
        auth,
        error_codes::INVALID_BILLING_QUERY,
    )
    .await;
}

// ── ProveKit RP authorization dispatch ─────────────────────────────────────────

#[tokio::test]
async fn test_dispatch_provekit_eoa_signer_rejects_wip101_auth() {
    let authenticator = mock_session_auth(Asserter::new().into());
    let rp = wip101::tests::relying_party(RpAccountType::Eoa);
    let rp_auth = || RpAuth::Wip101 {
        data: Bytes::from_static(&[0x01]),
    };
    let results = [
        authenticator
            .ensure_rp_auth_provekit_nullifier(&rp, &dummy_nullifier_auth_provekit(rp_auth()))
            .await,
        RpModuleAuth::ensure_rp_auth_provekit_billing(&rp, &dummy_billing_auth_provekit(rp_auth())),
        authenticator
            .ensure_rp_auth_provekit_session(
                &rp,
                &dummy_session_seed_auth_provekit(rp_auth(), None),
            )
            .await,
    ];
    for result in results {
        assert!(matches!(result, Err(RpModuleError::RpSignatureMissing)));
    }
}

/// The Authenticator sends an EOA auth for every RP; a contract-backed RP's WIP-101 contract then
/// verifies the request without auxiliary data.
#[tokio::test]
async fn test_dispatch_provekit_contract_signer_verifies_wip101() {
    let success = || {
        mock_session_auth(wip101::tests::provider_with_success(
            &wip101::tests::success_magic_response(),
        ))
    };
    let rp = wip101::tests::relying_party(RpAccountType::Contract);
    for rp_auth in [
        dummy_eoa_auth(),
        RpAuth::Wip101 {
            data: Bytes::from_static(&[0x01]),
        },
    ] {
        success()
            .ensure_rp_auth_provekit_nullifier(&rp, &dummy_nullifier_auth_provekit(rp_auth.clone()))
            .await
            .expect("contract RP with valid WIP101 response should pass");
        success()
            .ensure_rp_auth_provekit_session(&rp, &dummy_session_seed_auth_provekit(rp_auth, None))
            .await
            .expect("contract RP with valid WIP101 response should pass");
    }
}

#[test]
fn test_wip101_data_of_eoa_auth_is_empty() {
    assert!(super::wip101_data(&dummy_eoa_auth()).is_empty());
    let data = Bytes::from_static(&[0x01, 0x02]);
    assert_eq!(
        super::wip101_data(&RpAuth::Wip101 { data: data.clone() }),
        data
    );
}

#[test]
fn test_dispatch_provekit_billing_rejects_contract_signer() {
    let rp = wip101::tests::relying_party(RpAccountType::Contract);
    let error = RpModuleAuth::ensure_rp_auth_provekit_billing(
        &rp,
        &dummy_billing_auth_provekit(dummy_eoa_auth()),
    )
    .expect_err("billing on a contract RP must fail");
    assert!(matches!(
        error,
        RpModuleError::InvalidRpSignatureVerification { .. }
    ));
}

#[tokio::test]
async fn test_dispatch_provekit_session_contract_signer_rejects_signed_action() {
    let authenticator = mock_session_auth(Asserter::new().into());
    let rp = wip101::tests::relying_party(RpAccountType::Contract);
    let auth = dummy_session_seed_auth_provekit(
        dummy_eoa_auth(),
        Some(SessionSignedAction::Uniqueness(
            action_with_msb(OprfPrefix::Uniqueness as u8).into(),
        )),
    );
    let error = authenticator
        .ensure_rp_auth_provekit_session(&rp, &auth)
        .await
        .expect_err("signed action on contract RP must fail");
    assert!(matches!(
        error,
        RpModuleError::InvalidRpSignatureVerification { .. }
    ));
}

#[tokio::test]
async fn test_dispatch_provekit_incompatible_wip101_signer() {
    let authenticator = mock_session_auth(Asserter::new().into());
    let rp = wip101::tests::relying_party(RpAccountType::IncompatibleWip101);
    let results = [
        authenticator
            .ensure_rp_auth_provekit_nullifier(
                &rp,
                &dummy_nullifier_auth_provekit(dummy_eoa_auth()),
            )
            .await,
        RpModuleAuth::ensure_rp_auth_provekit_billing(
            &rp,
            &dummy_billing_auth_provekit(dummy_eoa_auth()),
        ),
        authenticator
            .ensure_rp_auth_provekit_session(
                &rp,
                &dummy_session_seed_auth_provekit(dummy_eoa_auth(), None),
            )
            .await,
    ];
    for result in results {
        assert!(matches!(
            result,
            Err(RpModuleError::Wip101(Wip101Error::IncompatibleRpSigner))
        ));
    }
}

/// Authenticates `auth` with dummy proofs and asserts it fails with `code`.
async fn assert_provekit_auth_err<M: OprfRequestAuthenticator>(
    authenticator: &M,
    auth: M::RequestAuth,
    code: u16,
) {
    let request = OprfRequest {
        request_id: Uuid::new_v4(),
        blinded_query: ark_babyjubjub::EdwardsAffine::default(),
        auth,
    };
    let auth_error = authenticator
        .authenticate(&request)
        .await
        .expect_err("should fail");
    assert_eq!(auth_error.code(), code);
}

fn mock_session_auth_provekit() -> SessionRpModuleAuthProveKit {
    SessionRpModuleAuthProveKit(Arc::new(mock_session_auth(Asserter::new().into())))
}

/// An EOA auth with a signature of a random signer.
fn dummy_eoa_auth() -> RpAuth {
    RpAuth::Eoa {
        signature: LocalSigner::random()
            .sign_message_sync(b"dummy")
            .expect("can sign"),
    }
}

/// A `ProveKit` nullifier request with the fields of [`wip101::tests::dummy_auth`] and dummy proofs.
fn dummy_nullifier_auth_provekit(rp_auth: RpAuth) -> NullifierOprfRequestAuthProveKit {
    let v1 = wip101::tests::dummy_auth();
    NullifierOprfRequestAuthProveKit {
        proof: serde_json::from_value(serde_json::json!({
            "narg_string": "",
            "hints": "",
        }))
        .expect("valid dummy proof"),
        action: v1.action,
        nonce: v1.nonce,
        merkle_root: v1.merkle_root,
        created_at: v1.created_at,
        expires_at: v1.expires_at,
        rp_id: v1.rp_id,
        rp_auth,
    }
}

/// A `ProveKit` billing query for the current period, with the fields of [`dummy_nullifier_auth_provekit`].
fn dummy_billing_auth_provekit(rp_auth: RpAuth) -> BillingOprfRequestAuthProveKit {
    let auth = dummy_nullifier_auth_provekit(rp_auth);
    let now = u64::try_from(chrono::Utc::now().timestamp()).expect("after the Unix epoch");
    let scope = BillingContext {
        rp_id: auth.rp_id,
        ..billing_scope(billing::period_start(now).expect("valid period"))
    };
    BillingOprfRequestAuthProveKit {
        proof: auth.proof,
        action: *scope.billing_action(),
        nonce: auth.nonce,
        merkle_root: auth.merkle_root,
        created_at: auth.created_at,
        expires_at: auth.expires_at,
        rp_id: auth.rp_id,
        rp_auth: auth.rp_auth,
        signed_action: action_with_msb(OprfPrefix::EmbeddingSimilarity as u8).into(),
        scope,
    }
}

/// A `ProveKit` session request for `action`, with the fields of [`dummy_session_seed_auth_provekit`].
fn dummy_session_auth_provekit(
    action: ark_babyjubjub::Fq,
    signed_action: Option<SessionSignedAction>,
) -> SessionOprfRequestAuthProveKit {
    SessionOprfRequestAuthProveKit {
        action,
        ..dummy_session_seed_auth_provekit(dummy_eoa_auth(), signed_action)
    }
}

/// A `ProveKit` session-seed request with the fields of [`dummy_nullifier_auth_provekit`].
fn dummy_session_seed_auth_provekit(
    rp_auth: RpAuth,
    signed_action: Option<SessionSignedAction>,
) -> SessionOprfRequestAuthProveKit {
    let auth = dummy_nullifier_auth_provekit(rp_auth);
    SessionOprfRequestAuthProveKit {
        proof: auth.proof,
        action: action_with_msb(OprfPrefix::SessionOprfSeed as u8),
        nonce: auth.nonce,
        merkle_root: auth.merkle_root,
        created_at: auth.created_at,
        expires_at: auth.expires_at,
        rp_id: auth.rp_id,
        rp_auth: auth.rp_auth,
        signed_action,
    }
}
