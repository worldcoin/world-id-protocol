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
    billing::{BillingContext, BillingPeriod},
    oprf::{
        NullifierOprfRequestAuthV1, RpAuth, RpOprfRequestAuthV2, RpQuery, RpSignatureVerification,
        SessionSignedAction, error_codes,
    },
    rp::RpId,
};

use crate::{
    auth::{
        merkle_watcher::MerkleWatcher,
        nonce_history::NonceHistory,
        rp_module::{
            RpAccountType, RpAuthenticator, RpModuleError, RpModuleKind, RpRouteV1, RpRouteV2,
            query, wip101, wip101::Wip101Error,
        },
        rp_registry_watcher::RpRegistryWatcher,
        tests::{
            AuthModulesTestSetup, OprfRequestAuthTestSetup, SetupKind, TEST_BILLING_CHAIN_ID,
            TEST_BILLING_CONTRACT, auth_hits, hit, query_proof_verifier,
        },
    },
    config::{BillingContractConfig, WatcherCacheConfig},
};

/// A node with the fixture RP registered, and the V1 request of a query for it.
struct RpModuleTestSetup {
    setup: OprfRequestAuthTestSetup,
    request_authenticator: RpRouteV1,
    request: OprfRequest<NullifierOprfRequestAuthV1>,
}

impl RpModuleTestSetup {
    async fn new(query: impl FnOnce(&AuthModulesTestSetup) -> Query) -> eyre::Result<Self> {
        let infra = AuthModulesTestSetup::new(SetupKind::RpModule).await?;
        let query = query(&infra);
        Self::for_query(infra, &query)
    }

    fn for_query(infra: AuthModulesTestSetup, query: &Query) -> eyre::Result<Self> {
        Ok(Self {
            request_authenticator: RpRouteV1 {
                auth: Arc::new(query.rp_authenticator(&infra)),
                kind: query.route,
            },
            request: query.v1_request(&infra)?,
            setup: infra.setup,
        })
    }

    async fn new_session() -> eyre::Result<Self> {
        Self::new_unbound_session_with_fe_type(OprfPrefix::SessionOprfSeed).await
    }

    async fn new_unbound_session_with_fe_type(session_type: OprfPrefix) -> eyre::Result<Self> {
        Self::new(|infra| Query::unbound_session(infra, session_type)).await
    }

    async fn new_bound_session_seed() -> eyre::Result<Self> {
        Self::new(Query::bound_session_seed).await
    }

    async fn new_uniqueness() -> eyre::Result<Self> {
        Self::new(Query::uniqueness).await
    }

    async fn new_billing() -> eyre::Result<Self> {
        let infra = AuthModulesTestSetup::new(SetupKind::RpModule).await?;
        let query = Query::billing(&infra).await?;
        Self::for_query(infra, &query)
    }

    /// The state of the node, which no other route shares in these tests.
    fn rp_authenticator_mut(&mut self) -> &mut RpAuthenticator {
        Arc::get_mut(&mut self.request_authenticator.auth)
            .expect("the test holds the only reference")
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

/// A valid query of the fixture RP under the fixture nonce, before its query proof.
struct Query {
    /// The V1 module that serves the query.
    route: RpModuleKind,
    action: FieldElement,
    signature: alloy::signers::Signature,
    verification: Option<RpSignatureVerification>,
}

impl Query {
    /// A session query for a random action with the `session_type` prefix (`0x01` or `0x02`).
    /// Its RP signature covers no action.
    fn unbound_session(infra: &AuthModulesTestSetup, session_type: OprfPrefix) -> Self {
        let fixture = &infra.setup.rp_fixture;
        let msg = world_id_primitives::rp::compute_rp_signature_msg(
            fixture.nonce,
            fixture.current_timestamp,
            fixture.expiration_timestamp,
            None,
        );
        Self {
            route: RpModuleKind::Session,
            action: FieldElement::random_with_prefix(&mut rand::thread_rng(), session_type),
            signature: LocalSigner::from_signing_key(fixture.signing_key.clone())
                .sign_message_sync(&msg)
                .expect("can sign"),
            verification: None,
        }
    }

    /// A session-seed query whose RP signature covers the fixture's uniqueness action, carried
    /// as verification data (create-and-bind).
    fn bound_session_seed(infra: &AuthModulesTestSetup) -> Self {
        let fixture = &infra.setup.rp_fixture;
        Self::session_seed(
            fixture.signature,
            RpSignatureVerification::UniquenessAction {
                action: fixture.action.into(),
            },
        )
    }

    /// A session-seed query that carries `signature` and `verification`.
    fn session_seed(
        signature: alloy::signers::Signature,
        verification: RpSignatureVerification,
    ) -> Self {
        Self {
            route: RpModuleKind::Session,
            action: FieldElement::random_with_prefix(
                &mut rand::thread_rng(),
                OprfPrefix::SessionOprfSeed,
            ),
            signature,
            verification: Some(verification),
        }
    }

    /// A uniqueness query for the fixture's action (MSB `0x00`), signed over that action.
    fn uniqueness(infra: &AuthModulesTestSetup) -> Self {
        let fixture = &infra.setup.rp_fixture;
        Self {
            route: RpModuleKind::Uniqueness,
            action: fixture.action.into(),
            signature: fixture.signature,
            verification: None,
        }
    }

    /// A billing query (WIP-107 §4.5): a uniqueness-module query for the `billingAction` of the
    /// fixture RP's current period at a Billing Contract deployed for it, whose RP signature
    /// covers an action with MSB `0x03` carried as verification data.
    async fn billing(infra: &AuthModulesTestSetup) -> eyre::Result<Self> {
        use alloy::providers::ext::AnvilApi as _;

        let fixture = &infra.setup.rp_fixture;
        let anvil = &infra.setup.anvil;
        let billing_contract = anvil
            .deploy_world_id_billing(
                anvil.signer(0)?,
                infra.setup.world_id_registry,
                infra.setup.rp_registry,
            )
            .await?
            .billing;
        let rp_signer = LocalSigner::from_signing_key(fixture.signing_key.clone());
        // The fixture RP manages its own schedule and needs gas for the initial setup.
        anvil
            .provider()?
            .anvil_set_balance(rp_signer.address(), U256::from(10u64.pow(18)))
            .await?;
        let period = anvil
            .set_billing_anniversary(rp_signer, billing_contract, fixture.world_rp_id, 10, 52_223)
            .await?;
        let scope = BillingContext {
            chain_id: U256::from(TEST_BILLING_CHAIN_ID),
            billing_contract,
            rp_id: fixture.world_rp_id,
            period_start: period.start,
        };
        let signed_action = action_with_msb(OprfPrefix::EmbeddingSimilarity as u8);
        Ok(Self {
            route: RpModuleKind::Uniqueness,
            action: scope.billing_action(),
            signature: rp_signature_over_action(
                &infra.setup,
                fixture.nonce,
                fixture.current_timestamp,
                fixture.expiration_timestamp,
                signed_action,
            ),
            verification: Some(RpSignatureVerification::Billing {
                action: signed_action.into(),
                scope,
            }),
        })
    }

    /// The state of a node that accepts the query: one configured with the Billing Contract of
    /// a billing query.
    fn rp_authenticator(&self, infra: &AuthModulesTestSetup) -> RpAuthenticator {
        let mut authenticator = infra.rp_authenticator();
        if let Some(RpSignatureVerification::Billing { scope, .. }) = self.verification {
            authenticator.billing = Some(BillingContractConfig::new(
                TEST_BILLING_CHAIN_ID,
                scope.billing_contract,
            ));
        }
        authenticator
    }

    /// The V1 request of the query, with a Groth16 query proof.
    fn v1_request(
        &self,
        infra: &AuthModulesTestSetup,
    ) -> eyre::Result<OprfRequest<NullifierOprfRequestAuthV1>> {
        let fixture = &infra.setup.rp_fixture;
        let bundle = infra
            .setup
            .generate_query_proof(self.action, fixture.world_rp_id.into())?;
        Ok(OprfRequest {
            request_id: Uuid::new_v4(),
            blinded_query: bundle.blinded_query,
            auth: NullifierOprfRequestAuthV1 {
                proof: bundle.proof,
                action: *self.action,
                nonce: bundle.nonce,
                merkle_root: *infra.setup.merkle_inclusion_proof.root,
                created_at: fixture.current_timestamp,
                expires_at: fixture.expiration_timestamp,
                signature: Some(self.signature),
                rp_id: fixture.world_rp_id,
                wip101_data: None,
                rp_signature_verification: self.verification,
            },
        })
    }

    /// The V2 request of the query, with a `ProveKit` query proof.
    fn v2_request(
        &self,
        infra: &AuthModulesTestSetup,
    ) -> eyre::Result<OprfRequest<RpOprfRequestAuthV2>> {
        let fixture = &infra.setup.rp_fixture;
        let proofs = infra
            .setup
            .generate_provekit_query_proof(self.action, fixture.world_rp_id.into())?;
        Ok(OprfRequest {
            request_id: Uuid::new_v4(),
            blinded_query: proofs.blinded_query,
            auth: RpOprfRequestAuthV2 {
                proof: proofs.proof,
                action: *self.action,
                nonce: fixture.nonce,
                merkle_root: *infra.setup.merkle_inclusion_proof.root,
                created_at: fixture.current_timestamp,
                expires_at: fixture.expiration_timestamp,
                rp_id: fixture.world_rp_id,
                rp_auth: RpAuth::Eoa {
                    signature: self.signature,
                },
                query: self.rp_query(),
            },
        })
    }

    /// What the query is for, as its V2 request says it.
    fn rp_query(&self) -> RpQuery {
        match (self.route, self.verification) {
            (RpModuleKind::Uniqueness, None) => RpQuery::Uniqueness,
            (
                RpModuleKind::Uniqueness,
                Some(RpSignatureVerification::Billing { action, scope }),
            ) => RpQuery::Billing {
                signed_action: action,
                scope,
            },
            (RpModuleKind::Session, None) => RpQuery::Session {
                signed_action: None,
            },
            (RpModuleKind::Session, Some(RpSignatureVerification::UniquenessAction { action })) => {
                RpQuery::Session {
                    signed_action: Some(SessionSignedAction::Uniqueness(action)),
                }
            }
            (
                RpModuleKind::Session,
                Some(RpSignatureVerification::EmbeddingSimilarityAction { action }),
            ) => RpQuery::Session {
                signed_action: Some(SessionSignedAction::EmbeddingSimilarity(action)),
            },
            (route, Some(verification)) => {
                panic!("{verification:?} is not valid on the {route:?} route")
            }
        }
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

/// The fixture RP's signature over a query with `nonce` for `action`.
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
        .auth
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
        .auth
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
        .auth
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

/// Two submissions of one nonce that race each other: the nonce is consumed once.
#[tokio::test]
async fn test_session_concurrent_replay_accepts_one() -> eyre::Result<()> {
    let setup = RpModuleTestSetup::new_session().await?;
    let (first, second) = tokio::join!(
        setup.request_authenticator.authenticate(&setup.request),
        setup.request_authenticator.authenticate(&setup.request),
    );
    let (accepted, rejected): (Vec<_>, Vec<_>) =
        [first, second].into_iter().partition(Result::is_ok);
    assert_eq!(accepted.len(), 1);
    let [Err(auth_error)] = rejected.as_slice() else {
        panic!("exactly one submission must be rejected");
    };
    assert_eq!(auth_error.code(), error_codes::DUPLICATE_NONCE);
    Ok(())
}

/// A request with an invalid query proof does not consume its nonce.
#[tokio::test]
async fn test_session_invalid_query_proof_keeps_the_nonce() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    let valid_proof = setup.request.auth.proof.clone();
    setup.request.auth.proof.pi_a = rand::random();
    setup
        .assert_auth_err(
            error_codes::INVALID_QUERY_PROOF,
            "cannot verify query proof",
        )
        .await?;
    setup.request.auth.proof = valid_proof;
    setup.assert_auth_ok().await
}

/// The RP authorization and the Merkle root are checked concurrently; the RP error is reported.
#[tokio::test]
async fn test_session_rp_error_wins_over_invalid_merkle_root() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.nonce = rand::random();
    setup.request.auth.merkle_root = rand::random();
    setup
        .assert_auth_err(
            error_codes::INVALID_RP_SIGNATURE,
            "signature from RP cannot be verified",
        )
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

/// Empty auxiliary data is still auxiliary data.
#[tokio::test]
async fn test_session_empty_wip101_aux_data_on_eoa() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.wip101_data = Some(Vec::new());
    setup
        .assert_auth_err(
            error_codes::WIP101_AUX_DATA_ON_EOA,
            "Auxiliary data must be empty with EOA backed signer",
        )
        .await
}

#[tokio::test]
async fn test_session_missing_signature_is_reported_before_wip101_aux_data() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_session().await?;
    setup.request.auth.signature = None;
    setup.request.auth.wip101_data = Some(vec![0x01]);
    setup
        .assert_auth_err(
            error_codes::RP_SIGNATURE_MISSING,
            "RP signature missing but signer is an EOA",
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
async fn test_billing_unavailable_schedule_does_not_spend_the_nonce() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_billing().await?;
    let provider = std::mem::replace(
        &mut setup.rp_authenticator_mut().rpc_provider,
        Asserter::new().into(),
    );
    setup.assert_auth_err(1011, "internal server error").await?;
    setup.rp_authenticator_mut().rpc_provider = provider;
    setup.assert_auth_ok().await
}

#[tokio::test]
async fn test_billing_invalid_proof_skips_schedule_lookup() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetup::new_billing().await?;
    setup.rp_authenticator_mut().rpc_provider = Asserter::new().into();
    setup.request.blinded_query = rand::random();
    setup
        .assert_auth_err(
            error_codes::INVALID_QUERY_PROOF,
            "cannot verify query proof",
        )
        .await
}

#[tokio::test]
async fn test_billing_cache_only_reuses_the_same_rp_and_start() -> eyre::Result<()> {
    use alloy::sol_types::SolValue as _;

    use world_id_registries::world_id_billing::IWorldIDBilling::{Anniversary, Period, Schedule};

    let mut auth = billing_auth();
    let now = super::unix_now()?;
    let scope = billing_scope(now - 60);
    let mut schedule = Schedule {
        active: Anniversary {
            day: 0,
            secondsUTC: 0,
        },
        pending: Anniversary {
            day: 0,
            secondsUTC: 0,
        },
        current: Period { start: 0, end: 0 },
        next: Period { start: 0, end: 0 },
    };
    let rpc = Asserter::new();
    rpc.push_success(&Bytes::from(schedule.abi_encode()));
    schedule.active.day = 10;
    schedule.current = Period {
        start: scope.period_start,
        end: now + 60,
    };
    schedule.next = Period {
        start: now + 60,
        end: now + 120,
    };
    rpc.push_success(&Bytes::from(schedule.abi_encode()));
    auth.rpc_provider = rpc.into();

    // An unset schedule must not stick. Concurrent retries share the one valid response.
    assert_invalid_billing(auth.check_current_period(&scope).await, INACTIVE_PERIOD);
    tokio::try_join!(
        auth.check_current_period(&scope),
        auth.check_current_period(&scope)
    )?;
    auth.check_current_period(&scope).await?;

    for other in [
        BillingContext {
            rp_id: RpId::new(BILLED_RP + 1),
            ..scope
        },
        BillingContext {
            period_start: scope.period_start + 1,
            ..scope
        },
    ] {
        assert!(matches!(
            auth.check_current_period(&other).await,
            Err(RpModuleError::Internal(_))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn test_billing_cache_rechecks_expiry_on_every_hit() -> eyre::Result<()> {
    let auth = billing_auth();
    let end = super::unix_now()?;
    let scope = billing_scope(end - 60);
    auth.billing_periods
        .insert(
            (scope.rp_id, scope.period_start),
            BillingPeriod {
                start: scope.period_start,
                end,
            },
        )
        .await;
    assert_invalid_billing(auth.check_current_period(&scope).await, INACTIVE_PERIOD);
    Ok(())
}

#[tokio::test]
async fn test_billing_rejects_a_request_after_onchain_renewal() -> eyre::Result<()> {
    use alloy::providers::ext::AnvilApi as _;

    let setup = RpModuleTestSetup::new_billing().await?;
    let provider = setup.setup.anvil.provider()?;
    // Only the chain clock advances. The signed request is still fresh at the node.
    provider.anvil_increase_time(32 * 86_400).await?;
    provider.anvil_mine(Some(1), None).await?;
    setup
        .assert_auth_err(error_codes::INVALID_BILLING_QUERY, INVALID_BILLING_QUERY)
        .await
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
    let uniqueness = Query::uniqueness(&infra).v1_request(&infra)?;
    let billing = Query::billing(&infra).await?;
    let authenticator = RpRouteV1 {
        auth: Arc::new(billing.rp_authenticator(&infra)),
        kind: RpModuleKind::Uniqueness,
    };
    let billing = billing.v1_request(&infra)?;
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
    setup.rp_authenticator_mut().billing = None;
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
            period_start: NOVEMBER_2026,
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

/// Example RP renewal at noon UTC on 1 November 2026.
const NOVEMBER_2026: u64 = 1_793_534_400;
/// Next renewal at noon UTC on 1 December 2026.
const DECEMBER_2026: u64 = NOVEMBER_2026 + 30 * 24 * 60 * 60;
const BILLED_RP: u64 = 7;

fn billing_auth() -> RpAuthenticator {
    let mut auth = mock_rp_auth(Asserter::new().into());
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
    auth: &RpAuthenticator,
    scope: &BillingContext,
    now: u64,
) -> Result<(), RpModuleError> {
    auth.check_billing_query(
        scope.billing_action(),
        action_with_msb(OprfPrefix::EmbeddingSimilarity as u8).into(),
        scope,
        RpId::new(BILLED_RP),
    )?;
    RpAuthenticator::validate_period(
        scope,
        BillingPeriod {
            start: NOVEMBER_2026,
            end: DECEMBER_2026,
        },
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

const INACTIVE_PERIOD: &str = "period_start is not the current RP period";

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
async fn test_billing_check_rejects_the_next_period_even_one_second_early() {
    assert_invalid_billing(
        check_billing(
            &billing_auth(),
            &billing_scope(DECEMBER_2026),
            DECEMBER_2026 - 1,
        ),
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
async fn test_billing_check_rejects_a_start_inside_the_current_period() {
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

/// The V1 `kind` route of a node without registries and without a Billing Contract.
fn mock_route_v1(kind: RpModuleKind) -> RpRouteV1 {
    RpRouteV1 {
        auth: Arc::new(mock_rp_auth(Asserter::new().into())),
        kind,
    }
}

/// The state of a node without registries and without a Billing Contract.
fn mock_rp_auth(rpc_provider: taceo_nodes_common::web3::HttpRpcProvider) -> RpAuthenticator {
    RpAuthenticator {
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
        billing_periods: RpAuthenticator::billing_period_cache(),
    }
}

/// The query of a V1 `request` sent to the `route` module.
fn decoded(
    route: RpModuleKind,
    request: &OprfRequest<NullifierOprfRequestAuthV1>,
) -> query::RpRequest<'_> {
    query::decode_v1(route, request).expect("valid query")
}

/// A uniqueness request of dummy data.
fn dispatch_request() -> OprfRequest<NullifierOprfRequestAuthV1> {
    OprfRequest {
        request_id: Uuid::new_v4(),
        blinded_query: ark_babyjubjub::EdwardsAffine::default(),
        auth: wip101::tests::dummy_auth(),
    }
}

/// Timestamps need no lookup, so a query that fails them costs the node no RPC call.
#[tokio::test]
async fn test_expired_request_is_rejected_without_an_rpc_call() {
    let rpc = Asserter::new();
    rpc.push_failure_msg("no RPC call is expected");
    let route = RpRouteV1 {
        auth: Arc::new(mock_rp_auth(rpc.clone().into())),
        kind: RpModuleKind::Uniqueness,
    };
    // The dummy request expired at UNIX time 2.
    let auth_error = route
        .authenticate(&dispatch_request())
        .await
        .expect_err("an expired request must fail");
    assert_eq!(auth_error.code(), error_codes::RP_SIGNATURE_EXPIRED);
    assert_eq!(rpc.read_q().len(), 1, "the queued RPC response was used");
}

#[tokio::test]
async fn test_dispatch_contract_signer_verifies_wip101() {
    let authenticator = mock_rp_auth(wip101::tests::provider_with_success(
        &wip101::tests::success_magic_response(),
    ));
    let request = dispatch_request();
    let rp = wip101::tests::relying_party(RpAccountType::Contract);
    authenticator
        .check_signer(&rp, &decoded(RpModuleKind::Uniqueness, &request))
        .await
        .expect("contract RP with valid WIP101 response should pass");
}

/// A contract-backed RP is verified by its contract alone, whatever signature the request has.
#[tokio::test]
async fn test_dispatch_contract_signer_ignores_a_signature() {
    let authenticator = mock_rp_auth(wip101::tests::provider_with_success(
        &wip101::tests::success_magic_response(),
    ));
    let mut request = dispatch_request();
    request.auth.signature = Some(
        LocalSigner::random()
            .sign_message_sync(b"not the RP request")
            .expect("can sign"),
    );
    let rp = wip101::tests::relying_party(RpAccountType::Contract);
    authenticator
        .check_signer(&rp, &decoded(RpModuleKind::Uniqueness, &request))
        .await
        .expect("contract RP with valid WIP101 response should pass");
}

const WITHIN_AUX_DATA_LIMIT: &str = "auxiliary data within the WIP-101 limit";

/// A WIP-101 contract is asked about the action of the query and gets the auxiliary data of the
/// request, or none.
#[test]
fn test_wip101_call_carries_the_query_action_and_aux_data() {
    let aux_data = [0xab, 0xcd];

    let mut uniqueness = dispatch_request();
    uniqueness.auth.wip101_data = Some(aux_data.to_vec());
    let mut session_seed = dispatch_request();
    session_seed.auth.action = action_with_msb(OprfPrefix::SessionOprfSeed as u8);
    session_seed.auth.signature = Some(
        LocalSigner::random()
            .sign_message_sync(b"not the RP request")
            .expect("can sign"),
    );
    let v1_calls = [
        (RpModuleKind::Uniqueness, &uniqueness, &aux_data[..]),
        (RpModuleKind::Session, &session_seed, &[][..]),
    ]
    .map(|(route, request, data)| {
        let call = super::wip101_call(&decoded(route, request)).expect(WITHIN_AUX_DATA_LIMIT);
        (call, &request.auth, data)
    });
    for (call, auth, data) in v1_calls {
        let expected = wip101::verify_rp_request_call(
            auth.nonce,
            auth.created_at,
            auth.expires_at,
            auth.action,
            data,
        )
        .expect(WITHIN_AUX_DATA_LIMIT);
        assert_same_wip101_call(&call, &expected);
    }

    let v2_auths = [
        (query::tests::dummy_eoa_auth(), &[][..]),
        (
            RpAuth::Wip101 {
                data: Bytes::copy_from_slice(&aux_data),
            },
            &aux_data[..],
        ),
    ];
    for (rp_auth, data) in v2_auths {
        let [request, ..] = requests_without_signed_action(&rp_auth);
        let auth = &request.auth;
        let expected = wip101::verify_rp_request_call(
            auth.nonce,
            auth.created_at,
            auth.expires_at,
            auth.action,
            data,
        )
        .expect(WITHIN_AUX_DATA_LIMIT);
        let call = super::wip101_call(&decoded_v2(&request)).expect(WITHIN_AUX_DATA_LIMIT);
        assert_same_wip101_call(&call, &expected);
    }
}

fn assert_same_wip101_call(
    call: &wip101::IWIP101::verifyRpRequestCall,
    expected: &wip101::IWIP101::verifyRpRequestCall,
) {
    assert_eq!(call.version, expected.version);
    assert_eq!(call.nonce, expected.nonce);
    assert_eq!(call.createdAt, expected.createdAt);
    assert_eq!(call.expiresAt, expected.expiresAt);
    assert_eq!(call.action, expected.action);
    assert_eq!(call.data, expected.data);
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
    let mut authenticator = mock_rp_auth(crate::auth::tests::build_http_provider(&anvil.instance));
    let mut request = dispatch_request();
    request.auth.wip101_data = Some(vec![0xab; 1024]);
    authenticator
        .check_signer(&rp, &decoded(RpModuleKind::Uniqueness, &request))
        .await?;

    // This limit cannot cover the calldata, even for a signer that always succeeds.
    authenticator.wip101_gas_limit = std::num::NonZeroU64::new(30_000).expect("nonzero limit");
    let error = authenticator
        .check_signer(&rp, &decoded(RpModuleKind::Uniqueness, &request))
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
    let authenticator = mock_rp_auth(Asserter::new().into());
    let mut request = dispatch_request();
    request.auth.action = action_with_msb(OprfPrefix::SessionOprfSeed as u8);
    request.auth.rp_signature_verification = Some(RpSignatureVerification::UniquenessAction {
        action: action_with_msb(0x00).into(),
    });
    let rp = wip101::tests::relying_party(RpAccountType::Contract);
    let error = authenticator
        .check_signer(&rp, &decoded(RpModuleKind::Session, &request))
        .await
        .expect_err("verification data on contract RP must fail");
    assert!(matches!(
        error,
        RpModuleError::InvalidRpSignatureVerification { .. }
    ));
}

#[tokio::test]
async fn test_dispatch_incompatible_wip101_signer() {
    let authenticator = mock_rp_auth(Asserter::new().into());
    let request = dispatch_request();
    let rp = wip101::tests::relying_party(RpAccountType::IncompatibleWip101);
    let error = authenticator
        .check_signer(&rp, &decoded(RpModuleKind::Uniqueness, &request))
        .await
        .expect_err("incompatible WIP101 signer must fail");
    assert!(matches!(
        error,
        RpModuleError::Wip101(Wip101Error::IncompatibleRpSigner)
    ));
}

// ── Hit counter ──────────────────────────────────────────────────────────
//
// A request is counted when it reaches its module, whether or not it is then accepted.

#[test]
fn test_session_hit_is_counted_before_validation() {
    let hits = auth_hits(async {
        // The dummy action (MSB `0x00`) is no session action.
        let auth_error = mock_route_v1(RpModuleKind::Session)
            .authenticate(&dispatch_request())
            .await
            .expect_err("should fail");
        assert_eq!(auth_error.code(), error_codes::INVALID_ACTION_SESSION);
    });
    assert_eq!(hits, [hit("session", "v1")]);
}

#[test]
fn test_uniqueness_hit_is_counted_before_validation() {
    let hits = auth_hits(async {
        let mut request = dispatch_request();
        request.auth.action = action_with_msb(OprfPrefix::SessionOprfSeed as u8);
        let auth_error = mock_route_v1(RpModuleKind::Uniqueness)
            .authenticate(&request)
            .await
            .expect_err("should fail");
        assert_eq!(auth_error.code(), error_codes::INVALID_ACTION_NULLIFIER);
    });
    assert_eq!(hits, [hit("nullifier", "v1")]);
}

/// A V1 billing query is sent to the nullifier module, so it counts for both.
#[test]
fn test_billing_hit_also_counts_as_nullifier_hit() {
    let hits = auth_hits(async {
        let mut request = dispatch_request();
        request.auth.rp_signature_verification = Some(RpSignatureVerification::Billing {
            action: action_with_msb(OprfPrefix::EmbeddingSimilarity as u8).into(),
            scope: billing_scope(NOVEMBER_2026),
        });
        let auth_error = mock_route_v1(RpModuleKind::Uniqueness)
            .authenticate(&request)
            .await
            .expect_err("should fail");
        assert_eq!(auth_error.code(), error_codes::BILLING_QUERIES_DISABLED);
    });
    assert_eq!(hits, [hit("billing", "v1"), hit("nullifier", "v1")]);
}

// ── Cross-module nonce scoping ───────────────────────────────────────────
//
// One RP request can drive queries on both modules under its single nonce. Both
// modules share one node-local nonce history, as node startup wires them, so these
// pass only because each query consumes the nonce in its own scope.

/// Accepts a nullifier-module query and a session-seed query under one nonce, then
/// rejects a replay of each, so the test cannot pass with replay protection off.
async fn assert_one_nonce_across_modules(
    auth: RpAuthenticator,
    nullifier_query: &OprfRequest<NullifierOprfRequestAuthV1>,
    seed_query: &OprfRequest<NullifierOprfRequestAuthV1>,
) {
    assert_eq!(nullifier_query.auth.nonce, seed_query.auth.nonce);
    // Both routes authenticate with the same state, and so with one `NonceHistory`.
    let auth = Arc::new(auth);
    let nullifier_route = RpRouteV1 {
        auth: Arc::clone(&auth),
        kind: RpModuleKind::Uniqueness,
    };
    let session_route = RpRouteV1 {
        auth,
        kind: RpModuleKind::Session,
    };
    let queries = [
        (&nullifier_route, nullifier_query),
        (&session_route, seed_query),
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
    let uniqueness = Query::uniqueness(&infra).v1_request(&infra)?;
    let seed = Query::bound_session_seed(&infra).v1_request(&infra)?;
    assert_one_nonce_across_modules(infra.rp_authenticator(), &uniqueness, &seed).await;
    Ok(())
}

#[tokio::test]
async fn test_billed_embedding_similarity_shares_one_nonce_across_modules() -> eyre::Result<()> {
    // WIP-107 billing query plus session seed, both signed over one action with MSB 0x03.
    let infra = AuthModulesTestSetup::new(SetupKind::RpModule).await?;
    let billing_query = Query::billing(&infra).await?;
    let billing = billing_query.v1_request(&infra)?;
    let Some(RpSignatureVerification::Billing { action, .. }) =
        billing.auth.rp_signature_verification
    else {
        panic!("not a billing query");
    };
    let seed = Query::session_seed(
        billing.auth.signature.expect("billing query is signed"),
        RpSignatureVerification::EmbeddingSimilarityAction { action },
    )
    .v1_request(&infra)?;
    assert_one_nonce_across_modules(billing_query.rp_authenticator(&infra), &billing, &seed).await;
    Ok(())
}

// ── V2 route (ProveKit query proof) ─────────────────────────

/// A node with the fixture RP registered, and the V2 request of a query for it.
struct RpModuleTestSetupV2 {
    infra: AuthModulesTestSetup,
    query: Query,
    request_authenticator: RpRouteV2,
    request: OprfRequest<RpOprfRequestAuthV2>,
}

impl RpModuleTestSetupV2 {
    async fn new(query: impl FnOnce(&AuthModulesTestSetup) -> Query) -> eyre::Result<Self> {
        let infra = AuthModulesTestSetup::new(SetupKind::RpModule).await?;
        let query = query(&infra);
        Self::for_query(infra, query)
    }

    fn for_query(infra: AuthModulesTestSetup, query: Query) -> eyre::Result<Self> {
        Ok(Self {
            request_authenticator: RpRouteV2(Arc::new(query.rp_authenticator(&infra))),
            request: query.v2_request(&infra)?,
            query,
            infra,
        })
    }

    async fn new_session_seed() -> eyre::Result<Self> {
        Self::new(|infra| Query::unbound_session(infra, OprfPrefix::SessionOprfSeed)).await
    }

    /// The V1 route of the node and the V1 request of the query, for tests across proof systems.
    fn v1(&self) -> eyre::Result<(RpRouteV1, OprfRequest<NullifierOprfRequestAuthV1>)> {
        let route = RpRouteV1 {
            auth: Arc::clone(&self.request_authenticator.0),
            kind: self.query.route,
        };
        Ok((route, self.query.v1_request(&self.infra)?))
    }

    /// Replaces the action or the nonce of the request with `f` applied to them, and the RP's
    /// signature with one over the new values, so that only the query proof can reject it.
    fn resign(&mut self, f: impl FnOnce(&mut ark_babyjubjub::Fq, &mut ark_babyjubjub::Fq)) {
        let auth = &mut self.request.auth;
        f(&mut auth.action, &mut auth.nonce);
        auth.rp_auth = RpAuth::Eoa {
            signature: rp_signature_over_action(
                &self.infra.setup,
                auth.nonce,
                auth.created_at,
                auth.expires_at,
                auth.action,
            ),
        };
    }

    async fn assert_auth_ok(&self) -> eyre::Result<()> {
        let oprf_key_id = self
            .request_authenticator
            .authenticate(&self.request)
            .await?;
        assert_eq!(self.infra.setup.rp_fixture.oprf_key_id, oprf_key_id);
        Ok(())
    }

    async fn assert_auth_err(&self, code: u16) {
        let auth_error = self
            .request_authenticator
            .authenticate(&self.request)
            .await
            .expect_err("should fail");
        assert_eq!(auth_error.code(), code);
    }
}

#[tokio::test]
async fn test_uniqueness_v2_success() -> eyre::Result<()> {
    RpModuleTestSetupV2::new(Query::uniqueness)
        .await?
        .assert_auth_ok()
        .await
}

#[tokio::test]
async fn test_session_seed_v2_success() -> eyre::Result<()> {
    RpModuleTestSetupV2::new(Query::bound_session_seed)
        .await?
        .assert_auth_ok()
        .await
}

#[tokio::test]
async fn test_session_action_v2_success() -> eyre::Result<()> {
    RpModuleTestSetupV2::new(|infra| Query::unbound_session(infra, OprfPrefix::SessionAction))
        .await?
        .assert_auth_ok()
        .await
}

#[tokio::test]
async fn test_billing_v2_success() -> eyre::Result<()> {
    let infra = AuthModulesTestSetup::new(SetupKind::RpModule).await?;
    let query = Query::billing(&infra).await?;
    RpModuleTestSetupV2::for_query(infra, query)?
        .assert_auth_ok()
        .await
}

#[tokio::test]
async fn test_v2_invalid_proof() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetupV2::new_session_seed().await?;
    setup.request.auth.proof.narg_string[0] ^= 1;
    setup
        .assert_auth_err(error_codes::INVALID_QUERY_PROOF)
        .await;
    Ok(())
}

#[tokio::test]
async fn test_v2_tampered_blinded_query() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetupV2::new_session_seed().await?;
    setup.request.blinded_query = rand::random();
    setup
        .assert_auth_err(error_codes::INVALID_QUERY_PROOF)
        .await;
    Ok(())
}

/// Reject a valid proof generated for a different blinded query.
#[tokio::test]
async fn test_v2_wrong_query() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetupV2::new_session_seed().await?;
    setup.request.auth.proof = setup.query.v2_request(&setup.infra)?.auth.proof;
    setup
        .assert_auth_err(error_codes::INVALID_QUERY_PROOF)
        .await;
    Ok(())
}

#[tokio::test]
async fn test_v2_tampered_action() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetupV2::new(Query::uniqueness).await?;
    setup.resign(|action, _| *action = action_with_msb(OprfPrefix::Uniqueness as u8));
    setup
        .assert_auth_err(error_codes::INVALID_QUERY_PROOF)
        .await;
    Ok(())
}

#[tokio::test]
async fn test_v2_tampered_nonce() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetupV2::new(Query::uniqueness).await?;
    setup.resign(|_, nonce| *nonce = rand::random());
    setup
        .assert_auth_err(error_codes::INVALID_QUERY_PROOF)
        .await;
    Ok(())
}

/// A V2 request that arrives while every `ProveKit` verification slot is taken waits for one and
/// is then accepted.
#[tokio::test]
async fn test_v2_waits_for_a_verification_slot() -> eyre::Result<()> {
    let mut setup = RpModuleTestSetupV2::new_session_seed().await?;
    let slots = Arc::new(Semaphore::new(0));
    Arc::get_mut(&mut setup.request_authenticator.0)
        .expect("the test holds the only reference")
        .query_proof_verifier
        .provekit_slots = Arc::clone(&slots);
    let mut authentication =
        std::pin::pin!(setup.request_authenticator.authenticate(&setup.request));
    tokio::time::timeout(Duration::from_millis(200), &mut authentication)
        .await
        .expect_err("should wait while no slot is free");
    slots.add_permits(1);
    let oprf_key_id = authentication.await?;
    assert_eq!(setup.infra.setup.rp_fixture.oprf_key_id, oprf_key_id);
    Ok(())
}

/// A nonce consumed through the V2 route cannot be replayed through a V1 route.
#[tokio::test]
async fn test_replay_v2_on_v1() -> eyre::Result<()> {
    let setup = RpModuleTestSetupV2::new_session_seed().await?;
    let (v1_route, v1_request) = setup.v1()?;
    setup.assert_auth_ok().await?;
    let auth_error = v1_route
        .authenticate(&v1_request)
        .await
        .expect_err("should fail");
    assert_eq!(auth_error.code(), error_codes::DUPLICATE_NONCE);
    Ok(())
}

/// A nonce consumed through a V1 route cannot be replayed through the V2 route.
#[tokio::test]
async fn test_replay_v1_on_v2() -> eyre::Result<()> {
    let setup = RpModuleTestSetupV2::new_session_seed().await?;
    let (v1_route, v1_request) = setup.v1()?;
    v1_route.authenticate(&v1_request).await?;
    setup.assert_auth_err(error_codes::DUPLICATE_NONCE).await;
    Ok(())
}

// ── V2 request checks before the RP signature and the query proof ───────
//
// These requests fail before the node fetches their RP or verifies their query proof, so they
// need neither a registry nor a valid proof.

/// A V2 billing query of dummy data for the current period of the test Billing Contract.
fn billing_request_v2() -> OprfRequest<RpOprfRequestAuthV2> {
    let scope = BillingContext {
        rp_id: wip101::tests::dummy_auth().rp_id,
        ..billing_scope(NOVEMBER_2026)
    };
    query::tests::v2_request(
        scope.billing_action(),
        query::tests::dummy_eoa_auth(),
        RpQuery::Billing {
            signed_action: action_with_msb(OprfPrefix::EmbeddingSimilarity as u8).into(),
            scope,
        },
    )
}

/// One V2 request of dummy data per module, each rejected with its close code by a node
/// without a Billing Contract: a uniqueness query for a session-seed action, a session query for
/// a uniqueness action, and a billing query.
fn rejected_requests_v2() -> [(OprfRequest<RpOprfRequestAuthV2>, u16); 3] {
    let mislabeled = |prefix: OprfPrefix, query| {
        query::tests::v2_request(
            action_with_msb(prefix as u8).into(),
            query::tests::dummy_eoa_auth(),
            query,
        )
    };
    [
        (
            mislabeled(OprfPrefix::SessionOprfSeed, RpQuery::Uniqueness),
            error_codes::INVALID_ACTION_NULLIFIER,
        ),
        (
            mislabeled(
                OprfPrefix::Uniqueness,
                RpQuery::Session {
                    signed_action: None,
                },
            ),
            error_codes::INVALID_ACTION_SESSION,
        ),
        (billing_request_v2(), error_codes::BILLING_QUERIES_DISABLED),
    ]
}

/// Sends `rejected_requests_v2` to the V2 route and asserts each close code.
async fn assert_requests_rejected_v2() {
    let route = RpRouteV2(Arc::new(mock_rp_auth(Asserter::new().into())));
    for (request, code) in rejected_requests_v2() {
        let auth_error = route.authenticate(&request).await.expect_err("should fail");
        assert_eq!(auth_error.code(), code);
    }
}

#[tokio::test]
async fn test_v2_route_checks_the_query_before_its_rp() {
    assert_requests_rejected_v2().await;
}

/// A V2 request is counted once, as a hit of the module that serves its V1 queries.
#[test]
fn test_v2_hit_is_counted_by_its_query_before_validation() {
    assert_eq!(
        auth_hits(assert_requests_rejected_v2()),
        [
            hit("billing", "v2"),
            hit("nullifier", "v2"),
            hit("session", "v2")
        ]
    );
}

// ── V2 RP authorization dispatch ─────────────────────────────────────────

fn wip101_auth() -> RpAuth {
    RpAuth::Wip101 {
        data: Bytes::from_static(&[0x01]),
    }
}

/// V2 requests of dummy data with `rp_auth`, one per query that carries no signed action.
fn requests_without_signed_action(rp_auth: &RpAuth) -> [OprfRequest<RpOprfRequestAuthV2>; 3] {
    [
        (OprfPrefix::Uniqueness, RpQuery::Uniqueness),
        (
            OprfPrefix::SessionOprfSeed,
            RpQuery::Session {
                signed_action: None,
            },
        ),
        (
            OprfPrefix::SessionAction,
            RpQuery::Session {
                signed_action: None,
            },
        ),
    ]
    .map(|(prefix, query)| {
        query::tests::v2_request(action_with_msb(prefix as u8).into(), rp_auth.clone(), query)
    })
}

/// V2 requests of dummy data with `rp_auth`, one per query that carries a signed action.
fn requests_with_signed_action(rp_auth: &RpAuth) -> [OprfRequest<RpOprfRequestAuthV2>; 2] {
    let seed = query::tests::v2_request(
        action_with_msb(OprfPrefix::SessionOprfSeed as u8).into(),
        rp_auth.clone(),
        RpQuery::Session {
            signed_action: Some(SessionSignedAction::Uniqueness(
                action_with_msb(OprfPrefix::Uniqueness as u8).into(),
            )),
        },
    );
    let mut billing = billing_request_v2();
    billing.auth.rp_auth = rp_auth.clone();
    [seed, billing]
}

fn decoded_v2(request: &OprfRequest<RpOprfRequestAuthV2>) -> query::RpRequest<'_> {
    query::decode_v2(request).expect("valid query")
}

#[tokio::test]
async fn test_dispatch_v2_eoa_signer_rejects_wip101_auth() {
    let authenticator = mock_rp_auth(Asserter::new().into());
    let rp = wip101::tests::relying_party(RpAccountType::Eoa);
    let requests = requests_without_signed_action(&wip101_auth())
        .into_iter()
        .chain(requests_with_signed_action(&wip101_auth()));
    for request in requests {
        let result = authenticator.check_signer(&rp, &decoded_v2(&request)).await;
        assert!(matches!(result, Err(RpModuleError::RpSignatureMissing)));
    }
}

/// The Authenticator sends an EOA auth for every RP; a contract-backed RP's WIP-101 contract then
/// verifies the request without auxiliary data.
#[tokio::test]
async fn test_dispatch_v2_contract_signer_verifies_wip101() {
    let rp = wip101::tests::relying_party(RpAccountType::Contract);
    for rp_auth in [query::tests::dummy_eoa_auth(), wip101_auth()] {
        for request in requests_without_signed_action(&rp_auth) {
            mock_rp_auth(wip101::tests::provider_with_success(
                &wip101::tests::success_magic_response(),
            ))
            .check_signer(&rp, &decoded_v2(&request))
            .await
            .expect("contract RP with valid WIP101 response should pass");
        }
    }
}

#[tokio::test]
async fn test_dispatch_v2_contract_signer_rejects_signed_actions() {
    let authenticator = mock_rp_auth(Asserter::new().into());
    let rp = wip101::tests::relying_party(RpAccountType::Contract);
    for request in requests_with_signed_action(&query::tests::dummy_eoa_auth()) {
        let error = authenticator
            .check_signer(&rp, &decoded_v2(&request))
            .await
            .expect_err("a signed action on a contract RP must fail");
        assert!(matches!(
            error,
            RpModuleError::InvalidRpSignatureVerification { .. }
        ));
    }
}

#[tokio::test]
async fn test_dispatch_v2_incompatible_wip101_signer() {
    let authenticator = mock_rp_auth(Asserter::new().into());
    let rp = wip101::tests::relying_party(RpAccountType::IncompatibleWip101);
    let rp_auth = query::tests::dummy_eoa_auth();
    let requests = requests_without_signed_action(&rp_auth)
        .into_iter()
        .chain(requests_with_signed_action(&rp_auth));
    for request in requests {
        let result = authenticator.check_signer(&rp, &decoded_v2(&request)).await;
        assert!(matches!(
            result,
            Err(RpModuleError::Wip101(Wip101Error::IncompatibleRpSigner))
        ));
    }
}
