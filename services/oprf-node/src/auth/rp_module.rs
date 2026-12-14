//! Unified RP-authenticated OPRF module.
//!
//! Both the session and uniqueness modules share identical struct fields, init
//! logic, and query-proof verification. They differ only in:
//! - which [`OprfPrefix`] the action field must carry ([`OprfPrefix::Uniqueness`] for uniqueness vs
//!   [`OprfPrefix::SessionOprfSeed`]/[`OprfPrefix::SessionAction`] for sessions)
//! - whether the action is included in the RP signature. Some for uniqueness, none for session. For session-seed queries initiated by an RP request for a uniqueness proof
//!   (MSB `0x00`) or a Proof of Embedding Similarity (MSB `0x03`), the request's action is part of the data the RP signs over and is included in the
//!   `rp_signature_verification` field.
//! - which [`WorldIdRequestAuthError`] variant is returned for an invalid action
//!
//! The uniqueness module also serves WIP-107 billing queries: their action is the `billingAction`
//! of a billing context, which the RP does not sign. Such a query carries the signed `0x03` action
//! and the context, and consumes its own nonce scope. A Groth16 billing query is a uniqueness
//! request with [`RpSignatureVerification::Billing`]; a `ProveKit` one is a
//! [`BillingOprfRequestAuthProveKit`] on its own route.
//!
//! For Groth16 requests, [`RpModuleKind`] captures these differences; [`RpModuleAuth`] holds the
//! shared state and branches on the kind at runtime. `ProveKit` requests carry their kind in their
//! type: [`NullifierRpModuleAuthProveKit`], [`BillingRpModuleAuthProveKit`] and
//! [`SessionRpModuleAuthProveKit`] each run the checks of their route with the state of the
//! [`RpModuleAuth`] they wrap, and ignore its kind.

use crate::{
    auth::{
        Groth16QueryProof, QueryProofVerifier, QueryProofVerifierError, QueryPublicInputs,
        merkle_watcher::{MerkleWatcher, MerkleWatcherError},
        nonce_history::{DuplicateNonce, NonceHistory, NonceScope},
        rp_registry_watcher::{RpRegistryWatcher, RpRegistryWatcherError},
    },
    config::BillingContractConfig,
    metrics,
};
use alloy::primitives::{Address, Bytes, Signature, U256};
use async_trait::async_trait;
use chrono::Utc;
use std::{fmt, sync::Arc, time::Duration};
use taceo_nodes_common::web3;
use taceo_oprf::types::{
    OprfKeyId,
    api::{OprfRequest, OprfRequestAuthenticator, OprfRequestAuthenticatorError},
};
use tracing::instrument;
use world_id_primitives::{
    FieldElement, OprfPrefix, OprfPrefixedFieldElement as _,
    billing::{BILLED_ACTION_PREFIX, BillingContext},
    oprf::{
        BillingOprfRequestAuthProveKit, NullifierOprfRequestAuthGroth16,
        NullifierOprfRequestAuthProveKit, RpAuth, RpSignatureVerification,
        SessionOprfRequestAuthProveKit, SessionSignedAction, WorldIdRequestAuthError,
    },
    rp::RpId,
};
use world_id_proof::{OprfQueryMode, WhirR1CSProof};

pub(crate) mod wip101;

/// Distinguishes the two RP-authenticated OPRF modules of Groth16 requests.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RpModuleKind {
    /// Session module: action MSB must be `0x01` (seed) or `0x02` (action); action is NOT
    /// signed. Seed queries may carry a uniqueness action as RP signature verification data,
    /// in which case the signature is verified over the action-inclusive message
    /// (create-and-bind).
    Session,
    /// Uniqueness module: action MSB must be `0x00`; action IS signed. A billing query instead
    /// carries the signed `0x03` action as verification data, and its action is the recomputed
    /// `billingAction`.
    Uniqueness,
}

impl fmt::Display for RpModuleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RpModuleKind::Session => write!(f, "session (action MSB must be 0x01 or 0x02)"),
            RpModuleKind::Uniqueness => write!(f, "uniqueness (action MSB must be 0x00)"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum RpModuleError {
    #[error("Invalid action for session (action MSB must be 0x01 or 0x02): {action}")]
    InvalidActionSession { action: FieldElement },

    #[error("Invalid action for uniqueness (action MSB must be 0x00): {action}")]
    InvalidActionUniqueness { action: FieldElement },
    #[error("Invalid RP signature verification data: {context}")]
    InvalidRpSignatureVerification { context: &'static str },
    #[error("Invalid billing query: {context}")]
    InvalidBillingQuery { context: &'static str },
    #[error("Billing queries are disabled: no Billing Contract is configured")]
    BillingQueriesDisabled,
    #[error("Could not verify query proof")]
    InvalidQueryProof,
    #[error(transparent)]
    MerkleWatcher(#[from] Arc<MerkleWatcherError>),
    #[error(transparent)]
    RpRegistry(#[from] Arc<RpRegistryWatcherError>),
    #[error("created_at in request too old, created_at={created_at:?}, current={current:?}")]
    TimestampTooOld {
        created_at: chrono::DateTime<Utc>,
        current: chrono::DateTime<Utc>,
    },
    #[error(
        "expires_at in request too far in future, created_at={created_at:?}, expires_at={expires_at:?}"
    )]
    ExpiresAtTooFarInFuture {
        expires_at: chrono::DateTime<Utc>,
        created_at: chrono::DateTime<Utc>,
    },
    #[error(
        "created_at in request too far in future, created_at={created_at:?}, current={current:?}"
    )]
    TimestampTooFarInFuture {
        created_at: chrono::DateTime<Utc>,
        current: chrono::DateTime<Utc>,
    },
    #[error("RP signature expired at {expired_timestamp:?}, current={current:?}")]
    RpSignatureExpired {
        current: chrono::DateTime<Utc>,
        expired_timestamp: chrono::DateTime<Utc>,
    },
    #[error("Invalid Unix timestamp: {0}")]
    InvalidTimestamp(u64),
    #[error("Cannot build signature: {0}")]
    CorruptSignature(#[from] alloy::primitives::SignatureError),
    #[error("Invalid RP signature - recover signer failed")]
    InvalidSignature,
    #[error("RP signature is required for EOA-backed signers")]
    RpSignatureMissing,
    #[error(transparent)]
    DuplicateNonce(#[from] DuplicateNonce),
    #[error(transparent)]
    Wip101(#[from] wip101::Wip101Error),
    #[error("Every ProveKit verification slot is taken")]
    Overloaded,
    #[error("Internal error: {0:?}")]
    Internal(#[from] eyre::Report),
}

impl From<QueryProofVerifierError> for RpModuleError {
    fn from(value: QueryProofVerifierError) -> Self {
        match value {
            QueryProofVerifierError::Overloaded => Self::Overloaded,
            QueryProofVerifierError::Internal(report) => Self::Internal(report),
        }
    }
}

impl From<&RpModuleError> for WorldIdRequestAuthError {
    fn from(value: &RpModuleError) -> Self {
        match value {
            RpModuleError::InvalidActionSession { .. } => Self::InvalidActionSession,
            RpModuleError::InvalidActionUniqueness { .. } => Self::InvalidActionNullifier,
            RpModuleError::InvalidRpSignatureVerification { .. } => {
                Self::InvalidRpSignatureVerification
            }
            RpModuleError::InvalidBillingQuery { .. } => Self::InvalidBillingQuery,
            RpModuleError::BillingQueriesDisabled => Self::BillingQueriesDisabled,
            RpModuleError::InvalidQueryProof => Self::InvalidQueryProof,
            RpModuleError::MerkleWatcher(e) => Self::from(e.as_ref()),
            RpModuleError::RpRegistry(e) => Self::from(e.as_ref()),
            RpModuleError::TimestampTooOld { .. } => Self::CreatedAtTooOld,
            RpModuleError::TimestampTooFarInFuture { .. } => Self::CreatedAtTooFarInFuture,
            RpModuleError::ExpiresAtTooFarInFuture { .. } => Self::ExpiresAtTooFarInFuture,
            RpModuleError::RpSignatureExpired { .. } => Self::RpSignatureExpired,
            RpModuleError::InvalidTimestamp(_) => Self::InvalidTimestamp,
            RpModuleError::RpSignatureMissing => Self::RpSignatureMissing,
            RpModuleError::CorruptSignature(_) | RpModuleError::InvalidSignature => {
                Self::InvalidRpSignature
            }
            RpModuleError::DuplicateNonce(_) => Self::DuplicateNonce,
            RpModuleError::Wip101(e) => Self::from(e),
            RpModuleError::Overloaded => Self::Overloaded,
            RpModuleError::Internal(_) => Self::Internal,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RpAccountType {
    Eoa,
    Contract,
    IncompatibleWip101,
}

impl fmt::Display for RpAccountType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpAccountType::Eoa => write!(f, "eoa"),
            RpAccountType::Contract => write!(f, "contract"),
            RpAccountType::IncompatibleWip101 => write!(f, "incompatible wip101 contract"),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RelyingParty {
    pub(crate) signer: Address,
    pub(crate) oprf_key_id: OprfKeyId,
    pub(crate) account_type: RpAccountType,
}

pub(crate) struct RpModuleAuth {
    kind: RpModuleKind,
    rp_registry_watcher: RpRegistryWatcher,
    nonce_history: NonceHistory,
    created_at_max_difference: chrono::Duration,
    expires_at_max_difference: chrono::Duration,
    timeout_external_eth_call: Duration,
    merkle_watcher: MerkleWatcher,
    rpc_provider: web3::HttpRpcProvider,
    query_proof_verifier: QueryProofVerifier,
    billing: Option<BillingContractConfig>,
}

impl RelyingParty {
    fn verify_eoa(
        &self,
        action: Option<ark_babyjubjub::Fq>,
        request: &OprfRequest<NullifierOprfRequestAuthGroth16>,
    ) -> Result<(), RpModuleError> {
        let signature = request
            .auth
            .signature
            .ok_or_else(|| RpModuleError::RpSignatureMissing)?;
        if request.auth.wip101_data.is_some() {
            return Err(RpModuleError::Wip101(wip101::Wip101Error::AuxDataOnEoa));
        }
        self.verify_eoa_signature(
            &signature,
            request.auth.nonce,
            request.auth.created_at,
            request.auth.expires_at,
            action,
        )
    }

    /// Checks that the RP signed the request with `nonce`, `created_at`, `expires_at` and, if
    /// its signature covers one, `action`.
    fn verify_eoa_signature(
        &self,
        signature: &Signature,
        nonce: ark_babyjubjub::Fq,
        created_at: u64,
        expires_at: u64,
        action: Option<ark_babyjubjub::Fq>,
    ) -> Result<(), RpModuleError> {
        let msg = world_id_primitives::rp::compute_rp_signature_msg(
            nonce, created_at, expires_at, action,
        );

        tracing::trace!("check RP signature...");
        let recovered = signature.recover_address_from_msg(msg)?;
        if recovered != self.signer {
            return Err(RpModuleError::InvalidSignature);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct RpModuleAuthArgs {
    pub(crate) merkle_watcher: MerkleWatcher,
    pub(crate) rp_registry_watcher: RpRegistryWatcher,
    pub(crate) nonce_history: NonceHistory,
    pub(crate) created_at_max_difference: chrono::Duration,
    pub(crate) expires_at_max_difference: chrono::Duration,
    pub(crate) timeout_external_eth_call: Duration,
    pub(crate) rpc_provider: web3::HttpRpcProvider,
    pub(crate) query_proof_verifier: QueryProofVerifier,
    /// The Billing Contract billing queries must be for; `None` rejects every billing query.
    pub(crate) billing: Option<BillingContractConfig>,
}

impl RpModuleAuth {
    /// Initializes a session-module authenticator.
    pub(crate) fn new_session(args: RpModuleAuthArgs) -> Self {
        Self::new(RpModuleKind::Session, args)
    }

    /// Initializes a uniqueness-module authenticator.
    pub(crate) fn new_uniqueness(args: RpModuleAuthArgs) -> Self {
        Self::new(RpModuleKind::Uniqueness, args)
    }

    fn new(kind: RpModuleKind, args: RpModuleAuthArgs) -> Self {
        let RpModuleAuthArgs {
            merkle_watcher,
            rp_registry_watcher,
            nonce_history,
            created_at_max_difference,
            expires_at_max_difference,
            timeout_external_eth_call,
            rpc_provider,
            query_proof_verifier,
            billing,
        } = args;
        Self {
            kind,
            rp_registry_watcher,
            nonce_history,
            created_at_max_difference,
            expires_at_max_difference,
            timeout_external_eth_call,
            merkle_watcher,
            rpc_provider,
            query_proof_verifier,
            billing,
        }
    }

    /// Checks that the signature has not expired and that the request timestamp
    /// is within the configured window around the node's system time.
    fn validate_timestamps(&self, created_at: u64, expires_at: u64) -> Result<(), RpModuleError> {
        let current_time = Utc::now();

        tracing::trace!("checking expiration timestamp on signature...");
        let expires_at = parse_timestamp(expires_at)?;
        if expires_at <= current_time {
            return Err(RpModuleError::RpSignatureExpired {
                current: current_time,
                expired_timestamp: expires_at,
            });
        }

        tracing::trace!("checking timestamp on signature...");
        let created_at = parse_timestamp(created_at)?;
        if created_at > current_time + self.created_at_max_difference {
            return Err(RpModuleError::TimestampTooFarInFuture {
                created_at,
                current: current_time,
            });
        }
        if created_at < current_time - self.created_at_max_difference {
            return Err(RpModuleError::TimestampTooOld {
                created_at,
                current: current_time,
            });
        }

        tracing::trace!("checking delta between created at and expires_at...");
        let max_expires_at = created_at + self.expires_at_max_difference;
        if expires_at > max_expires_at {
            return Err(RpModuleError::ExpiresAtTooFarInFuture {
                expires_at,
                created_at,
            });
        }
        Ok(())
    }

    async fn ensure_signature_valid(
        &self,
        rp: &RelyingParty,
        action: ark_babyjubjub::Fq,
        request: &OprfRequest<NullifierOprfRequestAuthGroth16>,
    ) -> Result<(), RpModuleError> {
        match rp.account_type {
            RpAccountType::Eoa => {
                tracing::trace!("RP signer is EOA");
                let action = match self.kind {
                    // A billing query's action is the unsigned `billingAction`; the RP signed the
                    // action it carries as verification data.
                    RpModuleKind::Uniqueness => match request.auth.rp_signature_verification {
                        None => Some(action),
                        Some(RpSignatureVerification::Billing {
                            action: signed_action,
                            ..
                        }) => Some(*signed_action),
                        Some(_) => {
                            return Err(RpModuleError::InvalidRpSignatureVerification {
                                context: "only billing verification data is allowed on the uniqueness module",
                            });
                        }
                    },
                    // Session RP signatures do not include the action, unless the request
                    // carries the signed action as verification data (create-and-bind, or an
                    // embedding similarity request).
                    RpModuleKind::Session => request
                        .auth
                        .rp_signature_verification
                        .map(|verification| *verification.action()),
                };
                rp.verify_eoa(action, request)
            }
            RpAccountType::Contract => {
                // TODO(session-proofs): WIP-101 does not currently support session proofs.
                if request.auth.rp_signature_verification.is_some() {
                    return Err(RpModuleError::InvalidRpSignatureVerification {
                        context: "not supported for WIP101 contract-backed RPs",
                    });
                }
                Ok(rp
                    .verify_wip101(
                        action,
                        &request.auth,
                        &self.rpc_provider,
                        self.timeout_external_eth_call,
                    )
                    .await?)
            }
            RpAccountType::IncompatibleWip101 => {
                tracing::trace!("RP signer is incompatible WIP101");
                Err(RpModuleError::Wip101(
                    wip101::Wip101Error::IncompatibleRpSigner,
                ))
            }
        }
    }

    async fn verify_rp_signature(
        &self,
        action: ark_babyjubjub::Fq,
        request: &OprfRequest<NullifierOprfRequestAuthGroth16>,
    ) -> Result<OprfKeyId, RpModuleError> {
        self.validate_timestamps(request.auth.created_at, request.auth.expires_at)?;

        tracing::trace!("fetching RP info...");
        // fetch the RP info
        let rp = self.rp_registry_watcher.get_rp(request.auth.rp_id).await?;

        self.ensure_signature_valid(&rp, action, request).await?;

        tracing::trace!("RP signature authentication successful");
        Ok(rp.oprf_key_id)
    }

    /// Checks a billing query (WIP-107 §4.5) at `now` before its RP signature and query proof: the
    /// signed action is a Proof of Embedding Similarity's, `scope` names this node's Billing
    /// Contract, the request's RP and a canonical period active at `now`, and `action` is the
    /// `billingAction` of `scope`.
    fn check_billing_query(
        &self,
        action: FieldElement,
        signed_action: FieldElement,
        scope: &BillingContext,
        rp_id: RpId,
        now: u64,
    ) -> Result<(), RpModuleError> {
        let billing = self.billing.ok_or(RpModuleError::BillingQueriesDisabled)?;
        let invalid = |context| Err(RpModuleError::InvalidBillingQuery { context });
        if !signed_action.has_prefix(BILLED_ACTION_PREFIX) {
            return invalid("signed action MSB must be 0x03");
        }
        if scope.chain_id != U256::from(billing.chain_id)
            || scope.billing_contract != billing.contract
        {
            return invalid("scope names another Billing Contract");
        }
        if scope.rp_id != rp_id {
            return invalid("scope names another RP");
        }
        // Also rejects a noncanonical `period_start`.
        if !scope.is_active_at(now) {
            return invalid("period_start is not a canonical period active now");
        }
        if action != scope.billing_action() {
            return invalid("action is not the billing action of scope");
        }
        Ok(())
    }

    async fn authenticate_inner_groth16(
        &self,
        request: &OprfRequest<NullifierOprfRequestAuthGroth16>,
    ) -> Result<OprfKeyId, RpModuleError> {
        tracing::trace!("Validating action for {}", self.kind);
        let action = FieldElement::from(request.auth.action);
        let mode = OprfQueryMode::Groth16;

        // Validate the action per kind and derive the nonce scope it consumes.
        // RP signature verification data is only valid on session-seed queries
        let nonce_scope = match self.kind {
            RpModuleKind::Session => {
                metrics::auth_module::inc_session(mode);
                if action.has_prefix(OprfPrefix::SessionOprfSeed) {
                    match request.auth.rp_signature_verification {
                        Some(RpSignatureVerification::Billing { .. }) => {
                            return Err(RpModuleError::InvalidRpSignatureVerification {
                                context: "billing verification data is only allowed on billing queries",
                            });
                        }
                        Some(verification)
                            if !verification.action().has_prefix(verification.prefix()) =>
                        {
                            return Err(RpModuleError::InvalidRpSignatureVerification {
                                context: "signed action MSB does not match its kind (0x00 uniqueness, 0x03 embedding similarity)",
                            });
                        }
                        _ => {}
                    }
                    NonceScope::SessionOprfSeed
                } else if action.has_prefix(OprfPrefix::SessionAction) {
                    if request.auth.rp_signature_verification.is_some() {
                        return Err(RpModuleError::InvalidRpSignatureVerification {
                            context: "only allowed on session-seed queries",
                        });
                    }
                    NonceScope::SessionAction
                } else {
                    return Err(RpModuleError::InvalidActionSession { action });
                }
            }
            RpModuleKind::Uniqueness => {
                metrics::auth_module::inc_nullifier(mode);
                match request.auth.rp_signature_verification {
                    None => {
                        if !action.has_prefix(OprfPrefix::Uniqueness) {
                            return Err(RpModuleError::InvalidActionUniqueness { action });
                        }
                        NonceScope::Uniqueness
                    }
                    Some(RpSignatureVerification::Billing {
                        action: signed_action,
                        scope,
                    }) => {
                        metrics::auth_module::inc_billing(mode);
                        self.check_billing_query(
                            action,
                            signed_action,
                            &scope,
                            request.auth.rp_id,
                            unix_now()?,
                        )?;
                        NonceScope::Billing
                    }
                    Some(_) => {
                        return Err(RpModuleError::InvalidRpSignatureVerification {
                            context: "only billing verification data is allowed on the uniqueness module",
                        });
                    }
                }
            }
        };

        let (verify_rp_signature_check, merkle_check) = tokio::join!(
            self.verify_rp_signature(request.auth.action, request),
            self.merkle_watcher
                .ensure_root_valid(FieldElement::from(request.auth.merkle_root))
        );

        let oprf_key_id = verify_rp_signature_check?;
        merkle_check?;

        self.verify_query_proofs_and_consume_nonce(
            &request.auth.proof,
            None,
            QueryPublicInputs {
                blinded_query: request.blinded_query,
                merkle_root: request.auth.merkle_root,
                oprf_key_id,
                action: request.auth.action,
                nonce: request.auth.nonce,
            },
            nonce_scope,
        )
        .await?;
        Ok(oprf_key_id)
    }

    /// Authenticates a `ProveKit` request on the uniqueness module, with the checks of a Groth16
    /// request plus its `ProveKit` query proof.
    async fn authenticate_inner_provekit_nullifier(
        &self,
        request: &OprfRequest<NullifierOprfRequestAuthProveKit>,
    ) -> Result<OprfKeyId, RpModuleError> {
        let auth = &request.auth;
        let action = FieldElement::from(auth.action);
        metrics::auth_module::inc_nullifier(OprfQueryMode::ProveKit);
        if !action.has_prefix(OprfPrefix::Uniqueness) {
            return Err(RpModuleError::InvalidActionUniqueness { action });
        }

        let (verify_rp_check, merkle_check) = tokio::join!(
            self.verify_rp_provekit_nullifier(auth),
            self.merkle_watcher
                .ensure_root_valid(FieldElement::from(auth.merkle_root))
        );
        let oprf_key_id = verify_rp_check?;
        merkle_check?;

        self.verify_query_proofs_and_consume_nonce(
            &auth.groth16_proof,
            Some(&auth.provekit_proof),
            QueryPublicInputs {
                blinded_query: request.blinded_query,
                merkle_root: auth.merkle_root,
                oprf_key_id,
                action: auth.action,
                nonce: auth.nonce,
            },
            NonceScope::Uniqueness,
        )
        .await?;
        Ok(oprf_key_id)
    }

    /// Authenticates a `ProveKit` billing query (WIP-107 §4.5), with the checks of a Groth16
    /// billing query on the uniqueness module plus its `ProveKit` query proof.
    async fn authenticate_inner_provekit_billing(
        &self,
        request: &OprfRequest<BillingOprfRequestAuthProveKit>,
    ) -> Result<OprfKeyId, RpModuleError> {
        let auth = &request.auth;
        metrics::auth_module::inc_billing(OprfQueryMode::ProveKit);
        self.check_billing_query(
            FieldElement::from(auth.action),
            auth.signed_action,
            &auth.scope,
            auth.rp_id,
            unix_now()?,
        )?;

        let (verify_rp_check, merkle_check) = tokio::join!(
            self.verify_rp_provekit_billing(auth),
            self.merkle_watcher
                .ensure_root_valid(FieldElement::from(auth.merkle_root))
        );
        let oprf_key_id = verify_rp_check?;
        merkle_check?;

        self.verify_query_proofs_and_consume_nonce(
            &auth.groth16_proof,
            Some(&auth.provekit_proof),
            QueryPublicInputs {
                blinded_query: request.blinded_query,
                merkle_root: auth.merkle_root,
                oprf_key_id,
                action: auth.action,
                nonce: auth.nonce,
            },
            NonceScope::Billing,
        )
        .await?;
        Ok(oprf_key_id)
    }

    /// Authenticates a `ProveKit` request on the session module, with the checks of a Groth16
    /// request plus its `ProveKit` query proof.
    async fn authenticate_inner_provekit_session(
        &self,
        request: &OprfRequest<SessionOprfRequestAuthProveKit>,
    ) -> Result<OprfKeyId, RpModuleError> {
        let auth = &request.auth;
        let action = FieldElement::from(auth.action);
        metrics::auth_module::inc_session(OprfQueryMode::ProveKit);

        // A signed action is only valid on session-seed queries.
        let nonce_scope = if action.has_prefix(OprfPrefix::SessionOprfSeed) {
            let signed_action_valid = match auth.signed_action {
                None => true,
                Some(SessionSignedAction::Uniqueness(signed)) => {
                    signed.has_prefix(OprfPrefix::Uniqueness)
                }
                Some(SessionSignedAction::EmbeddingSimilarity(signed)) => {
                    signed.has_prefix(OprfPrefix::EmbeddingSimilarity)
                }
            };
            if !signed_action_valid {
                return Err(RpModuleError::InvalidRpSignatureVerification {
                    context: "signed action MSB does not match its kind (0x00 uniqueness, 0x03 embedding similarity)",
                });
            }
            NonceScope::SessionOprfSeed
        } else if action.has_prefix(OprfPrefix::SessionAction) {
            if auth.signed_action.is_some() {
                return Err(RpModuleError::InvalidRpSignatureVerification {
                    context: "only allowed on session-seed queries",
                });
            }
            NonceScope::SessionAction
        } else {
            return Err(RpModuleError::InvalidActionSession { action });
        };

        let (verify_rp_check, merkle_check) = tokio::join!(
            self.verify_rp_provekit_session(auth),
            self.merkle_watcher
                .ensure_root_valid(FieldElement::from(auth.merkle_root))
        );
        let oprf_key_id = verify_rp_check?;
        merkle_check?;

        self.verify_query_proofs_and_consume_nonce(
            &auth.groth16_proof,
            Some(&auth.provekit_proof),
            QueryPublicInputs {
                blinded_query: request.blinded_query,
                merkle_root: auth.merkle_root,
                oprf_key_id,
                action: auth.action,
                nonce: auth.nonce,
            },
            nonce_scope,
        )
        .await?;
        Ok(oprf_key_id)
    }

    /// Checks the timestamps and the RP authorization of a `ProveKit` nullifier request and returns
    /// the RP's OPRF key.
    async fn verify_rp_provekit_nullifier(
        &self,
        auth: &NullifierOprfRequestAuthProveKit,
    ) -> Result<OprfKeyId, RpModuleError> {
        self.validate_timestamps(auth.created_at, auth.expires_at)?;
        tracing::trace!("fetching RP info...");
        let rp = self.rp_registry_watcher.get_rp(auth.rp_id).await?;
        self.ensure_rp_auth_provekit_nullifier(&rp, auth).await?;
        tracing::trace!("RP signature authentication successful");
        Ok(rp.oprf_key_id)
    }

    /// Checks the timestamps and the RP authorization of a `ProveKit` billing query and returns the
    /// RP's OPRF key.
    async fn verify_rp_provekit_billing(
        &self,
        auth: &BillingOprfRequestAuthProveKit,
    ) -> Result<OprfKeyId, RpModuleError> {
        self.validate_timestamps(auth.created_at, auth.expires_at)?;
        tracing::trace!("fetching RP info...");
        let rp = self.rp_registry_watcher.get_rp(auth.rp_id).await?;
        Self::ensure_rp_auth_provekit_billing(&rp, auth)?;
        tracing::trace!("RP signature authentication successful");
        Ok(rp.oprf_key_id)
    }

    /// Checks the timestamps and the RP authorization of a `ProveKit` session request and returns
    /// the RP's OPRF key.
    async fn verify_rp_provekit_session(
        &self,
        auth: &SessionOprfRequestAuthProveKit,
    ) -> Result<OprfKeyId, RpModuleError> {
        self.validate_timestamps(auth.created_at, auth.expires_at)?;
        tracing::trace!("fetching RP info...");
        let rp = self.rp_registry_watcher.get_rp(auth.rp_id).await?;
        self.ensure_rp_auth_provekit_session(&rp, auth).await?;
        tracing::trace!("RP signature authentication successful");
        Ok(rp.oprf_key_id)
    }

    /// Checks that `rp` authorized a `ProveKit` nullifier request: by its signature over the action
    /// for an EOA, by its WIP-101 contract otherwise.
    async fn ensure_rp_auth_provekit_nullifier(
        &self,
        rp: &RelyingParty,
        auth: &NullifierOprfRequestAuthProveKit,
    ) -> Result<(), RpModuleError> {
        match rp.account_type {
            RpAccountType::Eoa => {
                tracing::trace!("RP signer is EOA");
                let RpAuth::Eoa { signature } = &auth.rp_auth else {
                    return Err(RpModuleError::RpSignatureMissing);
                };
                rp.verify_eoa_signature(
                    signature,
                    auth.nonce,
                    auth.created_at,
                    auth.expires_at,
                    Some(auth.action),
                )
            }
            RpAccountType::Contract => {
                let request = wip101::verify_rp_request_call(
                    auth.nonce,
                    auth.created_at,
                    auth.expires_at,
                    auth.action,
                    wip101_data(&auth.rp_auth),
                );
                Ok(rp
                    .verify_wip101_call(request, &self.rpc_provider, self.timeout_external_eth_call)
                    .await?)
            }
            RpAccountType::IncompatibleWip101 => {
                tracing::trace!("RP signer is incompatible WIP101");
                Err(RpModuleError::Wip101(
                    wip101::Wip101Error::IncompatibleRpSigner,
                ))
            }
        }
    }

    /// Checks that `rp` authorized a `ProveKit` billing query by its signature over the query's
    /// `signed_action`. Only EOA-backed RPs can authorize billing queries.
    fn ensure_rp_auth_provekit_billing(
        rp: &RelyingParty,
        auth: &BillingOprfRequestAuthProveKit,
    ) -> Result<(), RpModuleError> {
        match rp.account_type {
            RpAccountType::Eoa => {
                tracing::trace!("RP signer is EOA");
                let RpAuth::Eoa { signature } = &auth.rp_auth else {
                    return Err(RpModuleError::RpSignatureMissing);
                };
                rp.verify_eoa_signature(
                    signature,
                    auth.nonce,
                    auth.created_at,
                    auth.expires_at,
                    Some(*auth.signed_action),
                )
            }
            // TODO: WIP-107 excludes WIP-101 contract-backed RPs from billing for now.
            RpAccountType::Contract => Err(RpModuleError::InvalidRpSignatureVerification {
                context: "not supported for WIP101 contract-backed RPs",
            }),
            RpAccountType::IncompatibleWip101 => {
                tracing::trace!("RP signer is incompatible WIP101");
                Err(RpModuleError::Wip101(
                    wip101::Wip101Error::IncompatibleRpSigner,
                ))
            }
        }
    }

    /// Checks that `rp` authorized a `ProveKit` session request: by its signature, over the signed
    /// action if the request carries one, for an EOA, by its WIP-101 contract otherwise.
    async fn ensure_rp_auth_provekit_session(
        &self,
        rp: &RelyingParty,
        auth: &SessionOprfRequestAuthProveKit,
    ) -> Result<(), RpModuleError> {
        match rp.account_type {
            RpAccountType::Eoa => {
                tracing::trace!("RP signer is EOA");
                let RpAuth::Eoa { signature } = &auth.rp_auth else {
                    return Err(RpModuleError::RpSignatureMissing);
                };
                // Session RP signatures do not include the action, unless the request carries
                // the action the RP signed (create-and-bind, or an embedding similarity request).
                let signed_action = auth.signed_action.map(|signed| match signed {
                    SessionSignedAction::Uniqueness(action)
                    | SessionSignedAction::EmbeddingSimilarity(action) => *action,
                });
                rp.verify_eoa_signature(
                    signature,
                    auth.nonce,
                    auth.created_at,
                    auth.expires_at,
                    signed_action,
                )
            }
            RpAccountType::Contract => {
                // TODO(session-proofs): WIP-101 does not currently support session proofs.
                if auth.signed_action.is_some() {
                    return Err(RpModuleError::InvalidRpSignatureVerification {
                        context: "not supported for WIP101 contract-backed RPs",
                    });
                }
                let request = wip101::verify_rp_request_call(
                    auth.nonce,
                    auth.created_at,
                    auth.expires_at,
                    auth.action,
                    wip101_data(&auth.rp_auth),
                );
                Ok(rp
                    .verify_wip101_call(request, &self.rpc_provider, self.timeout_external_eth_call)
                    .await?)
            }
            RpAccountType::IncompatibleWip101 => {
                tracing::trace!("RP signer is incompatible WIP101");
                Err(RpModuleError::Wip101(
                    wip101::Wip101Error::IncompatibleRpSigner,
                ))
            }
        }
    }

    /// Verifies the query proofs of a request over `public_inputs` and, if they hold, consumes its
    /// nonce in `nonce_scope`.
    async fn verify_query_proofs_and_consume_nonce(
        &self,
        groth16_proof: &Groth16QueryProof,
        provekit_proof: Option<&WhirR1CSProof>,
        public_inputs: QueryPublicInputs,
        nonce_scope: NonceScope,
    ) -> Result<(), RpModuleError> {
        let valid = self
            .query_proof_verifier
            .verify(groth16_proof, provekit_proof, public_inputs)
            .await?;
        if !valid {
            return Err(RpModuleError::InvalidQueryProof);
        }
        tracing::trace!("add nonce to store...");
        // Add nonce to history to check if the nonce was only used once in this scope.
        // Only add if everything else was successful
        self.nonce_history
            .add_nonce(FieldElement::from(public_inputs.nonce), nonce_scope)
            .await?;
        tracing::trace!("authentication successful!");
        Ok(())
    }
}

fn parse_timestamp(t: u64) -> Result<chrono::DateTime<Utc>, RpModuleError> {
    chrono::DateTime::from_timestamp_secs(
        i64::try_from(t).map_err(|_| RpModuleError::InvalidTimestamp(t))?,
    )
    .ok_or_else(|| RpModuleError::InvalidTimestamp(t))
}

fn unix_now() -> eyre::Result<u64> {
    u64::try_from(Utc::now().timestamp())
        .map_err(|_| eyre::eyre!("system clock is before the Unix epoch"))
}

/// The auxiliary data `rp_auth` carries for a WIP-101 contract. An EOA auth, which the
/// Authenticator sends for every RP, carries none.
fn wip101_data(rp_auth: &RpAuth) -> Bytes {
    match rp_auth {
        RpAuth::Eoa { .. } => Bytes::new(),
        RpAuth::Wip101 { data } => data.clone(),
    }
}

#[async_trait]
impl OprfRequestAuthenticator for RpModuleAuth {
    type RequestAuth = NullifierOprfRequestAuthGroth16;

    #[instrument(level = "debug", skip_all)]
    async fn authenticate(
        &self,
        request: &OprfRequest<Self::RequestAuth>,
    ) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        Ok(Box::pin(self.authenticate_inner_groth16(request))
            .await
            .map_err(|err| super::auth_module_error(err, "RP-module"))?)
    }
}

/// Authenticates [`NullifierOprfRequestAuthProveKit`] requests with the watchers and configuration
/// of the wrapped uniqueness module.
pub(crate) struct NullifierRpModuleAuthProveKit(pub(crate) Arc<RpModuleAuth>);

#[async_trait]
impl OprfRequestAuthenticator for NullifierRpModuleAuthProveKit {
    type RequestAuth = NullifierOprfRequestAuthProveKit;

    #[instrument(level = "debug", skip_all)]
    async fn authenticate(
        &self,
        request: &OprfRequest<Self::RequestAuth>,
    ) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        Ok(
            Box::pin(self.0.authenticate_inner_provekit_nullifier(request))
                .await
                .map_err(|err| super::auth_module_error(err, "RP-module"))?,
        )
    }
}

/// Authenticates [`BillingOprfRequestAuthProveKit`] requests with the watchers and configuration
/// of the wrapped uniqueness module, including its Billing Contract.
pub(crate) struct BillingRpModuleAuthProveKit(pub(crate) Arc<RpModuleAuth>);

#[async_trait]
impl OprfRequestAuthenticator for BillingRpModuleAuthProveKit {
    type RequestAuth = BillingOprfRequestAuthProveKit;

    #[instrument(level = "debug", skip_all)]
    async fn authenticate(
        &self,
        request: &OprfRequest<Self::RequestAuth>,
    ) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        Ok(
            Box::pin(self.0.authenticate_inner_provekit_billing(request))
                .await
                .map_err(|err| super::auth_module_error(err, "RP-module"))?,
        )
    }
}

/// Authenticates [`SessionOprfRequestAuthProveKit`] requests with the watchers and configuration
/// of the wrapped session module.
pub(crate) struct SessionRpModuleAuthProveKit(pub(crate) Arc<RpModuleAuth>);

#[async_trait]
impl OprfRequestAuthenticator for SessionRpModuleAuthProveKit {
    type RequestAuth = SessionOprfRequestAuthProveKit;

    #[instrument(level = "debug", skip_all)]
    async fn authenticate(
        &self,
        request: &OprfRequest<Self::RequestAuth>,
    ) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        Ok(
            Box::pin(self.0.authenticate_inner_provekit_session(request))
                .await
                .map_err(|err| super::auth_module_error(err, "RP-module"))?,
        )
    }
}

#[cfg(test)]
mod tests;
