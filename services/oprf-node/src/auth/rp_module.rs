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
//! and the context as [`RpSignatureVerification::Billing`], and consumes its own nonce scope.
//!
//! [`RpModuleKind`] captures these differences; [`RpModuleAuth`] holds the shared
//! state and branches on the kind at runtime.

use crate::{
    auth::{
        merkle_watcher::{MerkleWatcher, MerkleWatcherError},
        nonce_history::{DuplicateNonce, NonceHistory, NonceScope},
        rp_registry_watcher::{RpRegistryWatcher, RpRegistryWatcherError},
    },
    config::{BillingContractConfig, WatcherCacheConfig},
    metrics,
};
use alloy::primitives::{Address, U256};
use ark_bn254::Bn254;
use ark_groth16::PreparedVerifyingKey;
use async_trait::async_trait;
use chrono::Utc;
use moka::future::Cache;
use std::{fmt, num::NonZeroU64, sync::Arc, time::Duration};
use taceo_nodes_common::web3;
use taceo_oprf::types::{
    OprfKeyId,
    api::{OprfRequest, OprfRequestAuthenticator, OprfRequestAuthenticatorError},
};
use tracing::instrument;
use world_id_primitives::{
    FieldElement, OprfPrefix, OprfPrefixedFieldElement as _,
    billing::{BILLED_ACTION_PREFIX, BillingContext, BillingPeriod},
    oprf::{NullifierOprfRequestAuthV1, RpSignatureVerification, WorldIdRequestAuthError},
    rp::RpId,
};
use world_id_registries::world_id_billing::WorldIdBilling;

pub(crate) mod wip101;

/// Distinguishes the two RP-authenticated OPRF modules.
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
    #[error("Internal error: {0:?}")]
    Internal(#[from] eyre::Report),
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
    wip101_gas_limit: NonZeroU64,
    merkle_watcher: MerkleWatcher,
    rpc_provider: web3::HttpRpcProvider,
    query_vk: Arc<PreparedVerifyingKey<Bn254>>,
    billing: Option<BillingContractConfig>,
    // Each authenticator is bound to one chain and proxy. A new start always misses at rollover.
    billing_periods: Cache<(RpId, u64), BillingPeriod>,
}

impl RelyingParty {
    fn verify_eoa(
        &self,
        action: Option<ark_babyjubjub::Fq>,
        request: &OprfRequest<NullifierOprfRequestAuthV1>,
    ) -> Result<(), RpModuleError> {
        let signature = request
            .auth
            .signature
            .ok_or_else(|| RpModuleError::RpSignatureMissing)?;
        if request.auth.wip101_data.is_some() {
            return Err(RpModuleError::Wip101(wip101::Wip101Error::AuxDataOnEoa));
        }
        // check the RP nonce signature
        let msg = world_id_primitives::rp::compute_rp_signature_msg(
            request.auth.nonce,
            request.auth.created_at,
            request.auth.expires_at,
            action,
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
    pub(crate) wip101_gas_limit: NonZeroU64,
    pub(crate) rpc_provider: web3::HttpRpcProvider,
    pub(crate) query_vk: Arc<PreparedVerifyingKey<Bn254>>,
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
            wip101_gas_limit,
            rpc_provider,
            query_vk,
            billing,
        } = args;
        Self {
            kind,
            rp_registry_watcher,
            nonce_history,
            created_at_max_difference,
            expires_at_max_difference,
            timeout_external_eth_call,
            wip101_gas_limit,
            merkle_watcher,
            rpc_provider,
            query_vk,
            billing,
            billing_periods: WatcherCacheConfig {
                time_to_live: Duration::from_secs(30),
                ..Default::default()
            }
            .build_cache(),
        }
    }

    /// Checks that the signature has not expired and that the request timestamp
    /// is within the configured window around the node's system time.
    fn validate_timestamps(&self, auth: &NullifierOprfRequestAuthV1) -> Result<(), RpModuleError> {
        let current_time = Utc::now();

        tracing::trace!("checking expiration timestamp on signature...");
        let expires_at = parse_timestamp(auth.expires_at)?;
        if expires_at <= current_time {
            return Err(RpModuleError::RpSignatureExpired {
                current: current_time,
                expired_timestamp: expires_at,
            });
        }

        tracing::trace!("checking timestamp on signature...");
        let created_at = parse_timestamp(auth.created_at)?;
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
        request: &OprfRequest<NullifierOprfRequestAuthV1>,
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
                        self.wip101_gas_limit,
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
        request: &OprfRequest<NullifierOprfRequestAuthV1>,
    ) -> Result<OprfKeyId, RpModuleError> {
        self.validate_timestamps(&request.auth)?;

        tracing::trace!("fetching RP info...");
        // fetch the RP info
        let rp = self.rp_registry_watcher.get_rp(request.auth.rp_id).await?;

        self.ensure_signature_valid(&rp, action, request).await?;

        tracing::trace!("RP signature authentication successful");
        Ok(rp.oprf_key_id)
    }

    /// Checks local scope and action bindings before authenticating the request.
    fn check_billing_query(
        &self,
        action: FieldElement,
        signed_action: FieldElement,
        scope: &BillingContext,
        rp_id: RpId,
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
        if action != scope.billing_action() {
            return invalid("action is not the billing action of scope");
        }
        Ok(())
    }

    async fn authenticate_inner(
        &self,
        request: &OprfRequest<NullifierOprfRequestAuthV1>,
    ) -> Result<OprfKeyId, RpModuleError> {
        tracing::trace!("Validating action for {}", self.kind);
        let action = FieldElement::from(request.auth.action);

        // Validate the action per kind and derive the nonce scope it consumes.
        // RP signature verification data is only valid on session-seed queries
        let nonce_scope = match self.kind {
            RpModuleKind::Session => {
                metrics::auth_module::inc_session();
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
                metrics::auth_module::inc_nullifier();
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
                        metrics::auth_module::inc_billing();
                        self.check_billing_query(
                            action,
                            signed_action,
                            &scope,
                            request.auth.rp_id,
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
        let valid = super::verify_query_proof(
            &self.query_vk,
            &request.auth.proof.clone().into(),
            request.blinded_query,
            request.auth.merkle_root,
            oprf_key_id,
            request.auth.action,
            request.auth.nonce,
        );
        if !valid {
            return Err(RpModuleError::InvalidQueryProof);
        }

        if let Some(RpSignatureVerification::Billing { scope, .. }) =
            request.auth.rp_signature_verification
        {
            self.check_current_period(&scope).await?;
        }

        self.nonce_history
            .add_nonce(FieldElement::from(request.auth.nonce), nonce_scope)
            .await?;
        tracing::trace!("authentication successful!");
        Ok(oprf_key_id)
    }

    /// Share a lookup only for the same RP and start. Even a fresh cache entry can cross renewal.
    async fn check_current_period(&self, scope: &BillingContext) -> Result<(), RpModuleError> {
        let period = self
            .billing_periods
            .try_get_with(
                (scope.rp_id, scope.period_start),
                self.fetch_current_period(scope),
            )
            .await
            .map_err(|error| match error.as_ref() {
                RpModuleError::InvalidBillingQuery { context } => {
                    RpModuleError::InvalidBillingQuery { context }
                }
                other => RpModuleError::Internal(eyre::eyre!("{other}")),
            })?;
        Self::validate_period(scope, period, Self::now_secs()?)
    }

    async fn fetch_current_period(
        &self,
        scope: &BillingContext,
    ) -> Result<BillingPeriod, RpModuleError> {
        let contract = WorldIdBilling::new(scope.billing_contract, self.rpc_provider.inner());
        let call = contract.getBillingPeriods(scope.rp_id.into_inner());
        let started = std::time::Instant::now();
        let response = tokio::time::timeout(self.timeout_external_eth_call, call.call()).await;
        metrics::auth_module::record_billing_lookup(started.elapsed());
        let schedule = response
            .map_err(|_| eyre::eyre!("billing period lookup timed out"))?
            .map_err(|error| eyre::eyre!("billing period lookup failed: {error}"))?;
        let period = BillingPeriod {
            start: schedule.current.start,
            end: schedule.current.end,
        };
        Self::validate_period(scope, period, Self::now_secs()?)?;
        Ok(period)
    }

    fn now_secs() -> eyre::Result<u64> {
        u64::try_from(Utc::now().timestamp())
            .map_err(|_| eyre::eyre!("system clock is before the Unix epoch"))
    }

    fn validate_period(
        scope: &BillingContext,
        period: BillingPeriod,
        now: u64,
    ) -> Result<(), RpModuleError> {
        if scope.period_start != period.start || !period.contains(now) {
            return Err(RpModuleError::InvalidBillingQuery {
                context: "period_start is not the current RP period",
            });
        }
        Ok(())
    }
}

fn parse_timestamp(t: u64) -> Result<chrono::DateTime<Utc>, RpModuleError> {
    chrono::DateTime::from_timestamp_secs(
        i64::try_from(t).map_err(|_| RpModuleError::InvalidTimestamp(t))?,
    )
    .ok_or_else(|| RpModuleError::InvalidTimestamp(t))
}

#[async_trait]
impl OprfRequestAuthenticator for RpModuleAuth {
    type RequestAuth = NullifierOprfRequestAuthV1;

    #[instrument(level = "debug", skip_all)]
    async fn authenticate(
        &self,
        request: &OprfRequest<Self::RequestAuth>,
    ) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        Ok(Box::pin(self.authenticate_inner(request))
            .await
            .map_err(|err| super::auth_module_error(err, "RP-module"))?)
    }
}

#[cfg(test)]
mod tests;
