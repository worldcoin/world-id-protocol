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
//! and the context, and consumes its own nonce scope. A V1 billing query is a uniqueness request
//! with [`RpSignatureVerification::Billing`]; a V2 one carries [`RpQuery::Billing`].
//!
//! Every request is decoded into an [`RpRequest`] and authenticated by
//! [`RpModuleAuth::authenticate_request`]: a V1 request by the [`RpModuleKind`] of its route, a
//! V2 request, which all share the route of [`RpRouteV2`], by its [`RpQuery`].

use crate::{
    auth::{
        merkle_watcher::{MerkleWatcher, MerkleWatcherError},
        nonce_history::{DuplicateNonce, NonceHistory},
        query_proof::{QueryProofError, QueryProofVerifier},
        rp_registry_watcher::{RpRegistryWatcher, RpRegistryWatcherError},
    },
    config::{BillingContractConfig, WatcherCacheConfig},
    metrics,
};
use alloy::primitives::{Address, Signature, U256};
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
    FieldElement, OprfPrefixedFieldElement as _,
    billing::{BILLED_ACTION_PREFIX, BillingContext, BillingPeriod},
    oprf::{
        NullifierOprfRequestAuthV1, RpOprfRequestAuthV2, RpQuery, RpSignatureVerification,
        WorldIdRequestAuthError,
    },
    rp::RpId,
};
use world_id_proof::OprfQueryMode;
use world_id_registries::world_id_billing::WorldIdBilling;

mod query;
pub(crate) mod wip101;

use query::{RpQueryKind, RpRequest};

/// Distinguishes the two RP-authenticated OPRF modules of V1 requests.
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
    #[error(transparent)]
    QueryProof(#[from] QueryProofError),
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
            RpModuleError::QueryProof(e) => Self::from(e),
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
    query_proof_verifier: QueryProofVerifier,
    billing: Option<BillingContractConfig>,
    // Each authenticator is bound to one chain and proxy. A new start always misses at rollover.
    billing_periods: Cache<(RpId, u64), BillingPeriod>,
}

impl RelyingParty {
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
    pub(crate) wip101_gas_limit: NonZeroU64,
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
            wip101_gas_limit,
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
            wip101_gas_limit,
            merkle_watcher,
            rpc_provider,
            query_proof_verifier,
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

    /// Authenticates a query of any RP route and returns the OPRF key of its RP. The nonce is
    /// consumed only if every other check passed.
    async fn authenticate_request(
        &self,
        request: &RpRequest<'_>,
    ) -> Result<OprfKeyId, RpModuleError> {
        self.check_billing(request)?;
        self.validate_timestamps(request.created_at, request.expires_at)?;
        let (rp_check, merkle_check) = tokio::join!(
            self.check_rp_authorization(request),
            self.merkle_watcher.ensure_root_valid(request.merkle_root),
        );
        // An RP error is reported over a Merkle root error.
        let oprf_key_id = rp_check?;
        merkle_check?;
        self.query_proof_verifier
            .verify(request.proof, request.public_inputs(oprf_key_id))
            .await?;
        if let RpQueryKind::Billing { scope, .. } = &request.kind {
            self.check_current_period(scope).await?;
        }
        self.nonce_history
            .add_nonce(request.nonce, request.kind.nonce_scope())
            .await?;
        Ok(oprf_key_id)
    }

    /// Checks the billing data of a billing query that needs no lookup; no other kind has any.
    fn check_billing(&self, request: &RpRequest<'_>) -> Result<(), RpModuleError> {
        let RpQueryKind::Billing {
            signed_action,
            scope,
        } = &request.kind
        else {
            return Ok(());
        };
        self.check_billing_query(request.action, *signed_action, scope, request.rp_id)
    }

    /// Checks that the RP of `request` authorized it, and returns the RP's OPRF key.
    async fn check_rp_authorization(
        &self,
        request: &RpRequest<'_>,
    ) -> Result<OprfKeyId, RpModuleError> {
        tracing::trace!("fetching RP info...");
        let rp = self.rp_registry_watcher.get_rp(request.rp_id).await?;
        self.check_signer(&rp, request).await?;
        tracing::trace!("RP signature authentication successful");
        Ok(rp.oprf_key_id)
    }

    /// Checks that `rp` authorized `request`: by its signature if its signer is an EOA, by its
    /// WIP-101 contract if its signer is one.
    async fn check_signer(
        &self,
        rp: &RelyingParty,
        request: &RpRequest<'_>,
    ) -> Result<(), RpModuleError> {
        match rp.account_type {
            RpAccountType::Eoa => Self::check_eoa_signature(rp, request),
            RpAccountType::Contract => self.check_wip101_contract(rp, request).await,
            RpAccountType::IncompatibleWip101 => Err(RpModuleError::Wip101(
                wip101::Wip101Error::IncompatibleRpSigner,
            )),
        }
    }

    fn check_eoa_signature(
        rp: &RelyingParty,
        request: &RpRequest<'_>,
    ) -> Result<(), RpModuleError> {
        let signature = request
            .credentials
            .signature
            .ok_or(RpModuleError::RpSignatureMissing)?;
        if request.credentials.wip101_data.is_some() {
            return Err(RpModuleError::Wip101(wip101::Wip101Error::AuxDataOnEoa));
        }
        rp.verify_eoa_signature(
            &signature,
            *request.nonce,
            request.created_at,
            request.expires_at,
            request.eoa_signed_action().map(|action| *action),
        )
    }

    async fn check_wip101_contract(
        &self,
        rp: &RelyingParty,
        request: &RpRequest<'_>,
    ) -> Result<(), RpModuleError> {
        // TODO(session-proofs): WIP-101 does not currently support session proofs, and WIP-107
        // excludes WIP-101 contract-backed RPs from billing for now.
        if request.kind.signed_action().is_some() {
            return Err(RpModuleError::InvalidRpSignatureVerification {
                context: "not supported for WIP101 contract-backed RPs",
            });
        }
        let call = wip101::verify_rp_request_call(
            *request.nonce,
            request.created_at,
            request.expires_at,
            *request.action,
            request.credentials.wip101_data.unwrap_or_default(),
        )?;
        Ok(rp
            .verify_wip101_call(
                call,
                &self.rpc_provider,
                self.timeout_external_eth_call,
                self.wip101_gas_limit,
            )
            .await?)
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

    /// Authenticates a V1 request sent to the route of this module's kind.
    async fn authenticate_v1(
        &self,
        request: &OprfRequest<NullifierOprfRequestAuthV1>,
    ) -> Result<OprfKeyId, RpModuleError> {
        self.count_v1_hit(&request.auth);
        let request = query::decode_v1(self.kind, request)?;
        Box::pin(self.authenticate_request(&request)).await
    }

    /// Counts a request to this module. A billing query, which the uniqueness module serves,
    /// counts as a hit of both.
    fn count_v1_hit(&self, auth: &NullifierOprfRequestAuthV1) {
        let mode = OprfQueryMode::V1;
        match self.kind {
            RpModuleKind::Session => metrics::auth_module::inc_session(mode),
            RpModuleKind::Uniqueness => {
                metrics::auth_module::inc_nullifier(mode);
                if let Some(RpSignatureVerification::Billing { .. }) =
                    auth.rp_signature_verification
                {
                    metrics::auth_module::inc_billing(mode);
                }
            }
        }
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
        Self::validate_period(scope, period, unix_now()?)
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
        Self::validate_period(scope, period, unix_now()?)?;
        Ok(period)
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

fn unix_now() -> eyre::Result<u64> {
    u64::try_from(Utc::now().timestamp())
        .map_err(|_| eyre::eyre!("system clock is before the Unix epoch"))
}

#[async_trait]
impl OprfRequestAuthenticator for RpModuleAuth {
    type RequestAuth = NullifierOprfRequestAuthV1;

    #[instrument(level = "debug", skip_all)]
    async fn authenticate(
        &self,
        request: &OprfRequest<Self::RequestAuth>,
    ) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        Ok(self
            .authenticate_v1(request)
            .await
            .map_err(|err| super::auth_module_error(err, "RP-module"))?)
    }
}

/// Authenticates the RP-authorized queries of the V2 route, with the watchers and
/// configuration of the wrapped module, whose kind it ignores.
pub(crate) struct RpRouteV2(pub(crate) Arc<RpModuleAuth>);

#[async_trait]
impl OprfRequestAuthenticator for RpRouteV2 {
    type RequestAuth = RpOprfRequestAuthV2;

    #[instrument(level = "debug", skip_all)]
    async fn authenticate(
        &self,
        request: &OprfRequest<Self::RequestAuth>,
    ) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        Ok(self
            .authenticate_v2(request)
            .await
            .map_err(|err| super::auth_module_error(err, "RP-module"))?)
    }
}

impl RpRouteV2 {
    async fn authenticate_v2(
        &self,
        request: &OprfRequest<RpOprfRequestAuthV2>,
    ) -> Result<OprfKeyId, RpModuleError> {
        count_v2_hit(&request.auth.query);
        let request = query::decode_v2(request)?;
        Box::pin(self.0.authenticate_request(&request)).await
    }
}

/// Counts a request to the V2 route as a hit of the module that serves its V1 queries.
fn count_v2_hit(query: &RpQuery) {
    let mode = OprfQueryMode::V2;
    match query {
        RpQuery::Uniqueness => metrics::auth_module::inc_nullifier(mode),
        RpQuery::Session { .. } => metrics::auth_module::inc_session(mode),
        RpQuery::Billing { .. } => metrics::auth_module::inc_billing(mode),
    }
}

#[cfg(test)]
mod tests;
