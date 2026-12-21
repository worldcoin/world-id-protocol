use std::sync::Arc;

use crate::{
    batcher::{BatcherHandle, Command},
    config::RegistryVersion,
    error::GatewayErrorResponse,
    request_tracker::{
        InflightLocks, InflightScope, RateLimitBucket, RequestTracker, inflight_key, now_unix_secs,
    },
    routes::validation::RequestValidation,
};
use alloy::{
    primitives::{Address, Bytes, U256},
    providers::DynProvider,
};
use moka::future::Cache;
use uuid::Uuid;
use world_id_primitives::{
    api_types::{
        CancelRecoveryAgentUpdateRequest, CreateAccountRequest, ExecuteRecoveryAgentUpdateRequest,
        GatewayErrorCode, GatewayRequestId, GatewayRequestKind, GatewayRequestState,
        GatewayStatusResponse, InsertAuthenticatorRequest, RecoverAccountRequest,
        RemoveAuthenticatorRequest, UpdateAuthenticatorRequest, UpdateRecoveryAgentRequest,
    },
    billing::BillingRegistration,
};
use world_id_registries::{
    world_id::WorldIdRegistry::WorldIdRegistryInstance,
    world_id_billing::WorldIdBilling::WorldIdBillingInstance,
};

/// Type alias for the registry instance.
pub type Registry = WorldIdRegistryInstance<Arc<DynProvider>>;

/// Type alias for the Billing Contract instance.
pub type Billing = WorldIdBillingInstance<Arc<DynProvider>>;

/// Context required for request validation and submission.
#[derive(Clone)]
pub struct GatewayContext {
    pub registry: Arc<Registry>,
    pub registry_version: RegistryVersion,
    /// The WIP-107 Billing Contract; `None` disables billing registrations.
    pub billing: Option<Arc<Billing>>,
    /// How long a billing authorization or a V3 recovery nonce must stay valid when accepted: the
    /// longest a request can stay queued, until the orphan sweeper fails it, plus time for inclusion.
    pub min_validity_secs: u64,
    pub tracker: RequestTracker,
    pub batcher: BatcherHandle,
    pub root_cache: Cache<U256, U256>,
}

/// A request that has been validated and is ready for submission.
pub struct Request<T> {
    id: Uuid,
    kind: GatewayRequestKind,
    payload: T,
    /// Pre-computed calldata for the contract call.
    calldata: Bytes,
}

/// Response type after successful submission.
pub struct SubmittedRequest {
    id: Uuid,
    kind: GatewayRequestKind,
}

impl SubmittedRequest {
    /// Convert to the gateway status response.
    pub fn into_response(self) -> GatewayStatusResponse {
        GatewayStatusResponse {
            request_id: GatewayRequestId::new(self.id.to_string()),
            kind: self.kind,
            status: GatewayRequestState::Queued,
        }
    }
}

/// Trait for requests that act on an existing account, identified by its leaf index.
pub trait HasLeafIndex {
    /// Get the leaf_index for this request.
    fn leaf_index(&self) -> u64;

    /// The authenticator address this request adds to the account, if any.
    fn new_authenticator_address(&self) -> Option<Address> {
        None
    }
}

/// Trait for request types that acquire in-flight locks in Redis.
pub trait HasInflightKeys {
    fn inflight_locks(&self, registry_version: RegistryVersion) -> InflightLocks;
}

impl HasInflightKeys for CreateAccountRequest {
    fn inflight_locks(&self, _registry_version: RegistryVersion) -> InflightLocks {
        InflightLocks {
            held: self
                .authenticator_addresses
                .iter()
                .map(|addr| inflight_key(InflightScope::Create, &addr.to_string()))
                .collect(),
            blocked_by: Vec::new(),
        }
    }
}

/// Requests on one leaf are serialized, because an ops batch reverts as a whole.
///
/// From V3 a recovery tolerates management operations that land before it, so it takes its own
/// lock instead and a management operation cannot hold it off (Daybreak N6). A management
/// operation is rejected while a recovery is in flight: the recovery revokes its key, and an
/// operation landing after it would revert the batch it is in.
///
/// Before V3 a recovery also holds the recovery lock, so pods on either version exclude each
/// other's recoveries while `REGISTRY_VERSION` rolls out.
///
/// A request adding an authenticator address also holds that address's lock, shared with account
/// creation, so no two in-flight requests claim one address. The zero address, which V2 allows
/// when inserting an authenticator, is never locked.
impl<T: HasLeafIndex + IntoRequest> HasInflightKeys for T {
    fn inflight_locks(&self, registry_version: RegistryVersion) -> InflightLocks {
        let leaf = self.leaf_index().to_string();
        let leaf_lock = inflight_key(InflightScope::Leaf, &leaf);
        let recovery_lock = inflight_key(InflightScope::Recovery, &leaf);
        let mut locks = match (T::KIND, registry_version) {
            (GatewayRequestKind::RecoverAccount, RegistryVersion::V3) => InflightLocks {
                held: vec![recovery_lock],
                blocked_by: Vec::new(),
            },
            (GatewayRequestKind::RecoverAccount, _) => InflightLocks {
                held: vec![leaf_lock, recovery_lock],
                blocked_by: Vec::new(),
            },
            _ => InflightLocks {
                held: vec![leaf_lock],
                blocked_by: vec![recovery_lock],
            },
        };
        if let Some(address) = self
            .new_authenticator_address()
            .filter(|address| !address.is_zero())
        {
            locks
                .held
                .push(inflight_key(InflightScope::Create, &address.to_string()));
        }
        locks
    }
}

/// Trait for request payloads that can be converted to batcher commands.
pub trait IntoCommand: IntoRequest + HasInflightKeys + Sized {
    /// Build the command that should be queued for this request type.
    fn into_command(id: Uuid, payload: Self, calldata: Bytes) -> Command;
}

/// Trait for converting API payloads into tracked Requests.
///
/// Validation is performed asynchronously, including contract simulation.
pub trait IntoRequest: RequestValidation + Sized {
    /// The kind of request this payload represents.
    const KIND: GatewayRequestKind;

    /// Validate and convert into a Request.
    ///
    /// This performs both pre-flight validation and contract simulation,
    /// then pre-computes the calldata for submission.
    async fn into_request(
        self,
        id: Uuid,
        ctx: &GatewayContext,
    ) -> Result<Request<Self>, GatewayErrorResponse> {
        let calldata = self.validate_and_calldata(ctx).await?;

        Ok(Request {
            id,
            kind: Self::KIND,
            payload: self,
            calldata,
        })
    }
}

/// Extended trait for requests with leaf_index that need rate limiting.
#[allow(async_fn_in_trait)]
pub trait IntoRequestWithRateLimit: IntoRequest + HasLeafIndex {
    /// Validate, rate-limit, and convert into a Request.
    async fn into_request_with_rate_limit(
        self,
        id: Uuid,
        ctx: &GatewayContext,
    ) -> Result<Request<Self>, GatewayErrorResponse> {
        // Debit only after simulation: leaf indexes are public and only the contract checks that
        // the signer owns the leaf, so an earlier debit lets anyone drain another leaf's quota.
        let request = self.into_request(id, ctx).await?;

        ctx.tracker
            .check_rate_limit(
                RateLimitBucket::Leaf(request.payload.leaf_index()),
                &id.to_string(),
            )
            .await?;

        Ok(request)
    }
}

// =============================================================================
// CreateAccountRequest
// =============================================================================

impl IntoRequest for CreateAccountRequest {
    const KIND: GatewayRequestKind = GatewayRequestKind::CreateAccount;
}

impl IntoCommand for CreateAccountRequest {
    fn into_command(id: Uuid, payload: Self, _calldata: Bytes) -> Command {
        Command::create_account(id, payload)
    }
}

impl Request<CreateAccountRequest> {
    /// Submit the request for processing.
    pub async fn submit(
        self,
        ctx: &GatewayContext,
    ) -> Result<SubmittedRequest, GatewayErrorResponse> {
        submit_request(self, ctx).await
    }
}

// =============================================================================
// InsertAuthenticatorRequest
// =============================================================================

impl HasLeafIndex for InsertAuthenticatorRequest {
    fn leaf_index(&self) -> u64 {
        self.leaf_index
    }

    fn new_authenticator_address(&self) -> Option<Address> {
        Some(self.new_authenticator_address)
    }
}

impl IntoRequest for InsertAuthenticatorRequest {
    const KIND: GatewayRequestKind = GatewayRequestKind::InsertAuthenticator;
}

impl IntoCommand for InsertAuthenticatorRequest {
    fn into_command(id: Uuid, _payload: Self, calldata: Bytes) -> Command {
        Command::operation(id, calldata)
    }
}

impl IntoRequestWithRateLimit for InsertAuthenticatorRequest {}

impl Request<InsertAuthenticatorRequest> {
    pub async fn submit(
        self,
        ctx: &GatewayContext,
    ) -> Result<SubmittedRequest, GatewayErrorResponse> {
        submit_request(self, ctx).await
    }
}

// =============================================================================
// UpdateAuthenticatorRequest
// =============================================================================

impl HasLeafIndex for UpdateAuthenticatorRequest {
    fn leaf_index(&self) -> u64 {
        self.leaf_index
    }

    fn new_authenticator_address(&self) -> Option<Address> {
        Some(self.new_authenticator_address)
    }
}

impl IntoRequest for UpdateAuthenticatorRequest {
    const KIND: GatewayRequestKind = GatewayRequestKind::UpdateAuthenticator;
}

impl IntoCommand for UpdateAuthenticatorRequest {
    fn into_command(id: Uuid, _payload: Self, calldata: Bytes) -> Command {
        Command::operation(id, calldata)
    }
}

impl IntoRequestWithRateLimit for UpdateAuthenticatorRequest {}

impl Request<UpdateAuthenticatorRequest> {
    pub async fn submit(
        self,
        ctx: &GatewayContext,
    ) -> Result<SubmittedRequest, GatewayErrorResponse> {
        submit_request(self, ctx).await
    }
}

// =============================================================================
// RemoveAuthenticatorRequest
// =============================================================================

impl HasLeafIndex for RemoveAuthenticatorRequest {
    fn leaf_index(&self) -> u64 {
        self.leaf_index
    }
}

impl IntoRequest for RemoveAuthenticatorRequest {
    const KIND: GatewayRequestKind = GatewayRequestKind::RemoveAuthenticator;
}

impl IntoCommand for RemoveAuthenticatorRequest {
    fn into_command(id: Uuid, _payload: Self, calldata: Bytes) -> Command {
        Command::operation(id, calldata)
    }
}

impl IntoRequestWithRateLimit for RemoveAuthenticatorRequest {}

impl Request<RemoveAuthenticatorRequest> {
    pub async fn submit(
        self,
        ctx: &GatewayContext,
    ) -> Result<SubmittedRequest, GatewayErrorResponse> {
        submit_request(self, ctx).await
    }
}

// =============================================================================
// UpdateRecoveryAgentRequest
// =============================================================================

impl HasLeafIndex for UpdateRecoveryAgentRequest {
    fn leaf_index(&self) -> u64 {
        self.leaf_index
    }
}

impl IntoRequest for UpdateRecoveryAgentRequest {
    const KIND: GatewayRequestKind = GatewayRequestKind::UpdateRecoveryAgent;
}

impl IntoCommand for UpdateRecoveryAgentRequest {
    fn into_command(id: Uuid, _payload: Self, calldata: Bytes) -> Command {
        Command::operation(id, calldata)
    }
}

impl IntoRequestWithRateLimit for UpdateRecoveryAgentRequest {}

impl Request<UpdateRecoveryAgentRequest> {
    pub async fn submit(
        self,
        ctx: &GatewayContext,
    ) -> Result<SubmittedRequest, GatewayErrorResponse> {
        submit_request(self, ctx).await
    }
}

// =============================================================================
// CancelRecoveryAgentUpdateRequest
// =============================================================================

impl HasLeafIndex for CancelRecoveryAgentUpdateRequest {
    fn leaf_index(&self) -> u64 {
        self.leaf_index
    }
}

impl IntoRequest for CancelRecoveryAgentUpdateRequest {
    const KIND: GatewayRequestKind = GatewayRequestKind::CancelRecoveryAgentUpdate;
}

impl IntoCommand for CancelRecoveryAgentUpdateRequest {
    fn into_command(id: Uuid, _payload: Self, calldata: Bytes) -> Command {
        Command::operation(id, calldata)
    }
}

impl IntoRequestWithRateLimit for CancelRecoveryAgentUpdateRequest {}

impl Request<CancelRecoveryAgentUpdateRequest> {
    pub async fn submit(
        self,
        ctx: &GatewayContext,
    ) -> Result<SubmittedRequest, GatewayErrorResponse> {
        submit_request(self, ctx).await
    }
}

// =============================================================================
// ExecuteRecoveryAgentUpdateRequest
// =============================================================================

impl HasLeafIndex for ExecuteRecoveryAgentUpdateRequest {
    fn leaf_index(&self) -> u64 {
        self.leaf_index
    }
}

impl IntoRequest for ExecuteRecoveryAgentUpdateRequest {
    const KIND: GatewayRequestKind = GatewayRequestKind::ExecuteRecoveryAgentUpdate;
}

impl IntoCommand for ExecuteRecoveryAgentUpdateRequest {
    fn into_command(id: Uuid, _payload: Self, calldata: Bytes) -> Command {
        Command::operation(id, calldata)
    }
}

impl IntoRequestWithRateLimit for ExecuteRecoveryAgentUpdateRequest {}

impl Request<ExecuteRecoveryAgentUpdateRequest> {
    pub async fn submit(
        self,
        ctx: &GatewayContext,
    ) -> Result<SubmittedRequest, GatewayErrorResponse> {
        submit_request(self, ctx).await
    }
}

// =============================================================================
// V2 Recovery Agent flow (WIP-102)
// =============================================================================
// Same shape as the V1 request types; calldata targets the V2 selector.

/// Marks the gateway flow as WIP-102 `updateRecoveryAgent`.
pub struct UpdateRecoveryAgentV2Request(pub UpdateRecoveryAgentRequest);

impl HasLeafIndex for UpdateRecoveryAgentV2Request {
    fn leaf_index(&self) -> u64 {
        self.0.leaf_index
    }
}

impl IntoRequest for UpdateRecoveryAgentV2Request {
    const KIND: GatewayRequestKind = GatewayRequestKind::UpdateRecoveryAgent;
}

impl IntoCommand for UpdateRecoveryAgentV2Request {
    fn into_command(id: Uuid, _payload: Self, calldata: Bytes) -> Command {
        Command::operation(id, calldata)
    }
}

impl IntoRequestWithRateLimit for UpdateRecoveryAgentV2Request {}

impl Request<UpdateRecoveryAgentV2Request> {
    pub async fn submit(
        self,
        ctx: &GatewayContext,
    ) -> Result<SubmittedRequest, GatewayErrorResponse> {
        submit_request(self, ctx).await
    }
}

/// Marks the gateway flow as WIP-102 `revertRecoveryAgentUpdate`.
pub struct RevertRecoveryAgentUpdateRequest(pub CancelRecoveryAgentUpdateRequest);

impl HasLeafIndex for RevertRecoveryAgentUpdateRequest {
    fn leaf_index(&self) -> u64 {
        self.0.leaf_index
    }
}

impl IntoRequest for RevertRecoveryAgentUpdateRequest {
    const KIND: GatewayRequestKind = GatewayRequestKind::CancelRecoveryAgentUpdate;
}

impl IntoCommand for RevertRecoveryAgentUpdateRequest {
    fn into_command(id: Uuid, _payload: Self, calldata: Bytes) -> Command {
        Command::operation(id, calldata)
    }
}

impl IntoRequestWithRateLimit for RevertRecoveryAgentUpdateRequest {}

impl Request<RevertRecoveryAgentUpdateRequest> {
    pub async fn submit(
        self,
        ctx: &GatewayContext,
    ) -> Result<SubmittedRequest, GatewayErrorResponse> {
        submit_request(self, ctx).await
    }
}

// =============================================================================
// RecoverAccountRequest
// =============================================================================

impl HasLeafIndex for RecoverAccountRequest {
    fn leaf_index(&self) -> u64 {
        self.leaf_index
    }

    fn new_authenticator_address(&self) -> Option<Address> {
        Some(self.new_authenticator_address)
    }
}

impl IntoRequest for RecoverAccountRequest {
    const KIND: GatewayRequestKind = GatewayRequestKind::RecoverAccount;
}

impl IntoCommand for RecoverAccountRequest {
    fn into_command(id: Uuid, _payload: Self, calldata: Bytes) -> Command {
        Command::recovery(id, calldata)
    }
}

impl IntoRequestWithRateLimit for RecoverAccountRequest {}

impl Request<RecoverAccountRequest> {
    /// Validates, simulates and rate-limits the recovery.
    ///
    /// Before V3 the recovery shares its leaf's bucket with management. From V3 it is counted in a
    /// recovery bucket of its own, so a compromised authenticator cannot exhaust the limit to hold
    /// off a signed recovery.
    pub async fn validate_with_rate_limit(
        payload: RecoverAccountRequest,
        id: Uuid,
        ctx: &GatewayContext,
    ) -> Result<Self, GatewayErrorResponse> {
        if ctx.registry_version != RegistryVersion::V3 {
            return payload.into_request_with_rate_limit(id, ctx).await;
        }
        ensure_recovery_deadline(payload.nonce, now_unix_secs(), ctx.min_validity_secs)?;
        let request = payload.into_request(id, ctx).await?;
        ctx.tracker
            .check_rate_limit(
                RateLimitBucket::Recovery(request.payload.leaf_index),
                &id.to_string(),
            )
            .await?;
        Ok(request)
    }

    pub async fn submit(
        self,
        ctx: &GatewayContext,
    ) -> Result<SubmittedRequest, GatewayErrorResponse> {
        submit_request(self, ctx).await
    }
}

/// Rejects a V3 recovery nonce whose deadline, in its upper 64 bits, is less than
/// `min_validity_secs` away: `recoverAccount` checks the deadline at inclusion, so a recovery that
/// expires while queued would revert and pay gas for nothing.
fn ensure_recovery_deadline(
    nonce: U256,
    now: u64,
    min_validity_secs: u64,
) -> Result<(), GatewayErrorResponse> {
    let deadline: U256 = nonce >> 192;
    if deadline < U256::from(now.saturating_add(min_validity_secs)) {
        return Err(GatewayErrorResponse::bad_request_message(format!(
            "nonce deadline must be at least {min_validity_secs}s away; sign a fresh nonce from \
             getRecoveryNonce"
        )));
    }
    Ok(())
}

// =============================================================================
// BillingRegistration (WIP-107)
// =============================================================================

// No rate limit: a registration carries no leaf index, and each one consumes an RP-signed nonce.
// The in-flight lock on the billing nullifier rejects concurrent copies.
impl HasInflightKeys for BillingRegistration {
    fn inflight_locks(&self, _registry_version: RegistryVersion) -> InflightLocks {
        InflightLocks {
            held: vec![inflight_key(
                InflightScope::Billing,
                &self.billing_nullifier.to_string(),
            )],
            blocked_by: Vec::new(),
        }
    }
}

impl IntoRequest for BillingRegistration {
    const KIND: GatewayRequestKind = GatewayRequestKind::RegisterBilling;
}

impl IntoCommand for BillingRegistration {
    fn into_command(id: Uuid, _payload: Self, calldata: Bytes) -> Command {
        Command::register_billing(id, calldata)
    }
}

impl Request<BillingRegistration> {
    pub async fn submit(
        self,
        ctx: &GatewayContext,
    ) -> Result<SubmittedRequest, GatewayErrorResponse> {
        submit_request(self, ctx).await
    }
}

/// Shared submission logic for all request types.
///
/// Atomically registers the request with the tracker (acquiring in-flight
/// locks), then submits the pre-built command to the batcher.
async fn submit_request<T>(
    request: Request<T>,
    ctx: &GatewayContext,
) -> Result<SubmittedRequest, GatewayErrorResponse>
where
    T: IntoCommand,
{
    let Request {
        id,
        kind,
        payload,
        calldata,
    } = request;
    let locks = payload.inflight_locks(ctx.registry_version);
    let cmd = T::into_command(id, payload, calldata);

    ctx.tracker
        .new_request_with_id(id.to_string(), kind, locks)
        .await?;

    if !ctx.batcher.submit(cmd).await {
        ctx.tracker
            .set_status(
                &id.to_string(),
                GatewayRequestState::failed_from_code(GatewayErrorCode::BatcherUnavailable),
            )
            .await;
        return Err(GatewayErrorResponse::batcher_unavailable());
    }

    Ok(SubmittedRequest { id, kind })
}

#[cfg(test)]
mod tests {
    use alloy::primitives::Signature;

    use super::*;

    fn address_lock(address: Address) -> String {
        inflight_key(InflightScope::Create, &address.to_string())
    }

    fn insert(new_authenticator_address: Address) -> InsertAuthenticatorRequest {
        InsertAuthenticatorRequest {
            leaf_index: 7,
            new_authenticator_address,
            old_offchain_signer_commitment: U256::from(1),
            new_offchain_signer_commitment: U256::from(2),
            signature: Signature::test_signature(),
            nonce: U256::ZERO,
            pubkey_id: 1,
            new_authenticator_pubkey: U256::from(3),
        }
    }

    fn recovery() -> RecoverAccountRequest {
        RecoverAccountRequest {
            leaf_index: 7,
            new_authenticator_address: Address::repeat_byte(1),
            old_offchain_signer_commitment: U256::from(1),
            new_offchain_signer_commitment: U256::from(2),
            signature: Signature::test_signature(),
            nonce: U256::ZERO,
            new_authenticator_pubkey: None,
        }
    }

    fn execute_agent_update() -> ExecuteRecoveryAgentUpdateRequest {
        ExecuteRecoveryAgentUpdateRequest { leaf_index: 7 }
    }

    #[test]
    fn recovery_deadline_needs_min_validity() {
        let nonce = |deadline: u64| (U256::from(deadline) << 192) | U256::from(3);
        assert!(ensure_recovery_deadline(nonce(1_120), 1_000, 120).is_ok());
        assert!(ensure_recovery_deadline(nonce(1_119), 1_000, 120).is_err());
        assert!(ensure_recovery_deadline(U256::from(3), 1_000, 120).is_err());
    }

    #[test]
    fn recovery_serializes_with_management_before_v3() {
        for version in [RegistryVersion::V1, RegistryVersion::V2] {
            assert_eq!(
                recovery().inflight_locks(version),
                InflightLocks {
                    held: vec![
                        "gateway:inflight:leaf:7".to_string(),
                        "gateway:inflight:recovery:7".to_string(),
                        address_lock(Address::repeat_byte(1)),
                    ],
                    blocked_by: Vec::new(),
                }
            );
        }
    }

    #[test]
    fn recovery_takes_its_own_lock_on_v3() {
        assert_eq!(
            recovery().inflight_locks(RegistryVersion::V3),
            InflightLocks {
                held: vec![
                    "gateway:inflight:recovery:7".to_string(),
                    address_lock(Address::repeat_byte(1)),
                ],
                blocked_by: Vec::new(),
            }
        );
    }

    #[test]
    fn management_waits_for_an_in_flight_recovery() {
        for version in [
            RegistryVersion::V1,
            RegistryVersion::V2,
            RegistryVersion::V3,
        ] {
            assert_eq!(
                execute_agent_update().inflight_locks(version),
                InflightLocks {
                    held: vec!["gateway:inflight:leaf:7".to_string()],
                    blocked_by: vec!["gateway:inflight:recovery:7".to_string()],
                }
            );
        }
    }

    #[test]
    fn adding_an_authenticator_locks_its_address() {
        let new = Address::repeat_byte(2);
        assert_eq!(
            insert(new).inflight_locks(RegistryVersion::V2),
            InflightLocks {
                held: vec!["gateway:inflight:leaf:7".to_string(), address_lock(new)],
                blocked_by: vec!["gateway:inflight:recovery:7".to_string()],
            }
        );

        let update = UpdateAuthenticatorRequest {
            leaf_index: 7,
            old_authenticator_address: Address::repeat_byte(3),
            new_authenticator_address: new,
            old_offchain_signer_commitment: U256::from(1),
            new_offchain_signer_commitment: U256::from(2),
            signature: Signature::test_signature(),
            nonce: U256::ZERO,
            pubkey_id: 1,
            new_authenticator_pubkey: U256::from(3),
        };
        assert!(
            update
                .inflight_locks(RegistryVersion::V1)
                .held
                .contains(&address_lock(new))
        );
    }

    #[test]
    fn inserting_a_proving_authenticator_locks_only_the_leaf() {
        assert_eq!(
            insert(Address::ZERO)
                .inflight_locks(RegistryVersion::V2)
                .held,
            ["gateway:inflight:leaf:7"]
        );
    }
}
