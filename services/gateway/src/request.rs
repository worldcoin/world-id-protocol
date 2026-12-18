use std::sync::Arc;

use crate::{
    batcher::{BatcherHandle, Command},
    config::RegistryVersion,
    error::GatewayErrorResponse,
    request_tracker::{InflightLock, RequestTracker},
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
    /// How long a billing registration's authorization must stay valid when accepted: the
    /// longest it can stay queued, until the orphan sweeper fails it, plus time for inclusion.
    pub billing_min_validity_secs: u64,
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
pub trait HasInflightLocks {
    fn inflight_locks(&self) -> Vec<InflightLock>;
}

impl HasInflightLocks for CreateAccountRequest {
    fn inflight_locks(&self) -> Vec<InflightLock> {
        self.authenticator_addresses
            .iter()
            .copied()
            .map(InflightLock::AuthenticatorAddress)
            .collect()
    }
}

/// Locks the account's leaf and, like an account creation, any authenticator address the request
/// adds. The zero address, which V2 allows when inserting an authenticator, is never locked.
impl<T: HasLeafIndex> HasInflightLocks for T {
    fn inflight_locks(&self) -> Vec<InflightLock> {
        let added_address = self
            .new_authenticator_address()
            .filter(|address| !address.is_zero())
            .map(InflightLock::AuthenticatorAddress);
        std::iter::once(InflightLock::Leaf(self.leaf_index()))
            .chain(added_address)
            .collect()
    }
}

/// Trait for request payloads that can be converted to batcher commands.
pub trait IntoCommand: IntoRequest + HasInflightLocks + Sized {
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
        // Check rate limit first (before validation to save resources)
        // We do also count rate limitted requests.
        ctx.tracker
            .check_rate_limit(self.leaf_index(), &id.to_string())
            .await?;

        self.into_request(id, ctx).await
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
        Command::operation(id, calldata)
    }
}

impl IntoRequestWithRateLimit for RecoverAccountRequest {}

impl Request<RecoverAccountRequest> {
    pub async fn submit(
        self,
        ctx: &GatewayContext,
    ) -> Result<SubmittedRequest, GatewayErrorResponse> {
        submit_request(self, ctx).await
    }
}

// =============================================================================
// BillingRegistration (WIP-107)
// =============================================================================

// No rate limit: a registration carries no leaf index, and each one consumes an RP-signed nonce.
// The in-flight lock on the billing nullifier rejects concurrent copies.
impl HasInflightLocks for BillingRegistration {
    fn inflight_locks(&self) -> Vec<InflightLock> {
        vec![InflightLock::BillingNullifier(self.billing_nullifier)]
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
    let locks = payload.inflight_locks();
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
    use alloy::primitives::{Signature, address};
    use world_id_primitives::api_types::RemoveAuthenticatorRequest;

    use super::*;

    const LEAF: u64 = 7;
    const NEW: Address = address!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");

    fn unsigned() -> Signature {
        Signature::new(U256::ZERO, U256::ZERO, false)
    }

    fn insert(new_authenticator_address: Address) -> InsertAuthenticatorRequest {
        InsertAuthenticatorRequest {
            leaf_index: LEAF,
            new_authenticator_address,
            old_offchain_signer_commitment: U256::from(1),
            new_offchain_signer_commitment: U256::from(2),
            signature: unsigned(),
            nonce: U256::ZERO,
            pubkey_id: 1,
            new_authenticator_pubkey: U256::from(3),
        }
    }

    #[test]
    fn operations_adding_an_authenticator_lock_its_address() {
        let both = [
            InflightLock::Leaf(LEAF),
            InflightLock::AuthenticatorAddress(NEW),
        ];
        assert_eq!(insert(NEW).inflight_locks(), both);

        let update = UpdateAuthenticatorRequest {
            leaf_index: LEAF,
            old_authenticator_address: address!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            new_authenticator_address: NEW,
            old_offchain_signer_commitment: U256::from(1),
            new_offchain_signer_commitment: U256::from(2),
            signature: unsigned(),
            nonce: U256::ZERO,
            pubkey_id: 1,
            new_authenticator_pubkey: U256::from(3),
        };
        assert_eq!(update.inflight_locks(), both);

        let recover = RecoverAccountRequest {
            leaf_index: LEAF,
            new_authenticator_address: NEW,
            old_offchain_signer_commitment: U256::from(1),
            new_offchain_signer_commitment: U256::from(2),
            signature: unsigned(),
            nonce: U256::ZERO,
            new_authenticator_pubkey: None,
        };
        assert_eq!(recover.inflight_locks(), both);
    }

    #[test]
    fn inserting_a_proving_authenticator_locks_only_the_leaf() {
        assert_eq!(
            insert(Address::ZERO).inflight_locks(),
            [InflightLock::Leaf(LEAF)]
        );
    }

    #[test]
    fn removing_an_authenticator_locks_only_the_leaf() {
        let remove = RemoveAuthenticatorRequest {
            leaf_index: LEAF,
            authenticator_address: NEW,
            old_offchain_signer_commitment: U256::from(1),
            new_offchain_signer_commitment: U256::from(2),
            signature: unsigned(),
            nonce: U256::ZERO,
            pubkey_id: Some(1),
            authenticator_pubkey: Some(U256::from(3)),
        };
        assert_eq!(remove.inflight_locks(), [InflightLock::Leaf(LEAF)]);
    }
}
