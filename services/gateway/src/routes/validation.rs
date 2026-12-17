use tokio::sync::OnceCell;

use crate::{RegistryVersion, error::GatewayErrorResponse, request_tracker::now_unix_secs};
use alloy::{
    primitives::{Address, Bytes, Signature, TxKind, U256},
    providers::Provider,
    rpc::types::{BlockId, TransactionRequest},
    sol_types::{Eip712Domain, SolCall, SolStruct, eip712_domain},
};
use axum::http::StatusCode;
use world_id_primitives::{
    FieldElement,
    api_types::{
        CancelRecoveryAgentUpdateRequest, CreateAccountRequest, ExecuteRecoveryAgentUpdateRequest,
        GatewayErrorCode, InsertAuthenticatorRequest, RecoverAccountRequest,
        RemoveAuthenticatorRequest, UpdateAuthenticatorRequest, UpdateRecoveryAgentRequest,
    },
    billing::BillingRegistration,
    decode_authenticator_pubkey,
};
use world_id_registries::{
    world_id::{
        CancelRecoveryAgentUpdateTypedData, CreateAccountTypedData,
        InitiateRecoveryAgentUpdateTypedData, InsertAuthenticatorTypedData,
        RecoverAccountTypedData, RemoveAuthenticatorTypedData, UpdateAuthenticatorTypedData,
        WorldIdRegistryV2::WorldIdRegistryV2Instance,
    },
    world_id_billing::{IWorldIDBilling, WorldIdBilling},
};

use crate::{
    request::{
        GatewayContext, Registry, RevertRecoveryAgentUpdateRequest, UpdateRecoveryAgentV2Request,
    },
    types::MAX_AUTHENTICATORS,
};

/// Global OnceCell to store the chain ID.
pub static CHAIN_ID: OnceCell<u64> = OnceCell::const_new();

/// Returns the EIP-712 domain for the WorldIdRegistry contract.
fn eip712_domain(chain_id: u64, verifying_contract: Address) -> Eip712Domain {
    eip712_domain!(
        name: "WorldIDRegistry",
        version: "1.0",
        chain_id: chain_id,
        verifying_contract: verifying_contract,
    )
}

/// Inputs available during pre-flight validation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PreFlightContext {
    pub(crate) chain_id: u64,
    pub(crate) verifying_contract: Address,
    pub(crate) registry_version: RegistryVersion,
    pub(crate) min_valid_until: u64,
}

/// Trait for validating gateway requests before processing.
///
/// Validation consists of two phases:
/// 1. **Pre-flight**: Synchronous checks including field validation and signature verification
/// 2. **Simulation**: Async contract call to verify the transaction would succeed
pub(crate) trait RequestValidation: Sized + Sync {
    /// Synchronous pre-flight validation including signature verification.
    ///
    /// Checks basic constraints like field lengths, zero values, and verifies
    /// ECDSA signatures using EIP-712 typed data.
    fn pre_flight(&self, ctx: PreFlightContext) -> Result<(), GatewayErrorResponse>;

    /// Get the encoded calldata for this request.
    ///
    /// This produces the ABI-encoded calldata that can be used for both
    /// simulation and actual transaction submission.
    fn calldata(&self, registry: &Registry, version: RegistryVersion) -> Bytes;

    /// Full validation: pre-flight checks (including signature verification), contract simulation,
    /// and returns the already-encoded calldata for submission.
    fn validate_and_calldata(
        &self,
        ctx: &GatewayContext,
    ) -> impl Future<Output = Result<Bytes, GatewayErrorResponse>> + Send {
        async move {
            let registry = ctx.registry.as_ref();
            let chain_id = chain_id(registry.provider()).await?;
            let pre_flight_ctx = PreFlightContext {
                chain_id,
                verifying_contract: *registry.address(),
                registry_version: ctx.registry_version,
                min_valid_until: now_unix_secs().saturating_add(ctx.registration_min_validity_secs),
            };

            self.pre_flight(pre_flight_ctx)?;
            let calldata = self.calldata(registry, ctx.registry_version);
            simulate_calldata(registry, &calldata).await?;
            Ok(calldata)
        }
    }
}

/// The chain ID, fetched once.
async fn chain_id(provider: &impl Provider) -> Result<u64, GatewayErrorResponse> {
    CHAIN_ID
        .get_or_try_init(|| async {
            provider
                .get_chain_id()
                .await
                .map_err(|_| GatewayErrorResponse::internal_server_error())
        })
        .await
        .copied()
}

async fn simulate_calldata(
    registry: &Registry,
    calldata: &Bytes,
) -> Result<(), GatewayErrorResponse> {
    let tx = TransactionRequest {
        to: Some(TxKind::Call(*registry.address())),
        input: calldata.clone().into(),
        ..Default::default()
    };

    registry
        .provider()
        .call(tx)
        .block(BlockId::default())
        .await
        .map(|_| ())
        .map_err(GatewayErrorResponse::from_simulation_error)
}

/// Recover the signer address from an EIP-712 typed data hash and signature.
fn recover_signer<T: SolStruct>(
    typed_data: &T,
    signature: &Signature,
    chain_id: u64,
    verifying_contract: Address,
) -> Result<Address, GatewayErrorResponse> {
    let domain = eip712_domain(chain_id, verifying_contract);
    let digest = typed_data.eip712_signing_hash(&domain);

    signature
        .recover_address_from_prehash(&digest)
        .map_err(|e| {
            GatewayErrorResponse::bad_request_message(format!("signature recovery failed: {e}"))
        })
}

/// Rejects an authenticator public key that the indexer could not decode.
///
/// The registry stores any `uint256` it is given, so an undecodable key would be committed on chain
/// and leave the account unable to fetch inclusion proofs from the indexer.
fn ensure_valid_authenticator_pubkey(
    field: &str,
    pubkey: U256,
) -> Result<(), GatewayErrorResponse> {
    decode_authenticator_pubkey(pubkey)
        .map(|_| ())
        .map_err(|e| {
            GatewayErrorResponse::bad_request_message(format!(
                "{field} is not a valid authenticator public key: {e}"
            ))
        })
}

// =============================================================================
// CreateAccountRequest
// =============================================================================

impl RequestValidation for CreateAccountRequest {
    fn pre_flight(&self, ctx: PreFlightContext) -> Result<(), GatewayErrorResponse> {
        if self.authenticator_addresses.len() > MAX_AUTHENTICATORS as usize {
            return Err(GatewayErrorResponse::bad_request_message(format!(
                "authenticators cannot be more than {MAX_AUTHENTICATORS}"
            )));
        }
        if self.authenticator_addresses.is_empty() {
            return Err(GatewayErrorResponse::bad_request_message(
                "authenticators cannot be empty".to_string(),
            ));
        }
        if self.authenticator_addresses.len() != self.authenticator_pubkeys.len() {
            return Err(GatewayErrorResponse::bad_request_message(
                "authenticators addresses must be equal to authenticators pubkeys".to_string(),
            ));
        }
        if self.authenticator_addresses.iter().any(|a| a.is_zero()) {
            return Err(GatewayErrorResponse::bad_request_message(
                "authenticator address cannot be zero".to_string(),
            ));
        }
        if self.offchain_signer_commitment.is_zero() {
            return Err(GatewayErrorResponse::bad_request_message(
                "offchain signer commitment cannot be zero".to_string(),
            ));
        }
        for (index, pubkey) in self.authenticator_pubkeys.iter().enumerate() {
            ensure_valid_authenticator_pubkey(&format!("authenticator_pubkeys[{index}]"), *pubkey)?;
        }
        let Some(auth) = &self.authorization else {
            if ctx.registry_version == RegistryVersion::V3 {
                return Err(GatewayErrorResponse::bad_request_message(
                    "missing enrollment authorization".into(),
                ));
            }
            return Ok(());
        };
        // A single signature expiring in the queue would revert the whole batch.
        if auth.valid_until < ctx.min_valid_until {
            return Err(GatewayErrorResponse::bad_request_message(
                "authorization.valid_until must cover queueing and inclusion".into(),
            ));
        }
        if auth.signatures.len() != self.authenticator_addresses.len() {
            return Err(GatewayErrorResponse::bad_request_message(
                "one signature per authenticator is required".into(),
            ));
        }
        let enrollment = CreateAccountTypedData {
            recoveryAddress: self.recovery_address.unwrap_or_default(),
            authenticatorAddresses: self.authenticator_addresses.clone(),
            authenticatorPubkeys: self.authenticator_pubkeys.clone(),
            offchainSignerCommitment: self.offchain_signer_commitment,
            validUntil: auth.valid_until,
        };
        for (signature, expected) in auth.signatures.iter().zip(&self.authenticator_addresses) {
            if recover_signer(&enrollment, signature, ctx.chain_id, ctx.verifying_contract)?
                != *expected
            {
                return Err(GatewayErrorResponse::bad_request_message(
                    "invalid enrollment signature".into(),
                ));
            }
        }
        Ok(())
    }

    fn calldata(&self, registry: &Registry, version: RegistryVersion) -> Bytes {
        crate::batcher::create_call(registry, version, std::iter::once(self))
            .calldata()
            .clone()
    }
}

// =============================================================================
// InsertAuthenticatorRequest
// =============================================================================

impl RequestValidation for InsertAuthenticatorRequest {
    fn pre_flight(&self, ctx: PreFlightContext) -> Result<(), GatewayErrorResponse> {
        if self.new_authenticator_address.is_zero() && ctx.registry_version == RegistryVersion::V1 {
            return Err(GatewayErrorResponse::bad_request_message(
                "new_authenticator_address cannot be zero on V1".to_string(),
            ));
        }
        if self.pubkey_id >= MAX_AUTHENTICATORS {
            return Err(GatewayErrorResponse::bad_request_message(format!(
                "pubkey_id must be less than {MAX_AUTHENTICATORS}"
            )));
        }
        if self.leaf_index == 0 {
            return Err(GatewayErrorResponse::bad_request_message(
                "leaf_index cannot be zero".to_string(),
            ));
        }
        if self.old_offchain_signer_commitment.is_zero()
            || self.new_offchain_signer_commitment.is_zero()
        {
            return Err(GatewayErrorResponse::bad_request_message(
                "offchain signer commitment cannot be zero".to_string(),
            ));
        }
        ensure_valid_authenticator_pubkey(
            "new_authenticator_pubkey",
            self.new_authenticator_pubkey,
        )?;

        // Verify ECDSA signature
        let typed_data = InsertAuthenticatorTypedData {
            leafIndex: self.leaf_index,
            newAuthenticatorAddress: self.new_authenticator_address,
            pubkeyId: self.pubkey_id,
            newAuthenticatorPubkey: self.new_authenticator_pubkey,
            newOffchainSignerCommitment: self.new_offchain_signer_commitment,
            nonce: self.nonce,
        };
        let _signer = recover_signer(
            &typed_data,
            &self.signature,
            ctx.chain_id,
            ctx.verifying_contract,
        )?;

        Ok(())
    }

    fn calldata(&self, registry: &Registry, _version: RegistryVersion) -> Bytes {
        registry
            .insertAuthenticator(
                self.leaf_index,
                self.new_authenticator_address,
                self.pubkey_id,
                self.new_authenticator_pubkey,
                self.old_offchain_signer_commitment,
                self.new_offchain_signer_commitment,
                Bytes::copy_from_slice(&self.signature.as_bytes()),
                self.nonce,
            )
            .calldata()
            .clone()
    }
}

// =============================================================================
// UpdateAuthenticatorRequest
// =============================================================================

impl RequestValidation for UpdateAuthenticatorRequest {
    fn pre_flight(&self, ctx: PreFlightContext) -> Result<(), GatewayErrorResponse> {
        if ctx.registry_version != RegistryVersion::V1 {
            return Err(GatewayErrorResponse::new(
                GatewayErrorCode::MethodNotAvailable,
                "POST /update-authenticator is not supported on registry V2; use insert/remove instead."
                    .to_string(),
                StatusCode::NOT_IMPLEMENTED,
            ));
        }

        if self.leaf_index == 0 {
            return Err(GatewayErrorResponse::bad_request_message(
                "leaf_index cannot be zero".to_string(),
            ));
        }
        if self.pubkey_id >= MAX_AUTHENTICATORS {
            return Err(GatewayErrorResponse::bad_request_message(format!(
                "pubkey_id must be less than {MAX_AUTHENTICATORS}"
            )));
        }
        if self.new_authenticator_address.is_zero() {
            return Err(GatewayErrorResponse::bad_request_message(
                "new_authenticator_address cannot be zero".to_string(),
            ));
        }
        if self.old_offchain_signer_commitment.is_zero()
            || self.new_offchain_signer_commitment.is_zero()
        {
            return Err(GatewayErrorResponse::bad_request_message(
                "offchain signer commitment cannot be zero".to_string(),
            ));
        }
        ensure_valid_authenticator_pubkey(
            "new_authenticator_pubkey",
            self.new_authenticator_pubkey,
        )?;

        // Verify ECDSA signature is from the authenticator being replaced
        let typed_data = UpdateAuthenticatorTypedData {
            leafIndex: self.leaf_index,
            oldAuthenticatorAddress: self.old_authenticator_address,
            newAuthenticatorAddress: self.new_authenticator_address,
            pubkeyId: self.pubkey_id,
            newAuthenticatorPubkey: self.new_authenticator_pubkey,
            newOffchainSignerCommitment: self.new_offchain_signer_commitment,
            nonce: self.nonce,
        };
        let signer = recover_signer(
            &typed_data,
            &self.signature,
            ctx.chain_id,
            ctx.verifying_contract,
        )?;
        if signer != self.old_authenticator_address {
            return Err(GatewayErrorResponse::bad_request_message(
                "signature must be from the authenticator being replaced".to_string(),
            ));
        }

        Ok(())
    }

    fn calldata(&self, registry: &Registry, _version: RegistryVersion) -> Bytes {
        registry
            .updateAuthenticator(
                self.leaf_index,
                self.old_authenticator_address,
                self.new_authenticator_address,
                self.pubkey_id,
                self.new_authenticator_pubkey,
                self.old_offchain_signer_commitment,
                self.new_offchain_signer_commitment,
                Bytes::copy_from_slice(&self.signature.as_bytes()),
                self.nonce,
            )
            .calldata()
            .clone()
    }
}

// =============================================================================
// RemoveAuthenticatorRequest
// =============================================================================

impl RequestValidation for RemoveAuthenticatorRequest {
    fn pre_flight(&self, ctx: PreFlightContext) -> Result<(), GatewayErrorResponse> {
        let pubkey_id = self.pubkey_id.unwrap_or(0);
        let authenticator_pubkey = self.authenticator_pubkey.unwrap_or(U256::ZERO);

        if self.leaf_index == 0 {
            return Err(GatewayErrorResponse::bad_request_message(
                "leaf_index cannot be zero".to_string(),
            ));
        }
        if pubkey_id >= MAX_AUTHENTICATORS {
            return Err(GatewayErrorResponse::bad_request_message(format!(
                "pubkey_id must be less than {MAX_AUTHENTICATORS}"
            )));
        }
        if self.authenticator_address.is_zero() && ctx.registry_version == RegistryVersion::V1 {
            return Err(GatewayErrorResponse::bad_request_message(
                "authenticator_address cannot be zero on V1".to_string(),
            ));
        }
        if self.old_offchain_signer_commitment.is_zero()
            || self.new_offchain_signer_commitment.is_zero()
        {
            return Err(GatewayErrorResponse::bad_request_message(
                "offchain signer commitment cannot be zero".to_string(),
            ));
        }
        // The removed key is deliberately not decoded so that an undecodable key can be removed.

        // Verify ECDSA signature format and recoverability
        // Note: Any authenticator on the account can authorize removal, not just the one being removed.
        // Full authorization is verified by the contract during simulation.
        let typed_data = RemoveAuthenticatorTypedData {
            leafIndex: self.leaf_index,
            authenticatorAddress: self.authenticator_address,
            pubkeyId: pubkey_id,
            authenticatorPubkey: authenticator_pubkey,
            newOffchainSignerCommitment: self.new_offchain_signer_commitment,
            nonce: self.nonce,
        };
        let _signer = recover_signer(
            &typed_data,
            &self.signature,
            ctx.chain_id,
            ctx.verifying_contract,
        )?;

        Ok(())
    }

    fn calldata(&self, registry: &Registry, _version: RegistryVersion) -> Bytes {
        let pubkey_id = self.pubkey_id.unwrap_or(0);
        let authenticator_pubkey = self.authenticator_pubkey.unwrap_or(U256::ZERO);

        registry
            .removeAuthenticator(
                self.leaf_index,
                self.authenticator_address,
                pubkey_id,
                authenticator_pubkey,
                self.old_offchain_signer_commitment,
                self.new_offchain_signer_commitment,
                Bytes::copy_from_slice(&self.signature.as_bytes()),
                self.nonce,
            )
            .calldata()
            .clone()
    }
}

// =============================================================================
// UpdateRecoveryAgentRequest (initiateRecoveryAgentUpdate)
// =============================================================================
impl RequestValidation for UpdateRecoveryAgentRequest {
    fn pre_flight(&self, ctx: PreFlightContext) -> Result<(), GatewayErrorResponse> {
        if self.leaf_index == 0 {
            return Err(GatewayErrorResponse::bad_request_message(
                "leaf_index cannot be zero".to_string(),
            ));
        }

        // Verify EIP-712 signature format and recoverability.
        //
        // The EIP-712 typehash used here matches the contract's
        // `INITIATE_RECOVERY_AGENT_UPDATE_TYPEHASH` (uint64 leafIndex):
        //   "InitiateRecoveryAgentUpdate(uint64 leafIndex,address newRecoveryAgent,uint256 nonce)"
        //
        // Authorization (i.e. whether the signer owns the leaf) is fully enforced
        // by the contract during on-chain execution. The gateway only needs to
        // confirm the signature is structurally valid and recoverable — the same
        // pattern used by InsertAuthenticatorRequest and RemoveAuthenticatorRequest.
        let typed_data = InitiateRecoveryAgentUpdateTypedData {
            leafIndex: self.leaf_index,
            newRecoveryAgent: self.new_recovery_agent,
            nonce: self.nonce,
        };
        let _signer = recover_signer(
            &typed_data,
            &self.signature,
            ctx.chain_id,
            ctx.verifying_contract,
        )?;

        Ok(())
    }

    fn calldata(&self, registry: &Registry, _version: RegistryVersion) -> Bytes {
        registry
            .initiateRecoveryAgentUpdate(
                self.leaf_index,
                self.new_recovery_agent,
                Bytes::copy_from_slice(&self.signature.as_bytes()),
                self.nonce,
            )
            .calldata()
            .clone()
    }
}

// =============================================================================
// CancelRecoveryAgentUpdateRequest (cancelRecoveryAgentUpdate)
// =============================================================================
impl RequestValidation for CancelRecoveryAgentUpdateRequest {
    fn pre_flight(&self, ctx: PreFlightContext) -> Result<(), GatewayErrorResponse> {
        if self.leaf_index == 0 {
            return Err(GatewayErrorResponse::bad_request_message(
                "leaf_index cannot be zero".to_string(),
            ));
        }

        // Verify EIP-712 signature format and recoverability.
        //
        // The EIP-712 typehash used here matches the contract's
        // `CANCEL_RECOVERY_AGENT_UPDATE_TYPEHASH` (uint64 leafIndex):
        //   "CancelRecoveryAgentUpdate(uint64 leafIndex,uint256 nonce)"
        //
        // Authorization is enforced by the contract; the gateway checks only
        // that the signature is structurally valid and recoverable.
        let typed_data = CancelRecoveryAgentUpdateTypedData {
            leafIndex: self.leaf_index,
            nonce: self.nonce,
        };
        let _signer = recover_signer(
            &typed_data,
            &self.signature,
            ctx.chain_id,
            ctx.verifying_contract,
        )?;

        Ok(())
    }

    fn calldata(&self, registry: &Registry, _version: RegistryVersion) -> Bytes {
        registry
            .cancelRecoveryAgentUpdate(
                self.leaf_index,
                Bytes::copy_from_slice(&self.signature.as_bytes()),
                self.nonce,
            )
            .calldata()
            .clone()
    }
}

// =============================================================================
// ExecuteRecoveryAgentUpdateRequest (executeRecoveryAgentUpdate)
// =============================================================================
impl RequestValidation for ExecuteRecoveryAgentUpdateRequest {
    fn pre_flight(&self, _ctx: PreFlightContext) -> Result<(), GatewayErrorResponse> {
        // executeRecoveryAgentUpdate is permissionless — no signature to verify.
        // The contract enforces cooldown; simulate_calldata will surface
        // RecoveryAgentUpdateStillInCooldown or NoPendingRecoveryAgentUpdate if
        // called too early or without a pending update.
        if self.leaf_index == 0 {
            return Err(GatewayErrorResponse::bad_request_message(
                "leaf_index cannot be zero".to_string(),
            ));
        }
        Ok(())
    }

    fn calldata(&self, registry: &Registry, _version: RegistryVersion) -> Bytes {
        registry
            .executeRecoveryAgentUpdate(self.leaf_index)
            .calldata()
            .clone()
    }
}

// =============================================================================
// V2 Recovery Agent flow (WIP-102): reuses V1 typehashes; targets V2 selectors.
// `pre_flight` delegates to the inner V1 request since the field checks and
// EIP-712 digest are identical — only the contract selector differs.
// =============================================================================
impl RequestValidation for UpdateRecoveryAgentV2Request {
    fn pre_flight(&self, ctx: PreFlightContext) -> Result<(), GatewayErrorResponse> {
        self.0.pre_flight(ctx)
    }

    fn calldata(&self, registry: &Registry, _version: RegistryVersion) -> Bytes {
        let v2 = WorldIdRegistryV2Instance::new(*registry.address(), registry.provider().clone());
        let inner = &self.0;
        v2.updateRecoveryAgent(
            inner.leaf_index,
            inner.new_recovery_agent,
            Bytes::copy_from_slice(&inner.signature.as_bytes()),
            inner.nonce,
        )
        .calldata()
        .clone()
    }
}

impl RequestValidation for RevertRecoveryAgentUpdateRequest {
    fn pre_flight(&self, ctx: PreFlightContext) -> Result<(), GatewayErrorResponse> {
        self.0.pre_flight(ctx)
    }

    fn calldata(&self, registry: &Registry, _version: RegistryVersion) -> Bytes {
        let v2 = WorldIdRegistryV2Instance::new(*registry.address(), registry.provider().clone());
        let inner = &self.0;
        v2.revertRecoveryAgentUpdate(
            inner.leaf_index,
            Bytes::copy_from_slice(&inner.signature.as_bytes()),
            inner.nonce,
        )
        .calldata()
        .clone()
    }
}

// =============================================================================
// RecoverAccountRequest
// =============================================================================

impl RequestValidation for RecoverAccountRequest {
    fn pre_flight(&self, ctx: PreFlightContext) -> Result<(), GatewayErrorResponse> {
        if self.leaf_index == 0 {
            return Err(GatewayErrorResponse::bad_request_message(
                "leaf_index cannot be zero".to_string(),
            ));
        }
        if self.new_authenticator_address.is_zero() {
            return Err(GatewayErrorResponse::bad_request_message(
                "new_authenticator_address cannot be zero".to_string(),
            ));
        }
        if self.old_offchain_signer_commitment.is_zero()
            || self.new_offchain_signer_commitment.is_zero()
        {
            return Err(GatewayErrorResponse::bad_request_message(
                "offchain signer commitment cannot be zero".to_string(),
            ));
        }
        let Some(new_pubkey) = self.new_authenticator_pubkey else {
            return Err(GatewayErrorResponse::bad_request_message(
                "new_authenticator_pubkey is required".to_string(),
            ));
        };
        ensure_valid_authenticator_pubkey("new_authenticator_pubkey", new_pubkey)?;

        // Verify ECDSA signature
        let typed_data = RecoverAccountTypedData {
            leafIndex: self.leaf_index,
            newAuthenticatorAddress: self.new_authenticator_address,
            newAuthenticatorPubkey: new_pubkey,
            newOffchainSignerCommitment: self.new_offchain_signer_commitment,
            nonce: self.nonce,
        };
        let _signer = recover_signer(
            &typed_data,
            &self.signature,
            ctx.chain_id,
            ctx.verifying_contract,
        )?;

        Ok(())
    }

    fn calldata(&self, registry: &Registry, _version: RegistryVersion) -> Bytes {
        let new_pubkey = self.new_authenticator_pubkey.unwrap_or(U256::ZERO);

        registry
            .recoverAccount(
                self.leaf_index,
                self.new_authenticator_address,
                new_pubkey,
                self.old_offchain_signer_commitment,
                self.new_offchain_signer_commitment,
                Bytes::copy_from_slice(&self.signature.as_bytes()),
                self.nonce,
            )
            .calldata()
            .clone()
    }
}

// =============================================================================
// BillingRegistration (WIP-107)
// =============================================================================

/// ABI-encodes `WorldIDBilling.register` for `registration`.
fn billing_register_calldata(registration: &BillingRegistration) -> Bytes {
    let BillingRegistration {
        scope,
        authorization,
        expires_at_min,
        billing_nullifier,
        proof,
    } = registration;
    WorldIdBilling::registerCall {
        scope: IWorldIDBilling::BillingContext {
            chainId: scope.chain_id,
            billingContract: scope.billing_contract,
            rpId: scope.rp_id.into_inner(),
            periodStart: scope.period_start,
        },
        authorization: IWorldIDBilling::RegistrationAuthorization {
            version: authorization.version as u8,
            oprfKeyId: authorization.oprf_key_id.into_inner(),
            nonce: authorization.nonce.into(),
            createdAt: authorization.created_at,
            expiresAt: authorization.expires_at,
            signedAction: authorization.signed_action.into(),
            signature: authorization.signature.as_bytes().into(),
            wip101Data: authorization.wip101_data.clone(),
        },
        expiresAtMin: *expires_at_min,
        billingNullifier: (*billing_nullifier).into(),
        proof: proof.as_ethereum_representation(),
    }
    .abi_encode()
    .into()
}

impl RequestValidation for BillingRegistration {
    /// Checks what the Billing Contract would reject without verifying the proof.
    fn pre_flight(&self, ctx: PreFlightContext) -> Result<(), GatewayErrorResponse> {
        if self.scope.chain_id != U256::from(ctx.chain_id) {
            return Err(GatewayErrorResponse::bad_request_message(
                "scope.chain_id is not the gateway's chain".to_string(),
            ));
        }
        if self.billing_nullifier == FieldElement::ZERO {
            return Err(GatewayErrorResponse::bad_request_message(
                "billing_nullifier cannot be zero".to_string(),
            ));
        }
        Ok(())
    }

    fn calldata(&self, _registry: &Registry, _version: RegistryVersion) -> Bytes {
        billing_register_calldata(self)
    }

    /// Simulates `register` against the Billing Contract instead of the registry, and rejects a
    /// registration that would be a no-op because its nullifier is already registered.
    async fn validate_and_calldata(
        &self,
        ctx: &GatewayContext,
    ) -> Result<Bytes, GatewayErrorResponse> {
        let billing = ctx.billing.as_deref().ok_or_else(|| {
            GatewayErrorResponse::new(
                GatewayErrorCode::MethodNotAvailable,
                "POST /register-billing requires a Billing Contract (BILLING_ADDRESS)".to_string(),
                StatusCode::NOT_IMPLEMENTED,
            )
        })?;
        if self.scope.billing_contract != *billing.address() {
            return Err(GatewayErrorResponse::bad_request_message(
                "scope.billing_contract is not the gateway's Billing Contract".to_string(),
            ));
        }
        // `register` checks the authorization's expiry at inclusion, so a registration that
        // expires while it waits behind other sends would revert and pay gas for nothing.
        let min_expires_at = now_unix_secs() + ctx.registration_min_validity_secs;
        if self.authorization.expires_at < min_expires_at {
            return Err(GatewayErrorResponse::bad_request_message(format!(
                "authorization.expires_at must be at least {}s away; request a new proof request \
                 from the RP",
                ctx.registration_min_validity_secs
            )));
        }
        let chain_id = chain_id(billing.provider()).await?;
        self.pre_flight(PreFlightContext {
            chain_id,
            verifying_contract: *billing.address(),
            min_valid_until: min_expires_at,
            registry_version: ctx.registry_version,
        })?;

        // Checked before simulating: resending a registration reuses its nonce, which `register`
        // rejects before it reaches the duplicate check.
        let billing_nullifier: U256 = self.billing_nullifier.into();
        let registered = billing
            .isRegistered(billing_nullifier)
            .call()
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "failed to read the billing registration");
                GatewayErrorResponse::internal_server_error()
            })?;
        if registered {
            return Err(already_registered());
        }

        let calldata = billing_register_calldata(self);
        let tx = TransactionRequest {
            to: Some(TxKind::Call(*billing.address())),
            input: calldata.clone().into(),
            ..Default::default()
        };
        let output = billing
            .provider()
            .call(tx)
            .block(BlockId::default())
            .await
            .map_err(GatewayErrorResponse::from_simulation_error)?;
        let registers =
            WorldIdBilling::registerCall::abi_decode_returns(&output).map_err(|err| {
                tracing::error!(error = %err, "failed to decode the register simulation");
                GatewayErrorResponse::internal_server_error()
            })?;
        // `register` returns false for a nullifier registered since the check above.
        if !registers {
            return Err(already_registered());
        }
        Ok(calldata)
    }
}

fn already_registered() -> GatewayErrorResponse {
    GatewayErrorResponse::new(
        GatewayErrorCode::BillingNullifierAlreadyRegistered,
        "billing_nullifier is already registered".to_string(),
        StatusCode::CONFLICT,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::{
        primitives::{Address, U256, address},
        signers::local::PrivateKeySigner,
    };
    use eddsa_babyjubjub::EdDSAPrivateKey;
    use world_id_primitives::api_types::{
        CancelRecoveryAgentUpdateRequest, ExecuteRecoveryAgentUpdateRequest,
        InsertAuthenticatorRequest, RemoveAuthenticatorRequest, UpdateAuthenticatorRequest,
        UpdateRecoveryAgentRequest,
    };
    use world_id_registries::world_id::{
        domain as registry_domain, sign_cancel_recovery_agent_update,
        sign_initiate_recovery_agent_update, sign_insert_authenticator, sign_remove_authenticator,
        sign_update_authenticator,
    };

    const CHAIN_ID: u64 = 1;
    const CONTRACT: Address = address!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

    fn make_domain() -> alloy::sol_types::Eip712Domain {
        registry_domain(CHAIN_ID, CONTRACT)
    }

    const fn pre_flight_context_for(registry_version: RegistryVersion) -> PreFlightContext {
        PreFlightContext {
            chain_id: CHAIN_ID,
            verifying_contract: CONTRACT,
            min_valid_until: 1000,
            registry_version,
        }
    }

    const fn pre_flight_context() -> PreFlightContext {
        pre_flight_context_for(RegistryVersion::V1)
    }

    const fn pre_flight_v2_context() -> PreFlightContext {
        pre_flight_context_for(RegistryVersion::V2)
    }

    /// Not a canonical field element, so not a valid compressed point.
    const INVALID_PUBKEY: U256 = U256::MAX;

    fn valid_pubkey(seed: u8) -> U256 {
        let pubkey = EdDSAPrivateKey::from_bytes([seed; 32]).public();
        U256::from_le_bytes(pubkey.to_compressed_bytes().unwrap())
    }

    fn unsigned() -> Signature {
        Signature::new(U256::ZERO, U256::ZERO, false)
    }

    // ------------------------------------------------------------------
    // Authenticator public key validation
    // ------------------------------------------------------------------

    fn create_account_request(authenticator_pubkeys: Vec<U256>) -> CreateAccountRequest {
        CreateAccountRequest {
            authorization: None,
            recovery_address: None,
            authenticator_addresses: vec![
                address!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
                authenticator_pubkeys.len()
            ],
            authenticator_pubkeys,
            offchain_signer_commitment: U256::from(1u64),
        }
    }

    fn recover_account_request(new_authenticator_pubkey: Option<U256>) -> RecoverAccountRequest {
        RecoverAccountRequest {
            leaf_index: 1,
            new_authenticator_address: address!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            old_offchain_signer_commitment: U256::from(1u64),
            new_offchain_signer_commitment: U256::from(2u64),
            signature: unsigned(),
            nonce: U256::ZERO,
            new_authenticator_pubkey,
        }
    }

    #[test]
    fn v3_create_checks_every_signature_against_the_registry_domain() {
        use world_id_primitives::api_types::EnrollmentAuthorization;
        use world_id_registries::world_id::sign_create_account;

        let signers = [PrivateKeySigner::random(), PrivateKeySigner::random()];
        let ctx = pre_flight_context_for(RegistryVersion::V3);
        let mut req = create_account_request(vec![valid_pubkey(1), valid_pubkey(2)]);
        req.authenticator_addresses = signers.iter().map(|s| s.address()).collect();
        assert!(req.pre_flight(ctx).is_err());
        let data = CreateAccountTypedData {
            recoveryAddress: Address::ZERO,
            authenticatorAddresses: req.authenticator_addresses.clone(),
            authenticatorPubkeys: req.authenticator_pubkeys.clone(),
            offchainSignerCommitment: req.offchain_signer_commitment,
            validUntil: ctx.min_valid_until,
        };
        let signatures = signers
            .iter()
            .map(|s| sign_create_account(s, &data, &make_domain()).unwrap())
            .collect();
        req.authorization = Some(EnrollmentAuthorization {
            valid_until: data.validUntil,
            signatures,
        });
        req.pre_flight(ctx).unwrap();
        for deadline in [0, ctx.min_valid_until - 1] {
            req.authorization.as_mut().unwrap().valid_until = deadline;
            for version in [
                RegistryVersion::V1,
                RegistryVersion::V2,
                RegistryVersion::V3,
            ] {
                let err = req.pre_flight(pre_flight_context_for(version)).unwrap_err();
                assert!(err.to_string().contains("valid_until"));
            }
        }
        req.authorization.as_mut().unwrap().valid_until = data.validUntil;
        assert!(
            req.pre_flight(PreFlightContext {
                verifying_contract: Address::ZERO,
                ..ctx
            })
            .is_err()
        );
        req.recovery_address = Some(CONTRACT);
        assert!(req.pre_flight(ctx).is_err());
        req.recovery_address = None;
        req.authorization.as_mut().unwrap().signatures.reverse();
        assert!(req.pre_flight(ctx).is_err());
        req.authorization.as_mut().unwrap().signatures.pop();
        assert!(req.pre_flight(ctx).is_err());
    }

    #[test]
    fn create_account_preflight_accepts_valid_pubkeys() {
        let req = create_account_request(vec![valid_pubkey(1), valid_pubkey(2)]);

        assert!(req.pre_flight(pre_flight_context()).is_ok());
    }

    #[test]
    fn create_account_preflight_rejects_invalid_pubkey() {
        let req = create_account_request(vec![valid_pubkey(1), INVALID_PUBKEY]);

        let err = req.pre_flight(pre_flight_context()).unwrap_err();
        assert!(err.to_string().contains("authenticator_pubkeys[1]"));
    }

    #[test]
    fn insert_preflight_rejects_invalid_pubkey() {
        let req = InsertAuthenticatorRequest {
            leaf_index: 1,
            new_authenticator_address: address!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            old_offchain_signer_commitment: U256::from(1u64),
            new_offchain_signer_commitment: U256::from(2u64),
            signature: unsigned(),
            nonce: U256::ZERO,
            pubkey_id: 1,
            new_authenticator_pubkey: INVALID_PUBKEY,
        };

        let err = req.pre_flight(pre_flight_context()).unwrap_err();
        assert!(err.to_string().contains("new_authenticator_pubkey"));
    }

    #[test]
    fn update_authenticator_preflight_rejects_invalid_pubkey() {
        let req = UpdateAuthenticatorRequest {
            leaf_index: 1,
            old_authenticator_address: address!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            new_authenticator_address: address!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            old_offchain_signer_commitment: U256::from(1u64),
            new_offchain_signer_commitment: U256::from(2u64),
            signature: unsigned(),
            nonce: U256::ZERO,
            pubkey_id: 1,
            new_authenticator_pubkey: INVALID_PUBKEY,
        };

        let err = req.pre_flight(pre_flight_context()).unwrap_err();
        assert!(err.to_string().contains("new_authenticator_pubkey"));
    }

    #[test]
    fn recover_account_preflight_rejects_missing_pubkey() {
        let req = recover_account_request(None);

        let err = req.pre_flight(pre_flight_context()).unwrap_err();
        assert!(
            err.to_string()
                .contains("new_authenticator_pubkey is required")
        );
    }

    #[test]
    fn recover_account_preflight_rejects_invalid_pubkey() {
        let req = recover_account_request(Some(INVALID_PUBKEY));

        let err = req.pre_flight(pre_flight_context()).unwrap_err();
        assert!(
            err.to_string()
                .contains("new_authenticator_pubkey is not a valid")
        );
    }

    // ------------------------------------------------------------------
    // V2 registry-specific authenticator pre_flight
    // ------------------------------------------------------------------

    #[test]
    fn insert_preflight_allows_zero_authenticator_address_only_on_v2() {
        let signer = PrivateKeySigner::random();
        let domain = make_domain();
        let leaf_index = 1u64;
        let pubkey_id = 1u32;
        let new_authenticator_pubkey = valid_pubkey(1);
        let new_offchain_signer_commitment = U256::from(2u64);
        let nonce = U256::ZERO;

        let sig = sign_insert_authenticator(
            &signer,
            leaf_index,
            Address::ZERO,
            pubkey_id,
            new_authenticator_pubkey,
            new_offchain_signer_commitment,
            nonce,
            &domain,
        )
        .unwrap();

        let req = InsertAuthenticatorRequest {
            leaf_index,
            new_authenticator_address: Address::ZERO,
            old_offchain_signer_commitment: U256::from(1u64),
            new_offchain_signer_commitment,
            signature: sig,
            nonce,
            pubkey_id,
            new_authenticator_pubkey,
        };

        assert!(req.pre_flight(pre_flight_context()).is_err());
        assert!(req.pre_flight(pre_flight_v2_context()).is_ok());
    }

    #[test]
    fn remove_preflight_allows_zero_authenticator_address_only_on_v2() {
        let signer = PrivateKeySigner::random();
        let domain = make_domain();
        let leaf_index = 1u64;
        let pubkey_id = 1u32;
        let authenticator_pubkey = U256::from(200u64);
        let new_offchain_signer_commitment = U256::from(2u64);
        let nonce = U256::ZERO;

        let sig = sign_remove_authenticator(
            &signer,
            leaf_index,
            Address::ZERO,
            pubkey_id,
            authenticator_pubkey,
            new_offchain_signer_commitment,
            nonce,
            &domain,
        )
        .unwrap();

        let req = RemoveAuthenticatorRequest {
            leaf_index,
            authenticator_address: Address::ZERO,
            old_offchain_signer_commitment: U256::from(1u64),
            new_offchain_signer_commitment,
            signature: sig,
            nonce,
            pubkey_id: Some(pubkey_id),
            authenticator_pubkey: Some(authenticator_pubkey),
        };

        assert!(req.pre_flight(pre_flight_context()).is_err());
        assert!(req.pre_flight(pre_flight_v2_context()).is_ok());
    }

    #[test]
    fn update_authenticator_preflight_rejects_v2() {
        let signer = PrivateKeySigner::random();
        let domain = make_domain();
        let leaf_index = 1u64;
        let old_authenticator_address = signer.address();
        let new_authenticator_address: Address =
            address!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let pubkey_id = 1u32;
        let new_authenticator_pubkey = valid_pubkey(1);
        let new_offchain_signer_commitment = U256::from(2u64);
        let nonce = U256::ZERO;

        let sig = sign_update_authenticator(
            &signer,
            leaf_index,
            old_authenticator_address,
            new_authenticator_address,
            pubkey_id,
            new_authenticator_pubkey,
            new_offchain_signer_commitment,
            nonce,
            &domain,
        )
        .unwrap();

        let req = UpdateAuthenticatorRequest {
            leaf_index,
            old_authenticator_address,
            new_authenticator_address,
            old_offchain_signer_commitment: U256::from(1u64),
            new_offchain_signer_commitment,
            signature: sig,
            nonce,
            pubkey_id,
            new_authenticator_pubkey,
        };

        assert!(req.pre_flight(pre_flight_context()).is_ok());
        let err = req.pre_flight(pre_flight_v2_context()).unwrap_err();
        assert!(err.to_string().contains("method_not_available"));
    }

    // ------------------------------------------------------------------
    // UpdateRecoveryAgentRequest (initiateRecoveryAgentUpdate) pre_flight
    // ------------------------------------------------------------------

    #[test]
    fn initiate_preflight_rejects_zero_leaf_index() {
        let signer = PrivateKeySigner::random();
        let domain = make_domain();
        let non_zero_agent: Address = address!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let sig =
            sign_initiate_recovery_agent_update(&signer, 0, non_zero_agent, U256::ZERO, &domain)
                .unwrap();

        let req = UpdateRecoveryAgentRequest {
            leaf_index: 0,
            new_recovery_agent: non_zero_agent,
            signature: sig,
            nonce: U256::ZERO,
        };
        assert!(req.pre_flight(pre_flight_context()).is_err());
    }

    #[test]
    fn initiate_preflight_allows_zero_recovery_agent() {
        let signer = PrivateKeySigner::random();
        let domain = make_domain();
        let sig =
            sign_initiate_recovery_agent_update(&signer, 1, Address::ZERO, U256::ZERO, &domain)
                .unwrap();

        let req = UpdateRecoveryAgentRequest {
            leaf_index: 1,
            new_recovery_agent: Address::ZERO,
            signature: sig,
            nonce: U256::ZERO,
        };
        assert!(req.pre_flight(pre_flight_context()).is_ok());
    }

    #[test]
    fn initiate_preflight_accepts_valid_signature() {
        let signer = PrivateKeySigner::random();
        let domain = make_domain();
        let leaf_index = 1u64;
        let new_recovery_agent: Address = address!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let nonce = U256::from(5u64);

        let sig = sign_initiate_recovery_agent_update(
            &signer,
            leaf_index,
            new_recovery_agent,
            nonce,
            &domain,
        )
        .unwrap();

        let req = UpdateRecoveryAgentRequest {
            leaf_index,
            new_recovery_agent,
            signature: sig,
            nonce,
        };
        assert!(req.pre_flight(pre_flight_context()).is_ok());
    }

    #[test]
    fn initiate_preflight_rejects_bad_signature() {
        let req = UpdateRecoveryAgentRequest {
            leaf_index: 1,
            new_recovery_agent: address!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            signature: Signature::new(U256::ZERO, U256::ZERO, false),
            nonce: U256::ZERO,
        };
        assert!(req.pre_flight(pre_flight_context()).is_err());
    }

    // ------------------------------------------------------------------
    // CancelRecoveryAgentUpdateRequest pre_flight
    // ------------------------------------------------------------------

    #[test]
    fn cancel_preflight_rejects_zero_leaf_index() {
        let signer = PrivateKeySigner::random();
        let domain = make_domain();
        let sig = sign_cancel_recovery_agent_update(&signer, 0, U256::ZERO, &domain).unwrap();

        let req = CancelRecoveryAgentUpdateRequest {
            leaf_index: 0,
            signature: sig,
            nonce: U256::ZERO,
        };
        assert!(req.pre_flight(pre_flight_context()).is_err());
    }

    #[test]
    fn cancel_preflight_accepts_valid_signature() {
        let signer = PrivateKeySigner::random();
        let domain = make_domain();
        let leaf_index = 7u64;
        let nonce = U256::from(2u64);

        let sig = sign_cancel_recovery_agent_update(&signer, leaf_index, nonce, &domain).unwrap();

        let req = CancelRecoveryAgentUpdateRequest {
            leaf_index,
            signature: sig,
            nonce,
        };
        assert!(req.pre_flight(pre_flight_context()).is_ok());
    }

    #[test]
    fn cancel_preflight_rejects_invalid_signature() {
        let req = CancelRecoveryAgentUpdateRequest {
            leaf_index: 1,
            signature: Signature::new(U256::ZERO, U256::ZERO, false),
            nonce: U256::ZERO,
        };
        assert!(req.pre_flight(pre_flight_context()).is_err());
    }

    // ------------------------------------------------------------------
    // ExecuteRecoveryAgentUpdateRequest pre_flight
    // ------------------------------------------------------------------

    #[test]
    fn execute_preflight_rejects_zero_leaf_index() {
        let req = ExecuteRecoveryAgentUpdateRequest { leaf_index: 0 };
        assert!(req.pre_flight(pre_flight_context()).is_err());
    }

    #[test]
    fn execute_preflight_accepts_nonzero_leaf_index() {
        let req = ExecuteRecoveryAgentUpdateRequest { leaf_index: 1 };
        // pre_flight itself passes; simulate_calldata (eth_call) would catch
        // premature calls but we don't exercise that in a pure unit test.
        assert!(req.pre_flight(pre_flight_context()).is_ok());
    }
}
