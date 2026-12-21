#![allow(clippy::option_if_let_else)]
//! Shared API request/response payloads for gateway and indexer services.
//!
//! Numeric fields that use the `hex_u*` serde helpers follow this contract:
//! - requests accept decimal strings (no prefix) or hex strings with `0x`/`0X` prefix;
//! - responses are serialized as canonical `0x`-prefixed hex strings.

pub use crate::merkle::AccountInclusionProof;
use crate::serde_utils::{
    hex_signature, hex_u32, hex_u32_opt, hex_u64, hex_u256, hex_u256_opt, hex_u256_opt_vec,
    hex_u256_vec,
};
use alloy_primitives::{Address, Signature};
use ruint::aliases::U256;
use serde::{Deserialize, Serialize};
use strum::EnumString;

#[cfg(feature = "openapi")]
use utoipa::{IntoParams, ToSchema};

/// The request to create a new World ID account.
///
/// Numeric string fields in this request accept decimal or `0x`/`0X`-prefixed hex.
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct CreateAccountRequest {
    /// The recovery address.
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub recovery_address: Option<Address>,
    /// The addresses of the authenticators.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>, format = "hex"))]
    pub authenticator_addresses: Vec<Address>,
    /// The compressed public keys of the authenticators.
    #[serde(with = "hex_u256_vec")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>, format = "hex"))]
    pub authenticator_pubkeys: Vec<U256>,
    /// The offchain signer commitment.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub offchain_signer_commitment: U256,
}

/// The request to update an authenticator.
///
/// Numeric string fields in this request accept decimal or `0x`/`0X`-prefixed hex.
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct UpdateAuthenticatorRequest {
    /// The account index.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub leaf_index: u64,
    /// The old authenticator address.
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub old_authenticator_address: Address,
    /// The new authenticator address.
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub new_authenticator_address: Address,
    /// The old offchain signer commitment.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub old_offchain_signer_commitment: U256,
    /// The new offchain signer commitment.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub new_offchain_signer_commitment: U256,
    /// The signature.
    #[serde(with = "hex_signature")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub signature: Signature,
    /// The nonce.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub nonce: U256,
    /// The pubkey id.
    #[serde(with = "hex_u32")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub pubkey_id: u32,
    /// The new authenticator pubkey.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub new_authenticator_pubkey: U256,
}

/// The request to insert an authenticator.
///
/// Numeric string fields in this request accept decimal or `0x`/`0X`-prefixed hex.
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct InsertAuthenticatorRequest {
    /// The account index.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub leaf_index: u64,
    /// The new authenticator address.
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub new_authenticator_address: Address,
    /// The old offchain signer commitment.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub old_offchain_signer_commitment: U256,
    /// The new offchain signer commitment.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub new_offchain_signer_commitment: U256,
    /// The signature.
    #[serde(with = "hex_signature")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub signature: Signature,
    /// The nonce.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub nonce: U256,
    /// The pubkey id.
    #[serde(with = "hex_u32")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub pubkey_id: u32,
    /// The new authenticator pubkey.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub new_authenticator_pubkey: U256,
}

/// The request to remove an authenticator.
///
/// Numeric string fields in this request accept decimal or `0x`/`0X`-prefixed hex.
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct RemoveAuthenticatorRequest {
    /// The account index.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub leaf_index: u64,
    /// The authenticator address.
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub authenticator_address: Address,
    /// The old offchain signer commitment.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub old_offchain_signer_commitment: U256,
    /// The new offchain signer commitment.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub new_offchain_signer_commitment: U256,
    /// The signature.
    #[serde(with = "hex_signature")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub signature: Signature,
    /// The nonce.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub nonce: U256,
    /// The pubkey id.
    #[serde(default, with = "hex_u32_opt")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, format = "hex"))]
    pub pubkey_id: Option<u32>,
    /// The authenticator pubkey.
    #[serde(default, with = "hex_u256_opt")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, format = "hex"))]
    pub authenticator_pubkey: Option<U256>,
}

/// The request to update a recovery agent.
///
/// Numeric string fields in this request accept decimal or `0x`/`0X`-prefixed hex.
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct UpdateRecoveryAgentRequest {
    /// The account index.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub leaf_index: u64,
    /// The new recovery agent address.
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub new_recovery_agent: Address,
    /// The signature.
    #[serde(with = "hex_signature")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub signature: Signature,
    /// The nonce.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub nonce: U256,
}

/// The request to execute a pending recovery agent update.
///
/// No signature is required — `executeRecoveryAgentUpdate` is permissionless.
/// The contract enforces the 14-day cooldown and will revert with
/// `RecoveryAgentUpdateStillInCooldown` if called too early.
///
/// Numeric string fields in this request accept decimal or `0x`/`0X`-prefixed hex.
// TODO(WIP-102): delete this type once V1 callers have migrated. WIP-102
// removes the explicit execute step — the new agent activates automatically
// when the revert window elapses.
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct ExecuteRecoveryAgentUpdateRequest {
    /// The account index.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub leaf_index: u64,
}

/// The request to cancel a pending recovery agent update.
///
/// Numeric string fields in this request accept decimal or `0x`/`0X`-prefixed hex.
// TODO(WIP-102): rename to `RevertRecoveryAgentUpdateRequest` once V1 callers
// have migrated. The struct shape is identical; only the name needs to change
// to reflect WIP-102's revert-window semantics.
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct CancelRecoveryAgentUpdateRequest {
    /// The account index.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub leaf_index: u64,
    /// The signature.
    #[serde(with = "hex_signature")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub signature: Signature,
    /// The nonce.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub nonce: U256,
}

/// The request to recover an account.
///
/// Numeric string fields in this request accept decimal or `0x`/`0X`-prefixed hex.
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct RecoverAccountRequest {
    /// The account index.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub leaf_index: u64,
    /// The new authenticator address.
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub new_authenticator_address: Address,
    /// The old offchain signer commitment.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub old_offchain_signer_commitment: U256,
    /// The new offchain signer commitment.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub new_offchain_signer_commitment: U256,
    /// The signature.
    #[serde(with = "hex_signature")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub signature: Signature,
    /// The nonce.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub nonce: U256,
    /// The new authenticator pubkey.
    ///
    /// The gateway rejects requests without it: the registry would store a zero key, which no
    /// authenticator can prove with.
    #[serde(default, with = "hex_u256_opt")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, format = "hex"))]
    pub new_authenticator_pubkey: Option<U256>,
}

/// Strongly-typed identifier for a gateway request.
///
/// Returned by gateway mutation endpoints (create-account, insert/update/remove
/// authenticator, etc.) and used to poll the status of the request.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(transparent)]
pub struct GatewayRequestId(String);

impl GatewayRequestId {
    /// Creates a new `GatewayRequestId` from a raw string by prepending the
    /// `gw_` prefix.
    pub fn new(id: impl Into<String>) -> Self {
        Self(format!("gw_{}", id.into()))
    }

    /// Returns the underlying string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the underlying string representation without the `gw_` prefix,
    /// if present.
    #[must_use]
    pub fn as_str_without_prefix(&self) -> &str {
        self.0.strip_prefix("gw_").unwrap_or(&self.0)
    }
}

impl std::fmt::Display for GatewayRequestId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for GatewayRequestId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Response returned by the registry gateway for state-changing requests.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct GatewayStatusResponse {
    /// Identifier assigned by the gateway to the submitted request.
    pub request_id: GatewayRequestId,
    /// The kind of operation that was submitted.
    pub kind: GatewayRequestKind,
    /// The current state of the request.
    pub status: GatewayRequestState,
}

/// Kind of request tracked by the registry gateway.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum GatewayRequestKind {
    /// Account creation request.
    CreateAccount,
    /// Authenticator update request.
    UpdateAuthenticator,
    /// Authenticator insertion request.
    InsertAuthenticator,
    /// Authenticator removal request.
    RemoveAuthenticator,
    /// Recovery agent update initiation request.
    UpdateRecoveryAgent,
    /// Recovery agent update cancellation request.
    // TODO(WIP-102): rename to `RevertRecoveryAgentUpdate` once V1 callers
    // have migrated.
    CancelRecoveryAgentUpdate,
    /// Recovery agent update execution request.
    // TODO(WIP-102): delete this variant once V1 callers have migrated — the
    // execute step no longer exists in WIP-102.
    ExecuteRecoveryAgentUpdate,
    /// Account recovery request.
    RecoverAccount,
    /// WIP-107 billing registration (`WorldIDBilling.register`).
    RegisterBilling,
}

/// Tracking state for a registry gateway request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GatewayRequestState {
    /// Request queued but not yet batched.
    Queued,
    /// Request currently being batched.
    Batching,
    /// Request submitted on-chain, hash available.
    Submitted {
        /// Transaction hash emitted when the request was submitted.
        tx_hash: String,
    },
    /// Request finalized on-chain.
    Finalized {
        /// Transaction hash emitted when the request was finalized.
        tx_hash: String,
    },
    /// Request failed during processing.
    Failed {
        /// Error message returned by the gateway.
        error: String,
        /// Specific error code, if available.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        error_code: Option<GatewayErrorCode>,
    },
}

impl GatewayRequestState {
    /// Creates a failed state with an error message and optional error code.
    pub fn failed(error: impl Into<String>, error_code: Option<GatewayErrorCode>) -> Self {
        Self::Failed {
            error: error.into(),
            error_code,
        }
    }

    /// Creates a failed state from an error code (uses the code's display as the message).
    #[must_use]
    pub fn failed_from_code(code: GatewayErrorCode) -> Self {
        Self::Failed {
            error: code.to_string(),
            error_code: Some(code),
        }
    }
}

/// Public inputs and proof to verify against the configured World ID verifier.
///
/// RPs must supply their expected request parameters and enforce nonce consumption and
/// nullifier uniqueness themselves. Verification does not consume the proof.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[cfg(feature = "protocol")]
pub struct IndexerVerifyRequest {
    /// Registered RP identifier, as a decimal or hex numeric string.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub rp_id: u64,
    /// Expected request nonce.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub nonce: U256,
    /// Expected signal hash, reduced to the circuit field.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub signal_hash: U256,
    /// Credential expiration lower bound used in the proof.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub expires_at_min: u64,
    /// Expected credential issuer and schema identifier.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub issuer_schema_id: u64,
    /// Expected minimum credential genesis issuance time (zero if unconstrained).
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub credential_genesis_issued_at_min: U256,
    /// Compressed proof including the registry root, in the protocol's hex encoding.
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub proof: crate::proof::ZeroKnowledgeProof,
    /// Inputs specific to the requested proof type.
    #[serde(flatten)]
    pub verification: IndexerVerifyInputs,
}

/// Inputs for the verifier's uniqueness and session entry points.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(tag = "proof_type", rename_all = "snake_case")]
#[cfg(feature = "protocol")]
pub enum IndexerVerifyInputs {
    /// Verify an unbound uniqueness proof.
    Uniqueness {
        /// Nullifier returned by the authenticator.
        #[serde(with = "hex_u256")]
        #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
        nullifier: U256,
        /// Expected action hash, reduced to the circuit field.
        #[serde(with = "hex_u256")]
        #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
        action: U256,
    },
    /// Verify a session proof.
    Session {
        /// Expected session commitment passed to the contract (not the opaque session token).
        #[serde(with = "hex_u256")]
        #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
        session_id: U256,
        /// Opaque `snil_` session nullifier returned by the authenticator.
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        session_nullifier: crate::SessionNullifier,
    },
}

/// Public inputs and Noir OPRF Nullifier Proof to verify with ProveKit against the on-chain
/// registries. UNAUDITED circuit.
///
/// RPs must supply their expected request parameters and enforce nonce consumption and
/// nullifier uniqueness themselves. Verification does not consume the proof.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[cfg(feature = "protocol")]
pub struct IndexerProveKitVerifyRequest {
    /// Registered RP identifier, as a decimal or hex numeric string.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub rp_id: u64,
    /// Expected request nonce.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub nonce: U256,
    /// Expected signal hash, reduced to the circuit field.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub signal_hash: U256,
    /// Credential expiration lower bound used in the proof.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub expires_at_min: u64,
    /// Expected credential issuer and schema identifier.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub issuer_schema_id: u64,
    /// Expected minimum credential genesis issuance time (zero if unconstrained).
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub credential_genesis_issued_at_min: U256,
    /// `WorldIDRegistry` root the proof was generated against.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub merkle_root: U256,
    /// The WHIR R1CS proof from ProveKit.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub proof: provekit_common::WhirR1CSProof,
    /// Inputs specific to the requested proof type.
    #[serde(flatten)]
    pub verification: IndexerVerifyInputs,
}

/// Successful protocol verification; does not imply the proof has not been used before.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct IndexerVerifyResponse {
    /// Whether the configured verifier accepted the supplied proof and public inputs.
    pub valid: bool,
}

/// Request to fetch a packed account index from the indexer.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct IndexerPackedAccountRequest {
    /// The authenticator address to look up
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex", example = "0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb"))]
    pub authenticator_address: Address,
}

/// Response containing the packed account index from the indexer.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct IndexerPackedAccountResponse {
    /// The packed account data [32 bits recoveryCounter][32 bits pubkeyId][192 bits leafIndex].
    ///
    /// Serialized as a canonical `0x`-prefixed hex string.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex", example = "0x1"))]
    pub packed_account_data: U256,
}

/// Query for the indexer based on a leaf index.
///
/// Used for getting inclusion proofs and signature nonces.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct IndexerQueryRequest {
    /// The leaf index to query (from the `WorldIDRegistry`).
    ///
    /// Accepts decimal or `0x`/`0X`-prefixed hex input.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex", example = "0x1"))]
    pub leaf_index: u64,
}

/// Response containing the signature nonce from the indexer.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct IndexerSignatureNonceResponse {
    /// The signature nonce for the account.
    ///
    /// Serialized as a canonical `0x`-prefixed hex string.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex", example = "0x0"))]
    pub signature_nonce: U256,
}

/// Response containing the recovery nonce from the indexer.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct IndexerRecoveryNonceResponse {
    /// The nonce to sign a `RecoverAccount` authorization with: the exclusive Unix deadline in the
    /// upper 64 bits and the account's recovery sequence in the lower 192 bits.
    ///
    /// Serialized as a canonical `0x`-prefixed hex string.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex", example = "0x0"))]
    pub recovery_nonce: U256,
}

/// The RPs a WIP-107 Billing Contract bills, as of `block_number`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct IndexerBilledRpsResponse {
    /// The chain hosting the Billing Contract.
    pub chain_id: u64,
    /// The Billing Contract.
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub billing_contract: Address,
    /// The last block the indexer synced the Billing Contract's events through.
    pub block_number: u64,
    /// The timestamp of `block_number`, in Unix seconds.
    pub synced_at: u64,
    /// The RPs `isBilledRp` reports as billed at `block_number`, in ascending order.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub billed_rp_ids: Vec<crate::rp::RpId>,
}

/// Query for an RP's WIP-107 capacity in one billing period.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(IntoParams))]
#[cfg_attr(feature = "openapi", into_params(parameter_in = Query))]
pub struct IndexerBillingCapacityQuery {
    /// The RP, e.g. `rp_0e1b29eca4c4f8c0`.
    #[cfg_attr(feature = "openapi", param(value_type = String))]
    pub rp_id: crate::rp::RpId,
    /// The period's start, 00:00:00 AoE on a month's first day, in Unix seconds.
    pub period_start: u64,
}

/// An RP's capacity in one billing period, as `getPeriodCapacity` reports it at `block_number`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct IndexerBillingCapacityResponse {
    /// The chain hosting the Billing Contract.
    pub chain_id: u64,
    /// The Billing Contract.
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub billing_contract: Address,
    /// The block the capacity was read at.
    pub block_number: u64,
    /// The RP.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub rp_id: crate::rp::RpId,
    /// The period's start, in Unix seconds.
    pub period_start: u64,
    /// The registrations purchased for the period.
    pub capacity: u64,
    /// The registrations already made in the period.
    pub registered_count: u64,
}

impl IndexerBillingCapacityResponse {
    /// Whether the period accepts another registration.
    #[must_use]
    pub const fn has_capacity_left(&self) -> bool {
        self.registered_count < self.capacity
    }
}

/// Response containing the recovery agent from the indexer.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct IndexerRecoveryAgentResponse {
    /// The recovery agent for the World ID.
    ///
    /// Please note this may be the zero address if no recovery agent is set for the account.
    ///
    /// Serialized as a canonical `0x`-prefixed hex string.
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex", example = "0x0"))]
    pub recovery_agent: Address,
}

/// Response containing the pending recovery agent from the indexer.
// TODO(WIP-102): post-V1-sunset, rename this type and its `execute_after`
// field to reflect WIP-102 semantics — the timestamp is no longer when the
// update may be *executed* but when the new agent becomes the only valid
// recovery signer (`validAfter` / `invalidAfter` for the previous agent).
// The wire shape is preserved on V2 via a contract-side override of
// `getPendingRecoveryAgentUpdate`, so no breaking change is required until
// callers migrate to a new indexer route.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct IndexerPendingRecoveryAgentResponse {
    /// The pending recovery agent for the World ID.
    ///
    /// Please note this may be the zero address if no recovery agent update is pending.
    ///
    /// Serialized as a canonical `0x`-prefixed hex string.
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex", example = "0x0"))]
    pub pending_recovery_agent: Address,

    /// The earliest timestamp at which the pending recovery agent update may be executed.
    ///
    /// Please note this may be zero if no recovery agent update is pending.
    ///
    /// Serialized as a canonical `0x`-prefixed hex string.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex", example = "0x0"))]
    pub execute_after: U256,
}

/// Response containing authenticator public keys for an account from the indexer.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct IndexerAuthenticatorPubkeysResponse {
    /// The compressed authenticator public keys for the account.
    ///
    /// Entries may be `null` for removed authenticator slots to preserve `pubkey_id` positions.
    #[serde(with = "hex_u256_opt_vec")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<Option<String>>, format = "hex"))]
    pub authenticator_pubkeys: Vec<Option<U256>>,

    /// The commitment to all the authenticator pubkeys. This commitment is
    /// stored in the `WorldIDRegistry`.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub offchain_signer_commitment: U256,
}

/// The registered authenticators of an account, read from a single indexed account state.
///
/// `authenticator_pubkeys` and `authenticator_addresses` are indexed by `pubkey_id` and always
/// have the same length. A removed slot is `null` in both. A Proving Authenticator (WIP-104) has
/// the zero address, and an Admin Authenticator has its management key's address.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct IndexerAuthenticatorsResponse {
    /// The compressed authenticator public keys, by `pubkey_id`.
    #[serde(with = "hex_u256_opt_vec")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<Option<String>>, format = "hex"))]
    pub authenticator_pubkeys: Vec<Option<U256>>,

    /// The authenticator addresses, by `pubkey_id`.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<Option<String>>, format = "hex"))]
    pub authenticator_addresses: Vec<Option<Address>>,

    /// The commitment to all the authenticator pubkeys, as stored in the `WorldIDRegistry`.
    #[serde(with = "hex_u256")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub offchain_signer_commitment: U256,

    /// The number of recoveries of the account.
    #[serde(with = "hex_u64")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub recovery_counter: u64,
}

/// Health response for an API service (gateway or indexer).
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct HealthResponse {
    /// Success value.
    pub success: bool,
}

/// Query params for the `/is-valid-root` endpoint.
#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "openapi", derive(IntoParams, ToSchema))]
pub struct IsValidRootQuery {
    /// Root to validate (hex string).
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "hex"))]
    pub root: String,
}

/// Response payload for root validity checks.
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct IsValidRootResponse {
    /// Whether the root is currently valid on-chain.
    pub valid: bool,
}

/// Indexer error codes.
#[derive(Debug, Clone, EnumString, Serialize, Deserialize, strum::Display)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[strum(serialize_all = "snake_case")]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum IndexerErrorCode {
    /// Internal server error occurred in the indexer.
    InternalServerError,
    /// The proof or its public inputs were rejected by the verifier.
    InvalidProof,
    /// Requested resource was not found.
    NotFound,
    /// The provided leaf index is invalid.
    InvalidLeafIndex,
    /// The resource is locked and cannot be accessed.
    Locked,
    /// The account does not exist.
    AccountDoesNotExist,
    /// The request timed out.
    RequestTimeout,
    /// An authenticator public key stored for the account is not a valid public key.
    ///
    /// The account cannot produce proofs until the key is replaced.
    InvalidAuthenticatorPubkey,
    /// The indexer has not synced the Billing Contract yet.
    BillingNotSynced,
    /// The indexer's Billing Contract sync has fallen behind; the billed RPs it holds may be
    /// stale.
    BillingSyncStale,
    /// The billing period start is not 00:00:00 AoE on a month's first day.
    InvalidBillingPeriod,
    /// Every verification slot is busy; retry later.
    Overloaded,
}

/// Gateway error codes.
#[derive(Debug, Clone, Deserialize, Serialize, strum::Display)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[strum(serialize_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum GatewayErrorCode {
    /// Internal server error occurred in the gateway.
    InternalServerError,
    /// Requested resource was not found.
    NotFound,
    /// Bad request - invalid input.
    BadRequest,
    /// Batcher service unavailable.
    BatcherUnavailable,
    /// Authenticator address is already in use by another account.
    AuthenticatorAlreadyExists,
    /// Authenticator does not exist on the account.
    AuthenticatorDoesNotExist,
    /// The signature nonce does not match the expected value.
    MismatchedSignatureNonce,
    /// The pubkey ID slot is already in use.
    PubkeyIdInUse,
    /// The pubkey ID is out of bounds (max 7 authenticators).
    PubkeyIdOutOfBounds,
    /// The authenticator does not belong to the specified account.
    AuthenticatorDoesNotBelongToAccount,
    /// Transaction was submitted but reverted on-chain.
    TransactionReverted,
    /// Error while waiting for transaction confirmation.
    ConfirmationError,
    /// A request with the same authenticator address is already being processed.
    DuplicateRequestInFlight,
    /// Rate limit exceeded, for one leaf_index or for account creation across the gateway.
    RateLimitExceeded,
    /// The request timed out.
    RequestTimeout,
    /// Endpoint exists but is not available against the currently-deployed
    /// registry version (e.g. a WIP-102 V2-only route hit while the registry
    /// is still on V1). Mirrors the contract-level `MethodUnsupported()` revert.
    MethodNotAvailable,
    /// The billing nullifier is already registered, so `WorldIDBilling.register` would be a no-op.
    BillingNullifierAlreadyRegistered,
    /// The billing period has no capacity left for a new registration (`CapacityExhausted`). An
    /// Authenticator registering for the next period may register for the current one instead
    /// (WIP-107 §4.6).
    BillingCapacityExhausted,
}

/// Error object returned by the services APIs (indexer, gateway).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ServiceApiError<T>
where
    T: Clone,
{
    /// The error code.
    pub code: T,
    /// Human-readable error message.
    pub message: String,
}

impl<T> ServiceApiError<T>
where
    T: Clone,
{
    /// Creates a new error object.
    pub const fn new(code: T, message: String) -> Self {
        Self { code, message }
    }
}

/// `OpenAPI` schema representation of the `AccountInclusionProof` response.
#[derive(serde::Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AccountInclusionProofSchema {
    /// The root hash of the Merkle tree (hex string)
    #[cfg_attr(
        feature = "openapi",
        schema(value_type = String, format = "hex", example = "0x1a2b3c4d5e6f7890")
    )]
    pub root: String,
    /// The World ID's leaf position in the Merkle tree
    #[cfg_attr(
        feature = "openapi",
        schema(value_type = String, format = "hex", example = "0x2a")
    )]
    pub leaf_index: String,
    /// The sibling path up to the Merkle root (array of hex strings)
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>, format = "hex"))]
    pub siblings: Vec<String>,
    /// The compressed authenticator public keys for the account (array of hex strings)
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>, format = "hex"))]
    pub authenticator_pubkeys: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_authenticator_request_signature_serializes_as_hex_string() {
        let request = InsertAuthenticatorRequest {
            leaf_index: 42,
            new_authenticator_address: Address::from([0x11; 20]),
            old_offchain_signer_commitment: U256::from(0x1234_u64),
            new_offchain_signer_commitment: U256::from(0x5678_u64),
            signature: Signature::new(U256::from(0xdead_u64), U256::from(0xbeef_u64), false),
            nonce: U256::from(0x9abc_u64),
            pubkey_id: 7,
            new_authenticator_pubkey: U256::from(0xdef0_u64),
        };

        let json = serde_json::to_string(&request).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_eq!(
            value["new_authenticator_address"]
                .as_str()
                .expect("new_authenticator_address should be a string"),
            "0x1111111111111111111111111111111111111111"
        );
        assert_eq!(
            value["old_offchain_signer_commitment"]
                .as_str()
                .expect("old_offchain_signer_commitment should be a string"),
            "0x1234"
        );
        assert_eq!(
            value["new_offchain_signer_commitment"]
                .as_str()
                .expect("new_offchain_signer_commitment should be a string"),
            "0x5678"
        );
        assert_eq!(
            value["signature"]
                .as_str()
                .expect("signature should be a string"),
            "0x000000000000000000000000000000000000000000000000000000000000dead000000000000000000000000000000000000000000000000000000000000beef1b"
        );
        assert_eq!(
            value["nonce"].as_str().expect("nonce should be a string"),
            "0x9abc"
        );
        assert_eq!(
            value["new_authenticator_pubkey"]
                .as_str()
                .expect("new_authenticator_pubkey should be a string"),
            "0xdef0"
        );

        let roundtripped: InsertAuthenticatorRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtripped.leaf_index, request.leaf_index);
        assert_eq!(
            roundtripped.new_authenticator_address,
            request.new_authenticator_address
        );
        assert_eq!(
            roundtripped.old_offchain_signer_commitment,
            request.old_offchain_signer_commitment
        );
        assert_eq!(
            roundtripped.new_offchain_signer_commitment,
            request.new_offchain_signer_commitment
        );
        assert_eq!(roundtripped.signature, request.signature);
        assert_eq!(roundtripped.nonce, request.nonce);
        assert_eq!(roundtripped.pubkey_id, request.pubkey_id);
        assert_eq!(
            roundtripped.new_authenticator_pubkey,
            request.new_authenticator_pubkey
        );
    }
}
