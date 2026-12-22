use crate::serde_utils;
use alloy_primitives::{Bytes, U256};
use ark_bn254::Bn254;
use circom_types::groth16::Proof;
use serde::{Deserialize, Serialize};
use taceo_oprf::types::api::{CloseFrameMessage, OprfRequestAuthenticatorError};

use crate::{FieldElement, billing::BillingContext, rp::RpId};

/// The most significant byte (MSB) of an OPRF input field element, which separates
/// the domains in which the input may be used.
///
/// All prefixes share one OPRF key and query structure, so the MSB is what keeps
/// their outputs from colliding. The variants are exhaustive for the nullifier and
/// session OPRF inputs, and for the RP-signed actions that authorize them.
///
/// These variants are the authoritative OPRF input domains.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OprfPrefix {
    /// The default domain: uniqueness actions, and any other OPRF input that is not
    /// session-scoped.
    ///
    /// Unlike the session prefixes, `0x00` elements are not minted by the protocol —
    /// uniqueness actions are chosen freely by the RP. Checking for this prefix
    /// therefore only rules out session reuse; it implies nothing else about the value.
    Uniqueness = 0x00,
    /// The [`crate::SessionId::oprf_seed`].
    SessionOprfSeed = 0x01,
    /// The action used to compute the inner nullifier in a [`crate::SessionNullifier`].
    SessionAction = 0x02,
    /// The RP-signed action of a Proof of Embedding Similarity request (WIP-202), the
    /// `BILLED_ACTION_PREFIX` of WIP-107 §4.1.
    ///
    /// Only an action with this prefix may authorize a WIP-107 billing registration, and the
    /// uniqueness module rejects it, so a request of one proof type cannot authorize the other.
    /// See [`crate::billing::BILLED_ACTION_PREFIX`].
    EmbeddingSimilarity = 0x03,
}

/// Generation and validation of domain-prefixed OPRF inputs. See [`OprfPrefix`].
pub trait OprfPrefixedFieldElement {
    /// Generate a randomized field element carrying the given OPRF prefix.
    fn random_with_prefix<R: rand::CryptoRng + rand::RngCore>(
        rng: &mut R,
        prefix: OprfPrefix,
    ) -> FieldElement;

    /// Returns whether the field element carries the given OPRF prefix.
    fn has_prefix(&self, prefix: OprfPrefix) -> bool;
}

impl OprfPrefixedFieldElement for FieldElement {
    fn random_with_prefix<R: rand::CryptoRng + rand::RngCore>(
        rng: &mut R,
        prefix: OprfPrefix,
    ) -> FieldElement {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        bytes[0] = prefix as u8;
        Self::from_be_bytes(&bytes).expect(
            "should always fit in the field because with 0x03 or lower as the MSB, the field element < babyjubjub modulus",
        )
    }

    fn has_prefix(&self, prefix: OprfPrefix) -> bool {
        self.to_be_bytes()[0] == prefix as u8
    }
}

/// A module identifier for OPRF evaluations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OprfModule {
    /// Oprf module for generating nullifiers
    Nullifier,
    /// Oprf module for generating credential blinding factors
    CredentialBlindingFactor,
    /// Oprf module for generating internal nullifiers for sessions proofs and the `session_id_r_seed`
    Session,
    /// The RP-authorized queries of [`Self::Nullifier`] and [`Self::Session`], authenticated with an
    /// [`RpOprfRequestAuthV2`].
    RpV2,
    /// [`Self::CredentialBlindingFactor`], authenticated with a V2 auth.
    CredentialBlindingFactorV2,
}

/// Additional data needed to reconstruct the message covered by an RP signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpSignatureVerification {
    /// A uniqueness action covered by the RP signature.
    ///
    /// This is used on create-and-bind session-seed queries, whose OPRF action is the
    /// session seed rather than the uniqueness action included in the signed message.
    UniquenessAction {
        /// The RP-signed uniqueness action (MSB `0x00`).
        action: FieldElement,
    },
    /// The action of a Proof of Embedding Similarity request (WIP-202) covered by the RP signature.
    ///
    /// This is used on session-seed queries of such requests, whose OPRF action is the session
    /// seed rather than the signed action.
    EmbeddingSimilarityAction {
        /// The RP-signed action (MSB `0x03`).
        action: FieldElement,
    },
    /// The action of a Proof of Embedding Similarity request (WIP-202) on a WIP-107 billing query.
    ///
    /// A billing query's OPRF action is the `billingAction` of `scope`, which the RP does not sign.
    /// The node verifies the RP signature over the signed action and recomputes the
    /// `billingAction` from `scope` (WIP-107 §4.5).
    Billing {
        /// The RP-signed action (MSB `0x03`).
        action: FieldElement,
        /// The billing context whose `billingAction` the query is for.
        scope: BillingContext,
    },
}

impl RpSignatureVerification {
    /// The action the RP signed.
    #[must_use]
    pub const fn action(&self) -> FieldElement {
        match self {
            Self::UniquenessAction { action }
            | Self::EmbeddingSimilarityAction { action }
            | Self::Billing { action, .. } => *action,
        }
    }

    /// The prefix the signed [`Self::action`] must carry.
    #[must_use]
    pub const fn prefix(&self) -> OprfPrefix {
        match self {
            Self::UniquenessAction { .. } => OprfPrefix::Uniqueness,
            Self::EmbeddingSimilarityAction { .. } | Self::Billing { .. } => {
                OprfPrefix::EmbeddingSimilarity
            }
        }
    }
}

impl std::fmt::Display for OprfModule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nullifier => write!(f, "nullifier"),
            Self::CredentialBlindingFactor => write!(f, "credential_blinding_factor"),
            Self::Session => write!(f, "session"),
            Self::RpV2 => write!(f, "rp_v2"),
            Self::CredentialBlindingFactorV2 => {
                write!(f, "credential_blinding_factor_v2")
            }
        }
    }
}

/// A request sent by a client for OPRF nullifier authentication.
#[derive(Clone, Serialize, Deserialize)]
pub struct NullifierOprfRequestAuthV1 {
    /// Zero-knowledge proof provided by the user.
    pub proof: Proof<Bn254>,
    /// The action
    #[serde(with = "ark_serde_compat::field")]
    pub action: ark_babyjubjub::Fq,
    /// The nonce
    #[serde(with = "ark_serde_compat::field")]
    pub nonce: ark_babyjubjub::Fq,
    /// The Merkle root associated with this request.
    #[serde(with = "ark_serde_compat::field")]
    pub merkle_root: ark_babyjubjub::Fq,
    /// The current time stamp (unix secs)
    #[serde(alias = "current_time_stamp")]
    pub created_at: u64,
    /// Expiration timestamp of the request (unix secs)
    #[serde(alias = "expiration_timestamp")]
    pub expires_at: u64,
    /// The RP's signature on the request, see `compute_rp_signature_msg` for details.
    ///
    /// Can be `None` if the RP is a WIP101 conform contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<alloy_primitives::Signature>,
    /// The `rp_id`
    pub rp_id: RpId,
    /// Auxiliary data for WIP101 verification.
    ///
    /// Maximum length of this field is 1024 bytes. If the RP is not backed by a WIP101 signer contract, you can omit this value is it will be ignored by the OPRF-nodes anyways.
    ///
    /// If the RP signer is an WIP101 backed contract, this data is send verbatim to the contract without any form of validation (except size).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_utils::hex_bytes_opt"
    )]
    pub wip101_data: Option<Vec<u8>>,
    /// Additional data needed to reconstruct the RP-signed message.
    ///
    /// Only valid from EOA-backed RPs, on session-seed queries (see
    /// [`OprfPrefix::SessionOprfSeed`]) whose RP signed a uniqueness or embedding similarity
    /// action, and on WIP-107 billing queries ([`RpSignatureVerification::Billing`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_signature_verification: Option<RpSignatureVerification>,
}

/// A request sent by a client for OPRF credential blinding factor authentication.
#[derive(Clone, Serialize, Deserialize)]
pub struct CredentialBlindingFactorOprfRequestAuthV1 {
    /// Zero-knowledge proof provided by the user.
    pub proof: Proof<Bn254>,
    /// The action
    #[serde(with = "ark_serde_compat::field")]
    pub action: ark_babyjubjub::Fq,
    /// The nonce
    #[serde(with = "ark_serde_compat::field")]
    pub nonce: ark_babyjubjub::Fq,
    /// The Merkle root associated with this request.
    #[serde(with = "ark_serde_compat::field")]
    pub merkle_root: ark_babyjubjub::Fq,
    /// The `issuer_schema_id` in the `CredentialSchemaIssuerRegistry` contract
    pub issuer_schema_id: u64,
}

/// OPRF request auth of an RP-authorized query with a ProveKit query proof.
#[derive(Clone, Serialize, Deserialize)]
pub struct RpOprfRequestAuthV2 {
    /// The ProveKit (Noir) query proof.
    pub proof: provekit_common::WhirR1CSProof,
    /// The OPRF action, a public input of the query proof. See [`RpQuery`] for what it is for
    /// each query.
    #[serde(with = "ark_serde_compat::field")]
    pub action: ark_babyjubjub::Fq,
    /// The nonce
    #[serde(with = "ark_serde_compat::field")]
    pub nonce: ark_babyjubjub::Fq,
    /// The Merkle root associated with this request.
    #[serde(with = "ark_serde_compat::field")]
    pub merkle_root: ark_babyjubjub::Fq,
    /// The current time stamp (unix secs)
    pub created_at: u64,
    /// Expiration timestamp of the request (unix secs)
    pub expires_at: u64,
    /// The `rp_id`
    pub rp_id: RpId,
    /// How the RP authorized the request.
    pub rp_auth: RpAuth,
    /// What the query is for.
    pub query: RpQuery,
}

/// What an RP-authorized query is for, and the RP data it carries beyond the shared fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpQuery {
    /// A uniqueness nullifier, for the action (MSB `0x00`) the RP signed.
    Uniqueness,
    /// A session seed (action MSB `0x01`) or the internal nullifier of a session proof (action
    /// MSB `0x02`).
    Session {
        /// The action the RP signed, on session-seed queries of uniqueness and embedding
        /// similarity requests.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signed_action: Option<SessionSignedAction>,
    },
    /// A WIP-107 billing query (WIP-107 §4.5). Its action is the `billingAction` of `scope`, which
    /// the RP does not sign.
    Billing {
        /// The RP-signed action of the Proof of Embedding Similarity request (MSB `0x03`).
        signed_action: FieldElement,
        /// The billing context whose `billingAction` the query is for.
        scope: BillingContext,
    },
}

/// How the RP authorized an [`RpOprfRequestAuthV2`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpAuth {
    /// An EOA-backed RP's signature on the request, see `compute_rp_signature_msg`.
    Eoa {
        /// The RP's signature.
        signature: alloy_primitives::Signature,
    },
    /// A WIP-101 contract-backed RP; the nodes pass `data` to the contract verbatim.
    Wip101 {
        /// Auxiliary data for the contract, at most 1024 bytes; empty if it needs none.
        #[serde(default, skip_serializing_if = "<[u8]>::is_empty")]
        data: Bytes,
    },
}

/// The action an RP signed on a session-seed query, whose OPRF action is the session seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionSignedAction {
    /// A uniqueness action (MSB `0x00`), on create-and-bind session-seed queries.
    Uniqueness(FieldElement),
    /// The action of a Proof of Embedding Similarity request (MSB `0x03`).
    EmbeddingSimilarity(FieldElement),
}

/// OPRF credential blinding factor request auth with a ProveKit query proof.
#[derive(Clone, Serialize, Deserialize)]
pub struct CredentialBlindingFactorOprfRequestAuthV2 {
    /// The ProveKit (Noir) query proof.
    pub proof: provekit_common::WhirR1CSProof,
    /// The action
    #[serde(with = "ark_serde_compat::field")]
    pub action: ark_babyjubjub::Fq,
    /// The nonce
    #[serde(with = "ark_serde_compat::field")]
    pub nonce: ark_babyjubjub::Fq,
    /// The Merkle root associated with this request.
    #[serde(with = "ark_serde_compat::field")]
    pub merkle_root: ark_babyjubjub::Fq,
    /// The `issuer_schema_id` in the `CredentialSchemaIssuerRegistry` contract
    pub issuer_schema_id: u64,
}

/// Concrete error type returned by OPRF request authentication.
///
/// Variants map 1-to-1 with the numeric close-frame error codes in [`error_codes`], which are
/// sent to the client over the WebSocket connection when authentication fails.
#[derive(Copy, Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WorldIdRequestAuthError {
    /// Unknown RP. The RP is likely not registerd in the `RpRegistry`.
    #[error("unknown_rp")]
    UnknownRp,
    /// Inactive RP. The RP was deactivated in the `RpRegistry`. Inactive RPs cannot
    /// request proofs. If you are the RP, call `updateRp` to re-activate.
    #[error("inactive_rp")]
    InactiveRp,
    /// **Only valid for Credential Blinding Factor generation**.
    ///
    /// The `issuerSchemaId` provided to generate a blinding factor is not valid. The
    /// value is either incorrect or the `issuerSchemaId` is not correctly registered in
    /// the `CredentialSchemaIssuerRegistry`.
    #[error("unknown_schema_issuer_id")]
    UnknownSchemaIssuerId,
    /// The request timestamp is too old. If you are the RP please sign a request with
    /// a fresh timestamp.
    #[error("timestamp_too_old")]
    CreatedAtTooOld,
    /// The request timestamp is too far in the future. If you are the RP please sign a request with
    /// a fresh timestamp.
    #[error("timestamp_too_far_in_future")]
    CreatedAtTooFarInFuture,
    /// The expires_at timestamp is too far in the future. If you are the RP please sign a new request with
    /// a new expires at.
    #[error("expires_at_too_far_in_future")]
    ExpiresAtTooFarInFuture,
    /// The timestamp cannot be parsed as it was not a valid unix epoch timestamp.
    #[error("invalid_timestamp")]
    InvalidTimestamp,
    /// The RP signature has expired. If you are the RP please sign a request
    /// with a fresh timestamp.
    #[error("rp_signature_expired")]
    RpSignatureExpired,
    /// The RP's signature on the request could not be verified. The signature may be
    /// incorrect, the wrong public key used, or does not match the expected message.
    #[error("invalid_rp_signature")]
    InvalidRpSignature,
    /// Requester did not provide a signature of the RP, but the RP's signer
    /// is an EOA.
    /// Empty signatures are only supported for WIP101 backed RPs.
    #[error("rp_signature_missing")]
    RpSignatureMissing,
    /// RP signer is an EOA but request had auxiliary data.
    #[error("wip101_aux_data_on_eoa")]
    Wip101AuxDataOnEoa,
    /// A duplicate nonce was detected. Duplicate nonces are not allowed to prevent
    /// replay attacks. If you are the RP please generate a new nonce.
    #[error("duplicate_nonce")]
    DuplicateNonce,
    /// The provided Merkle root is not valid for the `WorldIDRegistry`. This can happen
    /// when the inclusion proof is too old. Please compute a new inclusion proof.
    #[error("invalid_merkle_root")]
    InvalidMerkleRoot,
    /// The client Query Proof, used to authenticate the user did not verify correctly
    /// for the provided inputs.
    #[error("invalid_query_proof")]
    InvalidQueryProof,
    /// **Only valid for Credential Blinding Factor generation**.
    ///
    /// The provided action for the credential issuer blinding factor computation is not valid.
    #[error("invalid_action_for_blinding_factor")]
    InvalidActionSchemaIssuer,
    /// The provided action for the nullifier computation is not valid. Nullifier actions must
    /// start with `0x00` (MSB).
    #[error("invalid_action_for_nullifier")]
    InvalidActionNullifier,
    /// **Only valid for Session Proofs**.
    ///
    /// The provided action for the Session Proof is invalid. See [`OprfPrefix`] for the valid action
    /// prefixes.
    #[error("invalid_action_for_session")]
    InvalidActionSession,
    /// The provided RP signature verification data is invalid or not allowed on this query.
    ///
    /// Verification data is only valid from EOA-backed RPs: on session-seed queries, carrying a
    /// uniqueness (MSB `0x00`) or embedding similarity (MSB `0x03`) action, and on billing
    /// queries, as [`RpSignatureVerification::Billing`].
    #[error("invalid_rp_signature_verification")]
    InvalidRpSignatureVerification,
    /// **Only valid for billing queries (WIP-107)**.
    ///
    /// The billing query does not match the node's Billing Contract, its RP, an active billing
    /// period, or the `billingAction` it recomputes.
    #[error("invalid_billing_query")]
    InvalidBillingQuery,
    /// The node does not accept billing queries (WIP-107) because it has no Billing Contract
    /// configured.
    #[error("billing_queries_disabled")]
    BillingQueriesDisabled,
    /// The RP signer is a contract but does not implement the WIP101 interface.
    #[error("wip101_incompatible_rp_signer")]
    Wip101IncompatibleRpSigner,
    /// The WIP101 signer contract rejected the request.
    ///
    /// The contract may optionally return a rejection code (`U256`), which is captured in this error as `Some(code)`. If no additional code is provided, this will be `None`.
    ///
    /// When constructing this variant from just the `CloseFrame`'s `code`, the contract's additional code will be lost. The additional code, if any, is sent as `reason` in the `CloseFrame`.
    #[error("wip101_verification_failed")]
    Wip101VerificationFailed(Option<U256>),
    /// Invalid custom revert for WIP101 contract.
    ///
    /// WIP101 specifies that contracts must revert with `error RpInvalidRequest(uint256 code)` but contract reverted with unknown error.
    #[error("wip101_custom_revert")]
    Wip101CustomRevert,
    /// Provided auxiliary data is too large.
    ///
    /// WIP101 specifies that provided `data` must be smaller than 1024 bytes.
    #[error("wip101_aux_data_too_large")]
    Wip101AuxDataTooLarge,
    /// WIP101 signature verification ran into timeout.
    #[error("wip101_verification_timeout")]
    Wip101VerificationTimeout,
    /// Doing WIP101/ERC165 check on RP's signer ran into timeout.
    #[error("wip101_account_check_timeout")]
    Wip101AccountCheckTimeout,
    /// Internal server error.
    #[error("internal_server_error")]
    Internal,
    /// The OPRF node is at its limit of concurrent query proof verifications and rejected the
    /// request without verifying it. Retry later, or with other nodes.
    #[error("overloaded")]
    Overloaded,
    /// Unknown error code not mapped to a known variant.
    #[error("unknown_error_{0}")]
    Unknown(u16),
}

/// The actor where a provided OPRF error likely originated and with ability
/// to fix it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorActor {
    /// The Relying Party requesting a Proof
    Rp,
    /// The Issuer of a Credential
    Issuer,
    /// The Authenticator of the user
    Authenticator,
    /// Error attributable to an OPRF node
    OprfNode,
}

impl WorldIdRequestAuthError {
    /// Return the [`ErrorActor`] associated for this error.
    #[must_use]
    pub const fn as_actor(&self) -> ErrorActor {
        match self {
            Self::UnknownRp
            | Self::InactiveRp
            | Self::CreatedAtTooOld
            | Self::CreatedAtTooFarInFuture
            | Self::ExpiresAtTooFarInFuture
            | Self::InvalidTimestamp
            | Self::RpSignatureExpired
            | Self::InvalidRpSignature
            | Self::DuplicateNonce
            | Self::InvalidActionNullifier
            | Self::Wip101IncompatibleRpSigner
            | Self::Wip101VerificationFailed(_)
            | Self::Wip101CustomRevert
            | Self::Wip101VerificationTimeout
            | Self::Wip101AuxDataOnEoa
            | Self::Wip101AuxDataTooLarge
            | Self::Wip101AccountCheckTimeout => ErrorActor::Rp,
            Self::UnknownSchemaIssuerId => ErrorActor::Issuer,
            Self::InvalidMerkleRoot
            | Self::InvalidQueryProof
            | Self::InvalidActionSchemaIssuer
            | Self::InvalidActionSession
            | Self::InvalidRpSignatureVerification
            | Self::InvalidBillingQuery
            | Self::RpSignatureMissing => ErrorActor::Authenticator,
            Self::BillingQueriesDisabled | Self::Internal | Self::Overloaded | Self::Unknown(_) => {
                ErrorActor::OprfNode
            }
        }
    }
}

impl From<u16> for WorldIdRequestAuthError {
    fn from(value: u16) -> Self {
        match value {
            error_codes::UNKNOWN_RP => Self::UnknownRp,
            error_codes::INACTIVE_RP => Self::InactiveRp,
            error_codes::CREATED_AT_TOO_OLD => Self::CreatedAtTooOld,
            error_codes::INVALID_RP_SIGNATURE => Self::InvalidRpSignature,
            error_codes::DUPLICATE_NONCE => Self::DuplicateNonce,
            error_codes::INVALID_MERKLE_ROOT => Self::InvalidMerkleRoot,
            error_codes::INVALID_QUERY_PROOF => Self::InvalidQueryProof,
            error_codes::INVALID_ACTION_SCHEMA_ISSUER => Self::InvalidActionSchemaIssuer,
            error_codes::UNKNOWN_SCHEMA_ISSUER => Self::UnknownSchemaIssuerId,
            error_codes::INVALID_ACTION_NULLIFIER => Self::InvalidActionNullifier,
            error_codes::INVALID_ACTION_SESSION => Self::InvalidActionSession,
            error_codes::INVALID_RP_SIGNATURE_VERIFICATION => Self::InvalidRpSignatureVerification,
            error_codes::INVALID_BILLING_QUERY => Self::InvalidBillingQuery,
            error_codes::BILLING_QUERIES_DISABLED => Self::BillingQueriesDisabled,
            error_codes::RP_SIGNATURE_EXPIRED => Self::RpSignatureExpired,
            error_codes::RP_SIGNATURE_MISSING => Self::RpSignatureMissing,
            error_codes::INVALID_TIMESTAMP => Self::InvalidTimestamp,
            error_codes::CREATED_AT_TOO_FAR_IN_FUTURE => Self::CreatedAtTooFarInFuture,
            error_codes::EXPIRES_AT_TOO_FAR_IN_FUTURE => Self::ExpiresAtTooFarInFuture,
            error_codes::WIP101_INCOMPATIBLE_RP_SIGNER => Self::Wip101IncompatibleRpSigner,
            error_codes::WIP101_VERIFICATION_TIMEOUT => Self::Wip101VerificationTimeout,
            error_codes::WIP101_ACCOUNT_CHECK_TIMEOUT => Self::Wip101AccountCheckTimeout,
            // we lost the additional code when converting from just the u16
            error_codes::WIP101_VERIFICATION_FAILED => Self::Wip101VerificationFailed(None),
            error_codes::WIP101_CUSTOM_REVERT => Self::Wip101CustomRevert,
            error_codes::INTERNAL => Self::Internal,
            error_codes::OVERLOADED => Self::Overloaded,
            other => Self::Unknown(other),
        }
    }
}

impl From<WorldIdRequestAuthError> for u16 {
    fn from(value: WorldIdRequestAuthError) -> Self {
        match value {
            WorldIdRequestAuthError::UnknownRp => error_codes::UNKNOWN_RP,
            WorldIdRequestAuthError::InactiveRp => error_codes::INACTIVE_RP,
            WorldIdRequestAuthError::CreatedAtTooOld => error_codes::CREATED_AT_TOO_OLD,
            WorldIdRequestAuthError::ExpiresAtTooFarInFuture => {
                error_codes::EXPIRES_AT_TOO_FAR_IN_FUTURE
            }
            WorldIdRequestAuthError::InvalidTimestamp => error_codes::INVALID_TIMESTAMP,
            WorldIdRequestAuthError::InvalidRpSignature => error_codes::INVALID_RP_SIGNATURE,
            WorldIdRequestAuthError::RpSignatureMissing => error_codes::RP_SIGNATURE_MISSING,
            WorldIdRequestAuthError::DuplicateNonce => error_codes::DUPLICATE_NONCE,
            WorldIdRequestAuthError::InvalidMerkleRoot => error_codes::INVALID_MERKLE_ROOT,
            WorldIdRequestAuthError::InvalidQueryProof => error_codes::INVALID_QUERY_PROOF,
            WorldIdRequestAuthError::InvalidActionSchemaIssuer => {
                error_codes::INVALID_ACTION_SCHEMA_ISSUER
            }
            WorldIdRequestAuthError::UnknownSchemaIssuerId => error_codes::UNKNOWN_SCHEMA_ISSUER,
            WorldIdRequestAuthError::InvalidActionNullifier => {
                error_codes::INVALID_ACTION_NULLIFIER
            }
            WorldIdRequestAuthError::InvalidActionSession => error_codes::INVALID_ACTION_SESSION,
            WorldIdRequestAuthError::InvalidRpSignatureVerification => {
                error_codes::INVALID_RP_SIGNATURE_VERIFICATION
            }
            WorldIdRequestAuthError::InvalidBillingQuery => error_codes::INVALID_BILLING_QUERY,
            WorldIdRequestAuthError::BillingQueriesDisabled => {
                error_codes::BILLING_QUERIES_DISABLED
            }
            WorldIdRequestAuthError::RpSignatureExpired => error_codes::RP_SIGNATURE_EXPIRED,
            WorldIdRequestAuthError::CreatedAtTooFarInFuture => {
                error_codes::CREATED_AT_TOO_FAR_IN_FUTURE
            }
            WorldIdRequestAuthError::Wip101IncompatibleRpSigner => {
                error_codes::WIP101_INCOMPATIBLE_RP_SIGNER
            }
            WorldIdRequestAuthError::Wip101VerificationFailed(_) => {
                error_codes::WIP101_VERIFICATION_FAILED
            }
            WorldIdRequestAuthError::Wip101VerificationTimeout => {
                error_codes::WIP101_VERIFICATION_TIMEOUT
            }
            WorldIdRequestAuthError::Wip101CustomRevert => error_codes::WIP101_CUSTOM_REVERT,
            WorldIdRequestAuthError::Wip101AuxDataOnEoa => error_codes::WIP101_AUX_DATA_ON_EOA,
            WorldIdRequestAuthError::Wip101AuxDataTooLarge => {
                error_codes::WIP101_AUX_DATA_TOO_LARGE
            }
            WorldIdRequestAuthError::Wip101AccountCheckTimeout => {
                error_codes::WIP101_ACCOUNT_CHECK_TIMEOUT
            }
            WorldIdRequestAuthError::Internal => error_codes::INTERNAL,
            WorldIdRequestAuthError::Overloaded => error_codes::OVERLOADED,
            WorldIdRequestAuthError::Unknown(other) => other,
        }
    }
}

/// Numeric close-frame error codes sent to the client when [`WorldIdRequestAuthError`] occurs.
pub mod error_codes {
    /// Error code for [`super::WorldIdRequestAuthError::UnknownRp`].
    pub const UNKNOWN_RP: u16 = 4500;
    /// Error code for [`super::WorldIdRequestAuthError::CreatedAtTooOld`].
    pub const CREATED_AT_TOO_OLD: u16 = 4501;
    /// Error code for [`super::WorldIdRequestAuthError::InvalidRpSignature`].
    pub const INVALID_RP_SIGNATURE: u16 = 4502;
    /// Error code for [`super::WorldIdRequestAuthError::DuplicateNonce`].
    pub const DUPLICATE_NONCE: u16 = 4503;
    /// Error code for [`super::WorldIdRequestAuthError::InvalidMerkleRoot`].
    pub const INVALID_MERKLE_ROOT: u16 = 4504;
    /// Error code for [`super::WorldIdRequestAuthError::InvalidQueryProof`].
    pub const INVALID_QUERY_PROOF: u16 = 4505;
    /// Error code for [`super::WorldIdRequestAuthError::InvalidActionSchemaIssuer`].
    pub const INVALID_ACTION_SCHEMA_ISSUER: u16 = 4506;
    /// Error code for [`super::WorldIdRequestAuthError::UnknownSchemaIssuerId`].
    pub const UNKNOWN_SCHEMA_ISSUER: u16 = 4507;
    /// Error code for [`super::WorldIdRequestAuthError::InvalidActionNullifier`].
    pub const INVALID_ACTION_NULLIFIER: u16 = 4508;
    /// Error code for [`super::WorldIdRequestAuthError::InvalidActionSession`].
    pub const INVALID_ACTION_SESSION: u16 = 4509;
    /// Error code for [`super::WorldIdRequestAuthError::InactiveRp`].
    pub const INACTIVE_RP: u16 = 4510;
    /// Error code for [`super::WorldIdRequestAuthError::RpSignatureExpired`].
    pub const RP_SIGNATURE_EXPIRED: u16 = 4511;
    /// Error code for [`super::WorldIdRequestAuthError::InvalidTimestamp`].
    pub const INVALID_TIMESTAMP: u16 = 4512;
    /// Error code for [`super::WorldIdRequestAuthError::CreatedAtTooFarInFuture`].
    pub const CREATED_AT_TOO_FAR_IN_FUTURE: u16 = 4513;
    /// Error code for [`super::WorldIdRequestAuthError::Wip101IncompatibleRpSigner`].
    pub const WIP101_INCOMPATIBLE_RP_SIGNER: u16 = 4514;
    /// Error code for [`super::WorldIdRequestAuthError::Wip101VerificationFailed`].
    pub const WIP101_VERIFICATION_FAILED: u16 = 4515;
    /// Error code for [`super::WorldIdRequestAuthError::Wip101CustomRevert`].
    pub const WIP101_CUSTOM_REVERT: u16 = 4516;
    /// Error code for [`super::WorldIdRequestAuthError::Wip101AuxDataTooLarge`].
    pub const WIP101_AUX_DATA_TOO_LARGE: u16 = 4517;
    /// Error code for [`super::WorldIdRequestAuthError::RpSignatureMissing`]
    pub const RP_SIGNATURE_MISSING: u16 = 4518;
    /// Error code for [`super::WorldIdRequestAuthError::Wip101AuxDataOnEoa`]
    pub const WIP101_AUX_DATA_ON_EOA: u16 = 4519;
    /// Error code for [`super::WorldIdRequestAuthError::Wip101VerificationTimeout`]
    pub const WIP101_VERIFICATION_TIMEOUT: u16 = 4520;
    /// Error code for [`super::WorldIdRequestAuthError::Wip101AccountCheckTimeout`]
    pub const WIP101_ACCOUNT_CHECK_TIMEOUT: u16 = 4521;
    /// Error code for [`super::WorldIdRequestAuthError::ExpiresAtTooFarInFuture`].
    pub const EXPIRES_AT_TOO_FAR_IN_FUTURE: u16 = 4523;
    /// Error code for [`super::WorldIdRequestAuthError::InvalidRpSignatureVerification`].
    pub const INVALID_RP_SIGNATURE_VERIFICATION: u16 = 4524;
    /// Error code for [`super::WorldIdRequestAuthError::InvalidBillingQuery`].
    pub const INVALID_BILLING_QUERY: u16 = 4525;
    /// Error code for [`super::WorldIdRequestAuthError::BillingQueriesDisabled`].
    pub const BILLING_QUERIES_DISABLED: u16 = 4526;
    /// Error code for [`super::WorldIdRequestAuthError::Internal`].
    pub const INTERNAL: u16 = 1011;
    /// Error code for [`super::WorldIdRequestAuthError::Overloaded`]: the WebSocket close code
    /// "Try Again Later".
    pub const OVERLOADED: u16 = 1013;
}

impl From<WorldIdRequestAuthError> for OprfRequestAuthenticatorError {
    fn from(value: WorldIdRequestAuthError) -> Self {
        let code = u16::from(value);
        let msg = match value {
            WorldIdRequestAuthError::UnknownRp => {
                taceo_oprf::types::close_frame_message!("unknown RP")
            }
            WorldIdRequestAuthError::CreatedAtTooOld => {
                taceo_oprf::types::close_frame_message!("created_at too old")
            }
            WorldIdRequestAuthError::CreatedAtTooFarInFuture => {
                taceo_oprf::types::close_frame_message!("created_at too far in future")
            }
            WorldIdRequestAuthError::ExpiresAtTooFarInFuture => {
                taceo_oprf::types::close_frame_message!("expires_at too far in the future")
            }
            WorldIdRequestAuthError::InvalidRpSignature => {
                taceo_oprf::types::close_frame_message!("signature from RP cannot be verified")
            }
            WorldIdRequestAuthError::RpSignatureMissing => {
                taceo_oprf::types::close_frame_message!("RP signature missing but signer is an EOA")
            }
            WorldIdRequestAuthError::DuplicateNonce => {
                taceo_oprf::types::close_frame_message!("signature nonce already used")
            }
            WorldIdRequestAuthError::InvalidMerkleRoot => {
                taceo_oprf::types::close_frame_message!("invalid merkle root")
            }
            WorldIdRequestAuthError::InvalidQueryProof => {
                taceo_oprf::types::close_frame_message!("cannot verify query proof")
            }
            WorldIdRequestAuthError::InvalidActionSchemaIssuer => {
                taceo_oprf::types::close_frame_message!(
                    "invalid action for credential sub blinding factor"
                )
            }
            WorldIdRequestAuthError::UnknownSchemaIssuerId => {
                taceo_oprf::types::close_frame_message!("unknown schema issuer id")
            }
            WorldIdRequestAuthError::InvalidActionNullifier => {
                taceo_oprf::types::close_frame_message!("invalid action for nullifier")
            }
            WorldIdRequestAuthError::InvalidActionSession => {
                taceo_oprf::types::close_frame_message!("invalid action for session proofs")
            }
            WorldIdRequestAuthError::InactiveRp => {
                taceo_oprf::types::close_frame_message!("inactive RP")
            }
            WorldIdRequestAuthError::RpSignatureExpired => {
                taceo_oprf::types::close_frame_message!("RP signature expired")
            }
            WorldIdRequestAuthError::InvalidTimestamp => {
                taceo_oprf::types::close_frame_message!("cannot parse timestamp on request")
            }
            WorldIdRequestAuthError::Wip101IncompatibleRpSigner => {
                taceo_oprf::types::close_frame_message!(
                    "RP has a contract backed signer but doesn't conform to WIP101"
                )
            }
            WorldIdRequestAuthError::Wip101CustomRevert => {
                taceo_oprf::types::close_frame_message!(
                    "RP signer contract reverted with custom error (and not error RpInvalidRequest(uint256 code);)"
                )
            }
            WorldIdRequestAuthError::Wip101VerificationFailed(None) => {
                // send empty message so that it is easier to parse the code in case there is any
                taceo_oprf::types::close_frame_message!("")
            }
            WorldIdRequestAuthError::Wip101VerificationTimeout => {
                taceo_oprf::types::close_frame_message!("WIP101 verification ran into timeout")
            }
            WorldIdRequestAuthError::Wip101VerificationFailed(Some(code)) => {
                // this should never truncate as code is a U256 encoded as hex
                CloseFrameMessage::new_truncate(format!("{:#x}", code))
            }
            WorldIdRequestAuthError::InvalidRpSignatureVerification => {
                taceo_oprf::types::close_frame_message!("Invalid RP signature verification data")
            }
            WorldIdRequestAuthError::InvalidBillingQuery => {
                taceo_oprf::types::close_frame_message!("invalid billing query")
            }
            WorldIdRequestAuthError::BillingQueriesDisabled => {
                taceo_oprf::types::close_frame_message!("billing queries are disabled on this node")
            }
            WorldIdRequestAuthError::Wip101AuxDataOnEoa => taceo_oprf::types::close_frame_message!(
                "Auxiliary data must be empty with EOA backed signer"
            ),
            WorldIdRequestAuthError::Wip101AuxDataTooLarge => {
                taceo_oprf::types::close_frame_message!(
                    "Auxiliary data for WIP101 contract too large - max 1024 bytes"
                )
            }
            WorldIdRequestAuthError::Wip101AccountCheckTimeout => {
                taceo_oprf::types::close_frame_message!(
                    "Ran into timeout while doing WIP101/ERC165 check on RP's signer"
                )
            }
            WorldIdRequestAuthError::Internal => {
                taceo_oprf::types::close_frame_message!("internal server error")
            }
            WorldIdRequestAuthError::Overloaded => {
                taceo_oprf::types::close_frame_message!("node overloaded, try again later")
            }
            WorldIdRequestAuthError::Unknown(_) => {
                taceo_oprf::types::close_frame_message!("unknown")
            }
        };
        Self::with_message(code, msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_PREFIXES: [OprfPrefix; 3] = [
        OprfPrefix::Uniqueness,
        OprfPrefix::SessionOprfSeed,
        OprfPrefix::SessionAction,
    ];

    #[test]
    fn random_with_prefix_is_recognized_only_by_its_own_prefix() {
        let mut rng = rand::rngs::OsRng;
        for prefix in ALL_PREFIXES {
            let field_element = FieldElement::random_with_prefix(&mut rng, prefix);
            assert_eq!(field_element.to_be_bytes()[0], prefix as u8);
            for other in ALL_PREFIXES {
                assert_eq!(field_element.has_prefix(other), other == prefix);
            }
        }
    }

    /// A structurally valid Groth16 proof (BN254 generator points) for serde tests.
    fn test_proof() -> Proof<Bn254> {
        serde_json::from_value(serde_json::json!({
            "pi_a": ["1", "2", "1"],
            "pi_b": [
                [
                    "10857046999023057135944570762232829481370756359578518086990519993285655852781",
                    "11559732032986387107991004021392285783925812861821192530917403151452391805634"
                ],
                [
                    "8495653923123431417604973247489272438418190587263600148770280649306958101930",
                    "4082367875863433681332203403145435568316851327593401208105741076214120093531"
                ],
                ["1", "0"]
            ],
            "pi_c": ["1", "2", "1"],
            "protocol": "groth16",
            "curve": "bn128"
        }))
        .expect("valid test proof")
    }

    fn test_auth(
        rp_signature_verification: Option<RpSignatureVerification>,
    ) -> NullifierOprfRequestAuthV1 {
        NullifierOprfRequestAuthV1 {
            proof: test_proof(),
            action: ark_babyjubjub::Fq::from(1u64),
            nonce: ark_babyjubjub::Fq::from(2u64),
            merkle_root: ark_babyjubjub::Fq::from(3u64),
            created_at: 4,
            expires_at: 5,
            signature: None,
            rp_id: RpId::new(6),
            wip101_data: None,
            rp_signature_verification,
        }
    }

    #[test]
    fn nullifier_auth_rp_signature_verification_json_roundtrip() {
        let verification = RpSignatureVerification::UniquenessAction {
            action: FieldElement::from(42u64),
        };
        let auth = test_auth(Some(verification));
        let json = serde_json::to_string(&auth).unwrap();
        let parsed: NullifierOprfRequestAuthV1 = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.rp_signature_verification, Some(verification));
    }

    #[test]
    fn nullifier_auth_rp_signature_verification_cbor_roundtrip() {
        let verification = RpSignatureVerification::UniquenessAction {
            action: FieldElement::from(42u64),
        };
        let auth = test_auth(Some(verification));
        let mut bytes = Vec::new();
        ciborium::into_writer(&auth, &mut bytes).unwrap();
        let parsed: NullifierOprfRequestAuthV1 = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(parsed.rp_signature_verification, Some(verification));
    }

    fn billing_verification() -> RpSignatureVerification {
        RpSignatureVerification::Billing {
            action: FieldElement::from(42u64),
            scope: billing_verification_scope(),
        }
    }

    fn billing_verification_scope() -> BillingContext {
        BillingContext {
            chain_id: U256::from(480u64),
            billing_contract: alloy_primitives::Address::repeat_byte(0x11),
            rp_id: RpId::new(6),
            period_start: 1_793_534_400,
        }
    }

    #[test]
    fn billing_verification_roundtrips_in_json_and_cbor() {
        let verification = billing_verification();
        let auth = test_auth(Some(verification));

        let json = serde_json::to_string(&auth).unwrap();
        let parsed: NullifierOprfRequestAuthV1 = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.rp_signature_verification, Some(verification));

        let mut bytes = Vec::new();
        ciborium::into_writer(&auth, &mut bytes).unwrap();
        let parsed: NullifierOprfRequestAuthV1 = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(parsed.rp_signature_verification, Some(verification));
    }

    #[test]
    fn billing_verification_signs_an_embedding_similarity_action() {
        let verification = billing_verification();
        assert_eq!(verification.action(), FieldElement::from(42u64));
        assert_eq!(verification.prefix(), OprfPrefix::EmbeddingSimilarity);
    }

    #[test]
    fn error_code_roundtrip() {
        let codes: &[u16] = &[
            error_codes::UNKNOWN_RP,
            error_codes::CREATED_AT_TOO_OLD,
            error_codes::CREATED_AT_TOO_FAR_IN_FUTURE,
            error_codes::INVALID_RP_SIGNATURE,
            error_codes::DUPLICATE_NONCE,
            error_codes::INVALID_MERKLE_ROOT,
            error_codes::INVALID_QUERY_PROOF,
            error_codes::INVALID_ACTION_SCHEMA_ISSUER,
            error_codes::UNKNOWN_SCHEMA_ISSUER,
            error_codes::INVALID_ACTION_NULLIFIER,
            error_codes::INVALID_ACTION_SESSION,
            error_codes::INVALID_RP_SIGNATURE_VERIFICATION,
            error_codes::INVALID_BILLING_QUERY,
            error_codes::BILLING_QUERIES_DISABLED,
            error_codes::INACTIVE_RP,
            error_codes::RP_SIGNATURE_EXPIRED,
            error_codes::INVALID_TIMESTAMP,
            error_codes::WIP101_INCOMPATIBLE_RP_SIGNER,
            error_codes::WIP101_VERIFICATION_FAILED,
            error_codes::WIP101_CUSTOM_REVERT,
            error_codes::WIP101_AUX_DATA_TOO_LARGE,
            error_codes::RP_SIGNATURE_MISSING,
            error_codes::WIP101_AUX_DATA_ON_EOA,
            error_codes::WIP101_VERIFICATION_TIMEOUT,
            error_codes::WIP101_ACCOUNT_CHECK_TIMEOUT,
            error_codes::INTERNAL,
            error_codes::OVERLOADED,
        ];
        for &code in codes {
            let error = WorldIdRequestAuthError::from(code);
            let back: u16 = error.into();
            assert_eq!(code, back, "roundtrip failed for code {code}");
        }
    }

    #[test]
    fn oprf_module_routes() {
        let routes = [
            (OprfModule::Nullifier, "nullifier"),
            (
                OprfModule::CredentialBlindingFactor,
                "credential_blinding_factor",
            ),
            (OprfModule::Session, "session"),
            (OprfModule::RpV2, "rp_v2"),
            (
                OprfModule::CredentialBlindingFactorV2,
                "credential_blinding_factor_v2",
            ),
        ];
        for (module, route) in routes {
            assert_eq!(module.to_string(), route);
        }
    }

    /// V1 stays the wire format the nodes accept today.
    #[test]
    fn nullifier_auth_v1_json_keys_are_unchanged() {
        let json = serde_json::to_value(test_auth(None)).unwrap();
        let mut keys = json
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        keys.sort();
        assert_eq!(
            keys,
            [
                "action",
                "created_at",
                "expires_at",
                "merkle_root",
                "nonce",
                "proof",
                "rp_id"
            ]
        );
    }

    /// A V1 wire encoding as deployed nodes and clients exchange it, kept under
    /// `tests/fixtures/oprf_v1`.
    struct Golden {
        json: &'static str,
        cbor_hex: &'static str,
    }

    macro_rules! golden {
        ($name:literal) => {
            Golden {
                json: include_str!(concat!("../tests/fixtures/oprf_v1/", $name, ".json")),
                cbor_hex: include_str!(concat!("../tests/fixtures/oprf_v1/", $name, ".cbor.hex")),
            }
        };
    }

    const NULLIFIER_AUTH_MINIMAL: Golden = golden!("nullifier_auth_minimal");
    const NULLIFIER_AUTH_FULL: Golden = golden!("nullifier_auth_full");
    const CREDENTIAL_BLINDING_FACTOR_AUTH: Golden = golden!("credential_blinding_factor_auth");

    impl Golden {
        fn json(&self) -> serde_json::Value {
            serde_json::from_str(self.json).expect("golden JSON")
        }

        fn cbor(&self) -> Vec<u8> {
            hex::decode(self.cbor_hex.trim()).expect("golden CBOR hex")
        }

        /// Decodes both encodings as `T`, checks each decoded value encodes back to exactly both,
        /// and returns the value.
        fn decode<T: Serialize + serde::de::DeserializeOwned>(&self) -> T {
            let from_json: T = serde_json::from_str(self.json).expect("golden JSON decodes");
            let from_cbor: T =
                ciborium::from_reader(self.cbor().as_slice()).expect("golden CBOR decodes");
            for decoded in [&from_json, &from_cbor] {
                assert_eq!(serde_json::to_value(decoded).unwrap(), self.json());
                assert_eq!(hex::encode(cbor(decoded)), hex::encode(self.cbor()));
            }
            from_json
        }
    }

    #[test]
    fn nullifier_auth_v1_golden_omits_absent_optional_fields() {
        let auth: NullifierOprfRequestAuthV1 = NULLIFIER_AUTH_MINIMAL.decode();
        assert_eq!(auth.action, ark_babyjubjub::Fq::from(1u64));
        assert_eq!(auth.nonce, ark_babyjubjub::Fq::from(2u64));
        assert_eq!(auth.merkle_root, ark_babyjubjub::Fq::from(3u64));
        assert_eq!((auth.created_at, auth.expires_at), (4, 5));
        assert_eq!(auth.rp_id, RpId::new(6));
        assert_eq!(auth.signature, None);
        assert_eq!(auth.wip101_data, None);
        assert_eq!(auth.rp_signature_verification, None);
    }

    /// Empty auxiliary data stays present: the nodes reject it on an EOA-backed RP, absent data
    /// they do not.
    #[test]
    fn nullifier_auth_v1_golden_keeps_empty_wip101_data_present() {
        let auth: NullifierOprfRequestAuthV1 = NULLIFIER_AUTH_FULL.decode();
        assert_eq!(auth.wip101_data, Some(Vec::new()));
        assert_eq!(
            auth.signature,
            Some(alloy_primitives::Signature::new(
                U256::from(1u64),
                U256::from(2u64),
                false
            ))
        );
        assert_eq!(auth.rp_signature_verification, Some(billing_verification()));
    }

    #[test]
    fn nullifier_auth_v1_accepts_the_legacy_timestamp_keys() {
        const LEGACY_KEYS: [(&str, &str); 2] = [
            ("created_at", "current_time_stamp"),
            ("expires_at", "expiration_timestamp"),
        ];

        let mut json = NULLIFIER_AUTH_MINIMAL.json();
        let object = json.as_object_mut().unwrap();
        for (key, legacy_key) in LEGACY_KEYS {
            let value = object.remove(key).unwrap();
            object.insert(legacy_key.to_string(), value);
        }
        let from_json: NullifierOprfRequestAuthV1 = serde_json::from_value(json).unwrap();

        let ciborium::Value::Map(mut entries) =
            ciborium::from_reader(NULLIFIER_AUTH_MINIMAL.cbor().as_slice()).unwrap()
        else {
            panic!("the golden CBOR is a map");
        };
        for (key, _) in &mut entries {
            if let Some((_, legacy_key)) = LEGACY_KEYS
                .iter()
                .find(|(current, _)| key.as_text() == Some(current))
            {
                *key = ciborium::Value::Text((*legacy_key).to_string());
            }
        }
        let from_cbor: NullifierOprfRequestAuthV1 =
            ciborium::from_reader(cbor(&ciborium::Value::Map(entries)).as_slice()).unwrap();

        for auth in [from_json, from_cbor] {
            assert_eq!((auth.created_at, auth.expires_at), (4, 5));
            assert_eq!(
                serde_json::to_value(&auth).unwrap(),
                NULLIFIER_AUTH_MINIMAL.json()
            );
        }
    }

    #[test]
    fn credential_blinding_factor_auth_v1_golden() {
        let auth: CredentialBlindingFactorOprfRequestAuthV1 =
            CREDENTIAL_BLINDING_FACTOR_AUTH.decode();
        assert_eq!(auth.action, ark_babyjubjub::Fq::from(0u64));
        assert_eq!(auth.nonce, ark_babyjubjub::Fq::from(2u64));
        assert_eq!(auth.merkle_root, ark_babyjubjub::Fq::from(3u64));
        assert_eq!(auth.issuer_schema_id, 42);
    }

    fn test_provekit_proof() -> provekit_common::WhirR1CSProof {
        serde_json::from_value(serde_json::json!({ "narg_string": "010203", "hints": "0405" }))
            .expect("valid test proof")
    }

    fn test_eoa_auth() -> RpAuth {
        RpAuth::Eoa {
            signature: alloy_primitives::Signature::new(U256::from(1u64), U256::from(2u64), false),
        }
    }

    fn test_rp_auth_v2(rp_auth: RpAuth, query: RpQuery) -> RpOprfRequestAuthV2 {
        let v1 = test_auth(None);
        RpOprfRequestAuthV2 {
            proof: test_provekit_proof(),
            action: v1.action,
            nonce: v1.nonce,
            merkle_root: v1.merkle_root,
            created_at: v1.created_at,
            expires_at: v1.expires_at,
            rp_id: v1.rp_id,
            rp_auth,
            query,
        }
    }

    fn test_billing_query() -> RpQuery {
        RpQuery::Billing {
            signed_action: FieldElement::from(7u64),
            scope: billing_verification_scope(),
        }
    }

    /// Every query an [`RpOprfRequestAuthV2`] can carry, with its JSON encoding.
    fn test_queries() -> [(RpQuery, serde_json::Value); 5] {
        const SEVEN: &str = "0x0000000000000000000000000000000000000000000000000000000000000007";
        [
            (RpQuery::Uniqueness, serde_json::json!("uniqueness")),
            (
                RpQuery::Session {
                    signed_action: None,
                },
                serde_json::json!({ "session": {} }),
            ),
            (
                RpQuery::Session {
                    signed_action: Some(SessionSignedAction::Uniqueness(FieldElement::from(7u64))),
                },
                serde_json::json!({ "session": { "signed_action": { "uniqueness": SEVEN } } }),
            ),
            (
                RpQuery::Session {
                    signed_action: Some(SessionSignedAction::EmbeddingSimilarity(
                        FieldElement::from(7u64),
                    )),
                },
                serde_json::json!({
                    "session": { "signed_action": { "embedding_similarity": SEVEN } }
                }),
            ),
            (
                test_billing_query(),
                serde_json::json!({
                    "billing": {
                        "signed_action": SEVEN,
                        "scope": {
                            "chain_id": "0x1e0",
                            "billing_contract": "0x1111111111111111111111111111111111111111",
                            "rp_id": "rp_0000000000000006",
                            "period_start": 1_793_534_400,
                        },
                    }
                }),
            ),
        ]
    }

    fn test_blinding_auth_v2() -> CredentialBlindingFactorOprfRequestAuthV2 {
        CredentialBlindingFactorOprfRequestAuthV2 {
            proof: test_provekit_proof(),
            action: ark_babyjubjub::Fq::from(0u64),
            nonce: ark_babyjubjub::Fq::from(0u64),
            merkle_root: ark_babyjubjub::Fq::from(3u64),
            issuer_schema_id: 42,
        }
    }

    fn cbor<T: Serialize>(value: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        ciborium::into_writer(value, &mut bytes).unwrap();
        bytes
    }

    fn assert_rejected_in_json_and_cbor<T: serde::de::DeserializeOwned>(
        payload: &serde_json::Value,
    ) {
        assert!(
            serde_json::from_value::<T>(payload.clone()).is_err(),
            "accepted from JSON: {payload}"
        );
        assert!(
            ciborium::from_reader::<T, _>(cbor(payload).as_slice()).is_err(),
            "accepted from CBOR: {payload}"
        );
    }

    #[test]
    fn rp_auth_v2_roundtrips_every_query_in_json_and_cbor() {
        let rp_auths = [
            test_eoa_auth(),
            RpAuth::Wip101 {
                data: Bytes::from(vec![9, 9]),
            },
            RpAuth::Wip101 { data: Bytes::new() },
        ];
        for (query, query_json) in test_queries() {
            for rp_auth in &rp_auths {
                let auth = test_rp_auth_v2(rp_auth.clone(), query);
                let json = serde_json::to_value(&auth).unwrap();
                assert_eq!(json["query"], query_json);

                let from_json: RpOprfRequestAuthV2 = serde_json::from_value(json).unwrap();
                let from_cbor: RpOprfRequestAuthV2 =
                    ciborium::from_reader(cbor(&auth).as_slice()).unwrap();
                for parsed in [from_json, from_cbor] {
                    assert_eq!(parsed.proof, auth.proof);
                    assert_eq!(parsed.action, auth.action);
                    assert_eq!(parsed.nonce, auth.nonce);
                    assert_eq!(parsed.merkle_root, auth.merkle_root);
                    assert_eq!(parsed.created_at, auth.created_at);
                    assert_eq!(parsed.expires_at, auth.expires_at);
                    assert_eq!(parsed.rp_id, auth.rp_id);
                    assert_eq!(parsed.rp_auth, auth.rp_auth);
                    assert_eq!(parsed.query, auth.query);
                }
            }
        }
    }

    /// A V2 auth must say what the query is for and carry a ProveKit proof; a V1 payload,
    /// whose proof is Groth16, is not one.
    #[test]
    fn rp_auth_v2_rejects_incomplete_and_v1_payloads() {
        let full =
            serde_json::to_value(test_rp_auth_v2(test_eoa_auth(), test_billing_query())).unwrap();
        let without = |path: &[&str]| {
            let mut payload = full.clone();
            let (field, parents) = path.split_last().unwrap();
            let mut object = &mut payload;
            for parent in parents {
                object = &mut object[*parent];
            }
            object.as_object_mut().unwrap().remove(*field).unwrap();
            payload
        };
        let with = |field: &str, value: serde_json::Value| {
            let mut payload = full.clone();
            payload[field] = value;
            payload
        };
        let rejected = [
            without(&["query"]),
            without(&["proof"]),
            without(&["rp_auth"]),
            without(&["query", "billing", "signed_action"]),
            without(&["query", "billing", "scope"]),
            with("query", serde_json::json!("billing")),
            with("query", serde_json::json!("nullifier")),
            with(
                "query",
                serde_json::json!({ "uniqueness": {}, "session": {} }),
            ),
            with("rp_auth", serde_json::json!({ "eoa": {}, "wip101": {} })),
            with("proof", serde_json::to_value(test_proof()).unwrap()),
            serde_json::to_value(test_auth(None)).unwrap(),
            serde_json::to_value(test_auth(Some(billing_verification()))).unwrap(),
        ];
        for payload in rejected {
            assert_rejected_in_json_and_cbor::<RpOprfRequestAuthV2>(&payload);
        }
    }

    #[test]
    fn blinding_auth_v2_roundtrips_in_json_and_cbor() {
        let auth = test_blinding_auth_v2();
        let json: CredentialBlindingFactorOprfRequestAuthV2 =
            serde_json::from_str(&serde_json::to_string(&auth).unwrap()).unwrap();
        let from_cbor: CredentialBlindingFactorOprfRequestAuthV2 =
            ciborium::from_reader(cbor(&auth).as_slice()).unwrap();
        for parsed in [json, from_cbor] {
            assert_eq!(parsed.proof, auth.proof);
            assert_eq!(parsed.action, auth.action);
            assert_eq!(parsed.nonce, auth.nonce);
            assert_eq!(parsed.merkle_root, auth.merkle_root);
            assert_eq!(parsed.issuer_schema_id, auth.issuer_schema_id);
        }
    }

    #[test]
    fn blinding_auth_v2_rejects_a_missing_proof_and_v1_payloads() {
        let full = serde_json::to_value(test_blinding_auth_v2()).unwrap();
        let mut blinding_v1 = full.clone();
        blinding_v1["proof"] = serde_json::to_value(test_proof()).unwrap();
        let mut missing_proof = full;
        missing_proof.as_object_mut().unwrap().remove("proof");
        for payload in [missing_proof, blinding_v1] {
            assert_rejected_in_json_and_cbor::<CredentialBlindingFactorOprfRequestAuthV2>(&payload);
        }
    }
}
