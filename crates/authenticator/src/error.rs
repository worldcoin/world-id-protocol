use reqwest::StatusCode;
use world_id_primitives::{PrimitiveError, ValidationError};
use world_id_proof::ProofError;

/// Errors that can occur when interacting with the Authenticator.
#[derive(Debug, thiserror::Error)]
pub enum AuthenticatorError {
    /// Primitive error
    #[error(transparent)]
    PrimitiveError(#[from] PrimitiveError),

    /// This operation requires a registered account and an account is not registered
    /// for this authenticator. Call `create_account` first to register it.
    #[error("Account is not registered for this authenticator.")]
    AccountDoesNotExist,

    /// An error occurred while interacting with the EVM contract.
    #[error("Error interacting with EVM contract: {0}")]
    ContractError(#[from] alloy::contract::Error),

    /// Network/HTTP request error.
    #[error("Network error: {0}")]
    NetworkError(#[from] reqwest::Error),

    /// The account has no free authenticator slot.
    #[error("The account has no free authenticator slot.")]
    MaxAuthenticatorsReached,

    /// Public key not found in the Authenticator public key set. Usually indicates the local state is out of sync with the registry.
    #[error("Public key not found.")]
    PublicKeyNotFound,

    /// Gateway returned an error response.
    #[error("Gateway error (status {status}): {body}")]
    GatewayError {
        /// HTTP status code
        status: StatusCode,
        /// Response body
        body: String,
    },

    /// A service (gateway or indexer), or an upstream target it depends on, is
    /// temporarily unavailable (HTTP 502/503/504). Distinct from a generic 5xx
    /// application error: these statuses specifically indicate an unreachable or
    /// overloaded upstream. Per RFC 9458 §5.2 a gateway that cannot reach its
    /// target returns 504, so an OHTTP inner 504 surfaces here once the gateway
    /// emits it.
    #[error(
        "{service} is unavailable (status {status}); the service or an upstream target may be down or unreachable"
    )]
    ServiceUnavailable {
        /// Which service was being called (e.g. `gateway`, `indexer`).
        service: String,
        /// The HTTP status code (502, 503, or 504).
        status: StatusCode,
    },

    /// Indexer returned an error response.
    #[error("Indexer error (status {status}): {body}")]
    IndexerError {
        /// HTTP status code
        status: StatusCode,
        /// Response body
        body: String,
    },

    /// Account creation timed out while polling for confirmation.
    #[error("Account creation timed out")]
    Timeout,

    /// Configuration is invalid or missing required values.
    #[error("Invalid configuration for {attribute}: {reason}")]
    InvalidConfig {
        /// The config attribute that is invalid.
        attribute: String,
        /// Description of why it is invalid.
        reason: String,
    },

    /// The provided credential is not valid for the provided proof request.
    #[error("The provided credential is not valid for the provided proof request")]
    InvalidCredentialForProofRequest,

    /// The provided credentials do not satisfy the proof request.
    ///
    /// This usually means the authenticator made an incorrect selection of credentials.
    #[error("Proof request cannot be fulfilled with the provided credentials.")]
    UnfullfilableRequest,

    /// Used in Ownership Proofs. The provided `blinding_factor` does not match for the
    /// provided `sub`, ownership cannot be proven.
    #[error("the sub or blinding factor provided do not match the expected value.")]
    InvalidSubOrBlindingFactor,

    /// Error during the World ID registration process.
    ///
    /// This usually occurs from an on-chain revert.
    #[error("Registration error ({error_code}): {error_message}")]
    RegistrationError {
        /// Error code from the registration process.
        error_code: String,
        /// Detailed error message.
        error_message: String,
    },

    /// Error on proof generation
    #[error(transparent)]
    ProofError(#[from] ProofError),

    /// Error loading ZK artifacts.
    #[error(transparent)]
    ZkArtifactError(#[from] world_id_proof::artifacts::ZkArtifactError),

    /// Indexer returned an authenticator key slot that exceeds supported key capacity.
    #[error(
        "Invalid indexer authenticator pubkey slot {slot_index}; max supported slot is {max_supported_slot}"
    )]
    InvalidIndexerPubkeySlot {
        /// Slot index returned by the indexer.
        slot_index: usize,
        /// Highest supported slot index.
        max_supported_slot: usize,
    },

    /// OHTTP encapsulation error (encrypting the request, or parsing the
    /// relay's key config list). This is a client-side crypto/encoding failure.
    #[error("OHTTP encapsulation error: {0}")]
    OhttpEncapsulationError(#[from] ohttp::Error),

    /// OHTTP decapsulation error: the relay returned a `message/ohttp-res`
    /// response that could not be decrypted. Indicates a genuine OHTTP crypto
    /// failure (e.g. key mismatch), distinct from a non-OHTTP response body.
    #[error("OHTTP decapsulation error: {0}")]
    OhttpDecapsulationError(ohttp::Error),

    /// Binary HTTP framing error.
    #[error("Binary HTTP error: {0}")]
    BhttpError(#[from] bhttp::Error),

    /// The OHTTP request was rejected before decapsulation: the relay (or the
    /// gateway, via an RFC 9458 §5.2 plaintext error such as a 401 key/config
    /// mismatch) returned a non-success status. The fault is on the relay leg
    /// or the gateway's pre-decapsulation handling, not the target service.
    #[error(
        "OHTTP request for {service} rejected before decapsulation (status {status}) via relay {relay_url}: {body}"
    )]
    OhttpRelayError {
        /// Service scope this request was for (e.g. `ohttp_gateway`).
        service: String,
        /// URL of the OHTTP relay the request was sent to.
        relay_url: String,
        /// HTTP status code from the relay.
        status: StatusCode,
        /// Response body from the relay.
        body: String,
    },

    /// The OHTTP relay returned a 2xx response that is not `message/ohttp-res`,
    /// so there is nothing to decapsulate. The gateway only sets that
    /// content-type on a successful 2xx, so this never originates from the
    /// gateway — it is a relay-leg condition, most commonly a captive portal or
    /// transparent proxy on the client network intercepting the connection.
    #[error(
        "OHTTP relay {relay_url} returned a non-OHTTP response for {service} (content-type: {}); a captive portal or proxy may be intercepting the connection",
        content_type.as_deref().unwrap_or("none")
    )]
    OhttpRelayInvalidResponse {
        /// Service scope this request was for (e.g. `ohttp_gateway`).
        service: String,
        /// URL of the OHTTP relay the request was sent to.
        relay_url: String,
        /// The `Content-Type` of the unexpected response, if present.
        content_type: Option<String>,
    },

    /// A service returned a success status but the response body could not be
    /// deserialized into the expected type.
    #[error("Invalid service response: {0}")]
    InvalidServiceResponse(String),

    /// The assembled proof response failed self-validation against the request.
    #[error(transparent)]
    ResponseValidationError(#[from] ValidationError),

    /// The request names a proof scheme this Authenticator does not support for the request
    /// (WIP-117 §3.4). Answer the Relying Party with
    /// [`ProofResponse::unsupported_proof_scheme`](world_id_primitives::ProofResponse::unsupported_proof_scheme).
    #[error("the request names a proof scheme this authenticator does not support")]
    UnsupportedProofScheme,

    /// Binding a session to a Uniqueness Proof requires the cached `session_id_r_seed`.
    /// Re-deriving it inside a uniqueness request is not possible; run a session-type
    /// request first to obtain it.
    #[error("session binding requires a cached `session_id_r_seed`")]
    SessionSeedRequired,

    /// The chosen Flamingo pipeline cannot be used for WIP-202: it is missing from the release,
    /// has another type, or lists more than 8 response slots (WIP-201 §4.7).
    #[error("Flamingo pipeline {pipeline_id} is not usable: {reason}")]
    InvalidFlamingoPipeline {
        /// The `pipeline_id` requested.
        pipeline_id: u16,
        /// Why the pipeline cannot be used.
        reason: &'static str,
    },

    /// The chosen Flamingo pipeline does not list the requested strictness.
    #[error("the Flamingo pipeline does not offer strictness {0}")]
    StrictnessNotOffered(u8),

    /// The Flamingo request is out of the bounds of WIP-201 §4.5.1, e.g. already expired.
    #[error(transparent)]
    FlamingoRequest(#[from] world_id_flamingo::RequestError),

    /// The Flamingo Token does not verify under the Flamingo Verifier's key.
    #[error(transparent)]
    FlamingoToken(#[from] world_id_flamingo::TokenError),

    /// The Flamingo Token does not answer the Proof of Embedding Similarity request (WIP-202
    /// §4.5 step 5): the named claim differs from what the request requires.
    #[error("the Flamingo Token does not answer the proof request: {0}")]
    FlamingoTokenMismatch(&'static str),

    /// The Flamingo Token carries a billing nullifier, so the proof needs the billing witness the
    /// Authenticator cached at registration (WIP-107 §4.6).
    #[error("the Flamingo Token is billed and needs the cached billing witness")]
    BillingWitnessRequired,

    /// The indexer does not index a WIP-107 Billing Contract.
    #[error("the indexer does not index a Billing Contract")]
    BillingNotIndexed,

    /// The indexer's Billing Contract sync has not caught up yet, during its initial backfill or
    /// while resyncing after a reorganization, so it serves no billed RPs.
    #[error("the indexer's Billing Contract sync has not caught up: {0}")]
    BillingNotSynced(String),

    /// The indexer's Billing Contract sync has fallen behind, so it serves no billed RPs.
    #[error("the indexer's Billing Contract sync is stale: {0}")]
    BillingSyncStale(String),

    /// Generic error for other unexpected issues.
    #[error("{0}")]
    Generic(String),
}

#[derive(Debug)]
pub(crate) enum PollResult {
    Retryable,
    TerminalError(AuthenticatorError),
}
