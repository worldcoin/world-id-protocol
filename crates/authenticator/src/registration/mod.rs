//! Registering a new authenticator through an existing Admin Authenticator, as defined in
//! [WIP-109](https://github.com/worldcoin/world-id-protocol/blob/main/docs/WIPs/wip-109.md).
//!
//! A **Requesting Authenticator** (the new one) generates a [`PairingSecret`] and a
//! [`ResponseSecretKey`], signs a [`RegistrationRequest`] with the key it wants to register,
//! publishes the encrypted request on the bridge and shows a [`PairingUri`]. An **Approving
//! Authenticator** (an existing Admin Authenticator) opens the URI, fetches and checks the
//! request, asks the user for consent, inserts the new authenticator on-chain and answers with a
//! sealed [`RegistrationResult`], which carries the credential vault.
//!
//! This module holds the protocol values and their encodings. Every value derived from the
//! pairing secret is deterministic. Transport encryption additionally requires the independently
//! transferred [`PairingCode`]. Messages are encoded with
//! [`Request::encode`](world_id_primitives::authenticator_message::Request::encode) and
//! [`Response::encode`](world_id_primitives::authenticator_message::Response::encode). A received
//! request's params are decoded with [`RegistrationRequest::decode`] and a received
//! response with [`decode_response`], which add the WIP-109 payload rules to the WIP-105
//! envelope.
//!
//! CBOR tags are accepted where WIP-109 does not forbid them: a tag around a text string, array
//! or map is skipped. Integer and byte-string fields still reject tags, so a bignum never
//! passes for an integer.

mod pairing_uri;
mod request;
mod response;
mod session;

pub use pairing_uri::{BridgeDomain, InvalidBridgeDomain, PairingUri, PairingUriError};
pub use request::{
    AuthenticatorName, MAX_NAME_LEN, NameTooLong, REGISTER_METHOD, RegisterRequestMessage,
    RegistrationDigest, RegistrationRequest,
};
pub use response::{
    Attachment, KnownAuthenticator, MAX_TRANSFER_SIZE, RegisterResponseMessage,
    RegistrationErrorData, RegistrationErrorReason, RegistrationResult, Vault, decode_response,
};
pub use session::{
    EncryptedPayload, PairingCode, PairingSecret, RequestId, ResponsePublicKey, ResponseSecretKey,
    TransportError, TransportKey,
};

/// The largest encoded request (WIP-109 §3.5).
const MAX_REQUEST_SIZE: usize = 4 * 1024;

/// The largest encoded response: a full transfer plus 4 KiB for the other fields (WIP-109 §3.5).
const MAX_RESPONSE_SIZE: usize = MAX_TRANSFER_SIZE + 4 * 1024;

#[cfg(test)]
mod vectors;
