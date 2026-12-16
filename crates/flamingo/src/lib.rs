#![doc = include_str!("../README.md")]

use sha2::{Digest as _, Sha256};
use world_id_primitives::{DomainSeparator, FieldElement, poseidon};

pub mod engine_provider;
pub mod pipeline_type;
pub mod release_manifest;
pub mod request;
pub mod response;
mod token;

pub use engine_provider::{EngineProviderMetadata, ReleaseStatus};
pub use pipeline_type::{MAX_TYPE_BYTES, PipelineType, TypeError};
pub use release_manifest::{MAX_PIPELINE_INPUTS, ManifestError, ReleaseManifest, ResponseSlots};
pub use request::{AatInputs, Payload, PayloadCommitments, Request, RequestError};
pub use response::{PADDED_RESPONSE_BYTES, Response, ResponseError};
pub use token::{
    AatFlags, EAT_PROFILE, FlamingoAatClaims, FlamingoClaims, FlamingoToken, TokenError,
};

/// Version of the request map.
pub const REQUEST_VERSION: u64 = 1;
/// Maximum age of an attestation document at verification, in seconds.
pub const MAX_ATTESTATION_AGE: u64 = 10_800;
/// Maximum time from the Verifier's time to a request's `expires_at`, in seconds.
pub const MAX_REQUEST_LIFETIME: u64 = 600;
/// Maximum `debug_report` size, in bytes.
pub const MAX_DEBUG_REPORT: usize = 65_536;
/// Domain of the request channel.
pub const CHANNEL_DOMAIN: &[u8] = b"WORLD-ID/WIP-201/CHANNEL";
/// Domain of the channel key commitment, including the trailing `0x00`.
pub const CHANNEL_KEY_DOMAIN: &[u8] = b"WORLD-ID/WIP-201/CHANNEL-KEY\0";

/// Maximum committed roles of a type, one per `entry_hash_k` claim of a Flamingo Token.
pub const MAX_COMMITTED: usize = 4;
/// Domain of [`pipeline_type_hash`], including the trailing `0x00`.
pub const TYPE_DOMAIN: &[u8] = b"WORLD-ID/WIP-201/TYPE\0";

/// Separates the signed digest of a Flamingo Token, over its 14 claims.
pub const DS_TOKEN: DomainSeparator<14> = DomainSeparator::new(b"WORLD-ID/WIP-201/TOKEN");
/// Separates [`engine_config_hash`].
pub const DS_ENGINE: DomainSeparator<2> = DomainSeparator::new(b"WORLD-ID/WIP-201/ENGINE");

/// `EngineError` code `engine_timeout`: the Engine did not finish by the last response slot.
pub const ENGINE_TIMEOUT: u16 = 0x0000;
/// `EngineError` code `unlisted_error`: the Engine returned a code its release does not list.
pub const UNLISTED_ERROR: u16 = 0xFFFF;

/// A `VerifierError` code: the Verifier refused the request before the Engine call
/// (WIP-201 §4.5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum VerifierErrorCode {
    /// The request does not meet the request formats or does not fit the loaded release.
    MalformedRequest = 0x0001,
    /// The request's `expires_at` has passed.
    Expired = 0x0002,
    /// The request was seen before.
    Replay = 0x0003,
    /// As WIP-107 §4.7 defines.
    BillingNullifierRequired = 0x0004,
    /// As WIP-107 §4.7 defines.
    BillingUnregistered = 0x0005,
}

impl VerifierErrorCode {
    /// The code for `code`, if it is one.
    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            0x0001 => Self::MalformedRequest,
            0x0002 => Self::Expired,
            0x0003 => Self::Replay,
            0x0004 => Self::BillingNullifierRequired,
            0x0005 => Self::BillingUnregistered,
            _ => return None,
        })
    }

    /// The `uint16` on the wire.
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }
}

/// `SHA-256(CHANNEL_KEY_DOMAIN || channel_key)`, the channel attestation's `public_key` value
/// (WIP-201 §4.5.2).
#[must_use]
pub fn channel_key_commitment(channel_key: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(CHANNEL_KEY_DOMAIN)
        .chain_update(channel_key)
        .finalize()
        .into()
}

/// `pipeline_type = R(SHA-256(TYPE_DOMAIN || type))`, the hash of a pipeline's type string.
#[must_use]
pub fn pipeline_type_hash(type_string: &str) -> FieldElement {
    let digest = Sha256::new()
        .chain_update(TYPE_DOMAIN)
        .chain_update(type_string)
        .finalize();
    FieldElement::from_digest(&digest.into())
}

/// `engine_config_hash = H_3(DS_ENGINE; R(release_hash), pipeline_id)`, the value RPs allowlist.
#[must_use]
pub fn engine_config_hash(release_hash: &[u8; 32], pipeline_id: u16) -> FieldElement {
    poseidon::hash(
        DS_ENGINE,
        [
            FieldElement::from_digest(release_hash),
            u64::from(pipeline_id).into(),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_key_commitment_includes_domain() {
        let key = b"channel-key";
        let expected: [u8; 32] = Sha256::new()
            .chain_update(b"WORLD-ID/WIP-201/CHANNEL-KEY\0")
            .chain_update(key)
            .finalize()
            .into();
        assert_eq!(channel_key_commitment(key), expected);
        assert_ne!(channel_key_commitment(key), Sha256::digest(key).as_slice());
    }

    #[test]
    fn verifier_error_codes_round_trip() {
        for code in 0x0001..=0x0005 {
            assert_eq!(VerifierErrorCode::from_code(code).unwrap().code(), code);
        }
        for code in [0x0000, 0x0006, 0xFFFF] {
            assert_eq!(VerifierErrorCode::from_code(code), None);
        }
    }
}
