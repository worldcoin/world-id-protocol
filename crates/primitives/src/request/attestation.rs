//! Attestations that accompany the proof of a response item.

use alloy_primitives::Bytes;
use serde::{Deserialize, Serialize};

/// Evidence from an independent check of the statement a response item's proof makes.
///
/// `data` is passed along, not interpreted. An entry of an unknown `kind` survives a round trip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    /// The method that produced the attestation. `type` on the wire.
    #[serde(rename = "type")]
    pub kind: String,
    /// The evidence: a `0x`-prefixed hex string in human-readable formats, a byte string in CBOR.
    #[serde(with = "prefixed_hex")]
    pub data: Bytes,
}

impl Attestation {
    /// An AWS Nitro enclave's signature over a statement it verified with ProveKit.
    pub const NITRO_PROVEKIT_V1: &'static str = "nitro-provekit-v1";
}

mod prefixed_hex {
    use crate::serde_utils::cbor::deserialize_byte_string;
    use alloy_primitives::Bytes;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(data: &Bytes, serializer: S) -> Result<S::Ok, S::Error> {
        if !serializer.is_human_readable() {
            return data.serialize(serializer);
        }
        serializer.serialize_str(&format!("0x{}", hex::encode(data)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Bytes, D::Error> {
        if !deserializer.is_human_readable() {
            return deserialize_byte_string(deserializer).map(Bytes::from);
        }
        let text = String::deserialize(deserializer)?;
        let digits = text
            .strip_prefix("0x")
            .ok_or_else(|| D::Error::custom("attestation data must start with 0x"))?;
        hex::decode(digits)
            .map(Bytes::from)
            .map_err(|err| D::Error::custom(format!("attestation data is not hex: {err}")))
    }
}
