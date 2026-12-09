//! Attestations that accompany the proof of a response item.

use alloy_primitives::Bytes;
use serde::{Deserialize, Serialize};

/// Evidence from an independent check of the statement a response item's proof makes, carried
/// in [`ResponseItem::attestations`](super::ResponseItem::attestations).
///
/// An attestation is passed along, not interpreted: `data` means something only to the verifier
/// of its `kind`. `kind` is a plain string so that an entry of a kind this version does not know
/// survives being parsed and written again.
///
/// Parsing keeps the bytes of `data`, not their spelling. An entry is written back with
/// lowercase hex digits and without any key other than `type` and `data`.
///
/// # Examples
///
/// ```
/// use world_id_primitives::request::Attestation;
///
/// let attestation: Attestation =
///     serde_json::from_str(r#"{"type": "nitro-provekit-v1", "data": "0xc0ffee"}"#).unwrap();
///
/// assert_eq!(attestation.kind, Attestation::NITRO_PROVEKIT_V1);
/// assert_eq!(attestation.data.as_ref(), [0xc0, 0xff, 0xee]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    /// The method that produced the attestation, such as [`Self::NITRO_PROVEKIT_V1`]. It is
    /// `type` on the wire.
    #[serde(rename = "type")]
    pub kind: String,
    /// The evidence, in an encoding only the verifier of `kind` defines.
    ///
    /// In a human-readable format it is a `0x`-prefixed hex string, and anything else is
    /// rejected, including hex without the prefix. In CBOR it is a byte string, and anything
    /// else is rejected, including an array of integers.
    #[serde(with = "prefixed_hex")]
    pub data: Bytes,
}

impl Attestation {
    /// The `kind` of an AWS Nitro enclave's signature over a statement it verified with
    /// ProveKit.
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
