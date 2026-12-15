//! The wire encoding of a ProveKit [`WhirR1CSProof`], for `#[serde(with = "...")]`.
//!
//! [`to_bytes`] writes `narg_string length (u32, little-endian) || narg_string || hints`. Serde
//! writes those bytes as one standard base64 string in human-readable formats such as JSON, and
//! as a byte string in binary formats such as CBOR. It also reads the previous encoding, an object
//! with a `narg_string` and a `hints` field, so that verifiers can upgrade before provers.
//! Decoding needs a self-describing format.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use provekit_common::WhirR1CSProof;
use serde::{
    Deserialize, Deserializer, Serializer,
    de::{
        self, MapAccess, Visitor,
        value::{MapAccessDeserializer, MapDeserializer},
    },
};

const LEN_PREFIX: usize = size_of::<u32>();

/// Bytes that are not a proof encoded by [`to_bytes`].
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum ProveKitProofDecodeError {
    /// The input is shorter than the length prefix.
    #[error("the encoded proof is {0} bytes, shorter than its {LEN_PREFIX}-byte length prefix")]
    MissingLength(usize),
    /// The length prefix declares more bytes than follow it.
    #[error("the encoded proof declares a {declared}-byte narg string but has {available} bytes")]
    NargStringTooLong {
        /// The narg string length in the prefix.
        declared: usize,
        /// The bytes after the prefix.
        available: usize,
    },
}

/// Encodes a proof as `narg_string length (u32, little-endian) || narg_string || hints`.
///
/// # Panics
///
/// Panics if the narg string is 4 GiB or longer, which no World ID proof comes close to.
#[must_use]
pub fn to_bytes(proof: &WhirR1CSProof) -> Vec<u8> {
    let WhirR1CSProof {
        narg_string, hints, ..
    } = proof;
    let narg_len = u32::try_from(narg_string.len()).expect("narg string shorter than 4 GiB");
    let mut bytes = Vec::with_capacity(LEN_PREFIX + narg_string.len() + hints.len());
    bytes.extend_from_slice(&narg_len.to_le_bytes());
    bytes.extend_from_slice(narg_string);
    bytes.extend_from_slice(hints);
    bytes
}

/// Decodes a proof encoded by [`to_bytes`].
///
/// # Errors
///
/// Returns a [`ProveKitProofDecodeError`] if the bytes are shorter than the length prefix, or than
/// the narg string length it declares.
pub fn from_bytes(bytes: &[u8]) -> Result<WhirR1CSProof, ProveKitProofDecodeError> {
    let (prefix, rest) = bytes
        .split_first_chunk::<LEN_PREFIX>()
        .ok_or(ProveKitProofDecodeError::MissingLength(bytes.len()))?;
    let declared = u32::from_le_bytes(*prefix) as usize;
    if declared > rest.len() {
        return Err(ProveKitProofDecodeError::NargStringTooLong {
            declared,
            available: rest.len(),
        });
    }
    let (narg_string, hints) = rest.split_at(declared);
    Ok(whir_proof(narg_string.to_vec(), hints.to_vec()))
}

/// Builds a [`WhirR1CSProof`] without a struct literal, because the struct only has its `pattern`
/// field when provekit-common is built with debug assertions, which consumers may turn off.
fn whir_proof(narg_string: Vec<u8>, hints: Vec<u8>) -> WhirR1CSProof {
    let empty = MapDeserializer::<_, de::value::Error>::new(
        [("narg_string", ""), ("hints", "")].into_iter(),
    );
    let mut proof = WhirR1CSProof::deserialize(empty).expect("empty fields decode");
    proof.narg_string = narg_string;
    proof.hints = hints;
    proof
}

/// Serializes a proof as [`to_bytes`], in base64 for human-readable formats.
///
/// # Errors
///
/// Returns the serializer's error.
pub fn serialize<S: Serializer>(proof: &WhirR1CSProof, serializer: S) -> Result<S::Ok, S::Error> {
    let bytes = to_bytes(proof);
    if serializer.is_human_readable() {
        serializer.serialize_str(&STANDARD.encode(bytes))
    } else {
        serializer.serialize_bytes(&bytes)
    }
}

/// Deserializes a proof written by [`serialize`] or in the previous object encoding.
///
/// # Errors
///
/// Returns an error for anything else, including malformed base64 or bytes.
pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<WhirR1CSProof, D::Error> {
    deserializer.deserialize_any(ProofVisitor)
}

struct ProofVisitor;

impl<'de> Visitor<'de> for ProofVisitor {
    type Value = WhirR1CSProof;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a ProveKit proof as base64, bytes or a narg_string and hints object")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<WhirR1CSProof, E> {
        let bytes = STANDARD.decode(value).map_err(E::custom)?;
        from_bytes(&bytes).map_err(E::custom)
    }

    fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<WhirR1CSProof, E> {
        from_bytes(value).map_err(E::custom)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<WhirR1CSProof, A::Error> {
        WhirR1CSProof::deserialize(MapAccessDeserializer::new(map))
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Wrapper(#[serde(with = "super")] WhirR1CSProof);

    fn proof(narg_string: &[u8], hints: &[u8]) -> WhirR1CSProof {
        whir_proof(narg_string.to_vec(), hints.to_vec())
    }

    fn parts(proof: &WhirR1CSProof) -> (&[u8], &[u8]) {
        (&proof.narg_string, &proof.hints)
    }

    fn cbor<T: Serialize>(value: &T) -> Vec<u8> {
        let mut encoded = Vec::new();
        ciborium::into_writer(value, &mut encoded).unwrap();
        encoded
    }

    #[test]
    fn test_bytes_round_trip() {
        let bytes = to_bytes(&proof(&[1, 2, 3], &[4, 5]));
        assert_eq!(bytes, [3, 0, 0, 0, 1, 2, 3, 4, 5]);
        for (narg_string, hints) in [(&[][..], &[][..]), (&[1], &[]), (&[], &[2, 3])] {
            let decoded = from_bytes(&to_bytes(&proof(narg_string, hints))).unwrap();
            assert_eq!(parts(&decoded), (narg_string, hints));
        }
    }

    #[test]
    fn test_json_is_one_base64_string() {
        let original = proof(&[1, 2, 3], &[0xff; 4]);
        let json = serde_json::to_string(&Wrapper(original.clone())).unwrap();
        assert_eq!(json, r#""AwAAAAECA/////8=""#);
        // Some JSON encoders escape `/`, which then reaches the visitor as an owned string.
        for json in [json.clone(), json.replace('/', "\\/")] {
            let Wrapper(decoded) = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, original, "{json}");
        }
    }

    #[test]
    fn test_cbor_round_trip_at_proof_size() {
        let original = proof(&[7; 17_024], &[8; 268_360]);
        let encoded = cbor(&Wrapper(original.clone()));
        // A CBOR byte string of this length has a 5-byte header.
        assert_eq!(encoded.len(), to_bytes(&original).len() + 5);
        let Wrapper(decoded) = ciborium::from_reader(encoded.as_slice()).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_reads_the_previous_encoding() {
        let original = proof(&[1, 2, 3], &[4, 5]);
        let json = serde_json::json!({ "narg_string": "AQID", "hints": "BAU=" });
        let Wrapper(decoded) = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, original);

        // Old clients send each field as a CBOR byte string of the full proof size.
        let original = proof(&[7; 17_024], &[8; 268_360]);
        let Wrapper(decoded) = ciborium::from_reader(cbor(&original).as_slice()).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_rejects_malformed_input() {
        assert_eq!(
            from_bytes(&[3, 0, 0]).unwrap_err(),
            ProveKitProofDecodeError::MissingLength(3)
        );
        assert_eq!(
            from_bytes(&[3, 0, 0, 0, 1, 2]).unwrap_err(),
            ProveKitProofDecodeError::NargStringTooLong {
                declared: 3,
                available: 2
            }
        );
        for json in [
            r#""not base64!""#,
            r#""AwAA""#,
            r#"{"narg_string":"AQID"}"#,
            "null",
            "[1, 2]",
        ] {
            assert!(
                serde_json::from_str::<Wrapper>(json).is_err(),
                "accepted {json}"
            );
        }
    }
}
