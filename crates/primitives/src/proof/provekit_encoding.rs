//! The wire encoding of a ProveKit [`WhirR1CSProof`], for `#[serde(with = "...")]`.
//!
//! [`to_bytes`] writes `version (0x01) || narg_string length (u32, little-endian) || narg_string ||
//! hints`. Serde writes those bytes as one `prvk1_`-prefixed standard base64 string in
//! human-readable formats such as JSON, and as a byte string in binary formats such as CBOR. It also reads the previous encoding, an object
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

/// The version byte that starts [`to_bytes`].
const ENCODING_VERSION: u8 = 1;
/// The prefix of the base64 string that human-readable formats carry.
const JSON_PREFIX: &str = "prvk1_";

/// The version byte and the narg string length.
const HEADER: usize = 1 + size_of::<u32>();

/// Bytes that are not a proof encoded by [`to_bytes`].
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum ProveKitProofDecodeError {
    /// The input is shorter than the header.
    #[error("the encoded proof is {0} bytes, shorter than its {HEADER}-byte header")]
    MissingHeader(usize),
    /// The version byte is not 1.
    #[error("unsupported proof encoding version {0}, expected {ENCODING_VERSION}")]
    UnsupportedVersion(u8),
    /// The length prefix declares more bytes than follow it.
    #[error("the encoded proof declares a {declared}-byte narg string but has {available} bytes")]
    NargStringTooLong {
        /// The narg string length in the prefix.
        declared: usize,
        /// The bytes after the header.
        available: usize,
    },
}

/// Serializes a proof as [`to_bytes`], in `prvk1_`-prefixed base64 for human-readable formats.
///
/// # Errors
///
/// Returns the serializer's error.
pub fn serialize<S: Serializer>(proof: &WhirR1CSProof, serializer: S) -> Result<S::Ok, S::Error> {
    let bytes = to_bytes(proof);
    if serializer.is_human_readable() {
        let mut encoded = String::from(JSON_PREFIX);
        STANDARD.encode_string(bytes, &mut encoded);
        serializer.serialize_str(&encoded)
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
        write!(
            formatter,
            "a ProveKit proof as a {JSON_PREFIX} string, bytes or a narg_string and hints object"
        )
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<WhirR1CSProof, E> {
        let encoded = value.strip_prefix(JSON_PREFIX).ok_or_else(|| {
            E::custom(format_args!("the proof does not start with {JSON_PREFIX}"))
        })?;
        let bytes = STANDARD.decode(encoded).map_err(E::custom)?;
        from_bytes(&bytes).map_err(E::custom)
    }

    fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<WhirR1CSProof, E> {
        from_bytes(value).map_err(E::custom)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<WhirR1CSProof, A::Error> {
        WhirR1CSProof::deserialize(MapAccessDeserializer::new(map))
    }
}

/// Encodes a proof as
/// `version (0x01) || narg_string length (u32, little-endian) || narg_string || hints`.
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
    let mut bytes = Vec::with_capacity(HEADER + narg_string.len() + hints.len());
    bytes.push(ENCODING_VERSION);
    bytes.extend_from_slice(&narg_len.to_le_bytes());
    bytes.extend_from_slice(narg_string);
    bytes.extend_from_slice(hints);
    bytes
}

/// Decodes a proof encoded by [`to_bytes`].
///
/// # Errors
///
/// Returns a [`ProveKitProofDecodeError`] if the bytes are shorter than the header, have another
/// version, or are shorter than the narg string length they declare.
pub fn from_bytes(bytes: &[u8]) -> Result<WhirR1CSProof, ProveKitProofDecodeError> {
    let ([version, len @ ..], rest) = bytes
        .split_first_chunk::<HEADER>()
        .ok_or(ProveKitProofDecodeError::MissingHeader(bytes.len()))?;
    if *version != ENCODING_VERSION {
        return Err(ProveKitProofDecodeError::UnsupportedVersion(*version));
    }
    let declared = u32::from_le_bytes(*len) as usize;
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
        assert_eq!(bytes, [1, 3, 0, 0, 0, 1, 2, 3, 4, 5]);
        for (narg_string, hints) in [(&[][..], &[][..]), (&[1], &[]), (&[], &[2, 3])] {
            let decoded = from_bytes(&to_bytes(&proof(narg_string, hints))).unwrap();
            assert_eq!(parts(&decoded), (narg_string, hints));
        }
    }

    #[test]
    fn test_json_is_one_base64_string() {
        let original = proof(&[1, 2, 3], &[0xff; 4]);
        let json = serde_json::to_string(&Wrapper(original.clone())).unwrap();
        assert_eq!(json, r#""prvk1_AQMAAAABAgP/////""#);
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
            from_bytes(&[1, 3, 0, 0]).unwrap_err(),
            ProveKitProofDecodeError::MissingHeader(4)
        );
        assert_eq!(
            from_bytes(&[2, 0, 0, 0, 0]).unwrap_err(),
            ProveKitProofDecodeError::UnsupportedVersion(2)
        );
        assert_eq!(
            from_bytes(&[1, 3, 0, 0, 0, 1, 2]).unwrap_err(),
            ProveKitProofDecodeError::NargStringTooLong {
                declared: 3,
                available: 2
            }
        );
        for json in [
            // The bytes of a valid proof, without the prefix or under another one.
            r#""AQMAAAABAgMEBQ==""#,
            r#""prvk2_AQMAAAABAgMEBQ==""#,
            r#""prvk1_not base64!""#,
            r#""prvk1_AQMAAA==""#,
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
