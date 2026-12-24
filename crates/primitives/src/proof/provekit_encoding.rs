//! The wire encoding of a ProveKit [`WhirR1CSProof`], for `#[serde(with = "...")]`.
//!
//! Binary formats such as CBOR carry the proof's own serde form, a map of two byte strings.
//! Human-readable formats such as JSON carry `prvk1_` followed by the unpadded base64url of that
//! CBOR. Neither includes public inputs: verifiers check the proof against their own statement.
//! JSON decoding also reads the previous `{narg_string, hints}` object, so that verifiers can
//! upgrade before provers.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use provekit_common::WhirR1CSProof;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, MapAccess, Visitor, value::MapAccessDeserializer},
    ser,
};

/// The prefix of the string that human-readable formats carry; it versions the encoding.
pub(crate) const JSON_PREFIX: &str = "prvk1_";

/// Serializes a proof, as a `prvk1_` string in human-readable formats.
///
/// # Errors
///
/// Returns the serializer's error.
pub fn serialize<S: Serializer>(proof: &WhirR1CSProof, serializer: S) -> Result<S::Ok, S::Error> {
    if !serializer.is_human_readable() {
        return proof.serialize(serializer);
    }
    let mut cbor = Vec::new();
    ciborium::into_writer(proof, &mut cbor).map_err(ser::Error::custom)?;
    let mut encoded = String::from(JSON_PREFIX);
    URL_SAFE_NO_PAD.encode_string(cbor, &mut encoded);
    serializer.serialize_str(&encoded)
}

/// Deserializes a proof written by [`serialize`], or the previous JSON object.
///
/// # Errors
///
/// Returns an error for anything else, including a missing prefix or malformed base64 or CBOR.
pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<WhirR1CSProof, D::Error> {
    if deserializer.is_human_readable() {
        deserializer.deserialize_any(JsonProofVisitor)
    } else {
        WhirR1CSProof::deserialize(deserializer)
    }
}

struct JsonProofVisitor;

impl<'de> Visitor<'de> for JsonProofVisitor {
    type Value = WhirR1CSProof;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        write!(
            formatter,
            "a {JSON_PREFIX} string or a narg_string and hints object"
        )
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<WhirR1CSProof, E> {
        let encoded = value.strip_prefix(JSON_PREFIX).ok_or_else(|| {
            E::custom(format_args!("the proof does not start with {JSON_PREFIX}"))
        })?;
        let cbor = URL_SAFE_NO_PAD.decode(encoded).map_err(E::custom)?;
        ciborium::from_reader(cbor.as_slice()).map_err(E::custom)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<WhirR1CSProof, A::Error> {
        WhirR1CSProof::deserialize(MapAccessDeserializer::new(map))
    }
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;

    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Wrapper(#[serde(with = "super")] WhirR1CSProof);

    /// Builds a proof through its own serde, since its fields differ with debug assertions.
    fn proof(narg_string: &[u8], hints: &[u8]) -> WhirR1CSProof {
        let fields = json!({
            "narg_string": STANDARD.encode(narg_string),
            "hints": STANDARD.encode(hints),
        });
        serde_json::from_value(fields).unwrap()
    }

    fn cbor<T: Serialize>(value: &T) -> Vec<u8> {
        let mut encoded = Vec::new();
        ciborium::into_writer(value, &mut encoded).unwrap();
        encoded
    }

    #[test]
    fn test_json_is_one_prefixed_base64url_string() {
        let original = proof(&[1, 2, 3], &[0xff; 4]);
        let json = serde_json::to_string(&Wrapper(original.clone())).unwrap();
        let expected = format!("prvk1_{}", URL_SAFE_NO_PAD.encode(cbor(&original)));
        assert_eq!(json, format!("\"{expected}\""));
        assert!(!expected.contains(['+', '/', '=']), "{expected}");
        let Wrapper(decoded) = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, original);
        let Wrapper(decoded) = serde_json::from_value(json!(expected)).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_cbor_is_the_proof_serde_form_at_proof_size() {
        let original = proof(&[7; 17_024], &[8; 268_360]);
        let encoded = cbor(&Wrapper(original.clone()));
        assert_eq!(encoded, cbor(&original));
        let Wrapper(decoded) = ciborium::from_reader(encoded.as_slice()).unwrap();
        assert_eq!(decoded, original);

        let json = serde_json::to_string(&Wrapper(original.clone())).unwrap();
        let Wrapper(decoded) = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_reads_the_previous_json_object() {
        let json = json!({ "narg_string": "AQID", "hints": "BAU=" });
        let Wrapper(decoded) = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, proof(&[1, 2, 3], &[4, 5]));
    }

    #[test]
    fn test_rejects_malformed_input() {
        let valid = URL_SAFE_NO_PAD.encode(cbor(&proof(&[1, 2, 3], &[4, 5])));
        let truncated = &valid[..valid.len() - 4];
        for json in [
            format!("\"{valid}\""),
            format!("\"prvk2_{valid}\""),
            format!("\"prvk1_{truncated}\""),
            r#""prvk1_not base64!""#.to_owned(),
            r#""prvk1_AQID""#.to_owned(),
            r#"{"narg_string":"AQID"}"#.to_owned(),
            "null".to_owned(),
            "[1, 2]".to_owned(),
        ] {
            assert!(
                serde_json::from_str::<Wrapper>(&json).is_err(),
                "accepted {json}"
            );
        }
    }
}
