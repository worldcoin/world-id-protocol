//! Wire types of finished World ID proofs.
//!
//! Each type holds a proof and the public inputs the prover chooses, such as the
//! `WorldIDRegistry` root it proves against. The verifier supplies every other public input
//! from its own request, never from the proof.

pub mod provekit_encoding;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ruint::aliases::U256;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

use crate::{
    EdDSAPublicKey, FieldElement, PrimitiveError,
    authenticator_assertion::AatPublicValues,
    credential::{deserialize_public_key, serialize_public_key},
};

/// Encoded Groth16 World ID Proof; see [`ProveKitNullifierProof`] for the ProveKit counterpart.
///
/// Internally, the first 4 elements are a compressed Groth16 proof
/// [a (G1), b (G2), b (G2), c (G1)]. Proofs also require the root hash of the Merkle tree
/// in the `WorldIDRegistry` as a public input. To simplify transmission, that root is encoded as the last element
/// with the proof.
///
/// The `WorldIDVerifier.sol` contract handles the decoding and verification.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ZeroKnowledgeProof {
    /// Array of 5 U256 values: first 4 are compressed Groth16 proof, last is Merkle root.
    inner: [U256; 5],
}

impl ZeroKnowledgeProof {
    /// Outputs the proof as a Solidity-friendly representation.
    #[must_use]
    pub const fn as_ethereum_representation(&self) -> [U256; 5] {
        self.inner
    }

    /// Initializes a proof from an encoded Solidity-friendly representation.
    #[must_use]
    pub const fn from_ethereum_representation(value: [U256; 5]) -> Self {
        Self { inner: value }
    }

    /// Converts the proof to compressed bytes (160 bytes total: 5 × 32 bytes).
    #[must_use]
    pub fn to_compressed_bytes(&self) -> Vec<u8> {
        self.inner
            .iter()
            .flat_map(U256::to_be_bytes::<32>)
            .collect()
    }

    /// Constructs a proof from compressed bytes (must be exactly 160 bytes).
    ///
    /// # Errors
    /// Returns an error if the input is not exactly 160 bytes or if bytes cannot be parsed.
    pub fn from_compressed_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 160 {
            return Err(format!(
                "Invalid length: expected 160 bytes, got {}",
                bytes.len()
            ));
        }

        let mut inner = [U256::ZERO; 5];
        for (i, chunk) in bytes.as_chunks::<32>().0.iter().enumerate() {
            inner[i] = U256::from_be_bytes(*chunk);
        }

        Ok(Self { inner })
    }
}

impl Serialize for ZeroKnowledgeProof {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let bytes = self.to_compressed_bytes();
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            serializer.serialize_bytes(&bytes)
        }
    }
}

impl<'de> Deserialize<'de> for ZeroKnowledgeProof {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes = if deserializer.is_human_readable() {
            let hex_str = String::deserialize(deserializer)?;
            hex::decode(hex_str).map_err(D::Error::custom)?
        } else {
            Vec::deserialize(deserializer)?
        };

        Self::from_compressed_bytes(&bytes).map_err(D::Error::custom)
    }
}

impl From<ZeroKnowledgeProof> for [U256; 5] {
    fn from(value: ZeroKnowledgeProof) -> Self {
        value.inner
    }
}

/// A WIP-103 Ownership Proof.
///
/// Contains the ZKP and the Merkle root public input that the verifier
/// doesn't initially provide.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OwnershipProof {
    /// The WHIR R1CS proof from ProveKit.
    #[serde(with = "crate::proof::provekit_encoding")]
    pub proof: provekit_common::WhirR1CSProof,
    /// Merkle tree root used for inclusion within the circuit.
    pub merkle_root: FieldElement,
}

/// A Uniqueness or Session proof made with the Noir OPRF Nullifier circuit and ProveKit.
///
/// Like [`ZeroKnowledgeProof`], it carries the `WorldIDRegistry` root it proves against. The
/// verifier supplies every other public input from its request and the response item.
///
/// It uses the ProveKit proof encoding with a Merkle root of WIP-100 §3.7.3: CBOR carries a map
/// of `narg_string`, `hints` and `merkle_root`, and JSON a `prvk1_` string over that map.
#[derive(Debug, Clone, PartialEq)]
pub struct ProveKitNullifierProof {
    /// The WHIR R1CS proof from ProveKit.
    pub proof: provekit_common::WhirR1CSProof,
    /// Merkle tree root used for inclusion within the circuit.
    pub merkle_root: FieldElement,
}

impl ProveKitNullifierProof {
    /// The `prvk1_` string of WIP-100 §3.7.3, which JSON and a `provekit` proof envelope carry.
    ///
    /// # Errors
    /// Returns [`PrimitiveError::Serialization`] if the CBOR map cannot be written.
    pub fn encode(&self) -> Result<String, PrimitiveError> {
        let wire = RootedProveKitProofRef {
            narg_string: Bytes(&self.proof.narg_string),
            hints: Bytes(&self.proof.hints),
            merkle_root: &self.merkle_root,
        };
        let mut cbor = Vec::new();
        ciborium::into_writer(&wire, &mut cbor)
            .map_err(|err| PrimitiveError::Serialization(err.to_string()))?;
        let mut encoded = String::from(provekit_encoding::JSON_PREFIX);
        URL_SAFE_NO_PAD.encode_string(cbor, &mut encoded);
        Ok(encoded)
    }

    /// Reads the `prvk1_` string [`Self::encode`] writes.
    ///
    /// # Errors
    /// Returns [`PrimitiveError::Deserialization`] for a missing prefix, malformed base64url or
    /// CBOR, a map with other keys than the three, and a root outside the field.
    pub fn decode(encoded: &str) -> Result<Self, PrimitiveError> {
        let encoded = encoded
            .strip_prefix(provekit_encoding::JSON_PREFIX)
            .ok_or_else(|| {
                PrimitiveError::Deserialization(format!(
                    "the proof does not start with {}",
                    provekit_encoding::JSON_PREFIX
                ))
            })?;
        let cbor = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|err| PrimitiveError::Deserialization(err.to_string()))?;
        let mut rest = cbor.as_slice();
        let wire: RootedProveKitProof = ciborium::from_reader(&mut rest)
            .map_err(|err| PrimitiveError::Deserialization(err.to_string()))?;
        if !rest.is_empty() {
            return Err(PrimitiveError::Deserialization(
                "bytes follow the proof's CBOR map".to_string(),
            ));
        }
        wire.try_into()
    }
}

impl Serialize for ProveKitNullifierProof {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            let encoded = self.encode().map_err(serde::ser::Error::custom)?;
            return serializer.serialize_str(&encoded);
        }
        RootedProveKitProofRef {
            narg_string: Bytes(&self.proof.narg_string),
            hints: Bytes(&self.proof.hints),
            merkle_root: &self.merkle_root,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ProveKitNullifierProof {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let encoded = String::deserialize(deserializer)?;
            return Self::decode(&encoded).map_err(D::Error::custom);
        }
        RootedProveKitProof::deserialize(deserializer)?
            .try_into()
            .map_err(D::Error::custom)
    }
}

impl TryFrom<RootedProveKitProof> for ProveKitNullifierProof {
    type Error = PrimitiveError;

    fn try_from(wire: RootedProveKitProof) -> Result<Self, Self::Error> {
        let merkle_root: [u8; 32] = wire.merkle_root.0.try_into().map_err(|_| {
            PrimitiveError::Deserialization("the Merkle root is not 32 bytes".to_string())
        })?;
        Ok(Self {
            proof: provekit_common::WhirR1CSProof {
                narg_string: wire.narg_string.0,
                hints: wire.hints.0,
                #[cfg(debug_assertions)]
                pattern: Vec::new(),
            },
            merkle_root: FieldElement::from_be_bytes(&merkle_root)?,
        })
    }
}

/// The CBOR map of a [`ProveKitNullifierProof`], written from a borrowed proof.
#[derive(Serialize)]
struct RootedProveKitProofRef<'a> {
    narg_string: Bytes<'a>,
    hints: Bytes<'a>,
    merkle_root: &'a FieldElement,
}

/// The CBOR map of a [`ProveKitNullifierProof`], as read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootedProveKitProof {
    narg_string: ByteString,
    hints: ByteString,
    merkle_root: ByteString,
}

/// Bytes read from a CBOR byte string only, never from an array of integers.
struct ByteString(Vec<u8>);

impl<'de> Deserialize<'de> for ByteString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ByteStringVisitor;

        impl serde::de::Visitor<'_> for ByteStringVisitor {
            type Value = ByteString;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a byte string")
            }

            fn visit_bytes<E>(self, bytes: &[u8]) -> Result<Self::Value, E> {
                Ok(ByteString(bytes.to_vec()))
            }

            fn visit_byte_buf<E>(self, bytes: Vec<u8>) -> Result<Self::Value, E> {
                Ok(ByteString(bytes))
            }
        }

        deserializer.deserialize_byte_buf(ByteStringVisitor)
    }
}

/// Bytes written as a CBOR byte string rather than an array of integers.
struct Bytes<'a>(&'a [u8]);

impl Serialize for Bytes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

/// A WIP-202 Proof of Embedding Similarity.
///
/// The RP verifies it with its own `rp_id`, `nonce`, `challenge_hash`, `signal_hash`, Credential
/// policy and session (WIP-202 §4.9), and any live capture it received against
/// [`Self::disclosed_live_capture_hash`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbeddingSimilarityProof {
    /// The WHIR R1CS proof from ProveKit.
    #[serde(with = "crate::proof::provekit_encoding")]
    pub proof: provekit_common::WhirR1CSProof,
    /// The Flamingo Verifier's time when it signed the token, in Unix seconds.
    pub now: u32,
    /// `R(SHA-256)` of the live capture the Flamingo Verifier matched, if the RP requested it, or `0`.
    pub disclosed_live_capture_hash: FieldElement,
    /// The Flamingo Verifier's signing key, which the RP checks against its attestation.
    #[serde(serialize_with = "serialize_public_key")]
    #[serde(deserialize_with = "deserialize_public_key")]
    pub flamingo_verifier_key: EdDSAPublicKey,
    /// The Engine configuration that ran.
    pub engine_config_hash: FieldElement,
    /// The strictness level the pipeline ran at, which the RP checks is the one it requested.
    pub strictness: u8,
    /// The AAT values, if the Flamingo Verifier verified an AAT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aat: Option<AatPublicValues>,
    /// The root of the `WorldIDRegistry` tree the proof's inclusion is under.
    pub merkle_root: FieldElement,
    /// The Issuer's key, which the RP checks it trusts for the schema.
    #[serde(serialize_with = "serialize_public_key")]
    #[serde(deserialize_with = "deserialize_public_key")]
    pub cred_pk: EdDSAPublicKey,
}

#[cfg(test)]
mod tests {
    use ruint::uint;

    use super::*;

    #[test]
    fn test_encoding_round_trip() {
        let proof = ZeroKnowledgeProof::default();
        let compressed_bytes = proof.to_compressed_bytes();

        assert_eq!(compressed_bytes.len(), 160);

        let encoded = serde_json::to_string(&proof).unwrap();
        assert_eq!(
            encoded,
            "\"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\""
        );

        let proof_from = ZeroKnowledgeProof::from_compressed_bytes(&compressed_bytes).unwrap();

        assert_eq!(proof.inner, proof_from.inner);
    }

    #[test]
    fn test_json_deserialization() {
        let proof = ZeroKnowledgeProof::default();

        // Test roundtrip serialization
        let json_str = serde_json::to_string(&proof).unwrap();
        let deserialized_proof: ZeroKnowledgeProof = serde_json::from_str(&json_str).unwrap();

        // Verify the roundtrip preserved all values
        assert_eq!(proof.inner, deserialized_proof.inner);
    }

    #[test]
    fn test_from_ethereum_representation() {
        let values = [
            uint!(0x0000000000000000000000000000000000000000000000000000000000000001_U256),
            uint!(0x0000000000000000000000000000000000000000000000000000000000000002_U256),
            uint!(0x0000000000000000000000000000000000000000000000000000000000000003_U256),
            uint!(0x0000000000000000000000000000000000000000000000000000000000000004_U256),
            uint!(0x11d223ce7b91ac212f42cf50f0a3439ae3fcdba4ea32acb7f194d1051ed324c2_U256),
        ];

        let proof = ZeroKnowledgeProof::from_ethereum_representation(values);
        assert_eq!(proof.as_ethereum_representation(), values);

        // Test serialization roundtrip
        let bytes = proof.to_compressed_bytes();
        assert_eq!(bytes.len(), 160);

        let proof_from_bytes = ZeroKnowledgeProof::from_compressed_bytes(&bytes).unwrap();
        assert_eq!(proof.inner, proof_from_bytes.inner);
    }

    #[test]
    fn test_invalid_bytes_length() {
        let too_short = vec![0u8; 159];
        let result = ZeroKnowledgeProof::from_compressed_bytes(&too_short);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Invalid length"));

        let too_long = vec![0u8; 161];
        let result = ZeroKnowledgeProof::from_compressed_bytes(&too_long);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Invalid length"));
    }

    #[test]
    fn test_ownership_proof_json_roundtrip() {
        let whir_proof = provekit_common::WhirR1CSProof {
            narg_string: vec![1, 2, 3],
            hints: vec![4, 5],
            #[cfg(debug_assertions)]
            pattern: vec![],
        };
        let proof = OwnershipProof {
            proof: whir_proof,
            merkle_root: crate::FieldElement::from(999u64),
        };
        let json = serde_json::to_string(&proof).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&json).unwrap()["proof"],
            "prvk1_omtuYXJnX3N0cmluZ0MBAgNlaGludHNCBAU"
        );
        assert!(json.contains("merkle_root"));
        let decoded: OwnershipProof = serde_json::from_str(&json).unwrap();
        assert_eq!(proof, decoded);
    }

    /// A proof with a wrong (flipped) merkle root must not equal the original.
    ///
    /// This test simulates the data-level check that a verifier would perform:
    /// if the merkle root stored inside an [`OwnershipProof`] has been tampered
    /// with, the proof object is distinguishable from the original.
    #[test]
    fn test_ownership_proof_wrong_merkle_root_is_detected() {
        let whir_proof = provekit_common::WhirR1CSProof {
            narg_string: vec![10, 20, 30],
            hints: vec![],
            #[cfg(debug_assertions)]
            pattern: vec![],
        };
        let proof = OwnershipProof {
            proof: whir_proof.clone(),
            merkle_root: crate::FieldElement::from(12345u64),
        };

        // Construct a proof with a different merkle root (simulating tampering).
        let tampered = OwnershipProof {
            proof: whir_proof,
            merkle_root: crate::FieldElement::from(99999u64),
        };

        assert_ne!(
            proof.merkle_root, tampered.merkle_root,
            "a flipped merkle root must differ from the original"
        );
        assert_ne!(proof, tampered);
    }

    /// A proof with tampered proof bytes must not equal the original.
    ///
    /// This test simulates the data-level check that a verifier would perform:
    /// if the proof bytes inside an [`OwnershipProof`] have been tampered with,
    /// the proof object is distinguishable from the original.
    #[test]
    fn test_ownership_proof_tampered_bytes_is_detected() {
        let original_bytes = vec![0xde, 0xad, 0xbe, 0xef];
        let proof = OwnershipProof {
            proof: provekit_common::WhirR1CSProof {
                narg_string: original_bytes.clone(),
                hints: vec![],
                #[cfg(debug_assertions)]
                pattern: vec![],
            },
            merkle_root: crate::FieldElement::from(42u64),
        };

        // Flip the first byte to simulate proof tampering.
        let mut tampered_bytes = original_bytes;
        tampered_bytes[0] ^= 0xFF;

        let tampered = OwnershipProof {
            proof: provekit_common::WhirR1CSProof {
                narg_string: tampered_bytes,
                hints: vec![],
                #[cfg(debug_assertions)]
                pattern: vec![],
            },
            merkle_root: crate::FieldElement::from(42u64),
        };

        assert_ne!(
            proof.proof.narg_string, tampered.proof.narg_string,
            "tampered proof bytes must differ from the original"
        );
        assert_ne!(proof, tampered);
    }

    fn nullifier_proof() -> ProveKitNullifierProof {
        ProveKitNullifierProof {
            proof: provekit_common::WhirR1CSProof {
                narg_string: vec![1, 2, 3],
                hints: vec![0xff; 4],
                #[cfg(debug_assertions)]
                pattern: vec![],
            },
            merkle_root: FieldElement::from(42u64),
        }
    }

    fn cbor<T: Serialize>(value: &T) -> Vec<u8> {
        let mut encoded = Vec::new();
        ciborium::into_writer(value, &mut encoded).unwrap();
        encoded
    }

    fn rooted_map(entries: Vec<(&str, ciborium::Value)>) -> ciborium::Value {
        ciborium::Value::Map(
            entries
                .into_iter()
                .map(|(key, value)| (ciborium::Value::Text(key.to_owned()), value))
                .collect(),
        )
    }

    fn root_bytes(root: u64) -> ciborium::Value {
        ciborium::Value::Bytes(FieldElement::from(root).to_be_bytes().to_vec())
    }

    #[test]
    fn test_nullifier_proof_cbor_is_a_map_of_three_byte_strings() {
        let expected = rooted_map(vec![
            ("narg_string", ciborium::Value::Bytes(vec![1, 2, 3])),
            ("hints", ciborium::Value::Bytes(vec![0xff; 4])),
            ("merkle_root", root_bytes(42)),
        ]);

        let encoded = cbor(&nullifier_proof());

        assert_eq!(encoded, cbor(&expected));
        let decoded: ProveKitNullifierProof = ciborium::from_reader(encoded.as_slice()).unwrap();
        assert_eq!(decoded, nullifier_proof());
    }

    #[test]
    fn test_nullifier_proof_json_is_a_prvk1_string_over_the_cbor_map() {
        let proof = nullifier_proof();
        let expected = format!("prvk1_{}", URL_SAFE_NO_PAD.encode(cbor(&proof)));

        let json = serde_json::to_value(&proof).unwrap();

        assert_eq!(json, serde_json::Value::String(expected));
        let decoded: ProveKitNullifierProof = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, proof);
    }

    #[test_case::test_case(vec![
        ("narg_string", ciborium::Value::Bytes(vec![1])),
        ("hints", ciborium::Value::Bytes(vec![2])),
    ]; "no root")]
    #[test_case::test_case(vec![
        ("narg_string", ciborium::Value::Bytes(vec![1])),
        ("hints", ciborium::Value::Bytes(vec![2])),
        ("merkle_root", root_bytes(42)),
        ("nullifier", root_bytes(5)),
    ]; "extra key")]
    #[test_case::test_case(vec![
        ("narg_string", ciborium::Value::Bytes(vec![1])),
        ("hints", ciborium::Value::Bytes(vec![2])),
        ("merkle_root", ciborium::Value::Bytes(vec![42])),
    ]; "short root")]
    #[test_case::test_case(vec![
        ("narg_string", ciborium::Value::Bytes(vec![1])),
        ("hints", ciborium::Value::Bytes(vec![2])),
        ("merkle_root", ciborium::Value::Bytes(vec![0xff; 32])),
    ]; "root not in the field")]
    #[test_case::test_case(vec![
        ("narg_string", ciborium::Value::Array(vec![ciborium::Value::Integer(1.into())])),
        ("hints", ciborium::Value::Bytes(vec![2])),
        ("merkle_root", root_bytes(42)),
    ]; "proof bytes as an array of integers")]
    #[test_case::test_case(vec![
        ("narg_string", ciborium::Value::Bytes(vec![1])),
        ("hints", ciborium::Value::Bytes(vec![2])),
        ("merkle_root", ciborium::Value::Array(
            FieldElement::from(42u64)
                .to_be_bytes()
                .into_iter()
                .map(|byte| ciborium::Value::Integer(byte.into()))
                .collect(),
        )),
    ]; "root as an array of integers")]
    fn test_nullifier_proof_rejects_malformed_maps(entries: Vec<(&str, ciborium::Value)>) {
        let encoded = cbor(&rooted_map(entries));
        let json = format!("\"prvk1_{}\"", URL_SAFE_NO_PAD.encode(&encoded));

        assert!(ciborium::from_reader::<ProveKitNullifierProof, _>(encoded.as_slice()).is_err());
        assert!(serde_json::from_str::<ProveKitNullifierProof>(&json).is_err());
    }

    #[test]
    fn test_nullifier_proof_rejects_bytes_after_the_map() {
        let mut encoded = cbor(&nullifier_proof());
        encoded.push(0x00);
        let prvk1 = format!("prvk1_{}", URL_SAFE_NO_PAD.encode(&encoded));

        assert!(ProveKitNullifierProof::decode(&prvk1).is_err());
    }

    #[test]
    fn test_nullifier_proof_rejects_other_json() {
        let valid = URL_SAFE_NO_PAD.encode(cbor(&nullifier_proof()));
        for json in [
            format!("\"{valid}\""),
            format!("\"prvk2_{valid}\""),
            r#""prvk1_not base64!""#.to_owned(),
            r#"{"narg_string":"AQID","hints":"BAU=","merkle_root":"0x2a"}"#.to_owned(),
            r#"{"proof":{"narg_string":"AQID","hints":"BAU="},"merkle_root":"0x2a"}"#.to_owned(),
            "null".to_owned(),
        ] {
            assert!(
                serde_json::from_str::<ProveKitNullifierProof>(&json).is_err(),
                "accepted {json}"
            );
        }
    }
}
