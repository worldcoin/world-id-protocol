//! Proof scheme selection and the proof envelope (WIP-117).

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{IgnoredAny, MapAccess, SeqAccess, Visitor},
};

use crate::{PrimitiveError, ProveKitNullifierProof, ZeroKnowledgeProof};

/// The proof of a [`ResponseItem`](super::ResponseItem): the `proof` member, or the
/// `proof_envelope` member a request with a `proof_scheme` is answered with (WIP-117 §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofPayload {
    /// The deprecated `proof` member: a Groth16 proof answering a request without `proof_scheme`.
    Proof(ZeroKnowledgeProof),
    /// The `proof_envelope` member.
    Envelope(ProofEnvelope),
}

impl ProofPayload {
    /// The Groth16 proof of a `proof` member or of a `groth16` envelope.
    ///
    /// # Errors
    /// Returns [`PrimitiveError::InvalidInput`] for an envelope of another proof scheme, and
    /// [`PrimitiveError::Deserialization`] if the envelope's `data` is not a Groth16 proof.
    pub fn to_groth16(&self) -> Result<ZeroKnowledgeProof, PrimitiveError> {
        match self {
            Self::Proof(proof) => Ok(proof.clone()),
            Self::Envelope(envelope) => envelope.to_groth16(),
        }
    }
}

impl From<ZeroKnowledgeProof> for ProofPayload {
    fn from(proof: ZeroKnowledgeProof) -> Self {
        Self::Proof(proof)
    }
}

impl From<ProofEnvelope> for ProofPayload {
    fn from(envelope: ProofEnvelope) -> Self {
        Self::Envelope(envelope)
    }
}

/// The `proof_envelope` member of a response item (WIP-117 §3.3).
///
/// Both members stay strings as received, so a Relying Party can check the proof scheme before
/// it decodes `data`, and a component that forwards a response needs to know no proof scheme.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofEnvelope {
    /// The name of the proof scheme of `data`.
    pub proof_scheme: String,
    /// The proof, encoded as its proof scheme defines.
    pub data: String,
}

impl ProofEnvelope {
    /// The envelope of a Groth16 proof under the [`ProofScheme::Groth16`] proof scheme.
    #[must_use]
    pub fn groth16(proof: &ZeroKnowledgeProof) -> Self {
        Self {
            proof_scheme: ProofScheme::Groth16.name().to_owned(),
            data: hex::encode(proof.to_compressed_bytes()),
        }
    }

    /// Decodes `data` as the Groth16 proof of the [`ProofScheme::Groth16`] proof scheme.
    ///
    /// # Errors
    /// Returns [`PrimitiveError::InvalidInput`] if the envelope names another proof scheme, and
    /// [`PrimitiveError::Deserialization`] if `data` is not a Groth16 proof.
    pub fn to_groth16(&self) -> Result<ZeroKnowledgeProof, PrimitiveError> {
        self.expect_scheme(ProofScheme::Groth16)?;
        let bytes = hex::decode(&self.data).map_err(|err| {
            PrimitiveError::Deserialization(format!("proof_envelope.data: {err}"))
        })?;
        ZeroKnowledgeProof::from_compressed_bytes(&bytes)
            .map_err(|err| PrimitiveError::Deserialization(format!("proof_envelope.data: {err}")))
    }

    /// The envelope of a ProveKit proof under the [`ProofScheme::ProveKit`] proof scheme.
    ///
    /// # Errors
    /// Returns [`PrimitiveError::Serialization`] if the proof cannot be encoded.
    pub fn provekit(proof: &ProveKitNullifierProof) -> Result<Self, PrimitiveError> {
        Ok(Self {
            proof_scheme: ProofScheme::ProveKit.name().to_owned(),
            data: proof.encode()?,
        })
    }

    /// Decodes `data` as the ProveKit proof of the [`ProofScheme::ProveKit`] proof scheme.
    ///
    /// # Errors
    /// Returns [`PrimitiveError::InvalidInput`] if the envelope names another proof scheme, and
    /// [`PrimitiveError::Deserialization`] if `data` is not a ProveKit proof with a Merkle root.
    pub fn to_provekit(&self) -> Result<ProveKitNullifierProof, PrimitiveError> {
        self.expect_scheme(ProofScheme::ProveKit)?;
        ProveKitNullifierProof::decode(&self.data)
    }

    /// Checks the envelope names `scheme`, which a decoder MUST do before it reads `data`.
    ///
    /// # Errors
    /// Returns [`PrimitiveError::InvalidInput`] if the envelope names another proof scheme.
    pub fn expect_scheme(&self, scheme: ProofScheme) -> Result<(), PrimitiveError> {
        if self.proof_scheme == scheme.name() {
            return Ok(());
        }
        Err(PrimitiveError::InvalidInput {
            attribute: "proof_envelope.proof_scheme".to_string(),
            reason: format!("expected {}, got {}", scheme.name(), self.proof_scheme),
        })
    }
}

/// The `proof_scheme` member of a proof request (WIP-117 §3.2).
///
/// A request parses whatever the member holds, so an Authenticator can answer a value it does not
/// support with [`UNSUPPORTED_PROOF_SCHEME`] instead of failing to read the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestedProofScheme {
    /// A proof scheme name, which this library may or may not support.
    Name(String),
    /// A value that is not a string. No proof scheme has such a name.
    NotAString,
}

impl RequestedProofScheme {
    /// The requested proof scheme, or `None` if this library does not support it.
    #[must_use]
    pub fn scheme(&self) -> Option<ProofScheme> {
        match self {
            Self::Name(name) => ProofScheme::from_name(name),
            Self::NotAString => None,
        }
    }
}

impl From<ProofScheme> for RequestedProofScheme {
    fn from(scheme: ProofScheme) -> Self {
        Self::Name(scheme.name().to_owned())
    }
}

impl Serialize for RequestedProofScheme {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Name(name) => serializer.serialize_str(name),
            Self::NotAString => Err(serde::ser::Error::custom("proof_scheme must be a string")),
        }
    }
}

impl<'de> Deserialize<'de> for RequestedProofScheme {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(RequestedProofSchemeVisitor)
    }
}

/// Reads the `proof_scheme` member of a request, where a present `null` is not a string either.
pub(super) fn deserialize_requested_proof_scheme<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<RequestedProofScheme>, D::Error> {
    RequestedProofScheme::deserialize(deserializer).map(Some)
}

struct RequestedProofSchemeVisitor;

impl<'de> Visitor<'de> for RequestedProofSchemeVisitor {
    type Value = RequestedProofScheme;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a proof scheme name")
    }

    fn visit_str<E>(self, name: &str) -> Result<Self::Value, E> {
        Ok(RequestedProofScheme::Name(name.to_owned()))
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(RequestedProofScheme::NotAString)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(RequestedProofScheme::NotAString)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(RequestedProofScheme::NotAString)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(RequestedProofScheme::NotAString)
    }

    fn visit_bytes<E>(self, _: &[u8]) -> Result<Self::Value, E> {
        Ok(RequestedProofScheme::NotAString)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(RequestedProofScheme::NotAString)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(RequestedProofScheme::NotAString)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        IgnoredAny::deserialize(deserializer)?;
        Ok(RequestedProofScheme::NotAString)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(RequestedProofScheme::NotAString)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(RequestedProofScheme::NotAString)
    }
}

/// The `error` of a response to a request whose proof scheme the Authenticator does not support
/// for every item it would answer (WIP-117 §3.4).
pub const UNSUPPORTED_PROOF_SCHEME: &str = "unsupported_proof_scheme";

/// A proof scheme this library supports (WIP-117 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofScheme {
    /// A Groth16 proof with its Merkle root, as the 320-character string of WIP-100 §3.7.2.
    Groth16,
    /// A ProveKit proof with its Merkle root, as the `prvk1_` string of WIP-100 §3.7.3
    /// (WIP-118). Verified off-chain only.
    ProveKit,
}

impl ProofScheme {
    /// The name of the proof scheme on the wire.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Groth16 => "groth16",
            Self::ProveKit => "provekit",
        }
    }

    /// The proof scheme with this name, or `None` if this library supports none.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "groth16" => Some(Self::Groth16),
            "provekit" => Some(Self::ProveKit),
            _ => None,
        }
    }
}

impl std::fmt::Display for ProofScheme {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}
