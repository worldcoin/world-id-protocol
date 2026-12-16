//! The Selfie Check Credential's associated data, which a Proof of Embedding Similarity binds to
//! the compared Credential image (WIP-202 constraint 3b).
//!
//! The Credential's `associated_data_hash` is `fold(FACE_SHARE_HASH_V1, [v_0, ..., v_8])`, where
//! `fold(label, values)` starts at `acc = 0` and sets `acc = H_var(label, be32(acc) || be32(v))`
//! for each value, and `Hb(x)` is `H_var` with the empty label over a non-empty `x`:
//!
//! | value | content |
//! |-------|---------|
//! | `v_0` | the number of embeddings `n` |
//! | `v_1` | `fold("", [n, e_1, ..., e_n])` with `e_j` = [`FaceEmbedding`]'s fold |
//! | `v_2` | the byte length of `face_image.png` |
//! | `v_3` | `Hb(face_image.png)`, the token's `entry_hash_0` |
//! | `v_4` | `Hb(capture_id)` |
//! | `v_5` | `Hb(captured_at)` over its 8 big-endian bytes |
//! | `v_6..v_8` | the [`FaceAmpcShare`] folds |

use world_id_primitives::{
    FieldElement, VariableLengthDomainSeparator,
    poseidon::ds,
    sponge::{hash_bytes_to_field_element, hash_bytes_unlabeled},
};

use crate::error::ProofInputError;

/// Number of fold values of [`FaceAssociatedData`].
pub const NUM_FOLD_VALUES: usize = 9;
/// Position of `Hb(face_image.png)` among the fold values.
pub const IMAGE_INDEX: usize = 3;

/// The face PCP a Selfie Check Credential's `associated_data_hash` commits to.
#[derive(Clone, PartialEq, Eq)]
pub struct FaceAssociatedData {
    /// The face embeddings, in the Credential's order.
    pub embeddings: Vec<FaceEmbedding>,
    /// The enrolled face image, the Credential image the Flamingo Verifier compares.
    pub face_image_png: Vec<u8>,
    /// The enrollment capture's identifier.
    pub capture_id: String,
    /// The enrollment capture's time, in Unix seconds.
    pub captured_at: u64,
    /// The three AMPC shares of the face.
    pub shares: [FaceAmpcShare; 3],
}

/// Omits the face data, which is biometric.
impl std::fmt::Debug for FaceAssociatedData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaceAssociatedData")
            .field("embeddings", &self.embeddings.len())
            .finish_non_exhaustive()
    }
}

/// One face embedding with its metadata, as UTF-8 strings.
#[derive(Clone, PartialEq, Eq)]
pub struct FaceEmbedding {
    /// The encoded embedding.
    pub embedding: String,
    /// The embedding type.
    pub embedding_type: String,
    /// The embedding version.
    pub embedding_version: String,
    /// The inference backend that computed the embedding.
    pub embedding_inference_backend: String,
}

/// Omits the embedding, which is biometric.
impl std::fmt::Debug for FaceEmbedding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaceEmbedding")
            .field("embedding_type", &self.embedding_type)
            .field("embedding_version", &self.embedding_version)
            .finish_non_exhaustive()
    }
}

/// One AMPC share of the face.
#[derive(Clone, PartialEq, Eq)]
pub struct FaceAmpcShare {
    /// The share format version.
    pub version: String,
    /// The encoded share.
    pub share_data: String,
}

/// Omits the share, which is biometric.
impl std::fmt::Debug for FaceAmpcShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaceAmpcShare")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl FaceAssociatedData {
    /// The fold values `v_0, ..., v_8`.
    ///
    /// # Errors
    /// Returns [`ProofInputError::InvalidFaceAssociatedData`] if a hashed byte string is empty,
    /// which `H_var` rejects.
    pub fn fold_values(&self) -> Result<[FieldElement; NUM_FOLD_VALUES], ProofInputError> {
        let n = FieldElement::from(self.embeddings.len() as u64);
        let mut embeddings = vec![n];
        for embedding in &self.embeddings {
            embeddings.push(embedding.hash()?);
        }
        let [share_0, share_1, share_2] = &self.shares;
        Ok([
            n,
            fold(UNLABELED, &embeddings),
            FieldElement::from(self.face_image_png.len() as u64),
            hb("face_image_png", &self.face_image_png)?,
            hb("capture_id", self.capture_id.as_bytes())?,
            hb("captured_at", &self.captured_at.to_be_bytes())?,
            share_0.hash()?,
            share_1.hash()?,
            share_2.hash()?,
        ])
    }

    /// The `associated_data_hash` the Issuer signs.
    ///
    /// # Errors
    /// As for [`Self::fold_values`].
    pub fn associated_data_hash(&self) -> Result<FieldElement, ProofInputError> {
        Ok(associated_data_hash_of(&self.fold_values()?))
    }
}

/// The `associated_data_hash` of already computed [`FaceAssociatedData::fold_values`].
pub(crate) fn associated_data_hash_of(values: &[FieldElement; NUM_FOLD_VALUES]) -> FieldElement {
    fold(FACE_SHARE, values)
}

impl FaceEmbedding {
    fn hash(&self) -> Result<FieldElement, ProofInputError> {
        Ok(fold(
            FACE_SHARE,
            &[
                hb("embedding", self.embedding.as_bytes())?,
                hb("embedding_type", self.embedding_type.as_bytes())?,
                hb("embedding_version", self.embedding_version.as_bytes())?,
                hb(
                    "embedding_inference_backend",
                    self.embedding_inference_backend.as_bytes(),
                )?,
            ],
        ))
    }
}

impl FaceAmpcShare {
    fn hash(&self) -> Result<FieldElement, ProofInputError> {
        Ok(fold(
            FACE_SHARE,
            &[
                hb("share_version", self.version.as_bytes())?,
                hb("share_data", self.share_data.as_bytes())?,
            ],
        ))
    }
}

/// The label of a fold step.
#[derive(Clone, Copy)]
enum FoldLabel {
    Unlabeled,
    Labeled(VariableLengthDomainSeparator),
}

const UNLABELED: FoldLabel = FoldLabel::Unlabeled;
const FACE_SHARE: FoldLabel = FoldLabel::Labeled(ds::FACE_SHARE_HASH_V1);

/// `fold(label, values)`; an empty `values` folds to `0`.
fn fold(label: FoldLabel, values: &[FieldElement]) -> FieldElement {
    values.iter().fold(FieldElement::ZERO, |acc, value| {
        let mut words = [0_u8; 64];
        words[..32].copy_from_slice(&acc.to_be_bytes());
        words[32..].copy_from_slice(&value.to_be_bytes());
        // 64 bytes are neither empty nor over `u32::MAX`, the only inputs `H_var` rejects.
        match label {
            FoldLabel::Unlabeled => hash_bytes_unlabeled(&words),
            FoldLabel::Labeled(ds) => hash_bytes_to_field_element(ds, &words),
        }
        .expect("a 64-byte input is valid")
    })
}

/// `Hb(bytes)`, rejecting the empty input `H_var` does not accept.
fn hb(field: &'static str, bytes: &[u8]) -> Result<FieldElement, ProofInputError> {
    if bytes.is_empty() {
        return Err(ProofInputError::InvalidFaceAssociatedData {
            field,
            reason: "must not be empty",
        });
    }
    hash_bytes_unlabeled(bytes).map_err(|_| ProofInputError::InvalidFaceAssociatedData {
        field,
        reason: "is longer than u32::MAX bytes",
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The face PCP the fixtures and the vectors below use.
    pub(crate) fn test_face() -> FaceAssociatedData {
        let share = |data: &str| FaceAmpcShare {
            version: "1.0".into(),
            share_data: data.into(),
        };
        FaceAssociatedData {
            embeddings: vec![FaceEmbedding {
                embedding: "AAECAw==".into(),
                embedding_type: "facenet".into(),
                embedding_version: "1.0".into(),
                embedding_inference_backend: "onnx".into(),
            }],
            face_image_png: b"\x89PNG\r\n\x1a\nfake face image".to_vec(),
            capture_id: "capture-0001".into(),
            captured_at: 1_783_445_000,
            shares: [
                share("c2hhcmUtMA=="),
                share("c2hhcmUtMQ=="),
                share("c2hhcmUtMg=="),
            ],
        }
    }

    fn hex(value: FieldElement) -> String {
        value.to_string()
    }

    /// Vectors the Issuer's implementation pins, computed with `world-id-primitives` 0.13.
    #[test]
    fn test_matches_the_issuer_vectors() {
        assert_eq!(
            hex(hb("x", b"hello").unwrap()),
            "0x0aa3b1f35812331643e4d6116ec00b7b279ef4e3ac79f5d481f3c69250be387a"
        );
        assert_eq!(
            hex(hb("x", &1_700_000_000_u64.to_be_bytes()).unwrap()),
            "0x12691ca8da2e381f38ce1a0db3a30e0dca4df053ca0345dd0fcb6c7f94ee867f"
        );
        let slice = [
            FieldElement::from(2_u64),
            hb("x", b"a").unwrap(),
            hb("x", b"b").unwrap(),
        ];
        assert_eq!(
            hex(fold(UNLABELED, &slice)),
            "0x27c4d032047ce29da076783bf751bf80c811144e01804528ddd5e777eed4a460"
        );
        let share = FaceAmpcShare {
            version: "1.0".into(),
            share_data: "c2hhcmU=".into(),
        };
        assert_eq!(
            hex(share.hash().unwrap()),
            "0x10928ef1fc6ef9f9a571486e67a1bb35d1370bcf9b7460364e551c9d6aa208ca"
        );
    }

    /// The fold over [`test_face`], computed by a port of the Issuer's implementation.
    #[test]
    fn test_matches_the_issuer_associated_data_vector() {
        let face = test_face();
        let values = face.fold_values().unwrap().map(hex);
        assert_eq!(
            values,
            [
                "0x0000000000000000000000000000000000000000000000000000000000000001",
                "0x16f06fbf72ab4782f4a5a325b66baa9601761cffce37b2cf4e884d9f5ea06c37",
                "0x0000000000000000000000000000000000000000000000000000000000000017",
                "0x14026baba821b7a03a07caa44ba650d72e21b7aaf1c3fd457b2c7a7e56f33e82",
                "0x158e492487c7985b5edd1b4dbe5afa5f22e95f84afbe2a6ba7aec15b1448ecad",
                "0x0ce037ca3fe10f911b26137b2bd80eb37bebb804901335fc84cccd8b3d5f2288",
                "0x056bcc23ddc955c9a2f12271f8dd47a4ac2110ad373121f0e871f8ceaf80c109",
                "0x1ea5f5c42b7b474138e11b16d1c4c0b26390cd259cdf56d43e6341ed9d75d546",
                "0x1429ee427894a9b922103ce27db0026040601a7bec611502d0810c8506e57b5c",
            ]
        );
        assert_eq!(
            hex(face.associated_data_hash().unwrap()),
            "0x07e1889618f336ad8c19052a697fb8f94e6c0135bbc19789531be102a0fe43b8"
        );
    }

    /// The Issuer hashes any number of embeddings, zero included, as `fold("", [n, e_1, ..., e_n])`.
    #[test]
    fn test_folds_zero_or_two_embeddings() {
        let one = test_face();
        let mut second = one.embeddings[0].clone();
        second.embedding = "BAUGBw==".into();
        for embeddings in [vec![], vec![one.embeddings[0].clone(), second]] {
            let n = embeddings.len();
            let mut face = test_face();
            face.embeddings = embeddings;
            let values = face.fold_values().unwrap();
            let mut slice = vec![FieldElement::from(n as u64)];
            slice.extend(face.embeddings.iter().map(|e| e.hash().unwrap()));
            assert_eq!(values[0], FieldElement::from(n as u64), "{n}");
            assert_eq!(values[1], fold(UNLABELED, &slice), "{n}");
            // Every other value is the one-embedding face's.
            let reference = one.fold_values().unwrap();
            assert_eq!(values[2..], reference[2..], "{n}");
            assert_ne!(
                face.associated_data_hash().unwrap(),
                one.associated_data_hash().unwrap(),
                "{n}"
            );
        }
    }

    #[test]
    fn test_debug_omits_the_binding_data() {
        let orb = crate::circuit_inputs::CredentialBinding::Orb {
            hashes_json: b"{\"thumbnail\":\"ab\"}".to_vec(),
        };
        assert_eq!(format!("{orb:?}"), "Orb { hashes_json_len: 18 }");
        let face = crate::circuit_inputs::CredentialBinding::SelfieCheck(test_face());
        let printed = format!("{face:?}");
        assert!(
            !printed.contains("capture-0001") && !printed.contains("AAECAw"),
            "{printed}"
        );
    }

    #[test]
    fn test_rejects_empty_byte_strings() {
        type Clear = fn(&mut FaceAssociatedData);
        let cases: [(&str, Clear); 4] = [
            ("face_image_png", |f| f.face_image_png.clear()),
            ("capture_id", |f| f.capture_id.clear()),
            ("embedding_type", |f| f.embeddings[0].embedding_type.clear()),
            ("share_data", |f| f.shares[2].share_data.clear()),
        ];
        for (name, clear) in cases {
            let mut face = test_face();
            clear(&mut face);
            assert!(
                matches!(
                    face.associated_data_hash(),
                    Err(ProofInputError::InvalidFaceAssociatedData { field, .. }) if field == name
                ),
                "{name}"
            );
        }
    }
}
