use super::{constants::CHUNK_SLOTS, face_binding::NUM_FACE_VALUES};
use world_id_components::types::{AccountInputs, CredentialInputs, Signature};

/// The WIP-201 Flamingo Token values that stay private.
pub struct FlamingoTokenInputs {
    /// `entry_hash_1`, the live capture; the circuit derives the other entries.
    pub live_capture_hash: Field,
    /// The WIP-107 billing nullifier the Verifier checked, or `0` for an RP that is not billed.
    pub billing_nullifier: Field,
    /// The Authenticator's salt for this Flamingo request's `nonce`; any field element.
    pub nonce_salt: Field,
    pub sig: Signature,
}

/// The PCP `hashes.json` the Credential claim commits to, as the sponge absorbs it.
pub struct HashesJsonInputs {
    /// 31-byte big-endian chunks; the last is the integer of its remaining bytes, and
    /// every slot past the last chunk is `0`.
    pub chunks: [Field; CHUNK_SLOTS],
    /// Length in bytes.
    pub len: u32,
    /// Byte offset of the `"thumbnail.png":"<hex>"` entry.
    pub digest_offset: u32,
}

/// All private inputs of the Proof of Embedding Similarity.
pub struct PrivateInputs {
    pub token: FlamingoTokenInputs,
    pub account: AccountInputs,
    pub credential: CredentialInputs,
    /// The Credential's `issuer_version`.
    pub issuer_version: Field,
    /// The PoH Credential's `hashes.json`; all zero for a Selfie Check Credential.
    pub hashes_json: HashesJsonInputs,
    /// The Selfie Check Credential's fold values `v_0, v_1, v_2, v_4, ..., v_8`; zero for PoH.
    pub face_values: [Field; NUM_FACE_VALUES],
    /// The Selfie Check Credential's `v_3`, the token's `entry_hash_0`; zero for PoH.
    pub credential_image_hash: Field,
    /// Blinding factor of the session commitment.
    pub session_id_r: Field,
    /// The WIP-107 `billingAction` the billing nullifier is registered under.
    pub billing_action: Field,
    /// The unblinded OPRF output `(x, y)` of the WIP-107 billing query.
    pub billing_oprf_output: [Field; 2],
}
