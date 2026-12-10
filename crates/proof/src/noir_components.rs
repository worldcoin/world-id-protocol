//! The Rust side of the shared `world-id-components` Noir library: witness encoders for its input
//! types, and the input check of its World ID Authentication component.

use std::collections::BTreeMap;

use ark_ff::{BigInteger as _, PrimeField as _};
use eddsa_babyjubjub::{EdDSAPublicKey, EdDSASignature};
use provekit_common::{InputValue, NoirElement};
use world_id_primitives::{
    AuthenticatorPublicKeySet, FieldElement, MAX_AUTHENTICATOR_KEYS, TREE_DEPTH,
    merkle::MerkleInclusionProof,
};

use crate::{NoirRepresentable as _, error::ProofInputError, to_noir_element};

/// Encodes a field element; any prime field whose modulus does not exceed BN254's scalar field.
pub(crate) fn field<F: ark_ff::PrimeField>(value: F) -> InputValue {
    InputValue::Field(to_noir_element(value))
}

/// Encodes a point as `[x, y]`.
pub(crate) fn point(point: &ark_babyjubjub::EdwardsAffine) -> InputValue {
    InputValue::Vec(vec![field(point.x), field(point.y)])
}

/// Encodes a `PublicKey { x, y }`.
pub(crate) fn public_key(point: &ark_babyjubjub::EdwardsAffine) -> InputValue {
    let mut fields = BTreeMap::new();
    fields.insert("x".into(), InputValue::Field(to_noir_element(point.x)));
    fields.insert("y".into(), InputValue::Field(to_noir_element(point.y)));
    InputValue::Struct(fields)
}

/// Encodes a `Signature { s, r }`.
///
/// `s` is a babyjubjub scalar, lifted to the bn254 scalar field via its big-endian bytes.
pub(crate) fn signature(signature: &EdDSASignature) -> InputValue {
    let s = ark_bn254::Fr::from_be_bytes_mod_order(&signature.s.into_bigint().to_bytes_be());
    let mut fields = BTreeMap::new();
    fields.insert("s".into(), InputValue::Field(to_noir_element(s)));
    fields.insert("r".into(), point(&signature.r));
    InputValue::Struct(fields)
}

/// Encodes the `AccountInputs` of the World ID Authentication component.
pub(crate) fn account_inputs<const MAX_DEPTH: usize>(
    key_set: &AuthenticatorPublicKeySet,
    key_index: u64,
    signature: &EdDSASignature,
    inclusion_proof: &MerkleInclusionProof<MAX_DEPTH>,
) -> InputValue {
    raw_account_inputs(
        &key_set.as_affine_array(),
        NoirElement::from(key_index),
        signature,
        NoirElement::from(inclusion_proof.leaf_index),
        &inclusion_proof.siblings.map(|sibling| *sibling),
    )
}

/// Encodes the `AccountInputs` from the raw parts the circom circuit inputs hold.
pub(crate) fn raw_account_inputs(
    user_pk: &[ark_babyjubjub::EdwardsAffine],
    pk_index: NoirElement,
    signature: &EdDSASignature,
    leaf_index: NoirElement,
    siblings: &[ark_bn254::Fr],
) -> InputValue {
    let mut account = BTreeMap::new();
    account.insert(
        "user_pk".into(),
        InputValue::Vec(user_pk.iter().map(public_key).collect()),
    );
    account.insert("pk_index".into(), InputValue::Field(pk_index));
    account.insert("sig".into(), self::signature(signature));
    account.insert("leaf_index".into(), InputValue::Field(leaf_index));
    account.insert(
        "siblings".into(),
        InputValue::Vec(siblings.iter().map(|sibling| field(*sibling)).collect()),
    );
    InputValue::Struct(account)
}

/// Encodes the `CredentialInputs` of the Credential verification component.
pub(crate) fn credential_inputs(
    claims: &[FieldElement],
    associated_data_hash: FieldElement,
    genesis_issued_at: u64,
    expires_at: u64,
    sub_blinding_factor: FieldElement,
    id: u64,
    signature: &EdDSASignature,
) -> InputValue {
    let mut credential = BTreeMap::new();
    credential.insert(
        "claims".into(),
        InputValue::Vec(
            claims
                .iter()
                .map(|claim| (*claim).into_noir_value())
                .collect(),
        ),
    );
    credential.insert(
        "associated_data_hash".into(),
        associated_data_hash.into_noir_value(),
    );
    credential.insert(
        "genesis_issued_at".into(),
        InputValue::Field(NoirElement::from(genesis_issued_at)),
    );
    credential.insert(
        "expires_at".into(),
        InputValue::Field(NoirElement::from(expires_at)),
    );
    credential.insert(
        "sub_blinding_factor".into(),
        sub_blinding_factor.into_noir_value(),
    );
    credential.insert("id".into(), InputValue::Field(NoirElement::from(id)));
    credential.insert("sig".into(), self::signature(signature));
    InputValue::Struct(credential)
}

/// Checks the account inputs of the World ID Authentication component the way the circuit does,
/// and returns the authenticator key that must have signed the circuit's message.
///
/// # Errors
/// Returns a [`ProofInputError`] if the leaf index, key index or inclusion proof is invalid.
pub(crate) fn check_account_input_validity<'a, const MAX_DEPTH: usize>(
    key_set: &'a AuthenticatorPublicKeySet,
    key_index: u64,
    inclusion_proof: &MerkleInclusionProof<MAX_DEPTH>,
) -> Result<&'a EdDSAPublicKey, ProofInputError> {
    // The circuit requires `0 < leaf_index < 2^30`; leaf `0` is reserved in the `WorldIDRegistry`.
    let leaf_index = inclusion_proof.leaf_index;
    if leaf_index == 0 {
        return Err(ProofInputError::ValueMustNotBeZero { name: "leaf_index" });
    }
    if leaf_index >= 1 << TREE_DEPTH {
        return Err(ProofInputError::ValueOutOfBounds {
            name: "leaf_index",
            is: leaf_index.into(),
            limit: (1u64 << TREE_DEPTH).into(),
        });
    }

    if key_index >= MAX_AUTHENTICATOR_KEYS as u64 {
        return Err(ProofInputError::ValueOutOfBounds {
            name: "key_index",
            is: key_index.into(),
            limit: (MAX_AUTHENTICATOR_KEYS as u64).into(),
        });
    }
    let key = usize::try_from(key_index)
        .ok()
        .and_then(|index| key_set.get(index))
        .ok_or(ProofInputError::InactiveAuthenticatorKey { index: key_index })?;
    if !inclusion_proof.is_valid(key_set.leaf_hash().into()) {
        return Err(ProofInputError::InvalidMerkleTreeInclusionProof);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use eddsa_babyjubjub::EdDSAPrivateKey;
    use world_id_test_utils::merkle::first_leaf_merkle_path;

    use super::*;

    /// A one-key World ID at leaf 1 and its inclusion proof.
    fn account() -> (AuthenticatorPublicKeySet, MerkleInclusionProof<TREE_DEPTH>) {
        let key_set =
            AuthenticatorPublicKeySet::new(vec![EdDSAPrivateKey::from_bytes([42u8; 32]).public()])
                .unwrap();
        let (siblings, root) = first_leaf_merkle_path(key_set.leaf_hash());
        (key_set, MerkleInclusionProof::new(root, 1, siblings))
    }

    #[test]
    fn test_returns_the_key_of_a_registered_account() {
        let (key_set, inclusion_proof) = account();
        let key = check_account_input_validity(&key_set, 0, &inclusion_proof).unwrap();
        assert_eq!(Some(key), key_set.get(0));
    }

    #[test]
    fn test_rejects_zero_leaf_index() {
        let (key_set, mut inclusion_proof) = account();
        inclusion_proof.leaf_index = 0;
        assert!(matches!(
            check_account_input_validity(&key_set, 0, &inclusion_proof).unwrap_err(),
            ProofInputError::ValueMustNotBeZero { name: "leaf_index" }
        ));
    }

    #[test]
    fn test_rejects_leaf_index_beyond_the_tree() {
        let (key_set, mut inclusion_proof) = account();
        inclusion_proof.leaf_index = 1 << TREE_DEPTH;
        assert!(matches!(
            check_account_input_validity(&key_set, 0, &inclusion_proof).unwrap_err(),
            ProofInputError::ValueOutOfBounds {
                name: "leaf_index",
                ..
            }
        ));
    }

    #[test]
    fn test_rejects_key_index_beyond_the_key_slots() {
        let (key_set, inclusion_proof) = account();
        assert!(matches!(
            check_account_input_validity(&key_set, MAX_AUTHENTICATOR_KEYS as u64, &inclusion_proof)
                .unwrap_err(),
            ProofInputError::ValueOutOfBounds {
                name: "key_index",
                ..
            }
        ));
    }

    #[test]
    fn test_rejects_an_inactive_key_slot() {
        let (key_set, inclusion_proof) = account();
        assert!(matches!(
            check_account_input_validity(&key_set, 1, &inclusion_proof).unwrap_err(),
            ProofInputError::InactiveAuthenticatorKey { index: 1 }
        ));
    }

    #[test]
    fn test_rejects_a_key_set_outside_the_registry() {
        let (key_set, mut inclusion_proof) = account();
        inclusion_proof.root = FieldElement::from(12345_u64);
        assert!(matches!(
            check_account_input_validity(&key_set, 0, &inclusion_proof).unwrap_err(),
            ProofInputError::InvalidMerkleTreeInclusionProof
        ));
    }
}
