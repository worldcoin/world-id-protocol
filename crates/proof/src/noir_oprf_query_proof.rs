//! The Noir OPRF Query Proof using ProveKit: the port of the circom OPRF Query Proof onto the
//! WIP-100 circuit components. UNAUDITED.

use std::io::Read;
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

use ark_ff::Zero as _;
use eddsa_babyjubjub::EdDSASignature;
use provekit_common::{InputMap, InputValue, WhirR1CSProof};
use world_id_primitives::{FieldElement, TREE_DEPTH};

use crate::{
    NoirCircuitInput, ProofError,
    artifacts::ZkArtifactSource,
    circuit_inputs::QueryProofCircuitInput,
    error::ProofInputError,
    noir_components::{field, raw_account_inputs},
    oprf_query_proof::check_query_input_validity,
    provekit, to_noir_element,
};

type Affine = ark_babyjubjub::EdwardsAffine;

/// A Noir OPRF Query Proof and the blinded query `q` it outputs.
#[derive(Debug, Clone, PartialEq)]
pub struct OprfQueryProof {
    /// The WHIR R1CS proof from ProveKit.
    pub proof: WhirR1CSProof,
    /// The blinded query `q = beta · EncodeToCurve(query)`.
    pub q: Affine,
}

/// Loads a Noir OPRF query proof prover from a reader containing PKP bytes.
///
/// # Errors
/// Returns an error if the reader cannot be read or the prover cannot be deserialized.
pub fn load_oprf_query_prover_from_reader(
    reader: impl Read,
) -> eyre::Result<provekit_common::Prover> {
    provekit::load_prover_from_reader(reader)
}

/// Loads a Noir OPRF query proof prover from a PKP file path.
///
/// # Errors
/// Returns an error if the file cannot be read or the prover cannot be deserialized.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_oprf_query_prover_from_path(
    path: impl AsRef<Path>,
) -> eyre::Result<provekit_common::Prover> {
    provekit::load_prover_from_path(path)
}

/// Loads a Noir OPRF query proof verifier from a reader containing PKV bytes.
///
/// # Errors
/// Returns an error if the reader cannot be read or the verifier cannot be deserialized.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_oprf_query_verifier_from_reader(
    reader: impl Read,
) -> eyre::Result<provekit_common::Verifier> {
    provekit::load_verifier_from_reader(reader)
}

/// Loads a Noir OPRF query proof verifier from a PKV file path.
///
/// # Errors
/// Returns an error if the file cannot be read or the verifier cannot be deserialized.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_oprf_query_verifier_from_path(
    path: impl AsRef<Path>,
) -> eyre::Result<provekit_common::Verifier> {
    provekit::load_verifier_from_path(path)
}

/// Checks the Noir OPRF Query Proof inputs by emulating the constraints the circuit enforces, and
/// returns the blinded query `q`. This is only for error convenience, the circuit enforces them.
///
/// # Errors
/// Returns a [`ProofInputError`] if any check fails.
pub fn check_oprf_query_input_validity(
    input: &QueryProofCircuitInput<TREE_DEPTH>,
) -> Result<Affine, ProofInputError> {
    check_noir_query_input_bounds(input)?;
    check_query_input_validity(input)
}

/// Checks the bound the Noir circuit enforces beyond the circom one: leaf `0` is reserved.
///
/// # Errors
/// Returns [`ProofInputError::ValueMustNotBeZero`] if the leaf index is `0`.
pub(crate) fn check_noir_query_input_bounds(
    input: &QueryProofCircuitInput<TREE_DEPTH>,
) -> Result<(), ProofInputError> {
    if input.mt_index.is_zero() {
        return Err(ProofInputError::ValueMustNotBeZero { name: "leaf_index" });
    }
    Ok(())
}

/// Generates a Noir OPRF query proof using artifacts from the provided source.
///
/// # Errors
/// Returns [`ProofError`] if Noir artifacts cannot be loaded, the inputs are invalid, or proving
/// fails.
pub fn generate_oprf_query_proof(
    input: QueryProofCircuitInput<TREE_DEPTH>,
    artifacts: &dyn ZkArtifactSource,
) -> Result<OprfQueryProof, ProofError> {
    let prover = artifacts.oprf_query_prover()?;
    generate_oprf_query_proof_with_prover(input, prover)
}

/// Generates a Noir OPRF query proof using the provided prover.
///
/// # Errors
/// Returns [`ProofError`] if the inputs are invalid, witness generation or proving fails, or the
/// proof's public inputs differ from the checked ones.
pub fn generate_oprf_query_proof_with_prover(
    input: QueryProofCircuitInput<TREE_DEPTH>,
    prover: provekit_common::Prover,
) -> Result<OprfQueryProof, ProofError> {
    let q = check_oprf_query_input_validity(&input)?;

    let expected = public_inputs(
        input.merkle_root.into(),
        input.rp_id.into(),
        input.action.into(),
        input.nonce.into(),
        &q,
    );
    let noir_proof = provekit::prove_with_public_inputs(prover, input.into_witness()?)?;
    if noir_proof.public_inputs.0 != expected.map(|input| *input) {
        return Err(ProofError::InternalError(eyre::eyre!(
            "the OPRF query proof's public inputs differ from the checked inputs and q"
        )));
    }

    Ok(OprfQueryProof {
        proof: noir_proof.whir_r1cs_proof,
        q,
    })
}

/// Verifies a Noir OPRF query proof using artifacts from the provided source.
///
/// The caller must take `merkle_root` from the `WorldIDRegistry` (WIP-100 §6.7); the proof does
/// not check it.
///
/// # Errors
/// Returns an error if Noir artifacts cannot be loaded, the proof bytes are malformed,
/// or verification fails.
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_oprf_query_proof(
    proof: &OprfQueryProof,
    merkle_root: FieldElement,
    rp_id: FieldElement,
    action: FieldElement,
    nonce: FieldElement,
    artifacts: &dyn ZkArtifactSource,
) -> Result<(), ProofError> {
    let mut verifier = artifacts.oprf_query_verifier()?;
    verify_oprf_query_proof_with_verifier(proof, merkle_root, rp_id, action, nonce, &mut verifier)
}

/// Verifies a Noir OPRF query proof using the provided verifier.
///
/// # Errors
/// Returns an error if the proof bytes are malformed or verification fails.
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_oprf_query_proof_with_verifier(
    proof: &OprfQueryProof,
    merkle_root: FieldElement,
    rp_id: FieldElement,
    action: FieldElement,
    nonce: FieldElement,
    verifier: &mut provekit_common::Verifier,
) -> Result<(), ProofError> {
    provekit::verify(
        verifier,
        &public_inputs(merkle_root, rp_id, action, nonce, &proof.q),
        &proof.proof,
    )
}

/// The public parameters of the circuit's `main` in order, then its output `q`.
fn public_inputs(
    merkle_root: FieldElement,
    rp_id: FieldElement,
    action: FieldElement,
    nonce: FieldElement,
    q: &Affine,
) -> [FieldElement; 7] {
    [
        merkle_root,
        FieldElement::from(TREE_DEPTH as u64),
        rp_id,
        action,
        nonce,
        q.x.into(),
        q.y.into(),
    ]
}

impl NoirCircuitInput for QueryProofCircuitInput<TREE_DEPTH> {
    fn into_witness(self) -> Result<InputMap, ProofError> {
        let mut map = InputMap::new();

        // Public inputs
        map.insert("merkle_root".into(), field(self.merkle_root));
        map.insert("depth".into(), field(self.depth));
        map.insert("rp_id".into(), field(self.rp_id));
        map.insert("action".into(), field(self.action));
        map.insert("nonce".into(), field(self.nonce));

        // Private inputs
        map.insert("account".into(), query_account_inputs(&self));
        map.insert("beta".into(), field(self.beta));

        Ok(map)
    }
}

/// Encodes the `AccountInputs` of an OPRF query input.
pub(crate) fn query_account_inputs(input: &QueryProofCircuitInput<TREE_DEPTH>) -> InputValue {
    raw_account_inputs(
        &input.pk,
        to_noir_element(input.pk_index),
        &EdDSASignature {
            r: input.r,
            s: input.s,
        },
        to_noir_element(input.mt_index),
        &input.siblings,
    )
}

#[cfg(test)]
mod input_validation_tests {
    use super::*;
    use crate::oprf_fixtures::{oprf_query_fixture, pinned_q};

    #[test]
    fn test_accepts_the_valid_fixture_and_returns_the_pinned_q() {
        let q = check_oprf_query_input_validity(&oprf_query_fixture()).expect("fixture is valid");
        assert_eq!(q, pinned_q());
    }

    #[test]
    fn test_rejects_zero_leaf_index() {
        let mut input = oprf_query_fixture();
        input.mt_index = 0u64.into();

        let err = check_oprf_query_input_validity(&input).unwrap_err();
        assert!(matches!(
            err,
            ProofInputError::ValueMustNotBeZero { name: "leaf_index" }
        ));
    }
}

#[cfg(all(
    test,
    not(target_arch = "wasm32"),
    feature = "embed-oprf-query-prover",
    feature = "embed-oprf-query-verifier"
))]
mod tests {
    use super::*;
    use crate::{
        artifacts::embedded::EmbeddedZkArtifacts,
        oprf_fixtures::{oprf_query_fixture, pinned_q},
    };

    #[test]
    fn test_oprf_query_artifacts_bind_public_input_count() {
        let artifacts = EmbeddedZkArtifacts;
        let prover = artifacts
            .oprf_query_prover()
            .expect("embedded prover loads");
        let verifier = artifacts
            .oprf_query_verifier()
            .expect("embedded verifier loads");

        // Five public parameters and the two coordinates of `q`.
        assert_eq!(prover.r1cs.num_public_inputs, 7);
        assert_eq!(verifier.r1cs.num_public_inputs, 7);
        assert_eq!(verifier.r1cs.hash(), prover.r1cs.hash());
    }

    #[test]
    fn test_generate_and_verify_oprf_query_proof() {
        let input = oprf_query_fixture();
        let (merkle_root, rp_id, action, nonce) = (
            input.merkle_root.into(),
            input.rp_id.into(),
            input.action.into(),
            input.nonce.into(),
        );

        let artifacts = EmbeddedZkArtifacts;
        let proof = generate_oprf_query_proof(input, &artifacts).unwrap();
        assert_eq!(proof.q, pinned_q());

        verify_oprf_query_proof(&proof, merkle_root, rp_id, action, nonce, &artifacts)
            .expect("OPRF query proof verifies");

        let other = FieldElement::from(1u64);
        for (root, rp, act, n) in [
            (other, rp_id, action, nonce),
            (merkle_root, other, action, nonce),
            (merkle_root, rp_id, other, nonce),
            (merkle_root, rp_id, action, other),
        ] {
            let err = verify_oprf_query_proof(&proof, root, rp, act, n, &artifacts).unwrap_err();
            assert!(matches!(err, ProofError::Verification(_)));
        }

        let mut other_q = proof.clone();
        other_q.q = Affine::default();
        let err = verify_oprf_query_proof(&other_q, merkle_root, rp_id, action, nonce, &artifacts)
            .unwrap_err();
        assert!(matches!(err, ProofError::Verification(_)));
    }
}
