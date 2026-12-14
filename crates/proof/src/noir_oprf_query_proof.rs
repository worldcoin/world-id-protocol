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
/// The proof does not check its public inputs against outside state. The caller must check, as
/// WIP-100 §6.7 requires, that `merkle_root` is a root the `WorldIDRegistry` accepts and has not
/// expired, and pass the `rp_id`, `action` and `nonce` of its own request.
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
/// The caller must check the public inputs as [`verify_oprf_query_proof`] describes.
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
) -> [FieldElement; 6] {
    [merkle_root, rp_id, action, nonce, q.x.into(), q.y.into()]
}

impl NoirCircuitInput for QueryProofCircuitInput<TREE_DEPTH> {
    fn into_witness(self) -> Result<InputMap, ProofError> {
        let mut map = InputMap::new();

        // Public inputs
        map.insert("merkle_root".into(), field(self.merkle_root));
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

        // Four public parameters and the two coordinates of `q`.
        assert_eq!(prover.r1cs.num_public_inputs, 6);
        assert_eq!(verifier.r1cs.num_public_inputs, 6);
        let r1cs_hash = prover.r1cs.hash();
        assert_eq!(verifier.r1cs.hash(), r1cs_hash);
        assert_eq!(prover.whir_for_witness.r1cs_hash, r1cs_hash);
        assert_eq!(verifier.whir_for_witness.unwrap().r1cs_hash, r1cs_hash);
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

        let mut tampered = proof;
        tampered.proof.narg_string[0] ^= 0x01;
        let err = verify_oprf_query_proof(&tampered, merkle_root, rp_id, action, nonce, &artifacts)
            .unwrap_err();
        assert!(matches!(err, ProofError::Verification(_)));
    }

    /// The ProveKit proof survives CBOR and JSON and verifies from the decoded auth.
    #[test]
    fn test_provekit_requests_carry_the_provekit_proof() {
        use taceo_oprf::types::api::OprfRequest;
        use world_id_primitives::{
            oprf::{
                CredentialBlindingFactorOprfRequestAuthProveKit, NullifierOprfRequestAuthProveKit,
                RpAuth,
            },
            rp::RpId,
        };

        let input = oprf_query_fixture();
        let (merkle_root, rp_id, action, nonce) = (
            input.merkle_root.into(),
            input.rp_id.into(),
            input.action.into(),
            input.nonce.into(),
        );
        let artifacts = EmbeddedZkArtifacts;
        let proof = generate_oprf_query_proof(input.clone(), &artifacts).unwrap();
        verify_oprf_query_proof(&proof, merkle_root, rp_id, action, nonce, &artifacts)
            .expect("in-memory proof verifies");

        let groth16_proof: circom_types::groth16::Proof<ark_bn254::Bn254> =
            serde_json::from_value(serde_json::json!({
                "pi_a": ["1", "2", "1"],
                "pi_b": [
                    [
                        "10857046999023057135944570762232829481370756359578518086990519993285655852781",
                        "11559732032986387107991004021392285783925812861821192530917403151452391805634"
                    ],
                    [
                        "8495653923123431417604973247489272438418190587263600148770280649306958101930",
                        "4082367875863433681332203403145435568316851327593401208105741076214120093531"
                    ],
                    ["1", "0"]
                ],
                "pi_c": ["1", "2", "1"],
                "protocol": "groth16",
                "curve": "bn128"
            }))
            .expect("synthetic Groth16 proof");

        let request = OprfRequest {
            request_id: uuid::Uuid::new_v4(),
            blinded_query: proof.q,
            auth: NullifierOprfRequestAuthProveKit {
                groth16_proof: groth16_proof.clone(),
                provekit_proof: proof.proof.clone(),
                action: input.action,
                nonce: input.nonce,
                merkle_root: input.merkle_root,
                created_at: 1,
                expires_at: 2,
                rp_id: RpId::new(42),
                rp_auth: RpAuth::Wip101 {
                    data: Default::default(),
                },
            },
        };
        let mut cbor = Vec::new();
        ciborium::into_writer(&request, &mut cbor).unwrap();
        // The nodes' `ws_max_message_size` must admit this.
        assert!(cbor.len() < 1 << 20, "{} bytes of CBOR", cbor.len());
        let from_cbor: OprfRequest<NullifierOprfRequestAuthProveKit> =
            ciborium::from_reader(cbor.as_slice()).unwrap();
        let from_json: OprfRequest<NullifierOprfRequestAuthProveKit> =
            serde_json::from_str(&serde_json::to_string(&request).unwrap()).unwrap();

        let blinding_request = OprfRequest {
            request_id: request.request_id,
            blinded_query: proof.q,
            auth: CredentialBlindingFactorOprfRequestAuthProveKit {
                groth16_proof,
                provekit_proof: proof.proof.clone(),
                action: input.action,
                nonce: input.nonce,
                merkle_root: input.merkle_root,
                issuer_schema_id: 42,
            },
        };
        let mut blinding_cbor = Vec::new();
        ciborium::into_writer(&blinding_request, &mut blinding_cbor).unwrap();
        let blinding_from_cbor: OprfRequest<CredentialBlindingFactorOprfRequestAuthProveKit> =
            ciborium::from_reader(blinding_cbor.as_slice()).unwrap();
        let blinding_from_json: OprfRequest<CredentialBlindingFactorOprfRequestAuthProveKit> =
            serde_json::from_str(&serde_json::to_string(&blinding_request).unwrap()).unwrap();

        let nullifier = |request: OprfRequest<NullifierOprfRequestAuthProveKit>| {
            let auth = request.auth;
            let fields = [
                auth.merkle_root,
                *FieldElement::from(auth.rp_id),
                auth.action,
                auth.nonce,
            ];
            (request.blinded_query, auth.provekit_proof, fields)
        };
        let blinding = |request: OprfRequest<CredentialBlindingFactorOprfRequestAuthProveKit>| {
            let auth = request.auth;
            let scope = ark_babyjubjub::Fq::from(auth.issuer_schema_id);
            let fields = [auth.merkle_root, scope, auth.action, auth.nonce];
            (request.blinded_query, auth.provekit_proof, fields)
        };
        let decoded = [
            nullifier(from_cbor),
            nullifier(from_json),
            blinding(blinding_from_cbor),
            blinding(blinding_from_json),
        ];
        for (blinded_query, provekit_proof, fields) in decoded {
            assert_eq!(
                fields,
                [input.merkle_root, input.rp_id, input.action, input.nonce]
            );
            let rebuilt = OprfQueryProof {
                proof: provekit_proof,
                q: blinded_query,
            };
            assert_eq!(rebuilt.q, proof.q);
            assert_eq!(rebuilt.proof.narg_string, proof.proof.narg_string);
            assert_eq!(rebuilt.proof.hints, proof.proof.hints);
            // ProveKit asserts on deserialized proofs in debug builds; the nodes run in release.
            #[cfg(not(debug_assertions))]
            {
                let [merkle_root, scope, action, nonce] = fields.map(FieldElement::from);
                verify_oprf_query_proof(&rebuilt, merkle_root, scope, action, nonce, &artifacts)
                    .expect("decoded proof verifies");
            }
        }
    }

    #[test]
    fn test_wasm_prover_path_outputs_the_pinned_q() {
        let input = oprf_query_fixture();
        let expected = public_inputs(
            input.merkle_root.into(),
            input.rp_id.into(),
            input.action.into(),
            input.nonce.into(),
            &pinned_q(),
        );

        let noir_proof = provekit::prove_on_the_wasm_path(
            include_bytes!(concat!(env!("OUT_DIR"), "/oprf_query_proof.pkp")),
            input.into_witness().unwrap(),
        );
        assert_eq!(noir_proof.public_inputs.0, expected.map(|input| *input));

        let mut verifier = EmbeddedZkArtifacts.oprf_query_verifier().unwrap();
        provekit::verify(&mut verifier, &expected, &noir_proof.whir_r1cs_proof)
            .expect("the wasm32 proof verifies");
    }

    #[test]
    fn test_generate_rejects_an_invalid_input_before_proving() {
        let mut input = oprf_query_fixture();
        input.mt_index = 0u64.into();

        let err = generate_oprf_query_proof(input, &EmbeddedZkArtifacts).unwrap_err();
        assert!(matches!(
            err,
            ProofError::ProofInputError(ProofInputError::ValueMustNotBeZero { name: "leaf_index" })
        ));
    }

    /// The pre-checks are bypassed, so the compiled circuit itself must reject `leaf_index` 0.
    #[test]
    fn test_compiled_circuit_rejects_leaf_index_zero() {
        let mut input = oprf_query_fixture();
        input.mt_index = 0u64.into();

        let prover = EmbeddedZkArtifacts.oprf_query_prover().unwrap();
        let err = provekit::prove(prover, input.into_witness().unwrap()).unwrap_err();
        assert!(matches!(err, ProofError::GenerationError(_)));
    }
}
