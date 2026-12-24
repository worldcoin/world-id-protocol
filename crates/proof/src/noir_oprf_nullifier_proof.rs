//! The Noir OPRF Nullifier Proof using ProveKit: the port of the circom OPRF Nullifier Proof onto
//! the WIP-100 circuit components. UNAUDITED.

use std::io::Read;
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

use ark_ff::{BigInt, PrimeField as _};
use eddsa_babyjubjub::EdDSASignature;
use provekit_common::{InputMap, WhirR1CSProof};
use world_id_primitives::{Credential, FieldElement, RequestItem, TREE_DEPTH};

use crate::{
    FullOprfOutput, NoirCircuitInput, ProofError,
    artifacts::ZkArtifactSource,
    circuit_inputs::{NoirNullifierProofCircuitInput, NoirNullifierProofPublicInputs},
    error::ProofInputError,
    noir_components::{credential_inputs, field, point, public_key},
    noir_oprf_query_proof::{check_noir_query_input_bounds, query_account_inputs},
    nullifier_proof::{check_nullifier_input_validity, nullifier_circuit_input},
    provekit,
};

type BaseField = ark_babyjubjub::Fq;

/// A Noir OPRF Nullifier Proof and the nullifier it outputs.
#[derive(Debug, Clone, PartialEq)]
pub struct OprfNullifierProof {
    /// The WHIR R1CS proof from ProveKit.
    pub proof: WhirR1CSProof,
    /// The nullifier of the World ID for the RP and action.
    pub nullifier: FieldElement,
}

/// Loads a Noir OPRF nullifier proof prover from a reader containing PKP bytes.
///
/// # Errors
/// Returns an error if the reader cannot be read or the prover cannot be deserialized.
pub fn load_oprf_nullifier_prover_from_reader(
    reader: impl Read,
) -> eyre::Result<provekit_common::Prover> {
    provekit::load_prover_from_reader(reader)
}

/// Loads a Noir OPRF nullifier proof prover from a PKP file path.
///
/// # Errors
/// Returns an error if the file cannot be read or the prover cannot be deserialized.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_oprf_nullifier_prover_from_path(
    path: impl AsRef<Path>,
) -> eyre::Result<provekit_common::Prover> {
    provekit::load_prover_from_path(path)
}

/// Loads a Noir OPRF nullifier proof verifier from a reader containing PKV bytes.
///
/// # Errors
/// Returns an error if the reader cannot be read or the verifier cannot be deserialized.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_oprf_nullifier_verifier_from_reader(
    reader: impl Read,
) -> eyre::Result<provekit_common::Verifier> {
    provekit::load_verifier_from_reader(reader)
}

/// Loads a Noir OPRF nullifier proof verifier from a PKV file path.
///
/// # Errors
/// Returns an error if the file cannot be read or the verifier cannot be deserialized.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_oprf_nullifier_verifier_from_path(
    path: impl AsRef<Path>,
) -> eyre::Result<provekit_common::Verifier> {
    provekit::load_verifier_from_path(path)
}

/// Checks the Noir OPRF Nullifier Proof inputs by emulating the constraints the circuit enforces,
/// and returns the nullifier. This is only for error convenience, the circuit enforces them.
///
/// # Errors
/// Returns a [`ProofInputError`] if any check fails.
pub fn check_oprf_nullifier_input_validity(
    input: &NoirNullifierProofCircuitInput<TREE_DEPTH>,
) -> Result<FieldElement, ProofInputError> {
    let circuit_input = &input.circuit_input;

    // 1. The bounds the Noir circuit enforces beyond the circom one.
    check_noir_query_input_bounds(&circuit_input.query_input)?;
    current_timestamp(circuit_input.current_timestamp)?;
    unpack_cred_id(circuit_input.cred_id)?;

    // 2. The circuit hashes the raw claims, which must give the claims hash the issuer signed.
    let claims_hash =
        Credential::hash_claims(&input.claims).map_err(|_| ProofInputError::InvalidClaimsHash)?;
    if *claims_hash != circuit_input.cred_hashes[0] {
        return Err(ProofInputError::InvalidClaimsHash);
    }

    // 3. The constraints the Noir and circom circuits share.
    check_nullifier_input_validity(circuit_input)
}

/// The `current_timestamp`, which the Credential Verification component range-checks to 32 bits.
fn current_timestamp(value: BaseField) -> Result<u32, ProofInputError> {
    u64::try_from(FieldElement::from(value))
        .ok()
        .and_then(|timestamp| u32::try_from(timestamp).ok())
        .ok_or(ProofInputError::ValueOutOfBounds {
            name: "current_timestamp",
            is: value,
            limit: (1u64 << 32).into(),
        })
}

/// Splits the circom `cred_id = id + issuer_version * 2^64` into the `id < 2^64` and
/// `issuer_version < 2^8` the Noir circuit takes.
fn unpack_cred_id(cred_id: BaseField) -> Result<(u64, u8), ProofInputError> {
    match cred_id.into_bigint().0 {
        [id, issuer_version, 0, 0] if issuer_version < 1 << 8 => Ok((id, issuer_version as u8)),
        _ => Err(ProofInputError::ValueOutOfBounds {
            name: "cred_id (id + issuer_version * 2^64)",
            is: cred_id,
            limit: BigInt([0, 1 << 8, 0, 0]).into(),
        }),
    }
}

/// Generates the Noir OPRF nullifier proof that answers one request item, from the same inputs
/// as the Groth16 [`generate_nullifier_proof`](crate::nullifier_proof::generate_nullifier_proof).
///
/// # Errors
/// Returns [`ProofError`] if Noir artifacts cannot be loaded, the Credential is not signed, the
/// inputs are invalid, proving fails, or the proof's nullifier is not the OPRF output.
#[expect(clippy::too_many_arguments)]
pub fn generate_oprf_nullifier_proof_for_item(
    artifacts: &dyn ZkArtifactSource,
    credential: &Credential,
    credential_sub_blinding_factor: FieldElement,
    oprf_output: FullOprfOutput,
    request_item: &RequestItem,
    session_id: Option<FieldElement>,
    session_id_r_seed: Option<FieldElement>,
    expires_at_min: u64,
) -> Result<OprfNullifierProof, ProofError> {
    let nullifier_from_oprf_output = oprf_output.verifiable_oprf_output.output;

    let mut claims = [FieldElement::ZERO; Credential::MAX_CLAIMS];
    if credential.claims.len() > claims.len() {
        return Err(ProofInputError::InvalidClaimsHash.into());
    }
    claims[..credential.claims.len()].copy_from_slice(&credential.claims);

    let input = NoirNullifierProofCircuitInput {
        circuit_input: nullifier_circuit_input(
            credential,
            credential_sub_blinding_factor,
            oprf_output,
            request_item,
            session_id,
            session_id_r_seed,
            expires_at_min,
        )?,
        claims,
    };

    let proof = generate_oprf_nullifier_proof(input, artifacts)?;
    if *proof.nullifier != nullifier_from_oprf_output {
        return Err(ProofError::InternalError(eyre::eyre!(
            "Computed nullifier does not match OPRF output"
        )));
    }
    Ok(proof)
}

/// Generates a Noir OPRF nullifier proof using artifacts from the provided source.
///
/// # Errors
/// Returns [`ProofError`] if Noir artifacts cannot be loaded, the inputs are invalid, or proving
/// fails.
pub fn generate_oprf_nullifier_proof(
    input: NoirNullifierProofCircuitInput<TREE_DEPTH>,
    artifacts: &dyn ZkArtifactSource,
) -> Result<OprfNullifierProof, ProofError> {
    let prover = artifacts.oprf_nullifier_prover()?;
    generate_oprf_nullifier_proof_with_prover(input, prover)
}

/// Generates a Noir OPRF nullifier proof using the provided prover.
///
/// # Errors
/// Returns [`ProofError`] if the inputs are invalid, witness generation or proving fails, or the
/// proof's public inputs differ from the checked ones.
pub fn generate_oprf_nullifier_proof_with_prover(
    input: NoirNullifierProofCircuitInput<TREE_DEPTH>,
    prover: provekit_common::Prover,
) -> Result<OprfNullifierProof, ProofError> {
    let nullifier = check_oprf_nullifier_input_validity(&input)?;

    let expected = public_inputs(
        &NoirNullifierProofPublicInputs::from(&input.circuit_input),
        nullifier,
    );
    let noir_proof = provekit::prove_with_public_inputs(prover, input.into_witness()?)?;
    if noir_proof.public_inputs.0 != expected.map(|input| *input) {
        return Err(ProofError::InternalError(eyre::eyre!(
            "the OPRF nullifier proof's public inputs differ from the checked inputs and nullifier"
        )));
    }

    Ok(OprfNullifierProof {
        proof: noir_proof.whir_r1cs_proof,
        nullifier,
    })
}

/// Verifies a Noir OPRF nullifier proof using artifacts from the provided source.
///
/// The proof does not check its public inputs against outside state. The caller must check, as
/// WIP-100 §6.7 requires, that:
/// 1. `merkle_root` is a root the `WorldIDRegistry` accepts and has not expired.
/// 2. `cred_pk` is a trusted Issuer key for `issuer_schema_id`, and `cred_genesis_issued_at_min` and
///    `current_timestamp` meet its policy.
/// 3. `id_commitment` is nonzero and equals the other proof's session commitment, if the proof
///    must concern the same World ID as another proof; `0` passes the circuit for any World ID.
/// 4. `oprf_pk` is the current OPRF public key for `rp_id`.
///
/// # Errors
/// Returns an error if Noir artifacts cannot be loaded, the proof bytes are malformed,
/// or verification fails.
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_oprf_nullifier_proof(
    proof: &OprfNullifierProof,
    public: &NoirNullifierProofPublicInputs,
    artifacts: &dyn ZkArtifactSource,
) -> Result<(), ProofError> {
    let mut verifier = artifacts.oprf_nullifier_verifier()?;
    verify_oprf_nullifier_proof_with_verifier(proof, public, &mut verifier)
}

/// Verifies a Noir OPRF nullifier proof using the provided verifier.
///
/// The caller must check the public inputs as [`verify_oprf_nullifier_proof`] describes.
///
/// # Errors
/// Returns an error if the proof bytes are malformed or verification fails.
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_oprf_nullifier_proof_with_verifier(
    proof: &OprfNullifierProof,
    public: &NoirNullifierProofPublicInputs,
    verifier: &mut provekit_common::Verifier,
) -> Result<(), ProofError> {
    // The circuit enforces this too; checking here gives callers a clear error.
    u64::try_from(public.cred_genesis_issued_at_min).map_err(|_| {
        ProofInputError::ValueOutOfBounds {
            name: "credential genesis issued at minimum bound",
            is: *public.cred_genesis_issued_at_min,
            limit: BaseField::new(u64::MAX.into()),
        }
    })?;
    provekit::verify(
        verifier,
        &public_inputs(public, proof.nullifier),
        &proof.proof,
    )
}

/// The public parameters of the circuit's `main` in order, then its output, the nullifier.
fn public_inputs(
    public: &NoirNullifierProofPublicInputs,
    nullifier: FieldElement,
) -> [FieldElement; 14] {
    [
        public.issuer_schema_id,
        public.cred_pk.x.into(),
        public.cred_pk.y.into(),
        public.current_timestamp,
        public.cred_genesis_issued_at_min,
        public.merkle_root,
        public.rp_id,
        public.action,
        public.oprf_pk.x.into(),
        public.oprf_pk.y.into(),
        public.signal_hash,
        public.nonce,
        public.id_commitment,
        nullifier,
    ]
}

impl NoirCircuitInput for NoirNullifierProofCircuitInput<TREE_DEPTH> {
    fn into_witness(self) -> Result<InputMap, ProofError> {
        let input = &self.circuit_input;
        let query = &input.query_input;
        let (id, issuer_version) = unpack_cred_id(input.cred_id)?;
        let mut map = InputMap::new();

        // Public inputs
        map.insert("issuer_schema_id".into(), field(input.issuer_schema_id));
        map.insert("cred_pk".into(), public_key(&input.cred_pk));
        map.insert("current_timestamp".into(), field(input.current_timestamp));
        map.insert(
            "cred_genesis_issued_at_min".into(),
            field(input.cred_genesis_issued_at_min),
        );
        map.insert("merkle_root".into(), field(query.merkle_root));
        map.insert("rp_id".into(), field(query.rp_id));
        map.insert("action".into(), field(query.action));
        map.insert("oprf_pk".into(), point(&input.oprf_pk));
        map.insert("signal_hash".into(), field(input.signal_hash));
        map.insert("nonce".into(), field(query.nonce));
        map.insert("id_commitment".into(), field(input.id_commitment));

        // Private inputs
        map.insert("account".into(), query_account_inputs(query));
        map.insert(
            "credential".into(),
            credential_inputs(
                &self.claims,
                input.cred_hashes[1].into(),
                timestamp("cred_genesis_issued_at", input.cred_genesis_issued_at)?,
                timestamp("cred_expires_at", input.cred_expires_at)?,
                input.cred_sub_blinding_factor.into(),
                id,
                &EdDSASignature {
                    r: input.cred_r,
                    s: input.cred_s,
                },
            ),
        );
        map.insert(
            "issuer_version".into(),
            field(BaseField::from(issuer_version)),
        );
        map.insert("beta".into(), field(query.beta));
        map.insert("dlog_e".into(), field(input.dlog_e));
        map.insert("dlog_s".into(), field(input.dlog_s));
        map.insert("oprf_response".into(), point(&input.oprf_response));
        map.insert("id_commitment_r".into(), field(input.id_commitment_r));

        Ok(map)
    }
}

/// A Credential timestamp, which the Credential Verification component range-checks to 64 bits.
fn timestamp(name: &'static str, value: BaseField) -> Result<u64, ProofInputError> {
    u64::try_from(FieldElement::from(value)).map_err(|_| ProofInputError::ValueOutOfBounds {
        name,
        is: value,
        limit: BigInt([0, 1, 0, 0]).into(),
    })
}

#[cfg(test)]
mod input_validation_tests {
    use super::*;
    use crate::oprf_fixtures::{oprf_noir_nullifier_fixture, pinned_nullifier};

    #[test]
    fn test_accepts_the_valid_fixture_and_returns_the_pinned_nullifier() {
        for with_session in [true, false] {
            let nullifier =
                check_oprf_nullifier_input_validity(&oprf_noir_nullifier_fixture(with_session))
                    .expect("fixture is valid");
            assert_eq!(nullifier, pinned_nullifier());
        }
    }

    #[test]
    fn test_rejects_claims_that_do_not_hash_to_the_claims_hash() {
        let mut input = oprf_noir_nullifier_fixture(true);
        input.claims[2] = FieldElement::from(1u64);

        let err = check_oprf_nullifier_input_validity(&input).unwrap_err();
        assert!(matches!(err, ProofInputError::InvalidClaimsHash));
    }

    #[test]
    fn test_rejects_an_issuer_version_beyond_8_bits() {
        let mut input = oprf_noir_nullifier_fixture(true);
        input.circuit_input.cred_id = BigInt([7, 1 << 8, 0, 0]).into();

        let err = check_oprf_nullifier_input_validity(&input).unwrap_err();
        assert!(matches!(
            err,
            ProofInputError::ValueOutOfBounds {
                name: "cred_id (id + issuer_version * 2^64)",
                ..
            }
        ));
    }

    #[test]
    fn test_rejects_a_current_timestamp_beyond_32_bits() {
        let mut input = oprf_noir_nullifier_fixture(true);
        input.circuit_input.current_timestamp = (1u64 << 32).into();

        let err = check_oprf_nullifier_input_validity(&input).unwrap_err();
        assert!(matches!(
            err,
            ProofInputError::ValueOutOfBounds {
                name: "current_timestamp",
                ..
            }
        ));
    }

    #[test]
    fn test_rejects_a_current_timestamp_that_wraps_around() {
        let mut input = oprf_noir_nullifier_fixture(true);
        input.circuit_input.current_timestamp = -BaseField::from(1u64);

        let err = check_oprf_nullifier_input_validity(&input).unwrap_err();
        assert!(matches!(
            err,
            ProofInputError::ValueOutOfBounds {
                name: "current_timestamp",
                ..
            }
        ));
    }

    #[test]
    fn test_rejects_a_cred_id_beyond_the_issuer_version() {
        for cred_id in [BigInt([7, 0, 1, 0]).into(), -BaseField::from(1u64)] {
            let mut input = oprf_noir_nullifier_fixture(true);
            input.circuit_input.cred_id = cred_id;

            let err = check_oprf_nullifier_input_validity(&input).unwrap_err();
            assert!(matches!(
                err,
                ProofInputError::ValueOutOfBounds {
                    name: "cred_id (id + issuer_version * 2^64)",
                    ..
                }
            ));
        }
    }

    #[test]
    fn test_witness_rejects_credential_timestamps_beyond_64_bits() {
        let beyond = BaseField::from(BigInt([0, 1, 0, 0]));
        for name in ["cred_genesis_issued_at", "cred_expires_at"] {
            let mut input = oprf_noir_nullifier_fixture(true);
            match name {
                "cred_genesis_issued_at" => input.circuit_input.cred_genesis_issued_at = beyond,
                _ => input.circuit_input.cred_expires_at = beyond,
            }

            let err = input.into_witness().unwrap_err();
            assert!(matches!(
                err,
                ProofError::ProofInputError(ProofInputError::ValueOutOfBounds { name: n, .. })
                    if n == name
            ));
        }
    }

    #[test]
    fn test_rejects_zero_leaf_index() {
        let mut input = oprf_noir_nullifier_fixture(true);
        input.circuit_input.query_input.mt_index = 0u64.into();

        let err = check_oprf_nullifier_input_validity(&input).unwrap_err();
        assert!(matches!(
            err,
            ProofInputError::ValueMustNotBeZero { name: "leaf_index" }
        ));
    }
}

#[cfg(all(
    test,
    not(target_arch = "wasm32"),
    feature = "embed-oprf-nullifier-prover",
    feature = "embed-oprf-nullifier-verifier"
))]
mod tests {
    use super::*;
    use crate::{
        artifacts::embedded::EmbeddedZkArtifacts,
        oprf_fixtures::{oprf_noir_nullifier_fixture, pinned_nullifier},
    };

    #[test]
    fn test_oprf_nullifier_artifacts_bind_public_input_count() {
        let artifacts = EmbeddedZkArtifacts;
        let prover = artifacts
            .oprf_nullifier_prover()
            .expect("embedded prover loads");
        let verifier = artifacts
            .oprf_nullifier_verifier()
            .expect("embedded verifier loads");

        // Eleven public parameters, two of which are points, and the nullifier.
        assert_eq!(prover.r1cs.num_public_inputs, 14);
        assert_eq!(verifier.r1cs.num_public_inputs, 14);
        let r1cs_hash = prover.r1cs.hash();
        assert_eq!(verifier.r1cs.hash(), r1cs_hash);
        assert_eq!(prover.whir_for_witness.r1cs_hash, r1cs_hash);
        assert_eq!(verifier.whir_for_witness.unwrap().r1cs_hash, r1cs_hash);
    }

    #[test]
    fn test_generate_and_verify_oprf_nullifier_proof() {
        for with_session in [true, false] {
            let input = oprf_noir_nullifier_fixture(with_session);
            let public = NoirNullifierProofPublicInputs::from(&input.circuit_input);

            let artifacts = EmbeddedZkArtifacts;
            let proof = generate_oprf_nullifier_proof(input, &artifacts).unwrap();
            assert_eq!(proof.nullifier, pinned_nullifier());
            verify_oprf_nullifier_proof(&proof, &public, &artifacts)
                .expect("OPRF nullifier proof verifies");

            let wire = world_id_primitives::ProveKitNullifierProof {
                proof: proof.proof.clone(),
                merkle_root: public.merkle_root,
            };
            let decoded =
                world_id_primitives::ProveKitNullifierProof::decode(&wire.encode().unwrap())
                    .unwrap();
            let rebuilt = OprfNullifierProof {
                proof: decoded.proof,
                nullifier: proof.nullifier,
            };
            let result = verify_oprf_nullifier_proof(&rebuilt, &public, &artifacts);
            // ProveKit asserts on deserialized proofs in debug builds; the panic is caught.
            #[cfg(debug_assertions)]
            assert!(matches!(result, Err(ProofError::Verification(_))));
            #[cfg(not(debug_assertions))]
            result.expect("decoded proof verifies");

            for tampered in tampered_public_inputs(&public) {
                let err = verify_oprf_nullifier_proof(&proof, &tampered, &artifacts).unwrap_err();
                assert!(matches!(err, ProofError::Verification(_)));
            }

            let mut other_nullifier = proof.clone();
            other_nullifier.nullifier = FieldElement::from(1u64);
            let err =
                verify_oprf_nullifier_proof(&other_nullifier, &public, &artifacts).unwrap_err();
            assert!(matches!(err, ProofError::Verification(_)));

            for cutoff in [
                -BaseField::from(1u64),
                BaseField::from(u64::MAX) + BaseField::from(1u64),
            ] {
                let mut oversized = public.clone();
                oversized.cred_genesis_issued_at_min = FieldElement::from(cutoff);
                let err = verify_oprf_nullifier_proof(&proof, &oversized, &artifacts).unwrap_err();
                assert!(matches!(
                    err,
                    ProofError::ProofInputError(ProofInputError::ValueOutOfBounds { .. })
                ));
            }

            let mut tampered = proof;
            tampered.proof.narg_string[0] ^= 0x01;
            let err = verify_oprf_nullifier_proof(&tampered, &public, &artifacts).unwrap_err();
            assert!(matches!(err, ProofError::Verification(_)));
        }
    }

    /// `value + 1`.
    fn bump(value: FieldElement) -> FieldElement {
        FieldElement::from(*value + BaseField::from(1u64))
    }

    /// `public` with each of its fields changed in turn.
    fn tampered_public_inputs(
        public: &NoirNullifierProofPublicInputs,
    ) -> Vec<NoirNullifierProofPublicInputs> {
        let changes: [fn(&mut NoirNullifierProofPublicInputs); 11] = [
            |p| p.issuer_schema_id = bump(p.issuer_schema_id),
            |p| p.cred_pk = ark_babyjubjub::EdwardsAffine::default(),
            |p| p.current_timestamp = bump(p.current_timestamp),
            |p| p.cred_genesis_issued_at_min = bump(p.cred_genesis_issued_at_min),
            |p| p.merkle_root = bump(p.merkle_root),
            |p| p.rp_id = bump(p.rp_id),
            |p| p.action = bump(p.action),
            |p| p.oprf_pk = ark_babyjubjub::EdwardsAffine::default(),
            |p| p.signal_hash = bump(p.signal_hash),
            |p| p.nonce = bump(p.nonce),
            |p| p.id_commitment = bump(p.id_commitment),
        ];
        changes
            .into_iter()
            .map(|change| {
                let mut tampered = public.clone();
                change(&mut tampered);
                tampered
            })
            .collect()
    }

    #[test]
    fn test_wasm_prover_path_outputs_the_pinned_nullifier() {
        let input = oprf_noir_nullifier_fixture(true);
        let public = NoirNullifierProofPublicInputs::from(&input.circuit_input);
        let expected = public_inputs(&public, pinned_nullifier());

        let noir_proof = provekit::prove_on_the_wasm_path(
            include_bytes!(concat!(env!("OUT_DIR"), "/oprf_nullifier_proof.pkp")),
            input.into_witness().unwrap(),
        );
        assert_eq!(noir_proof.public_inputs.0, expected.map(|input| *input));

        let mut verifier = EmbeddedZkArtifacts.oprf_nullifier_verifier().unwrap();
        provekit::verify(&mut verifier, &expected, &noir_proof.whir_r1cs_proof)
            .expect("the wasm32 proof verifies");
    }

    #[test]
    fn test_generate_rejects_an_invalid_input_before_proving() {
        let mut input = oprf_noir_nullifier_fixture(true);
        input.claims[2] = FieldElement::from(1u64);

        let err = generate_oprf_nullifier_proof(input, &EmbeddedZkArtifacts).unwrap_err();
        assert!(matches!(
            err,
            ProofError::ProofInputError(ProofInputError::InvalidClaimsHash)
        ));
    }

    /// The pre-checks are bypassed, so the compiled circuit itself must reject claims that do not
    /// hash to the signed claims hash.
    #[test]
    fn test_compiled_circuit_rejects_modified_claims() {
        let mut input = oprf_noir_nullifier_fixture(true);
        input.claims[2] = FieldElement::from(1u64);

        let prover = EmbeddedZkArtifacts.oprf_nullifier_prover().unwrap();
        let err = provekit::prove(prover, input.into_witness().unwrap()).unwrap_err();
        assert!(matches!(err, ProofError::GenerationError(_)));
    }
}
