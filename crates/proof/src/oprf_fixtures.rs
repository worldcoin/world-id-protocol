//! Fixtures for the Noir OPRF circuits, cross-checked against the circom circuits they port.
//!
//! Regenerate the `Prover.toml` files with `UPDATE_PROVER_TOML=1 cargo test -p world-id-proof oprf`.

use std::{env, fs, path::PathBuf};

use ark_babyjubjub::{EdwardsAffine, Fq, Fr};
use ark_ec::{AffineRepr as _, CurveGroup as _};
use ark_ff::{BigInteger as _, PrimeField as _};
use eddsa_babyjubjub::EdDSAPrivateKey;
use ruint::aliases::U256;
use serde::Serialize;
use taceo_oprf::core::{
    dlog_equality::DLogEqualityProof,
    oprf::{BlindingFactor, client::blind_query},
};
use world_id_primitives::{
    AuthenticatorPublicKeySet, Credential, FieldElement, TREE_DEPTH,
    authenticator::oprf_query_digest,
    poseidon::{self, DomainSeparator, ds},
};
use world_id_test_utils::merkle::first_leaf_merkle_path;

use crate::{
    circuit_inputs::{NullifierProofCircuitInput, QueryProofCircuitInput},
    fixtures::toml_types::{PublicKey, Signature},
    load_nullifier_material_from_paths,
    oprf_query_proof::load_query_material_from_paths,
};

const LEAF_INDEX: u64 = 1;

/// The blinded query `q` the fixture's circuits output; the Noir tests pin the same value.
const Q: [&str; 2] = [
    "9398819762070482191870554596414498458110191062118718631367162453724450999461",
    "16453718935463093812451056243162285861721337346981802768271322424487338916525",
];

/// The OPRF Query Proof input, with the WIP-100 A1.10 OPRF Query vector's `rp_id`, `action` and
/// `beta`.
fn oprf_query_fixture() -> QueryProofCircuitInput<TREE_DEPTH> {
    let sk = EdDSAPrivateKey::from_bytes([42u8; 32]);
    let key_set = AuthenticatorPublicKeySet::new(vec![sk.public()]).expect("one key fits");
    let (siblings, root) = first_leaf_merkle_path(key_set.leaf_hash());

    let rp_id = FieldElement::from(42u64);
    let action = FieldElement::from(7u64);
    let query = oprf_query_digest(LEAF_INDEX, action, rp_id);
    let signature = sk.sign(*query);

    QueryProofCircuitInput {
        pk: key_set.as_affine_array(),
        pk_index: 0u64.into(),
        s: signature.s,
        r: signature.r,
        merkle_root: *root,
        depth: (TREE_DEPTH as u64).into(),
        mt_index: LEAF_INDEX.into(),
        siblings: siblings.map(|sibling| *sibling),
        beta: 13579u64.into(),
        rp_id: *rp_id,
        action: *action,
        nonce: 1_234_567_890u64.into(),
    }
}

fn decimal<F: ark_ff::PrimeField>(value: F) -> String {
    value.into_bigint().to_string()
}

fn workspace_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

/// Writes `rendered` to `path` under `UPDATE_PROVER_TOML`, otherwise checks it is up to date.
fn check_prover_toml(path: &PathBuf, rendered: &str) {
    if env::var_os("UPDATE_PROVER_TOML").is_some() {
        fs::write(path, rendered)
            .unwrap_or_else(|e| panic!("failed to write {}: {e}", path.display()));
        return;
    }
    let committed = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    assert_eq!(
        committed,
        rendered,
        "{} is out of date; regenerate with `UPDATE_PROVER_TOML=1 cargo test -p world-id-proof \
         oprf`",
        path.display()
    );
}

/// `world_id_components::types::AccountInputs`.
#[derive(Serialize)]
struct AccountInputs {
    pk_index: String,
    leaf_index: String,
    siblings: Vec<String>,
    sig: Signature,
    user_pk: Vec<PublicKey>,
}

impl AccountInputs {
    fn of_query(input: &QueryProofCircuitInput<TREE_DEPTH>) -> Self {
        Self {
            pk_index: decimal(input.pk_index),
            leaf_index: decimal(input.mt_index),
            siblings: input.siblings.iter().copied().map(decimal).collect(),
            sig: Signature {
                s: decimal(input.s),
                r: vec![decimal(input.r.x), decimal(input.r.y)],
            },
            user_pk: input
                .pk
                .iter()
                .map(|pk| PublicKey {
                    x: decimal(pk.x),
                    y: decimal(pk.y),
                })
                .collect(),
        }
    }
}

mod oprf_query_proof {
    use super::*;

    const HEADER: &str = "\
# Prover.toml for the OPRF Query Proof circuit.
#
# GENERATED FILE. Do not edit by hand; regenerate with:
#   UPDATE_PROVER_TOML=1 cargo test -p world-id-proof oprf

# Public inputs
";

    /// The circuit's public inputs, in `main` order.
    #[derive(Serialize)]
    struct PublicInputs {
        merkle_root: String,
        depth: String,
        rp_id: String,
        action: String,
        nonce: String,
    }

    /// The circuit's private inputs; TOML puts the `account` table after `beta`.
    #[derive(Serialize)]
    struct PrivateInputs {
        beta: String,
        account: AccountInputs,
    }

    fn render(input: &QueryProofCircuitInput<TREE_DEPTH>) -> String {
        let public = PublicInputs {
            merkle_root: decimal(input.merkle_root),
            depth: decimal(input.depth),
            rp_id: decimal(input.rp_id),
            action: decimal(input.action),
            nonce: decimal(input.nonce),
        };
        let private = PrivateInputs {
            beta: decimal(input.beta),
            account: AccountInputs::of_query(input),
        };
        format!(
            "{HEADER}{}\n# Private inputs\n{}",
            toml::to_string_pretty(&public).expect("fixture serializes to TOML"),
            toml::to_string_pretty(&private).expect("fixture serializes to TOML")
        )
    }

    #[test]
    fn prover_toml_matches_the_fixture() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("noir/oprf-query-proof/Prover.toml");
        check_prover_toml(&path, &render(&oprf_query_fixture()));
    }

    /// The circom circuit and `taceo-oprf` blinding agree on the `q` the Noir tests pin.
    #[test]
    fn circom_outputs_the_pinned_q() {
        let input = oprf_query_fixture();
        let query = oprf_query_digest(LEAF_INDEX, input.action.into(), input.rp_id.into());
        let blinding = BlindingFactor::from_scalar(input.beta).expect("non-zero");
        let q = blind_query(*query, blinding).blinded_query();
        assert_eq!([decimal(q.x), decimal(q.y)], Q);

        let material = load_query_material_from_paths(
            workspace_path("circom/OPRFQuery.arks.zkey"),
            workspace_path("circom/OPRFQueryGraph.bin"),
        )
        .expect("circom query material loads");
        // Witness generation does not check the constraints, so the fixture is proved and verified.
        let (proof, public_inputs) = material
            .generate_proof(&input, &mut rand::thread_rng())
            .expect("circom proves the fixture");
        material
            .verify_proof(&proof, &public_inputs)
            .expect("the circom proof verifies");
        let expected = [
            Q[0].to_string(),
            Q[1].to_string(),
            decimal(input.merkle_root),
            decimal(input.depth),
            decimal(input.rp_id),
            decimal(input.action),
            decimal(input.nonce),
        ];
        let public_inputs: Vec<String> = public_inputs.into_iter().map(decimal).collect();
        assert_eq!(public_inputs, expected);
    }
}

/// The WIP-100 A1.10 nullifier: the fixture reuses that vector's OPRF inputs.
const NULLIFIER: &str =
    "382023449302451689820058732184955704061094725219916843543873533324687804555";

/// The two claims the fixture's Credential sets; the other slots are zero.
const CLAIMS: [u64; 2] = [1111, 2222];

/// The fixture Credential's `id` and `issuer_version`.
const CREDENTIAL_ID: u64 = 7;
const ISSUER_VERSION: u8 = 1;

/// The Nullifier Proof input on the OPRF Query Proof fixture, with the WIP-100 A1.10 OPRF key
/// `24680` and DLogEq nonce `67890`, and a session commitment unless `id_commitment` is `0`.
fn oprf_nullifier_fixture(with_session: bool) -> NullifierProofCircuitInput<TREE_DEPTH> {
    let query_input = oprf_query_fixture();
    let query = oprf_query_digest(
        LEAF_INDEX,
        query_input.action.into(),
        query_input.rp_id.into(),
    );
    let q = blind_query(
        *query,
        BlindingFactor::from_scalar(query_input.beta).expect("non-zero"),
    )
    .blinded_query();
    let encoded = blind_query(
        *query,
        BlindingFactor::from_scalar(Fr::from(1)).expect("non-zero"),
    )
    .blinded_query();

    let oprf_sk = Fr::from(24680u64);
    let g = EdwardsAffine::generator();
    let oprf_pk = (g * oprf_sk).into_affine();
    let oprf_response_blinded = (q * oprf_sk).into_affine();
    let oprf_response = (encoded * oprf_sk).into_affine();
    let (dlog_e, dlog_s) = dlog_proof(oprf_sk, oprf_pk, q, oprf_response_blinded);

    let issuer_sk = EdDSAPrivateKey::from_bytes([7u8; 32]);
    let sub_blinding_factor = FieldElement::from(777u64);
    let mut credential = Credential::new()
        .id(CREDENTIAL_ID)
        .issuer_version(ISSUER_VERSION)
        .issuer_schema_id(4242)
        .subject(Credential::compute_sub(LEAF_INDEX, sub_blinding_factor))
        .genesis_issued_at(1_600_000_000)
        .expires_at(1_900_000_000);
    for (index, claim) in CLAIMS.into_iter().enumerate() {
        credential = credential
            .claim_hash(index, U256::from(claim))
            .expect("claim index in range");
    }
    let credential = credential.sign(&issuer_sk).expect("credential signs");
    let signature = credential.signature.clone().expect("signed");

    let id_commitment_r = FieldElement::from(555u64);
    let id_commitment = if with_session {
        *poseidon::hash(ds::SESSION_COMMITMENT, [LEAF_INDEX.into(), id_commitment_r])
    } else {
        Fq::from(0u64)
    };

    NullifierProofCircuitInput {
        query_input,
        issuer_schema_id: credential.issuer_schema_id.into(),
        cred_pk: credential.issuer.pk,
        cred_hashes: [
            *credential.claims_hash().expect("15 claims"),
            *credential.associated_data_commitment,
        ],
        cred_genesis_issued_at: credential.genesis_issued_at.into(),
        cred_expires_at: credential.expires_at.into(),
        cred_s: signature.s,
        cred_r: signature.r,
        current_timestamp: 1_783_446_000u64.into(),
        cred_genesis_issued_at_min: 1_500_000_000u64.into(),
        cred_sub_blinding_factor: *sub_blinding_factor,
        // `id + issuer_version * 2^64`, as `Credential::hash` packs it.
        cred_id: Fq::from(ark_ff::BigInt([
            credential.id,
            u64::from(credential.issuer_version),
            0,
            0,
        ])),
        id_commitment_r: *id_commitment_r,
        id_commitment,
        dlog_e,
        dlog_s,
        oprf_pk,
        oprf_response_blinded,
        oprf_response,
        signal_hash: 0xabcdefu64.into(),
    }
}

/// The DLogEq proof of WIP-100 §3.6 with the fixed nonce `67890`, for a reproducible fixture.
fn dlog_proof(sk: Fr, a: EdwardsAffine, b: EdwardsAffine, c: EdwardsAffine) -> (Fq, Fr) {
    let nonce = Fr::from(67890u64);
    let d = EdwardsAffine::generator();
    let r1 = (d * nonce).into_affine();
    let r2 = (b * nonce).into_affine();
    let e = *poseidon::hash(
        DomainSeparator::<12>::new(b"DLOG Equality Proof"),
        [
            a.x, a.y, b.x, b.y, c.x, c.y, d.x, d.y, r1.x, r1.y, r2.x, r2.y,
        ]
        .map(FieldElement::from),
    );
    let s = nonce + Fr::from_le_bytes_mod_order(&e.into_bigint().to_bytes_le()) * sk;
    DLogEqualityProof::new(e, s)
        .verify(a, b, c, d)
        .expect("the fixture proof verifies");
    (e, s)
}

/// `world_id_components::types::CredentialInputs`.
#[derive(Serialize)]
struct CredentialInputs {
    claims: Vec<String>,
    associated_data_hash: String,
    genesis_issued_at: String,
    expires_at: String,
    sub_blinding_factor: String,
    id: String,
    sig: Signature,
}

mod oprf_nullifier_proof {
    use super::*;

    const HEADER: &str = "\
# Prover.toml for the OPRF Nullifier Proof circuit.
#
# GENERATED FILE. Do not edit by hand; regenerate with:
#   UPDATE_PROVER_TOML=1 cargo test -p world-id-proof oprf

";

    /// The circuit's ABI. TOML puts plain values before tables, so the struct-valued inputs
    /// `cred_pk`, `account` and `credential` come last; nargo reads them by name.
    #[derive(Serialize)]
    struct ProverToml {
        issuer_schema_id: String,
        current_timestamp: String,
        cred_genesis_issued_at_min: String,
        merkle_root: String,
        depth: String,
        rp_id: String,
        action: String,
        oprf_pk: Vec<String>,
        signal_hash: String,
        nonce: String,
        id_commitment: String,
        issuer_version: String,
        beta: String,
        dlog_e: String,
        dlog_s: String,
        oprf_response_blinded: Vec<String>,
        oprf_response: Vec<String>,
        id_commitment_r: String,
        cred_pk: PublicKey,
        account: AccountInputs,
        credential: CredentialInputs,
    }

    fn point(p: EdwardsAffine) -> Vec<String> {
        vec![decimal(p.x), decimal(p.y)]
    }

    fn render(input: &NullifierProofCircuitInput<TREE_DEPTH>) -> String {
        let query = &input.query_input;
        let mut claims = vec![decimal(Fq::from(0u64)); Credential::MAX_CLAIMS];
        for (slot, claim) in claims.iter_mut().zip(CLAIMS) {
            *slot = claim.to_string();
        }
        let prover_toml = ProverToml {
            issuer_schema_id: decimal(input.issuer_schema_id),
            current_timestamp: decimal(input.current_timestamp),
            cred_genesis_issued_at_min: decimal(input.cred_genesis_issued_at_min),
            merkle_root: decimal(query.merkle_root),
            depth: decimal(query.depth),
            rp_id: decimal(query.rp_id),
            action: decimal(query.action),
            oprf_pk: point(input.oprf_pk),
            signal_hash: decimal(input.signal_hash),
            nonce: decimal(query.nonce),
            id_commitment: decimal(input.id_commitment),
            issuer_version: ISSUER_VERSION.to_string(),
            beta: decimal(query.beta),
            dlog_e: decimal(input.dlog_e),
            dlog_s: decimal(input.dlog_s),
            oprf_response_blinded: point(input.oprf_response_blinded),
            oprf_response: point(input.oprf_response),
            id_commitment_r: decimal(input.id_commitment_r),
            cred_pk: PublicKey {
                x: decimal(input.cred_pk.x),
                y: decimal(input.cred_pk.y),
            },
            account: AccountInputs::of_query(query),
            credential: CredentialInputs {
                claims,
                associated_data_hash: decimal(input.cred_hashes[1]),
                genesis_issued_at: decimal(input.cred_genesis_issued_at),
                expires_at: decimal(input.cred_expires_at),
                sub_blinding_factor: decimal(input.cred_sub_blinding_factor),
                id: CREDENTIAL_ID.to_string(),
                sig: Signature {
                    s: decimal(input.cred_s),
                    r: point(input.cred_r),
                },
            },
        };
        format!(
            "{HEADER}{}",
            toml::to_string_pretty(&prover_toml).expect("fixture serializes to TOML")
        )
    }

    #[test]
    fn prover_toml_matches_the_fixture() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("noir/oprf-nullifier-proof/Prover.toml");
        check_prover_toml(&path, &render(&oprf_nullifier_fixture(true)));
    }

    /// The circom circuit outputs the WIP-100 A1.10 nullifier the Noir tests pin, with and
    /// without a session commitment.
    #[test]
    fn circom_outputs_the_pinned_nullifier() {
        let material = load_nullifier_material_from_paths(
            workspace_path("circom/OPRFNullifier.arks.zkey"),
            workspace_path("circom/OPRFNullifierGraph.bin"),
        )
        .expect("circom nullifier material loads");
        for with_session in [true, false] {
            let input = oprf_nullifier_fixture(with_session);
            // Witness generation does not check the constraints, so the fixture is proved and
            // verified. The nullifier is circom's first public output.
            let (proof, public_inputs) = material
                .generate_proof(&input, &mut rand::thread_rng())
                .expect("circom proves the fixture");
            material
                .verify_proof(&proof, &public_inputs)
                .expect("the circom proof verifies");
            assert_eq!(decimal(public_inputs[0]), NULLIFIER);
        }
    }
}
